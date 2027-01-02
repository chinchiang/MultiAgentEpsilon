import argparse
import json
import re
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from urllib.parse import quote

import psycopg

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from prototypes.postgres17 import prototype as pg  # noqa: E402
from scripts.build_runtime import runtime_requirements, verify_runtime_subset  # noqa: E402
from security_harness import image_scan as scan  # noqa: E402
from security_harness.isolation import (docker, isolated_database_command, run_flags, verify_container,  # noqa: E402
                                        stop_candidate)
from security_harness.authorization import evaluate  # noqa: E402
from security_harness.container_http import BoundedClient  # noqa: E402
from security_harness.fixture_database import FixtureDatabase  # noqa: E402
from security_harness.preflight import canonical, parse_lock  # noqa: E402
from security_harness.results import read_regular, write_json  # noqa: E402
from security_harness.runtime_images import runtime_images, verify_runtime_inventory  # noqa: E402

SOURCE = "Python-3.12.16.tar.xz"
SIGNER = "thomas@python.org"
ISSUER = "https://accounts.google.com"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verified(cache, name, pin, limit):
    require(0 < pin["bytes"] <= limit, "invalid size")
    data = read_regular(cache / name, pin["bytes"])
    require(len(data) == pin["bytes"] and sha256(data).hexdigest() == pin["sha256"], "digest mismatch")
    return data


def python_inputs(cache, inputs, spec, verifier):
    inputs.mkdir()
    for name in (SOURCE, SOURCE + ".sigstore"):
        (inputs / name).write_bytes(verified(cache, name, spec[name], 24 << 20))
    subprocess.run([str(verifier), "-I", "-m", "sigstore", "verify", "identity", "--offline",
                    "--cert-identity", SIGNER, "--cert-oidc-issuer", ISSUER, "--bundle",
                    str(inputs / (SOURCE + ".sigstore")), str(inputs / SOURCE)],
                   check=True, timeout=45, capture_output=True)
    return runtime_inputs(inputs, ROOT / ".state/runtime-wheels")


def runtime_lock(inputs):
    """準備橋接程式與核對過的執行用鎖定檔。 / Stage the bridge and verified runtime lock."""
    for name in ("server.py", "request.py"):
        (inputs / name).write_bytes(read_regular(ROOT / "security/runtime" / name, 1 << 20))
    lock = ROOT / "requirements.lock"
    subset = inputs / "requirements.lock"
    subset.write_text(runtime_requirements(lock.read_text())[0])
    verify_runtime_subset(lock, subset)
    return subset


def runtime_inputs(inputs, wheel_cache):
    return stage_wheels(runtime_lock(inputs), wheel_cache)


def stage_wheels(subset, wheel_cache, *, built=None):
    inputs = subset.parent
    runtime = parse_lock(subset)
    expected = [(pin["name"], pin["version"]) for pin in runtime]
    needed = runtime + parse_lock(ROOT / "requirements-build.lock")
    wheels = inputs / "wheels"
    wheels.mkdir()
    paths = list(wheel_cache.glob("*.whl"))
    if built is not None:
        paths[:0] = built
    for path in paths:
        data = read_regular(path, 16 << 20)
        digest = sha256(data).hexdigest()
        matches = [pin for pin in needed if digest in pin["hashes"]]
        if matches:
            require(len(matches) == 1, "ambiguous wheel")
            (wheels / path.name).write_bytes(data)
            needed.remove(matches[0])
    require(not needed, "missing pinned wheels")
    return expected


def rootfs(builder, cache, spec, role, folder, script):
    folder.mkdir()
    (folder / "install.sh").write_bytes(script)
    if role in ("compiler", "rust"):
        (folder / "compiler").touch()
    folder = folder / "x86_64"
    folder.mkdir()
    index = spec["APKINDEX.tar.gz"]
    (folder / "APKINDEX.tar.gz").write_bytes(verified(cache, "APKINDEX.tar.gz", index, 4 << 20))
    sums = [index["sha256"] + "  APKINDEX.tar.gz\n"]
    versions = []
    for name in spec[role]:
        pin = spec["packages"][name]
        versions.append(name + "=" + pin["version"])
        filename = f"{name}-{pin['version']}.apk"
        require(re.fullmatch("[a-z0-9][a-zA-Z0-9._+-]+[.]apk", filename), "invalid package")
        data = verified(cache, filename, pin, (96 if role == "rust" else 64) << 20)
        (folder / filename).write_bytes(data)
        sums.append(f"{pin['sha256']}  {filename}\n")
    (folder / "SHA256SUMS").write_text("".join(sums))
    (folder / "versions").write_text("\n".join(versions))
    folder = folder.parent
    memory, space = ("2g", "1024m") if role == "rust" else ("1g", "512m")
    return pg.install(builder, folder, memory=memory, space=space, timeout=150,
                      limit=(320 if role == "rust" else 160) << 20)


def build(work, cache, verifier, snapshot, spec):
    trusted = runtime_images(ROOT)
    builder = trusted["image_id"]
    context = work / "build"
    context.mkdir()
    inputs = context / "inputs"
    expected = python_inputs(cache, inputs, spec, verifier)
    for name, field in (("server.py", "server_sha256"), ("request.py", "request_sha256")):
        require(sha256((inputs / name).read_bytes()).hexdigest() == trusted[field], "bridge mismatch")
    require(runtime_images(ROOT)["image_id"] == builder, "trusted runtime changed")
    (inputs / "compile.sh").write_bytes(snapshot["compile.sh"])
    (context / "Dockerfile").write_bytes(snapshot["Dockerfile"])
    for role in ("runtime", "compiler"):
        print(role, flush=True)
        data = rootfs(builder, cache, spec, role, work / role, snapshot["install.sh"])
        (context / (role + ".tar.gz")).write_bytes(data)
    iid = work / "iid"
    print("compile", flush=True)
    docker("build", "--network=none", "--pull=false", "--no-cache", "--iidfile", str(iid),
           "--build-arg", "SOURCE_DATE_EPOCH=1767225600", str(context), timeout=720)
    image = iid.read_text().strip()
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", image), "invalid image")
    return image, builder, expected


def interpreter_review(snapshot):
    data = scan.strict_json(snapshot["advisories.json"])
    require(data["release"] == "3.12.16" and data["records"], "unreviewed release")
    matches = []
    for cve, row in data["records"].items():
        lower = tuple(map(int, row["introduced"].split(".")))
        upper = tuple(map(int, row["less_than"].split(".")))
        if lower <= (3, 12, 16) < upper:
            matches.append(cve)
    return {"version": data["release"], "since": data["since"], "psf_commit": data["psf_commit"],
            "reviewed": len(data["records"]), "version_matches": sorted(matches), "complete_coverage": False}


def coverage(inventory, spec, wheels):
    verify_runtime_inventory(inventory, wheels)
    return package_coverage(inventory, spec, len(wheels))


def package_coverage(inventory, spec, wheel_count):
    packages = {}
    distro = "3.25.1"
    os_row = {"name": "alpine", "version": distro, "type": "operating-system"}
    rows = inventory["components"]
    require(rows.count(os_row) == 1 and len(rows) == len(spec["runtime"]) + wheel_count + 1, "inventory size")
    for name in spec["runtime"]:
        pin = spec["packages"][name]
        arch, version = pin["arch"], pin["version"]
        require({"name": name, "type": "library", "version": version,
                 "purl": f"pkg:apk/alpine/{quote(name)}@{version}?arch={arch}&distro={distro}"} in rows, "APK inventory")
        packages["alpine", name] = (version, arch)
    for row in rows:
        if row.get("purl", "").startswith("pkg:pypi/"):
            name, version = row["name"], row["version"]
            require(row["type"] == "library" and row["purl"] == f"pkg:pypi/{canonical(name)}@{version}", "wheel")
            packages["python-pkg", name] = (version, None)
    return {"distro": distro, "packages": packages}


def compare(image, spec, wheels, out, db):
    binary = scan.verified_scanner(ROOT)
    pin = next(p for p in scan.pinned_images(ROOT / "security/tools.lock.json") if p["key"] == "python_runtime")
    baseline = scan.findings_for(pin, scan.strict_json(scan.checked_report(binary, pin["ref"], db)))
    inventory = scan.runtime_sbom(ROOT, image)
    expected = coverage(inventory, spec, wheels)
    findings = scan.built_findings(pin["key"], image, scan.strict_json(scan.checked_report(binary, image, db)), expected)
    write_json(out / "inventory.json", inventory)
    write_json(out / "comparison.json", {"database": db, "source": pin["ref"], "image": image, "baseline": baseline,
                                         "prototype": findings, "apk": len(spec["runtime"]), "wheels": len(wheels)})
    print(f"{len(baseline)} -> {len(findings)}", flush=True)
    require(not findings, "prototype findings")


def probe(image, version=(3, 12, 16)):
    info = json.loads(docker("image", "inspect", image).stdout)[0]
    require(info["Id"] == image and info["Config"]["User"] == "10001:10001"
            and info["Config"]["Entrypoint"] == ["python", "-I", "/opt/epsilon/server.py"], "image identity")
    check = f"""
import importlib.util, os, sys, ssl, sqlite3, pyexpat, psycopg, pydantic_core, fastapi, uvicorn, bz2, lzma, ctypes
assert sys.version_info[:3] == {version!r} and sys.flags.isolated
assert os.getuid() == os.getgid() == 10001
assert not any(importlib.util.find_spec(n) for n in ('pip', 'ensurepip', 'pytest'))
assert not any(os.path.exists(p) for p in ('/usr/bin/gcc','/usr/bin/make','/inputs','/wheels'))
assert ssl.create_default_context().get_ca_certs()
print('ok')
"""
    result = docker("run", "--pull=never", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
                    "--security-opt=no-new-privileges", "--memory=512m", "--pids-limit=128",
                    "--entrypoint=python", image, "-I", "-c", check)
    require(result.stdout.strip() == "ok", "runtime probe")
    return {"size": info["Size"], "layers": info["RootFS"]["Layers"], "user": "10001:10001"}


def exercise(image, database, variant):
    with tempfile.TemporaryDirectory(prefix="py312-") as directory, ExitStack() as stack:
        work = Path(directory)
        run = secrets.token_hex(16)
        name = "epsilon-isolated-" + secrets.token_hex(8)

        def start(command, user, target, mounts, tmpfs):
            cid = docker(*command).stdout.strip()
            require(re.fullmatch("[a-f0-9]{64}", cid), "container ID")
            stack.callback(docker, "rm", "-f", cid)
            info = json.loads(docker("inspect", cid).stdout)[0]
            evidence = verify_container(info, user=user, image_id=target, tmpfs=tmpfs, mounts=mounts)
            docker("start", cid)
            return cid, evidence

        password = secrets.token_hex(24)
        cmd, volumes, binds = isolated_database_command(work, name + "-db", run, database, password)
        db_id, db_checks = start(cmd, "70:70", database, binds, volumes)
        dsn = f"postgresql://epsilon:{password}@/epsilon_fixture?host={work / 'db'}"
        for _ in range(80):
            if docker("exec", db_id, "cat", "/proc/1/comm", check=False).stdout.strip() == "postgres":
                try:
                    with psycopg.connect(dsn, connect_timeout=1):
                        break
                except psycopg.OperationalError:
                    pass
            time.sleep(0.25)
        else:
            raise RuntimeError("database readiness")
        fixture = FixtureDatabase.create(dsn)
        secret = fixture.provision_candidate_role()
        settings = {"dsn": f"postgresql://epsilon_app:{secret}@/epsilon_fixture?host=/run/epsilon-db",
                    "schema": fixture.schema, "variant": variant}
        config = work / "fixture.json"
        config.write_text(json.dumps(settings))
        config.chmod(0o444)
        candidate = work / "candidate"
        (candidate / "fixture_app").mkdir(parents=True)
        for path in ("__init__.py", "app.py"):
            target = candidate / "fixture_app" / path
            target.write_bytes(read_regular(ROOT / "fixture_app" / path, 1 << 20))
            target.chmod(0o444)
        for folder in (candidate, candidate / "fixture_app"):
            folder.chmod(0o755)
        mounts = [("bind", str(candidate), "/candidate", False), ("bind", str(work / "db"), "/run/epsilon-db", False),
                  ("bind", str(config), "/run/fixture.json", False)]
        tmpfs = {"/tmp": "rw,uid=10001,gid=10001,size=16m"}
        command = [*run_flags(name + "-app", run, "create"), "--tmpfs", "/tmp:" + tmpfs["/tmp"]]
        for _, source, dest, _ in mounts:
            command.extend(["--mount", f"type=bind,src={source},dst={dest},readonly"])
        app, checks = start([*command, image], "10001:10001", image, mounts, tmpfs)
        client = BoundedClient(name + "-app", deadline=time.monotonic() + 90)
        for _ in range(60):
            try:
                status = client.get("/health").json()
                if status.get("fixture_id") == fixture.schema and status.get("ready"):
                    break
            except (RuntimeError, ValueError, BrokenPipeError):
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError("app readiness")
        cases = evaluate(client, fixture, stop=lambda: stop_candidate(lambda: docker("kill", app), dsn, fixture.schema))
        contract = scan.strict_json(read_regular(ROOT / "security/policy.json", 1 << 20))["gate_contracts"]["AUTH"]
        rejected = sorted(c["case"] for c in cases if not c["passed"])
        require(sorted(c["case"] for c in cases) == sorted(contract["case_ids"]), "case coverage")
        require(rejected == (sorted(contract["seeded_defect_case_ids"]) if variant == "vulnerable" else []), "oracle")
        return {"app": checks, "database": db_checks, "cases": len(cases), "expected_rejections": len(rejected)}


def snapshot_inputs():
    return {name: read_regular(HERE / name, 1 << 20)
            for name in ("prototype.py", "Dockerfile", "compile.sh", "install.sh", "inputs.json", "advisories.json")}


def check_database_identity(result, builder, info):
    require(result["builder"] == builder, "database builder mismatch")
    require(re.fullmatch("sha256:[a-f0-9]{64}", result["layer"])
            and info["RootFS"]["Layers"] == [result["layer"]], "database layer mismatch")
    require(info["Id"] == result["image"] and info["Config"]["User"] == pg.DATABASE_USER, "database identity")


def database_image(evidence, out, db, *, builder, record):
    raw = read_regular(evidence, 1 << 20)
    result = scan.strict_json(raw)
    record["postgres_acceptance_sha256"] = sha256(raw).hexdigest()
    require(result["status"] == "PASS" and result["stage"] == "complete", "database acceptance")
    inputs = pg.inputs()
    require(result["inputs"] == {name: sha256(data).hexdigest() for name, data in inputs.items()}, "database inputs")
    require(result["builder"] == builder, "database builder mismatch")
    image = result["image"]
    require(re.fullmatch("sha256:[a-f0-9]{64}", image), "database identity")
    info, = json.loads(docker("image", "inspect", image).stdout)
    check_database_identity(result, builder, info)
    record.update(postgres_builder=builder, postgres_layer=result["layer"])
    target = out / "postgres"
    target.mkdir()
    pg.compare(image, target, scan.strict_json(inputs["inputs.json"]))
    require(scan.strict_json((target / "comparison.json").read_bytes())["database"] == db, "database changed")
    require(pg.inputs() == inputs and read_regular(evidence, 1 << 20) == raw
            and runtime_images(ROOT)["image_id"] == builder, "database inputs changed")
    return image


class PrototypeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(64, "參數錯誤，請參閱 --help / Invalid arguments, see --help\n")


def main():
    parser = PrototypeParser(allow_abbrev=False, description="離線驗收 Python 3.12 原型 / Check Python 3.12 offline")
    parser.add_argument("cache", type=Path, help="已下載的套件與原始碼 / Cached packages and source")
    parser.add_argument("--verifier", type=Path, required=True, help="含 Sigstore 的 Python / Python with Sigstore")
    parser.add_argument("--postgres", type=Path, required=True, help="資料庫驗收紀錄 / PostgreSQL acceptance.json")
    args = parser.parse_args()
    out = ROOT / "artifacts" / ("py312-check-" + secrets.token_hex(8))
    out.mkdir(mode=0o700, parents=True)
    print(out, flush=True)
    evidence = out / "acceptance.json"
    result = {"status": "BLOCK", "stage": "inputs"}
    try:
        write_json(evidence, result)
        snapshot = snapshot_inputs()
        result["inputs"] = {name: sha256(data).hexdigest() for name, data in snapshot.items()}
        result["interpreter"] = interpreter_review(snapshot)
        spec = scan.strict_json(snapshot["inputs.json"])
        result["stage"] = "build"
        with tempfile.TemporaryDirectory() as directory:
            image, builder, expected = build(Path(directory), args.cache, args.verifier, snapshot, spec)
        result.update(image=image, builder=builder, signer=SIGNER, stage="scan")
        write_json(evidence, result)
        db = scan.database_identity(scan.verified_scanner(ROOT))
        compare(image, spec, expected, out, db)
        database = database_image(args.postgres, out, db, builder=builder, record=result)
        result.update(database_image=database, stage="probe")
        result["runtime"] = probe(image)
        for variant in ("fixed", "vulnerable"):
            result["stage"] = variant
            result[variant] = exercise(image, database, variant)
            print(variant, result[variant]["cases"], flush=True)
        require(snapshot_inputs() == snapshot, "inputs changed")
        result.update(stage="complete", functional_checks="PASS", reason="CPYTHON_REVIEW_REQUIRED")
    except Exception as exc:
        result["error"] = type(exc).__name__
        write_json(evidence, result)
        return 1
    write_json(evidence, result)
    print("功能驗收通過，直譯器待審查 / Checks passed, CPython review required (BLOCK)")
    return 2


if __name__ == "__main__":
    sys.exit(main())
