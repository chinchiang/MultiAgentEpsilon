import argparse
import json
import re
import secrets
import sys
import tempfile
import time
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from urllib.parse import quote
from urllib.request import HTTPRedirectHandler, build_opener

import psycopg

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

from security_harness import image_scan as scan  # noqa: E402
from security_harness.fixture_database import FixtureDatabase  # noqa: E402
from security_harness.isolation import docker, isolated_database_command, run_flags, verify_container  # noqa: E402
from security_harness.processes import bounded_output, docker_command, docker_environment  # noqa: E402
from security_harness.results import DATABASE_TMPFS, DATABASE_USER, read_regular, write_json  # noqa: E402
from security_harness.runtime_images import runtime_images  # noqa: E402

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("redirect refused")


def inputs():
    return {name: read_regular(HERE / name, 1024**2)
            for name in ("Dockerfile", "install.sh", "entrypoint.sh", "inputs.json", "prototype.py")}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def prepare(cache, context, fetch=False, *, lock_path=HERE / "inputs.json", snapshot=None):
    lock = scan.strict_json(read_regular(lock_path, 1024**2) if snapshot is None else snapshot["inputs.json"])
    if fetch:
        cache.mkdir(parents=True, exist_ok=True)
    require(not cache.is_symlink(), "unexpected cache link")
    require(set(lock["indexes"]) == {"main", "community"}, "invalid repositories")
    files = {f"{repo}/x86_64/APKINDEX.tar.gz": (digest, None)
             for repo, digest in lock["indexes"].items()}
    versions = []
    for name, row in lock["packages"].items():
        version = row["version"]
        require(row["repo"] in lock["indexes"] and 0 < row["bytes"] <= 8 << 20, "invalid APK input")
        require(re.fullmatch(r"[a-z0-9][a-z0-9.+_-]*", name)
                and re.fullmatch(r"[A-Za-z0-9._+-]+", version), "invalid package")
        versions.append(f"{name}={version}")
        files[f"{row['repo']}/x86_64/{name}-{version}.apk"] = row["sha256"], row["bytes"]
    sums = []
    for path, (digest, size) in files.items():
        repo, arch, filename = path.split("/")
        folder = cache / repo / arch
        if (cache / repo).is_symlink() or folder.is_symlink():
            raise ValueError("unexpected cache link")
        if fetch:
            folder.mkdir(parents=True, exist_ok=True)
        source = folder / filename
        download = fetch and not source.exists()
        limit = size or 32 << 20
        if download:
            url = "https://dl-cdn.alpinelinux.org/alpine/v3.25/" + path
            with build_opener(NoRedirect).open(url, timeout=35) as response:
                require(response.url == url, "unexpected download redirect")
                data = response.read(limit + 1)
        else:
            data = read_regular(source, limit)
        require(len(data) == size if size else len(data) <= limit, "size mismatch")
        require(sha256(data).hexdigest() == digest, f"digest mismatch {path}")
        if download:
            with source.open("xb") as stream:
                stream.write(data)
        dest = context / "cache" / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        sums.append(f"{digest}  {path}\n")
    (context / "versions").write_text("\n".join(versions))
    (context / "SHA256SUMS").write_text("".join(sums))
    return lock


def install(builder, context, *, memory="512m", space="128m", timeout=120, limit=96 << 20):
    """只啟動已核對的建置容器。 / Start only the verified builder container."""
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", builder), "invalid builder")
    cid = docker("create", "--pull=never", "--network=none", "--read-only", "--user=0",
                 "--security-opt=no-new-privileges", "--cap-drop=ALL", "--cap-add=CHOWN",
                 "--cap-add=FOWNER", "--cap-add=DAC_OVERRIDE", f"--memory={memory}", "--pids-limit=64",
                 f"--tmpfs=/rootfs:size={space},nosuid,nodev,noexec", "--tmpfs=/tmp:size=16m,nosuid,nodev,noexec",
                 "--mount", f"type=bind,src={context},dst=/inputs,readonly", "--env=SOURCE_DATE_EPOCH=1767225600",
                 "--entrypoint=/bin/sh", builder, "/inputs/install.sh").stdout.strip()
    require(re.fullmatch("[a-f0-9]{64}", cid), "invalid builder container")
    try:
        require(docker("inspect", "--format", "{{.Image}}", cid).stdout.strip() == builder, "builder mismatch")
        return bounded_output(docker_command("start", "-a", cid), b"", timeout=timeout,
                              limit=limit, env=docker_environment())
    finally:
        docker("rm", "-f", cid)


def build(cache, snapshot, fetch=False):
    with tempfile.TemporaryDirectory() as directory:
        context = Path(directory) / "inputs"
        lock = prepare(cache, context, fetch, snapshot=snapshot)
        for name in ("install.sh", "entrypoint.sh"):
            (context / name).write_bytes(snapshot[name])
        builder = runtime_images(ROOT)["image_id"]
        output = Path(directory) / "context"
        output.mkdir()
        (output / "Dockerfile").write_bytes(snapshot["Dockerfile"])
        (output / "rootfs.tar").write_bytes(install(builder, context))
        iid = Path(directory) / "id"
        docker("build", "--network=none", "--pull=false", "--no-cache", "--iidfile", str(iid),
               "--build-arg", "SOURCE_DATE_EPOCH=1767225600", str(output), timeout=180)
        image = iid.read_text().strip()
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", image), "invalid image ID")
    info = json.loads(docker("image", "inspect", image).stdout)[0]
    require(info["Id"] == image and info["Config"]["User"] == DATABASE_USER
            and len(info["RootFS"]["Layers"]) == 1, "unexpected image")
    return image, builder, lock


def compare(image, out, lock):
    binary = scan.verified_scanner(ROOT)
    db = scan.database_identity(binary)
    pin = next(p for p in scan.pinned_images(ROOT / "security/tools.lock.json") if p["key"] == "postgres")
    baseline = scan.findings_for(pin, scan.strict_json(scan.checked_report(binary, pin["ref"], db)))
    inventory = scan.runtime_sbom(ROOT, image)
    distro = "3.25.1"
    expected = {("alpine", name): (row["version"], row["arch"]) for name, row in lock["packages"].items()}
    components = [{"name": "alpine", "type": "operating-system", "version": distro}]
    for (_, name), (version, arch) in expected.items():
        components.append({"type": "library", "name": name, "version": version,
                           "purl": f"pkg:apk/alpine/{quote(name)}@{version}?arch={arch}&distro={distro}"})
    rows = inventory["components"]
    require(len(rows) == len(components) and all(c in rows for c in components), "inventory mismatch")
    findings = scan.built_findings("postgres", image, scan.strict_json(scan.checked_report(binary, image, db)),
                                   {"distro": distro, "packages": expected})
    write_json(out / "inventory.json", inventory)
    report = {"database": db, "source": pin["ref"], "image": image, "packages": len(expected),
              "baseline": baseline, "prototype": findings}
    write_json(out / "comparison.json", report)
    print(f"{len(baseline)} -> {len(findings)}")
    require(not findings, "prototype findings")


def exercise(image, isolated, invalid=False):
    with tempfile.TemporaryDirectory(prefix="pg17-") as directory, ExitStack() as stack:
        work = Path(directory)
        password = secrets.token_hex(24)
        run = secrets.token_hex(16)
        name = "epsilon-pg17-" + run
        env = work / "postgres.env"
        if isolated:
            command, tmpfs, mounts = isolated_database_command(work, name, run, image, password)
            if invalid:
                env.write_text("".join(line for line in env.read_text().splitlines(True)
                                       if not line.startswith("POSTGRES_PASSWORD=")))
        else:
            env.touch(mode=0o600)
            env.write_text(f"POSTGRES_USER=epsilon\nPOSTGRES_DB=epsilon_fixture\nPOSTGRES_PASSWORD={password}\n")
            network = docker("network", "create", name).stdout.strip()
            require(re.fullmatch("[a-f0-9]{64}", network), "invalid network")
            stack.callback(docker, "network", "rm", network)
            command = run_flags(name, run, "create")
            command[command.index("--network=none")] = "--network=" + network
            tmpfs = {"/var/lib/postgresql/data": f"{DATABASE_TMPFS},size=256m",
                     "/tmp": f"{DATABASE_TMPFS},size=16m", "/var/run/postgresql": DATABASE_TMPFS}
            command.extend(["--user", DATABASE_USER, "--env-file", str(env), "--publish", "127.0.0.1::5432",
                            *[a for path, options in tmpfs.items() for a in ("--tmpfs", f"{path}:{options}")], image])
        cid = docker(*command).stdout.strip()
        require(re.fullmatch("[a-f0-9]{64}", cid), "invalid container")
        stack.callback(docker, "rm", "-f", cid)
        env.unlink()
        info = json.loads(docker("inspect", cid).stdout)[0]
        if isolated:
            evidence = verify_container(info, user=DATABASE_USER, image_id=image, tmpfs=tmpfs, mounts=mounts)
        else:
            config = info["HostConfig"]
            require(config["PortBindings"] == {"5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": ""}]}
                    and config["NetworkMode"] == network and not info["Mounts"] and config["Tmpfs"] == tmpfs
                    and not config["Privileged"] and not config.get("CapAdd") and not config.get("Devices")
                    and info["Image"] == image and config["ReadonlyRootfs"] and info["Config"]["User"] == DATABASE_USER
                    and config["CapDrop"] == ["ALL"] and config["SecurityOpt"] == ["no-new-privileges"],
                    "unexpected dev configuration")
            evidence = {"network": "loopback publication", "user": DATABASE_USER}
        docker("start", cid)
        if invalid:
            require(int(docker("wait", cid, timeout=6).stdout) == 64, "unexpected missing password result")
            return "rejected"
        for _ in range(80):
            if docker("exec", cid, "cat", "/proc/1/comm", check=False).stdout.strip() == "postgres":
                break
            require(docker("inspect", "--format", "{{.State.Running}}", cid).stdout.strip() == "true", "early exit")
            time.sleep(0.25)
        else:
            raise RuntimeError("startup timed out")
        status = docker("exec", cid, "cat", "/proc/1/status").stdout
        for key, value in (("Uid", "70 70 70 70"), ("Gid", "70 70 70 70"),
                           ("CapEff", "0000000000000000"), ("NoNewPrivs", "1")):
            line = next(line for line in status.splitlines() if line.startswith(key + ":"))
            require(" ".join(line.split()[1:]) == value, "PID 1 isolation mismatch")
            evidence[key] = value
        data_owner = docker("exec", cid, "busybox", "stat", "-c", "%u:%g:%a", "/var/lib/postgresql/data")
        require(data_owner.stdout.strip() == "70:70:700", "data permissions")
        evidence["data_owner_mode"] = "70:70:700"
        address = f"@/epsilon_fixture?host={work / 'db'}" if isolated else (
            "@" + docker("port", cid, "5432/tcp").stdout.strip() + "/epsilon_fixture")
        dsn = f"postgresql://epsilon:{password}{address}"
        for _ in range(30):
            try:
                conn = psycopg.connect(dsn, connect_timeout=1)
                break
            except psycopg.OperationalError:
                time.sleep(0.2)
        else:
            raise RuntimeError("database unavailable")
        with conn:
            if isolated:
                require(conn.execute("SHOW hba_file").fetchone()[0] == "/etc/epsilon-pg_hba.conf", "HBA")
            else:
                docker("exec", cid, "pg_isready", "-U", "epsilon", "-d", "epsilon_fixture")
            require(conn.execute("SHOW listen_addresses").fetchone()[0] == ("" if isolated else "*"), "listen")
            require(conn.execute("SELECT bool_and(auth_method = 'scram-sha-256' AND error IS NULL) "
                                 "FROM pg_hba_file_rules").fetchone()[0], "authentication")
            evidence["server"] = conn.execute("SHOW server_version").fetchone()[0]
            require(conn.info.server_version == 170012, "unexpected version")
        try:
            with psycopg.connect(dsn.replace(password, "incorrect"), connect_timeout=2):
                raise RuntimeError("wrong password accepted")
        except psycopg.OperationalError as exc:
            require("password authentication failed" in str(exc), "unexpected connection failure")
        fixture = FixtureDatabase.create(dsn)
        try:
            with psycopg.connect(dsn, user="epsilon_app", password=fixture.provision_candidate_role(),
                                 connect_timeout=2) as candidate:
                role = candidate.execute(
                    "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, "
                    "EXISTS (SELECT FROM pg_auth_members WHERE member = r.oid) "
                    "FROM pg_roles r WHERE rolname = current_user").fetchone()
                require(role == ("epsilon_app", False, False, False, False, False, False), "role privileges")
                evidence["role_privileges_checked"] = True
        finally:
            fixture.cleanup()
        docker("stop", "-t", "5", cid)
        require(docker("wait", cid).stdout.strip() == "0", "unclean shutdown")
        evidence.update(scram=True, wrong_password_rejected=True, candidate_role="epsilon_app", clean_stop=True)
        return evidence


def main():
    parser = argparse.ArgumentParser(description="驗收一次性資料庫 / Check disposable PostgreSQL")
    parser.add_argument("cache", type=Path, help="APK 快取目錄 / APK cache directory")
    parser.add_argument("--fetch", action="store_true", help="下載缺少的輸入 / Fetch missing inputs")
    args = parser.parse_args()
    out = ROOT / "artifacts" / ("pg17-check-" + secrets.token_hex(8))
    out.mkdir(mode=0o700, parents=True)
    print(out, flush=True)
    evidence = out / "acceptance.json"
    results = {"status": "BLOCK", "stage": "inputs"}
    try:
        write_json(evidence, results)
        snapshot = inputs()
        scan.strict_json(snapshot["inputs.json"])
        results["inputs"] = {name: sha256(data).hexdigest() for name, data in snapshot.items()}
        results["stage"] = "build"
        image, builder, lock = build(args.cache, snapshot, args.fetch)
        layer = json.loads(docker("image", "inspect", image).stdout)[0]["RootFS"]["Layers"][0]
        require(re.fullmatch("sha256:[a-f0-9]{64}", layer), "invalid layer")
        results.update(image=image, builder=builder, layer=layer, stage="scan")
        print(image, flush=True)
        compare(image, out, lock)
        for name, isolated, invalid in (("missing_password", True, True), ("isolated", True, False),
                                        ("dev", False, False)):
            results["stage"] = name
            results[name] = exercise(image, isolated, invalid)
        results["stage"] = "inputs"
        require(snapshot == inputs(), "inputs changed")
    except Exception as exc:
        results["error"] = type(exc).__name__
        write_json(evidence, results)
        return 1
    write_json(evidence, dict(results, status="PASS", stage="complete"))
    print("原型驗收通過 / PostgreSQL 17 prototype checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
