"""兩個離線映像共用的建置輸入與身分。 / Shared inputs and identities for both offline images."""
import hashlib
import os
import re
from typing import NamedTuple

from .dependencies import strict_json
from .image_scan import normalized_inventory, read_tool_lock
from .preflight import canonical, parse_lock
from .results import EVIDENCE_VERSION, digest_file, read_regular
from .supervision import valid_run_id

INPUTS = {"requirements.lock": "lock_sha256", "requirements-build.lock": "build_lock_sha256",
          "security/runtime/server.py": "server_sha256", "security/runtime/request.py": "request_sha256",
          "scripts/build_runtime.py": "builder_sha256", "security/tools.lock.json": "tools_sha256",
          "security_harness/runtime_images.py": "runtime_inputs_sha256"}
APK_LIMIT = 8 * 1024**2
PACKAGES = {"busybox", "busybox-binsh", "krb5-libs", "ssl_client", "sqlite-libs"}


def apk_files(tools):
    pins = tools["alpine"]
    names = set()
    for filename, digest in pins.items():
        match = re.fullmatch(r"([a-z_-]+[0-9]*[a-z_-]*)-[0-9]+(?:[.][0-9]+)*-r[0-9]+[.]apk", filename)
        if not match or not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("invalid APK pin")
        names.add(match[1])
    if names != PACKAGES or len(pins) != len(PACKAGES):
        raise ValueError("unexpected APK set")
    return pins


def verified_apk(data, digest):
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("APK digest mismatch")
    return data


def runtime_digests(root):
    return {key: digest_file(root / path) for path, key in INPUTS.items()}


# 只供 evaluator 測試使用，不進入候選 runtime 映像。 / Evaluator test tooling only; kept out of the candidate runtime image.
TEST_ONLY = frozenset({'pytest', 'iniconfig', 'packaging', 'pluggy', 'pygments'})


def verify_runtime_inventory(inventory, expected):
    """要求建置後的 Python 套件與執行用 lock 逐項相符。

Require an exact match between the final Python inventory and the runtime lock."""
    installed = [(canonical(row["name"]), row["version"]) for row in inventory["components"]
                 if row.get("purl", "").startswith("pkg:pypi/")]
    if not installed or sorted(installed) != sorted(expected):
        raise ValueError("runtime package inventory mismatch")


def role_apks(tools, role):
    return {filename: digest for filename, digest in apk_files(tools).items()
            if role != "database" or not filename.startswith("sqlite-libs-")}


def inventory_packages(inventory, role, tools):
    """核對 Alpine 修補版本並保留套件來源。 / Verify Alpine fixes and preserve package ecosystems."""
    rows = inventory["components"]
    systems = [row for row in rows if row["type"] == "operating-system"]
    if (len(systems) != 1 or systems[0]["name"] != "alpine"
            or not re.fullmatch(r"3[.]25(?:[.]\d+)?", systems[0].get("version", ""))):
        raise ValueError("invalid Alpine inventory")
    distro = systems[0]["version"]
    packages = {}
    for row in rows:
        if row["type"] == "operating-system":
            continue
        name, version = row["name"], row["version"]
        purl, _, qualifiers = row["purl"].replace("%2B", "+").partition("?")
        if purl == f"pkg:apk/alpine/{name}@{version}":
            source = "alpine"
            arch = qualifiers.partition("&")[0].removeprefix("arch=")
            if arch not in ("x86_64", "noarch") or qualifiers != f"arch={arch}&distro={distro}":
                raise ValueError("invalid Alpine package platform")
        elif role == "runtime" and not qualifiers and purl == f"pkg:pypi/{canonical(name)}@{version}":
            source, arch = "python-pkg", None
        else:
            raise ValueError("invalid package identity")
        if row["type"] != "library" or (source, name) in packages:
            raise ValueError("invalid inventory package")
        packages[source, name] = (version, arch)
    installed = {f"{name}-{version}.apk" for (source, name), (version, _) in packages.items() if source == "alpine"}
    if not role_apks(tools, role).keys() <= installed:
        raise ValueError("missing Alpine fix")
    return {"distro": distro, "packages": packages}


class TrustedBuildInputs(NamedTuple):
    digests: dict
    tools: dict
    packages: list[dict]


def trusted_build_inputs(root, runtime=None):
    tools, _, tool_digest = read_tool_lock(root / "security/tools.lock.json")
    if runtime is not None and (runtime.get("base_image") != tools["python_runtime"]["image"]
                                or runtime.get("database_base_image") != tools["postgres"]["image"]):
        raise ValueError("trusted runtime base image is stale; rebuild it")
    inputs = runtime_digests(root)
    if tool_digest != inputs["tools_sha256"]:
        raise ValueError("tool lock changed")
    lock = root / "requirements.lock"
    packages = parse_lock(lock)
    if digest_file(lock) != inputs["lock_sha256"]:
        raise ValueError("requirements lock changed")
    return TrustedBuildInputs(inputs, tools, packages)


def verify_build(trusted_inputs, build_id, read, lock_digest):
    """核對同一次建置的兩份清冊。 / Verify both inventories from one successful build."""
    if not valid_run_id(build_id):
        raise ValueError("invalid build ID")
    raw = read("report.json")
    report = strict_json(raw)
    if (report["schema_version"] != EVIDENCE_VERSION or report["operation"] != "runtime-build"
            or report["run_id"] != build_id or report["decision"] != "ALLOW"
            or report["execution"] != "COMPLETED" or report["errors"] != []
            or report["full_lock_sha256"] != lock_digest
            or report["runtime_image_id"] == report["database_image_id"]):
        raise ValueError("invalid build report")
    inputs, tools, packages = trusted_inputs
    if report["build_inputs"] != inputs or inputs["lock_sha256"] != lock_digest:
        raise ValueError("build input mismatch")
    inventories = {}
    for role in ("runtime", "database"):
        identifier = report[role + "_image_id"]
        data = read(f"sbom-{role}.cdx.json")
        if (not re.fullmatch("sha256:[0-9a-f]{64}", identifier)
                or hashlib.sha256(data).hexdigest() != report[role + "_sbom_sha256"]):
            raise ValueError("build inventory mismatch")
        inventory = strict_json(data)
        if inventory != normalized_inventory(inventory, identifier):
            raise ValueError("invalid build inventory")
        inventories[role] = inventory_packages(inventory, role, tools)
        if role == "runtime":
            verify_runtime_inventory(inventory, [(r["name"], r["version"]) for r in packages if r["name"] not in TEST_ONLY])
    return report, hashlib.sha256(raw).hexdigest(), inventories


def verify_attempt(report, run_id, attempt):
    if (type(report.get("ci_run_id")) is not int or type(report.get("ci_run_attempt")) is not int
            or report["ci_run_id"] != run_id or report["ci_run_attempt"] != attempt):
        raise ValueError("build belongs to another workflow attempt")


def runtime_images(root):
    runtime = strict_json(read_regular(root / ".state/runtime-image.json", 65536))
    trusted = trusted_build_inputs(root, runtime)
    build_id = runtime.get("build_id")
    artifacts = root / "artifacts"
    if (not valid_run_id(build_id)
            or read_regular(artifacts / "runtime-build-latest.txt", 64) != (build_id + "\n").encode()
            or (artifacts / build_id).is_symlink()):
        raise ValueError("rebuild to obtain current inventories")
    report, digest, inventories = verify_build(
        trusted, build_id, lambda name: read_regular(artifacts / build_id / name, 8 * 1024**2),
        runtime["lock_sha256"])
    if os.environ.get("GITHUB_ACTIONS") == "true":
        verify_attempt(report, int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"]))
    if (any(runtime.get(k) != v for k, v in report["build_inputs"].items())
            or runtime["image_id"] != report["runtime_image_id"]
            or runtime["database_image_id"] != report["database_image_id"]):
        raise ValueError("runtime image differs from build inventory")
    return {**runtime, "build_report_sha256": digest, "inventories": inventories}
