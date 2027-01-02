"""AUTH 記錄的合格 isolation 證據測試資料，形狀與 isolation worker 實際輸出相同。

Valid isolation evidence for AUTH records, shaped like the isolation worker's real output."""

from security_harness.results import ISOLATION_CHECKS
from security_harness.runtime_images import role_apks


def container(user, destinations):
    return {"network": "none", "readonly_root": True, "user": user, "image_id": "sha256:" + "a" * 64,
            "mount_destinations": destinations, "verified": list(ISOLATION_CHECKS)}


def clean_isolation(full_lock_sha256):
    return {**container("10001:10001", ["/candidate", "/run/epsilon-db", "/run/fixture.json"]),
            "database": container("70:70", ["/etc/epsilon-pg_hba.conf", "/var/run/postgresql"]),
            "oracle": "host oracle; bounded container HTTP bridge + independent database queries",
            "candidate_lock_sha256": full_lock_sha256, "runtime_lock_sha256": full_lock_sha256,
            "http_socket_namespace": "candidate container only", "bridge_attempts": 1}


def alpine_rows(role, tools):
    rows = [{"type": "operating-system", "name": "alpine", "version": "3.25.1"}]
    for filename in role_apks(tools, role):
        name, version, revision = filename.removesuffix(".apk").rsplit("-", 2)
        version += "-" + revision
        arch = "noarch" if name == "busybox-binsh" else "x86_64"
        rows.append({"type": "library", "name": name, "version": version,
                     "purl": f"pkg:apk/alpine/{name}@{version}?arch={arch}&distro=3.25.1"})
    return rows


def write_runtime(root, source):
    """建立與完整 lock 相符的離線清冊。 / Create offline inventories matching the full lock."""
    import json
    import os
    from security_harness import runtime_images as images
    from security_harness.preflight import parse_lock
    from security_harness.audit import AuditRun
    from security_harness.results import digest_file, write_json

    for name in images.INPUTS:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((source / name).read_bytes())
    tools = json.loads((root / "security/tools.lock.json").read_text())
    build = AuditRun(root, "runtime-build")
    runtime = {**images.runtime_digests(root), "image_id": "sha256:" + "a"*64,
               "database_image_id": "sha256:" + "b"*64, "base_image": tools["python_runtime"]["image"],
               "database_base_image": tools["postgres"]["image"], "build_id": build.data["run_id"]}
    write_json(root / ".state/runtime-image.json", runtime)
    build.data["build_inputs"] = images.runtime_digests(root)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        build.data.update(ci_run_id=int(os.environ["GITHUB_RUN_ID"]), ci_run_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]))
    build.data.update(full_lock_sha256=runtime["lock_sha256"], decision="ALLOW", reasons=[])
    for role, key in (("runtime", "image_id"), ("database", "database_image_id")):
        rows = alpine_rows(role, tools)
        if role == "runtime":
            rows.extend({"name": r["name"], "version": r["version"], "type": "library",
                         "purl": f"pkg:pypi/{r['name']}@{r['version']}"}
                        for r in parse_lock(root / "requirements.lock") if r["name"] not in images.TEST_ONLY)
        path = build.output / f"sbom-{role}.cdx.json"
        write_json(path, {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
                          "metadata": {"component": {"type": "container", "name": runtime[key]}}, "components": rows})
        build.data[role+"_image_id"] = runtime[key]
        build.data[role+"_sbom_sha256"] = digest_file(path)
    build.finish()
    return build.output
