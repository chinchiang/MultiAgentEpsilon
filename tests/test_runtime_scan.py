"""成品掃描只供觀察。 / Built image scans are advisory only."""
import hashlib
import json
import sys
from pathlib import Path

import pytest

from security_harness import runtime_images
from tests.isolation_evidence import write_runtime


@pytest.mark.parametrize("case,code", [
    ("unknown_package", 2), ("wrong_installed", 2), ("other_target", 2), ("wrong_family", 2),
    ("wrong_distro", 2), ("wrong_arch", 2), ("wrong_apk_arch", 2), ("wrong_kernel", 2), ("missing_platform", 2),
    ("wrong_noarch", 2), ("clean", 0), ("unknown", 1), ("wrong_id", 2), ("wrong_name", 2), ("missing_os", 2),
    ("missing_python", 2), ("changed_db", 2), ("bad_inventory", 2), ("timeout", 2),
    ("empty", 2), ("missing", 2), ("partial", 2), ("wrong_version", 2), ("duplicate", 2),
    ("wrong_source", 2), ("settings", 0), ("invalid_json", 2), ("changed_build", 2), ("stale", 2),
])
def test_observe_built_images(tmp_path, monkeypatch, capsys, case, code):
    from datetime import datetime, timezone
    from scripts.scan_runtime import main

    monkeypatch.setenv("FIXTURE_STAMP", datetime.now(timezone.utc).isoformat())

    source = tmp_path / "source"
    for name in runtime_images.INPUTS:
        path = source / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((Path(__file__).resolve().parents[1] / name).read_bytes())
    binary = tmp_path / ".tools/trivy"
    binary.parent.mkdir()
    binary.write_text(f"#!{sys.executable} -IS\ncase = {case!r}\n" + SCANNER)
    binary.chmod(0o755)
    lock = source / "security/tools.lock.json"
    tools = json.loads(lock.read_text())
    tools["trivy"]["binary_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
    lock.write_text(json.dumps(tools))
    build = write_runtime(tmp_path, source)
    if case == "bad_inventory":
        (build / "sbom-database.cdx.json").write_bytes(b"{}")
    output = tmp_path / "artifacts/runtime-observation.json"
    output.write_text('{"status":"CLEAN"}')
    if case == "settings":
        monkeypatch.setenv("TRIVY_IGNORE_UNFIXED", "true")
    assert main(tmp_path) == code
    report = json.loads(output.read_text())
    assert report["status"] == ("CLEAN", "FINDINGS", "INCOMPLETE")[code]
    assert report["advisory_only"] and "decision" not in report
    log = capsys.readouterr()
    assert "private" not in output.read_text() + log.out + log.err
    assert ("::warning::" in log.out) == bool(code)
    log_path = tmp_path / "scanner.jsonl"
    calls = [json.loads(line) for line in log_path.read_text().splitlines()] if log_path.exists() else []
    ids = [cmd[-1] for cmd in calls if "--list-all-pkgs" in cmd]
    if case == "bad_inventory":
        assert not calls
    if code != 2:
        assert ids == ["sha256:" + letter * 64 for letter in "ab"]
        assert sum("--download-db-only" in cmd for cmd in calls) == 1
        assert all("--skip-db-update" in cmd and "docker" in cmd for cmd in calls if cmd[-1] in ids)
        assert report["build_id"] == build.name
        assert [r["image_id"] for r in report["images"]] == ids
        assert report["images"][0]["counts"]["UNKNOWN"] == code


SCANNER = r"""
import json
import os
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[1]
log = root / "scanner.jsonl"
previous = log.read_text().splitlines() if log.exists() else []
count = sum("--list-all-pkgs" in json.loads(line) for line in previous)
with log.open("a") as stream:
    print(json.dumps(sys.argv), file=stream)
cmd = sys.argv
if case == "settings":
    assert "--config=" in cmd and "TRIVY_IGNORE_UNFIXED" not in os.environ
    if cmd[1] == "image":
        assert "--ignorefile=" in cmd
if "--download-db-only" in cmd:
    sys.exit(0)
if cmd[1] == "version":
    stamp = "2001-01-01T00:00:00Z" if case == "stale" else os.environ["FIXTURE_STAMP"]
    version = "1.1.0" if case == "changed_db" and count == 2 else "1.0.0"
    print(json.dumps({"Version": version, "VulnerabilityDB": {"UpdatedAt": stamp, "Version": 2}}))
    sys.exit(0)

def response(number):
    artifacts = root / "artifacts"
    build = artifacts / (artifacts / "runtime-build-latest.txt").read_text().strip()
    targets = [{"Target": "private", "Class": "os-pkgs", "Type": "alpine"}]
    if number == 1 and case != "missing_python":
        targets.append({"Target": "private", "Class": "lang-pkgs", "Type": "python-pkg"})
    role = "runtime" if number == 1 else "database"
    rows = json.loads((build / f"sbom-{role}.cdx.json").read_text())["components"]
    for target in targets:
        prefix = "pkg:apk/" if target["Type"] == "alpine" else "pkg:pypi/"
        target["Packages"] = [{"Name": r["name"], "Version": r["version"]} for r in rows
                              if r.get("purl", "").startswith(prefix)]
    if role == "runtime":
        if case == "empty":
            targets[0]["Packages"] = []
        elif case == "missing":
            del targets[1]["Packages"]
        elif case == "partial":
            targets[1]["Packages"].pop()
        elif case == "wrong_version":
            targets[0]["Packages"][0]["Version"] = "0"
        elif case == "duplicate":
            targets[0]["Packages"].append(targets[0]["Packages"][0])
        elif case == "wrong_source":
            targets[0]["Packages"].append(targets[1]["Packages"].pop())
    for package in targets[0]["Packages"]:
        if package["Name"] == "busybox-binsh":
            package["Arch"] = "x86_64" if case == "wrong_noarch" else "noarch"
        else:
            package["Arch"] = "noarch" if case == "wrong_apk_arch" else "x86_64"
    if case in ("unknown", "unknown_package", "wrong_installed", "other_target") and role == "runtime":
        package = targets[int(case == "other_target")]["Packages"][0]
        targets[0]["Vulnerabilities"] = [{"VulnerabilityID": "CVE-2026-1234",
                                          "PkgName": "private" if case == "unknown_package" else package["Name"],
                                          "InstalledVersion": "0" if case == "wrong_installed" else package["Version"]}]
    metadata = {"ImageID": "other" if case == "wrong_id" else cmd[-1]}
    if case != "missing_platform":
        metadata["OS"] = {"Family": "other" if case == "wrong_family" else "alpine",
                          "Name": "3.24.1" if case == "wrong_distro" else "3.25.1"}
        metadata["ImageConfig"] = {"architecture": "arm64" if case == "wrong_arch" else "amd64",
                                   "os": "other" if case == "wrong_kernel" else "linux"}
    if number == 2:
        if case == "timeout":
            sys.exit(124)
        if case == "invalid_json":
            return b"private"
        if case == "missing_os":
            targets.clear()
        if case == "changed_build":
            (build / "sbom-runtime.cdx.json").write_bytes(b"{}")
    return json.dumps({"SchemaVersion": 2, "ArtifactType": "container_image",
                       "ArtifactName": "other" if case == "wrong_name" else cmd[-1],
                       "Metadata": metadata,
                       "Results": targets}).encode()

sys.stdout.buffer.write(response(count + 1))
"""
