"""映像證據測試資料，不接觸 daemon 或掃描器。

Offline image evidence fixtures; they never touch a daemon or a scanner."""
import json
from pathlib import Path
from datetime import datetime, timezone

from security_harness import image_scan as images

REFS = {"python_runtime": "python:3.12-slim-bookworm@sha256:" + "a" * 64,
        "postgres": "postgres:17.7-bookworm@sha256:" + "b" * 64}


def lockfile(directory, refs=None):
    """寫一份 tools.lock 並夾帶一個非映像鍵，證明只取映像 pin。 / Write a tools.lock with an extra non-image key,
    proving only image pins are taken."""
    path = Path(directory) / "tools.lock.json"
    data = {key: {"image": (refs or REFS)[key]} for key in images.EXPECTED_IMAGES}
    data["gitleaks"] = {"version": "8.24.3"}
    path.write_text(json.dumps(data))
    return path


def report(pin, *vulnerabilities):
    """組一份掃描器報告；每個弱點是 (id, severity) 配對。 / Build one scanner report; each vulnerability is an
    (id, severity) pair."""
    return json.dumps({"SchemaVersion": 2, "ArtifactType": "container_image", "ArtifactName": pin["ref"],
                       "Metadata": {"RepoDigests": [pin["name"] + "@sha256:" + pin["digest"]]},
                       "Results": [{"Target": "debian", "Class": "os-pkgs",
                                     "Vulnerabilities": [{"PkgName": "lib", "InstalledVersion": "1", "VulnerabilityID": vid, "Severity": severity}
                                                         for vid, severity in vulnerabilities]}]}).encode()


def database_fixture(now):
    return {"scanner": "0.77.0", "schema": 2, "updated_at": now.isoformat()}


def clean_image_evidence(directory, now=None):
    """零弱點的 pin 清冊與證據；掃描器只回空報告。 / Pin inventory and evidence without vulnerabilities; the
    scanner only answers empty reports."""
    lock = lockfile(directory)
    pins = images.pinned_images(lock)
    now = now or datetime.now(timezone.utc)
    evidence = images.scan(lock, runner=report, now=now, database=lambda: database_fixture(now))
    return pins, evidence
