import json
from hashlib import sha256

import pytest

from prototypes.postgres17 import prototype


@pytest.fixture
def cache(tmp_path):
    digest = sha256(b"good").hexdigest()
    spec = {"indexes": {"main": digest, "community": digest},
            "packages": {"sample": {"repo": "main", "version": "1-r0", "bytes": 4, "sha256": digest}}}
    (tmp_path / "inputs.json").write_text(json.dumps(spec))
    root = tmp_path / "cache"
    for repo in spec["indexes"]:
        folder = root / repo / "x86_64"
        folder.mkdir(parents=True)
        (folder / "APKINDEX.tar.gz").write_bytes(b"good")
    (root / "main/x86_64/sample-1-r0.apk").write_bytes(b"good")
    return root


@pytest.mark.parametrize("path", ["main/x86_64/sample-1-r0.apk", "community/x86_64/APKINDEX.tar.gz"])
def test_rejects_changed_input_before_docker(cache, tmp_path, path):
    (cache / path).write_bytes(b"evil")
    with pytest.raises(RuntimeError, match="digest mismatch"):
        prototype.prepare(cache, tmp_path / "context", lock_path=tmp_path / "inputs.json")


def test_only_locked_files_enter_build_context(cache, tmp_path):
    (cache / "main/x86_64/extra.apk").write_bytes(b"extra")
    context = tmp_path / "context"
    prototype.prepare(cache, context, lock_path=tmp_path / "inputs.json")
    assert [p.name for p in context.rglob("*.apk")] == ["sample-1-r0.apk"]
    assert (context / "versions").read_text() == "sample=1-r0"


def test_download_cannot_replace_locked_input(cache, tmp_path, monkeypatch):
    apk = cache / "main/x86_64/sample-1-r0.apk"
    apk.unlink()

    def download(self, url, timeout):
        import io
        body = io.BytesIO(b"evil")
        body.url = url
        return body

    monkeypatch.setattr("urllib.request.OpenerDirector.open", download)
    with pytest.raises(RuntimeError, match="digest mismatch"):
        prototype.prepare(cache, tmp_path / "context", fetch=True, lock_path=tmp_path / "inputs.json")
    assert not apk.exists()


def test_rejects_symlinked_apk(cache, tmp_path):
    apk = cache / "main/x86_64/sample-1-r0.apk"
    apk.rename(cache / "other")
    apk.symlink_to(cache / "other")
    with pytest.raises(OSError):
        prototype.prepare(cache, tmp_path / "context", lock_path=tmp_path / "inputs.json")


def test_rejects_symlinked_cache_parent(cache, tmp_path):
    folder = cache / "main"
    folder.rename(tmp_path / "other")
    folder.symlink_to(tmp_path / "other")
    with pytest.raises(ValueError):
        prototype.prepare(cache, tmp_path / "context", lock_path=tmp_path / "inputs.json")


def test_invalid_lock_returns_only_block_evidence(tmp_path):

    import shutil
    import subprocess
    import sys

    root = tmp_path / "repo"
    module = root / "prototypes/postgres17"
    shutil.copytree(prototype.HERE, module)
    (root / "security_harness").symlink_to(prototype.ROOT / "security_harness")
    (module / "inputs.json").write_text("invalid-input-marker")
    result = subprocess.run([sys.executable, "-BI", str(module / "prototype.py"), str(tmp_path)],
                            capture_output=True, text=True, timeout=10)
    assert result.returncode != 0
    assert not result.stderr
    report, = (root / "artifacts").glob("pg17-check-*/acceptance.json")
    evidence = json.loads(report.read_text())
    assert evidence["status"] == "BLOCK" and evidence["stage"] == "inputs"
    assert "invalid-input-marker" not in report.read_text() + result.stdout
