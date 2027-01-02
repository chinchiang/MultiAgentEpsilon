import copy
from hashlib import sha256

import pytest

from prototypes.python312 import prototype as py


@pytest.mark.parametrize("content", [b"fake", b"short", b"a"])
def test_changed_release_is_rejected_before_execution(tmp_path, content):
    (tmp_path / py.SOURCE).write_bytes(content)
    pin = {"sha256": sha256(b"good").hexdigest(), "bytes": 4}
    with pytest.raises(ValueError):
        py.verified(tmp_path, py.SOURCE, pin, 4)


def test_cached_source_must_be_regular(tmp_path):
    (tmp_path / "other").write_bytes(b"data")
    (tmp_path / py.SOURCE).symlink_to(tmp_path / "other")
    with pytest.raises(OSError):
        py.verified(tmp_path, py.SOURCE, {"bytes": 4, "sha256": sha256(b"data").hexdigest()}, 4)


def test_interpreter_is_reviewed_separately_from_packages():
    report = py.interpreter_review(py.snapshot_inputs())
    assert report["complete_coverage"] is False
    assert "CVE-2026-103995" in report["version_matches"]
    assert "CVE-2026-119170" not in report["version_matches"]


def test_exact_sbom_requires_both_package_sources():
    inventory = {"components": [
        {"name": "alpine", "type": "operating-system", "version": "3.25.1"},
        {"name": "musl", "type": "library", "version": "1.2.6-r9",
         "purl": "pkg:apk/alpine/musl@1.2.6-r9?arch=x86_64&distro=3.25.1"},
        {"name": "example_pkg", "type": "library", "version": "1", "purl": "pkg:pypi/example-pkg@1"},
    ]}
    spec = {"runtime": ["musl"], "packages": {"musl": {"version": "1.2.6-r9", "arch": "x86_64"}}}
    wheels = [("example-pkg", "1")]
    assert len(py.coverage(inventory, spec, wheels)["packages"]) == 2
    for i in range(3):
        changed = copy.deepcopy(inventory)
        changed["components"].pop(i)
        with pytest.raises(ValueError):
            py.coverage(changed, spec, wheels)
    inventory["components"][1]["purl"] = inventory["components"][1]["purl"].replace("x86_64", "arm64")
    with pytest.raises(ValueError):
        py.coverage(inventory, spec, wheels)


def test_database_rejection_does_not_start_a_container(tmp_path):
    result = tmp_path / "acceptance.json"
    result.write_text('{"status":"BLOCK"}')
    with pytest.raises(ValueError, match="database acceptance"):
        py.database_image(result, tmp_path, {}, builder="", record={})


def test_rootfs_requires_immutable_builder_before_create(tmp_path, monkeypatch):
    from tests.test_lifecycle import FakeDocker

    calls = FakeDocker.cli(tmp_path, monkeypatch)
    (tmp_path / 'APKINDEX.tar.gz').write_bytes(b'good')
    spec = {'APKINDEX.tar.gz': {'bytes': 4, 'sha256': sha256(b'good').hexdigest()}, 'runtime': []}
    with pytest.raises(RuntimeError, match="invalid builder"):
        py.rootfs('mutable:latest', tmp_path, spec, 'runtime', tmp_path / 'root', b'')
    assert calls() == []
