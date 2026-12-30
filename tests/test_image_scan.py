"""映像 pin 清冊與掃描器報告缺一不可，任一缺口都阻擋。

Every image pin and scanner report is required; any gap blocks."""
import json
import re
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from security_harness import image_scan as images
from security_harness.image_scan import ImageScanError
from security_harness.results import decide, result
from tests.dependency_evidence import clean_evidence
from tests.image_evidence import REFS, database_fixture, clean_image_evidence, lockfile, report

NOW = datetime.now(timezone.utc)
POLICY = {"required_gates": ["G1"], "max_evidence_age_seconds": 3600,
          "gate_contracts": {"G1": {"kind": "scan", "sca_required": True, "image_scan_required": True}}}


def database():
    return database_fixture(NOW)


def judge(packages, sca, pins, evidence, findings=0):
    row = result("G1", "COMPLETED", "scan", len(packages), findings, "subject", "policy",
                 "offline regression", run_id="run", packages=packages, sca=sca,
                 image_pins=pins, images=evidence)
    row["created_at"] = NOW.isoformat()
    return decide([row], POLICY, "subject", "policy", NOW, run_id="run")["decision"]


def test_complete_zero_findings_allowed_and_inventory_is_deterministic(tmp_path):
    packages, sca = clean_evidence(2, NOW)
    pins, evidence = clean_image_evidence(tmp_path, now=NOW)
    assert judge(packages, sca, pins, evidence) == "ALLOW"
    with tempfile.TemporaryDirectory() as other:
        _, repeated = clean_image_evidence(other, now=NOW)
    assert evidence == repeated
    assert evidence["sbom"]["specVersion"] == "1.6"
    assert evidence["image_count"] == len(evidence["queries"]) == 2
    assert evidence["status"] == "COMPLETE"
    del evidence["database"]
    assert judge(packages, sca, pins, evidence) == "BLOCK"


def test_unknown_severity_vulnerability_blocks(tmp_path):
    packages, sca = clean_evidence(2, NOW)
    lock = lockfile(tmp_path)
    pins = images.pinned_images(lock)
    evidence = images.scan(lock, database=database, runner=lambda pin: report(pin, ("CVE-2026-0001", "HIGH"), ("GHSA-x", "UNKNOWN"))
                           if pin["key"] == "python_runtime" else report(pin), now=NOW)
    assert [f["severity"] for f in evidence["findings"]] == ["HIGH", "UNKNOWN"]
    assert judge(packages, sca, pins, evidence, 2) == "BLOCK"
    assert judge(packages, sca, pins, evidence, 1) == "BLOCK"


def test_missing_scanner_never_returns_a_clean_scan(tmp_path):
    lock = lockfile(tmp_path)
    with pytest.raises(ImageScanError, match="^incomplete image coverage$") as caught:
        images.scan(lock, database=database, runner=None, now=NOW)
    assert caught.value.evidence["status"] == "INCOMPLETE"
    assert caught.value.evidence["queries"][0]["error_type"] == "ImageScanError"
    pins = images.pinned_images(lock)
    assert judge(*clean_evidence(2, NOW), pins, caught.value.evidence) == "BLOCK"


def test_failing_runner_keeps_error_type_without_output(tmp_path):
    lock = lockfile(tmp_path)
    def broken(pin):
        raise TimeoutError("must not appear in evidence")
    with pytest.raises(ImageScanError) as caught:
        images.scan(lock, database=database, runner=broken, now=NOW)
    assert "must not appear" not in json.dumps(caught.value.evidence)
    assert caught.value.evidence["queries"][0] == {
        "name": "python_runtime", "ref": REFS["python_runtime"], "status": "ERROR", "error_type": "TimeoutError"}


@pytest.mark.parametrize("ref", ["python:3.12", "python:3.12-slim-bookworm", "python:latest@sha256:" + "A" * 64,
    "python:tag@sha256:" + "a" * 63, "registry.example/python:3.12@sha256:" + "a" * 64,
    "python:3.12@sha256:" + "a" * 64 + "extra", "", None, 42])
def test_mutable_or_malformed_reference_is_not_a_pin(tmp_path, ref):
    lock = lockfile(tmp_path, refs={**REFS, "python_runtime": ref})
    with pytest.raises(ImageScanError, match="^invalid image reference$"):
        images.pinned_images(lock)


@pytest.mark.parametrize("change", ["drop-key", "drop-image", "symlink", "duplicate-key"])
def test_incomplete_or_unreadable_lock_has_no_pins(tmp_path, change):
    lock = lockfile(tmp_path)
    if change == "drop-key":
        data = json.loads(lock.read_text())
        del data["postgres"]
        lock.write_text(json.dumps(data))
    elif change == "drop-image":
        data = json.loads(lock.read_text())
        del data["postgres"]["image"]
        lock.write_text(json.dumps(data))
    elif change == "symlink":
        target = tmp_path / "real.json"
        target.write_bytes(lock.read_bytes())
        lock.unlink()
        lock.symlink_to(target)
    else:
        lock.write_text('{"postgres": {"image": "x"}, "postgres": {"image": "y"}}')
    with pytest.raises(ImageScanError):
        images.pinned_images(lock)


def test_changing_lock_during_scan_does_not_return_a_clean_scan(tmp_path):
    lock = lockfile(tmp_path)
    def changed(pin):
        lock.write_text(lock.read_text() + " ")
        return report(pin)
    with pytest.raises(ImageScanError, match="^lock changed during scan$"):
        images.scan(lock, database=database, runner=changed, now=NOW)


@pytest.mark.parametrize("raw", [b"not json", b'{"Results": [], "Results": []}', b'{"x": NaN}',
    b'{"Results": {}}', b'{"Results": "none"}', b'{"Results": [[]]}',
    b'{"Results": [{"Vulnerabilities": {}}]}', b'{"Results": [{"Vulnerabilities": [{"Severity": "HIGH"}]}]}',
    b'{"Results": [{"Vulnerabilities": [{"VulnerabilityID": "x", "Severity": "INFORMATIONAL"}]}]}',
    b'{"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "HIGH"},'
    b' {"VulnerabilityID": "CVE-1", "Severity": "HIGH"}]}]}'])
def test_partial_or_wrong_scanner_report_never_completes(tmp_path, raw):
    lock = lockfile(tmp_path)
    with pytest.raises(ImageScanError, match="^incomplete image coverage$"):
        def runner(pin):
            try:
                data = json.loads(report(pin))
                fragment = images.strict_json(raw)
                if b"Vulnerabilities" in raw:
                    target = data["Results"][0]
                    target.update(fragment["Results"][0])
                    for item in target["Vulnerabilities"]:
                        item.update(PkgName="lib", InstalledVersion="1")
                else:
                    data.update(fragment)
                return json.dumps(data).encode()
            except ValueError:
                return raw
        images.scan(lock, database=database, runner=runner, now=NOW)


def test_oversized_report_is_refused(tmp_path, monkeypatch):
    lock = lockfile(tmp_path)
    monkeypatch.setattr(images, "MAX_REPORT_BYTES", 10)
    with pytest.raises(ImageScanError, match="^incomplete image coverage$"):
        images.scan(lock, database=database, runner=lambda pin: report(pin), now=NOW)


def test_scanner_list_boundaries_are_inclusive(tmp_path):
    lock = lockfile(tmp_path)
    def many(pin, count):
        return report(pin, *((f"CVE-2026-{i:05d}", "LOW") for i in range(count)))

    limit = images.MAX_VULNERABILITIES
    assert len(images.scan(lock, database=database, runner=lambda pin: many(pin, limit), now=NOW)["findings"]) == 2 * limit
    with pytest.raises(ImageScanError):
        images.scan(lock, database=database, runner=lambda pin: many(pin, limit + 1), now=NOW)
    pin = images.pinned_images(lock)[0]
    with pytest.raises(ImageScanError, match="^duplicate vulnerability$"):
        images.findings_for(pin, json.loads(report(pin, *(("X", "HIGH"),) * 2)))


@pytest.mark.parametrize("change", ["empty", "missing", "name", "digest", "language-only"])
def test_report_requires_matching_image_and_os_coverage(tmp_path, change):
    lock = lockfile(tmp_path)
    def runner(pin):
        data = json.loads(report(pin))
        if change == "empty":
            data["Results"] = []
        elif change == "missing":
            data["Results"] = [{}]
        elif change == "name":
            data["ArtifactName"] = "other"
        elif change == "digest":
            data["Metadata"]["RepoDigests"] = []
        else:
            data["Results"][0]["Class"] = "lang-pkgs"
        return json.dumps(data).encode()
    with pytest.raises(ImageScanError):
        images.scan(lock, database=database, runner=runner)


def test_package_occurrences_survive_shared_advisory(tmp_path):
    lock = lockfile(tmp_path)
    def runner(pin):
        data = json.loads(report(pin, ("CVE-1", "HIGH")))
        rows = data["Results"][0]["Vulnerabilities"]
        rows.extend(dict(rows[0], PkgName=f"lib{i}") for i in range(632))
        return json.dumps(data).encode()
    evidence = images.scan(lock, database=database, runner=runner, now=NOW)
    pins = images.pinned_images(lock)
    assert images.validate_evidence(evidence, pins, NOW, 3600) == 1266
    assert judge(*clean_evidence(2, NOW), pins, evidence, 1266) == "BLOCK"
    evidence["findings"].pop()
    with pytest.raises(ImageScanError):
        images.validate_evidence(evidence, pins, NOW, 3600)


def test_image_limit_is_inclusive():
    pins = [{"key": f"img{i}", "ref": f"img{i}:t@sha256:{'a' * 64}",
             "name": f"img{i}", "tag": "t", "digest": "a" * 64} for i in range(8)]
    assert len(images.sbom(pins)["components"]) == 8
    with pytest.raises(ImageScanError, match="^image limit$"):
        images.sbom(pins + [dict(pins[0], key="img8")])


def test_report_size_boundary_is_inclusive(tmp_path, monkeypatch):
    lock = lockfile(tmp_path)
    raw = max(map(report, images.pinned_images(lock)), key=len)
    monkeypatch.setattr(images, "MAX_REPORT_BYTES", len(raw))
    assert images.scan(lock, database=database, runner=report, now=NOW)["status"] == "COMPLETE"
    monkeypatch.setattr(images, "MAX_REPORT_BYTES", len(raw) - 1)
    with pytest.raises(ImageScanError, match="^incomplete image coverage$"):
        images.scan(lock, database=database, runner=report, now=NOW)


def test_non_bytes_runner_output_is_refused(tmp_path):
    lock = lockfile(tmp_path)
    with pytest.raises(ImageScanError, match="^incomplete image coverage$"):
        images.scan(lock, database=database, runner=lambda pin: '{"Results": []}', now=NOW)


@pytest.mark.parametrize("attack", ["missing-query", "wrong-ref", "empty-sbom", "hash", "future", "stale",
    "missing-findings", "hidden-finding", "source", "status", "missing-pins", "wrong-pins", "empty-pins",
    "lock-hash", "boolean-count", "boolean-schema", "failed-query", "short-report"])
def test_tampered_or_incomplete_evidence_blocks(tmp_path, attack):
    packages, sca = clean_evidence(2, NOW)
    pins, evidence = clean_image_evidence(tmp_path, now=NOW)
    if attack == "missing-query":
        evidence["queries"].pop()
    elif attack == "wrong-ref":
        evidence["queries"][0]["ref"] = REFS["postgres"]
    elif attack == "empty-sbom":
        evidence["sbom"]["components"] = []
    elif attack == "hash":
        evidence["sbom_sha256"] = "0" * 64
    elif attack == "future":
        evidence["scanned_at"] = (NOW + timedelta(seconds=1)).isoformat()
    elif attack == "stale":
        evidence["scanned_at"] = (NOW - timedelta(hours=2)).isoformat()
    elif attack == "missing-findings":
        del evidence["findings"]
    elif attack == "hidden-finding":
        evidence["queries"][0]["vulnerability_ids"] = ["CVE-2026-12345"]
    elif attack == "source":
        evidence["source"] = "https://attacker.invalid"
    elif attack == "status":
        evidence["status"] = "INCOMPLETE"
    elif attack == "missing-pins":
        pins = None
    elif attack == "wrong-pins":
        pins[0]["ref"] = REFS["postgres"]
    elif attack == "empty-pins":
        pins = []
    elif attack == "lock-hash":
        evidence["lock_sha256"] = "not-a-digest"
    elif attack == "boolean-count":
        evidence["image_count"] = True
    elif attack == "boolean-schema":
        evidence["schema_version"] = True
    elif attack == "failed-query":
        evidence["queries"][0]["status"] = "ERROR"
    else:
        evidence["queries"][0]["report_sha256"] = "0" * 63
    assert judge(packages, sca, pins, evidence) == "BLOCK"


def test_unknown_severity_is_a_live_finding_not_a_clean_query(tmp_path):
    lock = lockfile(tmp_path)
    evidence = images.scan(lock, database=database, runner=lambda pin: report(pin, ("CVE-2026-0001", "UNKNOWN"))
                           if pin["key"] == "postgres" else report(pin), now=NOW)
    assert evidence["status"] == "COMPLETE" and len(evidence["findings"]) == 1
    pins = images.pinned_images(lock)
    assert judge(*clean_evidence(2, NOW), pins, evidence, 1) == "BLOCK"


def test_evidence_age_boundary_is_inclusive(tmp_path):
    packages, sca = clean_evidence(2, NOW)
    pins, evidence = clean_image_evidence(tmp_path, now=NOW)
    assert images.validate_evidence(evidence, pins, NOW + timedelta(seconds=3600), 3600) == 0
    with pytest.raises(ImageScanError, match="^stale scan$"):
        images.validate_evidence(evidence, pins, NOW + timedelta(seconds=3601), 3600)


def test_without_image_requirement_the_same_evidence_is_not_checked(tmp_path):
    narrow = {"required_gates": ["G1"], "max_evidence_age_seconds": 3600,
              "gate_contracts": {"G1": {"kind": "scan", "sca_required": True}}}
    packages, evidence = clean_evidence(2, NOW)
    row = result("G1", "COMPLETED", "scan", len(packages), 0, "subject", "policy",
                 "offline regression", run_id="run", packages=packages, sca=evidence)
    row["created_at"] = NOW.isoformat()
    assert decide([row], narrow, "subject", "policy", NOW, run_id="run")["decision"] == "ALLOW"


def test_ambiguous_json_refused():
    with pytest.raises(ImageScanError, match="^(?:duplicate JSON key|nonfinite JSON)$"):
        images.strict_json(b'{"Results": [], "Results": []}')
    with pytest.raises(ImageScanError, match="^nonfinite JSON$"):
        images.strict_json(b'{"Results": NaN}')


def test_checked_in_tool_pins_are_digest_pinned():
    lock = Path(__file__).resolve().parents[1] / "security/tools.lock.json"
    tools = json.loads(lock.read_text())
    pins = images.pinned_images(lock)
    assert sorted(p["key"] for p in pins) == ["postgres", "python_runtime"]
    trivy = tools["trivy"]
    assert trivy["platform"] == "linux-x86_64"
    assert re.fullmatch(r"0\.\d+\.\d+", trivy["version"])
    assert trivy["url"].startswith("https://github.com/aquasecurity/trivy/releases/download/v" + trivy["version"] + "/")
    assert re.fullmatch(r"[0-9a-f]{64}", trivy["archive_sha256"])
    assert re.fullmatch(r"[0-9a-f]{64}", trivy["binary_sha256"])


def fake_scanner(tmp_path, text):
    binary = tmp_path / "trivy"
    binary.write_text("#!/bin/sh\n" + text + "\n")
    binary.chmod(0o755)
    return binary


def test_trivy_report_returns_daemon_scan_bytes(tmp_path):
    binary = fake_scanner(tmp_path, "echo '{\"Results\": []}'")
    out = images.trivy_report(binary, "postgres:17.7-bookworm@sha256:" + "b" * 64)
    assert json.loads(out) == {"Results": []}


def test_trivy_report_failure_is_not_a_clean_report(tmp_path):
    with pytest.raises(ImageScanError, match="^scanner failed$"):
        images.trivy_report(fake_scanner(tmp_path, "exit 3"), "postgres:17.7-bookworm@sha256:" + "b" * 64)


def test_missing_scanner_binary_is_unavailable(tmp_path):
    with pytest.raises(ImageScanError, match="^scanner unavailable$"):
        images.trivy_report(tmp_path / "absent", "postgres:17.7-bookworm@sha256:" + "b" * 64)


def test_trivy_report_timeout_is_unavailable(tmp_path):
    binary = fake_scanner(tmp_path, "sleep 30")
    with pytest.raises(ImageScanError, match="^scanner unavailable$"):
        images.trivy_report(binary, "postgres:17.7-bookworm@sha256:" + "b" * 64, timeout=1)


def test_trivy_report_size_boundary_is_inclusive(tmp_path, monkeypatch):
    binary = fake_scanner(tmp_path, "echo '{\"Results\": []}'")
    raw = images.trivy_report(binary, "example@sha256:" + "c" * 64)
    monkeypatch.setattr(images, "MAX_REPORT_BYTES", len(raw))
    assert images.trivy_report(binary, "example@sha256:" + "c" * 64) == raw
    monkeypatch.setattr(images, "MAX_REPORT_BYTES", len(raw) - 1)
    with pytest.raises(ImageScanError, match="^report limit$"):
        images.trivy_report(binary, "example@sha256:" + "c" * 64)


@pytest.mark.parametrize("change", ["scanner", "updated_at", "wrong-pin"])
def test_scanner_database_change_invalidates_coverage(tmp_path, monkeypatch, change):
    directory = tmp_path / "security"
    directory.mkdir()
    pins = images.pinned_images(lockfile(directory))
    binary = tmp_path / ".tools/trivy"
    binary.parent.mkdir()
    binary.write_bytes(b"fixture")
    lock = directory / "tools.lock.json"
    import hashlib
    tools = json.loads(lock.read_text())
    tools["trivy"] = {"version": "0.77.0", "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest()}
    lock.write_text(json.dumps(tools))
    calls = iter(range(3))
    commands = []

    def output(command, *args, **kwargs):
        if command[1] == "version":
            index = next(calls)
            changed = index == 1 and change == "scanner" or index == 0 and change == "wrong-pin"
            stamp = NOW - timedelta(minutes=1) if change == "updated_at" and index == 1 else NOW
            return json.dumps({"Version": "9.9.9" if changed else "0.77.0", "VulnerabilityDB": {
                "Version": 2, "UpdatedAt": stamp.isoformat()}}).encode()
        commands.append(command)
        if command[-1] == "--download-db-only":
            return b""
        return report(next(pin for pin in pins if pin["ref"] == command[-1]))

    monkeypatch.setattr(images, "bounded_output", output)
    if change == "wrong-pin":
        with pytest.raises(images.ImageIdentityError):
            images.scan_pinned_images(tmp_path)
        assert len(commands) == 1
        return
    with pytest.raises(ImageScanError, match="incomplete image coverage") as error:
        images.scan_pinned_images(tmp_path)
    assert commands[0][-1] == "--download-db-only"
    assert len(commands) == 3 and all("--skip-db-update" in cmd for cmd in commands[1:])
    assert error.value.evidence["queries"][0]["error_type"] == "ImageDatabaseChanged"


@pytest.mark.parametrize("case", ["target-limit", "combined-limit", "null", "oversized-package", "duplicate"])
def test_image_rejects_ambiguous_and_oversized_results(tmp_path, case):
    lock = lockfile(tmp_path)

    def runner(pin):
        data = json.loads(report(pin, ("CVE-1", "HIGH")))
        target = data["Results"][0]
        row = target["Vulnerabilities"][0]
        if case == "target-limit":
            data["Results"] = [dict(target, Target=str(i)) for i in range(images.MAX_TARGETS + 1)]
        elif case == "combined-limit":
            data["Results"].append(dict(target, Target="additional", Vulnerabilities=[
                dict(row, PkgName=str(i)) for i in range(images.MAX_VULNERABILITIES)]))
        elif case == "null":
            target["Vulnerabilities"] = None
        elif case == "oversized-package":
            row["PkgName"] = " " * 512 + "a"
        else:
            target["Vulnerabilities"].append(dict(row, Severity="LOW"))
        return json.dumps(data).encode()

    with pytest.raises(ImageScanError) as caught:
        images.scan(lock, runner=runner, database=database, now=NOW)
    queries = caught.value.evidence["queries"]
    expected = {"duplicate": "ImageDuplicateError", "combined-limit": "ImageLimitError"}
    assert all(q["status"] == "ERROR" for q in queries)
    if case in expected:
        assert {q["error_type"] for q in queries} == {expected[case]}


def test_shared_advisory_survives_target_and_version_changes(tmp_path):
    lock = lockfile(tmp_path)

    def runner(pin):
        data = json.loads(report(pin, ("CVE-1", "UNKNOWN")))
        target = data["Results"][0]
        row = target["Vulnerabilities"][0]
        target["Vulnerabilities"].append(dict(row, InstalledVersion="2"))
        data["Results"].append(dict(target, Target="additional"))
        return json.dumps(data).encode()

    evidence = images.scan(lock, runner=runner, database=database, now=NOW)
    pins = images.pinned_images(lock)
    assert images.validate_evidence(evidence, pins, NOW, 3600) == 8
    assert all(q["vulnerability_ids"] == ["CVE-1"] for q in evidence["queries"])
    evidence["findings"][0]["severity"] = "LOW"
    with pytest.raises(ImageScanError, match="finding summary mismatch"):
        images.validate_evidence(evidence, pins, NOW, 3600)


def test_package_metadata_is_bound_without_preserving_raw_values(tmp_path):
    pin = images.pinned_images(lockfile(tmp_path))[0]
    data = json.loads(report(pin, ("CVE-1", "MEDIUM")))
    data["Results"][0]["Vulnerabilities"][0].update(PkgName="https://example.invalid", InstalledVersion="private-value")
    row, = images.findings_for(pin, data)
    assert "example.invalid" not in json.dumps(row)
    assert "private-value" not in json.dumps(row)
    assert re.fullmatch("[0-9a-f]{64}", row["package_sha256"])
