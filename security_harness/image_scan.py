"""容器映像 pin 清冊與弱點證據；掃描器缺席或報告不完整時一律阻擋。

Container image pin inventory and vulnerability evidence; a missing scanner or
an incomplete report always blocks.

The inventory describes the declared image pins in tools.lock, not scanned
layer contents. Every reported vulnerability blocks, including unknown
severity, which is never treated as low risk.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .processes import docker_environment
from .results import digest_file, read_regular

IMAGE_EVIDENCE_VERSION = 1
IMAGE_EVIDENCE_SOURCE = "local image scanner report"
# tools.lock 中宣告受測映像的鍵；掃描器封存等其他鍵不是受測映像。 / Keys in tools.lock that declare the images
# under test; other keys such as scanner archives are not images under test.
EXPECTED_IMAGES = ("python_runtime", "postgres")
MAX_IMAGES = 8
MAX_TARGETS = 64
MAX_VULNERABILITIES = 256
# 完整弱點 JSON 可達數 MB；證據只保存解析後的發現清單，原始報告不進報告檔。 / A full vulnerability report can
# reach several megabytes; evidence keeps only the parsed finding list, never the raw report.
MAX_REPORT_BYTES = 32 * 1024 * 1024
# 單一映像的掃描期限（含首次的弱點資料庫下載）；外層子程序逾時略大於此值。 / The scan deadline for one image
# (including a first-time vulnerability database download); the outer subprocess timeout is just beyond it.
SCAN_SECONDS = 600
# 只接受名稱:標籤@雜湊；沒有 digest 的可變標籤一律拒絕。 / Only name:tag@digest is accepted; a mutable tag
# without a digest is always refused.
REF = re.compile(r"([a-z0-9]+(?:[._-][a-z0-9]+)*):([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})@sha256:([0-9a-f]{64})")
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
VULN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}")


class ImageScanError(ValueError):
    def __init__(self, message, evidence=None):
        super().__init__(message)
        self.evidence = evidence


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ImageScanError("duplicate JSON key")
            result[key] = value
        return result
    def constant(_):
        raise ImageScanError("nonfinite JSON")
    def finite(value):
        parsed = float(value)
        if not math.isfinite(parsed):
            raise ImageScanError("nonfinite JSON")
        return parsed
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant, parse_float=finite)


def parse_image_ref(ref):
    """把名稱:標籤@雜湊拆成三段；形狀不符時拒絕。

Split a name:tag@digest reference into three parts; refuse a malformed shape."""
    match = REF.fullmatch(ref) if isinstance(ref, str) else None
    if match is None:
        raise ImageScanError("invalid image reference")
    name, tag, digest = match.groups()
    return {"name": name, "tag": tag, "digest": digest}


def pinned_images(lock: Path) -> list[dict]:
    """讀取 tools.lock 的映像 pin；只讀一般檔案，逐一核對形狀。

Read the image pins from tools.lock; only a regular file is read, and every
shape is checked."""
    try:
        raw = read_regular(lock, 1024 * 1024)
    except (OSError, ValueError) as exc:
        raise ImageScanError("unreadable image lock") from exc
    try:
        data = strict_json(raw)
    except (ImageScanError, ValueError, UnicodeDecodeError) as exc:
        raise ImageScanError("invalid image lock") from exc
    if not isinstance(data, dict):
        raise ImageScanError("invalid image lock")
    pins = []
    for key in EXPECTED_IMAGES:
        entry = data.get(key)
        if not isinstance(entry, dict):
            raise ImageScanError("image pin missing")
        ref = entry.get("image")
        pins.append({"key": key, "ref": ref, **parse_image_ref(ref)})
    return pins


def sbom(pins):
    if not 1 <= len(pins) <= MAX_IMAGES:
        raise ImageScanError("image limit")
    components = []
    for pin in sorted(pins, key=lambda p: p["key"]):
        components.append({"type": "container", "bom-ref": "oci:" + pin["ref"], "name": pin["key"],
                           "version": pin["tag"],
                           "properties": [{"name": "epsilon:image-digest",
                                           "value": "sha256:" + pin["digest"]}]})
    if len({c["bom-ref"] for c in components}) != len(components):
        raise ImageScanError("duplicate image")
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"properties": [{"name": "epsilon:inventory-scope",
                                         "value": "declared image pins in tools.lock; not scanned layer contents"}]},
            "components": components}


def findings_for(pin, report):
    """從一份掃描器報告取出該映像的弱點；未知嚴重度一樣是發現。

Take one image's vulnerabilities from a scanner report; unknown severity is
still a finding."""
    if not isinstance(report, dict) or not isinstance(report.get("Results"), list):
        raise ImageScanError("invalid scanner report")
    targets = report["Results"]
    if len(targets) > MAX_TARGETS:
        raise ImageScanError("invalid scanner report")
    findings, seen = [], set()
    for entry in targets:
        if not isinstance(entry, dict):
            raise ImageScanError("invalid scanner report")
        vulnerabilities = entry.get("Vulnerabilities")
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list) or len(vulnerabilities) > MAX_VULNERABILITIES:
            raise ImageScanError("invalid vulnerability list")
        for item in vulnerabilities:
            if not isinstance(item, dict):
                raise ImageScanError("invalid vulnerability")
            advisory = item.get("VulnerabilityID")
            if not isinstance(advisory, str) or not VULN_ID.fullmatch(advisory):
                raise ImageScanError("invalid vulnerability identifier")
            severity = item.get("Severity", "UNKNOWN")
            if severity not in SEVERITIES:
                raise ImageScanError("invalid vulnerability severity")
            if (pin["key"], advisory) in seen:
                raise ImageScanError("duplicate vulnerability")
            seen.add((pin["key"], advisory))
            findings.append({"image": pin["key"], "ref": pin["ref"],
                             "vulnerability_id": advisory, "severity": severity})
    return sorted(findings, key=lambda f: (f["image"], f["vulnerability_id"]))


def trivy_report(binary, ref, timeout=SCAN_SECONDS + 60):
    """以固定掃描器掃描本機 daemon 的單一映像；只讀 daemon，不向外拉取。

Scan one local-daemon image with the pinned scanner; daemon reads only,
never a remote pull."""
    command = [str(binary), "image", "--image-src", "docker", "--scanners", "vuln",
               "--severity", ",".join(SEVERITIES), "--format", "json",
               "--no-progress", "--skip-version-check", "--timeout", "9m", ref]
    try:
        completed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=timeout, check=False,
                                   env=docker_environment())
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ImageScanError("scanner unavailable") from exc
    if completed.returncode != 0:
        raise ImageScanError("scanner failed")
    if len(completed.stdout) > MAX_REPORT_BYTES:
        raise ImageScanError("report limit")
    return completed.stdout


def scan(lock, runner=None, now=None):
    """掃描 tools.lock 宣告的映像；掃描器缺席或查詢失敗時不回傳乾淨結果。

Scan the images tools.lock declares; a missing scanner or a failed query
never returns a clean result."""
    lock_hash = digest_file(lock)
    pins = pinned_images(lock)
    inventory = sbom(pins)
    findings, queries, incomplete = [], [], False
    for pin in pins:
        item = {"name": pin["key"], "ref": pin["ref"]}
        try:
            if runner is None:
                raise ImageScanError("scanner unavailable")
            raw = runner(pin)
            if not isinstance(raw, bytes):
                raise ImageScanError("invalid scanner report")
            if len(raw) > MAX_REPORT_BYTES:
                raise ImageScanError("report limit")
            observed = findings_for(pin, strict_json(raw))
            findings.extend(observed)
            item.update(status="SUCCESS", report_sha256=hashlib.sha256(raw).hexdigest(),
                        vulnerability_ids=[f["vulnerability_id"] for f in observed])
        except Exception as exc:
            incomplete = True
            item.update(status="ERROR", error_type=type(exc).__name__)
        queries.append(item)
    if digest_file(lock) != lock_hash:
        raise ImageScanError("lock changed during scan")
    evidence = {"schema_version": IMAGE_EVIDENCE_VERSION, "status": "INCOMPLETE" if incomplete else "COMPLETE",
                "source": IMAGE_EVIDENCE_SOURCE,
                "scanned_at": (now or datetime.now(timezone.utc)).isoformat(),
                "lock_sha256": lock_hash, "sbom": inventory,
                "sbom_sha256": hashlib.sha256(encoded(inventory)).hexdigest(),
                "queries": queries, "findings": findings, "image_count": len(pins),
                "limitations": ["declared image pins and scanner reports only; no KEV/EPSS or malicious-image behavior analysis",
                                "absence of reported vulnerabilities is not proof of safety"]}
    if incomplete:
        raise ImageScanError("incomplete image coverage", evidence)
    return evidence


def validate_evidence(evidence, pins, now, max_age):
    """核對映像證據與 pin 清冊並回傳弱點數；任一不符即阻擋。

Check image evidence against the pin inventory and return the finding count;
any mismatch blocks."""
    if not isinstance(pins, list) or not pins:
        raise ImageScanError("missing image pins")
    if (not isinstance(evidence, dict) or type(evidence.get("schema_version")) is not int
            or evidence.get("schema_version") != IMAGE_EVIDENCE_VERSION
            or evidence.get("status") != "COMPLETE" or evidence.get("source") != IMAGE_EVIDENCE_SOURCE
            or type(evidence.get("image_count")) is not int or evidence["image_count"] != len(pins)
            or not re.fullmatch("[0-9a-f]{64}", evidence.get("lock_sha256", ""))):
        raise ImageScanError("invalid image scan identity")
    declared = []
    for pin in pins:
        if not isinstance(pin, dict) or not isinstance(pin.get("key"), str) or not isinstance(pin.get("ref"), str):
            raise ImageScanError("missing image pins")
        declared.append({"key": pin["key"], "ref": pin["ref"], **parse_image_ref(pin["ref"])})
    if sorted(p["key"] for p in declared) != sorted(EXPECTED_IMAGES):
        raise ImageScanError("missing image pins")
    if (evidence["sbom"] != sbom(declared)
            or evidence["sbom_sha256"] != hashlib.sha256(encoded(evidence["sbom"])).hexdigest()):
        raise ImageScanError("SBOM mismatch")
    age = (now - datetime.fromisoformat(evidence["scanned_at"])).total_seconds()
    if not 0 <= age <= max_age:
        raise ImageScanError("stale scan")
    expected = {(p["key"], p["ref"]) for p in declared}
    queries = evidence["queries"]
    if (not isinstance(queries, list) or len(queries) != len(pins) or len(expected) != len(pins)
            or {(q["name"], q["ref"]) for q in queries} != expected
            or any(q.get("status") != "SUCCESS" or not re.fullmatch("[0-9a-f]{64}", q.get("report_sha256", ""))
                   or not isinstance(q.get("vulnerability_ids"), list)
                   or len(set(q["vulnerability_ids"])) != len(q["vulnerability_ids"]) for q in queries)):
        raise ImageScanError("incomplete image coverage")
    expected_findings = {(q["name"], q["ref"], vid) for q in queries for vid in q["vulnerability_ids"]}
    observed = evidence["findings"]
    if not isinstance(observed, list):
        raise ImageScanError("finding summary mismatch")
    checked = set()
    for item in observed:
        if not isinstance(item, dict):
            raise ImageScanError("finding summary mismatch")
        advisory = item.get("vulnerability_id")
        if not isinstance(advisory, str) or not VULN_ID.fullmatch(advisory):
            raise ImageScanError("invalid vulnerability identifier")
        if item.get("severity") not in SEVERITIES:
            raise ImageScanError("invalid vulnerability severity")
        checked.add((item.get("image"), item.get("ref"), advisory))
    if checked != expected_findings or len(checked) != len(observed):
        raise ImageScanError("finding summary mismatch")
    return len(observed)
