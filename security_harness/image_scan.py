"""容器映像 pin 清冊與弱點證據；掃描器缺席或報告不完整時一律阻擋。
清冊只列宣告的映像，所有弱點（含未知嚴重度）都阻擋。

Container image pin inventory and vulnerability evidence; a missing scanner or
an incomplete report always blocks.

The inventory describes the declared image pins in tools.lock, not scanned
layer contents. Every reported vulnerability blocks, including unknown
severity, which is never treated as low risk.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

from .processes import docker_environment, bounded_output
from .dependencies import encoded, strict_json as decode, DependencyError
from .results import digest_file, read_regular

IMAGE_EVIDENCE_VERSION = 2
IMAGE_EVIDENCE_SOURCE = "local image scanner report"
# tools.lock 中宣告受測映像的鍵；掃描器封存等其他鍵不是受測映像。 / Keys in tools.lock that declare the images
# under test; other keys such as scanner archives are not images under test.
EXPECTED_IMAGES = ("python_runtime", "postgres")
MAX_IMAGES = 8
MAX_TARGETS = 64
MAX_VULNERABILITIES = 4096
# 完整弱點 JSON 可達數 MB；證據只保存解析後的發現清單，原始報告不進報告檔。 / A full vulnerability report can
# reach several megabytes; evidence keeps only the parsed finding list, never the raw report.
MAX_REPORT_BYTES = 32 * 1024 * 1024
# 單一映像的掃描期限；外層子程序逾時略大於此值。 / The scan deadline for one image
# excluding database refresh; the outer subprocess timeout is just beyond it.
REFRESH_SECONDS = 90
VERSION_SECONDS = 15
SCAN_SECONDS = 105
PROCESS_SECONDS = SCAN_SECONDS + 15
# 只接受名稱:標籤@雜湊；沒有 digest 的可變標籤一律拒絕。 / Only name:tag@digest is accepted; a mutable tag
# without a digest is always refused.
REF = re.compile(r"([a-z0-9]+(?:[._-][a-z0-9]+)*):([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})@sha256:([0-9a-f]{64})")
SEVERITIES = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")
VULN_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}")


class ImageScanError(ValueError):
    def __init__(self, message, evidence=None):
        super().__init__(message)
        self.evidence = evidence


def strict_json(raw):
    try:
        return decode(raw)
    except DependencyError as exc:
        raise ImageScanError(str(exc)) from exc


class ImageIdentityError(ImageScanError):
    pass


class ImageCoverageError(ImageScanError):
    pass


class ImageDatabaseChanged(ImageCoverageError):
    pass


class ImageLimitError(ImageScanError):
    pass


class ScannerProcessError(ImageScanError):
    pass


def parse_image_ref(ref):
    """把名稱:標籤@雜湊拆成三段；形狀不符時拒絕。

Split a name:tag@digest reference into three parts; refuse a malformed shape."""
    match = REF.fullmatch(ref) if isinstance(ref, str) else None
    if match is None:
        raise ImageScanError("invalid image reference")
    name, tag, digest = match.groups()
    return {"name": name, "tag": tag, "digest": digest}


def read_tool_lock(lock: Path):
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
    return data, pins_from_tools(data), hashlib.sha256(raw).hexdigest()


def pinned_images(lock: Path) -> list[dict]:
    return read_tool_lock(lock)[1]


def pins_from_tools(data):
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
    expected = pin["name"] + "@sha256:" + pin["digest"]
    metadata = report.get("Metadata") if isinstance(report, dict) else None
    digests = metadata.get("RepoDigests") if isinstance(metadata, dict) else None
    if (not isinstance(digests, list) or expected not in digests
            or report.get("ArtifactName") != pin["ref"] or report.get("ArtifactType") != "container_image"
            or report.get("SchemaVersion") != 2):
        raise ImageIdentityError("image mismatch")
    return target_findings(pin, report.get("Results"))


def built_findings(role, image_id, report, expected):
    metadata = report.get("Metadata") if isinstance(report, dict) else None
    if (not isinstance(metadata, dict) or metadata.get("ImageID") != image_id
            or report.get("ArtifactName") != image_id or report.get("ArtifactType") != "container_image"
            or report.get("SchemaVersion") != 2):
        raise ImageIdentityError("built image mismatch")
    system, config = metadata.get("OS"), metadata.get("ImageConfig")
    if (not isinstance(system, dict) or system.get("Family") != "alpine" or system.get("Name") != expected["distro"]
            or not isinstance(config, dict) or config.get("architecture") != "amd64" or config.get("os") != "linux"):
        raise ImageIdentityError("built image platform mismatch")
    targets = report.get("Results")
    rows = target_findings({"key": role, "ref": image_id}, targets)
    observed = {}
    for target in targets:
        source = target.get("Type")
        packages = target.get("Packages")
        if ((target["Class"], source) not in (("os-pkgs", "alpine"), ("lang-pkgs", "python-pkg"))
                or not isinstance(packages, list) or not packages):
            raise ImageCoverageError("missing package coverage")
        installed = set()
        for package in packages:
            key = (source, package["Name"])
            identity = (package["Version"], package.get("Arch"))
            if key in observed or identity != expected["packages"].get(key):
                raise ImageCoverageError("unexpected scanned package")
            observed[key] = identity
            installed.add((package["Name"], package["Version"]))
        for item in target.get("Vulnerabilities") or ():
            if (item["PkgName"], item["InstalledVersion"]) not in installed:
                raise ImageCoverageError("finding outside scanned target")
    if observed != expected["packages"]:
        raise ImageCoverageError("incomplete package coverage")
    return rows


def target_findings(pin, targets):
    if (not isinstance(targets, list) or not 1 <= len(targets) <= MAX_TARGETS
            or not any(isinstance(t, dict) and t.get("Class") == "os-pkgs" for t in targets)):
        raise ImageCoverageError("missing image coverage")
    findings, seen = [], set()
    for entry in targets:
        if (not isinstance(entry, dict) or entry.get("Class") not in ("os-pkgs", "lang-pkgs")
                or not isinstance(entry.get("Target"), str) or not entry["Target"].strip()):
            raise ImageCoverageError("invalid scanner report")
        vulnerabilities = entry.get("Vulnerabilities")
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list) or len(findings) + len(vulnerabilities) > MAX_VULNERABILITIES:
            raise ImageLimitError("invalid vulnerability list")
        for item in vulnerabilities:
            if not isinstance(item, dict):
                raise ImageScanError("invalid vulnerability")
            advisory = item.get("VulnerabilityID")
            if not isinstance(advisory, str) or not VULN_ID.fullmatch(advisory):
                raise ImageScanError("invalid vulnerability identifier")
            severity = item.get("Severity", "UNKNOWN")
            if severity not in SEVERITIES:
                raise ImageScanError("invalid vulnerability severity")
            package, version = item.get("PkgName"), item.get("InstalledVersion")
            if not all(isinstance(v, str) and 0 < len(v.strip()) <= 512 for v in (package, version)):
                raise ImageScanError("invalid package")
            target = hashlib.sha256(entry["Target"].encode()).hexdigest()
            key = (target, package, version, advisory)
            if key in seen:
                raise ImageScanError("duplicate vulnerability")
            seen.add(key)
            findings.append({"image": pin["key"], "ref": pin["ref"], "target_sha256": target,
                             "package": package, "version": version,
                             "vulnerability_id": advisory, "severity": severity})
    return sorted(findings, key=encoded)


def summary(rows):
    return {"vulnerability_ids": sorted({r["vulnerability_id"] for r in rows}),
            "findings_sha256": hashlib.sha256(encoded(rows)).hexdigest()}


def verified_scanner(root):
    binary = root / ".tools/trivy"
    tools, _, _ = read_tool_lock(root / "security/tools.lock.json")
    pin = tools["trivy"]
    if digest_file(binary) != pin["binary_sha256"]:
        raise ImageIdentityError("scanner digest mismatch")
    return binary


def check_database(identity, now):
    if (not isinstance(identity, dict) or identity.get("schema") != 2
            or not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", identity.get("scanner", ""))
            or not 0 <= (now - datetime.fromisoformat(identity["updated_at"])).total_seconds() <= 48 * 3600):
        raise ImageCoverageError("invalid or stale scanner database")


def scanner_output(command, **limits):
    """忽略本機 Trivy 設定與排除清單。 / Ignore local Trivy configuration and exclusions."""
    env = {key: value for key, value in docker_environment().items() if not key.startswith("TRIVY_")}
    flags = ["--config="]
    if command[1] == "image":
        flags.append("--ignorefile=")
    return bounded_output([*command[:2], *flags, *command[2:]], b"", env=env, **limits)


def database_identity(binary, now=None):
    """查核本機弱點庫更新時間。 / Check the local vulnerability database timestamp."""
    info = strict_json(scanner_output([str(binary), "version", "--format", "json"], timeout=VERSION_SECONDS))
    db = info["VulnerabilityDB"]
    identity = {"scanner": info["Version"], "schema": db["Version"], "updated_at": db["UpdatedAt"]}
    check_database(identity, now or datetime.now(timezone.utc))
    return identity


def runtime_sbom(root, image_id):
    """離線盤點實際建置的映像。 / Inventory the built image offline."""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ImageIdentityError("invalid runtime ID")
    command = [str(verified_scanner(root)), "image", "--image-src", "docker", "--offline-scan",
               "--skip-db-update", "--skip-version-check", "--format", "cyclonedx", "--no-progress", image_id]
    inventory = strict_json(scanner_output(command, timeout=120, limit=MAX_REPORT_BYTES))
    return normalized_inventory(inventory, image_id)


def normalized_inventory(inventory, image_id):
    """建置與讀回共用的清冊欄位及身分檢查。 / Shared inventory fields and identity checks for build and readback."""
    component = inventory["metadata"]["component"]
    if (inventory.get("bomFormat") != "CycloneDX" or component.get("name") != image_id
            or component.get("type") != "container" or not isinstance(inventory.get("components"), list)
            or not inventory["components"]):
        raise ImageCoverageError("invalid runtime inventory")
    rows = []
    for row in inventory["components"]:
        clean = {k: row[k] for k in ("name", "type", "version", "purl") if k in row}
        if (not {"name", "type"} <= clean.keys()
                or any(not isinstance(v, str) or not re.fullmatch(r"[a-zA-Z0-9._+@~/-]{1,512}", v)
                       for k, v in clean.items() if k != "purl")
                or ("purl" in clean and not re.fullmatch(
                    r"pkg:(?:apk|pypi)/(?:[A-Za-z0-9_.+@~/-]|%2B)+(?:[?]arch=[A-Za-z0-9_-]+&distro=[0-9.]+)?",
                    clean["purl"]))):
            raise ImageCoverageError("invalid inventory component")
        rows.append(clean)
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {"component": {"type": "container", "name": image_id}}, "components": rows}


def trivy_report(binary, ref, timeout=PROCESS_SECONDS):
    """以固定掃描器掃描本機 daemon 的單一映像；只讀 daemon，不向外拉取。

Scan one local-daemon image with the pinned scanner; daemon reads only,
never a remote pull."""
    command = [str(binary), "image", "--image-src", "docker", "--scanners", "vuln", "--list-all-pkgs",
               "--skip-db-update", "--severity", ",".join(SEVERITIES), "--format", "json",
               "--no-progress", "--skip-version-check", "--timeout", f"{SCAN_SECONDS}s", ref]
    try:
        return scanner_output(command, timeout=timeout, limit=MAX_REPORT_BYTES)
    except (OSError, TimeoutError) as exc:
        raise ScannerProcessError("scanner unavailable") from exc
    except RuntimeError as exc:
        raise ScannerProcessError("scanner failed") from exc
    except ValueError as exc:
        raise ImageLimitError("report limit") from exc


def refresh_database(binary):
    scanner_output([str(binary), "image", "--skip-version-check", "--no-progress", "--download-db-only"],
                   timeout=REFRESH_SECONDS)
    return database_identity(binary)


def checked_report(binary, ref, initial):
    raw = trivy_report(binary, ref)
    if database_identity(binary) != initial:
        raise ImageDatabaseChanged("scanner database changed")
    return raw


def scan_pinned_images(root):
    """核對工具身分並取得含弱點庫版本的證據。 / Verify the tool and bind database metadata to the scan."""
    binary = verified_scanner(root)
    lock = root / "security/tools.lock.json"
    initial = refresh_database(binary)

    def run(pin):
        return checked_report(binary, pin["ref"], initial)

    return scan(lock, runner=run, database=initial)


def scan(lock, runner=None, now=None, *, database=None):
    """掃描 tools.lock 宣告的映像；掃描器缺席或查詢失敗時不回傳乾淨結果。

Scan the images tools.lock declares; a missing scanner or a failed query
never returns a clean result."""
    if database is None:
        raise ImageCoverageError("missing scanner database")
    check_database(database, now or datetime.now(timezone.utc))
    _, pins, lock_hash = read_tool_lock(lock)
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
                        **summary(observed))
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
    evidence["database"] = dict(database)
    check_database(evidence["database"], datetime.fromisoformat(evidence["scanned_at"]))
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
    check_database(evidence.get("database"), datetime.fromisoformat(evidence["scanned_at"]))
    expected = {(p["key"], p["ref"]) for p in declared}
    queries = evidence["queries"]
    if (not isinstance(queries, list) or len(queries) != len(pins) or len(expected) != len(pins)
            or {(q["name"], q["ref"]) for q in queries} != expected
            or any(q.get("status") != "SUCCESS" or not re.fullmatch("[0-9a-f]{64}", q.get("report_sha256", ""))
                   or not isinstance(q.get("vulnerability_ids"), list)
                   or len(set(q["vulnerability_ids"])) != len(q["vulnerability_ids"]) for q in queries)):
        raise ImageScanError("incomplete image coverage")
    observed = evidence["findings"]
    if not isinstance(observed, list) or len(observed) > len(pins) * MAX_VULNERABILITIES:
        raise ImageScanError("finding summary mismatch")
    groups = {pair: [] for pair in expected}
    checked = set()
    for item in observed:
        if not isinstance(item, dict):
            raise ImageScanError("invalid finding")
        pair = (item.get("image"), item.get("ref"))
        advisory = item.get("vulnerability_id")
        if (pair not in groups or not isinstance(advisory, str) or not VULN_ID.fullmatch(advisory)
                or item.get("severity") not in SEVERITIES
                or not re.fullmatch("[0-9a-f]{64}", item.get("target_sha256", ""))
                or not all(isinstance(item.get(k), str) and 0 < len(item[k].strip()) <= 512
                           for k in ("package", "version"))):
            raise ImageScanError("invalid finding")
        key = (pair, item["target_sha256"], item["package"], item["version"], advisory)
        if key in checked:
            raise ImageScanError("duplicate finding")
        checked.add(key)
        groups[pair].append(item)
    for query in queries:
        rows = groups[query["name"], query["ref"]]
        if len(rows) > MAX_VULNERABILITIES or any(query.get(k) != v for k, v in summary(rows).items()):
            raise ImageScanError("finding summary mismatch")
    return len(observed)
