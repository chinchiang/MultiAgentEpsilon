"""G1 安裝前以標準函式庫核對 PyPI lock，錯誤即阻擋，後續只安裝 wheels。本模組驗證來源中繼資料，不分析惡意行為或 CVE；不匯入或執行套件與建置後端，OSV 由另一模組處理。

G1: stdlib-only, fail-closed PyPI lock verification before wheel-only install.

This MVP checks provenance metadata, not malicious package behavior or CVEs.
No dependency or build backend is imported/executed by this module.
"""
from __future__ import annotations

import json
import os
import re
import stat
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit


class PreflightError(ValueError):
    pass


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_lock(path: Path) -> list[dict]:
    records = []
    # 不跟隨 symlink，也只讀一般檔案：候選不可藉 lock 讓評估器讀取主機上的其他檔案。 / Never follow a symlink and read
    # only a regular file, so a candidate cannot point the evaluator's lock read at another host file.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as error:
        raise PreflightError("lock must be a regular file") from error
    with os.fdopen(fd, encoding="utf-8") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise PreflightError("lock must be a regular file")
        content = handle.read().replace("\\\n", " ")
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(
            r"([a-zA-Z0-9_.-]+)(?:\[[a-zA-Z0-9_.,-]+\])?==([0-9][a-zA-Z0-9_.+-]*)"
            r"((?:\s+--hash=sha256:[a-f0-9]{64})+)", line)
        if not match:
            raise PreflightError("lock must contain only exact pins and SHA-256 hashes")
        name, version, hashes = match.groups()
        records.append({"name": canonical(name), "version": version,
                        "hashes": set(re.findall(r"sha256:([a-f0-9]{64})", hashes))})
    if not records or len({r["name"] for r in records}) != len(records):
        raise PreflightError("empty or duplicate lock entries")
    return records


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise PreflightError("registry redirect refused")


def fetch_metadata(name: str, version: str) -> dict:
    # parse_lock 限制名稱與版本，目標不能指定主機。 / Name/version are restricted by parse_lock; host cannot be supplied by the target.
    request = urllib.request.Request(f"https://pypi.org/pypi/{name}/{version}/json",
                                     headers={"Accept": "application/json"})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=20) as response:
        raw = response.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise PreflightError("registry response too large")
    return json.loads(raw)


def check_metadata(record: dict, metadata: dict, policy: dict, now: datetime) -> dict:
    name, version = record["name"], record["version"]
    if name not in policy["allowed_packages"]:
        raise PreflightError(f"{name}: package not approved")
    if canonical(metadata["info"]["name"]) != name or metadata["info"]["version"] != version:
        raise PreflightError(f"{name}: registry identity mismatch")
    if not re.fullmatch(r"\d+(?:\.\d+)*", version):
        raise PreflightError(f"{name}: prerelease/local versions need separate policy")
    files = metadata["urls"]
    if not files:
        raise PreflightError(f"{name}: no release artifacts")
    available = {f["digests"]["sha256"]: f for f in files}
    if not record["hashes"] <= available.keys():
        raise PreflightError(f"{name}: lock hash not published by registry")
    matched = [available[h] for h in record["hashes"]]
    for item in matched:
        url = urlsplit(item["url"])
        if (url.scheme != "https" or url.hostname != policy["allowed_artifact_host"]
                or url.username or url.password or url.port not in (None, 443)):
            raise PreflightError(f"{name}: unexpected artifact origin")
        if item.get("yanked"):
            raise PreflightError(f"{name}: yanked artifact")
        published = datetime.fromisoformat(item["upload_time_iso_8601"].replace("Z", "+00:00"))
        if (now - published).total_seconds() < policy["minimum_package_age_days"] * 86400:
            raise PreflightError(f"{name}: artifact inside cooling period")
    if not any(f["packagetype"] == "bdist_wheel" for f in matched):
        raise PreflightError(f"{name}: no approved wheel; source builds forbidden")
    return {"name": name, "version": version, "approved_hash_count": len(matched), "approved_hashes": sorted(record["hashes"]),
            "registry": "https://pypi.org", "wheel_only_required": True}


def validate_package_policy(policy: dict) -> None:
    """套件來源政策須為精確型別；字串清單會變成子字串比對，零天冷卻期會停用延遲。

Package-source policy needs exact types: a string allowlist would become a substring
    match, and a zero-day cooling period would silently disable the delay."""
    packages = policy.get("allowed_packages")
    if (type(policy.get("schema_version")) is not int or policy["schema_version"] != 1
            or policy.get("allowed_registry") != "https://pypi.org"
            or policy.get("allowed_artifact_host") != "files.pythonhosted.org"
            or type(policy.get("minimum_package_age_days")) is not int
            or not 1 <= policy["minimum_package_age_days"] <= 365
            or not isinstance(packages, list) or not packages
            or any(not isinstance(n, str) or not n or canonical(n) != n for n in packages)
            or len(set(packages)) != len(packages)):
        raise PreflightError("invalid package policy")


def verify(lock: Path, policy: dict, fetch=fetch_metadata, now=None) -> list[dict]:
    validate_package_policy(policy)
    now = now or datetime.now(timezone.utc)
    records = parse_lock(lock)
    checked = []
    for record in records:
        if record["name"] not in policy["allowed_packages"]:
            raise PreflightError(f"{record['name']}: package not approved")
        checked.append(check_metadata(record, fetch(record["name"], record["version"]), policy, now))
    return checked
