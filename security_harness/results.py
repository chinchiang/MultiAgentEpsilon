"""精簡且嚴格的結果契約；屬本機證據，不是簽章證明。

Small, strict result contract. These are local evidence records, not attestations."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from .inputs import input_files

EVIDENCE_VERSION = 3
SUBJECT_FORMAT = "worktree-manifest-v1"


def executable_bits(mode):
    """Git 只保存擁有者執行分類，不保存 checkout 的 umask 權限。

Git stores only the owner execute classification, not checkout umask bits."""
    return 0o111 if mode & 0o100 else 0


def file_identity(path: Path) -> tuple[os.stat_result, str]:
    """串流讀取一般檔案，不跟隨末端符號連結，並偵測讀取期間變更。

Stream regular files without following a final symlink; detect read-time changes."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("non-regular input")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = os.fstat(stream.fileno())
    current = path.lstat()
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    if identity(before) != identity(after) or identity(after) != identity(current):
        raise ValueError("input changed while hashing")
    return before, digest


def read_regular(path: Path, limit: int) -> bytes:
    """不跟隨末端符號連結讀取一般檔案，避免清冊建立後被替換內容混入掃描或複製。

Bytes of a regular file read without following a final symlink, so content
    swapped in after the inventory was taken cannot be scanned or copied instead."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("non-regular input")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("input exceeds read limit")
    return data


def digest_file(path: Path) -> str:
    return file_identity(path)[1]


def subject_digest(root: Path) -> str:
    """綁定完整輸入工作樹，包含文件與未追蹤原始碼；明確排除生成環境、狀態與執行證據。內容摘要不代表簽署者身分或不可變儲存。

Bind the complete input worktree, including docs and untracked source files.

    Generated environments/state/run evidence are explicitly outside this subject.
    This content digest does not establish signer identity or immutable storage.
    """
    paths = input_files(root)
    files = []
    for p in paths:
        info, content = file_identity(p)
        files.append({"path": p.relative_to(root).as_posix(), "type": "file",
                      "executable_bits": executable_bits(info.st_mode), "size": info.st_size,
                      "sha256": content})
    if paths != input_files(root):
        raise ValueError("input inventory changed while hashing")
    encoded = json.dumps({"format": SUBJECT_FORMAT, "files": files},
                         sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    return SUBJECT_FORMAT + ":sha256:" + hashlib.sha256(encoded).hexdigest()


def result(gate: str, status: str, kind: str, count: int, findings: int,
           subject: str | None, policy: str | None, detail: str, *, run_id: str, **extra) -> dict:
    return {
        **extra, "schema_version": EVIDENCE_VERSION, "subject_digest_format": SUBJECT_FORMAT,
        "run_id": run_id, "gate": gate, "execution": status,
        "kind": kind, "coverage_count": count, "findings": findings,
        "subject_digest": subject, "policy_digest": policy,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "detail": detail,
    }


def validate_policy(policy: dict) -> None:
    required = policy.get("required_gates")
    contracts = policy.get("gate_contracts")
    if (not isinstance(required, list) or not required or
            any(not isinstance(g, str) or not g for g in required) or
            len(set(required)) != len(required) or
            type(policy.get("max_evidence_age_seconds")) is not int or
            policy["max_evidence_age_seconds"] <= 0 or not isinstance(contracts, dict) or
            set(contracts) != set(required)):
        raise ValueError("invalid trusted policy")
    for contract in contracts.values():
        if not isinstance(contract, dict) or contract.get("kind") not in ("scan", "test"):
            raise ValueError("invalid gate contract")
        for flag in ('coverage_required', 'history_required', 'sca_required', 'image_scan_required'):
            if flag in contract and type(contract[flag]) is not bool:
                raise ValueError("invalid gate coverage flag")
        if contract["kind"] == "test":
            validate_cases([{"case": c, "passed": True} for c in contract.get("case_ids", [])], contract)
            seeded_defects(contract)


def seeded_defects(contract: dict) -> set[str]:
    """缺陷版必須命中精確案例集合；只看總數可能掩蓋不同違規互相抵銷。

Exact cases the seeded vulnerable variant must fail; a count alone would let a
    regression trade one detected violation for another."""
    seeded = contract.get("seeded_defect_case_ids")
    if (not isinstance(seeded, list) or not seeded or
            any(not isinstance(x, str) or not x for x in seeded) or len(set(seeded)) != len(seeded) or
            not set(seeded) < set(contract.get("case_ids", []))):
        raise ValueError("invalid seeded defect manifest")
    return set(seeded)


def validate_cases(cases: list[dict], contract: dict) -> None:
    expected = contract.get("case_ids")
    if (not isinstance(expected, list) or not expected or
            any(not isinstance(x, str) or not x for x in expected) or
            len(set(expected)) != len(expected)):
        raise ValueError("invalid required case manifest")
    if (not isinstance(cases, list) or len(cases) != len(expected) or
            any(not isinstance(c, dict) or not isinstance(c.get("case"), str) or
                type(c.get("passed")) is not bool for c in cases)):
        raise ValueError("invalid case coverage")
    names = [c["case"] for c in cases]
    if len(set(names)) != len(names) or set(names) != set(expected):
        raise ValueError("missing, duplicate or unknown case ID")


# isolation.verify_container 在容器啟動前核對的全部控制項。 / Every control isolation.verify_container checks before
# a container starts.
ISOLATION_CHECKS = ("cap_drop", "cpus", "devices", "image", "memory", "mounts", "namespaces", "network",
                    "no_new_privileges", "nofile", "not_started", "pids", "privileged", "readonly_root", "runtime",
                    "tmpfs", "user")
# 候選與資料庫容器的執行身分。 / The users the candidate and database containers run as.
DATABASE_ID = 70
CANDIDATE_USER, DATABASE_USER = "10001:10001", f"{DATABASE_ID}:{DATABASE_ID}"
DATABASE_TMPFS = f"rw,uid={DATABASE_ID},gid={DATABASE_ID}"


def validate_isolation(evidence: dict) -> None:
    """完成的授權測試必須帶著兩個容器的隔離核對紀錄；任一控制項缺漏或不符即拋出 ValueError。

A completed authorization test must carry the isolation checks of both containers; raise ValueError when any control
    is missing or differs."""
    if not isinstance(evidence, dict) or not isinstance(evidence.get("database"), dict):
        raise ValueError("isolation evidence missing")
    for container, user in ((evidence, CANDIDATE_USER), (evidence["database"], DATABASE_USER)):
        verified = container.get("verified")
        if (container.get("network") != "none" or container.get("readonly_root") is not True
                or container.get("user") != user or not isinstance(verified, list)
                or any(not isinstance(check, str) for check in verified)
                or sorted(verified) != list(ISOLATION_CHECKS)):
            raise ValueError("container isolation not verified")
    if (any(not isinstance(evidence.get(key), str) or not re.fullmatch("[0-9a-f]{64}", evidence[key])
            for key in ("candidate_lock_sha256", "runtime_lock_sha256"))
            or evidence["candidate_lock_sha256"] != evidence["runtime_lock_sha256"]
            or type(evidence.get("bridge_attempts")) is not int or evidence["bridge_attempts"] not in (1, 2)):
        raise ValueError("isolation evidence incomplete")


def decide(records: list[dict], policy: dict, subject: str, policy_digest: str,
           now: datetime | None = None, *, run_id: str) -> dict:
    now = now or datetime.now(timezone.utc)
    reasons = []
    seen = set()
    full_locks = set()
    try:
        validate_policy(policy)
    except (ValueError, TypeError, AttributeError):
        return {"decision": "BLOCK", "reasons": ["invalid trusted policy"]}
    required = policy["required_gates"]
    if not subject or not policy_digest or not isinstance(run_id, str) or not run_id:
        return {"decision": "BLOCK", "reasons": ["missing run or subject binding"]}
    for record in records:
        if not isinstance(record, dict):
            reasons.append("malformed evidence")
            continue
        gate = record.get("gate", "INVALID")
        if gate not in required:
            reasons.append("unexpected gate")
            continue
        if gate in seen:
            reasons.append(f"{gate}: duplicate evidence")
        seen.add(gate)
        try:
            valid = (type(record["schema_version"]) is int and record["schema_version"] == EVIDENCE_VERSION
                     and record["subject_digest_format"] == SUBJECT_FORMAT
                     and record["run_id"] == run_id
                     and record["subject_digest"] == subject
                     and record["policy_digest"] == policy_digest
                     and record["kind"] == policy["gate_contracts"][gate]["kind"]
                     and record["execution"] in ("COMPLETED", "ERROR", "TIMEOUT", "CANCELLED", "NOT_RUN")
                     and type(record["coverage_count"]) is int and record["coverage_count"] >= 0
                     and type(record["findings"]) is int and record["findings"] >= 0)
            if not valid:
                raise ValueError("invalid contract")
            when = datetime.fromisoformat(record["created_at"])
            age = (now - when).total_seconds()
            if not 0 <= age <= policy["max_evidence_age_seconds"]:
                raise ValueError("stale or future evidence")
            completed = record["execution"] == "COMPLETED"
            # 未完成的紀錄沒有可驗證的涵蓋內容；綁定與時效仍須正確，理由則直接列出執行狀態。 / A record that did
            # not complete has no coverage to validate; its binding and freshness must still hold, and the reason names
            # its execution state.
            if completed and record["coverage_count"] == 0:
                raise ValueError("completed without coverage")
            if completed and policy['gate_contracts'][gate].get('coverage_required'):
                coverage = record['evidence']['coverage']
                counts = ('selected_files', 'selected_bytes', 'scanned_leaves', 'scanned_bytes',
                          'expanded_bytes', 'archives', 'history_blobs', 'unsupported_files')
                if (coverage['status'] != 'COMPLETE' or
                        any(type(coverage[key]) is not int or coverage[key] < 0 for key in counts) or
                        coverage['selected_files'] != record['coverage_count'] or coverage['unsupported_files'] != 0 or
                        type(coverage.get('reviewed_binaries', 0)) is not int or coverage.get('reviewed_binaries', 0) < 0):
                    raise ValueError('incomplete scan coverage')
                # 摘要發現數必須等於證據中的發現清單。 / The summary count must equal the evidence finding list.
                listed = record['evidence']['findings']
                if not isinstance(listed, list) or record['findings'] != len(listed):
                    raise ValueError('scan finding summary mismatch')
                if (policy['gate_contracts'][gate].get('history_required') and
                        not re.fullmatch('[0-9a-f]{40}|[0-9a-f]{64}', str(coverage.get('history_head')))):
                    raise ValueError('history coverage missing')
            if completed and policy["gate_contracts"][gate].get("sca_required"):
                from .dependencies import validate_evidence as validate_dependencies
                python_findings = record["findings"]
                if policy["gate_contracts"][gate].get("image_scan_required"):
                    from .image_scan import validate_evidence as validate_image_evidence
                    image_findings = validate_image_evidence(record["images"], record["image_pins"], now,
                                                             policy["max_evidence_age_seconds"])
                    python_findings -= image_findings
                validate_dependencies(record["sca"], record["packages"], record["coverage_count"],
                                      python_findings, now, policy["max_evidence_age_seconds"])
                full_locks.add(record["sca"]["lock_sha256"])
            if completed and record["kind"] == "test":
                validate_cases(record["cases"], policy["gate_contracts"][gate])
                if (record["coverage_count"] != len(record["cases"]) or
                        record["findings"] != sum(not c["passed"] for c in record["cases"])):
                    raise ValueError("case summary mismatch")
                validate_isolation(record.get("isolation"))
                full_locks.add(record["isolation"]["candidate_lock_sha256"])
        except (KeyError, ValueError, TypeError, AttributeError):
            reasons.append(f"{gate}: invalid, missing, stale or mismatched evidence")
            continue
        if record["execution"] != "COMPLETED":
            reasons.append(f"{gate}: {record['execution']}")
        if record["findings"]:
            reasons.append(f"{gate}: confirmed findings")
    if len(full_locks) > 1:
        reasons.append("full dependency lock mismatch")
    for gate in policy["required_gates"]:
        if gate not in seen:
            reasons.append(f"{gate}: missing required gate")
    return {"decision": "BLOCK" if reasons else "ALLOW", "reasons": reasons,
            "scope": "local milestone only; no release attestation or full ASVS claim"}


# 政策無法讀取時（例如中斷）的保守備援，與 security/policy.json 相同。 / Conservative fallback when the policy
# cannot be read (e.g. on interruption); matches security/policy.json.
DEFAULT_GATES = (("G1", "scan"), ("G2", "scan"), ("AUTH", "test"))


def required_gate_kinds(root: Path) -> tuple:
    """由可信政策推導必要 gate 與種類；讀取失敗時使用保守備援，以便仍能補上 NOT_RUN。

Required gates and kinds from the trusted policy; on failure, fall back so NOT_RUN
    records are still added."""
    try:
        policy = json.loads((Path(root) / "security/policy.json").read_text())
        validate_policy(policy)
        return tuple((gate, policy["gate_contracts"][gate]["kind"]) for gate in policy["required_gates"])
    except Exception:
        return DEFAULT_GATES


def write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".pointer-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".report-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(temporary).unlink(missing_ok=True)
