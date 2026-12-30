import hashlib
import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from scripts.prepare_publisher_deployment import prepare
from security_harness.results import subject_digest
from security_harness.trusted_publisher import Denied, validate_settings

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def evaluator(tmp_path):
    root = tmp_path / "evaluator"
    (root / "security").mkdir(parents=True)
    for name in ("policy.json", "trusted-publisher.example.json", "trust-policy.json"):
        shutil.copyfile(ROOT / "security" / name, root / "security" / name)
    (root / "README.md").write_text("synthetic deployment fixture\n")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=Synthetic", "-c",
                    "user.email=synthetic@example.invalid", "commit", "-qm", "synthetic"], check=True)
    sha = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    return root, sha


def test_preparation_pins_exact_clean_tree_policy_and_archive_without_claiming_deployment(evaluator, tmp_path):
    root, sha = evaluator
    output = tmp_path / "bundle"
    report = prepare(root, output, sha, 42, 12)
    settings = json.loads((output / "publisher.json").read_text())
    policy = (output / "gate-policy.json").read_bytes()
    validate_settings(settings, json.loads(policy))
    assert settings["evaluator_sha"] == sha and settings["evaluator_digest"] == subject_digest(root)
    assert settings["policy_digest"] == hashlib.sha256(policy).hexdigest()
    assert report["configuration_complete"] and not report["deployed"] and not report["approval_verified"]
    with tarfile.open(fileobj=io.BytesIO((output / "app.tar").read_bytes())) as archive:
        assert sorted(archive.getnames()) == ["README.md", "security", "security/policy.json",
                                            "security/trust-policy.json", "security/trusted-publisher.example.json"]
    for line in (output / "SHA256SUMS").read_text().splitlines():
        expected, name = line.split("  ", 1)
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == expected


def test_missing_app_identifiers_stay_missing_and_live_configuration_is_rejected(evaluator, tmp_path):
    root, sha = evaluator
    output = tmp_path / "bundle"
    report = prepare(root, output, sha)
    assert report["missing"] == ["app_id", "installation_id"] and not report["configuration_complete"]
    with pytest.raises(Denied, match="SETTINGS_INCOMPLETE"):
        validate_settings(json.loads((output / "publisher.json").read_text()),
                          json.loads((output / "gate-policy.json").read_text()))


@pytest.mark.parametrize("attribute", ["export-ignore", "export-subst"])
def test_archive_attributes_cannot_change_the_pinned_deployment(evaluator, tmp_path, attribute):
    root, _ = evaluator
    (root / ".gitattributes").write_text("README.md " + attribute + "\n")
    (root / "README.md").write_text("$Format:%H$\n")
    subprocess.run(["git", "-C", str(root), "add", "."], check=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=Synthetic", "-c",
                    "user.email=synthetic@example.invalid", "commit", "-qm", "archive attribute"], check=True)
    sha = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    with pytest.raises(Denied, match="ARCHIVE_MANIFEST"):
        prepare(root, tmp_path / "bundle", sha, 42, 12)


@pytest.mark.parametrize("attack", ["wrong_sha", "dirty", "untracked", "internal_output", "shared_app", "invalid_id",
                                    "policy_reviewers", "existing_output"])
def test_preparation_rejects_unsafe_inputs_without_overwriting_existing_files(evaluator, tmp_path, attack):
    root, sha = evaluator
    output = tmp_path / "bundle"
    app_id, installation_id = 42, 12
    if attack == "wrong_sha": sha = "a" * 40
    if attack == "dirty": (root / "README.md").write_text("changed")
    if attack == "untracked": (root / "surprise.py").write_text("raise RuntimeError('never execute')")
    if attack == "internal_output": output = root / "bundle"
    if attack == "shared_app": app_id = 15368
    if attack == "invalid_id": installation_id = -1
    if attack == "policy_reviewers":
        p = root / "security/trust-policy.json"
        policy = json.loads(p.read_text())
        policy["baseline_reviewers"] = ["other"]
        p.write_text(json.dumps(policy))
        subprocess.run(["git", "-C", str(root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.name=Synthetic", "-c",
                        "user.email=synthetic@example.invalid", "commit", "-qm", "changed trust"], check=True)
        sha = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    if attack == "existing_output":
        output.mkdir()
        (output / "publisher.json").write_text("existing pin")
    with pytest.raises((Denied, FileExistsError), match=r"^(?:APP_IDENTIFIERS|EVALUATOR_NOT_CLEAN|EVALUATOR_SHA_MISMATCH|OUTPUT_MUST_BE_EXTERNAL|SHARED_ACTIONS_APP|TRUST_POLICY_MISMATCH|\[Errno 17\] File exists: .*)$"):
        prepare(root, output, sha, app_id, installation_id)
    if attack == "existing_output":
        assert (output / "publisher.json").read_text() == "existing pin"
    else:
        assert not output.exists()


def test_shared_lock_queues_then_reports_busy_instead_of_failing_immediately(tmp_path):
    import fcntl
    import os
    from scripts import publish_trusted_check as cli
    from security_harness.trusted_publisher import Denied
    path = tmp_path / 'publisher.lock'
    holder = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    waiter = os.open(path, os.O_RDWR)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        now = [0.0]
        released = []
        def sleep(seconds):
            now[0] += seconds
            if now[0] >= 5 and not released:
                fcntl.flock(holder, fcntl.LOCK_UN)
                released.append(True)
        cli.acquire_lock(waiter, wait=60, clock=lambda: now[0], sleep=sleep)
        assert released and now[0] < 60
        fcntl.flock(waiter, fcntl.LOCK_UN)
        fcntl.flock(holder, fcntl.LOCK_EX)
        now[0] = 0.0
        with pytest.raises(Denied, match='LOCK_BUSY'):
            cli.acquire_lock(waiter, wait=3, clock=lambda: now[0], sleep=lambda s: now.__setitem__(0, now[0] + s))
    finally:
        os.close(waiter)
        os.close(holder)


def test_timer_spreads_instances_and_unit_documents_python_requirement():
    base = Path(__file__).resolve().parents[1] / 'deploy/trusted-publisher'
    timer = (base / 'epsilon-publisher@.timer').read_text()
    service = (base / 'epsilon-publisher@.service').read_text()
    assert 'RandomizedDelaySec=' in timer
    assert 'ExecStart=/usr/bin/python3 -I ' in service and 'Python 3.12' in service
    assert service.count('--lock-file /var/lib/epsilon-publisher/publisher.lock') == 1


def test_repository_leaves_headroom_under_publisher_source_and_call_limits():
    from security_harness import github_http, trusted_publisher as publisher
    import subprocess
    tracked = subprocess.run(["git", "-C", str(ROOT), "ls-files"], capture_output=True, text=True, check=True).stdout.split()
    # 冷快取約需每檔一次 blob 請求加上約 30 次其他呼叫。 / A cold cache needs about one blob call per file plus ~30 others.
    assert len(tracked) * 2 <= publisher.MAX_SOURCE_FILES
    assert publisher.MAX_SOURCE_FILES + 50 <= github_http.API_CALL_BUDGET


def test_publisher_guide_states_the_template_regression_floor():
    # 部署指南中英兩段寫出的範本下限必須等於範本本身，避免上調下限時漏改文件。 / Both language sections of the deployment
    # guide must state the template's own floor, so raising the floor cannot leave the guide behind.
    floor = json.loads((ROOT / "security/trusted-publisher.example.json").read_text(encoding="utf-8"))[
        "minimum_regression_tests"]
    guide = (ROOT / "docs/trusted-check-publisher.zh-TW.md").read_text(encoding="utf-8")
    assert f"範本目前為 {floor}，" in guide
    assert f"the template is currently {floor};" in guide


def test_publisher_guide_states_the_template_identifiers_and_reviewers():
    # 部署指南中英兩段手抄範本的儲存庫 ID、workflow ID 與審查者；範本改動時漏改文件會直接失敗。 / Both language
    # sections of the guide copy the template's repository ID, workflow ID and reviewers by hand; changing the
    # template without the guide now fails.
    template = json.loads((ROOT / "security/trusted-publisher.example.json").read_text(encoding="utf-8"))
    guide = (ROOT / "docs/trusted-check-publisher.zh-TW.md").read_text(encoding="utf-8")
    assert f"範本儲存庫 ID 是 {template['repository_id']}、workflow ID 是 {template['workflow_id']}" in guide
    assert f"repository ID {template['repository_id']}/workflow ID {template['workflow_id']}" in guide
    reviewers = template["reviewers"]
    assert f"（範本為 {'、'.join(reviewers)}）" in guide
    assert f"baseline_reviewers ({', '.join(reviewers)})" in guide


def test_publisher_template_pins_the_same_verifier_as_the_tool_lock():
    # 驗證器雜湊在發布程式範本與工具鎖定檔各寫一份；只改一處會讓發布程式以 ATTESTATION_VERIFIER_DIGEST 停擺。 / The
    # verifier hash is written in both the publisher template and the tool lock; changing only one would stop the
    # publisher with ATTESTATION_VERIFIER_DIGEST.
    template = json.loads((ROOT / "security/trusted-publisher.example.json").read_text(encoding="utf-8"))
    lock = json.loads((ROOT / "security/tools.lock.json").read_text(encoding="utf-8"))
    assert template["attestation_verifier_sha256"] == lock["github_cli"]["binary_sha256"]


@pytest.mark.parametrize("count", [206, 256, 257])
def test_deployment_archive_file_limit(count):
    from scripts.prepare_publisher_deployment import archive_digest

    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for index in range(count):
            archive.addfile(tarfile.TarInfo(f"file-{index}"))
    if count > 256:
        with pytest.raises(Denied, match="ARCHIVE_ENTRY"):
            archive_digest(output.getvalue())
    else:
        assert archive_digest(output.getvalue()).startswith("worktree-manifest-v1:sha256:")
