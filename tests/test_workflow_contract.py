"""可信工作流程的文字契約檢查；核准 lock 沒有 YAML parser。

Text-level contract for the trusted workflow; no YAML parser is in the approved lock."""
import re
import itertools
import subprocess
import pytest
from pathlib import Path

from scripts.mutation_check import CAMPAIGN_SECONDS
from security_harness import workflow_contract as contract

WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/security.yml").read_text()


def job_name_expression():
    match = re.search(rf"^  {contract.EVALUATION.id}:\n(?:    #.*\n)*    name: (.+)$", WORKFLOW, re.MULTILINE)
    assert match, "job must declare an explicit, event-dependent name"
    return match.group(1)


def triggers():
    return WORKFLOW.split("\npermissions:")[0]


def test_manual_runs_never_report_under_the_required_check_name():
    # GitHub 用 job 計算後名稱發布 check；維護者手動 / GitHub reports a job's check run under its evaluated name. A maintainer-
    # 選擇的 ref 不可滿足必要 trusted-security-pilot。 / selected manual ref must not satisfy the required trusted-security-pilot check.
    assert job_name_expression() == ("${{ github.event_name == 'workflow_dispatch' && "
                                     "'manual-security-evaluation' || 'trusted-security-evaluation' }}")
    assert "${{ github.event_name == 'workflow_dispatch' && 'manual-security' || 'trusted-security' }}" in WORKFLOW


def test_candidate_workflow_triggers_are_not_reintroduced():
    # pull_request 使用候選控制的 YAML；只有 base workflow 可評估 PR。 / pull_request runs candidate-controlled YAML; only the base-branch workflow may evaluate PRs.
    assert re.search(r"^  pull_request:", triggers(), re.MULTILINE) is None
    assert re.search(r"^  pull_request_target:\n    branches: \[main\]", triggers(), re.MULTILINE)
    assert "ref: ${{ github.event.pull_request.base.sha || github.sha }}" in WORKFLOW


def test_main_is_reevaluated_daily_without_waiting_for_a_pr():
    # 新弱點不改 main 的任何檔案；沒有 PR 也沒有人手動執行時，只有排程會重跑 bootstrap。 / A new advisory changes no
    # file on main; with no PR and no manual run, only the schedule reruns bootstrap.
    assert re.search(r"^  schedule:\n(?:    #.*\n)*    - cron: '\d+ \d+ \* \* \*'$", triggers(), re.MULTILINE)


def test_only_the_guard_step_receives_a_token():
    assert WORKFLOW.count("GH_TOKEN") == 1
    assert WORKFLOW.count("persist-credentials: false") == WORKFLOW.count("uses: actions/checkout@") == 3
    assert "secrets." not in WORKFLOW


def concurrency():
    block = re.search(r"^concurrency:\n((?:  .*\n)+)", WORKFLOW, re.MULTILINE).group(1)
    settings = dict(re.findall(r"^  (group|cancel-in-progress): (.+)$", block, re.MULTILINE))
    assert set(settings) == {"group", "cancel-in-progress"}
    return settings


def test_manual_and_push_runs_never_share_a_cancellation_group():
    assert "${{ github.event_name }}" in concurrency()["group"]


def test_main_runs_never_cancel_each_other():
    # 連續合併時，前一個 commit 的 push run 被取消會留下紅燈且沒有證據。 / Back-to-back merges used to cancel the
    # previous commit's push run, leaving it red with no evidence.
    settings = concurrency()
    assert settings["group"].endswith("${{ github.event.pull_request.number || (github.event_name == "
                                      "'workflow_dispatch' && github.run_id) || github.sha }}")
    assert settings["cancel-in-progress"] == ("${{ github.event_name == 'pull_request_target' && "
                                              "github.event.action != 'edited' }}")


def test_manual_evaluations_of_one_commit_never_displace_each_other():
    """手動評估以 run 分組：同一 commit 上排隊中的評估不會被下一次手動評估取代；PR 仍以編號、其餘事件仍以 commit 分組。

    A manual evaluation groups by run, so a queued one on the same commit is never replaced by the next; pull
    requests still group by number and every other event by commit."""
    group = concurrency()["group"]
    order = [group.index(part) for part in ("github.event.pull_request.number", "github.event_name == "
                                            "'workflow_dispatch' && github.run_id", "|| github.sha }}")]
    assert order == sorted(order)
    assert group.count("github.run_id") == 1 and "run_attempt" not in group


def test_evidence_artifacts_are_kept_for_thirty_days():
    """評估證據與突變報告都保留 30 天，與規則集監看的證據一致。

    The evaluation evidence and the mutation report are both kept for 30 days, like the ruleset monitor evidence."""
    assert re.findall(r"^ +retention-days: (\d+)$", WORKFLOW, re.MULTILINE) == ["30", "30"]
    monitor = (Path(__file__).resolve().parents[1] / ".github/workflows/ruleset-monitor.yml").read_text()
    assert re.findall(r"^ +retention-days: (\d+)$", monitor, re.MULTILINE) == ["30"]


def completion_job():
    return WORKFLOW.split('\n  security-completion:\n', 1)[1]


def test_required_check_is_downstream_of_both_evaluation_and_signing():
    job = completion_job()
    assert "'manual-security-completion' || 'trusted-security-pilot'" in job
    assert 'needs: [evaluation, attest-evidence, mutation-tests]' in job
    assert 'if: always()' in job and 'permissions: {}' in job
    assert 'uses:' not in job and 'checkout' not in job and 'secrets.' not in job
    assert '${{ needs.evaluation.result }}' in job
    assert '${{ needs.attest-evidence.result }}' in job
    assert '${{ needs.mutation-tests.result }}' in job


@pytest.mark.parametrize('evaluator,attestation,mutation', list(itertools.product(
    ['success', 'failure', 'cancelled', 'skipped'], repeat=3)))
def test_actual_final_gate_shell_only_passes_three_successes(evaluator, attestation, mutation):
    body = completion_job().split('        run: |\n', 1)[1]
    command = '\n'.join(line[10:] for line in body.splitlines() if line.strip())
    process = subprocess.run(['/bin/bash', '-e', '-c', command],
        env={'EVALUATOR_RESULT': evaluator, 'ATTESTATION_RESULT': attestation, 'MUTATION_RESULT': mutation},
        capture_output=True, timeout=5)
    assert (process.returncode == 0) is (evaluator == attestation == mutation == 'success')


def job(name):
    return WORKFLOW.split(f'\n  {name}:\n', 1)[1].split('\n\n  ', 1)[0]


def test_every_action_is_pinned_to_a_full_sha_with_a_version_comment():
    uses = re.findall(r'uses: (\S+)(.*)$', WORKFLOW, re.MULTILINE)
    assert uses
    for target, comment in uses:
        assert re.fullmatch(r'[\w.-]+/[\w.-]+(?:/[\w.-]+)*@[0-9a-f]{40}', target), target
        assert re.fullmatch(r' # v\d+\.\d+\.\d+', comment), target


def test_job_time_budgets_fit_the_mutation_deadline():
    # 突變活動期限 CAMPAIGN_SECONDS，必須在獨立且更長的 job 內。 / The CAMPAIGN_SECONDS campaign needs its own, longer job.
    assert 'mutation_check.py' not in job(contract.EVALUATION.id)
    mutation = job('mutation-tests')
    assert 'mutation_check.py' in mutation
    assert int(re.search(r'timeout-minutes: (\d+)', mutation).group(1)) * 60 > CAMPAIGN_SECONDS + 5 * 60
    assert 'candidate' not in mutation.replace('No candidate', '').replace('no candidate', '')
    assert 'contents: read' in mutation and 'id-token' not in mutation


def test_candidate_documents_are_checked_without_execution():
    evaluator = job(contract.EVALUATION.id)
    assert 'run: python -I scripts/check_docs.py --root ../candidate' in evaluator
    assert evaluator.index('check_docs.py --root ../candidate') < evaluator.index('Evaluate candidate through external oracle')


def test_edited_events_are_never_skipped_at_job_level():
    # 略過的同名檢查會被規則集視為通過。 / A skipped same-name check would satisfy the ruleset.
    assert 'edited' in triggers()
    assert not re.search(r"^    if: .*(event\.action|edited)", WORKFLOW, re.MULTILINE)


def workflow_jobs():
    """頂層 job id 依出現順序。 / Top-level job ids in order of appearance."""
    body = WORKFLOW.split('\njobs:\n', 1)[1]
    return re.findall(r'^  ([a-z][a-z0-9-]*):$', body, re.MULTILINE)


def test_every_contract_job_and_step_lives_in_its_own_job_block():
    # 只檢查字串出現在檔案某處時，步驟移到別的 job 也會通過。 / Checking that a name appears anywhere in the file
    # let a step move to another job unnoticed.
    assert workflow_jobs() == [j.id for j in (contract.EVALUATION, contract.MUTATION, contract.ATTESTATION,
                                              contract.COMPLETION)]
    for spec in contract.JOBS:
        block = job(spec.id)
        name = re.search(r'^    name: (.+)$', block, re.MULTILINE).group(1)
        assert name == spec.name or name.endswith(f"|| '{spec.name}' }}}}"), spec
        for step in spec.steps:
            assert f'      - name: {step}\n' in block, (spec.id, step)
            for other in contract.JOBS:
                if other is not spec:
                    assert f'- name: {step}\n' not in job(other.id), (other.id, step)


def test_publisher_step_names_match_the_workflow():
    from scripts import audit_merge_protection, verify_required_check
    from security_harness import trusted_publisher as publisher
    assert publisher.REQUIRED_STEPS == contract.EVALUATION.steps
    assert publisher.MUTATION_STEPS == contract.MUTATION.steps
    assert publisher.COMPLETION_STEP == contract.COMPLETION.steps[0]
    assert verify_required_check.REQUIRED_CHECK == audit_merge_protection.REQUIRED_CHECK == contract.COMPLETION.name
    # 必要檢查名稱與 artifact 前綴須是 workflow 實際產生的名稱。 / The required check and artifact prefixes must be
    # what the workflow actually produces.
    assert f"|| '{contract.REQUIRED_CHECK}' }}}}" in job(contract.COMPLETION.id)
    evidence = f"|| '{contract.EVIDENCE_ARTIFACT_PREFIX}' }}}}-${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}"
    assert evidence in job(contract.ATTESTATION.id) and evidence in job(contract.EVALUATION.id)
    assert (f"|| '{contract.MUTATION_ARTIFACT_PREFIX}' }}}}-${{{{ github.run_id }}}}-${{{{ github.run_attempt }}}}"
            in job(contract.MUTATION.id))
    assert contract.evidence_artifact(100, 2) == f"{contract.EVIDENCE_ARTIFACT_PREFIX}-100-2"


def test_static_checks_pin_rules_for_trusted_and_candidate_trees():
    evaluator = job(contract.EVALUATION.id)
    # 快取不可留在受掃描的樹中。 / No cache may be left inside a scanned tree.
    assert evaluator.count('ruff check --no-cache --isolated --select F,E9') == 2
    assert 'ruff check --no-cache --isolated --select F,E9 --target-version py312 ../candidate' in evaluator
    assert evaluator.index('Static checks') < evaluator.index('Evaluate candidate through external oracle')


CACHE_KEY = "key: scanners-${{ runner.os }}-${{ hashFiles('trusted/security/tools.lock.json') }}"


@pytest.mark.parametrize("name", [contract.EVALUATION.id, contract.MUTATION.id])
def test_scanner_cache_is_restored_before_bootstrap_and_saved_only_outside_pull_requests(name):
    # 快取只放已由 bootstrap 驗證雜湊的兩個掃描器；PR run 只讀，避免候選相關工作寫入快取。取回後 bootstrap 仍重算雜湊。 /
    # The cache holds only the two scanner binaries bootstrap has verified; PR runs only read it, so no run that
    # handles a candidate can write it, and bootstrap re-verifies the digests after a restore.
    steps = job(name)
    restore, save = "uses: actions/cache/restore@", "uses: actions/cache/save@"
    assert steps.count(restore) == steps.count(save) == 1
    bootstrap = steps.index("run: python -I scripts/bootstrap.py")
    assert steps.index(restore) < bootstrap < steps.index(save)
    save_step = steps[steps.rindex("- name:", 0, steps.index(save)):].split("\n      - name:", 1)[0]
    assert "if: github.event_name != 'pull_request_target'" in save_step
    for marker in (restore, save):
        step = steps[steps.rindex("- name:", 0, steps.index(marker)):].split("\n      - name:", 1)[0]
        assert "trusted/.tools/gitleaks" in step and "trusted/.tools/trivy" in step and CACHE_KEY in step, marker


def test_only_the_split_cache_actions_are_used():
    # 合併的 actions/cache 會在 PR run 結束時寫入；只允許拆開的 restore／save。 / The combined actions/cache would save at
    # the end of a PR run; only the split restore and save actions are allowed.
    assert not re.search(r"uses: actions/cache@", WORKFLOW)
    assert "restore-keys" not in WORKFLOW
    assert WORKFLOW.count("            trusted/.tools/gitleaks\n") == 4
    assert WORKFLOW.count("            trusted/.tools/trivy\n") == 4
    assert WORKFLOW.count("uses: actions/cache/") == 4


def test_image_scan_deadlines_fit_inside_security_runs_and_job():
    import json
    from security_harness.image_scan import EXPECTED_IMAGES, PROCESS_SECONDS, REFRESH_SECONDS, VERSION_SECONDS
    roe = json.loads((Path(__file__).resolve().parents[1] / "security/roe.json").read_text())
    scans = REFRESH_SECONDS + VERSION_SECONDS + len(EXPECTED_IMAGES) * (PROCESS_SECONDS + VERSION_SECONDS)
    assert scans < 7 * 60
    assert scans + roe["max_seconds"] + 90 <= roe["max_total_seconds"]
    minutes = int(re.search(r"timeout-minutes: (\d+)", WORKFLOW).group(1))
    assert minutes * 60 >= 2 * roe["max_total_seconds"] + (25 + 7) * 60


def test_built_inventory_verification_runs_before_database_start():
    steps = job(contract.EVALUATION.id)
    commands = ("python -I scripts/build_runtime.py", "python -I scripts/build_runtime.py --verify-inventory",
                "python -I scripts/dev_db.py start")
    positions = []
    for name, command in zip(contract.BUILD_STEPS, commands, strict=True):
        marker = f"      - name: {name}\n"
        assert steps.count(marker) == 1
        positions.append(steps.index(marker))
        block = steps.split(marker)[1].split("      - name:", 1)[0]
        assert "working-directory: trusted" in block and f"run: {command}\n" in block
        assert "continue-on-error:" not in block and "if:" not in block
    assert positions == sorted(positions)


def test_built_image_scan_is_advisory_and_precedes_database():
    steps = job(contract.EVALUATION.id)
    command = "run: python -I scripts/scan_runtime.py"
    assert steps.count(command) == 1
    assert steps.index("--verify-inventory") < steps.index(command) < steps.index("scripts/dev_db.py start")
    block = steps.split(command)[0].rsplit("      - name:", 1)[1]
    assert "working-directory: trusted" in block and "continue-on-error: true" in block
    assert "timeout-minutes: 7" in block
