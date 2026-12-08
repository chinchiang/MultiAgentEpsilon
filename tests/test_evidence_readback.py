"""證據讀回不可被特殊檔案卡住；報告目錄可被同 uid 程序改寫。

Evidence read-back must not block on a special file: the report directory is writable by any process under the
same uid."""
import json
import os
import threading

import pytest
from security_harness.audit import AuditRun
from security_harness.lifecycle import SecurityContainers
from security_harness.llm import lifecycle as model_life


def call_without_blocking(path, function):
    """在執行緒中呼叫；FIFO 讀者會卡在 open，逾時後開寫端解除阻塞並判定失敗。 / Call in a thread; a FIFO reader
    blocks in open, so on timeout open the write end to release it and fail."""
    outcome = {}
    thread = threading.Thread(target=lambda: outcome.setdefault('value', function()), daemon=True)
    thread.start()
    thread.join(5)
    if thread.is_alive():
        os.close(os.open(path, os.O_WRONLY | os.O_NONBLOCK))
        thread.join(5)
        raise AssertionError('evidence read-back blocked on a FIFO')
    return outcome['value']


def fifo_report(root, run_id):
    folder = root / 'artifacts' / run_id
    folder.mkdir(parents=True)
    os.mkfifo(folder / 'report.json')
    return folder / 'report.json'


def test_security_read_back_does_not_block_on_a_fifo(tmp_path):
    run_id = '11111111-1111-4111-8111-111111111111'
    path = fifo_report(tmp_path, run_id)
    role = SecurityContainers(tmp_path, run_id)
    assert call_without_blocking(path, role.load) == (None, 'ValueError')


def test_model_read_back_does_not_block_on_a_fifo(tmp_path):
    run_id = '22222222-2222-4222-8222-222222222222'
    path = fifo_report(tmp_path, run_id)
    data = call_without_blocking(path, lambda: model_life.read_report(tmp_path, run_id))
    assert data['code'] == 'EVIDENCE_INVALID'


def test_regular_reports_and_symlinks_keep_their_behaviour(tmp_path):
    run_id = '33333333-3333-4333-8333-333333333333'
    folder = tmp_path / 'artifacts' / run_id
    folder.mkdir(parents=True)
    report = folder / 'report.json'
    evidence = AuditRun(tmp_path, 'security').data | {'run_id': run_id}
    report.write_text(json.dumps(evidence))
    assert SecurityContainers(tmp_path, run_id).load() == (evidence, None)
    elsewhere = tmp_path / 'forged.json'
    elsewhere.write_text(report.read_text())
    report.unlink()
    report.symlink_to(elsewhere)
    data, error = SecurityContainers(tmp_path, run_id).load()
    assert data is None and error == 'OSError'
    assert model_life.read_report(tmp_path, run_id)['code'] == 'EVIDENCE_INVALID'


def raised(function):
    try:
        function()
    except Exception as exc:
        return type(exc).__name__
    return None


def test_run_owner_marker_read_does_not_block_on_a_fifo(tmp_path):
    # 監督程序沒有資源上限；同 uid 程序放一個 FIFO 就能讓它永遠卡在讀取。 / The supervisor has no resource limits, so a
    # FIFO planted by a same-uid process would hang it in the read forever.
    from security_harness import supervision
    work = tmp_path / 'run'
    (work / 'groups').mkdir(parents=True)
    os.mkfifo(work / 'owner.json')
    assert call_without_blocking(work / 'owner.json',
                                 lambda: raised(lambda: supervision.register_group(work, os.getpid()))) == 'ValueError'


def test_process_registration_read_does_not_block_on_a_fifo(tmp_path):
    from security_harness import supervision
    work = tmp_path / 'run'
    (work / 'groups').mkdir(parents=True)
    os.mkfifo(work / 'groups' / '4242.json')
    assert call_without_blocking(work / 'groups' / '4242.json',
                                 lambda: raised(lambda: supervision.stop_registered(work))) == 'ValueError'


MISSING = object()


@pytest.mark.parametrize('field, value', [
    ('records', MISSING), ('records', {}), ('records', [{}]), ('records', ['G1']), ('errors', MISSING),
    ('errors', 'none'), ('stage', MISSING), ('execution', MISSING), ('execution', None), ('decision', MISSING),
    ('operation', MISSING), ('subject_digest', MISSING), ('policy_digest', MISSING), ('reasons', 7)])
def test_security_report_without_the_fields_closing_reads_is_not_loaded(tmp_path, field, value):
    # 報告目錄可被同 uid 程序改寫；身分相符但缺欄位的報告不可讓收尾拋出 KeyError。 / The report directory is
    # writable by any process under the same uid; a report whose identity matches but lacks a field must not make
    # closing raise a KeyError.
    audit = AuditRun(tmp_path, 'security')
    if value is MISSING:
        del audit.data[field]
    else:
        audit.data[field] = value
    audit.save()
    assert SecurityContainers(tmp_path, audit.data['run_id']).load() == (None, 'ValueError')
