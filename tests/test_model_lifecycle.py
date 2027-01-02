"""真實程序崩潰與持久化復原，不需 Docker、金鑰或網路。

Real process crashes and durable recovery; no Docker, keys or network needed."""
import json
import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

from scripts.model_smoke import initial_report
from security_harness import supervision
from security_harness.janitor import sweep_stale
from security_harness.supervision import prepare_run, temporary_directory
from security_harness.llm import lifecycle as life
from tests import model_support

ROOT = Path(__file__).resolve().parents[1]


MODEL_BASIC = {"PATH": "/usr/bin", "HOME": "/home/synthetic", "HTTPS_PROXY": "http://proxy.invalid:3128",
               "ALL_PROXY": "socks5://proxy.invalid:1080", "all_proxy": "socks5://proxy.invalid:1080",
               "SSL_CERT_FILE": "/etc/ssl/synthetic.pem"}
GEMINI_SETTINGS = {"GEMINI_MODEL_ID": "gemini-synthetic", "GEMINI_API_KEY": "synthetic-gemini-key"}
BEDROCK_SETTINGS = {"BEDROCK_MODEL_ID": "synthetic-bedrock", "BEDROCK_REGION": "ap-southeast-1",
                    "AWS_CLI_PATH": "/opt/synthetic/aws", "AWS_PROFILE": "synthetic-profile",
                    "AWS_DEFAULT_PROFILE": "synthetic-default", "AWS_CONFIG_FILE": ".state/bedrock/config",
                    "AWS_SHARED_CREDENTIALS_FILE": ".state/bedrock/credentials", "AWS_ACCESS_KEY_ID": "ASIASYNTHETIC",
                    "AWS_SECRET_ACCESS_KEY": "synthetic-secret", "AWS_SESSION_TOKEN": "synthetic-session"}
OTHER_SETTINGS = {"GLM_CHAT_URL": "https://llm.iec.inventec/v1/chat/completions", "GLM_MODEL_ID": "glm",
                  "GLM_API_KEY": "synthetic-glm-key", "LMSTUDIO_BASE_URL": "http://127.0.0.1:1234/v1",
                  "LMSTUDIO_MODEL_ID": "synthetic-local", "DEEPSEEK_API_KEY": "synthetic-deepseek-key",
                  "GH_TOKEN": "synthetic-github-token", "AWS_ROLE_ARN": "arn:aws:iam::123456789012:role/synthetic"}


@pytest.mark.parametrize("providers,expected", [
    (["gemini"], {**MODEL_BASIC, **GEMINI_SETTINGS}),
    (["bedrock", "mock"], {**MODEL_BASIC, **BEDROCK_SETTINGS}),
    (["mock-review-a", "mock-review-b"], MODEL_BASIC),
], ids=["gemini", "bedrock", "mock-only"])
def test_model_worker_receives_only_the_selected_providers_settings(providers, expected):
    # 只給本次選到的供應商設定；GH_TOKEN 與其他供應商金鑰一律不給。 / Only the selected providers' settings: never
    # GH_TOKEN or another provider's key.
    environ = {**MODEL_BASIC, **GEMINI_SETTINGS, **BEDROCK_SETTINGS, **OTHER_SETTINGS}
    assert life.model_worker_environment(environ, providers) == expected


def wait_for(predicate, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    pytest.fail('process fixture did not reach the required state')


def alive(pid):
    try:
        return Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()[0] != 'Z'
    except (FileNotFoundError, ProcessLookupError):
        return False


def test_exit_between_proc_open_and_read(monkeypatch):
    def gone(path):
        raise ProcessLookupError

    monkeypatch.setattr(Path, 'read_text', gone)
    assert not alive(123)


def setup_driver(tmp_path, *, hang=True, timeout=20, pause=None, child_registration=False):
    # 夾具寫出的 pid／run-id 檔一律先寫暫存檔再原子替換：測試看到檔案時內容必已完整，
    # 否則空檔會讓 assert_clean 對零個 pid 判定「全部已結束」而空洞通過。
    # Fixture pid/run-id files are written then atomically renamed, so a visible file is complete; an empty one
    # would let assert_clean pass vacuously over zero pids.
    aws = tmp_path / 'aws-fixture'
    aws.write_text(f'#!{sys.executable}\n' + '''import json,os,signal,subprocess,sys,time
from pathlib import Path
payload=json.loads(Path(sys.argv[sys.argv.index('--cli-input-json')+1].removeprefix('file://')).read_text())
assert payload['messages'][0]['content'][0]['text'].startswith('Reply with exactly')
temp=Path(os.environ['TMPDIR'])/'nested';temp.mkdir();(temp/'owned.tmp').write_text('synthetic')
child=subprocess.Popen([sys.executable,'-c','import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); time.sleep(60)'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
Path('aws-pids.tmp').write_text(str(os.getpid())+' '+str(child.pid));os.replace('aws-pids.tmp','aws-pids')
''' + ('''signal.signal(signal.SIGTERM,signal.SIG_IGN)
time.sleep(60)
''' if hang else '''print(json.dumps({'output':{'message':{'role':'assistant','content':[{'text':'EPSILON_SYNTHETIC_OK'}]}},'stopReason':'end_turn'}))
'''))
    aws.chmod(0o700)
    worker = ROOT / 'scripts/model_worker.py'
    if child_registration:
        worker = tmp_path / 'worker.py'
        worker.write_text(f'''import asyncio,os,sys,time
from pathlib import Path
sys.path.insert(0,{str(ROOT)!r})
from security_harness import supervision
from scripts.model_smoke import run_worker
def paused_register(work,pid,role='child'):
    Path('gated-child.tmp').write_text(str(pid));os.replace('gated-child.tmp','gated-child')
    time.sleep(60)
supervision.register_group=paused_register
raise SystemExit(asyncio.run(run_worker(Path.cwd(),sys.argv[2],sys.argv[4])))
''')
    driver = tmp_path / 'driver.py'
    driver.write_text(f'''import os,sys,time,uuid
from pathlib import Path
sys.path.insert(0,{str(ROOT)!r})
from scripts.model_smoke import initial_report
from security_harness import supervision
from security_harness.llm import lifecycle as life
root=Path.cwd(); run_id=str(uuid.uuid4())
report=initial_report(['bedrock','mock'],run_id)
life.persist(root/'artifacts'/run_id/'report.json',report)
Path('run-id.tmp').write_text(run_id);os.replace('run-id.tmp','run-id')
pause={pause!r}
if pause=='registration':
    def delayed(work,pid,role='child'):
        Path('gated-worker.tmp').write_text(str(pid));os.replace('gated-worker.tmp','gated-worker')
        time.sleep(60)
    supervision.register_group=delayed
if pause=='finish':
    original=life.ModelRun.read
    def delayed(self):
        Path('awaiting-cleanup').touch()
        time.sleep(60)
        return original(self)
    life.ModelRun.read=delayed
data=life.supervise(root,report,[sys.executable,'-I',{str(worker)!r},str(root),run_id,'smoke',life.smoke_plan_digest(report)],{timeout})
raise SystemExit(0 if data['status']=='COMPLETE' else 1)
''')
    env = {**os.environ, 'BEDROCK_MODEL_ID': 'synthetic-profile', 'BEDROCK_REGION': 'ap-southeast-1',
           'AWS_CLI_PATH': str(aws)}
    process = subprocess.Popen([sys.executable, '-I', str(driver)], cwd=tmp_path, env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return process


def report_at(root):
    run_id = (root / 'run-id').read_text()
    return json.loads((root / 'artifacts' / run_id / 'report.json').read_text())


def report_at_run(root, run_id):
    return json.loads((root / 'artifacts' / run_id / 'report.json').read_text())


def assert_clean(root, data):
    assert data['cleanup']['completed']
    assert data['cleanup']['process_group_terminated']
    assert not (root / '.state/runs' / data['run_id']).exists()
    assert not temporary_directory(data['run_id']).exists()
    for name in ('aws-pids', 'gated-child', 'gated-worker'):
        if (root / name).exists():
            wait_for(lambda: all(not alive(int(pid)) for pid in (root / name).read_text().split()))


def teardown_driver(root, parent):
    if parent.poll() is None:
        parent.kill()
        parent.wait(timeout=5)
    sweep_stale(root)


@pytest.mark.parametrize('signum', [signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGKILL])
def test_parent_cancellation_and_sigkill_reap_real_aws_group(tmp_path, signum):
    parent = setup_driver(tmp_path)
    try:
        wait_for(lambda: (tmp_path / 'aws-pids').exists())
        assert report_at(tmp_path)['status'] == 'INCOMPLETE'
        assert sweep_stale(tmp_path) == []  # 不可碰觸仍存活的擁有者。 / Never touch an active owner.
        parent.send_signal(signum)
        parent.wait(timeout=10)
        if signum == signal.SIGKILL:
            assert sweep_stale(tmp_path) == [(tmp_path / 'run-id').read_text()]
        data = report_at(tmp_path)
        assert data['status'] == 'CANCELLED'
        assert data['checks'][0]['status'] == 'CANCELLED'
        assert data['checks'][1]['status'] == 'NOT_RUN'
        assert_clean(tmp_path, data)
        assert sweep_stale(tmp_path) == []
    finally:
        teardown_driver(tmp_path, parent)


def test_worker_stops_its_paid_call_once_its_supervisor_is_killed(tmp_path):
    # supervisor 被 SIGKILL 時無法收尾；worker 必須自行從 lifeline 察覺，不可等到 janitor 回收前都還在發付費呼叫。 /
    # A supervisor killed with SIGKILL cannot finalize; the worker must notice through its lifeline rather than keep
    # making paid calls until a janitor reaps the run.
    parent = setup_driver(tmp_path)
    try:
        wait_for(lambda: (tmp_path / 'aws-pids').exists())
        run_id = (tmp_path / 'run-id').read_text()
        groups = [json.loads(p.read_text()) for p in (tmp_path / '.state/runs' / run_id / 'groups').glob('*.json')]
        worker = next(g for g in groups if g['role'] == 'worker')
        parent.kill()
        parent.wait(timeout=10)
        wait_for(lambda: not alive(worker['pid']))
        wait_for(lambda: all(not alive(int(pid)) for pid in (tmp_path / 'aws-pids').read_text().split()))
        # 第二個 provider 一次呼叫都沒發。 / The second provider was never called.
        assert report_at(tmp_path)['checks'][1]['status'] == 'NOT_RUN'
        assert sweep_stale(tmp_path) == [run_id]
        data = report_at(tmp_path)
        assert data['checks'][0]['status'] == 'CANCELLED' and data['checks'][1]['status'] == 'NOT_RUN'
    finally:
        teardown_driver(tmp_path, parent)

def test_worker_sigkill_cannot_orphan_aws_or_publish_success(tmp_path):
    parent = setup_driver(tmp_path)
    try:
        wait_for(lambda: (tmp_path / 'aws-pids').exists())
        run_id = (tmp_path / 'run-id').read_text()
        groups = [json.loads(p.read_text()) for p in (tmp_path / '.state/runs' / run_id / 'groups').glob('*.json')]
        worker = next(g for g in groups if g['role'] == 'worker')
        os.kill(worker['pid'], signal.SIGKILL)
        assert parent.wait(timeout=10) == 1
        data = report_at(tmp_path)
        assert data['status'] == 'INCOMPLETE' and data['code'] == 'WORKER_FAILED'
        assert data['checks'][0]['status'] == 'ERROR'
        assert_clean(tmp_path, data)
    finally:
        teardown_driver(tmp_path, parent)


def test_total_deadline_kills_term_ignoring_cli_descendant(tmp_path):
    parent = setup_driver(tmp_path, timeout=1.5)
    try:
        assert parent.wait(timeout=10) == 1
        data = report_at(tmp_path)
        assert data['status'] == 'TIMEOUT'
        assert_clean(tmp_path, data)
    finally:
        teardown_driver(tmp_path, parent)


def test_success_is_only_published_after_cleanup(tmp_path):
    parent = setup_driver(tmp_path, hang=False)
    try:
        assert parent.wait(timeout=10) == 0
        data = report_at(tmp_path)
        assert data['status'] == 'COMPLETE' and len(data['calls']) == 2
        assert_clean(tmp_path, data)
    finally:
        teardown_driver(tmp_path, parent)


def test_kill_after_worker_success_never_promotes_pending_success(tmp_path):
    parent = setup_driver(tmp_path, hang=False, pause='finish')
    try:
        wait_for(lambda: (tmp_path / 'awaiting-cleanup').exists())
        assert report_at(tmp_path)['status'] == 'AWAITING_CLEANUP'
        parent.kill(); parent.wait(timeout=5)
        sweep_stale(tmp_path)
        data = report_at(tmp_path)
        assert data['status'] == 'CANCELLED' and 'pending_status' not in data
        assert_clean(tmp_path, data)
    finally:
        teardown_driver(tmp_path, parent)


@pytest.mark.parametrize('child_registration', [False, True])
def test_kill_before_registration_cannot_execute_untracked_child(tmp_path, child_registration):
    parent = setup_driver(tmp_path, pause=None if child_registration else 'registration',
                          child_registration=child_registration)
    try:
        name = 'gated-child' if child_registration else 'gated-worker'
        wait_for(lambda: (tmp_path / name).exists())
        parent.kill(); parent.wait(timeout=5)
        sweep_stale(tmp_path)
        assert not (tmp_path / 'aws-pids').exists()
        data = report_at(tmp_path)
        assert data['status'] == 'CANCELLED'
        assert_clean(tmp_path, data)
    finally:
        teardown_driver(tmp_path, parent)


def stale_fixture(root):
    run_id = str(uuid.uuid4())
    data = initial_report(['mock'], run_id)
    path = root / 'artifacts' / run_id / 'report.json'
    life.persist(path, data)
    work = prepare_run(root, run_id, operation='model-smoke')
    marker = json.loads((work / 'owner.json').read_text())
    marker['boot'] = 'previous-boot'
    life.persist(work / 'owner.json', marker)
    return run_id, path, work


@pytest.mark.parametrize('corruption', ['missing', 'invalid-json', 'wrong-run', 'invalid-records', 'duplicate-key'])
def test_missing_or_corrupt_evidence_recovered_as_cancelled(tmp_path, corruption):
    run_id, path, work = stale_fixture(tmp_path)
    if corruption == 'missing':
        path.unlink()
    elif corruption == 'invalid-json':
        path.write_text('private raw failure must not be copied')
    elif corruption == 'duplicate-key':
        path.write_text(path.read_text().replace('"status": "INCOMPLETE"', '"status": "INCOMPLETE", "status": "COMPLETE"'))
    else:
        data = json.loads(path.read_text())
        data['status'] = 'COMPLETE'
        data['run_id' if corruption == 'wrong-run' else 'checks'] = None
        life.persist(path, data)
    assert sweep_stale(tmp_path) == [run_id]
    data = json.loads(path.read_text())
    assert data['status'] == 'CANCELLED'
    assert data['evidence_error'] == 'EVIDENCE_INVALID'
    assert 'private raw' not in path.read_text()
    assert_clean(tmp_path, data)


def unstoppable(work):
    # 指向別處的登記使群組無法停止；移除即可恢復。 / A registration that points elsewhere keeps the groups from
    # being stopped; removing it repairs the run.
    (work / 'groups').mkdir(exist_ok=True)
    registration = work / 'groups' / '4242.json'
    registration.symlink_to(work / 'owner.json')
    return registration


def test_cleanup_failure_blocks_and_preserves_recovery_inventory(tmp_path):
    run_id, path, work = stale_fixture(tmp_path)
    registration = unstoppable(work)
    with pytest.raises(RuntimeError, match='^stale\\ run\\ cleanup\\ incomplete$'):
        sweep_stale(tmp_path)
    data = json.loads(path.read_text())
    assert data['status'] == 'ERROR' and data['code'] == 'CLEANUP_FAILED'
    assert not data['cleanup']['completed'] and not data['cleanup']['process_group_terminated'] and work.exists()
    assert data['cleanup']['error_type'] == 'ValueError'
    registration.unlink()
    assert sweep_stale(tmp_path) == [run_id]
    assert_clean(tmp_path, json.loads(path.read_text()))


def test_one_unrecoverable_run_does_not_strand_the_others(tmp_path):
    from security_harness.janitor import SweepIncomplete
    runs = sorted([stale_fixture(tmp_path), stale_fixture(tmp_path)])
    (broken, broken_path, broken_work), (healthy, healthy_path, _) = runs  # 依 run ID 順序回收。 / sweep order is by run ID
    registration = unstoppable(broken_work)
    with pytest.raises(SweepIncomplete) as raised:
        sweep_stale(tmp_path)
    assert raised.value.cleaned == [healthy]
    assert raised.value.failures == [{'run_id': broken, 'error_type': 'RuntimeError'}]
    assert 'sensitive' not in str(raised.value.failures)
    assert_clean(tmp_path, json.loads(healthy_path.read_text()))
    assert broken_work.exists() and json.loads(broken_path.read_text())['code'] == 'CLEANUP_FAILED'
    registration.unlink()
    assert sweep_stale(tmp_path) == [broken]
    assert_clean(tmp_path, json.loads(broken_path.read_text()))


@pytest.mark.parametrize('change', ['boot', 'start'])
def test_janitor_does_not_signal_different_boot_or_reused_pid(tmp_path, change):
    run_id, path, work = stale_fixture(tmp_path)
    other = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], start_new_session=True)
    try:
        group = {'pid': other.pid, 'uid': os.getuid(), 'start': supervision.identity(other.pid),
                 'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(), 'role': 'child'}
        group[change] = 'not-the-current-identity'
        life.persist(work / 'groups' / f'{other.pid}.json', group)
        sweep_stale(tmp_path)
        assert other.poll() is None
    finally:
        other.kill(); other.wait(timeout=5)


def test_cleanup_lock_prevents_two_janitors_from_reaping_same_run(tmp_path):
    run_id, path, work = stale_fixture(tmp_path)
    with supervision.cleanup_lock(work) as locked:
        assert locked and sweep_stale(tmp_path) == []
        assert work.exists()
    assert sweep_stale(tmp_path) == [run_id]


def test_supervised_model_worker_gets_only_the_selected_providers_keys(tmp_path, monkeypatch):
    # 經過真的 supervise 與閘門，觀察只選 Gemini 的 run 中 worker 實際收到的環境。 / Through the real supervise and the
    # gate, observe what the worker of a Gemini-only run actually receives.
    monkeypatch.setenv('GEMINI_API_KEY', 'synthetic-gemini-key')
    monkeypatch.setenv('GLM_API_KEY', 'synthetic-glm-key')
    monkeypatch.setenv('GH_TOKEN', 'synthetic-github-token')
    run_id = str(uuid.uuid4())
    report = initial_report(['gemini'], run_id)
    life.persist(tmp_path / 'artifacts' / run_id / 'report.json', report)
    command = [sys.executable, '-c',
               'import json,os; from pathlib import Path; Path("worker-env.json").write_text(json.dumps(dict(os.environ)))']
    data = life.supervise(tmp_path, report, command, 10)
    seen = json.loads((tmp_path / 'worker-env.json').read_text())
    assert seen['GEMINI_API_KEY'] == 'synthetic-gemini-key'
    assert seen['TMPDIR'] == f'/tmp/epsilon-run-{os.getuid()}-{run_id}'
    assert 'GLM_API_KEY' not in seen and 'GH_TOKEN' not in seen
    assert_clean(tmp_path, data)


def test_smoke_worker_with_another_plan_exits_without_touching_the_report(tmp_path):
    run_id = str(uuid.uuid4())
    report = initial_report(['mock'], run_id)
    path = tmp_path / 'artifacts' / run_id / 'report.json'
    life.persist(path, report)
    before = path.read_bytes()
    result = subprocess.run([sys.executable, '-I', str(ROOT / 'scripts/model_worker.py'), str(tmp_path), run_id,
                             'smoke', '0' * 64], capture_output=True, timeout=30)
    assert result.returncode == 2, result.stderr
    assert path.read_bytes() == before


def test_smoke_worker_spends_within_the_planned_limits(tmp_path):
    # 計畫只預留 128 個詞元，fixture 一次要 256 個：worker 必須照計畫拒絕，而不是自行重算限額。 / The plan reserves
    # 128 tokens and the fixture needs 256 per call: the worker must refuse by the plan, not recompute its limits.
    run_id = str(uuid.uuid4())
    report = initial_report(['mock'], run_id)
    report['limits']['reserved_output_tokens'] = 128
    life.persist(tmp_path / 'artifacts' / run_id / 'report.json', report)
    data = life.supervise(tmp_path, report, [sys.executable, '-I', str(ROOT / 'scripts/model_worker.py'),
                                           str(tmp_path), run_id, 'smoke', life.smoke_plan_digest(report)], 10)
    assert data['status'] == 'INCOMPLETE'
    assert [(c['status'], c['code']) for c in data['checks']] == [('ERROR', 'BUDGET_EXHAUSTED')]
    assert_clean(tmp_path, data)


@pytest.mark.parametrize('tampered', [False, True])
def test_smoke_report_that_changes_the_plan_is_not_accepted(tmp_path, tampered):
    import asyncio
    from scripts.model_smoke import run_worker
    run_id = str(uuid.uuid4())
    report = initial_report(['mock'], run_id)
    path = tmp_path / 'artifacts' / run_id / 'report.json'
    life.persist(path, report)
    prepare_run(tmp_path, run_id, operation='model-smoke')
    assert asyncio.run(run_worker(tmp_path, run_id, life.smoke_plan_digest(report))) == 0
    if tampered:
        changed = json.loads(path.read_text())
        changed['started_at'] = '2000-01-01T00:00:00+00:00'
        life.persist(path, changed)
    data = model_support.finish(tmp_path, run_id, providers=['mock'], returncode=0, expected_report=report)
    expected = ('INCOMPLETE', 'EVALUATION_INVALID') if tampered else ('COMPLETE', None)
    assert (data['status'], data['code']) == expected


def test_worker_that_refuses_the_plan_is_recorded_as_invalid(tmp_path):
    run_id = str(uuid.uuid4())
    report = initial_report(['mock'], run_id)
    life.persist(tmp_path / 'artifacts' / run_id / 'report.json', report)
    data = life.supervise(tmp_path, report, [sys.executable, '-c', 'raise SystemExit(2)'], 10)
    assert (data['status'], data['code']) == ('INCOMPLETE', 'EVALUATION_INVALID')
    assert_clean(tmp_path, data)


def test_cancelled_run_never_publishes_a_complete_cleanup_handoff(tmp_path):
    # 收尾期間的訊號如何變成 CANCELLED 由 test_supervision 驗證；這裡驗證角色不會把它發布成 COMPLETE。 / How a
    # signal during finalization becomes CANCELLED is covered in test_supervision; here the role must not publish
    # it as COMPLETE.
    import asyncio
    from scripts.model_smoke import run_worker
    run_id = str(uuid.uuid4())
    report = initial_report(['mock'], run_id)
    life.persist(tmp_path / 'artifacts' / run_id / 'report.json', report)
    prepare_run(tmp_path, run_id, operation='model-smoke')
    assert asyncio.run(run_worker(tmp_path, run_id, life.smoke_plan_digest(report))) == 0
    assert report_at_run(tmp_path, run_id)['status'] == 'AWAITING_CLEANUP'
    data = model_support.finish(tmp_path, run_id, providers=['mock'], returncode=0, stop='CANCELLED', expected_report=report)
    assert data['status'] == 'CANCELLED' and 'pending_status' not in data
    assert_clean(tmp_path, data)


def test_worker_wait_timeout_still_finalizes_evidence(tmp_path, monkeypatch):
    # 先前 reap 逾時會在 finish 前逸出，留下 AWAITING_CLEANUP / A reap timeout used to escape before finish(), leaving AWAITING_CLEANUP evidence
    # 以及尚未還原的訊號處理器。 / and the signal handlers installed.
    run_id = str(uuid.uuid4())
    report = initial_report(['mock'], run_id)
    life.persist(tmp_path / 'artifacts' / run_id / 'report.json', report)
    original_wait = subprocess.Popen.wait
    raised = []
    def stubborn(self, timeout=None):
        if not raised and timeout == 5:
            raised.append(True)
            raise subprocess.TimeoutExpired(self.args, timeout)
        return original_wait(self, timeout=timeout)
    monkeypatch.setattr(subprocess.Popen, 'wait', stubborn)
    handler = signal.getsignal(signal.SIGTERM)
    data = life.supervise(tmp_path, report, [sys.executable, '-I', str(ROOT / 'scripts/model_worker.py'),
                                           str(tmp_path), run_id, 'smoke', life.smoke_plan_digest(report)], 10)
    assert raised and data['status'] not in ('COMPLETE', 'AWAITING_CLEANUP') and 'pending_status' not in data
    assert signal.getsignal(signal.SIGTERM) is handler
    assert_clean(tmp_path, data)


@pytest.mark.parametrize('deadline', [0, -1, True, float('nan'), float('inf'), 131])
def test_invalid_supervisor_deadline_never_launches(tmp_path, deadline):
    report = initial_report(['mock'], str(uuid.uuid4()))
    with pytest.raises(ValueError, match='^invalid\\ supervisor\\ deadline$'):
        life.supervise(tmp_path, report, ['must-not-execute'], deadline)
    assert not (tmp_path / '.state').exists()


@pytest.mark.parametrize('mutation', ['empty', 'missing-call', 'wrong-exit', 'direct-complete'])
def test_forged_completion_is_not_accepted(mutation):
    data = initial_report(['mock'], str(uuid.uuid4()))
    data.update(status='AWAITING_CLEANUP', pending_status='COMPLETE',
                checks=[{'provider': 'mock', 'status': 'SUCCESS'}],
                calls=[{'provider': 'mock', 'status': 'SUCCESS'}])
    code, providers = 0, ['mock']
    if mutation == 'empty':
        data.update(providers=[], checks=[], calls=[]); providers=[]
    elif mutation == 'missing-call':
        data['calls'] = []
    elif mutation == 'wrong-exit':
        code = -9
    else:
        data['status'] = 'COMPLETE'
    assert not life.complete_worker_report(data, providers, code)


def test_smoke_worker_refuses_to_call_when_the_model_implementation_changed_after_planning(tmp_path, monkeypatch):
    # 先前 smoke worker 不核對實作雜湊，計畫後被改的模型程式仍會照樣發出呼叫。 / The smoke worker used not to check the
    # implementation digest, so model code changed after planning would still make calls.
    import asyncio
    import scripts.model_smoke as smoke
    from security_harness.llm import config
    run_id = str(uuid.uuid4())
    report = initial_report(['mock'], run_id)
    path = tmp_path / 'artifacts' / run_id / 'report.json'
    life.persist(path, report)
    prepare_run(tmp_path, run_id, operation='model-smoke')
    monkeypatch.setattr(config, 'implementation_digest', lambda: '0' * 64)
    asyncio.run(smoke.run_worker(tmp_path, run_id, life.smoke_plan_digest(report)))
    data = json.loads(path.read_text())
    assert data['calls'] == [] and [(c['status'], c['code']) for c in data['checks']] == [('ERROR', 'CONFIGURATION')]


def test_deepened_model_run_handle_and_script_import_boundaries(tmp_path):
    # 深化後的 ModelRun 統一處理 smoke 與盲審的計畫封存、額外輸出副本、同程序 worker、跨模式防護與收尾。 / The deepened
    # ModelRun handle unifies smoke and blind-review archiving, extra output copies, in-process execution, cross-mode
    # protection and finalization.
    import asyncio
    smoke_run = life.plan_smoke(['mock'], root=tmp_path)
    smoke_data = smoke_run.collect()
    assert smoke_data['status'] == 'COMPLETE' and 'canonical_report' not in smoke_data
    assert (smoke_run.path.parent / 'inputs/model-roe.json').is_file()
    extra = tmp_path / 'extra.json'
    extra_run = life.plan_smoke(['mock'], root=tmp_path).record(extra_output=extra)
    extra_data = extra_run.collect()
    assert extra_data['canonical_report'] == str(extra_run.path)
    assert json.loads(extra.read_text(encoding='utf-8'))['status'] == 'COMPLETE'
    review_run = life.plan_review(['mock-review-a', 'mock-review-b'], ['B01'], root=tmp_path)
    review_data = review_run.collect()
    assert review_data['status'] == 'COMPLETE' and review_data['analysis'] is not None
    assert asyncio.run(life.run_worker(tmp_path, review_run.run_id, review_run.digest, mode='smoke')) == 2


def test_worker_drops_a_pending_decision_planted_on_disk(tmp_path, monkeypatch):
    """pending_status 不在計畫摘要內：磁碟上預先放好 COMPLETE 時，worker 必須丟掉它，判定只由這次執行寫入。

    pending_status is outside the plan digest: a COMPLETE planted on disk must be dropped, so only this run writes
    the decision."""
    import asyncio
    import scripts.model_smoke as smoke
    from security_harness.llm import config
    run_id = str(uuid.uuid4())
    report = initial_report(['mock'], run_id)
    path = tmp_path / 'artifacts' / run_id / 'report.json'
    life.persist(path, {**report, 'pending_status': 'COMPLETE'})
    prepare_run(tmp_path, run_id, operation='model-smoke')
    # 計畫後實作被改：這次執行的檢查全部是 ERROR。 / The implementation changed after planning, so every check of this
    # run is an ERROR.
    monkeypatch.setattr(config, 'implementation_digest', lambda: '0' * 64)
    code = asyncio.run(smoke.run_worker(tmp_path, run_id, life.smoke_plan_digest(report)))
    data = json.loads(path.read_text())
    assert [(c['status'], c['code']) for c in data['checks']] == [('ERROR', 'CONFIGURATION')]
    assert (code, data['status'], data['pending_status']) == (1, 'AWAITING_CLEANUP', 'INCOMPLETE')


@pytest.mark.parametrize('field,value', [('schema_version', 2), ('task', 'smoke'), ('task', None)])
def test_blind_review_plan_digest_binds_the_schema_version_and_the_task(field, value):
    """盲審計畫摘要綁定 schema_version 與 task：改寫磁碟上的版本或任務會讓摘要不符，worker 不發任何呼叫。

    The blind-review plan digest binds schema_version and task: rewriting either on disk changes the digest, so the
    worker makes no call."""
    from security_harness.llm import benchmark as bench, benchmark_runner as runner
    report = runner.initial_report(['mock-review-a'], list(bench.SUITES['injection'])[:1], str(uuid.uuid4()))
    assert report['task'] == 'blind-review' and report[field] != value
    assert {'schema_version', 'task'} <= set(life.BLIND_REVIEW_IMMUTABLE)
    assert life.plan_digest({**report, field: value}) != life.plan_digest(report)



@pytest.mark.parametrize('planted', [
    {'status': 'ERROR', 'code': 'TIMEOUT'},
    {'status': 'CANCELLED', 'code': None},
    {'status': 'SUCCESS', 'code': None, 'review': {'verdict': 'SAFE'}, 'call_id': 'planted'},
    {'provider': 'mock-review-b'},
])
def test_blind_review_worker_runs_checks_marked_finished_on_disk(tmp_path, planted):
    """檢查的狀態、結果與供應商不在計畫摘要內：磁碟上預先把某筆檢查標成已結束（或改掉供應商），worker 仍照計畫執行每一筆，
    不會因此少呼叫、藏掉某個案例。

    A check's status, result and provider are outside the plan digest: with one check marked finished on disk
    beforehand (or its provider changed), the worker still runs every planned check, so no call is skipped and no case
    hidden."""
    run = life.plan_review(['mock-review-a'], ['B01', 'B02'], root=tmp_path).record()
    report = json.loads(run.path.read_text())
    assert [c['status'] for c in report['checks']] == ['NOT_RUN', 'NOT_RUN']
    report['checks'][0].update(planted)
    life.persist(run.path, report)
    assert life.plan_digest(report) == run.digest
    code = run.run_worker()
    data = json.loads(run.path.read_text())
    assert [(c['provider'], c['case_id'], c['review_id']) for c in data['checks']] == [
        (p['provider'], p['case_id'], p['review_id']) for p in report['plan']]
    assert [c['status'] for c in data['checks']] == ['SUCCESS', 'SUCCESS'] and len(data['calls']) == 2
    assert [c['call_id'] for c in data['checks']] == [c['call_id'] for c in data['calls']]
    assert (code, run.finish(returncode=code)['status']) == (0, 'COMPLETE')
