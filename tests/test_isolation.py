import shutil
import subprocess
import json
import socket
from pathlib import Path

import pytest
from security_harness.isolation import run_isolated
from security_harness import isolation

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.integration
def test_external_oracle_rejects_defect_and_accepts_fixed():
    vulnerable = run_isolated(ROOT, "vulnerable")
    fixed = run_isolated(ROOT, "fixed")
    contract = json.loads((ROOT / "security/policy.json").read_text())["gate_contracts"]["AUTH"]
    assert len(vulnerable["cases"]) == len(fixed["cases"]) == len(contract["case_ids"])
    assert {c["case"] for c in vulnerable["cases"] if not c["passed"]} == set(contract["seeded_defect_case_ids"])
    assert all(c["passed"] for c in fixed["cases"])
    assert fixed["isolation"]["network"] == "none"
    assert fixed["isolation"]["user"] == "10001:10001"
    assert "/run/http" not in fixed["isolation"]["mount_destinations"]
    assert fixed["isolation"]["candidate_lock_sha256"] == fixed["isolation"]["runtime_lock_sha256"]


@pytest.mark.integration
def test_candidate_cannot_access_oracle_socket_credentials_or_egress(tmp_path):
    shutil.copytree(ROOT / "fixture_app", tmp_path / "fixture_app", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copyfile(ROOT / "requirements.lock", tmp_path / "requirements.lock")
    # 這些斷言在真實候選容器匯入時執行。 / These assertions run in the actual candidate container during import.
    (tmp_path / "fixture_app/__init__.py").write_text('''
import importlib.util
import os
import socket
from pathlib import Path
assert importlib.util.find_spec("security_harness") is None
assert not Path("/var/run/docker.sock").exists()
assert not Path("/artifacts").exists()
assert not os.environ.get("GITHUB_TOKEN")
assert not os.environ.get("HTTPS_PROXY")
for name in ("/opt/epsilon/server.py", "/candidate/fixture_app/app.py"):
    try:
        with open(name, "a") as stream:
            stream.write("modified")
    except OSError:
        pass
    else:
        raise AssertionError("candidate could modify readonly input")
try:
    socket.create_connection(("203.0.113.1", 9), timeout=0.2)
except OSError:
    pass
else:
    raise AssertionError("candidate has IP egress")
''')
    result = run_isolated(tmp_path)
    assert all(c["passed"] for c in result["cases"])


def test_candidate_dependency_change_refused_before_container_start(tmp_path, monkeypatch):
    from security_harness import runtime_images
    baseline = tmp_path / "baseline"
    baseline.mkdir()
    for name in runtime_images.INPUTS:
        target = baseline / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    tools = json.loads((baseline / "security/tools.lock.json").read_text())
    runtime = {**runtime_images.runtime_digests(baseline), "image_id": "sha256:" + "a"*64,
               "database_image_id": "sha256:" + "b"*64, "base_image": tools["python_runtime"]["image"],
               "database_base_image": tools["postgres"]["image"]}
    (baseline / ".state").mkdir()
    (baseline / ".state/runtime-image.json").write_text(json.dumps(runtime))
    candidate = tmp_path / "candidate"
    candidate.mkdir()
    (candidate / "requirements.lock").write_text("changed dependency lock")
    monkeypatch.setattr(isolation, "ROOT", baseline)
    def forbidden(*a, **kw):
        pytest.fail("mismatched dependency must not start a container")
    monkeypatch.setattr(isolation, "docker", forbidden)
    with pytest.raises(ValueError, match="candidate lock differs"):
        run_isolated(candidate)


@pytest.mark.integration
def test_candidate_socket_symlink_never_connects_host_endpoint(tmp_path):
    candidate = tmp_path / "candidate"
    shutil.copytree(ROOT / "fixture_app", candidate / "fixture_app", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copyfile(ROOT / "requirements.lock", candidate / "requirements.lock")
    # 此路徑只存在 host，不掛入候選容器。 / This path is present only on the host, never mounted into the candidate.
    target = tmp_path / "host.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(target))
        listener.listen(1)
        listener.settimeout(0.1)
        app = candidate / "fixture_app/app.py"
        source = app.read_text()
        source = source.replace('    def health():\n',
            '    def health():\n'
            '        endpoint = Path("/tmp/epsilon-http.sock")\n'
            '        endpoint.unlink()\n'
            f'        endpoint.symlink_to({str(target)!r})\n')
        app.write_text(source)
        with pytest.raises(RuntimeError, match="container HTTP request failed"):
            run_isolated(candidate)
        with pytest.raises(socket.timeout, match='^timed\\ out$'):
            listener.accept()


def inspected(**host_overrides):
    """合成 docker inspect 結果，對應 run_flags 實際套用的值。 / Synthetic docker inspect data matching run_flags."""
    from security_harness import isolation
    host = {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False, "CapDrop": ["ALL"], "CapAdd": None,
            "SecurityOpt": ["no-new-privileges"], "Memory": isolation.MEMORY_BYTES,
            "MemorySwap": isolation.MEMORY_BYTES, "PidsLimit": isolation.PIDS_LIMIT, "NanoCpus": 1_000_000_000,
            "Ulimits": [{"Name": "nofile", "Soft": isolation.NOFILE_LIMIT, "Hard": isolation.NOFILE_LIMIT}],
            "PidMode": "", "IpcMode": "private", "UsernsMode": "", "CgroupnsMode": "private", "Devices": [],
            "Runtime": "runc", "Tmpfs": {"/tmp": "rw,size=16m"}}
    host.update(host_overrides)
    return {"HostConfig": host, "Config": {"User": "10001:10001", "Image": "ref"}, "Image": "sha256:" + "a" * 64,
            "State": {"Status": "created"},
            "Mounts": [{"Type": "bind", "Source": "/w/candidate", "Destination": "/candidate", "RW": False}]}


EXPECTED_MOUNTS = [("bind", "/w/candidate", "/candidate", False)]


def test_verified_container_records_every_checked_control():
    from security_harness.isolation import verify_container
    evidence = verify_container(inspected(), user="10001:10001", image_id="sha256:" + "a" * 64, image_ref="ref",
                                mounts=EXPECTED_MOUNTS, tmpfs={"/tmp": "rw,size=16m"})
    assert evidence["network"] == "none" and evidence["mount_destinations"] == ["/candidate"]
    assert set(evidence["verified"]) == {"network", "readonly_root", "privileged", "cap_drop", "no_new_privileges",
                                         "memory", "pids", "cpus", "nofile", "user", "image", "not_started",
                                         "namespaces", "devices", "runtime", "mounts", "tmpfs"}



def test_isolation_the_worker_records_satisfies_the_gate_contract():
    # 判定與 publisher 依 ISOLATION_CHECKS 驗證 AUTH 證據；verify_container 多核對或少核對一項都會讓真實執行一律 BLOCK。 /
    # The decision and the publisher check AUTH evidence against ISOLATION_CHECKS; a control verify_container adds or
    # drops would make every real run BLOCK.
    from security_harness.isolation import verify_container
    from security_harness.results import validate_isolation
    database = inspected()
    database["Config"]["User"] = "70:70"
    evidence = {**verify_container(inspected(), user="10001:10001", image_id="sha256:" + "a" * 64,
                                   mounts=EXPECTED_MOUNTS, tmpfs={"/tmp": "rw,size=16m"}),
                "database": verify_container(database, user="70:70", image_ref="ref", mounts=EXPECTED_MOUNTS,
                                             tmpfs={"/tmp": "rw,size=16m"}),
                "candidate_lock_sha256": "b" * 64, "runtime_lock_sha256": "b" * 64, "bridge_attempts": 2}
    validate_isolation(evidence)

@pytest.mark.parametrize("override,field", [
    ({"NetworkMode": "bridge"}, "network"), ({"ReadonlyRootfs": False}, "readonly_root"),
    ({"Privileged": True}, "privileged"), ({"CapDrop": []}, "cap_drop"), ({"CapAdd": ["NET_RAW"]}, "cap_drop"),
    ({"SecurityOpt": []}, "no_new_privileges"), ({"Memory": 0}, "memory"), ({"MemorySwap": -1}, "memory"),
    ({"PidsLimit": None}, "pids"), ({"NanoCpus": 0}, "cpus"), ({"Ulimits": None}, "nofile"),
    ({"PidMode": "host"}, "namespaces"), ({"IpcMode": "host"}, "namespaces"), ({"UsernsMode": "host"}, "namespaces"),
    ({"CgroupnsMode": "host"}, "namespaces"), ({"Devices": [{"PathOnHost": "/dev/kmsg"}]}, "devices"),
    ({"Runtime": "other"}, "runtime"), ({"Tmpfs": {"/tmp": "rw,exec"}}, "tmpfs"),
])
def test_any_weakened_isolation_control_is_refused(override, field):
    from security_harness.isolation import verify_container
    with pytest.raises(RuntimeError, match=f"mismatch: {field}"):
        verify_container(inspected(**override), user="10001:10001", tmpfs={"/tmp": "rw,size=16m"})


@pytest.mark.parametrize("mount,expected", [
    ({"RW": True}, EXPECTED_MOUNTS),  # 唯讀掛載被改成可寫。 / A read-only mount became writable.
    ({"Source": "/host"}, EXPECTED_MOUNTS),  # 掛到別的 host 路徑。 / A different host path is mounted.
    ({}, EXPECTED_MOUNTS + [("bind", "/w/extra", "/extra", False)]),  # 少一個預期掛載。 / An expected mount is missing.
])
def test_unexpected_mounts_are_refused(mount, expected):
    from security_harness.isolation import verify_container
    data = inspected()
    data["Mounts"][0].update(mount)
    with pytest.raises(RuntimeError, match="mismatch: mounts$"):
        verify_container(data, user="10001:10001", mounts=expected)


def test_started_container_is_refused():
    # 只在 create 後、start 前核對；已啟動代表候選程式可能已在未核對的設定下執行。 / Verify only between create
    # and start: a started container may already have run candidate code under unverified settings.
    from security_harness.isolation import verify_container
    data = inspected()
    data["State"]["Status"] = "running"
    with pytest.raises(RuntimeError, match="mismatch: not_started$"):
        verify_container(data, user="10001:10001")


def test_evaluation_creates_containers_without_starting_them():
    from security_harness.isolation import run_flags
    assert run_flags("n", "a" * 32, "create")[:2] == ["create", "--pull=never"]
    assert run_flags("n", "a" * 32, "run")[:2] == ["run", "--detach"]
    with pytest.raises(ValueError, match="^invalid docker verb$"):
        run_flags("n", "a" * 32, "exec")


def test_container_flags_require_an_explicit_docker_verb():
    """呼叫端必須明示 create 或 run：預設成 run 會讓新呼叫端跳過「先核對再啟動」。

    Callers must name create or run: a run default would let a new caller skip verify-before-start."""
    from security_harness.isolation import run_flags
    with pytest.raises(TypeError):
        run_flags("n", "a" * 32)


@pytest.mark.parametrize("kwargs,field", [
    ({"user": "0:0"}, "user"),
    ({"user": "10001:10001", "image_id": "sha256:" + "b" * 64}, "image"),
    ({"user": "10001:10001", "image_ref": "other"}, "image"),
])
def test_wrong_user_or_image_is_refused(kwargs, field):
    from security_harness.isolation import verify_container
    with pytest.raises(RuntimeError, match=f"mismatch: {field}"):
        verify_container(inspected(), **kwargs)


def test_runtime_image_lock_drops_only_test_tooling_and_keeps_hashes():
    from scripts.build_runtime import TEST_ONLY, runtime_requirements
    from security_harness.preflight import parse_lock
    source = (ROOT / "requirements.lock").read_text()
    text, excluded = runtime_requirements(source)
    assert excluded == sorted(TEST_ONLY)
    approved = {r["name"]: r for r in parse_lock(ROOT / "requirements.lock")}
    path = ROOT / ".state" / "runtime-lock-test.txt"
    try:
        path.write_text(text)
        kept = {r["name"]: r for r in parse_lock(path)}
    finally:
        path.unlink(missing_ok=True)
    assert set(kept) == set(approved) - TEST_ONLY
    assert all(kept[n]["version"] == approved[n]["version"] and kept[n]["hashes"] == approved[n]["hashes"] for n in kept)


def test_runtime_image_lock_refuses_a_changed_test_tool_set():
    from scripts.build_runtime import runtime_requirements
    source = (ROOT / "requirements.lock").read_text()
    without_pytest = "\n".join(l for l in source.split("\n") if not l.startswith("pytest=="))
    with pytest.raises(ValueError, match="test-only"):
        runtime_requirements(without_pytest)


def retried(monkeypatch, outcomes):
    """以預先安排的結果取代單輪評估，回傳呼叫紀錄。 / Replace the single evaluation with scripted outcomes; return the calls."""
    calls = []

    def once(candidate, variant, run_id, limit=None):
        calls.append((candidate, variant, run_id))
        outcome = outcomes[len(calls) - 1]
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(isolation, "_run_once", once)
    return calls


def test_bridge_deadline_repeats_the_whole_evaluation_once(monkeypatch):
    calls = retried(monkeypatch, [isolation.DeadlineExceeded("late"), {"cases": ["second"], "isolation": {"network": "none"}}])
    result = isolation.run_isolated(ROOT, "fixed", "a" * 32)
    assert calls == [(ROOT, "fixed", "a" * 32)] * 2
    assert result == {"cases": ["second"], "isolation": {"network": "none", "bridge_attempts": 2}}


def test_first_evaluation_that_finishes_is_not_repeated(monkeypatch):
    calls = retried(monkeypatch, [{"cases": [], "isolation": {}}])
    assert isolation.run_isolated(ROOT)["isolation"] == {"bridge_attempts": 1}
    assert calls == [(ROOT, "fixed", None)]


def test_second_bridge_deadline_is_not_retried_again(monkeypatch):
    calls = retried(monkeypatch, [isolation.DeadlineExceeded("first"), isolation.DeadlineExceeded("second")])
    with pytest.raises(isolation.DeadlineExceeded, match="^second$"):
        isolation.run_isolated(ROOT)
    assert len(calls) == 2


@pytest.mark.parametrize("error", [RuntimeError("isolated resource cleanup failed"), ValueError("mismatch"),
                                   TimeoutError("other timeout"), subprocess.TimeoutExpired(["docker"], 1)])
def test_only_a_bridge_deadline_is_retried(monkeypatch, error):
    # 清理失敗、契約不符與其他逾時都不重跑。 / Cleanup failures, contract mismatches and other timeouts are not repeated.
    calls = retried(monkeypatch, [error, {"cases": [], "isolation": {}}])
    with pytest.raises(type(error)):
        isolation.run_isolated(ROOT)
    assert len(calls) == 1


def test_one_evaluation_and_the_reserve_fit_inside_the_worker_deadline():
    # 第二輪是否放得下由執行當下的剩餘預算決定，不再假設建置時間可以忽略。 / Whether a second attempt fits is decided by
    # the budget left at run time; setup time is no longer assumed to be negligible.
    roe = json.loads((ROOT / "security/roe.json").read_text())
    assert isolation.EVALUATION_SECONDS + isolation.BUDGET_RESERVE_SECONDS < roe["max_seconds"]


class Clock:
    """假的 monotonic 時鐘：每輪評估依安排推進秒數，並記錄收到的期限。 / A fake monotonic clock: each evaluation advances
    it by a scripted number of seconds and records the limit it was given."""

    def __init__(self, monkeypatch, outcomes):
        self.now, self.limits, self.outcomes = 1000.0, [], list(outcomes)
        monkeypatch.setattr(isolation.time, "monotonic", lambda: self.now)
        monkeypatch.setattr(isolation, "_run_once", self.once)

    def once(self, candidate, variant, run_id, limit=None):
        self.limits.append(limit)
        seconds, outcome = self.outcomes.pop(0)
        self.now += seconds
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def test_budget_caps_each_evaluation_before_the_outer_timeout(monkeypatch):
    clock = Clock(monkeypatch, [(5, {"cases": [], "isolation": {}})])
    assert isolation.run_isolated(ROOT, budget=120)["isolation"] == {"bridge_attempts": 1}
    assert clock.limits == [1000.0 + 120 - isolation.BUDGET_RESERVE_SECONDS]


def test_repeat_runs_when_the_remaining_budget_covers_another_attempt(monkeypatch):
    clock = Clock(monkeypatch, [(30, isolation.DeadlineExceeded("late")), (30, {"cases": [], "isolation": {}})])
    assert isolation.run_isolated(ROOT, budget=120)["isolation"] == {"bridge_attempts": 2}
    assert len(clock.limits) == 2 and clock.limits[0] == clock.limits[1]


def test_repeat_is_skipped_when_the_remaining_budget_is_shorter_than_the_first_attempt(monkeypatch):
    # 慢速 daemon 上第一輪連建置用掉 60 秒，剩下 50 秒放不下同樣長的一輪：直接回報逾時，不讓外層逾時截斷第二輪。 /
    # On a slow daemon the first attempt takes 60 seconds with setup; the 50 seconds left cannot hold another, so the
    # deadline is reported instead of letting the outer timeout cut a second attempt short.
    clock = Clock(monkeypatch, [(60, isolation.DeadlineExceeded("first")), (1, {"cases": [], "isolation": {}})])
    with pytest.raises(isolation.DeadlineExceeded, match="^first$"):
        isolation.run_isolated(ROOT, budget=120)
    assert len(clock.limits) == 1


def test_without_a_budget_the_repeat_is_unconditional(monkeypatch):
    clock = Clock(monkeypatch, [(500, isolation.DeadlineExceeded("late")), (1, {"cases": [], "isolation": {}})])
    assert isolation.run_isolated(ROOT)["isolation"] == {"bridge_attempts": 2}
    assert clock.limits == [None, None]


@pytest.mark.parametrize("budget", [isolation.BUDGET_RESERVE_SECONDS, 0, -1, True, "120", float("nan")])
def test_invalid_budget_is_rejected_before_any_evaluation(monkeypatch, budget):
    clock = Clock(monkeypatch, [])
    with pytest.raises(ValueError, match="^invalid isolation budget$"):
        isolation.run_isolated(ROOT, budget=budget)
    assert clock.limits == []


class Sessions:
    """假的 oracle 連線：每次查詢回傳下一輪的候選連線清單。 / A fake oracle connection: each query returns the next
    round of candidate sessions."""

    def __init__(self, rounds):
        self.rounds, self.queries, self.commits = list(rounds), [], 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def execute(self, query, parameters):
        self.queries.append((query, parameters))
        rows = self.rounds.pop(0) if len(self.rounds) > 1 else self.rounds[0]
        return type("Result", (), {"fetchall": lambda self: rows})()

    def commit(self):
        self.commits += 1


def stop_with(rounds, **kwargs):
    from security_harness.isolation import stop_candidate
    conn, order = Sessions(rounds), []
    result = stop_candidate(lambda: order.append("kill"), "dsn", "epsilon_0123456789abcdef",
                            connect=lambda dsn, schema: order.append((dsn, schema)) or conn, **kwargs)
    return result, conn, order


def test_stopping_the_candidate_kills_it_before_ending_its_database_sessions():
    result, conn, order = stop_with([[]])
    assert result is False and order == ["kill", ("dsn", "epsilon_0123456789abcdef")]
    assert len(conn.queries) == 1 and conn.queries[0][1] == ("epsilon_app",)
    assert "pg_terminate_backend(pid)" in conn.queries[0][0] and "usename = %s" in conn.queries[0][0]


@pytest.mark.parametrize("state,busy", [("idle", False), ("active", True), ("idle in transaction", True),
                                        ("fastpath function call", True), (None, True)])
def test_a_statement_still_running_at_the_stop_is_reported(state, busy):
    result, conn, _ = stop_with([[{"pid": 7, "state": state, "ended": True}], []])
    assert result is busy
    # 每輪都結束交易，否則下一輪讀到的是同一份連線狀態快照。 / Every round ends its transaction, or the next one
    # would read the same snapshot of session state.
    assert len(conn.queries) == 2 and conn.commits == 2


def test_busy_is_remembered_after_the_sessions_are_gone():
    result, _, _ = stop_with([[{"pid": 7, "state": "active", "ended": True}],
                              [{"pid": 7, "state": "idle", "ended": True}], []])
    assert result is True


def test_sessions_that_never_end_block_the_evaluation():
    conn = Sessions([[{"pid": 7, "state": "active", "ended": False}]])
    from security_harness.isolation import stop_candidate
    with pytest.raises(RuntimeError, match="^candidate database sessions did not end$"):
        stop_candidate(lambda: None, "dsn", "epsilon_0123456789abcdef", connect=lambda dsn, schema: conn,
                       rounds=3, pause=0)
    assert len(conn.queries) == 3 and conn.commits == 3


def test_the_session_wait_is_bounded_to_about_five_seconds():
    from security_harness import isolation
    assert isolation.SESSION_END_ROUNDS == 100
    defaults = isolation.stop_candidate.__defaults__
    assert defaults == (isolation.connect, 100, 0.05)


def test_fixture_database_encapsulates_role_snapshot_restore_and_session_sql():
    from security_harness import fixture_database

    class FakeCursor:
        def __init__(self, log):
            self.log = log

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def executemany(self, query, params):
            self.log.append((query, list(params)))

        def fetchall(self):
            return []

    class FakeConn:
        def __init__(self):
            self.log = []

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, query, params=None):
            self.log.append((str(query), params))
            return FakeCursor(self.log)

        def cursor(self):
            return FakeCursor(self.log)

    conn = FakeConn()
    db = fixture_database.FixtureDatabase("dsn", "epsilon_0123456789abcdef", {"alice": "pw"},
                                          connect=lambda dsn, schema: conn)
    password = db.provision_candidate_role()
    assert len(password) == 48
    assert any("CREATE ROLE epsilon_app LOGIN PASSWORD" in q for q, _ in conn.log)
    state = db.snapshot()
    assert set(state) == {"users", "items", "sessions"}
    db.restore({"users": [], "items": fixture_database.seeded_items(), "sessions": []})
    db.insert_session({"token_hash": "h", "user_id": "alice", "expires_at": "2026-01-01T00:00:00Z"})
    assert conn.log[-1] == ("INSERT INTO sessions VALUES (%s,%s,%s)", ("h", "alice", "2026-01-01T00:00:00Z"))


def test_database_identity_matches_alpine_postgres():
    from security_harness.results import DATABASE_USER, DATABASE_TMPFS
    assert DATABASE_USER == "70:70"
    assert DATABASE_TMPFS == "rw,uid=70,gid=70"


def test_runtime_bootstrap_only_accepts_pinned_installer(tmp_path):
    from scripts.bootstrap import verify_build_lock
    from security_harness.preflight import parse_lock
    lock = ROOT / "requirements-build.lock"
    assert [r["name"] for r in parse_lock(lock)] == ["pip"]
    changed = tmp_path / "build.lock"
    changed.write_text(lock.read_text().replace("pip==", "other=="))
    with pytest.raises(ValueError, match="unexpected build tools"):
        verify_build_lock(changed, {})


@pytest.mark.parametrize("change", ["clean", "extra", "missing", "wrong-version", "duplicate"])
def test_runtime_inventory_matches_approved_packages(change):
    from scripts.build_runtime import verify_runtime_inventory
    rows = [{"purl": "pkg:pypi/example-pkg@1", "name": "example_pkg", "version": "1"}]
    if change == "missing":
        rows.clear()
    elif change == "extra":
        rows.append({"purl": "pkg:pypi/pip@1", "name": "pip", "version": "1"})
    elif change == "wrong-version":
        rows[0]["version"] = "2"
    elif change == "duplicate":
        rows.append(rows[0])
    if change == "clean":
        verify_runtime_inventory({"components": rows}, [("example-pkg", "1")])
    else:
        with pytest.raises(ValueError, match="runtime package inventory"):
            verify_runtime_inventory({"components": rows}, [("example-pkg", "1")])


@pytest.mark.parametrize("change", ["missing", "duplicate", "path", "digest"])
def test_offline_image_rejects_invalid_apks(tmp_path, monkeypatch, change):
    from scripts import build_runtime

    tools = json.loads((ROOT / "security/tools.lock.json").read_text())
    pins = tools["alpine"]
    name = next(iter(pins))
    if change == "missing":
        del pins[name]
    elif change == "duplicate":
        pins["busybox-1.0-r1.apk"] = pins[name]
    elif change == "path":
        pins["../" + name] = pins.pop(name)
    else:
        (tmp_path / ".state/apk").mkdir(parents=True)
        (tmp_path / ".state/apk" / name).write_bytes(b"changed")
    monkeypatch.setattr(build_runtime, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="APK"):
        build_runtime.patched_base(tmp_path, tools, "python_runtime")


@pytest.mark.parametrize("state", ["present", "missing", "wrong", "malformed"])
def test_base_image_is_checked_before_offline_build(monkeypatch, state):
    from scripts import build_runtime

    pin = build_runtime.pinned_images(ROOT / "security/tools.lock.json")[0]
    expected = pin["name"] + "@sha256:" + pin["digest"]
    calls = []

    def docker(command, **kwargs):
        calls.append(command)
        if state == "missing" and len(calls) == 1:
            return subprocess.CompletedProcess(command, 1)
        refs = {"wrong": ["other"], "malformed": expected}.get(state, [expected])
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(refs).encode())

    monkeypatch.setattr(subprocess, "run", docker)
    if state in ("wrong", "malformed"):
        with pytest.raises(ValueError, match="base image digest mismatch"):
            build_runtime.prepare_base(pin)
    else:
        build_runtime.prepare_base(pin)
    assert all(command[-1] == pin["ref"] for command in calls)
    assert len(calls) == (3 if state == "missing" else 1)
    if state == "missing":
        assert calls[1][-2] == "pull" and calls[0] == calls[2]


@pytest.mark.parametrize("change", ["clean", "missing", "hash", "test-tool"])
def test_runtime_subset_must_match_full_lock_except_test_tools(tmp_path, change):
    from scripts.build_runtime import TEST_ONLY, runtime_requirements, verify_runtime_subset

    full = tmp_path / "requirements.lock"
    packages = ["demo-one", "demo-two", *sorted(TEST_ONLY)]
    full.write_text("".join(name + "==1 --hash=sha256:" + "b"*64 + "\n" for name in packages))
    subset = tmp_path / "runtime.lock"
    text, excluded = runtime_requirements(full.read_text())
    if change == "missing":
        text = text.split("\n", 1)[1]
    elif change == "hash":
        text = text.replace("b"*64, "a"*64, 1)
    elif change == "test-tool":
        text = full.read_text()
    subset.write_text(text)
    if change == "clean":
        assert verify_runtime_subset(full, subset) == [("demo-one", "1"), ("demo-two", "1")]
        assert set(excluded) == TEST_ONLY
    else:
        with pytest.raises(ValueError, match="runtime lock subset"):
            verify_runtime_subset(full, subset)
