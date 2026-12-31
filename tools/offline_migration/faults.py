"""只對暫存帳本注入儲存故障。 / Inject storage faults only into temporary ledgers."""

from contextlib import closing
from hashlib import sha256
from pathlib import Path
from collections import Counter
import json
import os
import resource
import signal
import sqlite3
import sys
import tempfile


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

CONNECT = sqlite3.connect
EXPECTED = {
    "readonly": {"SQLITE_READONLY"},
    "capacity": {"SQLITE_FULL"},
    "audit_abort": {"SQLITE_CONSTRAINT_TRIGGER"},
    "operation_abort": {"SQLITE_CONSTRAINT_TRIGGER"},
    "commit_fk": {"SQLITE_CONSTRAINT_FOREIGNKEY"},
    "write_limit": {"SQLITE_IOERR_WRITE"},
    "state_abort": {"SQLITE_CONSTRAINT_TRIGGER"},
    "lost_reply": {"LOST_REPLY"},
}


def require(ok):
    if not ok:
        raise ValueError


def limited():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(
        resource.RLIMIT_FSIZE, (0, resource.getrlimit(resource.RLIMIT_FSIZE)[1])
    )


def inject(path, mode, fault, operate):
    phase = "open"

    class Connection(sqlite3.Connection):
        def execute(self, sql, *args):
            nonlocal phase
            phase = "begin" if sql == "BEGIN IMMEDIATE" else "statement"
            if sql.startswith("INSERT INTO audit"):
                phase = "audit"
            if sql.startswith("INSERT INTO operations"):
                phase = "operation"
            return super().execute(sql, *args)

        def __exit__(self, kind, value, tb):
            nonlocal phase
            if kind is None and self.in_transaction:
                phase = "commit"
                if fault == "write_limit" and mode == "WAL":
                    limited()
            done = super().__exit__(kind, value, tb)
            if fault == "lost_reply" and kind is None:
                phase = "after_commit"
                raise sqlite3.OperationalError()
            return done

    def connect(filename, timeout):
        require(filename == path)
        uri = path.as_uri() + ("?mode=ro" if fault == "readonly" else "?mode=rw")
        db = CONNECT(uri, uri=True, timeout=timeout, factory=Connection)
        require(db.execute("PRAGMA journal_mode").fetchone()[0] == mode.lower())
        if fault == "capacity":
            pages = db.execute("PRAGMA page_count").fetchone()[0]
            require(db.execute(f"PRAGMA max_page_count={pages}").fetchone()[0] == pages)
            db.execute(
                "CREATE TEMP TRIGGER fill AFTER INSERT ON audit BEGIN INSERT INTO padding VALUES(zeroblob(131072)); END"
            )
        elif fault == "commit_fk":
            db.execute(
                "CREATE TEMP TRIGGER defer_fault AFTER INSERT ON audit BEGIN INSERT INTO late VALUES(-1); END"
            )
        elif fault in ("audit_abort", "operation_abort", "state_abort"):
            event = {
                "audit_abort": "INSERT ON audit",
                "operation_abort": "INSERT ON operations",
                "state_abort": "UPDATE OF state ON run",
            }[fault]
            db.execute(
                f"CREATE TEMP TRIGGER fail_write AFTER {event} BEGIN SELECT RAISE(ABORT,'stop'); END"
            )
        elif fault == "write_limit" and mode == "DELETE":
            limited()
        return db

    sqlite3.connect = connect
    result = operate()
    require(result["decision"] == "BLOCK" and result["reported"])
    require(result["outcome"] == "UNKNOWN")
    return dict(
        code=result.get("code", "LOST_REPLY"),
        phase="savepoint" if fault == "state_abort" else phase,
        error_type=result["error_type"],
    )


def child_result(task):
    reader, writer = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(reader)
        try:
            output = task()
        except BaseException as exc:
            output = dict(unexpected=type(exc).__name__)
        os.write(writer, json.dumps(output).encode())
        os._exit(0)
    os.close(writer)
    with os.fdopen(reader) as stream:
        data = stream.read()
    require(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0)
    result = json.loads(data)
    require("unexpected" not in result)
    return result


def inject_and_verify(trial, path, mode, fault):
    from guard import Guard, pipe_reporter

    lab = trial.lab
    reader, writer = os.pipe()

    gate = Guard(lab.engine, pipe_reporter(writer))
    require(gate.install()["decision"] == "READY")
    status = child_result(
        lambda: inject(path, mode, fault, lambda: trial.operate(gate))
    )
    os.close(writer)
    with os.fdopen(reader) as stream:
        notice = json.load(stream)
    require(
        notice["decision"] == "BLOCK" and notice["error_type"] == status["error_type"]
    )
    require(set(notice) <= {"decision", "outcome", "code", "error_type"})
    if fault == "lost_reply":
        require(status["phase"] == "after_commit")
    if fault == "readonly" or (fault == "write_limit" and mode == "DELETE"):
        require(status["phase"] == "statement")
    require(status["code"] in EXPECTED[fault])
    if fault == "commit_fk" or (fault == "write_limit" and mode == "WAL"):
        require(status["phase"] == "commit")
    if fault in ("capacity", "audit_abort"):
        require(status["phase"] == "audit")
    if fault == "operation_abort":
        require(status["phase"] == "operation")

    return status


def recover(trial, name, path, fault, before, after, expected):
    from crash import CASES, snapshot
    from guard import Guard

    lab = trial.lab
    command = name in ("interrupt", "revoke")
    origin, action, target = CASES[name]
    cold = snapshot(path)
    lab.restart()
    gate = Guard(lab.engine, lambda event: None)
    require(gate.call("challenge", "enter").get("outcome") == "PENDING")
    state = gate.inspect()
    outcome = "COMMITTED" if fault in ("lost_reply", "state_abort") else "NOT_COMMITTED"
    require(state["outcome"] == outcome)
    require(snapshot(path) == cold)
    with closing(CONNECT(path)) as db:
        for table in ("padding", "late"):
            require(not db.execute("SELECT * FROM " + table).fetchall())
    if fault == "lost_reply":
        require(cold == after)
    elif fault == "state_abort":
        require(cold["audit"][:-1] == before["audit"])
        require(all(cold[k] == before[k] for k in ("used", "revoked", "operations")))
        expect = list(before["run"][0])
        expect[4] = None
        expect[8] = lab.now
        require(cold["run"] == [tuple(expect)])
        event = lab.events()[-1]
        require(
            (
                event["state"],
                event["next_state"],
                event["result"],
                event["error_type"],
            )
            == (origin, origin, "BLOCK", "IntegrityError")
        )
    else:
        require(cold == before)
    require(snapshot(path) == cold)
    require(gate.resume(state["token"], outcome)["decision"] == "READY")
    require(snapshot(path) == cold)
    if fault == "lost_reply":
        return "no_retry"
    if fault == "state_abort":
        require(trial.operate(gate)["result"] == "BLOCK" and lab.state == origin)
        fresh = lab.issue_guarded(gate, action)
        require(gate.call("apply", fresh)["result"] == expected and lab.state == target)
        snapshot(path)
        return "fresh_request"
    require(trial.operate(gate)["result"] == expected and snapshot(path) == after)
    if command:
        require(trial.operate(gate)["result"] == expected and snapshot(path) == after)
    else:
        require(trial.operate(gate)["result"] == "BLOCK")
        replay = snapshot(path)
        require(
            all(replay[k] == after[k] for k in ("run", "used", "revoked", "operations"))
        )
        require(replay["audit"][:-1] == after["audit"])
    return "same_request"


def scenario(root, mode, name, rows):
    from crash import CASES, Trial, snapshot

    _, _, target = CASES[name]
    trial = Trial(root, mode, name)
    lab = trial.lab

    def prepare(label):
        return trial.prepare(label + ".db", storage_faults=True)

    control = prepare("control")
    before = snapshot(control)
    expected = trial.operate()
    after = snapshot(control)
    require(lab.state == target and after["audit"][:-1] == before["audit"])
    command = name in ("interrupt", "revoke")
    if command:
        require(len(after["operations"]) == 1)
    faults = ["readonly", "capacity", "audit_abort", "commit_fk", "write_limit"]
    if command:
        faults.append("operation_abort")
    elif name != "reject":
        faults.append("state_abort")
    faults.append("lost_reply")
    for fault in faults:
        print(mode, name, fault, flush=True)
        path = prepare(fault)
        require(snapshot(path) == before)
        status = inject_and_verify(trial, path, mode, fault)
        retry = child_result(
            lambda: recover(trial, name, path, fault, before, after, expected)
        )
        require(
            retry
            == (
                "no_retry"
                if fault == "lost_reply"
                else "fresh_request"
                if fault == "state_abort"
                else "same_request"
            )
        )
        rows.append(
            dict(
                mode=mode,
                case=name,
                fault=fault,
                retry=retry,
                rollback="none"
                if fault == "lost_reply"
                else "savepoint"
                if fault == "state_abort"
                else "transaction",
                notified=True,
                blocked=True,
                reopened=True,
                verified=True,
                **status,
            )
        )


def main():
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        from crash import CASES

        for mode in ("DELETE", "WAL"):
            for name in CASES:
                with tempfile.TemporaryDirectory(dir=tmp) as trial:
                    scenario(Path(trial), mode, name, rows)
    require(len(rows) == len({(r["mode"], r["case"], r["fault"]) for r in rows}) == 96)
    return dict(
        decision="PASS",
        guard=sha256((ROOT / "guard.py").read_bytes()).hexdigest(),
        python=sys.version.split()[0],
        sqlite=sqlite3.sqlite_version,
        phases=Counter(r["phase"] for r in rows),
        rollback=Counter(r["rollback"] for r in rows),
        counts=Counter(r["code"] for r in rows),
        cases=rows,
    )


if __name__ == "__main__":
    try:
        report = main()
    except Exception as exc:
        report = dict(decision="BLOCK", error_type=type(exc).__name__)
    print(report["decision"], len(report.get("cases", [])))
    sys.exit(report["decision"] != "PASS")
