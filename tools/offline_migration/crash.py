"""僅供 Linux 離線程序中斷測試。 / Linux offline process interruption tests only."""

import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path
from hashlib import sha256


ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
CONNECT = sqlite3.connect
CASES = {
    "enter": ("NEW", "enter", "READY"),
    "merge": ("SWITCHED", "merge", "SUBMITTED"),
    "release_confirm": ("WAIT_RELEASE", "confirm", "PENDING_ACCEPTANCE"),
    "close": ("PENDING_ACCEPTANCE", "close", "CLOSED"),
    "reject": ("NEW", "enter", "NEW"),
    "interrupt": ("RESTORED", "release", "RESTORED"),
    "revoke": ("READY", "freeze", "READY"),
}
POINTS = {
    "consumed": "UPDATE run SET pending=NULL",
    "used": "INSERT INTO used",
    "state": "UPDATE run SET state=",
    "rollback": "ROLLBACK TO attempt",
    "paused": "UPDATE run SET pending=NULL,pause=",
    "revoked": "INSERT OR IGNORE INTO revoked",
    "audit": "INSERT INTO audit",
    "operation": "INSERT INTO operations",
}


def require(value):
    if not value:
        raise ValueError


def snapshot(path):
    with closing(CONNECT(path)) as db:
        require(not db.execute("PRAGMA foreign_key_check").fetchall())
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        return {
            name: db.execute("SELECT * FROM " + name + " ORDER BY 1").fetchall()
            for name in ("run", "audit", "used", "revoked", "operations")
        }


def child(task, expected):
    pid = os.fork()
    if pid == 0:
        try:
            task()
        except BaseException as exc:
            os.write(2, (type(exc).__name__ + "\n").encode())
            os._exit(91)
        os._exit(0)
    require(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == expected)


def crash(point, operation, mode):
    class Connection(sqlite3.Connection):
        def execute(self, sql, *args):
            cur = super().execute(sql, *args)
            if sql == "BEGIN IMMEDIATE":
                require(
                    super().execute("PRAGMA journal_mode").fetchone()[0] == mode.lower()
                )
            if (
                point in POINTS
                and sql.startswith(POINTS[point])
                and self.in_transaction
            ):
                os._exit(73)
            return cur

        def __exit__(self, kind, value, tb):
            armed = kind is None and self.in_transaction
            if armed and point == "before_commit":
                os._exit(73)
            result = super().__exit__(kind, value, tb)
            if armed and point == "after_commit" and not self.in_transaction:
                os._exit(73)
            return result

    sqlite3.connect = lambda *a, **kw: CONNECT(*a, factory=Connection, **kw)
    operation()


class Trial:
    """為故障與中斷共用同一份起始狀態。 / Share initial state across fault and crash trials."""

    def __init__(self, root, mode, name):
        from fixtures import Lab

        self.root = root
        self.mode = mode
        self.lab = Lab(root / "base.db")
        origin, action, _ = CASES[name]
        self.lab.until(origin)
        self.ticket = self.lab.issue(
            action, **({"phase": "MISMATCH"} if name == "reject" else {})
        )
        self.serial = self.lab.grants["migration"]["body"]["serial"]
        if name == "interrupt":
            self.command = ("interrupt", (), {"operation_id": "pause"})
        elif name == "revoke":
            self.command = ("revoke", (self.serial,), {"operation_id": "revoke"})
        else:
            self.command = ("apply", (self.ticket,), {})

    def operate(self, gate=None):
        method, args, kwargs = self.command
        if gate is not None:
            return gate.call(method, *args, **kwargs)
        return getattr(self.lab.engine, method)(*args, **kwargs)

    def prepare(self, filename, *, storage_faults=False):
        path = self.root / filename
        with (
            closing(CONNECT(self.root / "base.db")) as src,
            closing(CONNECT(path)) as db,
        ):
            src.backup(db)
            require(
                db.execute("PRAGMA journal_mode=" + self.mode).fetchone()[0]
                == self.mode.lower()
            )
            if storage_faults:
                db.execute("CREATE TABLE padding(data BLOB)")
                db.execute(
                    "CREATE TABLE late(ref INTEGER REFERENCES audit(id) DEFERRABLE INITIALLY DEFERRED)"
                )
        self.lab.filename = path
        self.lab.restart()
        return path


def recover(trial, name, path, committed, before, after, result):
    lab, serial, ticket = trial.lab, trial.serial, trial.ticket
    operate = trial.operate
    origin = CASES[name][0]
    expected = after if committed else before
    require(snapshot(path) == expected)
    lab.restart()
    require(snapshot(path) == expected)
    if not committed:
        require(operate() == result)
        require(snapshot(path) == after)
    if name in ("interrupt", "revoke"):
        lab.restart()
        require(operate() == result)
        require(snapshot(path) == after)
    if name == "interrupt":
        require(lab.submit(ticket) == "BLOCK")
        require(lab.step("reconcile") == "RESTORED")
        lab.until("CLOSED")
        require(lab.state == "CLOSED")
    elif name == "revoke":
        require(lab.submit(ticket) == "BLOCK")
        require(lab.state == origin)
        require(snapshot(path)["revoked"] == [(serial,)])
    else:
        require(lab.submit(ticket) == "BLOCK")
        replay = snapshot(path)
        require(
            all(replay[k] == after[k] for k in ("run", "used", "revoked", "operations"))
        )
        require(replay["audit"][:-1] == after["audit"])
        require(lab.events()[-1]["result"] == "BLOCK")
    snapshot(path)


def scenario(root, mode, name, rows):
    target = CASES[name][2]
    trial = Trial(root, mode, name)
    lab, serial = trial.lab, trial.serial
    prepare, operate = trial.prepare, trial.operate
    control = prepare("control.db")
    before = snapshot(control)
    result = operate()
    after = snapshot(control)
    require(lab.state == target and len(after["audit"]) == len(before["audit"]) + 1)
    require(after["audit"][:-1] == before["audit"])
    if name == "reject":
        require(result == "BLOCK")
    if name == "interrupt":
        require(lab.engine.snapshot()["pause"] == "RECHECK")
    if name == "revoke":
        require(after["revoked"] == [(serial,)])
    if name in ("enter", "merge"):
        require(len(after["used"]) == len(before["used"]) + 1)
    if name == "release_confirm":
        require(lab.engine.snapshot()["released"] == lab.now)
    points = {
        "interrupt": ["paused"],
        "revoke": ["revoked"],
        "reject": ["consumed", "rollback"],
    }.get(
        name,
        ["consumed"] + (["used"] if name in ("enter", "merge") else []) + ["state"],
    )
    points.append("audit")
    if name in ("interrupt", "revoke"):
        require(
            len(after["operations"]) == 1
            and after["operations"][0][2] == after["audit"][-1][0]
        )
        points.append("operation")
    for point in points + ["before_commit", "after_commit"]:
        path = prepare(point + ".db")
        require(snapshot(path) == before)
        child(lambda: crash(point, operate, mode), 73)
        committed = point == "after_commit"

        child(lambda: recover(trial, name, path, committed, before, after, result), 0)
        rows.append(
            dict(
                mode=mode,
                case=name,
                point=point,
                recovered="committed" if committed else "rolled_back",
                audit_delta=1 if committed else 0,
                direct_retry_audit_delta=0 if name in ("interrupt", "revoke") else None,
                verified=True,
            )
        )


def main():
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("DELETE", "WAL"):
            for name in CASES:
                print(mode, name, flush=True)
                with tempfile.TemporaryDirectory(dir=tmp) as trial:
                    scenario(Path(trial), mode, name, rows)
    require(len(rows) == len({(r["mode"], r["case"], r["point"]) for r in rows}) == 74)
    require(sum(r["recovered"] == "committed" for r in rows) == 14)
    return dict(
        decision="PASS",
        machine_sha256=sha256((ROOT / "machine.py").read_bytes()).hexdigest(),
        python=sys.version.split()[0],
        sqlite=sqlite3.sqlite_version,
        checks=rows,
    )


if __name__ == "__main__":
    try:
        report = main()
    except Exception as exc:
        report = dict(decision="BLOCK", error_type=type(exc).__name__)
    print(report["decision"], len(report.get("checks", [])))
    sys.exit(report["decision"] != "PASS")
