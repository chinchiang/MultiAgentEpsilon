"""復原與寫入順序，僅使用暫存帳本。 / Recovery and write ordering on temporary ledgers only."""

import sqlite3
import tempfile
import unittest
from contextlib import closing, contextmanager
from pathlib import Path
from unittest.mock import patch

from fixtures import Lab
from guard import Guard
from machine import Refused


class LedgerChecks:
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "trial.db"
        self.lab = Lab(self.path)
        self.g = Guard(self.lab.engine, lambda event: None)
        self.assertEqual(self.g.install()["decision"], "READY")

    def snapshot(self):
        with (
            closing(sqlite3.connect(self.path)) as db,
            closing(sqlite3.connect(self.g.control)) as control,
        ):
            return (
                control.execute("SELECT * FROM gate ORDER BY id").fetchall(),
                *[
                    db.execute("SELECT * FROM " + table + " ORDER BY 1").fetchall()
                    for table in (
                        "run",
                        "guard_marker",
                        "audit",
                        "used",
                        "revoked",
                        "operations",
                    )
                ],
            )

    def pending(self):
        with patch("sqlite3.connect", side_effect=sqlite3.OperationalError()):
            self.assertEqual(self.g.call("challenge", "enter")["decision"], "BLOCK")
        state = self.g.inspect()
        self.assertEqual(state.get("outcome"), "NOT_COMMITTED")
        return state["token"]


class Recovery(LedgerChecks, unittest.TestCase):
    def test_restart_malformed_marker(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE guard_marker SET token='invalid'")
        before = self.snapshot()
        with self.assertRaises(Refused):
            self.lab.restart()
        self.assertEqual(before, self.snapshot())

    def test_concurrent_provisioning(self):
        # 模擬另一程序建立控制檔後等待帳本鎖。 / Simulate a provisioner creating its control file while waiting for the ledger lock.
        other = Lab(self.path.with_name("new.db"))
        path = Path(str(other.filename) + ".control")
        connect = sqlite3.connect

        def trace(sql):
            if sql.startswith("SELECT 1 FROM sqlite_master WHERE name="):
                path.touch(exist_ok=False)

        def opened(*args, **kwargs):
            db = connect(*args, **kwargs)
            db.set_trace_callback(trace)
            return db

        with patch("sqlite3.connect", side_effect=opened):
            with self.assertRaises(Refused):
                other.restart()
        self.assertTrue(path.is_file())

    def test_reverted_ledger_marker(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "CREATE TRIGGER revert AFTER UPDATE OF token ON guard_marker BEGIN UPDATE guard_marker SET token=OLD.token; END"
            )
        before = self.snapshot()
        result = self.g.call("challenge", "enter")
        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(self.snapshot(), before)

    def test_unknown_outcome(self):
        token = self.pending()
        before = self.snapshot()
        self.assertEqual(self.g.resume(token, "UNKNOWN")["decision"], "BLOCK")
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.g.inspect()["outcome"], "NOT_COMMITTED")
        self.assertEqual(self.g.resume(token, "NOT_COMMITTED")["decision"], "READY")

    @contextmanager
    def control_changes(self, on_begin):
        # total_changes 包含回滾的列，未保存 SQL。 / Count even rolled-back rows without saving SQL.
        writes = []

        class Observed(sqlite3.Connection):
            def execute(self, sql, *args):
                cursor = super().execute(sql, *args)
                if sql == "BEGIN IMMEDIATE":
                    on_begin()
                return cursor

            def close(self):
                writes.append(self.total_changes)
                super().close()

        def opened(path, **kwargs):
            if path.endswith("?mode=rw"):
                kwargs["factory"] = Observed
            return sqlite3.connect(path, **kwargs)

        with patch("guard.CONTROL", opened):
            yield writes
        self.assertEqual(writes, [0])

    def test_recheck_before_finish(self):
        token = self.pending()
        gate = self.snapshot()[0]

        def advance():
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("UPDATE guard_marker SET token=?", (token,))

        with self.control_changes(advance):
            result = self.g.resume(token, "NOT_COMMITTED")
            self.assertEqual(result["decision"], "BLOCK")
            self.assertEqual(gate, self.snapshot()[0])
        self.assertEqual(self.g.inspect()["outcome"], "COMMITTED")

    def test_collision_before_update(self):
        before = self.snapshot()
        last = before[0][0][2]
        with (
            patch("guard.secrets.token_hex", return_value=last),
            self.control_changes(lambda: None),
        ):
            self.assertEqual(self.g.call("challenge", "enter")["decision"], "BLOCK")
            self.assertEqual(self.snapshot(), before)


class Reconciliation(unittest.TestCase):
    def test_mismatch_keeps_pending(self):
        from crash import Trial, snapshot
        from faults import inject_and_verify, recover

        with tempfile.TemporaryDirectory() as tmp:
            trial = Trial(Path(tmp), "DELETE", "enter")
            path = trial.prepare("fault.db", storage_faults=True)
            before = snapshot(path)
            inject_and_verify(trial, path, "DELETE", "lost_reply")
            gate = Guard(trial.lab.engine, lambda _: None)
            pending = gate.inspect()
            self.assertEqual(pending["outcome"], "COMMITTED")
            after = snapshot(path)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE audit SET result='wrong'")
            with self.assertRaises(ValueError):
                recover(trial, "enter", path, "lost_reply", before, after, "READY")
            self.assertTrue(gate.inspect() == pending)
