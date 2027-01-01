"""故障阻擋與明確復原。 / Fault blocking and explicit recovery."""

import os
from machine import Refused
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from fixtures import Lab
from guard import Guard


class Safety(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "trial.db"
        self.lab = Lab(self.path)
        self.lab.until("READY")
        self.alerts = []
        self.g = Guard(self.lab.engine, self.alerts.append)
        self.assertEqual(self.g.install()["decision"], "READY")

    def fault(self):
        with patch("sqlite3.connect", side_effect=sqlite3.OperationalError("private")):
            return self.g.call("interrupt", operation_id="trial")

    def test_sticky(self):
        self.assertEqual(self.fault()["decision"], "BLOCK")
        self.assertNotIn("private", str(self.alerts))
        self.assertEqual(len(self.alerts), 1)
        guard = Guard(self.lab.engine, self.alerts.append)
        self.assertEqual(guard.call("challenge", "freeze")["decision"], "BLOCK")
        status = guard.inspect()
        self.assertEqual(status["outcome"], "NOT_COMMITTED")
        self.assertEqual(guard.resume("wrong", "NOT_COMMITTED")["decision"], "BLOCK")
        self.assertEqual(
            guard.resume(status["token"], "COMMITTED")["decision"], "BLOCK"
        )
        self.assertEqual(
            guard.resume(status["token"], status["outcome"])["decision"], "READY"
        )
        self.assertEqual(
            guard.call("interrupt", operation_id="trial")["decision"], "OK"
        )

    def test_failed_reporter(self):
        def unavailable(event):
            raise OSError()

        self.g = Guard(self.lab.engine, unavailable)
        self.assertFalse(self.fault()["reported"])
        self.assertEqual(self.g.call("challenge", "freeze")["decision"], "BLOCK")

    def test_missing_ledger(self):
        self.fault()
        self.path.rename(self.path.with_suffix(".offline"))
        self.assertEqual(self.g.inspect()["outcome"], "UNKNOWN")
        with self.assertRaises(Refused):
            self.lab.restart()
        self.assertFalse(self.path.exists())

    def test_conflicting_marker(self):
        self.fault()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE guard_marker SET token='different'")
        self.assertEqual(self.g.inspect()["outcome"], "UNKNOWN")
        self.assertEqual(self.g.resume("different", "UNKNOWN")["decision"], "BLOCK")

    def test_no_bypass(self):
        self.fault()
        self.assertEqual(self.g.install()["decision"], "BLOCK")
        self.assertEqual(
            self.g.call("interrupt", operation_id="a")["decision"], "BLOCK"
        )

    def test_domain_rejection(self):
        self.assertEqual(self.g.call("challenge", "invalid")["decision"], "BLOCK")
        self.assertEqual(self.g.inspect()["decision"], "READY")
        self.assertFalse(self.alerts)

    def test_removed_control(self):
        before = self.lab.events()
        self.g.control.unlink()
        self.assertEqual(
            self.g.call("interrupt", operation_id="i")["decision"], "BLOCK"
        )
        self.assertEqual(self.lab.events(), before)
        self.assertFalse(self.g.control.exists())

    def test_direct_schema_change_denied(self):
        with self.assertRaises(Refused), self.lab.engine.tx() as db:
            db.execute("CREATE TABLE unexpected(value TEXT)")
        with self.lab.engine.tx() as db:
            self.assertIsNone(
                db.execute(
                    "SELECT name FROM sqlite_master WHERE name='unexpected'"
                ).fetchone()
            )

    def test_direct_write_denied(self):
        before = self.lab.events()
        with self.assertRaises(Refused):
            self.lab.engine.revoke("A", operation_id="ungated")
        self.assertEqual(self.lab.events(), before)

    def test_control_failure_after_commit(self):
        from contextlib import closing

        with closing(sqlite3.connect(self.g.control)) as db, db:
            db.execute(
                "CREATE TRIGGER stop_finish BEFORE UPDATE ON gate "
                "WHEN NEW.pending IS NULL BEGIN SELECT RAISE(ABORT,'stop'); END"
            )
        result = self.g.call("revoke", "A", operation_id="i")
        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(self.g.inspect()["outcome"], "COMMITTED")

    def test_crash_before_commit(self):
        self.crash(False)

    def test_crash_after_commit(self):
        self.crash(True)

    def crash(self, committed):
        before = self.lab.events()
        pid = os.fork()
        if pid == 0:

            class Connection(sqlite3.Connection):
                def __exit__(self, kind, value, tb):
                    if kind is None and self.in_transaction:
                        if committed:
                            super().__exit__(kind, value, tb)
                        os._exit(73)
                    return super().__exit__(kind, value, tb)

            connect = sqlite3.connect
            sqlite3.connect = lambda *a, **kw: connect(*a, factory=Connection, **kw)
            self.g.call("interrupt", operation_id="once")
            os._exit(90)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 73)
        self.lab.restart()
        g = Guard(self.lab.engine, self.alerts.append)
        self.assertEqual(g.call("interrupt", operation_id="once")["outcome"], "PENDING")
        state = g.inspect()
        self.assertEqual(
            state["outcome"], "COMMITTED" if committed else "NOT_COMMITTED"
        )
        self.assertEqual(len(self.lab.events()), len(before) + int(committed))
        self.assertEqual(
            g.resume(state["token"], state["outcome"])["decision"], "READY"
        )
        if not committed:
            self.assertEqual(g.call("interrupt", operation_id="once")["decision"], "OK")
        self.assertEqual(len(self.lab.events()), len(before) + 1)
