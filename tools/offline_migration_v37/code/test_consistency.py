"""只在暫存副本模擬不一致。 / Simulate inconsistent state only on disposable copies."""

from contextlib import closing
import sqlite3
import unittest
from unittest.mock import patch
from machine import Refused
from test_recovery_edges import LedgerChecks


class Consistency(LedgerChecks, unittest.TestCase):
    def change(self, path, sql, args=()):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("PRAGMA ignore_check_constraints=ON")
            db.execute(sql, args)

    def blocked(self, token="invalid"):
        before = self.snapshot()
        self.assertEqual(self.g.inspect().get("outcome"), "UNKNOWN")
        self.assertEqual(self.g.resume(token, "NOT_COMMITTED")["decision"], "BLOCK")
        self.assertEqual(self.g.call("challenge", "enter")["decision"], "BLOCK")
        self.assertEqual(self.snapshot(), before)

    def test_extra_marker(self):
        self.change(
            self.path, "INSERT INTO guard_marker SELECT 2,token FROM guard_marker"
        )
        self.blocked()

    def test_extra_gate(self):
        self.change(
            self.g.control, "INSERT INTO gate SELECT 2,identity,last,pending FROM gate"
        )
        self.blocked()

    def test_extra_run(self):
        self.change(
            self.path, "INSERT INTO run(id,identity) SELECT 2,identity FROM run"
        )
        self.blocked()

    def test_extra_marker_during_recovery(self):
        token = self.pending()
        self.change(
            self.path, "INSERT INTO guard_marker SELECT 2,token FROM guard_marker"
        )
        self.blocked(token)

    def test_extra_gate_during_recovery(self):
        token = self.pending()
        self.change(
            self.g.control, "INSERT INTO gate SELECT 2,identity,last,pending FROM gate"
        )
        self.blocked(token)

    def test_matching_malformed_tokens(self):
        for value in ("", "x" * 48, "a" * 47, "f" * 49, "A" * 48, b"a" * 48):
            with self.subTest(size=len(value)):
                self.change(self.path, "UPDATE guard_marker SET token=?", (value,))
                self.change(self.g.control, "UPDATE gate SET last=?", (value,))
                self.blocked()

    def test_bad_pending(self):
        self.change(self.g.control, "UPDATE gate SET pending='invalid'")
        self.blocked()

    def test_missing_marker(self):
        self.change(self.path, "DELETE FROM guard_marker")
        self.blocked()

    def test_missing_gate(self):
        self.change(self.g.control, "DELETE FROM gate")
        self.blocked()

    def test_missing_run(self):
        self.change(self.path, "DELETE FROM run")
        self.blocked()
        with self.assertRaises(Refused):
            self.lab.restart()
        self.assertEqual(self.snapshot()[1], [])

    def test_misnumbered_gate(self):
        self.change(self.g.control, "UPDATE gate SET id=2")
        self.blocked()

    def test_misnumbered_marker(self):
        self.change(self.path, "UPDATE guard_marker SET id=2")
        self.blocked()

    def test_misnumbered_run(self):
        self.change(self.path, "UPDATE run SET id=2")
        self.blocked()

    def test_recheck_inside_transaction(self):
        original = sqlite3.connect
        reads = []

        def clock():
            reads.append(1)
            return self.lab.now

        def changed(*args, **kwargs):
            with closing(original(self.path)) as db, db:
                db.execute("PRAGMA ignore_check_constraints=ON")
                db.execute("INSERT INTO guard_marker SELECT 2,token FROM guard_marker")
            return original(*args, **kwargs)

        self.lab.engine.clock = clock
        with patch("sqlite3.connect", side_effect=changed):
            result = self.g.call("challenge", "enter")
        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(reads, [])

    def test_pending_write_readback(self):
        self.change(
            self.g.control,
            "CREATE TRIGGER lose AFTER UPDATE OF pending ON gate WHEN NEW.pending IS NOT NULL BEGIN UPDATE gate SET pending=NULL; END",
        )
        before = self.snapshot()
        self.assertEqual(self.g.call("challenge", "enter")["decision"], "BLOCK")
        self.assertEqual(self.snapshot(), before)

    def test_finish_readback(self):
        self.change(
            self.g.control,
            "CREATE TRIGGER revert AFTER UPDATE OF last ON gate BEGIN UPDATE gate SET last=OLD.last; END",
        )
        self.assertEqual(self.g.call("challenge", "enter")["decision"], "BLOCK")
        self.assertEqual(self.g.inspect().get("outcome"), "COMMITTED")

    def test_stale_valid_marker(self):
        self.change(self.path, "UPDATE guard_marker SET token=?", ("1" * 48,))
        self.blocked()

    def test_stale_valid_pending(self):
        token = self.pending()
        self.change(self.g.control, "UPDATE gate SET pending=?", ("2" * 48,))
        before = self.snapshot()
        self.assertEqual(self.g.resume(token, "NOT_COMMITTED")["decision"], "BLOCK")
        self.assertEqual(self.snapshot(), before)

    def test_dropped_table_blocks_direct_write(self):
        self.change(self.path, "DROP TABLE guard_marker")
        self.assertEqual(self.g.inspect()["decision"], "BLOCK")
        with self.assertRaises(Refused):
            self.lab.engine.challenge("enter")
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT seq FROM run").fetchall(), [(0,)])

    def test_control_foreign_key(self):
        with closing(sqlite3.connect(self.g.control)) as db, db:
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("CREATE TABLE fixture(ref INTEGER REFERENCES gate(id))")
            db.execute("INSERT INTO fixture VALUES(99)")
        self.blocked()

    def test_control_integrity(self):
        with closing(sqlite3.connect(self.g.control)) as db, db:
            db.execute("CREATE TABLE fixture(n INTEGER CHECK(n>0))")
            db.execute("PRAGMA ignore_check_constraints=ON")
            db.execute("INSERT INTO fixture VALUES(0)")
        self.blocked()

    def test_duplicate_generated_token(self):
        last = self.snapshot()[0][0][2]
        reads = []

        def clock():
            reads.append(True)
            return self.lab.now

        self.lab.engine.clock = clock
        before = self.snapshot()
        with patch("guard.secrets.token_hex", return_value=last):
            state = self.g.call("challenge", "enter")
        self.assertEqual(state["decision"], "BLOCK")
        self.assertEqual(reads, [])
        self.assertEqual(self.snapshot(), before)
