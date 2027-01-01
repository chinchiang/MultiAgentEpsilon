"""V3.3 操作契約。 / V3.3 command contracts."""

from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from fixtures import Lab
from machine import Refused


class Commands(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "trial.db"
        self.lab = Lab(self.path)
        self.lab.until("READY")
        self.engine = self.lab.engine

    def rows(self, query):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            return db.execute(query).fetchall()

    def unchanged(self, operation):
        before = self.engine.snapshot(), self.engine.events()
        with self.assertRaises(Refused):
            operation()
        self.assertEqual((self.engine.snapshot(), self.engine.events()), before)
        self.assertEqual(self.rows("SELECT serial FROM revoked"), [])
        self.assertEqual(self.rows("SELECT operation_id FROM operations"), [])

    def test_empty_serial(self):
        self.unchanged(lambda: self.engine.revoke("", operation_id="empty"))

    def test_numeric_serial(self):
        self.unchanged(lambda: self.engine.revoke(42, operation_id="numeric"))

    def test_internal_unknown_action(self):
        from guard import Guard

        gate = Guard(self.engine, lambda _: None)
        self.assertEqual(gate.install()["decision"], "READY")
        before = self.engine.snapshot(), self.engine.events()
        self.assertEqual(gate.call("unsupported", "A")["decision"], "BLOCK")
        self.assertEqual(gate.inspect()["decision"], "READY")
        self.assertEqual((self.engine.snapshot(), self.engine.events()), before)

    def revoked(self, key):
        query = "SELECT serial FROM revoked"
        try:
            result = self.engine.revoke("A", operation_id=key)
        except Refused:
            self.assertEqual(self.rows(query), [("A",)])
            raise
        self.assertIsNone(result)
        self.assertEqual(self.rows(query), [("A",)])
        self.assertEqual(self.rows("SELECT operation_id FROM operations"), [(key,)])

    def test_min_id(self):
        self.revoked("x")

    def test_max_id(self):
        self.revoked("z" * 128)

    def test_audit_binding(self):
        self.revoked("bind")
        events = self.engine.events()
        self.assertEqual(events[-1]["action"], "revoke")
        self.assertEqual(
            self.rows(
                "SELECT o.operation_id,a.id,a.action,a.result FROM operations o JOIN audit a ON o.audit_id=a.id"
            ),
            [("bind", events[-1]["id"], "revoke", "REVOKED")],
        )

    def test_saved_result(self):
        key = "retry"
        expected = "RECONCILE_BEFORE_WRITE"
        self.assertEqual(self.engine.interrupt(operation_id=key), expected)
        before = self.engine.events()
        self.lab.restart()
        self.lab.now += 30
        try:
            result = self.lab.engine.interrupt(operation_id=key)
        except Refused:
            result = "REFUSED"
        self.assertEqual(result, expected)
        self.assertEqual(self.lab.events(), before)
