"""持久化操作識別碼。 / Persistent operation IDs."""

import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from fixtures import Lab
from machine import Refused


class Operations(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lab = Lab(Path(tmp.name) / "lab.db")
        self.lab.until("READY")
        self.e = self.lab.engine

    def test_retry_after_restart(self):
        self.assertIsNone(self.e.revoke("A", operation_id="op1"))
        before = self.e.events()
        self.lab.restart()
        self.lab.now += 10
        self.assertIsNone(self.lab.engine.revoke("A", operation_id="op1"))
        self.assertEqual(self.lab.events(), before)

    def test_delayed_retry(self):
        first = self.e.interrupt(operation_id="op2")
        self.assertEqual(self.lab.step("reconcile"), "READY")
        self.lab.issue("freeze")
        before = self.e.snapshot(), self.e.events()
        self.assertEqual(self.e.interrupt(operation_id="op2"), first)
        self.assertEqual((self.e.snapshot(), self.e.events()), before)

    def test_conflicts(self):
        self.e.revoke("A", operation_id="op3")
        before = self.e.snapshot(), self.e.events()
        with self.assertRaises(Refused):
            self.e.revoke("B", operation_id="op3")
        with self.assertRaises(Refused):
            self.e.interrupt(operation_id="op3")
        self.assertEqual((self.e.snapshot(), self.e.events()), before)
        with self.e.tx() as db:
            self.assertEqual(
                db.execute("SELECT count(*) FROM revoked").fetchone()[0], 1
            )

    def test_distinct_attempts(self):
        before = len(self.e.events())
        for key in ("a", "b"):
            self.e.revoke("A", operation_id=key)
        self.assertEqual(len(self.e.events()), before + 2)

    def test_invalid_ids(self):
        before = self.e.events()
        for key in ("", None, True, " ", "a" * 129, "x\n"):
            with self.assertRaises(Refused):
                self.e.interrupt(operation_id=key)
        self.assertEqual(self.e.events(), before)

    def test_required(self):
        with self.assertRaises(TypeError):
            self.e.interrupt()
        with self.assertRaises(TypeError):
            self.e.revoke("A")

    def test_concurrent(self):
        before = len(self.e.events())
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(
                pool.map(lambda _: self.e.interrupt(operation_id="shared"), range(12))
            )
        self.assertEqual(results, ["RECONCILE_BEFORE_WRITE"] * 12)
        self.assertEqual(len(self.e.events()), before + 1)

    def test_atomic_failure(self):
        with self.e.tx() as db:
            db.execute(
                "CREATE TRIGGER stop BEFORE INSERT ON operations BEGIN SELECT RAISE(ABORT,'stop'); END"
            )
        before = self.e.events()
        with self.assertRaises(sqlite3.IntegrityError):
            self.e.revoke("A", operation_id="atomic")
        self.assertEqual(self.e.events(), before)
        with self.e.tx() as db:
            self.assertEqual(
                db.execute("SELECT count(*) FROM revoked").fetchone()[0], 0
            )
            db.execute("DROP TRIGGER stop")
        self.e.revoke("A", operation_id="atomic")
        self.assertEqual(len(self.e.events()), len(before) + 1)
