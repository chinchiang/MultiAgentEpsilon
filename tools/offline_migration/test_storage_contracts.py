"""合成帳本的復原與通報契約。 / Recovery and reporting contracts on synthetic ledgers."""

import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fixtures import Lab
from guard import Guard, Unknown, pipe_reporter
from machine import Refused


class Storage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "trial.db"
        self.lab = Lab(self.path)
        self.alerts = []
        self.g = Guard(self.lab.engine, self.alerts.append)

    def install(self):
        self.assertEqual(self.g.install(), {"decision": "READY"})

    def execute(self, path, sql):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(sql)

    def unavailable(self):
        state = self.g.inspect()
        self.assertEqual(state["decision"], "BLOCK")
        self.assertEqual(state.get("outcome"), "UNKNOWN")
        self.assertNotIn("token", state)

    def test_control_identity(self):
        self.install()
        self.execute(self.g.control, "UPDATE gate SET identity='other'")
        self.unavailable()

    def test_equal_markers(self):
        self.install()
        self.execute(self.g.control, "UPDATE gate SET pending=last")
        self.unavailable()

    def test_ledger_identity(self):
        self.install()
        self.execute(self.path, "UPDATE run SET identity='other'")
        self.unavailable()

    def test_dangling_audit(self):
        self.install()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("INSERT INTO operations VALUES('trial','missing',999)")
            self.assertTrue(db.execute("PRAGMA foreign_key_check").fetchall())
        self.unavailable()

    def test_integrity(self):
        self.install()
        # 只更改暫存表資料副本，保留原索引鍵。 / Change one disposable data copy, leaving its index key stale.
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE fixture(value TEXT UNIQUE)")
            db.execute("INSERT INTO fixture VALUES('sample_ledger_index_key')")
        data = self.path.read_bytes()
        self.assertEqual(data.count(b"sample_ledger_index_key"), 2)
        self.path.write_bytes(
            data.replace(b"sample_ledger_index_key", b"sample_ledger_index_bad", 1)
        )
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertNotEqual(
                db.execute("PRAGMA integrity_check").fetchall(), [("ok",)]
            )
        self.unavailable()

    def test_missing_at_install(self):
        self.path.rename(self.path.with_suffix(".offline"))
        self.assertEqual(self.g.install()["decision"], "BLOCK")
        self.assertFalse(self.path.exists())
        self.assertFalse(self.g.control.exists())

    def test_missing_at_dispatch(self):
        self.install()
        self.path.rename(self.path.with_suffix(".offline"))
        result = self.g.call("challenge", "enter")
        self.assertEqual(result["decision"], "BLOCK")
        self.assertFalse(self.path.exists())
        self.assertEqual(result.get("error_type"), "Unknown")

    def test_read_method_not_dispatched(self):
        self.install()
        result = self.g.call("snapshot")
        self.assertEqual(result["decision"], "BLOCK")
        self.assertNotIn("result", result)
        self.assertEqual(self.g.inspect(), {"decision": "READY"})

    def test_stale_before_clock(self):
        self.install()
        self.execute(self.path, "UPDATE guard_marker SET token='changed'")
        reads = []

        def clock():
            reads.append(True)
            return self.lab.now

        self.lab.engine.clock = clock
        result = self.g.call("challenge", "enter")
        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(reads, [])
        self.unavailable()

    def test_installed_read(self):
        before = self.lab.engine.snapshot()
        self.install()
        try:
            current = self.lab.engine.snapshot()
        except Refused:
            current = None
        self.assertEqual(current, before)

    def test_rejection_is_not_storage_fault(self):
        ticket = self.lab.issue("enter", phase="MISMATCH")
        self.install()
        result = self.g.call("apply", ticket)
        self.assertEqual(result, dict(decision="BLOCK", result="BLOCK"))
        self.assertEqual(self.g.inspect(), dict(decision="READY"))
        self.assertEqual(self.alerts, [])

    def test_commit_survives_restart(self):
        self.install()
        self.assertEqual(self.g.call("challenge", "enter")["decision"], "OK")
        self.lab.restart()
        reopened = Guard(self.lab.engine, self.alerts.append)
        self.assertEqual(reopened.inspect(), {"decision": "READY"})
        self.assertEqual(reopened.call("challenge", "enter")["decision"], "OK")

    def test_non_sqlite_notice(self):
        # 未安裝控制檔。 / Control file is absent.
        try:
            result = self.g.inspect()
        except AttributeError:
            self.assertEqual(len(self.alerts), 1)
            raise
        self.assertTrue(result["reported"])
        self.assertEqual(
            self.alerts,
            [dict(decision="BLOCK", outcome="UNKNOWN", error_type="FileNotFoundError")],
        )

    def test_explicit_delivery_refusal(self):
        reporter = Guard(self.lab.engine, lambda _: False)
        state = reporter.inspect()
        self.assertEqual(state["decision"], "BLOCK")
        self.assertFalse(state["reported"])


class Pipe(unittest.TestCase):
    def setUp(self):
        self.reader, writer = os.pipe()
        self.addCleanup(os.close, self.reader)
        self.addCleanup(os.close, writer)
        os.set_blocking(self.reader, False)
        self.send = pipe_reporter(writer)

    def test_exact_limit(self):
        event = {"data": "x" * 499}
        data = (json.dumps(event) + "\n").encode()
        self.assertEqual(len(data), 512)
        try:
            self.send(event)
        except Unknown:
            self.fail("512")
        try:
            received = os.read(self.reader, 513)
        except BlockingIOError:
            received = b""
        self.assertEqual(received, data)

    def test_over_limit(self):
        event = {"data": "x" * 500}
        self.assertEqual(len((json.dumps(event) + "\n").encode()), 513)
        with self.assertRaises(Unknown):
            self.send(event)
        with self.assertRaises(BlockingIOError):
            os.read(self.reader, 514)
