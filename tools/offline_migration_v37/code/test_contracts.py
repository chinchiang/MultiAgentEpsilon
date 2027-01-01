"""獨立讀回已提交狀態。 / Independently read committed state."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from fixtures import Lab
from machine import Refused


class Contracts(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "trial.db"

    def rows(self, table, query):
        if not self.path.exists():
            return []
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone():
                return []
            return db.execute(query).fetchall()

    def committed(self, operation, exception, table, query, expected):
        # 即使操作失敗也要核對資料庫。若狀態正確，仍傳回例外。 / Check storage on failure and re-raise if the state matches.
        try:
            operation()
        except exception:
            self.assertEqual(self.rows(table, query), expected)
            raise
        self.assertEqual(self.rows(table, query), expected)

    def test_bootstrap(self):
        self.committed(
            lambda: Lab(self.path),
            Refused,
            "run",
            "SELECT id,state,seq,pending FROM run",
            [(1, "NEW", 0, None)],
        )

    def test_enter_challenge(self):
        lab = Lab(self.path)
        self.committed(
            lambda: lab.engine.challenge("enter"),
            Refused,
            "run",
            "SELECT state,seq,tick,pending IS NOT NULL FROM run",
            [("NEW", 1, lab.now, 1)],
        )

    def test_confirm_challenge(self):
        lab = Lab(self.path)
        lab.until("WAIT_FREEZE")
        self.committed(
            lambda: lab.engine.challenge("confirm"),
            Refused,
            "run",
            "SELECT state,seq,pending IS NOT NULL FROM run",
            [("WAIT_FREEZE", 3, 1)],
        )

    def test_interrupt(self):
        lab = Lab(self.path)
        lab.until("READY")
        lab.issue("freeze")
        self.committed(
            lambda: lab.engine.interrupt(operation_id="trial-interrupt"),
            Refused,
            "run",
            "SELECT state,pause,pending FROM run",
            [("READY", "RECHECK", None)],
        )

    def test_interrupt_audit(self):
        lab = Lab(self.path)
        lab.until("READY")
        self.committed(
            lambda: lab.engine.interrupt(operation_id="trial-interrupt"),
            TypeError,
            "audit",
            "SELECT state,result,observed FROM audit WHERE action='interrupt'",
            [("READY", "RECONCILE_BEFORE_WRITE", None)],
        )

    def test_freeze_audit(self):
        lab = Lab(self.path)
        lab.until("READY")
        request = lab.issue("freeze")
        self.committed(
            lambda: lab.submit(request),
            TypeError,
            "audit",
            "SELECT next_state,observed,routine_at FROM audit WHERE action='freeze'",
            [("WAIT_FREEZE", lab.now, None)],
        )
