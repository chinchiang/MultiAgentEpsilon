"""切換時的格式、歷程與排程。 / Layout, history and scheduling across cutover."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from caller import Caller
from fixtures import Rehearsal
from machine import Refused
from migration import upgrade, open_gate
from move37 import move, restore, export, resume
from fifo37 import Queued
from rows37 import RowSQLite
from signed37 import import36, Witness, rehearse
from v37 import SQLite, Coordinator
from history37 import verify, replay
from test37 import lose


class Integration(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_legacy_rows_refused_before_staging(self):
        root = self.root
        Rehearsal(root / "v35", "EXTERNAL")
        upgrade(root / "v35", root / "v36")
        old = open_gate(root / "v36", lambda: 1000)
        box = Caller(root / "outbox", old)
        op = box.prepare("revoke", "z")
        box.send(op, "revoke", "z")

        def load(dest, store):
            return import36(root / "v36", [root / "outbox"], root / dest, store)

        target = RowSQLite(root / "rows")
        with self.subTest(path="direct"):
            with self.assertRaises((Refused, KeyError)) as failure:
                load("bad", target)
            self.assertIsInstance(failure.exception, Refused)
            self.assertFalse((root / "bad").exists())
            self.assertFalse((root / "rows").exists())
        gate = load("gate", SQLite(root / "snapshot"))
        original = gate.view()
        self.assertIn(op, original["receipts"])
        export(gate, root / "backup")
        stages = []
        with self.assertRaises((Refused, KeyError)) as failure:
            move(gate, target, root / "out", stages.append)
        self.assertIsInstance(failure.exception, Refused)
        self.assertEqual(stages, ["DRAINING"])
        self.assertFalse((root / "out").exists())
        self.assertEqual(gate.view(), original)
        with self.assertRaises((Refused, KeyError)) as failure:
            restore(gate, target, root / "backup")
        self.assertIsInstance(failure.exception, Refused)
        self.assertEqual(gate.view(), original)
        self.assertFalse((root / "rows").exists())

    def test_cutover_history_matches_recovery_and_receipts(self):
        root = self.root
        source = SQLite(root / "source")
        gate = Coordinator.create(root / "gate", "ledger", source)
        gate.request("a", "revoke", "x")
        gate = move(gate, RowSQLite(root / "b"), root / "one")
        gate = move(gate, source, root / "two")
        self.assertEqual(gate.submit("a", "revoke", "x")["version"], 1)
        self.assertEqual(
            gate.request("b", "revoke", "y", hook=lose("committed"))["outcome"],
            "UNKNOWN",
        )
        self.assertEqual(gate.recover()["outcome"], "COMMITTED")
        gate = move(gate, RowSQLite(root / "c"), root / "three")
        self.assertEqual(gate.request("c", "revoke", "z")["version"], 6)
        rows = gate.attempts()
        self.assertEqual(rows, gate.attempt_page()[0])
        for check in (verify, replay):
            self.assertEqual(check(rows[::-1]), "PASS")
        self.assertEqual([e["generation"] for e in rows[1]["cutovers"]], [2, 3])
        rows[1]["cutovers"][0]["checkpoint"] = "bad"
        self.assertEqual(verify(rows), "FAIL")
        del rows[1]["cutovers"]
        self.assertEqual(verify(rows), "INCONCLUSIVE")

    def test_signed_cutover_after_pair(self):
        root = self.root
        with Witness(root, "ORIGINAL") as witness:
            gate = witness.start(SQLite(root / "a"))
            self.assertEqual(rehearse(gate, witness, steps=1), "READY")
            gate = witness.attach(move(gate, RowSQLite(root / "b"), root / "out"))
            self.assertEqual(rehearse(gate, witness, steps=1), "WAIT_FREEZE")
            rows = gate.attempts()
            self.assertEqual(verify(rows), "PASS")
            self.assertEqual(replay(rows), "PASS")
            rows[2]["cutovers"][0]["source"] = "bad"
            self.assertEqual(verify(rows), "FAIL")

    def test_fifo_after_move_restore_and_resume(self):
        for stage in (
            "move",
            "restore",
            "DRAINING",
            "QUIESCED",
            "STAGING",
            "SOURCE_FENCED",
            "TARGET_ACTIVE",
        ):
            with self.subTest(stage=stage), TemporaryDirectory() as tmp:
                root = Path(tmp)
                gate = Queued.create(root / "gate", "ledger", SQLite(root / "a"))
                gate.request("a", "revoke", "a")
                target = RowSQLite(root / "b")
                if stage == "move":
                    current = move(gate, target, root / "out")
                elif stage == "restore":
                    export(gate, root / "out")
                    current = restore(gate, target, root / "out")
                else:
                    with self.assertRaises(ConnectionError):
                        move(gate, target, root / "out", lose(stage))
                    current = resume(gate, target)
                self.assertEqual(
                    current.request("b", "revoke", "b")["outcome"], "COMMITTED"
                )
                self.assertEqual(gate.queue.issued.value, 2)
                self.assertEqual(current.queue.serving.value, 2)
                self.assertEqual(current.ticket, 1)
                self.assertEqual(replay(current.attempts()), "PASS")

    def test_cutover_invalidates_unused_challenge(self):
        root = self.root
        with Witness(root, "EXTERNAL") as witness:
            gate = witness.start(SQLite(root / "a"))
            self.assertEqual(
                gate.submit("unused", "challenge", "enter", now=1001)["decision"], "OK"
            )
            self.assertTrue(gate.view()["challenges"])
            gate = witness.attach(move(gate, RowSQLite(root / "b"), root / "out"))
            self.assertFalse(gate.view()["challenges"])
            self.assertEqual(rehearse(gate, witness, steps=1), "READY")
            self.assertEqual(verify(gate.attempts()), "PASS")
            self.assertEqual(replay(gate.attempts()), "PASS")

    def test_empty_legacy_ledger_still_requires_snapshot_import(self):
        root = self.root
        Rehearsal(root / "v35", "EXTERNAL")
        upgrade(root / "v35", root / "v36")
        Caller(root / "outbox", open_gate(root / "v36", lambda: 1000))
        with self.assertRaises(Refused):
            import36(
                root / "v36", [root / "outbox"], root / "gate", RowSQLite(root / "db")
            )
        self.assertFalse((root / "gate").exists())
        self.assertFalse((root / "db").exists())
