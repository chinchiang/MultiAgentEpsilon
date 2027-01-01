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

    def test_cutover_requires_complete_prefix_and_correct_carrier(self):
        for store in (SQLite, RowSQLite):
            with self.subTest(store=store.__name__), TemporaryDirectory() as tmp:
                root = Path(tmp)
                gate = Coordinator.create(root / "gate", "ledger", store(root / "a"))
                refusal = gate.request("a", "revoke", "")
                self.assertEqual(
                    (refusal["outcome"], refusal["decision"]), ("COMMITTED", "BLOCK")
                )
                gate = move(gate, store(root / "b"), root / "out")
                gate.request("b", "revoke", "y")
                gate.request("c", "revoke", "z")
                rows = gate.attempts()
                displaced = gate.attempts()
                displaced[2]["cutovers"] = displaced[1].pop("cutovers")
                for check in (verify, replay):
                    self.assertEqual(check(rows[::-1]), "PASS")
                    for label, invalid in (
                        ("missing", rows[1:]),
                        ("displaced", displaced),
                    ):
                        with self.subTest(check=check.__name__, case=label):
                            self.assertEqual(check(invalid), "FAIL")

    def test_adjacent_cutovers_require_order_and_checkpoint_continuity(self):
        from machine import digest

        root = self.root
        gate = Coordinator.create(root / "gate", "ledger", SQLite(root / "a"))
        gate.request("a", "revoke", "x")
        gate = move(gate, RowSQLite(root / "b"), root / "first")
        gate = move(gate, SQLite(root / "c"), root / "second")
        gate.request("b", "revoke", "y")
        rows = gate.attempts()
        for check in (verify, replay):
            self.assertEqual(check(rows), "PASS")
        inverted = gate.attempts()
        inverted[-1]["cutovers"].reverse()
        first, second = rows[-1]["cutovers"]
        self.assertEqual(first["checkpoint"], second["source_checkpoint"])
        second["source_checkpoint"] = first["source_checkpoint"]
        second["record_digest"] = digest(
            {k: v for k, v in second.items() if k != "record_digest"}
        )
        for check in (verify, replay):
            for label, invalid in (("checkpoint", rows), ("order", inverted)):
                with self.subTest(check=check.__name__, case=label):
                    self.assertEqual(check(invalid), "FAIL")

    def test_multiple_challenges_expire_at_cutover(self):
        root = self.root
        with Witness(root, "ORIGINAL") as witness:
            gate = witness.start(SQLite(root / "a"))
            for i in range(2):
                self.assertEqual(
                    gate.request(str(i), "challenge", "enter", now=1001 + i)[
                        "decision"
                    ],
                    "OK",
                )
            self.assertEqual(len(gate.view()["challenges"]), 2)
            gate = witness.attach(move(gate, RowSQLite(root / "b"), root / "out"))
            self.assertFalse(gate.view()["challenges"])
            self.assertEqual(rehearse(gate, witness, steps=1), "READY")
            for check in (verify, replay):
                self.assertEqual(check(gate.attempts()), "PASS")

    def test_apply_can_consume_the_first_of_two_challenges(self):
        root = self.root
        with Witness(root, "ORIGINAL") as witness:
            gate = witness.start(SQLite(root / "a"))
            first = gate.request("one", "challenge", "enter", now=1001)["result"]
            gate.request("two", "challenge", "enter", now=1002)
            self.assertEqual(
                gate.request("apply", "apply", witness.sign(gate, first), now=1003)[
                    "decision"
                ],
                "OK",
            )
            self.assertFalse(gate.view()["challenges"])
            for check in (verify, replay):
                self.assertEqual(check(gate.attempts()), "PASS")

    def test_trailing_cutovers_close_challenges_without_another_attempt(self):
        root = self.root
        with Witness(root, "EXTERNAL") as witness:
            gate = witness.start(SQLite(root / "a"))
            gate.request("unused", "challenge", "enter", now=1001)
            self.assertEqual(verify(gate.attempts()), "INCONCLUSIVE")
            gate = move(gate, RowSQLite(root / "b"), root / "first")
            gate = move(gate, SQLite(root / "c"), root / "second")
            rows = gate.attempts()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows, gate.attempt_page(0, 1)[0])
            for check in (verify, replay):
                self.assertEqual(check(rows), "PASS")
            self.assertEqual(rows[-1]["trailing_cutovers"], gate.history())
            witness.attach(gate)
            self.assertEqual(rehearse(gate, witness, steps=1), "READY")
            self.assertNotIn("trailing_cutovers", gate.attempts()[0])
            self.assertEqual(replay(gate.attempts()), "PASS")

    def test_empty_ledger_cutovers_can_be_checked_from_history(self):
        root = self.root
        gate = Coordinator.create(root / "gate", "ledger", SQLite(root / "a"))
        gate = move(gate, RowSQLite(root / "b"), root / "out")
        gate = move(gate, SQLite(root / "c"), root / "next")
        self.assertEqual(gate.attempts(), [])
        events = gate.history()
        for check in (verify, replay):
            self.assertEqual(check(events), "PASS")
            self.assertEqual(check(events[::-1]), "FAIL")
            self.assertEqual(check([]), "INCONCLUSIVE")
