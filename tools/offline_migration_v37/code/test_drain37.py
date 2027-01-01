"""驗證排空與重播。 / Check draining and replay."""

import tempfile, unittest, uuid
from pathlib import Path
from history37 import event, verify, replay
from move37 import move
from v37 import Coordinator, SQLite
from rows37 import RowSQLite


class HistoryCases:
    def test_busy_is_a_distinct_attempt(self):
        g = self.g
        original = event(g, "same", "x")
        seen = []

        def probe(phase):
            if phase == "QUIESCED":
                seen.append(event(g, "same", "x"))
                self.assertNotEqual(seen[0]["attempt_id"], original["attempt_id"])
                seen.append(event(g, "other", "y"))

        new = move(g, self.target, self.root / "out", probe)
        self.assertEqual([r["transaction_outcome"] for r in seen], ["BUSY", "BUSY"])
        expected = [seen[0], dict(seen[1], trailing_cutovers=new.history())]
        self.assertEqual(new.attempts(), [original, *expected])
        self.assertEqual(new.attempt_page(1, 2), (expected, 3))
        self.assertEqual(len(new.view()["audit"]), 1)
        self.assertFalse(new.unresolved())
        self.assertEqual(verify(new.attempts()), "PASS")
        self.assertEqual(replay(new.attempts()), "PASS")
        self.assertEqual(verify([dict(seen[0], result="REVOKED")]), "FAIL")

    def test_refused_replay_keeps_version(self):
        g = self.g
        for op, arg in [
            ("a", ["one"]),
            ("b", "x"),
            ("a", ["one"]),
            ("a", "other"),
            ("c", ""),
            ("d", "z"),
        ]:
            g.request(op, "revoke", arg)
        rows = g.attempts()
        self.assertEqual([r["state_version"] for r in rows], [0, 1, 0, None, 1, 2])
        self.assertEqual(verify(rows), "PASS")
        self.assertEqual(replay(rows), "PASS")
        for field, value in [
            ("business_decision", "OK"),
            ("result", "REVOKED"),
            ("state_version", 1),
        ]:
            self.assertEqual(verify([dict(rows[0], **{field: value})]), "FAIL")

    def test_refusal_after_lost_reply(self):
        from test37 import lose

        g = self.g
        self.assertEqual(
            g.request("a", "revoke", [], hook=lose("committed"))["outcome"], "UNKNOWN"
        )
        self.assertEqual(g.recover()["outcome"], "COMMITTED")
        self.assertEqual(g.request("a", "revoke", [])["result"], "BLOCK")
        self.assertEqual(verify(g.attempts()), "PASS")
        self.assertEqual(replay(g.attempts()), "PASS")


class PostgresHistory(HistoryCases, unittest.TestCase):
    def setUp(self):
        from rows37 import RowPostgres

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.g = Coordinator.create(self.root / "gate", uuid.uuid4().hex, RowPostgres())
        self.target = SQLite(self.root / "target")


class Drain(HistoryCases, unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.g = Coordinator.create(
            self.root / "gate", "ledger", RowSQLite(self.root / "source", "WAL")
        )
        self.target = SQLite(self.root / "target")

    def test_child_does_not_extend_drain(self):
        import multiprocessing

        for mode in ("fork", "spawn"):
            with self.subTest(mode=mode):
                ctx = multiprocessing.get_context(mode)
                release = ctx.Event()
                child = ctx.Process(target=release.wait, args=(15,))

                def hold(phase):
                    if phase == "TARGET_ACTIVE":
                        child.start()

                g = Coordinator.create(
                    self.root / mode, mode, SQLite(self.root / (mode + "db"))
                )
                try:
                    new = move(g, self.target, self.root / (mode + "out"), hold)
                    self.assertTrue(child.is_alive())
                    self.assertEqual(
                        new.request("op", "revoke", "x")["outcome"], "COMMITTED"
                    )
                finally:
                    release.set()
                    child.join(10)
                    self.assertEqual(child.exitcode, 0)

    def test_pending_blocks_export_before_business_read(self):
        from machine import Refused
        from move37 import export, restore
        from test37 import lose

        g = self.g
        backup = self.root / "backup"
        export(g, backup)
        self.assertEqual(
            g.request("uncertain", "revoke", "x", hook=lose("written"))["outcome"],
            "UNKNOWN",
        )
        g.store.path.rename(self.root / "offline")
        with self.assertRaises(Refused):
            export(g, self.root / "out")
        with self.assertRaises(Refused):
            restore(g, self.target, backup)
