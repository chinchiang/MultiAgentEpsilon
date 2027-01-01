import test37, uuid
from v37 import Coordinator
from pg37 import Postgres


class PostgresContract(test37.Contract):
    def setUp(self):
        super().setUp()
        self.backend = Postgres()
        self.key = uuid.uuid4().hex
        self.g = Coordinator.create(self.root / "pg", self.key, self.backend)


class ReadCommitted(PostgresContract):
    def setUp(self):
        super().setUp()
        self.backend.level = "READ COMMITTED"


from move37 import move
from signed37 import Witness, rehearse
import unittest, tempfile
from pathlib import Path


class Cross(unittest.TestCase):
    def test_roundtrip(self):
        for route in ["ORIGINAL", "EXTERNAL"]:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                from v37 import SQLite

                sqlite = SQLite(root / "a", "WAL")
                with Witness(root, route) as w:
                    g = w.start(sqlite)
                    rehearse(g, w, steps=2)
                    before = g.view()
                    pg = w.attach(move(g, Postgres(), root / "out"))
                    self.assertEqual(pg.view()["receipts"], before["receipts"])
                    self.assertEqual(pg.view()["audit"], before["audit"])
                    self.assertEqual(rehearse(pg, w), "CLOSED")
                    after = pg.view()
                    latest = move(pg, sqlite, root / "back")
                    self.assertEqual(latest.view()["state"], "CLOSED")
                    self.assertEqual(latest.view()["receipts"], after["receipts"])
                    self.assertEqual(latest.view()["audit"], after["audit"])
                    self.assertEqual(
                        g.submit("late", "revoke", "x")["decision"], "BLOCK"
                    )

    def test_cutover_interrupt(self):
        from move37 import resume
        from test37 import lose
        from v37 import SQLite

        for stage in [
            "QUIESCED",
            "EXPORTED",
            "STAGING",
            "IMPORTED",
            "VERIFIED",
            "SOURCE_FENCED",
            "TARGET_ACTIVE",
        ]:
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as t:
                root = Path(t)
                a = SQLite(root / "a")
                b = Postgres()
                g = Coordinator.create(root / "gate", uuid.uuid4().hex, a)
                g.request("baseline", "revoke", "a")
                with self.assertRaises(ConnectionError):
                    move(g, b, root / "out", lose(stage))
                owner = resume(g, b)
                self.assertEqual(owner.view()["revoked"], ["a"])
                self.assertEqual(
                    owner.store.name,
                    b.name if stage in ("SOURCE_FENCED", "TARGET_ACTIVE") else a.name,
                )
                if owner.store.name == a.name:
                    owner = move(owner, b, root / "retry")
                self.assertEqual(
                    owner.request("baseline", "revoke", "a")["outcome"], "COMMITTED"
                )
                self.assertEqual(len(owner.view()["audit"]), 1)
