import tempfile, unittest
from pathlib import Path
from v37 import Coordinator, SQLite
from test37 import lose
from move37 import move, resume, export, read_package
from machine import Refused


class Move(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.a = SQLite(self.root / "a")
        self.b = SQLite(self.root / "b", "WAL")
        self.g = Coordinator.create(self.root / "gate", "ledger", self.a)
        self.g.request("r", "revoke", "serial")
        self.q = self.g.request("c", "challenge", "enter")["result"]

    def test_roundtrip(self):
        b = move(self.g, self.b, self.root / "out")
        self.assertEqual(b.view()["challenges"], {})
        self.assertEqual(b.request("c", "challenge", "enter")["result"], self.q)
        self.assertEqual(self.g.submit("x", "revoke", "x")["decision"], "BLOCK")
        b.request("more", "revoke", "y")
        a = move(b, self.a, self.root / "back")
        self.assertEqual(a.view()["revoked"], ["serial", "y"])
        self.assertEqual(a.view()["generation"], 3)
        self.assertEqual(b.submit("x", "revoke", "x")["decision"], "BLOCK")

    def test_damage(self):
        path = self.root / "out"
        export(self.g, path)
        values = read_package(path)
        self.assertEqual(values["key"], "ledger")
        (path / "audit.jsonl").write_text("")
        with self.assertRaises(Exception):
            read_package(path)

    def test_unresolved(self):
        self.g.request("failed", "revoke", "x", hook=lose("before"))
        with self.assertRaises(Refused):
            export(self.g, self.root / "pending-export")
        with self.assertRaises(Refused):
            move(self.g, self.b, self.root / "out")

    def test_interruption(self):
        for stage in (
            "QUIESCED",
            "EXPORTED",
            "STAGING",
            "IMPORTED",
            "VERIFIED",
            "SOURCE_FENCED",
            "TARGET_ACTIVE",
        ):
            with self.subTest(stage=stage):
                g = Coordinator.create(self.root / stage, stage, self.a)
                with self.assertRaises(ConnectionError):
                    move(g, self.b, self.root / ("out" + stage), lose(stage))
                restored = resume(g, self.b)
                self.assertEqual(restored.view()["key"], stage)
                self.assertEqual(
                    restored.store.name,
                    self.b.name
                    if stage in ("SOURCE_FENCED", "TARGET_ACTIVE")
                    else self.a.name,
                )

    def test_stale_backup(self):
        from move37 import restore

        path = self.root / "backup"
        export(self.g, path)
        self.g.request("later", "revoke", "y")
        with self.assertRaises(Exception):
            restore(self.g, self.b, path)
        self.assertEqual(self.g.view()["revoked"], ["serial", "y"])

    def test_fresh_backup(self):
        from move37 import restore

        path = self.root / "backup"
        export(self.g, path)
        with self.g.store.locked(self.g.key) as (d, write):
            d["revoked"].clear()
            write()
        restored = restore(self.g, self.b, path)
        self.assertEqual(restored.view()["revoked"], ["serial"])

    def test_uncertain_staging(self):
        with self.assertRaises(ConnectionError):
            move(self.g, self.b, self.root / "out", lose("STAGING"))
        import unittest.mock

        with unittest.mock.patch.object(self.b, "checkpoint", side_effect=OSError):
            with self.assertRaises(OSError):
                resume(self.g, self.b)
        self.assertEqual(self.g.request("late", "revoke", "v")["decision"], "BLOCK")
        self.assertEqual(resume(self.g, self.b).view()["revoked"], ["serial"])
