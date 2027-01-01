import unittest, tempfile
from pathlib import Path
from v37 import Coordinator, SQLite


def lose(where):
    def interrupt(point):
        if where == point:
            raise ConnectionError()

    return interrupt


class Contract(unittest.TestCase):
    mode = "DELETE"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backend = SQLite(self.root / "store", self.mode)
        self.g = Coordinator.create(self.root / "gate", "ledger", self.backend)

    def test_lost_reply(self):
        g = self.g
        self.assertEqual(
            g.submit("a", "revoke", "x", hook=lose("committed"))["outcome"], "UNKNOWN"
        )
        g = Coordinator(g.root, g.key, self.backend)
        self.assertEqual(g.recover()["outcome"], "COMMITTED")
        for other in [self.g, g]:
            self.assertEqual(other.submit("a", "revoke", "x")["result"], "REVOKED")
        self.assertEqual(g.submit("a", "revoke", "y")["outcome"], "CONFLICT")
        self.assertEqual(len(g.view()["audit"]), 1)
        self.assertEqual(g.view()["revoked"], ["x"])

    def test_fence(self):
        g = self.g
        self.assertEqual(
            g.submit("a", "revoke", "x", hook=lose("written"))["outcome"], "UNKNOWN"
        )
        self.assertEqual(g.submit("b", "revoke", "y")["outcome"], "PENDING")
        self.assertEqual(g.recover(lose("fenced"))["outcome"], "UNKNOWN")
        self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")
        self.assertEqual(g.submit("a", "revoke", "x", generation=1)["outcome"], "STALE")
        self.assertEqual(
            g.submit("a", "revoke", "x", generation=2)["result"], "REVOKED"
        )

    def test_challenge(self):
        g = self.g
        r = g.submit("a", "challenge", "enter")
        self.assertEqual(r["decision"], "OK")
        self.assertEqual(g.submit("a", "challenge", "enter"), r)
        self.assertEqual(
            g.submit("b", "apply", {"challenge": r["result"]}, now=1060)["decision"],
            "BLOCK",
        )
        self.assertEqual(g.view()["state"], "NEW")

    def test_interrupt(self):
        self.assertFalse(self.g.submit("int", "interrupt")["authorizes_merge"])
        self.assertEqual(self.g.submit("int", "interrupt")["decision"], "BLOCK")
        self.assertEqual(self.g.submit("int", "interrupt")["outcome"], "COMMITTED")


class WAL(Contract):
    mode = "WAL"
