import test37, unittest, tempfile
from pathlib import Path
from v37 import Coordinator, SQLite


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.backend = SQLite(self.root / "store", "WAL")
        self.g = Coordinator.create(self.root / "gate", "a", self.backend)

    def test_faults(self):
        for point in ["before", "pending", "written", "committed", "finished"]:
            with self.subTest(point=point):
                g = self.g
                res = g.request(point, "revoke", point, hook=test37.lose(point))
                if point == "before":
                    self.assertEqual(res["outcome"], "UNKNOWN")
                self.assertEqual(
                    g.request(point, "revoke", point)["outcome"], "PENDING"
                )
                self.assertEqual(
                    g.request("other", "revoke", "x")["outcome"], "PENDING"
                )
                self.assertIn(g.recover()["outcome"], ["NOT_COMMITTED", "COMMITTED"])
                self.assertEqual(g.request(point, "revoke", point)["result"], "REVOKED")
                self.assertEqual(g.unresolved(), {})
        self.assertEqual(len(self.g.view()["audit"]), 5)

    def test_independent(self):
        other = Coordinator.create(self.root / "other", "b", self.backend)
        self.g.submit("x", "revoke", "a", hook=test37.lose("pending"))
        self.assertEqual(other.submit("x", "revoke", "b")["decision"], "OK")
        self.assertEqual(other.view()["revoked"], ["b"])

    def test_integrity(self):
        self.g.submit("a", "revoke", "x")
        with self.backend.locked("a") as (d, write):
            d["receipts"].clear()
            write()
        self.assertEqual(self.g.recover()["outcome"], "UNKNOWN")
        self.assertEqual(self.g.submit("b", "revoke", "b")["outcome"], "UNKNOWN")

    def test_abrupt(self):
        def exit_early(point):
            if point == "written":
                raise SystemExit()

        with self.assertRaises(SystemExit):
            self.g.request("a", "revoke", "a", hook=exit_early)
        self.assertIsNone(self.g.attempts()[0]["response_ns"])
        self.assertEqual(self.g.recover()["outcome"], "NOT_COMMITTED")
        self.g.request("a", "revoke", "a")
        self.assertEqual([r["generation"] for r in self.g.attempts()], [1, 2])

    def test_receipt_precedes_intent(self):
        from machine import digest

        g = self.g
        g.request("one", "revoke", "original")
        with g.control() as (c, save):
            c["intents"]["one"] = digest(["revoke", "other"])
            save()
        self.assertEqual(g.request("one", "revoke", "original")["outcome"], "COMMITTED")
        self.assertEqual(g.request("one", "revoke", "other")["outcome"], "CONFLICT")
        self.assertEqual(len(g.view()["audit"]), 1)
