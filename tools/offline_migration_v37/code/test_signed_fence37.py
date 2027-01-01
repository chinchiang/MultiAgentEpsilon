"""簽署重送與世代檢查。 / Signed retries and generation checks."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from history37 import replay, verify
from signed37 import Witness
from v37 import Coordinator, SQLite


class SignedFence(unittest.TestCase):
    def test_signed_retry_requires_original_commit(self):
        with TemporaryDirectory() as tmp, Witness(Path(tmp), "ORIGINAL") as witness:
            g = witness.start(SQLite(Path(tmp) / "db"))
            q = g.submit("a", "challenge", "enter", now=1001)["result"]
            self.assertEqual(
                g.request("a", "challenge", "enter", now=1001)["result"], q
            )
            proof = witness.sign(g, q)
            for send in (g.request, g.submit):
                self.assertEqual(send("b", "apply", proof, now=1003)["decision"], "OK")
            rows = g.attempts()
            self.assertEqual(len(rows), 4)
            for check in (verify, replay):
                self.assertEqual(check(rows), "PASS")
                for index in (0, 2):
                    with self.subTest(
                        check=check.__name__, missing=rows[index]["method"]
                    ):
                        self.assertEqual(
                            check(rows[:index] + rows[index + 1 :]), "FAIL"
                        )

    def test_invalid_generation_cannot_commit_or_invalidate_history(self):
        for generation in ("1", False, True, 1.0, 2.0):
            with self.subTest(generation=generation), TemporaryDirectory() as tmp:
                root = Path(tmp)
                g = Coordinator.create(root / "gate", "ledger", SQLite(root / "db"))
                rejected = g.submit("a", "revoke", "x", generation=generation)
                self.assertEqual(rejected["outcome"], "CONFLICT")
                self.assertEqual(rejected["decision"], "BLOCK")
                self.assertFalse(g.attempts())
                self.assertFalse(g.unresolved())
                self.assertFalse(g.view()["audit"])
                self.assertEqual(
                    g.submit("a", "revoke", "y", generation=2)["outcome"], "STALE"
                )
                self.assertEqual(
                    g.submit("a", "revoke", "y", generation=1)["outcome"], "COMMITTED"
                )
                self.assertEqual(g.request("b", "revoke", "z")["outcome"], "COMMITTED")
                self.assertEqual(verify(g.attempts()), "PASS")
                self.assertEqual(replay(g.attempts()), "PASS")
