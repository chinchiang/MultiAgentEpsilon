import unittest, tempfile
from pathlib import Path
from history37 import verify, history
from v37 import SQLite


class Checks(unittest.TestCase):
    def test_real(self):
        with tempfile.TemporaryDirectory() as t:
            rows = history(Path(t), SQLite(Path(t) / "db"), "one")
            self.assertEqual(verify(rows), "PASS")
            rows[-1]["result"] = "invented"
            self.assertEqual(verify(rows), "FAIL")

    def test_missing(self):
        self.assertEqual(verify([]), "INCONCLUSIVE")

    def test_realtime(self):
        with tempfile.TemporaryDirectory() as t:
            r = history(Path(t), SQLite(Path(t) / "db"), "q")
            a = next(
                x for x in r if x["result"] == "REVOKED" and not x.get("receipt_replay")
            )
            b = next(x for x in r if x["result"] == "CONFLICT")
            a.update(invoke_ns=3, response_ns=4)
            b.update(invoke_ns=1, response_ns=2)
            self.assertEqual(verify([a, b]), "FAIL")
            a.update(invoke_ns=0)
            self.assertEqual(verify([a, b]), "PASS")

    def test_reexecute(self):
        from history37 import replay

        with tempfile.TemporaryDirectory() as t:
            rows = history(Path(t), SQLite(Path(t) / "db"), "ledger")
            self.assertEqual(replay(rows), "PASS")
            rows[-1]["response_ns"] = None
            self.assertEqual(verify(rows), "PASS")
            self.assertEqual(replay(rows), "INCONCLUSIVE")
