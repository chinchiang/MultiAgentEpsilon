import unittest, tempfile
from pathlib import Path


class Acceptance(unittest.TestCase):
    def test_plan(self):
        from acceptance import plan

        cases = list(plan())
        self.assertEqual(sum(c[2] for c in cases if not c[4]), 2466000)
        self.assertEqual(sum(c[4] for c in cases), 75600)

    def test_report(self):
        from acceptance import run

        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "trial"
            result = run(root, [("DELETE", 2, 40, 17, 0), ("WAL", 4, 0, 23, 2)], False)
            self.assertEqual(result["status"], "SMOKE")
            self.assertTrue((root / "report.xml").exists())

    def test_vanished_journal(self):
        from stress import measure_entries

        with tempfile.TemporaryDirectory() as d:
            stable = Path(d) / "ledger"
            stable.write_bytes(b"ledger")
            journal = Path(d) / "ledger-journal"
            journal.write_bytes(b"pending")
            entries = list(Path(d).iterdir())
            journal.unlink()
            self.assertEqual(measure_entries(entries), 6)
