import tempfile, unittest
from pathlib import Path


class Load(unittest.TestCase):
    def test_real_processes(self):
        from stress import batch

        with tempfile.TemporaryDirectory() as d:
            for mode in ["DELETE", "WAL"]:
                report = batch(Path(d) / mode, mode, 4, 120, 37)
                self.assertEqual(report["requests"], 120)
                self.assertEqual(report["resumed"], 1)
                self.assertEqual(report["effects"], 24)
                self.assertEqual(len(report["workers"]), 4)
                self.assertFalse(report["authorizes_merge"])
