import unittest, tempfile, subprocess, sys, json
from pathlib import Path


class CLI(unittest.TestCase):
    def test_dry(self):
        with tempfile.TemporaryDirectory() as t:
            result = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "offline_migration",
                    "rehearse",
                    "--ledger",
                    str(Path(t) / "demo"),
                    "--dry-run",
                ],
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0)
            self.assertFalse(json.loads(result.stdout)["authorizes_merge"])
            self.assertEqual(list(Path(t).iterdir()), [])
