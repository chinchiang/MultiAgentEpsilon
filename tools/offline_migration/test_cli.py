"""以隔離程序驗證演練輸出。 / Exercise rehearsal output in an isolated process."""

import json
from pathlib import Path
import subprocess
import sys
import unittest


class Command(unittest.TestCase):
    def invoke(self, *args):
        proc = subprocess.run(
            [sys.executable, "-IB", Path(__file__).with_name("run.py"), *args],
            capture_output=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.stderr, b"")
        reply = json.loads(proc.stdout)
        self.assertIs(reply["authorizes_merge"], False)
        self.assertEqual(reply["mode"], "OFFLINE_ONLY")
        return proc.returncode, reply

    def test_rehearsal(self):
        status, reply = self.invoke()
        self.assertEqual((status, reply["decision"]), (0, "PASS"))
        self.assertCountEqual(
            reply["cases"],
            [
                dict(route=r, abort=a, events=7 if a else 16, state="CLOSED")
                for r in ("ORIGINAL", "EXTERNAL")
                for a in (False, True)
            ],
        )

    def test_no_live_mode(self):
        status, reply = self.invoke("--live")
        self.assertEqual((status, reply["decision"]), (1, "BLOCK"))
        self.assertNotIn("cases", reply)
