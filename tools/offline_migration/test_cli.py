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

    def test_storage_failure_preserves_pending_pair(self):
        import tempfile
        import sqlite3
        from contextlib import closing

        with tempfile.TemporaryDirectory() as tmp:
            script = """
import sys, runpy, tempfile, sqlite3
from contextlib import closing
from pathlib import Path
tempfile.tempdir = sys.argv.pop()
def unavailable(event, args):
    if event == "sqlite3.connect" and str(args[0]).endswith(".db"):
        control = Path(str(args[0]) + ".control")
        if control.is_file() and control.stat().st_size:
            with closing(sqlite3.connect(control.as_uri() + "?mode=ro", uri=True)) as db:
                if db.execute("SELECT pending FROM gate").fetchone()[0]:
                    raise OSError("private")
sys.addaudithook(unavailable)
runpy.run_path(sys.argv.pop(), run_name="__main__")
"""
            proc = subprocess.run(
                [
                    sys.executable,
                    "-IB",
                    "-c",
                    script,
                    Path(__file__).with_name("run.py"),
                    tmp,
                ],
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn(b"private", proc.stdout + proc.stderr)
            reply = json.loads(proc.stdout)
            self.assertEqual(reply["decision"], "BLOCK")
            self.assertIn("recovery_directory", reply)
            folder = Path(reply["recovery_directory"])
            self.assertEqual(folder.parent, Path(tmp))
            self.assertEqual(folder.stat().st_mode & 0o077, 0)
            (ledger,) = folder.glob("*.db")
            from fixtures import Rehearsal

            status = Rehearsal.inspect_retained(ledger)
            self.assertEqual(status, {"decision": "BLOCK", "outcome": "NOT_COMMITTED"})
            with closing(
                sqlite3.connect(ledger.as_uri() + ".control?mode=ro", uri=True)
            ) as db:
                self.assertIsNotNone(
                    db.execute("SELECT pending FROM gate").fetchone()[0]
                )

    def test_fault_matrix_refuses_missing_policy(self):
        import tempfile
        import shutil

        with tempfile.TemporaryDirectory() as tmp:
            for name in ("faults", "crash", "machine", "guard", "fixtures"):
                shutil.copy(Path(__file__).with_name(name + ".py"), tmp)
            proc = subprocess.run(
                [sys.executable, "-IB", Path(tmp) / "faults.py"],
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr, b"")
            self.assertEqual(proc.stdout.splitlines()[-1], b"BLOCK 0")
