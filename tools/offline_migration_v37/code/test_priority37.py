"""切換優先權與排空。 / Cutover priority and draining."""

import tempfile, unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
from move37 import move
from process_review37 import before_reply
from rows37 import RowSQLite
from v37 import Coordinator, SQLite


class Priority(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = RowSQLite(self.root / "source", "WAL")
        self.g = Coordinator.create(self.root / "gate", "ledger", self.source)
        self.target = SQLite(self.root / "target")

    def test_move_waits_for_admitted_reply(self):
        waiting = Event()
        release = Event()

        def hold():
            waiting.set()
            release.wait(4)

        with ThreadPoolExecutor(2) as pool:
            active = pool.submit(before_reply, self.g, "first", hold)
            self.assertTrue(waiting.wait(3))
            transfer = pool.submit(move, self.g, self.target, self.root / "out")
            try:
                from concurrent.futures import wait

                self.assertFalse(wait([transfer], timeout=0.05).done)
            finally:
                release.set()
            self.assertEqual(active.result()["outcome"], "COMMITTED")
            new = transfer.result()
        self.assertEqual(new.view()["revoked"], ["x"])
        self.assertEqual(new.attempts()[0]["transaction_outcome"], "COMMITTED")

    def test_new_calls_cannot_pass_waiting_cutover(self):
        waiting = Event()
        release = Event()
        draining = Event()

        def hold():
            waiting.set()
            release.wait(4)

        def stage(value):
            if value == "DRAINING":
                draining.set()

        with ThreadPoolExecutor(2) as pool:
            active = pool.submit(before_reply, self.g, "first", hold)
            self.assertTrue(waiting.wait(3))
            transfer = pool.submit(move, self.g, self.target, self.root / "out", stage)
            try:
                self.assertTrue(draining.wait(0.75))
                peer = Coordinator(self.g.root, self.g.key, self.source)
                self.assertEqual(
                    peer.request("later", "revoke", "y")["outcome"], "BUSY"
                )
                self.assertEqual(
                    peer.submit("direct", "revoke", "y")["outcome"], "BUSY"
                )
                self.assertFalse(transfer.done())
            finally:
                release.set()
            self.assertEqual(active.result()["outcome"], "COMMITTED")
            new = transfer.result()
        self.assertEqual(new.view()["revoked"], ["x"])
        self.assertEqual(
            [(a["operation_id"], a["transaction_outcome"]) for a in new.attempts()],
            [("first", "COMMITTED"), ("later", "BUSY"), ("direct", "BUSY")],
        )
        self.assertEqual(new.request("later", "revoke", "y")["outcome"], "COMMITTED")

    def test_active_cutover_blocks_old_coordinator(self):
        import subprocess, sys

        previous = Path(__file__).resolve().parent.parent / "baseline"
        self.assertTrue((previous / "v37.py").exists())
        results = []

        def check(stage):
            if stage == "DRAINING":
                child = subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        """import sys
from pathlib import Path
from v37 import Coordinator
from rows37 import RowSQLite
from machine import Refused
root=Path(sys.argv[1])
try:
    g=Coordinator(root/'gate','ledger',RowSQLite(root/'source','WAL'))
except Refused:
    sys.exit(0)
sys.exit(0 if g.submit('old','revoke','legacy')['decision']=='BLOCK' else 1)
""",
                        str(self.root),
                    ],
                    cwd=previous,
                    timeout=10,
                )
                results.append(child.returncode)

        new = move(self.g, self.target, self.root / "out", check)
        self.assertEqual(results, [0])
        self.assertFalse(new.view()["audit"])
