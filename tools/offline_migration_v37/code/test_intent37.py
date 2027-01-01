"""操作意圖與交易逾時。 / Operation intents and transaction timeouts."""

import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from v37 import Coordinator, SQLite


class Intent(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.g = Coordinator.create(root / "gate", "ledger", SQLite(root / "biz"))

    def test_timeout_after_commit_requires_recovery(self):
        def lose_reply(point):
            if point == "committed":
                time.sleep(0.15)
                raise TimeoutError

        g = self.g
        reply = g.request("same", "revoke", "x", hook=lose_reply, budget=0.1)
        self.assertEqual(reply["outcome"], "UNKNOWN")
        self.assertNotIn("BUSY", [a["transaction_outcome"] for a in g.attempts()])
        self.assertEqual(g.request("other", "revoke", "z")["outcome"], "PENDING")
        self.assertEqual(g.recover()["outcome"], "COMMITTED")
        self.assertEqual(g.request("same", "revoke", "x")["outcome"], "COMMITTED")
        self.assertEqual(len(g.view()["audit"]), 1)

    def test_control_timeout_leaves_no_new_intent(self):
        import fcntl
        from threading import Timer

        g = self.g
        with (g.root / "control").open("rb") as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            release = Timer(0.5, fcntl.flock, args=(fd, fcntl.LOCK_UN))
            release.start()
            try:
                reply = g.request("same", "revoke", "x", budget=0.1)
            finally:
                release.join()
        self.assertEqual(reply["outcome"], "BUSY")
        self.assertEqual(g.attempts()[0]["transaction_outcome"], "BUSY")
        self.assertFalse(g.unresolved())
        self.assertEqual(g.view()["audit"], [])
        self.assertEqual(g.request("same", "revoke", "y")["outcome"], "COMMITTED")

    def overlap(self, first_arg, next_arg, *, stall=False):
        g = self.g
        peer = Coordinator(g.root, g.key, g.store)
        entered = Event()

        def interrupt(point):
            if stall and point == "written":
                raise ConnectionError

        def concurrent():
            entered.set()
            return peer.request("same", "revoke", next_arg, hook=interrupt)

        with ThreadPoolExecutor(1) as pool:
            other = None

            def launch(point):
                nonlocal other
                if point == "admitted":
                    other = pool.submit(concurrent)
                    if not entered.wait(3):
                        raise TimeoutError
                    if stall:
                        time.sleep(0.35)

            first = g.request(
                "same", "revoke", first_arg, hook=launch, budget=0.25 if stall else 5
            )
            self.assertIsNotNone(other)
            return first["outcome"], other.result()["outcome"]

    def test_receipt_survives_concurrent_conflict(self):
        g = self.g
        self.assertEqual(g.request("same", "revoke", "x")["outcome"], "COMMITTED")
        self.assertEqual(self.overlap("y", "x"), ("CONFLICT", "COMMITTED"))
        self.assertEqual(len(g.view()["audit"]), 1)
        self.assertFalse(g.unresolved())

    def test_concurrent_retry_retains_intent_after_timeout(self):
        g = self.g
        self.assertEqual(self.overlap("x", "x", stall=True), ("BUSY", "UNKNOWN"))
        self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")
        self.assertIn("same", g.unresolved())
        self.assertEqual(g.request("same", "revoke", "y")["outcome"], "CONFLICT")
        self.assertEqual(g.request("same", "revoke", "x")["outcome"], "COMMITTED")
        self.assertEqual(len(g.view()["audit"]), 1)
