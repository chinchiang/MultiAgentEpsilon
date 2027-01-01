"""受理、結案與故障復原。 / Admission, finalization and fault recovery."""

from pathlib import Path
from tempfile import TemporaryDirectory
import multiprocessing as mp
import unittest
from test_extra37 import crash
from test37 import lose
from v37 import Coordinator, SQLite
from fifo37 import Queued
from rows37 import RowSQLite
from move37 import export
from machine import Refused
from history37 import verify, replay


class Admission(unittest.TestCase):
    def ledger(self, cls=Coordinator, factory=SQLite, mode="DELETE"):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        return cls.create(root / "gate", "ledger", factory(root / "store", mode))

    def test_exit_after_admission(self):
        for cls in (Coordinator, Queued):
            for store in (SQLite, RowSQLite):
                for mode in ("DELETE", "WAL"):
                    with self.subTest(
                        cls=cls.__name__, store=store.__name__, mode=mode
                    ):
                        g = self.ledger(cls, store, mode)
                        child = mp.get_context("spawn").Process(
                            target=crash, args=(g, "admitted")
                        )
                        child.start()
                        child.join(6)
                        if child.is_alive():
                            child.kill()
                            child.join()
                        self.assertEqual(child.exitcode, 37)
                        g = cls(g.root, g.key, g.store)
                        self.assertIsNone(g.attempts()[0]["response_ns"])
                        self.assertIn("a", g.unresolved())
                        with self.assertRaises(Refused):
                            export(g, g.root.parent / "out")
                        self.assertEqual(
                            g.request("a", "revoke", "y")["outcome"], "PENDING"
                        )
                        self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")
                        self.assertIn("a", g.unresolved())
                        self.assertEqual(
                            g.request("a", "revoke", "y")["outcome"], "CONFLICT"
                        )
                        self.assertEqual(
                            g.request("a", "revoke", "x")["outcome"], "COMMITTED"
                        )
                        self.assertEqual(len(g.view()["audit"]), 1)
                        self.assertEqual(replay(g.attempts()), "PASS")

    def test_committed_recovery_transfers_binding(self):
        g = self.ledger()
        self.assertEqual(
            g.request("a", "revoke", "x", hook=lose("committed"))["outcome"], "UNKNOWN"
        )
        self.assertEqual(g.recover()["outcome"], "COMMITTED")
        self.assertFalse(g.unresolved())
        self.assertEqual(g.request("a", "revoke", "y")["outcome"], "CONFLICT")
        self.assertEqual(g.request("a", "revoke", "x")["outcome"], "COMMITTED")
        self.assertEqual(len(g.view()["audit"]), 1)
        self.assertEqual(verify(g.attempts()), "PASS")
        self.assertEqual(replay(g.attempts()), "PASS")

    def test_unavailable_receipt_preserves_original_binding(self):
        g = self.ledger()
        g.request("a", "revoke", "x", hook=lose("written"))
        self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")
        prior = g.unresolved()
        missing = g.store.path.rename(g.root.parent / "absent")
        self.assertEqual(g.request("a", "revoke", "y")["outcome"], "UNKNOWN")
        self.assertEqual(g.attempts()[-1]["transaction_outcome"], "UNKNOWN")
        self.assertEqual(g.recover()["outcome"], "UNKNOWN")
        missing.rename(g.store.path)
        self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")
        self.assertEqual(g.unresolved(), prior)
        self.assertEqual(g.submit("a", "revoke", "y")["outcome"], "CONFLICT")
        self.assertEqual(g.request("a", "revoke", "x")["outcome"], "COMMITTED")
        self.assertEqual(replay(g.attempts()), "PASS")

    def test_deadline_while_control_is_held(self):
        import fcntl
        from threading import Timer

        g = self.ledger()
        seen = []
        with (g.root / "control").open("rb") as fd:
            fcntl.flock(fd, fcntl.LOCK_EX)
            release = Timer(0.4, fcntl.flock, args=(fd, fcntl.LOCK_UN))
            release.start()
            try:
                import time

                start = time.monotonic()
                reply = g.request("late", "revoke", "x", hook=seen.append, budget=0.03)
                elapsed = time.monotonic() - start
            finally:
                release.join()
        self.assertEqual(reply["outcome"], "BUSY")
        self.assertLess(elapsed, 0.3)
        self.assertNotIn("admitted", seen)
        self.assertFalse(g.unresolved())
        self.assertEqual(g.attempts()[0]["transaction_outcome"], "BUSY")

    def test_deadline_before_lookup_preserves_existing_intent(self):
        import time

        g = self.ledger()
        g.request("a", "revoke", "x", hook=lose("written"))
        g.recover()
        before = g.unresolved()

        def slow(stage):
            if stage == "before":
                time.sleep(0.12)

        self.assertEqual(
            g.request("a", "revoke", "y", budget=0.07, hook=slow)["outcome"], "BUSY"
        )
        self.assertEqual(g.unresolved(), before)
        self.assertEqual(g.request("a", "revoke", "y")["outcome"], "CONFLICT")

    def test_finalized_before_reply(self):
        g = self.ledger()

        def stop(stage):
            if stage == "reply":
                raise SystemExit

        with self.assertRaises(SystemExit):
            g.request("a", "revoke", "x", hook=stop)
        other = Coordinator(g.root, g.key, g.store)
        self.assertFalse(other.unresolved())
        self.assertEqual(other.attempts()[0]["transaction_outcome"], "COMMITTED")
        self.assertEqual(other.recover()["outcome"], "READY")
        self.assertEqual(other.request("a", "revoke", "x")["outcome"], "COMMITTED")
        self.assertEqual(len(other.view()["audit"]), 1)

    def test_direct_submit_cannot_attach_to_completed_attempt(self):
        g = self.ledger()
        g.request("a", "revoke", "x")
        original = g.attempts()[0]
        result = g.submit(
            "other",
            "revoke",
            "y",
            attempt_id=original["attempt_id"],
            hook=lose("written"),
        )
        self.assertEqual(result["decision"], "BLOCK")
        self.assertEqual(g.recover()["outcome"], "READY")
        self.assertEqual(g.attempts(), [original])
        self.assertFalse(g.unresolved())
        self.assertEqual(len(g.view()["audit"]), 1)

    def test_mismatched_recovery_owner_blocks(self):
        g = self.ledger()
        g.request("other", "revoke", "y")
        original = g.attempts()[0]
        g.request("a", "revoke", "x", hook=lose("written"))
        with g.control() as (gate, save):
            gate["pending"]["attempt_id"] = original["attempt_id"]
            save()
        self.assertEqual(g.recover()["outcome"], "UNKNOWN")
        self.assertEqual(g.request("next", "revoke", "z")["decision"], "BLOCK")

    def test_legacy_history_still_replays(self):
        g = self.ledger()
        rows = legacy_commit(g.root.parent)
        self.assertEqual(verify(rows), "PASS")
        self.assertEqual(replay(rows), "PASS")
        with self.assertRaises(Refused):
            Coordinator(
                g.root.parent / "old", "ledger", SQLite(g.root.parent / "prior")
            )


def legacy_commit(root):
    import subprocess, sys, json

    previous = Path(__file__).resolve().parent.parent / "previous"
    subprocess.run(
        [
            sys.executable,
            "-c",
            """import json,sys
from pathlib import Path
from v37 import Coordinator,SQLite
from test37 import lose
root=Path(sys.argv[1])
g=Coordinator.create(root/'old','ledger',SQLite(root/'prior'))
assert g.request('a','revoke','x',hook=lose('committed'))['outcome']=='UNKNOWN'
assert g.recover()['outcome']=='COMMITTED'
assert 'a' in g.unresolved()
(root/'legacy.json').write_text(json.dumps(g.attempts()))
""",
            str(root),
        ],
        cwd=previous,
        check=True,
        timeout=10,
    )
    return json.loads((root / "legacy.json").read_text())
