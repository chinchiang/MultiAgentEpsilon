"""只在合成帳本注入故障。 / Inject faults in disposable synthetic ledgers only."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from fixtures import Lab
from machine import Refused


class Faults(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.lab = Lab(Path(temp.name) / "trial.db")

    def deny_entry(self, **changes):
        self.assertEqual(self.lab.step("enter", **changes), "BLOCK")
        self.assertEqual(self.lab.state, "NEW")

    def test_watchdog_offline(self):
        self.deny_entry(watchdog=False)

    def test_phase_mismatch(self):
        self.deny_entry(phase="MISMATCH")

    def test_incomplete_monitor(self):
        self.deny_entry(errors=["incomplete"])

    def test_observation_at_request(self):
        self.deny_entry(observed=self.lab.now + 1)

    def test_observation_future(self):
        self.deny_entry(observed=self.lab.now + 4)

    def test_observation_float(self):
        self.deny_entry(observed=float(self.lab.now + 2))

    def test_watchdog_boundary(self):
        self.deny_entry(routine_at=self.lab.now + 3 - 600)

    def test_schedule_after_challenge(self):
        self.deny_entry(routine_at=self.lab.now + 2)

    def test_schedule_not_integer(self):
        self.deny_entry(routine_at=float(self.lab.now))

    def test_schedule_just_fresh(self):
        self.assertEqual(
            self.lab.step("enter", routine_at=self.lab.now + 3 - 599),
            "ELIGIBLE_FOR_MONITOR_GATE_ONLY",
        )

    def test_no_new_read(self):
        self.deny_entry(reads=[], read_offsets=[])

    def test_read_on_boundary(self):
        self.deny_entry(read_offsets=(0, 2))

    def test_read_wrong_type(self):
        self.deny_entry(read_offsets=(1.0, 2))

    def test_out_of_order_reads(self):
        self.deny_entry(read_offsets=(2, 1))

    def test_monitor_receipt_inconsistent(self):
        req = self.lab.issue("enter")
        body = req["monitor"]["body"]
        body["receipt"] = "missing"
        req["monitor"] = self.lab.sign(body, ("monitor",))
        self.assertEqual(self.lab.submit(req), "BLOCK")

    def test_read_different_challenge(self):
        req = self.lab.issue("enter")
        body = req["monitor"]["body"]
        body["reads"][0]["nonce"] = "prior"
        req["monitor"] = self.lab.sign(body, ("monitor",))
        self.assertEqual(self.lab.submit(req), "BLOCK")

    def test_superseded_challenge(self):
        old = self.lab.issue("enter")
        new = self.lab.issue("enter")
        self.assertEqual(self.lab.submit(old), "BLOCK")
        self.assertEqual(self.lab.submit(new), "ELIGIBLE_FOR_MONITOR_GATE_ONLY")

    def test_entry_wrong_main(self):
        self.assertEqual(self.lab.step("enter", main="other"), "STOP_WRITES_AND_ALERT")
        self.assertEqual(self.lab.state, "NEW")

    def test_challenge_exactly_expired(self):
        req = self.lab.issue("enter")
        self.lab.now = req["challenge"]["requested"] + 60
        self.assertEqual(self.lab.submit(req), "BLOCK")

    def test_bad_check(self):
        self.lab.until("SWITCHED")
        self.assertEqual(self.lab.step("merge", check="failure"), "BLOCK")

    def test_unexpected_parents(self):
        self.lab.until("SUBMITTED")
        self.assertEqual(
            self.lab.step("resolve", parents=["H", "B"]), "STOP_WRITES_AND_ALERT"
        )

    def test_transition_skipped(self):
        self.assertEqual(self.lab.step("freeze"), "BLOCK")
        self.assertEqual(self.lab.state, "NEW")

    def test_missing_grant(self):
        del self.lab.grants["recovery"]
        self.deny_entry()

    def test_expiry_exact(self):
        self.lab.now = 2797
        self.deny_entry()

    def test_wrong_ledger_identity(self):
        self.lab.scope["pr"] += 1
        with self.assertRaises(Refused):
            self.lab.restart()

    def test_clock_skew_retires_pending(self):
        req = self.lab.issue("enter")
        self.lab.now = 1
        self.assertEqual(self.lab.submit(req), "BLOCK")
        self.assertIsNone(self.lab.engine.snapshot()["pending"])

    def test_interrupt_retires_pending(self):
        self.lab.until("READY")
        self.lab.issue("freeze")
        self.lab.engine.interrupt(operation_id="trial-interrupt")
        self.assertIsNone(self.lab.engine.snapshot()["pending"])
        self.assertEqual(self.lab.engine.snapshot()["pause"], "RECHECK")

    def test_audit_write_abort(self):
        l = self.lab
        l.until("SWITCHED")
        req = l.issue("merge")
        before = l.engine.snapshot()
        with l.engine.tx() as db:
            db.execute(
                "CREATE TRIGGER test_abort BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test'); END"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            l.submit(req)
        l.restart()
        self.assertEqual(l.engine.snapshot(), before)
        with l.engine.tx() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM used").fetchone()[0], 1)
            db.execute("DROP TRIGGER test_abort")
        self.assertEqual(l.submit(req), "SUBMITTED")
        self.assertEqual(l.submit(req), "BLOCK")

    def test_state_savepoint(self):
        l = self.lab
        l.until("SWITCHED")
        req = l.issue("merge")
        with l.engine.tx() as db:
            db.execute(
                "CREATE TRIGGER test_abort BEFORE UPDATE OF state ON run BEGIN SELECT RAISE(ABORT,'test'); END"
            )
        self.assertEqual(l.submit(req), "BLOCK")
        l.restart()
        self.assertEqual(l.state, "SWITCHED")
        self.assertIsNone(l.engine.snapshot()["pending"])
        self.assertEqual(l.events()[-1]["error_type"], "IntegrityError")
        with l.engine.tx() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM used").fetchone()[0], 1)

    def test_release_interrupted(self):
        l = self.lab
        l.until("RESTORED")
        l.step("release")
        l.engine.interrupt(operation_id="trial-interrupt")
        l.restart()
        self.assertEqual(l.step("reconcile"), "PENDING_ACCEPTANCE")
        self.assertEqual(l.step("close", routine_at=l.now), "REMAIN_OPEN_AND_ALERT")
