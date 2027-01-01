"""受審版回歸案例。 / Regression cases for the reviewed version."""

import tempfile
import unittest
from pathlib import Path
from fixtures import Lab
from machine import Refused, rule_view


class Repairs(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lab = Lab(Path(tmp.name) / "state.db", "ORIGINAL")

    def test_interrupted_submission_merged(self):
        l = self.lab
        l.until("SUBMITTED")
        l.engine.interrupt(operation_id="trial-interrupt")
        l.restart()
        self.assertEqual(l.step("reconcile", main="M", outcome="M"), "VERIFIED")
        l.until("CLOSED")
        self.assertEqual(sum(e["result"] == "SUBMITTED" for e in l.events()), 1)

    def test_interrupted_submission_base(self):
        l = self.lab
        l.until("SUBMITTED")
        l.engine.interrupt(operation_id="trial-interrupt")
        self.assertEqual(l.step("reconcile", main="B", outcome="B"), "VERIFIED")

    def test_interrupted_submission_unknown(self):
        l = self.lab
        l.until("SUBMITTED")
        l.engine.interrupt(operation_id="trial-interrupt")
        self.assertEqual(
            l.step("reconcile", main="B", outcome="UNKNOWN"), "STOP_WRITES_AND_ALERT"
        )

    def test_release_must_be_observed(self):
        l = self.lab
        l.until("RESTORED")
        self.assertEqual(l.step("release"), "WAIT_RELEASE")
        self.assertEqual(l.step("close"), "BLOCK")
        self.assertEqual(
            l.step("confirm", reads=[rule_view("RESTORED")] * 2),
            "STOP_WRITES_AND_ALERT",
        )
        self.assertEqual(l.state, "WAIT_RELEASE")

    def test_interrupted_confirmation(self):
        l = self.lab
        l.until("READY")
        self.assertEqual(l.step("freeze"), "WAIT_FREEZE")
        l.engine.interrupt(operation_id="trial-interrupt")
        l.restart()
        self.assertEqual(l.step("freeze"), "BLOCK")
        self.assertEqual(l.step("reconcile"), "FROZEN")

    def test_new_challenge_old_evidence(self):
        l = self.lab
        l.until("SWITCHED")
        self.assertEqual(l.step("merge", observed=1), "BLOCK")

    def test_read_times(self):
        l = self.lab
        l.until("SWITCHED")
        self.assertEqual(l.step("merge", read_offsets=(0, 0)), "BLOCK")
        self.assertEqual(l.step("merge", read_offsets=(-1, 1)), "BLOCK")
        self.assertEqual(l.step("merge", read_offsets=(1, 3)), "BLOCK")

    def test_both_authorities_expired(self):
        l = self.lab
        l.until("SWITCHED")
        l.now = 8100
        self.assertEqual(l.step("merge"), "BLOCK")
        self.assertEqual(l.step("abort"), "BLOCK")

    def test_expired_before_freeze(self):
        l = self.lab
        l.until("READY")
        l.now = 2900
        self.assertEqual(l.step("freeze"), "BLOCK")
        self.assertEqual(l.step("abort"), "CANCELLED")
        self.assertEqual(l.step("freeze"), "BLOCK")

    def test_clock_regression_before_apply(self):
        l = self.lab
        l.until("SWITCHED")
        req = l.issue("merge")
        l.now = req["challenge"]["requested"] - 1
        before = len(l.events())
        self.assertEqual(l.submit(req), "BLOCK")
        self.assertEqual(len(l.events()), before + 1)
        self.assertEqual(l.events()[-1]["action"], "clock")
        self.assertEqual(l.engine.snapshot()["pause"], "RECHECK")
        l.now += 1
        self.assertEqual(l.submit(req), "BLOCK")

    def test_clock_regression_before_challenge(self):
        l = self.lab
        l.until("SWITCHED")
        before = len(l.events())
        l.now = 1
        with self.assertRaises(Refused):
            l.issue("merge")
        self.assertEqual(len(l.events()), before + 1)

    def test_audit_fields(self):
        l = self.lab
        l.until("READY")
        e = l.events()[-1]
        self.assertTrue(
            {
                "actor",
                "action",
                "tick",
                "state",
                "next_state",
                "evidence_sha256",
                "authority_sha256",
            }
            <= set(e)
        )
        self.assertEqual(e["action"], "enter")
        self.assertEqual(len(e["authority_sha256"]), 64)

    def test_confirmation_offline(self):
        l = self.lab
        l.until("RESTORED")
        l.step("release")
        req = l.issue("confirm")
        req["monitor"] = None
        self.assertEqual(l.submit(req), "STOP_AUTOMATION_AND_ESCALATE")
        self.assertEqual(l.state, "WAIT_RELEASE")

    def test_confirmation_disagreement(self):
        l = self.lab
        l.until("RESTORED")
        l.step("release")
        views = [rule_view("PENDING_ACCEPTANCE"), rule_view("RESTORED")]
        self.assertEqual(l.step("confirm", reads=views), "STOP_WRITES_AND_ALERT")

    def test_missing_merge_details(self):
        for field in ("parents", "tree", "outcome"):
            l = Lab(self.lab.filename.with_suffix("." + field))
            l.until("SUBMITTED")
            req = l.issue("resolve")
            verifier = req["verifier"]["body"]
            del verifier["facts"][field]
            req["verifier"] = l.sign(verifier, ("verifier",))
            monitor = req["monitor"]["body"]
            from machine import digest

            monitor["receipt"] = digest(req["verifier"])
            req["monitor"] = l.sign(monitor, ("monitor",))
            self.assertEqual(l.submit(req), "STOP_WRITES_AND_ALERT")

    def test_scheduled_observation_expired(self):
        self.assertEqual(self.lab.step("enter", routine_at=1), "BLOCK")

    def test_scheduled_observation_before_release(self):
        l = self.lab
        l.until("PENDING_ACCEPTANCE")
        self.assertEqual(l.step("close", routine_at=l.now - 1), "REMAIN_OPEN_AND_ALERT")

    def test_read_and_fact_time_audited(self):
        l = self.lab
        l.step("enter")
        e = l.events()[-1]
        self.assertEqual(
            (e["observed"], e["first_read"], e["second_read"]),
            (l.now, l.now - 1, l.now),
        )

    def test_expired_recovery_alert(self):
        l = self.lab
        l.until("SWITCHED")
        l.now = 8100
        self.assertEqual(l.step("merge"), "BLOCK")
        self.assertTrue(l.events()[-1]["alert"])
        self.assertEqual(l.engine.snapshot()["pause"], "ESCALATED")
