"""離線遷移反例與正常流程。 / Offline migration scenarios and controls."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fixtures import Lab
from machine import POLICY

CASES = POLICY["pending_acceptance_cases"]


class Scenarios(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.lab = Lab(Path(self.tmp.name) / "ledger.db")

    def test_contract(self):
        for name, expected in CASES.items():
            with self.subTest(name=name):
                lab = Lab.for_case(Path(self.tmp.name) / (name + ".db"), name)
                self.assertEqual(lab.scenario(name), expected)

    def test_complete(self):
        for path in ("ORIGINAL", "EXTERNAL"):
            lab = Lab(Path(self.tmp.name) / (path + ".db"), path)
            lab.until("CLOSED")
            self.assertEqual(lab.state, "CLOSED")
            self.assertTrue(all(row["publishable"] is False for row in lab.events()))
            self.assertEqual(lab.step("merge"), "BLOCK")

    def test_restart_and_replay(self):
        l = self.lab
        l.until("SWITCHED")
        ticket = l.issue("merge")
        self.assertEqual(l.submit(ticket), "SUBMITTED")
        l.restart()
        self.assertEqual(l.submit(ticket), "BLOCK")
        self.assertEqual(l.state, "SUBMITTED")
        self.assertEqual(sum(e["result"] == "SUBMITTED" for e in l.events()), 1)

    def test_independent_signatures(self):
        for i, fault in enumerate(("absent", "duplicate", "edited", "wrong_purpose")):
            l = Lab(Path(self.tmp.name) / str(i))
            grant = l.grants["migration"]
            sig = grant["signatures"]
            if fault == "absent":
                del sig["reviewer"]
            if fault == "duplicate":
                sig["reviewer"] = sig["owner"]
            if fault == "edited":
                grant["body"]["expires"] += 1
            if fault == "wrong_purpose":
                l.grants["migration"] = l.grants["recovery"]
            self.assertEqual(l.step("enter"), "BLOCK")
            self.assertEqual(l.state, "NEW")

    def test_revocation_between_challenge_and_submission(self):
        l = self.lab
        l.until("SWITCHED")
        req = l.issue("merge")
        l.engine.revoke(
            l.grants["migration"]["body"]["serial"], operation_id="trial-revoke"
        )
        l.restart()
        self.assertEqual(l.submit(req), "BLOCK")
        l.until("CLOSED", abort=True)
        self.assertFalse(any(e["result"] == "SUBMITTED" for e in l.events()))

    def test_no_credential_in_evidence(self):
        l = self.lab
        req = l.issue("enter")
        req["monitor"]["body"]["bad"] = "PRIVATE_SAMPLE"
        self.assertEqual(l.submit(req), "BLOCK")
        self.assertNotIn("PRIVATE_SAMPLE", json.dumps(l.events()))

    def test_interrupted_requires_fresh_reconciliation(self):
        l = self.lab
        l.until("RESTORED")
        old = l.issue("release")
        self.assertEqual(
            l.engine.interrupt(operation_id="trial-interrupt"), "RECONCILE_BEFORE_WRITE"
        )
        l.restart()
        self.assertEqual(l.submit(old), "BLOCK")
        self.assertEqual(l.step("release"), "BLOCK")
        self.assertEqual(l.step("reconcile"), "RESTORED")
        l.until("CLOSED")

    def test_lost_monitor_cannot_resume_automatically(self):
        l = self.lab
        l.until("VERIFIED")
        req = l.issue("restore")
        req["monitor"] = None
        self.assertEqual(l.submit(req), "STOP_AUTOMATION_AND_ESCALATE")
        l.restart()
        self.assertEqual(l.step("restore"), "BLOCK")
        self.assertEqual(l.step("reconcile"), "BLOCK")

    def test_unknown_result_never_resubmitted(self):
        l = self.lab
        l.until("SUBMITTED")
        self.assertEqual(l.step("resolve", outcome="UNKNOWN"), "STOP_WRITES_AND_ALERT")
        self.assertEqual(l.step("merge"), "BLOCK")
        self.assertEqual(l.step("resolve"), "BLOCK")

    def test_recovery_grant_must_remain_available(self):
        l = self.lab
        l.until("SWITCHED")
        l.engine.revoke(
            l.grants["recovery"]["body"]["serial"], operation_id="trial-revoke"
        )
        self.assertEqual(l.step("merge"), "BLOCK")

    def test_stale_reads_and_wrong_source(self):
        from machine import rule_view

        l = self.lab
        l.until("SWITCHED")
        old = l.issue("merge")
        l.now += 60
        self.assertEqual(l.submit(old), "BLOCK")
        first = rule_view(l.state)
        self.assertEqual(
            l.step("merge", reads=[first, dict(first, sources=[15368])]), "BLOCK"
        )
        self.assertEqual(l.step("merge", approved=False), "BLOCK")
        self.assertEqual(l.state, "SWITCHED")

    def test_competing_submissions(self):
        from concurrent.futures import ThreadPoolExecutor

        l = self.lab
        l.until("SWITCHED")
        req = l.issue("merge")
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(
                pool.map(l.submit, [req, req]), ["BLOCK", "SUBMITTED"]
            )

    def test_amendment_expiry(self):
        l = self.lab
        l.until("SWITCHED")
        l.now = 9000
        self.assertEqual(l.step("abort"), "BLOCK")

    def test_wrong_public_key_after_restart(self):
        from machine import Refused

        l = self.lab
        l.until("READY")
        l.keys["owner"] = l.keys["reviewer"]
        with self.assertRaises(Refused):
            l.restart()

    def test_early_rollback(self):
        for state in ("FROZEN", "PARALLEL", "SWITCHED"):
            l = Lab(Path(self.tmp.name) / state)
            l.until(state)
            l.until("CLOSED", abort=True)
            self.assertFalse(any(e["result"] == "SUBMITTED" for e in l.events()))

    def test_stale_entry(self):
        self.assertEqual(self.lab.step("enter", observed=1), "BLOCK")

    def test_close_requires_verified_release(self):
        l = self.lab
        l.until("RESTORED")
        self.assertEqual(l.step("release", release=[]), "STOP_WRITES_AND_ALERT")
        self.assertEqual(l.state, "RESTORED")

    def test_clock_rollback(self):
        l = self.lab
        l.until("SWITCHED")
        l.now = 2800
        self.assertEqual(l.step("merge"), "RECOVERY_ONLY")
        l.now = 1005
        from machine import Refused

        with self.assertRaises(Refused):
            l.issue("merge")

    def test_interrupt_after_release(self):
        l = self.lab
        l.until("PENDING_ACCEPTANCE")
        self.assertEqual(
            l.engine.interrupt(operation_id="trial-interrupt"), "REMAIN_OPEN_AND_ALERT"
        )
        self.assertEqual(l.step("close"), "BLOCK")
        self.assertEqual(l.step("reconcile"), "PENDING_ACCEPTANCE")
        self.assertEqual(l.step("close"), "CLOSED")

    def test_signature_failure_consumes_challenge(self):
        import copy

        l = self.lab
        req = l.issue("enter")
        fake = copy.deepcopy(req)
        fake["monitor"]["body"]["reads"][1]["frozen"] = True
        self.assertEqual(l.submit(fake), "BLOCK")
        self.assertEqual(l.submit(req), "BLOCK")

    def test_both_paths_require_all_qualifications(self):
        for path in ("ORIGINAL", "EXTERNAL"):
            l = Lab(Path(self.tmp.name) / path, path)
            self.assertEqual(l.step("enter", cycles=1), "BLOCK")
            for missing in l.qual:
                self.assertEqual(
                    l.step("enter", qualification=[k for k in l.qual if k != missing]),
                    "BLOCK",
                )

    def test_wrong_merge_tree(self):
        l = self.lab
        l.until("SUBMITTED")
        self.assertEqual(l.step("resolve", tree="unexpected"), "STOP_WRITES_AND_ALERT")
        self.assertEqual(l.state, "SUBMITTED")

    def test_monitor_lost_before_submission(self):
        l = self.lab
        l.until("SWITCHED")
        req = l.issue("merge")
        req["monitor"] = None
        self.assertEqual(l.submit(req), "STOP_AUTOMATION_AND_ESCALATE")
        self.assertEqual(l.step("merge"), "BLOCK")

    def test_two_signers_required_for_each_purpose(self):
        for name in ("monitor-substitution", "migration", "recovery"):
            for role in ("owner", "reviewer"):
                with self.subTest(name=name, role=role):
                    l = Lab(Path(self.tmp.name) / (name + role))
                    del l.grants[name]["signatures"][role]
                    self.assertEqual(l.step("enter"), "BLOCK")

    def test_restart_with_another_signer_is_denied(self):
        from machine import Refused
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        l = self.lab
        l.until("FROZEN")
        l.keys["monitor"] = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        with self.assertRaises(Refused):
            l.restart()

    def test_recovery_expiry_and_mid_run_amendment_revocation(self):
        for fault in ("expired", "revoked"):
            l = Lab(Path(self.tmp.name) / fault)
            l.until("VERIFIED")
            if fault == "expired":
                l.now = 8000
            else:
                l.engine.revoke(
                    l.grants["monitor-substitution"]["body"]["serial"],
                    operation_id="trial-revoke",
                )
            self.assertEqual(l.step("restore"), "BLOCK")
            self.assertEqual(l.state, "VERIFIED")

    def test_unmerged_outcome_requires_verified_base(self):
        l = self.lab
        l.until("SUBMITTED")
        self.assertEqual(l.step("resolve", outcome="B", main="B"), "VERIFIED")
        l.until("CLOSED")
        self.assertEqual(l.engine.snapshot()["outcome"], "B")

    def test_bad_signed_diagnostics_do_not_qualify(self):
        self.assertEqual(self.lab.step("enter", diagnostics="unknown"), "BLOCK")

    def test_closure_missing_revocation_record(self):
        l = self.lab
        l.until("PENDING_ACCEPTANCE")
        missing = [
            x
            for x in POLICY["recovery"]["closure_requires"]
            if x != "revocation_record"
        ]
        self.assertEqual(l.step("close", closure=missing), "REMAIN_OPEN_AND_ALERT")
        self.assertEqual(l.state, "PENDING_ACCEPTANCE")
