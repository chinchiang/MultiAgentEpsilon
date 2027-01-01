"""離線狀態與稽核邊界。 / Offline state and audit boundaries."""

from pathlib import Path
import tempfile
import unittest

from fixtures import Lab
from machine import DUAL, Engine, LOST, Refused, digest


class Boundaries(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.l = Lab(self.root / "trial.db")

    def fresh(self, keys=None, **changes):
        l = self.l
        return Engine(
            self.root / "fresh.db",
            keys or l.keys,
            dict(l.scope, **changes),
            lambda: l.now,
        )

    def test_roles(self):
        with self.assertRaises(Refused):
            self.fresh(keys=dict(self.l.keys, owner=self.l.keys["reviewer"]))

    def test_mode(self):
        with self.assertRaises(Refused):
            self.fresh(mode="UNKNOWN")

    def test_branch(self):
        with self.assertRaises(Refused):
            self.fresh(branch="other")

    def test_policy(self):
        with self.assertRaises(Refused):
            self.fresh(policy="stale")

    def qualify(self, qual, cycles):
        self.l.scope["qualification"] = digest([qual, cycles])
        self.l.engine = self.fresh()
        self.amend()
        self.deny(qualification=qual, cycles=cycles)

    def deny(self, **changes):
        self.assertEqual(self.l.step("enter", **changes), "BLOCK")
        self.assertEqual(self.l.state, "NEW")

    def test_required(self):
        self.qualify(self.l.qual[:-1], 2)

    def test_cycles(self):
        self.qualify(self.l.qual, 1)

    def test_bound_qualification(self):
        self.deny(cycles=3)

    def test_status(self):
        self.deny(original="verified_read_limitation")

    def grant(self, name="migration", **changes):
        l = self.l
        l.grants[name] = l.sign(dict(l.grants[name]["body"], **changes), DUAL)

    def amend(self, **changes):
        self.grant("monitor-substitution", **changes)
        for name in ("migration", "recovery"):
            self.grant(name, amendment=digest(self.l.grants["monitor-substitution"]))

    def test_purpose(self):
        self.grant(purpose="recovery")
        self.deny()

    def test_serial(self):
        self.grant(serial="recovery-sample")
        self.deny()

    def test_integer_issue(self):
        self.grant(issued=1000.0)
        self.deny()

    def test_limitation(self):
        self.amend(limitation="unknown")
        self.deny(original="OK")

    def test_diagnostics(self):
        self.amend(diagnostics="")
        self.deny(original="OK")

    def test_amendment(self):
        self.grant(amendment=None)
        self.deny()

    def test_lifetime(self):
        self.grant(expires=2801)
        self.deny()

    def test_bound_grants(self):
        self.l.until("READY")
        self.grant(serial="replacement")
        self.assertEqual(self.l.step("freeze"), "BLOCK")

    def test_substitution_window(self):
        self.grant("recovery", expires=9001)
        self.deny()

    def test_equal_end(self):
        self.grant("recovery", expires=9000)
        self.l.step("enter")
        self.assertEqual(self.l.state, "READY")

    def test_empty_window(self):
        self.grant("recovery", expires=1000)
        self.deny()
        self.assertIsNone(self.l.engine.snapshot()["pause"])

    def test_issue_now(self):
        self.grant(issued=1003)
        self.l.step("enter")
        self.assertEqual(self.l.state, "READY")

    def test_extra_role(self):
        l = self.l
        req = l.issue("enter")
        req["monitor"] = l.sign(req["monitor"]["body"], ("monitor", "owner"))
        self.assertEqual(l.submit(req), "BLOCK")

    def test_receipt(self):
        l = self.l
        req = l.issue("enter")
        req["verifier"] = l.sign(
            dict(req["verifier"]["body"], grants="stale"), ("verifier",)
        )
        req["monitor"] = l.sign(
            dict(req["monitor"]["body"], receipt=digest(req["verifier"])), ("monitor",)
        )
        self.assertEqual(l.submit(req), "BLOCK")

    def test_commit_clock(self):
        l = self.l
        req = l.issue("enter")
        l.engine.clock = iter([l.now, l.now + 1]).__next__
        self.assertEqual(l.submit(req), "BLOCK")
        self.assertEqual(l.state, "NEW")

    def test_same_tick(self):
        l = self.l
        req = l.issue("enter")
        l.now = req["challenge"]["requested"]
        del req["monitor"]
        self.assertEqual(l.submit(req), LOST)

    def test_release_time(self):
        self.l.until("FROZEN")
        self.assertIsNone(self.l.engine.snapshot()["released"])

    def test_confirm_origin(self):
        self.assertEqual(self.l.step("confirm"), "BLOCK")
        self.assertEqual(self.l.events()[-1]["error_type"], "Refused")

    def test_abort_origin(self):
        self.assertEqual(self.l.step("abort"), "BLOCK")
        self.assertEqual(self.l.events()[-1]["error_type"], "Refused")

    def test_unknown_action(self):
        with self.assertRaises(Refused):
            self.l.engine.challenge("unknown")

    def test_interrupt_new(self):
        with self.assertRaises(Refused):
            self.l.engine.interrupt(operation_id="trial-interrupt")

    def test_denied_audit(self):
        self.deny(phase="MISMATCH")
        event = self.l.events()[-1]
        self.assertEqual(event["authority_sha256"], digest(self.l.grants))
        self.assertEqual(event["alert"], 0)

    def test_zero_time(self):
        self.deny(observed=0)
        self.assertEqual(self.l.events()[-1]["observed"], 0)

    def test_time_overflow(self):
        try:
            self.deny(observed=2**63)
        except OverflowError:
            self.assertEqual(len(self.l.events()), 1)
            raise
        self.assertIsNone(self.l.events()[-1]["observed"])

    def test_clock_alarm(self):
        l = self.l
        req = l.issue("enter")
        l.now = 1
        self.assertEqual(l.submit(req), "BLOCK")
        event = l.events()[-1]
        self.assertEqual((event["tick"], event["alert"]), (1, 1))
