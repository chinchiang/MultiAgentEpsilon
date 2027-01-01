"""跨世代的意圖、收據與回放。 / Cross-generation intents, receipts and replay."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from history37 import verify, replay
from test37 import lose
from v37 import Coordinator, SQLite
from rows37 import RowSQLite


class IntentHistory(unittest.TestCase):
    def ledger(self, store=SQLite, mode="DELETE"):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        return Coordinator.create(root / "gate", "ledger", store(root / "db", mode))

    def rollback(self, g, op="a", arg="x", stage="written"):
        self.assertEqual(
            g.request(op, "revoke", arg, hook=lose(stage))["outcome"], "UNKNOWN"
        )
        self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")

    def check_history(self, rows, expected):
        for check in (verify, replay):
            with self.subTest(check=check.__name__):
                self.assertEqual(check(rows), expected)

    def test_intent_survives_rollback(self):
        for store in (SQLite, RowSQLite):
            for mode in ("DELETE", "WAL"):
                with self.subTest(store=store.__name__, mode=mode):
                    g = self.ledger(store, mode)
                    self.rollback(g)
                    for arg, outcome in [
                        ("y", "CONFLICT"),
                        ("x", "COMMITTED"),
                        ("x", "COMMITTED"),
                        ("y", "CONFLICT"),
                    ]:
                        self.assertEqual(
                            g.request("a", "revoke", arg)["outcome"], outcome
                        )
                    self.assertEqual(len(g.view()["audit"]), 1)
                    self.assertFalse(g.unresolved())
                    self.check_history(g.attempts(), "PASS")

    def test_different_input_cannot_commit_reserved_id(self):
        g = self.ledger()
        self.rollback(g)
        g.request("a", "revoke", "y")
        rows = g.attempts()
        rows[-1].update(
            business_decision="OK",
            transaction_outcome="COMMITTED",
            result="REVOKED",
            state_version=1,
        )
        self.check_history(rows, "FAIL")

    def test_no_unfounded_conflict_or_duplicate_effect(self):
        g = self.ledger()
        g.request("a", "revoke", "x")
        g.request("a", "revoke", "x")
        rows = g.attempts()
        self.check_history(
            [
                dict(
                    rows[0],
                    business_decision="BLOCK",
                    transaction_outcome="CONFLICT",
                    result="CONFLICT",
                    state_version=None,
                )
            ],
            "FAIL",
        )
        self.check_history([rows[0], dict(rows[1], state_version=2)], "FAIL")

    def test_lookup_interrupted_after_prior_commit(self):
        g = self.ledger()
        g.request("a", "revoke", "x")
        self.rollback(g, arg="y", stage="before")
        self.assertEqual(g.request("a", "revoke", "x")["outcome"], "COMMITTED")
        self.assertEqual(g.request("a", "revoke", "y")["outcome"], "CONFLICT")
        self.assertEqual(len(g.view()["audit"]), 1)
        self.check_history(g.attempts(), "PASS")

    def test_recovery_cannot_claim_a_second_commit(self):
        from machine import digest

        g = self.ledger()
        g.request("a", "revoke", "x")
        self.rollback(g, stage="before")
        rows = g.attempts()
        event = rows[-1]["recovery_reference"]
        event.update(outcome="COMMITTED", version=1)
        event["record_digest"] = digest(
            {k: v for k, v in event.items() if k != "record_digest"}
        )
        self.check_history(rows, "FAIL")

    def test_recovered_commit_retains_binding_until_reply(self):
        g = self.ledger()
        from test_admission37 import legacy_commit

        original = legacy_commit(g.root.parent)[0]
        other = self.ledger()
        other.request("a", "revoke", "x")
        self.rollback(other, arg="y", stage="before")
        rows = [original, other.attempts()[-1]]
        from machine import digest

        event = rows[1]["recovery_reference"]
        rows[1]["generation"] = 2
        rows[1]["backend"] = event["backend"] = rows[0]["backend"]
        event.pop("control_version")
        event.pop("lookup")
        event["generation"] = 3
        event["record_digest"] = digest(
            {k: v for k, v in event.items() if k != "record_digest"}
        )
        self.check_history(rows, "FAIL")

    def test_rollback_cannot_report_version(self):
        from machine import digest

        g = self.ledger()
        self.rollback(g)
        rows = g.attempts()
        event = rows[0]["recovery_reference"]
        event["version"] = "1"
        event["record_digest"] = digest(
            {k: v for k, v in event.items() if k != "record_digest"}
        )
        self.check_history(rows, "FAIL")

    def test_multiple_generations_and_independent_operations(self):
        g = self.ledger()
        self.rollback(g)
        g.request("b", "revoke", "z")
        self.rollback(g)
        g.request("a", "revoke", "y")
        g.request("a", "revoke", "x", hook=lose("committed"))
        self.assertEqual(g.recover()["outcome"], "COMMITTED")
        g.request("a", "revoke", "x")
        self.assertEqual(g.view()["revision"], 2)
        self.check_history(g.attempts()[::-1], "PASS")
        self.assertEqual(verify(g.attempts(), budget=0), "INCONCLUSIVE")

    def test_missing_recovery_is_inconclusive(self):
        g = self.ledger()
        self.rollback(g)
        rows = g.attempts()
        rows[0]["recovery_reference"] = None
        self.check_history(rows, "INCONCLUSIVE")
