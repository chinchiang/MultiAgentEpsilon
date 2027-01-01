"""受理時的參數與復原版本。 / Arguments at admission and recovery versions."""

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from history37 import verify, replay
from signed37 import Witness
from test37 import lose
from test_admission37 import legacy_commit
from v37 import Coordinator, SQLite


class ArgumentHistory(unittest.TestCase):
    def test_signed_apply_uses_admitted_argument(self):
        for entry in ("request", "submit"):
            with (
                self.subTest(entry=entry),
                TemporaryDirectory() as tmp,
                Witness(Path(tmp), "ORIGINAL") as witness,
            ):
                coordinator = witness.start(SQLite(Path(tmp) / "db"))
                challenge = coordinator.request("a", "challenge", "enter", now=1001)[
                    "result"
                ]
                proof = witness.sign(coordinator, challenge)
                original = deepcopy(proof)

                def change_caller_copy(stage):
                    if stage == "admitted":
                        proof["challenge"]["action"] = "abort"

                result = getattr(coordinator, entry)(
                    "b", "apply", proof, now=1003, hook=change_caller_copy
                )
                self.assertEqual(proof["challenge"]["action"], "abort")
                self.assertEqual(result["decision"], "OK")
                self.assertEqual(coordinator.view()["state"], "READY")
                self.assertEqual(
                    coordinator.request("b", "apply", original, now=1003), result
                )
                rows = coordinator.attempts()
                self.assertEqual(verify(rows), "PASS")
                self.assertEqual(replay(rows), "PASS")
                self.assertEqual(
                    coordinator.submit("b", "apply", proof, now=1003)["outcome"],
                    "CONFLICT",
                )

    def test_mixed_recovery_versions_rejected_per_ledger(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            legacy = legacy_commit(root)
            current = Coordinator.create(root / "gate", "ledger", SQLite(root / "db"))
            for op, arg in (("a", "x"), ("b", "y")):
                self.assertEqual(
                    current.request(op, "revoke", arg, hook=lose("committed"))[
                        "outcome"
                    ],
                    "UNKNOWN",
                )
                self.assertEqual(current.recover()["outcome"], "COMMITTED")
            rows = current.attempts()
            separate = Coordinator.create(
                root / "other", "separate", SQLite(root / "db2")
            )
            self.assertEqual(
                separate.submit("c", "revoke", "z", hook=lose("committed"))["outcome"],
                "UNKNOWN",
            )
            self.assertEqual(separate.recover()["outcome"], "COMMITTED")
            for check in (verify, replay):
                self.assertEqual(check(rows), "PASS")
                self.assertEqual(check(legacy + separate.attempts()), "PASS")
                for mixed in (legacy + rows[1:], rows[1:] + legacy):
                    with self.subTest(
                        check=check.__name__, first=mixed[0]["generation"]
                    ):
                        self.assertEqual(check(mixed), "FAIL")

    def test_recovery_uses_original_argument_after_caller_edit(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            coordinator = Coordinator.create(
                root / "gate", "ledger", SQLite(root / "db")
            )
            argument = {"nested": ["original"]}
            original = deepcopy(argument)

            def edit_then_disconnect(stage):
                if stage == "before":
                    argument["nested"].append("late")
                if stage == "committed":
                    raise ConnectionError

            self.assertEqual(
                coordinator.submit("a", "revoke", argument, hook=edit_then_disconnect)[
                    "outcome"
                ],
                "UNKNOWN",
            )
            self.assertNotEqual(argument, original)
            self.assertEqual(coordinator.recover()["outcome"], "COMMITTED")
            result = coordinator.request("a", "revoke", original)
            self.assertEqual(result["outcome"], "COMMITTED")
            self.assertEqual(result["decision"], "BLOCK")
            self.assertEqual(
                coordinator.request("a", "revoke", argument)["outcome"], "CONFLICT"
            )
            self.assertEqual(len(coordinator.view()["audit"]), 1)
            self.assertEqual(verify(coordinator.attempts()), "PASS")
            self.assertEqual(replay(coordinator.attempts()), "PASS")
