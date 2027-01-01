"""兩種交易入口的意圖與歷程。 / Intents and history across both submission paths."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fifo37 import Queued
from history37 import replay, verify
from machine import Refused
from move37 import export, read_package
from rows37 import RowSQLite
from signed37 import Witness
from test37 import lose
from v37 import Coordinator, SQLite


class Submission(unittest.TestCase):
    def test_inspection_cannot_release_reserved_id(self):
        for entry in ("submit", "request"):
            with self.subTest(entry=entry), TemporaryDirectory() as tmp:
                root = Path(tmp)
                with Witness(root, "ORIGINAL") as witness:
                    g = witness.start(SQLite(root / "db"))
                    readonly = Coordinator(g.root, g.key, g.store)
                    self.assertEqual(
                        g.request("a", "revoke", "x", hook=lose("written"))["outcome"],
                        "UNKNOWN",
                    )
                    self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")
                    original = g.unresolved()
                    self.assertIn("a", original)
                    self.assertEqual(
                        getattr(readonly, entry)("a", "revoke", "x")["outcome"],
                        "INSPECTION_ONLY",
                    )
                    self.assertEqual(g.unresolved(), original)
                    with self.assertRaises(Refused):
                        export(g, root / "early")
                    self.assertEqual(
                        g.request("a", "revoke", "y")["outcome"], "CONFLICT"
                    )
                    self.assertEqual(
                        g.submit("a", "revoke", "x")["outcome"], "COMMITTED"
                    )
                    self.assertEqual(g.view()["revoked"], ["x"])
                    self.assertFalse(g.unresolved())

    def test_direct_retry_completes_history_before_export(self):
        for store in (SQLite, RowSQLite):
            for mode in ("DELETE", "WAL"):
                with (
                    self.subTest(store=store.__name__, mode=mode),
                    TemporaryDirectory() as tmp,
                ):
                    root = Path(tmp)
                    g = Coordinator.create(
                        root / "gate", "ledger", store(root / "db", mode)
                    )
                    self.assertEqual(
                        g.request("a", "revoke", "x", hook=lose("written"))["outcome"],
                        "UNKNOWN",
                    )
                    self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")
                    self.assertEqual(
                        g.submit("a", "revoke", "x")["outcome"], "COMMITTED"
                    )
                    rows = g.attempts()
                    self.assertEqual(
                        [r["transaction_outcome"] for r in rows],
                        ["UNKNOWN", "COMMITTED"],
                    )
                    self.assertNotEqual(rows[0]["attempt_id"], rows[1]["attempt_id"])
                    self.assertEqual(
                        rows[0]["recovery_reference"]["attempt_id"],
                        rows[0]["attempt_id"],
                    )
                    self.assertFalse(g.unresolved())
                    self.assertEqual(replay(rows), "PASS")
                    self.assertEqual(
                        g.request("b", "revoke", "z")["outcome"], "COMMITTED"
                    )
                    self.assertEqual(verify(g.attempts()), "PASS")
                    self.assertEqual(replay(g.attempts()), "PASS")
                    export(g, root / "done")
                    self.assertEqual(len(read_package(root / "done")["audit"]), 2)

    def test_old_direct_commit_without_history_blocks_export(self):
        import subprocess, sys
        from move37 import move

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(
                [
                    sys.executable,
                    "-c",
                    """from pathlib import Path
import sys
from v37 import Coordinator,SQLite
from test37 import lose
r=Path(sys.argv[1])
g=Coordinator.create(r/'gate','ledger',SQLite(r/'db'))
assert g.request('a','revoke','x',hook=lose('written'))['outcome']=='UNKNOWN'
assert g.recover()['outcome']=='NOT_COMMITTED'
assert g.submit('a','revoke','x')['outcome']=='COMMITTED'
""",
                    str(root),
                ],
                cwd=Path(__file__).resolve().parents[1] / "before",
                timeout=8,
                check=True,
            )
            g = Coordinator(root / "gate", "ledger", SQLite(root / "db"))
            with self.assertRaises(Refused):
                export(g, root / "out")
            self.assertFalse((root / "out").exists())
            self.assertEqual(g.request("a", "revoke", "x")["outcome"], "COMMITTED")
            with self.assertRaises(Refused):
                export(g, root / "after-replay")
            self.assertNotEqual(verify(g.attempts()), "PASS")
            with self.assertRaises(Refused):
                move(g, SQLite(root / "next"), root / "transfer")
            self.assertEqual(g.recover()["outcome"], "READY")
            self.assertEqual(len(g.view()["audit"]), 1)

    def test_direct_fence_and_pending_attempts(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            g = Queued.create(root / "gate", "ledger", RowSQLite(root / "db", "WAL"))
            self.assertEqual(
                g.submit("a", "revoke", "x", hook=lose("written"))["outcome"], "UNKNOWN"
            )
            self.assertEqual(g.submit("b", "revoke", "y")["outcome"], "PENDING")
            self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")
            self.assertEqual(
                g.submit("a", "revoke", "x", generation=1)["outcome"], "STALE"
            )
            self.assertEqual(
                g.submit("a", "revoke", "x", generation=2)["outcome"], "COMMITTED"
            )
            rows = g.attempts()
            self.assertEqual(
                [a["transaction_outcome"] for a in rows],
                ["UNKNOWN", "PENDING", "STALE", "COMMITTED"],
            )
            self.assertEqual(replay(rows), "PASS")
            rows[2]["requested_generation"] = 2
            self.assertEqual(verify(rows), "FAIL")
