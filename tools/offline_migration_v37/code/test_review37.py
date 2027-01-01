"""從公開介面重播審查案例。 / Replay review cases through public interfaces."""

import tempfile
import unittest
import uuid
from pathlib import Path
from process_review37 import before_reply

from machine import Refused
from move37 import move
from rows37 import RowSQLite
from v37 import Coordinator, SQLite


class Review(unittest.TestCase):
    def run_on_stores(self, check):
        for backend in (SQLite, RowSQLite):
            for mode in ("DELETE", "WAL"):
                with (
                    self.subTest(backend=backend.__name__, mode=mode),
                    tempfile.TemporaryDirectory() as folder,
                ):
                    root = Path(folder)
                    store = backend(root / "db", mode)
                    check(Coordinator.create(root / "gate", uuid.uuid4().hex, store))

    def test_cutover_waits_for_both_replies(self):
        self.run_on_stores(self.check_cutover)

    def check_cutover(self, g):
        peer = Coordinator(g.root, g.key, g.store)
        target = SQLite(g.root.parent / "target")
        events = []

        def retry():
            events.append(peer.request("op", "revoke", "x")["outcome"])
            try:
                move(peer, target, g.root.parent / "early")
            except Refused:
                events.append("blocked")

        first = before_reply(g, "op", retry)
        self.assertEqual(events, ["COMMITTED", "blocked"])
        self.assertEqual(first["outcome"], "COMMITTED")
        new = move(peer, target, g.root.parent / "after")
        self.assertEqual(
            [a["transaction_outcome"] for a in new.attempts()], ["COMMITTED"] * 2
        )
        self.assertEqual(len(new.view()["audit"]), 1)

    def test_committed_refusal_survives_json_roundtrip(self):
        self.run_on_stores(self.check_refusal)

    def check_refusal(self, g):
        for _ in range(2):
            reply = g.request("a", "revoke", ("one",))
            self.assertEqual(
                (reply["outcome"], reply["decision"]), ("COMMITTED", "BLOCK")
            )
        self.assertEqual(g.recover()["outcome"], "READY")
        self.assertFalse(g.unresolved())
        self.assertEqual(len(g.view()["audit"]), 1)
        self.assertEqual(
            [a["transaction_outcome"] for a in g.attempts()], ["COMMITTED"] * 2
        )

    def test_open_rejects_other_ledger(self):
        self.run_on_stores(self.check_identity)

    def check_identity(self, g):
        with self.assertRaises(Refused):
            Coordinator(g.root, "other", g.store)


class ReviewPostgres(Review):
    def run_on_stores(self, check):
        from pg37 import Postgres
        from rows37 import RowPostgres

        for backend in (Postgres, RowPostgres):
            for level in ("SERIALIZABLE", "READ COMMITTED"):
                with (
                    self.subTest(backend=backend.__name__, level=level),
                    tempfile.TemporaryDirectory() as folder,
                ):
                    check(
                        Coordinator.create(
                            Path(folder) / "gate", uuid.uuid4().hex, backend(level)
                        )
                    )
