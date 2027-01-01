import tempfile, unittest
from pathlib import Path
from fixtures import Rehearsal
from migration import upgrade, open_gate


class Cases(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.old = self.root / "v35"
        self.lab = Rehearsal(self.old, "EXTERNAL")
        self.target = self.root / "v36"

    def start(self, **options):
        upgrade(self.old, self.target, **options)
        return open_gate(self.target, lambda: self.lab.now)

    def test_upgrade(self):
        self.lab.guard.call("revoke", "abc", operation_id="prior")
        before = self.lab.events()
        g = self.start()
        self.assertEqual(g.engine.events(), before)
        self.assertEqual(g.inspect(), {"decision": "READY"})
        self.assertEqual(self.lab.guard.call("challenge", "enter")["decision"], "BLOCK")

    def test_lost(self):
        g = self.start()
        first = g.submit("id", "challenge", "enter")
        self.assertEqual(first["decision"], "OK")
        self.assertEqual(
            open_gate(self.target, lambda: 1001).submit("id", "challenge", "enter"),
            first,
        )
        self.assertEqual(
            g.submit("id", "challenge", "abort").get("outcome"), "CONFLICT"
        )
        self.assertEqual(len(g.engine.events()), 1)

    def test_parallel(self):
        g = self.start()
        self.lab.engine = g.engine
        a, b = [g.submit(i, "challenge", "enter")["result"] for i in ("a", "b")]
        r = self.lab.evidence(a, "enter")
        self.assertEqual(
            g.submit("c", "apply", r).get("result"), "ELIGIBLE_FOR_MONITOR_GATE_ONLY"
        )
        self.assertEqual(
            g.submit("d", "apply", self.lab.evidence(b, "enter"))["decision"], "BLOCK"
        )
        self.assertEqual(g.submit("c", "apply", r)["decision"], "OK")

    def test_caller(self):
        from caller import Caller

        g = self.start()
        c = Caller(self.root / "outbox", g)
        op = c.prepare("revoke", "x")
        self.assertEqual(
            Caller(self.root / "outbox", g).send(op, "revoke", "x")["result"], "REVOKED"
        )
        self.assertEqual(c.pending(), [])
        self.assertEqual(c.send(op, "revoke", "y").get("outcome"), "CONFLICT")
        self.assertEqual(g.submit("prior", "interrupt")["decision"], "BLOCK")

    def test_compatible(self):
        g = self.start(compatibility=True)
        self.lab.engine = g.engine
        a, b = [g.submit(i, "challenge", "enter")["result"] for i in ("a", "b")]
        self.assertEqual(g.concurrent_challenges(), 0)
        self.assertEqual(
            g.submit("c", "apply", self.lab.evidence(a, "enter"))["decision"], "BLOCK"
        )
        self.assertEqual(
            g.submit("d", "apply", self.lab.evidence(b, "enter"))["decision"], "OK"
        )

    def test_retired(self):
        def stop(k):
            if k == "retired":
                raise InterruptedError

        with self.assertRaises(InterruptedError):
            self.start(hook=stop)
        with self.assertRaises(Exception):
            open_gate(self.target, lambda: 0)
        self.assertTrue((self.target / "retired").exists())

    def test_signer(self):
        from signer import Signing

        for route in ("EXTERNAL", "ORIGINAL"):
            for abort in (True, False):
                with Signing(self.root / (route + str(abort)), route) as s:
                    self.assertEqual(s.finish(abort), "CLOSED")
                self.assertFalse(s.process.is_alive())
                with self.assertRaises(Exception):
                    s.finish(False)

    def test_invalid_receipt(self):
        import sqlite3

        g = self.start()
        g.submit("x", "revoke", "a")
        db = sqlite3.connect(self.target / "ledger")
        with db:
            db.execute("DROP TRIGGER z_update")
            db.execute("UPDATE replies SET reply='{}'")
        db.close()
        self.assertEqual(g.submit("x", "revoke", "a").get("outcome"), "UNKNOWN")
        self.assertEqual(g.submit("y", "revoke", "a").get("outcome"), "UNKNOWN")

    def test_cutover(self):
        from migration import restore

        def stop(stage):
            if stage == "retired":
                raise InterruptedError()

        with self.assertRaises(InterruptedError):
            self.start(hook=stop)
        restore(self.old, self.target)
        self.assertEqual(self.lab.guard.inspect(), {"decision": "READY"})

    def test_old_receipt_stops_writes(self):
        import sqlite3

        g = self.start()
        for op in ("a", "b"):
            g.submit(op, "revoke", op)
        db = sqlite3.connect(self.target / "ledger")
        with db:
            db.execute("DROP TRIGGER z_update")
            db.execute("UPDATE replies SET reply='{}' WHERE id='a'")
        db.close()
        self.assertEqual(g.submit("a", "revoke", "a").get("outcome"), "UNKNOWN")
        self.assertEqual(g.submit("c", "revoke", "c").get("outcome"), "UNKNOWN")

    def test_no_unactivated_writes(self):
        def stop(stage):
            if stage == "verified":
                raise InterruptedError()

        with self.assertRaises(InterruptedError):
            self.start(hook=stop)
        import migration

        self.assertEqual(
            migration._load(self.target, lambda: 1000).submit("a", "revoke", "x")[
                "decision"
            ],
            "BLOCK",
        )

    def test_missing_receipt(self):
        import sqlite3

        g = self.start()
        for op in ("a", "b"):
            self.assertEqual(g.submit(op, "challenge", "enter")["decision"], "OK")
        db = sqlite3.connect(self.target / "ledger")
        with db:
            db.execute("DELETE FROM replies WHERE id='a'")
        db.close()
        self.assertEqual(g.submit("a", "challenge", "enter").get("outcome"), "UNKNOWN")
        self.assertEqual(g.submit("c", "challenge", "enter").get("outcome"), "UNKNOWN")
        self.assertEqual(len(g.engine.events()), 2)

    def test_modified_receipt_before_replay(self):
        import sqlite3

        g = self.start()
        for op in ("a", "b"):
            g.submit(op, "challenge", "enter")
        db = sqlite3.connect(self.target / "ledger")
        with db:
            db.execute("UPDATE replies SET reply='{}' WHERE id='a'")
        db.close()
        self.assertEqual(g.submit("c", "challenge", "enter").get("outcome"), "UNKNOWN")
