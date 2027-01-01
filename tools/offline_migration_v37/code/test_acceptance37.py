"""復原與重播契約。 / Recovery and replay contract."""

import tempfile, unittest, json


def evidence(name, rows):
    (Path(__file__).resolve().parent.parent / "evidence" / (name + ".json")).write_text(
        json.dumps(rows, indent=2)
    )


from pathlib import Path
from history37 import verify, replay
from v37 import Coordinator, SQLite
from test37 import lose


class Acceptance37(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.store = SQLite(self.root / "db")

    def test_fenced_history(self):
        g = Coordinator.create(self.root / "c", "ledger", self.store)
        for stage in ["written", "committed"]:
            self.assertEqual(
                g.request(stage, "revoke", "a", hook=lose(stage))["outcome"], "UNKNOWN"
            )
            self.assertEqual(g.request("wait", "revoke", "x")["outcome"], "PENDING")
            g.recover()
            g.request(stage, "revoke", "a")
        rows = g.attempts()
        self.assertEqual(verify(rows), "PASS")
        self.assertEqual(replay(rows), "PASS")
        evidence("fences", rows)
        rows[0]["recovery_reference"]["outcome"] = "COMMITTED"
        self.assertEqual(verify(rows), "FAIL")

    def test_rollback_replay(self):
        g = Coordinator.create(self.root / "c", "ledger", self.store)
        g.request("one", "revoke", "x", hook=lose("written"))
        g.recover()
        g.request("one", "revoke", "x")
        rows = g.attempts()
        rows[0]["business_decision"] = "OK"
        self.assertEqual(replay(rows), "FAIL")

    def test_signed_replay(self):
        from signed37 import Witness, rehearse

        for route in ["ORIGINAL", "EXTERNAL"]:
            for abort in (False, True):
                path = self.root / (route + str(abort))
                path.mkdir()
                with Witness(path, route) as w:
                    g = w.start(self.store)
                    rehearse(g, w, abort)
                    rows = g.attempts()
                self.assertEqual(verify(rows), "PASS")
                self.assertEqual(replay(rows), "PASS")
                evidence("signed-" + route + str(abort), rows)
                rows[-1]["state_version"] += 1
                self.assertEqual(verify(rows), "FAIL")

    def test_model_trace_order(self):
        from formal.recheck import scenario

        with self.assertRaises(ValueError):
            scenario(["Initial", "Invalid"], "S01")
        with self.assertRaises(ValueError):
            scenario(["Initial", "Apply"], "L02")

    def test_changed_recovery_proof(self):
        g = Coordinator.create(self.root / "c", "ledger", self.store)
        g.request("one", "revoke", "x", hook=lose("committed"))
        g.recover()
        rows = g.attempts()
        self.assertEqual(replay(rows), "PASS")
        rows[0]["recovery_reference"]["evidence_digest"] = "0" * 64
        self.assertEqual(verify(rows), "FAIL")

    def test_quarantine_interval(self):
        g = Coordinator.create(self.root / "c", "ledger", self.store)
        g.request("a", "revoke", "x", hook=lose("written"))
        g.request("wait", "revoke", "y")
        g.recover()
        g.request("a", "revoke", "x")
        rows = g.attempts()
        rows[-1].update(
            generation=1,
            invoke_ns=rows[0]["response_ns"] + 1,
            response_ns=rows[1]["invoke_ns"] - 1,
        )
        self.assertEqual(verify(rows), "FAIL")
        self.assertEqual(replay(rows), "FAIL")

    def test_malformed(self):
        self.assertEqual(verify([{"action": "enter"}]), "FAIL")
        self.assertEqual(replay([{}]), "FAIL")

    def test_reduced(self):
        from formal.recheck import reduced_path

        self.assertTrue(
            reduced_path(
                ["Initial", "Begin", "Crash", "Apply"], ["Initial", "Begin", "Apply"]
            )
        )
        self.assertFalse(
            reduced_path(["Initial", "Begin", "Apply"], ["Initial", "Apply", "Begin"])
        )

    def test_signed_recovery(self):
        from signed37 import Witness

        with Witness(self.root, "ORIGINAL") as w:
            g = w.start(self.store)
            q = g.request("one", "challenge", "enter")["result"]
            proof = w.sign(g, q)
            self.assertEqual(
                g.request("two", "apply", proof, now=1002, hook=lose("committed"))[
                    "outcome"
                ],
                "UNKNOWN",
            )
            self.assertEqual(g.recover()["outcome"], "COMMITTED")
            self.assertEqual(
                g.request("two", "apply", proof, now=1002)["decision"], "OK"
            )
            q = g.request("three", "challenge", "freeze", now=1003)["result"]
            g.request("four", "apply", w.sign(g, q), now=1005)
            rows = g.attempts()
        self.assertEqual(verify(rows), "PASS")
        self.assertEqual(replay(rows), "PASS")
        evidence("signed-recovery", rows)

    def test_duplicate_challenge(self):
        from signed37 import Witness
        from concurrent.futures import ThreadPoolExecutor

        with Witness(self.root, "EXTERNAL") as w:
            g = w.start(self.store)
            with ThreadPoolExecutor(2) as pool:
                replies = list(
                    pool.map(
                        lambda _: g.request("same", "challenge", "enter"), range(2)
                    )
                )
            self.assertEqual(replies[0], replies[1])
            g.request("use", "apply", w.sign(g, replies[0]["result"]), now=1002)
            rows = g.attempts()
        self.assertEqual(verify(rows[::-1]), "PASS")
        self.assertEqual(replay(rows[::-1]), "PASS")
