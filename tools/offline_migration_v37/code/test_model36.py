import tempfile, unittest, sqlite3
from pathlib import Path
from hypothesis import settings, strategies as st
from hypothesis.stateful import RuleBasedStateMachine, rule, invariant
from test_failure import prepare
from migration import open_gate, upgrade
from fixtures import Rehearsal
from machine import Refused


class Model(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        self.tmp = tempfile.TemporaryDirectory()
        self.lab, self.path = prepare(Path(self.tmp.name), "WAL")
        self.seen = {}
        self.now = 1000
        self.restart()

    def teardown(self):
        self.tmp.cleanup()

    @rule()
    def restart(self):
        self.g = open_gate(self.path, lambda: self.now)

    @rule(i=st.integers(0, 7), v=st.integers(0, 2))
    def revoke(self, i, v):
        reply = self.g.submit(str(i), "revoke", str(v))
        if i in self.seen and self.seen[i] != v:
            assert reply == {"decision": "BLOCK", "outcome": "CONFLICT"}
        else:
            assert reply == {"decision": "OK", "result": "REVOKED"}
            self.seen[i] = v

    @invariant()
    def events(self):
        assert self.g.inspect() == {"decision": "READY"}
        assert [e["result"] for e in self.g.engine.events()] == ["REVOKED"] * len(
            self.seen
        )
        assert all(e["publishable"] is False for e in self.g.engine.events())


TestModel = Model.TestCase
TestModel.settings = settings(
    max_examples=35, stateful_step_count=25, deadline=None, derandomize=True
)


class Upgrade(unittest.TestCase):
    def test_versions(self):
        for bad in ("pragma user_version=37", "create table unexpected(i int)"):
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / "v35"
                lab = Rehearsal(p, "EXTERNAL")
                db = sqlite3.connect(p)
                db.execute(bad)
                db.close()
                with self.assertRaises(Refused):
                    upgrade(p, p.parent / "next")
                self.assertTrue(lab.guard.control.exists())

    def test_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            _, path = prepare(Path(d), "DELETE")
            g = open_gate(path, lambda: 1000)
            db = sqlite3.connect(path / "ledger")
            with db:
                db.execute("UPDATE guard_marker SET token=?", ("a" * 48,))
            db.close()
            self.assertEqual(g.inspect().get("outcome"), "UNKNOWN")
            self.assertEqual(g.submit("a", "revoke", "z").get("outcome"), "UNKNOWN")
            self.assertEqual(g.engine.events(), [])

    def test_legacy_and_expiry(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "old"
            lab = Rehearsal(p, "EXTERNAL")
            lab.guard.call("revoke", "x", operation_id="old")
            target = p.parent / "new"
            upgrade(p, target)
            g = open_gate(target, lambda: lab.now)
            self.assertEqual(g.submit("old", "revoke", "y").get("outcome"), "LEGACY")
            lab.engine = g.engine
            q = g.submit("q", "challenge", "enter")["result"]
            evidence = lab.evidence(q, "enter")
            lab.now += 60
            self.assertEqual(g.submit("q", "challenge", "enter")["result"], q)
            reply = g.submit("apply", "apply", evidence)
            self.assertEqual(reply["decision"], "BLOCK")
            self.assertEqual(g.submit("apply", "apply", evidence), reply)
            self.assertEqual(lab.state, "NEW")

    def test_gate_mismatch(self):
        with tempfile.TemporaryDirectory() as d:
            _, path = prepare(Path(d), "WAL")
            g = open_gate(path, lambda: 1000)
            db = sqlite3.connect(path / "control")
            with db:
                db.execute("UPDATE gate SET last=?", ("b" * 48,))
            db.close()
            self.assertEqual(g.inspect().get("outcome"), "UNKNOWN")


class ChallengeModel(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        self.tmp = tempfile.TemporaryDirectory()
        self.lab, self.path = prepare(Path(self.tmp.name), "DELETE")
        self.operations = 0
        self.issued = []
        self.epoch = 0
        self.entered = False
        self.restart()

    def teardown(self):
        self.tmp.cleanup()

    @rule()
    def restart(self):
        self.g = open_gate(self.path, lambda: self.lab.now)
        self.lab.engine = self.g.engine

    def step(self, method, arg=None):
        self.operations += 1
        return self.g.submit(f"o{self.operations}", method, arg)

    @rule()
    def issue(self):
        self.lab.now += 1
        result = self.step("challenge", "enter")
        self.issued.append((self.epoch, result["result"]))

    @rule()
    def advance(self):
        self.lab.now += 60

    @rule()
    def revoke(self):
        self.step("revoke", "unused")
        self.epoch += 1

    @rule(index=st.integers(0, 15))
    def apply(self, index):
        if not self.issued or self.entered:
            return
        epoch, q = self.issued.pop(index % len(self.issued))
        request = self.lab.evidence(q, "enter")
        expected = epoch == self.epoch and self.lab.now - q["requested"] < 60
        result = self.step("apply", request)
        assert (result["decision"] == "OK") == expected
        assert self.g.submit(f"o{self.operations}", "apply", request) == result
        self.entered = expected

    @rule()
    def interrupt(self):
        if self.entered:
            self.step("interrupt")
            self.epoch += 1

    @invariant()
    def audit(self):
        assert len(self.g.engine.events()) == self.operations
        assert (self.lab.state != "NEW") == self.entered


TestChallenge = ChallengeModel.TestCase
TestChallenge.settings = settings(
    max_examples=50, stateful_step_count=25, deadline=None, derandomize=True
)
