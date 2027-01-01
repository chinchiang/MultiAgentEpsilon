import sqlite3, tempfile, unittest
from pathlib import Path
from contextlib import closing
from migration import upgrade, open_gate
from fixtures import Rehearsal
from caller import Caller
from test_failure import prepare


class Edges(unittest.TestCase):
    def test_faults(self):
        for mode in ["DELETE", "WAL"]:
            for table in ["audit", "operations", "replies", "guard_marker", "gate"]:
                with (
                    self.subTest(mode=mode, table=table),
                    tempfile.TemporaryDirectory() as d,
                ):
                    _, path = prepare(Path(d), mode)
                    g = open_gate(path, lambda: 1000)
                    action = "UPDATE" if table in ("guard_marker", "gate") else "INSERT"
                    f = "control" if table == "gate" else "ledger"
                    with closing(sqlite3.connect(path / f)) as db:
                        db.execute(
                            f"CREATE TRIGGER stop BEFORE {action} ON {table} BEGIN SELECT RAISE(ABORT,'stop'); END"
                        )
                        self.assertEqual(
                            g.submit("id", "revoke", "a").get("outcome"), "UNKNOWN"
                        )
                        self.assertEqual(g.engine.events(), [])
                        db.execute("DROP TRIGGER stop")
                    state = g.inspect()
                    if table != "gate":
                        self.assertEqual(state.get("outcome"), "NOT_COMMITTED")
                        self.assertEqual(
                            g.resume(state["token"], "NOT_COMMITTED")["decision"],
                            "READY",
                        )
                    self.assertEqual(g.submit("id", "revoke", "a")["result"], "REVOKED")

    def test_interrupted_upgrade(self):
        for at in ("ledger", "control", "verified"):
            with tempfile.TemporaryDirectory() as d:
                path = Path(d) / "new"
                old = Path(d) / "old"
                lab = Rehearsal(old, "EXTERNAL")

                def stop(k):
                    if at == k:
                        raise InterruptedError

                with self.assertRaises(InterruptedError):
                    upgrade(old, path, hook=stop)
                with self.assertRaises(Exception):
                    open_gate(path, lambda: 1000)
                self.assertEqual(lab.guard.inspect(), {"decision": "READY"})

    def test_ids(self):
        with tempfile.TemporaryDirectory() as d:
            _, path = prepare(Path(d), "WAL")
            g = open_gate(path, lambda: 1000)
            for bad in ("", None, 4, "é", "x y", "a" * 129):
                self.assertEqual(
                    g.submit(bad, "challenge", "enter")["decision"], "BLOCK"
                )
            self.assertEqual(g.engine.events(), [])
            c = Caller(path / "out", g)
            self.assertEqual(
                c.send("missing", "challenge", "enter").get("outcome"), "CONFLICT"
            )
            self.assertEqual(g.submit("a", "challenge", "enter")["decision"], "OK")
            self.assertEqual(
                g.submit("a", "revoke", "enter").get("outcome"), "CONFLICT"
            )
            self.assertEqual(g.submit("z", "apply", {}).get("outcome"), "REFUSED")
            self.assertEqual(g.submit("z", "apply", {}).get("outcome"), "REFUSED")
            self.assertEqual(len(g.engine.events()), 2)
