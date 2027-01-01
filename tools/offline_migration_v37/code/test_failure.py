import multiprocessing as mp, os, sqlite3, tempfile, unittest
from pathlib import Path
from fixtures import Rehearsal
from migration import upgrade, open_gate, exclusive
from caller import Caller


def die(target, point, op, method, arg):
    g = open_gate(target, lambda: 1002)

    def stop(k):
        if k == point:
            os._exit(73)

    g.hook = stop
    if point == "resume":
        state = g.inspect()
        g.resume(state["token"], state["outcome"])
    else:
        Caller(target / "caller", g).send(op, method, arg)


def crash(*args):
    p = mp.get_context("spawn").Process(target=die, args=args)
    p.start()
    p.join(10)
    if p.is_alive():
        p.kill()
        p.join()
    if p.exitcode != 73:
        raise AssertionError((args[1], p.exitcode))


def prepare(root, mode):
    old = root / "old"
    lab = Rehearsal(old, "EXTERNAL")
    target = root / "current"
    upgrade(old, target)
    for f in ["control", "ledger"]:
        db = sqlite3.connect(target / f)
        try:
            assert (
                db.execute("pragma journal_mode=" + mode).fetchone()[0].upper() == mode
            )
        finally:
            db.close()
    return lab, target


class Failure(unittest.TestCase):
    def test_crash(self):
        for mode in ("DELETE", "WAL"):
            for method, arg in [
                ("challenge", "enter"),
                ("revoke", "serial"),
                ("interrupt", None),
                ("apply", {}),
            ]:
                for point in (
                    "before_lock",
                    "locked",
                    "pending",
                    "business",
                    "receipt",
                    "committed",
                    "finish_tx",
                    "finished",
                ):
                    with (
                        self.subTest(mode=mode, method=method, point=point),
                        tempfile.TemporaryDirectory() as d,
                    ):
                        lab, path = prepare(Path(d), mode)
                        g = open_gate(path, lambda: 1002)
                        if method == "apply":
                            lab.engine = g.engine
                            q = g.submit("challenge", "challenge", "enter")["result"]
                            lab.now = 1002
                            arg = lab.evidence(q, "enter")
                        c = Caller(path / "caller", g)
                        op = c.prepare(method, arg)
                        before = len(g.engine.events())
                        crash(path, point, op, method, arg)
                        self.assertEqual(c.pending(), [op])
                        state = g.inspect()
                        if point not in ("before_lock", "locked", "finished"):
                            outcome = (
                                "COMMITTED"
                                if point in ("committed", "finish_tx")
                                else "NOT_COMMITTED"
                            )
                            self.assertEqual(state["outcome"], outcome)
                            self.assertEqual(
                                g.submit("other", "challenge", "enter")["outcome"],
                                "PENDING",
                            )
                            self.assertEqual(
                                g.resume(state["token"], "UNKNOWN")["decision"], "BLOCK"
                            )
                            crash(path, "resume", op, method, arg)
                            self.assertEqual(g.inspect(), state)
                            self.assertEqual(
                                g.resume(state["token"], outcome), {"decision": "READY"}
                            )
                        else:
                            self.assertEqual(state, {"decision": "READY"})
                        reply = c.send(op, method, arg)
                        self.assertEqual(c.send(op, method, arg), reply)
                        self.assertEqual(c.pending(), [])
                        self.assertEqual(len(g.engine.events()), before + 1)

    def test_busy(self):
        with tempfile.TemporaryDirectory() as d:
            _, path = prepare(Path(d), "WAL")
            g = open_gate(path, lambda: 1000)
            g.timeout = 0.01
            with exclusive(path / "control"):
                self.assertEqual(g.submit("a", "challenge", "enter")["outcome"], "BUSY")
            self.assertEqual(g.inspect(), {"decision": "READY"})
