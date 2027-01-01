"""合成簽署與舊帳本查核。 / Synthetic signing and legacy inspection."""

import json, multiprocessing as mp, uuid, sqlite3
from contextlib import closing, ExitStack
from machine import need, encode, digest, EDGES, CONFIRM
from fixtures import Lab
from migration import open_gate, exclusive
from v37 import Coordinator, initial


class Snapshot:
    def __init__(self, outcome):
        self.outcome = outcome

    def snapshot(self):
        return dict(outcome=self.outcome)


def issue(pipe, root, route):
    with pipe:
        lab = Lab(root / "synthetic", route)
        ident = lab.engine.identity
        pipe.send_bytes(
            encode(
                dict(
                    scope=lab.scope,
                    public_keys={k: v.hex() for k, v in lab.keys.items()},
                )
            )
        )
        while True:
            try:
                q, outcome = json.loads(pipe.recv_bytes(8192))
            except EOFError:
                return
            need(
                q["identity"] == ident
                and q["requested"] >= lab.now
                and outcome in ["B", "M"]
            )
            lab.engine = Snapshot(outcome)
            lab.now = q["requested"]
            proof = lab.evidence(q, q["action"])
            pipe.send_bytes(encode(proof))


class Witness:
    def __init__(self, root, route):
        self.root = root
        self.route = route

    def __enter__(self):
        ctx = mp.get_context("spawn")
        self.pipe, peer = ctx.Pipe()
        self.child = ctx.Process(target=issue, args=(peer, self.root, self.route))
        self.child.start()
        peer.close()
        try:
            self.policy = self.receive()
            self.identity = digest([self.policy["scope"], self.policy["public_keys"]])
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        self.pipe.close()
        self.child.join(3)
        if self.child.is_alive():
            self.child.kill()
            self.child.join()

    def __exit__(self, *args):
        self.close()

    def receive(self):
        need(self.pipe.poll(5))
        return json.loads(self.pipe.recv_bytes(65536))

    def start(self, store):
        d = initial(uuid.uuid4().hex)
        d.update(identity=self.identity, policy=self.policy)
        return self.attach(Coordinator.create(self.root / "gate", d["key"], store, d))

    def attach(self, g):
        need(g.view()["identity"] == self.identity and self.child.is_alive())
        g.witness = self
        return g

    def sign(self, g, q):
        d = g.view()
        need(
            d["identity"] == self.identity
            and d["challenges"].get(digest(q)) == d["revision"]
        )
        self.pipe.send_bytes(encode([q, d["outcome"]]))
        return self.receive()


def rehearse(g, w, abort=False, steps=24):
    for _ in range(steps):
        d = g.view()
        state = d["state"]
        if state == "CLOSED":
            return state
        action = (
            "confirm"
            if state in CONFIRM
            else next(a for a, e in EDGES.items() if e[0] == state)
        )
        if abort and state in ("FROZEN", "PARALLEL", "SWITCHED"):
            action = "abort"
        now = max(1000, d["tick"]) + 1
        q = g.request(uuid.uuid4().hex, "challenge", action, now=now)["result"]
        result = g.request(uuid.uuid4().hex, "apply", w.sign(g, q), now=now + 2)
        need(result["decision"] == "OK")
    return g.view()["state"]


def import36(path, outboxes, destination, store):
    need(getattr(store, "supports_import36", True))
    need(outboxes and len(set(outboxes)) == len(outboxes))
    old = open_gate(path, lambda: 0)
    with exclusive(path / "control"), ExitStack() as stack:

        def connect(p):
            db = stack.enter_context(
                closing(sqlite3.connect(p.resolve().as_uri() + "?mode=rw", uri=True))
            )
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE")
            return db

        for p in outboxes:
            need(
                connect(p)
                .execute("SELECT COUNT(*) FROM intent WHERE confirmed!=1")
                .fetchone()[0]
                == 0
            )
        with closing(sqlite3.connect(path / "control")) as gate:
            need(old._resolve(gate) == {"decision": "READY"})
        db = connect(path / "ledger")
        row = dict(db.execute("SELECT * FROM run").fetchone())
        state = initial(row["identity"])
        state.update({k: v for k, v in row.items() if k in state})
        state["policy"] = json.loads((path / "public.json").read_bytes())
        state["revision"] = db.execute("SELECT version FROM revision").fetchone()[0] + 1
        state["generation"] = 2
        state["marker"] = digest(["v36", state["identity"], state["revision"]])
        state["audit"] = [
            dict(r) for r in db.execute("SELECT * FROM audit ORDER BY id")
        ]
        for name in ("used", "revoked"):
            state[name] = [
                r[0] for r in db.execute(f"SELECT serial FROM {name} ORDER BY serial")
            ]
        for op, fp, reply in db.execute("SELECT id,fingerprint,reply FROM replies"):
            state["receipts"][op] = dict(fp=fp, reply=json.loads(reply))
        state["legacy"] = [
            r[0]
            for r in db.execute(
                "SELECT operation_id FROM operations ORDER BY operation_id"
            )
            if r[0] not in state["receipts"]
        ]
        g = Coordinator.create(destination, state["key"], store, state)
        need(g.view() == state)
        (path / "active").rename(path / "retired37")
        return g
