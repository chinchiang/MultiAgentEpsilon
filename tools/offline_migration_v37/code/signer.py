"""只為合成挑戰產生演練證據。 / Only produce rehearsal evidence for synthetic challenges."""

import multiprocessing as mp, json
from fixtures import Rehearsal
from machine import need, encode, EDGES, CONFIRM
from migration import upgrade, open_gate
from caller import Caller


def serve(pipe, root, route):
    with pipe:
        lab = Rehearsal(root / "old", route)
        upgrade(root / "old", root / "current")
        lab.engine = open_gate(root / "current", lambda: lab.now).engine
        pipe.send_bytes(encode(lab.now))
        while True:
            try:
                q = json.loads(pipe.recv_bytes(8192))
            except EOFError:
                return
            if q is None:
                return
            need(q["identity"] == lab.engine.identity and q["prior"] == lab.state)
            need(q["requested"] >= lab.now)
            lab.now = q["requested"]
            evidence = lab.evidence(q, q["action"])
            pipe.send_bytes(encode([lab.now, evidence]))


class Signing:
    def __init__(self, root, route):
        self.root = root
        root.mkdir(mode=0o700)
        ctx = mp.get_context("spawn")
        self.pipe, other = ctx.Pipe()
        self.process = ctx.Process(target=serve, args=(other, root, route))
        self.process.start()
        other.close()
        try:
            self.now = self.receive()
            self.gate = open_gate(root / "current", lambda: self.now)
            self.caller = Caller(root / "outbox", self.gate)
        except BaseException:
            self.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.pipe.close()
        self.process.join(3)
        if self.process.is_alive():
            self.process.kill()
            self.process.join()

    def receive(self):
        need(self.pipe.poll(10))
        return json.loads(self.pipe.recv_bytes(65536))

    def write(self, method, arg):
        op = self.caller.prepare(method, arg)
        reply = self.caller.send(op, method, arg)
        need(reply["decision"] == "OK")
        return reply["result"]

    def issue(self, action):
        self.now += 1
        q = self.write("challenge", action)
        self.pipe.send_bytes(encode(q))
        self.now, evidence = self.receive()
        return evidence

    def finish(self, abort=False):
        need(self.process.is_alive())
        for _ in range(24):
            state = self.gate.engine.snapshot()["state"]
            if state == "CLOSED":
                return state
            action = (
                "confirm"
                if state in CONFIRM
                else next(a for a, e in EDGES.items() if e[0] == state)
            )
            if abort and state in ("FROZEN", "PARALLEL", "SWITCHED"):
                action = "abort"
            self.write("apply", self.issue(action))
        raise RuntimeError
