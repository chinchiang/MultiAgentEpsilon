"""呼叫前記錄請求。 / Persist intent before sending."""

import secrets, sqlite3
from contextlib import closing
from reliable import fingerprint
from reliable import blocked, validate


class Caller:
    def __init__(self, path, gate):
        self.path = path
        self.gate = gate
        with closing(sqlite3.connect(path)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS intent(id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, confirmed INTEGER NOT NULL)"
            )

    def fingerprint(self, method, arg):
        return fingerprint(self.gate.engine.identity, method, arg)

    def prepare(self, method, arg=None, op=None):
        if op is None:
            op = secrets.token_hex(24)
        validate(op)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "INSERT INTO intent VALUES(?,?,0)", (op, self.fingerprint(method, arg))
            )
        return op

    def pending(self):
        with closing(sqlite3.connect(self.path)) as db:
            return [r[0] for r in db.execute("SELECT id FROM intent WHERE confirmed=0")]

    def send(self, op, method, arg=None):
        try:
            return self._send(op, method, arg)
        except Exception as exc:
            return self.gate._block(exc)

    def _send(self, op, method, arg):
        fp = self.fingerprint(method, arg)
        with closing(sqlite3.connect(self.path)) as db:
            if db.execute(
                "SELECT fingerprint FROM intent WHERE id=?", (op,)
            ).fetchone() != (fp,):
                return blocked("CONFLICT")
            reply = self.gate.submit(op, method, arg)
            if "result" in reply or reply.get("outcome") == "REFUSED":
                with db:
                    db.execute(
                        "UPDATE intent SET confirmed=1 WHERE id=? AND fingerprint=?",
                        (op, fp),
                    )
            return reply
