"""單一帳本的操作結果。 / Receipts for one rehearsal ledger."""

import copy, json, secrets, sqlite3, time, random, fcntl
from contextlib import contextmanager, closing
from machine import (
    Engine,
    need,
    digest,
    encode,
    ledger_token,
    Refused,
    STOP,
    LOST,
    ALERT,
)
from guard import Guard


def blocked(outcome):
    return dict(decision="BLOCK", outcome=outcome)


def fingerprint(identity, method, arg):
    return digest([identity, method, json.loads(encode(arg))])


def validate(op):
    need(
        type(op) is str
        and 1 <= len(op) <= 128
        and op.isascii()
        and op.isprintable()
        and not any(c.isspace() for c in op)
    )


class Commands(Engine):
    @contextmanager
    def tx(self, **kw):
        yield self.connection

    def execute(self, db, op, method, arg):
        row = self.row(db)
        before = db.execute("select max(id) from audit").fetchone()[0] or 0
        db.execute("SAVEPOINT business")
        try:
            version, compat = db.execute(
                "SELECT version,compatibility FROM revision WHERE id=1"
            ).fetchone()
            if method == "challenge":
                result = self.challenge(arg)
                if not compat:
                    db.execute(
                        "INSERT INTO challenges VALUES(?,?)", (digest(result), version)
                    )
            elif method == "apply":
                need(type(arg) is dict and "challenge" in arg)
                if not compat:
                    key = digest(arg["challenge"])
                    need(
                        db.execute(
                            "DELETE FROM challenges WHERE hash=? AND version=?",
                            (key, version),
                        ).rowcount
                        == 1
                    )
                    db.execute("UPDATE run SET pending=?", (key,))
                result = self.apply(arg)
            else:
                need(
                    (method == "interrupt" and arg is None)
                    or (method == "revoke" and type(arg) is str and bool(arg))
                )
                result = self._command(op, method, arg)
            if self._storage_error:
                raise self._storage_error
            failed = isinstance(result, str) and result in (
                "BLOCK",
                STOP,
                LOST,
                ALERT,
                "RECOVERY_ONLY",
                "REMAIN_OPEN",
            )
            reply = dict(decision="BLOCK" if failed else "OK", result=result)
        except Refused:
            if db.execute("select max(id) from audit").fetchone()[0] == (
                before or None
            ):
                db.execute("ROLLBACK TO business")
            reply = blocked("REFUSED")
        db.execute("RELEASE business")
        audit = db.execute("SELECT max(id) FROM audit").fetchone()[0] or 0
        if audit == before:
            audit = self.record(db, row, method, reply["decision"], self.clock(), arg)
        current = self.row(db)
        if method != "challenge" and (
            reply["decision"] == "OK"
            or current["state"] != row["state"]
            or current["pause"] != row["pause"]
            or method == "interrupt"
            and "result" in reply
        ):
            db.execute("UPDATE revision SET version=version+1")
            db.execute("DELETE FROM challenges")
        return reply, audit


class Busy(Exception):
    pass


class Reliable(Guard):
    timeout = 5

    def hook(self, point):
        pass

    @contextmanager
    def _lock(self):
        with self.control.open("r+b") as f:
            end = time.monotonic() + self.timeout
            delay = 0.001
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    left = end - time.monotonic()
                    if left <= 0:
                        raise Busy
                    time.sleep(min(left, random.uniform(delay / 2, delay)))
                    delay = min(delay * 2, 0.05)
            with closing(
                sqlite3.connect(self.control.as_uri() + "?mode=rw", uri=True)
            ) as db:
                db.execute("PRAGMA synchronous=FULL")
                need(db.execute("pragma user_version").fetchone() == (36,))
                yield db

    def validate_receipt(self, receipt):
        if digest(list(receipt[:5])) != receipt[5]:
            self.path.with_name("halt").touch()
            raise Refused("CORRUPT")

    def _verify_ledger(self, ledger):
        need(not self.path.with_name("halt").exists())
        need(ledger.execute("pragma user_version").fetchone() == (36,))
        if not getattr(self, "_writing", False):
            super()._verify_ledger(ledger)
            for receipt in ledger.execute("SELECT * FROM replies"):
                self.validate_receipt(receipt)
        need(
            ledger.execute("SELECT invalid FROM revision WHERE id=1").fetchone() == (0,)
        )
        marker = ledger_token(ledger)
        latest = ledger.execute(
            "SELECT * FROM replies ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        if latest:
            self.validate_receipt(latest)
            need(latest[4] == marker)
        else:
            need(
                ledger.execute("SELECT genesis FROM revision WHERE id=1").fetchone()
                == (marker,)
            )

    def _ensure_active(self):
        need(self.path.with_name("active").read_text() == "36")
        need(self.path.with_name("retired").is_file())

    def resume(self, token, outcome):
        try:
            self._ensure_active()
        except Exception as exc:
            return self._block(exc)
        return super().resume(token, outcome)

    def previous(self, db, op, fp):
        receipt = db.execute("select * from replies where id=?", (op,)).fetchone()
        if receipt:
            self.validate_receipt(receipt)
            return json.loads(receipt[2]) if receipt[1] == fp else blocked("CONFLICT")
        if db.execute(
            "select 1 from operations where operation_id=?", (op,)
        ).fetchone():
            return blocked("LEGACY")
        return None

    def submit(self, op, method, arg=None):
        try:
            self._ensure_active()
            validate(op)
            need(method in Engine.guarded_methods)
            arg = json.loads(encode(arg))
            fp = fingerprint(self.engine.identity, method, arg)
            self.hook("before_lock")
            with self._lock() as control:
                self._writing = True
                self.hook("locked")
                state = self._resolve(control)
                if state["decision"] != "READY":
                    return blocked("PENDING")
                with closing(
                    sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)
                ) as db:
                    previous = self.previous(db, op, fp)
                    if previous:
                        return previous
                last, _ = self._state(control)
                token = secrets.token_hex(24)
                need(token != last)
                with control:
                    need(
                        control.execute(
                            "UPDATE gate SET pending=? WHERE last=? AND pending IS NULL",
                            (token, last),
                        ).rowcount
                        == 1
                    )
                    need(self._state(control) == (last, token))
                self.hook("pending")
                engine = copy.copy(self.engine)
                engine._stamp = (last, token)
                engine._storage_error = None
                with engine.tx() as db:
                    cmd = Commands.__new__(Commands)
                    cmd.__dict__.update(vars(engine), connection=db)
                    reply, audit = cmd.execute(db, op, method, arg)
                    self.hook("business")
                    fields = [op, fp, encode(reply).decode(), audit, token]
                    db.execute(
                        "INSERT INTO replies VALUES(?,?,?,?,?,?)",
                        (*fields, digest(fields)),
                    )
                    self.hook("receipt")
                self.hook("committed")
                self._finish(control, token, True)
                self.hook("finished")
                return reply
        except Busy:
            return blocked("BUSY")
        except Exception as exc:
            return self._block(exc)
        finally:
            self._writing = False

    def concurrent_challenges(self):
        with self._lock() as control:
            need(self._resolve(control) == {"decision": "READY"})
            with closing(
                sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)
            ) as db:
                return db.execute("SELECT COUNT(*) FROM challenges").fetchone()[0]
