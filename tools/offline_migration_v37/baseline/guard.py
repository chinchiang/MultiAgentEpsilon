"""單一帳本的持久化寫入阻擋。 / Persistent write gate for one ledger."""

import json
import fcntl
import os
import secrets
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from machine import Refused, STOP, LOST, ALERT, singleton, valid_token, ledger_token

CONTROL = sqlite3.connect


class Unknown(Exception):
    pass


def check(condition):
    if not condition:
        raise Unknown()


def pipe_reporter(fd):
    """交給監督程序的非阻塞管線。 / Nonblocking pipe to the supervisor."""
    os.set_blocking(fd, False)

    def send(event):
        data = (json.dumps(event) + "\n").encode()
        check(len(data) <= 512 and os.write(fd, data) == len(data))

    return send


class Guard:
    def __init__(self, engine, report):
        self.engine = engine
        self.path = Path(engine.path).resolve()
        self.control = self.path.with_name(self.path.name + ".control")
        self.report = report

    def _block(self, exc):
        event = dict(decision="BLOCK", outcome="UNKNOWN", error_type=type(exc).__name__)
        name = getattr(exc, "sqlite_errorname", None)
        if name and name.startswith("SQLITE_"):
            event["code"] = name
        try:
            check(self.report(event.copy()) is not False)
            return dict(event, reported=True)
        except Exception:
            return dict(event, reported=False)

    @contextmanager
    def _lock(self):
        with self.control.open("r+b") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with closing(CONTROL(self.control.as_uri() + "?mode=rw", uri=True)) as db:
                db.execute("PRAGMA synchronous=FULL")
                yield db

    def install(self):
        try:
            check(self.path.is_file())
            os.close(os.open(self.control, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
            with self._lock() as db:
                genesis = secrets.token_hex(24)
                with self.engine.tx(provisioning=True) as ledger:
                    self.engine.row(ledger)
                    ledger.execute(
                        "CREATE TABLE guard_marker(id INTEGER PRIMARY KEY CHECK(id=1), token TEXT NOT NULL)"
                    )
                    ledger.execute("INSERT INTO guard_marker VALUES(1,?)", (genesis,))
                with db:
                    db.execute(
                        "CREATE TABLE gate(id INTEGER PRIMARY KEY CHECK(id=1),identity TEXT NOT NULL, last TEXT NOT NULL,pending TEXT)"
                    )
                    db.execute(
                        "INSERT INTO gate VALUES(1,?,?,NULL)",
                        (self.engine.identity, genesis),
                    )
                return self._resolve(db)
        except Exception as exc:
            return self._block(exc)

    def _state(self, db):
        check(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        check(not db.execute("PRAGMA foreign_key_check").fetchall())
        _, identity, last, pending = singleton(
            db, "SELECT id,identity,last,pending FROM gate"
        )
        check(identity == self.engine.identity and valid_token(last))
        check(pending is None or (valid_token(pending) and pending != last))
        return last, pending

    def _verify_ledger(self, ledger):
        check(ledger.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        check(not ledger.execute("PRAGMA foreign_key_check").fetchall())

    def _resolve(self, db):
        last, pending = self._state(db)
        with closing(CONTROL(self.path.as_uri() + "?mode=ro", uri=True)) as ledger:
            ledger.execute("BEGIN")
            self._verify_ledger(ledger)
            self.engine.row(ledger)
            marker = ledger_token(ledger)
            check(marker in (last, pending))
        if pending is None:
            return dict(decision="READY")
        return dict(
            decision="BLOCK",
            token=pending,
            outcome="COMMITTED" if marker == pending else "NOT_COMMITTED",
        )

    def inspect(self):
        try:
            with self._lock() as db:
                return self._resolve(db)
        except Exception as exc:
            return self._block(exc)

    def _finish(self, db, token, committed):
        with db:
            db.execute("BEGIN IMMEDIATE")
            state = self._resolve(db)
            check(
                state.get("token") == token
                and state.get("outcome")
                == ("COMMITTED" if committed else "NOT_COMMITTED")
            )
            check(
                db.execute(
                    "UPDATE gate SET last=CASE WHEN ? THEN pending ELSE last END,pending=NULL WHERE id=1 AND pending=?",
                    (committed, token),
                ).rowcount
                == 1
            )

            check(self._resolve(db) == dict(decision="READY"))
            if hasattr(self, "hook"):
                self.hook("finish_tx")

    def resume(self, token, outcome):
        try:
            with self._lock() as db:
                state = self._resolve(db)
                check(
                    outcome in ("COMMITTED", "NOT_COMMITTED")
                    and state.get("token") == token
                    and state.get("outcome") == outcome
                )
                if hasattr(self, "hook"):
                    self.hook("resume")
                self._finish(db, token, outcome == "COMMITTED")
                return dict(decision="READY")
        except Exception as exc:
            return self._block(exc)

    def call(self, method, *args, **kwargs):
        try:
            check(method in self.engine.guarded_methods)
            with self._lock() as db:
                last, pending = self._state(db)
                if pending is not None:
                    return dict(decision="BLOCK", outcome="PENDING")
                check(self.path.is_file())
                token = secrets.token_hex(24)
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    check(self._resolve(db) == dict(decision="READY"))
                    check(self._state(db) == (last, None) and token != last)
                    check(
                        db.execute(
                            "UPDATE gate SET pending=? WHERE id=1 AND pending IS NULL",
                            (token,),
                        ).rowcount
                        == 1
                    )
                    check(self._state(db) == (last, token))
                try:
                    result = self.engine._execute_guarded(
                        (last, token), method, *args, **kwargs
                    )
                except Refused:
                    state = self._resolve(db)
                    self._finish(db, token, state["outcome"] == "COMMITTED")
                    return dict(decision="BLOCK", outcome="REFUSED")
                self._finish(db, token, True)
                return dict(
                    decision="BLOCK"
                    if isinstance(result, str)
                    and result
                    in ("BLOCK", STOP, LOST, ALERT, "RECOVERY_ONLY", "REMAIN_OPEN")
                    else "OK",
                    result=result,
                )
        except Exception as exc:
            return self._block(exc)
