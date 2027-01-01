"""拋棄式離線交易原型。 / Disposable offline transaction prototype."""

import os, threading, fcntl, json, sqlite3, time, secrets
from contextlib import closing, contextmanager
from pathlib import Path
from machine import digest, encode, need
from reliable import validate
from domain37 import command
from signed_history37 import describe
import control37


# 子程序只關閉繼承的描述元，不解除父程序的鎖。 / Close inherited descriptors without unlocking the parent.
_lock_fds = set()
_fd_guard = threading.Lock()


def _after_fork():
    try:
        for fd in _lock_fds:
            os.close(fd)
        _lock_fds.clear()
    finally:
        _fd_guard.release()


os.register_at_fork(
    before=_fd_guard.acquire,
    after_in_parent=_fd_guard.release,
    after_in_child=_after_fork,
)


@contextmanager
def lock_descriptor(path, flags):
    owner = os.getpid()
    with _fd_guard:
        fd = os.open(path, flags, 0o600)
        _lock_fds.add(fd)
    try:
        yield fd
    finally:
        if os.getpid() == owner:
            with _fd_guard:
                _lock_fds.remove(fd)
                # 子程序可能還沒被排程。 / Release even before the child gets CPU time.
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)


def fail(reason):
    return dict(decision="BLOCK", outcome=reason, authorizes_merge=False)


def initial(key):
    return dict(
        key=key,
        identity=key,
        generation=1,
        revision=0,
        marker="initial",
        state="NEW",
        revoked=[],
        challenges={},
        receipts={},
        audit=[],
        seq=0,
        tick=0,
        pause=None,
        bound=None,
        released=None,
        outcome="B",
        used=[],
        legacy=[],
        policy=None,
    )


class SQLite:
    def __init__(self, path, mode="DELETE"):
        self.path = Path(path).resolve()
        need(mode in ("DELETE", "WAL"))
        self.mode = mode
        self.name = "sqlite:" + digest(str(self.path))

    @contextmanager
    def tx(self, create=False):
        with (
            closing(
                sqlite3.connect(
                    self.path.as_uri() + ("?mode=rwc" if create else "?mode=rw"),
                    uri=True,
                    timeout=1,
                )
            ) as db,
            db,
        ):
            if create:
                need(
                    db.execute("PRAGMA journal_mode=" + self.mode).fetchone()[0].upper()
                    == self.mode
                )
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            if create:
                db.execute(
                    "CREATE TABLE IF NOT EXISTS ledgers(id TEXT PRIMARY KEY, body TEXT NOT NULL)"
                )
            yield db

    def install(self, data=None):
        with self.tx(True) as db:
            if data is None:
                return
            db.execute(
                "INSERT INTO ledgers VALUES(?,?)", (data["key"], encode(data).decode())
            )

    def checkpoint(self, key):
        with self.tx() as db:
            row = db.execute("SELECT body FROM ledgers WHERE id=?", (key,)).fetchone()
            return digest(json.loads(row[0])) if row else None

    @contextmanager
    def locked(self, key):
        with self.tx() as db:
            data = json.loads(
                db.execute("SELECT body FROM ledgers WHERE id=?", (key,)).fetchone()[0]
            )
            yield (
                data,
                lambda: db.execute(
                    "UPDATE ledgers SET body=? WHERE id=?", (encode(data).decode(), key)
                ),
            )


def stamp(store, data):
    return getattr(store, "stamp", digest)(data)


def operation(store, key, op):
    if hasattr(store, "operation"):
        return store.operation(key, op)
    return store.locked(key)


class Coordinator:
    def __init__(self, root, key, store):
        self.root = Path(root).resolve()
        self.epoch = None
        if (self.root / "control").exists():
            with closing(
                sqlite3.connect((self.root / "control").as_uri() + "?mode=ro", uri=True)
            ) as db:
                db.execute("BEGIN")
                gate = control37.checked_gate(db, key)
                self.epoch = gate["epoch"]
        self.key = key
        self.store = store

    @classmethod
    def create(cls, root, key, store, data=None):
        validate(key)
        self = cls(root, key, store)
        self.epoch = 0
        self.root.mkdir(mode=0o700)
        state = initial(key) if data is None else data
        need(state["key"] == key)
        store.install(state)
        with closing(sqlite3.connect(self.root / "control")) as db, db:
            control37.install(
                db,
                dict(
                    key=key,
                    owner=store.name,
                    last=stamp(store, state),
                    generation=state["generation"],
                    pending=None,
                    phase="ACTIVE",
                    archives={},
                    epoch=0,
                ),
            )
        return self

    @contextmanager
    def control(self, active=True, *, op=None, opening=False):
        path = self.root / "control"
        with lock_descriptor(path, os.O_RDWR) as f:
            deadline = time.monotonic() + 5
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError
                    time.sleep(0.005)
            with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
                with db:
                    db.execute("BEGIN")
                    journal = control37.Control(db, self.key, op, opening)
                c, save = journal.data, journal.save
                if active:
                    need(
                        self.epoch == c["epoch"]
                        and c["owner"] == self.store.name
                        and (
                            c["phase"] == "ACTIVE"
                            and "drain" not in c
                            or c["phase"] == "DRAINING"
                            and c["drain"]["source"] == c["owner"]
                            and c["drain"]["epoch"] == c["epoch"]
                        )
                    )

                try:
                    yield c, save
                except Exception as exc:
                    state = getattr(exc, "sqlstate", None)
                    if c["pending"] and state in (
                        "53400",
                        "53100",
                        "40001",
                        "40P01",
                        "55P03",
                    ):
                        c["pending"]["sqlstate"] = state
                        save()
                    raise

    def check(self, c, d):
        need(
            d["key"] == self.key
            and d["generation"] == c["generation"]
            and stamp(self.store, d) == c["last"]
        )

    def view(self):
        with self.control() as (c, _), self.store.locked(self.key) as (d, _):
            need(not c["pending"])
            self.check(c, d)
            return d

    def submit(
        self,
        op,
        method,
        arg=None,
        *,
        now=1000,
        generation=None,
        attempt_id=None,
        hook=lambda _: None,
    ):
        try:
            with self.admission():
                return self._submit(
                    op,
                    method,
                    arg,
                    now=now,
                    generation=generation,
                    attempt_id=attempt_id,
                    hook=hook,
                    admitted=False,
                )
        except BlockingIOError:
            return fail("BUSY")
        except OSError:
            return fail("UNKNOWN")

    def _receipt_or_conflict(self, c, op, method, arg):
        with operation(self.store, self.key, op) as (d, _):
            self.check(c, d)
            receipt = d["receipts"].get(op)
            if receipt and receipt["fp"] == digest([d["identity"], method, arg]):
                return receipt["reply"]
            return fail("CONFLICT")

    def _submit(
        self,
        op,
        method,
        arg,
        *,
        now,
        generation,
        attempt_id,
        hook,
        admitted,
        deadline=None,
    ):
        entered = False
        try:
            validate(op)

            with self.control(op=op) as (c, save):
                entered = True
                if not admitted and "drain" in c:
                    return fail("BUSY")
                if c["pending"]:
                    return fail("PENDING")
                if generation is not None and generation != c["generation"]:
                    return fail("STALE")
                # 在同一把鎖下建立意圖與待決交易。 / Bind the intent and pending transaction under one lock.
                created_intent = admitted and op not in c["intents"]
                if admitted:
                    request = digest([method, arg])
                    if c["intents"].get(op, request) != request:
                        return self._receipt_or_conflict(c, op, method, arg)
                    c["intents"][op] = request
                c["pending"] = dict(
                    op=op,
                    fp=digest([method, arg]),
                    expected=None,
                    attempt_id=attempt_id,
                    request=digest([self.key, method, arg]),
                )
                save()
                hook("before")

                def cancel(result):
                    c["pending"] = None
                    save()
                    return result

                with operation(self.store, self.key, op) as (d, write):
                    self.check(c, d)
                    fp = digest([d["identity"], method, arg])
                    old = d["receipts"].get(op)
                    if old:
                        return cancel(
                            old["reply"] if fp == old["fp"] else fail("CONFLICT")
                        )
                    if d["policy"] is not None and not (
                        getattr(self, "witness", None)
                        and self.witness.child.is_alive()
                        and self.witness.identity == d["identity"]
                    ):
                        return cancel(fail("INSPECTION_ONLY"))
                    if op in d["legacy"]:
                        return cancel(fail("LEGACY"))
                    if deadline is not None and time.monotonic() >= deadline:
                        if created_intent:
                            del c["intents"][op]
                        return cancel(fail("BUSY"))
                    result = command(d, op, method, arg, fp, now)
                    d["marker"] = secrets.token_hex(24)
                    c["pending"].update(
                        fp=fp,
                        expected=stamp(self.store, d),
                        version=d["revision"],
                        semantic=describe(
                            getattr(self, "witness", None), method, arg, now, result
                        ),
                    )
                    save()
                    hook("pending")
                    write()
                    hook("written")
                hook("committed")
                hook("finished")
                c.update(pending=None, last=stamp(self.store, d))
                save()

                return result
        except TimeoutError:
            return fail("UNKNOWN" if entered else "BUSY")
        except Exception as exc:
            if getattr(exc, "sqlstate", None) in ("40001", "40P01", "55P03"):
                return dict(fail("RECONCILE"), sqlstate=exc.sqlstate)
            return fail("UNKNOWN")

    def recover(self, hook=lambda _: None, *, retry_op=None):
        try:
            with self.control() as (c, save):
                p = c["pending"]
                if retry_op is not None and (not p or p["op"] != retry_op):
                    return fail("PENDING")
                if p:
                    p["attempt"] = p.get("attempt", 0) + 1
                    save()
                with self.store.locked(self.key) as (d, write):
                    if not p:
                        self.check(c, d)
                        if "drain" in c:
                            return fail("PENDING")
                        return dict(outcome="READY", authorizes_merge=False)
                    if p.get("fenced") == stamp(self.store, d):
                        outcome = p["observed"]
                    elif stamp(self.store, d) == p["expected"]:
                        need(d["receipts"][p["op"]]["fp"] == p["fp"])
                        outcome = "COMMITTED"
                    else:
                        self.check(c, d)
                        outcome = "NOT_COMMITTED"
                    if p.get("fenced") != stamp(self.store, d):
                        d["generation"] += 1
                        p.update(fenced=stamp(self.store, d), observed=outcome)
                        save()
                        write()
                hook("fenced")
                c.update(
                    pending=None, last=stamp(self.store, d), generation=d["generation"]
                )
                save(
                    dict(
                        semantic=p.get("semantic", {})
                        if outcome == "COMMITTED"
                        else {},
                        op=p["op"],
                        attempt_id=p["attempt_id"],
                        request=p["request"],
                        verified_ns=time.monotonic_ns(),
                        version=p.get("version") if outcome == "COMMITTED" else None,
                        outcome=outcome,
                        ledger_id=self.key,
                        request_digest=p["fp"],
                        backend=c["owner"],
                        generation=d["generation"],
                        sqlstate=p.get("sqlstate"),
                        previous_state="PENDING",
                        recovery_action="FENCE",
                        attempt_count=p.get("attempt", 1),
                        evidence_digest=stamp(self.store, d),
                        completed_at=time.time_ns(),
                    )
                )
                return dict(outcome=outcome, authorizes_merge=False)
        except Exception as exc:
            return dict(fail("UNKNOWN"), error_type=type(exc).__name__)

    def unresolved(self):
        with self.control() as (c, _):
            return c["intents"]

    def attempts(self):
        with closing(
            sqlite3.connect((self.root / "control").as_uri() + "?mode=ro", uri=True)
        ) as db:
            return control37.attempts(db, self.key)[0]

    def attempt_page(self, after=0, limit=100):
        need(
            type(after) is int
            and after >= 0
            and type(limit) is int
            and 1 <= limit <= 1000
        )
        with closing(
            sqlite3.connect((self.root / "control").as_uri() + "?mode=ro", uri=True)
        ) as db:
            return control37.attempts(db, self.key, after, limit)

    @contextmanager
    def priority(self, *, writer=False):
        # 寫入者只在取得共享鎖時持有入口鎖。 / Writers hold this lock only while entering.
        with lock_descriptor(
            self.root / "admission", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW
        ) as fd:
            mode = fcntl.LOCK_SH if writer else fcntl.LOCK_EX
            try:
                fcntl.flock(fd, mode | fcntl.LOCK_NB)
            except BlockingIOError:
                if not writer:
                    need(False)
                raise
            yield

    @contextmanager
    def admission(self, *, drain=False, wait=0):
        with lock_descriptor(self.root, os.O_RDONLY | os.O_DIRECTORY) as fd:
            if not drain:
                with self.priority(writer=True):
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            else:
                deadline = time.monotonic() + wait
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        remaining = deadline - time.monotonic()
                        need(remaining > 0)
                        time.sleep(min(0.005, remaining))
            yield

    def _attempt(self, op, method, arg, generation, start):
        return dict(
            attempt_id=secrets.token_hex(16),
            ledger_id=self.key,
            operation_id=op,
            generation=generation,
            backend=self.store.name,
            process_id=os.getpid(),
            method=method,
            argument=arg if method == "revoke" else None,
            request_digest=digest([self.key, method, arg]),
            invoke_ns=start,
            response_ns=None,
            transaction_outcome=None,
            business_decision=None,
            result=None,
            state_version=None,
            recovery_reference=None,
        )

    def request(self, op, method, arg=None, *, now=1000, hook=lambda _: None, budget=5):
        start = time.monotonic_ns()
        try:
            with self.admission():
                return self._request(
                    op,
                    method,
                    arg,
                    now=now,
                    hook=hook,
                    deadline=start / 1e9 + min(5, budget),
                )
        except BlockingIOError:
            try:
                validate(op)
                row = self._attempt(op, method, arg, None, start)
                row.update(
                    response_ns=time.monotonic_ns(),
                    transaction_outcome="BUSY",
                    business_decision="BLOCK",
                    result="BUSY" if method == "revoke" else None,
                    sqlstate=None,
                )
                with closing(
                    sqlite3.connect(
                        (self.root / "control").as_uri() + "?mode=rw", uri=True
                    )
                ) as db:
                    control37.record_busy(db, self.key, row)
                return fail("BUSY")
            except Exception:
                return fail("UNKNOWN")
        except OSError:
            return fail("UNKNOWN")

    def _request(self, op, method, arg, *, now, hook, deadline):
        try:
            validate(op)
            request = digest([method, arg])
            for attempt in range(6):
                start = time.monotonic_ns()
                blocked = None
                with self.control(op=op, opening=True) as (c, save):
                    generation = c["generation"]
                    if "drain" in c:
                        blocked = fail("BUSY")
                    elif c["pending"]:
                        blocked = fail("PENDING")
                    elif op in c["intents"] and c["intents"][op] != request:
                        blocked = self._receipt_or_conflict(c, op, method, arg)
                    elif time.monotonic() >= deadline:
                        blocked = fail("BUSY")
                    row = self._attempt(op, method, arg, generation, start)
                    save(attempt=row)
                result = blocked or self._submit(
                    op,
                    method,
                    arg,
                    now=now,
                    generation=generation,
                    hook=hook,
                    attempt_id=row["attempt_id"],
                    admitted=True,
                    deadline=deadline,
                )
                row.update(
                    **describe(
                        getattr(self, "witness", None), method, arg, now, result
                    ),
                    response_ns=time.monotonic_ns(),
                    transaction_outcome=result["outcome"],
                    sqlstate=result.get("sqlstate"),
                    business_decision=result["decision"],
                    result=result.get("result", result["outcome"])
                    if method == "revoke"
                    else None,
                    state_version=result.get("version"),
                )
                if "action" in row:
                    row["record_digest"] = digest(row)
                with self.control(op=op) as (c, save):
                    if (
                        not blocked
                        and result["outcome"]
                        in ("COMMITTED", "CONFLICT", "LEGACY", "INSPECTION_ONLY")
                        and c["intents"].get(op) == request
                    ):
                        del c["intents"][op]
                    save(attempt=row)
                if blocked:
                    return result
                if result["outcome"] == "RECONCILE":
                    observed = self.recover(retry_op=op)["outcome"]
                    if observed not in ("NOT_COMMITTED", "READY"):
                        return fail("UNKNOWN")
                    continue
                if result["outcome"] == "BUSY":
                    if time.monotonic() >= deadline:
                        return result
                    time.sleep(
                        min(0.01 * 2**attempt, max(0, deadline - time.monotonic()))
                    )
                    continue
                return result
            return fail("BUSY")
        except Exception:
            return fail("UNKNOWN")

    def history(self):
        with closing(
            sqlite3.connect((self.root / "control").as_uri() + "?mode=ro", uri=True)
        ) as db:
            db.execute("BEGIN")
            control37.checked_gate(db, self.key)
            return [
                control37.decode(raw, seal)
                for raw, seal in db.execute(
                    "SELECT body,seal FROM recovery ORDER BY seq"
                )
            ]
