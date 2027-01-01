"""單次離線遷移。沒有 GitHub 寫入能力。 / Single offline migration with no GitHub writes."""

from contextlib import contextmanager
from hashlib import sha256
import copy
import json
from pathlib import Path
import secrets
import re
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class Refused(Exception):
    pass


class RecoveryUnavailable(Refused):
    pass


def need(condition, code="BLOCK"):
    if not condition:
        raise Refused(code)


def encode(value):
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, separators=(",", ":"), sort_keys=True
    ).encode()


def digest(value):
    return sha256(encode(value)).hexdigest()


def pinned(name, expected):
    raw = Path(__file__).with_name(name).read_bytes()
    need(sha256(raw).hexdigest() == expected)
    return json.loads(raw)


POLICY = pinned(
    "monitor-v3.1.json",
    "b6cc5a91171df56f5f5a6bb0075d2cd31e4c79a5dad30ed937de60c56d61ecf4",
)
EXT = pinned(
    "contract.json", "48e6cb3418a171544c64cf89383803afa233aaa0d3a3441167c38c03187f73f9"
)
DUAL = ("owner", "reviewer")
ROLES = DUAL + ("monitor", "verifier")
RULES = {
    "NEW": 0,
    "READY": 0,
    "FROZEN": 1,
    "PARALLEL": 2,
    "SWITCHED": 3,
    "SUBMITTED": 3,
    "VERIFIED": 3,
    "BOTH": 4,
    "RESTORED": 5,
    "PENDING_ACCEPTANCE": 6,
    "CLOSED": 6,
    "CANCELLED": 0,
}
# 來源、目的、執行身分。 / Source, destination and acting identity.
EDGES = {
    "enter": ("NEW", "READY", "controller"),
    "freeze": ("READY", "FROZEN", "rule_administrator"),
    "parallel": ("FROZEN", "PARALLEL", "rule_administrator"),
    "switch": ("PARALLEL", "SWITCHED", "rule_administrator"),
    "merge": ("SWITCHED", "SUBMITTED", "merger"),
    "resolve": ("SUBMITTED", "VERIFIED", "controller"),
    "restore": ("VERIFIED", "BOTH", "rule_administrator"),
    "remove": ("BOTH", "RESTORED", "rule_administrator"),
    "release": ("RESTORED", "PENDING_ACCEPTANCE", "rule_administrator"),
    "close": ("PENDING_ACCEPTANCE", "CLOSED", "controller"),
}
WRITES = {
    a: "WAIT_" + a.upper()
    for a, (_, _, actor) in EDGES.items()
    if actor == "rule_administrator"
}
CONFIRM = {wait: EDGES[action][1] for action, wait in WRITES.items()}
ABORT = {
    "READY": "CANCELLED",
    "FROZEN": "RESTORED",
    "PARALLEL": "BOTH",
    "SWITCHED": "VERIFIED",
}
FORWARD = {"enter", "freeze", "parallel", "switch", "merge"}
STOP = "STOP_WRITES_AND_ALERT"
ALERT = "REMAIN_OPEN_AND_ALERT"
LOST = "STOP_AUTOMATION_AND_ESCALATE"


def rule_view(state):
    stage, checks, frozen, decision, failed = EXT["stages"][RULES[state]]
    return dict(
        stage=stage,
        checks=checks,
        frozen=frozen,
        legacy=decision,
        failed=failed,
        bypass=["fixture-merger-pr-only"] if frozen else [],
        unknown=[],
        errors=[],
        sources=[15368 if c == "A" else "fixture-publisher" for c in checks],
    )


def actor_for(action):
    if action == "revoke":
        return "issuer"
    return EDGES[action][2] if action in EDGES else "controller"


def validate_observation(scope, action, facts, grant, requested, now, released):
    need(
        type(facts["observed"]) is int and requested < facts["observed"] <= now,
        ALERT if action == "close" else "BLOCK",
    )
    path = scope["path"]
    route = POLICY["paths"][path]
    need(
        encode(facts["scope"]) == encode(scope)
        and facts["unknown"] == []
        and facts["errors"] == []
    )
    need(facts["phase"] == "MATCH" and facts["watchdog"] is True)
    status = facts["original"]
    if status != "OK":
        need(
            status in route["allowed_original_limitations"]
            and status == grant["limitation"]
        )
        need(
            facts["diagnostics"] == grant["diagnostics"] and bool(facts["diagnostics"])
        )
    if action in ("enter", "close"):
        routine = facts.get("routine_at")
        need(
            type(routine) is int
            and 0 <= now - routine < POLICY["proposed_seconds"]["watchdog"]
            and routine <= requested
            and (action != "close" or routine > released),
            ALERT if action == "close" else "BLOCK",
        )
        need(
            set(facts["evidence"]) == set(route["entry_and_close"]),
            "REMAIN_OPEN" if action == "close" else "BLOCK",
        )
        if action == "close":
            need(released < facts["observed"], ALERT)
            need(
                set(facts["closure"]) == set(POLICY["recovery"]["closure_requires"]),
                ALERT,
            )
        else:
            common = POLICY["common_qualification"]
            need(set(facts["qualification"]) == set(common["required"]))
            need(
                type(facts["cycles"]) is int
                and facts["cycles"] >= common["min_original_calendar_cycles"]
            )
            need(
                digest([facts["qualification"], facts["cycles"]])
                == scope["qualification"]
            )
    if action == "release":
        need(set(facts["release"]) == set(POLICY["recovery"]["pre_release"]), STOP)
    if action in ("resolve", "abort"):
        need(
            facts.get("outcome") in (("B", "M") if action == "resolve" else ("B",)),
            STOP,
        )
        if facts["outcome"] == "M":
            need(
                facts.get("parents") == [scope["base"], scope["head"]]
                and facts.get("tree") == scope["tree"],
                STOP,
            )
    if action == "merge":
        need(facts["check"] == "success" and facts["approved"] is True)


def validate_reads(reads, state, q, now, confirm):
    code = STOP if confirm else "BLOCK"
    need(isinstance(reads, list) and len(reads) == 2, code)
    previous = q["requested"]
    for read in reads:
        need(isinstance(read, dict) and type(read.get("time")) is int, code)
        need(previous < read["time"] <= now and read.get("nonce") == q["nonce"], code)
        need(encode(read.get("view")) == encode(rule_view(state)), code)
        previous = read["time"]


def singleton(db, query):
    """讀取唯一的第 1 列。 / Require exactly one row with ID 1."""
    rows = db.execute(query).fetchmany(2)
    need(len(rows) == 1 and rows[0][0] == 1)
    return rows[0]


def valid_token(token):
    return isinstance(token, str) and re.fullmatch("[0-9a-f]{48}", token) is not None


def ledger_token(db):
    token = singleton(db, "SELECT id,token FROM guard_marker")[1]
    need(valid_token(token))
    return token


class Engine:
    """一份帳本限一次模擬。 / One simulated operation per trusted ledger."""

    def __init__(self, path, keys, scope, clock):
        need(set(keys) == set(ROLES) and len(set(keys.values())) == len(ROLES))
        need(scope["path"] in POLICY["paths"] and scope["mode"] == "OFFLINE_ONLY")
        need(scope["repo"] == EXT["repository_id"] and scope["branch"] == EXT["branch"])
        need(scope["policy"] == digest([POLICY, EXT]))
        self.keys = {k: Ed25519PublicKey.from_public_bytes(v) for k, v in keys.items()}
        self.scope = json.loads(encode(scope))
        self.path = path
        self.clock = clock
        self.identity = digest([scope, {k: v.hex() for k, v in keys.items()}])
        with self.tx() as db:
            if db.execute(
                "SELECT 1 FROM sqlite_master WHERE name='guard_marker'"
            ).fetchone():
                self.row(db)
                ledger_token(db)
                return
            need(not Path(str(self.path) + ".control").exists())
            for sql in (
                "CREATE TABLE IF NOT EXISTS operations(operation_id TEXT PRIMARY KEY NOT NULL, request_digest TEXT NOT NULL, audit_id INTEGER UNIQUE NOT NULL REFERENCES audit(id))",
                "CREATE TABLE IF NOT EXISTS run(id INTEGER PRIMARY KEY, identity TEXT, state TEXT, seq INTEGER, pending TEXT, bound TEXT, outcome TEXT, released INTEGER, tick INTEGER, pause TEXT)",
                "CREATE TABLE IF NOT EXISTS revoked(serial TEXT PRIMARY KEY)",
                "CREATE TABLE IF NOT EXISTS used(serial TEXT PRIMARY KEY)",
                "CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,state TEXT,next_state TEXT,result TEXT,error_type TEXT,actor TEXT,action TEXT,tick INTEGER,evidence_sha256 TEXT,authority_sha256 TEXT,observed INTEGER,routine_at INTEGER,first_read INTEGER,second_read INTEGER,alert INTEGER)",
            ):
                db.execute(sql)
            db.execute(
                "INSERT OR IGNORE INTO run VALUES(1,?,'NEW',0,NULL,NULL,'B',NULL,0,NULL)",
                (self.identity,),
            )
            self.row(db)

    guarded_methods = ("challenge", "apply", "interrupt", "revoke")

    def _execute_guarded(self, stamp, method, *args, **kwargs):
        need(method in self.guarded_methods)
        engine = copy.copy(self)
        engine._stamp = stamp
        engine._storage_error = None
        result = getattr(engine, method)(*args, **kwargs)
        if engine._storage_error is not None:
            raise engine._storage_error
        return result

    @contextmanager
    def tx(self, *, provisioning=False):
        if Path(str(self.path) + ".control").exists():
            need(Path(self.path).is_file())
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                db.execute("BEGIN IMMEDIATE")
                stamp = getattr(self, "_stamp", None)
                installed = db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='guard_marker'"
                ).fetchone()
                need(
                    installed
                    or provisioning
                    or not Path(str(self.path) + ".control").exists()
                )
                if stamp:
                    need(installed and ledger_token(db) == stamp[0])
                    self.row(db)
                elif installed:
                    # 結構變更不計入 total_changes。 / Schema changes do not increment total_changes.
                    db.execute("PRAGMA query_only=ON")
                start = db.total_changes
                try:
                    yield db
                except sqlite3.OperationalError as exc:
                    if (
                        installed
                        and not stamp
                        and getattr(exc, "sqlite_errorcode", None)
                        == sqlite3.SQLITE_READONLY
                    ):
                        raise Refused("BLOCK") from exc
                    raise
                if stamp:
                    need(
                        db.execute(
                            "UPDATE guard_marker SET token=? WHERE id=1 AND token=?",
                            (stamp[1], stamp[0]),
                        ).rowcount
                        == 1
                    )
                    need(ledger_token(db) == stamp[1])
                    self.row(db)
                elif installed:
                    need(db.total_changes == start)
        finally:
            db.close()

    def row(self, db):
        row = singleton(db, "SELECT * FROM run")
        need(row[1] == self.identity)
        return row

    def snapshot(self):
        with self.tx() as db:
            return dict(self.row(db))

    def events(self):
        with self.tx() as db:
            return [
                dict(r, publishable=False)
                for r in db.execute("SELECT * FROM audit ORDER BY id")
            ]

    def record(self, db, row, action, result, now, request=None, error=None):
        current = self.row(db)
        actor = actor_for(action)
        authority = current["bound"]
        if isinstance(request, dict) and "grants" in request:
            authority = digest(request["grants"])

        def timestamp(*path):
            value = request
            for key in path:
                try:
                    value = value[key]
                except (TypeError, KeyError, IndexError):
                    return None
            return value if type(value) is int and 0 <= value < 2**63 else None

        cursor = db.execute(
            "INSERT INTO audit(state,next_state,result,error_type,actor,action,tick,evidence_sha256,authority_sha256,observed,routine_at,first_read,second_read,alert) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                row["state"],
                current["state"],
                result,
                error,
                actor,
                action,
                now,
                digest([row["identity"], row["seq"], action, request]),
                authority,
                timestamp("verifier", "body", "facts", "observed"),
                timestamp("verifier", "body", "facts", "routine_at"),
                timestamp("monitor", "body", "reads", 0, "time"),
                timestamp("monitor", "body", "reads", 1, "time"),
                int(
                    current["pause"] == "ESCALATED"
                    or result in (ALERT, STOP, LOST)
                    or action == "clock"
                ),
            ),
        )

        return cursor.lastrowid

    def clock_ok(self, db, row, now):
        if type(now) is int and now >= row["tick"]:
            return True
        db.execute("UPDATE run SET pending=NULL,pause=COALESCE(pause,'RECHECK')")
        self.record(
            db,
            row,
            "clock",
            "BLOCK",
            now if type(now) is int else None,
            error="Refused",
        )
        return False

    def interrupt(self, *, operation_id):
        return self._command(operation_id, "interrupt", None)

    def revoke(self, serial, *, operation_id):
        need(type(serial) is str and bool(serial))
        self._command(operation_id, "revoke", serial)

    def _command(self, operation_id, action, serial):
        need(
            type(operation_id) is str
            and 1 <= len(operation_id) <= 128
            and operation_id.isascii()
            and operation_id.isprintable()
            and not any(c.isspace() for c in operation_id)
        )
        fingerprint = digest([self.identity, action, serial])
        with self.tx() as db:
            row = self.row(db)
            previous = db.execute(
                "SELECT o.request_digest,a.action,a.result FROM operations o "
                "LEFT JOIN audit a ON a.id=o.audit_id WHERE o.operation_id=?",
                (operation_id,),
            ).fetchone()
            if previous is not None:
                need(
                    previous["request_digest"] == fingerprint
                    and previous["action"] == action
                    and previous["result"] is not None
                )
                return previous["result"]
            if action == "interrupt":
                state = row["state"]
                need(state not in ("NEW", "CLOSED", "CANCELLED"))
                result = (
                    ALERT if state == "PENDING_ACCEPTANCE" else "RECONCILE_BEFORE_WRITE"
                )
                db.execute(
                    "UPDATE run SET pending=NULL,pause=COALESCE(pause,'RECHECK')"
                )
            else:
                need(action == "revoke")
                db.execute("INSERT OR IGNORE INTO revoked VALUES(?)", (serial,))
                result = "REVOKED"
            audit_id = self.record(db, row, action, result, self.clock(), serial)
            db.execute(
                "INSERT INTO operations(operation_id,request_digest,audit_id) VALUES(?,?,?)",
                (operation_id, fingerprint, audit_id),
            )
            return result

    def challenge(self, action):
        with self.tx() as db:
            row = self.row(db)
            now = self.clock()
            if self.clock_ok(db, row, now):
                return self.make_challenge(db, row, action, now)
        raise Refused("BLOCK")

    def make_challenge(self, db, row, action, now):
        need(action in EDGES or action in ("confirm", "reconcile", "abort"))
        actor = actor_for(action)
        q = dict(
            action=action,
            actor=actor,
            nonce=secrets.token_hex(32),
            sequence=row["seq"] + 1,
            requested=now,
            prior=row["state"],
            identity=self.identity,
        )
        db.execute(
            "UPDATE run SET pending=?,seq=?,tick=?", (digest(q), q["sequence"], now)
        )
        return q

    def verify(self, envelope, roles):
        data = envelope["body"]
        need(set(envelope["signatures"]) == set(roles))
        for role in roles:
            self.keys[role].verify(
                bytes.fromhex(envelope["signatures"][role]), encode(data)
            )
        return data

    def authority(self, db, grants, action, now, row):
        purpose = "migration" if action in FORWARD else "recovery"
        external = self.scope["path"] == "EXTERNAL"
        need(
            set(grants)
            == (
                {"migration", "recovery", "monitor-substitution"}
                if external
                else {"migration", "recovery"}
            )
        )
        need(row["bound"] is None or row["bound"] == digest(grants))
        serials = set()
        amendment = None
        limitation = {"limitation": None}
        for name in ("monitor-substitution", "recovery", "migration"):
            if name not in grants:
                continue
            body = self.verify(grants[name], DUAL)
            need(
                encode(body["scope"]) == encode(self.scope) and body["purpose"] == name
            )
            need(body["serial"] and body["serial"] not in serials)
            serials.add(body["serial"])
            need(type(body["issued"]) is int and type(body["expires"]) is int)
            if name == "monitor-substitution":
                amendment = digest(grants[name])
                limitation = body
                need(
                    body["limitation"]
                    in POLICY["paths"]["EXTERNAL"]["allowed_original_limitations"]
                )
                need(bool(body["diagnostics"]))
            else:
                need(body["amendment"] == amendment)
                if external:
                    need(
                        limitation["issued"]
                        <= body["issued"]
                        < body["expires"]
                        <= limitation["expires"]
                    )
            if name == "migration":
                need(
                    body["expires"] - body["issued"]
                    <= POLICY["proposed_seconds"]["merge_authority"]
                )
            if name in (purpose, "monitor-substitution", "recovery"):
                revoked = db.execute(
                    "SELECT 1 FROM revoked WHERE serial=?", (body["serial"],)
                ).fetchone()
                valid = body["issued"] <= now < body["expires"]
                if name != "migration" and (revoked or not valid):
                    raise RecoveryUnavailable("BLOCK")
                need(not revoked)
                need(
                    valid,
                    "RECOVERY_ONLY"
                    if name == "migration"
                    and row["state"] in ("FROZEN", "PARALLEL", "SWITCHED")
                    else "BLOCK",
                )
        return limitation

    def apply(self, request):
        with self.tx() as db:
            row = self.row(db)
            state = row["state"]
            err = None
            now = self.clock()
            if not self.clock_ok(db, row, now):
                return "BLOCK"
            audit_action = "unverified"
            req = None
            db.execute("UPDATE run SET tick=?", (now,))
            attempt = False
            try:
                req = json.loads(encode(request))
                q = req["challenge"]
                need(
                    digest(q) == row["pending"]
                    and q["prior"] == state
                    and q["identity"] == self.identity
                )
                audit_action = q["action"]
                db.execute("UPDATE run SET pending=NULL")
                db.execute("SAVEPOINT attempt")
                attempt = True
                result = self.advance(db, row, req, now)
                db.execute("RELEASE attempt")
            except Exception as exc:
                if isinstance(exc, sqlite3.Error) and getattr(self, "_stamp", None):
                    self._storage_error = exc
                if attempt:
                    db.execute("ROLLBACK TO attempt")
                err = type(exc).__name__
                result = exc.args[0] if isinstance(exc, Refused) else "BLOCK"
                if result in (STOP, LOST) or isinstance(exc, RecoveryUnavailable):
                    db.execute("UPDATE run SET pause='ESCALATED'")
            self.record(db, row, audit_action, result, now, req, err)
            return result

    def advance(self, db, row, req, now):
        q = req["challenge"]
        action = q["action"]
        state = row["state"]
        need(
            q["requested"]
            <= now
            < q["requested"] + POLICY["proposed_seconds"]["live_max"]
        )
        reconciling = action == "reconcile"
        if reconciling:
            need(row["pause"] == "RECHECK")
        else:
            need(row["pause"] is None)
        if reconciling and state == "SUBMITTED":
            action = "resolve"
        if reconciling and state in CONFIRM:
            action = "confirm"
        if action == "confirm":
            need(state in CONFIRM)
            target = CONFIRM[state]
        elif action == "reconcile":
            target = state
        elif action == "abort":
            need(state in ABORT)
            target = ABORT[state]
        else:
            origin, target, actor = EDGES[action]
            need(state == origin and q["actor"] == actor)
            target = WRITES.get(action, target)
        grants = req["grants"]
        limitation = self.authority(db, grants, action, now, row)
        need(req.get("monitor") is not None, LOST)
        receipt = self.verify(req["verifier"], ("verifier",))
        monitor = self.verify(req["monitor"], ("monitor",))
        need(receipt["challenge"] == q and receipt["grants"] == digest(grants))
        need(
            monitor["challenge"] == q and monitor["receipt"] == digest(req["verifier"])
        )
        expected = target if action == "confirm" else state
        validate_reads(monitor["reads"], expected, q, now, action == "confirm")
        facts = receipt["facts"]
        validate_observation(
            self.scope, action, facts, limitation, q["requested"], now, row["released"]
        )
        outcome = row["outcome"]
        if action in ("resolve", "abort"):
            outcome = facts["outcome"]
        need(facts.get("main") == outcome, STOP)
        need(self.clock() == now)
        if reconciling:
            db.execute("UPDATE run SET pause=NULL")
        if action == "enter":
            db.execute("UPDATE run SET bound=?", (digest(grants),))
            if self.scope["path"] == "EXTERNAL":
                db.execute(
                    "INSERT INTO used VALUES(?)",
                    (grants["monitor-substitution"]["body"]["serial"],),
                )
            result = (
                "REQUIRE_ORIGINAL_AND_LIVE_MONITOR"
                if self.scope["path"] == "ORIGINAL"
                else "ELIGIBLE_FOR_MONITOR_GATE_ONLY"
            )
        else:
            result = target
        if action == "merge":
            db.execute(
                "INSERT INTO used VALUES(?)", (grants["migration"]["body"]["serial"],)
            )
        db.execute(
            "UPDATE run SET state=?,outcome=?,released=?,tick=?",
            (
                target,
                outcome,
                now
                if target == "PENDING_ACCEPTANCE" and action == "confirm"
                else row["released"],
                now,
            ),
        )
        return result
