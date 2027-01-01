"""逐筆控制紀錄與分層核對。 / Indexed control records and tiered verification."""

import json
from hashlib import sha256
from machine import encode, digest, need

VERSION = 3705


def pack(obj):
    return encode(obj).decode()


def install(db, gate):
    db.execute(f"PRAGMA user_version={VERSION}")
    db.execute(
        "CREATE TABLE gate37(id INTEGER PRIMARY KEY CHECK(id=1),record TEXT NOT NULL,seal TEXT NOT NULL,dirty INTEGER NOT NULL)"
    )
    db.execute(
        "CREATE TABLE intents(op TEXT PRIMARY KEY,request BLOB NOT NULL,seal BLOB NOT NULL) WITHOUT ROWID"
    )
    db.execute(
        "CREATE TABLE attempts(seq INTEGER PRIMARY KEY,id TEXT UNIQUE NOT NULL,body BLOB NOT NULL,seal BLOB NOT NULL,finished INTEGER NOT NULL)"
    )
    db.execute(
        "CREATE TABLE recovery(seq INTEGER PRIMARY KEY,attempt TEXT UNIQUE,body TEXT NOT NULL,seal TEXT NOT NULL)"
    )
    for table in ("intents", "attempts", "recovery"):
        for action in ("INSERT", "UPDATE", "DELETE"):
            db.execute(
                f"CREATE TRIGGER changed_{table}_{action} AFTER {action} ON {table} BEGIN UPDATE gate37 SET dirty=1 WHERE id=1 AND dirty=0; END"
            )
    gate.update(
        schema=db.execute("PRAGMA schema_version").fetchone()[0],
        started=0,
        recovered=0,
        scan_attempt=0,
        scan_recovery=0,
        scan_intent="",
    )
    db.execute("INSERT INTO gate37 VALUES(1,?,?,0)", (pack(gate), digest(gate)))


def metadata(db):
    need(db.execute("pragma user_version").fetchone() == (VERSION,))
    raw, seal, dirty = db.execute(
        "SELECT record,seal,dirty FROM gate37 WHERE id=1"
    ).fetchone()
    gate = json.loads(raw)
    need(
        dirty == 0
        and digest(gate) == seal
        and db.execute("pragma schema_version").fetchone() == (gate["schema"],)
    )
    return gate


def checked_gate(db, key, full=True):
    gate = metadata(db)
    need(gate["key"] == key)
    verify(db, gate, full)
    return gate


def decode(raw, seal):
    record = json.loads(raw)
    need(digest(record) == seal)
    return record


def verify(db, gate, full):
    sql = "pragma integrity_check" if full else "pragma integrity_check(gate37)"
    need(db.execute(sql).fetchall() == [("ok",)])
    for table, expected in (
        ("attempts", gate["started"]),
        ("recovery", gate["recovered"]),
    ):
        need(
            db.execute(f"SELECT coalesce(max(seq),0) FROM {table}").fetchone()[0]
            == expected
        )
    if not full:
        return
    scan(db, gate, full=True)


def verify_attempts(db, key, total):
    need(type(total) is int and total >= 0)
    prefix = key.encode()

    def valid(seq, ident, raw, seal, finished):
        return (
            1 <= seq <= total
            and type(seal) is bytes
            and _seal(prefix, seq, ident, finished, raw) == seal
        )

    db.create_function("audit_attempt", 5, valid)
    try:
        # 唯一整數鍵在 1..total 且筆數相等即無缺號。 / Unique integer keys in range plus cardinality prove continuity.
        counts = db.execute(
            "SELECT count(*), count(*) FILTER (WHERE audit_attempt(seq,id,body,seal,finished)) FROM attempts"
        ).fetchone()
        need(counts == (total, total))
    finally:
        db.create_function("audit_attempt", 5, None)


def scan(db, gate, full=False):
    for name, columns, total, index in [
        ("attempts", "seq,id,body,seal,finished", gate["started"], "scan_attempt"),
        ("recovery", "seq,attempt,body,seal", gate["recovered"], "scan_recovery"),
    ]:
        if full and name == "attempts":
            verify_attempts(db, gate["key"], total)
            continue
        start = 0 if full else gate[index]
        need(0 <= start <= total)
        count = total - start if full else min(4, total - start)
        seen = 0
        for row in db.execute(
            f"SELECT {columns} FROM {name} WHERE seq>? ORDER BY seq LIMIT ?",
            (start, count),
        ):
            seen += 1
            n, ident, raw, seal = row[:4]
            need(n == start + seen)
            if name == "attempts":
                need(seal == attempt_seal(gate["key"], n, ident, row[4], raw))
            else:
                need(decode(raw, seal).get("attempt_id") == ident)
        need(seen == count)
        if not full:
            gate[index] = 0 if start + count == total else start + count
    begin = "" if full else gate["scan_intent"]
    last = ""
    for op, request, seal in db.execute(
        "SELECT op,request,seal FROM intents WHERE op>? ORDER BY op LIMIT ?",
        (begin, -1 if full else 4),
    ):
        checked_intent(op, request, seal)
        last = op
    if not full:
        gate["scan_intent"] = last


def checked_intent(op, raw, seal):
    need(len(raw) == 32 and sha256(op.encode() + raw).digest() == seal)
    return raw.hex()


def read_intents(db, op):
    query = "SELECT op,request,seal FROM intents"
    cursor = (
        db.execute(query) if op is None else db.execute(query + " WHERE op=?", (op,))
    )
    items = {}
    for k, v, seal in cursor:
        items[k] = checked_intent(k, v, seal)
    return items


FIELDS = (
    "operation_id",
    "generation",
    "backend",
    "process_id",
    "method",
    "argument",
    "request_digest",
    "invoke_ns",
    "response_ns",
    "transaction_outcome",
    "business_decision",
    "result",
    "state_version",
    "recovery_reference",
)
STORED = set(FIELDS) | {"attempt_id", "ledger_id"}


FLAGS = (b"\x00", b"\x01")


def _seal(prefix, seq, ident, finished, raw):
    if not (
        type(ident) is str
        and len(ident) == 32
        and ident.isascii()
        and type(raw) is bytes
        and type(finished) is int
        and finished in (0, 1)
    ):
        return None
    return sha256(
        prefix + seq.to_bytes(8, "big") + ident.encode() + FLAGS[finished] + raw
    ).digest()


def attempt_seal(key, seq, ident, finished, raw):
    seal = _seal(key.encode(), seq, ident, finished, raw)
    need(seal is not None)
    return seal


def packed_attempt(row, seq):
    extra = {k: v for k, v in row.items() if k not in STORED}
    raw = encode([[row[k] for k in FIELDS], extra])
    finished = int(row["response_ns"] is not None)
    return (
        raw,
        attempt_seal(row["ledger_id"], seq, row["attempt_id"], finished, raw),
        finished,
    )


def unpack_attempt(key, seq, ident, finished, raw, seal):
    need(seal == attempt_seal(key, seq, ident, finished, raw))
    fields, extra = json.loads(raw)
    need(not STORED.intersection(extra))
    row = dict(
        zip(FIELDS, fields, strict=True), ledger_id=key, attempt_id=ident, **extra
    )
    need(finished == int(row["response_ns"] is not None))
    return row


def append_attempt(db, row, seq):
    return db.execute(
        "INSERT INTO attempts(seq,id,body,seal,finished) VALUES(?,?,?,?,?)",
        (seq, row["attempt_id"], *packed_attempt(row, seq)),
    ).lastrowid


def complete(db, key, row):
    ident = row["attempt_id"]
    seq, raw, seal, done = db.execute(
        "SELECT seq,body,seal,finished FROM attempts WHERE id=?", (ident,)
    ).fetchone()
    need(done == 0)
    start = unpack_attempt(key, seq, ident, done, raw, seal)
    need(encode([start[k] for k in FIELDS[:8]]) == encode([row[k] for k in FIELDS[:8]]))
    need(
        db.execute(
            "UPDATE attempts SET body=?,seal=?,finished=? WHERE seq=? AND finished=0",
            (*packed_attempt(row, seq), seq),
        ).rowcount
        == 1
    )


def write_gate(db, raw):
    seal = digest(raw)
    need(
        db.execute(
            "UPDATE gate37 SET record=?,seal=?,dirty=0 WHERE id=1",
            (pack(raw), seal),
        ).rowcount
        == 1
    )
    return seal


def record_busy(db, key, row):
    # 排空期間只追加已結案紀錄。 / During drain append only a completed attempt.
    with db:
        db.execute("BEGIN IMMEDIATE")
        gate = checked_gate(db, key, False)
        row["generation"] = gate["generation"]
        gate["started"] += 1
        need(append_attempt(db, row, gate["started"]) == gate["started"])
        write_gate(db, gate)


def check_pending(db, gate):
    pending = gate["pending"]
    if not pending:
        return
    ident = pending["attempt_id"]
    need(pending["journaled"] is (ident is not None))
    need(pending["generation"] == gate["generation"])
    if ident is None:
        return
    item = db.execute(
        "SELECT seq,body,seal,finished FROM attempts WHERE id=?", (ident,)
    ).fetchone()
    need(item is not None)
    seq, raw, seal, done = item
    row = unpack_attempt(gate["key"], seq, ident, done, raw, seal)
    need(
        row["operation_id"] == pending["op"]
        and row["request_digest"] == pending["request"]
        and row["generation"] == pending["generation"]
        and row["backend"] == gate["owner"]
        and row["transaction_outcome"] in (None, "UNKNOWN", "RECONCILE")
    )


class Control:
    def __init__(self, db, key, op=None, opening=False):
        self.db = db
        gate = checked_gate(db, key, op is None)
        check_pending(db, gate)
        self.bound = op
        self.started = gate["started"]
        self.seal = digest(gate)
        if opening:
            scan(db, gate)
        self.previous = read_intents(db, op)
        self.data = dict(gate, intents=self.previous.copy())

    def save(self, event=None, *, attempt=None, append_closed=False):
        db = self.db
        gate = self.data
        intents = gate["intents"]
        if self.bound is not None:
            need(set(intents) <= {self.bound})
        with db:
            db.execute("BEGIN IMMEDIATE")
            seal, dirty = db.execute(
                "SELECT seal,dirty FROM gate37 WHERE id=1"
            ).fetchone()
            need(dirty == 0)
            if seal != self.seal:
                # 只准併入新增的忙碌紀錄，其他欄位必須與原快照一致。 / Merge only busy appends against the original snapshot.
                current = checked_gate(db, gate["key"], False)
                need(
                    current["started"] > self.started
                    and digest(dict(current, started=self.started)) == self.seal
                )
                gate["started"] = current["started"]
            for op in self.previous.keys() - intents.keys():
                need(
                    db.execute(
                        "DELETE FROM intents WHERE op=? AND request=?",
                        (op, bytes.fromhex(self.previous[op])),
                    ).rowcount
                    == 1
                )
            for op, req in intents.items():
                if self.previous.get(op) != req:
                    binary = bytes.fromhex(req)
                    need(op and len(binary) == 32 and req == binary.hex())
                    db.execute(
                        "INSERT INTO intents VALUES(?,?,?) ON CONFLICT(op) DO UPDATE SET request=excluded.request,seal=excluded.seal",
                        (op, binary, sha256(op.encode() + binary).digest()),
                    )
            if attempt is not None:
                need(attempt["ledger_id"] == gate["key"])
                if append_closed or attempt["response_ns"] is None:
                    gate["started"] += 1
                    need(
                        append_attempt(db, attempt, gate["started"]) == gate["started"]
                    )
                else:
                    complete(db, gate["key"], attempt)
            if event:
                if event.get("action") == "CUTOVER":
                    event["after_attempt"] = gate["started"]
                if event.get("attempt_id") or event.get("action") == "CUTOVER":
                    event["record_digest"] = digest(event)
                gate["recovered"] += 1
                need(
                    db.execute(
                        "INSERT INTO recovery(attempt,body,seal) VALUES(?,?,?)",
                        (event.get("attempt_id"), pack(event), digest(event)),
                    ).lastrowid
                    == gate["recovered"]
                )
            raw = {k: v for k, v in gate.items() if k != "intents"}
            seal = write_gate(db, raw)
        self.previous = intents.copy()
        self.started = gate["started"]
        self.seal = seal


def attempts(db, key, after=0, limit=None):
    db.execute("BEGIN")
    gate = checked_gate(db, key, limit is None)
    rows = []
    for seq, ident, raw, seal, finished, event, event_seal in db.execute(
        "SELECT a.seq,a.id,a.body,a.seal,a.finished,r.body,r.seal FROM attempts a LEFT JOIN recovery r ON r.attempt=a.id WHERE a.seq>? ORDER BY a.seq LIMIT ?",
        (after, -1 if limit is None else limit),
    ):
        row = unpack_attempt(key, seq, ident, finished, raw, seal)
        need(
            row["attempt_id"] == ident and row["ledger_id"] == key and seq == after + 1
        )
        if event is not None:
            ref = decode(event, event_seal)
            need(ref["attempt_id"] == ident)
            row["recovery_reference"] = ref
        row["attempt_seq"] = seq
        rows.append(row)
        after = seq
    # 尾端切換暫附於最後一筆，直到下一筆出現。 / Carry trailing cutovers on the final attempt until another arrives.
    first = after - len(rows)
    for raw, seal in db.execute(
        "SELECT body,seal FROM recovery WHERE attempt IS NULL ORDER BY seq"
    ):
        event = decode(raw, seal)
        position = event.get("after_attempt")
        if event.get("action") != "CUTOVER" or position is None:
            continue
        need(type(position) is int and 0 <= position <= gate["started"])
        if rows and position == after == gate["started"]:
            rows[-1].setdefault("trailing_cutovers", []).append(event)
        elif first <= position < after:
            rows[position - first].setdefault("cutovers", []).append(event)
    return rows, after
