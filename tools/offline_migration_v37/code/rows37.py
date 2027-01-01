"""只追加歷程，保留完整的離線檢查。 / Append history with full offline verification."""

import json
from contextlib import contextmanager
from machine import digest, encode, need
from v37 import SQLite
from pg37 import Postgres

STREAMS = ("operations", "revocations")
EXCLUDED = {"audit", "receipts", "revoked"}


class Pending(dict):
    def __init__(self, head, find):
        super().__init__(head["core"], audit=[], receipts={}, revoked=Revoked(find))
        self.streams = head["streams"]


class Revoked:
    def __init__(self, find):
        self.find = find
        self.added = []

    def __contains__(self, serial):
        return (
            serial in self.added or self.find("revocations", digest(serial)) == serial
        )

    def append(self, serial):
        self.added.append(serial)


def layout(data):
    core = {k: v for k, v in data.items() if k not in EXCLUDED}
    streams = {kind: [0, "empty"] for kind in STREAMS}
    if isinstance(data, Pending):
        streams = data.streams.copy()
    entries = []

    def append(kind, tag, value):
        n, previous = streams[kind]
        streams[kind] = [n + 1, digest([kind, n, previous, tag, value])]
        entries.append((core["key"], kind, n, tag, encode(value).decode()))

    if not isinstance(data, Pending) or data["audit"]:
        need(len(data["audit"]) == len(data["receipts"]))
    for event in data["audit"]:
        op = event["op"]
        receipt = data["receipts"][op]
        need(event["digest"] == receipt["fp"])
        append("operations", op, [event, receipt])
    revoked = data["revoked"]
    for serial in revoked.added if isinstance(data, Pending) else revoked:
        append("revocations", digest(serial), serial)
    return dict(format="rows37-v1", core=core, streams=streams), entries


CREATE = [
    "CREATE TABLE IF NOT EXISTS heads37(id TEXT PRIMARY KEY,body TEXT NOT NULL,dirty INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS rows37(id TEXT NOT NULL REFERENCES heads37(id), kind TEXT NOT NULL, ordinal INTEGER NOT NULL, tag TEXT NOT NULL, body TEXT NOT NULL, PRIMARY KEY(id,kind,tag),UNIQUE(id,kind,ordinal))",
]
INSERT = "INSERT INTO rows37(id,kind,ordinal,tag,body) VALUES(?,?,?,?,?)"


class Rows:
    supports_import36 = False

    @staticmethod
    def check_layout(data):
        need(not data["legacy"] and len(data["audit"]) == len(data["receipts"]))
        for event in data["audit"]:
            need("op" in event and event["op"] in data["receipts"])
            need(event["digest"] == data["receipts"][event["op"]]["fp"])

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        typ, path = self.name.split(":", 1)
        self.name = typ + ":rows37:" + path

    def stamp(self, data):
        return digest(layout(data)[0])

    def install(self, data=None):
        with self.session(True) as db:
            for statement in CREATE:
                db.execute(statement)
            self.guards(db)
            if data is None:
                return
            db.execute(
                self.sql("INSERT INTO heads37 VALUES(?,?,1)"), (data["key"], "{}")
            )
            self.save(db, data)

    def save(self, db, data, previous=None):
        head, entries = layout(data)
        key = data["key"]
        if previous and not isinstance(data, Pending):
            if previous["streams"] == head["streams"]:
                entries = []
            else:
                db.execute(self.sql("DELETE FROM rows37 WHERE id=?"), (key,))
        if isinstance(data, Pending):
            for row in entries:
                db.execute(self.sql(INSERT), row)
        elif entries:
            db.cursor().executemany(self.sql(INSERT), entries)
        need(
            db.execute(
                self.sql("UPDATE heads37 SET body=?,dirty=0 WHERE id=?"),
                (encode(head).decode(), key),
            ).rowcount
            == 1
        )

    def head(self, db, key):
        row = db.execute(
            self.sql("SELECT body,dirty FROM heads37 WHERE id=?" + self.lock), (key,)
        ).fetchone()
        if row is None:
            return None
        need(row[1] == 0)
        head = json.loads(row[0])
        need(
            head["format"] == "rows37-v1"
            and head["core"]["key"] == key
            and set(head["streams"]) == set(STREAMS)
        )
        return head

    def full(self, db, head):
        data = dict(head["core"], audit=[], receipts={}, revoked=[])
        rows = db.execute(
            self.sql(
                "SELECT kind,ordinal,tag,body FROM rows37 WHERE id=? ORDER BY kind,ordinal"
            ),
            (data["key"],),
        )
        for kind, n, tag, raw in rows:
            value = json.loads(raw)
            if kind == "operations":
                event, receipt = value
                need(n == len(data["audit"]) and event["op"] == tag)
                data["audit"].append(event)
                data["receipts"][tag] = receipt
            else:
                need(
                    kind == "revocations"
                    and n == len(data["revoked"])
                    and tag == digest(value)
                )
                data["revoked"].append(value)
        need(layout(data)[0] == head)
        return data

    def checkpoint(self, key):
        with self.session() as db:
            head = self.head(db, key)
            return None if head is None else self.stamp(self.full(db, head))

    @contextmanager
    def locked(self, key):
        with self.session() as db:
            head = self.head(db, key)
            need(head is not None)
            data = self.full(db, head)
            yield data, lambda: self.save(db, data, head)

    @contextmanager
    def operation(self, key, op):
        with self.session() as db:
            head = self.head(db, key)
            need(head is not None)

            def find(kind, tag):
                row = db.execute(
                    self.sql("SELECT body FROM rows37 WHERE id=? AND kind=? AND tag=?"),
                    (key, kind, tag),
                ).fetchone()
                if row is None:
                    return None
                value = json.loads(row[0])
                need(
                    (
                        kind == "operations"
                        and value[0]["op"] == tag
                        and value[0]["digest"] == value[1]["fp"]
                    )
                    or (kind == "revocations" and digest(value) == tag)
                )
                return value

            data = Pending(head, find)
            existing = find("operations", op)
            if existing is not None:
                data["receipts"][op] = existing[1]
            yield data, lambda: self.save(db, data)


class RowSQLite(Rows, SQLite):
    lock = ""

    def session(self, create=False):
        return self.tx(create)

    def sql(self, query):
        return query

    def guards(self, db):
        for event, refs in [
            ("INSERT", "NEW.id"),
            ("DELETE", "OLD.id"),
            ("UPDATE", "NEW.id,OLD.id"),
        ]:
            db.execute(f"""CREATE TRIGGER IF NOT EXISTS changed37_{event} AFTER {event} ON rows37
            BEGIN UPDATE heads37 SET dirty=1 WHERE dirty=0 AND id IN ({refs}); END""")


class RowPostgres(Rows, Postgres):
    lock = " FOR UPDATE"

    def session(self, create=False):
        return self.connect()

    def sql(self, query):
        return query.replace("?", "%s")

    def guards(self, db):
        need(170000 <= db.info.server_version < 180000)
        if db.execute(
            "SELECT 1 FROM pg_trigger WHERE tgrelid='rows37'::regclass AND tgname='changed37'"
        ).fetchone():
            return
        db.execute("""CREATE FUNCTION changed37() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
        IF TG_OP <> 'INSERT' THEN UPDATE heads37 SET dirty=1 WHERE dirty=0 AND id=OLD.id; END IF;
        IF TG_OP <> 'DELETE' THEN UPDATE heads37 SET dirty=1 WHERE dirty=0 AND id=NEW.id; END IF;
        RETURN NULL;
        END $$""")
        db.execute(
            "CREATE TRIGGER changed37 AFTER INSERT OR UPDATE OR DELETE ON rows37 FOR EACH ROW EXECUTE FUNCTION changed37()"
        )
