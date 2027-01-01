"""離線複本升級。 / Offline copy upgrade."""

import json, sqlite3, os, fcntl
from pathlib import Path
from contextlib import closing, contextmanager
from machine import Engine, need, ledger_token
from reliable import Reliable

LAYOUT = json.loads(Path(__file__).with_name("layout.json").read_text())
EXTRA = [
    "CREATE TABLE replies(id TEXT PRIMARY KEY NOT NULL, fingerprint TEXT NOT NULL, reply TEXT NOT NULL, audit_id INTEGER UNIQUE NOT NULL REFERENCES audit(id), stamp TEXT UNIQUE NOT NULL, seal TEXT NOT NULL)",
    "CREATE TABLE challenges(hash TEXT PRIMARY KEY, version INTEGER NOT NULL)",
    "CREATE TABLE revision(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, genesis TEXT NOT NULL, invalid INTEGER NOT NULL, compatibility INTEGER NOT NULL CHECK(compatibility IN (0,1)))",
    "CREATE TRIGGER z_delete AFTER DELETE ON replies BEGIN UPDATE revision SET invalid=1; END",
    "CREATE TRIGGER z_update AFTER UPDATE ON replies BEGIN UPDATE revision SET invalid=1; END",
]


def verify(db, expected, version):
    need(db.execute("PRAGMA user_version").fetchone()[0] == version)
    actual = [
        r[0]
        for r in db.execute(
            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name"
        )
    ]
    need(actual == sorted(expected))
    need(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
    need(not db.execute("PRAGMA foreign_key_check").fetchall())


def connect(p, mode="ro"):
    return closing(sqlite3.connect(p.resolve().as_uri() + "?mode=" + mode, uri=True))


def read_manifest(path):
    info = json.loads(path.read_bytes())
    return {r: bytes.fromhex(v) for r, v in info["public_keys"].items()}, info["scope"]


class Gate(Reliable):
    def __init__(self, engine):
        super().__init__(engine, self.record_failure)
        self.control = self.path.with_name("control")

    def record_failure(self, event):
        with self.path.with_name("blocked.jsonl").open("a") as stream:
            stream.write(json.dumps(event) + "\n")
        return True

    def call(self, *args, **kwargs):
        raise TypeError("use submit")


def open_gate(target, clock):
    need((target / "active").read_text() == "36")
    need((target / "retired").is_file())
    return _load(target, clock)


def _load(target, clock):
    path = target / "ledger"
    with connect(path) as db:
        verify(db, LAYOUT[:-1] + EXTRA, 36)
    with connect(target / "control") as db:
        verify(db, LAYOUT[-1:], 36)
    return Gate(Engine(path, *read_manifest(target / "public.json"), clock))


@contextmanager
def exclusive(path):
    with path.open("rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        need(os.path.samestat(os.fstat(lock.fileno()), path.stat()))
        yield


def upgrade(source, target, compatibility=False, hook=lambda stage: None):
    control = Path(str(source) + ".control")
    retired = target / "retired"
    with exclusive(control):
        need(not retired.exists())
        with connect(source) as db, connect(control) as gate:
            verify(db, LAYOUT[:-1], 0)
            verify(gate, LAYOUT[-1:], 0)
            identity, last, pending = gate.execute(
                "SELECT identity,last,pending FROM gate WHERE id=1"
            ).fetchone()
            need(pending is None and last == ledger_token(db))
            need(
                db.execute("SELECT identity FROM run WHERE id=1").fetchone()
                == (identity,)
            )
            target.mkdir(mode=0o700)
            (target / "public.json").write_bytes(
                Path(str(source) + ".public.json").read_bytes()
            )
            for src, name in [(db, "ledger"), (gate, "control")]:
                with closing(sqlite3.connect(target / name)) as dest:
                    src.backup(dest)
                    with dest:
                        dest.execute("BEGIN IMMEDIATE")
                        dest.execute("PRAGMA user_version=36")
                        if name == "ledger":
                            for sql in EXTRA:
                                dest.execute(sql)
                            dest.execute(
                                "INSERT INTO revision VALUES(1,0,?,0,?)",
                                (last, int(compatibility)),
                            )
                            for sql in LAYOUT[:-1]:
                                table = sql.split("(")[0].split()[-1]
                                query = f"SELECT * FROM {table} ORDER BY rowid"
                                need(
                                    list(src.execute(query))
                                    == list(dest.execute(query))
                                )
                hook(name)
        need(_load(target, lambda: 0).inspect() == {"decision": "READY"})
        hook("verified")
        (target / "source").write_text(str(source.resolve()))
        control.rename(retired)
        hook("retired")
        (target / "staged").write_text("36")
        (target / "staged").rename(target / "active")


def restore(source, target):
    retired = target / "retired"
    control = Path(str(source) + ".control")
    with exclusive(retired):
        need(not (target / "active").exists() and not control.exists())
        need((target / "source").read_text() == str(source.resolve()))
        with connect(source) as db, connect(retired) as old:
            verify(db, LAYOUT[:-1], 0)
            verify(old, LAYOUT[-1:], 0)
            need(
                old.execute("SELECT last,pending FROM gate").fetchall()
                == [(ledger_token(db), None)]
            )
        retired.rename(control)
