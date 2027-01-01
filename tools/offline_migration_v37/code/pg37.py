"""只連本次演練的本機通訊端。 / Only connect to this rehearsal socket."""

from contextlib import contextmanager
from pathlib import Path
import json, psycopg
from machine import need, encode, digest


class Postgres:
    def __init__(self, level="SERIALIZABLE"):
        self.level = level
        self.path = Path(__file__).resolve().parent.parent / "s"
        self.name = "pg17:" + digest(str(self.path))

    def connect(self):
        need(self.level in ("SERIALIZABLE", "READ COMMITTED"))
        db = psycopg.connect(
            host=str(self.path),
            user="postgres",
            dbname="postgres",
            port=5432,
            connect_timeout=2,
            passfile=str(self.path.parent / "no-password-file"),
            options="-c lock_timeout=1200 -c statement_timeout=3500 -c synchronous_commit=on",
        )
        db.isolation_level = psycopg.IsolationLevel[self.level.replace(" ", "_")]
        return db

    def install(self, data=None):
        with self.connect() as db:
            need(170000 <= db.info.server_version < 180000)
            db.execute(
                "CREATE TABLE IF NOT EXISTS ledgers(id TEXT PRIMARY KEY, body TEXT NOT NULL)"
            )
            if data is None:
                return
            db.execute(
                "INSERT INTO ledgers VALUES(%s,%s)",
                (data["key"], encode(data).decode()),
            )

    def checkpoint(self, key):
        with self.connect() as db:
            row = db.execute(
                "SELECT body FROM ledgers WHERE id=%s FOR UPDATE", (key,)
            ).fetchone()
            return digest(json.loads(row[0])) if row else None

    @contextmanager
    def locked(self, key):
        with self.connect() as db:
            d = json.loads(
                db.execute(
                    "SELECT body FROM ledgers WHERE id=%s FOR UPDATE", (key,)
                ).fetchone()[0]
            )

            def write():
                need(
                    db.execute(
                        "UPDATE ledgers SET body=%s WHERE id=%s",
                        (encode(d).decode(), key),
                    ).rowcount
                    == 1
                )

            yield d, write
