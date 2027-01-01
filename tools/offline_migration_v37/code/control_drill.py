"""在暫存合成帳本演練中斷與驗證。 / Exercise interruption and verification on temporary synthetic ledgers."""

import json, sqlite3, subprocess, sys, os
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from machine import need, Refused
from rows37 import RowSQLite
from v37 import Coordinator
from test37 import lose
from move37 import export

out = Path(__file__).resolve().parent.parent / "evidence"


def drill(path, mode):
    store = RowSQLite(path / "business", mode)
    g = Coordinator.create(path / "root", "ledger", store)
    for i in range(20):
        need(g.request("same", "revoke", "a")["outcome"] == "COMMITTED")

    child = subprocess.run(
        [sys.executable, __file__, "crash", str(path), mode], timeout=20
    )
    need(child.returncode == 77)
    other = Coordinator(g.root, g.key, store)
    need(other.request("blocked", "revoke", "c")["outcome"] == "PENDING")
    need(other.recover()["outcome"] == "COMMITTED")
    need(other.request("lost", "revoke", "b")["outcome"] == "COMMITTED")
    rows = other.attempts()
    need(
        rows[20]["response_ns"] is None
        and rows[20]["recovery_reference"]["outcome"] == "COMMITTED"
    )
    need(len(rows) == 23 and len(other.view()["audit"]) == 2 and not other.unresolved())
    for limit in (1, 7, 23, 100):
        after = 0
        combined = []
        while True:
            page, end = other.attempt_page(after, limit)
            if not page:
                break
            need(after < end and len(page) <= limit)
            after = end
            combined.extend(page)
        need(combined == rows)
    return len(rows)


def damage(path, table):
    g = Coordinator.create(path / "gate", "ledger", RowSQLite(path / "business"))
    g.request("a", "revoke", "x", hook=lose("written"))
    need(g.recover()["outcome"] == "NOT_COMMITTED")
    with closing(sqlite3.connect(g.root / "control")) as db, db:
        statement = {
            "attempts": "DELETE FROM attempts",
            "intents": "DELETE FROM intents",
            "recovery": "DELETE FROM recovery",
            "gate": "UPDATE gate37 SET seal='wrong'",
            "version": "PRAGMA user_version=0",
        }[table]
        cur = db.execute(statement)
        need(table == "version" or cur.rowcount == 1)
    need(g.request("next", "revoke", "y")["outcome"] == "UNKNOWN")
    need(g.recover()["outcome"] == "UNKNOWN")
    try:
        export(g, path / "out")
    except Refused:
        return
    raise AssertionError


if __name__ == "__main__":
    if sys.argv[1:2] == ["crash"]:
        root = Path(sys.argv[2])
        g = Coordinator(
            root / "root", "ledger", RowSQLite(root / "business", sys.argv[3])
        )

        def crash(point):
            if point == "committed":
                os._exit(77)

        g.request("lost", "revoke", "b", hook=crash)
        raise AssertionError
    counts = {}
    for mode in ("DELETE", "WAL"):
        with TemporaryDirectory() as t:
            counts[mode] = drill(Path(t), mode)
    tables = ["attempts", "intents", "recovery", "gate", "version"]
    for table in tables:
        with TemporaryDirectory() as t:
            damage(Path(t), table)
    data = dict(
        attempts=counts, limits=[1, 7, 23, 100], blocked=tables, authorizes_merge=False
    )
    (out / "control-drill.json").write_text(json.dumps(data, indent=2))
    print(data)
