"""直接檢查合成紀錄。 / Check synthetic rows directly."""

import json
import sqlite3
from contextlib import closing
from machine import Refused, need
from measure_control import BASE
import prior37, control37


def exercise(db):
    gate = {"key": "demo"}
    prior37.install(db, gate)

    def add(n):
        ident = f"{n:032x}"
        raw = b"test"
        db.execute(
            "INSERT INTO attempts VALUES(?,?,?,?,0)",
            (n, ident, raw, prior37.attempt_seal("demo", n, ident, 0, raw)),
        )

    def check(ok, full=False):
        for module in (prior37, control37):
            try:
                (module.verify if full else module.scan)(db, gate, True)
            except Refused:
                need(not ok)
            else:
                need(ok)

    check(True)
    for i in range(1, 258):
        add(i)
    gate["started"] = 257
    check(True)
    db.commit()
    outcomes = []
    for pos in (1, 129, 257):
        for change in [
            "DELETE FROM attempts",
            "UPDATE attempts SET body=x'00'",
            "UPDATE attempts SET seal=x'00'",
            "UPDATE attempts SET finished=1",
            "UPDATE attempts SET finished=2",
            "UPDATE attempts SET id='short'",
            "UPDATE attempts SET id='ffffffffffffffffffffffffffffffff'",
            "UPDATE attempts SET body='test'",
        ]:
            db.execute(change + " WHERE seq=?", (pos,))
            check(False)
            outcomes.append([pos, change])
            db.rollback()
    add(258)
    check(False, full=True)
    db.execute("DELETE FROM attempts WHERE seq=129")
    check(False)
    db.rollback()
    check(True)
    return dict(
        rejected=outcomes, extra=True, valid_seal_gap=True, empty=True, restored=True
    )


if __name__ == "__main__":
    with closing(sqlite3.connect(":memory:")) as db:
        result = exercise(db)
        (BASE / "evidence/audit-drill.json").write_text(json.dumps(result, indent=2))
        print(len(result["rejected"]) + 2)
