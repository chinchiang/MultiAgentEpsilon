"""以現有契約驗證逐筆儲存。 / Run existing contracts on row storage."""

import json, unittest, tempfile, uuid
from pathlib import Path
import test37, test_pg37, test_move37, test_diff37, test_signed37, test_history37
from rows37 import RowSQLite, RowPostgres
from v37 import Coordinator, SQLite
from move37 import move, export, restore
from machine import need
from probe37 import out


def exercise():
    test37.SQLite = test_move37.SQLite = test_diff37.SQLite = test_signed37.SQLite = (
        test_history37.SQLite
    ) = RowSQLite
    test_pg37.Postgres = test_diff37.Postgres = RowPostgres
    suite = unittest.defaultTestLoader.loadTestsFromNames(
        [
            "test37",
            "test_pg37",
            "test_move37",
            "test_diff37",
            "test_signed37.Signed.test_routes",
            "test_history37",
        ]
    )
    result = unittest.TextTestRunner().run(suite)
    need(result.wasSuccessful() and not result.skipped)
    for target in ("WAL", "DELETE", "SERIALIZABLE", "READ COMMITTED"):
        with tempfile.TemporaryDirectory() as t:
            path = Path(t)
            key = uuid.uuid4().hex
            store = (
                RowSQLite(path / "new", target)
                if target in ("WAL", "DELETE")
                else RowPostgres(target)
            )
            old = SQLite(path / "old")
            start = Coordinator.create(path / "gate", key, old)
            for i in range(3):
                need(start.request(str(i), "revoke", "x")["outcome"] == "COMMITTED")
            g = move(start, store, path / "out")
            need(g.view()["revoked"] == ["x"])
            need(g.request("2", "revoke", "x")["version"] == 3)
            need(g.request("3", "revoke", "y")["outcome"] == "COMMITTED")
            back = move(g, old, path / "back")
            need(back.view()["revoked"] == ["x", "y"])
            g = move(back, store, path / "again")
            export(g, path / "backup")
            with store.session() as db:
                db.execute(
                    store.sql(
                        "DELETE FROM rows37 WHERE id=? AND kind='operations' AND ordinal=1"
                    ),
                    (key,),
                )
            need(g.recover()["outcome"] == "UNKNOWN")
            restored = restore(g, old, path / "backup")
            need(restored.view()["revoked"] == ["x", "y"])
            need(len(restored.view()["audit"]) == 4)
    (out / "contracts.json").write_text(
        json.dumps(
            dict(
                contracts=result.testsRun,
                roundtrips=4,
                guarded_deletions=4,
                restores=4,
                authorizes_merge=False,
            )
        )
    )


if __name__ == "__main__":
    exercise()
