"""比對暫存帳本的完整性檢查模式。 / Compare integrity check modes on disposable ledgers."""

import json
from pathlib import Path
import sqlite3
from contextlib import closing
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))


def observe(path, mode):
    with closing(sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True)) as db:
        db.execute("BEGIN")
        return dict(
            integrity_ok=db.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
            foreign_keys_ok=not db.execute("PRAGMA foreign_key_check").fetchall(),
            invalid_rows=db.execute(
                "SELECT count(*) FROM guard_marker WHERE id<>1"
            ).fetchone()[0],
        )


def main():
    cases = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        from fixtures import Lab
        from guard import Guard

        for journal in ("DELETE", "WAL"):
            for invalid in (False, True):
                path = root / f"{journal}-{invalid}.db"
                lab = Lab(path)
                with closing(sqlite3.connect(path)) as db:
                    if (
                        db.execute("PRAGMA journal_mode=" + journal).fetchone()[0]
                        != journal.lower()
                    ):
                        raise ValueError
                gate = Guard(lab.engine, lambda _: None)
                if gate.install()["decision"] != "READY":
                    raise ValueError
                if invalid:
                    with closing(sqlite3.connect(path)) as db, db:
                        db.execute("PRAGMA ignore_check_constraints=ON")
                        db.execute(
                            "INSERT INTO guard_marker(id,token) VALUES(2,'fixture')"
                        )
                ro = observe(path, "ro")
                rw = observe(path, "rw")
                if ro["invalid_rows"] != int(invalid) or rw["invalid_rows"] != int(
                    invalid
                ):
                    raise ValueError
                cases.append(
                    dict(
                        journal=journal,
                        invalid=invalid,
                        ro=ro,
                        rw=rw,
                        decision=gate.inspect()["decision"],
                    )
                )
    return dict(
        prototype="3.5",
        python=sys.version.split()[0],
        sqlite=sqlite3.sqlite_version,
        cases=cases,
    )


if __name__ == "__main__":
    try:
        report = main()
        failures = [
            r["journal"]
            for r in report["cases"]
            if r["decision"] != ("BLOCK" if r["invalid"] else "READY")
        ]
        report["contract"] = "FAIL" if failures else "PASS"
        report["failing_modes"] = failures
        print(
            report["sqlite"],
            [
                (
                    r["journal"],
                    r["invalid"],
                    r["ro"]["integrity_ok"],
                    r["rw"]["integrity_ok"],
                    r["decision"],
                )
                for r in report["cases"]
            ],
        )
        if failures:
            print("FAIL", failures)
            sys.exit(2)
    except Exception as exc:
        print(json.dumps(dict(decision="BLOCK", error_type=type(exc).__name__)))
        sys.exit(1)
