"""固定業務資料，比較控制歷程成長。 / Vary control history with fixed business data."""

import json, sys, sqlite3, shutil, statistics, time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

BASE = Path(__file__).resolve().parent.parent
MODE = sys.argv[1] if len(sys.argv) > 1 else "candidate"
if MODE == "reference":
    sys.path.insert(0, str(BASE / "reference"))
from machine import encode, need, digest
from v37 import Coordinator
from rows37 import RowSQLite


def prepare(g, count, intents):
    need(g.request("first", "revoke", "serial")["result"] == "REVOKED")
    model = g.attempts()[0]

    def records():
        for i in range(count):
            yield dict(
                model,
                attempt_id=digest(["a", i])[:32],
                invoke_ns=model["invoke_ns"] + i + 1,
                response_ns=model["response_ns"] + i + 1,
            )

    if MODE == "reference":
        from contextlib import closing

        with closing(sqlite3.connect(g.root / "control")) as db, db:
            db.executemany(
                "INSERT INTO attempts VALUES(?,?)",
                ((r["attempt_id"], encode(r).decode()) for r in records()),
            )
    else:
        import control37
        from contextlib import closing

        with closing(sqlite3.connect(g.root / "control")) as db, db:
            gate = control37.metadata(db)
            for row in records():
                gate["started"] += 1
                need(
                    control37.append_attempt(db, row, gate["started"])
                    == gate["started"]
                )
            db.execute(
                "UPDATE gate37 SET record=?,seal=?,dirty=0 WHERE id=1",
                (control37.pack(gate), digest(gate)),
            )
    with g.control() as (c, save):
        for i in range(intents):
            c["intents"][f"pending{i:06}"] = digest(["revoke", str(i)])
        save()
    need(len(g.attempts()) == count + 1 and len(g.unresolved()) == intents)


def observe(g):
    connect = sqlite3.connect
    metrics = dict(transactions=0, read_only=0, steps100=0, full=0)

    def progress():
        metrics["steps100"] += 1
        return 0

    def instrument(path, *args, **kw):
        db = connect(path, *args, **kw)
        if str(path).split("?")[0].endswith("/control"):
            db.set_progress_handler(progress, 100)
            start_changes = db.total_changes

            def trace(sql):
                nonlocal start_changes
                if sql.startswith("BEGIN"):
                    start_changes = db.total_changes
                if sql == "COMMIT":
                    metrics["transactions"] += 1
                    metrics["read_only"] += int(db.total_changes == start_changes)
                if sql.lower().strip() == "pragma integrity_check":
                    metrics["full"] += 1

            db.set_trace_callback(trace)
        return db

    with patch.object(sqlite3, "connect", instrument):
        need(g.request("instrument", "revoke", "other")["outcome"] == "COMMITTED")
    return metrics


def group(count, intents):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        store = RowSQLite(root / "ledger", "WAL")
        g = Coordinator.create(root / "gate", "control-trial", store)
        prepare(g, count, intents)
        path = g.root / "control"
        size = path.stat().st_size
        for p in [path, store.path]:
            shutil.copy2(p, root / (p.name + ".seed"))
        samples = []
        for i in range(8):
            for p in [path, store.path]:
                shutil.copy2(root / (p.name + ".seed"), p)
            if i == 7:
                profile = observe(g)
                break
            times = {}
            for op, arg, key in [
                ("append", "x", "new"),
                ("retry", "x", "new"),
                ("conflict", "y", "new"),
            ]:
                start = time.perf_counter_ns()
                reply = g.request(key, "revoke", arg)
                times[op] = (time.perf_counter_ns() - start) / 1e6
                need(
                    reply["outcome"]
                    == ("CONFLICT" if op == "conflict" else "COMMITTED")
                )
            samples.append(times)
        pages = []
        for _ in range(3):
            start = time.perf_counter_ns()
            part = (
                g.attempts()[:32] if MODE == "reference" else g.attempt_page(0, 32)[0]
            )
            pages.append((time.perf_counter_ns() - start) / 1e6)
            need(len(part) == min(count + 2, 32))
        inspect_ms = []
        for _ in range(3):
            start = time.perf_counter_ns()
            d = g.view()
            inspect_ms.append((time.perf_counter_ns() - start) / 1e6)
        need(
            len(d["audit"]) == 2
            and len(g.attempts()) == count + 2
            and len(g.unresolved()) == intents
        )
        d.pop("marker")
        return dict(
            first32_ms=pages,
            inspect_ms=inspect_ms,
            extra_attempts=count,
            intents=intents,
            bytes=size,
            measured=profile,
            ms=samples,
            business=digest(d),
        )


if __name__ == "__main__":
    need(MODE in ("candidate", "reference"))
    results = []
    for args in [(0, 0), (256, 0), (4094, 0), (4096, 0), (16384, 0), (0, 2048)]:
        r = group(*args)
        results.append(r)
        print(
            args,
            r["bytes"],
            r["measured"],
            statistics.median(x["append"] for x in r["ms"]),
            flush=True,
        )
    (BASE / "evidence" / (MODE + ".json")).write_text(json.dumps(results, indent=2))
