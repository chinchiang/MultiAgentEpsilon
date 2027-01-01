"""交替查核相同資料。 / Alternate checks on the same ledger."""

import json, sqlite3, time
from contextlib import closing
from statistics import median
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest.mock import patch
import control37, prior37
from measure_control import prepare, Coordinator, RowSQLite, need, BASE


def timed(fn):
    t = time.perf_counter_ns()
    result = fn()
    return (time.perf_counter_ns() - t) / 1e6, result


def run(n, m):
    with TemporaryDirectory() as folder:
        p = Path(folder)
        g = Coordinator.create(
            p / "gate", "control-trial", RowSQLite(p / "ledger", "WAL")
        )
        prepare(g, n, m)
        path = g.root / "control"
        truth = g.view()
        data = {}
        for metric in ("view", "scan", "structure"):
            samples = [[], []]
            for i in range(12):
                for j in [0, 1] if i % 2 == 0 else [1, 0]:
                    mod = (prior37, control37)[j]
                    if metric == "view":
                        with patch.object(control37, "verify", mod.verify):
                            elapsed, result = timed(g.view)
                        need(result == truth)
                    else:
                        with closing(sqlite3.connect(path)) as db:
                            db.execute("BEGIN")
                            gate = mod.metadata(db)
                            if metric == "scan":
                                elapsed, _ = timed(lambda: mod.scan(db, gate, True))
                            else:
                                elapsed, result = timed(
                                    lambda: db.execute(
                                        "PRAGMA integrity_check"
                                    ).fetchall()
                                )
                                need(result == [("ok",)])
                    if i >= 2:
                        samples[j].append(elapsed)
            data[metric] = samples
        print(
            n,
            m,
            {k: [round(median(a), 3) for a in v] for k, v in data.items()},
            flush=True,
        )
        return dict(extra=n, intents=m, ms=data)


if __name__ == "__main__":
    rows = [
        run(n, m)
        for n, m in [(0, 0), (256, 0), (4094, 0), (4096, 0), (16384, 0), (0, 2048)]
    ]
    (BASE / "evidence/audit.json").write_text(json.dumps(rows, indent=2))
