"""同資料的小型離線讀寫比較。 / Small matched offline I/O comparison."""

from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
import json, time, statistics
from machine import digest, need
from v37 import SQLite, Coordinator, initial
from pg37 import Postgres
from domain37 import command

out = Path(__file__).resolve().parent.parent / "evidence"


class Meter:
    def __init__(self, db, counts):
        self.db = db
        self.counts = counts

    def __getattr__(self, name):
        return getattr(self.db, name)

    def execute(self, query, params=()):
        cursor = self.db.execute(query, params)
        if query.startswith("SELECT body"):
            self.cursor = cursor
            return self
        if query.startswith("UPDATE ledgers SET body=") or query.startswith(
            "UPDATE heads37 SET body="
        ):
            self.counts["write"] += len(params[0].encode())
        if query.startswith("INSERT INTO rows37"):
            self.counts["write"] += len(params[-1].encode())
        return cursor

    def fetchone(self):
        row = self.cursor.fetchone()
        if row:
            self.counts["read"] += len(row[0].encode())
        return row


def instrument(store):
    attr = "connect" if isinstance(store, Postgres) else "tx"
    original = getattr(store, attr)
    counts = {"read": 0, "write": 0}

    @contextmanager
    def measured(*args, **kwargs):
        with original(*args, **kwargs) as db:
            yield Meter(db, counts)

    setattr(store, attr, measured)
    return counts


def seed(key, n):
    d = initial(key)
    for i in range(n):
        name = f"seed{i:06d}"
        command(d, name, "revoke", name, digest([key, "revoke", name]), 1000)
    d["marker"] = digest(["seed", n])
    return d


def variant(index, root, kind):
    a, b = SQLite, Postgres
    if kind == "rows":
        from rows37 import RowSQLite, RowPostgres

        a, b = RowSQLite, RowPostgres
    if index < 2:
        return a(root / "business", ["DELETE", "WAL"][index])
    return b(["SERIALIZABLE", "READ COMMITTED"][index - 2])


def trial(index, n, i, kind):
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        key = f"trial{index}{n:05d}{i:02d}"
        d = seed(key, n)
        store = variant(index, root, kind)
        g = Coordinator.create(root / "gate", key, store, d)
        counts = instrument(store)
        sample = dict(
            config=["DELETE", "WAL", "SERIALIZABLE", "READ COMMITTED"][index],
            prior=n,
            repeat=i,
            kind=kind,
            initial=digest(d),
        )
        for action, op, arg in [
            ("append", "extra", "new"),
            ("retry", "extra", "new"),
            ("conflict", "extra", "other"),
        ]:
            counts.update(read=0, write=0)
            start = time.perf_counter_ns()
            r = g.request(op, "revoke", arg)
            elapsed = time.perf_counter_ns() - start
            need(
                r["outcome"] == ("CONFLICT" if action == "conflict" else "COMMITTED")
                and not r["authorizes_merge"]
            )
            sample[action] = dict(**counts, ns=elapsed)
        result = g.view()
        need(
            len(result["audit"]) == n + 1
            and result["revoked"] == d["revoked"] + ["new"]
        )
        result.pop("marker")
        sample["final"] = digest(result)
        return sample


def measure():
    samples = []
    for index in range(4):
        for n in (0, 128, 1024):
            for i in range(10, 17):
                order = ["snapshot", "rows"]
                if (i + index) % 2:
                    order.reverse()
                a, b = [trial(index, n, i, k) for k in order]
                need(a["initial"] == b["initial"] and a["final"] == b["final"])
                samples.extend([a, b])
            print(index, n, flush=True)
    (out / "paired.json").write_text(json.dumps(samples, indent=2))


def summarize():
    samples = json.loads((out / "paired.json").read_text())
    need(len(samples) == 168)
    summary = []
    for config in ["DELETE", "WAL", "SERIALIZABLE", "READ COMMITTED"]:
        for n in (0, 128, 1024):
            for kind in ("snapshot", "rows"):
                group = [
                    s
                    for s in samples
                    if (s["config"], s["prior"], s["kind"]) == (config, n, kind)
                ]
                need(sorted(s["repeat"] for s in group) == list(range(10, 17)))
                row = dict(config=config, prior=n, kind=kind)
                for action in ("append", "retry", "conflict"):
                    times = [s[action]["ns"] / 1e6 for s in group]
                    sizes = {(s[action]["read"], s[action]["write"]) for s in group}
                    need(len(sizes) == 1)
                    read, write = sizes.pop()
                    need(read > 0 and (write > 0) == (action == "append"))
                    row[action] = dict(
                        read=read,
                        write=write,
                        median=statistics.median(times),
                        low=min(times),
                        high=max(times),
                    )
                summary.append(row)
    (out / "summary.json").write_text(json.dumps(summary, indent=2))


if __name__ == "__main__":
    measure()
    summarize()
