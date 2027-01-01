"""核對配對與產生離線回放。 / Validate matched pairs and build the offline replay."""

import json, re
from pathlib import Path
from statistics import median
from machine import need

base = Path(__file__).resolve().parent
out = base.parent / "evidence"
rows = json.loads((out / "paired.json").read_text())
keys = [
    (m, l, i) for m in ["WAL", "DELETE"] for l in ["rows", "snapshot"] for i in range(5)
]
need(len(rows) == 40)


def metric(r):
    return dict(
        tps=sum(r["window"]["counts"]) * 2,
        jain=r["window"]["jain"],
        gap=r["window"]["max_gap_ms"],
        **{k: r[k] for k in ["p50", "p95", "p99", "quiesce_ms", "active_ms"]},
    )


def pair(key):
    m, l, i = key
    two = [r for r in rows if (r["mode"], r["layout"], r["repeat"]) == key]
    need(sorted(x["fifo"] for x in two) == [False, True])
    return sorted(two, key=lambda a: a["fifo"])


pairs = []
for key in keys:
    for r in pair(key):
        need(
            r["verified"]
            and not r["timed_out"]
            and r["writers"] == 4
            and not r["pause"]
        )
        need(r["attempts"] == len(r["trace"]) == r["busy"] + r["committed"])
        ticks = [[] for _ in range(4)]
        for op, _, at, result, _, _ in r["trace"]:
            if result == "COMMITTED" and 0 <= at < 500000:
                ticks[int(op[1])].append(at)
        need(list(map(len, ticks)) == r["window"]["counts"])
        pairs.append(
            dict(
                cfg=key[0]
                + " · "
                + ("逐筆 / Rows" if key[1] == "rows" else "快照 / Snapshot"),
                rep=key[2],
                fifo=r["fifo"],
                ticks=ticks,
                index=r["window"]["jain"],
                p99=r["p99"],
                active_ms=r["active_ms"],
                quiesce_ms=r["quiesce_ms"],
                busy=r["busy"],
            )
        )
summary = {}
for mode, layout in [("all", "all"), ("all", "rows"), ("all", "snapshot")] + [
    (m, l) for m in ("DELETE", "WAL") for l in ("rows", "snapshot")
]:
    group = [
        pair(k)
        for k in keys
        if (mode == "all" or k[0] == mode) and (layout == "all" or k[1] == layout)
    ]
    result = {}
    for k in metric(rows[0]):
        values = [(metric(a)[k], metric(b)[k]) for a, b in group]
        result[k] = dict(
            current=median(a for a, b in values),
            fifo=median(b for a, b in values),
            paired_percent=median(100 * (b / a - 1) for a, b in values),
            higher=sum(b > a for a, b in values),
        )
    summary[mode + "-" + layout] = result
    print(mode, layout, result["tps"], result["p99"])
(out / "summary.json").write_text(json.dumps(summary, indent=2))
target = base / "fifo37.html"
html, n = re.subn(
    "^const pairs=.*;$",
    "const pairs=" + json.dumps(pairs, ensure_ascii=False, separators=(",", ":")) + ";",
    target.read_text(),
    flags=re.M,
)
need(n == 1)
target.write_text(html)
