"""彙整固定觀測窗的測量。 / Aggregate measurements for fixed observation windows."""

from pathlib import Path
import json, re
from statistics import median
from machine import need

base = Path(__file__).resolve().parent
out = base.parent / "evidence"
rows = json.loads((out / "trials.json").read_text())["trials"]
need(
    len(rows) == 60
    and all(r["verified"] and r["committed"] + r["busy"] == r["attempts"] for r in rows)
)


def summary(items):
    js = [r["window"]["jain"] for r in items if r["writers"] == 4]
    result = dict(
        n=len(items),
        timeouts=sum(r["timed_out"] for r in items),
        max_gap=max(r["window"]["max_gap_ms"] for r in items),
        zero=sum(min(r["window"]["counts"]) == 0 for r in items),
        commits=sum(r["committed"] for r in items),
        busy=sum(r["busy"] for r in items),
        max_request=max(r["max_request_ms"] for r in items),
    )
    if js:
        result.update(
            jain=median(js),
            low=sum(j < 0.90 for j in js),
            good=sum(j >= 0.95 for j in js),
        )
    for k in ["active_ms", "quiesce_ms", "refusals", "pause_to_active_ms"]:
        v = [r[k] for r in items if r[k] is not None]
        if v:
            result[k] = [min(v), median(v), max(v)]
    return result


totals = {}
for n, pause in [(1, False), (4, False), (4, True)]:
    group = [r for r in rows if (r["writers"], r["pause"]) == (n, pause)]
    key = "pause" if pause else "retry" + str(n)
    totals[key] = summary(group)
    print(key, totals[key])
    for mode in ["DELETE", "WAL"]:
        for layout in ["snapshot", "rows"]:
            sub = [r for r in group if (r["mode"], r["layout"]) == (mode, layout)]
            need(sorted(r["repeat"] for r in sub) == list(range(5)))
            values = totals[key + "-" + mode + "-" + layout] = summary(sub)
            print(
                mode,
                layout,
                values["timeouts"],
                round(values["active_ms"][1], 1),
                round(values.get("jain", 0), 3),
            )
totals["four"] = summary([r for r in rows if r["writers"] == 4])
print("four", totals["four"])
(out / "summary.json").write_text(json.dumps(totals, indent=2))
target = base / "fair37.html"
html, n = re.subn(
    "^const data=.*;$",
    "const data=" + json.dumps(rows, separators=(",", ":")) + ";",
    target.read_text(),
    flags=re.M,
)
need(n == 1)
target.write_text(html)
