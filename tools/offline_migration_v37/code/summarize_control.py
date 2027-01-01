"""核對資料並嵌入實測中位數。 / Validate samples and embed measured medians."""

import json, re
from pathlib import Path
from statistics import median
from machine import need

base = Path(__file__).resolve().parent
out = base.parent / "evidence"


def read(k):
    return json.loads((out / (k + ".json")).read_bytes())


def metrics(x):
    need(len(x["ms"]) == 7 and len(x["inspect_ms"]) == len(x["first32_ms"]) == 3)
    return [median(r[k] for r in x["ms"]) for k in ("append", "retry", "conflict")] + [
        median(x["first32_ms"]),
        median(x["inspect_ms"]),
        x["measured"]["transactions"],
        x["bytes"] / 1024,
    ]


def collect():
    rows = []
    for a, b in zip(read("reference"), read("candidate"), strict=True):
        need(all(a[k] == b[k] for k in ("extra_attempts", "intents", "business")))
        need(a["measured"]["full"] == 3 and b["measured"]["full"] == 0)
        need(a["measured"]["transactions"] == 7)
        stats = b["measured"]
        need(stats["transactions"] - stats.get("read_only", 0) == 5)
        if "read_only" in stats:
            need(stats["read_only"] == 3)
        rows.append(
            dict(
                history=a["extra_attempts"],
                intents=a["intents"],
                old=metrics(a),
                next=metrics(b),
            )
        )
    need(len(rows) == 6)
    return rows


if __name__ == "__main__":
    rows = collect()
    target = base / "control37.html"
    text, changed = re.subn(
        r"^const data=.*;$",
        "const data=" + json.dumps(rows) + ";",
        target.read_text(),
        flags=re.M,
    )
    need(changed == 1)
    target.write_text(text)
    for r in rows:
        print(
            r["history"],
            r["intents"],
            [round(x, 2) for x in r["old"]],
            [round(x, 2) for x in r["next"]],
        )
