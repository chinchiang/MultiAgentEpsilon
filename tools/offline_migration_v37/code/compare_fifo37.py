"""同核心配對比較。 / Pair both scheduling policies on one CPU."""

import json, os, sys
from tempfile import TemporaryDirectory
from pathlib import Path
from fair37 import run, ROOT
from machine import need

if __name__ == "__main__":
    need(len(os.sched_getaffinity(0)) == 1)
    configs = [
        ("WAL", "rows"),
        ("WAL", "snapshot"),
        ("DELETE", "rows"),
        ("DELETE", "snapshot"),
    ]
    records = []
    smoke = "--smoke" in sys.argv
    for rep in range(1 if smoke else 5):
        for idx, (mode, layout) in enumerate(configs[rep % 4 :] + configs[: rep % 4]):
            for fifo in (
                [True, False]
                if (rep + configs.index((mode, layout))) % 2
                else [False, True]
            ):
                with TemporaryDirectory() as d:
                    r = run(Path(d), mode, layout, 4, False, rep, fifo=fifo)
                records.append(r)
                print(
                    rep,
                    mode,
                    layout,
                    fifo,
                    r["window"]["counts"],
                    round(r["p99"], 1),
                    round(r["quiesce_ms"], 1),
                    r["refusals"],
                    flush=True,
                )
                (
                    ROOT / "evidence" / ("smoke.json" if smoke else "paired.json")
                ).write_text(json.dumps(records))
            if smoke:
                break
