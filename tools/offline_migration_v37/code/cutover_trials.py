"""沿用既有四程序競爭情境。 / Repeat the existing four-writer contention scenarios."""

import json, os
from tempfile import TemporaryDirectory
from pathlib import Path
from fair37 import run, ROOT
from machine import need

if __name__ == "__main__":
    need(len(os.sched_getaffinity(0)) == 1)
    results = []
    configs = [
        ("WAL", "rows"),
        ("WAL", "snapshot"),
        ("DELETE", "rows"),
        ("DELETE", "snapshot"),
    ]
    for rep in range(5):
        for mode, layout in configs[rep % 4 :] + configs[: rep % 4]:
            with TemporaryDirectory() as folder:
                r = run(Path(folder), mode, layout, 4, False, rep)
            results.append(r)
            print(
                rep,
                mode,
                layout,
                r["refusals"],
                round(r["quiesce_ms"], 2),
                round(r["active_ms"], 2),
                r["busy"],
                flush=True,
            )
            (ROOT / "evidence/cutover.json").write_text(json.dumps(results, indent=2))
