"""本機必要驗收。 / Required local trials."""

import json, sys, time, hashlib, sqlite3, platform, os
from pathlib import Path
from xml.etree import ElementTree as ET
from machine import need
from stress import batch, resources

BASE = Path(__file__).resolve().parent


def plan():
    for n, count in [(2, 1000), (4, 10000), (8, 50000), (16, 100000), (32, 250000)]:
        for mode in ["DELETE", "WAL"]:
            for seed in [17, 89, 227]:
                yield mode, n, count, seed, 0
    for n, seconds in [(4, 1800), (8, 7200), (16, 28800)]:
        for mode in ["DELETE", "WAL"]:
            yield mode, n, 0, 37, seconds


def save(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    tmp.replace(path)


def hashes():
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(BASE.iterdir())
        if p.suffix in (".py", ".json", ".lock")
    }


def run(root, cases, required):
    root.mkdir(mode=0o700)
    if required:
        need(cases == list(plan()))
    status = dict(
        status="RUNNING",
        authorizes_merge=False,
        completed=0,
        total=len(cases),
        start=time.time(),
        requests=0,
        soak=0,
    )
    save(
        root / "manifest.json",
        dict(
            source=hashes(),
            plan=cases,
            python=platform.python_version(),
            sqlite=sqlite3.sqlite_version,
            baseline="35fbd07b08d29de7f33a73faeb563d1e32760e95",
            required=required,
        ),
    )
    suite = ET.Element("testsuite", name="offline36")
    try:
        for index, (mode, n, count, seed, seconds) in enumerate(cases):
            name = f"{index:02}-{mode}-{n}-{seed}"
            node = ET.SubElement(suite, "testcase", name=name)
            start = time.monotonic()
            remaining = seconds
            iteration = 0
            while True:
                resources(BASE.parent)
                status.update(current=name, part=iteration, updated=time.time())
                save(root / "status.json", status)
                duration = remaining
                result = batch(
                    root / f"{name}-{iteration}",
                    mode,
                    n,
                    count or 10**9,
                    seed + iteration,
                    duration,
                )
                if seconds:
                    need(result["seconds"] >= duration)
                    remaining -= duration
                    status["soak"] += duration
                else:
                    status["requests"] += result["requests"]
                iteration += 1
                if not remaining:
                    break
            node.set("time", str(time.monotonic() - start))
            status["completed"] += 1
            ET.ElementTree(suite).write(root / "report.xml")
        if required:
            need(status["requests"] == 2466000 and status["soak"] == 75600)
        need(hashes() == json.loads((root / "manifest.json").read_text())["source"])
        status["status"] = "PASS" if required else "SMOKE"
    except BaseException as exc:
        status.update(status="INCOMPLETE", error=type(exc).__name__)
        if len(suite):
            ET.SubElement(suite[-1], "error", type=type(exc).__name__)
        raise
    finally:
        status["end"] = time.time()
        save(root / "status.json", status)
        ET.ElementTree(suite).write(root / "report.xml")
        (root / "report.md").write_text(f"""[正體中文](#zh-tw) | [English](#en)
<a id="zh-tw"></a>

# 離線演練 {status["status"]}
完成 {status["completed"]}/{status["total"]}。壓力請求 {status["requests"]}，穩定性累計 {status["soak"]} 秒。不得作為合併證據。

<a id="en"></a>

# Offline rehearsal {status["status"]}
Completed {status["completed"]}/{status["total"]}. Stress requests {status["requests"]}, soak time {status["soak"]} seconds. Never use as merge evidence.
""")
    return status


if __name__ == "__main__":
    os.umask(0o077)
    need(len(sys.argv) == 2 and sys.argv[1].isalnum())
    run(BASE.parent / "evidence" / sys.argv[1], list(plan()), True)
