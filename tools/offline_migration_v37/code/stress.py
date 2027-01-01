"""離線並行驗收。 / Offline concurrency trials."""

import gzip, json, multiprocessing as mp, os, random, time
from collections import Counter
from typing import NamedTuple
from pathlib import Path
from machine import need
from test_failure import crash
from signer import Signing
import sqlite3
from contextlib import closing
from migration import open_gate
from caller import Caller


class Workload(NamedTuple):
    root: Path
    workers: int
    total: int
    seed: int
    proof: dict
    duration: float


def checkpoint(g, root, iteration):
    path = root / "current"
    caller = Caller(path / "caller", g)
    op = caller.prepare("revoke", "cycle")
    stage = "committed" if iteration % 2 else "business"
    crash(path, stage, op, "revoke", "cycle")
    state = g.inspect()
    expected = "COMMITTED" if stage == "committed" else "NOT_COMMITTED"
    need(state["outcome"] == expected)
    need(g.resume(state["token"], expected) == {"decision": "READY"})
    need(caller.send(op, "revoke", "cycle").get("result") == "REVOKED")


def work(config, index, barrier, token, stop):
    root, n, total, seed, proof, duration = config
    g = open_gate(root / "current", lambda: 1005)
    caller = Caller(root / f"caller-{index}", g)
    rng = random.Random(seed + index)
    barrier.wait(45)
    recovered = g.resume(token, "COMMITTED")["decision"] == "READY"
    barrier.wait(45)
    deadline = time.monotonic() + duration if duration else 0
    counts = Counter()
    progress = root / f"{index}.progress"
    with gzip.open(root / f"{index}.jsonl.gz", "wt", compresslevel=1) as log:
        for i in range(index, total, n):
            if deadline and (i // n) % (1 if duration < 60 else 10) == 0:
                barrier.wait(55)
                if index == 0:
                    if time.monotonic() >= deadline:
                        stop.set()
                    elif counts["requests"] and counts["requests"] % (7200 // n) == 0:
                        checkpoint(g, root, counts["cycles"])
                        counts["cycles"] += 1
                barrier.wait(55)
                if stop.is_set():
                    break
            case = (i + seed) % 5
            key = f"id-{i}"
            op, method, arg, want = [
                (key, "revoke", key, "REVOKED"),
                ("shared", "revoke", "serial", "REVOKED"),
                ("shared", "revoke", key, "CONFLICT"),
                (key, "apply", proof, "REFUSED"),
                ("stale", "apply", proof, "REFUSED"),
            ][case]
            if case in (0, 3):
                caller.prepare(method, arg, op)
            elif case != 2 and not counts[str(case)]:
                caller.prepare(method, arg, op)

            start = time.monotonic_ns()
            retries = 0
            while True:
                reply = (
                    g.submit(op, method, arg)
                    if case == 2
                    else caller.send(op, method, arg)
                )
                result = reply.get("outcome", reply.get("result"))
                if result != "BUSY":
                    break
                retries += 1
                need(retries <= 5)
                time.sleep(rng.random() * 0.05)
            elapsed = time.monotonic_ns() - start
            log.write(json.dumps([i, op, case, result, retries, start, elapsed]) + "\n")
            if result != want:
                raise AssertionError((i, want, reply))
            counts[str(case)] += 1
            counts["BUSY"] += retries
            counts["requests"] += 1
            if deadline:
                time.sleep(n / 24)
            if counts["requests"] % 16 == 1:
                progress.touch()
    need(not caller.pending())
    (root / f"{index}.json").write_text(
        json.dumps(dict(counts=counts, resumed=int(recovered)))
    )


def measure_entries(entries):
    size = 0
    for path in entries:
        try:
            size += path.lstat().st_size
        except FileNotFoundError:
            continue
    return size


def tree_size(root):
    with os.scandir(root) as entries:
        paths = [Path(e.path) for e in entries]
    total = measure_entries(paths)
    for path in paths:
        if path.is_dir() and not path.is_symlink():
            try:
                total += tree_size(path)
            except FileNotFoundError:
                continue
    return total


def resources(root):
    used = tree_size(root)
    free = (
        int(
            next(
                l.split()[1]
                for l in Path("/proc/meminfo").read_text().splitlines()
                if l.startswith("MemAvailable:")
            )
        )
        * 1024
    )
    rss = 0
    for f in Path("/proc").glob("[0-9]*/status"):
        try:
            if os.getpgid(int(f.parent.name)) == os.getpgrp():
                rss += sum(
                    int(l.split()[1]) * 1024
                    for l in f.read_text().splitlines()
                    if l.startswith("VmRSS:")
                )
        except (OSError, ValueError):
            continue
    need(used < 50 * 2**30 and free >= 6 * 2**30 and rss <= 12 * 2**30)
    return [used, free, rss]


def batch(root, mode, n, total, seed, duration=0):
    with Signing(root, "EXTERNAL") as signer:
        path = root / "current"
        for name in ("control", "ledger"):
            with closing(sqlite3.connect(path / name)) as db:
                need(
                    db.execute("pragma journal_mode=" + mode).fetchone()[0].upper()
                    == mode
                )
        proof = signer.issue("enter")
    g = open_gate(path, lambda: 1005)
    caller = Caller(path / "caller", g)
    op = caller.prepare("revoke", "serial", "shared")
    crash(path, "committed", op, "revoke", "serial")
    state = g.inspect()
    need(state["outcome"] == "COMMITTED")
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(n)
    start = time.monotonic()
    config = Workload(root, n, total, seed, proof, duration)
    stop = ctx.Event()
    children = []
    try:
        for i in range(n):
            p = ctx.Process(
                target=work,
                args=(config, i, barrier, state["token"], stop),
            )
            p.start()
            children.append(p)
        last = time.monotonic()
        while any(p.is_alive() for p in children):
            need(all(p.exitcode in (None, 0) for p in children))
            if time.monotonic() - last >= 5:
                with (root / "usage.jsonl").open("a") as log:
                    print(
                        json.dumps(
                            [
                                time.time(),
                                *resources(Path(__file__).resolve().parent.parent),
                            ]
                        ),
                        file=log,
                    )
                last = time.monotonic()
                if last - start > 60:
                    for i, p in enumerate(children):
                        if p.is_alive():
                            need(
                                time.time() - (root / f"{i}.progress").stat().st_mtime
                                < 60
                            )
            time.sleep(0.1)
        need(all(p.exitcode == 0 for p in children))
    finally:
        for p in children:
            if p.is_alive():
                p.kill()
            p.join()
    elapsed = time.monotonic() - start
    workers = [json.loads((root / f"{i}.json").read_text()) for i in range(n)]
    resumed = sum(w["resumed"] for w in workers)
    need(resumed == 1 and g.inspect() == {"decision": "READY"})
    need(caller.send(op, "revoke", "serial")["result"] == "REVOKED")
    counts = sum((Counter(w["counts"]) for w in workers), Counter())
    need(all(w["counts"]["requests"] > 0 for w in workers))
    if not duration:
        need(counts["requests"] == total)
    events = open_gate(path, lambda: 1005).engine.events()
    need(
        len(events)
        == 2 + counts["cycles"] + counts["0"] + counts["3"] + int(bool(counts["4"]))
    )
    need(
        sum(e["result"] == "REVOKED" for e in events)
        == 1 + counts["cycles"] + counts["0"]
    )
    need(all(e["publishable"] is False for e in events))
    latencies = sorted(
        json.loads(line)[-1] for i in range(n) for line in read_log(root, i)
    )
    need(len(latencies) == counts["requests"])
    report = dict(
        mode=mode,
        seed=seed,
        workers=workers,
        requests=len(latencies),
        effects=counts["0"],
        interruptions=1 + counts["cycles"],
        resumed=resumed,
        authorizes_merge=False,
        seconds=elapsed,
        throughput=len(latencies) / elapsed,
        latency_ms={
            p: latencies[(len(latencies) - 1) * p // 100] / 1e6 for p in [50, 95, 99]
        },
        BUSY=counts["BUSY"],
        BLOCK=counts["2"] + counts["3"] + counts["4"],
        UNKNOWN=0,
    )
    (root / "summary.json").write_text(json.dumps(report))
    if duration:
        for f in root.glob("caller-*"):
            f.unlink()
        for f in path.iterdir():
            if f.name != "retired":
                f.unlink()
    return report


def read_log(root, i):
    with gzip.open(root / f"{i}.jsonl.gz", "rt") as f:
        yield from f
