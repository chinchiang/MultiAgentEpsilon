"""切換排空與寫入公平性小型原型。 / Bounded drain and writer fairness prototype."""

import json, multiprocessing as mp, os, sys, time
from pathlib import Path
from tempfile import TemporaryDirectory
from machine import need, Refused
from move37 import move, read_package
from v37 import Coordinator, SQLite
from rows37 import RowSQLite

ROOT = Path(__file__).resolve().parent.parent
clock = time.monotonic_ns
WINDOW = 500_000_000
LIMIT = 500_000_000


def writer(root, store, i, ready, start, stop, done, queue):
    from fifo37 import Queued

    g = (Queued if queue else Coordinator)(root / "gate", "demo", store)
    events = []
    ready.wait(timeout=10)
    need(start.wait(10))
    deadline = clock() + 8_000_000_000
    while not stop.is_set() and clock() < deadline:
        op = f"w{i}-{len(events)}"
        g.ticket = g.wait_ns = None
        before = clock()
        answer = g.request(op, "revoke", op)
        end = clock()
        events.append((op, before, end, answer["outcome"], g.ticket, g.wait_ns))
    (root / f"{i}.json").write_text(json.dumps(events))
    done.set()


def jain(counts):
    denom = len(counts) * sum(v * v for v in counts)
    return sum(counts) ** 2 / denom if denom else None


def run(root, mode, layout, count, pause, repeat, *, fifo=False):
    factory = RowSQLite if layout == "rows" else SQLite
    store = factory(root / "source", mode)
    target = factory(root / "target", mode)
    g = Coordinator.create(root / "gate", "demo", store)
    ctx = mp.get_context("spawn")
    from fifo37 import Tickets

    queue = Tickets(ctx, root=g.root) if fifo else None
    start = ctx.Event()
    stop = ctx.Event()
    ready = ctx.Barrier(count + 1)
    done = [ctx.Event() for _ in range(count)]
    children = [
        ctx.Process(target=writer, args=(root, store, i, ready, start, stop, d, queue))
        for i, d in enumerate(done)
    ]

    def halt():
        stop.set()
        for d in done:
            need(d.wait(10))

    quiesced = None

    def hook(stage):
        nonlocal quiesced
        if stage == "QUIESCED":
            quiesced = clock()
            halt()

    for p in children:
        p.start()
    try:
        ready.wait(timeout=20)
        begin = clock()
        start.set()
        time.sleep(WINDOW / 1e9)
        requested = clock()
        rejected = 0
        current = None
        if not pause:
            while clock() - requested < LIMIT:
                try:
                    current = move(g, target, root / "out", hook)
                    break
                except Refused:
                    need(quiesced is None and not (root / "out").exists())
                    rejected += 1
                    time.sleep(0.005)
        timed_out = current is None and not pause
        stopped = None
        if current is None:
            stopped = clock()
            halt()
            current = move(g, target, root / "out", hook)
        active = clock()
    finally:
        stop.set()
        start.set()
        for p in children:
            p.join(12)
            if p.is_alive():
                p.terminate()
                p.join(5)
    need(all(p.exitcode == 0 for p in children))
    batches = [json.loads((root / f"{i}.json").read_text()) for i in range(count)]
    events = [v for group in batches for v in group]
    need(events and all(v[3] in ("COMMITTED", "BUSY") for v in events))
    attempts = current.attempts()
    need(len(events) == len(attempts) == len({r["attempt_id"] for r in attempts}))
    need(
        sorted((v[0], v[3]) for v in events)
        == sorted((r["operation_id"], r["transaction_outcome"]) for r in attempts)
    )
    need(all(r["response_ns"] is not None for r in attempts))
    commits = {v[0] for v in events if v[3] == "COMMITTED"}
    data = current.view()
    saved = read_package(root / "out")
    need(
        not current.unresolved()
        and data["generation"] == 2
        and data["receipts"] == saved["receipts"]
        and data["audit"] == saved["audit"]
    )
    need(
        len(data["audit"]) == len(commits)
        and set(data["receipts"]) == commits
        and set(data["revoked"]) == commits
    )
    need(
        all(v[2] <= quiesced for v in events if v[3] == "COMMITTED")
        if stopped
        else True
    )
    need(g.request("stale", "revoke", "stale")["decision"] == "BLOCK")
    need(current.request("after", "revoke", "after")["outcome"] == "COMMITTED")
    need(len(current.view()["audit"]) == len(commits) + 1)

    def progress(left, right):
        ticks = [
            [v[2] for v in b if left <= v[2] < right and v[3] == "COMMITTED"]
            for b in batches
        ]
        counts = list(map(len, ticks))
        gaps = []
        for ts in ticks:
            points = [left, *ts, right]
            gaps.append(max(b - a for a, b in zip(points, points[1:])) / 1e6)
        return dict(counts=counts, jain=jain(counts), max_gap_ms=max(gaps))

    order = {e[0]: e[4] for e in events if e[4] is not None}
    if fifo:
        need(queue.serving.value == queue.issued.value == len(order))
        need(
            [order[a["operation_id"]] for a in attempts if a["operation_id"] in order]
            == list(range(len(order)))
        )
        need(commits <= order.keys())
    cohort = [v for v in events if begin <= v[1] < begin + WINDOW]
    latencies = sorted((v[2] - v[1]) / 1e6 for v in cohort)
    need(latencies)

    def percentile(p):
        return latencies[(len(latencies) * p + 99) // 100 - 1]

    return dict(
        fifo=fifo,
        tickets=len(order),
        cohort=len(cohort),
        p50=percentile(50),
        p95=percentile(95),
        p99=percentile(99),
        wait_max_ms=max((e[5] / 1e6 for e in cohort if e[5] is not None), default=None),
        trace=[
            [e[0], (e[1] - begin) // 1000, (e[2] - begin) // 1000, e[3], e[4], e[5]]
            for e in sorted(events, key=lambda x: x[1])
        ],
        mode=mode,
        layout=layout,
        writers=count,
        pause=pause,
        repeat=repeat,
        window=progress(begin, begin + WINDOW),
        contention=progress(requested, requested + LIMIT) if timed_out else None,
        timed_out=timed_out,
        refusals=rejected,
        quiesce_ms=(quiesced - requested) / 1e6,
        active_ms=(active - requested) / 1e6,
        pause_to_active_ms=(active - stopped) / 1e6 if stopped else None,
        max_request_ms=max(v[2] - v[1] for v in events) / 1e6,
        attempts=len(events),
        committed=len(commits),
        busy=len(events) - len(commits),
        verified=True,
    )


if __name__ == "__main__":
    need(len(os.sched_getaffinity(0)) == 1)
    smoke = "--smoke" in sys.argv
    out = ROOT / "evidence" / ("smoke.json" if smoke else "trials.json")
    trials = []
    for rep in range(1 if smoke else 5):
        configs = (
            [("WAL", "rows")]
            if smoke
            else [(m, l) for m in ("WAL", "DELETE") for l in ("rows", "snapshot")]
        )
        for mode, layout in configs[rep % 4 :] + configs[: rep % 4]:
            scenarios = [(1, False), (4, False), (4, True)]
            for writers, pause in scenarios if rep % 2 == 0 else scenarios[::-1]:
                with TemporaryDirectory(prefix="fair37-") as temp:
                    r = run(Path(temp), mode, layout, writers, pause, rep)
                trials.append(r)
                print(
                    len(trials),
                    mode,
                    layout,
                    writers,
                    pause,
                    r["timed_out"],
                    r["window"]["counts"],
                    round(r["active_ms"], 1),
                    flush=True,
                )
                out.write_text(
                    json.dumps(
                        dict(
                            authorizes_merge=False,
                            cpu=list(os.sched_getaffinity(0)),
                            window_ms=WINDOW / 1e6,
                            retry_budget_ms=LIMIT / 1e6,
                            trials=trials,
                        ),
                        indent=2,
                    )
                )
