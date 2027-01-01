"""小型歷程的獨立循序搜尋。 / Independent sequential search over small histories."""

import multiprocessing as mp, os, time
from functools import lru_cache
from collections import defaultdict
from machine import digest, need, Refused
from reconcile37 import project, repeat_fence, repeat_transfer, revoke_result
from signed_history37 import signed
from v37 import Coordinator


def event(g, op, arg, barrier=None):
    if barrier:
        barrier.wait(12)
    start = time.monotonic_ns()
    reply = g.request(op, "revoke", arg)
    matches = [
        r
        for r in g.attempts()
        if r["process_id"] == os.getpid()
        and r["operation_id"] == op
        and r["invoke_ns"] >= start
        and r["request_digest"] == digest([g.key, "revoke", arg])
        and r["transaction_outcome"] == reply["outcome"]
    ]
    need(len(matches) == 1)
    return matches[0]


def process(root, key, store, arg, barrier, pipe):
    with pipe:
        pipe.send(event(Coordinator(root, key, store), "shared", arg, barrier))


def history(root, store, key):
    g = Coordinator.create(root / "gate", key, store)
    ctx = mp.get_context("spawn")
    barrier = ctx.Barrier(3)
    workers = []
    rows = []
    try:
        for arg in ["a", "a", "b"]:
            rx, tx = ctx.Pipe(False)
            p = ctx.Process(target=process, args=(g.root, key, store, arg, barrier, tx))
            p.start()
            tx.close()
            workers.append((p, rx))
        for p, rx in workers:
            need(rx.poll(20))
            rows.append(rx.recv())
            p.join(5)
            need(p.exitcode == 0)
    finally:
        for p, rx in workers:
            rx.close()
            if p.is_alive():
                p.kill()
                p.join()
    rows.append(event(g, "second", "z"))
    need(len(g.view()["audit"]) == 2)
    return rows


def search(rows, budget, order=None):
    n = len(rows)
    if n > 40:
        return "INCONCLUSIVE"
    required = [
        sum(
            1 << j
            for j, r in enumerate(rows)
            if j != i
            and (
                (
                    (a["recovery_reference"] is not None or "transfer" in a)
                    and r["generation"] == a["generation"]
                )
                or r["generation"] < a["generation"]
                or (r["response_ns"] is not None and r["response_ns"] < a["invoke_ns"])
            )
        )
        for i, a in enumerate(rows)
    ]

    @lru_cache(maxsize=100000)
    def visit(todo, seen, intents, revision):
        nonlocal budget
        budget -= 1
        if budget < 0:
            raise TimeoutError
        if not todo:
            return True
        previous = dict(seen)
        reserved = dict(intents)
        for i, r in enumerate(rows):
            bit = 1 << i
            if not todo & bit or required[i] & todo:
                continue
            rest = todo ^ bit
            if "transfer" in r:
                if (
                    not intents
                    and r["transfer"]["revision"] == revision + 1
                    and visit(rest, seen, intents, revision + 1)
                ):
                    if order is not None:
                        order.append((r, seen, intents, revision + 1))
                    return True
                continue
            op = r["operation_id"]
            arg = r["argument"]
            incomplete = r["response_ns"] is None
            if incomplete and visit(rest, seen, intents, revision):
                return True
            fingerprint = r["request_digest"]
            ref = r["recovery_reference"]
            intent = reserved.get(op)
            if ref and ref["outcome"] == "NOT_COMMITTED":
                lookup = intent is not None and intent != fingerprint
                if lookup != ref.get("lookup", False):
                    continue
                if lookup:
                    pending = intents
                elif op in previous and "control_version" in ref:
                    pending = tuple(pair for pair in intents if pair[0] != op)
                else:
                    pending = tuple(sorted({**reserved, op: fingerprint}.items()))
                if visit(rest, seen, pending, revision):
                    if order is not None:
                        order.append((r, seen, pending, revision))
                    return True
                continue
            decision, result = revoke_result(arg)
            prior = previous.get(op)
            if r.get("receipt_replay") and (prior is None or prior[0] != fingerprint):
                continue
            if ref and prior:
                continue
            version = prior[1] if prior else revision + int(decision == "OK")
            conflict = (
                prior[0] != fingerprint
                if prior
                else intent is not None and intent != fingerprint
            )
            expect = (
                ("BLOCK", "CONFLICT", "CONFLICT", None)
                if conflict
                else (decision, "COMMITTED", result, version)
            )
            actual = (
                r["business_decision"],
                r["transaction_outcome"],
                r["result"],
                r["state_version"],
            )
            if not incomplete and (
                actual != expect or type(actual[3]) is not type(expect[3])
            ):
                continue
            after = (
                seen
                if prior or conflict
                else tuple(sorted((*seen, (op, (fingerprint, version)))))
            )
            remaining = intents
            if ref and "control_version" not in ref:
                remaining = tuple(sorted({**reserved, op: fingerprint}.items()))
            elif intent == fingerprint:
                remaining = tuple(pair for pair in intents if pair[0] != op)
            updated = revision if prior or conflict else version
            if visit(rest, after, remaining, updated):
                if order is not None:
                    order.append((r, after, remaining, updated))
                return True
        return False

    try:
        return "PASS" if visit((1 << n) - 1, (), (), 0) else "FAIL"
    except TimeoutError:
        return "INCONCLUSIVE"


def only_cutovers(rows):
    return bool(rows) and all(
        r.get("action") == "CUTOVER" and "attempt_id" not in r for r in rows
    )


def verify(rows, budget=100000):
    try:
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            return "FAIL"
        if only_cutovers(rows):
            need(isinstance(rows[0]["ledger_id"], str) and rows[0]["ledger_id"])
            if any(row["after_attempt"] != 0 for row in rows):
                return "INCONCLUSIVE"
            projected = project([], empty_cutovers=rows)
            return "INCONCLUSIVE" if projected is None else search(projected, budget)
        for row in rows:
            need("transfer" not in row)
            need(type(row["generation"]) is int and row["generation"] > 0)
            need(
                type(row["invoke_ns"]) is int
                and (row["response_ns"] is None or type(row["response_ns"]) is int)
            )
            need(
                all(
                    isinstance(row[k], str) and row[k]
                    for k in (
                        "ledger_id",
                        "backend",
                        "attempt_id",
                        "operation_id",
                        "method",
                        "request_digest",
                    )
                )
            )
        return classify(rows, budget)
    except (KeyError, TypeError, ValueError, Refused):
        return "FAIL"


def classify(rows, budget):
    if not rows:
        return "INCONCLUSIVE"
    if any("action" in r for r in rows):
        if len({r["attempt_id"] for r in rows}) != len(rows):
            return "FAIL"
        return signed(rows, budget=budget)
    groups = defaultdict(list)
    attempts = set()
    for row in rows:
        if row["attempt_id"] in attempts:
            return "FAIL"
        attempts.add(row["attempt_id"])
        if row["method"] != "revoke":
            return "INCONCLUSIVE"
        if row["response_ns"] is not None and row["invoke_ns"] > row["response_ns"]:
            return "FAIL"
        if row["request_digest"] != digest(
            [row["ledger_id"], row["method"], row["argument"]]
        ):
            return "FAIL"
        groups[row["ledger_id"]].append(row)
    answers = []
    for group in groups.values():
        try:
            projected = project(group)
        except (KeyError, TypeError, Refused):
            return "FAIL"
        answers.append(
            "INCONCLUSIVE" if projected is None else search(projected, budget)
        )
    return (
        "FAIL"
        if "FAIL" in answers
        else "INCONCLUSIVE"
        if "INCONCLUSIVE" in answers
        else "PASS"
    )


def matches_state(g, arguments, receipts, intents, revision):
    # 搜尋使用請求摘要，控制庫及業務庫各自使用不同的摘要範圍。 / Request, intent and receipt digests have distinct scopes.
    if g.unresolved() != {op: digest(["revoke", arguments[fp]]) for op, fp in intents}:
        return False
    state = g.view()
    if state["revision"] != revision:
        return False
    if len(state["audit"]) != len(receipts) or len(state["receipts"]) != len(receipts):
        return False
    for op, (fp, version) in receipts:
        receipt = state["receipts"].get(op)
        arg = arguments[fp]
        if not receipt or receipt["fp"] != digest([state["identity"], "revoke", arg]):
            return False
        reply = receipt["reply"]
        if reply["version"] != version or (
            reply["decision"],
            reply["result"],
        ) != revoke_result(arg):
            return False
    return True


def replay(rows):
    from tempfile import TemporaryDirectory
    from pathlib import Path
    from v37 import SQLite

    status = verify(rows)
    if status != "PASS":
        return status
    if only_cutovers(rows):
        with TemporaryDirectory() as t:
            try:
                root = Path(t)
                gate = Coordinator.create(
                    root / "gate", rows[0]["ledger_id"], SQLite(root / "db")
                )
                for event in rows:
                    gate = repeat_transfer(gate, event)
                return "PASS"
            except Refused:
                return "FAIL"
    if any("action" in r for r in rows):
        return signed(rows, True)
    if any(r["response_ns"] is None and not r["recovery_reference"] for r in rows):
        return "INCONCLUSIVE"
    with TemporaryDirectory() as t:
        root = Path(t)
        for i, key in enumerate(sorted({r["ledger_id"] for r in rows})):
            order = []
            if (
                search(
                    project([r for r in rows if r["ledger_id"] == key]), 100000, order
                )
                != "PASS"
            ):
                return "INCONCLUSIVE"
            g = Coordinator.create(root / str(i), key, SQLite(root / "db"))
            group = [r for r in rows if r["ledger_id"] == key]
            arguments = {r["request_digest"]: r["argument"] for r in group}
            legacy = all(
                "control_version" not in x["recovery_reference"]
                for x in group
                if x["recovery_reference"]
            )
            for r, receipts, intents, revision in reversed(order):
                if "transfer" in r:
                    try:
                        g = repeat_transfer(g, r["transfer"])
                    except Refused:
                        return "FAIL"
                elif r["recovery_reference"]:
                    blocked = [
                        item
                        for item in group
                        if item["generation"] == r["generation"]
                        and item["transaction_outcome"] == "PENDING"
                    ]
                    try:
                        repeat_fence(g, r, blocked)
                    except Refused:
                        return "FAIL"
                else:
                    result = g.request(r["operation_id"], r["method"], r["argument"])
                    if (
                        result["decision"],
                        result["outcome"],
                        result.get("result", result["outcome"]),
                        result.get("version"),
                    ) != (
                        r["business_decision"],
                        r["transaction_outcome"],
                        r["result"],
                        r["state_version"],
                    ):
                        return "FAIL"
                if legacy:
                    # 3704 的收據仍伴隨意圖，3705 回放時由收據接管。 / During replay, 3705 receipts replace coexisting 3704 intents.
                    committed = dict(receipts)
                    intents = tuple(
                        pair for pair in intents if pair[0] not in committed
                    )
                if not matches_state(g, arguments, receipts, intents, revision):
                    return "FAIL"
    return "PASS"


def minimize(rows):
    need(verify(rows) == "FAIL")
    while True:
        for i in range(len(rows)):
            smaller = rows[:i] + rows[i + 1 :]
            if verify(smaller) == "FAIL":
                rows = smaller
                break
        else:
            return rows
