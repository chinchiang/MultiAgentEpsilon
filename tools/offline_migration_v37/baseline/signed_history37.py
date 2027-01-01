"""合成簽署流程的語意重播。 / Semantic replay of synthetic signed paths."""

from reconcile37 import project
from machine import digest, need, Refused
from pathlib import Path
from tempfile import TemporaryDirectory

steps = {
    "NEW": ("enter", "READY"),
    "READY": ("freeze", "WAIT_FREEZE"),
    "WAIT_FREEZE": ("confirm", "FROZEN"),
    "FROZEN": ("parallel", "WAIT_PARALLEL"),
    "WAIT_PARALLEL": ("confirm", "PARALLEL"),
    "PARALLEL": ("switch", "WAIT_SWITCH"),
    "WAIT_SWITCH": ("confirm", "SWITCHED"),
    "SWITCHED": ("merge", "SUBMITTED"),
    "SUBMITTED": ("resolve", "VERIFIED"),
    "VERIFIED": ("restore", "WAIT_RESTORE"),
    "WAIT_RESTORE": ("confirm", "BOTH"),
    "BOTH": ("remove", "WAIT_REMOVE"),
    "WAIT_REMOVE": ("confirm", "RESTORED"),
    "RESTORED": ("release", "WAIT_RELEASE"),
    "WAIT_RELEASE": ("confirm", "PENDING_ACCEPTANCE"),
    "PENDING_ACCEPTANCE": ("close", "CLOSED"),
}
aborts = {
    "READY": "CANCELLED",
    "FROZEN": "RESTORED",
    "PARALLEL": "BOTH",
    "SWITCHED": "VERIFIED",
}


def describe(witness, method, arg, now, result):
    if (
        not witness
        or method not in ("challenge", "apply")
        or result.get("decision") != "OK"
    ):
        return {}
    q = result["result"] if method == "challenge" else arg["challenge"]
    return dict(
        action=q["action"],
        challenge_digest=digest(q),
        prior=q["prior"],
        route=witness.route,
        at=now,
        semantic_result="ISSUED" if method == "challenge" else result["result"],
    )


def order_signed(rows, budget):
    if len(rows) > 40 or len({r["ledger_id"] for r in rows}) != 1:
        return None
    if any(
        r["response_ns"] is None or r["method"] not in ("challenge", "apply")
        for r in rows
    ):
        return None
    for row in rows:
        if row["recovery_reference"] is None:
            if "action" not in row:
                return None
            need(
                row["record_digest"]
                == digest({k: v for k, v in row.items() if k != "record_digest"})
            )
        need(row["invoke_ns"] <= row["response_ns"])
    items = project(rows)
    if items is None or len(items) != len(rows):
        return None
    for r in items:
        if r["recovery_reference"]:
            detail = r["recovery_reference"]["semantic"]
            if not detail:
                return None
            r.update(detail)
    before = [
        {
            j
            for j, u in enumerate(items)
            if j != i
            and (
                u["generation"] < r["generation"]
                or u["response_ns"] < r["invoke_ns"]
                or (r["recovery_reference"] and u["generation"] == r["generation"])
            )
        }
        for i, r in enumerate(items)
    ]

    def schedule(todo, order, seen):
        nonlocal budget
        budget -= 1
        if budget < 0:
            raise TimeoutError
        if not todo:
            return order
        for i in sorted(todo):
            if before[i] & todo:
                continue
            r = items[i]
            op = r["operation_id"]
            if op in seen:
                if any(
                    r[k] != seen[op][k]
                    for k in (
                        "request_digest",
                        "state_version",
                        "method",
                        "challenge_digest",
                        "route",
                        "prior",
                        "action",
                        "semantic_result",
                        "transaction_outcome",
                        "business_decision",
                    )
                ):
                    continue
            else:
                index = len(seen)
                if (
                    r["method"] != ("apply" if index % 2 else "challenge")
                    or r["state_version"] != (index + 1) // 2
                ):
                    continue
                if (
                    index % 2
                    and r["challenge_digest"]
                    != list(seen.values())[-1]["challenge_digest"]
                ):
                    continue
            result = schedule(
                todo - {i}, order + [r], seen if op in seen else {**seen, op: r}
            )
            if result:
                return result
        return None

    try:
        ordered = schedule(set(range(len(items))), [], {})
    except TimeoutError:
        return None
    if len({r["operation_id"] for r in items if r["method"] == "challenge"}) != len(
        {r["operation_id"] for r in items if r["method"] == "apply"}
    ):
        return None
    need(ordered)
    return ordered


def signed(rows, execute=False, budget=100000):
    try:
        ordered = order_signed(rows, budget)
        if ordered is None:
            return "INCONCLUSIVE"
        unique = {}
        for row in ordered:
            unique.setdefault(row["operation_id"], row)
        rows = list(unique.values())
        key = rows[0]["ledger_id"]
        route = rows[0]["route"]
        need(route in ("EXTERNAL", "ORIGINAL"))
        state = "NEW"
        tick = -1
        for i, row in enumerate(rows):
            need(tick <= row["at"])
            tick = row["at"]
            need(
                row["route"] == route
                and row["prior"] == state
                and row["business_decision"] == "OK"
                and row["transaction_outcome"] == "COMMITTED"
            )
            need(row["state_version"] == (i + 1) // 2)
            if not i % 2:
                q = row
                need(
                    row["method"] == "challenge" and row["semantic_result"] == "ISSUED"
                )
                need(row["request_digest"] == digest([key, "challenge", row["action"]]))
                continue
            need(
                row["method"] == "apply"
                and row["challenge_digest"] == q["challenge_digest"]
                and row["action"] == q["action"]
            )
            need(tick - q["at"] < 60)
            action, target = steps[state]
            if row["action"] == "abort":
                action, target = "abort", aborts[state]
            need(row["action"] == action)
            expected = target
            if action == "enter":
                expected = (
                    "ELIGIBLE_FOR_MONITOR_GATE_ONLY"
                    if route == "EXTERNAL"
                    else "REQUIRE_ORIGINAL_AND_LIVE_MONITOR"
                )
            need(row["semantic_result"] == expected)
            state = target
        if execute:
            regenerate(ordered, route, state)
        return "PASS"
    except (KeyError, TypeError, ValueError, Refused):
        return "FAIL"


def regenerate(rows, route, state):
    from signed37 import Witness
    from v37 import SQLite

    with TemporaryDirectory() as tmp, Witness(Path(tmp), route) as w:
        g = w.start(SQLite(Path(tmp) / "db"))
        issued = {}
        args = {}

        def disconnect(stage):
            if stage == "committed":
                raise ConnectionError

        for row in rows:
            method = row["method"]
            op = row["operation_id"]
            if op not in args:
                args[op] = (
                    row["action"]
                    if method == "challenge"
                    else w.sign(g, issued[row["challenge_digest"]])
                )
            if row["recovery_reference"]:
                need(
                    g.request(op, method, args[op], now=row["at"], hook=disconnect)[
                        "outcome"
                    ]
                    == "UNKNOWN"
                )
                need(g.recover()["outcome"] == "COMMITTED")
            reply = g.request(op, method, args[op], now=row["at"])
            need(reply["decision"] == "OK" and reply["version"] == row["state_version"])
            if method == "challenge":
                issued[row["challenge_digest"]] = reply["result"]
            else:
                need(reply["result"] == row["semantic_result"])
        need(g.view()["state"] == state)
