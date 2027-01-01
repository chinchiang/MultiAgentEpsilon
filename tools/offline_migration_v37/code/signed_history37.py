"""合成簽署流程的語意重播。 / Semantic replay of synthetic signed paths."""

from reconcile37 import project, repeat_transfer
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
                == digest(
                    {
                        k: v
                        for k, v in row.items()
                        if k not in ("record_digest", "cutovers")
                    }
                )
            )
        need(row["invoke_ns"] <= row["response_ns"])
    items = project(rows)
    if (
        items is None
        or len(items) > 40
        or sum("transfer" not in item for item in items) != len(rows)
    ):
        return None
    for r in items:
        if r.get("recovery_reference"):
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
                or (
                    (r["recovery_reference"] or "transfer" in r)
                    and u["generation"] == r["generation"]
                )
            )
        }
        for i, r in enumerate(items)
    ]

    def schedule(todo, order, seen, revision=0, pending=None):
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
            if "transfer" in r:
                if r["transfer"]["revision"] != revision + 1:
                    continue
                # 切換使未使用的挑戰失效。 / A cutover invalidates an outstanding challenge.
                result = schedule(todo - {i}, order + [r], seen, revision + 1, None)
                if result:
                    return result
                continue
            op = r["operation_id"]
            next_revision, outstanding = revision, pending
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
                if r.get("receipt_replay"):
                    continue
                if pending is None:
                    if r["method"] != "challenge":
                        continue
                    outstanding = r["challenge_digest"]
                else:
                    if r["method"] != "apply" or r["challenge_digest"] != pending:
                        continue
                    outstanding = None
                    next_revision += 1
                if r["state_version"] != next_revision:
                    continue
            result = schedule(
                todo - {i},
                order + [r],
                seen if op in seen else {**seen, op: r},
                next_revision,
                outstanding,
            )
            if result:
                return result
        return None

    try:
        ordered = schedule(set(range(len(items))), [], {})
    except TimeoutError:
        return None
    if not any("transfer" in r for r in items) and len(
        {r["operation_id"] for r in items if r.get("method") == "challenge"}
    ) != len({r["operation_id"] for r in items if r.get("method") == "apply"}):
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
            if "transfer" not in row:
                unique.setdefault(row["operation_id"], row)
        rows = list(unique.values())
        key = rows[0]["ledger_id"]
        route = rows[0]["route"]
        need(route in ("EXTERNAL", "ORIGINAL"))
        state = "NEW"
        tick = -1
        for row in rows:
            need(tick <= row["at"])
            tick = row["at"]
            need(
                row["route"] == route
                and row["prior"] == state
                and row["business_decision"] == "OK"
                and row["transaction_outcome"] == "COMMITTED"
            )
            if row["method"] == "challenge":
                q = row
                need(row["semantic_result"] == "ISSUED")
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
        if rows[-1]["method"] == "challenge" and not any(
            "transfer" in r and r["generation"] >= rows[-1]["generation"]
            for r in ordered
        ):
            return "INCONCLUSIVE"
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
            if "transfer" in row:
                g = w.attach(repeat_transfer(g, row["transfer"]))
                issued.clear()
                continue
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
