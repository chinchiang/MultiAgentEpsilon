"""核對復原證據並重建世代順序。 / Validate recovery evidence and reconstruct generation order."""

from machine import need, digest


def revoke_result(arg):
    return ("OK", "REVOKED") if type(arg) is str and arg else ("BLOCK", "BLOCK")


def project(group):
    active = []
    for row in group:
        if row["transaction_outcome"] == "BUSY":
            need(
                row["response_ns"] is not None
                and row["business_decision"] == "BLOCK"
                and row["result"] == "BUSY"
                and row["state_version"] is None
                and row["recovery_reference"] is None
            )
        else:
            active.append(row)
    group = active
    fences = {}
    for row in group:
        event = row["recovery_reference"]
        if event is None:
            continue
        need(
            event["record_digest"]
            == digest({k: v for k, v in event.items() if k != "record_digest"})
        )
        if "control_version" in event or "lookup" in event:
            need(event["control_version"] == 3705 and type(event["lookup"]) is bool)
            need(not event["lookup"] or event["outcome"] == "NOT_COMMITTED")
        gen = row["generation"]
        need(gen not in fences and event["generation"] == gen + 1)
        for key, field in [
            ("op", "operation_id"),
            ("request", "request_digest"),
            ("attempt_id", "attempt_id"),
            ("backend", "backend"),
            ("ledger_id", "ledger_id"),
        ]:
            need(event[key] == row[field])
        need(
            event["recovery_action"] == "FENCE" and event["previous_state"] == "PENDING"
        )
        need(event["verified_ns"] >= row["invoke_ns"] and event["attempt_count"] > 0)
        need(event["outcome"] in ("COMMITTED", "NOT_COMMITTED"))
        need(
            type(event["version"]) is int
            if event["outcome"] == "COMMITTED"
            else event["version"] is None
        )
        need(row["transaction_outcome"] in ("UNKNOWN", "RECONCILE", None))
        if row["response_ns"] is not None:
            need(
                row["business_decision"] == "BLOCK"
                and row["result"]
                == (row["transaction_outcome"] if row["method"] == "revoke" else None)
                and row["state_version"] is None
            )
        if row["transaction_outcome"] == "RECONCILE":
            need(event["outcome"] == "NOT_COMMITTED")
        fences[gen] = row
    if sorted(fences) != list(range(1, len(fences) + 1)):
        return None
    result = []
    for r in group:
        gen = r["generation"]
        if gen < 1 or gen > len(fences) + 1:
            return None
        if gen > 1 and r["response_ns"] is not None:
            need(
                r["response_ns"] >= fences[gen - 1]["recovery_reference"]["verified_ns"]
            )
        if gen in fences:
            need(r["invoke_ns"] <= fences[gen]["recovery_reference"]["verified_ns"])
        ref = r["recovery_reference"]
        outcome = r["transaction_outcome"]
        if ref:
            if ref["outcome"] == "COMMITTED":
                decision, result_value = (
                    revoke_result(r["argument"])
                    if r["method"] == "revoke"
                    else ("OK", "REVOKED")
                )
                result.append(
                    dict(
                        r,
                        business_decision=decision,
                        transaction_outcome="COMMITTED",
                        result=result_value,
                        state_version=ref["version"],
                        response_ns=ref["verified_ns"],
                    )
                )
            elif r["method"] == "revoke":
                # 復原後仍保留操作意圖。 / Recovery retains the operation intent.
                result.append(dict(r, response_ns=ref["verified_ns"]))
        elif outcome == "PENDING":
            if gen not in fences:
                return None
            need(
                r["response_ns"] >= fences[gen]["invoke_ns"]
                and r["business_decision"] == "BLOCK"
                and r["result"] == "PENDING"
                and r["state_version"] is None
            )
        elif outcome in ("COMMITTED", "CONFLICT") or r["response_ns"] is None:
            if gen in fences:
                boundary = fences[gen]["response_ns"]
                if boundary is not None and r["invoke_ns"] > boundary:
                    if r["response_ns"] is None:
                        continue
                    need(False)
            result.append(r)
        else:
            return None
    return result


def repeat_fence(g, row, blocked):
    ref = row["recovery_reference"]
    stage = "committed" if ref["outcome"] == "COMMITTED" else "written"
    if stage == "written" and (
        ref.get("lookup") or row["operation_id"] in g.view()["receipts"]
    ):
        # 已有收據時，重送會在寫入前返回。 / A replay with a receipt returns before writing.
        stage = "before"

    def stop(where):
        if where == stage:
            raise ConnectionError

    need(
        g.request(row["operation_id"], "revoke", row["argument"], hook=stop)["outcome"]
        == "UNKNOWN"
    )
    for attempt in blocked:
        need(
            g.request(attempt["operation_id"], "revoke", attempt["argument"])["outcome"]
            == "PENDING"
        )
    need(g.recover()["outcome"] == ref["outcome"])
    state = g.view()
    need(state["generation"] == ref["generation"])
    if stage == "committed":
        receipt = state["receipts"][row["operation_id"]]["reply"]
        need(
            receipt["version"] == ref["version"]
            and (receipt["decision"], receipt["result"])
            == revoke_result(row["argument"])
        )
