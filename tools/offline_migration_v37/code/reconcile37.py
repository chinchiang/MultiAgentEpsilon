"""核對復原證據並重建世代順序。 / Validate recovery evidence and reconstruct generation order."""

from machine import need, digest


def revoke_result(arg):
    return ("OK", "REVOKED") if type(arg) is str and arg else ("BLOCK", "BLOCK")


def cutover_slots(ordered):
    # 位置等於切換前的嘗試筆數。 / The position counts attempts before activation.
    for position, row in enumerate(ordered):
        need(row["attempt_seq"] == position + 1)
        if position:
            need(ordered[position - 1]["generation"] <= row["generation"])
        if "trailing_cutovers" in row:
            need(position + 1 == len(ordered))
        if "cutovers" in row:
            yield position, row["cutovers"]
    if "trailing_cutovers" in ordered[-1]:
        yield len(ordered), ordered[-1]["trailing_cutovers"]


def transfers(group, empty_cutovers=None):
    if empty_cutovers:
        need(not group)
        return check_transfers(
            [], empty_cutovers[0]["ledger_id"], [(0, empty_cutovers)]
        )
    if not any("cutovers" in row or "trailing_cutovers" in row for row in group):
        return {}
    need(all(type(r["attempt_seq"]) is int for r in group))
    ordered = sorted(group, key=lambda r: r["attempt_seq"])
    return check_transfers(ordered, ordered[0]["ledger_id"], cutover_slots(ordered))


def check_transfers(ordered, ledger_id, slots):
    moves = {}
    for position, events in slots:
        need(isinstance(events, list) and events)
        previous = None
        for event in events:
            need(event["action"] == "CUTOVER" and event["ledger_id"] == ledger_id)
            need(
                event["record_digest"]
                == digest({k: v for k, v in event.items() if k != "record_digest"})
            )
            need(
                type(event["after_attempt"]) is int
                and event["after_attempt"] == position
            )
            gen = event["generation"]
            need(type(gen) is int and 1 < gen and gen - 1 not in moves)
            if previous is not None:
                need(gen == previous["generation"] + 1)
                need(event["source_checkpoint"] == previous["checkpoint"])
            previous = event
            if position:
                need(ordered[position - 1]["generation"] < gen)
            if position < len(ordered):
                need(gen <= ordered[position]["generation"])
            need(
                all(
                    isinstance(event[k], str) and event[k]
                    for k in ("source", "backend")
                )
                and event["source"] != event["backend"]
                and type(event["verified_ns"]) is int
            )
            need(
                all(
                    isinstance(event[k], str)
                    and len(event[k]) == 64
                    and all(c in "0123456789abcdef" for c in event[k])
                    for k in ("source_checkpoint", "checkpoint")
                )
            )
            if event["revision"] is None:
                return None
            need(type(event["revision"]) is int and event["revision"] > 0)
            moves[gen - 1] = event
    return moves


def project(group, *, empty_cutovers=None):
    moves = transfers(group, empty_cutovers)
    if moves is None:
        return None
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
    versions = set()
    for row in group:
        event = row["recovery_reference"]
        if event is None:
            continue
        need(
            event["record_digest"]
            == digest({k: v for k, v in event.items() if k != "record_digest"})
        )
        # 同一帳本的復原紀錄只能使用一種意圖規則。 / Each ledger must use one recovery intent policy.
        versions.add(event.get("control_version", 3704))
        need(len(versions) == 1)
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
    need(not (moves.keys() & fences.keys()))
    need(not moves or 3704 not in versions)
    transitions = {gen: r["recovery_reference"] for gen, r in fences.items()}
    transitions.update(moves)
    if sorted(transitions) != list(range(1, len(transitions) + 1)):
        return None
    result = []
    if moves:
        owners = {}
        for gen, event in sorted(transitions.items()):
            source = event.get("source", event["backend"])
            need(owners.setdefault(gen, source) == source)
            owners[gen + 1] = event["backend"]
            if gen > 1:
                need(transitions[gen - 1]["verified_ns"] <= event["verified_ns"])
            if gen in moves:
                # 切換在舊世代的所有交易之後。 / Cutover follows every transaction of the old generation.
                result.append(
                    dict(
                        transfer=event,
                        generation=gen,
                        invoke_ns=event["verified_ns"],
                        response_ns=event["verified_ns"],
                        recovery_reference=None,
                    )
                )
    for r in group:
        gen = r["generation"]
        if gen < 1 or gen > len(transitions) + 1:
            return None
        if moves:
            need(r["backend"] == owners[gen])
            if gen in moves:
                need(
                    r["response_ns"] is not None
                    and r["response_ns"] <= moves[gen]["verified_ns"]
                )
        if gen > 1 and r["response_ns"] is not None:
            need(r["response_ns"] >= transitions[gen - 1]["verified_ns"])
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
        elif outcome == "STALE":
            need(
                type(r["requested_generation"]) is int
                and r["requested_generation"] != gen
                and r["response_ns"] is not None
                and r["business_decision"] == "BLOCK"
                and r["result"] == "STALE"
                and r["state_version"] is None
            )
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


def repeat_transfer(g, event):
    from move37 import move
    from v37 import SQLite

    dest = g.root / f"move-{event['generation']}"
    current = move(g, SQLite(dest), dest.with_suffix(".bundle"))
    state = current.view()
    need(
        state["generation"] == event["generation"]
        and state["revision"] == event["revision"]
        and not state["challenges"]
    )
    return current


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
