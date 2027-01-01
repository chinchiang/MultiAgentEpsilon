"""離線狀態轉移，與儲存無關。 / Offline transitions independent of storage."""

import copy, secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from machine import (
    Engine,
    need,
    encode,
    digest,
    actor_for,
    EDGES,
    CONFIRM,
    ABORT,
    WRITES,
    STOP,
    LOST,
    ALERT,
    Refused,
    RecoveryUnavailable,
    FORWARD,
    DUAL,
    POLICY,
    EXT,
    ROLES,
    validate_reads,
    validate_observation,
)


class Decision:
    verify = Engine.verify

    def __init__(self, d, now):
        m = d["policy"]
        need(m and digest([m["scope"], m["public_keys"]]) == d["identity"])
        self.scope = m["scope"]
        need(
            self.scope["mode"] == "OFFLINE_ONLY"
            and self.scope["policy"] == digest([POLICY, EXT])
        )
        need(
            set(m["public_keys"]) == set(ROLES)
            and len(set(m["public_keys"].values())) == len(ROLES)
        )
        self.keys = {
            k: Ed25519PublicKey.from_public_bytes(bytes.fromhex(v))
            for k, v in m["public_keys"].items()
        }
        self.clock = lambda: now

    def authority(self, db, grants, action, now, row):
        purpose = "migration" if action in FORWARD else "recovery"
        external = self.scope["path"] == "EXTERNAL"
        need(
            set(grants)
            == (
                {"migration", "recovery", "monitor-substitution"}
                if external
                else {"migration", "recovery"}
            )
        )
        need(row["bound"] is None or row["bound"] == digest(grants))
        serials = set()
        amendment = None
        limitation = {"limitation": None}
        for name in ("monitor-substitution", "recovery", "migration"):
            if name not in grants:
                continue
            body = self.verify(grants[name], DUAL)
            need(
                encode(body["scope"]) == encode(self.scope) and body["purpose"] == name
            )
            need(body["serial"] and body["serial"] not in serials)
            serials.add(body["serial"])
            need(type(body["issued"]) is int and type(body["expires"]) is int)
            if name == "monitor-substitution":
                amendment = digest(grants[name])
                limitation = body
                need(
                    body["limitation"]
                    in POLICY["paths"]["EXTERNAL"]["allowed_original_limitations"]
                )
                need(bool(body["diagnostics"]))
            else:
                need(body["amendment"] == amendment)
                if external:
                    need(
                        limitation["issued"]
                        <= body["issued"]
                        < body["expires"]
                        <= limitation["expires"]
                    )
            if name == "migration":
                need(
                    body["expires"] - body["issued"]
                    <= POLICY["proposed_seconds"]["merge_authority"]
                )
            if name in (purpose, "monitor-substitution", "recovery"):
                revoked = body["serial"] in db["revoked"]
                valid = body["issued"] <= now < body["expires"]
                if name != "migration" and (revoked or not valid):
                    raise RecoveryUnavailable("BLOCK")
                need(not revoked)
                need(
                    valid,
                    "RECOVERY_ONLY"
                    if name == "migration"
                    and row["state"] in ("FROZEN", "PARALLEL", "SWITCHED")
                    else "BLOCK",
                )
        return limitation

    def advance(self, db, row, req, now):
        q = req["challenge"]
        action = q["action"]
        state = row["state"]
        need(
            q["requested"]
            <= now
            < q["requested"] + POLICY["proposed_seconds"]["live_max"]
        )
        reconciling = action == "reconcile"
        if reconciling:
            need(row["pause"] == "RECHECK")
        else:
            need(row["pause"] is None)
        if reconciling and state == "SUBMITTED":
            action = "resolve"
        if reconciling and state in CONFIRM:
            action = "confirm"
        if action == "confirm":
            need(state in CONFIRM)
            target = CONFIRM[state]
        elif action == "reconcile":
            target = state
        elif action == "abort":
            need(state in ABORT)
            target = ABORT[state]
        else:
            origin, target, actor = EDGES[action]
            need(state == origin and q["actor"] == actor)
            target = WRITES.get(action, target)
        grants = req["grants"]
        limitation = self.authority(db, grants, action, now, row)
        need(req.get("monitor") is not None, LOST)
        receipt = self.verify(req["verifier"], ("verifier",))
        monitor = self.verify(req["monitor"], ("monitor",))
        need(receipt["challenge"] == q and receipt["grants"] == digest(grants))
        need(
            monitor["challenge"] == q and monitor["receipt"] == digest(req["verifier"])
        )
        expected = target if action == "confirm" else state
        validate_reads(monitor["reads"], expected, q, now, action == "confirm")
        facts = receipt["facts"]
        validate_observation(
            self.scope, action, facts, limitation, q["requested"], now, row["released"]
        )
        outcome = row["outcome"]
        if action in ("resolve", "abort"):
            outcome = facts["outcome"]
        need(facts.get("main") == outcome, STOP)
        need(self.clock() == now)
        if reconciling:
            db["pause"] = None
        if action == "enter":
            db["bound"] = digest(grants)
            if self.scope["path"] == "EXTERNAL":
                self.consume(db, grants["monitor-substitution"]["body"]["serial"])
            result = (
                "REQUIRE_ORIGINAL_AND_LIVE_MONITOR"
                if self.scope["path"] == "ORIGINAL"
                else "ELIGIBLE_FOR_MONITOR_GATE_ONLY"
            )
        else:
            result = target
        if action == "merge":
            self.consume(db, grants["migration"]["body"]["serial"])
        db.update(state=target, outcome=outcome, tick=now)
        if target == "PENDING_ACCEPTANCE" and action == "confirm":
            db["released"] = now
        return result

    def consume(self, d, serial):
        need(serial not in d["used"])
        d["used"].append(serial)


def transition(d, method, arg, now):
    need(type(now) is int and now >= d["tick"])
    d["tick"] = now
    if method == "challenge":
        need(arg in EDGES or arg in ("abort", "reconcile", "confirm"))
        d["seq"] += 1
        q = dict(
            action=arg,
            actor=actor_for(arg),
            nonce=secrets.token_hex(32),
            sequence=d["seq"],
            requested=now,
            prior=d["state"],
            identity=d["identity"],
        )
        if d.get("compatibility"):
            d["challenges"].clear()
        d["challenges"][digest(q)] = d["revision"]
        return q
    if method == "revoke":
        need(type(arg) is str and bool(arg))
        if arg not in d["revoked"]:
            d["revoked"].append(arg)
        return "REVOKED"
    if method == "interrupt":
        need(arg is None and d["state"] not in ("NEW", "CLOSED", "CANCELLED"))
        d["pause"] = d["pause"] or "RECHECK"
        return ALERT if d["state"] == "PENDING_ACCEPTANCE" else "RECONCILE_BEFORE_WRITE"
    need(method == "apply" and type(arg) is dict)
    q = arg["challenge"]
    need(d["challenges"].pop(digest(q), None) == d["revision"])
    need(q["prior"] == d["state"] and q["identity"] == d["identity"])
    trial = copy.deepcopy(d)
    result = Decision(d, now).advance(trial, d, arg, now)
    d.update(trial)
    return result


def command(d, op, method, arg, fp, now):
    prior = d["state"]
    before = d["pause"]
    try:
        result = transition(d, method, arg, now)
    except (
        Refused,
        InvalidSignature,
        KeyError,
        TypeError,
        ValueError,
        IndexError,
    ) as exc:
        result = exc.args[0] if isinstance(exc, Refused) else "BLOCK"
        if result in (STOP, LOST) or isinstance(exc, RecoveryUnavailable):
            d["pause"] = "ESCALATED"
    blocked = isinstance(result, str) and result in (
        "BLOCK",
        STOP,
        LOST,
        ALERT,
        "RECOVERY_ONLY",
        "REMAIN_OPEN",
    )
    if (
        (method != "challenge" and not blocked)
        or prior != d["state"]
        or before != d["pause"]
    ):
        d["revision"] += 1
        d["challenges"].clear()
    reply = dict(
        version=d["revision"],
        decision="BLOCK" if blocked else "OK",
        result=result,
        outcome="COMMITTED",
        authorizes_merge=False,
    )
    d["audit"].append(
        dict(
            op=op,
            method=method,
            decision=reply["decision"],
            version=d["revision"],
            prior=prior,
            state=d["state"],
            digest=fp,
        )
    )
    d["receipts"][op] = dict(fp=fp, reply=reply)
    return reply
