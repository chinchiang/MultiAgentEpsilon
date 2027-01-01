"""僅供測試的簽署者與規則快照。 / Test-only signers and simulated rule snapshots."""

import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from machine import (
    Engine,
    ROLES,
    POLICY,
    EXT,
    DUAL,
    EDGES,
    CONFIRM,
    digest,
    encode,
    rule_view,
    need,
)


class Lab:
    def __init__(
        self, filename, path="EXTERNAL", limitation="verified_schedule_absence"
    ):
        self.filename = filename
        self.private = {r: Ed25519PrivateKey.generate() for r in ROLES}
        self.keys = {
            k: v.public_key().public_bytes_raw() for k, v in self.private.items()
        }
        self.now = 1000
        self.qual = POLICY["common_qualification"]["required"][:]
        self.scope = dict(
            mode="OFFLINE_ONLY",
            repo=1403706385,
            branch="main",
            path=path,
            pr=17,
            base="B",
            head="H",
            tree="T",
            policy=digest([POLICY, EXT]),
            qualification=digest([self.qual, 2]),
            migration_id="sample-17",
        )
        self.limitation = limitation if path == "EXTERNAL" else "OK"
        self.grants = {}
        amendment = None
        if path == "EXTERNAL":
            self.grants["monitor-substitution"] = self.grant(
                "monitor-substitution",
                9000,
                limitation=limitation,
                diagnostics=digest(limitation),
            )
            amendment = digest(self.grants["monitor-substitution"])
        self.grants["migration"] = self.grant("migration", 2800, amendment=amendment)
        self.grants["recovery"] = self.grant("recovery", 8000, amendment=amendment)
        self.restart()

    def sign(self, body, roles):
        return dict(
            body=body,
            signatures={r: self.private[r].sign(encode(body)).hex() for r in roles},
        )

    def grant(self, purpose, end, **extra):
        return self.sign(
            dict(
                scope=self.scope,
                purpose=purpose,
                serial=purpose + "-sample",
                issued=self.now,
                expires=end,
                **extra,
            ),
            DUAL,
        )

    def restart(self):
        self.engine = Engine(self.filename, self.keys, self.scope, lambda: self.now)

    @property
    def state(self):
        return self.engine.snapshot()["state"]

    def events(self):
        return self.engine.events()

    def challenge(self, action):
        return self.engine.challenge(action)

    def issue_guarded(self, gate, action):
        self.now += 1
        reply = gate.call("challenge", action)
        need(reply["decision"] == "OK")
        return self.evidence(reply["result"], action)

    def issue(self, action, *, reads=None, read_offsets=(1, 2), **overrides):
        self.now += 1
        return self.evidence(
            self.challenge(action), action, reads, read_offsets, **overrides
        )

    def evidence(self, q, action, reads=None, read_offsets=(1, 2), **overrides):
        self.now += 2
        row = self.engine.snapshot()
        outcome = "M" if action == "resolve" else row["outcome"]
        facts = dict(
            scope=self.scope,
            main=outcome,
            outcome=outcome,
            parents=["B", "H"],
            tree="T",
            check="success",
            approved=True,
            phase="MATCH",
            unknown=[],
            errors=[],
            watchdog=True,
            original=self.limitation,
            diagnostics=digest(self.limitation),
            qualification=self.qual,
            cycles=2,
            evidence=POLICY["paths"][self.scope["path"]]["entry_and_close"],
            closure=POLICY["recovery"]["closure_requires"],
            observed=self.now,
            routine_at=q["requested"] if action in ("enter", "close") else None,
            release=POLICY["recovery"]["pre_release"],
        )
        facts.update(overrides)
        receipt = self.sign(
            dict(challenge=q, grants=digest(self.grants), facts=facts), ("verifier",)
        )
        if reads is None:
            prior = q["prior"]
            view = CONFIRM.get(prior, prior)
            reads = [rule_view(view) for _ in range(2)]
        reads = [
            dict(nonce=q["nonce"], time=q["requested"] + offset, view=v)
            for offset, v in zip(read_offsets, reads, strict=True)
        ]
        monitor = self.sign(
            dict(challenge=q, receipt=digest(receipt), reads=reads), ("monitor",)
        )
        return dict(challenge=q, grants=self.grants, verifier=receipt, monitor=monitor)

    def submit(self, request):
        return self.engine.apply(request)

    def step(self, action, **kw):
        return self.submit(self.issue(action, **kw))

    def until(self, state, abort=False):
        for _ in range(24):
            current = self.state
            if current == state:
                return
            action = (
                "confirm"
                if current in CONFIRM
                else next(a for a, e in EDGES.items() if e[0] == current)
            )
            if abort and current in ("FROZEN", "PARALLEL", "SWITCHED"):
                action = "abort"
            self.step(action)
            need(self.state != current)
        raise ValueError

    @classmethod
    def for_case(cls, filename, name):
        if name in (
            "original_ok_external_not_qualified",
            "original_missing_common_qualification",
        ):
            return cls(filename, "ORIGINAL")
        if name == "external_verified_read_limitation_with_complete_bound_evidence":
            return cls(filename, limitation="verified_read_limitation")
        return cls(filename)

    def scenario(self, name):
        match name:
            case (
                "original_ok_external_not_qualified"
                | "original_missing_common_qualification"
            ):
                if name == "original_missing_common_qualification":
                    return self.step("enter", qualification=[])
                return self.step("enter")
            case (
                "external_verified_absence_with_complete_bound_evidence"
                | "external_verified_read_limitation_with_complete_bound_evidence"
            ):
                return self.step("enter")
            case "generic_denied":
                return self.step("enter", original="Denied")
            case "unknown_bypass_in_external_observation":
                return self.step("enter", unknown=["no_bypass"])
            case "original_unexplained_drift":
                return self.step("enter", original="DRIFT")
            case "missing_qualification_cycle":
                return self.step("enter", cycles=1)
            case "amendment_revoked_or_expired":
                self.engine.revoke(
                    self.grants["monitor-substitution"]["body"]["serial"],
                    operation_id="trial-revoke",
                )
                return self.step("enter")
            case "different_pr_same_head":
                return self.step("enter", scope=dict(self.scope, pr=18))
            case "path_change_after_freeze":
                self.until("FROZEN")
                return self.step("parallel", scope=dict(self.scope, path="ORIGINAL"))
            case "expired_merge_with_valid_independent_recovery_and_monitor":
                self.until("SWITCHED")
                self.now = 2800
                result = self.step("merge")
                self.until("CLOSED", abort=True)
                return result
            case "monitor_lost_during_recovery":
                self.until("VERIFIED")
                req = self.issue("restore")
                req["monitor"] = None
                return self.submit(req)
            case "closed_without_fresh_selected_path_evidence":
                self.until("PENDING_ACCEPTANCE")
                return self.step("close", evidence=[])
            case "external_missing_common_qualification":
                return self.step("enter", qualification=[])
            case "interrupted_before_release" | "interrupted_after_release":
                self.until(
                    "RESTORED"
                    if name == "interrupted_before_release"
                    else "PENDING_ACCEPTANCE"
                )
                self.restart()
                return self.engine.interrupt(operation_id="trial-interrupt")
            case "unknown_merge_result":
                self.until("SUBMITTED")
                return self.step("resolve", outcome="UNKNOWN")
            case "stale_closure_receipt":
                self.until("PENDING_ACCEPTANCE")
                return self.step("close", observed=1000)
        raise ValueError


class Rehearsal(Lab):
    """每次寫入都經過控制檔。 / Gate every write through the control file."""

    def __init__(self, filename, route):
        self.alerts = []
        super().__init__(filename, route)
        public_keys = {role: key.hex() for role, key in self.keys.items()}
        with Path(str(filename) + ".public.json").open("xb") as manifest:
            manifest.write(encode(dict(scope=self.scope, public_keys=public_keys)))
        need(self.guard.install() == {"decision": "READY"})

    @staticmethod
    def inspect_retained(filename):
        """只核對留存的合成帳本。 / Inspect a retained synthetic ledger without resuming it."""
        from guard import Guard

        try:
            need(
                Path(filename).is_file() and Path(str(filename) + ".control").is_file()
            )
            manifest = json.loads(Path(str(filename) + ".public.json").read_bytes())
            keys = {
                role: bytes.fromhex(key)
                for role, key in manifest["public_keys"].items()
            }
            engine = Engine(filename, keys, manifest["scope"], lambda: 0)
            status = Guard(engine, lambda _: None).inspect()
            return {k: v for k, v in status.items() if k in ("decision", "outcome")}
        except Exception as exc:
            return dict(
                decision="BLOCK", outcome="UNKNOWN", error_type=type(exc).__name__
            )

    def restart(self):
        from guard import Guard

        super().restart()
        self.guard = Guard(self.engine, self.alerts.append)

    def write(self, method, *args):
        reply = self.guard.call(method, *args)
        need(reply["decision"] == "OK")
        return reply["result"]

    def challenge(self, action):
        return self.write("challenge", action)

    def submit(self, request):
        return self.write("apply", request)
