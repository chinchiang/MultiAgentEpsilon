"""中立格式與停寫切換。 / Neutral records and quiescent cutover."""

import json, hashlib, time
from contextlib import contextmanager

from machine import encode, need, digest
from v37 import initial, stamp, check_layout

SETS = {
    "receipts": {},
    "audit": [],
    "challenges": {},
    "revoked": [],
    "used": [],
    "legacy": [],
}


def schema(data):
    return {
        "version": 37,
        "encoding": "canonical-json",
        "time": "seconds",
        "fields": sorted(data),
    }


def save_json(path, value):
    with path.open("xb") as f:
        f.write(encode(value) + b"\n")


def pack(data, path, backend, history):
    path.mkdir(mode=0o700)
    counts = {}
    core = dict(data)
    hashes = {}
    for name, empty in SETS.items():
        rows = core.pop(name)
        values = sorted(rows.items()) if isinstance(empty, dict) else rows
        counts[name] = len(rows)
        with (path / (name + ".jsonl")).open("xb") as f:
            for row in values:
                f.write(encode(row) + b"\n")
    save_json(path / "public-keys.json", core.pop("policy"))
    save_json(path / "ledger.json", core)
    save_json(
        path / "schema.json",
        schema(data),
    )
    with (path / "recovery.jsonl").open("xb") as f:
        for record in history:
            f.write(encode(record) + b"\n")
    counts["recovery"] = len(history)
    for file in path.iterdir():
        with file.open("rb") as f:
            hashes[file.name] = hashlib.file_digest(f, "sha256").hexdigest()
    save_json(path / "checksums.json", hashes)
    save_json(
        path / "manifest.json",
        dict(
            format=1,
            schema=37,
            key=data["key"],
            identity=data["identity"],
            revision=data["revision"],
            generation=data["generation"],
            backend=backend,
            counts=counts,
            checkpoint=digest(data),
            files=digest(hashes),
            mode="OFFLINE_ONLY",
            complete=True,
            authorizes_merge=False,
        ),
    )


def read_package(path):
    m = json.loads((path / "manifest.json").read_bytes())
    need(
        m["format"] == 1
        and m["schema"] == 37
        and m["complete"] is True
        and m["authorizes_merge"] is False
        and m["mode"] == "OFFLINE_ONLY"
    )
    need(
        set(m)
        == set(
            "format schema key identity revision generation backend counts checkpoint files mode complete authorizes_merge".split()
        )
    )
    need(set(m["counts"]) == set(SETS) | {"recovery"})
    need(
        all(
            type(x) is int and x >= 0
            for x in (m["revision"], m["generation"], *m["counts"].values())
        )
    )
    need(m["backend"].startswith(("sqlite:", "pg17:")))
    hashes = json.loads((path / "checksums.json").read_bytes())
    need(
        set(hashes)
        == {"ledger.json", "schema.json", "public-keys.json", "recovery.jsonl"}
        | {s + ".jsonl" for s in SETS}
    )
    need(digest(hashes) == m["files"])
    need(
        {x.name for x in path.iterdir()}
        == set(hashes) | {"manifest.json", "checksums.json"}
    )
    for name, value in hashes.items():
        with (path / name).open("rb") as f:
            need(hashlib.file_digest(f, "sha256").hexdigest() == value)
    data = json.loads((path / "ledger.json").read_bytes())
    data["policy"] = json.loads((path / "public-keys.json").read_bytes())
    for name, empty in {**SETS, "recovery": []}.items():
        rows = empty.copy()
        with (path / (name + ".jsonl")).open("rb") as f:
            for line in f:
                row = json.loads(line)
                need(line == encode(row) + b"\n")
                if isinstance(empty, dict):
                    k, v = row
                    need(k not in rows)
                    rows[k] = v
                else:
                    rows.append(row)
        need(len(rows) == m["counts"][name])
        if name != "recovery":
            data[name] = rows
    need(set(data) == set(initial(data["key"])) and digest(data) == m["checkpoint"])
    need(all(data[k] == m[k] for k in ("identity", "key", "revision", "generation")))
    need(json.loads((path / "schema.json").read_bytes()) == schema(data))
    return data


def check_coverage(g, data):
    # 舊版直接提交可能只有業務稽核，沒有控制庫提交證據。 / Older direct writes may lack a journaled commit.
    committed = set()
    for row in g.attempts():
        ref = row["recovery_reference"]
        if ref and ref["outcome"] == "COMMITTED":
            version = ref["version"]
        elif row["transaction_outcome"] == "COMMITTED" and not row.get(
            "receipt_replay"
        ):
            version = row["state_version"]
        else:
            continue
        op = row["operation_id"]
        receipt = data["receipts"].get(op)
        if not receipt:
            continue
        # 控制庫以帳本鍵計算摘要，業務收據以身分計算。 / Journal hashes use the ledger key and receipts use its identity.
        if row["method"] == "revoke":
            need(receipt["fp"] == digest([data["identity"], "revoke", row["argument"]]))
        elif data["identity"] == g.key:
            need(receipt["fp"] == row["request_digest"])
        committed.add((op, row["method"], version))
    for event in data["audit"]:
        if "op" not in event:
            # 匯入的 V3.6 稽核使用舊欄位。 / Imported V3.6 audits use the legacy fields.
            need("id" in event and "next_state" in event)
            continue
        op = event["op"]
        receipt = data["receipts"].get(op)
        need(
            receipt
            and receipt["fp"] == event["digest"]
            and receipt["reply"]["version"] == event["version"]
        )
        need((op, event["method"], event["version"]) in committed)


@contextmanager
def drained(g, target=None, hook=None, wait=0):
    with g.priority():
        intent = None
        if target is not None:
            need(target.name != g.store.name)
            with g.control() as (c, save):
                need("drain" not in c and not c["pending"])
                intent = dict(source=c["owner"], target=target.name, epoch=c["epoch"])
                c["phase"] = "DRAINING"
                c["drain"] = intent
                save()
            hook("DRAINING")
        try:
            with g.admission(drain=True, wait=wait), g.control() as (c, save):
                need(c.get("drain") == intent)
                need(not c["pending"] and not c["intents"])
                c.pop("drain", None)
                yield c, save
        except Exception:
            # 只有停寫前的原世代能取消。 / Cancel only on the original epoch before quiescence.
            if intent is not None:
                with g.control(active=False) as (current, save):
                    if (
                        current.get("drain") == intent
                        and current["phase"] == "DRAINING"
                        and current["epoch"] == intent["epoch"]
                    ):
                        current["phase"] = "ACTIVE"
                        del current["drain"]
                        save()
            raise


def check_transfer(g, control, data, target=None):
    g.check(control, data)
    check_coverage(g, data)
    if target is not None:
        check_layout(target, data)


def export(g, path):
    with drained(g) as (c, _), g.store.locked(g.key) as (data, _):
        check_transfer(g, c, data)
        pack(data, path, g.store.name, g.history())
        need(read_package(path) == data)


def restore(g, target, path):
    return move(g, target, path, backup=True)


def move(g, target, path, hook=lambda stage: None, *, backup=False, drain_timeout=1.0):
    need(type(drain_timeout) in (float, int) and 0 <= drain_timeout <= 5)
    with drained(g, target, hook, drain_timeout) as (c, save):

        def phase(value):
            c["phase"] = value
            save()
            hook(value)

        if backup:
            staged = read_package(path)
            check_transfer(g, c, staged, target)
        else:
            with g.store.locked(g.key) as (data, _):
                check_transfer(g, c, data, target)
        c["transfer"] = dict(source=g.store.name, target=target.name)
        phase("QUIESCED")
        if not backup:
            with g.store.locked(g.key) as (data, _):
                g.check(c, data)
                pack(data, path, g.store.name, g.history())
            phase("EXPORTED")
            staged = read_package(path)
            need(
                stamp(g.store, staged) == c["last"]
                and json.loads((path / "manifest.json").read_bytes())["backend"]
                == g.store.name
            )
        staged["generation"] += 1
        staged["challenges"].clear()
        staged["revision"] += 1
        staged["marker"] = digest([c["last"], target.name, staged["generation"]])
        c["transfer"]["next"] = stamp(target, staged)
        c["transfer"]["revision"] = staged["revision"]
        last = c["archives"].get(target.name)
        c["transfer"]["previous"] = last
        if last is None:
            target.install()
        phase("STAGING")
        if last is None:
            target.install(staged)
        else:
            with target.locked(g.key) as (old, replace):
                need(stamp(target, old) == last)
                old.clear()
                old.update(staged)
                replace()
        phase("IMPORTED")
        with target.locked(g.key) as (check, _):
            need(check == staged)
        phase("VERIFIED")
        phase("SOURCE_FENCED")
        activate(c, save)
        hook("TARGET_ACTIVE")
        return g.reopen(target)


def activate(c, save):
    t = c.pop("transfer")
    c["archives"][t["source"]] = c["last"]
    c["archives"].pop(t["target"], None)
    c.update(
        owner=t["target"],
        generation=c["generation"] + 1,
        last=t["next"],
        phase="ACTIVE",
        epoch=c["epoch"] + 1,
    )
    save(
        dict(
            action="CUTOVER",
            ledger_id=c["key"],
            source=t["source"],
            source_checkpoint=c["archives"][t["source"]],
            revision=t.get("revision"),
            verified_ns=time.monotonic_ns(),
            generation=c["generation"],
            backend=c["owner"],
            checkpoint=c["last"],
        )
    )


def resume(g, target):
    with g.priority(), g.admission(drain=True), g.control(active=False) as (c, save):
        if c["phase"] == "DRAINING":
            need(
                c["drain"]
                == dict(source=g.store.name, target=target.name, epoch=c["epoch"])
            )
            need(c["owner"] == g.store.name and not c["pending"])
            with g.store.locked(g.key) as (data, _):
                g.check(c, data)
            del c["drain"]
            c["phase"] = "ACTIVE"
            save()
            return g.reopen(g.store)
        if c["phase"] == "ACTIVE":
            need("drain" not in c)
            need(c["owner"] in (g.store.name, target.name))
            store = target if c["owner"] == target.name else g.store
            current = g.reopen(store)
            with store.locked(g.key) as (d, _):
                current.check(c, d)
            return current
        t = c["transfer"]
        need(t["source"] == g.store.name and t["target"] == target.name)
        if c["phase"] == "STAGING":
            observed = target.checkpoint(g.key)
            need(observed in (t["next"], t["previous"]))
            c["phase"] = "IMPORTED" if observed == t["next"] else "EXPORTED"
        if c["phase"] == "SOURCE_FENCED":
            with target.locked(g.key) as (data, _):
                need(stamp(target, data) == t["next"])
            activate(c, save)
            return g.reopen(target)
        need(c["phase"] in ("QUIESCED", "EXPORTED", "IMPORTED", "VERIFIED"))
        with g.store.locked(g.key) as (data, _):
            g.check(c, data)
        if c["phase"] in ("IMPORTED", "VERIFIED"):
            c["archives"][target.name] = t["next"]
        c.pop("transfer")
        c["phase"] = "ACTIVE"
        save()
        return g.reopen(g.store)
