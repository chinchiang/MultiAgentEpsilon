"""核對本機證據。 / Verify local evidence."""

import json, hashlib, sys, sqlite3
from pathlib import Path
from importlib.metadata import version
from machine import need
from formal.recheck import reduced_path, mutant_name
from history37 import verify, replay

base = Path(__file__).resolve().parent
folder = base.parent / "evidence"


def read(name):
    return json.loads((folder / name).read_bytes())


def check():
    results = read("tests.json")
    need(results["exit"] == 0 and set(results["cases"].values()) == {"passed"})
    red = read("red.json")
    need(red["revision"] == "4c3517a" and len(red["failures"]) == red["count"] == 12)
    for name in red["failures"]:
        need(results["cases"]["::" + "::".join(name.split(".")[-2:])] == "passed")
    names = [
        "lost_reply",
        "lost_reply",
        "receipt_precedes_intent",
        "lost_reply",
        "challenge",
        "fence",
        "race_recovery",
        "faults",
        "abrupt",
        "independent",
        "uncertain_staging",
        "roundtrip",
        "stale_backup",
        "interrupt",
        "lost_reply",
    ]
    cases = read("model-cases.json")
    need(len(cases) == 15)
    traces = read("trace-replay.json")
    need(set(traces) == set(cases))
    mapping = {}
    for index, name in enumerate(names, 1):
        key = mutant_name(index)
        case = read("tlc/" + key + ".trace")
        need(
            cases[key] == case
            and case["property"] == ([f"S{index:02}"] if index < 15 else ["L02"])
        )
        trace = traces[key]
        need(
            trace["category"] == "model"
            and trace["model"] == read("tlc/" + key + ".json")["sha256"]
            and trace["actions"] == case["actions"]
            and reduced_path(case["actions"], trace["reduced"])
            and [trace["property"]] == case["property"]
        )
        matches = [t for t in results["cases"] if t.endswith("::test_" + name)]
        need(matches)
        mapping[key] = matches
    for key in list(mapping) + [
        f"{model}-F{f}" + ("-X0" if model != "Race" else "")
        for f in range(1, 4)
        for model in ["Race"] + [f"M{i}" for i in range(1, 8)]
    ]:
        result = read("tlc/" + key + ".json")
        spec = "Race" if key.startswith("Race") else "Protocol"
        need(
            result["success"]
            and result["states"] > 0
            and result["sha256"]
            == hashlib.sha256(
                (base / "formal" / (spec + ".tla")).read_bytes()
            ).hexdigest()
        )
    mutants = read("mutations.json")
    need(len(mutants) == 10 and all(m["killed"] for m in mutants))
    rows = read("histories.json")
    need(len(rows) == 16 and verify(rows) == replay(rows) == "PASS")
    histories = {}
    for name in ["deadlock", "fences"] + [
        "signed-" + route + str(abort)
        for route in ("ORIGINAL", "EXTERNAL")
        for abort in (False, True)
    ]:
        records = read(name + ".json")
        need(verify(records) == replay(records) == "PASS")
        if name == "deadlock":
            need(
                [r["sqlstate"] for r in records if r.get("sqlstate")] == ["40P01"]
                and len(records) == 3
            )
        elif name == "fences":
            need(
                [
                    r["recovery_reference"]["outcome"]
                    for r in records
                    if r["recovery_reference"]
                ]
                == ["NOT_COMMITTED", "COMMITTED"]
            )
        else:
            need(
                records[-1]["semantic_result"] == "CLOSED"
                and records[0]["route"] in name
                and any(r["action"] == "abort" for r in records)
                == name.endswith("True")
            )
        histories[name] = len(records)
    recovered = read("signed-recovery.json")
    need(
        verify(recovered) == replay(recovered) == "PASS"
        and recovered[-1]["generation"] == 2
    )
    histories["signed-recovery"] = len(recovered)
    example = read("history-case.json")
    need(verify(example["original"]) == verify(example["reduced"]) == "FAIL")
    persist = [
        json.loads(x) for x in (folder / "persist.jsonl").read_bytes().splitlines()
    ]
    need(
        [r["stage"] for r in persist] == ["create", "restart", "recreate"]
        and all(r["events"] == 1 and not r["authorizes_merge"] for r in persist)
    )
    return dict(
        replayed=histories,
        checked_cases=len(results["cases"]),
        mapped_regressions=mapping,
        python=sys.version.split()[0],
        sqlite=sqlite3.sqlite_version,
        packages={
            k: version(k) for k in ("psycopg", "cryptography", "hypothesis", "pytest")
        },
        postgres=persist[-1]["version"],
        seed=37,
        hypothesis="derandomize=True, max_examples=12",
        schema=37,
        authorizes_merge=False,
    )


if __name__ == "__main__":
    try:
        print(json.dumps(check(), indent=2))
    except Exception as exc:
        print(
            json.dumps(
                dict(
                    decision="BLOCK",
                    status="INCOMPLETE",
                    error_type=type(exc).__name__,
                    authorizes_merge=False,
                )
            )
        )
        sys.exit(1)
