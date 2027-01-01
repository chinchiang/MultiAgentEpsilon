"""逐步重播與有界子序列縮減。 / Replay and bounded subsequence reduction."""

import json, re, tempfile, hashlib
from pathlib import Path
from .run import base, dest, invoke, detects, mutant_name

allowed = set(
    "Apply Begin Contend Crash Deliver Expired Fence OldWriter Other Premature Replay Resolve Restore Stage Switch Take".split()
)


def scenario(actions, prop):
    if (
        not actions
        or actions[0] != "Initial"
        or (prop == "L02") != (actions[-1] == "Stuttering")
    ):
        raise ValueError
    steps = actions[1:-1] if prop == "L02" else actions[1:]
    if not steps or not set(steps) <= allowed:
        raise ValueError
    clauses = [
        f"(pos < {i} /\\ pos' = {i} /\\ {step})" for i, step in enumerate(steps, 1)
    ]
    return (
        r"""-------------------- MODULE Trace --------------------
EXTENDS Protocol
VARIABLE pos
Start == Init /\ pos=0
Follow == """
        + " \\/ ".join(clauses)
        + r"""
TraceSpec == Start /\ [][Follow]_<<x,pos>> /\ WF_v(Advance) /\ WF_v(Other)
==========================================================
"""
    )


def reduced_path(original, shorter):
    it = iter(original)
    return (
        len(shorter) > 1
        and shorter[0] == "Initial"
        and shorter[-1] == original[-1]
        and all(step in it for step in shorter)
    )


def run_case(index, actions):
    key = mutant_name(index)
    prop = "L02" if index == 15 else f"S{index:02}"
    cfg = (
        (dest / (key + ".cfg"))
        .read_text()
        .split("INVARIANTS")[0]
        .replace("SPECIFICATION Spec", "SPECIFICATION TraceSpec")
    )
    cfg += ("PROPERTY " if index == 15 else "INVARIANT ") + prop + "\n"
    with tempfile.TemporaryDirectory(dir=dest) as t:
        path = Path(t)
        model = (base / "Protocol.tla").read_bytes()
        (path / "Protocol.tla").write_bytes(model)
        (path / "Trace.tla").write_text(scenario(actions, prop))
        (path / "Trace.cfg").write_text(cfg)
        p = invoke(t, "Trace", True)
        hit = detects(p.stdout, index)
        if not hit or p.returncode == 0:
            raise ValueError(key)
        positions = [int(n) for n in re.findall(r"^/\\ pos = (\d+)", p.stdout, re.M)]
        if not positions or positions[0] != 0 or positions != sorted(set(positions)):
            raise ValueError(key)
        reduced = [actions[i] for i in positions]
        if index == 15:
            if "Stuttering" not in p.stdout:
                raise ValueError(key)
            reduced.append("Stuttering")
        return dict(
            property=prop,
            actions=actions,
            reduced=reduced,
            category="model",
            model=hashlib.sha256(model).hexdigest(),
        )


if __name__ == "__main__":
    cases = json.loads((dest.parent / "model-cases.json").read_text())
    results = {}
    for i in range(1, 16):
        name = mutant_name(i)
        results[name] = run_case(i, cases[name]["actions"])
        print(name, len(results[name]["reduced"]), flush=True)
    (dest.parent / "trace-replay.json").write_text(json.dumps(results, indent=2))
