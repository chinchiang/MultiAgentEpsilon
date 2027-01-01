"""有界規約與反例。 / Bounded specifications and counterexamples."""

import sys, subprocess, re, tempfile, json, hashlib, os
from pathlib import Path

base = Path(__file__).resolve().parent
dest = base.parents[1] / "evidence/tlc"


def invoke(t, module, allow_deadlock):
    return subprocess.run(
        [
            os.environ["J"],
            "-Xmx448m",
            "-XX:+UseSerialGC",
            "-XX:ActiveProcessorCount=1",
            "-cp",
            str(base.parents[1] / "tools/tla2tools.jar"),
            "tlc2.TLC",
            "-workers",
            "1",
            *(["-deadlock"] if allow_deadlock else []),
            "-seed",
            "37",
            "-noGenerateSpecTE",
            module,
        ],
        cwd=t,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=180,
    )


def detects(output, index):
    if index == 15:
        return bool(re.search(r"Temporal propert(?:y|ies) L02 .*violated", output))
    return f"Invariant S{index:02} is violated" in output


def mutant_name(index):
    return f"M7-F{3 if index == 10 else 1}-X{index}"


def trial(m, f, mut):
    n, k, i, b = [(2, 1, 2, 1), (3, 1, 3, 2), (3, 2, 3, 2)][f - 1]
    name = f"M{m}-F{f}-X{mut}"
    cfg = "SPECIFICATION Spec\nCONSTANTS\n" + "".join(
        f"{k} = {v}\n" for k, v in dict(N=n, K=k, I=i, Limit=b, M=m, Mutant=mut).items()
    )
    cfg += "INVARIANTS " + " ".join(f"S{i:02}" for i in range(1, 15)) + "\n"
    if mut in (0, 15):
        cfg += "PROPERTIES " + " ".join(f"L{i:02}" for i in range(1, 7)) + "\n"
    module = "Protocol"
    if m == 8:
        module = "Race"
        name = f"Race-F{f}"
        cfg = cfg.split("M =")[0] + "INVARIANT Safe\nPROPERTY Live\n"
    (dest / (name + ".cfg")).write_text(cfg)
    with tempfile.TemporaryDirectory(dir=dest) as t:
        path = Path(t)
        model = (base / (module + ".tla")).read_bytes()
        (path / (module + ".tla")).write_bytes(model)
        (path / (module + ".cfg")).write_text(cfg)
        p = invoke(t, module, mut == 15)
        output = p.stdout
        count = re.findall(r"([0-9,]+) distinct states", output)
        violated = re.findall(r"Invariant (S\d+) is violated", output)
        ok = (
            (p.returncode == 0 and "No error has been found" in output)
            if not mut
            else p.returncode != 0 and detects(output, mut)
        )
        result = dict(
            test=name,
            success=bool(ok),
            states=int(count[-1].replace(",", "")) if count else 0,
            violation=violated,
            sha256=hashlib.sha256(model).hexdigest(),
        )
        if mut and ok:
            actions = re.findall(r"^State \d+: <?([A-Za-z]+)", output, re.M)
            if not actions or actions[0] != "Initial":
                raise ValueError
            record = dict(
                actions=actions, category="model", property=violated or ["L02"], seed=37
            )
            (dest / (name + ".trace")).write_text(json.dumps(record))
        (dest / (name + ".json")).write_text(json.dumps(result))
        print(result, flush=True)
        if not ok:
            raise SystemExit(1)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        trial(*map(int, sys.argv[1:]))
    else:
        for x in range(1, 16):
            trial(7, 3 if x == 10 else 1, x)
        for f in [1, 2, 3]:
            for m in range(1, 9):
                trial(m, f, 0)
