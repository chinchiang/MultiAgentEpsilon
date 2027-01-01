"""定向突變與獨立重跑。 / Targeted mutations with isolated reruns."""

from pathlib import Path
import tempfile, shutil, subprocess, sys, json
from machine import need

cases = [
    ("v37", 'fp == old["fp"]', "True", "test37.Contract.test_lost_reply"),
    ("v37", 'generation != c["generation"]', "False", "test37.Contract.test_fence"),
    (
        "v37",
        'd["generation"] += 1',
        'd["generation"] += 0',
        "test37.Contract.test_fence",
    ),
    (
        "v37",
        'stamp(self.store, d) == c["last"]',
        "True",
        "test_recovery37.Recovery.test_integrity",
    ),
    ("v37", 'hook("before")', "pass", "test_recovery37.Recovery.test_faults"),
    (
        "domain37",
        "authorizes_merge=False",
        "authorizes_merge=True",
        "test37.Contract.test_interrupt",
    ),
    (
        "move37",
        'staged["challenges"].clear()',
        "pass",
        "test_move37.Move.test_roundtrip",
    ),
    (
        "move37",
        'not c["pending"] and not c["intents"]',
        "True",
        "test_move37.Move.test_unresolved",
    ),
    ("history37", "required[i] & todo", "False", "test_history37.Checks.test_realtime"),
    ("history37", "actual != expect", "False", "test_history37.Checks.test_real"),
]
runner = """import unittest,sys
r=unittest.TestResult()
unittest.defaultTestLoader.loadTestsFromName(sys.argv[1]).run(r)
sys.exit(2 if r.testsRun!=1 or r.errors or r.skipped else 11 if r.failures else 0)"""


def check():
    base = Path(__file__).resolve().parent
    result = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for path in base.glob("*.py"):
            shutil.copy(path, root)
        for path in base.glob("*.json"):
            shutil.copy(path, root)
        for mod, old, new, test in cases:
            file = root / (mod + ".py")
            source = file.read_text()
            need(source.count(old) == 1)

            def run():
                return subprocess.run(
                    [sys.executable, "-B", "-c", runner, test],
                    cwd=root,
                    timeout=20,
                    capture_output=True,
                ).returncode

            clean = run()
            file.write_text(source.replace(old, new))
            trials = [run(), run()]
            file.write_text(source)
            result.append(
                dict(
                    module=mod,
                    test=test,
                    clean=clean,
                    trials=trials,
                    killed=clean == 0 and trials == [11, 11],
                )
            )
    (base.parent / "evidence/mutations.json").write_text(json.dumps(result, indent=2))
    need(all(r["killed"] for r in result))


if __name__ == "__main__":
    check()
