"""重現舊版漏記的簽署提交。 / Reproduce missing signed commits from the earlier coordinator."""

import importlib.util
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

base = Path(__file__).resolve().parent
sys.path.insert(0, str(base / "code"))
from history37 import verify, replay
from signed37 import Witness
from v37 import SQLite
from rows37 import RowSQLite
from machine import Refused
from move37 import export

spec = importlib.util.spec_from_file_location("old", base / "before/v37.py")
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)


def run(root, route, store, missing):
    with Witness(root, route) as w:
        g = w.start(store(root / "db"))
        earlier = w.attach(old.Coordinator(g.root, g.key, g.store))

        def send(op, method, arg, now):
            if method == missing:
                assert earlier.submit(op, method, arg, now=now)["decision"] == "OK"
            return g.request(op, method, arg, now=now)

        q = send("a", "challenge", "enter", 1001)["result"]
        assert send("b", "apply", w.sign(g, q), 1003)["decision"] == "OK"
        rows = g.attempts()
        assert len(rows) == 2
        assert verify(rows) == replay(rows) == "FAIL"
        try:
            export(g, root / "out")
        except Refused:
            return dict(
                route=route,
                store=store.__name__,
                missing=missing,
                verify="FAIL",
                replay="FAIL",
                export="BLOCK",
            )
        raise AssertionError


if __name__ == "__main__":
    results = []
    for route in ("ORIGINAL", "EXTERNAL"):
        for store in (SQLite, RowSQLite):
            for method in ("challenge", "apply"):
                with TemporaryDirectory() as tmp:
                    results.append(run(Path(tmp), route, store, method))
    (base / "evidence/signed_retry.json").write_text(json.dumps(results, indent=2))
    print(len(results))
