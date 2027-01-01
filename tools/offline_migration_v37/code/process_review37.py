"""另一程序在首筆回覆前重送並嘗試切換。 / A second process retries and requests cutover before the first reply."""

import json, sys, subprocess, tempfile
from pathlib import Path
from machine import Refused, need
from move37 import move
from rows37 import RowSQLite
from v37 import Coordinator


def peer(root, mode):
    g = Coordinator(root / "gate", "ledger", RowSQLite(root / "db", mode))
    need(g.request("same", "revoke", "x")["outcome"] == "COMMITTED")
    try:
        move(g, RowSQLite(root / "next", mode), root / "early")
    except Refused:
        return
    raise AssertionError


def before_reply(g, op, action):
    finished = False

    def observe(point):
        nonlocal finished
        if point == "reply":
            action()
            finished = True

    reply = g.request(op, "revoke", "x", hook=observe)
    need(finished)
    return reply


def trial(root, mode):
    g = Coordinator.create(root / "gate", "ledger", RowSQLite(root / "db", mode))

    def retry():
        subprocess.run(
            [sys.executable, __file__, str(root), mode], check=True, timeout=15
        )

    reply = before_reply(g, "same", retry)
    need(reply["outcome"] == "COMMITTED")
    new = move(g, RowSQLite(root / "next", mode), root / "after")
    need([a["transaction_outcome"] for a in new.attempts()] == ["COMMITTED"] * 2)
    need(len(new.view()["audit"]) == 1)
    return dict(replies=2, effects=1, early_cutover="BLOCK", after="PASS")


if __name__ == "__main__":
    if len(sys.argv) == 3:
        peer(Path(sys.argv[1]), sys.argv[2])
    else:
        results = {}
        for mode in ("DELETE", "WAL"):
            with tempfile.TemporaryDirectory() as d:
                results[mode] = trial(Path(d), mode)
        print(results)
        (Path(__file__).resolve().parent.parent / "evidence/process.json").write_text(
            json.dumps(results, indent=2)
        )
