"""跨排程方式與儲存格式的程序退出驗證。 / Process exits across schedulers and storage layouts."""

import multiprocessing as mp
from pathlib import Path
import sys, json
from tempfile import TemporaryDirectory

base = Path(__file__).resolve().parent
sys.path.insert(0, str(base / "code"))
import os
from history37 import replay, verify
from rows37 import RowSQLite
from v37 import SQLite, Coordinator
from fifo37 import Queued


def crash(g, point, entry):
    def stop(stage):
        if stage == point:
            os._exit(37)

    getattr(g, entry)("a", "revoke", "x", hook=stop)


def run(root, cls, factory, mode, point, entry):
    g = cls.create(root / "gate", "ledger", factory(root / "db", mode))
    child = mp.get_context("spawn").Process(target=crash, args=(g, point, entry))
    child.start()
    child.join(8)
    if child.is_alive():
        child.kill()
        child.join()
    assert child.exitcode == 37
    g = cls(g.root, g.key, g.store)
    closed = point == "reply"
    assert (g.attempts()[0]["response_ns"] is not None) == closed
    if not closed:
        assert g.request("next", "revoke", "z")["outcome"] == "PENDING"
    outcome = g.recover()["outcome"]
    assert (
        outcome
        == {
            "admitted": "NOT_COMMITTED",
            "written": "NOT_COMMITTED",
            "committed": "COMMITTED",
            "reply": "READY",
        }[point]
    )
    assert bool(g.unresolved()) == (outcome == "NOT_COMMITTED")
    retry = g.submit if entry == "request" else g.request
    assert retry("a", "revoke", "y")["outcome"] == "CONFLICT"
    assert retry("a", "revoke", "x")["outcome"] == "COMMITTED"
    assert not g.unresolved() and len(g.view()["audit"]) == 1
    rows = g.attempts()
    assert verify(rows) == replay(rows) == "PASS"
    return dict(
        entry=entry,
        scheduler=cls.__name__,
        store=factory.__name__,
        mode=mode,
        point=point,
        recovery=outcome,
        audit=1,
        verify="PASS",
        replay="PASS",
    )


if __name__ == "__main__":
    results = []
    for cls in (Coordinator, Queued):
        for store in (SQLite, RowSQLite):
            for mode in ("DELETE", "WAL"):
                for point in ("admitted", "written", "committed", "reply"):
                    for entry in ("submit", "request"):
                        with TemporaryDirectory() as t:
                            results.append(run(Path(t), cls, store, mode, point, entry))
    print(len(results))
    (base / "evidence/matrix.json").write_text(json.dumps(results, indent=2))
