"""切換後檢查歷程、持有權及取票順序。 / Check history, ownership and ticket order after a move."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from itertools import product
import sys, json

base = Path(__file__).resolve().parent
sys.path.insert(0, str(base / "code"))
from v37 import Coordinator, SQLite
from rows37 import RowSQLite
from fifo37 import Queued
from move37 import move
from history37 import verify, replay


def run(root, mode, source, target, cls):
    first = cls.create(root / "gate", "ledger", source(root / "source", mode))
    assert first.request("a", "revoke", "x")["outcome"] == "COMMITTED"
    current = move(first, target(root / "target", mode), root / "out")
    assert current.request("a", "revoke", "x")["version"] == 1
    assert first.request("stale", "revoke", "s")["decision"] == "BLOCK"
    if cls is Queued:
        assert current.ticket == 1 and first.ticket == 2
        assert current.queue.issued.value == 3
    ready = Barrier(4)

    def writer(i):
        owner = type(current)(current.root, current.key, current.store)
        ready.wait(timeout=5)
        reply = owner.request(str(i), "revoke", str(i))
        assert reply["outcome"] == "COMMITTED"
        return str(i), getattr(owner, "ticket", None)

    with ThreadPoolExecutor(4) as pool:
        tickets = dict(pool.map(writer, range(4)))
    rows = current.attempts()
    order = [tickets[r["operation_id"]] for r in rows[2:]]
    assert order == (list(range(3, 7)) if cls is Queued else [None] * 4)
    assert len(rows) == 6 and current.attempt_page()[0] == rows
    assert verify(rows) == replay(rows) == "PASS"
    assert len(current.view()["audit"]) == len(current.view()["receipts"]) == 5
    assert current.view()["generation"] == 2 and not current.unresolved()
    return dict(
        mode=mode,
        source=source.__name__,
        target=target.__name__,
        scheduler=cls.__name__,
        tickets=order,
        verify="PASS",
        replay="PASS",
        stale="BLOCK",
        audit=5,
    )


if __name__ == "__main__":
    stores = [SQLite, RowSQLite]
    cases = []
    for cfg in product(("WAL", "DELETE"), stores, stores, (Queued, Coordinator)):
        with TemporaryDirectory() as tmp:
            cases.append(run(Path(tmp), *cfg))
    (base / "evidence/cutover_matrix.json").write_text(json.dumps(cases, indent=2))
    print(len(cases))
