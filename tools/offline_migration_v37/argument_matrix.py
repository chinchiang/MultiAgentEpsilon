"""受理後跨執行緒修改參數。 / Cross-thread argument edits after admission."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import json, sys

base = Path(__file__).resolve().parent
sys.path.insert(0, str(base / "code"))
from v37 import SQLite, Coordinator
from rows37 import RowSQLite
from fifo37 import Queued
from history37 import verify, replay


def run(root, cls, store, mode, entry):
    gate = cls.create(root / "gate", "ledger", store(root / "db", mode))
    admitted, edited = Event(), Event()
    source = {"items": ["first"]}

    def stop(stage):
        if stage == "admitted":
            admitted.set()
            assert edited.wait(5)
        if stage == "committed":
            raise ConnectionError

    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(getattr(gate, entry), "a", "revoke", source, hook=stop)
        assert admitted.wait(5)
        source["items"].append("second")
        edited.set()
        assert future.result(timeout=8)["outcome"] == "UNKNOWN"
    reopened = cls(gate.root, gate.key, gate.store)
    assert reopened.recover()["outcome"] == "COMMITTED"
    retry = reopened.submit if entry == "request" else reopened.request
    assert retry("a", "revoke", {"items": ["first"]})["outcome"] == "COMMITTED"
    assert retry("a", "revoke", source)["outcome"] == "CONFLICT"
    assert len(reopened.view()["audit"]) == 1
    assert verify(reopened.attempts()) == replay(reopened.attempts()) == "PASS"
    return dict(
        scheduler=cls.__name__,
        store=store.__name__,
        mode=mode,
        entry=entry,
        audit=1,
        verify="PASS",
        replay="PASS",
    )


if __name__ == "__main__":
    cases = []
    for cls in (Coordinator, Queued):
        for store in (SQLite, RowSQLite):
            for mode in ("WAL", "DELETE"):
                for entry in ("submit", "request"):
                    with TemporaryDirectory() as tmp:
                        cases.append(run(Path(tmp), cls, store, mode, entry))
    (base / "evidence/argument_matrix.json").write_text(json.dumps(cases, indent=2))
    print(len(cases))
