import unittest, tempfile, uuid, json
from pathlib import Path
from hypothesis import settings, given, strategies as st
from machine import need, encode
from pg37 import Postgres
from history37 import verify, history
from v37 import Coordinator, SQLite
from test37 import lose


class Differential(unittest.TestCase):
    @settings(max_examples=12, derandomize=True, deadline=None)
    @given(
        st.lists(
            st.tuples(
                st.integers(1, 4),
                st.sampled_from(["revoke", "interrupt", "apply"]),
                st.sampled_from(["a", "b"]),
                st.sampled_from(
                    ["pending", "written", "committed", "finished", "none"]
                ),
            ),
            min_size=4,
            max_size=10,
        )
    )
    def test_random(self, steps):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = uuid.uuid4().hex
            all_stores = [
                SQLite(root / "a"),
                SQLite(root / "b", "WAL"),
                Postgres(),
                Postgres("READ COMMITTED"),
            ]
            traces = []
            for index, store in enumerate(all_stores):
                ledger = key + str(index)
                g = Coordinator.create(root / str(index), ledger, store)
                trace = []
                seen = {}
                for i, method, value, stage in steps:
                    op = str(i)
                    arg = (
                        value
                        if method == "revoke"
                        else {}
                        if method == "apply"
                        else None
                    )
                    r = g.submit(op, method, arg, hook=lose(stage))
                    state = g.recover()
                    final = g.submit(op, method, arg)
                    prior = seen.setdefault(op, (method, arg))
                    if prior != (method, arg):
                        self.assertEqual(final["outcome"], "CONFLICT")
                    else:
                        self.assertEqual(final["outcome"], "COMMITTED")
                        self.assertEqual(
                            final["decision"], "OK" if method == "revoke" else "BLOCK"
                        )
                    trace.append((r, state, final))
                d = g.view()
                self.assertEqual(len(d["audit"]), len(seen))
                traces.append(
                    encode([trace, d["revoked"], d["revision"], d["generation"]])
                )
            self.assertEqual(len(set(traces)), 1)

    def test_histories(self):
        out = Path(__file__).resolve().parent.parent / "evidence"
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            rows = []
            for i, store in enumerate(
                [
                    SQLite(folder / "one"),
                    SQLite(folder / "two", "WAL"),
                    Postgres(),
                    Postgres("READ COMMITTED"),
                ]
            ):
                root = folder / str(i)
                root.mkdir()
                rows += history(root, store, uuid.uuid4().hex)
            need(verify(rows) == "PASS")
            (out / "histories.json").write_text(json.dumps(rows, indent=2))
