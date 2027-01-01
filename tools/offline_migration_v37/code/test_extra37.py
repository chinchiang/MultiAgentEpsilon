"""程序中斷與歷程反例。 / Process losses and history counterexamples."""

import multiprocessing as mp, os, tempfile, unittest, sqlite3, json
from pathlib import Path
from contextlib import closing
from v37 import SQLite, Coordinator
from test37 import lose
from history37 import history, verify, minimize, replay


def crash(g, point):
    def stop(where):
        if where == point:
            os._exit(37)

    g.request("a", "revoke", "x", hook=stop)


class Extra(unittest.TestCase):
    def test_process(self):
        for mode in ["DELETE", "WAL"]:
            for point in ["before", "written", "committed"]:
                with (
                    self.subTest(mode=mode, point=point),
                    tempfile.TemporaryDirectory() as d,
                ):
                    root = Path(d)
                    store = SQLite(root / "db", mode)
                    g = Coordinator.create(root / "gate", "x", store)
                    worker = mp.get_context("spawn").Process(
                        target=crash, args=(g, point)
                    )
                    worker.start()
                    worker.join(8)
                    if worker.is_alive():
                        worker.kill()
                        worker.join()
                    self.assertEqual(worker.exitcode, 37)
                    reboot = Coordinator(g.root, g.key, SQLite(root / "db", mode))
                    self.assertEqual(
                        reboot.request("a", "revoke", "x")["outcome"], "PENDING"
                    )
                    self.assertIsNone(reboot.attempts()[0]["response_ns"])
                    self.assertEqual(
                        reboot.recover()["outcome"],
                        "COMMITTED" if point == "committed" else "NOT_COMMITTED",
                    )
                    self.assertEqual(
                        reboot.request("a", "revoke", "x")["outcome"], "COMMITTED"
                    )
                    self.assertEqual(len(reboot.view()["audit"]), 1)

    def test_full(self):
        for mode in ["DELETE", "WAL"]:
            with tempfile.TemporaryDirectory() as d:
                root = Path(d)
                g = Coordinator.create(root / "gate", "x", SQLite(root / "db", mode))
                with closing(sqlite3.connect(root / "db")) as db:
                    pages = db.execute("PRAGMA page_count").fetchone()[0]
                    db.execute(f"PRAGMA max_page_count={pages}")
                    with self.assertRaises(sqlite3.OperationalError) as err:
                        db.execute("UPDATE ledgers SET body=zeroblob(262144)")
                    self.assertEqual(
                        err.exception.sqlite_errorcode, sqlite3.SQLITE_FULL
                    )
                self.assertEqual(g.view()["audit"], [])
                self.assertEqual(g.request("a", "revoke", "x")["outcome"], "COMMITTED")

    def test_race_recovery(self):
        from concurrent.futures import ThreadPoolExecutor

        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            g = Coordinator.create(root / "gate", "x", SQLite(root / "db"))
            g.submit("a", "revoke", "x", hook=lose("written"))
            with ThreadPoolExecutor(2) as pool:
                self.assertCountEqual(
                    list(pool.map(lambda _: g.recover()["outcome"], range(2))),
                    ["READY", "NOT_COMMITTED"],
                )
            self.assertEqual(len(g.history()), 1)

    def test_counterexample(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            rows = history(root, SQLite(root / "db"), "hist")
            self.assertEqual(replay(rows), "PASS")
            rows[-1]["result"] = "invented"
            small = minimize(rows)
            self.assertEqual(len(small), 1)
            self.assertEqual(verify(small), "FAIL")
            path = Path(__file__).resolve().parent.parent / "evidence/history-case.json"
            path.write_text(
                json.dumps(
                    dict(category="model", injected=True, original=rows, reduced=small)
                )
            )
            self.assertEqual(replay(json.loads(path.read_text())["reduced"]), "FAIL")
