"""隔離的合成資料庫故障。 / Isolated synthetic database faults."""

import unittest, uuid, tempfile, sqlite3
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import psycopg
from contextlib import closing
from v37 import Coordinator, SQLite
from pg37 import Postgres
from test37 import lose


class Probe(Postgres):
    fault = None

    def connect(self):
        db = super().connect()
        self.session = db
        return db


class Faults(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        self.pg = Probe()
        self.g = Coordinator.create(self.root / "gate", uuid.uuid4().hex, self.pg)

    def test_f01(self):
        self.pg.path = self.root / "absent"
        self.assertEqual(self.g.request("op", "revoke", "a")["outcome"], "UNKNOWN")

    def test_f02(self):
        self.assertEqual(
            self.g.submit("op", "revoke", "a", hook=lose("before"))["outcome"],
            "UNKNOWN",
        )
        self.assertEqual(self.g.recover()["outcome"], "NOT_COMMITTED")
        self.assertEqual(self.g.view()["audit"], [])

    def exercise(self, stage, action):
        def hook(point):
            if point == stage:
                action(self.pg.session)

        self.assertEqual(
            self.g.submit("op", "revoke", "a", hook=hook)["outcome"], "UNKNOWN"
        )
        check = self.g.recover()
        if check.get("error_type") == "SerializationFailure":
            self.assertEqual(self.g.request("op", "revoke", "a")["outcome"], "PENDING")
            check = self.g.recover()
        outcome = check["outcome"]
        self.assertIn(outcome, ["COMMITTED", "NOT_COMMITTED"])
        self.assertEqual(self.g.request("op", "revoke", "a")["result"], "REVOKED")
        self.assertEqual(len(self.g.view()["audit"]), 1)
        return outcome

    def test_f03(self):
        self.assertEqual(
            self.exercise("pending", lambda db: db.close()), "NOT_COMMITTED"
        )

    def test_f04(self):
        def drop(db):
            db.pgconn.send_query(b"COMMIT")
            db.pgconn.flush()
            db.close()
            raise ConnectionError()

        self.exercise("written", drop)

    def test_f05(self):
        self.exercise("committed", lambda db: lose("x")("x"))

    def test_f06(self):
        def terminate(db):
            with Postgres().connect() as supervisor:
                self.assertTrue(
                    supervisor.execute(
                        "SELECT pg_terminate_backend(%s,1000)", (db.info.backend_pid,)
                    ).fetchone()[0]
                )

        self.assertEqual(self.exercise("pending", terminate), "NOT_COMMITTED")

    def test_f09(self):
        def quota(db):
            db.execute("DO $$ BEGIN RAISE EXCEPTION USING ERRCODE='53100'; END $$")

        self.assertEqual(self.exercise("written", quota), "NOT_COMMITTED")

    def test_f09_sqlite(self):
        path = self.root / "store"

        class Limited(SQLite):
            def locked(self, key):
                return super().locked(key)

        g = Coordinator.create(self.root / "other", "key", Limited(path))
        with closing(sqlite3.connect(path)) as db:
            db.execute(
                "CREATE TRIGGER quota BEFORE UPDATE ON ledgers BEGIN SELECT RAISE(ABORT,'quota'); END"
            )
            self.assertEqual(g.submit("op", "revoke", "v")["outcome"], "UNKNOWN")
            db.execute("DROP TRIGGER quota")
        self.assertEqual(g.recover()["outcome"], "NOT_COMMITTED")

    def test_f10_serialization(self):
        with self.pg.connect() as a:
            a.execute("SELECT body FROM ledgers WHERE id=%s", (self.g.key,))
            with self.pg.connect() as b:
                b.execute("UPDATE ledgers SET body=body WHERE id=%s", (self.g.key,))
            with self.assertRaises(psycopg.errors.SerializationFailure):
                a.execute("UPDATE ledgers SET body=body WHERE id=%s", (self.g.key,))

    def test_f10_deadlock(self):
        other = uuid.uuid4().hex
        Coordinator.create(self.root / "b", other, self.pg)
        barrier = Barrier(2, timeout=4)

        def contend(first, second):
            try:
                with Postgres("READ COMMITTED").connect() as db:
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute(
                        "SELECT body FROM ledgers WHERE id=%s FOR UPDATE", (first,)
                    )
                    barrier.wait()
                    db.execute(
                        "SELECT body FROM ledgers WHERE id=%s FOR UPDATE", (second,)
                    )
                return "OK"
            except psycopg.errors.DeadlockDetected:
                return "DEADLOCK"

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(
                list(pool.map(contend, [other, self.g.key], [self.g.key, other])),
                ["DEADLOCK", "OK"],
            )

    def test_f11(self):
        with self.pg.connect() as db:
            db.execute("UPDATE ledgers SET body='{}' WHERE id=%s", (self.g.key,))
        self.assertEqual(self.g.recover()["outcome"], "UNKNOWN")

    def test_f12(self):
        self.g.submit("op", "revoke", "x", hook=lose("committed"))
        self.assertEqual(self.g.recover(lose("fenced"))["outcome"], "UNKNOWN")
        self.assertEqual(self.g.recover()["outcome"], "COMMITTED")

    def test_retry(self):
        attempts = []

        def inject(point):
            if point == "written" and not attempts:
                attempts.append(point)
                self.pg.session.execute(
                    "DO $$ BEGIN RAISE EXCEPTION USING ERRCODE='40001'; END $$"
                )

        self.assertEqual(
            self.g.request("op", "revoke", "a", hook=inject)["outcome"], "COMMITTED"
        )
        self.assertEqual(len(self.g.view()["audit"]), 1)
        self.assertEqual(
            [e["transaction_outcome"] for e in self.g.attempts()],
            ["RECONCILE", "COMMITTED"],
        )
        self.assertEqual(self.g.history()[0]["outcome"], "NOT_COMMITTED")

    def test_deadlock_retry(self):
        def inject(point):
            if point == "written" and self.g.attempts()[-1]["generation"] == 1:
                self.pg.session.execute(
                    "DO $$ BEGIN RAISE EXCEPTION USING ERRCODE='40P01'; END $$"
                )

        self.assertEqual(
            self.g.request("a", "revoke", "x", hook=inject)["outcome"], "COMMITTED"
        )
        self.assertEqual(len(self.g.view()["receipts"]), 1)
        self.assertEqual(self.g.history()[0]["outcome"], "NOT_COMMITTED")

    def test_real_serializable_retry(self):
        other = uuid.uuid4().hex
        Coordinator.create(self.root / "other", other, self.pg)
        called = []

        def conflict(point):
            if point == "written" and not called:
                called.append(True)
                with Postgres().connect() as db:
                    db.execute("UPDATE ledgers SET body=body WHERE id=%s", (other,))
                self.pg.session.execute(
                    "UPDATE ledgers SET body=body WHERE id=%s", (other,)
                )

        g = self.g
        self.assertEqual(
            g.request("a", "revoke", "x", hook=conflict)["outcome"], "COMMITTED"
        )
        self.assertEqual(
            [r["transaction_outcome"] for r in g.attempts()], ["RECONCILE", "COMMITTED"]
        )
        self.assertEqual(g.history()[0]["outcome"], "NOT_COMMITTED")
        self.assertEqual(len(g.view()["audit"]), 1)

    def test_late_commit(self):
        from concurrent.futures import ThreadPoolExecutor

        with self.pg.connect() as db:
            db.execute("SELECT body FROM ledgers WHERE id=%s FOR UPDATE", (self.g.key,))
            with ThreadPoolExecutor(1) as pool:
                result = pool.submit(self.g.submit, "old", "revoke", "x", generation=1)
                other = Coordinator.create(
                    self.root / "second", uuid.uuid4().hex, Postgres()
                )
                self.assertEqual(
                    other.request("independent", "revoke", "z")["outcome"], "COMMITTED"
                )
                self.assertEqual(result.result(timeout=5)["outcome"], "RECONCILE")
        self.assertEqual(self.g.recover()["outcome"], "NOT_COMMITTED")
        self.assertEqual(
            self.g.submit("old", "revoke", "x", generation=1)["outcome"], "STALE"
        )
        self.assertEqual(self.g.view()["audit"], [])

    def test_coordinator_deadlock(self):
        from history37 import replay

        a, b = self.g, Coordinator.create(self.root / "b", uuid.uuid4().hex, Probe())
        barrier = Barrier(2, timeout=4)

        def transact(g, other):
            first = True

            def contend(point):
                nonlocal first
                if point == "written" and first:
                    first = False
                    db = g.store.session
                    db.execute("SET LOCAL lock_timeout='3s'")
                    db.execute("SET LOCAL deadlock_timeout='150ms'")
                    barrier.wait()
                    db.execute(
                        "SELECT body FROM ledgers WHERE id=%s FOR UPDATE", (other.key,)
                    )

            return g.request("a", "revoke", "x", hook=contend)["outcome"]

        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(
                list(pool.map(transact, [a, b], [b, a])), ["COMMITTED", "COMMITTED"]
            )
        attempts = a.attempts() + b.attempts()
        self.assertEqual(
            [
                r.get("sqlstate")
                for r in attempts
                if r["transaction_outcome"] == "RECONCILE"
            ],
            ["40P01"],
        )
        self.assertEqual(
            [r["outcome"] for r in a.history() + b.history()], ["NOT_COMMITTED"]
        )
        for g in (a, b):
            self.assertEqual(len(g.view()["audit"]), 1)
            self.assertEqual(len(g.view()["receipts"]), 1)
        self.assertEqual(replay(attempts), "PASS")
        from test_acceptance37 import evidence

        evidence("deadlock", attempts)

    def test_temp_quota(self):
        states = []

        def exhaust(db):
            db.execute("SET LOCAL work_mem='64kB'")
            db.execute("SET LOCAL temp_file_limit=0")
            try:
                db.execute("SELECT n FROM generate_series(1,8192) n ORDER BY n DESC")
            except psycopg.Error as exc:
                states.append(exc.sqlstate)
                raise

        self.assertEqual(self.exercise("written", exhaust), "NOT_COMMITTED")
        self.assertEqual(states, ["53400"])
        self.assertEqual(self.g.history()[0]["sqlstate"], "53400")
