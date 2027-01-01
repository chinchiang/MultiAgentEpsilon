"""同機票號交接與交易核對。 / Local ticket handover and reconciliation."""

import multiprocessing as mp
import os
import sqlite3
from contextlib import closing
from threading import Timer
import time
import unittest
from fifo37 import Tickets, Queued
from pathlib import Path
from tempfile import TemporaryDirectory
from v37 import SQLite
from rows37 import RowSQLite


def lose_head(queue):
    with queue.turn(2):
        os._exit(37)


class Handover(unittest.TestCase):
    def setUp(self):
        self.ctx = mp.get_context("spawn")
        self.queue = Tickets(self.ctx)

    def test_expired_budget_does_not_enter_turn(self):
        with self.assertRaises(BlockingIOError):
            with self.queue.turn(0):
                self.fail("expired ticket admitted")
        with self.queue.turn(1) as (ticket, _):
            self.assertEqual(ticket, 0)

    def test_exited_head_releases_next(self):
        child = self.ctx.Process(target=lose_head, args=(self.queue,))
        child.start()
        child.join(5)
        self.assertEqual(child.exitcode, 37)
        with self.queue.turn(0.5) as (ticket, _):
            self.assertEqual(ticket, 1)

    def test_timeout_does_not_revoke_live_head(self):
        with self.queue.turn(1) as (head, _):
            with self.assertRaises(BlockingIOError):
                with self.queue.turn(0.03):
                    self.fail("live head skipped")
            self.assertEqual(self.queue.serving.value, head)
        with self.queue.turn(0.5) as (ticket, _):
            self.assertEqual(ticket, 2)

    def test_dead_waiter_does_not_reorder_survivors(self):
        with self.queue.turn(1):
            waiter = self.ctx.Process(target=lose_waiter, args=(self.queue,))
            waiter.start()
            waiter.join(5)
            self.assertEqual(waiter.exitcode, 38)
            self.assertEqual(self.queue.issued.value, 2)
            self.assertEqual(self.queue.serving.value, 0)
            children = []
            for expected in [3, 4]:
                worker = self.ctx.Process(target=serve, args=(self.queue, expected - 1))
                worker.start()
                children.append(worker)
                limit = time.monotonic() + 3
                while self.queue.issued.value < expected and time.monotonic() < limit:
                    time.sleep(0.005)
                self.assertEqual(self.queue.issued.value, expected)
        for child in children:
            child.join(6)
            self.assertEqual(child.exitcode, 0)
        self.assertEqual(self.queue.serving.value, 4)


def lose_waiter(queue):
    from threading import Thread

    def leave():
        while queue.issued.value < 2:
            time.sleep(0.005)
        os._exit(38)

    Thread(target=leave, daemon=True).start()
    with queue.turn(2):
        os._exit(1)


def serve(queue, expected):
    with queue.turn(2) as (number, _):
        if number != expected or queue.serving.value != expected:
            raise AssertionError


def interrupt_request(root, store, stage):
    g = Queued(root, "ledger", store)

    def hook(point):
        if point == stage:
            os._exit(39)

    g.request("lost", "revoke", "x", hook=hook)


class Transaction(unittest.TestCase):
    def test_reopen_without_inherited_queue(self):
        with TemporaryDirectory() as t:
            root = Path(t)
            store = SQLite(root / "biz")
            g = Queued.create(root / "gate", "ledger", store)
            self.assertEqual(g.request("one", "revoke", "x")["outcome"], "COMMITTED")
            other = Queued(g.root, g.key, store)
            self.assertEqual(
                other.request("two", "revoke", "y")["outcome"], "COMMITTED"
            )
            self.assertEqual([g.ticket, other.ticket], [0, 1])

    def crash(self, root, store, stage):
        g = Queued.create(root / "gate", "ledger", store)
        child = mp.get_context("spawn").Process(
            target=interrupt_request, args=(g.root, store, stage)
        )
        child.start()
        child.join(6)
        if child.is_alive():
            child.kill()
            child.join()
        self.assertEqual(child.exitcode, 39)
        return Queued(g.root, g.key, store)

    def test_reconcile_and_replay(self):
        for factory, mode in [(SQLite, "DELETE"), (RowSQLite, "WAL")]:
            for stage, outcome in [
                ("written", "NOT_COMMITTED"),
                ("committed", "COMMITTED"),
            ]:
                with self.subTest(mode=mode, stage=stage), TemporaryDirectory() as t:
                    root = Path(t)
                    g = self.crash(root, factory(root / "biz", mode), stage)
                    self.assertEqual(
                        g.request("other", "revoke", "z", budget=0.5)["outcome"],
                        "PENDING",
                    )
                    self.assertIsNone(g.attempts()[0]["response_ns"])
                    self.assertEqual(g.recover()["outcome"], outcome)
                    self.assertEqual(
                        g.attempts()[0]["recovery_reference"]["outcome"], outcome
                    )
                    self.assertEqual(
                        g.request("lost", "revoke", "x")["outcome"], "COMMITTED"
                    )
                    self.assertEqual(
                        g.request("lost", "revoke", "y")["outcome"], "CONFLICT"
                    )
                    self.assertEqual(len(g.view()["audit"]), 1)
                    self.assertFalse(g.unresolved())

    def test_unknown_blocks_writes(self):
        with TemporaryDirectory() as t:
            root = Path(t)
            store = SQLite(root / "biz")
            g = self.crash(root, store, "committed")
            hidden = store.path.rename(root / "hidden")
            self.assertEqual(g.recover()["outcome"], "UNKNOWN")
            self.assertEqual(g.request("other", "revoke", "z")["outcome"], "PENDING")
            hidden.rename(store.path)
            self.assertEqual(g.recover()["outcome"], "COMMITTED")
            self.assertEqual(g.request("lost", "revoke", "x")["outcome"], "COMMITTED")
            self.assertEqual(len(g.view()["audit"]), 1)

    def test_live_head_returns_busy(self):
        with TemporaryDirectory() as t:
            root = Path(t)
            g = Queued.create(root / "gate", "ledger", SQLite(root / "biz"))
            with g.queue.turn(1):
                self.assertEqual(
                    g.request("one", "revoke", "x", budget=0.03)["outcome"], "BUSY"
                )
                self.assertEqual(g.attempts()[0]["transaction_outcome"], "BUSY")
            self.assertEqual(g.request("one", "revoke", "x")["outcome"], "COMMITTED")

    def test_cleanup_contention_preserves_commit(self):

        with TemporaryDirectory() as t:
            root = Path(t)
            g = Queued.create(root / "gate", "ledger", SQLite(root / "biz"))
            with closing(g.queue.connect()) as holder:

                def hold(point):
                    if point == "committed":
                        holder.execute("BEGIN IMMEDIATE")

                reply = g.request("one", "revoke", "x", hook=hold, budget=0.1)
                self.assertEqual(reply["outcome"], "COMMITTED")
                self.assertEqual(g.attempts()[0]["transaction_outcome"], "COMMITTED")
            self.assertEqual(g.recover()["outcome"], "READY")
            self.assertEqual(g.request("one", "revoke", "x")["outcome"], "COMMITTED")
            self.assertEqual(len(g.view()["audit"]), 1)
            self.assertEqual(g.queue.issued.value, g.queue.serving.value)

    def test_reservation_contention_records_busy(self):

        with TemporaryDirectory() as t:
            root = Path(t)
            g = Queued.create(root / "gate", "ledger", SQLite(root / "biz"))
            with closing(g.queue.connect()) as holder:
                holder.execute("BEGIN IMMEDIATE")
                self.assertEqual(
                    g.request("one", "revoke", "x", budget=0.03)["outcome"], "BUSY"
                )
            self.assertEqual(
                [(a["operation_id"], a["transaction_outcome"]) for a in g.attempts()],
                [("one", "BUSY")],
            )
            self.assertEqual(g.view()["audit"], [])
            self.assertEqual(g.request("one", "revoke", "x")["outcome"], "COMMITTED")

    def test_cold_open_obeys_deadline(self):

        with TemporaryDirectory() as t:
            root = Path(t)
            g = Queued.create(root / "gate", "ledger", SQLite(root / "biz"))
            other = Queued(g.root, g.key, g.store)
            with closing(
                sqlite3.connect(g.queue.path / "order", check_same_thread=False)
            ) as holder:
                holder.execute("BEGIN EXCLUSIVE")
                release = Timer(0.4, holder.rollback)
                release.start()
                try:
                    start = time.monotonic()
                    reply = other.request("late", "revoke", "x", budget=0.025)
                    elapsed = time.monotonic() - start
                finally:
                    release.cancel()
                    release.join()
            self.assertEqual(reply["outcome"], "BUSY")
            self.assertLess(elapsed, 0.3)
            self.assertEqual(other.view()["audit"], [])
            self.assertEqual(other.attempts()[0]["transaction_outcome"], "BUSY")

    def test_deadline_before_business_execution(self):
        with TemporaryDirectory() as t:
            root = Path(t)
            g = Queued.create(root / "gate", "ledger", SQLite(root / "biz"))

            def stall(point):
                if point == "before":
                    time.sleep(0.15)

            self.assertEqual(
                g.request("late", "revoke", "x", budget=0.1, hook=stall)["outcome"],
                "BUSY",
            )
            self.assertEqual(g.view()["audit"], [])
            self.assertFalse(g.unresolved())
            self.assertEqual(g.request("late", "revoke", "x")["outcome"], "COMMITTED")
