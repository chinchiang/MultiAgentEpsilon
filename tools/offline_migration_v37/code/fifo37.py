"""單帳本票號與本機持票鎖。 / Per-ledger tickets and local holder locks."""

from contextlib import closing, contextmanager, ExitStack
import fcntl, os, sqlite3, time
from multiprocessing.util import get_temp_dir
from pathlib import Path
from types import SimpleNamespace
from tempfile import mkdtemp

from machine import need, Refused
from v37 import Coordinator, lock_descriptor, fail


def remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise BlockingIOError
    return left


@contextmanager
def queue_access():
    try:
        yield
    except sqlite3.OperationalError as exc:
        if getattr(exc, "sqlite_errorcode", 0) & 255 == sqlite3.SQLITE_BUSY:
            raise BlockingIOError from exc
        raise


class Tickets:
    def __init__(self, ctx=None, *, root=None, timeout=5):
        self.path = (
            Path(mkdtemp(prefix="tickets-", dir=get_temp_dir()))
            if root is None
            else Path(root) / "tickets37"
        )
        self.path.mkdir(mode=0o700, exist_ok=True)
        with (
            queue_access(),
            closing(sqlite3.connect(self.path / "order", timeout=timeout)) as db,
            db,
        ):
            db.execute(
                "CREATE TABLE IF NOT EXISTS waiting(n INTEGER PRIMARY KEY AUTOINCREMENT,slot INTEGER UNIQUE NOT NULL)"
            )

    def connect(self, timeout=5):
        return sqlite3.connect(
            (self.path / "order").resolve().as_uri() + "?mode=rw",
            uri=True,
            timeout=timeout,
        )

    def _position(self, head):
        with closing(self.connect()) as db:
            first, last = db.execute(
                "SELECT (SELECT min(n)-1 FROM waiting), coalesce((SELECT seq FROM sqlite_sequence WHERE name='waiting'),0)"
            ).fetchone()
        return SimpleNamespace(value=first if head and first is not None else last)

    @property
    def issued(self):
        return self._position(False)

    @property
    def serving(self):
        return self._position(True)

    def _reserve(self, db, stack):
        with db:
            db.execute("BEGIN IMMEDIATE")
            used = {r[0] for r in db.execute("SELECT slot FROM waiting")}
            slot = 0
            while True:
                if slot not in used:
                    fd = stack.enter_context(
                        lock_descriptor(
                            self.path / str(slot),
                            os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW,
                        )
                    )
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        pass
                slot += 1
            return db.execute("INSERT INTO waiting(slot) VALUES(?)", (slot,)).lastrowid

    def _advance(self, db, number):
        row = db.execute("SELECT n,slot FROM waiting ORDER BY n LIMIT 1").fetchone()
        need(row is not None)
        head, slot = row
        need(head <= number)
        if head == number:
            return True
        # 只以核心釋放的鎖確認原持票者已離開。 / Only a released kernel lock proves the prior holder is gone.
        with lock_descriptor(self.path / str(slot), os.O_RDWR | os.O_NOFOLLOW) as fd:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
            with db:
                db.execute("DELETE FROM waiting WHERE n=? AND slot=?", (head, slot))
        return False

    def turn(self, budget):
        return self.turn_until(time.monotonic() + budget)

    @contextmanager
    def turn_until(self, deadline):
        start = time.monotonic_ns()
        with closing(self.connect(remaining(deadline))) as db, ExitStack() as stack:
            with queue_access():
                number = self._reserve(db, stack)
            try:
                with queue_access():
                    while True:
                        db.execute(
                            f"PRAGMA busy_timeout={int(remaining(deadline) * 1000)}"
                        )
                        if self._advance(db, number):
                            break
                        time.sleep(min(0.001, remaining(deadline)))
                    remaining(deadline)
                yield number - 1, time.monotonic_ns() - start
            finally:
                try:
                    with db:
                        db.execute("PRAGMA busy_timeout=0")
                        db.execute("DELETE FROM waiting WHERE n=?", (number,))
                except sqlite3.Error:
                    # 解鎖後由下一位回收，保留業務結果。 / Release for later reclamation and preserve the business result.
                    pass


class Queued(Coordinator):
    def _open_queue(self, timeout):
        if not hasattr(self, "_tickets"):
            self._tickets = Tickets(root=self.root, timeout=timeout)
        return self._tickets

    @property
    def queue(self):
        return self._open_queue(5)

    def _request(self, op, method, arg, *, now, hook, deadline, generation, retry):
        try:
            queue = self._open_queue(remaining(deadline))
            with queue.turn_until(deadline) as (ticket, wait_ns):
                self.ticket = ticket
                self.wait_ns = wait_ns
                return super()._request(
                    op,
                    method,
                    arg,
                    now=now,
                    hook=hook,
                    deadline=deadline,
                    generation=generation,
                    retry=retry,
                )
        except (sqlite3.Error, Refused):
            return fail("UNKNOWN")
