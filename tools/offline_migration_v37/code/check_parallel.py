"""執行短版驗收。 / Run short trials."""

from pathlib import Path
import tempfile
from acceptance import run
from stress import checkpoint
from migration import open_gate
from test_failure import prepare

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        _, p = prepare(Path(tmp), "WAL")
        for i in range(2):
            checkpoint(open_gate(p, lambda: 1005), Path(tmp), i)
    root = Path(tempfile.mkdtemp(dir="../evidence", prefix="quick-"))
    print(
        run(
            root / "run",
            [(m, 32, 1500, 17, 0) for m in ("DELETE", "WAL")]
            + [("WAL", 16, 0, 37, 12)],
            False,
        )
    )
