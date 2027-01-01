"""以 V3.2 資料表測試升級。 / Test upgrades with the V3.2 table layout."""

from pathlib import Path
import tempfile
import unittest
from fixtures import Lab


class Upgrade(unittest.TestCase):
    def test_upgrade_from_32(self):
        with tempfile.TemporaryDirectory() as tmp:
            lab = Lab(Path(tmp) / "legacy.db")
            lab.until("READY")
            with lab.engine.tx() as db:
                db.execute("DROP TABLE operations")
                db.execute("INSERT INTO revoked VALUES('legacy')")
            before = lab.engine.snapshot(), lab.events()
            lab.restart()
            self.assertEqual((lab.engine.snapshot(), lab.events()), before)
            with lab.engine.tx() as db:
                self.assertEqual(
                    db.execute("SELECT serial FROM revoked").fetchone()[0], "legacy"
                )
                self.assertEqual(
                    db.execute("SELECT count(*) FROM operations").fetchone()[0], 0
                )
            lab.engine.interrupt(operation_id="new")
            lab.restart()
            lab.engine.interrupt(operation_id="new")
            self.assertEqual(len(lab.events()), len(before[1]) + 1)
