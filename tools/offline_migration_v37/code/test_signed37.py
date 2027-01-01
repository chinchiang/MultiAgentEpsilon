import unittest, tempfile
from pathlib import Path
from v37 import SQLite
from signed37 import Witness, rehearse, import36
from migration import upgrade
from fixtures import Rehearsal
from caller import Caller


class Signed(unittest.TestCase):
    def test_routes(self):
        for route in ["ORIGINAL", "EXTERNAL"]:
            for abort in [False, True]:
                with (
                    self.subTest(route=route, abort=abort),
                    tempfile.TemporaryDirectory() as d,
                ):
                    root = Path(d)
                    with Witness(root, route) as w:
                        g = w.start(SQLite(root / "a"))
                        self.assertEqual(rehearse(g, w, abort), "CLOSED")
                    self.assertEqual(
                        g.request("later", "revoke", "y")["decision"], "BLOCK"
                    )

    def test_v35_v36(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            old = root / "v35"
            Rehearsal(old, "EXTERNAL")
            upgrade(old, root / "v36")
            from migration import open_gate

            original = open_gate(root / "v36", lambda: 1000)
            box = Caller(root / "outbox", original)
            op = box.prepare("revoke", "z")
            with self.assertRaises(Exception):
                import36(
                    root / "v36",
                    [root / "outbox"],
                    root / "bridge",
                    SQLite(root / "new"),
                )
            box.send(op, "revoke", "z")
            g = import36(
                root / "v36", [root / "outbox"], root / "bridge", SQLite(root / "new")
            )
            self.assertEqual(g.view()["revoked"], ["z"])
            self.assertEqual(g.view()["receipts"][op]["reply"]["result"], "REVOKED")
            self.assertEqual(g.submit("other", "revoke", "b")["decision"], "BLOCK")
            self.assertEqual(
                original.submit("other", "revoke", "b")["decision"], "BLOCK"
            )
