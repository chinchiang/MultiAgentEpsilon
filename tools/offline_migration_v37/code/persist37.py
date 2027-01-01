import sys, json
from pathlib import Path
from machine import need
from pg37 import Postgres
from v37 import Coordinator

p = Path(__file__).resolve().parent.parent / "persistent-final"
pg = Postgres()
if sys.argv[1] == "create":
    g = Coordinator.create(p, "durability-final", pg)
    need(g.submit("one", "revoke", "a")["decision"] == "OK")
else:
    g = Coordinator(p, "durability-final", pg)
need(
    g.submit("one", "revoke", "a")["result"] == "REVOKED"
    and len(g.view()["audit"]) == 1
)
with pg.connect() as db:
    print(
        json.dumps(
            dict(
                stage=sys.argv[1],
                version=db.info.server_version,
                events=len(g.view()["audit"]),
                mode=db.execute("show transaction_isolation").fetchone()[0],
                authorizes_merge=False,
            )
        )
    )
