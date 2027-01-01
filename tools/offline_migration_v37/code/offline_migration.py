"""僅供可信目錄的離線合成演練。 / Synthetic offline use in a trusted directory."""

import json, argparse, sys
from pathlib import Path
from machine import need, digest
from v37 import Coordinator, SQLite
from move37 import read_package, export, move, resume, restore
from signed37 import Witness, rehearse
from history37 import verify, replay


def adapter(root, name):
    if name.startswith("rows-"):
        from rows37 import RowSQLite, RowPostgres

        if name == "rows-postgres":
            return RowPostgres()
        return RowSQLite(
            root / (name + ".db"), "WAL" if name == "rows-wal" else "DELETE"
        )
    if name == "postgres":
        from pg37 import Postgres

        return Postgres()
    return SQLite(root / (name + ".db"), "WAL" if name == "wal" else "DELETE")


def args():
    p = argparse.ArgumentParser(description=__doc__)
    names = "inspect verify rehearse export import compare cutover recover backup restore replay verify-history".split()
    p.add_argument("command", choices=names, help="演練命令 / rehearsal command")
    p.add_argument(
        "--ledger",
        type=Path,
        required=True,
        help="本機演練目錄 / local rehearsal directory",
    )
    for key in ("backend", "target"):
        p.add_argument(
            "--" + key,
            choices=[
                "delete",
                "wal",
                "postgres",
                "rows-delete",
                "rows-wal",
                "rows-postgres",
            ],
            default="delete" if key == "backend" else None,
            help="儲存後端 / storage backend",
        )
    p.add_argument("--package", type=Path, help="匯出包或歷程 / package or history")
    p.add_argument("--dry-run", action="store_true", help="僅顯示計畫 / show plan only")
    return p.parse_args()


def run(a):
    root = a.ledger.resolve()
    cmd = a.command
    if cmd in (
        "export",
        "backup",
        "compare",
        "import",
        "verify-history",
        "replay",
        "restore",
        "cutover",
    ):
        need(a.package is not None)
    if cmd in ("restore", "cutover"):
        need(a.target and a.target != a.backend)
    if a.dry_run:
        return dict(status="DRY_RUN", command=cmd, backend=a.backend, target=a.target)
    if cmd in ("verify-history", "replay"):
        return dict(
            status=(verify if cmd == "verify-history" else replay)(
                json.loads(a.package.read_bytes())
            )
        )
    if cmd == "import":
        data = read_package(a.package)
        root.mkdir(mode=0o700)
        adapter(root, a.backend).install(data)
        return dict(status="STAGED_ONLY", checkpoint=digest(data))
    backend = adapter(root, a.backend)
    if cmd == "rehearse":
        root.mkdir(mode=0o700)
        with Witness(root, "EXTERNAL") as w:
            g = w.start(backend)
            need(rehearse(g, w) == "CLOSED")
            (root / "offline.json").write_text(
                json.dumps(dict(key=g.key, mode="OFFLINE_ONLY"))
            )
    else:
        info = json.loads((root / "offline.json").read_bytes())
        need(info["mode"] == "OFFLINE_ONLY")
        g = Coordinator(root / "gate", info["key"], backend)
    if cmd == "recover":
        if a.target:
            g = resume(g, adapter(root, a.target))
        else:
            state = g.recover()
            return dict(
                status="PASS"
                if state["outcome"] in ("READY", "COMMITTED", "NOT_COMMITTED")
                else "INCOMPLETE",
                outcome=state["outcome"],
            )
    if cmd in ("export", "backup"):
        export(g, a.package)
    if cmd == "compare":
        need(read_package(a.package) == g.view())
    if cmd in ("cutover", "restore"):
        g = (move if cmd == "cutover" else restore)(
            g, adapter(root, a.target), a.package
        )
    data = g.view()
    return dict(
        status="PASS",
        state=data["state"],
        generation=data["generation"],
        events=len(data["audit"]),
        checkpoint=digest(data),
    )


if __name__ == "__main__":
    try:
        r = run(args())
    except Exception as exc:
        r = dict(status="INCOMPLETE", decision="BLOCK", error_type=type(exc).__name__)
    print(json.dumps(dict(r, mode="OFFLINE_ONLY", authorizes_merge=False)))
    sys.exit(0 if r["status"] in ("PASS", "STAGED_ONLY", "DRY_RUN") else 1)
