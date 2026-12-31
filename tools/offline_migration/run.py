"""執行合成遷移，不產生合併證據。 / Rehearse a synthetic migration without merge evidence."""

import json
import shutil
import sys
import tempfile
from pathlib import Path


def rehearse(path, route, abort):
    from fixtures import Rehearsal
    from machine import need

    lab = Rehearsal(path, route)
    lab.until("CLOSED", abort=abort)
    lab.restart()
    need(lab.guard.inspect() == {"decision": "READY"})
    need(lab.state == "CLOSED" and not lab.alerts)
    need(all(event["publishable"] is False for event in lab.events()))
    return dict(route=route, abort=abort, state=lab.state, events=len(lab.events()))


def main():
    result = dict(mode="OFFLINE_ONLY", authorizes_merge=False, decision="BLOCK")
    try:
        if len(sys.argv) != 1:
            raise ValueError()
        sys.path.insert(0, str(Path(__file__).resolve().parent))

        directory = tempfile.mkdtemp(prefix="epsilon-rehearsal-")
        result["recovery_directory"] = directory
        cases = [
            rehearse(Path(directory) / f"{route}-{abort}.db", route, abort)
            for route in ("EXTERNAL", "ORIGINAL")
            for abort in (False, True)
        ]
        shutil.rmtree(directory)
        del result["recovery_directory"]
        result.update(decision="PASS", cases=cases)
    except Exception as exc:
        result["error_type"] = type(exc).__name__
    print(json.dumps(result))
    return int(result["decision"] != "PASS")


if __name__ == "__main__":
    sys.exit(main())
