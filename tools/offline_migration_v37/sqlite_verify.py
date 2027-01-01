"""只執行 SQLite 和離線驗證。 / Run SQLite and offline checks only."""

import json, sys
from pathlib import Path

base = Path(__file__).resolve().parent
if __name__ == "__main__":
    import os

    os.chdir(base / "code")
    (base / "evidence").mkdir(exist_ok=True)
    import pytest

    sys.path.insert(0, str(base / "code"))
    from check37 import Results

    cases = Results()
    selected = "test_integrate37.py test_argument_history37.py test_signed_fence37.py test_submit37.py test_admission37.py test_history_intent37.py test_intent37.py test_queue37.py test37.py test_acceptance37.py test_cli37.py test_drain37.py::Drain test_extra37.py test_history37.py test_move37.py test_priority37.py test_recovery37.py test_review37.py::Review test_signed37.py test_v36.py test_model36.py test_upgrade.py test_edges36.py test_repairs.py test_guard.py test_lab.py test_storage_contracts.py test_operations.py test_consistency.py".split()
    code = pytest.main(
        [
            "-p",
            "no:cacheprovider",
            "-c",
            "/dev/null",
            "-q",
            "--tb=short",
            *selected,
        ],
        plugins=[cases],
    )
    (base / "evidence/sqlite.json").write_text(
        json.dumps(dict(exit=int(code), selected=selected, cases=cases.cases), indent=2)
    )
    sys.exit(code)
