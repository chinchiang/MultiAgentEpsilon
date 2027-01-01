"""僅記錄案例識別碼和結果。 / Retain only case IDs and outcomes."""

import json, sys, pytest
from pathlib import Path


class Results:
    def __init__(self):
        self.cases = {}

    def pytest_runtest_logreport(self, report):
        if report.when == "call" or report.failed:
            self.cases[report.nodeid] = report.outcome


if __name__ == "__main__":
    results = Results()
    base = Path(__file__).resolve().parent
    selected = sorted(
        f.name
        for f in base.glob("test*.py")
        if f.name.endswith("37.py")
        or f.name
        in {
            "test_v36.py",
            "test_model36.py",
            "test_upgrade.py",
            "test_edges36.py",
            "test_repairs.py",
            "test_guard.py",
            "test_lab.py",
            "test_storage_contracts.py",
            "test_operations.py",
            "test_consistency.py",
        }
    )
    code = pytest.main(
        ["-p", "no:cacheprovider", "-c", "/dev/null", "-q", "--tb=short", *selected],
        plugins=[results],
    )
    (base.parent / "evidence/tests.json").write_text(
        json.dumps(dict(exit=int(code), cases=results.cases), indent=2)
    )
    sys.exit(code)
