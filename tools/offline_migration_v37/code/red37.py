"""在獨立副本核對舊版。 / Check baseline behavior in a temporary copy."""

import json, sys, unittest


def red():
    cases = unittest.defaultTestLoader.loadTestsFromNames(
        [
            "test_acceptance37",
            "test_faults37.Faults.test_temp_quota",
            "test_faults37.Faults.test_coordinator_deadlock",
        ]
    )
    r = unittest.TestResult()
    cases.run(r)
    failures = {t.id(): "assertion" for t, _ in r.failures}
    failures.update({t.id(): "error" for t, _ in r.errors})
    print(
        json.dumps(
            dict(revision="4c3517a", count=r.testsRun, failures=failures), indent=2
        )
    )
    return len(failures) != r.testsRun or r.testsRun < 12


if __name__ == "__main__":
    sys.exit(red())
