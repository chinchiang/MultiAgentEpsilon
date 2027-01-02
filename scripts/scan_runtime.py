#!/usr/bin/env python3
"""觀察建置成品的弱點，保留來源映像門檻。 / Observe built images without changing source image gates."""
import argparse
import hashlib
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
from security_harness import image_scan as scan
from security_harness.results import digest_file, write_json
from security_harness.runtime_images import runtime_images


def observe(root, report):
    build = runtime_images(root)
    report.update(build_id=build["build_id"], build_report_sha256=build["build_report_sha256"])
    binary = scan.verified_scanner(root)
    report["scanner_sha256"] = digest_file(binary)
    database = scan.refresh_database(binary)
    report["database"] = database
    total = 0
    for role, key, inventory in (("python_runtime", "image_id", "runtime"),
                                 ("postgres", "database_image_id", "database")):
        image_id = build[key]
        raw = scan.checked_report(binary, image_id, database)
        rows = scan.built_findings(role, image_id, scan.strict_json(raw), build["inventories"][inventory])
        counts = {level: 0 for level in scan.SEVERITIES}
        for row in rows:
            counts[row["severity"]] += 1
        summary = scan.summary(rows)
        ids = summary["vulnerability_ids"]
        report["images"].append({"role": role, "image_id": image_id, "counts": counts,
                                 "report_sha256": hashlib.sha256(raw).hexdigest(),
                                 "findings_sha256": summary["findings_sha256"],
                                 "vulnerability_ids": ids[:100], "omitted_ids": max(0, len(ids) - 100)})
        total += len(rows)
    if runtime_images(root) != build or digest_file(binary) != report["scanner_sha256"]:
        raise scan.ImageIdentityError("scan inputs changed")
    return total


def main(root=ROOT):
    path = root / "artifacts/runtime-observation.json"
    report = {"advisory_only": True, "status": "INCOMPLETE", "images": [],
              "started_at": datetime.now(timezone.utc).isoformat()}
    try:
        write_json(path, report)
        total = observe(root, report)
        report["status"] = "FINDINGS" if total else "CLEAN"
        write_json(path, report)
    except Exception as exc:
        report.update(status="INCOMPLETE", error=type(exc).__name__)
        print("::warning::Built image observation incomplete")
        try:
            write_json(path, report)
        except OSError:
            print("::warning::Cannot save built image observation")
        return 2
    prefix = "::warning::" if total else ""
    print(f"{prefix}Built image observation (advisory only): {total} findings")
    return int(bool(total))


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    sys.exit(main())
