import base64
import copy
import hashlib
import io
import json
import os
import stat
import urllib.error
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from security_harness import guard_evidence, trusted_publisher as publisher
from security_harness.github_trust import HeadPush, parse_time as publisher_time
from security_harness.results import result, subject_digest
from security_harness.github_readonly import GitHubReader
from security_harness import dependencies, image_scan
from security_harness.preflight import parse_lock
from security_harness.runtime_images import TEST_ONLY, runtime_digests
from tests.image_evidence import clean_image_evidence, database_fixture, report as image_report
from tests.isolation_evidence import alpine_rows, clean_isolation
from tests.fake_github import FakeGitHub

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize('attack', ['missing-final-job', 'signing-failed', 'final-skipped', 'missing-final-step'])
def test_green_evaluator_requires_verified_signing_and_final_gate(bundle, attack):
    jobs = {j['name']: j for j in bundle['jobs']}
    if attack == 'missing-final-job': bundle['jobs'].remove(jobs['trusted-security-pilot'])
    elif attack == 'signing-failed': jobs['Attest evaluator-owned evidence']['conclusion'] = 'failure'
    elif attack == 'final-skipped': jobs['trusted-security-pilot']['conclusion'] = 'skipped'
    else: jobs['trusted-security-pilot']['steps'] = []
    expected = 'COMPLETION_STEP_INCOMPLETE' if attack == 'missing-final-step' else 'JOB_SOURCE'
    with pytest.raises(publisher.Denied, match=expected):
        publisher.validate_bundle(**bundle)


@pytest.fixture
def bundle():
    now = datetime.now(timezone.utc)
    policy = json.loads((ROOT / "security/policy.json").read_text())
    settings = {"schema_version": 1, "repository": "owner/repo", "repository_id": 10,
                "app_id": 42, "installation_id": 12, "base_branch": "main", "workflow_id": 99,
                "workflow_path": ".github/workflows/security.yml", "evaluator_sha": "a"*40,
                "evaluator_digest": "worktree-manifest-v1:sha256:" + "e"*64,
                "policy_digest": "f"*64, "minimum_regression_tests": 360,
                "reviewers": ["reviewer"], "check_name": "epsilon/trusted-merge",
                "attestation_verifier": "/opt/epsilon-publisher/tools/gh",
                "attestation_verifier_sha256": "1"*64}
    pr = {"number": 5, "state": "open", "draft": False, "user": {"login": "author"},
          "base": {"ref": "main", "sha": "a"*40, "repo": {"id": 10, "full_name": "owner/repo"}},
          "head": {"sha": "b"*40, "ref": "feature", "repo": {"id": 10, "full_name": "owner/repo"}}}
    # GitHub 實際將 pull_request_target run 與 check suite 記於 / Observed on GitHub: a pull_request_target run (and its check suite) carries the
    # PR head SHA；workflow 與 evaluator 來自 PR base 分支。 / PR head SHA; the workflow file and evaluator come from the PR base branch.
    run = {"id": 100, "run_attempt": 1, "repository": {"id": 10, "full_name": "owner/repo"},
           "workflow_id": 99, "path": settings["workflow_path"], "event": "pull_request_target",
           "head_sha": "b"*40, "head_branch": "feature", "head_repository": {"id": 10}, "status": "completed", "conclusion": "success",
           "actor": {"login": "author"}, "triggering_actor": {"login": "author"}, "pull_requests": [{"number": 5}]}
    jobs = [{"name": "trusted-security-evaluation", "conclusion": "success",
             "steps": [{"name": n, "conclusion": "success"} for n in publisher.REQUIRED_STEPS]},
            {"name": "trusted-mutation-tests", "conclusion": "success",
             "steps": [{"name": n, "conclusion": "success"} for n in publisher.MUTATION_STEPS]}]
    jobs.append({"name": "Attest evaluator-owned evidence", "conclusion": "success",
                 "steps": [{"name": "Sign evaluator-owned evidence", "conclusion": "success"}]})
    jobs.append({'name': 'trusted-security-pilot', 'conclusion': 'success',
                 'steps': [{'name': publisher.COMPLETION_STEP, 'conclusion': 'success'}]})
    review = {"id": 11, "state": "APPROVED", "commit_id": "b"*40, "user": {"login": "reviewer"},
              "submitted_at": now.strftime("%Y-%m-%dT%H:%M:%SZ")}
    # 伺服器記錄的 head 推送早於核准，推送者是作者。 / The server-recorded head push precedes the approval; the author pushed.
    push = HeadPush((now - timedelta(hours=1)).replace(microsecond=0), frozenset({"author"}))
    subject = "worktree-manifest-v1:sha256:" + "c"*64
    run_id = "11111111-1111-4111-8111-111111111111"
    records = [result("G1", "COMPLETED", "scan", 23, 0, subject, "f"*64, "synthetic", run_id=run_id),
               result("G2", "COMPLETED", "scan", 1, 0, subject, "f"*64, "synthetic", run_id=run_id,
                      evidence={"coverage": {"status": "COMPLETE", "selected_files": 1, "selected_bytes": 1,
                      "scanned_leaves": 1, "scanned_bytes": 1, "expanded_bytes": 0, "archives": 0,
                      "history_blobs": 1, "unsupported_files": 0, "history_head": "b"*40}, "findings": []}),
               result("AUTH", "COMPLETED", "test", len(policy["gate_contracts"]["AUTH"]["case_ids"]), 0, subject, "f"*64, "synthetic", run_id=run_id,
                      cases=[{"case": n, "passed": True} for n in policy["gate_contracts"]["AUTH"]["case_ids"]])]
    inputs = runtime_digests(ROOT)
    lock = ROOT / "requirements.lock"
    tools = ROOT / "security/tools.lock.json"
    records[0]["packages"] = [{"name": r["name"], "version": r["version"], "approved_hashes": sorted(r["hashes"])}
                              for r in parse_lock(lock)]
    records[0]["sca"] = dependencies.scan(lock, fetch=lambda *_: {}, now=now)
    records[2]["isolation"] = clean_isolation(records[0]["sca"]["lock_sha256"])
    records[0]["image_pins"] = image_scan.pinned_images(tools)
    records[0]["images"] = image_scan.scan(tools, runner=image_report, now=now, database=database_fixture(now))
    for record in records:
        record["created_at"] = now.isoformat()
    build_id = "33333333-3333-4333-8333-333333333333"
    prefix = f"trusted/artifacts/{build_id}/"
    build = {"schema_version": 3, "operation": "runtime-build", "decision": "ALLOW", "execution": "COMPLETED",
             "errors": [], "run_id": build_id, "full_lock_sha256": records[0]["sca"]["lock_sha256"],
             "build_inputs": inputs,
             "ci_run_id": 100, "ci_run_attempt": 1}
    built = {"trusted/artifacts/runtime-build-latest.txt": (build_id+"\n").encode()}
    isolation = records[2]["isolation"]
    isolation["database"]["image_id"] = "sha256:" + "b"*64
    for role, identifier in (("runtime", isolation["image_id"]), ("database", isolation["database"]["image_id"])):
        rows = alpine_rows(role, json.loads((ROOT / "security/tools.lock.json").read_text()))
        if role == "runtime":
            rows.extend({"name": p["name"], "type": "library", "version": p["version"],
                         "purl": "pkg:pypi/" + p["name"] + "@" + p["version"]} for p in records[0]["packages"]
                        if p["name"] not in TEST_ONLY)
        raw = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
                          "metadata": {"component": {"type": "container", "name": identifier}},
                          "components": rows}).encode()
        built[prefix + f"sbom-{role}.cdx.json"] = raw
        build[role + "_image_id"] = identifier
        build[role + "_sbom_sha256"] = hashlib.sha256(raw).hexdigest()
    built[prefix+"report.json"] = json.dumps(build).encode()
    isolation["build_report_sha256"] = hashlib.sha256(built[prefix+"report.json"]).hexdigest()
    built[prefix+"database-start.json"] = json.dumps({"build_report_sha256": isolation["build_report_sha256"],
                                                      "image_id": isolation["database"]["image_id"]}).encode()
    report = {"schema_version": 3, "operation": "security", "variant": "fixed", "run_id": run_id,
              "execution": "COMPLETED", "decision": "ALLOW", "errors": [], "subject_digest": subject,
              "evaluator_digest": settings["evaluator_digest"], "policy_digest": "f"*64, "records": records,
              "cleanup": {"completed": True, "temporary_directory_removed": True,
                          "run_directory_removed": True, "process_group_terminated": True, "error_type": None}}
    provenance = {"schema_version": 1, "repository": "owner/repo", "repository_id": 10, "run_id": 100,
                  "run_attempt": 1, "event": "pull_request_target", "workflow_sha": "a"*40,
                  "workflow_ref": "owner/repo/.github/workflows/security.yml@refs/heads/main",
                  "pr_number": 5, "base_sha": "a"*40, "candidate_sha": "b"*40}
    # 以 guard 實際使用的建構函式產生，證據格式只有一份定義。 / Built with the guard's own builder, so the evidence
    # format has a single definition.
    guard = guard_evidence.build("a"*40, "b"*40, ["security/policy.json"],
                                 {"review_id": 11, "reviewer": "reviewer", "commit_id": "b"*40}, None, None)
    files = {"audit/ci-provenance.json": json.dumps(provenance).encode(),
             "audit/trusted-guard.json": json.dumps(guard).encode(),
             "trusted/artifacts/latest.txt": run_id.encode(),
             "trusted/artifacts/pytest.xml": b'<testsuites><testsuite tests="360" failures="0" errors="0" skipped="0">' +
                 b''.join(f'<testcase classname="synthetic" name="case_{i}"/>'.encode() for i in range(360)) + b'</testsuite></testsuites>',
             f"trusted/artifacts/{run_id}/report.json": json.dumps(report).encode()}
    # expect_block 執行 evaluator 自身缺陷版，其 subject 與歷史 / expect_block runs the evaluator's own vulnerable variant: its subject and history
    # 屬 evaluator（摘要 e、base a），不屬候選（c、b）。 / are the evaluator's (digest e…, base a…), never the candidate's (c…, b…).
    negative = copy.deepcopy(report)
    negative_id = "22222222-2222-4222-8222-222222222222"
    negative.update(variant="vulnerable", decision="BLOCK", run_id=negative_id,
                    subject_digest=settings["evaluator_digest"])
    for record in negative["records"]:
        record["run_id"] = negative_id
        record["subject_digest"] = settings["evaluator_digest"]
    negative["records"][1]["evidence"]["coverage"]["history_head"] = "a"*40
    seeded = set(policy["gate_contracts"]["AUTH"]["seeded_defect_case_ids"])
    negative["records"][2]["findings"] = len(seeded)
    for case in negative["records"][2]["cases"]:
        case["passed"] = case["case"] not in seeded
    files[f"trusted/artifacts/{negative_id}/report.json"] = json.dumps(negative).encode()
    files.update(built)
    return {"settings": settings, "gate_policy": policy, "pr": pr, "run": run, "newer_runs": [run],
            "jobs": jobs, "files": files, "reviews": [review], "permissions": {"reviewer": "write"},
            "subject": subject, "now": now, "push": push}


def add_head_push(github, bundle, pushers=("author",)):
    """規則集要求最後推送核准，activity 記錄 head 推送早於核准。 / The ruleset requires last-push approval and the
    activity records the head push before the approval."""
    github.add("rules/branches/main", [{"type": "pull_request", "parameters": {"require_last_push_approval": True}}])
    github.cursor_listing("activity?ref=refs/heads/feature", [
        {"after": bundle["pr"]["head"]["sha"], "actor": {"login": login},
         "timestamp": bundle["push"].pushed.strftime("%Y-%m-%dT%H:%M:%SZ")} for login in pushers])


def mutate_json(bundle, filename, change):
    value = publisher.strict_json(bundle["files"][filename])
    change(value)
    bundle["files"][filename] = json.dumps(value).encode()


def test_verified_bundle_requires_remote_source_current_review_and_complete_evidence(bundle):
    proof = publisher.validate_bundle(**bundle)
    assert proof["head_sha"] == "b"*40 and proof["review_ids"] == [11] and proof["tests"] == 360


def test_reviewer_who_only_reran_or_edited_the_pr_keeps_their_approval(bundle):
    # run actor 只是觸發 run 的人（改標題、重開、重跑），不是推送者；與 guard 同一規則，不因此作廢核准。 / The run actor
    # only triggered the run (edit, reopen, re-run) and is not a pusher; as in the guard, the approval still counts.
    bundle["run"]["actor"]["login"] = bundle["run"]["triggering_actor"]["login"] = "reviewer"
    assert publisher.validate_bundle(**bundle)["review_ids"] == [11]


@pytest.mark.parametrize('attack', ['duplicate', 'missing-class', 'missing-name', 'negative-count', 'missing-count'])
def test_junit_cannot_inflate_coverage_with_duplicate_or_unnamed_tests(bundle, attack):
    from xml.etree import ElementTree as ET
    key = 'trusted/artifacts/pytest.xml'
    root = ET.fromstring(bundle['files'][key]); suite = root.find('testsuite')
    if attack == 'duplicate': suite[1].set('name', suite[0].get('name'))
    elif attack == 'missing-class': suite[0].attrib.pop('classname')
    elif attack == 'missing-name': suite[0].attrib.pop('name')
    elif attack == 'negative-count': suite.set('errors', '-1')
    else: suite.attrib.pop('skipped')
    bundle['files'][key] = ET.tostring(root)
    with pytest.raises(publisher.Denied, match='JUNIT_IDENTITY|JUNIT_COUNTS'):
        publisher.validate_bundle(**bundle)



@pytest.mark.parametrize("report, code", [("11111111", "GATE_REJECTED"), ("22222222", "NEGATIVE_GATES")],
                         ids=["fixed", "seeded-defect"])
@pytest.mark.parametrize("change", [
    lambda auth: auth.pop("isolation"),
    lambda auth: auth["isolation"].update(network="bridge"),
    lambda auth: auth["isolation"]["database"]["verified"].remove("network"),
], ids=["no-isolation", "bridge-network", "database-network-unverified"])
def test_authorization_evidence_without_verified_isolation_is_never_published(bundle, report, code, change):
    path = next(p for p in bundle["files"] if report in p and p.endswith("/report.json"))
    mutate_json(bundle, path, lambda data: change(next(r for r in data["records"] if r["gate"] == "AUTH")))
    with pytest.raises(publisher.Denied, match=code):
        publisher.validate_bundle(**bundle)

EXPECTED_DENIAL = {
    "app": "SHARED_ACTIONS_APP",
    "repo": "RUN_REPOSITORY",
    "workflow": "RUN_SOURCE",
    "event": "RUN_SOURCE",
    "failed_run": "RUN_NOT_SUCCESS",
    "draft": "PR_NOT_REVIEWABLE",
    "base": "BASE_NOT_APPROVED",
    "head": "RUN_SHA",
    "evaluator_run_source": "RUN_SHA",
    "attempt": "PROVENANCE_MISMATCH",
    "new_run": "RUN_LISTING_IDENTITY",
    "step_skipped": "REQUIRED_STEP_INCOMPLETE",
    "foreign_job": "JOB_SOURCE",
    "author": "INDEPENDENT_APPROVAL_MISSING",
    "head_pusher": "INDEPENDENT_APPROVAL_MISSING",
    "approved_before_push": "INDEPENDENT_APPROVAL_MISSING",
    "commit_author": "INDEPENDENT_APPROVAL_MISSING",
    "read_role": "INDEPENDENT_APPROVAL_MISSING",
    "triage_role": "INDEPENDENT_APPROVAL_MISSING",
    "unknown_role": "REVIEW_PERMISSION_UNKNOWN",
    "stale_review": "INDEPENDENT_APPROVAL_MISSING",
    "dismissed": "INDEPENDENT_APPROVAL_MISSING",
    "changes_requested": "CHANGES_REQUESTED",
    "guard": "TRUSTED_GUARD",
    "guard_review": "BASELINE_APPROVAL",
    "policy": "REPORT_DIGEST",
    "subject": "REPORT_DIGEST",
    "evaluator": "REPORT_DIGEST",
    "history": "HISTORY_SHA",
    "missing_case": "GATE_REJECTED",
    "duplicate_case": "GATE_REJECTED",
    "gate_error": "GATE_REJECTED",
    "stale_gate": "GATE_REJECTED",
    "future_gate": "GATE_REJECTED",
    "cleanup": "CLEANUP_INCOMPLETE",
    "failed_tests": "JUNIT_COUNTS",
    "zero_tests": "JUNIT_COUNTS",
    "skipped_tests": "JUNIT_COUNTS",
    "junit_entity": "JUNIT_LIMIT",
}


@pytest.mark.parametrize("attack", ["app", "repo", "workflow", "event", "failed_run", "draft", "base",
                                    "head", "evaluator_run_source", "attempt", "new_run", "step_skipped", "foreign_job",
                                    "author", "head_pusher", "approved_before_push", "commit_author",
                                    "read_role", "triage_role", "unknown_role", "stale_review",
                                    "dismissed", "changes_requested", "guard", "guard_review", "policy", "subject",
                                    "evaluator", "history", "missing_case", "duplicate_case", "gate_error", "stale_gate",
                                    "future_gate", "cleanup", "failed_tests", "zero_tests", "skipped_tests", "junit_entity"])
def test_spoofed_or_stale_evidence_never_passes(bundle, attack):
    report_path = next(p for p in bundle["files"] if "11111111" in p)
    if attack == "app": bundle["settings"]["app_id"] = 15368
    elif attack == "repo": bundle["run"]["repository"]["id"] = 20
    elif attack == "workflow": bundle["run"]["workflow_id"] = 1000
    elif attack == "event": bundle["run"]["event"] = "workflow_dispatch"
    elif attack == "failed_run": bundle["run"]["conclusion"] = "failure"
    elif attack == "draft": bundle["pr"]["draft"] = True
    elif attack == "base": bundle["pr"]["base"]["sha"] = "d"*40
    elif attack == "head": bundle["pr"]["head"]["sha"] = "d"*40
    elif attack == "evaluator_run_source": bundle["run"]["head_sha"] = "a"*40
    elif attack == "attempt": bundle["run"]["run_attempt"] = 2
    elif attack == "new_run": bundle["newer_runs"] = [bundle["run"], {"id": 101, "head_sha": "b"*40, "pull_requests": []}]
    elif attack == "step_skipped": bundle["jobs"][0]["steps"][1]["conclusion"] = "skipped"
    elif attack == "foreign_job": bundle["jobs"][0]["name"] = "fake"
    elif attack == "author": bundle["pr"]["user"]["login"] = "reviewer"
    elif attack == "head_pusher": bundle["push"] = HeadPush(bundle["push"].pushed, frozenset({"reviewer"}))
    elif attack == "approved_before_push":
        bundle["push"] = HeadPush(publisher_time(bundle["reviews"][0]["submitted_at"]), bundle["push"].pushers)
    elif attack == "commit_author": bundle["commit_identities"] = {"reviewer"}
    elif attack in ("read_role", "triage_role", "unknown_role"):
        bundle["permissions"]["reviewer"] = {"read_role": "read", "triage_role": "triage", "unknown_role": "custom"}[attack]
    elif attack == "stale_review": bundle["reviews"][0]["commit_id"] = "d"*40
    elif attack in ("dismissed", "changes_requested"):
        bundle["reviews"].append({**bundle["reviews"][0], "id": 12,
                                  "state": "DISMISSED" if attack == "dismissed" else "CHANGES_REQUESTED"})
    elif attack == "guard": mutate_json(bundle, "audit/trusted-guard.json", lambda d: d.update(decision="BLOCK"))
    elif attack == "guard_review": mutate_json(bundle, "audit/trusted-guard.json", lambda d: d["baseline_approval"].update(review_id=999))
    elif attack in ("policy", "subject", "evaluator"):
        field = {"policy": "policy_digest", "subject": "subject_digest", "evaluator": "evaluator_digest"}[attack]
        mutate_json(bundle, report_path, lambda d: d.update({field: "wrong"}))
    elif attack == "history": mutate_json(bundle, report_path, lambda d: d["records"][1]["evidence"]["coverage"].update(history_head="d"*40))
    elif attack == "missing_case": mutate_json(bundle, report_path, lambda d: d["records"][2]["cases"].pop())
    elif attack == "duplicate_case": mutate_json(bundle, report_path, lambda d: d["records"][2]["cases"].__setitem__(1, d["records"][2]["cases"][0]))
    elif attack == "gate_error": mutate_json(bundle, report_path, lambda d: d["records"][0].update(execution="ERROR"))
    elif attack in ("stale_gate", "future_gate"):
        date = bundle["now"] + timedelta(seconds=-4000 if attack == "stale_gate" else 100)
        mutate_json(bundle, report_path, lambda d: d["records"][0].update(created_at=date.isoformat()))
    elif attack == "cleanup": mutate_json(bundle, report_path, lambda d: d["cleanup"].update(process_group_terminated=False))
    elif attack in ("failed_tests", "zero_tests", "skipped_tests"):
        bundle["files"]["trusted/artifacts/pytest.xml"] = {
            "failed_tests": b'<testsuite tests="360" failures="1"/>', "zero_tests": b'<testsuite tests="0"/>',
            "skipped_tests": b'<testsuite tests="360" skipped="1"/>'}[attack]
    elif attack == "junit_entity": bundle["files"]["trusted/artifacts/pytest.xml"] = b'<!DOCTYPE x [<!ENTITY x "x">]><testsuite tests="360"/>'
    # 每種攻擊須由預期的防線攔下，而非碰巧被較早的檢查拒絕。 / Each attack must be stopped by its intended guard,
    # not incidentally refused by an earlier check.
    with pytest.raises(publisher.Denied, match=f"^{EXPECTED_DENIAL[attack]}$"):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("field", ["candidate_sha", "base_sha", "workflow_sha", "workflow_ref", "pr_number", "run_id", "run_attempt"])
def test_provenance_cannot_bind_another_pr_or_evaluator(bundle, field):
    mutate_json(bundle, "audit/ci-provenance.json", lambda d: d.update({field: "wrong"}))
    with pytest.raises(publisher.Denied, match="PROVENANCE_MISMATCH"):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("name", ["../report.json", "/report.json", "trusted\\report.json"])
def test_artifact_traversal_is_rejected_without_extracting(name):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive: archive.writestr(name, "{}")
    with pytest.raises(publisher.Denied, match="ARTIFACT_ENTRY"):
        publisher.unpack_evidence(data.getvalue())


def test_artifact_symlink_and_duplicate_names_are_rejected():
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        entry = zipfile.ZipInfo("report.json")
        entry.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(entry, "/etc/passwd")
    with pytest.raises(publisher.Denied, match='^ARTIFACT_ENTRY$'): publisher.unpack_evidence(data.getvalue())
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("report.json", "{}")
        with pytest.warns(UserWarning): archive.writestr("report.json", "{}")
    with pytest.raises(publisher.Denied, match='^ARTIFACT_ENTRY$'): publisher.unpack_evidence(data.getvalue())


@pytest.mark.parametrize("text", ['{"a":1,"a":2}', '{"a":NaN}'])
def test_ambiguous_json_rejected(text):
    with pytest.raises(publisher.Denied, match='^(?:DUPLICATE_JSON_KEY|NONFINITE_JSON)$'): publisher.strict_json(text)


def test_remote_manifest_matches_local_without_executing_source(tmp_path):
    (tmp_path / "README.md").write_text("synthetic\n")
    (tmp_path / "run.sh").write_text("do not execute\n")
    (tmp_path / "run.sh").chmod(0o755)
    entries, blobs = [], {}
    for path in sorted(tmp_path.iterdir()):
        data = path.read_bytes()
        sha = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        entries.append({"path": path.name, "type": "blob", "mode": "100755" if path.name == "run.sh" else "100644",
                        "size": len(data), "sha": sha})
        blobs[sha] = {"encoding": "base64", "size": len(data), "content": base64.b64encode(data).decode()}
    github = FakeGitHub("owner/repo")
    github.add("git/trees/" + "a"*40 + "?recursive=1", {"tree": entries, "truncated": False})
    for sha, blob in blobs.items():
        github.add(f"git/blobs/{sha}", blob)
    reader = GitHubReader(github, "owner/repo")
    assert publisher.remote_subject(reader, "a"*40) == subject_digest(tmp_path)
    entries[0]["mode"] = "120000"
    with pytest.raises(publisher.Denied, match="SOURCE_INPUT"):
        publisher.remote_subject(reader, "a"*40)


def test_storage_redirect_never_receives_app_token():
    requests = []
    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self, limit): return b"archive"
    class Opener:
        def open(self, request, timeout):
            requests.append(request)
            if len(requests) == 1:
                raise urllib.error.HTTPError(request.full_url, 302, "redirect",
                    {"Location": "https://fixture.blob.core.windows.net/evidence?signed=synthetic"}, None)
            return Response()
    client = publisher.GitHub("synthetic-app-token")
    client.opener = Opener()
    assert client.raw("https://api.github.com/repos/owner/repo/actions/artifacts/1/zip") == b"archive"
    assert requests[0].get_header("Authorization") == "Bearer synthetic-app-token"
    assert requests[1].get_header("Authorization") is None


def test_arbitrary_redirect_and_authenticated_non_github_destinations_denied():
    client = publisher.GitHub("synthetic")
    with pytest.raises(publisher.Denied, match="AUTH_DESTINATION"):
        client.raw("https://example.invalid/evidence")
    class Opener:
        def open(self, request, timeout):
            raise urllib.error.HTTPError(request.full_url, 302, "redirect", {"Location": "https://example.invalid/"}, None)
    client.opener = Opener()
    with pytest.raises(publisher.Denied, match="ARTIFACT_REDIRECT_HOST"):
        client.raw("https://api.github.com/repos/owner/repo/actions/artifacts/1/zip")


def posting_repository(bundle, first_id=30):
    # 只提供 PR 5 並接受 check run 寫入；回應的 ID 依寫入次數遞增。 / Serves PR 5 and accepts check-run writes, replying
    # with an ID that grows with each write.
    github = FakeGitHub("owner/repo")
    github.add("pulls/5", bundle["pr"])
    github.post_reply = lambda path, payload: {"id": first_id + len(github.posts), "app": {"id": 42},
                                               "head_sha": "b"*40, "conclusion": payload.get("conclusion")}
    return github


def test_verification_error_publishes_failure_and_hides_exception_text(bundle, monkeypatch):
    github = posting_repository(bundle)
    def fail(*args): raise RuntimeError("credential-like-sensitive-diagnostic")
    monkeypatch.setattr(publisher, "collect", fail)
    report = publisher.publish(github, bundle["settings"], bundle["gate_policy"], 5, 100)
    writes = [payload for _, payload in github.posts]
    # 每種結果只發布一個 completed 檢查，不用 in_progress 造成閃動。 / One completed check per outcome: no in_progress placeholder that makes the required check flap.
    assert len(writes) == 1 and writes[0]["status"] == "completed" and writes[0]["conclusion"] == "failure"
    assert report["decision"] == "BLOCK" and report["code"] == "VERIFICATION_ERROR"
    assert "sensitive" not in json.dumps(writes) + json.dumps(report)


def test_unchanged_outcome_is_not_reposted_but_a_change_is(bundle, monkeypatch):
    github = posting_repository(bundle)
    code = {"value": "RUN_MISSING"}
    def deny(*args): raise publisher.Denied(code["value"])
    monkeypatch.setattr(publisher, "collect", deny)
    state = {}
    first = publisher.publish(github, bundle["settings"], bundle["gate_policy"], 5, 100, state)
    again = publisher.publish(github, bundle["settings"], bundle["gate_policy"], 5, 100, state)
    assert len(github.posts) == 1 and first["check_run_id"] == again["check_run_id"] == 31
    code["value"] = "GATE_REJECTED"
    publisher.publish(github, bundle["settings"], bundle["gate_policy"], 5, 100, state)
    assert len(github.posts) == 2 and state["published"]["code"] == "GATE_REJECTED"


def test_exhausted_call_budget_replaces_an_earlier_success_with_failure(bundle, monkeypatch):
    # 自身預算用完不是 GitHub 限流；舊綠燈不能因此一直留著。 / Running out of our own call budget is not
    # GitHub throttling, so an earlier green must not survive it.
    github = posting_repository(bundle, first_id=40)
    state = {"published": {"head_sha": "b"*40, "conclusion": "success", "code": "VERIFIED", "run_id": 100,
                           "run_attempt": 1, "review_ids": [7], "check_run_id": 30}}
    def exhausted(*args): raise publisher.Denied("API_BUDGET")
    monkeypatch.setattr(publisher, "collect", exhausted)
    report = publisher.publish(github, bundle["settings"], bundle["gate_policy"], 5, 100, state)
    assert [(w["conclusion"], w["output"]["summary"]) for _, w in github.posts] == [("failure", "API_BUDGET")]
    assert (report["decision"], report["code"], report["check_run_id"]) == ("BLOCK", "API_BUDGET", 41)
    assert state["published"]["conclusion"] == "failure"


def test_real_client_still_posts_the_failure_after_verification_spends_the_whole_budget(bundle, monkeypatch):
    # 只替換對 GitHub 的 HTTP 傳輸；預算由真正的 client 計算並真的耗盡。 / Only the HTTP transport to GitHub is
    # faked; the real client counts the budget and genuinely runs out.
    posts = []

    class Response:
        def __init__(self, value): self.body = json.dumps(value).encode()
        def __enter__(self): return self
        def __exit__(self, *exc): return False
        def read(self, limit): return self.body[:limit]

    class Transport:
        def open(self, request, timeout):
            if request.get_method() == "POST":
                payload = json.loads(request.data)
                posts.append(payload)
                return Response({"id": 77, "app": {"id": 42}, "head_sha": payload["head_sha"],
                                 "conclusion": payload["conclusion"]})
            return Response(bundle["pr"] if request.full_url.endswith("/pulls/5") else {})

    client = publisher.GitHub("synthetic-token")
    client.opener = Transport()
    prefix = "/repos/" + bundle["settings"]["repository"]
    def spend_everything(*args):
        while True:
            client.api(prefix + "/commits/" + "b"*40)
    monkeypatch.setattr(publisher, "collect", spend_everything)
    state = {"published": {"head_sha": "b"*40, "conclusion": "success", "code": "VERIFIED", "run_id": 100,
                           "run_attempt": 1, "review_ids": [7], "check_run_id": 30}}
    report = publisher.publish(client, bundle["settings"], bundle["gate_policy"], 5, 100, state)
    assert [(p["conclusion"], p["output"]["summary"]) for p in posts] == [("failure", "API_BUDGET")]
    assert (report["decision"], report["code"], report["check_run_id"]) == ("BLOCK", "API_BUDGET", 77)


@pytest.mark.parametrize("code", ["GITHUB_RATE_LIMIT"])
def test_throttling_backs_off_without_posting(bundle, monkeypatch, code):
    github = posting_repository(bundle)
    def throttled(*args): raise publisher.Denied(code)
    monkeypatch.setattr(publisher, "collect", throttled)
    state = {}
    with pytest.raises(publisher.Denied, match=code):
        publisher.publish(github, bundle["settings"], bundle["gate_policy"], 5, 100, state)
    assert github.posts == [] and state["backoff_until"] > datetime.now(timezone.utc).timestamp()


def test_unrelated_fork_runs_do_not_block_but_a_newer_same_head_run_does(bundle):
    # fork head 的 pull_requests 可為空，不可成為阻擋他人的手段。 / GitHub leaves pull_requests empty for fork heads; that must not be a denial lever.
    bundle["newer_runs"] = [bundle["run"], {"id": 500, "head_sha": "d"*40, "pull_requests": []}]
    assert publisher.validate_bundle(**bundle)["run_id"] == 100
    bundle["newer_runs"].append({"id": 501, "head_sha": "b"*40, "head_branch": "feature", "head_repository": {"id": 10}, "pull_requests": []})
    with pytest.raises(publisher.Denied, match="NEWER_RUN_EXISTS"):
        publisher.validate_bundle(**bundle)


def test_blob_cache_skips_refetch_without_changing_the_manifest(tmp_path):
    (tmp_path / "README.md").write_text("synthetic\n")
    data = (tmp_path / "README.md").read_bytes()
    sha = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    github = FakeGitHub("owner/repo")
    github.add("git/trees/" + "a"*40 + "?recursive=1", {
        "tree": [{"path": "README.md", "type": "blob", "mode": "100644", "size": len(data), "sha": sha}],
        "truncated": False})
    github.add(f"git/blobs/{sha}", {"encoding": "base64", "size": len(data), "content": base64.b64encode(data).decode()})
    reader, cache = GitHubReader(github, "owner/repo"), {}
    first = publisher.remote_subject(reader, "a"*40, cache)
    second = publisher.remote_subject(reader, "a"*40, cache)
    fetched = [path for _, path, _ in github.requests if "/git/blobs/" in path]
    assert first == second == subject_digest(tmp_path) and len(fetched) == 1
    assert cache == {sha: hashlib.sha256(data).hexdigest()}


def test_example_reviewers_match_the_ci_guard_policy():
    example = json.loads((ROOT / "security/trusted-publisher.example.json").read_text())
    trust = json.loads((ROOT / "security/trust-policy.json").read_text())
    assert example["reviewers"] == trust["baseline_reviewers"]


def test_publisher_state_file_rejects_tampered_cache(tmp_path):
    from scripts.publish_trusted_check import load_state
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"blobs": {"a"*40: "not-a-digest"}, "backoff_until": "soon",
                                 "published": {"check_run_id": 1}}))
    loaded = load_state(state)
    assert loaded["blobs"] == {} and "backoff_until" not in loaded and loaded["published"] == {"check_run_id": 1}
    state.write_text("{")
    assert load_state(state) == {}
    assert load_state(tmp_path / "absent.json") == {}


def test_unconfigured_example_cannot_issue_live_token(bundle):
    settings = json.loads((ROOT / "security/trusted-publisher.example.json").read_text())
    with pytest.raises(publisher.Denied, match="SETTINGS_INCOMPLETE"):
        publisher.validate_settings(settings, bundle["gate_policy"])


@pytest.mark.parametrize("attack", ["missing", "error", "findings", "swapped_failure", "history", "candidate_history", "candidate_subject",
                                    "cleanup", "missing_case", "invalid_case_type", "fake_junit_count"])
def test_seeded_defect_must_have_real_complete_negative_evidence(bundle, attack):
    path = next(p for p in bundle["files"] if "22222222" in p)
    if attack == "missing": del bundle["files"][path]
    elif attack == "error": mutate_json(bundle, path, lambda d: d.update(execution="ERROR"))
    elif attack == "findings": mutate_json(bundle, path, lambda d: d["records"][2].update(findings=4))
    elif attack == "swapped_failure":
        def swap(d):
            cases = d["records"][2]["cases"]
            failing = next(c for c in cases if not c["passed"])
            passing = next(c for c in cases if c["passed"])
            failing["passed"], passing["passed"] = True, False
        mutate_json(bundle, path, swap)
    elif attack == "history": mutate_json(bundle, path, lambda d: d["records"][1]["evidence"]["coverage"].update(history_head="d"*40))
    # 對候選執行負例，不能證明 evaluator oracle 正確。 / A negative run against the candidate proves nothing about the evaluator's oracle.
    elif attack == "candidate_history": mutate_json(bundle, path, lambda d: d["records"][1]["evidence"]["coverage"].update(history_head="b"*40))
    elif attack == "candidate_subject":
        def rebind(d):
            d["subject_digest"] = bundle["subject"]
            for record in d["records"]:
                record["subject_digest"] = bundle["subject"]
        mutate_json(bundle, path, rebind)
    elif attack == "cleanup": mutate_json(bundle, path, lambda d: d["cleanup"].update(completed=False))
    elif attack == "missing_case": mutate_json(bundle, path, lambda d: d["records"][2]["cases"].pop())
    elif attack == "invalid_case_type": mutate_json(bundle, path, lambda d: d["records"][2]["cases"][-1].update(passed="true"))
    elif attack == "fake_junit_count": bundle["files"]["trusted/artifacts/pytest.xml"] = b'<testsuite tests="360"/>'
    with pytest.raises(ValueError, match='^(?:JUNIT_COUNTS|NEGATIVE_BINDING|NEGATIVE_CLEANUP|NEGATIVE_EVIDENCE_MISSING|NEGATIVE_FINDINGS|NEGATIVE_HISTORY|invalid\\ case\\ coverage)$'): publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("change", ["none", "head", "rerun", "new_run", "review_dismissed", "review_permission",
                                    "foreign_base", "run_branch", "review_repeated"])
def test_publication_rechecks_mutable_state_before_green(bundle, monkeypatch, change):
    run = copy.deepcopy(bundle["run"])
    reviews = copy.deepcopy(bundle["reviews"])
    fresh = copy.deepcopy(bundle["pr"])
    fresh["head"].update(ref="feature", repo={"id": 10, "full_name": "owner/repo"})
    run.update(head_branch="feature", head_repository={"id": 10})
    if change == "head": fresh["head"]["sha"] = "d"*40
    if change == "rerun": run["run_attempt"] = 2
    if change == "run_branch": run["head_branch"] = "other-feature"
    if change == "review_dismissed": reviews.append({**reviews[0], "id": 12, "state": "DISMISSED"})
    # 同一審查者多次核准只查一次權限，才不會耗盡呼叫預算。 / Repeated approvals by one reviewer need one lookup, sparing the call budget.
    if change == "review_repeated": reviews[:0] = [{**reviews[0], "id": i} for i in (8, 9, 10)]
    github = FakeGitHub("owner/repo")
    github.add("pulls/5", bundle["pr"])
    github.add("actions/runs/100", run)
    newer = [run, {"id": 101, "head_sha": "b"*40, "head_branch": "feature", "head_repository": {"id": 10}}]
    github.listing("actions/workflows/99/runs?event=pull_request_target&head_sha=" + "b"*40, "workflow_runs",
                   newer if change == "new_run" else [run])
    github.add("collaborators/reviewer/permission", {"role_name": "read" if change == "review_permission" else "write"})
    github.add("pulls/5/reviews", reviews)
    add_head_push(github, bundle)
    twin = copy.deepcopy(fresh)
    twin.update(number=6, state="closed")
    twin["base"]["ref"] = "untrusted"
    github.add("pulls?state=all&head=owner:feature", [fresh, twin] if change == "foreign_base" else [fresh])
    for number in (5, 6):
        github.add(f"issues/{number}/timeline", [])
    github.post_reply = lambda path, payload: {"id": 30, "app": {"id": 42}, "head_sha": "b"*40,
                                               "conclusion": payload.get("conclusion")}
    def collected(*args):
        # 收集完成後 PR 才改變：發布前的重查必須看到新狀態。 / The PR changes after collection, so the recheck before
        # publishing must see the new state.
        github.add("pulls/5", fresh)
        return {"head_sha": "b"*40, "base_sha": "a"*40, "run_id": 100, "run_attempt": 1, "review_ids": [11],
                "excluded_identities": []}
    monkeypatch.setattr(publisher, "collect", collected)
    report = publisher.publish(github, bundle["settings"], bundle["gate_policy"], 5, 100)
    writes = [payload for _, payload in github.posts]
    permission_lookups = [path for _, path, _ in github.requests if path.endswith("/permission")]
    assert len(writes) == 1 and writes[0]["status"] == "completed"
    assert len(permission_lookups) == len(set(permission_lookups))
    assert writes[-1]["conclusion"] == ("success" if change in ("none", "review_repeated") else "failure")
    assert report["decision"] == ("ALLOW" if change in ("none", "review_repeated") else "BLOCK")


@pytest.mark.parametrize("attack", ["writable_parent", "symlink_parent"])
def test_live_config_rejects_replaceable_parent(tmp_path, attack):
    import os
    from scripts.publish_trusted_check import read_config
    folder = tmp_path / "config"
    folder.mkdir()
    config = folder / "publisher.json"
    config.write_text("{}")
    config.chmod(0o444)
    if attack == "writable_parent":
        folder.chmod(0o777)
    else:
        link = tmp_path / "linked"
        link.symlink_to(folder, target_is_directory=True)
        config = link / config.name
    with pytest.raises(publisher.Denied, match="CONFIG_PARENT"):
        read_config(config, live=True, owner_uid=os.getuid())


def test_config_validation_is_available_before_installing_root_owned_paths(tmp_path):
    from scripts.publish_trusted_check import read_config
    config = tmp_path / "publisher.json"
    config.write_text("{}")
    assert read_config(config, live=False) == b"{}"


def base_binding(twin=None, branch="feature", listed=True):
    pr = {"number": 5, "base": {"ref": "main", "repo": {"id": 10}},
          "head": {"sha": "b"*40, "ref": "feature", "repo": {"id": 10}}}
    run = {"head_sha": "b"*40, "head_branch": branch, "head_repository": {"id": 10}}
    prs = ([pr] if listed else []) + ([twin] if twin else [])
    return run, pr, prs


def test_run_for_another_head_sha_is_refused():
    run, pr, prs = base_binding()
    run["head_sha"] = "c"*40
    with pytest.raises(publisher.Denied, match="RUN_SHA"):
        publisher.validate_run_base(run, pr, prs, "main")


@pytest.mark.parametrize("twin,branch,code", [
    ({"number": 6, "base": {"ref": "evil", "repo": {"id": 10}}, "head": {"sha": "b"*40, "ref": "feature", "repo": {"id": 10, "full_name": "owner/repo"}}}, "feature", "FOREIGN_BASE_PR"),
    ({"number": 6, "base": {"ref": "main", "repo": {"id": 77}}, "head": {"sha": "b"*40, "ref": "feature", "repo": {"id": 10, "full_name": "owner/repo"}}}, "feature", "FOREIGN_BASE_PR"),
    (None, "twin", "RUN_HEAD_BRANCH"),
])
def test_run_from_a_same_head_pr_into_another_base_is_refused(twin, branch, code):
    with pytest.raises(publisher.Denied, match=code):
        publisher.validate_run_base(*base_binding(twin, branch), "main")


def test_run_base_binding_accepts_the_only_pr_and_fails_closed_on_missing_listing():
    publisher.validate_run_base(*base_binding(), "main", {5: []})
    with pytest.raises(publisher.Denied, match="PR_LISTING_INCOMPLETE"):
        publisher.validate_run_base(*base_binding(listed=False), "main")
    run, pr, prs = base_binding()
    pr["head"]["repo"] = None  # fork 已刪除，無法綁定 head 儲存庫。 / deleted fork: the head repository cannot be bound
    with pytest.raises(publisher.Denied, match="RUN_HEAD_BRANCH"):
        publisher.validate_run_base(run, pr, prs, "main")


@pytest.mark.parametrize('state', ['failure', 'skipped', 'missing'])
def test_required_mutation_step_cannot_be_omitted(bundle, state):
    steps = next(j for j in bundle['jobs'] if j['name'] == 'trusted-mutation-tests')['steps']
    step = next(s for s in steps if s['name'] == 'Offline security mutation checks')
    if state == 'missing':
        steps.remove(step)
    else:
        step['conclusion'] = state
    with pytest.raises(publisher.Denied, match='^MUTATION_STEP_INCOMPLETE$'):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize('state', ['failure', 'missing'])
def test_mutation_job_cannot_be_omitted_or_fail(bundle, state):
    job = next(j for j in bundle['jobs'] if j['name'] == 'trusted-mutation-tests')
    if state == 'missing':
        bundle['jobs'].remove(job)
    else:
        job['conclusion'] = state
    with pytest.raises(publisher.Denied, match='JOB_SOURCE'):
        publisher.validate_bundle(**bundle)


def publishable_repository(bundle, tmp_path, monkeypatch):
    """GitHub 上可發布的 PR 5：source tree、證據 artifact 與其證明彼此對得上。 / PR 5 as GitHub would serve it when it is
    publishable: the source tree, the evidence artifact and its attestation all agree."""
    from security_harness import processes
    from tests.fake_github import FakeGitHub
    head, settings = "b" * 40, bundle["settings"]
    source = tmp_path / "source"
    source.mkdir()
    (source / "README.md").write_text("synthetic\n")
    data = (source / "README.md").read_bytes()
    blob = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
    subject = subject_digest(source)
    report = next(p for p in bundle["files"] if p.endswith("/report.json") and "22222222" not in p)
    def rebind(value):
        value["subject_digest"] = subject
        for record in value["records"]:
            record["subject_digest"] = subject
    mutate_json(bundle, report, rebind)
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as evidence:
        for name, content in bundle["files"].items():
            evidence.writestr(name, content)
    raw = archive.getvalue()
    digest = hashlib.sha256(raw).hexdigest()

    github = FakeGitHub("owner/repo")
    github.add("pulls/5", bundle["pr"])
    github.add("actions/runs/100", bundle["run"])
    github.add("actions/workflows/99", {"path": settings["workflow_path"], "state": "active"})
    github.listing(f"actions/workflows/99/runs?event=pull_request_target&head_sha={head}", "workflow_runs", [bundle["run"]])
    github.listing("actions/runs/100/attempts/1/jobs", "jobs", bundle["jobs"])
    github.listing("actions/runs/100/artifacts", "artifacts", [
        {"id": 1, "name": "trusted-security-100-1", "expired": False, "size_in_bytes": len(raw),
         "workflow_run": {"id": 100}, "digest": "sha256:" + digest}])
    github.add("actions/artifacts/1/zip", raw)
    github.add(f"attestations/sha256:{digest}", {"attestations": [{"bundle": {"synthetic": "signed elsewhere"}}]})
    github.add("pulls/5/reviews", bundle["reviews"])
    add_head_push(github, bundle)
    github.add("collaborators/reviewer/permission", {"role_name": "write"})
    github.add("pulls?state=all&head=owner:feature", [bundle["pr"]])
    github.add("issues/5/timeline", [])
    github.add(f"commits/{head}", {"author": {"login": "author"}, "committer": {"login": "author"}})
    github.add("pulls/5/commits", [{"sha": head, "author": {"login": "author"}}])
    github.add(f"git/trees/{head}?recursive=1", {"truncated": False, "tree": [
        {"path": "README.md", "type": "blob", "mode": "100644", "size": len(data), "sha": blob}]})
    github.add(f"git/blobs/{blob}", {"encoding": "base64", "size": len(data), "content": base64.b64encode(data).decode()})

    # 證明驗證器是固定的外部執行檔；只在檔案擁有者與子程序邊界替換。 / The attestation verifier is a pinned external
    # binary; only file ownership and the subprocess boundary are substituted.
    verifier = tmp_path / "gh"
    verifier.write_bytes(b"approved-test-verifier")
    verifier.chmod(0o755)
    settings.update(attestation_verifier=str(verifier),
                    attestation_verifier_sha256=hashlib.sha256(verifier.read_bytes()).hexdigest())
    monkeypatch.setattr(publisher, "open_config", lambda path, owner: os.open(path, os.O_RDONLY))
    real_fstat = os.fstat

    def verifier_owner(fd):
        info = real_fstat(fd)
        if os.path.samestat(info, verifier.stat()):
            return os.stat_result([*info[:4], 0, *info[5:]])
        return info

    monkeypatch.setattr(publisher.os, "fstat", verifier_owner)
    statement = {"predicateType": "https://slsa.dev/provenance/v1", "subject": [{"digest": {"sha256": digest}}],
                 "predicate": {"runDetails": {"metadata": {
                     "invocationId": "https://github.com/owner/repo/actions/runs/100/attempts/1"}}}}
    monkeypatch.setattr(processes, "bounded_output",
                        lambda *args, **kwargs: json.dumps([{"verificationResult": {"statement": statement}}]).encode())
    return github, subject


def test_collect_verifies_a_publishable_pull_request_end_to_end(bundle, tmp_path, monkeypatch):
    github, subject = publishable_repository(bundle, tmp_path, monkeypatch)
    proof = publisher.collect(github, bundle["settings"], 5, 100, bundle["gate_policy"])
    assert (proof["subject_digest"], proof["review_ids"], proof["run_attempt"], proof["tests"]) == (subject, [11], 1, 360)
    assert proof["excluded_identities"] == ["author"]
    assert {method for method, _, _ in github.requests} == {"GET"}


@pytest.mark.parametrize("listing", ["actions/workflows/99/runs?event=pull_request_target&head_sha=" + "b"*40,
                                     "actions/runs/100/attempts/1/jobs", "actions/runs/100/artifacts"])
def test_collect_refuses_a_listing_whose_total_disagrees(bundle, tmp_path, monkeypatch, listing):
    github, _ = publishable_repository(bundle, tmp_path, monkeypatch)
    from tests.fake_github import route
    served = github.routes[route("/repos/owner/repo/" + listing)]
    served.total_count = len(served.items) + 1
    with pytest.raises(publisher.Denied, match="^LISTING_TOTAL$"):
        publisher.collect(github, bundle["settings"], 5, 100, bundle["gate_policy"])


def test_guard_approval_counts_after_the_same_reviewer_approves_the_head_again(bundle):
    # 審查者對同一 head 再按一次 Approve 後，guard 記錄的較早核准不再是「最新一筆」；先前因此整輪拒絕。 / After the
    # reviewer approves the same head again, the approval the guard recorded is no longer the latest one; this used
    # to refuse the whole run.
    later = {**bundle["reviews"][0], "id": 15}
    bundle["reviews"].append(later)
    assert publisher.validate_bundle(**bundle)["review_ids"] == [15]


@pytest.mark.parametrize("change", ["other_reviewer", "other_head", "not_approved"])
def test_guard_approval_must_still_be_a_real_approval_of_this_head_by_that_reviewer(bundle, change):
    later = {**bundle["reviews"][0], "id": 15}
    bundle["reviews"].append(later)
    if change == "other_reviewer":
        mutate_json(bundle, "audit/trusted-guard.json", lambda d: d["baseline_approval"].update(reviewer="someone"))
    elif change == "other_head":
        bundle["reviews"][0] = {**bundle["reviews"][0], "commit_id": "d" * 40}
    else:
        bundle["reviews"][0] = {**bundle["reviews"][0], "state": "COMMENTED"}
    with pytest.raises(publisher.Denied, match="^BASELINE_APPROVAL$"):
        publisher.validate_bundle(**bundle)


# 以下測試讓每道發布檢查都以自己的拒絕碼攔下，而非靠較晚的檢查碰巧拒絕；突變測試藉此偵測任一檢查被刪或弱化。 / The tests
# below make every publisher check refuse with its own code rather than by a later check's accident, so the mutation
# campaign detects any check being deleted or weakened.
SETTINGS_ATTACKS = {
    "schema": ("schema_version", 2, "SETTINGS_SCHEMA"),
    "repository": ("repository", "owner repo", "REPOSITORY"),
    "zero_installation": ("installation_id", 0, "SETTINGS_INCOMPLETE"),
    "check_name": ("check_name", "other/check", "CHECK_SCOPE"),
    "workflow_path": ("workflow_path", ".github/workflows/other.yml", "WORKFLOW_PATH"),
    "evaluator_sha": ("evaluator_sha", "A" * 40, "UNAPPROVED_EVALUATOR"),
    "evaluator_digest": ("evaluator_digest", "sha256:" + "e" * 64, "EVALUATOR_DIGEST"),
    "policy_digest": ("policy_digest", "F" * 64, "POLICY_DIGEST"),
    "relative_verifier": ("attestation_verifier", "tools/gh", "ATTESTATION_SETTINGS"),
    "duplicate_reviewers": ("reviewers", ["reviewer", "reviewer"], "REVIEWERS"),
    "malformed_reviewer": ("reviewers", ["bad name"], "REVIEWERS"),
}


@pytest.mark.parametrize("attack", sorted(SETTINGS_ATTACKS))
def test_each_publisher_setting_is_refused_by_its_own_check(bundle, attack):
    key, value, code = SETTINGS_ATTACKS[attack]
    publisher.validate_settings(bundle["settings"], bundle["gate_policy"])
    bundle["settings"][key] = value
    with pytest.raises(publisher.Denied, match=f"^{code}$"):
        publisher.validate_settings(bundle["settings"], bundle["gate_policy"])


@pytest.mark.parametrize("attack,code", [
    ("closed", "PR_NOT_REVIEWABLE"), ("draft", "PR_NOT_REVIEWABLE"), ("base_repository", "PR_REPOSITORY"),
    ("base_name", "PR_REPOSITORY"), ("base_ref", "PR_REPOSITORY"), ("candidate_sha", "CANDIDATE_SHA")])
def test_pull_request_is_refused_by_its_own_check(bundle, attack, code):
    # review_decision 也拒絕 draft；此處直接驗證 validate_pr，讓它不被較晚的重複檢查掩蓋。 / review_decision refuses drafts
    # too; validate_pr is checked directly so the later duplicate cannot mask its removal.
    pr = bundle["pr"]
    publisher.validate_pr(pr, bundle["settings"])
    if attack == "closed": pr["state"] = "closed"
    elif attack == "draft": pr["draft"] = True
    elif attack == "base_repository": pr["base"]["repo"]["id"] = 20
    elif attack == "base_name": pr["base"]["repo"]["full_name"] = "owner/other"
    elif attack == "base_ref": pr["base"]["ref"] = "release"
    else: pr["head"]["sha"] = "B" * 40
    with pytest.raises(publisher.Denied, match=f"^{code}$"):
        publisher.validate_pr(pr, bundle["settings"])


@pytest.mark.parametrize("other,code", [
    ({"id": "101", "head_sha": "b" * 40}, "RUN_LISTING"),
    ({"id": 101}, "RUN_LISTING"),
    ({"id": 101, "head_sha": "b" * 40, "head_branch": "feature"}, "RUN_LISTING_IDENTITY"),
    ({"id": 101, "head_sha": "b" * 40, "head_repository": {"id": 10}}, "RUN_LISTING_IDENTITY")])
def test_malformed_run_listing_entries_fail_closed(bundle, other, code):
    with pytest.raises(publisher.Denied, match=f"^{code}$"):
        publisher.reject_newer_runs(bundle["run"], [bundle["run"], other], "b" * 40)


def test_older_run_of_the_same_head_does_not_supersede_this_run(bundle):
    older = {**bundle["run"], "id": 99}
    publisher.reject_newer_runs(bundle["run"], [older, bundle["run"]], "b" * 40)


def junit(tests=360, cases=360, child=b"", padding=0):
    body = b"".join(f'<testcase classname="synthetic" name="case_{i}">'.encode() + child + b"</testcase>"
                    for i in range(cases))
    return (f'<testsuites><testsuite tests="{tests}" failures="0" errors="0" skipped="0">'.encode() + body
            + b" " * padding + b"</testsuite></testsuites>")


def test_junit_at_the_size_limit_is_accepted_and_one_byte_more_is_refused(bundle):
    limit = 2 * 1024**2
    exact = junit(padding=limit - len(junit()))
    assert len(exact) == limit
    bundle["files"]["trusted/artifacts/pytest.xml"] = exact
    assert publisher.validate_bundle(**bundle)["tests"] == 360
    bundle["files"]["trusted/artifacts/pytest.xml"] = exact[:-len(b"</testsuites>")] + b" </testsuites>"
    with pytest.raises(publisher.Denied, match="^JUNIT_LIMIT$"):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("attack,code", [
    ("foreign_root", "JUNIT_ROOT"), ("no_suites", "NO_REGRESSIONS"), ("count_above_cases", "JUNIT_CASES"),
    ("failure_element", "JUNIT_CASES"), ("below_floor", "REGRESSION_FAILURE"), ("latest_pointer", "LATEST_POINTER"),
    ("blocked_report", "REPORT_NOT_ALLOW"), ("negative_other_gate", "NEGATIVE_GATES")])
def test_each_evidence_check_refuses_with_its_own_code(bundle, attack, code):
    files = bundle["files"]
    if attack == "foreign_root": files["trusted/artifacts/pytest.xml"] = b'<results tests="360"/>'
    elif attack == "no_suites": files["trusted/artifacts/pytest.xml"] = b"<testsuites/>"
    elif attack == "count_above_cases": files["trusted/artifacts/pytest.xml"] = junit(tests=361)
    elif attack == "failure_element": files["trusted/artifacts/pytest.xml"] = junit(child=b"<failure/>")
    elif attack == "below_floor": bundle["settings"]["minimum_regression_tests"] = 361
    elif attack == "latest_pointer": files["trusted/artifacts/latest.txt"] = b"../11111111"
    elif attack == "blocked_report":
        mutate_json(bundle, next(p for p in files if "11111111" in p), lambda d: d.update(decision="BLOCK"))
    else:
        # 缺陷版除 AUTH 以外的閘門也須正常完成。 / Every gate of the seeded-defect run other than AUTH must still complete.
        mutate_json(bundle, next(p for p in files if "22222222" in p), lambda d: d["records"][0].update(execution="ERROR"))
    with pytest.raises(publisher.Denied, match=f"^{code}$"):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("attack,code", [
    ("attempt_zero", "RUN_ATTEMPT"), ("signing_step_failed", "ATTESTATION_STEP_INCOMPLETE"),
    ("completion_step_failed", "COMPLETION_STEP_INCOMPLETE")])
def test_run_attempt_and_final_steps_are_refused_by_their_own_checks(bundle, attack, code):
    jobs = {j["name"]: j for j in bundle["jobs"]}
    if attack == "attempt_zero": bundle["run"]["run_attempt"] = 0
    elif attack == "signing_step_failed":
        jobs["Attest evaluator-owned evidence"]["steps"][0]["conclusion"] = "failure"
    else: jobs["trusted-security-pilot"]["steps"][0]["conclusion"] = "failure"
    with pytest.raises(publisher.Denied, match=f"^{code}$"):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("variant", ["fixed", "vulnerable"])
@pytest.mark.parametrize("field", ["scanner", "updated_at", "full_lock"])
def test_publication_requires_matching_scan_database_and_full_lock(bundle, variant, field):
    def change(data):
        records = {r["gate"]: r for r in data["records"]}
        if field == "full_lock":
            records["G1"]["sca"]["lock_sha256"] = "e" * 64
            records["AUTH"]["isolation"].update(candidate_lock_sha256="e"*64, runtime_lock_sha256="e"*64)
        else:
            database = records["G1"]["images"]["database"]
            database[field] = ("0.78.0" if field == "scanner" else
                               (bundle["now"] - timedelta(minutes=1)).isoformat())

    path = next(p for p, raw in bundle["files"].items()
                if p.endswith("/report.json") and json.loads(raw)["variant"] == variant)
    mutate_json(bundle, path, change)
    code = "FULL_LOCK_MISMATCH" if field == "full_lock" else "IMAGE_DATABASE_CHANGED"
    with pytest.raises(publisher.Denied, match=f"^{code}$"):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("role", ["runtime", "database"])
@pytest.mark.parametrize("change", ["missing", "moved", "changed", "wrong-image", "oversized"])
def test_publisher_requires_both_build_inventories(bundle, role, change):
    files = bundle["files"]
    path = next(k for k in files if k.endswith(f"/sbom-{role}.cdx.json"))
    if change == "missing":
        del files[path]
    elif change == "moved":
        files["trusted/artifacts/other/" + path.split("/")[-1]] = files.pop(path)
    elif change == "changed":
        files[path] += b" "
    elif change == "oversized":
        files[path] = b"x" * (8 * 1024**2 + 1)
    else:
        mutate_json(bundle, path, lambda doc: doc["metadata"]["component"].update(name="sha256:"+"c"*64))
        build = path.rsplit("/", 1)[0] + "/report.json"
        mutate_json(bundle, build, lambda report: report.update({role+"_sbom_sha256": hashlib.sha256(files[path]).hexdigest()}))
    with pytest.raises(publisher.Denied, match="ARTIFACT_ENTRY|BUILD_EVIDENCE|EVIDENCE_FILE_MISSING"):
        bundle["files"] = publisher.unpack_evidence(zipped_files(files))
        publisher.validate_bundle(**bundle)


def zipped_files(files):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as evidence:
        for name, content in files.items():
            evidence.writestr(name, content)
    return archive.getvalue()


@pytest.mark.parametrize("report", ["11111111", "22222222"])
@pytest.mark.parametrize("role", ["runtime", "database"])
def test_both_authorization_runs_use_the_inventoried_images(bundle, report, role):
    def change(data):
        isolation = next(r for r in data["records"] if r["gate"] == "AUTH")["isolation"]
        target = isolation if role == "runtime" else isolation["database"]
        target["image_id"] = "sha256:" + "c"*64
    path = next(p for p in bundle["files"] if report in p and p.endswith("/report.json"))
    mutate_json(bundle, path, change)
    with pytest.raises(publisher.Denied, match="BUILD_EVIDENCE"):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("change", ["skipped", "duplicate", "late"])
def test_inventory_must_precede_database_start(bundle, change):
    steps = bundle["jobs"][0]["steps"]
    step = next(s for s in steps if s["name"] == "Verify built image inventories")
    if change == "skipped":
        step["conclusion"] = "skipped"
    elif change == "duplicate":
        steps.append(step.copy())
    else:
        steps.remove(step)
        steps.append(step)
    with pytest.raises(publisher.Denied, match="REQUIRED_STEP_INCOMPLETE"):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("change", ["attempt", "run", "receipt", "report", "failed-build", "missing-package", "tools",
                                    "missing-input", "wrong-input", "missing-apk", "wrong-apk", "wrong-os",
                                    "arch", "distro"])
def test_publisher_binds_the_build_to_one_attempt_and_both_runs(bundle, change):
    files = bundle["files"]
    prefix = "trusted/artifacts/" + files["trusted/artifacts/runtime-build-latest.txt"].decode().strip() + "/"
    if change == "receipt":
        mutate_json(bundle, prefix+"database-start.json", lambda item: item.update(image_id="sha256:"+"c"*64))
    elif change == "report":
        files[prefix+"report.json"] += b" "
    else:
        build = json.loads(files[prefix+"report.json"])
        if change == "missing-input":
            del build["build_inputs"]["server_sha256"]
        elif change == "wrong-input":
            build["build_inputs"]["builder_sha256"] = "c"*64
        elif change in ("missing-apk", "wrong-apk", "wrong-os", "arch", "distro"):
            inventory = prefix+"sbom-database.cdx.json"
            rows = json.loads(files[inventory])
            if change == "missing-apk":
                rows["components"].pop()
            elif change == "wrong-apk":
                row = next(r for r in rows["components"] if r["name"] == "busybox")
                row["purl"] = row["purl"].replace("@" + row["version"] + "?", "@0.0-r0?")
                row["version"] = "0.0-r0"
            elif change in ("arch", "distro"):
                row = next(r for r in rows["components"] if r["name"] == "busybox")
                old, new = ("x86_64", "aarch64") if change == "arch" else ("3.25.1", "3.24.0")
                row["purl"] = row["purl"].replace(old, new)
            else:
                rows["components"][0]["name"] = "other"
            files[inventory] = json.dumps(rows).encode()
            build["database_sbom_sha256"] = hashlib.sha256(files[inventory]).hexdigest()
        elif change == "missing-package":
            inventory = prefix+"sbom-runtime.cdx.json"
            mutate_json(bundle, inventory, lambda item: item["components"].pop())
            build["runtime_sbom_sha256"] = hashlib.sha256(files[inventory]).hexdigest()
        elif change == "tools":
            build["build_inputs"]["tools_sha256"] = "c"*64
        elif change == "failed-build":
            build["decision"] = "BLOCK"
        else:
            build["ci_run_attempt" if change == "attempt" else "ci_run_id"] += 1
        files[prefix+"report.json"] = json.dumps(build).encode()
        digest = hashlib.sha256(files[prefix+"report.json"]).hexdigest()
        mutate_json(bundle, prefix+"database-start.json", lambda item: item.update(build_report_sha256=digest))
        for path in files:
            if path.endswith("/report.json") and not path.startswith(prefix):
                mutate_json(bundle, path, lambda item: item["records"][2]["isolation"].update(build_report_sha256=digest))
    with pytest.raises(publisher.Denied, match="BUILD_EVIDENCE") as denied:
        publisher.validate_bundle(**bundle)
    if change in ("wrong-apk", "missing-apk"):
        assert str(denied.value.__cause__) == "missing Alpine fix"
    elif change in ("arch", "distro"):
        assert str(denied.value.__cause__) == "invalid Alpine package platform"



def test_seeded_image_lock_must_match_the_verified_build(bundle):
    path = next(p for p in bundle["files"] if "22222222" in p and p.endswith("/report.json"))
    mutate_json(bundle, path, lambda report: report["records"][0]["images"].update(lock_sha256="c"*64))
    with pytest.raises(publisher.Denied, match="^BUILD_EVIDENCE$"):
        publisher.validate_bundle(**bundle)


@pytest.mark.parametrize("variant", ["11111111", "22222222"])
@pytest.mark.parametrize("field", ["name", "version", "hashes", "pins"])
def test_publisher_checks_g1_contents_against_trusted_locks(bundle, tmp_path, variant, field):
    path = next(p for p in bundle["files"] if variant in p and p.endswith("/report.json"))

    def change(report):
        g1 = report["records"][0]
        if field == "pins":
            digest = g1["images"]["lock_sha256"]
            g1["image_pins"], g1["images"] = clean_image_evidence(tmp_path, now=bundle["now"])
            g1["images"]["lock_sha256"] = digest
        else:
            package = g1["packages"][0]
            if field == "hashes":
                package["approved_hashes"] = ["f"*64]
            else:
                query = next(q for q in g1["sca"]["queries"] if q["name"] == package["name"])
                package[field] = query[field] = "other" if field == "name" else "0.0.0"
            inventory = dependencies.sbom([{"name": p["name"], "version": p["version"], "hashes": p["approved_hashes"]}
                                           for p in g1["packages"]])
            g1["sca"].update(sbom=inventory, sbom_sha256=hashlib.sha256(dependencies.encoded(inventory)).hexdigest())

    mutate_json(bundle, path, change)
    with pytest.raises(publisher.Denied, match="BUILD_EVIDENCE"):
        publisher.validate_bundle(**bundle)
