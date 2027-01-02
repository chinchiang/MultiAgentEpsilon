#!/usr/bin/env python3
"""以已驗證 wheels 離線建置可信 runtime，不採用候選 Dockerfile。

Build the trusted runtime offline from verified wheels; never use a candidate Dockerfile."""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
from security_harness.audit import AuditRun
from security_harness.preflight import canonical, parse_lock
from security_harness.processes import docker_command, docker_environment
from security_harness.results import write_json, digest_file, read_regular, DATABASE_USER
from security_harness.runtime_images import (APK_LIMIT, TEST_ONLY, inventory_packages, role_apks, verified_apk, runtime_digests,
                                             runtime_images, verify_runtime_inventory)
from security_harness.image_scan import runtime_sbom, read_tool_lock

def runtime_requirements(text):
    """從已核准 lock 移除測試工具；保留其餘項目的版本與雜湊原文。

Drop test-only tooling from the approved lock, keeping every other pin and hash verbatim."""
    blocks, current = [], None
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith('#'):
            current = [line]
            blocks.append(current)
        elif current is not None and line.strip().startswith('--hash='):
            current.append(line)
    kept, dropped = [], set()
    for block in blocks:
        name = canonical(block[0].split('==', 1)[0].split('[', 1)[0])
        (dropped.add(name) if name in TEST_ONLY else kept.append('\n'.join(block)))
    if dropped != TEST_ONLY:
        raise ValueError('approved lock no longer matches the test-only package set')
    return '\n'.join(kept) + '\n', sorted(dropped)


def verify_runtime_subset(full, subset):
    """僅排除測試工具，其餘名稱、版本與允許的雜湊集合必須相符。

Exclude only test tools and match every other name, version and allowed hash set."""
    approved = [r for r in parse_lock(full) if r["name"] not in TEST_ONLY]
    runtime = parse_lock(subset)
    if runtime != approved:
        raise ValueError("runtime lock subset mismatch")
    return [(r["name"], r["version"]) for r in runtime]


def patched_base(context, tools, key):
    destination = context / "apk"
    destination.mkdir()
    role = "database" if key == "postgres" else "runtime"
    for name, digest in role_apks(tools, role).items():
        data = read_regular(ROOT / ".state/apk" / name, APK_LIMIT)
        (destination / name).write_bytes(verified_apk(data, digest))
    return f"""FROM {tools[key]['image']}
COPY apk /apk
RUN apk --no-network verify /apk/*.apk && apk --repositories-file /dev/null --no-network add /apk/*.apk && rm -rf /apk
"""


def run_quiet_docker(*args, env, timeout):
    """丟棄 Docker 原始輸出，保留失敗與逾時訊號。

Discard raw Docker output while propagating failures and timeouts."""
    subprocess.run(docker_command(*args), check=True, env=env, timeout=timeout,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def prepare_base(pin):
    """建置前補齊並核對來源映像。 / Fetch missing source images and verify them before the build."""
    command = docker_command("image", "inspect", "--format", "{{json .RepoDigests}}", pin["ref"])
    env = docker_environment()
    result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, timeout=30)
    if result.returncode:
        run_quiet_docker("pull", pin["ref"], env=env, timeout=300)
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, env=env, timeout=30)
    refs = json.loads(result.stdout)
    if not isinstance(refs, list) or pin["name"] + "@sha256:" + pin["digest"] not in refs:
        raise ValueError("base image digest mismatch")


def build_image(context, role):
    env = {**docker_environment(), 'BUILDX_CONFIG': str(ROOT / '.state/buildx')}
    iid = context.parent / (role + ".iid")
    run_quiet_docker('build', '--network=none', '--iidfile', str(iid),
                     '--tag', f'epsilon-trusted-{role}:local', str(context), env=env, timeout=600)
    return iid.read_text().strip()


def build(audit):
    audit.stage("runtime-build")
    inputs = runtime_digests(ROOT)
    audit.data["build_inputs"] = inputs
    if os.environ.get("GITHUB_ACTIONS") == "true":
        audit.data.update(ci_run_id=int(os.environ["GITHUB_RUN_ID"]), ci_run_attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]))
    tools, pins, tool_digest = read_tool_lock(ROOT / "security/tools.lock.json")
    if tool_digest != inputs["tools_sha256"]:
        raise ValueError("tool lock changed")
    for pin in pins:
        prepare_base(pin)
    with tempfile.TemporaryDirectory(prefix='epsilon-runtime-') as directory:
        database = Path(directory) / "database"
        database.mkdir()
        (database / "Dockerfile").write_text(patched_base(database, tools, "postgres") +
            f"RUN rm /usr/local/bin/gosu\nUSER {DATABASE_USER}\n")
        database_id = build_image(database, "database")
        context = Path(directory) / "runtime"
        context.mkdir()
        runtime_lock, excluded = runtime_requirements((ROOT / 'requirements.lock').read_text())
        subset = context / 'requirements.lock'
        subset.write_text(runtime_lock)
        expected = verify_runtime_subset(ROOT / 'requirements.lock', subset)
        audit.data.update(full_lock_sha256=inputs["lock_sha256"], runtime_subset_sha256=digest_file(subset),
                          excluded_test_packages=excluded)
        shutil.copyfile(ROOT / 'security/runtime/server.py', context / 'server.py')
        shutil.copyfile(ROOT / 'security/runtime/request.py', context / 'request.py')
        shutil.copytree(ROOT / '.state/runtime-wheels', context / 'wheels')
        shutil.copyfile(ROOT / 'requirements-build.lock', context / 'requirements-build.lock')
        (context / 'Dockerfile').write_text(patched_base(context, tools, 'python_runtime') + '''
COPY wheels /wheels
COPY requirements-build.lock /requirements-build.lock
RUN python -m pip --isolated install --no-index --find-links=/wheels --only-binary=:all: --no-deps --require-hashes --root-user-action=ignore -r /requirements-build.lock
COPY requirements.lock /requirements.lock
RUN python -m pip --isolated install --no-index --find-links=/wheels --only-binary=:all: --no-deps --require-hashes --root-user-action=ignore -r /requirements.lock && python -m pip --isolated check && python -m pip --isolated uninstall --yes --root-user-action=ignore pip && rm -rf /usr/local/lib/python3.12/ensurepip /wheels /requirements.lock /requirements-build.lock
COPY server.py /opt/epsilon/server.py
COPY request.py /opt/epsilon/request.py
RUN chmod 0755 /opt/epsilon && chmod 0444 /opt/epsilon/server.py /opt/epsilon/request.py
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
ENTRYPOINT ["python", "-I", "/opt/epsilon/server.py"]
''')
        image_id = build_image(context, "runtime")
    for role, identifier in (("runtime", image_id), ("database", database_id)):
        inventory = audit.output / f"sbom-{role}.cdx.json"
        observed = runtime_sbom(ROOT, identifier)
        inventory_packages(observed, role, tools)
        if role == "runtime":
            verify_runtime_inventory(observed, expected)
        write_json(inventory, observed)
        audit.data[f"{role}_sbom_sha256"] = digest_file(inventory)
        audit.data[f"{role}_image_id"] = identifier
    if runtime_digests(ROOT) != inputs:
        raise ValueError("runtime inputs changed during build")
    write_json(ROOT / ".state/runtime-image.json", {
        **inputs, "build_id": audit.data["run_id"], "image_id": image_id, "base_image": tools["python_runtime"]["image"],
        "database_image_id": database_id, "database_base_image": tools["postgres"]["image"],
        "excluded_test_packages": excluded})
    print("Trusted offline images built", image_id, database_id)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify-inventory", action="store_true",
                        help="啟動前核對兩份建置清冊 / Check both build inventories before startup")
    if parser.parse_args(argv).verify_inventory:
        try:
            runtime_images(ROOT)
        except Exception as exc:
            print("Inventory verification failed", type(exc).__name__, file=sys.stderr)
            return 1
        return 0
    audit = AuditRun(ROOT, 'runtime-build')
    try:
        build(audit)
        audit.data.update(decision='ALLOW', reasons=[])
    except (Exception, KeyboardInterrupt, SystemExit) as exc:
        audit.fail(exc)
    return audit.finish()


if __name__ == '__main__':
    raise SystemExit(main())
