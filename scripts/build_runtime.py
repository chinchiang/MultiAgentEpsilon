#!/usr/bin/env python3
"""以已驗證 wheels 離線建置可信 runtime，不採用候選 Dockerfile。

Build the trusted runtime offline from verified wheels; never use a candidate Dockerfile."""
import argparse
import json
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
from security_harness.runtime_images import APK_LIMIT, apk_files, verified_apk, runtime_digests
from security_harness.image_scan import runtime_sbom, pinned_images

# 只供 evaluator 測試使用，不進入候選 runtime 映像。 / Evaluator test tooling only; kept out of the candidate runtime image.
TEST_ONLY = frozenset({'pytest', 'iniconfig', 'packaging', 'pluggy', 'pygments'})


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


def verify_runtime_inventory(inventory, expected):
    """要求建置後的 Python 套件與執行用 lock 逐項相符。

Require an exact match between the final Python inventory and the runtime lock."""
    installed = [(canonical(row["name"]), row["version"]) for row in inventory["components"]
                 if row.get("purl", "").startswith("pkg:pypi/")]
    if not installed or sorted(installed) != sorted(expected):
        raise ValueError("runtime package inventory mismatch")


def patched_base(context, tools, key):
    destination = context / "apk"
    destination.mkdir()
    for name, digest in apk_files(tools).items():
        if key == "postgres" and name.startswith("sqlite-libs-"):
            continue
        data = read_regular(ROOT / ".state/apk" / name, APK_LIMIT)
        (destination / name).write_bytes(verified_apk(data, digest))
    return f"""FROM {tools[key]['image']}
COPY apk /apk
RUN apk --no-network verify /apk/*.apk && apk --repositories-file /dev/null --no-network add /apk/*.apk && rm -rf /apk
"""


def prepare_base(pin):
    """建置前補齊並核對來源映像。 / Fetch missing source images and verify them before the build."""
    command = docker_command("image", "inspect", "--format", "{{json .RepoDigests}}", pin["ref"])
    env = docker_environment()
    result = subprocess.run(command, capture_output=True, env=env, timeout=30)
    if result.returncode:
        subprocess.run(docker_command("pull", pin["ref"]), check=True, env=env, timeout=300)
        result = subprocess.run(command, capture_output=True, check=True, env=env, timeout=30)
    refs = json.loads(result.stdout)
    if not isinstance(refs, list) or pin["name"] + "@sha256:" + pin["digest"] not in refs:
        raise ValueError("base image digest mismatch")


def build_image(context, role):
    env = {**docker_environment(), 'BUILDX_CONFIG': str(ROOT / '.state/buildx')}
    iid = context.parent / (role + ".iid")
    subprocess.run(docker_command('build', '--network=none', '--iidfile', str(iid),
                                  '--tag', f'epsilon-trusted-{role}:local', str(context)),
                   check=True, env=env, timeout=600)
    return iid.read_text().strip()


def build(audit):
    audit.stage("runtime-build")
    inputs = runtime_digests(ROOT)
    tools = json.loads((ROOT / 'security/tools.lock.json').read_text())
    for pin in pinned_images(ROOT / "security/tools.lock.json"):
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
        if role == "runtime":
            verify_runtime_inventory(observed, expected)
        write_json(inventory, observed)
        audit.data[f"{role}_sbom_sha256"] = digest_file(inventory)
        audit.data[f"{role}_image_id"] = identifier
    if runtime_digests(ROOT) != inputs:
        raise ValueError("runtime inputs changed during build")
    write_json(ROOT / ".state/runtime-image.json", {
        **inputs, "image_id": image_id, "base_image": tools["python_runtime"]["image"],
        "database_image_id": database_id, "database_base_image": tools["postgres"]["image"],
        "excluded_test_packages": excluded})
    print("Trusted offline images built", image_id, database_id)


def main(argv=None):
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    audit = AuditRun(ROOT, 'runtime-build')
    try:
        build(audit)
        audit.data.update(decision='ALLOW', reasons=[])
    except (Exception, KeyboardInterrupt, SystemExit) as exc:
        audit.fail(exc)
    return audit.finish()


if __name__ == '__main__':
    raise SystemExit(main())
