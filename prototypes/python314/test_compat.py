"""相容性副本的隔離與鎖定檔。 / Isolation and lock checks for the compatibility copy."""
import json
import re
import subprocess
import sys

import pytest

from prototypes.python314 import compat
from security_harness.preflight import parse_lock


def test_overlay_isolated(tmp_path):
    root = compat.stage(tmp_path)
    assert root.parent == tmp_path
    assert not any((root / name).exists() for name in ('.venv', '.state', '.tools', 'artifacts'))
    assert parse_lock(root / 'requirements.lock') == parse_lock(compat.ROOT / 'requirements.lock')
    assert 'Python 3.14' in (root / 'tests/conftest.py').read_text()
    assert 'Python 3.12' in (compat.ROOT / 'tests/conftest.py').read_text()
    assert (root / 'tests/isolation_evidence.py').read_bytes() == (compat.ROOT / 'tests/isolation_evidence.py').read_bytes()
    assert 'epsilon-trusted-' not in (root / 'scripts/build_runtime.py').read_text()
    assert 'epsilon-fixture-' not in (root / 'scripts/dev_db.py').read_text()
    tools = json.loads((root / 'security/tools.lock.json').read_text())
    assert re.fullmatch(r'python:3\.14-alpine@sha256:[0-9a-f]{64}', tools['python_runtime']['image'])
    assert tools['postgres'] == json.loads((compat.ROOT / 'security/tools.lock.json').read_text())['postgres']
    for name in ('.github/workflows/security.yml', 'scripts/publish_trusted_check.py', 'security_harness/trusted_publisher.py'):
        assert (root / name).read_bytes() == (compat.ROOT / name).read_bytes()


@pytest.mark.parametrize('content', ['missing', 'guard guard'])
def test_source_drift_rejected(tmp_path, content):
    path = tmp_path / 'source'
    path.write_text(content)
    with pytest.raises(ValueError):
        compat.replace_once(path, 'guard', 'new')
    assert path.read_text() == content


def test_kerberos_boundary(tmp_path):
    root = compat.stage(tmp_path)
    subprocess.run([sys.executable, '-c', """
import json
from pathlib import Path
from security_harness.runtime_images import inventory_packages
from tests.isolation_evidence import alpine_rows
tools = json.loads(Path('security/tools.lock.json').read_text())
runtime = alpine_rows('runtime', tools)
database = alpine_rows('database', tools)
assert not any(row['name'] == 'krb5-libs' for row in runtime)
assert any(row['name'] == 'sqlite-libs' for row in runtime)
assert not any(row['name'] == 'sqlite-libs' for row in database)
kerberos = next(r for r in database if r['name'] == 'krb5-libs')
for role, rows in [('database', database), ('runtime', runtime)]:
    inventory_packages({'components': rows}, role, tools)
for role, rows in [('database', [r for r in database if r != kerberos]), ('runtime', runtime + [kerberos])]:
    try:
        inventory_packages({'components': rows}, role, tools)
    except ValueError:
        continue
    raise AssertionError(role)
"""], cwd=root, check=True)


def test_manual_compatibility_workflow():
    workflow = (compat.ROOT / '.github/workflows/python314.yml').read_text()
    assert workflow.split('on:\n', 1)[1].split('jobs:', 1)[0].strip() == (
        'workflow_dispatch:\n\npermissions:\n  contents: read')
    assert "if: github.ref == format('refs/heads/{0}', github.event.repository.default_branch)" in workflow
    assert 'persist-credentials: false' in workflow and 'fetch-depth: 0' in workflow
    assert 'secrets.' not in workflow and 'publish_trusted_check' not in workflow
    actions = re.findall(r'uses: (\S+)', workflow)
    assert actions and all(re.fullmatch(r'actions/[a-z-]+@[a-f0-9]{40}', action) for action in actions)
    assert 'run: bash prototypes/python314/run.sh' in workflow


def test_matrix_preserves_independent_results(tmp_path):
    workflow = (compat.ROOT / '.github/workflows/python314.yml').read_text()
    assert 'fail-fast: false' in workflow
    matrix = workflow.split('      matrix:\n', 1)[1].split('    runs-on:', 1)[0]
    pairs = re.findall(r'^          - suite: (\w+)\n            report: (\S+)$', matrix, re.M)
    assert sorted(pairs) == [('integration', 'pytest.xml'), ('mutation', 'mutations/report.json')]
    verify, upload = workflow.split('      - id: verify\n')[1].split('      - if:', 1)
    binding, = re.findall(r'^          SUITE: (.+)$', verify, re.M)
    command, = re.findall(r'^        run: (.+)$', verify, re.M)
    path, = re.findall(r'^          path: (.+)$', upload, re.M)
    assert 'if-no-files-found: error' in upload and 'python314-${{ matrix.suite }}-' in upload
    child = tmp_path / 'bash'
    child.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
    child.chmod(0o700)
    for suite, report in pairs:
        env = {'PATH': str(tmp_path), 'SUITE': binding.replace('${{ matrix.suite }}', suite)}
        args = subprocess.check_output(['/bin/bash', '-ec', command], env=env, cwd=tmp_path, text=True)
        assert args.splitlines() == ['prototypes/python314/run.sh', suite]
        expanded = path.replace('${{ matrix.report }}', report).replace('${{ steps.verify.outputs.repo }}', '/tmp/repo')
        assert expanded == '/tmp/repo/artifacts/' + report


@pytest.mark.parametrize('ref,accepted', [
    ('refs/heads/Main', True), ('refs/heads/main', False), ('refs/tags/Main', False),
    ('refs/heads/Main/sub', False), ('refs/heads/MAIN', False),
])
def test_exact_branch_before_checkout(ref, accepted):
    workflow = (compat.ROOT / '.github/workflows/python314.yml').read_text()
    before_checkout = workflow.split('uses: actions/checkout', 1)[0]
    assert 'DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}' in before_checkout
    command, = re.findall(r'^        run: (.+)$', before_checkout, re.MULTILINE)
    check = subprocess.run(['bash', '-ec', command], env={'GITHUB_REF': ref, 'DEFAULT_BRANCH': 'Main'})
    assert (check.returncode == 0) is accepted


@pytest.mark.parametrize('failed', ['integration', 'mutation', 'neither'])
def test_local_runner_attempts_both_suites_and_preserves_failure(tmp_path, failed):
    child = tmp_path / 'bash'
    child.write_text('#!/bin/sh\necho "$2" >> suites\nif [ "$2" = "$FAILED" ]; then exit 7; fi\n')
    child.chmod(0o700)
    result = subprocess.run(['/bin/bash', compat.ROOT / 'prototypes/python314/run.sh'],
                            cwd=tmp_path, env={'PATH': str(tmp_path), 'FAILED': failed})
    assert (tmp_path / 'suites').read_text().splitlines() == ['integration', 'mutation']
    assert result.returncode == (0 if failed == 'neither' else 7)
