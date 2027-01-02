"""最小化來源的清冊與追蹤。 / Minimal source inventory and tracking."""
from hashlib import sha256

import pytest

from prototypes.python314 import minimal


def test_base_must_contain_only_expected_apks():
    spec = {'runtime': ['python3'], 'packages': {'python3': {'version': '3.14.11-r0', 'arch': 'x86_64'}}}
    inventory = {'components': [
        {'name': 'alpine', 'type': 'operating-system', 'version': '3.25.1'},
        {'name': 'python3', 'version': '3.14.11-r0', 'type': 'library',
         'purl': 'pkg:apk/alpine/python3@3.14.11-r0?arch=x86_64&distro=3.25.1'}]}
    assert minimal.py.package_coverage(inventory, spec, wheel_count=0)['packages']['alpine', 'python3'] == ('3.14.11-r0', 'x86_64')
    for change in ([], inventory['components'][:1], inventory['components'] * 2):
        with pytest.raises(ValueError):
            minimal.py.package_coverage({'components': change}, spec, wheel_count=0)
    inventory['components'][1]['version'] = '3.14.10-r0'
    with pytest.raises(ValueError):
        minimal.py.package_coverage(inventory, spec, wheel_count=0)


def test_source_findings_keep_distinct_targets_and_unresolved_rows():
    row = {'image': 'postgres', 'version': 'v1', 'package': 'stdlib', 'severity': 'HIGH',
           'vulnerability_id': 'CVE-2025-68121'}
    rows = [dict(row, target_sha256=sha256(name.encode()).hexdigest()) for name in ('one', 'two')]
    result = minimal.trace(rows, {}, [])
    assert len(result) == 2 and all(r['disposition'] == 'absent' for r in result)
    changed = minimal.trace(rows, {('gobinary', 'stdlib'): ('v2', None)}, [dict(row, version='v2')])
    assert all(r['disposition'] == 'still_reported' for r in changed)
    assert minimal.trace(rows, {('gobinary', 'stdlib'): ('v1', None)}, [])[0]['disposition'] == 'unchanged'
    assert minimal.trace(rows, {('gobinary', 'stdlib'): ('v2', None)}, [])[0]['disposition'] == 'changed'


def test_original_source_layers_must_not_be_inherited():
    minimal.verify_layers(['fresh'], ['fresh', 'application'], ['old'])
    for base, final in [([], []), (['fresh'], ['other']), (['old'], ['old']), (['fresh'], ['fresh', 'old'])]:
        with pytest.raises(ValueError):
            minimal.verify_layers(base, final, ['old'])


def postgres_report():
    apk = {'Type': 'alpine', 'Class': 'os-pkgs', 'Target': 'alpine', 'Packages': [
        {'Name': name, 'Version': '1'} for name in ('busybox', 'busybox-binsh', 'ssl_client', 'krb5-libs')]}
    go = {'Type': 'gobinary', 'Class': 'lang-pkgs', 'Target': 'usr/local/bin/gosu',
          'Packages': [{'Name': name, 'Version': 'v1.24.6'} for name in ('stdlib', 'golang.org/x/sys')],
          'Vulnerabilities': [{'PkgName': 'stdlib', 'InstalledVersion': 'v1.24.6',
                               'VulnerabilityID': 'CVE-2025-68121', 'Severity': 'CRITICAL',
                               'FixedVersion': '1.24.13, 1.25.7, 1.26.0-rc.3'}]}
    return {'Results': [apk, go]}


def details(report):
    pin = {'key': 'postgres', 'ref': 'postgres:17'}
    return minimal.source_details('postgres', report, minimal.scan.target_findings(pin, report['Results']))


def test_missing_gosu_target_cannot_be_counted_as_clean():
    report = postgres_report()
    assert len(details(report)) == 1
    report['Results'].pop()
    with pytest.raises(ValueError, match='incomplete scanner report'):
        details(report)


def test_findings_must_belong_to_scanned_packages():
    report = postgres_report()
    assert len(details(report)) == 1
    report['Results'][1]['Vulnerabilities'][0]['InstalledVersion'] = 'wrong'
    with pytest.raises(ValueError, match='finding outside inventory'):
        details(report)


@pytest.mark.parametrize('bad', [None, {}, ['1.0'], '1.0\nprivate', 'https://example.org', '1.' + '0'*80,
                                 '1.2, '*8 + '1.3', '', '1.2.3, ', '1.2.3-private'])
def test_fixed_versions_reject_unexpected_data(bad):
    report = postgres_report()
    report['Results'][1]['Vulnerabilities'][0]['FixedVersion'] = bad
    with pytest.raises(ValueError, match='fixed version'):
        details(report)


@pytest.mark.parametrize('script', [minimal.__file__, minimal.py.__file__])
def test_bad_arguments_never_signal_prototype_pass(tmp_path, script):
    import subprocess
    import sys
    result = subprocess.run([sys.executable, '-BI', script, '--private-argument'],
                            cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 64
    assert 'private-argument' not in result.stderr + result.stdout


def test_database_builder_and_layer_must_match():
    builder, image, layer = ('sha256:' + digit*64 for digit in '123')
    result = dict(image=image, layer=layer, builder=builder)
    info = {'Id': image, 'RootFS': {'Layers': [layer]}, 'Config': {'User': '70:70'}}
    minimal.py.check_database_identity(result, builder, info)
    with pytest.raises(ValueError):
        minimal.py.check_database_identity(result, builder, {**info, 'Config': {'User': '0:0'}})
    for field in ('builder', 'layer', 'image'):
        with pytest.raises(ValueError):
            minimal.py.check_database_identity({**result, field: 'sha256:' + 'a'*64}, builder, info)
    with pytest.raises(ValueError):
        minimal.py.check_database_identity(result, builder, {**info, 'RootFS': {'Layers': [layer, layer]}})


@pytest.mark.parametrize('change', ['removed', 'added', 'replaced', 'metadata', 'inventory', 'duplicate'])
def test_source_drift_is_blocked(change):
    report = postgres_report()
    rows = details(report)
    expected = minimal.source_record(report, rows)
    checks = {}
    report['Results'].reverse()
    minimal.verify_source(expected, report, rows, checks)
    if change == 'removed':
        rows.clear()
    elif change == 'added':
        rows.append(dict(rows[0], vulnerability_id='CVE-2025-99999'))
    elif change == 'replaced':
        rows[0] = dict(rows[0], vulnerability_id='CVE-2025-99999')
    elif change == 'metadata':
        rows[0] = dict(rows[0], fixed_versions='1.2')
    elif change == 'duplicate':
        rows.append(rows[0])
    else:
        report['Results'][0]['Packages'].pop()
    with pytest.raises(ValueError):
        minimal.verify_source(expected, report, rows, checks)


def test_reviewed_baseline():
    baseline = minimal.scan.strict_json(minimal.snapshot()['source-baseline.json'])
    db = baseline['database']
    digest = baseline['scanner_sha256']
    minimal.verify_reference(baseline, db, digest)
    minimal.verify_reference(baseline, {**db, 'updated_at': '2027-01-01T00:00:00Z'}, digest)
    for key, value in [('scanner', 'other'), ('schema', 3), ('updated_at', '2025-01-01T00:00:00Z')]:
        with pytest.raises(ValueError):
            minimal.verify_reference(baseline, {**db, key: value}, digest)
    with pytest.raises(ValueError):
        minimal.verify_reference(baseline, db, '0'*64)
