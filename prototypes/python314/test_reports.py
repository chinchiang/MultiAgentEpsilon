"""驗證上傳報告只含必要資訊。 / Validate minimal reports before upload."""
import xml.etree.ElementTree as ET

import pytest

from prototypes.python314 import reports

XML = b'''<testsuites><testsuite tests="1" failures="1" errors="0" skipped="0" time="1.2" hostname="PRIVATE">
<properties><property name="PRIVATE" value="PRIVATE"/></properties>
<testcase name="test_x[PRIVATE]" classname="PRIVATE" time="1.0">
<failure message="PRIVATE" type="PRIVATE">PRIVATE</failure><system-out>PRIVATE</system-out>
<system-err>PRIVATE</system-err></testcase></testsuite></testsuites>'''


def test_junit_rebuilt_from_allowlist():
    clean, passed = reports.junit(XML)
    assert not passed and 'PRIVATE' not in clean
    case = ET.fromstring(clean).find('./testsuite/testcase')
    assert case.attrib['name'] and case.get('time') == '1.0'
    assert case.find('failure') is not None


@pytest.mark.parametrize('raw', [
    b'', b'<testsuites/>', XML.replace(b'tests="1"', b'tests="2"'),
    XML.replace(b'failures="1"', b'failures="0"'), XML.replace(b'1.0', b'NaN'),
    XML.replace(b'failure ', b'unknown ').replace(b'</failure>', b'</unknown>'),
])
def test_bad_xml_rejected(raw):
    with pytest.raises((ValueError, ET.ParseError)):
        reports.junit(raw)


def mutation():
    return {'schema_version': 1, 'status': 'COMPLETE', 'cleanup_completed': True,
            'scope': {'source.py': ['check']},
            'baselines': [{'target': 'source.py', 'tests': 1, 'passed': True, 'normalized_passed': True}],
            'counts': {'KILLED': 1, 'SURVIVED': 0, 'ERROR': 0, 'TIMEOUT': 0}, 'mutation_score': 1.0,
            'mutants': [{'id': 'source.py:check:1:0:1:delete:0', 'status': 'KILLED', 'mutant_sha256': 'a'*64}]}


@pytest.mark.parametrize('change', [
    {'status': 'INCOMPLETE'}, {'cleanup_completed': False}, {'mutants': []}, {'baselines': []},
    {'counts': {}}, {'mutation_score': 0}, {'scope': {}}, {'baseline_diagnostic': 'PRIVATE'},
])
def test_bad_mutation_evidence_rejected(change):
    valid = mutation()
    assert reports.check_mutations(valid, {'source.py': ['check']})
    with pytest.raises(ValueError):
        reports.check_mutations({**valid, **change}, {'source.py': ['check']})


@pytest.mark.parametrize('suite', ['integration', 'mutation'])
def test_missing_or_empty_report_rejected(tmp_path, suite):
    missing = tmp_path / 'absent'
    for data in (None, b'', b'{}'):
        if data is not None:
            missing.write_bytes(data)
        with pytest.raises((OSError, ValueError, ET.ParseError)):
            reports.publish(suite, missing, tmp_path)
        assert not (tmp_path / 'pytest.xml').exists()
        assert not (tmp_path / 'mutations/report.json').exists()


@pytest.mark.parametrize('failed', [True, False])
def test_real_pytest_upload_excludes_private_fields(tmp_path, monkeypatch, capfd, failed):
    monkeypatch.setattr(reports, 'ROOT', tmp_path)
    tests = tmp_path / 'tests'
    tests.mkdir()
    (tests / 'test_example.py').write_text(
        'import pytest\n'
        '@pytest.mark.parametrize("value", ["PRIVATE_PARAMETER"])\n'
        'def test_case(value):\n'
        '    print("PRIVATE_OUTPUT")\n'
        f'    if {failed}: raise ValueError("PRIVATE_ERROR")\n')
    assert reports.run('integration') == int(failed)
    raw = (tmp_path / 'artifacts/pytest.xml').read_text()
    assert 'PRIVATE' not in raw and 'PRIVATE' not in ''.join(capfd.readouterr())
    assert len(ET.fromstring(raw).findall('./testsuite/testcase/failure')) == int(failed)


def test_mutation_report_rejects_duplicate_ids():
    report = mutation()
    report['mutants'] *= 2
    report['counts']['KILLED'] = 2
    with pytest.raises(ValueError):
        reports.check_mutations(report, report['scope'])


@pytest.mark.parametrize('change', ['version', 'output', 'suffix', 'valid'])
def test_mutation_upload_only_contains_validated_results(tmp_path, change):
    import json

    report = mutation()
    report['scope'] = {name: list(target[0]) for name, target in reports.TARGETS.items()}
    report['baselines'] = [dict(report['baselines'][0], target=name) for name in report['scope']]
    report['mutants'] = [dict(report['mutants'][0], id=f'{name}:{functions[0]}:12:1:2:delete:0')
                         for name, functions in report['scope'].items()]
    report['counts']['KILLED'] = len(report['mutants'])
    if change == 'version':
        report['schema_version'] = True
    elif change == 'suffix':
        report['mutants'][0]['id'] += ':PRIVATE'
    elif change == 'output':
        report['mutants'][0]['stdout'] = 'PRIVATE'
        report['baselines'][0]['stderr'] = 'PRIVATE'
        report['output'] = 'PRIVATE'
    source = tmp_path / 'result'
    source.write_text(json.dumps(report))
    dest = tmp_path / 'mutations/report.json'
    if change in ('version', 'suffix'):
        with pytest.raises(ValueError):
            reports.publish('mutation', source, tmp_path)
        assert not dest.exists()
    else:
        assert reports.publish('mutation', source, tmp_path)
        assert 'PRIVATE' not in dest.read_text()
        assert json.loads(dest.read_text())['counts'] == report['counts']
