"""僅將驗證過的相容性報告寫入上傳目錄。 / Publish only validated compatibility reports."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[2]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))

from scripts.mutation_check import TARGETS, MAX_MUTANTS
from security_harness.dependencies import strict_json
from security_harness.results import read_regular, write_json, write_text_atomic


def require(condition):
    if not condition:
        raise ValueError('invalid compatibility evidence')


def duration(node):
    value = node.get('time', '')
    require(re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,9})?', value))
    return value


def junit(raw):
    """重新建立 JUnit，不沿用文字、參數、主機名稱或屬性。 / Rebuild JUnit without raw text, parameters, hosts or properties."""
    root = ET.fromstring(raw)
    require(root.tag == 'testsuites' and len(root) == 1 and root[0].tag == 'testsuite')
    source = root[0]
    clean = ET.Element('testsuites')
    suite = ET.SubElement(clean, 'testsuite', name='pytest', time=duration(source))
    totals = {'tests': 0, 'failures': 0, 'errors': 0, 'skipped': 0}
    identifiers = set()
    for node in source:
        if node.tag == 'properties':
            continue
        require(node.tag == 'testcase' and node.get('classname') and node.get('name'))
        identity = hashlib.sha256((node.get('classname') + '\0' + node.get('name')).encode()).hexdigest()
        require(identity not in identifiers)
        identifiers.add(identity)
        case = ET.SubElement(suite, 'testcase', classname='pytest', name=identity, time=duration(node))
        totals['tests'] += 1
        for child in node:
            if child.tag in ('properties', 'system-out', 'system-err'):
                continue
            require(not len(case) and child.tag in ('failure', 'error', 'skipped'))
            totals[{'failure': 'failures', 'error': 'errors', 'skipped': 'skipped'}[child.tag]] += 1
            ET.SubElement(case, child.tag)
    require(totals['tests'] > 0)
    for key, value in totals.items():
        require(source.get(key) == str(value))
        suite.set(key, str(value))
    return ET.tostring(clean, encoding='unicode'), not any(totals[k] for k in ('failures', 'errors', 'skipped'))


def check_mutations(report, scope):
    require(isinstance(report, dict) and type(report.get('schema_version')) is int
            and report['schema_version'] == 1 and report.get('status') == 'COMPLETE')
    require(report.get('cleanup_completed') is True and 'baseline_diagnostic' not in report)
    require(report.get('scope') == scope and scope)
    baselines = report.get('baselines')
    require(isinstance(baselines, list) and len(baselines) == len(scope))
    for row in baselines:
        require(isinstance(row, dict) and row.get('passed') is True and row.get('normalized_passed') is True
                and type(row.get('tests')) is int and row['tests'] > 0)
    require({r.get('target') for r in baselines} == set(scope))
    mutants = report.get('mutants')
    require(isinstance(mutants, list) and 0 < len(mutants) <= MAX_MUTANTS)
    counts = dict.fromkeys(('KILLED', 'SURVIVED', 'TIMEOUT', 'ERROR'), 0)
    seen = set()
    targets = set()
    for row in mutants:
        require(isinstance(row, dict) and row.get('status') in counts)
        identity = row.get('id')
        require(isinstance(identity, str) and ':' in identity and identity not in seen)
        require(re.fullmatch('[0-9a-f]{64}', row.get('mutant_sha256', '')))
        parts = identity.split(':')
        require(len(parts) == 7 and parts[0] in scope and parts[1] in scope[parts[0]])
        require(parts[5] in ('delete', 'compare', 'boolean', 'negation'))
        require(all(re.fullmatch(r'[0-9]{1,10}', parts[i]) for i in (2, 3, 4, 6)))
        seen.add(identity)
        targets.add(parts[0])
        counts[row['status']] += 1
    require(targets == set(scope) and report.get('counts') == counts)
    require(all(type(n) is int for n in report['counts'].values()))
    require(type(report.get('mutation_score')) is float and report['mutation_score'] == counts['KILLED'] / len(mutants))
    return counts['KILLED'] == len(mutants)


def publish(suite, source, artifacts):
    raw = read_regular(source, 32 * 1024 * 1024)
    if suite == 'integration':
        clean, passed = junit(raw)
        write_text_atomic(artifacts / 'pytest.xml', clean)
        print('JUnit', ET.fromstring(clean)[0].attrib)
    else:
        require(suite == 'mutation')
        report = strict_json(raw)
        passed = check_mutations(report, {name: list(target[0]) for name, target in TARGETS.items()})
        clean = {key: report[key] for key in ('schema_version', 'status', 'cleanup_completed', 'scope',
                                              'counts', 'mutation_score')}
        clean['advisory_only'] = True
        clean['baselines'] = [{k: row[k] for k in ('target', 'tests', 'passed', 'normalized_passed')}
                              for row in report['baselines']]
        clean['mutants'] = [{k: row[k] for k in ('id', 'status', 'mutant_sha256')} for row in report['mutants']]
        write_json(artifacts / 'mutations/report.json', clean)
        print('Mutation', report['counts'])
    return passed


def run(suite):
    with tempfile.TemporaryDirectory(prefix='epsilon314-report-') as directory:
        source = Path(directory) / 'result'
        if suite == 'integration':
            args = ['-m', 'pytest', 'tests', '--tb=no', '--show-capture=no', '--junitxml', str(source)]
        else:
            require(suite == 'mutation')
            args = ['-I', 'scripts/mutation_check.py', '--output', str(source)]
        result = subprocess.run([sys.executable, *args], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        passed = publish(suite, source, ROOT / 'artifacts')
        return result.returncode or int(not passed)


if __name__ == '__main__':
    try:
        sys.exit(run(sys.argv[1]))
    except Exception as error:
        print('相容性報告驗證失敗 / Compatibility report verification failed', type(error).__name__)
        sys.exit(3)
