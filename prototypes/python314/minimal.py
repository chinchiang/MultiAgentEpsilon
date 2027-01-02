"""比較官方來源與獨立最小化基底，不變更 G1。 / Compare official and minimal sources without changing G1."""
from datetime import datetime
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re
import secrets
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT))

from prototypes.python312 import fetch, prototype as py
from prototypes.python314 import backport_check, compat, core_build, elf_inventory, image_build, native, system_libpq
from prototypes.python314.image_build import layers
from security_harness import image_scan as scan
from security_harness.results import read_regular, write_json
from security_harness.runtime_images import runtime_images


def verify_layers(base, final, original):
    py.require(len(base) == 1 and final[:1] == base and original and not set(final).intersection(original),
               'unexpected source layer')


def source_details(role, report, rows):
    """補上修補版本並要求已知的掃描目標。 / Attach fixed versions and require known source targets."""
    required = {'alpine': {'busybox', 'busybox-binsh', 'ssl_client'}}
    if role == 'postgres':
        required['alpine'].add('krb5-libs')
        required['gobinary'] = {'stdlib', 'golang.org/x/sys'}
    else:
        required['alpine'].add('sqlite-libs')
        required['python-pkg'] = {'setuptools'}
    details = {}
    for target in report['Results']:
        kind = target['Type']
        py.require(kind in required, 'unexpected scanner target')
        installed = {(p['Name'], p['Version']) for p in target.get('Packages', [])}
        py.require(required.pop(kind) <= {name for name, _ in installed}, 'incomplete package coverage')
        if kind == 'gobinary':
            py.require(target['Target'] == 'usr/local/bin/gosu', 'missing gosu')
        identity = sha256(target['Target'].encode()).hexdigest()
        for item in target.get('Vulnerabilities') or ():
            package = item['PkgName'], item['InstalledVersion']
            py.require(package in installed, 'finding outside inventory')
            fixed = item.get('FixedVersion')
            py.require(isinstance(fixed, str) and 0 < len(fixed) <= 398 and fixed.count(',') < 8
                       and all(len(v) <= 48 and re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,3}(?:-r[0-9]+|-rc\.[0-9]+)?', v)
                               for v in fixed.split(', ')), 'invalid fixed version')
            key = identity, *package, item['VulnerabilityID']
            py.require(key not in details, 'duplicate source finding')
            details[key] = kind, fixed
    py.require(not required and len(details) == len(rows), 'incomplete scanner report')
    result = []
    for row in rows:
        kind, fixed = details[row['target_sha256'], row['package'], row['version'], row['vulnerability_id']]
        result.append(dict(row, ecosystem=kind, fixed_versions=fixed))
    return result


def source_record(report, rows):
    packages = [[target['Class'], target['Type'], target['Target'], pkg['Name'], pkg['Version'], pkg.get('Arch')]
                for target in report['Results'] for pkg in target['Packages']]
    return dict(inventory_sha256=sha256(scan.encoded(sorted(packages, key=scan.encoded))).hexdigest(),
                packages=len(packages), findings=sorted(rows, key=scan.encoded))


def verify_reference(reference, db, scanner):
    previous = reference['database']
    py.require(reference['schema_version'] == 1 and scanner == reference['scanner_sha256']
               and db['scanner'] == previous['scanner'] and db['schema'] == previous['schema']
               and datetime.fromisoformat(db['updated_at']) >= datetime.fromisoformat(previous['updated_at']),
               'scanner baseline changed')
    py.require({role: len(source['findings']) for role, source in reference['sources'].items()}
               == {'postgres': 79, 'python_runtime': 16}, 'incomplete reference')


def verify_source(expected, report, rows, checks):
    def index(items):
        result = {(r['image'], r['ref'], r['target_sha256'], r['package'], r['version'], r['vulnerability_id']): r
                  for r in items}
        py.require(len(result) == len(items), 'duplicate source finding')
        return result

    actual = source_record(report, rows)
    old, new = index(expected['findings']), index(rows)
    checks.update(missing=len(old.keys() - new.keys()), added=len(new.keys() - old.keys()),
                  modified=sum(old[k] != new[k] for k in old.keys() & new.keys()),
                  packages=actual['packages'], inventory_sha256=actual['inventory_sha256'],
                  inventory_matches=actual['inventory_sha256'] == expected['inventory_sha256'])
    py.require(actual == expected, 'source baseline drift')


def trace(rows, packages, remaining):
    """逐筆保留來源位置，不把套件消失推論為程式碼不可達。 / Preserve each target without inferring reachability."""
    present = {(r['package'], r['vulnerability_id']) for r in remaining}
    versions = {name: version for (_, name), (version, _) in packages.items()}
    py.require(len(versions) == len(packages), 'ambiguous package')
    result = []
    for row in rows:
        name = row['package']
        version = versions.get(name)
        if (name, row['vulnerability_id']) in present:
            state = 'still_reported'
        elif version is None:
            state = 'absent'
        elif version == row['version']:
            state = 'unchanged'
        else:
            state = 'changed'
        result.append(dict(row, candidate_version=version, disposition=state))
    return result


def snapshot():
    return {name: read_regular(HERE / name, 1 << 20) for name in
            ('backport_check.py', 'stdlib_behavior.py', 'image_build.py',
             'minimal.py', 'stdlib_fixes.py', 'stdlib-fixes.json', 'core_build.py', 'core-inputs.json', 'compile_core.py',
             'elf_inventory.py', 'native.py', 'system_libpq.py', 'inputs.json', 'source-baseline.json', 'Dockerfile', 'compat.patch', '../python312/install.sh',
             '../python312/prototype.py', '../postgres17/inputs.json')}


def build(work, inputs, spec, args, trusted, built=None, fixes=None):
    context = work / 'context'
    context.mkdir()
    if args.system_libpq:
        subset = system_libpq.system_lock(context)
        if built is not None:
            core_build.replace_pin(subset)
        wheels = py.stage_wheels(subset, args.wheels, built=built)
        native_input = sha256(subset.read_bytes()).hexdigest()
    else:
        wheels = py.runtime_inputs(context, args.wheels)
        native_input = native.wheel_files(context / 'wheels' / native.WHEEL)
    for name, key in [('server.py', 'server_sha256'), ('request.py', 'request_sha256')]:
        py.require(sha256((context / name).read_bytes()).hexdigest() == trusted[key], 'bridge mismatch')
    data = py.rootfs(trusted['image_id'], args.cache, spec, 'runtime', work / 'runtime',
                     inputs['../python312/install.sh'])
    (context / 'Dockerfile').write_bytes(inputs['Dockerfile'])
    archive = context / 'runtime.tar.gz'
    if fixes:
        archive.write_bytes(data)
        patched = fixes.prepare('base', data, args.cache, spec)
        fixes.control(image_build.build(context, work / 'control', '--no-cache'))
        data = patched
    archive.write_bytes(data)
    elf_sources = elf_inventory.sources(context, args.cache, spec)
    base = image_build.build(context, work / 'base', '--target', 'base', '--no-cache')
    return base, image_build.build(context, work / 'runtime-image', '--no-cache'), wheels, native_input, elf_sources


def evaluate(args, out, evidence):
    inputs = snapshot()
    fixes = backport_check.Backports(inputs, args) if args.stdlib_fixes else None
    spec = scan.strict_json(inputs['inputs.json'])
    py.require(set(spec['runtime']) == set(spec['packages']) and len(spec['runtime']) == len(spec['packages']),
               'unexpected APK lock')
    evidence['inputs'] = {key: sha256(data).hexdigest() for key, data in inputs.items()}
    pg_lock = scan.strict_json(inputs['../postgres17/inputs.json'])
    if args.system_libpq:
        system_libpq.add_package(spec, pg_lock)
    if args.fetch:
        fetch.download(args.cache, fetch.alpine_files(spec))
    trusted = runtime_images(ROOT)
    binary = scan.verified_scanner(ROOT)
    db = scan.database_identity(binary)
    evidence.update(database=db, builder=trusted['image_id'], stage='postgres',
                    scanner_sha256=sha256(binary.read_bytes()).hexdigest(),
                    runtime_inputs=trusted['runtime_inputs_sha256'], lock=trusted['lock_sha256'],
                    build_lock=trusted['build_lock_sha256'])
    reference = scan.strict_json(inputs['source-baseline.json'])
    verify_reference(reference, db, evidence['scanner_sha256'])
    evidence['source_checks'] = checks = {'postgres': {}, 'python_runtime': {}}
    pg = py.database_image(args.postgres, out, db, builder=trusted['image_id'], record=evidence)
    pg_report = scan.strict_json((out / 'postgres/comparison.json').read_bytes())
    packages = {('alpine', n): (r['version'], r['arch']) for n, r in pg_lock['packages'].items()}
    pg_pin = next(p for p in scan.pinned_images(ROOT / 'security/tools.lock.json') if p['key'] == 'postgres')
    pg_raw = scan.strict_json(scan.checked_report(binary, pg_pin['ref'], db))
    py.require(scan.findings_for(pg_pin, pg_raw) == pg_report['baseline'], 'database source changed')
    pg_rows = source_details('postgres', pg_raw, pg_report['baseline'])
    verify_source(reference['sources']['postgres'], pg_raw, pg_rows, checks['postgres'])
    rows = trace(pg_rows, packages, pg_report['prototype'])
    pg_layers = layers(pg)
    verify_layers(pg_layers, pg_layers, layers(pg_report['source']))
    py.require(pg_layers == [evidence['postgres_layer']], 'database layer changed')
    evidence.update(postgres=pg, stage='python')
    with tempfile.TemporaryDirectory(prefix='epsilon314-') as folder:
        work = Path(folder)
        pins = scan.pinned_images(compat.stage(work) / 'security/tools.lock.json')
        pin = next(p for p in pins if p['key'] == 'python_runtime')
        original = scan.strict_json(scan.checked_report(binary, pin['ref'], db))
        baseline = source_details(pin['key'], original, scan.findings_for(pin, original))
        verify_source(reference['sources'][pin['key']], original, baseline, checks[pin['key']])
        built = None
        if args.source_core:
            evidence['stage'] = 'core'
            built = core_build.build(work, args, inputs, trusted['image_id'], binary, db, out, evidence, fixes)
        evidence['stage'] = 'build'
        base, image, wheels, native_input, elf_sources = build(work, inputs, spec, args, trusted, built, fixes)
    evidence.update(base=base, runtime=image, stage='inventory', source=pin['ref'], postgres_source=pg_report['source'])
    base_layers = layers(base)
    runtime_layers = layers(image)
    verify_layers(base_layers, runtime_layers, layers(pin['ref']))
    evidence['base_layer'] = base_layers[0]
    for label, identifier in [('base', base), ('runtime', image)]:
        inventory = scan.runtime_sbom(ROOT, identifier)
        write_json(out / (label + '.cdx.json'), inventory)
        expected = (py.package_coverage(inventory, spec, wheel_count=0) if label == 'base'
                    else py.coverage(inventory, spec, wheels))
        report = scan.strict_json(scan.checked_report(binary, identifier, db))
        findings = scan.built_findings(pin['key'], identifier, report, expected)
        if args.system_libpq:
            evidence[label + '_library_sources'] = system_libpq.scanned_sources(report)
        evidence[label + '_packages'] = len(expected['packages'])
        evidence[label + '_findings'] = len(findings)
        write_json(out / (label + '-findings.json'), findings)
        if label == 'base':
            rows.extend(trace(baseline, expected['packages'], findings))
            write_json(out / 'trace.json', rows)
        py.require(not findings, 'candidate findings')
    if fixes:
        evidence['stage'] = 'stdlib'
        evidence['stdlib'] = fixes.finish(base, image, runtime_layers, out, spec)
    evidence['stage'] = 'elf'
    evidence['elf'] = elf_inventory.review(image, runtime_layers, elf_sources, out)
    if args.source_core:
        raw = read_regular(out / 'elf-inventory.json', 4 << 20)
        py.require(sha256(raw).hexdigest() == evidence['elf']['inventory_sha256'], 'ELF evidence changed')
        core_build.verify_runtime(scan.strict_json(raw), evidence['core'])
        py.require(elf_inventory.isolated_probe(image, core_build.PROBE) is True, 'core validation failed')
        evidence['core']['validation'] = 'PASS'
    evidence['stage'] = 'native'
    if args.system_libpq:
        evidence['native'] = system_libpq.review(image, native_input)
    else:
        evidence['native'] = native.review(image, native_input, binary, db, out)
    evidence.update(stage='auth', dispositions=dict(Counter(r['disposition'] for r in rows)),
                    original_findings=len(rows), distinct_ids=len({r['vulnerability_id'] for r in rows}),
                    postgres_findings=len(pg_report['prototype']), postgres_packages=pg_report['packages'])
    py.require(all(r['disposition'] in ('changed', 'absent') for r in rows), 'unresolved source')
    evidence['probe'] = py.probe(image, (3, 14, 11))
    digest_check = py.docker('run', '--rm', '--pull=never', '--network=none', '--read-only',
                             '--cap-drop=ALL', '--security-opt=no-new-privileges',
                             '--entrypoint=/bin/busybox', image, 'sha256sum',
                             '/opt/epsilon/server.py', '/opt/epsilon/request.py')
    hashes = [line.split()[0] for line in digest_check.stdout.splitlines()]
    py.require(hashes == [trusted['server_sha256'], trusted['request_sha256']], 'installed bridge changed')
    evidence['bridge_sha256'] = hashes
    for variant in ('fixed', 'vulnerable'):
        evidence[variant] = py.exercise(image, pg, variant)
    py.require(snapshot() == inputs and scan.database_identity(binary) == db
               and scan.verified_scanner(ROOT) == binary and runtime_images(ROOT) == trusted, 'inputs changed')
    if fixes:
        fixes.verify_reports(out)
    evidence.update(stage='complete', prototype='PASS')


def main():
    parser = py.PrototypeParser(allow_abbrev=False, description=__doc__)
    parser.add_argument('cache', type=Path, help='Alpine 套件快照 / Alpine package snapshot')
    parser.add_argument('--system-libpq', action='store_true',
                        help='改用純 Python 驅動與系統 libpq / Use pure Python psycopg and system libpq')
    parser.add_argument('--source-core', type=Path, metavar='CACHE',
                        help='使用獨立快取編譯 pydantic-core 並啟用系統 libpq / Build core with system libpq')
    parser.add_argument('--stdlib-fixes', type=Path, metavar='CACHE',
                        help='套用三項 CPython 3.14.11 回補 / Apply three CPython 3.14.11 backports')
    parser.add_argument('--fetch', action='store_true', help='補齊固定快照 / Fetch missing pinned files')
    parser.add_argument('--wheels', type=Path, required=True, help='3.14 容器套件 / 3.14 runtime wheels')
    parser.add_argument('--postgres', type=Path, required=True, help='資料庫驗收紀錄 / Database acceptance')
    args = parser.parse_args()
    prefix = 'system314-' if args.system_libpq else 'minimal314-'
    if args.source_core:
        args.system_libpq = True
        prefix = 'core314-'
    if args.stdlib_fixes:
        prefix = 'stdlib314-' + prefix
    out = ROOT / 'artifacts' / (prefix + secrets.token_hex(8))
    out.mkdir(parents=True, mode=0o700)
    print(out, flush=True)
    evidence = {'decision': 'BLOCK', 'prototype': 'INCOMPLETE', 'stage': 'inputs', 'advisory_only': True}
    evidence['driver'] = 'system' if args.system_libpq else 'bundled'
    path = out / 'acceptance.json'
    write_json(path, evidence)
    try:
        evaluate(args, out, evidence)
    except Exception as error:
        evidence['error_type'] = type(error).__name__
        write_json(path, evidence)
        return 1
    write_json(path, evidence)
    print('成品 ELF 總數、wheel 提供數、涵蓋狀態 / Runtime ELF total, wheel files, coverage',
          evidence['elf']['runtime_files'], evidence['elf']['wheel_files'], evidence['elf']['status'])
    if args.stdlib_fixes:
        print('標準函式庫本機回補 / Local stdlib backports', len(evidence['stdlib']['modules']))
    if args.source_core:
        print('Rust 鎖定檔發現待審查 / Cargo findings require review', evidence['core']['cargo_findings'])
    native_result = evidence['native']
    if args.system_libpq:
        print('系統 libpq 核對完成 / System libpq verified', native_result['libpq'])
    else:
        print('內嵌函式庫推估比對待審查 / Projected native matches require review',
              native_result['matches'], 'IDs', native_result['distinct_ids'], '未比對 / unscanned', 'libpq')
    print('功能驗收完成，正式門檻仍阻擋 / Functional checks passed, source gate remains BLOCK')
    return 2


if __name__ == '__main__':
    sys.exit(main())
