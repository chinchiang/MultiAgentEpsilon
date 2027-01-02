"""在隔離的 Alpine 環境離線建置 pydantic-core。 / Build pydantic-core offline in isolated Alpine."""
from hashlib import sha256
from io import BytesIO
import re
import tarfile
import tomllib
from zipfile import ZipFile

from prototypes.python312 import fetch, prototype as py
from prototypes.python314 import image_build
from security_harness.results import write_json
from security_harness import image_scan as scan

SOURCE = 'pydantic_core-2.50.5.tar.gz'
URL = 'https://files.pythonhosted.org/packages/fb/63/0ceb815a7762576027ce388544c573d440574f95afb1302a2496b96db548/pydantic_core-2.50.5.tar.gz'
PYDANTIC_URL = 'https://files.pythonhosted.org/packages/8a/8c/824a686c4ba815ddb0722f9e66272088bccd4e1ae1d2f7015375e4a4fc7f/pydantic-2.14.4-py3-none-any.whl'
MATURIN_URL = 'https://files.pythonhosted.org/packages/dd/7f/108d9e0315119c8fb771d96ed4c883007ef539c26cb8348c8e4771c20ee2/maturin-1.17.3-py3-none-manylinux2010_x86_64.manylinux_2_12_x86_64.musllinux_1_1_x86_64.whl'
PYDANTIC = PYDANTIC_URL.split('/')[-1]
MATURIN = MATURIN_URL.split('/')[-1]
PYDANTIC_HASH = '653a2ad9f6d8858529c77c72717d0ea991d6c6837fe683246b2f4b2bbfc3fadc'
PYO3 = '0.30.1'
ADVISORIES = {'GHSA-36hh-v3qg-5jq4', 'GHSA-chgr-c6px-7xpp'}


def toolchain(builder, cache, spec, work, script, fixes=None):
    spec = dict(spec, rust=sorted(spec['packages']))
    data = py.rootfs(builder, cache, spec, 'rust', work / 'rust', script)
    if fixes:
        data = fixes.prepare('toolchain', data, cache, spec)
    context = work / 'tools'
    context.mkdir()
    (context / 'tools.tar.gz').write_bytes(data)
    (context / 'Dockerfile').write_text('FROM scratch\nADD tools.tar.gz /\nUSER 10001:10001\n')
    image = image_build.build(context, work / 'tool-id')
    if fixes:
        fixes.toolchain(image)
    return image


WHEEL = 'pydantic_core-2.50.5-cp314-cp314-linux_x86_64.whl'
WHEEL_HASH = 'e334e89bcac4e6ab570100e839a76e81083a3065dbf455a12c1eaf91a8bc286b'
EXTENSION = 'pydantic_core/_pydantic_core.cpython-314-x86_64-linux-musl.so'
SYSTEM_GCC = '5ea51dd885b6fc691eccc569d0bda739204204f6161e97075b26dc9c050d1ca1'


def cargo_pins(raw):
    packages = tomllib.loads(raw.decode())['package']
    pins = {}
    for item in packages:
        if 'source' not in item:
            py.require((item['name'], item['version']) == ('pydantic-core', '2.50.5'), 'unexpected local crate')
            continue
        key = item['name'], item['version']
        py.require(item['source'] == 'registry+https://github.com/rust-lang/crates.io-index'
                   and all(re.fullmatch('[a-zA-Z0-9_+.-]+', s) and s not in ('.', '..') for s in key)
                   and re.fullmatch('[0-9a-f]{64}', item['checksum']) and key not in pins, 'invalid crate')
        pins[key] = item['checksum']
    py.require(len(pins) == 101 and len(packages) == 102, 'incomplete cargo lock')
    py.require(('pyo3', PYO3) in pins and all(version == PYO3 for name, version in pins
                                              if name == 'pyo3' or name.startswith('pyo3-')), 'unexpected PyO3')
    return pins


def stage(cache, spec, dest, download):
    if download:
        fetch.download(cache, [(url.removesuffix(name), name, spec[name], 16 << 20)
                               for url, name in [(URL, SOURCE), (PYDANTIC_URL, PYDANTIC), (MATURIN_URL, MATURIN)]])
        fetch.download(cache, ((url, name, pin, 96 << 20) for url, name, pin, _ in fetch.alpine_files(spec)))
    source = py.verified(cache, SOURCE, spec[SOURCE], 2 << 20)
    (dest / SOURCE).write_bytes(source)
    with tarfile.open(fileobj=BytesIO(source)) as archive:
        raw = archive.extractfile('pydantic_core-2.50.5/Cargo.lock').read()
    pins = cargo_pins(raw)
    for (name, version), digest in pins.items():
        filename = f'{name}-{version}.crate'
        pin = dict(sha256=digest, bytes=spec['crate_sizes'][filename])
        if download:
            fetch.download(cache, [(f'https://static.crates.io/crates/{name}/', filename, pin, 16 << 20)])
        (dest / filename).write_bytes(py.verified(cache, filename, pin, 16 << 20))
    return raw, pins


def cargo_findings(report, pins):
    return rust_findings(report, set(pins) | {('pydantic-core', '2.50.5')}, 'Cargo.lock')


def rust_findings(report, expected, target_name):
    target, = report['Results']
    observed = [(p['Name'], p['Version']) for p in target['Packages']]
    py.require(report['SchemaVersion'] == 2 and target['Type'] == 'cargo' and target['Class'] == 'lang-pkgs'
               and target['Target'] == target_name and len(observed) == len(expected) and set(observed) == expected,
               'missing cargo scan coverage')
    rows = []
    for item in target.get('Vulnerabilities') or ():
        name, version = item['PkgName'], item['InstalledVersion']
        advisory, severity = item['VulnerabilityID'], item['Severity']
        fixed = item.get('FixedVersion')
        py.require((name, version) in expected and scan.VULN_ID.fullmatch(advisory)
                   and severity in scan.SEVERITIES and (fixed is None or re.fullmatch(r'[0-9. ,]{1,100}', fixed)),
                   'unexpected cargo advisory')
        rows.append(dict(package=name, version=version, vulnerability_id=advisory, severity=severity, fixed=fixed))
    return sorted(rows, key=scan.encoded)


def verify_wheel(data, pins):
    py.require(sha256(data).hexdigest() == WHEEL_HASH, 'unexpected source wheel')
    with ZipFile(BytesIO(data)) as wheel:
        py.require([n for n in wheel.namelist() if n.endswith('.so') or '.libs/' in n] == [EXTENSION],
                   'unexpected wheel payload')
        bom = scan.strict_json(wheel.read('pydantic_core-2.50.5.dist-info/sboms/pydantic-core.cyclonedx.json'))
        rows = bom['components']
        py.require(len(rows) == len(pins) and all(len(c['hashes']) == 1 and c['hashes'][0]['alg'] == 'SHA-256'
                                                 for c in rows)
                   and {(c['name'], c['version']): c['hashes'][0]['content'] for c in rows} == pins,
                   'cargo SBOM mismatch')
        return sha256(wheel.read(EXTENSION)).hexdigest()


def replace_pin(subset):
    pins = py.parse_lock(subset)
    pair = {p['name']: p for p in pins if p['name'] in ('pydantic', 'pydantic-core')}
    py.require({n: p['version'] for n, p in pair.items()} == {'pydantic': '2.13.5', 'pydantic-core': '2.46.5'},
               'unexpected baseline pair')
    pair['pydantic'].update(version='2.14.4', hashes={PYDANTIC_HASH})
    pair['pydantic-core'].update(version='2.50.5', hashes={WHEEL_HASH})
    blocks = re.split(r'(?m)(?=^[a-zA-Z0-9])', subset.read_text())
    replacements = {n: f"{n}=={p['version']} --hash=sha256:{next(iter(p['hashes']))}\n" for n, p in pair.items()}
    subset.write_text(''.join(replacements.get(b.split('==', 1)[0], b) for b in blocks))
    py.require(py.parse_lock(subset) == pins, 'unexpected runtime lock change')


def verify_toolchain(report, image, spec):
    metadata = report['Metadata']
    py.require(report['SchemaVersion'] == 2 and report['ArtifactName'] == metadata['ImageID'] == image
               and report['ArtifactType'] == 'container_image' and metadata['OS']['Family'] == 'alpine'
               and metadata['OS']['Name'] == '3.25.1', 'unknown build platform')
    target, = [t for t in report['Results'] if t['Type'] == 'alpine' and t['Class'] == 'os-pkgs']
    installed = sorted((p['Name'], p['Version'], p['Arch']) for p in target['Packages'])
    expected = sorted((n, r['version'], r['arch']) for n, r in spec['packages'].items())
    py.require(installed == expected, 'toolchain package mismatch')
    for t in report['Results']:
        packages = {(p['Name'], p['Version']) for p in t['Packages']}
        py.require(packages and (t is target or (t['Type'] == 'python-pkg' and t['Class'] == 'lang-pkgs'))
                   and all((v['PkgName'], v['InstalledVersion']) in packages for v in t.get('Vulnerabilities') or ()),
                   'unexpected toolchain target')
    return scan.target_findings({'key': 'compiler', 'ref': image}, report['Results'])


def stage_maturin(cache, spec, dest, binary, db, out):
    data = py.verified(cache, MATURIN, spec[MATURIN], 16 << 20)
    with ZipFile(BytesIO(data)) as wheel:
        executable = wheel.read('maturin-1.17.3.data/scripts/maturin')
        bom = wheel.read('maturin-1.17.3.dist-info/sboms/maturin.cyclonedx.json')
    tool = dest / 'maturin'
    tool.write_bytes(executable)
    components = scan.strict_json(bom)['components']
    packages = {(c['name'], c['version']) for c in components}
    py.require(len(packages) == len(components) == 324, 'incomplete maturin SBOM')
    path = dest.parent / 'maturin.cdx.json'
    path.write_bytes(bom)
    raw = scan.scanner_output([str(binary), 'sbom', '--ignorefile=', '--offline-scan', '--skip-db-update',
                               '--skip-version-check', '--format', 'json', '--list-all-pkgs', str(path)],
                              timeout=60, limit=scan.MAX_REPORT_BYTES)
    report = scan.strict_json(raw)
    py.require(scan.database_identity(binary) == db and path.read_bytes() == bom
               and report['ArtifactType'] == 'cyclonedx' and report['ArtifactName'] == str(path), 'wrong tool scan')
    rows = rust_findings(report, packages | {('maturin', '1.17.3')}, '')
    result = out / 'maturin-findings.json'
    write_json(result, dict(database=db, findings=rows))
    return dict(version='1.17.3', wheel_sha256=spec[MATURIN]['sha256'], executable_sha256=sha256(executable).hexdigest(),
                packages=len(packages)+1, findings=len(rows), report_sha256=sha256(result.read_bytes()).hexdigest())


def build(work, args, inputs, builder, binary, db, out, evidence, fixes=None):
    spec = scan.strict_json(inputs['core-inputs.json'])
    py.require(spec['APKINDEX.tar.gz'] == scan.strict_json(inputs['inputs.json'])['APKINDEX.tar.gz'],
               'toolchain index mismatch')
    dest = work / 'core'
    dest.mkdir(mode=0o755)
    raw, pins = stage(args.source_core, spec, dest, args.fetch)
    tool = stage_maturin(args.source_core, spec, dest, binary, db, out)
    frontend = work / PYDANTIC
    frontend.write_bytes(py.verified(args.source_core, PYDANTIC, spec[PYDANTIC], 2 << 20))
    py.require(sha256(frontend.read_bytes()).hexdigest() == PYDANTIC_HASH, 'unexpected pydantic')
    (dest / 'compile_core.py').write_bytes(inputs['compile_core.py'])
    for path in dest.iterdir():
        path.chmod(0o555 if path.name == 'maturin' else 0o444)
    dest.chmod(0o755)
    lock = work / 'Cargo.lock'
    lock.write_bytes(raw)
    report = scan.scanner_output([str(binary), 'fs', '--ignorefile=', '--offline-scan', '--skip-db-update',
                                  '--skip-version-check', '--format', 'json', '--list-all-pkgs',
                                  '--scanners', 'vuln', str(lock)], timeout=60, limit=scan.MAX_REPORT_BYTES)
    py.require(scan.database_identity(binary) == db and lock.read_bytes() == raw, 'cargo inputs changed')
    rows = cargo_findings(scan.strict_json(report), pins)
    cargo = out / 'cargo-findings.json'
    write_json(cargo, dict(database=db, findings=rows))
    evidence['core'] = info = dict(pydantic='2.14.4', pydantic_sha256=PYDANTIC_HASH, core='2.50.5',
                                   pyo3=PYO3, maturin=tool, source_sha256=spec[SOURCE]['sha256'], crates=len(pins),
                                   cargo_lock_sha256=sha256(raw).hexdigest(), cargo_findings=len(rows),
                                   cargo_report_sha256=sha256(cargo.read_bytes()).hexdigest(),
                                   status='REVIEW_REQUIRED')
    py.require(not ADVISORIES.intersection(r['vulnerability_id'] for r in rows), 'PyO3 finding remains')
    evidence['stage'] = 'toolchain'
    image = toolchain(builder, args.source_core, spec, work, inputs['../python312/install.sh'], fixes)
    info['toolchain'] = image
    evidence['stage'] = 'compiler-scan'
    report = scan.strict_json(scan.checked_report(binary, image, db))
    matches = verify_toolchain(report, image, spec)
    tool_report = out / 'compiler-findings.json'
    write_json(tool_report, dict(database=db, findings=matches))
    info.update(compiler_packages=len(spec['packages']), compiler_findings=len(matches),
                compiler_report_sha256=sha256(tool_report.read_bytes()).hexdigest())
    evidence['stage'] = 'compile'
    cmd = py.docker_command('run', '--rm', '--pull=never', '--network=none', '--read-only', '--cap-drop=ALL',
                            '--security-opt=no-new-privileges', '--memory=6g', '--cpus=6', '--pids-limit=256',
                            '--user=10001:10001', '--tmpfs=/tmp:rw,exec,nosuid,nodev,size=3g',
                            '--mount', f'type=bind,src={dest},dst=/inputs,readonly',
                            '--entrypoint=/usr/bin/python3', image, '-BI', '/inputs/compile_core.py')
    data = py.bounded_output(cmd, b'', timeout=600, limit=16 << 20, env=py.docker_environment())
    info.update(extension_sha256=verify_wheel(data, pins), wheel_sha256=WHEEL_HASH)
    wheel = work / WHEEL
    wheel.write_bytes(data)
    return (wheel, frontend)


def verify_runtime(inventory, info):
    loaded = {r['path']: r for r in inventory['files'] if r['loaded']}
    wheel_files = [r for r in inventory['files'] if r['origin'] == 'wheel']
    path = '/usr/lib/python3.14/site-packages/' + EXTENSION
    gcc = loaded.get('/usr/lib/libgcc_s.so.1', {})
    py.require(path in loaded and wheel_files == [loaded[path]] and loaded[path]['package'] == 'pydantic-core'
               and loaded[path]['archive_sha256'] == WHEEL_HASH and loaded[path]['sha256'] == info['extension_sha256']
               and gcc.get('origin') == 'apk' and gcc.get('package') == 'libgcc' and gcc.get('sha256') == SYSTEM_GCC,
               'unexpected core or system libgcc')
    info['system_libgcc_sha256'] = SYSTEM_GCC


PROBE = """
import json
from pydantic import VERSION, BaseModel, ConfigDict, ValidationError
from pydantic_core import __version__
class Record(BaseModel):
    model_config = ConfigDict(strict=True, extra='forbid')
    value: int
valid = Record.model_validate_json('{"value":7}')
if VERSION != '2.14.4' or __version__ != '2.50.5' or Record.model_validate_json(valid.model_dump_json()) != valid:
    raise ValueError()
for data in ({'value': '7'}, {'value': 7, 'extra': 1}, {}):
    try:
        Record.model_validate(data)
    except ValidationError:
        continue
    raise ValueError()
print(json.dumps(True))
"""
