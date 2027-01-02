"""盤點 psycopg 內嵌函式庫，分開記錄推估比對。 / Inventory bundled libraries separately from advisory projections."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import re
from zipfile import ZipFile

from prototypes.python312.prototype import require
from prototypes.python314.elf_inventory import isolated_probe
from security_harness import image_scan as scan
from security_harness.results import read_regular, write_json

WHEEL = 'psycopg_binary-3.3.6-cp314-cp314-musllinux_1_2_x86_64.whl'
DIGEST = '05a83ac9fd52b9bca7cb5ab04b3691163170bd16f53defa27216ea3aa07ee781'
MANIFEST = 'psycopg_binary-3.3.6.dist-info/sboms/auditwheel.cdx.json'
# 依此 wheel 的宣告手動拆分名稱與版本。 / Reviewed name and version splits for this wheel only.
GROUPS = (
    ('krb5-libs', 'krb5', '1.21.3-r0', ('libkrb5', 'libkrb5support', 'libk5crypto', 'libgssapi_krb5')),
    ('keyutils-libs', 'keyutils', '1.6.3-r4', ('libkeyutils',)),
    ('libldap', 'openldap', '2.6.8-r0', ('libldap', 'liblber')),
    ('libsasl', 'cyrus-sasl', '2.1.28-r8', ('libsasl2',)),
    ('libcom_err', 'e2fsprogs', '1.47.2-r2', ('libcom_err',)),
    ('libcrypto3', 'openssl', '3.5.7-r0', ('libcrypto',)),
    ('libssl3', 'openssl', '3.5.7-r0', ('libssl',)),
)
DISTRO = '3.25'
PROBE = """
import hashlib, json, pathlib
from psycopg import pq
root = pathlib.Path('/usr/lib/python3.14/site-packages/psycopg_binary.libs')
files = {}
for path in root.iterdir():
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8388608:
        raise ValueError()
    files[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
loaded = sorted({line.split()[-1] for line in open('/proc/self/maps') if 'psycopg_binary.libs/' in line})
print(json.dumps(dict(files=files, loaded=loaded, implementation=pq.__impl__, libpq=pq.version())))
"""


def wheel_files(path):
    raw = read_regular(path, 16 << 20)
    require(sha256(raw).hexdigest() == DIGEST, 'unexpected psycopg wheel')
    with ZipFile(BytesIO(raw)) as wheel:
        names = wheel.namelist()
        require(len(names) == len(set(names)), 'duplicate wheel member')
        declared = scan.strict_json(wheel.read(MANIFEST))
        expected = Counter(f"pkg:apk/alpine/{name.replace('-libs', '')}@"
                           f"{'libs-' if name.endswith('-libs') else ''}{version}"
                           for name, _, version, libs in GROUPS for _ in libs)
        require(Counter(c['purl'] for c in declared['components'] if c['purl'].startswith('pkg:apk/')) == expected,
                'unexpected auditwheel manifest')
        return {n.split('/', 1)[1]: sha256(wheel.read(n)).hexdigest() for n in names
                if n.startswith('psycopg_binary.libs/') and not n.endswith('/')}


def inventory(image, files, probe):
    paths = sorted('/usr/lib/python3.14/site-packages/psycopg_binary.libs/' + name for name in files)
    require(probe['files'] == files and probe['loaded'] == paths and probe['implementation'] == 'binary'
            and probe['libpq'] == 180006, 'unexpected native runtime')
    groups = {lib: (name, version) for name, _, version, libs in GROUPS for lib in libs}
    groups['libpq'] = ('libpq', '18.6')
    components = []
    for name, digest in sorted(files.items()):
        stem = name.split('-', 1)[0]
        require(stem in groups and re.fullmatch(r'\w+-[a-f0-9]{8}\.so(?:\.[0-9]+)+', name), 'unknown library')
        package, version = groups.pop(stem)
        props = {'package': package, 'version': version,
                 'evidence': 'PQlibVersion' if stem == 'libpq' else 'auditwheel-inferred'}
        components.append({'type': 'file', 'name': name, 'hashes': [{'alg': 'SHA-256', 'content': digest}],
                           'properties': [{'name': 'epsilon:' + k, 'value': v} for k, v in props.items()]})
    require(not groups, 'missing library')
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
            'metadata': {'component': {'type': 'container', 'name': image}},
            'components': components}


def projection():
    """以執行環境分支推估公告，來源分支未知。 / Model the runtime branch, upstream branch unknown."""
    rows = [{'type': 'operating-system', 'name': 'alpine', 'version': DISTRO}]
    for name, source, version, _ in GROUPS:
        rows.append({'type': 'library', 'name': name, 'version': version,
                     'purl': f'pkg:apk/alpine/{name}@{version}?arch=x86_64&distro={DISTRO}',
                     'properties': [{'name': 'aquasecurity:trivy:SrcName', 'value': source},
                                    {'name': 'aquasecurity:trivy:SrcVersion', 'value': version}]})
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1, 'components': rows}


def matches(report, path, db):
    require(report['SchemaVersion'] == 2 and report['ArtifactType'] == 'cyclonedx'
            and report['ArtifactName'] == str(path) and report['Trivy']['Version'] == db['scanner']
            and report['Metadata']['OS'] == {'Family': 'alpine', 'Name': DISTRO}, 'wrong projection')
    target, = report['Results']
    require(target['Type'] == 'alpine' and target['Class'] == 'os-pkgs'
            and target['Target'] == f'{path} (alpine {DISTRO})', 'wrong target')
    expected = sorted((n, s, v, v, 'x86_64') for n, s, v, _ in GROUPS)
    observed = sorted((p['Name'], p['SrcName'], p['Version'], p['SrcVersion'], p['Arch']) for p in target['Packages'])
    require(expected == observed, 'incomplete native scan')
    scan.target_findings({'key': 'native', 'ref': 'projection'}, [target])
    installed = {(n, v) for n, _, v, _, _ in expected}
    rows = []
    for item in target.get('Vulnerabilities') or ():
        fixed = item.get('FixedVersion')
        require((item['PkgName'], item['InstalledVersion']) in installed and
                (fixed is None or (isinstance(fixed, str) and re.fullmatch(r'[0-9][0-9.]{0,30}-r[0-9]{1,4}', fixed))),
                'unexpected native finding')
        rows.append(dict(package=item['PkgName'], version=item['InstalledVersion'], fixed_version=fixed,
                         vulnerability_id=item['VulnerabilityID'], severity=item.get('Severity', 'UNKNOWN')))
    return sorted(rows, key=scan.encoded)


def review(image, files, binary, db, out):
    bom = inventory(image, files, isolated_probe(image, PROBE))
    write_json(out / 'native.cdx.json', bom)
    path = out / 'native-projection.cdx.json'
    write_json(path, projection())
    raw = scan.scanner_output([str(binary), 'sbom', '--ignorefile=', '--offline-scan', '--skip-db-update',
                               '--skip-version-check', '--format', 'json', '--list-all-pkgs', str(path)],
                              timeout=120, limit=scan.MAX_REPORT_BYTES)
    require(scan.database_identity(binary) == db and scan.strict_json(read_regular(path, 1 << 20)) == projection(),
            'native scan changed')
    rows = matches(scan.strict_json(raw), path, db)
    write_json(out / 'native-matches.json', {'status': 'REVIEW_REQUIRED', 'assumed_alpine': DISTRO,
                                             'database': db, 'runtime': image, 'matches': rows})
    hashes = {name: sha256(read_regular(out / name, scan.MAX_REPORT_BYTES)).hexdigest()
              for name in ('native.cdx.json', 'native-projection.cdx.json', 'native-matches.json')}
    return dict(status='REVIEW_REQUIRED', wheel=WHEEL, wheel_sha256=DIGEST, loaded=len(files),
                libpq='18.6', unscanned=['libpq'], projected_libraries=len(files)-1,
                assumed_alpine=DISTRO, projected_packages=len(GROUPS), matches=len(rows),
                distinct_ids=len({r['vulnerability_id'] for r in rows}), evidence_sha256=hashes)
