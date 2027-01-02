"""驗證系統 libpq 與純 Python 驅動。 / Verify system libpq and the pure Python driver."""
import re

from prototypes.python312 import prototype as py
from prototypes.python314.elf_inventory import isolated_probe

# 從鎖定 APK 的一般檔案取得摘要。 / Hash regular files from the pinned APKs.
LIBRARIES = {
    '/usr/lib/libpq.so.5.19': 'ea19616cf6a1a868d1e82ff9130e234dd9cbbdb93ec6a2b93e67425d708ed6f5',
    '/usr/lib/libcrypto.so.3': '562391bace1db9f892b4c99fbba2d682b0035eb0374fe7e90e073c7189297c19',
    '/usr/lib/libssl.so.3': '8209a47c8a56c45ff5499e34b4e4a583520eb920ed3da76650bd3185ffe1b31c',
}
PROBE = """
import hashlib, importlib.util, json, os, pathlib
import psycopg
from psycopg import pq
root = pathlib.Path('/usr/lib/python3.14/site-packages')
if any(root.glob('psycopg_binary*')) or any(root.glob('psycopg_c*')):
    raise ValueError()
if any(importlib.util.find_spec(name) for name in ('psycopg_binary', 'psycopg_c')):
    raise ValueError()
loaded = {line.split()[-1] for line in open('/proc/self/maps') if '/' in line}
files = {}
for path in loaded:
    if 'psycopg_binary' in path or 'psycopg_c/' in path:
        raise ValueError()
    if os.path.basename(path).startswith(('libpq', 'libssl', 'libcrypto', 'libkrb5', 'libgssapi')):
        files[path] = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
print(json.dumps(dict(files=files, implementation=pq.__impl__, libpq=pq.version(), psycopg=psycopg.__version__)))
"""


def add_package(spec, postgres):
    pin = postgres['packages']['libpq']
    py.require(postgres['indexes']['main'] == spec['APKINDEX.tar.gz']['sha256']
               and pin['repo'] == 'main' and pin['version'] == '19.0-r1' and pin['arch'] == 'x86_64'
               and 'libpq' not in spec['packages'], 'unexpected libpq source')
    spec['packages']['libpq'] = pin.copy()
    spec['runtime'].append('libpq')


def system_lock(context):
    subset = py.runtime_lock(context)
    approved = py.parse_lock(subset)
    expected = [r for r in approved if r['name'] != 'psycopg-binary']
    py.require([(r['name'], r['version']) for r in approved if r['name'].startswith('psycopg')]
               == [('psycopg', '3.3.6'), ('psycopg-binary', '3.3.6')], 'unexpected psycopg lock')
    blocks = re.split(r'(?m)(?=^[a-zA-Z0-9])', subset.read_text())
    subset.write_text(''.join(b for b in blocks if not b.startswith('psycopg-binary==')))
    py.require(py.parse_lock(subset) == expected, 'system runtime lock drift')
    return subset


def scanned_sources(report):
    expected = {'libpq': ('postgresql19', '19.0-r1'), 'libssl3': ('openssl', '3.5.10-r0'),
                'libcrypto3': ('openssl', '3.5.10-r0')}
    rows = [p for target in report['Results'] if target['Type'] == 'alpine'
            for p in target['Packages'] if p['Name'] in expected]
    py.require(len(rows) == len(expected) and
               {p['Name']: (p['SrcName'], p['SrcVersion']) for p in rows} == expected,
               'unexpected library source packages')
    return {name: dict(source=source, version=version) for name, (source, version) in expected.items()}


def validate(result):
    py.require(result == dict(files=LIBRARIES, implementation='python', libpq=190000, psycopg='3.3.6'),
               'unexpected system driver or shared libraries')
    return dict(status='SYSTEM_VERIFIED', **result)


def review(image, lock_digest):
    return dict(validate(isolated_probe(image, PROBE)), runtime_lock_sha256=lock_digest)
