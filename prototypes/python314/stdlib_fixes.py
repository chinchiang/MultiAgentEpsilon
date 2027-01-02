"""驗證及回補指定的 CPython 3.14.11 標準函式庫。 / Verify and backport selected CPython 3.14.11 fixes."""
from gzip import GzipFile
from hashlib import sha256
from io import BytesIO
from pathlib import Path, PurePosixPath
import subprocess
import tempfile
import re
import tarfile

from prototypes.python312 import fetch, prototype as py
from prototypes.python314 import elf_inventory
from security_harness import image_scan as scan

ROOT = 'usr/lib/python3.14/'
MODULES = {'ssl.py': 'CVE-2026-19552', 'http/client.py': 'CVE-2026-147483',
           'asyncio/base_events.py': 'CVE-2026-159501'}


def manifest(raw):
    pins = scan.strict_json(raw)
    py.require(isinstance(pins, dict) and pins.keys() == MODULES.keys(), 'incomplete stdlib fixes')
    fields = {'bytes', 'cve', 'commit', 'before', 'patched', 'sha256'}
    for name, row in pins.items():
        py.require(isinstance(row, dict) and row.keys() == fields and row['cve'] == MODULES[name]
                   and type(row['bytes']) is int and 0 < row['bytes'] <= 1 << 20
                   and all(isinstance(row[k], str) for k in fields - {'bytes'})
                   and row['commit'] != '0'*40, 'unexpected stdlib metadata')
    py.require(len({p['commit'] for p in pins.values()}) == len(pins), 'duplicate commit')
    for pin in pins.values():
        py.require(re.fullmatch('[a-f0-9]{40}', pin['commit']) and pin['before'] != pin['patched']
                   and all(re.fullmatch('[a-f0-9]{64}', pin[k]) for k in ('before', 'patched', 'sha256')),
                   'invalid stdlib identity')
    return pins


def sources(cache, pins, download):
    files = {}
    for name, pin in pins.items():
        path = PurePosixPath(name)
        directory = cache / pin['commit']
        filename = path.name
        if download:
            url = f"https://raw.githubusercontent.com/python/cpython/{pin['commit']}/Lib/{name}"
            fetch.download(directory, [(url[:-len(filename)], filename, pin, 1 << 20)])
        files[name] = py.verified(directory, filename, pin, 1 << 20)
    return files


def replace(name, pin, original, upstream):
    py.require(sha256(original).hexdigest() == pin['before'], 'unexpected stdlib source')
    if name == 'asyncio/base_events.py':
        # 僅移植 gh-164495 的變動，保留 3.14.11 的其他程式碼。 / Port only gh-164495 onto 3.14.11.
        lines = original.splitlines(keepends=True)
        lines[1360:1369] = upstream.splitlines(keepends=True)[1372:1380]
        upstream = b''.join(lines)
    py.require(sha256(upstream).hexdigest() == pin['patched'], 'unexpected backport')
    return upstream


def repack(data, pins, files):
    """只改動已核對的模組及其位元組碼。 / Change only verified modules and their bytecode."""
    pending = set(pins)
    caches = {str(p.parent / '__pycache__' / (p.stem + '.cpython-314.pyc')) for p in map(PurePosixPath, pins)}
    prefixes = tuple(n.removesuffix('cpython-314.pyc') for n in caches)
    output = BytesIO()
    with (tarfile.open(fileobj=BytesIO(data), mode='r:gz') as source,
          GzipFile(fileobj=output, mode='wb', mtime=0, compresslevel=2) as compressed,
          tarfile.open(fileobj=compressed, mode='w:') as target):
        for entry in source:
            path = entry.name.removeprefix('./')
            name = path[len(ROOT):] if path.startswith(ROOT) else ''
            if name.startswith(prefixes) and name.endswith('.pyc'):
                py.require(entry.isfile() and name in caches, 'unexpected bytecode')
                caches.remove(name)
                continue
            stream = source.extractfile(entry) if entry.isfile() else None
            if name in pins:
                py.require(name in pending and entry.isfile() and entry.size <= 1 << 20, 'unexpected module entry')
                pending.remove(name)
                content = replace(name, pins[name], stream.read(), files[name])
                entry.size = len(content)
                stream = BytesIO(content)
            target.addfile(entry, stream)
    py.require(not pending and not caches, 'incomplete stdlib input')
    return output.getvalue()


PROBE = """
import asyncio.base_events, hashlib, http.client, importlib.util, json, pathlib, ssl, sys, types
if sys.version_info[:3] != (3, 14, 11):
    raise ValueError()
root = pathlib.Path('/usr/lib/python3.14')
hashes = {}
for module, fn in [(http.client, http.client.HTTPResponse.begin),
                   (asyncio.base_events, asyncio.base_events.BaseEventLoop.start_tls),
                   (ssl, ssl.get_server_certificate)]:
    path = pathlib.Path(module.__file__)
    data = path.read_bytes()
    cache = pathlib.Path(importlib.util.cache_from_source(str(path)))
    if any(cache.parent.glob(path.stem + '.*.pyc')):
        raise ValueError()
    code = compile(data, str(path), 'exec', dont_inherit=True)
    for part in fn.__qualname__.split('.'):
        code, = [obj for obj in code.co_consts if isinstance(obj, types.CodeType) and obj.co_name == part]
    if code != fn.__code__:
        raise ValueError()
    hashes[str(path.relative_to(root))] = hashlib.sha256(data).hexdigest()
print(json.dumps(hashes))
"""


def verify(image, pins):
    actual = elf_inventory.isolated_probe(image, PROBE)
    py.require(actual == {name: row['patched'] for name, row in pins.items()}, 'unverified stdlib import')
    return actual


def check_behavior(results, expected):
    py.require(isinstance(results, dict) and set(results) == set(MODULES.values())
               and all(value is expected for value in results.values()), 'stdlib behavior mismatch')


def behavior(image, script, expected):
    with tempfile.TemporaryDirectory() as directory:
        test = Path(directory) / 'test'
        test.mkdir()
        test.chmod(0o755)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                        '-keyout', 'test.key', '-out', 'test.crt'], cwd=test, check=True,
                       capture_output=True, timeout=20)
        for path in test.iterdir():
            path.chmod(0o444)
        results = elf_inventory.isolated_probe(image, script.decode(), '--mount',
                                               f'type=bind,src={test},dst=/test,readonly')
    check_behavior(results, expected)
    return results
