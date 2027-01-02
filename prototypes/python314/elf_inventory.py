"""從已鎖定輸入核對兩層映像的原生檔案。 / Reconcile both image layers with locked native inputs."""
from gzip import GzipFile
from hashlib import sha256
from io import BytesIO
from pathlib import PurePosixPath
import re
import struct
import tarfile
from zipfile import ZipFile

from prototypes.python312 import prototype as py
from security_harness import image_scan as scan
from security_harness.results import read_regular, write_json

SITE = '/usr/lib/python3.14/site-packages/'
LIMIT = 128 << 20
MAGIC = b'\x7fELF'
PROBE = """
import json, psycopg, pydantic_core, fastapi, uvicorn
with open('/proc/self/maps') as maps:
    print(json.dumps(sorted({s.split(None,5)[5].strip() for s in maps if '/' in s and 'x' in s.split()[1]})))
"""


def gcc_comments(data):
    """只保留編譯器提示，不推定套件版本。 / Preserve compiler hints without inferring a package version."""
    py.require(data[:6] == MAGIC + b'\x02\x01' and len(data) >= 64 and data[18:20] == b'\x3e\0', 'unexpected ELF')
    start, = struct.unpack_from('<Q', data, 40)
    size, count, names = struct.unpack_from('<HHH', data, 58)
    if not start and not count:
        return []
    py.require(size == 64 and 0 < count <= 4096 and names < count and start + count*size <= len(data),
               'invalid ELF sections')

    def section(index):
        offset, length = struct.unpack_from('<QQ', data, start + size*index + 24)
        py.require(offset + length <= len(data), 'invalid ELF extent')
        return data[offset:offset+length]

    strings = section(names)
    versions = set()
    for index in range(count):
        name, = struct.unpack_from('<I', data, start + size*index)
        if strings.startswith(b'.comment\0', name):
            versions.update(m.decode() for m in re.findall(rb'GCC: \(GNU\) ([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\x00',
                                                           section(index)))
    return sorted(versions)


def unpack(raw, limit=LIMIT):
    if raw.startswith(b'\x1f\x8b'):
        with GzipFile(fileobj=BytesIO(raw)) as stream:
            raw = stream.read(limit + 1)
    py.require(len(raw) <= limit, 'oversized archive')
    return raw


def check_path(name, seen):
    path = PurePosixPath(name)
    py.require(name and not path.is_absolute() and str(path) == name and '..' not in path.parts
               and not path.name.startswith('.wh.') and name not in seen and len(seen) < 20000
               and len(name) <= 512 and name.isprintable(), 'ambiguous archive path')
    seen.add(name)


def tar_files(raw, inherited=()):
    files, seen = {}, set()
    parents = {str(p) for path in inherited for p in PurePosixPath(path).parents}
    with tarfile.open(fileobj=BytesIO(raw), mode='r:', ignore_zeros=True) as archive:
        for item in archive:
            check_path(item.name, seen)
            py.require(item.isdir() or item.issym() or (item.isfile() and not item.issparse()),
                       'unsupported archive entry')
            path = '/' + item.name
            py.require(path not in inherited and (item.isdir() or path not in parents), 'shadowed base ELF')
            if item.isfile():
                with archive.extractfile(item) as f:
                    if f.read(4) == MAGIC:
                        files[path] = sha256(MAGIC + f.read()).hexdigest()
    return files


def wheel_files(folder, lock, build):
    pins = py.parse_lock(lock)
    needed = pins + build
    result, files = [], {}
    for path in sorted(folder.glob('*.whl')):
        raw = read_regular(path, 16 << 20)
        digest = sha256(raw).hexdigest()
        matches = [p for p in needed if digest in p['hashes']]
        py.require(len(matches) == 1, 'unexpected wheel')
        pin = matches[0]
        needed.remove(pin)
        runtime = pin in pins
        row = dict(package=pin['name'], version=pin['version'], sha256=digest,
                   scope='runtime' if runtime else 'build', elf_count=0)
        seen = set()
        with ZipFile(BytesIO(raw)) as wheel:
            py.require(sum(i.file_size for i in wheel.infolist()) <= LIMIT, 'oversized wheel')
            for item in wheel.infolist():
                name = item.filename.rstrip('/')
                check_path(name, seen)
                if item.is_dir():
                    continue
                data = wheel.read(item)
                if data.startswith(MAGIC):
                    py.require(runtime, 'native build wheel requires review')
                    member = re.sub(r'^[^/]+\.data/(?:platlib|purelib)/', '', name)
                    target = SITE + member
                    py.require(target not in files, 'duplicate native wheel target')
                    files[target] = dict(origin='wheel', package=pin['name'], version=pin['version'],
                                         archive_sha256=digest, sha256=sha256(data).hexdigest(),
                                         gcc_comment_versions=gcc_comments(data), coverage='REVIEW_REQUIRED')
                    row['elf_count'] += 1
        result.append(row)
    py.require(not needed, 'incomplete wheel inventory')
    return result, files


def sources(context, cache, spec):
    wheels, files = wheel_files(context / 'wheels', context / 'requirements.lock',
                                py.parse_lock(py.ROOT / 'requirements-build.lock'))
    for name in spec['runtime']:
        pin = spec['packages'][name]
        raw = py.verified(cache, name + '-' + pin['version'] + '.apk', pin, 64 << 20)
        for path, digest in tar_files(unpack(raw)).items():
            py.require(path not in files, 'duplicate native APK target')
            files[path] = dict(origin='apk', package=name, version=pin['version'], sha256=digest,
                               archive_sha256=pin['sha256'], coverage='APK_PACKAGE')
    return wheels, files


def image_layers(image, layers, *, inspect=tar_files, count=2, limit=LIMIT):
    py.require(len(layers) == count and re.fullmatch(r'sha256:[a-f0-9]{64}', image), 'unexpected image layout')
    raw = py.bounded_output(py.docker_command('image', 'save', image), b'', timeout=120,
                            limit=limit, env=py.docker_environment())
    return decode_layers(raw, image, layers, inspect, limit)


def decode_layers(raw, image, layers, inspect=tar_files, limit=LIMIT):
    with tarfile.open(fileobj=BytesIO(raw), mode='r:') as archive:
        def member(name):
            item = archive.getmember(name)
            py.require(item.isfile() and item.size <= limit and not item.issparse(), 'invalid image member')
            return archive.extractfile(item).read()

        manifest, = scan.strict_json(member('manifest.json'))
        config = member(manifest['Config'])
        py.require('sha256:' + sha256(config).hexdigest() == image
                   and scan.strict_json(config)['rootfs']['diff_ids'] == layers, 'image config mismatch')
        result = []
        for name, digest in zip(manifest['Layers'], layers, strict=True):
            data = unpack(member(name), limit)
            py.require('sha256:' + sha256(data).hexdigest() == digest, 'unverified image layer')
            result.append(inspect(data, result[0] if result else ()))
        return result


def reconcile(expected, base, added, loaded):
    for origin, observed in [('apk', base), ('wheel', added)]:
        wanted = {k: v['sha256'] for k, v in expected.items() if v['origin'] == origin}
        py.require(observed == wanted, 'native files differ from locked ' + origin)
    py.require(isinstance(loaded, list) and loaded and set(loaded) <= expected.keys(), 'unknown executable mapping')
    return [dict(path=k, loaded=k in loaded, **v) for k, v in sorted(expected.items())]


def isolated_probe(image, script, *options):
    command = py.docker_command('run', '--rm', '--pull=never', '--network=none', '--read-only',
                                '--cap-drop=ALL', '--security-opt=no-new-privileges', '--memory=512m',
                                '--pids-limit=128', *options, '--entrypoint=python', image, '-I', '-B', '-c', script)
    return scan.strict_json(py.bounded_output(command, b'', timeout=45, env=py.docker_environment()))


def review(image, layers, inputs, out):
    wheels, expected = inputs
    base, added = image_layers(image, layers)
    loaded = isolated_probe(image, PROBE)
    py.require('/usr/bin/python3.14' in loaded, 'missing Python executable mapping')
    rows = reconcile(expected, base, added, loaded)
    path = out / 'elf-inventory.json'
    write_json(path, dict(schema_version=1, image=image, layers=layers, wheels=wheels, files=rows,
                          probe_imports=['psycopg', 'pydantic_core', 'fastapi', 'uvicorn']))
    return dict(base_files=len(base), runtime_files=len(rows), wheel_files=len(added),
                loaded=sum(r['loaded'] for r in rows), status='REVIEW_REQUIRED' if added else 'APK_ONLY',
                inventory_sha256=sha256(read_regular(path, 4 << 20)).hexdigest())
