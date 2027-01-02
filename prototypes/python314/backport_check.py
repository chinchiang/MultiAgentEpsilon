"""逐檔核對 APK、對照組與回補映像。 / Reconcile APKs, control and patched images file by file."""
from hashlib import sha256
from io import BytesIO
from pathlib import PurePosixPath
import tarfile

from prototypes.python312 import prototype as py
from prototypes.python314 import elf_inventory, image_build, stdlib_fixes as fixes
from security_harness import image_scan as scan
from security_harness.results import read_regular, write_json

DATABASE = {'etc/apk/world', 'etc/apk/arch', 'lib/apk/db/scripts.tar.gz', 'lib/apk/db/triggers',
            'lib/apk/db/lock', 'lib/apk/db/installed'}
OMITTED = {fixes.ROOT + 'ensurepip/' + path for path in (
    '__init__.py', '__main__.py', '_uninstall.py', '__pycache__/__init__.cpython-314.pyc',
    '__pycache__/__main__.cpython-314.pyc', '__pycache__/_uninstall.cpython-314.pyc',
    '_bundled/pip-26.3-py3-none-any.whl')}
LINKS = 'b06967db072ae271292ca7ad45a762542c12d75b36e3fa5ac69c4bb9ab58a6a8'


def inventory(raw, inherited=(), *, apk=False):
    files, seen = {}, set()
    parents = {str(p) for path in inherited for p in PurePosixPath(path).parents}
    with tarfile.open(fileobj=BytesIO(raw), mode='r:*', ignore_zeros=True) as archive:
        for item in archive:
            name = item.name.removeprefix('./')
            if (apk and name.startswith('.') and '/' not in name) or (item.isdir() and name == '.'):
                continue
            elf_inventory.check_path(name, seen)
            py.require(name not in inherited and (item.isdir() or name not in parents), 'shadowed base path')
            if item.isdir():
                continue
            if item.isfile() and not item.issparse():
                value = 'file', sha256(archive.extractfile(item).read()).hexdigest()
            elif item.issym():
                value = 'symlink', item.linkname
            elif item.islnk():
                value = 'hardlink', item.linkname.removeprefix('./')
            else:
                raise ValueError('unsupported file')
            files[name] = (*value, item.uid, item.gid, item.mode)
    py.require((files.keys() | set(inherited)).isdisjoint(str(p) for n in seen for p in PurePosixPath(n).parents),
               'ambiguous file tree')
    normalize_links(files)
    return files


def normalize_links(files):
    """固定同組硬連結的代表路徑，保留群組關係。 / Canonicalize hardlink order while retaining each group."""
    groups = {}
    for name, (kind, target, *metadata) in files.items():
        if kind == 'hardlink':
            py.require(target in files and files[target][0] == 'file' and list(files[target][2:]) == metadata,
                       'invalid hardlink')
            groups.setdefault(target, [target]).append(name)
    for target, paths in groups.items():
        primary = min(paths)
        entry = files[target]
        for name in paths:
            files[name] = entry if name == primary else ('hardlink', primary, *entry[2:])


def packages(cache, spec):
    files = {}
    for name, pin in spec['packages'].items():
        raw = py.verified(cache, name + '-' + pin['version'] + '.apk', pin, 96 << 20)
        entries = inventory(raw, apk=True)
        py.require(files.keys().isdisjoint(entries), 'overlapping packages')
        files.update(entries)
    return files


def original(role, locked, actual):
    py.require(locked.keys() - actual.keys() == OMITTED and
               all(actual[k] == locked[k] for k in locked.keys() - OMITTED), 'APK file mismatch')
    py.require(all(actual.get(k, (None,))[0] == 'file' for k in DATABASE), 'missing APK database')
    links = actual.keys() - locked.keys() - DATABASE
    if role == 'toolchain':
        py.require(len(links) == 307 and sha256('\n'.join(sorted(links)).encode()).hexdigest() == LINKS
                   and all(actual[k] == ('symlink', '/bin/busybox', 0, 0, 0o777) for k in links),
                   'unexpected toolchain links')
    else:
        py.require(not links, 'unexpected base files')


def digest(files):
    return sha256(scan.encoded(files)).hexdigest()


def compare(before, after, pins):
    wanted = before.copy()
    removed = []
    for name, pin in pins.items():
        path = PurePosixPath(fixes.ROOT + name)
        cache = str(path.parent / '__pycache__' / (path.stem + '.cpython-314.pyc'))
        old = wanted[str(path)]
        py.require(old[:2] == ('file', pin['before']) and wanted.pop(cache)[0] == 'file', 'wrong original')
        wanted[str(path)] = ('file', pin['patched'], *old[2:])
        removed.append(cache)
    py.require(wanted == after, 'unexpected backport delta')
    return dict(before_sha256=digest(before), after_sha256=digest(after), before_files=len(before),
                after_files=len(after), changed=sorted(fixes.ROOT + k for k in pins), removed=sorted(removed))


class Backports:
    def __init__(self, inputs, args):
        self.pins = fixes.manifest(inputs['stdlib-fixes.json'])
        self.sources = fixes.sources(args.stdlib_fixes, self.pins, args.fetch)
        self.script = inputs['stdlib_behavior.py']
        self.roles = {'base', 'runtime'}
        if args.source_core:
            self.roles.add('toolchain')
        self.before, self.comparisons, self.behaviors, self.imports = {}, {}, {}, {}

    def prepare(self, role, data, cache, spec):
        files = inventory(data)
        original(role, packages(cache, spec), files)
        self.before[role] = files
        return fixes.repack(data, self.pins, self.sources)

    def probe(self, role, image):
        if role != 'control':
            self.imports[role] = fixes.verify(image, self.pins)
        self.behaviors[role] = dict(image=image, checks=fixes.behavior(image, self.script, role != 'control'))

    def toolchain(self, image):
        files, = elf_inventory.image_layers(image, image_build.layers(image), inspect=inventory,
                                            count=1, limit=1536 << 20)
        self.comparisons['toolchain'] = compare(self.before.pop('toolchain'), files, self.pins)
        self.probe('toolchain', image)

    def control(self, image):
        self.layers = image_build.layers(image)
        base, self.added = elf_inventory.image_layers(image, self.layers, inspect=inventory)
        py.require(base == self.before['base'], 'unexpected control base')
        self.probe('control', image)

    def finish(self, base, image, layers, out, spec):
        files, added = elf_inventory.image_layers(image, layers, inspect=inventory)
        py.require(self.layers[1:] == layers[1:] and added == self.added, 'application layer changed')
        self.comparisons['base'] = compare(self.before['base'], files, self.pins)
        self.comparisons['runtime'] = compare(self.before['base'] | self.added, files | added, self.pins)
        self.probe('base', base)
        self.probe('runtime', image)
        py.require(self.comparisons.keys() == self.imports.keys() == self.roles
                   and self.behaviors.keys() == self.roles | {'control'}, 'incomplete backport checks')
        self.reports = {}
        for name, report in [('stdlib-comparison.json', self.comparisons), ('stdlib-behavior.json', self.behaviors)]:
            path = out / name
            write_json(path, report)
            raw = read_regular(path, 1 << 20)
            py.require(scan.strict_json(raw) == report, 'invalid backport report')
            self.reports[name] = sha256(raw).hexdigest()
        return dict(apk=spec['packages']['python3']['version'], modules=self.pins, **self.imports,
                    control=self.behaviors['control']['image'], reports=self.reports, status='LOCAL_BACKPORT')

    def verify_reports(self, out):
        for name, expected in self.reports.items():
            py.require(sha256(read_regular(out / name, 1 << 20)).hexdigest() == expected, 'backport report changed')
