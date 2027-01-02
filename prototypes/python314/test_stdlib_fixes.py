"""核對標準函式庫回補與快取移除。 / Verify standard library backports and bytecode removal."""
from hashlib import sha256
from io import BytesIO
import tarfile

import pytest

from prototypes.python314 import backport_check as check, minimal, stdlib_fixes as fixes


def test_three_distinct_pinned_backports():
    pins = fixes.manifest(minimal.snapshot()['stdlib-fixes.json'])
    assert len({p['commit'] for p in pins.values()}) == 3
    assert all(p['before'] != p['patched'] for p in pins.values())
    pins.pop('ssl.py')
    with pytest.raises(ValueError):
        fixes.manifest(minimal.scan.encoded(pins))


def test_asyncio_only_replaces_the_reviewed_lines():
    source = b'before\n' * 1360 + b'old\n' * 9 + b'after\n'
    upstream = b'other\n' * 1372 + b'new\n' * 8 + b'unrelated\n'
    expected = source.replace(b'old\n' * 9, b'new\n' * 8)
    pin = dict(before=sha256(source).hexdigest(), patched=sha256(expected).hexdigest())
    assert fixes.replace('asyncio/base_events.py', pin, source, upstream) == expected
    for old, new in [(source + b'changed', upstream), (source, upstream.replace(b'new', b'xxx'))]:
        with pytest.raises(ValueError):
            fixes.replace('asyncio/base_events.py', pin, old, new)


def archive(entries):
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        for name, data in entries:
            item = tarfile.TarInfo('./usr/lib/python3.14/' + name)
            item.size = len(data)
            tar.addfile(item, BytesIO(data))
    return buf.getvalue()


@pytest.mark.parametrize('change', ['missing', 'duplicate', 'stale', 'modified'])
def test_cache_removal_and_rejection_of_ambiguous_inputs(change):
    entries = [('ssl.py', b'old'), ('__pycache__/ssl.cpython-314.pyc', b'cache'), ('other.py', b'keep')]
    pins = {'ssl.py': dict(before=sha256(b'old').hexdigest(), patched=sha256(b'new').hexdigest())}
    def rewrite():
        return fixes.repack(archive(entries), pins, {'ssl.py': b'new'})
    assert rewrite() == rewrite()
    with tarfile.open(fileobj=BytesIO(rewrite())) as tar:
        assert len(tar.getmembers()) == 2
        assert tar.extractfile('./usr/lib/python3.14/ssl.py').read() == b'new'
        assert tar.extractfile('./usr/lib/python3.14/other.py').read() == b'keep'
    if change == 'missing':
        entries.pop(0)
    elif change == 'duplicate':
        entries.append(entries[0])
    elif change == 'stale':
        entries.append(('__pycache__/ssl.cpython-314.opt-1.pyc', b'stale'))
    else:
        entries[0] = ('ssl.py', b'changed')
    with pytest.raises(ValueError):
        rewrite()


@pytest.mark.parametrize('field,value', [('note', 'https://example.invalid/'), ('bytes', True), ('bytes', 0),
                                          ('bytes', 2 << 20), ('commit', '0' * 40)])
def test_manifest_rejects_unreviewed_metadata(field, value):
    pins = minimal.scan.strict_json(minimal.snapshot()['stdlib-fixes.json'])
    pins['ssl.py'][field] = value
    with pytest.raises(ValueError):
        fixes.manifest(minimal.scan.encoded(pins))


def test_backport_controls_require_each_individual_check():
    results = {name: True for name in fixes.MODULES.values()}
    for expected in (True, False):
        valid = dict.fromkeys(results, expected)
        fixes.check_behavior(valid, expected)
        for name in results:
            for wrong in (not expected, int(expected)):
                with pytest.raises(ValueError):
                    fixes.check_behavior({**valid, name: wrong}, expected)
        with pytest.raises(ValueError):
            fixes.check_behavior({}, expected)


def test_signed_inputs_allow_only_expected_omissions_and_database():
    entry = ('file', 'old', 0, 0, 0o644)
    locked = dict.fromkeys(check.OMITTED | {'other'}, entry)
    installed = dict.fromkeys(check.DATABASE | {'other'}, entry)
    check.original('base', locked, installed)
    for path in installed:
        with pytest.raises(ValueError):
            check.original('base', locked, {k: v for k, v in installed.items() if k != path})
    for path in check.OMITTED | {'extra'}:
        with pytest.raises(ValueError):
            check.original('base', locked, {**installed, path: entry})
    with pytest.raises(ValueError):
        check.original('toolchain', locked, installed)


@pytest.mark.parametrize('entry', [('file', 'changed', 0, 0, 0o644), ('file', 'old', 1, 0, 0o644),
                                   ('file', 'old', 0, 1, 0o644), ('file', 'old', 0, 0, 0o755),
                                   ('symlink', 'target', 0, 0, 0o777), ('hardlink', 'target', 0, 0, 0o644)])
def test_only_approved_files_can_change(entry):
    path = fixes.ROOT + 'ssl.py'
    cache = fixes.ROOT + '__pycache__/ssl.cpython-314.pyc'
    pins = {'ssl.py': dict(before='old', patched='new')}
    before = dict.fromkeys({path, cache, 'lib/apk/db/installed'}, ('file', 'old', 0, 0, 0o644))
    after = {path: ('file', 'new', 0, 0, 0o644), 'lib/apk/db/installed': before['lib/apk/db/installed']}
    assert check.compare(before, after, pins)['removed'] == [cache]
    for name in (*before, 'extra'):
        with pytest.raises(ValueError):
            check.compare(before, {**after, name: entry}, pins)


def test_inventory_rejects_shadowed_paths_and_duplicates():
    data = archive([('ssl.py', b'old')])
    for path in ('ssl.py', 'ssl.py/member', 'parent'):
        name = 'parent/member' if path == 'parent' else 'ssl.py'
        with pytest.raises(ValueError):
            check.inventory(archive([(path, b'new')]), {fixes.ROOT + name})
    with pytest.raises(ValueError):
        check.inventory(archive([('ssl.py', b'old')] * 2))
    assert check.inventory(data)[fixes.ROOT + 'ssl.py'][:2] == ('file', sha256(b'old').hexdigest())


def test_final_readback_rejects_modified_report(tmp_path):
    path = tmp_path / 'stdlib-behavior.json'
    path.write_bytes(b'{}')
    session = object.__new__(check.Backports)
    session.reports = {path.name: sha256(path.read_bytes()).hexdigest()}
    session.verify_reports(tmp_path)
    path.write_bytes(b'{}\n')
    with pytest.raises(ValueError):
        session.verify_reports(tmp_path)


def test_hardlink_order_preserves_group_and_shared_metadata():
    regular = ('file', 'digest', 0, 0, 0o755)
    files = {'b': regular, 'a': ('hardlink', 'b', 0, 0, 0o755), 'c': regular}
    check.normalize_links(files)
    assert files == {'a': regular, 'b': ('hardlink', 'a', 0, 0, 0o755), 'c': regular}
    for target in ('missing', 'b', 'a'):
        with pytest.raises(ValueError):
            check.normalize_links({**files, 'z': ('hardlink', target, 0, 0, 0o644 if target == 'a' else 0o755)})
