"""核對原生檔案的來源和完整性。 / Check native file origin and completeness."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import tarfile
from zipfile import ZipFile

import pytest

from prototypes.python314 import elf_inventory as elf


def archive(entries):
    buf = BytesIO()
    with tarfile.open(fileobj=buf, mode='w') as output:
        for name, data in entries:
            member = tarfile.TarInfo(name)
            member.size = len(data)
            output.addfile(member, BytesIO(data))
    return buf.getvalue()


def executable():
    return Path('/bin/true').read_bytes()


def test_magic_detects_extensionless_files_and_ignores_suffixes():
    binary = executable()
    result = elf.tar_files(archive([('bin/tool', binary), ('lib/fake.so', b'text')]))
    assert result == {'/bin/tool': sha256(binary).hexdigest()}


@pytest.mark.parametrize('name', ['../bin/tool', '/tmp/tool', 'bin/.wh.tool', 'bin/tool'])
def test_ambiguous_layer_is_rejected(name):
    with pytest.raises(ValueError):
        elf.tar_files(archive([('bin/tool', executable()), (name, b'text')]))


def test_wheel_identity_and_members(tmp_path):
    binary = executable()
    path = tmp_path / 'demo-1.0-py3-none-any.whl'
    with ZipFile(path, 'w') as z:
        z.writestr('demo/libs/file', binary)
        z.writestr('demo/ignored.so', b'text')
    digest = sha256(path.read_bytes()).hexdigest()
    lock = tmp_path / 'requirements.lock'
    lock.write_text('demo==1.0 --hash=sha256:' + digest + '\n')
    rows, files = elf.wheel_files(tmp_path, lock, [])
    assert rows[0]['sha256'] == digest
    assert files[elf.SITE + 'demo/libs/file']['sha256'] == sha256(binary).hexdigest()
    path.write_bytes(b'changed')
    with pytest.raises(ValueError):
        elf.wheel_files(tmp_path, lock, [])
    path.unlink()
    with pytest.raises(ValueError):
        elf.wheel_files(tmp_path, lock, [])


@pytest.mark.parametrize('change', ['missing', 'added', 'replaced', 'wrong-layer', 'unknown-load'])
def test_image_must_match_inputs(change):
    base = {'/bin/tool': '1'}
    added = {'/lib/other': '2'}
    expected = {k: dict(sha256=v, origin='apk' if k in base else 'wheel') for k, v in (base | added).items()}
    loaded = ['/lib/other']
    rows = elf.reconcile(expected, base, added, loaded)
    assert [r['loaded'] for r in rows] == [False, True]
    if change == 'missing':
        added.clear()
    elif change == 'added':
        added['/other'] = '2'
    elif change == 'replaced':
        base['/bin/tool'] = '3'
    elif change == 'wrong-layer':
        added.update(base)
        base.clear()
    else:
        loaded.append('/not-present')
    with pytest.raises(ValueError):
        elf.reconcile(expected, base, added, loaded)


@pytest.mark.parametrize('name', ['usr', 'usr/lib', 'usr/lib/file'])
def test_upper_layer_cannot_hide_a_base_elf(name):
    with pytest.raises(ValueError, match='shadowed'):
        elf.tar_files(archive([(name, b'text')]), {'/usr/lib/file': '1'})


def test_both_layer_hashes_and_image_id_are_required():
    binary = executable()
    base = archive([('bin/tool', binary)])
    added = archive([('lib/extension', binary)])
    layers = ['sha256:' + sha256(data).hexdigest() for data in (base, added)]
    config = elf.scan.encoded({'rootfs': {'diff_ids': layers}})
    image = 'sha256:' + sha256(config).hexdigest()
    manifest = elf.scan.encoded([{'Config': 'config', 'Layers': ['base', 'added']}])
    entries = [('manifest.json', manifest), ('config', config), ('base', base), ('added', added)]
    raw = archive(entries)
    assert len(elf.decode_layers(raw, image, layers)) == 2
    with pytest.raises(ValueError, match='config'):
        elf.decode_layers(raw, 'sha256:' + '0'*64, layers)
    for idx in (2, 3):
        changed = entries.copy()
        changed[idx] = (changed[idx][0], archive([('other', binary)]))
        with pytest.raises(ValueError, match='layer'):
            elf.decode_layers(archive(changed), image, layers)


def test_comment_strings_outside_elf_sections_are_not_evidence():
    data = executable()
    assert elf.gcc_comments(data + b'GCC: (GNU) 99.9.9\0') == elf.gcc_comments(data)
    with pytest.raises(ValueError):
        elf.gcc_comments(elf.MAGIC)
