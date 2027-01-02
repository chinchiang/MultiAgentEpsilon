"""測試內嵌函式庫的清冊與比對邊界。 / Check bundled inventory and projection boundaries."""
from hashlib import sha256

import pytest

from prototypes.python314 import native


def test_only_reviewed_wheel_is_accepted(tmp_path):
    path = tmp_path / native.WHEEL
    path.write_bytes(b'invalid')
    with pytest.raises(ValueError, match='unexpected psycopg wheel'):
        native.wheel_files(path)


@pytest.mark.parametrize('change', ['digest', 'extra', 'unloaded', 'version', 'implementation', 'missing'])
def test_loaded_files_must_match_wheel(change):
    stems = ['libpq'] + [lib for *_, libs in native.GROUPS for lib in libs]
    files = {stem + '-abcd1234.so.1': sha256(stem.encode()).hexdigest() for stem in stems}
    loaded = sorted('/usr/lib/python3.14/site-packages/psycopg_binary.libs/' + name for name in files)
    probe = dict(files=files.copy(), loaded=loaded, implementation='binary', libpq=180006)
    inventory = native.inventory('image', files, probe)
    assert len(inventory['components']) == 12
    assert {row['name']: row['hashes'][0]['content'] for row in inventory['components']} == files
    if change == 'digest':
        probe['files'][next(iter(files))] = '0'*64
    elif change == 'extra':
        probe['files']['other.so'] = 'a'*64
    elif change == 'unloaded':
        loaded.pop()
    elif change == 'version':
        probe['libpq'] = 180005
    elif change == 'implementation':
        probe['implementation'] = 'python'
    else:
        name = loaded.pop().split('/')[-1]
        files.pop(name)
        probe['files'].pop(name)
    with pytest.raises(ValueError):
        native.inventory('image', files, probe)


@pytest.mark.parametrize('change', ['missing', 'extra', 'source', 'version', 'outside', 'branch', 'fixed', 'duplicate'])
def test_projection_rejects_incomplete_or_unrelated_results(change):
    packages = [dict(Name=n, SrcName=s, Version=v, SrcVersion=v, Arch='x86_64') for n, s, v, _ in native.GROUPS]
    assert len(native.projection()['components']) == len(packages) + 1 == 8
    item = dict(PkgName='krb5-libs', InstalledVersion='1.21.3-r0', FixedVersion='1.22.5-r0',
                VulnerabilityID='CVE-2026-107364', Severity='HIGH')
    target = {'Type': 'alpine', 'Class': 'os-pkgs', 'Target': 'test (alpine 3.25)',
              'Packages': packages, 'Vulnerabilities': [item]}
    report = dict(ArtifactName='test', SchemaVersion=2, ArtifactType='cyclonedx', Trivy={'Version': '0.77.0'},
                  Metadata={'OS': {'Family': 'alpine', 'Name': '3.25'}}, Results=[target])
    db = {'scanner': '0.77.0'}
    assert native.matches(report, 'test', db)[0]['package'] == 'krb5-libs'
    if change == 'missing':
        packages.pop()
    elif change == 'extra':
        packages.append(packages[0])
    elif change == 'source':
        packages[0]['SrcName'] = 'other'
    elif change == 'version':
        packages[0]['Version'] = '0'
    elif change == 'outside':
        item['PkgName'] = 'libpq'
    elif change == 'branch':
        report['Metadata']['OS']['Name'] = '3.22'
    elif change == 'fixed':
        item['FixedVersion'] = 'invalid'
    else:
        target['Vulnerabilities'].append(item)
    with pytest.raises((ValueError, native.scan.ImageScanError)):
        native.matches(report, 'test', db)
