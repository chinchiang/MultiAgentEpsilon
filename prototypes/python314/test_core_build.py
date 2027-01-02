"""驗證原始碼建置與系統 libgcc 的邊界。 / Exercise source build and system libgcc checks."""
from copy import deepcopy

import pytest

from prototypes.python314 import core_build as core, minimal, system_libpq


def test_only_compatible_pydantic_pair_changes_in_system_lock(tmp_path):
    subset = system_libpq.system_lock(tmp_path)
    expected = core.py.parse_lock(subset)
    pair = {p['name']: p for p in expected if p['name'] in ('pydantic', 'pydantic-core')}
    pair['pydantic'].update(version='2.14.4', hashes={core.PYDANTIC_HASH})
    pair['pydantic-core'].update(version='2.50.5', hashes={core.WHEEL_HASH})
    core.replace_pin(subset)
    assert core.py.parse_lock(subset) == expected


def test_source_and_toolchain_lock():
    snapshot = minimal.snapshot()
    spec = core.scan.strict_json(snapshot['core-inputs.json'])
    assert spec['APKINDEX.tar.gz'] == core.scan.strict_json(snapshot['inputs.json'])['APKINDEX.tar.gz']
    assert len(spec['packages']) == 55 and len(spec['crate_sizes']) == 101
    source, = [r for r in core.py.parse_lock(core.py.ROOT / 'requirements.lock') if r['name'] == 'pydantic-core']
    assert source['version'] == '2.46.5'
    assert spec[core.SOURCE]['sha256'] == '1e740886083ff95530d694e6a3f09ed914bcf92a496d16acd307c6c3484fc36d'
    assert 'maturin' not in spec['packages']
    assert core.URL.endswith('/' + core.SOURCE)


def test_unverified_wheel_blocked():
    with pytest.raises(ValueError, match='unexpected source wheel'):
        core.verify_wheel(b'wrong wheel', {})


def test_registry_crates_and_local_root_only():
    registry = 'registry+https://github.com/rust-lang/crates.io-index'
    lock = '[[package]]\nname="pydantic-core"\nversion="2.50.5"\n' + ''.join(
        f'[[package]]\nname="pkg{i}"\nversion="1.0"\nsource="{registry}"\nchecksum="{"a"*64}"\n' for i in range(101))
    lock = lock.replace('name="pkg0"\nversion="1.0"', 'name="pyo3"\nversion="0.30.1"')
    assert len(core.cargo_pins(lock.encode())) == 101
    for change in [lock.replace(registry, 'other', 1), lock.replace('pkg1"', 'pkg2"'),
                   lock.replace('pkg3', '../pkg'), lock.replace('0.30.1', '0.28.3'), lock.replace('a'*64, 'bad', 1), lock.split('[[package]]')[0]]:
        with pytest.raises((ValueError, KeyError)):
            core.cargo_pins(change.encode())


@pytest.mark.parametrize('change', ['partial', 'duplicate', 'unexpected', 'bad-version', 'other-target'])
def test_cargo_report_requires_a_complete_inventory(change):
    packages = [{'Name': 'pydantic-core', 'Version': '2.50.5'}, {'Name': 'pyo3', 'Version': '0.28.3'}]
    item = dict(PkgName='pyo3', InstalledVersion='0.28.3', VulnerabilityID='GHSA-36hh-v3qg-5jq4',
                Severity='HIGH', FixedVersion='0.29.0')
    target = {'Type': 'cargo', 'Class': 'lang-pkgs', 'Target': 'Cargo.lock', 'Packages': packages,
              'Vulnerabilities': [item]}
    report = {'SchemaVersion': 2, 'Results': [target]}
    pins = {('pyo3', '0.28.3'): 'a'*64}
    assert core.cargo_findings(report, pins)[0]['fixed'] == '0.29.0'
    if change == 'partial':
        packages.pop()
    elif change == 'duplicate':
        packages.append(packages[-1])
    elif change == 'unexpected':
        item['PkgName'] = 'other'
    elif change == 'bad-version':
        item['FixedVersion'] = 'invalid'
    else:
        target['Target'] = 'other'
    with pytest.raises(ValueError):
        core.cargo_findings(report, pins)


@pytest.mark.parametrize('change', ['extra', 'replaced', 'unloaded', 'moved', 'wrong-wheel', 'wrong-source'])
def test_actual_system_libgcc_and_single_extension(change):
    info = {'extension_sha256': 'f'*64}
    files = [dict(origin='apk', path='/usr/lib/libgcc_s.so.1', package='libgcc', loaded=True, sha256=core.SYSTEM_GCC),
             dict(origin='wheel', path='/usr/lib/python3.14/site-packages/' + core.EXTENSION, package='pydantic-core',
                  archive_sha256=core.WHEEL_HASH, loaded=True, sha256=info['extension_sha256'])]
    core.verify_runtime({'files': files}, info)
    assert info['system_libgcc_sha256'] == core.SYSTEM_GCC
    if change == 'extra':
        files.append(dict(deepcopy(files[1]), path='/lib/extra.so'))
    elif change == 'replaced':
        files[0]['sha256'] = 'a'*64
    elif change == 'unloaded':
        files[0]['loaded'] = False
    elif change == 'moved':
        files[0]['path'] = '/other/libgcc_s.so.1'
    elif change == 'wrong-wheel':
        files[1]['archive_sha256'] = 'b'*64
    else:
        files[0]['package'] = 'other'
    with pytest.raises(ValueError):
        core.verify_runtime({'files': files}, info)


@pytest.mark.parametrize('change', ['os', 'empty', 'missing', 'duplicate', 'other'])
def test_toolchain_scan_requires_all_alpine_packages(change):
    spec = core.scan.strict_json(minimal.snapshot()['core-inputs.json'])
    packages = [dict(Name=k, Version=v['version'], Arch=v['arch']) for k, v in spec['packages'].items()]
    target = {'Type': 'alpine', 'Class': 'os-pkgs', 'Target': 'compiler', 'Packages': packages}
    metadata = dict(ImageID='image', OS={'Family': 'alpine', 'Name': '3.25.1'})
    report = dict(SchemaVersion=2, ArtifactName='image', ArtifactType='container_image',
                  Metadata=metadata, Results=[target])
    assert core.verify_toolchain(report, 'image', spec) == []
    if change == 'os':
        metadata['OS']['Family'] = 'none'
    elif change == 'empty':
        report['Results'].clear()
    elif change == 'missing':
        packages.pop()
    elif change == 'duplicate':
        packages.append(packages[-1])
    else:
        packages[0]['Version'] = 'other'
    with pytest.raises(ValueError):
        core.verify_toolchain(report, 'image', spec)


@pytest.mark.parametrize('version', ['0.28.3', '0.29.0', '0.30.0'])
def test_reject_mixed_pyo3_family_even_with_expected_count(version):
    names = ['pyo3', 'pyo3-ffi'] + [f'dep{i}' for i in range(99)]
    lock = '[[package]]\nname="pydantic-core"\nversion="2.50.5"\n'
    for name in names:
        lock += (f'[[package]]\nname="{name}"\nversion="0.30.1"\n'
                 f'source="registry+https://github.com/rust-lang/crates.io-index"\nchecksum="{"a"*64}"\n')
    assert len(core.cargo_pins(lock.encode())) == 101
    changed = lock.replace('name="pyo3-ffi"\nversion="0.30.1"', f'name="pyo3-ffi"\nversion="{version}"')
    with pytest.raises(ValueError, match='unexpected PyO3'):
        core.cargo_pins(changed.encode())


def test_maturin_sbom_requires_complete_cargo_scan():
    packages = [{'Name': 'maturin', 'Version': '1.17.3'}, {'Name': 'lib', 'Version': '1.0'}]
    target = {'Type': 'cargo', 'Class': 'lang-pkgs', 'Target': '', 'Packages': packages}
    report = dict(SchemaVersion=2, Results=[target])
    expected = {('maturin', '1.17.3'), ('lib', '1.0')}
    assert core.rust_findings(report, expected, '') == []
    packages.pop()
    with pytest.raises(ValueError, match='coverage'):
        core.rust_findings(report, expected, '')


def test_unapproved_frontend_version_is_rejected(tmp_path):
    subset = system_libpq.system_lock(tmp_path)
    subset.write_text(subset.read_text().replace('pydantic==2.13.5', 'pydantic==2.13.4'))
    with pytest.raises(ValueError, match='baseline pair'):
        core.replace_pin(subset)
