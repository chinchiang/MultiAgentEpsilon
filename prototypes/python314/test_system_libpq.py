"""系統 libpq 原型的驗收條件。 / Acceptance conditions for system libpq."""
import pytest

from prototypes.python314 import minimal, system_libpq as system


def test_only_binary_wheel_removed(tmp_path):
    bundled = tmp_path / 'bundled'
    pure = tmp_path / 'pure'
    bundled.mkdir()
    pure.mkdir()
    original = system.py.parse_lock(system.py.runtime_lock(bundled))
    staged = system.py.parse_lock(system.system_lock(pure))
    assert len(original) == len(staged) + 1
    assert staged == [pin for pin in original if pin['name'] != 'psycopg-binary']
    assert [pin['version'] for pin in staged if pin['name'] == 'psycopg'] == ['3.3.6']


def test_only_libpq_added_from_same_main_index():
    inputs = minimal.snapshot()
    base = minimal.scan.strict_json(inputs['inputs.json'])
    pg = minimal.scan.strict_json(inputs['../postgres17/inputs.json'])
    packages = base['packages'].copy()
    system.add_package(base, pg)
    assert base['packages'] == {**packages, 'libpq': pg['packages']['libpq']}
    assert set(base['runtime']) == set(base['packages'])
    with pytest.raises(ValueError):
        system.add_package(base, pg)


@pytest.mark.parametrize('key,value', [('version', '18.6-r0'), ('repo', 'community'), ('arch', 'aarch64'),
                                       ('main', '0'*64)])
def test_wrong_libpq_source_is_blocked(key, value):
    inputs = minimal.snapshot()
    base = minimal.scan.strict_json(inputs['inputs.json'])
    pg = minimal.scan.strict_json(inputs['../postgres17/inputs.json'])
    target = pg['indexes'] if key == 'main' else pg['packages']['libpq']
    target[key] = value
    with pytest.raises(ValueError, match='unexpected libpq source'):
        system.add_package(base, pg)


@pytest.mark.parametrize('change', ['implementation', 'libpq', 'psycopg', 'removed', 'extra', 'digest', 'relocated'])
def test_verify_loaded_system_libraries(change):
    files = system.LIBRARIES.copy()
    result = dict(files=files, implementation='python', libpq=190000, psycopg='3.3.6')
    assert system.validate(result)['status'] == 'SYSTEM_VERIFIED'
    if change == 'removed':
        files.pop('/usr/lib/libssl.so.3')
    elif change == 'extra':
        files['/usr/lib/libkrb5.so.3'] = 'f'*64
    elif change == 'digest':
        files['/usr/lib/libcrypto.so.3'] = 'f'*64
    elif change == 'relocated':
        files['/tmp/libpq.so.5.19'] = files.pop('/usr/lib/libpq.so.5.19')
    else:
        result[change] = {'implementation': 'binary', 'libpq': 180006, 'psycopg': '3.3.5'}[change]
    with pytest.raises(ValueError):
        system.validate(result)


def test_library_source_coverage():
    packages = [dict(Name=name, SrcName='openssl', SrcVersion='3.5.10-r0') for name in ('libcrypto3', 'libssl3')]
    packages.append(dict(Name='libpq', SrcName='postgresql19', SrcVersion='19.0-r1'))
    report = {'Results': [{'Type': 'alpine', 'Packages': packages}]}
    assert len(system.scanned_sources(report)) == 3
    packages[-1]['SrcName'] = 'postgresql17'
    with pytest.raises(ValueError):
        system.scanned_sources(report)
    packages.pop()
    with pytest.raises(ValueError):
        system.scanned_sources(report)
