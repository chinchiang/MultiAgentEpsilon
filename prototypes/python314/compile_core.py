"""只在無網路工具鏈容器內執行。 / Run only inside the offline toolchain container."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tomllib


def main():
    inputs = Path('/inputs')
    work = Path('/tmp/build')
    work.mkdir()
    os.chdir(work)
    with tarfile.open(inputs / 'pydantic_core-2.50.5.tar.gz') as archive:
        archive.extractall(filter='data')
    source = work / 'pydantic_core-2.50.5'
    vendor = work / 'vendor'
    vendor.mkdir()
    for crate in tomllib.loads((source / 'Cargo.lock').read_text())['package']:
        if 'source' not in crate:
            continue
        name = f"{crate['name']}-{crate['version']}"
        package = inputs / (name + '.crate')
        if sha256(package.read_bytes()).hexdigest() != crate['checksum']:
            raise ValueError('crate mismatch')
        with tarfile.open(package) as archive:
            archive.extractall(vendor, filter='data')
        (vendor / name / '.cargo-checksum.json').write_text(json.dumps({'files': {}, 'package': crate['checksum']}))
    home = work / 'cargo'
    home.mkdir()
    (home / 'config.toml').write_text(f"""
[source.crates-io]
replace-with = "local"
[source.local]
directory = "{vendor}"
[net]
offline = true
""")
    os.environ.update(CARGO_HOME=str(home), HOME='/tmp', SOURCE_DATE_EPOCH='1767225600',
                      CARGO_BUILD_JOBS='6', CARGO_PROFILE_RELEASE_LTO='off',
                      CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16', PYO3_PYTHON='/usr/bin/python3')
    subprocess.run(['/inputs/maturin', 'build', '--release', '--locked', '--offline', '--compatibility', 'linux',
                    '-i', '/usr/bin/python3', '--out', '/tmp/dist'], cwd=source, check=True, stdout=sys.stderr)
    wheel, = Path('/tmp/dist').glob('*.whl')
    sys.stdout.buffer.write(wheel.read_bytes())


if __name__ == '__main__':
    main()
