"""製作一次性 Python 3.14 相容性副本。 / Stage a disposable Python 3.14 compatibility checkout."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def replace_once(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise ValueError(f'unexpected source layout in {path.name}')
    path.write_text(text.replace(old, new))


def stage(directory):
    root = directory / 'repo'
    subprocess.run(['git', 'clone', '--quiet', '--no-hardlinks', '--no-checkout', str(ROOT), str(root)], check=True)
    subprocess.run(['git', 'read-tree', 'HEAD'], cwd=root, check=True)
    files = subprocess.check_output(['git', 'ls-files', '-co', '--exclude-standard', '-z'], cwd=ROOT)
    for name in files.decode().split('\0')[:-1]:
        source = ROOT / name
        if source.is_symlink() or not source.is_file() or source.resolve() != source:
            raise ValueError('expected regular source file')
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(source, root / name)

    subprocess.run(['git', 'apply', 'prototypes/python314/compat.patch'], cwd=root, check=True)
    for suffix in ('db', 'internal'):
        replace_once(root / 'scripts/dev_db.py', f'epsilon-fixture-{suffix}', f'{directory.name}-{suffix}')
    return root


if __name__ == '__main__':
    if sys.version_info[:2] != (3, 14):
        raise SystemExit('請使用 Python 3.14 / Python 3.14 required')
    print(stage(Path(tempfile.mkdtemp(prefix='epsilon314-'))))
