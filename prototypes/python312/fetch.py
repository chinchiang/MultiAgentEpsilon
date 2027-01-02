import argparse
import re
import sys
from hashlib import sha256
from pathlib import Path
from urllib.request import build_opener

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from prototypes.postgres17.prototype import NoRedirect  # noqa: E402
from prototypes.python312.prototype import SOURCE, require, scan, verified  # noqa: E402

ALPINE = "https://dl-cdn.alpinelinux.org/alpine/v3.25/main/x86_64/"
PYTHON = "https://www.python.org/ftp/python/3.12.16/"


def pinned_files(spec):
    for name in (SOURCE, SOURCE + ".sigstore"):
        yield PYTHON, name, spec[name], 24 << 20
    yield from alpine_files(spec)


def alpine_files(spec):
    yield ALPINE, "APKINDEX.tar.gz", spec["APKINDEX.tar.gz"], 4 << 20
    for name, row in spec["packages"].items():
        filename = f"{name}-{row['version']}.apk"
        require(re.fullmatch("[a-z0-9][a-zA-Z0-9._+-]+[.]apk", filename), "invalid package")
        yield ALPINE, filename, row, 64 << 20


def fetch(cache):
    spec = scan.strict_json((HERE / "inputs.json").read_bytes())
    download(cache, pinned_files(spec))


def download(cache, files):
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not cache.is_symlink(), "cache link")
    opener = build_opener(NoRedirect)
    for origin, name, pin, limit in files:
        target = cache / name
        if target.exists():
            verified(cache, name, pin, limit)
            continue
        size = pin["bytes"]
        require(0 < size <= limit, "invalid file size")
        with opener.open(origin + name, timeout=180) as response:
            require(response.url == origin + name, "redirect refused")
            data = response.read(size + 1)
        require(len(data) == size and sha256(data).hexdigest() == pin["sha256"], "changed download")
        with target.open("xb") as output:
            output.write(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="下載並核對鎖定輸入 / Fetch and verify locked inputs")
    parser.add_argument("cache", type=Path, help="私有快取 / Private cache")
    try:
        fetch(parser.parse_args().cache)
    except Exception as error:
        sys.exit(type(error).__name__)
