"""兩個離線映像共用的建置輸入與身分。 / Shared inputs and identities for both offline images."""
import hashlib
import json
import re

from .results import digest_file, read_regular

INPUTS = {"requirements.lock": "lock_sha256", "requirements-build.lock": "build_lock_sha256",
          "security/runtime/server.py": "server_sha256", "security/runtime/request.py": "request_sha256",
          "scripts/build_runtime.py": "builder_sha256", "security/tools.lock.json": "tools_sha256",
          "security_harness/runtime_images.py": "runtime_inputs_sha256"}
APK_LIMIT = 8 * 1024**2
PACKAGES = {"busybox", "busybox-binsh", "krb5-libs", "ssl_client", "sqlite-libs"}


def apk_files(tools):
    pins = tools["alpine"]
    names = set()
    for filename, digest in pins.items():
        match = re.fullmatch(r"([a-z_-]+[0-9]*[a-z_-]*)-[0-9]+(?:[.][0-9]+)*-r[0-9]+[.]apk", filename)
        if not match or not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("invalid APK pin")
        names.add(match[1])
    if names != PACKAGES or len(pins) != len(PACKAGES):
        raise ValueError("unexpected APK set")
    return pins


def verified_apk(data, digest):
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("APK digest mismatch")
    return data


def runtime_digests(root):
    return {key: digest_file(root / path) for path, key in INPUTS.items()}


def runtime_images(root):
    runtime = json.loads(read_regular(root / ".state/runtime-image.json", 65536))
    tools = json.loads((root / "security/tools.lock.json").read_text())
    if (runtime.get("base_image") != tools["python_runtime"]["image"]
            or runtime.get("database_base_image") != tools["postgres"]["image"]):
        raise ValueError("trusted runtime base image is stale; rebuild it")
    if (any(runtime.get(k) != v for k, v in runtime_digests(root).items())
            or any(not re.fullmatch("sha256:[0-9a-f]{64}", runtime.get(k, ""))
                   for k in ("image_id", "database_image_id"))):
        raise ValueError("trusted runtime is stale; rebuild it")
    return runtime
