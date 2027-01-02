"""共用離線映像建置與識別檢查。 / Shared offline image build and identity checks."""
import re

from prototypes.python312 import prototype as py
from security_harness import image_scan as scan


def build(context, iid, *extra):
    py.docker('build', '--network=none', '--pull=false', '--iidfile', str(iid), *extra, str(context), timeout=300)
    image = iid.read_text().strip()
    py.require(re.fullmatch('sha256:[0-9a-f]{64}', image), 'invalid image')
    return image


def layers(image):
    value = py.docker('image', 'inspect', '--format', '{{json .RootFS.Layers}}', image).stdout
    result = scan.strict_json(value)
    py.require(isinstance(result, list) and result and all(re.fullmatch('sha256:[0-9a-f]{64}', x) for x in result),
               'invalid layers')
    return result
