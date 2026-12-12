"""Fetch immutable test inputs; verify local and downloaded copies alike."""
import hashlib
import json
from pathlib import Path
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = json.loads(Path(__file__).with_name('security-inputs.json').read_text())


def security_input(name):
    entry = MANIFEST['files'][name]
    target = ROOT / '.local/security-inputs' / entry['sha256'] / name
    if target.exists():
        data = target.read_bytes()
    else:
        with urllib.request.urlopen(entry['url'], timeout=60) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != entry['sha256']:
        raise RuntimeError(f'Security input checksum mismatch: {name}')
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return target


if __name__ == '__main__':
    for filename in MANIFEST['files']:
        print(security_input(filename).relative_to(ROOT))
