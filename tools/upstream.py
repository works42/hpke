#!/usr/bin/env python3
"""Download, pin and verify the OpenSSL sources shared by both builds."""
import hashlib
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def download_openssl():
    expected, archive_name = Path('dependencies.sha256').read_text().split()
    match = re.fullmatch(r'\.local/downloads/openssl-(3\.5\.\d+)\.tar\.gz', archive_name)
    if not match:
        raise SystemExit('Unexpected OpenSSL archive path')
    version = match[1]
    archive = Path(archive_name)
    archive.parent.mkdir(parents=True, exist_ok=True)
    if not archive.exists():
        with tempfile.NamedTemporaryFile(dir=archive.parent, delete=False) as tmp:
            part = Path(tmp.name)
        try:
            run(['curl', '-fL', '--retry', '3',
                 f'https://github.com/openssl/openssl/releases/download/openssl-{version}/openssl-{version}.tar.gz',
                 '-o', str(part)])
            if digest(part) != expected:
                raise SystemExit('Downloaded OpenSSL archive checksum mismatch')
            part.replace(archive)
        finally:
            part.unlink(missing_ok=True)
    if digest(archive) != expected:
        raise SystemExit('OpenSSL archive checksum mismatch; refusing to use the cache')
    return archive, version


def verify_upstream(source, archive):
    """Hash original sources in the archive, checking the build tree when present."""
    hashes = {}
    with tarfile.open(archive) as bundle:
        for member in bundle:
            if not member.isfile() or not member.name.endswith(('.c', '.h', '.h.in')):
                continue
            relative = member.name.split('/', 1)[1]
            expected = hashlib.sha256(bundle.extractfile(member).read()).hexdigest()
            if source is not None and digest(Path(source) / relative) != expected:
                raise SystemExit(f'OpenSSL source was modified: {relative}')
            hashes[relative] = expected
    return hashlib.sha256(''.join(f'{path}:{hashes[path]}\n' for path in sorted(hashes)).encode()).hexdigest()
