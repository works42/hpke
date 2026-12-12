#!/usr/bin/env python3
"""Verify that every original OpenSSL C source and header is byte-for-byte pristine."""
import hashlib
from pathlib import Path
import tarfile

def verify_upstream(source, archive):
    hashes = {}
    with tarfile.open(archive) as bundle:
        for member in bundle:
            if not member.isfile() or not member.name.endswith(('.c', '.h', '.h.in')):
                continue
            relative = member.name.split('/', 1)[1]
            expected = hashlib.sha256(bundle.extractfile(member).read()).hexdigest()
            actual = hashlib.sha256((Path(source) / relative).read_bytes()).hexdigest()
            if actual != expected:
                raise SystemExit(f'OpenSSL source was modified: {relative}')
            hashes[relative] = expected
    return hashlib.sha256(''.join(f'{path}:{hashes[path]}\n' for path in sorted(hashes)).encode()).hexdigest()
