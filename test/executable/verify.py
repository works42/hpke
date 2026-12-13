#!/usr/bin/env python3
"""Regression checks for the native build and stress-test runner on Linux."""
import hashlib
import json
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import unittest


class NativeChecks(unittest.TestCase):
    def test_build(self):
        target = {'x86_64': 'linux-amd64', 'aarch64': 'linux-arm64'}[platform.machine()]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / 'build' / target
            shutil.copytree(Path('build') / target, output)
            manifest = output / 'build.json'
            metadata = json.loads(manifest.read_text())
            for name in [*metadata['inputs'], Path('dependencies.sha256').read_text().split()[1]]:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(name, root / name)

            def check(message=None):
                result = subprocess.run([sys.executable, 'tools/build-native.py', '--check'],
                                        cwd=root, capture_output=True, text=True, timeout=30)
                if message is None:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)

            check()
            source = root / 'c/hpke.c'
            source.write_text('changed')
            check('Stale')
            shutil.copy('c/hpke.c', source)
            manifest.write_text(json.dumps({**metadata, 'upstreamSourceHash': '0' * 64}))
            check('Unexpected OpenSSL')
            manifest.write_text(json.dumps(metadata))
            license_copy = output / 'LICENSE.musl'
            license_copy.write_text('changed')
            check('License mismatch')
            shutil.copy('native/LICENSE.musl', license_copy)
            binary = output / 'hpke'
            with binary.open('r+b') as stream:
                stream.seek(18)
                stream.write(bytes(2))
            check('Invalid executable')
            metadata['sha256'] = hashlib.sha256(binary.read_bytes()).hexdigest()
            manifest.write_text(json.dumps(metadata))
            check('Expected a Linux')

    def test_stalled_child(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / 'stall'
            stub.write_text('#!/bin/sh\necho $$ > "$0.pid"\nexec sleep 30\n')
            stub.chmod(0o755)
            result = subprocess.run([sys.executable, 'test/executable/stress.py', stub,
                                     '--timeout', '1'], capture_output=True, timeout=6)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'hpke stress test timed out', result.stderr)
            pid = stub.with_suffix('.pid').read_text().strip()
            self.assertFalse(Path('/proc', pid).exists())


if __name__ == '__main__':
    unittest.main()
