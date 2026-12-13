#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the Hex build against an isolated copy of the distribution inputs."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class HexBuildTest(unittest.TestCase):
    def test_package_rejection_keeps_previous_artifact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            version = json.loads((ROOT / 'package.json').read_text())['version']
            package = Path('build', 'hex', f'hpke-{version}.tar')
            for target in ('linux-amd64', 'linux-arm64'):
                folder = Path('build', target)
                shutil.copytree(ROOT / folder, root / folder)
            manifest = root / 'build/linux-amd64/build.json'
            files = json.loads(manifest.read_text())['inputs']
            archive = (ROOT / 'dependencies.sha256').read_text().split()[1]
            for name in [*files, archive, 'package.json', 'tools/build-hex.py', package,
                         'elixir/README.md', 'elixir/mix.exs', 'elixir/mix.lock']:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(ROOT / name, root / name)
            shutil.copytree(ROOT / 'elixir/lib', root / 'elixir/lib')
            original = (root / package).read_bytes()

            def reject(message):
                result = subprocess.run([sys.executable, 'tools/build-hex.py'], cwd=root,
                                        capture_output=True, text=True, timeout=60)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stdout + result.stderr)
                self.assertTrue((root / package).read_bytes() == original)

            (root / 'elixir/lib/unexpected.txt').write_text('not part of this package')
            reject('Unexpected Hex package file list')
            (root / 'package.json').write_text('{"version":"0.0.0"}')
            reject('Hex and npm versions differ')


if __name__ == '__main__':
    unittest.main()
