#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stage verified Linux executables for Mix and build the unpublished Hex package."""
import argparse
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
TARGETS = ('linux-amd64', 'linux-arm64')
LICENSES = ('LICENSE', 'LICENSE.openssl', 'LICENSE.musl')
APP = ROOT / 'elixir'


def verify_native(target):
    subprocess.run([sys.executable, 'tools/build-native.py', '--check', '--target', target],
                   check=True)


def distribution_files(targets):
    files = {}
    for target in targets:
        files[f'priv/{target}/hpke'] = ROOT / 'build' / target / 'hpke'
    for name in LICENSES:
        # Mix releases retain priv/ but omit the dependency's top-level files.
        source = ROOT / 'build' / targets[0] / name
        files[name] = files[f'priv/{name}'] = source
    return files


def stage(targets):
    for name, source in distribution_files(targets).items():
        destination = APP / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        # A running development worker may still be using the old executable.
        with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
            staged = Path(tmp) / source.name
            shutil.copyfile(source, staged)
            staged.chmod(0o755 if source.name == 'hpke' else 0o644)
            staged.replace(destination)


def verify_package(path):
    files = distribution_files(TARGETS)
    files.update({name: APP / name for name in ('mix.exs', 'README.md')})
    for source in (APP / 'lib').rglob('*.ex'):
        files[source.relative_to(APP).as_posix()] = source

    with tarfile.open(path) as outer:
        compressed = outer.extractfile('contents.tar.gz').read()
    with tarfile.open(fileobj=io.BytesIO(compressed), mode='r:gz') as contents:
        if sorted(contents.getnames()) != sorted(files):
            raise SystemExit('Unexpected Hex package file list')
        for name, source in files.items():
            member = contents.getmember(name)
            executable = name.endswith('/hpke')
            if not member.isfile() or member.mode & 0o111 != (0o111 if executable else 0):
                raise SystemExit(f'Invalid Hex file type or permissions: {name}')
            if contents.extractfile(member).read() != source.read_bytes():
                raise SystemExit(f'Hex content mismatch: {name}')


def package():
    version = json.loads((ROOT / 'package.json').read_text())['version']
    mix_version = subprocess.check_output(
        ['mix', 'run', '--no-start', '--no-compile', '--no-deps-check', '-e',
         'IO.write(Mix.Project.config()[:version])'], cwd=APP, text=True)
    if mix_version.strip() != version:
        raise SystemExit('Hex and npm versions differ')

    destination = ROOT / 'build' / 'hex' / f'hpke-{version}.tar'
    destination.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        path = Path(tmp) / destination.name
        subprocess.run(['mix', 'hex.build', '-o', path], cwd=APP, check=True)
        verify_package(path)
        path.replace(destination)
    print(f'Verified {destination}')


def main():
    os.chdir(ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', choices=TARGETS, help='Stage only this target for local tests')
    args = parser.parse_args()
    targets = (args.stage,) if args.stage else TARGETS
    for target in targets:
        verify_native(target)
    stage(targets)
    if not args.stage:
        package()


if __name__ == '__main__':
    main()
