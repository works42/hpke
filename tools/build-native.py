#!/usr/bin/env python3
"""Build a static Linux hpke using Alpine's clang and target musl sysroot."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tarfile
import tempfile
from upstream import digest, download_openssl, run, verify_upstream

ROOT = Path(__file__).resolve().parent.parent
ARCHES = {'linux-amd64': 'x86_64', 'linux-arm64': 'aarch64'}
DOCKERFILE = Path('tools/native.Dockerfile')


FILES = [*json.loads((ROOT / 'tools/build-inputs.json').read_text())['bridge'],
         'c/hpke.c', 'c/hpke.h', 'native/main.c', 'native/ipc.c', 'native/ipc.h',
         'native/io.c', 'native/io.h']
LICENSES = ['LICENSE', 'LICENSE.openssl', 'native/LICENSE.musl']
INPUTS = [*FILES, *LICENSES, 'tools/build-native.py', str(DOCKERFILE), 'tools/upstream.py',
          'tools/build-inputs.json', 'dependencies.sha256']


def check_elf(binary, arch):
    # Both targets use little-endian ELF64. e_machine is at offset 18.
    with binary.open('rb') as stream:
        header = stream.read(20)
    machine = {'x86_64': 62, 'aarch64': 183}[arch]
    if header[:6] != b'\x7fELF\x02\x01' or int.from_bytes(header[18:20], 'little') != machine:
        raise SystemExit(f'Expected a Linux {arch} executable')
    elf = subprocess.check_output(['readelf', '-ld', binary], text=True, env=dict(os.environ, LC_ALL='C'))
    if 'INTERP' in elf or 'NEEDED' in elf:
        raise SystemExit('Unexpected dynamic dependency')


def check(target, arch):
    output = Path('build') / target
    binary = output / 'hpke'
    manifest = json.loads((output / 'build.json').read_text())
    if manifest['target'] != target or manifest['inputs'] != {f: digest(f) for f in INPUTS}:
        raise SystemExit(f'Stale {target} build, rebuild with --target {target}')
    if manifest['sha256'] != digest(binary) or not os.access(binary, os.X_OK):
        raise SystemExit(f'Invalid executable: {binary}')
    check_elf(binary, arch)
    archive, version = download_openssl()
    if manifest['openssl'] != version or manifest['upstreamSourceHash'] != verify_upstream(None, archive):
        raise SystemExit('Unexpected OpenSSL sources')
    for name in LICENSES:
        if digest(output / Path(name).name) != digest(name):
            raise SystemExit(f'License mismatch: {name}')
    print(f'Verified {binary}')


def build(target, arch):
    jobs = int(os.environ.get('JOBS', '4'))
    if jobs < 1:
        raise SystemExit('JOBS must be positive')
    archive, version = download_openssl()
    hashes = {name: digest(name) for name in INPUTS}
    cc = ['clang', f'--target={arch}-alpine-linux-musl', '--sysroot=/target']
    flags = ['-O3', '-DOPENSSL_AES_CONST_TIME', '-DOPENSSL_PEDANTIC_ZEROIZATION']
    configure = [f'linux-{arch}', 'no-shared', 'no-tests', 'no-apps', 'no-docs',
                 'no-engine', 'no-afalgeng', 'no-sock', 'no-dso', 'no-module',
                 'no-ui-console', 'no-autoload-config']
    output = Path('build') / target
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir='.local', prefix='native-') as tmp:
        source = Path(tmp) / f'openssl-{version}'
        with tarfile.open(archive) as bundle:
            bundle.extractall(tmp, filter='data')
        env = dict(os.environ, CC=' '.join(cc), AR='llvm-ar', RANLIB='llvm-ranlib')
        run(['./Configure', *configure, *flags], cwd=source, env=env)
        run(['make', '-s', f'-j{jobs}', 'build_libs'], cwd=source)
        pristine = verify_upstream(source, archive)
        binary = Path(tmp) / 'hpke'
        run([*cc, *flags, '-Wall', '-Wextra', '-Werror', '-Ic', '-I' + str(source / 'include'),
             *[name for name in FILES if name.endswith('.c')], str(source / 'libcrypto.a'),
             '-fuse-ld=lld', '-static', '-s', '-o', str(binary)])
        check_elf(binary, arch)
        compiler = subprocess.check_output(['clang', '--version'], text=True).splitlines()[0]
        manifest = dict(target=target, openssl=version, upstreamSourceHash=pristine,
                        compiler=compiler, configure=configure, cflags=flags,
                        inputs=hashes, sha256=digest(binary))
        if hashes != {name: digest(name) for name in INPUTS}:
            raise SystemExit('Build inputs changed during compilation')
        for name in LICENSES:
            shutil.copy(name, output)
        metadata = Path(tmp) / 'build.json'
        metadata.write_text(json.dumps(manifest, indent=2) + '\n')
        binary.replace(output / 'hpke')
        metadata.replace(output / 'build.json')
    print(f"Built {output / 'hpke'}")


if __name__ == '__main__':
    os.chdir(ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    default = next((t for t, a in ARCHES.items() if platform.machine() == a), None)
    parser.add_argument('--target', choices=ARCHES, default=default, required=not default)
    parser.add_argument('--check', action='store_true', help='Verify an existing build')
    parser.add_argument('--in-container', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()
    arch = ARCHES[args.target]
    if args.check:
        check(args.target, arch)
    elif args.in_container:
        build(args.target, arch)
    else:
        download_openssl()
        image = subprocess.check_output(
            ['docker', 'build', '-q', '--build-arg', f'ARCH={arch}', '-'],
            input=DOCKERFILE.read_text(), text=True).strip()
        run(['docker', 'run', '--rm', '--network=none', '--user', f'{os.getuid()}:{os.getgid()}',
             '-v', f'{ROOT}:/work', '-w', '/work', '-e', 'JOBS', image, 'python3',
             'tools/build-native.py', '--in-container', '--target', args.target])
