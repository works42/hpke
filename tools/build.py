#!/usr/bin/env python3
"""Build WASM from a fresh copy of the pinned OpenSSL source."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from upstream import verify_upstream

ROOT = Path(__file__).resolve().parent.parent
BUILD_INPUTS = json.loads((ROOT / 'tools/build-inputs.json').read_text())
INPUTS = [*BUILD_INPUTS['build'], *BUILD_INPUTS['bridge']]
CONFIGURE = BUILD_INPUTS['configure']
CFLAGS = BUILD_INPUTS['cflags']
EXPORTS = [
    '_malloc', '_free', '_OPENSSL_cleanse', '_EVP_PKEY_free',
    '_c2_hpke_ctx_free', '_c2_hpke_auth_public', '_c2_hpke_init',
    '_c2_hpke_keygen', '_c2_hpke_derive', '_c2_hpke_key_import',
    '_c2_hpke_key_export', '_c2_hpke_public_validate', '_c2_hpke_ctx_new',
    '_c2_hpke_psk', '_c2_hpke_auth_key', '_c2_hpke_encap', '_c2_hpke_decap_key',
    '_c2_hpke_seal', '_c2_hpke_open', '_c2_hpke_export',
    '_c2_hpke_sequence', '_c2_hpke_take_alloc_failure', '_c2_hpke_abi_version',
    # Test-only hooks kept in the unified WASM artifact so tests verify the
    # exact release binary; src/wasm.ts never imports or exposes these symbols.
    '_c2_hpke_set_ikme', '_c2_hpke_set_sequence',
]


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
        part = archive.with_suffix('.part')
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


def build():
    inputs = {name: digest(name) for name in INPUTS}
    jobs = int(os.environ.get('JOBS', '4'))
    if jobs < 1:
        raise SystemExit('JOBS must be positive')
    archive, version = download_openssl()
    source = Path('.local/build') / f'openssl-{version}'
    if source.exists():
        shutil.rmtree(source)
    with tarfile.open(archive) as bundle:
        bundle.extractall(source.parent, filter='data')
    env = dict(os.environ, CC='emcc', AR='emar', RANLIB='emranlib')
    run(['./Configure', *CONFIGURE, *CFLAGS], cwd=source, env=env)
    verify_upstream(source, archive)
    run(['emmake', 'make', '-C', str(source), f'-j{jobs}', 'build_libs'])
    pristine = verify_upstream(source, archive)
    artifacts = Path('dist/wasm')
    artifacts.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir='.local', prefix='hpke-link-') as temporary:
        output = Path(temporary)
        link_base = [
            'emcc', *CFLAGS, '-Wall', '-Wextra', '-Werror',
            '-Werror=deprecated-declarations', '-I' + str(source / 'include'),
            *[name for name in BUILD_INPUTS['bridge'] if name.endswith('.c')],
            str(source / 'libcrypto.a'), '--no-entry',
            '-sMODULARIZE=1', '-sEXPORT_ES6=1',
            '-sFILESYSTEM=0', '-sIMPORTED_MEMORY=1', '-sALLOW_MEMORY_GROWTH=1',
            '-sINITIAL_MEMORY=2097152', '-sSTACK_SIZE=1048576',
            '-sEXPORTED_RUNTIME_METHODS=["HEAPU8"]',
            '-sEXPORTED_FUNCTIONS=' + json.dumps(EXPORTS),
        ]
        run([*link_base, '-sENVIRONMENT=web,worker,node', '-o', str(output / 'hpke.mjs')])
        browser_dir = output / 'browser'
        browser_dir.mkdir()
        run([*link_base, '-sENVIRONMENT=web,worker', '-o', str(browser_dir / 'hpke.mjs')])
        if digest(output / 'hpke.wasm') != digest(browser_dir / 'hpke.wasm'):
            raise SystemExit('Browser glue produced a divergent hpke.wasm')
        (browser_dir / 'hpke.mjs').replace(output / 'hpke.browser.mjs')
        outputs = {name: digest(output / name) for name in ['hpke.mjs', 'hpke.browser.mjs', 'hpke.wasm']}
        for name in outputs:
            (output / name).chmod(0o644)
            (output / name).replace(artifacts / name)
    manifest = dict(inputs=inputs, toolchain=BUILD_INPUTS['image'], openssl=version,
                    sourceDir=str(source), upstreamSourceHash=pristine, outputs=outputs)
    temp_manifest = artifacts / 'build.json.tmp'
    temp_manifest.write_text(json.dumps(manifest, indent=2) + '\n')
    temp_manifest.replace(artifacts / 'build.json')
    print(f'Built OpenSSL {version}', flush=True)


def run_toolchain(*command):
    run(['docker', 'run', '--rm', '--user', f'{os.getuid()}:{os.getgid()}',
         '-v', f'{ROOT}:/work', '-w', '/work', '-e', 'JOBS', BUILD_INPUTS['image'], *command])


if __name__ == '__main__':
    if len(sys.argv) == 1:
        run_toolchain('python3', 'tools/build.py', '--in-container')
    elif sys.argv[1:] == ['--download']:
        download_openssl()
    elif sys.argv[1:] == ['--disassemble']:
        output = ROOT / '.local/timing-results/hpke.wat'
        output.parent.mkdir(parents=True, exist_ok=True)
        run_toolchain('/emsdk/upstream/bin/wasm-dis', 'dist/wasm/hpke.wasm',
                      '-o', str(output.relative_to(ROOT)))
    elif sys.argv[1:] == ['--in-container']:
        Path('.local').mkdir(exist_ok=True)
        with open('.local/build.lock', 'w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            build()
    else:
        raise SystemExit('Usage: python3 tools/build.py [--download | --disassemble]')
