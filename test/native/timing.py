#!/usr/bin/env python3
"""Bounded native dudect tests on the OpenSSL EVP AEAD code paths."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
from ..support.security_inputs import security_input
from tools.upstream import verify_upstream

if platform.machine() not in ('x86_64', 'AMD64'):
    raise SystemExit('Native dudect requires x86-64/RDTSC; this run is not validated')
compiler = os.environ.get('CC', 'clang')
version = subprocess.check_output([compiler, '--version'], text=True)
flags = ['-O3', '-DOPENSSL_AES_CONST_TIME', '-DOPENSSL_PEDANTIC_ZEROIZATION']
configure = ['linux-x86_64', 'no-shared', 'no-tests', 'no-apps', 'no-docs', 'no-asm',
             'no-threads', 'no-engine', 'no-afalgeng', 'no-sock', 'no-dso', 'no-module',
             'no-ui-console', 'no-autoload-config', *flags]
checksum, archive_name = Path('dependencies.sha256').read_text().split()
archive = Path(archive_name)
if hashlib.sha256(archive.read_bytes()).hexdigest() != checksum:
    raise SystemExit('OpenSSL archive checksum mismatch')
identity = hashlib.sha256(json.dumps([checksum, configure, version]).encode()).hexdigest()
work = Path('.local/timing-audit') / identity
source = work / 'openssl'
work.mkdir(parents=True, exist_ok=True)
lock = (work / '.lock').open('w')
fcntl.flock(lock, fcntl.LOCK_EX)
if not (source / '.ready').exists():
    source.mkdir(exist_ok=True)
    with tarfile.open(archive) as bundle:
        bundle.extractall(source, filter='data')
    extracted = next(source.glob('openssl-*'))
    for child in extracted.iterdir():
        child.rename(source / child.name)
    extracted.rmdir()
    subprocess.run(['./Configure', *configure], cwd=source,
                   env=dict(os.environ, CC=compiler), check=True)
    (source / '.ready').write_text(identity)
pristine = verify_upstream(source, archive)
subprocess.run(['make', '-C', str(source), '-j' + os.environ.get('JOBS', '2'), 'build_libs'],
               check=True)
assert verify_upstream(source, archive) == pristine
header = security_input('dudect.h')
binary = work / 'timing'
command = [compiler, *flags, '-Ic', '-I' + str(source / 'include'),
           '-I' + str(header.parent), 'test/native/timing.c', 'c/aead.c',
           str(source / 'libcrypto.a'), '-ldl', '-lm', '-o', str(binary)]
subprocess.run(command, check=True)
batches = int(os.environ.get('HPKE_TIMING_BATCHES', '11'))
if batches < 3:
    raise SystemExit('HPKE_TIMING_BATCHES must be at least 3')
reports = []
failed = False
for algorithm in [-1, 1, 2, 3]:
    result = subprocess.run([str(binary), str(algorithm), str(batches)], text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end='', flush=True)
    report = json.loads(result.stdout.strip().splitlines()[-1])
    report['exitCode'] = result.returncode
    reports.append(report)
    failed |= result.returncode != 0
report = {'status': 'failed' if failed else 'no-leakage-detected',
          'scope': 'fixed-vs-random secret keys; native OpenSSL EVP AEAD, not a constant-time proof',
          'compiler': version, 'configure': configure, 'compileCommand': command,
          'upstreamSourceHash': pristine, 'binarySha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
          'cases': reports}
directory = Path('.local/timing-results')
directory.mkdir(parents=True, exist_ok=True)
(directory / 'timing-native.json').write_text(json.dumps(report, indent=2) + '\n')
if failed:
    raise SystemExit('Timing leakage detected or positive control failed; inspect the evidence')
