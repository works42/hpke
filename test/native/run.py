#!/usr/bin/env python3
"""Build the pristine OpenSSL with ASan/UBSan and run bounded libFuzzer."""
import hashlib
import argparse
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from tools.upstream import verify_upstream
from .wycheproof import write_aead_vectors

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--build-only', action='store_true')
parser.add_argument('--extended', action='store_true', help='Increase all fuzz budgets')
args = parser.parse_args()
jobs = int(os.environ.get('JOBS', '2'))
fuzz_runs = int(os.environ.get('HPKE_FUZZ_RUNS', '20000' if args.extended else '10000'))
fast_runs = int(os.environ.get('HPKE_AEAD_FUZZ_RUNS', '250000' if args.extended else '100000'))
state_runs = int(os.environ.get('HPKE_STATE_FUZZ_RUNS', '20000' if args.extended else '10000'))
if min(jobs, fuzz_runs, fast_runs, state_runs) < 1:
    raise SystemExit('JOBS and fuzz budgets must be positive')
compiler = os.environ.get('CC', 'clang')
flags = ['-O1', '-g', '-fno-omit-frame-pointer', '-fno-sanitize-recover=all',
         '-fsanitize=fuzzer-no-link,address,undefined', '-DOPENSSL_AES_CONST_TIME',
         '-DOPENSSL_PEDANTIC_ZEROIZATION']
# OpenSSL's typed stacks deliberately erase callback pointer types. On the
# native ABI, Clang's function-type check rejects those upstream callbacks.
# Exclude only that check in the dependency; keep it in our C and harnesses.
dependency_flags = [*flags, '-fno-sanitize=function']
configure = ['linux-x86_64', 'no-shared', 'no-tests', 'no-apps', 'no-docs',
             'no-asm', 'no-threads', 'no-engine', 'no-afalgeng', 'no-sock', 'no-dso',
             'no-module', 'no-ui-console', 'no-autoload-config', *dependency_flags]
checksum, archive = Path('dependencies.sha256').read_text().split()
if hashlib.sha256(Path(archive).read_bytes()).hexdigest() != checksum:
    raise SystemExit('OpenSSL archive checksum mismatch')
version = subprocess.check_output([compiler, '--version'], text=True)
identity = hashlib.sha256(json.dumps([checksum, configure, version]).encode()).hexdigest()
work = Path('.local/native-audit') / identity
source = work / 'openssl'
work.mkdir(parents=True, exist_ok=True)
lock = (work / '.lock').open('w')
fcntl.flock(lock, fcntl.LOCK_EX)

def run(command, **kwargs):
    subprocess.run(command, check=True, **kwargs)

if not (source / '.ready').exists():
    shutil.rmtree(source, ignore_errors=True)
    source.mkdir()
    with tarfile.open(archive) as bundle:
        bundle.extractall(source, filter='data')
    extracted = next(source.glob('openssl-*'))
    for child in extracted.iterdir():
        child.rename(source / child.name)
    extracted.rmdir()
    env = dict(os.environ, CC=compiler)
    run(['./Configure', *configure], cwd=source, env=env)
    (source / '.ready').write_text(identity)
verify_upstream(source, Path('dependencies.sha256').read_text().split()[1])
run(['make', '-C', str(source), f'-j{jobs}', 'build_libs'])
common = [compiler, *flags, '-Wall', '-Wextra', '-Werror', '-I' + str(source / 'include'),
          '-I' + str(source), '-Ic']
if args.build_only:
    print(json.dumps({'source': str(source), 'identity': identity}))
    raise SystemExit(0)
bridge = [name for name in json.loads(Path('tools/build-inputs.json').read_text())['bridge']
          if name.endswith('.c')]
ipc = [*bridge, 'c/hpke.c', 'native/ipc.c']
run([*common, '-Inative', 'test/native/check.c', *ipc, str(source / 'libcrypto.a'),
     '-Wl,--wrap=hpke_expand',
     '-ldl', '-lm', '-o', str(work / 'check')])
env = dict(os.environ, ASAN_OPTIONS='detect_leaks=1:abort_on_error=1', UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
run([str(work / 'check')], env=env)
run([*common, 'native/main.c', 'native/io.c', *ipc, str(source / 'libcrypto.a'),
     '-ldl', '-lm', '-o', str(work / 'hpke')])
run(['python3', 'test/executable/stress.py', str(work / 'hpke')], env=env)
vector_file = work / 'wycheproof.bin'
vector_summary = write_aead_vectors(vector_file)
print(json.dumps({'wycheproof': vector_summary}), flush=True)
run([*common, 'test/native/wycheproof.c', 'c/aead.c', str(source / 'libcrypto.a'),
     '-ldl', '-lm', '-o', str(work / 'wycheproof')])
run([str(work / 'wycheproof'), str(vector_file)], env=env)
fuzzer_flags = [flag.replace('fuzzer-no-link', 'fuzzer') for flag in flags] + ['-Wall', '-Wextra', '-Werror']
run([compiler, *fuzzer_flags, '-Ic', '-I' + str(source / 'include'),
     'test/native/fuzz.c', *bridge, str(source / 'libcrypto.a'), '-ldl', '-lm', '-o', str(work / 'fuzz')])
corpus = work / 'corpus'
corpus.mkdir(exist_ok=True)
for i in range(640):
    (corpus / str(i)).write_bytes(bytes([i % 8, (i // 8) % 5, (i // 40) % 4, (i // 160) % 4]) + bytes(range(96)))
# Cover empty/partial/full blocks and long inputs immediately; mutation alone
# grows a corpus of 100-byte seeds very slowly.
for i, length in enumerate([4, 5, 19, 20, 21, 261, 1028, 4096]):
    header = bytes([i % 8, i % 5, i % 4, i % 4])
    (corpus / f'boundary-{length}').write_bytes(header + bytes(j % 256 for j in range(length - 4)))
run([str(work / 'fuzz'), str(corpus), f'-runs={fuzz_runs}', '-seed=9180',
     '-max_len=4096', '-timeout=10', '-rss_limit_mb=2048', '-print_final_stats=1',
     '-artifact_prefix=' + str(work) + '/'], env=env)
for target, budget, maximum, sources in [
    ('aead', fast_runs, 4096, ['c/aead.c']),
    ('state', state_runs, 67, bridge),
    ('ipc', fuzz_runs, 4096, ipc),
]:
    binary = work / ('fuzz-' + target)
    run([compiler, *fuzzer_flags, '-Ic', '-Inative', '-I' + str(source / 'include'),
         'test/native/fuzz-' + target + '.c', *sources,
         str(source / 'libcrypto.a'), '-ldl', '-lm', '-o', str(binary)])
    target_corpus = work / ('corpus-' + target)
    target_corpus.mkdir(exist_ok=True)
    if target == 'ipc':
        for op, sizes in enumerate([[], [64], [1184], [1184, 0, 0, 1], [1088, 64, 0, 0, 16]], 1):
            fields = b''.join(n.to_bytes(4, 'big') + bytes(n) for n in sizes)
            (target_corpus / f'op-{op}').write_bytes(bytes([1, op]) + fields)
    else:
        lengths = [46, 47, 61, 62, 63, 110, 257, 4096] if target == 'aead' else [4, 5, 16, 32, 67]
        for i, length in enumerate(lengths):
            (target_corpus / f'boundary-{length}').write_bytes(bytes((j + i) % 256 for j in range(length)))
    run([str(binary), str(target_corpus), f'-runs={budget}', '-seed=9180',
         f'-max_len={maximum}', '-timeout=10', '-rss_limit_mb=2048', '-print_final_stats=1',
         '-artifact_prefix=' + str(work) + '/'], env=env)
report = {'source': str(source), 'identity': identity, 'sanitizers': ['address', 'undefined'],
          'fuzzRuns': {'hpke': fuzz_runs, 'aead': fast_runs, 'state': state_runs, 'ipc': fuzz_runs},
          'fuzzSeed': 9180, 'wycheproof': vector_summary}
report['harnessHashes'] = {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                         for p in sorted(Path('test/native').glob('*')) if p.is_file()}
(work / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(report))
