#!/usr/bin/env python3
"""Exercise all operations and error recovery in one long-lived process."""
import argparse
from pathlib import Path
import signal
import subprocess


def field(data):
    return len(data).to_bytes(4, 'big') + data


def receive():
    prefix = child.stdout.read(4)
    assert len(prefix) == 4
    size = int.from_bytes(prefix, 'big')
    assert 3 <= size <= 32 << 20
    frame = child.stdout.read(size)
    assert len(frame) == size
    return frame


def call(op, *args, status=0):
    child.stdin.write(field(bytes([1, op]) + b''.join(map(field, args))))
    child.stdin.flush()
    response = receive()
    assert response[:3] == bytes([1, op, status])
    if status:
        assert len(response) == 3
    fields = []
    pos = 3
    while pos < len(response):
        size = int.from_bytes(response[pos:pos+4], 'big')
        pos += 4
        fields.append(response[pos:pos+size])
        pos += size
    assert pos == len(response)
    return fields


def rss():
    status = Path(f'/proc/{child.pid}/status').read_text()
    return next(line for line in status.splitlines() if line.startswith('VmRSS:'))


def exercise(rounds):
    assert receive() == bytes([1, 0, 0])
    # A split prefix and a split payload must still produce a single reply.
    for chunk in (b'\x00', b'\x00\x00\x02\x01', b'\xff'):
        child.stdin.write(chunk)
        child.stdin.flush()
    assert receive() == bytes([1, 255, 4])
    for i in range(rounds):
        sk, pk = call(1)
        assert call(2, sk) == [pk]
        assert call(3, pk) == [pk]
        info, aad, pt = b'info', b'\x00aad', bytes(i % 257)
        enc, ct = call(4, pk, info, aad, pt)
        assert call(5, enc, sk, info, aad, ct) == [pt]
        call(5, enc, sk, info, b'', ct, status=3)
        call(2, b'', status=1)
        if i in (99, rounds - 1) or (i + 1) % 10000 == 0:
            print((i + 1) * 7, 'requests', rss(), flush=True)
    child.stdin.close()
    assert child.stdout.read() == b''
    assert child.wait(timeout=5) == 0


def timeout(signum, frame):
    raise TimeoutError('hpke stress test timed out')


if not __debug__:
    raise SystemExit('Run with Python assertions enabled')
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binary')
parser.add_argument('--rounds', type=int, default=1500)
parser.add_argument('--timeout', type=int, default=300, help='Total time limit in seconds')
args = parser.parse_args()
if args.rounds < 1 or args.timeout < 1:
    parser.error('rounds and timeout must be positive')
signal.signal(signal.SIGALRM, timeout)
with subprocess.Popen([args.binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
    try:
        signal.alarm(args.timeout)
        exercise(args.rounds)
    finally:
        signal.alarm(0)
        if child.poll() is None:
            child.kill()
            child.wait()
