#!/usr/bin/env python3
"""Reproduce the supported hpke-pq-05 fixtures from hash-pinned source text."""
import hashlib
import argparse
import json
from pathlib import Path
import re
from ..support.security_inputs import security_input

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--check', action='store_true')
args = parser.parse_args()

name = 'draft-ietf-hpke-pq-05.txt'
path = security_input(name)
source = path.read_text()
sections = {int(match.group(1)): match.start()
            for match in re.finditer(r'^A\.(\d+)\.  ', source, re.MULTILINE)}
vectors = []
for number in [1, 2, 3, 7, 8]:
    start = sections[number]
    end = min((offset for offset in sections.values() if offset > start), default=len(source))
    vector = {}
    records, exports = [], []
    target, last = vector, None
    for line in source[start:end].splitlines():
        match = re.match(r'^\s{2}(\w[\w _]*):\s*(.*?)\s*$', line)
        if match:
            key, value = match.groups()
            if key == 'sequence number':
                target = {}
                records.append(target)
            elif key == 'exporter_context':
                target = {}
                exports.append(target)
            target[key] = int(value) if key in ('mode', 'kem_id', 'kdf_id', 'aead_id',
                                               'sequence number', 'L') else value
            last = key
        elif last and isinstance(target.get(last), str) and re.fullmatch(r'\s+[0-9a-f]+\s*', line):
            target[last] += line.strip()
    vector['encryptions'] = records
    vector['exports'] = exports
    assert len(records) == 10 and len(exports) == 5
    vectors.append(vector)
fixture = {'source': 'https://www.ietf.org/archive/id/' + name,
           'sourceSha256': hashlib.sha256(path.read_bytes()).hexdigest(),
           'sections': ['A.' + str(n) for n in [1, 2, 3, 7, 8]], 'vectors': vectors}
target = Path(__file__).with_name('hpke-pq-05.json')
if args.check:
    if json.loads(target.read_text()) != fixture:
        raise SystemExit('PQ/SHAKE fixture does not match its pinned source document')
    print('Verified all five PQ/SHAKE fixtures against the hash-pinned draft text')
else:
    target.write_text(json.dumps(fixture, indent=2) + '\n')
