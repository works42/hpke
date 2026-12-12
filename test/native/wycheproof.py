"""Encode the HPKE-compatible subset of pinned Wycheproof AEAD vectors."""
import json
from pathlib import Path
import struct
from ..support.security_inputs import security_input


def write_aead_vectors(target):
    records = []
    summary = {}
    for filename in ['aes_gcm_test.json', 'chacha20_poly1305_test.json']:
        document = json.loads(security_input(filename).read_text())
        counts = {'accepted': 0, 'rejected': 0, 'outsideHpkeParameters': 0}
        for group in document['testGroups']:
            for case in group['tests']:
                key, nonce, aad, message, ciphertext, tag = (
                    bytes.fromhex(case[name]) for name in ['key', 'iv', 'aad', 'msg', 'ct', 'tag'])
                supported = (len(nonce) == 12 and len(tag) == 16
                             and (len(key) in (16, 32) if filename.startswith('aes')
                                  else len(key) == 32))
                if not supported:
                    counts['outsideHpkeParameters'] += 1
                    continue
                if len(ciphertext) != len(message):
                    raise RuntimeError('Unexpected Wycheproof ciphertext length')
                algorithm = (1 if len(key) == 16 else 2) if filename.startswith('aes') else 3
                valid = case['result'] == 'valid'
                if case['result'] not in ('valid', 'invalid'):
                    raise RuntimeError('AEAD acceptable case needs explicit review')
                records.append(struct.pack('>7I', algorithm, case['tcId'], int(valid),
                    len(key), len(aad), len(message), len(ciphertext))
                    + key + nonce + aad + message + ciphertext + tag)
                counts['accepted' if valid else 'rejected'] += 1
        assert sum(counts.values()) == document['numberOfTests']
        summary[filename] = counts
    Path(target).write_bytes(struct.pack('>I', len(records)) + b''.join(records))
    return summary
