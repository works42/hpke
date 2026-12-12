// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process'
import { test } from 'node:test'

test('all supported PQ/SHAKE fixtures reproduce the immutable draft source', () => {
  execFileSync('python3', ['-m', 'test.fixtures.import_pq_vectors', '--check'], { stdio: 'pipe' })
})
