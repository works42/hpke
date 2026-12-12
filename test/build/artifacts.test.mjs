// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { checkBuild } from './check-build.mjs'

test('build gate rejects changes to native source, compiler config, dependency pins and emitted artifacts', async () => {
  const manifest = await checkBuild()
  const temporary = await mkdtemp(join(tmpdir(), 'hpke-build-gate-'))
  try {
    for (const file of [...Object.keys(manifest.inputs), 'dist/wasm']) {
      await cp(file, join(temporary, file), { recursive: true })
    }
    await checkBuild(temporary)
    for (const file of [
      'c/keys.c',
      'tools/upstream.py',
      'tools/build-inputs.json',
      'tools/build.py',
      'dependencies.sha256',
      'dist/wasm/hpke.wasm',
    ]) {
      const path = join(temporary, file)
      const original = await readFile(path)
      try {
        await writeFile(
          path,
          Buffer.concat([original, Buffer.from(file.endsWith('.json') ? '\n' : '\nchanged\n')]),
        )
        await assert.rejects(checkBuild(temporary), /Stale WASM|Corrupt WASM/)
      } finally {
        await writeFile(path, original)
      }
    }
    await writeFile(join(temporary, 'dist/wasm/obsolete.mjs'), '')
    await assert.rejects(checkBuild(temporary), /Unexpected files in dist\/wasm/)
  } finally {
    await rm(temporary, { recursive: true, force: true })
  }
})
