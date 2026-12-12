// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFile, readdir } from 'node:fs/promises'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const sha256 = (value) => createHash('sha256').update(value).digest('hex')

export async function checkBuild(root = fileURLToPath(new URL('../../', import.meta.url))) {
  const { image, build, bridge } = JSON.parse(
    await readFile(resolve(root, 'tools/build-inputs.json'), 'utf8'),
  )
  const buildInputs = [...build, ...bridge]
  const wasmDir = resolve(root, 'dist/wasm')
  const manifest = JSON.parse(await readFile(resolve(wasmDir, 'build.json'), 'utf8'))
  assert.deepEqual(
    Object.keys(manifest.inputs).sort(),
    buildInputs.toSorted(),
    'Unexpected build input manifest',
  )
  for (const file of buildInputs) {
    assert.equal(
      sha256(await readFile(resolve(root, file))),
      manifest.inputs[file],
      `Stale WASM: ${file} changed; run npm run build`,
    )
  }
  assert.equal(manifest.toolchain, image)
  assert.match(image, /@sha256:[0-9a-f]{64}$/)
  assert.match(manifest.upstreamSourceHash, /^[0-9a-f]{64}$/)
  const dependency = await readFile(resolve(root, 'dependencies.sha256'), 'utf8')
  assert.ok(dependency.trim().endsWith(`.local/downloads/openssl-${manifest.openssl}.tar.gz`))
  const outputs = ['hpke.browser.mjs', 'hpke.mjs', 'hpke.wasm']
  assert.deepEqual(Object.keys(manifest.outputs).sort(), outputs)
  // npm includes all of dist, including files left over from earlier builds.
  assert.deepEqual(
    (await readdir(wasmDir)).sort(),
    ['build.json', ...outputs],
    'Unexpected files in dist/wasm',
  )
  for (const [name, expected] of Object.entries(manifest.outputs)) {
    assert.equal(
      sha256(await readFile(resolve(wasmDir, name))),
      expected,
      `Corrupt WASM artifact: ${name}`,
    )
  }
  // The old key-dependent AES T-table must not survive the constant-time build.
  const table = Buffer.alloc(32)
  ;[
    0xc66363a5, 0xf87c7c84, 0xee777799, 0xf67b7b8d, 0xfff2f20d, 0xd66b6bbd, 0xde6f6fb1, 0x91c5c554,
  ].forEach((word, index) => table.writeUInt32LE(word, index * 4))
  assert.equal(
    (await readFile(resolve(wasmDir, 'hpke.wasm'))).indexOf(table),
    -1,
    'Unsafe AES T-table in WASM',
  )
  return manifest
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await checkBuild()
}
