// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { createHpke, HpkeError } from '../dist/index.js'
import { equal } from './support/helpers.mjs'
import { createHpke as createSlimHpke } from '../dist/slim.js'

const mib = 1024 * 1024
const empty = new Uint8Array()

test('WASM memory accepts the minimum and rejects invalid sizes', async () => {
  for (const maxWasmMemoryBytes of [0, 2 * mib - 1, 2 * mib + 1, 2 ** 31 + 65536])
    await assert.rejects(() => createHpke({ maxWasmMemoryBytes }), {
      code: 'InvalidInput',
    })
  const hpke = await createHpke({ maxWasmMemoryBytes: 2 * mib })
  try {
    const suite = hpke.suite(),
      [sk, pk] = suite.GenerateKeyPair()
    const [enc, ct] = suite.SealBase(pk, empty, empty, Uint8Array.of(1))
    equal(suite.OpenBase(enc, sk, empty, empty, ct), Uint8Array.of(1))
    sk.fill(0)
  } finally {
    hpke.close()
  }
})

test('an unusable loader URL reports InvalidInput before trying to load WASM', async () => {
  for (const create of [createHpke, createSlimHpke]) {
    for (const loaderUrl of ['./loader.mjs', 'https://']) {
      await assert.rejects(
        create({ loaderUrl }),
        (error) => error instanceof HpkeError && error.code === 'InvalidInput',
      )
    }
  }
})

test('custom loaders must provide a matching ABI', async () => {
  for (const version of ['missing', 'wrong']) {
    const loaderUrl = new URL('./support/incompatible-loader.mjs?' + version, import.meta.url).href
    const wasmUrl = new URL('../dist/wasm/hpke.wasm', import.meta.url).href
    await assert.rejects(createHpke({ loaderUrl, wasmUrl }), { code: 'LoadError' })
  }
})

test('invalid WASM sources produce explicit errors', async () => {
  for (const bad of [
    { wasm: new Uint8Array() },
    { wasm: 'not-wasm' },
    { wasm: Uint8Array.of(1), wasmUrl: 'https://example.invalid/hpke.wasm' },
  ]) {
    await assert.rejects(() => createHpke(bad), { code: 'InvalidInput' })
  }
  const detached = new Uint8Array([0, 97, 115, 109])
  structuredClone(detached, { transfer: [detached.buffer] })
  await assert.rejects(() => createHpke({ wasm: detached }), { code: 'InvalidInput' })
  await assert.rejects(() => createHpke({ wasm: Uint8Array.of(1, 2, 3, 4) }), {
    code: 'LoadError',
  })
  await assert.rejects(() => createSlimHpke(), { code: 'InvalidInput' })
})

test('slim loads compiled modules and byte buffers', async () => {
  const wasmBytes = await readFile(new URL('../dist/wasm/hpke.wasm', import.meta.url))
  const wasmModule = await WebAssembly.compile(wasmBytes)
  for (const wasm of [wasmBytes, wasmBytes.buffer, wasmModule]) {
    const instance = await createSlimHpke({ wasm })
    try {
      const suite = instance.suite()
      const [sk, pk] = suite.GenerateKeyPair()
      try {
        const [enc, ct] = suite.SealBase(pk, empty, empty, Uint8Array.of(42))
        equal(suite.OpenBase(enc, sk, empty, empty, ct), Uint8Array.of(42))
      } finally {
        sk.fill(0)
      }
    } finally {
      instance.close()
    }
  }
})
