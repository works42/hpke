// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { createHpke, Kem, Kdf, Aead } from '../dist/index.js'
import { instrumented } from './support/instrumented.mjs'
import { equal, fails, vectors, vectorKeys } from './support/helpers.mjs'

const mib = 1024 * 1024
const empty = new Uint8Array()

test('WASM staging is wiped on success/failure, recovers from malloc failure and respects memory budgets', async () => {
  const { hpke, bridge } = await instrumented({ maxWasmMemoryBytes: 32 * mib })
  const suite = hpke.suite({ kem: Kem.X25519, kdf: Kdf.HkdfSha256, aead: Aead.Aes256Gcm })
  const [sk, pk] = suite.GenerateKeyPair()
  const [enc, sender] = suite.SetupBaseS(pk, empty)
  const recipient = suite.SetupBaseR(enc, sk, empty)
  const wiped = () => {
    const { pointer, size } = bridge.state.allocations.at(-1)
    assert.ok(bridge.native.HEAPU8.subarray(pointer, pointer + size).every((byte) => byte === 0))
  }
  try {
    const plaintext = new Uint8Array(4096).fill(0xa5)
    const ct = sender.Seal(empty, plaintext)
    wiped()
    const bad = ct.slice()
    bad[bad.length - 1] ^= 1
    fails(() => recipient.Open(empty, bad), 'OpenError')
    wiped()
    assert.equal(recipient.seq, 0n)
    equal(recipient.Open(empty, ct), plaintext)
    wiped()
    bridge.state.failNext = true
    fails(() => sender.Seal(empty, new Uint8Array(32768)), 'OutOfMemory')
    assert.equal(sender.seq, 1n)
    equal(recipient.Open(empty, sender.Seal(empty, plaintext)), plaintext)
    bridge.state.failNext = true
    fails(() => recipient.Open(empty, new Uint8Array(32784)), 'OutOfMemory')
    assert.equal(recipient.seq, 2n)
    fails(() => sender.Seal(empty, new Uint8Array(16 * mib)), 'OutOfMemory')
    assert.equal(sender.seq, 2n)
    equal(recipient.Open(empty, sender.Seal(empty, plaintext)), plaintext)
    wiped()
  } finally {
    hpke.close()
  }
  assert.equal(bridge.state.contexts.size, 0)
  for (const block of bridge.state.freed) assert.ok(block.every((byte) => byte === 0))
})

test('OpenSSL allocation failures are distinguished and temporary contexts are always released', async () => {
  const { hpke, bridge } = await instrumented({ maxWasmMemoryBytes: 32 * mib })
  try {
    const suite = hpke.suite({ kem: Kem.X25519, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
    const [sk, pk] = suite.GenerateKeyPair()
    const [enc, sender] = suite.SetupBaseS(pk, empty)
    const recipient = suite.SetupBaseR(enc, sk, empty)
    const large = new Uint8Array(34 * mib)
    const psk = new Uint8Array(32),
      pskId = Uint8Array.of(1)
    for (const action of [
      () => suite.SetupPSKS(pk, empty, large, pskId),
      () => suite.SetupPSKS(pk, empty, psk, large),
      () => suite.SetupBaseS(pk, large),
      () => suite.SetupBaseR(enc, sk, large),
      () => suite.DeriveKeyPair(large),
    ]) {
      fails(action, 'OutOfMemory')
      assert.equal(bridge.state.contexts.size, 2)
    }
    fails(() => sender.Export(large, 32), 'InvalidInput')
    fails(() => recipient.Export(large, 32), 'InvalidInput')
    for (const context of [sender, recipient]) {
      bridge.state.failNext = true
      fails(() => context.Export(new Uint8Array(32746), 32), 'OutOfMemory')
      assert.equal(bridge.state.contexts.size, 2)
    }
    equal(
      recipient.Open(new Uint8Array(), sender.Seal(new Uint8Array(), Uint8Array.of(1))),
      Uint8Array.of(1),
    )
    equal(sender.Export(new Uint8Array(), 32), recipient.Export(new Uint8Array(), 32))
  } finally {
    hpke.close()
  }
  assert.equal(bridge.state.contexts.size, 0)
})

test('key operations report native allocation failure and resume after memory is freed', async () => {
  const {
    hpke,
    bridge: { native },
  } = await instrumented({ maxWasmMemoryBytes: 2 * mib })
  const blocks = []
  try {
    const kem = hpke.suite({ kem: Kem.X25519, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm }),
      key = kem.GenerateKeyPair()
    const privateBytes = key[0].slice(),
      publicBytes = key[1].slice()
    try {
      for (const size of [4096, 256, 32])
        for (let p = native._malloc(size); p; p = native._malloc(size)) blocks.push(p)
      fails(() => kem.DeserializePrivateKey(privateBytes), 'OutOfMemory')
      fails(() => kem.DeserializePublicKey(publicBytes), 'OutOfMemory')
      fails(() => kem.GenerateKeyPair(), 'OutOfMemory')
    } finally {
      for (const p of blocks) native._free(p)
    }
    const importedSk = kem.DeserializePrivateKey(privateBytes)
    equal(kem.pk(importedSk), publicBytes)
    fails(() => kem.DeserializePublicKey(new Uint8Array(32)), 'InvalidKey')
    privateBytes.fill(0)
  } finally {
    hpke.close()
  }
})

test('large staging blocks are returned before the next key schedule; default memory grows beyond 128 MiB', async () => {
  const hpke = await createHpke({ maxWasmMemoryBytes: 128 * mib })
  try {
    const suite = hpke.suite({ kem: Kem.X25519, kdf: Kdf.HkdfSha256, aead: Aead.ChaCha20Poly1305 }),
      [sk, pk] = suite.GenerateKeyPair()
    assert.equal(
      suite.SealBase(pk, empty, new Uint8Array(96 * mib), Uint8Array.of(1))[1].length,
      17,
    )
    const info = new Uint8Array(24 * mib),
      plaintext = Uint8Array.of(2)
    const [enc, ct] = suite.SealBase(pk, info, empty, plaintext)
    equal(suite.OpenBase(enc, sk, info, empty, ct), plaintext)
  } finally {
    hpke.close()
  }
  const { hpke: unbounded, bridge } = await instrumented()
  try {
    const suite = unbounded.suite({
        kem: Kem.X25519,
        kdf: Kdf.HkdfSha256,
        aead: Aead.ChaCha20Poly1305,
      }),
      [sk, pk] = suite.GenerateKeyPair()
    const plaintext = new Uint8Array(65 * mib).fill(0xa5)
    const [enc, ct] = suite.SealBase(pk, empty, empty, plaintext)
    assert.ok(bridge.native.HEAPU8.length > 128 * mib)
    equal(suite.OpenBase(enc, sk, empty, empty, ct), plaintext)
  } finally {
    unbounded.close()
  }
})

test('receive sequence overflow fails before output and sender limit status maps correctly', async () => {
  const { hpke, bridge } = await instrumented()
  try {
    const suite = hpke.suite(),
      [sk, pk] = suite.GenerateKeyPair()
    const [enc, sender] = suite.SetupBaseS(pk, empty)
    const recipient = suite.SetupBaseR(enc, sk, empty)
    const ptr = bridge.native._malloc(8)
    try {
      bridge.native.HEAPU8.fill(255, ptr, ptr + 8)
      for (const [handle, role] of bridge.state.contexts)
        assert.equal(bridge.native._c2_hpke_set_sequence(handle, ptr), role === 1 ? 1 : 0)
    } finally {
      bridge.native._free(ptr)
    }
    assert.equal(sender.seq, 0n)
    bridge.native._c2_hpke_seal = () => -2
    assert.equal(recipient.seq, (1n << 64n) - 1n)
    await fails(() => sender.Seal(new Uint8Array(), new Uint8Array()), 'MessageLimitReachedError')
    await fails(
      () => recipient.Open(new Uint8Array(), new Uint8Array(16)),
      'MessageLimitReachedError',
    )
    equal(sender.Export(new Uint8Array(), 32), recipient.Export(new Uint8Array(), 32))
  } finally {
    hpke.close()
  }
})

test('closed RFC/PQ contexts leave no complete known secrets in WASM', async () => {
  const data = await vectors()
  data.push(
    ...JSON.parse(await readFile(new URL('./fixtures/hpke-pq-05.json', import.meta.url), 'utf8'))
      .vectors,
  )
  const { hpke, bridge } = await instrumented()
  try {
    for (const v of data) {
      const suite = hpke.suite({ kem: v.kem_id, kdf: v.kdf_id, aead: v.aead_id })
      const keys = vectorKeys(suite, v)
      const [, context] = suite.withEphemeralIkm(keys.ikmE, () =>
        suite['Setup' + keys.name + 'S'](keys.pkR, keys.info, ...keys.sendArgs),
      )
      const recipient = suite['Setup' + keys.name + 'R'](
        keys.enc,
        keys.skR,
        keys.info,
        ...keys.receiveArgs,
      )
      for (const field of ['key', 'exporter_secret']) {
        const secret = Buffer.from(v[field], 'hex')
        if (secret.length)
          assert.notEqual(
            Buffer.from(bridge.native.HEAPU8.buffer).indexOf(secret),
            -1,
            `Missing live ${field}`,
          )
      }
      context.close()
      recipient.close()
      await keys.close()
      for (const field of [
        'shared_secret',
        'key',
        'exporter_secret',
        ...(v.kem_id >= 64 ? ['skRm', 'ikmE'] : []),
      ]) {
        const secret = Buffer.from(v[field], 'hex')
        if (secret.length)
          assert.equal(
            Buffer.from(bridge.native.HEAPU8.buffer).indexOf(secret),
            -1,
            `Residual ${field} for ${v.kem_id}/${v.kdf_id}/${v.aead_id}/${v.mode}`,
          )
      }
    }
  } finally {
    hpke.close()
  }
})

test('ordinary seal failures close the sender context without poisoning other instance resources', async () => {
  const { hpke, bridge } = await instrumented()
  try {
    const suite = hpke.suite(),
      [sk, pk] = suite.GenerateKeyPair()
    const [, context] = suite.SetupBaseS(pk, empty)
    const nativeSeal = bridge.native._c2_hpke_seal
    bridge.native._c2_hpke_seal = () => -1
    try {
      fails(() => context.Seal(empty, Uint8Array.of(1)), 'SealError')
    } finally {
      bridge.native._c2_hpke_seal = nativeSeal
    }
    assert.equal(context.closed, true)
    assert.equal(hpke.closed, false)
    fails(() => context.Seal(empty, Uint8Array.of(1)), 'Closed')
    const [enc, ct] = suite.SealBase(pk, empty, empty, Uint8Array.of(2))
    equal(suite.OpenBase(enc, sk, empty, empty, ct), Uint8Array.of(2))
  } finally {
    hpke.close()
  }
})
