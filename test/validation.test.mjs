// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHpke, Kem, Kdf, Aead, defaultCipherSuite } from '../dist/index.js'
import { equal, fails } from './support/helpers.mjs'

const empty = new Uint8Array()

test('default is fixed PQ; custom suites must specify all three algorithms', async () => {
  const hpke = await createHpke()
  try {
    assert.deepEqual(defaultCipherSuite, {
      kem: Kem.MlKem768,
      kdf: Kdf.HkdfSha384,
      aead: Aead.Aes256Gcm,
    })
    assert.ok(Object.isFrozen(defaultCipherSuite))
    assert.deepEqual(hpke.suite().algorithms, defaultCipherSuite)
    for (const value of [
      {},
      { ...defaultCipherSuite, kem: 0x10041 },
      ...[0x50, 0x51, 0x647a].map((kem) => ({ ...defaultCipherSuite, kem })),
      ...[0x12, 0x13].map((kdf) => ({ ...defaultCipherSuite, kdf })),
      { kem: Kem.X25519 },
      { kdf: 1 },
      { aead: 1 },
      null,
      3,
      { ...defaultCipherSuite, level: 3 },
      { kem: 3, kdf: 1, aead: 1 },
      { ...defaultCipherSuite, kdf: undefined },
      { ...defaultCipherSuite, aead: null },
    ]) {
      assert.throws(() => hpke.suite(value), { code: 'InvalidInput' })
    }
  } finally {
    hpke.close()
  }
})

test('algorithm configuration snapshots each property exactly once', async () => {
  const hpke = await createHpke()
  try {
    const reads = { kem: 0, kdf: 0, aead: 0 }
    const suite = hpke.suite({
      get kem() {
        reads.kem++
        return Kem.MlKem768
      },
      get kdf() {
        reads.kdf++
        return Kdf.HkdfSha384
      },
      get aead() {
        reads.aead++
        return Aead.Aes256Gcm
      },
    })
    assert.deepEqual(reads, { kem: 1, kdf: 1, aead: 1 })
    assert.deepEqual(suite.algorithms, defaultCipherSuite)
  } finally {
    hpke.close()
  }
})

async function recipient(t) {
  const hpke = await createHpke()
  t.after(hpke.close)
  const suite = hpke.suite()
  const [sk, pk] = suite.GenerateKeyPair()
  t.after(() => sk.fill(0))
  return { suite, sk, pk }
}

test('byte arguments reject other JavaScript values', async (t) => {
  const { suite, pk } = await recipient(t)
  for (const input of [null, true, 42, 'bytes', [], undefined, new DataView(new ArrayBuffer(1))]) {
    fails(() => suite.SealBase(pk, empty, empty, input), 'InvalidInput')
  }
})

test('missing arguments and short ciphertexts are rejected', async (t) => {
  const { suite, sk, pk } = await recipient(t)
  fails(() => suite.SetupBaseS({ recipientPublicKey: pk }), 'InvalidInput')
  fails(() => suite.SetupBaseS(pk), 'InvalidInput')
  fails(() => suite.SealBase(pk, empty, empty), 'InvalidInput')
  const [enc, ct] = suite.SealBase(pk, empty, empty, empty)
  fails(() => suite.SetupBaseR(enc, sk), 'InvalidInput')
  fails(() => suite.OpenBase(enc, sk, empty, empty), 'InvalidInput')
  fails(() => suite.OpenBase(enc, sk, empty, empty, ct.subarray(1)), 'InvalidInput')
})

test('export lengths must be nonnegative integers', async (t) => {
  const { suite, sk, pk } = await recipient(t)
  const [enc] = suite.SealBase(pk, empty, empty, empty)
  for (const length of [undefined, null, true, '32', -1, 1.5, NaN, Infinity]) {
    fails(() => suite.SendExportBase(pk, empty, empty, length), 'InvalidInput')
    fails(() => suite.ReceiveExportBase(enc, sk, empty, empty, length), 'InvalidInput')
  }
})

test('Auth setup requires the sender private key for sending and public key for receiving', async (t) => {
  const hpke = await createHpke()
  t.after(hpke.close)
  const suite = hpke.suite({ kem: Kem.P256, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
  const [skR, pkR] = suite.GenerateKeyPair()
  t.after(() => skR.fill(0))
  const [skS, pkS] = suite.GenerateKeyPair()
  t.after(() => skS.fill(0))
  fails(() => suite.SetupAuthS(pkR, empty, pkS), 'InvalidInput')
  const [enc, sender] = suite.SetupAuthS(pkR, empty, skS)
  fails(() => suite.SetupAuthR(enc, skR, empty, skS), 'InvalidInput')
  fails(() => suite.SetupAuthR(enc, pkR, empty, pkS), 'InvalidInput')
  const recipient = suite.SetupAuthR(enc, skR, empty, pkS)
  equal(recipient.Open(empty, sender.Seal(empty, empty)), empty)
})

test('PSK setup requires a 32-byte minimum key and nonempty identifier', async (t) => {
  const { suite, sk, pk } = await recipient(t)
  const [enc] = suite.SealBase(pk, empty, empty, empty)
  const psk = new Uint8Array(32)
  for (const [key, pskId] of [
    [new Uint8Array(31), Uint8Array.of(1)],
    [psk, empty],
    [psk, undefined],
  ]) {
    fails(() => suite.SetupPSKS(pk, empty, key, pskId), 'InvalidInput')
    fails(() => suite.SetupPSKR(enc, sk, empty, key, pskId), 'InvalidInput')
  }
})

test('message limits apply symmetrically before sequence changes, including an explicit zero-byte limit', async () => {
  for (const maximum of [0, 16]) {
    const hpke = await createHpke({ maxPlaintextBytes: maximum })
    try {
      const suite = hpke.suite(),
        [sk, pk] = suite.GenerateKeyPair()
      const [enc, sender] = suite.SetupBaseS(pk, empty)
      const recipient = suite.SetupBaseR(enc, sk, empty)
      for (const action of [
        () => sender.Seal(empty, new Uint8Array(maximum + 1)),
        () => recipient.Open(empty, new Uint8Array(maximum + 17)),
        () => suite.SealBase(pk, empty, empty, new Uint8Array(maximum + 1)),
        () => suite.OpenBase(enc, sk, empty, empty, new Uint8Array(maximum + 17)),
      ]) {
        fails(action, 'InvalidInput')
      }
      assert.equal(sender.seq, 0n)
      assert.equal(recipient.seq, 0n)
      equal(
        recipient.Open(empty, sender.Seal(empty, new Uint8Array(maximum))),
        new Uint8Array(maximum),
      )
    } finally {
      hpke.close()
    }
  }
})

test('ML-KEM and SHAKE reject all authenticated operations', async (t) => {
  const hpke = await createHpke()
  t.after(hpke.close)
  const mlkem = [Kem.MlKem512, Kem.MlKem768, Kem.MlKem1024]
  for (const kem of Object.values(Kem)) {
    const kdfs = [Kdf.Shake128, Kdf.Shake256]
    if (mlkem.includes(kem)) kdfs.push(Kdf.HkdfSha384)
    for (const kdf of kdfs) {
      const suite = hpke.suite({ kem, kdf, aead: Aead.Aes256Gcm })
      checkUnsupportedAuth(suite)
    }
  }
})

function checkUnsupportedAuth(suite) {
  const [sk, pk] = suite.GenerateKeyPair()
  try {
    const [enc, ct] = suite.SealBase(pk, empty, empty, empty)
    const psk = new Uint8Array(32),
      id = Uint8Array.of(1)
    for (const action of [
      () => suite.SetupAuthS(pk, empty, sk),
      () => suite.SetupAuthR(enc, sk, empty, pk),
      () => suite.SealAuth(pk, empty, empty, empty, sk),
      () => suite.OpenAuth(enc, sk, empty, empty, ct, pk),
      () => suite.SendExportAuth(pk, empty, empty, 32, sk),
      () => suite.ReceiveExportAuth(enc, sk, empty, empty, 32, pk),
      () => suite.SetupAuthPSKS(pk, empty, psk, id, sk),
      () => suite.SetupAuthPSKR(enc, sk, empty, psk, id, pk),
      () => suite.SealAuthPSK(pk, empty, empty, empty, psk, id, sk),
      () => suite.OpenAuthPSK(enc, sk, empty, empty, ct, psk, id, pk),
      () => suite.SendExportAuthPSK(pk, empty, empty, 32, psk, id, sk),
      () => suite.ReceiveExportAuthPSK(enc, sk, empty, empty, 32, psk, id, pk),
    ]) {
      fails(action, 'UnsupportedOperation')
    }
  } finally {
    sk.fill(0)
  }
}
