// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHpke, Kem, Kdf, Aead } from '../dist/index.js'
import { equal, fails } from './support/helpers.mjs'

const empty = new Uint8Array()

for (const [kem, publicSize, encSize, expandedSize] of [
  [Kem.MlKem512, 800, 768, 1632],
  [Kem.MlKem768, 1184, 1088, 2400],
  [Kem.MlKem1024, 1568, 1568, 3168],
]) {
  test(`ML-KEM ${kem}: seed and encapsulation encodings`, async () => {
    const hpke = await createHpke()
    let sk, pk, otherSk, importedSk
    try {
      const suite = hpke.suite({ kem, kdf: Kdf.HkdfSha384, aead: Aead.Aes256Gcm })
      ;[sk, pk] = suite.GenerateKeyPair()
      ;[otherSk] = suite.GenerateKeyPair()
      assert.equal(sk.length, 64)
      assert.equal(pk.length, publicSize)
      assert.notDeepEqual(sk, otherSk)
      importedSk = suite.DeserializePrivateKey(sk)
      equal(suite.pk(importedSk), pk)
      for (const length of [0, 1, 63, 65, expandedSize]) {
        fails(() => suite.DeserializePrivateKey(new Uint8Array(length)), 'InvalidInput')
      }
      fails(() => suite.DeserializePublicKey(new Uint8Array(publicSize).fill(255)), 'InvalidKey')
      const [enc, ct] = suite.SealBase(pk, empty, empty, Uint8Array.of(7))
      assert.equal(enc.length, encSize)
      for (const length of [0, encSize - 1, encSize + 1]) {
        fails(() => suite.OpenBase(new Uint8Array(length), sk, empty, empty, ct), 'InvalidInput')
      }
      fails(() => suite.OpenBase(enc, otherSk, empty, empty, ct), 'OpenError')
      const changed = enc.slice()
      changed[0] ^= 1
      const recipient = suite.SetupBaseR(changed, sk, empty)
      fails(() => recipient.Open(empty, ct), 'OpenError')
      assert.equal(recipient.seq, 0n)
      recipient.close()
    } finally {
      sk?.fill(0)
      otherSk?.fill(0)
      importedSk?.fill(0)
      hpke.close()
    }
  })
}

test('independent PQ instances exchange standard key bytes, messages and secrets', async () => {
  const receiver = await createHpke(),
    sender = await createHpke()
  const receiveSuite = receiver.suite(),
    sendSuite = sender.suite()
  const [sk, pk] = receiveSuite.GenerateKeyPair()
  try {
    const publicKey = sendSuite.DeserializePublicKey(pk)
    const [enc, ct] = sendSuite.SealBase(publicKey, empty, empty, Uint8Array.of(1, 2, 3))
    equal(receiveSuite.OpenBase(enc, sk, empty, empty, ct), Uint8Array.of(1, 2, 3))
    const [exportEnc, exported] = sendSuite.SendExportBase(publicKey, empty, empty, 32)
    equal(receiveSuite.ReceiveExportBase(exportEnc, sk, empty, empty, 32), exported)
  } finally {
    sk.fill(0)
    receiver.close()
    sender.close()
  }
})

test('ML-KEM DeriveKeyPair supports empty, short and long IKM deterministically with 64-byte seeds', async () => {
  const hpke = await createHpke()
  try {
    for (const [kem, publicSize] of [
      [Kem.MlKem512, 800],
      [Kem.MlKem768, 1184],
      [Kem.MlKem1024, 1568],
    ]) {
      const suite = hpke.suite({ kem, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
      const seen = new Set()
      for (const length of [0, 1, 63, 64, 65, 257, 4096]) {
        const ikm = new Uint8Array(length).fill(0x5a)
        const first = suite.DeriveKeyPair(ikm)
        const second = suite.DeriveKeyPair(ikm)
        try {
          assert.equal(first[0].length, 64)
          assert.equal(first[1].length, publicSize)
          equal(first[0], second[0])
          equal(first[1], second[1])
          equal(suite.pk(first[0]), first[1])
          const hex = Buffer.from(first[0]).toString('hex')
          assert.equal(seen.has(hex), false)
          seen.add(hex)
        } finally {
          first[0].fill(0)
          second[0].fill(0)
        }
      }
    }
  } finally {
    hpke.close()
  }
})

test('ML-KEM implicit rejection is deterministic for malformed same-length encapsulations', async () => {
  const hpke = await createHpke()
  try {
    for (const kem of [Kem.MlKem512, Kem.MlKem768, Kem.MlKem1024]) {
      const suite = hpke.suite({ kem, kdf: Kdf.HkdfSha256, aead: Aead.ExportOnly })
      const [skR, pkR] = suite.GenerateKeyPair()
      const info = Uint8Array.of(0, 255)
      const label = Uint8Array.of(9)
      const [enc, baseline] = suite.SendExportBase(pkR, info, label, 32)
      try {
        const candidates = [0, Math.floor(enc.length / 2), enc.length - 1].map((index) => {
          const copy = enc.slice()
          copy[index] ^= 1
          return copy
        })
        candidates.push(
          new Uint8Array(enc.length),
          crypto.getRandomValues(new Uint8Array(enc.length)),
        )
        for (const candidate of candidates) {
          const first = suite.ReceiveExportBase(candidate, skR, info, label, 32)
          const second = suite.ReceiveExportBase(candidate, skR, info, label, 32)
          try {
            equal(first, second)
            assert.notDeepEqual(first, baseline)
          } finally {
            first.fill(0)
            second.fill(0)
          }
        }
      } finally {
        baseline.fill(0)
        skR.fill(0)
      }
    }
  } finally {
    hpke.close()
  }
})
