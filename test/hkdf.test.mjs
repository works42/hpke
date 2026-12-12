// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHmac } from 'node:crypto'
import { Kem, Aead } from '../dist/index.js'
import { createTestHpke } from './support/deterministic.mjs'
import { largeParameterBytes, concatenate, u16, expand } from './support/hkdf.mjs'
import { bytes, equal, fails, vectors, rfcKdfs } from './support/helpers.mjs'

const empty = new Uint8Array()

function exporterSecret(
  vector,
  kdf,
  aead,
  { mode = 0, psk = Buffer.alloc(0), pskId = Buffer.alloc(0), info = bytes(vector.info) } = {},
) {
  const hash = kdf === 1 ? 'sha256' : kdf === 2 ? 'sha384' : 'sha512'
  const nh = kdf === 1 ? 32 : kdf === 2 ? 48 : 64
  const prefix = concatenate(Buffer.from('HPKE-v1HPKE'), u16(vector.kem_id), u16(kdf), u16(aead))
  const extract = (salt, label, input) =>
    createHmac(hash, salt)
      .update(concatenate(prefix, Buffer.from(label), input))
      .digest()
  const context = concatenate(
    Buffer.from([mode]),
    extract(Buffer.alloc(0), 'psk_id_hash', pskId),
    extract(Buffer.alloc(0), 'info_hash', info),
  )
  const secret = extract(bytes(vector.shared_secret), 'secret', psk)
  return expand(hash, secret, concatenate(u16(nh), prefix, Buffer.from('exp'), context), nh)
}

test('HKDF export honors the public OpenSSL info limit and matches independent RFC expansion', async () => {
  const data = await vectors()
  const hpke = await createTestHpke()
  try {
    for (const kdf of rfcKdfs) {
      for (const aead of Object.values(Aead)) {
        // KEM output is independent of the ciphersuite KDF and AEAD. Recompute
        // the key schedule for every combination, including SHA-384, for which
        // the published vector file has no direct cases.
        const vector = data.find((v) => v.kem_id === Kem.X25519 && v.mode === 0)
        const suite = hpke.suite({ kem: vector.kem_id, kdf, aead })
        const pkR = suite.DeserializePublicKey(bytes(vector.pkRm))
        const skR = bytes(vector.skRm)
        const setupInfo = bytes(vector.info)
        const ikmE = bytes(vector.ikmE)
        const [enc, context] = suite.withEphemeralIkm(ikmE, () => suite.SetupBaseS(pkR, setupInfo))
        const recipient = suite.SetupBaseR(enc, skR, setupInfo)
        try {
          for (const size of [0, 1, 32745, 32746]) {
            const label = new Uint8Array(size).fill(0xa5)
            if (label.length) label[0] = 0
            const info = concatenate(
              u16(32),
              Buffer.from('HPKE-v1HPKE'),
              u16(vector.kem_id),
              u16(kdf),
              u16(aead),
              Buffer.from('sec'),
              label,
            )
            const expected = expand(
              kdf === 1 ? 'sha256' : kdf === 2 ? 'sha384' : 'sha512',
              exporterSecret(vector, kdf, aead),
              info,
              32,
            )
            equal(context.Export(label, 32), expected)
            equal(recipient.Export(label, 32), expected)
            const [exportEnc, exported] = suite.withEphemeralIkm(ikmE, () =>
              suite.SendExportBase(pkR, setupInfo, label, 32),
            )
            equal(exportEnc, enc)
            equal(exported, expected)
            equal(suite.ReceiveExportBase(enc, skR, setupInfo, label, 32), expected)
            equal(context.Export(label, 0), empty)
          }
          for (const size of [32747, largeParameterBytes]) {
            const label = new Uint8Array(size)
            for (const length of [0, 32]) {
              fails(() => context.Export(label, length), 'InvalidInput')
              fails(() => recipient.Export(label, length), 'InvalidInput')
              fails(() => suite.SendExportBase(pkR, setupInfo, label, length), 'InvalidInput')
              fails(
                () => suite.ReceiveExportBase(enc, skR, setupInfo, label, length),
                'InvalidInput',
              )
            }
          }
          assert.equal(context.seq, 0n)
        } finally {
          context.close()
          recipient.close()
        }
      }
    }
  } finally {
    hpke.close()
  }
})

test('HKDF PSK, binary PSK ID and info above 1 MiB match the independent key schedule', async () => {
  const data = await vectors()
  const vector = data.find((v) => v.kem_id === Kem.X25519 && v.mode === 0)
  const hpke = await createTestHpke()
  const psk = new Uint8Array(largeParameterBytes).fill(0x33)
  const pskId = new Uint8Array(largeParameterBytes).fill(0x80)
  pskId[0] = 0
  pskId[17] = 0
  const info = new Uint8Array(largeParameterBytes).fill(0x77)
  try {
    for (const kdf of rfcKdfs) {
      const aead = Aead.ExportOnly
      const suite = hpke.suite({ kem: Kem.X25519, kdf, aead })
      const pkR = suite.DeserializePublicKey(bytes(vector.pkRm))
      const expectedSecret = exporterSecret(vector, kdf, aead, { mode: 1, psk, pskId, info })
      const expected = expand(
        kdf === 1 ? 'sha256' : kdf === 2 ? 'sha384' : 'sha512',
        expectedSecret,
        concatenate(
          u16(32),
          Buffer.from('HPKE-v1HPKE'),
          u16(Kem.X25519),
          u16(kdf),
          u16(aead),
          Buffer.from('sec'),
        ),
        32,
      )
      const [enc, exported] = suite.withEphemeralIkm(bytes(vector.ikmE), () =>
        suite.SendExportPSK(pkR, info, empty, 32, psk, pskId),
      )
      equal(exported, expected)
      equal(suite.ReceiveExportPSK(enc, bytes(vector.skRm), info, empty, 32, psk, pskId), expected)
      expectedSecret.fill(0)
      exported.fill(0)
    }
  } finally {
    psk.fill(0)
    hpke.close()
  }
})
