// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { webcrypto } from 'node:crypto'
import { Kem, Kdf, Aead } from '../dist/index.js'
import { createTestHpke } from './support/deterministic.mjs'
import { bytes, equal, vectors } from './support/helpers.mjs'

test('AES-GCM matches independent Web Crypto for empty, partial, full and multi-block records', async () => {
  const data = await vectors()
  const hpke = await createTestHpke()
  try {
    for (const aead of [Aead.Aes128Gcm, Aead.Aes256Gcm]) {
      const vector = data.find(
        (v) =>
          v.kem_id === Kem.X25519 &&
          v.kdf_id === Kdf.HkdfSha256 &&
          v.aead_id === aead &&
          v.mode === 0,
      )
      const suite = hpke.suite({ kem: vector.kem_id, kdf: vector.kdf_id, aead })
      const [, context] = suite.withEphemeralIkm(bytes(vector.ikmE), () =>
        suite.SetupBaseS(suite.DeserializePublicKey(bytes(vector.pkRm)), bytes(vector.info)),
      )
      const key = await webcrypto.subtle.importKey('raw', bytes(vector.key), 'AES-GCM', false, [
        'encrypt',
      ])
      try {
        let sequence = 0n
        for (const length of [0, 1, 15, 16, 17, 31, 32, 33, 255, 256, 257, 4097, 65536]) {
          for (const aadLength of [0, 1, 15, 16, 17, 257]) {
            const plaintext = webcrypto.getRandomValues(new Uint8Array(length))
            const aad = webcrypto.getRandomValues(new Uint8Array(aadLength))
            const nonce = bytes(vector.base_nonce)
            new DataView(nonce.buffer).setBigUint64(
              nonce.length - 8,
              new DataView(nonce.buffer).getBigUint64(nonce.length - 8) ^ sequence,
            )
            const expected = await webcrypto.subtle.encrypt(
              { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
              key,
              plaintext,
            )
            equal(context.Seal(aad, plaintext), new Uint8Array(expected))
            sequence++
          }
        }
        assert.equal(context.seq, sequence)
      } finally {
        context.close()
      }
    }
  } finally {
    hpke.close()
  }
})
