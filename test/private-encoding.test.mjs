// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHpke, Kem, Kdf, Aead } from '../dist/index.js'
import { equal } from './support/helpers.mjs'

test('RFC 9180 §7.1.2 and EID 7121: private ECX imports and exports are canonical', async () => {
  const hpke = await createHpke()
  try {
    for (const [id, size] of [
      [Kem.X25519, 32],
      [Kem.X448, 56],
    ]) {
      const kem = hpke.suite({ kem: id, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
      const canonical = (raw) => {
        assert.equal(raw[0] & (id === Kem.X25519 ? 7 : 3), 0)
        assert.equal(raw.at(-1) & (id === Kem.X25519 ? 192 : 128), id === Kem.X25519 ? 64 : 128)
      }
      for (const byte of [0, 255, 42]) {
        const raw = new Uint8Array(size).fill(byte),
          original = raw.slice()
        const sk = kem.DeserializePrivateKey(raw),
          pk = kem.pk(sk)
        const exported = sk.slice()
        canonical(exported)
        equal(raw, original)
        const repeatedSk = kem.DeserializePrivateKey(exported),
          repeatedPk = kem.pk(repeatedSk)
        equal(pk, repeatedPk)
        equal(repeatedSk, exported)
        exported.fill(0)
        sk.fill(0)
        repeatedSk.fill(0)
      }
      for (const key of [kem.GenerateKeyPair(), kem.DeriveKeyPair(new Uint8Array(size).fill(42))]) {
        const exported = key[0].slice()
        canonical(exported)
        exported.fill(0)
        key[0].fill(0)
      }
    }
    const kem = hpke.suite({ kem: Kem.X25519, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
    const key = kem.DeriveKeyPair(
      Buffer.from('6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037', 'hex'),
    )
    assert.equal(
      Buffer.from(key[0].slice()).toString('hex'),
      '4012c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8a48',
    )
  } finally {
    hpke.close()
  }
})
