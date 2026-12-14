// SPDX-License-Identifier: Apache-2.0
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { createHpke, Kem, Kdf, Aead } from '../dist/index.js'

test('every KEM fails closed when the host CSPRNG is absent or throws', async (t) => {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto')
  t.after(() => {
    if (original) Object.defineProperty(globalThis, 'crypto', original)
    else delete globalThis.crypto
  })
  const reference = await createHpke()
  const recipients = new Map()
  try {
    for (const id of Object.values(Kem)) {
      const kem = reference.suite({ kem: id, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
      const keys = kem.GenerateKeyPair()
      recipients.set(id, keys[1].slice())
      keys[0].fill(0)
    }
  } finally {
    reference.close()
  }
  for (const state of ['missing', 'throwing']) {
    Object.defineProperty(globalThis, 'crypto', {
      configurable: true,
      value:
        state === 'missing'
          ? undefined
          : {
              getRandomValues() {
                throw new Error('CSPRNG unavailable')
              },
            },
    })
    const hpke = await createHpke()
    try {
      for (const kem of Object.values(Kem)) {
        const suite = hpke.suite({ kem, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
        const publicKey = suite.DeserializePublicKey(recipients.get(kem))
        assert.throws(() => suite.GenerateKeyPair(), { code: 'GenerateKeyPairError' })
        assert.throws(() => suite.SetupBaseS(publicKey, new Uint8Array()), { code: 'EncapError' })
      }
    } finally {
      hpke.close()
    }
  }
})
