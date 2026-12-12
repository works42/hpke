// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createECDH, createHmac } from 'node:crypto'
import { serializePrivateKey } from './support/deterministic.mjs'
import { equal, fails } from './support/helpers.mjs'
import { createHpke, Kem, Kdf, Aead } from '../dist/index.js'
import { largeParameterBytes, concatenate, u16, expand } from './support/hkdf.mjs'

const empty = new Uint8Array()
const sizes = new Map([
  [Kem.P256, 32],
  [Kem.P384, 48],
  [Kem.P521, 66],
  [Kem.X25519, 32],
  [Kem.X448, 56],
])

test('RFC key serialization round trips for every KEM with independent standard byte buffers', async () => {
  const hpke = await createHpke()
  try {
    for (const kem of Object.values(Kem)) {
      const suite = hpke.suite({ kem, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
      const [sk, pk] = suite.DeriveKeyPair(new Uint8Array(64).fill(42))
      const skm = suite.SerializePrivateKey(sk),
        pkm = suite.SerializePublicKey(pk)
      const restoredSk = suite.DeserializePrivateKey(skm),
        restoredPk = suite.DeserializePublicKey(pkm)
      try {
        const serialize = suite.SerializePublicKey
        equal(serialize(pk), pk)
        equal(skm, sk)
        equal(pkm, pk)
        equal(restoredSk, sk)
        equal(restoredPk, pk)
        equal(suite.pk(restoredSk), pk)
        assert.equal(
          new Set([sk, pk, skm, pkm, restoredSk, restoredPk].map((b) => b.buffer)).size,
          6,
        )
        skm.fill(0)
        pkm.fill(0)
        equal(suite.pk(restoredSk), restoredPk)
      } finally {
        sk.fill(0)
        skm.fill(0)
        restoredSk.fill(0)
      }
    }
  } finally {
    hpke.close()
  }
})

test('all five DeriveKeyPair variants match RFC calculations for empty, short and large IKM', async () => {
  const curves = new Map([
    [
      Kem.P256,
      ['prime256v1', BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551')],
    ],
    [
      Kem.P384,
      [
        'secp384r1',
        BigInt(
          '0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973',
        ),
      ],
    ],
    [
      Kem.P521,
      [
        'secp521r1',
        BigInt(
          '0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409',
        ),
      ],
    ],
  ])
  const hpke = await createHpke()
  try {
    for (const [kem, nsk] of sizes) {
      for (const length of [0, 1, nsk - 1, nsk, largeParameterBytes]) {
        const seed = new Uint8Array(length).fill(0x9a)
        const suite = hpke.suite({ kem, kdf: Kdf.HkdfSha384, aead: Aead.ExportOnly })
        const key = suite.DeriveKeyPair(seed)
        try {
          const hash =
            kem === Kem.P384 ? 'sha384' : kem === Kem.P521 || kem === Kem.X448 ? 'sha512' : 'sha256'
          const prefix = concatenate(Buffer.from('HPKE-v1KEM'), u16(kem))
          const prk = createHmac(hash, Buffer.alloc(0))
            .update(concatenate(prefix, Buffer.from('dkp_prk'), seed))
            .digest()
          let raw
          if (!curves.has(kem))
            raw = expand(hash, prk, concatenate(u16(nsk), prefix, Buffer.from('sk')), nsk)
          else {
            const [curve, order] = curves.get(kem)
            for (let counter = 0; counter <= 255; counter++) {
              const candidate = expand(
                hash,
                prk,
                concatenate(u16(nsk), prefix, Buffer.from('candidate'), Buffer.from([counter])),
                nsk,
              )
              candidate[0] &= kem === Kem.P521 ? 1 : 255
              const scalar = BigInt(`0x${candidate.toString('hex')}`)
              if (scalar > 0n && scalar < order) {
                raw = candidate
                break
              }
            }
            assert.ok(raw)
            const ecdh = createECDH(curve)
            ecdh.setPrivateKey(raw)
            equal(key[1].slice(), ecdh.getPublicKey())
          }
          equal(key[0].slice(), serializePrivateKey(kem, raw))
          raw.fill(0)
          prk.fill(0)
        } finally {
          key[0].fill(0)
          seed.fill(0)
        }
      }
    }
  } finally {
    hpke.close()
  }
})

test('NIST public points and scalar ranges are checked; low-order ECX public keys reject', async () => {
  const hpke = await createHpke()
  try {
    for (const [kem, size] of sizes) {
      const suite = hpke.suite({ kem, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
      const [sk, pk] = suite.GenerateKeyPair(),
        rawPublic = pk.slice()
      const invalid = new Uint8Array(rawPublic.length)
      const nist = kem !== Kem.X25519 && kem !== Kem.X448
      if (nist) invalid[0] = 4
      fails(() => suite.DeserializePublicKey(invalid), 'InvalidKey')
      if (nist) {
        fails(() => suite.DeserializePrivateKey(new Uint8Array(size)), 'InvalidKey')
        fails(() => suite.DeserializePrivateKey(new Uint8Array(size).fill(255)), 'InvalidKey')
        invalid.fill(255, 1)
        fails(() => suite.DeserializePublicKey(invalid), 'InvalidKey')
        rawPublic[0] = 6
        fails(() => suite.DeserializePublicKey(rawPublic), 'InvalidInput')
      }
      const [, context] = suite.SetupBaseS(pk, empty)
      fails(() => suite.SetupBaseR(invalid, sk, empty), 'DecapError')
      context.close()
      sk.fill(0)
    }
  } finally {
    hpke.close()
  }
})
