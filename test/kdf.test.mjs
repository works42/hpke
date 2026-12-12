// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { createHash, createCipheriv } from 'node:crypto'
import { test } from 'node:test'
import { createHpke, Kem, Kdf, Aead } from '../dist/index.js'
import { createTestHpke } from './support/deterministic.mjs'
import { bytes, equal, fails, vectors, shakeKdfs } from './support/helpers.mjs'

const u16 = (n) => Buffer.from([n >> 8, n & 255])
const concat = (...parts) => Buffer.concat(parts.map((part) => Buffer.from(part)))

function labeledDerive(kdf, suite, ikm, label, context, length) {
  const encodedLabel = Buffer.from(label)
  return createHash(kdf === Kdf.Shake128 ? 'shake128' : 'shake256', { outputLength: length })
    .update(
      concat(
        ikm,
        Buffer.from('HPKE-v1'),
        suite,
        u16(encodedLabel.length),
        encodedLabel,
        u16(length),
        context,
      ),
    )
    .digest()
}

test('single-stage schedule, AEAD and exporters match independent Node SHAKE at encoding boundaries', async () => {
  const vector = (await vectors()).find((v) => v.kem_id === Kem.X25519 && v.mode === 0)
  const hpke = await createTestHpke()
  const empty = new Uint8Array()
  try {
    for (const kdf of shakeKdfs) {
      for (const aead of Object.values(Aead)) {
        const suite = hpke.suite({ kem: Kem.X25519, kdf, aead })
        for (const name of ['Base', 'PSK']) {
          for (const parameterLength of [0, 1, 65535]) {
            const info = new Uint8Array(parameterLength).fill(0x80)
            const psk =
              name === 'PSK' ? new Uint8Array(Math.max(32, parameterLength)).fill(0x42) : empty
            const pskId =
              name === 'PSK' ? new Uint8Array(Math.max(1, parameterLength)).fill(0xff) : empty
            const tail = name === 'PSK' ? [psk, pskId] : []
            const [enc, sender] = suite.withEphemeralIkm(bytes(vector.ikmE), () =>
              suite['Setup' + name + 'S'](bytes(vector.pkRm), info, ...tail),
            )
            const recipient = suite['Setup' + name + 'R'](enc, bytes(vector.skRm), info, ...tail)
            const suiteId = concat(Buffer.from('HPKE'), u16(Kem.X25519), u16(kdf), u16(aead))
            const shared = bytes(vector.shared_secret)
            const nh = kdf === Kdf.Shake128 ? 32 : 64
            const nk = aead === Aead.ExportOnly ? 0 : aead === Aead.Aes128Gcm ? 16 : 32
            const nn = aead === Aead.ExportOnly ? 0 : 12
            const secret = labeledDerive(
              kdf,
              suiteId,
              concat(u16(psk.length), psk, u16(shared.length), shared),
              'secret',
              concat(
                Uint8Array.of(name === 'PSK' ? 1 : 0),
                u16(pskId.length),
                pskId,
                u16(info.length),
                info,
              ),
              nk + nn + nh,
            )
            try {
              if (aead !== Aead.ExportOnly) {
                const plaintext = Uint8Array.of(0, 17, 255),
                  aad = Uint8Array.of(0, 42)
                const cipher = createCipheriv(
                  { 1: 'aes-128-gcm', 2: 'aes-256-gcm', 3: 'chacha20-poly1305' }[aead],
                  secret.subarray(0, nk),
                  secret.subarray(nk, nk + nn),
                  { authTagLength: 16 },
                )
                cipher.setAAD(aad)
                const ct = concat(cipher.update(plaintext), cipher.final(), cipher.getAuthTag())
                equal(sender.Seal(aad, plaintext), ct)
                equal(recipient.Open(aad, ct), plaintext)
              }
              for (const labelLength of [0, 65536, 1024 * 1024 + 1]) {
                const label = new Uint8Array(labelLength).fill(0xa5)
                const length = labelLength ? 32 : 65535
                const expected = labeledDerive(
                  kdf,
                  suiteId,
                  secret.subarray(nk + nn),
                  'sec',
                  label,
                  length,
                )
                equal(sender.Export(label, length), expected)
                equal(recipient.Export(label, length), expected)
                equal(sender.Export(label, 0), empty)
                expected.fill(0)
              }
              fails(() => sender.Export(empty, 65536), 'InvalidInput')
            } finally {
              secret.fill(0)
              psk.fill(0)
              sender.close()
              recipient.close()
            }
          }
        }
      }
    }
  } finally {
    hpke.close()
  }
})

test('SHAKE validates two-byte setup lengths', async () => {
  const hpke = await createHpke()
  const empty = new Uint8Array(),
    oversized = new Uint8Array(65536)
  const psk = new Uint8Array(32),
    pskId = Uint8Array.of(0)
  try {
    for (const kdf of shakeKdfs) {
      for (const kem of Object.values(Kem)) {
        const suite = hpke.suite({ kem, kdf, aead: Aead.Aes256Gcm })
        const [skR, pkR] = suite.GenerateKeyPair()
        const [enc] = suite.SealBase(pkR, empty, empty, empty)
        try {
          fails(() => suite.SetupBaseS(pkR, oversized), 'InvalidInput')
          fails(() => suite.SetupBaseR(enc, skR, oversized), 'InvalidInput')
          fails(() => suite.SetupPSKS(pkR, empty, oversized, pskId), 'InvalidInput')
          fails(() => suite.SetupPSKR(enc, skR, empty, psk, oversized), 'InvalidInput')
        } finally {
          skR.fill(0)
        }
      }
    }
  } finally {
    hpke.close()
  }
})
