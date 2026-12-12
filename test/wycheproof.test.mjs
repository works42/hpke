// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { test } from 'node:test'
import { createHpke } from '../dist/index.js'
import { bytes, equal } from './support/helpers.mjs'
import { securityInput } from './support/security-inputs.mjs'

// Recompute the exporter with Node HMAC and Wycheproof's expected raw DH
// result. This tests DH validation AND its use in the real HPKE schedule,
// without adding a raw-DH entry point to the published API.
function expectedExport(kem, shared, enc, pkR) {
  const kdf = kem === 17 ? 2 : kem === 18 || kem === 33 ? 3 : 1
  const hash = { 1: 'sha256', 2: 'sha384', 3: 'sha512' }[kdf]
  const n = { 1: 32, 2: 48, 3: 64 }[kdf]
  const u16 = (n) => Buffer.from([n >> 8, n & 255])
  const kemSuite = Buffer.concat([Buffer.from('KEM'), u16(kem)])
  const hpkeSuite = Buffer.concat([Buffer.from('HPKE'), u16(kem), u16(1), u16(65535)])
  function extract(hash, suite, salt, label, input) {
    return createHmac(hash, salt)
      .update(Buffer.concat([Buffer.from('HPKE-v1'), suite, Buffer.from(label), input]))
      .digest()
  }
  function expand(hash, suite, prk, label, info, length) {
    // These test outputs fit one HMAC block.
    return createHmac(hash, prk)
      .update(
        Buffer.concat([
          u16(length),
          Buffer.from('HPKE-v1'),
          suite,
          Buffer.from(label),
          info,
          Buffer.from([1]),
        ]),
      )
      .digest()
      .subarray(0, length)
  }
  const empty = Buffer.alloc(0)
  const eae = extract(hash, kemSuite, empty, 'eae_prk', shared)
  const secret = expand(hash, kemSuite, eae, 'shared_secret', Buffer.concat([enc, pkR]), n)
  const context = Buffer.concat([
    Buffer.from([0]),
    extract('sha256', hpkeSuite, empty, 'psk_id_hash', empty),
    extract('sha256', hpkeSuite, empty, 'info_hash', empty),
  ])
  const prk = extract('sha256', hpkeSuite, secret, 'secret', empty)
  const exporter = expand('sha256', hpkeSuite, prk, 'exp', context, 32)
  const exported = expand('sha256', hpkeSuite, exporter, 'sec', Buffer.from('wycheproof'), 32)
  for (const value of [eae, secret, prk, exporter]) value.fill(0)
  return exported
}

for (const [kem, nsk, npk, file] of [
  [16, 32, 65, 'ecdh_secp256r1_ecpoint_test.json'],
  [17, 48, 97, 'ecdh_secp384r1_ecpoint_test.json'],
  [18, 66, 133, 'ecdh_secp521r1_ecpoint_test.json'],
  [32, 32, 32, 'x25519_test.json'],
  [33, 56, 56, 'x448_test.json'],
]) {
  test(`Wycheproof ${file}: all raw-key cases through the public HPKE API`, async (t) => {
    const data = await securityInput(file)
    const hpke = await createHpke()
    const suite = hpke.suite({ kem, kdf: 1, aead: 65535 })
    let accepted = 0,
      rejected = 0
    try {
      for (const group of data.testGroups) {
        for (const vector of group.tests) {
          const publicKey = bytes(vector.public)
          let privateHex = vector.private
          // NIST vectors encode the scalar as an integer, sometimes with a
          // leading sign byte. The HPKE wire encoding is fixed-width unsigned.
          if (kem < 32) privateHex = privateHex.replace(/^00/, '').padStart(2 * nsk, '0')
          const privateKey = bytes(privateHex)
          const shared = bytes(vector.shared)
          const supportedEncoding =
            publicKey.length === npk &&
            (kem >= 32 || publicKey[0] === 4) &&
            privateKey.length === nsk
          // A zero x-coordinate is a valid NIST DH result; only RFC 7748's
          // X25519/X448 all-zero output has the mandatory rejection rule.
          const zeroSecret = kem >= 32 && shared.length > 0 && shared.every((byte) => byte === 0)
          const mustReject = vector.result === 'invalid' || !supportedEncoding || zeroSecret
          const label = `${file} #${vector.tcId}: ${vector.comment}`
          let recipient
          try {
            if (mustReject) {
              assert.throws(
                () => suite.SetupBaseR(publicKey, privateKey, new Uint8Array()),
                (error) => ['InvalidInput', 'InvalidKey', 'DecapError'].includes(error.code),
                label,
              )
              rejected++
            } else {
              recipient = suite.SetupBaseR(publicKey, privateKey, new Uint8Array())
              equal(
                recipient.Export(new TextEncoder().encode('wycheproof'), 32),
                expectedExport(kem, shared, publicKey, suite.pk(privateKey)),
              )
              accepted++
            }
          } catch (cause) {
            throw new Error(label, { cause })
          } finally {
            recipient?.close()
            privateKey.fill(0)
            shared.fill(0)
          }
        }
      }
      assert.equal(accepted + rejected, data.numberOfTests)
      t.diagnostic(JSON.stringify({ accepted, rejected, skipped: 0 }))
    } finally {
      hpke.close()
    }
  })
}
