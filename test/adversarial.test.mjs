// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHpke, HpkeError, Kem, Kdf, Aead } from '../dist/index.js'
import { equal, suitesFor, modesFor, modeArgs } from './support/helpers.mjs'

const empty = new Uint8Array(),
  info = Uint8Array.of(0, 17, 255),
  aad = Uint8Array.of(0, 33)
const plaintext = new Uint8Array(31).fill(0x42)
const rejects = (action) =>
  assert.throws(
    action,
    (error) =>
      error instanceof HpkeError &&
      ['OpenError', 'DecapError', 'InvalidInput', 'InvalidKey'].includes(error.code),
  )

function checkTranscript(suite, { mode, name }, { skR, pkR, skS, pkS, wrongSk }) {
  const { kem, kdf, aead } = suite.algorithms
  let tagMutations = 0
  const psk = crypto.getRandomValues(new Uint8Array(64)),
    pskId = Uint8Array.of(0, 255)

  const send = modeArgs(mode, psk, pskId, skS)
  const receive = modeArgs(mode, psk, pskId, pkS)
  const [enc, sender] = suite['Setup' + name + 'S'](pkR, info, ...send)
  const recipient = suite['Setup' + name + 'R'](enc, skR, info, ...receive)
  const exported = recipient.Export(empty, 32)
  try {
    const ciphertext = sender.Seal(aad, plaintext)
    for (let bit = 0; bit < 128; bit++) {
      const changed = ciphertext.slice()
      changed[changed.length - 16 + (bit >> 3)] ^= 1 << (bit & 7)
      rejects(() => recipient.Open(aad, changed))
      assert.equal(recipient.seq, 0n)
      tagMutations++
    }
    rejects(() => recipient.Open(Uint8Array.of(1, 33), ciphertext))
    rejects(() => recipient.Open(aad, ciphertext.subarray(0, ciphertext.length - 1)))
    assert.equal(recipient.seq, 0n)
    equal(recipient.Export(empty, 32), exported)
    rejects(() => suite['Open' + name](enc, wrongSk, info, aad, ciphertext, ...receive))
    rejects(() => suite['Open' + name](enc, skR, Uint8Array.of(1), aad, ciphertext, ...receive))
    const changedEnc = enc.slice()
    changedEnc[changedEnc.length - 1] ^= 1
    rejects(() => suite['Open' + name](changedEnc, skR, info, aad, ciphertext, ...receive))
    equal(recipient.Open(aad, ciphertext), plaintext)
    rejects(() => recipient.Open(aad, ciphertext))
    assert.equal(recipient.seq, 1n)
    equal(recipient.Open(empty, sender.Seal(empty, empty)), empty)
    assert.equal(recipient.seq, 2n)
    return tagMutations
  } catch (cause) {
    throw new Error(`Adversarial transcript ${kem}/${kdf}/${aead}/${name}`, { cause })
  } finally {
    exported.fill(0)
    psk.fill(0)
    sender.close()
    recipient.close()
  }
}

test('all KEM/mode/AEAD combinations reject tag-bit mutations, wrong binding, replay and truncation', async (t) => {
  const hpke = await createHpke()
  let configurations = 0,
    tagMutations = 0
  try {
    for (const kem of Object.values(Kem)) {
      const keySuite = hpke.suite({ kem, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
      const [skR, pkR] = keySuite.GenerateKeyPair()
      const [skS, pkS] = keySuite.GenerateKeyPair()
      const [wrongSk] = keySuite.GenerateKeyPair()
      try {
        const keys = { skR, pkR, skS, pkS, wrongSk }
        for (const algorithms of suitesFor(kem)) {
          if (algorithms.aead === Aead.ExportOnly) continue
          const suite = hpke.suite(algorithms)
          for (const mode of modesFor(algorithms)) {
            tagMutations += checkTranscript(suite, mode, keys)
            configurations++
          }
        }
      } finally {
        skR.fill(0)
        skS.fill(0)
        wrongSk.fill(0)
      }
    }
    assert.equal(configurations, 330)
    assert.equal(tagMutations, 42240)
    t.diagnostic(JSON.stringify({ configurations, tagMutations }))
  } finally {
    hpke.close()
  }
})
