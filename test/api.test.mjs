// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHpke } from '../dist/index.js'
import { equal, fails } from './support/helpers.mjs'

const info = Uint8Array.of(1)
const aad = Uint8Array.of(2)
const message = Uint8Array.of(3, 4)

test('single-shot operations return encapsulation first', async (t) => {
  const hpke = await createHpke()
  t.after(hpke.close)
  const suite = hpke.suite()
  const [sk, pk] = suite.GenerateKeyPair()
  t.after(() => sk.fill(0))

  const [enc, ct] = suite.SealBase(pk, info, aad, message)
  equal(suite.OpenBase(enc, sk, info, aad, ct), message)

  const [exportEnc, secret] = suite.SendExportBase(pk, info, aad, 32)
  t.after(() => secret.fill(0))
  equal(suite.ReceiveExportBase(exportEnc, sk, info, aad, 32), secret)
  assert.equal(suite.withEphemeralIkm, undefined)
})

test('sender and recipient expose only their own direction', async (t) => {
  const hpke = await createHpke()
  t.after(hpke.close)
  const suite = hpke.suite()
  const [sk, pk] = suite.GenerateKeyPair()
  t.after(() => sk.fill(0))
  const [enc, sender] = suite.SetupBaseS(pk, info)
  const recipient = suite.SetupBaseR(enc, sk, info)

  assert.equal(sender.Open, undefined)
  assert.equal(recipient.Seal, undefined)
  assert.equal(sender.seq, 0n)
  const ct = sender.Seal(aad, message, 'ignored')
  equal(recipient.Open(aad, ct), message)
  assert.equal(sender.seq, 1n)
  assert.equal(recipient.seq, 1n)
  equal(sender.Export(info, 32), recipient.Export(info, 32))

  fails(() => sender.Seal(message), 'InvalidInput')
  fails(() => recipient.Open(ct), 'InvalidInput')
  fails(() => sender.Export(info), 'InvalidInput')
})
