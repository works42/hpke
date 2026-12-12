// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { runInNewContext } from 'node:vm'
import { createHpke } from '../dist/index.js'
import { equal, fails } from './support/helpers.mjs'

const empty = new Uint8Array()
const largeParameterBytes = 1024 * 1024 + 1

test('byte inputs use intrinsic lengths, accept cross-realm subviews/Buffers, and read the exact shared-memory range', async () => {
  const hpke = await createHpke()
  try {
    const suite = hpke.suite(),
      [sk, pk] = suite.GenerateKeyPair()
    const shadow = (value) => Object.defineProperty(value, 'length', { value: 0 })
    const plaintext = shadow(Uint8Array.of(1, 2, 3)),
      aad = shadow(Uint8Array.of(4, 5))
    const [enc, ct] = suite.SealBase(pk, empty, aad, plaintext)
    assert.equal(ct.length, 19)
    equal(
      suite.OpenBase(shadow(enc), sk, empty, Uint8Array.of(4, 5), shadow(ct)),
      Uint8Array.of(1, 2, 3),
    )
    const foreign = runInNewContext('new Uint8Array([9, 1, 2, 3, 9]).subarray(1, 4)')
    const [foreignEnc, foreignCt] = suite.SealBase(pk, empty, Buffer.from([4, 5]), foreign)
    equal(suite.OpenBase(foreignEnc, sk, empty, aad, foreignCt), Uint8Array.of(1, 2, 3))
    const shared = new SharedArrayBuffer(8, { maxByteLength: 16 }),
      view = new Uint8Array(shared, 4)
    view[0] = 7
    const [pendingEnc, pendingCt] = suite.SealBase(pk, empty, empty, view)
    shared.grow(16)
    view[0] = 8
    equal(suite.OpenBase(pendingEnc, sk, empty, empty, pendingCt), Uint8Array.of(7, 0, 0, 0))
    for (const bad of runInNewContext(
      '[new DataView(new ArrayBuffer(2)), new Uint8ClampedArray(2), new Int8Array(2)]',
    )) {
      Object.defineProperty(bad, Symbol.toStringTag, { value: 'Uint8Array' })
      fails(() => suite.SealBase(pk, empty, empty, bad), 'InvalidInput')
    }
    const largeAad = new Uint8Array(largeParameterBytes).fill(0xa5)
    const [msgEnc, msgCt] = suite.SealBase(pk, empty, largeAad, Uint8Array.of(1))
    equal(suite.OpenBase(msgEnc, sk, empty, largeAad, msgCt), Uint8Array.of(1))
    largeAad[largeAad.length - 1] ^= 1
    fails(() => suite.OpenBase(msgEnc, sk, empty, largeAad, msgCt), 'OpenError')
  } finally {
    hpke.close()
  }
})

test('detached/out-of-bounds inputs reject; detaching input after a call cannot change an already encrypted message', async () => {
  const hpke = await createHpke()
  try {
    const suite = hpke.suite(),
      [sk, pk] = suite.GenerateKeyPair()
    const [enc, context] = suite.SetupBaseS(pk, empty)
    const recipient = suite.SetupBaseR(enc, sk, empty)
    for (const size of [0, 1]) {
      const detached = new Uint8Array(size)
      structuredClone(detached.buffer, { transfer: [detached.buffer] })
      fails(() => context.Seal(empty, detached), 'InvalidInput')
      fails(() => context.Seal(detached, empty), 'InvalidInput')
      fails(() => context.Export(detached, 0), 'InvalidInput')
    }
    const buffer = new ArrayBuffer(8, { maxByteLength: 16 }),
      invalid = new Uint8Array(buffer, 4, 4)
    buffer.resize(0)
    fails(() => context.Seal(empty, invalid), 'InvalidInput')
    const plaintext = Uint8Array.of(42),
      pending = context.Seal(empty, plaintext)
    structuredClone(plaintext.buffer, { transfer: [plaintext.buffer] })
    equal(recipient.Open(empty, pending), Uint8Array.of(42))
    const psk = new Uint8Array(32)
    structuredClone(psk.buffer, { transfer: [psk.buffer] })
    fails(() => suite.SetupPSKS(pk, empty, psk, Uint8Array.of(1)), 'InvalidInput')
    assert.equal(context.seq, 1n)
  } finally {
    hpke.close()
  }
})
