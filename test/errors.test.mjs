// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { createHpke, HpkeError } from '../dist/index.js'
import { HpkeError as SlimError } from '../dist/slim.js'
import { errorMessages } from '../dist/errors.js'
import { fails } from './support/helpers.mjs'
import { instrumented } from './support/instrumented.mjs'

const empty = new Uint8Array()

test('both entrypoints expose the same error class with default and custom diagnostics', () => {
  assert.equal(HpkeError, SlimError)
  for (const code of Object.keys(errorMessages)) {
    const error = new HpkeError(code)
    assert.ok(error instanceof Error)
    assert.equal(error.name, 'HpkeError')
    assert.equal(error.code, code)
    assert.ok(error.message.length > 0)
  }
  const cause = new Error('caller')
  const error = new HpkeError('InvalidInput', 'custom', { cause })
  assert.equal(error.message, 'custom')
  assert.equal(error.cause, cause)
})

test('the error reference mentions every public error code', async () => {
  const docs = await readFile(new URL('../docs/errors.md', import.meta.url), 'utf8')
  for (const code of Object.keys(errorMessages)) {
    assert.ok(docs.includes(code), `Missing error code in docs/errors.md: ${code}`)
  }
})

test('validation identifies the constraint without reflecting arbitrary fields or values', async (t) => {
  const hpke = await createHpke({ maxPlaintextBytes: 1 })
  t.after(hpke.close)
  const suite = hpke.suite()
  const [sk, pk] = suite.GenerateKeyPair()
  t.after(() => sk.fill(0))
  const [enc, sender] = suite.SetupBaseS(pk, empty)
  const recipient = suite.SetupBaseR(enc, sk, empty)
  for (const [action, message] of [
    [() => recipient.Open(empty, new Uint8Array(15)), /16-byte authentication tag/],
    [() => suite.OpenBase(enc, sk, empty, empty, empty), /16-byte authentication tag/],
    [() => sender.Seal(empty, new Uint8Array(2)), /maxPlaintextBytes/],
    [() => recipient.Open(empty, new Uint8Array(18)), /maxPlaintextBytes/],
    [() => sender.Seal('caller-data', empty), /aad/],
    [() => suite.DeserializePrivateKey(empty), /Private key.*64 bytes/],
    [() => sender.Export(empty, -1), /Export length/],
    [() => hpke.suite({ 'caller-data': true }), /Supported fields/],
  ]) {
    assert.throws(action, (error) => {
      assert.ok(error instanceof HpkeError)
      assert.equal(error.code, 'InvalidInput')
      assert.match(error.message, message)
      assert.doesNotMatch(error.message, /caller-data/)
      return true
    })
  }
  assert.equal(sender.seq, 0n)
  assert.equal(recipient.seq, 0n)

  const cause = new Error('caller')
  const options = {
    get kem() {
      throw cause
    },
  }
  assert.throws(
    () => hpke.suite(options),
    (error) => error === cause,
  )
  assert.equal(hpke.closed, false)
})

test('key pair errors identify the operation even when exporting the new key fails', async (t) => {
  const {
    hpke,
    bridge: { native },
  } = await instrumented()
  t.after(hpke.close)
  const suite = hpke.suite()
  const derive = () => suite.DeriveKeyPair(empty)
  const failure = t.mock.method(native, '_c2_hpke_derive', () => 0)
  fails(derive, 'DeriveKeyPairError')
  failure.mock.restore()

  const exported = t.mock.method(native, '_c2_hpke_key_export', () => 0)
  fails(suite.GenerateKeyPair, 'GenerateKeyPairError')
  fails(derive, 'DeriveKeyPairError')
  fails(() => suite.pk(new Uint8Array(64)), 'InvalidKey')
  exported.mock.restore()
  const [sk, pk] = derive()
  t.after(() => sk.fill(0))
  assert.deepEqual(suite.pk(sk), pk)
})

test('ExportError preserves established contexts and releases temporary ones', async (t) => {
  const {
    hpke,
    bridge: { native, state },
  } = await instrumented()
  t.after(hpke.close)
  const suite = hpke.suite()
  const [sk, pk] = suite.GenerateKeyPair()
  t.after(() => sk.fill(0))
  const [enc, sender] = suite.SetupBaseS(pk, empty)
  const recipient = suite.SetupBaseR(enc, sk, empty)
  const failure = t.mock.method(native, '_c2_hpke_export', () => 0)
  fails(() => sender.Export(empty, 16), 'ExportError')
  fails(() => recipient.Export(empty, 16), 'ExportError')
  fails(() => suite.SendExportBase(pk, empty, empty, 16), 'ExportError')
  fails(() => suite.ReceiveExportBase(enc, sk, empty, empty, 16), 'ExportError')
  assert.equal(state.contexts.size, 2)
  assert.equal(sender.seq, 0n)
  assert.equal(recipient.seq, 0n)
  failure.mock.restore()
  assert.deepEqual(recipient.Open(empty, sender.Seal(empty, empty)), empty)
})

for (const [method, action] of [
  ['_c2_hpke_keygen', ({ suite }) => suite.GenerateKeyPair()],
  ['_c2_hpke_ctx_new', ({ suite, pk }) => suite.SetupBaseS(pk, empty)],
  ['_c2_hpke_decap_key', ({ suite, enc, sk }) => suite.SetupBaseR(enc, sk, empty)],
  ['_malloc', ({ sender }) => sender.Seal(empty, new Uint8Array(8192))],
  ['_c2_hpke_seal', ({ sender }) => sender.Seal(empty, empty)],
  ['_OPENSSL_cleanse', ({ sender }) => sender.Export(empty, 32)],
  ['_EVP_PKEY_free', ({ suite, sk }) => suite.pk(sk)],
  ['_c2_hpke_ctx_free', ({ hpke }) => hpke.close()],
]) {
  test(`a trap during ${method} closes the instance and preserves the cause`, async (t) => {
    const {
      hpke,
      bridge: { native },
    } = await instrumented()
    t.after(hpke.close)
    const suite = hpke.suite()
    const [sk, pk] = suite.GenerateKeyPair()
    t.after(() => sk.fill(0))
    const [enc, sender] = suite.SetupBaseS(pk, empty)
    const recipient = suite.SetupBaseR(enc, sk, empty)
    const cause = new WebAssembly.RuntimeError('test trap')
    const trap = t.mock.method(native, method, () => {
      throw cause
    })
    assert.throws(
      () => action({ hpke, suite, sk, pk, enc, sender }),
      (error) => {
        assert.ok(error instanceof HpkeError)
        assert.equal(error.code, 'BackendError')
        assert.equal(error.cause, cause)
        return true
      },
    )
    assert.ok(hpke.closed && sender.closed && recipient.closed)
    assert.ok(native.HEAPU8.every((byte) => byte === 0))
    fails(() => hpke.suite(), 'Closed')
    fails(suite.GenerateKeyPair, 'Closed')
    fails(() => sender.Seal(empty, empty), 'Closed')
    fails(() => recipient.seq, 'Closed')
    recipient.close()
    hpke.close()
    assert.equal(trap.mock.callCount(), 1)
  })
}

test('a missing WASM heap is a backend failure even when copying input', async (t) => {
  const {
    hpke,
    bridge: { native },
  } = await instrumented()
  t.after(hpke.close)
  const suite = hpke.suite()
  const [sk, pk] = suite.GenerateKeyPair()
  t.after(() => sk.fill(0))
  const [, sender] = suite.SetupBaseS(pk, empty)
  native.HEAPU8 = undefined
  assert.throws(
    () => sender.Seal(empty, Uint8Array.of(1)),
    (error) =>
      error instanceof HpkeError &&
      error.code === 'BackendError' &&
      error.cause instanceof TypeError,
  )
  assert.ok(hpke.closed && sender.closed)
  fails(suite.GenerateKeyPair, 'Closed')
})

test('detaching input during staging leaves the instance usable', async (t) => {
  const {
    hpke,
    bridge: { native },
  } = await instrumented()
  t.after(hpke.close)
  const suite = hpke.suite()
  const input = new Uint8Array(32)
  const malloc = native._malloc
  t.mock.method(
    native,
    '_malloc',
    (size) => {
      structuredClone(input.buffer, { transfer: [input.buffer] })
      return malloc(size)
    },
    { times: 1 },
  )
  fails(() => suite.DeriveKeyPair(input), 'InvalidInput')
  const [sk] = suite.GenerateKeyPair()
  sk.fill(0)
})

test('a failed sequence read invalidates this instance even without a trap', async (t) => {
  const {
    hpke,
    bridge: { native },
  } = await instrumented()
  t.after(hpke.close)
  const suite = hpke.suite()
  const [sk, pk] = suite.GenerateKeyPair()
  t.after(() => sk.fill(0))
  const [, sender] = suite.SetupBaseS(pk, empty)
  t.mock.method(native, '_c2_hpke_sequence', () => 0)
  fails(() => sender.seq, 'BackendError')
  assert.ok(hpke.closed && sender.closed)
  fails(() => sender.seq, 'Closed')
})
