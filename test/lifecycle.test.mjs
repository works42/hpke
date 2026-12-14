// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createHpke, Kem, Kdf, Aead } from '../dist/index.js'
import { equal, fails, modeArgs, modeNames } from './support/helpers.mjs'

const empty = new Uint8Array()

test('failed record authentication preserves sequence and permits correct retries', async () => {
  const hpke = await createHpke()
  try {
    for (const aead of [Aead.Aes128Gcm, Aead.Aes256Gcm, Aead.ChaCha20Poly1305]) {
      const suite = hpke.suite({ kem: Kem.X25519, kdf: Kdf.HkdfSha256, aead })
      const [sk, pk] = suite.GenerateKeyPair()
      const [enc, sender] = suite.SetupBaseS(pk, empty)
      const recipient = suite.SetupBaseR(enc, sk, empty)
      for (const plaintext of [empty, Uint8Array.of(1, 2)]) {
        const ct = sender.Seal(empty, plaintext),
          changed = ct.slice()
        changed[changed.length - 1] ^= 1
        const sequence = recipient.seq
        fails(() => recipient.Open(empty, changed), 'OpenError')
        assert.equal(recipient.seq, sequence)
        equal(recipient.Open(empty, ct), plaintext)
        fails(() => recipient.Open(empty, ct), 'OpenError')
        assert.equal(recipient.seq, sequence + 1n)
      }
      sender.close()
      recipient.close()
      sk.fill(0)
    }
  } finally {
    hpke.close()
  }
})

test('wrong PSK, identity, info, encapsulation and AAD fail without releasing plaintext', async () => {
  const hpke = await createHpke()
  try {
    const suite = hpke.suite({ kem: Kem.X25519, kdf: Kdf.HkdfSha256, aead: Aead.Aes256Gcm })
    const [skR, pkR] = suite.GenerateKeyPair(),
      [skS, pkS] = suite.GenerateKeyPair(),
      [wrongSk, wrongPk] = suite.GenerateKeyPair()
    const psk = new Uint8Array(32).fill(7),
      pskId = Uint8Array.of(0, 255, 0, 1)
    const info = Uint8Array.of(1),
      aad = Uint8Array.of(5),
      plaintext = Uint8Array.of(9)
    try {
      for (const [mode, name] of modeNames.entries()) {
        const sendTail = modeArgs(mode, psk, pskId, skS)
        const receiveTail = modeArgs(mode, psk, pskId, pkS)
        const [enc, ct] = suite['Seal' + name](pkR, info, aad, plaintext, ...sendTail)
        fails(
          () => suite['Open' + name](enc, skR, Uint8Array.of(2), aad, ct, ...receiveTail),
          'OpenError',
        )
        fails(
          () => suite['Open' + name](enc, skR, info, Uint8Array.of(6), ct, ...receiveTail),
          'OpenError',
        )
        fails(() => suite['Open' + name](enc, wrongSk, info, aad, ct, ...receiveTail), 'OpenError')
        fails(
          () => suite['Open' + name](new Uint8Array(32), skR, info, aad, ct, ...receiveTail),
          'DecapError',
        )
        if (mode & 1) {
          fails(
            () =>
              suite['Open' + name](
                enc,
                skR,
                info,
                aad,
                ct,
                ...modeArgs(mode, new Uint8Array(32).fill(8), pskId, pkS),
              ),
            'OpenError',
          )
          fails(
            () =>
              suite['Open' + name](
                enc,
                skR,
                info,
                aad,
                ct,
                ...modeArgs(mode, psk, Uint8Array.of(2), pkS),
              ),
            'OpenError',
          )
        }
        if (mode & 2) {
          fails(
            () =>
              suite['Open' + name](enc, skR, info, aad, ct, ...modeArgs(mode, psk, pskId, wrongPk)),
            'OpenError',
          )
        }
        equal(suite['Open' + name](enc, skR, info, aad, ct, ...receiveTail), plaintext)
      }
    } finally {
      skR.fill(0)
      skS.fill(0)
      wrongSk.fill(0)
      psk.fill(0)
    }
  } finally {
    hpke.close()
  }
})

test('operations and close are synchronous; closed contexts stay closed when native handles are reused', async () => {
  const hpke = await createHpke(),
    suite = hpke.suite(),
    [sk, pk] = suite.GenerateKeyPair()
  try {
    const [enc, sender] = suite.SetupBaseS(pk, empty)
    const receiver = suite.SetupBaseR(enc, sk, empty)
    const plaintext = Uint8Array.of(42),
      ciphertext = sender.Seal(empty, plaintext)
    assert.ok(ciphertext instanceof Uint8Array)
    assert.equal(sender.seq, 1n)
    plaintext.fill(0)
    equal(receiver.Open(empty, ciphertext), Uint8Array.of(42))
    assert.equal(sender.close(), undefined)
    assert.equal(sender.closed, true)
    const [, fresh] = suite.SetupBaseS(pk, empty)
    fails(() => sender.Seal(empty, empty), 'Closed')
    sender.close()
    assert.equal(fresh.Seal(empty, Uint8Array.of(1)).length, 17)
    assert.equal(hpke.close(), undefined)
    assert.equal(receiver.closed, true)
    assert.equal(fresh.closed, true)
    fails(() => receiver.Export(empty, 32), 'Closed')
    fails(() => receiver.Export(empty, -1), 'Closed')
    fails(() => receiver.Open(empty, empty), 'Closed')
    fails(() => suite.GenerateKeyPair(), 'Closed')
    fails(() => suite.pk(empty), 'Closed')
    fails(() => suite.DeserializePublicKey(empty), 'Closed')
    fails(() => suite.SealBase(empty, empty, empty, empty), 'Closed')
    fails(() => suite.SetupBaseS(empty, empty), 'Closed')
    fails(() => suite.SendExportBase(empty, empty, empty, -1), 'Closed')
    fails(() => suite.ReceiveExportBase(empty, empty, empty, empty, -1), 'Closed')
    receiver.close()
    fresh.close()
    hpke.close()
  } finally {
    sk.fill(0)
    hpke.close()
  }
})

test('established Auth contexts remain usable after caller erases the original private bytes', async () => {
  const hpke = await createHpke()
  const suite = hpke.suite({ kem: Kem.X25519, kdf: Kdf.HkdfSha256, aead: Aead.Aes256Gcm })
  const [skR, pkR] = suite.GenerateKeyPair(),
    [skS, pkS] = suite.GenerateKeyPair()
  try {
    const [enc, sender] = suite.SetupAuthS(pkR, empty, skS)
    const recipient = suite.SetupAuthR(enc, skR, empty, pkS)
    skR.fill(0)
    skS.fill(0)
    equal(recipient.Open(empty, sender.Seal(empty, Uint8Array.of(42))), Uint8Array.of(42))
  } finally {
    skR.fill(0)
    skS.fill(0)
    hpke.close()
  }
})

test('Symbol.dispose releases instance and context resources idempotently', async () => {
  const hpke = await createHpke(),
    suite = hpke.suite(),
    [sk, pk] = suite.GenerateKeyPair()
  try {
    const [, context] = suite.SetupBaseS(pk, empty)
    context[Symbol.dispose]()
    context[Symbol.dispose]()
    assert.equal(context.closed, true)
    fails(() => context.Seal(empty, empty), 'Closed')
    hpke[Symbol.dispose]()
    hpke[Symbol.dispose]()
    assert.equal(hpke.closed, true)
    fails(() => suite.GenerateKeyPair(), 'Closed')
  } finally {
    sk.fill(0)
    hpke.close()
  }
})
