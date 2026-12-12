// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { readFile } from 'node:fs/promises'
import { createHpke, Kem, Kdf, Aead } from '../dist/index.js'
import { createTestHpke, serializePrivateKey } from './support/deterministic.mjs'
import {
  bytes,
  equal,
  fails,
  vectors,
  vectorKeys,
  modeArgs,
  maxExport,
  suitesFor,
  modesFor,
} from './support/helpers.mjs'

function checkVectors(hpke, data) {
  for (const v of data) {
    const suite = hpke.suite({ kem: v.kem_id, kdf: v.kdf_id, aead: v.aead_id })
    const keys = vectorKeys(suite, v)
    let sender, recipient
    try {
      for (const role of ['R', ...(v.pkEm ? ['E'] : []), ...(v.mode & 2 ? ['S'] : [])]) {
        const derived = suite.DeriveKeyPair(bytes(v[`ikm${role}`]))
        try {
          equal(derived[1], bytes(v[`pk${role}m`]))
          equal(derived[0], serializePrivateKey(v.kem_id, bytes(v[`sk${role}m`])))
        } finally {
          derived[0].fill(0)
        }
      }
      const [enc, ctxS] = suite.withEphemeralIkm(keys.ikmE, () =>
        suite['Setup' + keys.name + 'S'](keys.pkR, keys.info, ...keys.sendArgs),
      )
      sender = ctxS
      equal(enc, keys.enc)
      recipient = suite['Setup' + keys.name + 'R'](enc, keys.skR, keys.info, ...keys.receiveArgs)
      for (const record of v.encryptions ?? []) {
        const ct = sender.Seal(bytes(record.aad), bytes(record.pt))
        equal(ct, bytes(record.ct))
        equal(recipient.Open(bytes(record.aad), ct), bytes(record.pt))
      }
      // RFC §6 positional APIs must independently reproduce sequence-zero vectors.
      const first = v.encryptions?.[0]
      if (first) {
        const [oneEnc, ct] = suite.withEphemeralIkm(keys.ikmE, () =>
          suite['Seal' + keys.name](
            keys.pkR,
            keys.info,
            bytes(first.aad),
            bytes(first.pt),
            ...keys.sendArgs,
          ),
        )
        equal(oneEnc, keys.enc)
        equal(ct, bytes(first.ct))
        equal(
          suite['Open' + keys.name](
            oneEnc,
            keys.skR,
            keys.info,
            bytes(first.aad),
            ct,
            ...keys.receiveArgs,
          ),
          bytes(first.pt),
        )
      }
      for (const item of v.exports) {
        const label = bytes(item.exporter_context)
        const expected = bytes(item.exported_value)
        equal(sender.Export(label, item.L), expected)
        equal(recipient.Export(label, item.L), expected)
        const [exportEnc, exported] = suite.withEphemeralIkm(keys.ikmE, () =>
          suite['SendExport' + keys.name](keys.pkR, keys.info, label, item.L, ...keys.sendArgs),
        )
        equal(exportEnc, keys.enc)
        equal(exported, expected)
        equal(
          suite['ReceiveExport' + keys.name](
            exportEnc,
            keys.skR,
            keys.info,
            label,
            item.L,
            ...keys.receiveArgs,
          ),
          expected,
        )
      }
    } catch (cause) {
      throw new Error(`Vector ${v.kem_id}/${v.kdf_id}/${v.aead_id}/${v.mode ?? 0}`, { cause })
    } finally {
      sender?.close()
      recipient?.close()
      keys.close()
    }
  }
}

test('128 pinned RFC vectors and five supported PQ draft vectors: keys, records and exports', async () => {
  const hpke = await createTestHpke()
  try {
    checkVectors(hpke, await vectors())
    const pq = JSON.parse(
      await readFile(new URL('./fixtures/hpke-pq-05.json', import.meta.url), 'utf8'),
    )
    assert.equal(pq.vectors.length, 5)
    checkVectors(hpke, pq.vectors)
  } finally {
    hpke.close()
  }
})

function checkMessages({ suite, name, pkR, skR, info, sendArgs, receiveArgs }, sender, recipient) {
  const empty = new Uint8Array()
  const { aead } = suite.algorithms
  if (aead !== Aead.ExportOnly) {
    for (const plaintext of [empty, Uint8Array.of(1, 2, 3), empty]) {
      const aad = Uint8Array.of(0, 9)
      equal(recipient.Open(aad, sender.Seal(aad, plaintext)), plaintext)
      const [oneEnc, ct] = suite['Seal' + name](pkR, info, aad, plaintext, ...sendArgs)
      equal(suite['Open' + name](oneEnc, skR, info, aad, ct, ...receiveArgs), plaintext)
    }
    assert.equal(sender.seq, 3n)
    assert.equal(recipient.seq, 3n)
  } else {
    assert.throws(() => sender.Seal(empty, empty), { code: 'UnsupportedOperation' })
    assert.throws(() => recipient.Open(empty, new Uint8Array(16)), {
      code: 'UnsupportedOperation',
    })
  }
}

function checkExports({ suite, name, pkR, skR, info, sendArgs, receiveArgs }, sender, recipient) {
  const { kdf } = suite.algorithms
  for (const length of [0, 32, maxExport(kdf)]) {
    const label = new Uint8Array(80)
    equal(sender.Export(label, length), recipient.Export(label, length))
    const [exportEnc, exported] = suite['SendExport' + name](pkR, info, label, length, ...sendArgs)
    equal(
      suite['ReceiveExport' + name](exportEnc, skR, info, label, length, ...receiveArgs),
      exported,
    )
  }
  fails(() => sender.Export(new Uint8Array(), maxExport(kdf) + 1), 'InvalidInput')
}

function checkConfiguration(config) {
  const { suite, name, pkR, skR, info, sendArgs, receiveArgs } = config
  const [enc, sender] = suite['Setup' + name + 'S'](pkR, info, ...sendArgs)

  try {
    const recipient = suite['Setup' + name + 'R'](enc, skR, info, ...receiveArgs)
    try {
      checkMessages(config, sender, recipient)
      checkExports(config, sender, recipient)
    } finally {
      recipient.close()
    }
  } finally {
    sender.close()
  }
}

test('all 440 suite/mode configurations, single-shot/context messages and full-length exports', async () => {
  const hpke = await createHpke()
  const info = Uint8Array.of(0, 1),
    psk = new Uint8Array(32).fill(7),
    pskId = Uint8Array.of(0, 255, 0, 1)
  let count = 0
  try {
    for (const kem of Object.values(Kem)) {
      const keySuite = hpke.suite({ kem, kdf: Kdf.HkdfSha256, aead: Aead.Aes128Gcm })
      const [skR, pkR] = keySuite.GenerateKeyPair()
      const [skS, pkS] = keySuite.GenerateKeyPair()
      try {
        for (const algorithms of suitesFor(kem)) {
          const suite = hpke.suite(algorithms)
          for (const { mode, name } of modesFor(algorithms)) {
            const sendArgs = modeArgs(mode, psk, pskId, skS)
            const receiveArgs = modeArgs(mode, psk, pskId, pkS)

            try {
              checkConfiguration({ suite, name, pkR, skR, info, sendArgs, receiveArgs })
            } catch (cause) {
              throw new Error(`Suite ${JSON.stringify(algorithms)} mode ${name}`, { cause })
            }
            count++
          }
        }
      } finally {
        skR.fill(0)
        skS.fill(0)
      }
    }
    assert.equal(count, 440)
  } finally {
    psk.fill(0)
    hpke.close()
  }
})
