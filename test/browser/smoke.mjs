// SPDX-License-Identifier: Apache-2.0
import { suitesFor, modesFor, modeArgs } from '../support/configurations.mjs'
import { createHpke, HpkeError, Kem, Aead } from '@works42/hpke'
import { createHpke as createSlimHpke } from '@works42/hpke/slim'
import wasmUrl from '@works42/hpke/hpke.wasm?url'

const empty = new Uint8Array()

function checkRoundTrip(hpke) {
  const suite = hpke.suite()
  const [sk, pk] = suite.GenerateKeyPair()
  try {
    const [enc, ct] = suite.SealBase(pk, empty, empty, Uint8Array.of(42))
    try {
      suite.OpenBase(enc, sk, empty, Uint8Array.of(1), ct)
      throw new Error('Expected a decryption failure')
    } catch (error) {
      if (!(error instanceof HpkeError) || error.code !== 'OpenError') throw error
    }
    const pt = suite.OpenBase(enc, sk, empty, empty, ct)
    if (pt.length !== 1 || pt[0] !== 42) throw new Error('Default suite mismatch')
  } finally {
    sk.fill(0)
  }
}

export async function smoke(options) {
  const hpke = await createHpke(options)
  let records = 0
  try {
    if (hpke.suite().algorithms.kem !== Kem.MlKem768) throw new Error('Default KEM mismatch')
    checkRoundTrip(hpke)
    if (options === undefined) {
      const wasm = await WebAssembly.compileStreaming(fetch(wasmUrl))
      for (const source of [{ wasmUrl }, { wasm }]) {
        const slim = await createSlimHpke(source)
        try {
          checkRoundTrip(slim)
        } finally {
          slim.close()
        }
      }
    }
    for (const kem of Object.values(Kem)) {
      for (const algorithms of suitesFor(kem)) {
        const suite = hpke.suite(algorithms)
        records += checkSuite(suite)
      }
    }
  } finally {
    hpke.close()
  }
  return records
}

function checkSuite(suite) {
  let records = 0
  const { aead } = suite.algorithms
  const [skR, pkR] = suite.GenerateKeyPair()
  const [skS, pkS] = suite.GenerateKeyPair()
  try {
    for (const { mode, name } of modesFor(suite.algorithms)) {
      const psk = crypto.getRandomValues(new Uint8Array(32)),
        pskId = Uint8Array.of(0, 255, 0)
      const send = modeArgs(mode, psk, pskId, skS)
      const receive = modeArgs(mode, psk, pskId, pkS)
      const info = Uint8Array.of(9),
        aad = Uint8Array.of(8, 7)
      if (aead !== Aead.ExportOnly) {
        for (const pt of [Uint8Array.of(0, 1, 255), empty]) {
          const [enc, ct] = suite['Seal' + name](pkR, info, aad, pt, ...send)
          if (String(suite['Open' + name](enc, skR, info, aad, ct, ...receive)) !== String(pt))
            throw new Error('Plaintext mismatch')
        }
      }
      const label = new Uint8Array(32746)
      const [enc, exported] = suite['SendExport' + name](pkR, info, label, 32, ...send)
      const secret = suite['ReceiveExport' + name](enc, skR, info, label, 32, ...receive)
      if (String(secret) !== String(exported)) throw new Error('Export mismatch')
      // Exercise stateful RFC signatures as well as the single-shot operations.
      const [setupEnc, sender] = suite['Setup' + name + 'S'](pkR, info, ...send)
      const recipient = suite['Setup' + name + 'R'](setupEnc, skR, info, ...receive)
      try {
        if (
          aead !== Aead.ExportOnly &&
          recipient.Open(aad, sender.Seal(aad, Uint8Array.of(42)))[0] !== 42
        )
          throw new Error('Context mismatch')
        if (String(sender.Export(label, 32)) !== String(recipient.Export(label, 32)))
          throw new Error('Context export mismatch')
      } finally {
        sender.close()
        recipient.close()
      }
      secret.fill(0)
      exported.fill(0)
      psk.fill(0)
      records++
    }
  } finally {
    skR.fill(0)
    skS.fill(0)
  }
  return records
}
