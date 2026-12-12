// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { securityInput } from './security-inputs.mjs'
import { HpkeError } from '../../dist/index.js'

import { shakeKdfs, modeNames, modeArgs } from './configurations.mjs'
export * from './configurations.mjs'
export const maxExport = (kdf) =>
  shakeKdfs.includes(kdf) ? 65535 : 255 * { 1: 32, 2: 48, 3: 64 }[kdf]
export const bytes = (hex) => Uint8Array.from(Buffer.from(hex, 'hex'))
export const equal = (actual, expected) =>
  assert.deepEqual(Buffer.from(actual), Buffer.from(expected))
export const fails = (action, code) =>
  assert.throws(action, (error) => error instanceof HpkeError && error.code === code)

const rfcVectors = {
  url: 'https://raw.githubusercontent.com/cfrg/draft-irtf-cfrg-hpke/5f503c564da00b0687b3de75f1dfbdfc4079ad31/test-vectors.json',
  sha256: '61fc662f01996cd06d713dacf5e133167bd309a1f329442d53f1e21a47b3ede6',
}

export async function vectors() {
  const parsed = await securityInput('test-vectors.json', rfcVectors, process.env.HPKE_TEST_VECTORS)
  assert.equal(parsed.length, 128)
  return parsed
}

export function vectorKeys(suite, vector) {
  const mode = vector.mode ?? 0
  const skR = suite.DeserializePrivateKey(bytes(vector.skRm))
  const pkR = suite.pk(skR)
  const skS = mode & 2 ? suite.DeserializePrivateKey(bytes(vector.skSm)) : undefined
  const pkS = skS ? suite.pk(skS) : undefined
  const psk = mode & 1 ? bytes(vector.psk) : undefined
  const pskId = mode & 1 ? bytes(vector.psk_id) : undefined
  return {
    mode,
    name: modeNames[mode],
    skR,
    pkR,
    skS,
    pkS,
    info: bytes(vector.info),
    enc: bytes(vector.enc),
    ikmE: bytes(vector.ikmE),
    sendArgs: modeArgs(mode, psk, pskId, skS),
    receiveArgs: modeArgs(mode, psk, pskId, pkS),
    close() {
      skR.fill(0)
      skS?.fill(0)
    },
  }
}
