// SPDX-License-Identifier: Apache-2.0
import { Kem, Kdf, Aead } from '@works42/hpke'

export const rfcKdfs = [Kdf.HkdfSha256, Kdf.HkdfSha384, Kdf.HkdfSha512]
export const shakeKdfs = [Kdf.Shake128, Kdf.Shake256]
export const modeNames = ['Base', 'PSK', 'Auth', 'AuthPSK']
const dhKems = [Kem.P256, Kem.P384, Kem.P521, Kem.X25519, Kem.X448]
export const supportsAuth = (kem, kdf) => dhKems.includes(kem) && rfcKdfs.includes(kdf)

export function* suitesFor(kem) {
  for (const kdf of Object.values(Kdf)) {
    for (const aead of Object.values(Aead)) {
      yield { kem, kdf, aead }
    }
  }
}

export function* modesFor({ kem, kdf }) {
  for (const [mode, name] of modeNames.entries()) {
    if (mode & 2 && !supportsAuth(kem, kdf)) continue
    yield { mode, name }
  }
}

export function modeArgs(mode, psk, pskId, authKey) {
  return [...(mode & 1 ? [psk, pskId] : []), ...(mode & 2 ? [authKey] : [])]
}
