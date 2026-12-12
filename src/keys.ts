// SPDX-License-Identifier: Apache-2.0
import type { KemId, Bytes, KeyPair, HpkeCipherSuite } from './types.js'
import { kemProfiles, bytes, invalid } from './validation.js'
import type { WasmMemory } from './wasm.js'

export function createKeys(wasm: WasmMemory, kem: KemId) {
  const size = kemProfiles[kem]

  function keyBytes(value: unknown, privateKey: boolean): Uint8Array {
    wasm.assertOpen()
    const raw = bytes(value)
    const expected = privateKey ? size.privateKey : size.publicKey
    if (raw.length !== expected || (!privateKey && size.kind === 'nist' && raw[0] !== 4)) {
      invalid('Invalid HPKE key encoding')
    }
    return raw
  }

  /** The caller owns the imported EVP_PKEY and must free it. */
  function importPrivateKey(value: unknown): number {
    const raw = keyBytes(value, true)
    let key = 0
    wasm.call([raw], 0, ([pointer]) => {
      key = wasm.check(wasm.native._c2_hpke_key_import(kem, pointer, raw.length), 'InvalidKey')
    })
    return key
  }

  function exportKey(value: unknown, privateKey: boolean): Bytes {
    const key = importPrivateKey(value)
    const length = privateKey ? size.privateKey : size.publicKey
    try {
      return wasm.call([], length, (_, output) => {
        wasm.check(
          wasm.native._c2_hpke_key_export(kem, key, privateKey ? 1 : 0, output, length),
          'InvalidKey',
        )
      })
    } finally {
      wasm.native._EVP_PKEY_free(key)
    }
  }

  /** Consumes the key, including when export or copying fails. */
  function exportKeyPair(key: number): KeyPair {
    try {
      const output = wasm.call([], size.publicKey + size.privateKey, (_, pointer) => {
        wasm.check(
          wasm.native._c2_hpke_key_export(kem, key, 0, pointer, size.publicKey),
          'InvalidKey',
        )
        wasm.check(
          wasm.native._c2_hpke_key_export(kem, key, 1, pointer + size.publicKey, size.privateKey),
          'InvalidKey',
        )
      })
      try {
        return [output.slice(size.publicKey), output.slice(0, size.publicKey)]
      } finally {
        output.fill(0)
      }
    } finally {
      wasm.native._EVP_PKEY_free(key)
    }
  }

  function validatePublicKey(value: unknown): Bytes {
    const raw = keyBytes(value, false)
    wasm.call([raw], 0, ([pointer]) => {
      wasm.check(wasm.native._c2_hpke_public_validate(kem, pointer, raw.length), 'InvalidKey')
    })
    return new Uint8Array(raw)
  }

  const methods = {
    GenerateKeyPair() {
      return exportKeyPair(wasm.check(wasm.native._c2_hpke_keygen(kem), 'InvalidKey'))
    },
    DeriveKeyPair(ikm) {
      wasm.assertOpen()
      const input = bytes(ikm)
      let key = 0
      wasm.call([input], 0, ([pointer]) => {
        key = wasm.check(
          wasm.native._c2_hpke_derive(kem, pointer, input.length),
          'DeriveKeyPairError',
        )
      })
      return exportKeyPair(key)
    },
    SerializePublicKey(pkX) {
      return validatePublicKey(pkX)
    },
    DeserializePublicKey(pkXm) {
      return validatePublicKey(pkXm)
    },
    SerializePrivateKey(skX) {
      return exportKey(skX, true)
    },
    DeserializePrivateKey(skXm) {
      return exportKey(skXm, true)
    },
    pk(skX) {
      return exportKey(skX, false)
    },
  } satisfies Partial<HpkeCipherSuite>
  return { methods, keyBytes, importPrivateKey }
}

export type Keys = ReturnType<typeof createKeys>
