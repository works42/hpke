// SPDX-License-Identifier: Apache-2.0
import type { KemId, Bytes, KeyPair, HpkeCipherSuite } from './types.js'
import { kemProfiles, bytes, invalid } from './validation.js'
import type { WasmMemory } from './wasm.js'

export function createKeys(wasm: WasmMemory, kem: KemId) {
  const size = kemProfiles[kem]

  function keyBytes(value: unknown, privateKey: boolean): Uint8Array {
    const name = privateKey ? 'Private key' : 'Public key'
    const raw = bytes(value, name)
    const expected = privateKey ? size.privateKey : size.publicKey
    if (raw.length !== expected) invalid(`${name} must be ${expected} bytes`)
    if (!privateKey && size.kind === 'nist' && raw[0] !== 4) {
      invalid('NIST public keys must use uncompressed point encoding')
    }
    return raw
  }

  /** Import a view checked by keyBytes. The caller owns the returned EVP_PKEY. */
  function importPrivateKey(raw: Uint8Array): number {
    let key = 0
    wasm.call([raw], 0, (native, [pointer]) => {
      key = wasm.check(native._c2_hpke_key_import(kem, pointer, raw.length), 'InvalidKey')
    })
    return key
  }

  function exportKey(value: unknown, privateKey: boolean): Bytes {
    wasm.assertOpen()
    const key = importPrivateKey(keyBytes(value, true))
    const length = privateKey ? size.privateKey : size.publicKey
    try {
      return wasm.call([], length, (native, _, output) => {
        wasm.check(
          native._c2_hpke_key_export(kem, key, privateKey ? 1 : 0, output, length),
          'InvalidKey',
        )
      })
    } finally {
      wasm.freeKey(key)
    }
  }

  /** Consumes the key, including when export or copying fails. */
  function exportKeyPair(
    key: number,
    code: 'GenerateKeyPairError' | 'DeriveKeyPairError',
  ): KeyPair {
    try {
      const output = wasm.call([], size.publicKey + size.privateKey, (native, _, pointer) => {
        wasm.check(native._c2_hpke_key_export(kem, key, 0, pointer, size.publicKey), code)
        wasm.check(
          native._c2_hpke_key_export(kem, key, 1, pointer + size.publicKey, size.privateKey),
          code,
        )
      })
      try {
        return [output.slice(size.publicKey), output.slice(0, size.publicKey)]
      } finally {
        output.fill(0)
      }
    } finally {
      wasm.freeKey(key)
    }
  }

  function validatePublicKey(value: unknown): Bytes {
    wasm.assertOpen()
    const raw = keyBytes(value, false)
    wasm.call([raw], 0, (native, [pointer]) => {
      wasm.check(native._c2_hpke_public_validate(kem, pointer, raw.length), 'InvalidKey')
    })
    return new Uint8Array(raw)
  }

  const methods = {
    GenerateKeyPair() {
      const key = wasm.run((native) =>
        wasm.check(native._c2_hpke_keygen(kem), 'GenerateKeyPairError'),
      )
      return exportKeyPair(key, 'GenerateKeyPairError')
    },
    DeriveKeyPair(ikm) {
      wasm.assertOpen()
      const input = bytes(ikm, 'ikm')
      let key = 0
      wasm.call([input], 0, (native, [pointer]) => {
        key = wasm.check(native._c2_hpke_derive(kem, pointer, input.length), 'DeriveKeyPairError')
      })
      return exportKeyPair(key, 'DeriveKeyPairError')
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
