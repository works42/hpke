// SPDX-License-Identifier: Apache-2.0
// Test-only deterministic encapsulation. This file is excluded from the package.
import { createHpkeWithLoader } from '../../dist/hpke.js'
import createNative from '../../dist/wasm/hpke.mjs'

export function serializePrivateKey(kem, raw) {
  const key = Uint8Array.from(raw)
  if (kem === 32) {
    key[0] &= 248
    key[31] = (key[31] & 127) | 64
  } else if (kem === 33) {
    key[0] &= 252
    key[55] |= 128
  }
  return key
}

export async function createTestHpke(options = {}, instrument) {
  let native
  const hpke = await createHpkeWithLoader(
    {
      wasmUrl: new URL('../../dist/wasm/hpke.wasm', import.meta.url).href,
      load: async () => ({
        async default(settings) {
          native = await createNative(settings)
          instrument?.(native)
          return native
        },
      }),
    },
    options,
  )
  return {
    ...hpke,
    get closed() {
      return hpke.closed
    },
    suite(algorithms) {
      const suite = hpke.suite(algorithms)
      return {
        ...suite,
        withEphemeralIkm(ephemeralIkm, action) {
          const original = native._c2_hpke_encap
          native._c2_hpke_encap = (handle, ...args) => {
            const pointer = native._malloc(Math.max(1, ephemeralIkm.length))
            if (!pointer) throw new Error('Test IKM allocation failed')
            try {
              native.HEAPU8.set(ephemeralIkm, pointer)
              if (!native._c2_hpke_set_ikme(handle, pointer, ephemeralIkm.length))
                throw new Error('Test IKM injection failed')
              return original(handle, ...args)
            } finally {
              native._OPENSSL_cleanse(pointer, ephemeralIkm.length)
              native._free(pointer)
            }
          }
          try {
            return action()
          } finally {
            native._c2_hpke_encap = original
          }
        },
      }
    },
  }
}
