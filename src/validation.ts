// SPDX-License-Identifier: Apache-2.0
import {
  Aead,
  HpkeError,
  Kdf,
  Kem,
  defaultCipherSuite,
  type CipherSuite,
  type LoadOptions,
  type WasmInput,
} from './types.js'

export const tagSize = 16
export const initialMemory = 2 * 1024 * 1024
export const memoryPage = 65536
export const maxNativeLength = 0x7fffffff
export const kemProfiles = {
  [Kem.P256]: { kind: 'nist', privateKey: 32, publicKey: 65, enc: 65 },
  [Kem.P384]: { kind: 'nist', privateKey: 48, publicKey: 97, enc: 97 },
  [Kem.P521]: { kind: 'nist', privateKey: 66, publicKey: 133, enc: 133 },
  [Kem.X25519]: { kind: 'ecx', privateKey: 32, publicKey: 32, enc: 32 },
  [Kem.X448]: { kind: 'ecx', privateKey: 56, publicKey: 56, enc: 56 },
  [Kem.MlKem512]: { kind: 'mlkem', privateKey: 64, publicKey: 800, enc: 768 },
  [Kem.MlKem768]: { kind: 'mlkem', privateKey: 64, publicKey: 1184, enc: 1088 },
  [Kem.MlKem1024]: { kind: 'mlkem', privateKey: 64, publicKey: 1568, enc: 1568 },
} as const

// EVP_KDF HKDF accepts at most 32768 bytes of info. HPKE's exporter
// encoding consumes 22 bytes before the caller's exporter_context.
function hkdfProfile(hashSize: number) {
  return {
    stages: 2,
    maxExport: 255 * hashSize,
    maxSetupInput: maxNativeLength,
    maxExporterContext: 32768 - 22,
  } as const
}

const shakeProfile = {
  stages: 1,
  maxExport: 65535,
  maxSetupInput: 65535,
  maxExporterContext: maxNativeLength,
} as const

export const kdfProfiles = {
  [Kdf.HkdfSha256]: hkdfProfile(32),
  [Kdf.HkdfSha384]: hkdfProfile(48),
  [Kdf.HkdfSha512]: hkdfProfile(64),
  [Kdf.Shake128]: shakeProfile,
  [Kdf.Shake256]: shakeProfile,
} as const

export function invalid(message: string): never {
  throw new HpkeError('InvalidInput', message)
}

function object(value: unknown, fields: readonly string[]): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    invalid('Expected HPKE options')
  }

  for (const field of Object.keys(value)) {
    if (!fields.includes(field)) invalid(`Unknown HPKE field: ${field}`)
  }

  return value as Record<string, unknown>
}

export function integer(value: unknown, max: number): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0 || value > max) {
    invalid('Invalid HPKE length')
  }

  return value
}

const prototype = Object.getPrototypeOf(Uint8Array.prototype)
const tag = Object.getOwnPropertyDescriptor(prototype, Symbol.toStringTag)!.get!
const buffer = Object.getOwnPropertyDescriptor(prototype, 'buffer')!.get!
const offset = Object.getOwnPropertyDescriptor(prototype, 'byteOffset')!.get!
const length = Object.getOwnPropertyDescriptor(prototype, 'length')!.get!
const values = Uint8Array.prototype.values

/** A fixed view preserves the caller's exact range without a JS copy. */
export function bytes(value: unknown): Uint8Array {
  // Intrinsic getters accept cross-realm views without trusting overridden properties.
  if (tag.call(value) !== 'Uint8Array') invalid('Expected an accessible Uint8Array')
  try {
    if (length.call(value) === 0) values.call(value)
    const view = new Uint8Array(buffer.call(value), offset.call(value), length.call(value))
    if (view.length > maxNativeLength) invalid('HPKE input exceeds the native length limit')
    return view
  } catch (error) {
    if (error instanceof HpkeError) throw error
    invalid('HPKE input is no longer accessible')
  }
}

export function suiteConfig(value: unknown): CipherSuite {
  if (value === undefined) return defaultCipherSuite
  const input = object(value, ['kem', 'kdf', 'aead'])
  const kem = input.kem
  const kdf = input.kdf
  const aead = input.aead
  if (
    typeof kem !== 'number' ||
    !Object.hasOwn(kemProfiles, kem) ||
    typeof kdf !== 'number' ||
    !Object.hasOwn(kdfProfiles, kdf) ||
    !Object.values<number>(Aead).includes(aead as number)
  ) {
    invalid('Provide a complete supported KEM/KDF/AEAD suite')
  }

  return Object.freeze({ kem, kdf, aead }) as CipherSuite
}

const moduleTag = Object.prototype.toString

function wasmSource(value: unknown): WasmInput {
  if (
    value instanceof WebAssembly.Module ||
    moduleTag.call(value) === '[object WebAssembly.Module]'
  ) {
    return value as WebAssembly.Module
  }
  try {
    if (value instanceof ArrayBuffer || moduleTag.call(value) === '[object ArrayBuffer]') {
      const copy = new Uint8Array(value as ArrayBuffer).slice()
      if (!copy.length) invalid('HPKE WASM binary cannot be empty')
      return copy
    }
    if (ArrayBuffer.isView(value)) {
      const copy = new Uint8Array(value.buffer, value.byteOffset, value.byteLength).slice()
      if (!copy.length) invalid('HPKE WASM binary cannot be empty')
      return copy
    }
  } catch (error) {
    if (error instanceof HpkeError) throw error
    invalid('HPKE WASM binary is no longer accessible')
  }
  invalid('Expected a WebAssembly.Module or non-empty BufferSource')
}

export function loadConfig(value: unknown): LoadOptions {
  const input = object(value, [
    'loaderUrl',
    'wasmUrl',
    'wasm',
    'maxPlaintextBytes',
    'maxWasmMemoryBytes',
  ])
  const result: LoadOptions = {}
  for (const key of ['loaderUrl', 'wasmUrl'] as const) {
    const url = input[key]
    if (url === undefined) continue
    if (typeof url !== 'string' || !url.length) invalid('Invalid HPKE artifact URL')
    result[key] = url
  }

  const wasm = input.wasm
  if (wasm !== undefined) {
    if (result.wasmUrl !== undefined) invalid('Provide either wasm or wasmUrl, not both')
    result.wasm = wasmSource(wasm)
  }

  const maxPlaintext = input.maxPlaintextBytes
  const maxWasm = input.maxWasmMemoryBytes
  if (maxPlaintext !== undefined) {
    result.maxPlaintextBytes = integer(maxPlaintext, Number.MAX_SAFE_INTEGER)
  }

  if (maxWasm !== undefined) {
    const size = integer(maxWasm, 2 ** 31)
    if (size < initialMemory || size % memoryPage) {
      invalid('WASM memory must be 2 MiB to 2 GiB in 64 KiB pages')
    }
    result.maxWasmMemoryBytes = size
  }

  return result
}
