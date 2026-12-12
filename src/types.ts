// SPDX-License-Identifier: Apache-2.0

/** Supported HPKE KEM identifiers (RFC 9180 §7.1 and draft-ietf-hpke-pq-05). */
export const Kem = Object.freeze({
  P256: 0x10,
  P384: 0x11,
  P521: 0x12,
  X25519: 0x20,
  X448: 0x21,
  MlKem512: 0x40,
  MlKem768: 0x41,
  MlKem1024: 0x42,
} as const)

/** Supported HPKE KDF identifiers (RFC 9180 §7.2 and draft-ietf-hpke-hpke-06). */
export const Kdf = Object.freeze({
  HkdfSha256: 1,
  HkdfSha384: 2,
  HkdfSha512: 3,
  Shake128: 0x10,
  Shake256: 0x11,
} as const)

/** Supported HPKE AEAD identifiers (RFC 9180 §7.3). */
export const Aead = Object.freeze({
  Aes128Gcm: 1,
  Aes256Gcm: 2,
  ChaCha20Poly1305: 3,
  ExportOnly: 0xffff,
} as const)

export type KemId = (typeof Kem)[keyof typeof Kem]
export type KdfId = (typeof Kdf)[keyof typeof Kdf]
export type AeadId = (typeof Aead)[keyof typeof Aead]

export type CipherSuite = Readonly<{ kem: KemId; kdf: KdfId; aead: AeadId }>

export const defaultCipherSuite: CipherSuite = Object.freeze({
  kem: Kem.MlKem768,
  kdf: Kdf.HkdfSha384,
  aead: Aead.Aes256Gcm,
})

export type Bytes = Uint8Array<ArrayBuffer>

/** RFC 9180 §4: private key first, then public key. Keys use standard raw byte encodings. */
export type KeyPair = [sk: Bytes, pk: Bytes]

/** Preloaded WASM bytes or compiled module accepted by `createHpke({ wasm })`. */
export type WasmInput = ArrayBufferView | ArrayBuffer | WebAssembly.Module

/** Options for loading and bounding the HPKE WebAssembly module. */
export type LoadOptions = {
  /** Custom Emscripten loader module URL. */
  loaderUrl?: string
  /** Custom `.wasm` binary URL (cannot be combined with `wasm`). */
  wasmUrl?: string
  /** Preloaded WASM bytes or compiled `WebAssembly.Module`. */
  wasm?: WasmInput
  /** Maximum plaintext bytes per Seal/Open operation. */
  maxPlaintextBytes?: number
  /** Maximum WASM linear memory in bytes (2 MiB to 2 GiB, in 64 KiB pages). */
  maxWasmMemoryBytes?: number
}

// Allow `using` when `ESNext.Disposable` / ES2025 is enabled without breaking ES2022 consumers.
type DisposableResource = typeof Symbol extends { readonly dispose: infer S extends symbol }
  ? { [K in S]: () => void }
  : {}

/** Closing a context releases native state; returned byte buffers remain caller-owned. */
export type Context = {
  /** Successful Seal/Open calls advance this counter; Export and failed Open calls do not. */
  readonly seq: bigint
  readonly closed: boolean
  /** RFC 9180 §5.3: derives caller-owned secret bytes without advancing seq. */
  Export(exporter_context: Uint8Array, L: number): Bytes
  /** Releases this context. Repeated calls are harmless. */
  close(): void
} & DisposableResource

/** RFC 9180 §5.2: sender contexts only encrypt. */
export type ContextS = Context & {
  Seal(aad: Uint8Array, pt: Uint8Array): Bytes
}

/** RFC 9180 §5.2: recipient contexts only decrypt. */
export type ContextR = Context & {
  Open(aad: Uint8Array, ct: Uint8Array): Bytes
}

/** RFC 9180 §§4–7: names, positional arguments and tuple order follow the RFC. */
export interface HpkeCipherSuite {
  readonly algorithms: CipherSuite

  GenerateKeyPair(): KeyPair
  DeriveKeyPair(ikm: Uint8Array): KeyPair
  SerializePublicKey(pkX: Uint8Array): Bytes
  DeserializePublicKey(pkXm: Uint8Array): Bytes
  SerializePrivateKey(skX: Uint8Array): Bytes
  DeserializePrivateKey(skXm: Uint8Array): Bytes
  pk(skX: Uint8Array): Bytes

  SetupBaseS(pkR: Uint8Array, info: Uint8Array): [enc: Bytes, ctx: ContextS]
  SetupBaseR(enc: Uint8Array, skR: Uint8Array, info: Uint8Array): ContextR
  SetupPSKS(
    pkR: Uint8Array,
    info: Uint8Array,
    psk: Uint8Array,
    psk_id: Uint8Array,
  ): [enc: Bytes, ctx: ContextS]
  SetupPSKR(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    psk: Uint8Array,
    psk_id: Uint8Array,
  ): ContextR
  SetupAuthS(pkR: Uint8Array, info: Uint8Array, skS: Uint8Array): [enc: Bytes, ctx: ContextS]
  SetupAuthR(enc: Uint8Array, skR: Uint8Array, info: Uint8Array, pkS: Uint8Array): ContextR
  SetupAuthPSKS(
    pkR: Uint8Array,
    info: Uint8Array,
    psk: Uint8Array,
    psk_id: Uint8Array,
    skS: Uint8Array,
  ): [enc: Bytes, ctx: ContextS]
  SetupAuthPSKR(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    psk: Uint8Array,
    psk_id: Uint8Array,
    pkS: Uint8Array,
  ): ContextR

  SealBase(
    pkR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    pt: Uint8Array,
  ): [enc: Bytes, ct: Bytes]
  SealPSK(
    pkR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    pt: Uint8Array,
    psk: Uint8Array,
    psk_id: Uint8Array,
  ): [enc: Bytes, ct: Bytes]
  SealAuth(
    pkR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    pt: Uint8Array,
    skS: Uint8Array,
  ): [enc: Bytes, ct: Bytes]
  SealAuthPSK(
    pkR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    pt: Uint8Array,
    psk: Uint8Array,
    psk_id: Uint8Array,
    skS: Uint8Array,
  ): [enc: Bytes, ct: Bytes]

  OpenBase(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    ct: Uint8Array,
  ): Bytes
  OpenPSK(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    ct: Uint8Array,
    psk: Uint8Array,
    psk_id: Uint8Array,
  ): Bytes
  OpenAuth(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    ct: Uint8Array,
    pkS: Uint8Array,
  ): Bytes
  OpenAuthPSK(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    ct: Uint8Array,
    psk: Uint8Array,
    psk_id: Uint8Array,
    pkS: Uint8Array,
  ): Bytes

  SendExportBase(
    pkR: Uint8Array,
    info: Uint8Array,
    exporter_context: Uint8Array,
    L: number,
  ): [enc: Bytes, exported: Bytes]
  SendExportPSK(
    pkR: Uint8Array,
    info: Uint8Array,
    exporter_context: Uint8Array,
    L: number,
    psk: Uint8Array,
    psk_id: Uint8Array,
  ): [enc: Bytes, exported: Bytes]
  SendExportAuth(
    pkR: Uint8Array,
    info: Uint8Array,
    exporter_context: Uint8Array,
    L: number,
    skS: Uint8Array,
  ): [enc: Bytes, exported: Bytes]
  SendExportAuthPSK(
    pkR: Uint8Array,
    info: Uint8Array,
    exporter_context: Uint8Array,
    L: number,
    psk: Uint8Array,
    psk_id: Uint8Array,
    skS: Uint8Array,
  ): [enc: Bytes, exported: Bytes]

  ReceiveExportBase(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    exporter_context: Uint8Array,
    L: number,
  ): Bytes
  ReceiveExportPSK(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    exporter_context: Uint8Array,
    L: number,
    psk: Uint8Array,
    psk_id: Uint8Array,
  ): Bytes
  ReceiveExportAuth(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    exporter_context: Uint8Array,
    L: number,
    pkS: Uint8Array,
  ): Bytes
  ReceiveExportAuthPSK(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    exporter_context: Uint8Array,
    L: number,
    psk: Uint8Array,
    psk_id: Uint8Array,
    pkS: Uint8Array,
  ): Bytes
}

/** Loaded HPKE WASM runtime instance. */
export type Hpke = {
  readonly closed: boolean
  suite(algorithms?: CipherSuite): HpkeCipherSuite
  /** Releases this instance and all of its contexts. Repeated calls are harmless. */
  close(): void
} & DisposableResource

/** Machine-readable error codes thrown on `HpkeError.code`. */
export type HpkeErrorCode =
  | 'InvalidInput'
  | 'InvalidKey'
  | 'DeriveKeyPairError'
  | 'EncapError'
  | 'DecapError'
  | 'SealError'
  | 'OpenError'
  | 'ExportError'
  | 'MessageLimitReachedError'
  | 'Closed'
  | 'UnsupportedOperation'
  | 'OutOfMemory'
  | 'LoadError'
  | 'BackendError'

export class HpkeError extends Error {
  constructor(
    readonly code: HpkeErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options)
    this.name = 'HpkeError'
  }
}
