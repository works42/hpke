// SPDX-License-Identifier: Apache-2.0
import { HpkeError, type Bytes, type CipherSuite } from './types.js'
import { bytes, invalid, kdfProfiles, kemProfiles } from './validation.js'
import type { WasmMemory } from './wasm.js'
import type { Keys } from './keys.js'

export const Mode = { Base: 0, Psk: 1, Auth: 2, AuthPsk: 3 } as const
type ModeId = (typeof Mode)[keyof typeof Mode]
export type ModeInput =
  | { mode: typeof Mode.Base }
  | { mode: typeof Mode.Psk; psk: unknown; pskId: unknown }
  | { mode: typeof Mode.Auth; auth: unknown }
  | { mode: typeof Mode.AuthPsk; psk: unknown; pskId: unknown; auth: unknown }
type ModeParameters = {
  mode: ModeId
  sending: boolean
  psk?: { key: Uint8Array; id: Uint8Array }
  auth?: Uint8Array
}

export function createSetup(wasm: WasmMemory, algorithms: CipherSuite, keys: Keys) {
  const { keyBytes, importPrivateKey } = keys
  const { kem, kdf, aead } = algorithms
  const size = kemProfiles[kem]
  const kdfProfile = kdfProfiles[kdf]

  function setupInfo(value: unknown): Uint8Array {
    const input = bytes(value, 'info')
    if (input.length > kdfProfile.maxSetupInput) invalid('HPKE info exceeds the KDF length limit')
    return input
  }

  function modeParameters(input: ModeInput, sending: boolean): ModeParameters {
    const authenticated = input.mode === Mode.Auth || input.mode === Mode.AuthPsk
    const preshared = input.mode === Mode.Psk || input.mode === Mode.AuthPsk
    if ((size.kind === 'mlkem' || kdfProfile.stages === 1) && authenticated) {
      throw new HpkeError('UnsupportedOperation', 'This suite supports only Base and PSK modes')
    }
    const parameters: ModeParameters = { mode: input.mode, sending }
    if (preshared) {
      const key = bytes(input.psk, 'psk')
      const id = bytes(input.pskId, 'psk_id')
      if (key.length < 32) invalid('psk must be at least 32 bytes')
      if (!id.length) invalid('psk_id must be nonempty')
      if (key.length > kdfProfile.maxSetupInput) invalid('psk exceeds the KDF length limit')
      if (id.length > kdfProfile.maxSetupInput) invalid('psk_id exceeds the KDF length limit')
      parameters.psk = { key, id }
    }
    // The sender supplies its private key, the recipient the sender's public key.
    if (authenticated) parameters.auth = keyBytes(input.auth, sending)
    return parameters
  }

  /** On success the caller owns a tracked handle; on failure nothing remains allocated. */
  function allocateContext(parameters: ModeParameters): number {
    const { sending } = parameters
    const handle = wasm.createContext(kem, kdf, aead, parameters.mode, sending ? 0 : 1)
    try {
      if (parameters.psk !== undefined) {
        const { key, id } = parameters.psk
        wasm.call([id, key], 0, (native, [rawId, rawKey]) => {
          wasm.check(
            native._c2_hpke_psk(handle, rawId, id.length, rawKey, key.length),
            'BackendError',
          )
        })
      }
      if (parameters.auth !== undefined) {
        if (sending) {
          const key = importPrivateKey(parameters.auth)
          try {
            // The native context retains its own reference to this key.
            wasm.run((native) =>
              wasm.check(native._c2_hpke_auth_key(handle, kem, key), 'InvalidKey'),
            )
          } finally {
            wasm.freeKey(key)
          }
        } else {
          const publicKey = parameters.auth
          wasm.call([publicKey], 0, (native, [pointer]) => {
            wasm.check(native._c2_hpke_auth_public(handle, pointer, publicKey.length), 'InvalidKey')
          })
        }
      }
      return handle
    } catch (error) {
      wasm.freeContext(handle)
      throw error
    }
  }

  function setupSender(
    pkR: unknown,
    infoRaw: unknown,
    mode: ModeInput,
  ): { enc: Bytes; handle: number } {
    const parameters = modeParameters(mode, true)
    const publicKey = keyBytes(pkR, false)
    const info = setupInfo(infoRaw)
    const handle = allocateContext(parameters)
    try {
      const enc = wasm.call([publicKey, info], size.enc, (native, [rawKey, rawInfo], output) => {
        wasm.check(
          native._c2_hpke_encap(
            handle,
            output,
            size.enc,
            rawKey,
            publicKey.length,
            rawInfo,
            info.length,
          ),
          'EncapError',
        )
      })
      return { enc, handle }
    } catch (error) {
      wasm.freeContext(handle)
      throw error
    }
  }

  function setupRecipient(
    encRaw: unknown,
    skR: unknown,
    infoRaw: unknown,
    mode: ModeInput,
  ): number {
    const parameters = modeParameters(mode, false)
    const privateKey = keyBytes(skR, true)
    const enc = bytes(encRaw, 'enc')
    const info = setupInfo(infoRaw)
    if (enc.length !== size.enc) invalid(`enc must be ${size.enc} bytes`)
    if (size.kind === 'nist' && enc[0] !== 4) {
      invalid('NIST encapsulations must use uncompressed point encoding')
    }
    const handle = allocateContext(parameters)
    try {
      const key = importPrivateKey(privateKey)
      try {
        wasm.call([enc, info], 0, (native, [rawEnc, rawInfo]) => {
          wasm.check(
            native._c2_hpke_decap_key(handle, kem, rawEnc, enc.length, key, rawInfo, info.length),
            'DecapError',
          )
        })
      } finally {
        wasm.freeKey(key)
      }
      return handle
    } catch (error) {
      wasm.freeContext(handle)
      throw error
    }
  }

  return { setupSender, setupRecipient }
}
