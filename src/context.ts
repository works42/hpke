// SPDX-License-Identifier: Apache-2.0
import {
  Aead,
  HpkeError,
  type Bytes,
  type CipherSuite,
  type Context,
  type ContextR,
  type ContextS,
} from './types.js'
import { bytes, integer, invalid, kdfProfiles, maxNativeLength, tagSize } from './validation.js'
import type { WasmMemory } from './wasm.js'
import type { Keys } from './keys.js'
import { createSetup, type ModeInput } from './setup.js'

export function createOperations(
  wasm: WasmMemory,
  algorithms: CipherSuite,
  keys: Keys,
  maxPlaintextBytes?: number,
) {
  const { setupSender, setupRecipient } = createSetup(wasm, algorithms, keys)
  const { kdf, aead } = algorithms
  const kdfProfile = kdfProfiles[kdf]
  const maxExport = kdfProfile.maxExport

  function exportContext(value: unknown): Uint8Array {
    const input = bytes(value, 'exporter_context')
    if (input.length > kdfProfile.maxExporterContext) {
      invalid('HPKE exporter_context exceeds the OpenSSL KDF length limit')
    }
    return input
  }

  function messageSize(input: Uint8Array, sending: boolean): number {
    if (aead === Aead.ExportOnly) {
      throw new HpkeError('UnsupportedOperation', 'Export-only suites cannot encrypt or decrypt')
    }
    const plaintextSize = input.length - (sending ? 0 : tagSize)
    if (plaintextSize < 0) invalid(`Ciphertext must include a ${tagSize}-byte authentication tag`)
    if (plaintextSize + tagSize > maxNativeLength)
      invalid('Ciphertext exceeds the native length limit')
    if (maxPlaintextBytes !== undefined && plaintextSize > maxPlaintextBytes) {
      invalid('Plaintext exceeds maxPlaintextBytes')
    }
    return plaintextSize + (sending ? tagSize : 0)
  }

  function crypt(
    handle: number,
    input: Uint8Array,
    aad: Uint8Array,
    sending: boolean,
    outputSize: number,
  ): Bytes {
    return wasm.call([input, aad], outputSize, (native, [rawInput, rawAad], output) => {
      const result = sending
        ? native._c2_hpke_seal(
            handle,
            output,
            outputSize,
            rawInput,
            input.length,
            rawAad,
            aad.length,
          )
        : native._c2_hpke_open(
            handle,
            output,
            outputSize,
            rawInput,
            input.length,
            rawAad,
            aad.length,
          )
      if (result === -2) throw new HpkeError('MessageLimitReachedError')
      if (result === -1) throw wasm.error(sending ? 'SealError' : 'OpenError')
      if (result !== outputSize) throw new HpkeError('BackendError')
    })
  }

  function exportSecret(handle: number, label: Uint8Array, length: number): Bytes {
    return wasm.call([label], length, (native, [rawLabel], output) => {
      wasm.check(
        native._c2_hpke_export(handle, output, length, rawLabel, label.length),
        'ExportError',
      )
    })
  }

  function wrapContext(handle: number, sending: true): ContextS
  function wrapContext(handle: number, sending: false): ContextR
  function wrapContext(handle: number, sending: boolean): ContextS | ContextR {
    let disposed = false
    const closed = () => disposed || wasm.closed

    function close(): void {
      if (disposed) return
      // Remember disposal independently of native handles, which can be reused.
      disposed = true
      if (!wasm.closed) wasm.freeContext(handle)
    }

    function assertContext(): void {
      if (closed()) throw new HpkeError('Closed', 'HPKE context is closed')
    }

    const common: Context = {
      get closed() {
        return closed()
      },
      get seq() {
        assertContext()
        const raw = wasm.call([], 8, (native, _, output) => {
          wasm.check(native._c2_hpke_sequence(handle, output), 'BackendError')
        })
        return new DataView(raw.buffer).getBigUint64(0)
      },
      Export(label, length) {
        assertContext()
        const value = exportContext(label)
        const count = integer(length, maxExport, 'Export length')
        return exportSecret(handle, value, count)
      },
      close,
      [Symbol.dispose]: close,
    }

    function message(additional: Uint8Array, value: Uint8Array): Bytes {
      assertContext()
      const input = bytes(value, sending ? 'pt' : 'ct')
      const aad = bytes(additional, 'aad')
      const outputSize = messageSize(input, sending)
      try {
        return crypt(handle, input, aad, sending, outputSize)
      } catch (error) {
        // A failed seal must not make the same nonce available for another message.
        if (error instanceof HpkeError && error.code === 'SealError') close()
        throw error
      }
    }

    // Object.assign preserves the live getters on common; spreading it would snapshot them.
    if (sending) return Object.freeze(Object.assign(common, { Seal: message }))
    return Object.freeze(Object.assign(common, { Open: message }))
  }

  function createSenderContext(
    pkR: Uint8Array,
    info: Uint8Array,
    mode: ModeInput,
  ): [Bytes, ContextS] {
    wasm.assertOpen()
    const { enc, handle } = setupSender(pkR, info, mode)
    try {
      return [enc, wrapContext(handle, true)]
    } catch (error) {
      wasm.freeContext(handle)
      throw error
    }
  }

  function createRecipientContext(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    mode: ModeInput,
  ): ContextR {
    wasm.assertOpen()
    const handle = setupRecipient(enc, skR, info, mode)
    try {
      return wrapContext(handle, false)
    } catch (error) {
      wasm.freeContext(handle)
      throw error
    }
  }

  // Single-shot operations own their temporary context for both success and failure.
  function seal(
    pkR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    pt: Uint8Array,
    mode: ModeInput,
  ): [Bytes, Bytes] {
    wasm.assertOpen()
    const plaintext = bytes(pt, 'pt')
    const additional = bytes(aad, 'aad')
    const outputSize = messageSize(plaintext, true)
    const { enc, handle } = setupSender(pkR, info, mode)
    try {
      return [enc, crypt(handle, plaintext, additional, true, outputSize)]
    } finally {
      wasm.freeContext(handle)
    }
  }

  function open(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    aad: Uint8Array,
    ct: Uint8Array,
    mode: ModeInput,
  ): Bytes {
    wasm.assertOpen()
    const ciphertext = bytes(ct, 'ct')
    const additional = bytes(aad, 'aad')
    const outputSize = messageSize(ciphertext, false)
    const handle = setupRecipient(enc, skR, info, mode)
    try {
      return crypt(handle, ciphertext, additional, false, outputSize)
    } finally {
      wasm.freeContext(handle)
    }
  }

  function sendExport(
    pkR: Uint8Array,
    info: Uint8Array,
    exporterContext: Uint8Array,
    length: number,
    mode: ModeInput,
  ): [Bytes, Bytes] {
    wasm.assertOpen()
    const label = exportContext(exporterContext)
    const count = integer(length, maxExport, 'Export length')
    const { enc, handle } = setupSender(pkR, info, mode)
    try {
      return [enc, exportSecret(handle, label, count)]
    } finally {
      wasm.freeContext(handle)
    }
  }

  function receiveExport(
    enc: Uint8Array,
    skR: Uint8Array,
    info: Uint8Array,
    exporterContext: Uint8Array,
    length: number,
    mode: ModeInput,
  ): Bytes {
    wasm.assertOpen()
    const label = exportContext(exporterContext)
    const count = integer(length, maxExport, 'Export length')
    const handle = setupRecipient(enc, skR, info, mode)
    try {
      return exportSecret(handle, label, count)
    } finally {
      wasm.freeContext(handle)
    }
  }

  return { createSenderContext, createRecipientContext, seal, open, sendExport, receiveExport }
}
