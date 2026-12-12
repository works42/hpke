// SPDX-License-Identifier: Apache-2.0
import type { CipherSuite, HpkeCipherSuite } from './types.js'
import type { WasmMemory } from './wasm.js'
import { createKeys } from './keys.js'
import { Mode } from './setup.js'
import { createOperations } from './context.js'

export function createSuite(
  wasm: WasmMemory,
  algorithms: CipherSuite,
  maxPlaintextBytes?: number,
): HpkeCipherSuite {
  const keys = createKeys(wasm, algorithms.kem)
  const { createSenderContext, createRecipientContext, seal, open, sendExport, receiveExport } =
    createOperations(wasm, algorithms, keys, maxPlaintextBytes)
  const cipherSuite: HpkeCipherSuite = {
    algorithms,
    ...keys.methods,
    SetupBaseS(pkR, info) {
      return createSenderContext(pkR, info, { mode: Mode.Base })
    },
    SetupPSKS(pkR, info, psk, psk_id) {
      return createSenderContext(pkR, info, { mode: Mode.Psk, psk, pskId: psk_id })
    },
    SetupAuthS(pkR, info, skS) {
      return createSenderContext(pkR, info, { mode: Mode.Auth, auth: skS })
    },
    SetupAuthPSKS(pkR, info, psk, psk_id, skS) {
      return createSenderContext(pkR, info, { mode: Mode.AuthPsk, psk, pskId: psk_id, auth: skS })
    },
    SetupBaseR(enc, skR, info) {
      return createRecipientContext(enc, skR, info, { mode: Mode.Base })
    },
    SetupPSKR(enc, skR, info, psk, psk_id) {
      return createRecipientContext(enc, skR, info, { mode: Mode.Psk, psk, pskId: psk_id })
    },
    SetupAuthR(enc, skR, info, pkS) {
      return createRecipientContext(enc, skR, info, { mode: Mode.Auth, auth: pkS })
    },
    SetupAuthPSKR(enc, skR, info, psk, psk_id, pkS) {
      return createRecipientContext(enc, skR, info, {
        mode: Mode.AuthPsk,
        psk,
        pskId: psk_id,
        auth: pkS,
      })
    },
    SealBase(pkR, info, aad, pt) {
      return seal(pkR, info, aad, pt, { mode: Mode.Base })
    },
    SealPSK(pkR, info, aad, pt, psk, psk_id) {
      return seal(pkR, info, aad, pt, { mode: Mode.Psk, psk, pskId: psk_id })
    },
    SealAuth(pkR, info, aad, pt, skS) {
      return seal(pkR, info, aad, pt, { mode: Mode.Auth, auth: skS })
    },
    SealAuthPSK(pkR, info, aad, pt, psk, psk_id, skS) {
      return seal(pkR, info, aad, pt, { mode: Mode.AuthPsk, psk, pskId: psk_id, auth: skS })
    },
    OpenBase(enc, skR, info, aad, ct) {
      return open(enc, skR, info, aad, ct, { mode: Mode.Base })
    },
    OpenPSK(enc, skR, info, aad, ct, psk, psk_id) {
      return open(enc, skR, info, aad, ct, { mode: Mode.Psk, psk, pskId: psk_id })
    },
    OpenAuth(enc, skR, info, aad, ct, pkS) {
      return open(enc, skR, info, aad, ct, { mode: Mode.Auth, auth: pkS })
    },
    OpenAuthPSK(enc, skR, info, aad, ct, psk, psk_id, pkS) {
      return open(enc, skR, info, aad, ct, { mode: Mode.AuthPsk, psk, pskId: psk_id, auth: pkS })
    },
    SendExportBase(pkR, info, exporter_context, L) {
      return sendExport(pkR, info, exporter_context, L, { mode: Mode.Base })
    },
    SendExportPSK(pkR, info, exporter_context, L, psk, psk_id) {
      return sendExport(pkR, info, exporter_context, L, { mode: Mode.Psk, psk, pskId: psk_id })
    },
    SendExportAuth(pkR, info, exporter_context, L, skS) {
      return sendExport(pkR, info, exporter_context, L, { mode: Mode.Auth, auth: skS })
    },
    SendExportAuthPSK(pkR, info, exporter_context, L, psk, psk_id, skS) {
      return sendExport(pkR, info, exporter_context, L, {
        mode: Mode.AuthPsk,
        psk,
        pskId: psk_id,
        auth: skS,
      })
    },
    ReceiveExportBase(enc, skR, info, exporter_context, L) {
      return receiveExport(enc, skR, info, exporter_context, L, { mode: Mode.Base })
    },
    ReceiveExportPSK(enc, skR, info, exporter_context, L, psk, psk_id) {
      return receiveExport(enc, skR, info, exporter_context, L, {
        mode: Mode.Psk,
        psk,
        pskId: psk_id,
      })
    },
    ReceiveExportAuth(enc, skR, info, exporter_context, L, pkS) {
      return receiveExport(enc, skR, info, exporter_context, L, { mode: Mode.Auth, auth: pkS })
    },
    ReceiveExportAuthPSK(enc, skR, info, exporter_context, L, psk, psk_id, pkS) {
      return receiveExport(enc, skR, info, exporter_context, L, {
        mode: Mode.AuthPsk,
        psk,
        pskId: psk_id,
        auth: pkS,
      })
    },
  }
  return Object.freeze(cipherSuite)
}
