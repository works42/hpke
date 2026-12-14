// SPDX-License-Identifier: Apache-2.0

// Codes are public API. Default messages are English diagnostics and may change.
// Keep input values and provider details out of messages.
export const errorMessages = Object.freeze({
  InvalidInput: 'Invalid HPKE input',
  InvalidKey: 'Could not validate or process the supplied HPKE key',
  GenerateKeyPairError: 'Could not generate an HPKE key pair',
  DeriveKeyPairError: 'Could not derive an HPKE key pair',
  EncapError: 'Could not establish the HPKE sender context',
  DecapError: 'Could not establish the HPKE recipient context',
  SealError: 'HPKE encryption failed',
  OpenError: 'HPKE decryption failed',
  ExportError: 'Could not export the HPKE secret',
  MessageLimitReachedError: 'HPKE message sequence is exhausted',
  Closed: 'HPKE instance is closed',
  UnsupportedOperation: 'The selected HPKE suite does not support this operation',
  OutOfMemory: 'Could not allocate memory for HPKE',
  LoadError: 'Could not initialize HPKE WASM',
  BackendError: 'HPKE backend failed and the instance was closed',
})

/** Stable codes for handling library errors. See docs/errors.md for recovery behavior. */
export type HpkeErrorCode = keyof typeof errorMessages

/** Match on code. The diagnostic message and optional cause are for debugging only. */
export class HpkeError extends Error {
  constructor(
    readonly code: HpkeErrorCode,
    message: string = errorMessages[code],
    options?: ErrorOptions,
  ) {
    super(message, options)
    this.name = 'HpkeError'
  }
}
