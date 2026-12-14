# Errors and recovery

## JavaScript and TypeScript

`createHpke()` rejects on initialization failure. Runtime operations throw `HpkeError` synchronously.
Match on `error.code` (`HpkeErrorCode`). Messages and optional causes are diagnostic details and may change.
Exceptions from caller code such as option getters can propagate unchanged.

| Code | Description and state |
| --- | --- |
| `InvalidInput` | Invalid option, type, encoding, length, or limit (including ciphertext shorter than the 16-byte tag). Leaves existing contexts unchanged. |
| `InvalidKey` | Key validation, import, serialization, or authentication setup failed. |
| `GenerateKeyPairError` | Random key pair generation or encoding failed. |
| `DeriveKeyPairError` | Key pair derivation or encoding failed. |
| `EncapError` | Sender encapsulation or key schedule failed. |
| `DecapError` | Recipient decapsulation or key schedule failed. |
| `SealError` | Encryption failed. The affected sender context closes. Other contexts remain usable. |
| `OpenError` | Decryption or tag verification failed. Leaves the recipient context usable at the same sequence number. |
| `ExportError` | Secret export failed. Preserves existing contexts and sequence numbers. |
| `MessageLimitReachedError` | Sequence number exhausted. Establish a new context for further messages. `Export` remains usable. |
| `Closed` | Instance or context is already closed. Repeated `close()` calls are no-ops. |
| `UnsupportedOperation` | Selected suite or mode does not support the operation. |
| `OutOfMemory` | Staging exceeded the bridge limit or allocation failed. Confirmed allocation failures take precedence over operation codes. |
| `LoadError` | WASM initialization or ABI check failed. Custom loaders must return a fresh module instance per `createHpke()` call. |
| `BackendError` | WASM trapped, the heap became unavailable, cleanup failed, or the backend returned an inconsistent result. The instance and all its contexts close. The library attempts to clear WASM memory, but this can fail if the heap is inaccessible. |

### Upgrade notes

- Update handlers that caught `InvalidKey` from `GenerateKeyPair()` to catch `GenerateKeyPairError` for generation and encoding failures. Add this code to exhaustive TypeScript switches.
- Encoding a newly derived key pair now reports `DeriveKeyPairError` on failure. Keep handling `InvalidKey` for operations on supplied keys.
- After `BackendError`, create a new instance and establish new contexts. Further operations on the old instance or its contexts throw `Closed`. Repeated `close()` calls remain safe.

## Native and Elixir

The native executable and Elixir API expose only the default suite in single-shot Base mode:

| IPC v1 | C status | Elixir reason | JavaScript equivalent |
| --- | --- | --- | --- |
| 0x01 | `HPKE_INVALID_INPUT` | `:invalid_input` | `InvalidInput` |
| 0x02 | `HPKE_INVALID_KEY` | `:invalid_public_key` | `InvalidKey` (validation) / `EncapError` (encapsulation) |
| 0x03 | `HPKE_AUTH_FAILED` | `:authentication_failed` | `OpenError` |
| 0x04 | — | `:protocol_error` | Unsupported IPC opcode (no JS equivalent) |
| 0x05 | — | `:protocol_error` | Unsupported IPC version (no JS equivalent) |
| 0x06 | — | `:message_too_large` | `InvalidInput` (runtime length limits differ) |
| 0x07 | `HPKE_OUT_OF_MEMORY` | `:out_of_memory` | `OutOfMemory` |
| 0x08 | `HPKE_INTERNAL_ERROR` | `:internal_error` | Operation-dependent (e.g. `GenerateKeyPairError`, `SealError`) |

For framing recovery and worker behavior (`:busy`, `:timeout`, `:unavailable`), see [native IPC](https://github.com/works42/hpke/blob/HEAD/native/ipc.md#status-and-recovery) and [Elixir errors](https://github.com/works42/hpke/blob/HEAD/elixir/README.md#errors).
