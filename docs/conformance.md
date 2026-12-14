# Conformance Scope and Verification Matrix

## Reference Specifications

- [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) and [verified errata](https://www.rfc-editor.org/rfc/inline-errata/rfc9180.html)
- [draft-ietf-hpke-pq-05](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html) (pure ML-KEM and SHAKE algorithm definitions)
- [draft-ietf-hpke-hpke-06](https://www.ietf.org/archive/id/draft-ietf-hpke-hpke-06.html) (single-stage key schedule using SHAKE)

A total of **440** valid configurations are supported (312 HKDF + 128 SHAKE). All underlying cryptographic primitives invoke upstream OpenSSL's public EVP APIs (see `dependencies.sha256` for the pinned version; source hashes are verified before and after building, with no patches and no access to internal APIs).

## Specification Verification Matrix

| Requirement | Implementation | Verification |
| --- | --- | --- |
| RFC §4.1, §7.1: DHKEM and key derivation | `c/keys.c`, `c/kdf.c` | 128 CFRG vectors; independent HMAC/ECDH cross-checks; invalid-point, low-order-point, and scalar-range tests |
| RFC §7.1.2, EID 7121: Private key encoding | `c/keys.c`, `c/algorithms.c` | `test/private-encoding.test.mjs` (ECX clamping, import canonicalization) |
| RFC §5.1: Modes and key schedule | `c/schedule.c`, `c/kdf.c`, `src/setup.ts` | All 440 configurations; 128 CFRG vectors; Node SHAKE and HMAC/ECDH independent primitive cross-checks |
| RFC §5.2: AEAD, nonce, sequence numbers | `c/contexts.c`, `c/aead.c` | Message vectors; Web Crypto AES-GCM cross-checks; sequence preservation on failure and limit rejection |
| RFC §5.3, §6.2: Secret export | `c/schedule.c`, `c/kdf.c` | Zero/regular/maximum lengths; HKDF 32,746-byte limit; SHAKE large labels and 65,535-byte outputs |
| RFC §6, §7.3: Single-shot API and Export-only | `src/suite.ts`, `src/context.ts` | Full-configuration single-shot regression; `ExportOnly` seal/open rejection |
| RFC §8: API and error handling | `src/types.ts`, `src/errors.ts`, `src/validation.ts`, `src/wasm.ts` | Method signatures, parameter/tuple ordering, typed-array view validation, [error codes and recovery](errors.md), closed-state checks and backend failure injection |
| PQ draft §3 / §7.2: ML-KEM and single-stage SHAKE | `c/keys.c`, `c/kdf.c`, `c/contexts.c`, `c/schedule.c` | `test/fixtures/hpke-pq-05.json` (A.1-A.3, A.7, A.8); 120 PQ combinations self-test; 64-byte seed encoding, short/empty IKM derivation, and implicit rejection on mutated `enc`; Auth/AuthPSK rejection |
| Entropy, memory, and lifecycle | `c/entropy.c`, `src/wasm.ts`, `c/*.c` | Entropy failure and malloc failure injection; staging zeroization and post-close memory residue scanning |
| Adversarial inputs and memory boundaries | C bridge + OpenSSL | Wycheproof (2,834 DH + 449 AEAD); ASan/UBSan; libFuzzer (4 entry points including native IPC) |
| Native IPC v1 | `c/hpke.c`, `native/` | Default-suite key interchange, bidirectional WASM round trips, error frames, size limits, process lifetime and build validation |
| HPKE for Elixir | `elixir/lib/`, `test/elixir/` | IPC validation, serial calls, worker recovery, WASM interchange and Mix release |
| Cross-environment delivery | ESM entrypoints, loader, WASM | Chromium / Firefox / WebKit main thread and Worker; `npm test` |

## Test Vectors and Build Consistency

- **RFC vectors**: Pinned to CFRG commit `5f503c564da00b0687b3de75f1dfbdfc4079ad31` (SHA-256 verified; supports offline `HPKE_TEST_VECTORS=/path/to/test-vectors.json`).
- **PQ / SHAKE vectors**: Stored in `test/fixtures/hpke-pq-05.json` and reproducible from the source specification via `python3 -m test.fixtures.import_pq_vectors`.
- **Test and release parity**: Tests and published artifacts share the exact same WASM build. Deterministic test helpers (`c2_hpke_set_ikme`, `c2_hpke_set_sequence`) are only called by unpackaged `test/support/` code and are not exposed in production `src/` entrypoints.
