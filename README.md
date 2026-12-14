# HPKE

An HPKE library for browsers, Web Workers, and Node.js 22+, backed by OpenSSL WebAssembly. Supports [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) (including verified errata), as well as pure ML-KEM and single-stage SHAKE suites from [draft-ietf-hpke-pq-05](https://www.ietf.org/archive/id/draft-ietf-hpke-pq-05.html) and [draft-ietf-hpke-hpke-06](https://www.ietf.org/archive/id/draft-ietf-hpke-hpke-06.html). The default suite is `ML-KEM-768` + `HKDF-SHA384` + `AES-256-GCM`.

```sh
npm install @works42/hpke
```

The default suite is also available on Linux amd64 and arm64 through the
[standalone executable](https://github.com/works42/hpke/tree/main/native) and
[HPKE for Elixir](https://github.com/works42/hpke/tree/main/elixir).

## Quick Start

Save the following code as an `.mjs` file and run it with Node.js.

```js
import { createHpke } from '@works42/hpke'

const hpke = await createHpke()
const encoder = new TextEncoder()
try {
  const suite = hpke.suite()
  const [skR, pkR] = suite.GenerateKeyPair()
  let pt
  try {
    const info = encoder.encode('my-app/v1')
    const aad = new Uint8Array()
    const [enc, ct] = suite.SealBase(pkR, info, aad, encoder.encode('hello'))
    pt = suite.OpenBase(enc, skR, info, aad, ct)
    console.log(new TextDecoder().decode(pt))
  } finally {
    pt?.fill(0)
    skR.fill(0)
  }
} finally {
  hpke.close()
}
```

For more examples, see [single message](examples/single-message.mjs), [consecutive messages](examples/consecutive-messages.mjs), and [export secret](examples/export-secret.mjs).

Only `createHpke()` is asynchronous; all other operations are synchronous. Both `hpke` and contexts support `close()` and `Symbol.dispose` (`using` in TypeScript). Returned `Uint8Array` instances each own independent memory; private keys, plaintexts, and exported secrets should be zeroed with `.fill(0)` after use.

## Supported Suites

`hpke.suite()` uses the default suite; when customizing, all three algorithms must be specified:

```js
import { createHpke, Kem, Kdf, Aead } from '@works42/hpke'

const hpke = await createHpke()
try {
  const suite = hpke.suite({
    kem: Kem.MlKem1024,
    kdf: Kdf.HkdfSha512,
    aead: Aead.ChaCha20Poly1305,
  })
  console.log(suite.algorithms)
} finally {
  hpke.close()
}
```

| Category | Supported |
| --- | --- |
| KEM | `P256`, `P384`, `P521`, `X25519`, `X448`, `MlKem512`, `MlKem768`, `MlKem1024` |
| KDF | `HkdfSha256`, `HkdfSha384`, `HkdfSha512`, `Shake128`, `Shake256` |
| AEAD | `Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305`, `ExportOnly` |
| Modes | Traditional KEM + HKDF: `Base`, `PSK`, `Auth`, `AuthPSK`<br>ML-KEM / SHAKE: `Base`, `PSK` |

Hybrid KEMs (such as `MLKEM768-X25519`) and `TurboSHAKE128/256` are not supported yet.

## Entrypoints, Runtimes, and Limits

The default entrypoint `@works42/hpke` automatically loads the bundled WASM. `@works42/hpke/slim` is intended for environments where you provide `wasm`, `wasmUrl`, or `loaderUrl` yourself. `wasm` accepts a precompiled `WebAssembly.Module`, `ArrayBuffer`, or `Uint8Array`, and cannot be combined with `wasmUrl`.

**Node.js** can read the WASM binary from the package's public export path. Save the code below as an `.mjs` file and run it.

```js
import { readFile } from 'node:fs/promises'
import { createHpke } from '@works42/hpke/slim'

const wasm = await readFile(new URL(import.meta.resolve('@works42/hpke/hpke.wasm')))
const hpke = await createHpke({ wasm })
try {
  console.log(hpke.suite().algorithms)
} finally {
  hpke.close()
}
```

**Browsers and Web Workers** can deploy `@works42/hpke/hpke.wasm` to `/assets/hpke.wasm` on your site and pass `{ wasmUrl: '/assets/hpke.wasm' }` to `createHpke` from the slim entrypoint. Edge runtimes that provide a precompiled module can pass `{ wasm: wasmModule }` directly.

Browsers require `WebAssembly`, `crypto.getRandomValues`, and `BigInt`. The bundled WASM uses a `no-asm` build of [OpenSSL 3.5.9](https://github.com/works42/hpke/blob/HEAD/dependencies.sha256). GCM's GHASH uses table lookups; the library does not guarantee constant-time execution and has not undergone an independent audit.

## API and Limits

- [Method signatures](https://github.com/works42/hpke/blob/HEAD/src/types.ts) follow the parameter and return order of RFC 9180, such as `[sk, pk]` and `Seal(aad, pt)`.
- Handle library failures with `error instanceof HpkeError` and `error.code`. Caller getter exceptions may propagate as-is. See [Errors and recovery](docs/errors.md) for all codes and native/Elixir equivalents, including [upgrade notes](docs/errors.md#upgrade-notes) for key generation and backend failures.
- `OpenError` leaves the recipient sequence unchanged. `SealError` closes the affected sender. `BackendError` closes the entire instance and all its contexts.
- With preloaded `wasm`, a relative `loaderUrl` resolves from the SDK module. To load `hpke.wasm` from the loader's directory automatically, pass an absolute `loaderUrl`.
- `psk` must be at least 32 bytes, and `psk_id` must be non-empty. HKDF `exporter_context` is limited to 32,746 bytes.
- For SHAKE, `info`, `psk`, `psk_id`, and exported secret lengths are each limited to 65,535 bytes. `exporter_context` is bounded only by WASM memory and bridge length limits.
- Resource usage can be bounded via `maxPlaintextBytes` and `maxWasmMemoryBytes`. See [Conformance Scope](docs/conformance.md) for details.

## Development

Node.js 24, npm, Python 3.12+, and Docker are recommended. The first build automatically pulls a digest-pinned Emscripten image.

```sh
npm ci
npx playwright install --with-deps chromium firefox webkit
npm test
```

When only modifying TypeScript with an existing WASM build, run `npm run build:js && npm run test:node`. For container tests and release checks, see [Security Verification and Reproduction](docs/security-assurance.md).

## License

Project code and bundled OpenSSL are licensed under Apache-2.0 (see [LICENSE](LICENSE) and [LICENSE.openssl](LICENSE.openssl)).
