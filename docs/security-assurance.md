# Security Verification and Reproduction

## Local Verification

```sh
npm ci
npx playwright install --with-deps chromium firefox webkit
npm test
```

When the local environment does not support Playwright system dependencies, you can run the browser step using the pinned container image instead:

```sh
HPKE_BROWSER_IMAGE=mcr.microsoft.com/playwright:v1.64.1-noble npm test
```

`npm test` recompiles OpenSSL and WASM from verified sources, runs type checks, build manifest checks, Node tests, and main-thread and Worker tests across all three browsers, and temporarily installs the npm package to verify examples and types. Only downloaded source archives are reused; OpenSSL build artifacts are not reused.

## Release branches

1. Push to `dev` and wait for [CI](https://github.com/works42/hpke/actions/workflows/ci.yml). It tests Node.js 22 and 24, Chromium, both Linux targets and Elixir. Merge a `dev → security` PR when ready.
2. Choose one path to `main`. Neither merging into `security` nor updating `main` starts a workflow.
   - **Full checks**. Under [Actions → Security](https://github.com/works42/hpke/actions/workflows/security.yml), select **Run workflow** on the **security** branch. Use this for cryptography, dependency, native runtime or build changes. Success automatically merges the tested commit into `main`. A changed `security` tip, merge conflict or difference from the tested files stops the push. The job needs permission to push to `main`.
   - **Small changes**. For changes such as documentation edits, merge a `security → main` PR manually without starting Security.
3. To ship a version, publish a **non-prerelease** GitHub Release tagged `v<version>` on the first-parent history of `main`. Update `package.json`, `package-lock.json` and `elixir/mix.exs` together on `dev` before promotion. Configure Hex below before the first release.

[Release CI](https://github.com/works42/hpke/actions/workflows/publish.yml) reuses a successful Security bundle for the tagged commit or its second parent with identical files. A pending or unsuccessful matching Security run blocks publishing. If Security was skipped or the bundle expired after 30 days, Release CI builds and tests the tagged commit with the regular CI workflow.

After version and checksum checks, the workflow attaches both Linux archives and `SHA256SUMS`, then publishes npm with `NPM_TOKEN` and provenance, and Hex with HexDocs. The release must allow attachment uploads after publication. Retry failed jobs only. Existing attachments must have identical digests.

### Hex and HexDocs

1. For the first release, add a [personal Hex key](https://hex.pm/docs/keys) with publish permission as the GitHub Actions repository secret `HEX_API_KEY`. [OIDC cannot create a public package](https://hex.pm/docs/workload-identity).
2. Publish the GitHub Release. Actions restores the tested Mix project, checks the rebuilt package byte for byte and runs `mix hex.publish --yes --wait`. Mix generates HexDocs using locked dependencies. If staged approval is enabled, approve within 30 minutes.
3. To switch to OIDC after the first release, restrict the GitHub environment `hex` to tags matching `v*`. In the package's **Settings → Workload identities**, set owner `works42`, repository `hpke`, workflow `publish.yml` and environment `hex`. Then remove the repository secret `HEX_API_KEY` and revoke the key on Hex.

## Native executable

Local native checks require Linux x86-64, Git, Perl, Clang, and LLVM runtime libraries (`sudo apt-get install git perl clang libclang-rt-dev` on Ubuntu 24.04). Run `python3 tools/build.py --download` to fetch and verify OpenSSL without building WASM.

CI runs the same IPC, WASM interoperability and long-lived process tests on the static Linux amd64 and arm64 executables. Both use the SDK artifact from the Node.js 24 job. The native build uses musl, Clang `-O3`, OpenSSL assembly and OS entropy. The build check validates the executable and pinned source hashes, architecture, static linkage and license copies.

The [Linux workflow](https://github.com/works42/hpke/actions/workflows/linux.yml) tests the Elixir API on both architectures. It packages those same binaries into a single Hex tarball, installs it from a temporary local registry and exercises a production Mix release on amd64. CI rehearses package and documentation publishing with `mix hex.publish --dry-run --yes`.

The Elixir worker clears the child environment and redacts diagnostic state. Concurrent requests may wait in its mailbox. Limit concurrency for large messages. The BEAM does not guarantee immediate erasure of binaries.

The x86-64 sanitizer job builds a separate host executable with `-O1`, ASan, UBSan and OpenSSL `no-asm no-threads`. It checks both response and backend allocation failures for each IPC operation, retries the request, and tests key schedule failure during seal and open. The stress test samples RSS and the sanitizer job enables leak detection. The timing job also uses `no-asm`. These checks do not measure timing or memory behavior of every optimized instruction path in the static builds.

## Test Coverage

- **Standard vectors and full-configuration checks**:
  - Regression testing across 128 RFC 9180 vectors, 5 `hpke-pq-05` vectors, and all 440 suite/mode combinations.
  - Traditional HKDF (including large parameters and `DeriveKeyPair`) cross-checked against independent Node `HMAC`/`ECDH` and Web Crypto AES-GCM primitives; single-stage SHAKE cross-checked against independent Node `SHAKE128`/`SHAKE256` + AEAD primitives.
  - Pure ML-KEM 64-byte seed encoding, short/empty/oversized IKM derivation, and implicit rejection on mutated `enc`.
- **Adversarial inputs (Wycheproof and tag bit-flips)**:
  - Input manifest is SHA-256 pinned in `test/support/security-inputs.json` and cached in `.local/security-inputs/` (prefetch separately with `python3 -m test.support.security_inputs`).
  - 2,834 DH test cases run through the public HPKE API; 449 applicable AEAD cases run under native ASan/UBSan (192 additional out-of-range parameter cases are not applicable).
  - 42,240 tag bit-flip rejection checks across all 330 message combinations via the WASM API.
- **Fuzz testing (Linux x86-64 + Clang)**:
  - Includes 4 libFuzzer entry points covering full HPKE exchanges, direct AEAD, context state sequences and native IPC (fixed seed `9180`).
  - Default budgets are `10,000 / 100,000 / 10,000 / 10,000`, and `--extended` budgets are `20,000 / 250,000 / 20,000 / 20,000`, configurable via `HPKE_FUZZ_RUNS` (HPKE and IPC), `HPKE_AEAD_FUZZ_RUNS`, and `HPKE_STATE_FUZZ_RUNS`.
- **Timing regressions**:
  - **Native dudect**: Tests OpenSSL EVP AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 with fixed/random secrets under `-O3` and `no-asm` (~500,000 samples each, threshold `|t| > 10`, preceded by an intentionally leaky positive control).
  - **Browser timing**: Loads the release WASM directly in Chromium, Firefox, and WebKit main threads and Workers to measure AEAD encryption (20,000 samples, cross-origin isolated environment, Welch's t-test, including a positive control).
  - **Limitation**: Timing regressions only indicate that no difference was detected for the tested primitives and environments; they do not constitute a constant-time proof across all code paths or microarchitectural/JIT side channels.
