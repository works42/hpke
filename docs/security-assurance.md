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

Promote releases via same-repo PRs along `dev → security → main` (keep all three branches):

1. **Prepare (`dev`)**: Update code, docs, and version, then wait for [CI](https://github.com/works42/hpke/actions/workflows/ci.yml). Pushes and PRs to `dev` run type, build, Node.js 22 and 24, and Chromium checks.
2. **Security (`dev → security`)**: Merge the PR to trigger [Security](https://github.com/works42/hpke/actions/workflows/security.yml) and wait for all jobs to pass. Security builds and verifies the npm package and runs all three browsers and the native checks.
3. **Publish (`security → main`)**: The PR and push to `main` check the reviewed tree, Security status and package availability without rebuilding. Merge without changing files, wait for the main check to pass, then publish a non-prerelease GitHub Release tagged `v<package.json version>`. [Publish to npm](https://github.com/works42/hpke/actions/workflows/publish.yml) verifies the PR chain, matching trees, and checks before publishing the tested tarball.

To check an existing commit, open **Actions → Security → Run workflow**, select the `security` branch and confirm. Other branches and tags skip the checks. For a first release without a promotion PR, keep `dev`, `security`, `main` and the release tag on the same commit. After Security passes, run **Actions → Verify main and publish to npm → Run workflow → main** if the initial push check ran too early. A manual run only verifies the package. Only a published, non-prerelease GitHub Release can publish to npm.

- **Retries & retention**: Security archives the tested package for 30 days. Publish uses the latest eligible Security run for the reviewed commit. Use **Re-run failed jobs** for failures or start a new manual check on `security` if the package expires.
- **Local native checks**: Requires Linux x86-64, Git, Perl, Clang, and LLVM runtime libraries (`sudo apt-get install git perl clang libclang-rt-dev` on Ubuntu 24.04). Run `python3 tools/build.py --download` to fetch and verify OpenSSL without building WASM.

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
  - Includes 3 libFuzzer entry points covering full HPKE exchanges, direct AEAD, and context state sequences (fixed seed `9180`).
  - Default budgets are `10,000 / 100,000 / 10,000`, and `--extended` budgets are `20,000 / 250,000 / 20,000`, configurable via `HPKE_FUZZ_RUNS`, `HPKE_AEAD_FUZZ_RUNS`, and `HPKE_STATE_FUZZ_RUNS`.
- **Timing regressions**:
  - **Native dudect**: Tests OpenSSL EVP AES-128-GCM, AES-256-GCM, and ChaCha20-Poly1305 with fixed/random secrets under `-O3` and `no-asm` (~500,000 samples each, threshold `|t| > 10`, preceded by an intentionally leaky positive control).
  - **Browser timing**: Loads the release WASM directly in Chromium, Firefox, and WebKit main threads and Workers to measure AEAD encryption (20,000 samples, cross-origin isolated environment, Welch's t-test, including a positive control).
  - **Limitation**: Timing regressions only indicate that no difference was detected for the tested primitives and environments; they do not constitute a constant-time proof across all code paths or microarchitectural/JIT side channels.
