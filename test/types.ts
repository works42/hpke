// SPDX-License-Identifier: Apache-2.0
import {
  createHpke,
  Kem,
  Kdf,
  Aead,
  HpkeError,
  type HpkeErrorCode,
  type KeyPair,
  type Bytes,
  type ContextS,
  type ContextR,
} from '../src/index.js'
import { createHpke as createSlimHpke } from '../src/slim.js'

async function consume(input: Uint8Array, shared: Uint8Array<SharedArrayBuffer>) {
  const code: HpkeErrorCode = 'GenerateKeyPairError'
  const error: Error = new HpkeError(code)
  if (error instanceof HpkeError) {
    const known: HpkeErrorCode = error.code
    // @ts-expect-error the code is read-only
    error.code = known
  }
  // @ts-expect-error arbitrary error strings are not public codes
  new HpkeError('UnknownError', 'unknown')
  const preloaded: WebAssembly.Module | BufferSource = input
  using slim = await createSlimHpke({ wasm: preloaded, maxWasmMemoryBytes: 128 * 1024 * 1024 })
  slim.close()
  using hpke = await createHpke({ maxWasmMemoryBytes: 128 * 1024 * 1024 })
  const suite = hpke.suite()
  const xofSuite = hpke.suite({ kem: Kem.X25519, kdf: Kdf.Shake256, aead: Aead.ExportOnly })
  xofSuite.DeriveKeyPair(input)
  const key: KeyPair = suite.GenerateKeyPair()
  const [skR, pkR] = key
  const raw: Bytes = suite.SerializePrivateKey(skR)
  const imported: Bytes = suite.DeserializePrivateKey(raw)
  suite.SerializePublicKey(suite.DeserializePublicKey(shared))
  suite.pk(imported)
  suite.DeriveKeyPair(input)
  const [enc, ct]: [Bytes, Bytes] = suite.SealBase(pkR, input, shared, input)
  const plaintext: Bytes = suite.OpenBase(enc, imported, input, shared, ct)
  const [encS, sender]: [Bytes, ContextS] = suite.SetupBaseS(pkR, input)
  using recipient: ContextR = suite.SetupBaseR(encS, skR, input)
  recipient.Open(shared, sender.Seal(shared, input))
  const seq: bigint = recipient.seq
  sender.Export(input, 32)
  suite.SetupPSKS(pkR, input, input, shared)[1].close()
  suite.SetupPSKR(encS, skR, input, input, shared).close()
  suite.SetupAuthS(pkR, input, skR)[1].close()
  suite.SetupAuthR(encS, skR, input, pkR).close()
  suite.SetupAuthPSKS(pkR, input, input, shared, skR)[1].close()
  suite.SetupAuthPSKR(encS, skR, input, input, shared, pkR).close()
  const [exportEnc, secret] = suite.SendExportPSK(pkR, input, shared, 32, input, shared)
  suite.ReceiveExportPSK(exportEnc, skR, input, shared, 32, input, shared)
  suite.SealPSK(pkR, input, shared, input, input, shared)
  suite.OpenPSK(enc, skR, input, shared, ct, input, shared)
  suite.SealAuth(pkR, input, shared, input, skR)
  suite.OpenAuth(enc, skR, input, shared, ct, pkR)
  suite.SealAuthPSK(pkR, input, shared, input, input, shared, skR)
  suite.OpenAuthPSK(enc, skR, input, shared, ct, input, shared, pkR)
  suite.SendExportBase(pkR, input, shared, 32)
  suite.ReceiveExportBase(enc, skR, input, shared, 32)
  suite.SendExportAuth(pkR, input, shared, 32, skR)
  suite.ReceiveExportAuth(enc, skR, input, shared, 32, pkR)
  suite.SendExportAuthPSK(pkR, input, shared, 32, input, shared, skR)
  suite.ReceiveExportAuthPSK(enc, skR, input, shared, 32, input, shared, pkR)
  hpke.suite({ kem: Kem.X25519, kdf: Kdf.HkdfSha256, aead: Aead.ChaCha20Poly1305 })

  // @ts-expect-error custom suites require all three algorithms
  hpke.suite({ kem: Kem.MlKem768 })
  // @ts-expect-error not an HPKE KEM identifier
  hpke.suite({ kem: 3, kdf: Kdf.HkdfSha256, aead: Aead.Aes256Gcm })
  // @ts-expect-error strings require explicit encoding
  sender.Seal(input, 'secret')
  // @ts-expect-error RFC Seal requires explicit aad and pt
  sender.Seal(input)
  // @ts-expect-error Auth requires a sender key
  suite.SetupAuthS(pkR, input)
  // @ts-expect-error PSK requires both key and identifier
  suite.SetupPSKS(pkR, input, input)
  // @ts-expect-error deterministic encapsulation is not public
  suite.SetupBaseS(pkR, input, input)
  // @ts-expect-error old object API has been removed
  suite.sender({ recipientPublicKey: pkR })
  // @ts-expect-error sender contexts cannot decrypt
  sender.Open(input, input)
  // @ts-expect-error recipient contexts cannot encrypt
  recipient.Seal(input, input)
  // @ts-expect-error sequence mutation is not public
  recipient.seq = 0n
  plaintext.fill(0)
  raw.fill(0)
  imported.fill(0)
  skR.fill(0)
  secret.fill(0)
  sender.close()
  return seq
}
void consume
