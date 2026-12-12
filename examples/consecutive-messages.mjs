// SPDX-License-Identifier: Apache-2.0
import { createHpke } from '@works42/hpke'

const hpke = await createHpke()
try {
  const suite = hpke.suite()
  const [skR, pkR] = suite.GenerateKeyPair()
  try {
    const info = new TextEncoder().encode('example/records/v1')
    const [enc, sender] = suite.SetupBaseS(pkR, info)
    const recipient = suite.SetupBaseR(enc, skR, info)
    try {
      for (let index = 0; index < 3; index++) {
        const aad = Uint8Array.of(index)
        const ciphertext = sender.Seal(aad, Uint8Array.of(index + 42))
        const plaintext = recipient.Open(aad, ciphertext)
        try {
          if (plaintext.length !== 1 || plaintext[0] !== index + 42)
            throw new Error('Record mismatch')
        } finally {
          plaintext.fill(0)
        }
      }
      console.log(`Received ${recipient.seq} records`)
    } finally {
      sender.close()
      recipient.close()
    }
  } finally {
    skR.fill(0)
  }
} finally {
  hpke.close()
}
