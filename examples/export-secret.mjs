// SPDX-License-Identifier: Apache-2.0
import { createHpke, Kem, Kdf, Aead } from '@works42/hpke'

const hpke = await createHpke()
try {
  const suite = hpke.suite({ kem: Kem.MlKem768, kdf: Kdf.HkdfSha384, aead: Aead.ExportOnly })
  const [skR, pkR] = suite.GenerateKeyPair()
  try {
    const info = new TextEncoder().encode('example/export/v1')
    const exporterContext = new TextEncoder().encode('application-key')
    const [enc, senderSecret] = suite.SendExportBase(pkR, info, exporterContext, 32)
    try {
      const recipientSecret = suite.ReceiveExportBase(enc, skR, info, exporterContext, 32)
      try {
        let different = 0
        for (let i = 0; i < senderSecret.length; i++)
          different |= senderSecret[i] ^ recipientSecret[i]
        if (different) throw new Error('Export mismatch')
        console.log('Both parties derived the same 32-byte secret')
      } finally {
        recipientSecret.fill(0)
      }
    } finally {
      senderSecret.fill(0)
    }
  } finally {
    skR.fill(0)
  }
} finally {
  hpke.close()
}
