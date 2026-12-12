// SPDX-License-Identifier: Apache-2.0
import { createHpke } from '@works42/hpke'

const hpke = await createHpke()
try {
  const suite = hpke.suite()
  const [skR, pkR] = suite.GenerateKeyPair()
  try {
    const info = new TextEncoder().encode('example/single/v1')
    const aad = new TextEncoder().encode('record-1')
    const [enc, ct] = suite.SealBase(pkR, info, aad, new TextEncoder().encode('hello'))
    const plaintext = suite.OpenBase(enc, skR, info, aad, ct)
    try {
      console.log(new TextDecoder().decode(plaintext))
    } finally {
      plaintext.fill(0)
    }
  } finally {
    skR.fill(0)
  }
} finally {
  hpke.close()
}
