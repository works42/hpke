// SPDX-License-Identifier: Apache-2.0
import { readSync } from 'node:fs'
import { createHpke } from '../../dist/index.js'

const headerSize = 4
const seedSize = 64
const publicKeySize = 1184
const encSize = 1088
const pt = Buffer.of(0, 1, 2, 255)
const input = Buffer.alloc(headerSize + seedSize + publicKeySize + encSize + pt.length + 16)
for (let i = 0; i < input.length;) {
  const n = readSync(0, input, i, input.length - i)
  if (!n) throw new Error('Incomplete test message')
  i += n
}
const runtime = await createHpke()
try {
  const suite = runtime.suite()
  const publicKeyOffset = headerSize + seedSize
  const encOffset = publicKeyOffset + publicKeySize
  const sk = input.subarray(headerSize, publicKeyOffset)
  const pk = input.subarray(publicKeyOffset, encOffset)
  const enc = input.subarray(encOffset, encOffset + encSize)
  const ct = input.subarray(encOffset + encSize)
  const info = Buffer.of(0, 255)
  const aad = Buffer.of(1, 0)
  if (
    input.readUInt32BE() !== input.length - headerSize ||
    !pk.equals(suite.pk(sk)) ||
    !pt.equals(suite.OpenBase(enc, sk, info, aad, ct))
  ) {
    throw new Error('Elixir to WASM mismatch')
  }
  const [seed, pub] = suite.GenerateKeyPair()
  const reply = Buffer.concat([
    seed,
    pub,
    ...suite.SealBase(pub, info, aad, pt),
    ...suite.SealBase(pk, info, aad, pt),
  ])
  const size = Buffer.alloc(4)
  size.writeUInt32BE(reply.length)
  process.stdout.write(size)
  process.stdout.write(reply, () => reply.fill(0))
  seed.fill(0)
} finally {
  input.fill(0)
  runtime.close()
}
