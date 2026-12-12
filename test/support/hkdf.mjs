// SPDX-License-Identifier: Apache-2.0
import { createHmac } from 'node:crypto'

export const largeParameterBytes = 1024 * 1024 + 1
export const concatenate = (...values) => Buffer.concat(values.map((value) => Buffer.from(value)))
export const u16 = (value) => Buffer.from([value >> 8, value & 255])
export function expand(hash, prk, info, length) {
  const parts = []
  let previous = Buffer.alloc(0)
  for (let i = 1, produced = 0; produced < length; i++) {
    previous = createHmac(hash, prk)
      .update(previous)
      .update(info)
      .update(Buffer.from([i]))
      .digest()
    parts.push(previous)
    produced += previous.length
  }
  return Buffer.concat(parts).subarray(0, length)
}
