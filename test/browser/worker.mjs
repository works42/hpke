// SPDX-License-Identifier: Apache-2.0
import { smoke } from './smoke.mjs'
globalThis.onmessage = async () => {
  try {
    globalThis.postMessage(await smoke({ maxWasmMemoryBytes: 2 * 1024 * 1024 }))
  } catch (error) {
    globalThis.postMessage({ error: String(error) })
  }
}
