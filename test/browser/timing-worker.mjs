// SPDX-License-Identifier: Apache-2.0
import { timingSuite } from './timing.mjs'

globalThis.onmessage = async ({ data }) => {
  try {
    globalThis.postMessage(await timingSuite(data.samples))
  } catch (error) {
    globalThis.postMessage({ error: String(error) })
  }
}
