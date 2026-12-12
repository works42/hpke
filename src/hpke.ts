// SPDX-License-Identifier: Apache-2.0
import type { Hpke, LoadOptions, HpkeCipherSuite, CipherSuite } from './types.js'
import { loadConfig, suiteConfig } from './validation.js'
import { createSuite } from './suite.js'
import { loadWasm, type DefaultWasmLoader } from './wasm.js'

/** Initialization is asynchronous; every operation on the returned instance is synchronous. */
export async function createHpkeWithLoader(
  defaults: DefaultWasmLoader,
  options: LoadOptions = {},
): Promise<Hpke> {
  const settings = loadConfig(options)
  const wasm = await loadWasm(settings, defaults)

  function suite(input?: CipherSuite): HpkeCipherSuite {
    wasm.assertOpen()
    const algorithms = suiteConfig(input)
    // Reading user-supplied configuration can invoke getters that close the instance.
    wasm.assertOpen()
    return createSuite(wasm, algorithms, settings.maxPlaintextBytes)
  }

  return Object.freeze({
    get closed() {
      return wasm.closed
    },
    suite,
    close: () => wasm.close(),
    [Symbol.dispose]: () => wasm.close(),
  })
}
