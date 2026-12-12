// SPDX-License-Identifier: Apache-2.0
import { createHpkeWithLoader } from './hpke.js'
import type { Hpke, LoadOptions } from './types.js'
import type { NativeFactory } from './wasm.js'

export * from './types.js'

/** Slim entrypoint without a default WASM asset URL; pass `wasm`, `wasmUrl`, or `loaderUrl`. */
export async function createHpke(options: LoadOptions = {}): Promise<Hpke> {
  return createHpkeWithLoader(
    {
      load: () =>
        // @ts-expect-error Emscripten-emitted .mjs glue has no sibling .d.mts declaration.
        import('./wasm/hpke.browser.mjs') as Promise<{ default: NativeFactory }>,
    },
    options,
  )
}
