// SPDX-License-Identifier: Apache-2.0
import { createHpkeWithLoader } from './hpke.js'
import type { Hpke, LoadOptions } from './types.js'
import type { NativeFactory } from './wasm.js'

export * from './types.js'

/** Node entrypoint using the bundled WASM loader and binary by default. */
export async function createHpke(options: LoadOptions = {}): Promise<Hpke> {
  return createHpkeWithLoader(
    {
      load: () =>
        // @ts-expect-error Emscripten-emitted .mjs glue has no sibling .d.mts declaration.
        import('./wasm/hpke.mjs') as Promise<{ default: NativeFactory }>,
      wasmUrl: new URL('./wasm/hpke.wasm', import.meta.url).href,
    },
    options,
  )
}
