// SPDX-License-Identifier: Apache-2.0
import { createTestHpke } from './deterministic.mjs'

export async function instrumented(options = {}) {
  const state = { failNext: false, allocations: [], freed: [], contexts: new Map() }
  let native
  const hpke = await createTestHpke(options, (module) => {
    native = module
  })
  const malloc = native._malloc,
    free = native._free
  native._malloc = (size) => {
    if (state.failNext) {
      state.failNext = false
      return 0
    }
    const pointer = malloc(size)
    if (pointer) state.allocations.push({ pointer, size })
    return pointer
  }
  native._free = (pointer) => {
    const block = state.allocations.findLast((block) => block.pointer === pointer)
    if (block) state.freed.push(native.HEAPU8.slice(pointer, pointer + block.size))
    free(pointer)
  }
  const createContext = native._c2_hpke_ctx_new,
    freeContext = native._c2_hpke_ctx_free
  native._c2_hpke_ctx_new = (...args) => {
    const handle = createContext(...args)
    if (handle) state.contexts.set(handle, args.at(-1))
    return handle
  }
  native._c2_hpke_ctx_free = (handle) => {
    state.contexts.delete(handle)
    freeContext(handle)
  }

  return { hpke, bridge: { native, state } }
}
