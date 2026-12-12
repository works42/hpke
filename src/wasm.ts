// SPDX-License-Identifier: Apache-2.0
import { HpkeError, type HpkeErrorCode, type Bytes, type LoadOptions } from './types.js'
import { initialMemory, invalid, maxNativeLength, memoryPage } from './validation.js'

const abiVersion = 0x48504b49
const minimumScratchCapacity = 256
const retainedScratchLimit = 64 * 1024

export interface NativeModule {
  HEAPU8: Uint8Array<ArrayBuffer>
  _malloc(size: number): number
  _free(ptr: number): void
  _OPENSSL_cleanse(ptr: number, len: number): void
  _EVP_PKEY_free(key: number): void
  _c2_hpke_ctx_free(ctx: number): void
  _c2_hpke_auth_public(ctx: number, pub: number, len: number): number
  _c2_hpke_init(): number
  _c2_hpke_abi_version(): number
  _c2_hpke_take_alloc_failure(): number
  _c2_hpke_keygen(kem: number): number
  _c2_hpke_derive(kem: number, ikm: number, len: number): number
  _c2_hpke_key_import(kem: number, raw: number, len: number): number
  _c2_hpke_key_export(
    kem: number,
    key: number,
    privateKey: number,
    out: number,
    capacity: number,
  ): number
  _c2_hpke_public_validate(kem: number, raw: number, len: number): number
  _c2_hpke_ctx_new(kem: number, kdf: number, aead: number, mode: number, role: number): number
  _c2_hpke_psk(ctx: number, id: number, idlen: number, psk: number, len: number): number
  _c2_hpke_auth_key(ctx: number, kem: number, key: number): number
  _c2_hpke_encap(
    ctx: number,
    out: number,
    cap: number,
    pub: number,
    len: number,
    info: number,
    infolen: number,
  ): number
  _c2_hpke_decap_key(
    ctx: number,
    kem: number,
    enc: number,
    enclen: number,
    key: number,
    info: number,
    infolen: number,
  ): number
  _c2_hpke_seal(
    ctx: number,
    out: number,
    cap: number,
    input: number,
    len: number,
    aad: number,
    aadlen: number,
  ): number
  _c2_hpke_open(
    ctx: number,
    out: number,
    cap: number,
    input: number,
    len: number,
    aad: number,
    aadlen: number,
  ): number
  _c2_hpke_export(ctx: number, out: number, len: number, label: number, labellen: number): number
  _c2_hpke_sequence(ctx: number, out: number): number
}

type EmscriptenOptions = {
  locateFile(path: string): string
  wasmMemory?: WebAssembly.Memory
  wasmBinary?: Uint8Array
  instantiateWasm?: (
    imports: WebAssembly.Imports,
    receiveInstance: (instance: WebAssembly.Instance, module: WebAssembly.Module) => void,
  ) => Record<string, never>
}

export type NativeFactory = (options: EmscriptenOptions) => Promise<NativeModule>

export type DefaultWasmLoader = {
  load: () => Promise<{ default: NativeFactory }>
  wasmUrl?: string
}

export async function loadWasm(
  options: LoadOptions,
  defaults: DefaultWasmLoader,
): Promise<WasmMemory> {
  const loaderUrl = options.loaderUrl
  const wasmInput = options.wasm
  let wasmUrl = options.wasmUrl ?? defaults.wasmUrl
  if (options.wasmUrl === undefined && loaderUrl && !/^(?:data|blob):/i.test(loaderUrl)) {
    try {
      wasmUrl = new URL('hpke.wasm', loaderUrl).href
    } catch (cause) {
      throw new HpkeError('InvalidInput', 'Cannot resolve hpke.wasm relative to loaderUrl', {
        cause,
      })
    }
  }
  if (wasmInput === undefined && wasmUrl === undefined) {
    invalid('Slim HPKE requires wasm, wasmUrl, or loaderUrl')
  }
  try {
    const { default: create } = loaderUrl
      ? ((await import(/* @vite-ignore */ loaderUrl)) as { default: NativeFactory })
      : await defaults.load()
    const wasmMemory =
      options.maxWasmMemoryBytes === undefined
        ? undefined
        : new WebAssembly.Memory({
            initial: initialMemory / memoryPage,
            maximum: options.maxWasmMemoryBytes / memoryPage,
          })
    let failInstantiation: ((error: unknown) => void) | undefined
    const instantiationFailure = new Promise<never>((_, reject) => {
      failInstantiation = reject
    })
    const moduleOptions: EmscriptenOptions = {
      locateFile: (path) =>
        path.endsWith('.wasm') && wasmUrl
          ? wasmUrl
          : new URL(path, loaderUrl ?? import.meta.url).href,
      ...(wasmMemory && { wasmMemory }),
    }
    if (wasmInput !== undefined) {
      if (wasmInput instanceof Uint8Array) {
        moduleOptions.wasmBinary = wasmInput
      } else {
        const module = wasmInput
        moduleOptions.instantiateWasm = (imports, receiveInstance) => {
          WebAssembly.instantiate(module, imports).then(
            (instance) => receiveInstance(instance, module),
            (error) => failInstantiation?.(error),
          )
          return {}
        }
      }
    }
    const native = await Promise.race([create(moduleOptions), instantiationFailure])
    if (
      native._c2_hpke_abi_version() !== abiVersion ||
      (wasmMemory && native.HEAPU8.buffer !== wasmMemory.buffer)
    ) {
      throw new Error('Use the loader and WASM shipped with this package version')
    }
    if (!native._c2_hpke_init()) throw new Error('Could not initialize host random provider')
    return new WasmMemory(native)
  } catch (cause) {
    throw new HpkeError('LoadError', 'Could not initialize HPKE WASM', { cause })
  }
}

/**
 * Owns the native contexts and one reusable staging allocation.
 * Heap views are reacquired after native calls, which may grow WASM memory.
 */
export class WasmMemory {
  readonly #contexts = new Set<number>()
  #pointer = 0
  #capacity = 0
  #native?: NativeModule

  constructor(native: NativeModule) {
    this.#native = native
  }

  get closed(): boolean {
    return this.#native === undefined
  }

  assertOpen(): NativeModule {
    if (!this.#native) throw new HpkeError('Closed', 'HPKE WASM memory is released')
    return this.#native
  }

  get native(): NativeModule {
    return this.assertOpen()
  }

  error(code: HpkeErrorCode): HpkeError {
    return this.native._c2_hpke_take_alloc_failure()
      ? new HpkeError('OutOfMemory', 'OpenSSL could not allocate HPKE memory')
      : new HpkeError(code, `HPKE ${code}`)
  }

  check(value: number, code: HpkeErrorCode): number {
    if (value <= 0) throw this.error(code)
    return value
  }

  createContext(kem: number, kdf: number, aead: number, mode: number, role: 0 | 1): number {
    const handle = this.check(
      this.native._c2_hpke_ctx_new(kem, kdf, aead, mode, role),
      'InvalidInput',
    )
    this.#contexts.add(handle)
    return handle
  }

  call(
    inputs: readonly Uint8Array[],
    outputSize: number,
    operation: (pointers: number[], output: number) => void,
  ): Bytes {
    const native = this.native
    const needed = inputs.reduce((n, input) => n + input.length, Math.max(1, outputSize))
    if (needed > maxNativeLength) {
      throw new HpkeError('OutOfMemory', 'HPKE staging exceeds wasm32 limits')
    }
    if (needed > this.#capacity) {
      this.releaseScratch()
      this.#pointer = this.native._malloc(Math.max(minimumScratchCapacity, needed))
      if (!this.#pointer) {
        throw new HpkeError('OutOfMemory', 'Could not allocate HPKE staging memory')
      }
      this.#capacity = Math.max(minimumScratchCapacity, needed)
    }
    try {
      let output: Bytes
      try {
        output = new Uint8Array(outputSize)
      } catch (cause) {
        throw new HpkeError('OutOfMemory', 'Could not allocate HPKE output', { cause })
      }
      let offset = this.#pointer
      const pointers = inputs.map((input) => {
        const pointer = offset
        try {
          native.HEAPU8.set(input, offset)
        } catch (cause) {
          throw new HpkeError('InvalidInput', 'HPKE input is no longer accessible', { cause })
        }
        offset += input.length
        return pointer
      })
      operation(pointers, offset)
      output.set(this.native.HEAPU8.subarray(offset, offset + outputSize))
      return output
    } catch (cause) {
      if (cause instanceof HpkeError) throw cause
      throw new HpkeError('BackendError', 'Unexpected WASM failure; discard this HPKE instance', {
        cause,
      })
    } finally {
      if (this.#capacity > retainedScratchLimit) {
        this.releaseScratch()
      } else {
        this.native._OPENSSL_cleanse(this.#pointer, needed)
      }
    }
  }

  private releaseScratch(): void {
    if (!this.#pointer) return
    this.native._OPENSSL_cleanse(this.#pointer, this.#capacity)
    this.native._free(this.#pointer)
    this.#pointer = 0
    this.#capacity = 0
  }

  freeContext(handle: number): void {
    if (this.#contexts.delete(handle)) this.native._c2_hpke_ctx_free(handle)
  }

  close(): void {
    if (this.closed) return
    try {
      for (const handle of this.#contexts) this.native._c2_hpke_ctx_free(handle)
      this.#contexts.clear()
      this.releaseScratch()
    } finally {
      this.#native = undefined
    }
  }
}
