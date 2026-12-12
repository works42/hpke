// SPDX-License-Identifier: Apache-2.0
import createNative from '../../dist/wasm/hpke.browser.mjs'

const wasmUrl = new URL('../../dist/wasm/hpke.wasm', import.meta.url).href
export async function timingSuite(samples = 20000) {
  if (!globalThis.crossOriginIsolated) throw new Error('Timing requires cross-origin isolation')
  let previous = performance.now(),
    clockResolutionMs = Infinity
  for (let i = 0; i < 100000; i++) {
    const now = performance.now(),
      difference = now - previous
    if (difference > 0) clockResolutionMs = Math.min(clockResolutionMs, difference)
    previous = now
  }
  if (!Number.isFinite(clockResolutionMs) || clockResolutionMs > 0.1) {
    throw new Error(`Clock resolution is insufficient: ${clockResolutionMs} ms`)
  }
  const native = await createNative({
    locateFile: (path) => (path.endsWith('.wasm') ? wasmUrl : path),
  })
  if (!native._c2_hpke_init()) throw new Error('Could not initialize random provider')
  const pointer = native._malloc(1024)
  if (!pointer) throw new Error('Timing staging allocation failed')
  const publicPointer = pointer + 32,
    ikmPointer = pointer + 64,
    encPointer = pointer + 96
  const inputPointer = pointer + 128,
    outputPointer = pointer + 384
  native.HEAPU8.fill(0, pointer, pointer + 1024)
  native.HEAPU8[pointer] = 42
  const key = native._c2_hpke_derive(32, pointer, 32)
  if (!key) throw new Error('Timing receiver key derivation failed')
  if (!native._c2_hpke_key_export(32, key, 0, publicPointer, 32)) {
    throw new Error('Timing receiver public key export failed')
  }
  const reports = []
  try {
    for (const aead of [1, 2, 3]) {
      const contexts = [[], []]
      try {
        // Interleaved allocation prevents a class-correlated address layout.
        // Key setup and input generation occur outside the measured region.
        for (let i = 0; i < 64; i++) {
          for (const group of [0, 1]) {
            const ikm =
              group === 0 ? new Uint8Array(32) : crypto.getRandomValues(new Uint8Array(32))
            native.HEAPU8.set(ikm, ikmPointer)
            const handle = native._c2_hpke_ctx_new(32, 1, aead, 0, 0)
            if (!handle) throw new Error('Timing context allocation failed')
            contexts[group].push(handle)
            if (
              !native._c2_hpke_set_ikme(handle, ikmPointer, 32) ||
              !native._c2_hpke_encap(handle, encPointer, 32, publicPointer, 32, pointer, 0)
            ) {
              throw new Error('Timing context setup failed')
            }
            ikm.fill(0)
          }
        }
        const classes = crypto.getRandomValues(new Uint8Array(samples))
        const indices = crypto.getRandomValues(new Uint8Array(samples))
        const measurements = new Float64Array(samples)
        let batchSize = 16
        function measure(handle) {
          const start = performance.now()
          for (let repeat = 0; repeat < batchSize; repeat++) {
            if (
              native._c2_hpke_seal(handle, outputPointer, 272, inputPointer, 256, pointer, 0) !==
              272
            ) {
              throw new Error('Timing record encryption failed')
            }
          }
          return performance.now() - start
        }
        const targetDurationMs = Math.max(0.1, 16 * clockResolutionMs)
        let calibratedDurationMs = 0
        while (batchSize <= 4096) {
          const calibration = []
          for (let i = 0; i < 64; i++) calibration.push(measure(contexts[i & 1][i >> 1]))
          calibration.sort((a, b) => a - b)
          calibratedDurationMs = calibration[32]
          if (calibratedDurationMs >= targetDurationMs) break
          batchSize *= 2
        }
        if (batchSize > 4096) throw new Error('Could not calibrate timing above clock resolution')
        for (let i = 0; i < 2000; i++) measure(contexts[i & 1][(i >> 1) % 64])
        for (let i = 0; i < samples; i++) {
          classes[i] &= 1
          measurements[i] = measure(contexts[classes[i]][indices[i] % 64])
        }
        reports.push({
          aead,
          batchSize,
          clockResolutionMs,
          calibratedDurationMs,
          classes: Array.from(classes),
          measurements: Array.from(measurements),
        })
      } finally {
        for (const group of contexts) {
          for (const handle of group) native._c2_hpke_ctx_free(handle)
        }
      }
    }
    const classes = crypto.getRandomValues(new Uint8Array(2000))
    const measurements = new Float64Array(classes.length)
    for (let i = 0; i < classes.length; i++) {
      classes[i] &= 1
      const start = performance.now()
      if (classes[i]) {
        // Intentional timing difference verifies clock and analysis sensitivity.
        const end = start + 0.3
        while (performance.now() < end) {
          /* positive control only */
        }
      }
      measurements[i] = performance.now() - start
    }
    reports.push({
      positiveControl: true,
      classes: Array.from(classes),
      measurements: Array.from(measurements),
    })
    return {
      userAgent: navigator.userAgent,
      samples,
      crossOriginIsolated: true,
      clockResolutionMs,
      reports,
    }
  } finally {
    native._EVP_PKEY_free(key)
    native._OPENSSL_cleanse(pointer, 1024)
    native._free(pointer)
  }
}
