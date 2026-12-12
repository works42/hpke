// SPDX-License-Identifier: Apache-2.0
import { build, preview } from 'vite'
const settings = {
  root: 'test/browser',
  logLevel: 'warn',
  build: { outDir: '../../.local/browser-tests', emptyOutDir: true },
}
await build(settings)
await preview({
  ...settings,
  preview: {
    host: '127.0.0.1',
    port: 8765,
    strictPort: true,
    // Higher-resolution performance clocks are needed for timing experiments.
    headers:
      process.env.HPKE_TIMING === '1'
        ? {
            'Cross-Origin-Opener-Policy': 'same-origin',
            'Cross-Origin-Embedder-Policy': 'require-corp',
          }
        : {},
  },
})
