// SPDX-License-Identifier: Apache-2.0
import { defineConfig } from '@playwright/test'

const timing = process.env.HPKE_TIMING === '1'

export default defineConfig({
  testDir: 'test/browser',
  testMatch: timing ? 'timing.spec.mjs' : 'hpke.spec.mjs',
  timeout: timing ? 300000 : 120000,
  outputDir: timing ? 'test-results/timing' : 'test-results/functional',
  workers: 1,
  use: { baseURL: 'http://127.0.0.1:8765', headless: true },
  projects: ['chromium', 'firefox', 'webkit'].map((browserName) => ({
    name: browserName,
    use: {
      browserName,
      ...(browserName === 'webkit' && process.env.HPKE_WEBKIT_EXECUTABLE
        ? { launchOptions: { executablePath: process.env.HPKE_WEBKIT_EXECUTABLE } }
        : {}),
    },
  })),
  webServer: {
    command: 'node test/browser/serve.mjs',
    url: 'http://127.0.0.1:8765',
    timeout: 60000,
    reuseExistingServer: false,
  },
  reporter: 'list',
})
