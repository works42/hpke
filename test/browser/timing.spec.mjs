// SPDX-License-Identifier: Apache-2.0
import { test, expect } from '@playwright/test'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { analyzeTiming } from '../support/timing-statistics.mjs'

test('release WASM secret-key timing regression with a positive control in main and Worker', async ({
  page,
  browser,
}, testInfo) => {
  await page.goto('/')
  await page.waitForFunction(() => typeof globalThis.runHpkeTiming === 'function')
  const raw = await page.evaluate(() => globalThis.runHpkeTiming())
  const analyses = Object.fromEntries(
    Object.entries(raw).map(([environment, result]) => [
      environment,
      result.reports.map((report) => ({ aead: report.aead, ...analyzeTiming(report) })),
    ]),
  )
  const report = {
    browser: testInfo.project.name,
    browserVersion: browser.version(),
    scope: 'release WASM traffic encryption; fixed-vs-random secrets; not a constant-time proof',
    raw,
    analyses,
  }
  const directory = '.local/timing-results'
  await mkdir(directory, { recursive: true })
  await writeFile(
    join(directory, `timing-${testInfo.project.name}.json`),
    JSON.stringify(report) + '\n',
  )
  await testInfo.attach('timing-summary', {
    body: JSON.stringify(analyses, null, 2),
    contentType: 'application/json',
  })
  for (const [environment, cases] of Object.entries(analyses)) {
    for (const result of cases) {
      console.log(
        JSON.stringify({
          environment,
          aead: result.aead,
          positiveControl: result.positiveControl,
          maxT: result.maxT,
        }),
      )
      expect(result.detected, `${environment}/${result.aead ?? 'positive control'}`).toBe(
        result.positiveControl,
      )
    }
  }
})
