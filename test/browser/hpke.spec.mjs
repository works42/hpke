// SPDX-License-Identifier: Apache-2.0
import { test, expect } from '@playwright/test'
test('production bundle supports every KEM/AEAD/mode in browser and module Worker', async ({
  page,
}) => {
  const errors = []
  page.on('pageerror', (error) => errors.push(error.message))
  await page.goto('/')
  await page.waitForFunction(() => typeof globalThis.runHpkeTests === 'function')
  expect(await page.evaluate(() => globalThis.runHpkeTests())).toEqual({ main: 440, worker: 440 })
  expect(errors).toEqual([])
})
