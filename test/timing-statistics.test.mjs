// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { analyzeTiming } from './support/timing-statistics.mjs'

test('timing analysis distinguishes equal populations and a deliberately leaking control', () => {
  const classes = [],
    measurements = []
  for (let i = 0; i < 2000; i++) {
    for (const group of [0, 1]) {
      classes.push(group)
      measurements.push(1 + (i % 17) / 100)
    }
  }
  assert.equal(analyzeTiming({ classes, measurements }).detected, false)
  const leaking = measurements.map((value, i) => value + classes[i])
  assert.equal(
    analyzeTiming({ classes, measurements: leaking, positiveControl: true }).detected,
    true,
  )
  assert.throws(() => analyzeTiming({ classes, measurements: [NaN] }))
  assert.throws(() => analyzeTiming({ classes: classes.map(() => 0), measurements }))
})
