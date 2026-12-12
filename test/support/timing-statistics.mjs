// SPDX-License-Identifier: Apache-2.0
function statistics(values) {
  let count = 0,
    mean = 0,
    m2 = 0
  for (const value of values) {
    count++
    const delta = value - mean
    mean += delta / count
    m2 += delta * (value - mean)
  }
  return { count, mean, variance: count > 1 ? m2 / (count - 1) : 0 }
}

export function analyzeTiming({ classes, measurements, positiveControl = false }) {
  if (
    classes.length !== measurements.length ||
    classes.length < 2000 ||
    classes.some((group) => group !== 0 && group !== 1) ||
    measurements.some((value) => !Number.isFinite(value) || value < 0)
  ) {
    throw new Error('Invalid timing measurements')
  }
  const sorted = [...measurements].sort((a, b) => a - b)
  const tests = []
  for (const percentile of positiveControl ? [1] : [1, 0.99, 0.95, 0.9]) {
    // Cropping is pooled, predetermined, and independent of the secret class.
    const limit = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * percentile))]
    const groups = [[], []]
    for (let i = 0; i < measurements.length; i++) {
      if (measurements[i] <= limit) groups[classes[i]].push(measurements[i])
    }
    const [left, right] = groups.map(statistics)
    if (Math.min(left.count, right.count) < 500) throw new Error('Too few timing samples')
    const denominator = Math.sqrt(left.variance / left.count + right.variance / right.count)
    const t =
      denominator === 0
        ? left.mean === right.mean
          ? 0
          : Number.MAX_VALUE
        : Math.abs(left.mean - right.mean) / denominator
    tests.push({ percentile, left, right, t })
  }
  const maxT = Math.max(...tests.map((test) => test.t))
  return { threshold: 10, maxT, detected: maxT > 10, positiveControl, tests }
}
