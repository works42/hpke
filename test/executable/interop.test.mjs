// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { readFile } from 'node:fs/promises'
import { test } from 'node:test'
import { checkBuild } from '../build/check-build.mjs'
import { createHpke } from '../../dist/index.js'
import { fails } from '../support/helpers.mjs'

const target = `linux-${process.arch === 'x64' ? 'amd64' : process.arch}`
const executable = process.env.HPKE_BIN ?? `build/${target}/hpke`
const wasm = await checkBuild()
if (!process.env.HPKE_BIN) {
  execFileSync('python3', ['tools/build-native.py', '--check', '--target', target], {
    stdio: 'inherit',
  })
  const native = JSON.parse(await readFile(`build/${target}/build.json`, 'utf8'))
  assert.equal(native.upstreamSourceHash, wasm.upstreamSourceHash)
}
const ready = Buffer.from('00000003010000', 'hex')
const empty = Buffer.alloc(0)

function field(bytes) {
  const prefix = Buffer.alloc(4)
  prefix.writeUInt32BE(bytes.length)
  return Buffer.concat([prefix, bytes])
}

function run(input, status = 0) {
  const result = spawnSync(executable, { input, timeout: 15000, maxBuffer: 32 << 20 })
  assert.ifError(result.error)
  assert.equal(result.status, status, result.stderr.toString())
  assert.equal(result.stderr.length, 0)
  assert.deepEqual(result.stdout.subarray(0, ready.length), ready)
  return result.stdout.subarray(ready.length)
}

function request(op, args, status = 0) {
  const output = run(field(Buffer.concat([Buffer.of(1, op), ...args.map(field)])))
  assert.equal(output.readUInt32BE(), output.length - 4)
  assert.deepEqual(output.subarray(4, 7), Buffer.of(1, op, status))
  if (status) assert.equal(output.length, 7)
  const fields = []
  for (let i = 7; i < output.length;) {
    const n = output.readUInt32BE(i)
    i += 4
    assert.ok(n <= output.length - i)
    fields.push(output.subarray(i, i + n))
    i += n
  }
  return fields
}

test('both key sources work in both directions with the npm default suite', async () => {
  const hpke = await createHpke()
  try {
    const suite = hpke.suite()
    for (const [sk, pk] of [request(1, []), suite.GenerateKeyPair()]) {
      assert.equal(sk.length, 64)
      assert.equal(pk.length, 1184)
      assert.deepEqual(request(2, [sk]), [Buffer.from(pk)])
      assert.deepEqual(request(3, [pk]), [Buffer.from(pk)])
      assert.deepEqual(suite.pk(sk), suite.DeserializePublicKey(pk))
      for (const [info, aad, pt] of [
        [empty, empty, empty],
        [Buffer.of(0, 255), Buffer.of(1, 0), Buffer.of(0, 128, 255)],
        [empty, Buffer.of(3), Buffer.alloc(65537, 42)],
      ]) {
        const [enc, ct] = request(4, [pk, info, aad, pt])
        assert.equal(enc.length, 1088)
        assert.equal(ct.length, pt.length + 16)
        assert.deepEqual(Buffer.from(suite.OpenBase(enc, sk, info, aad, ct)), pt)
        const [wasmEnc, wasmCt] = suite.SealBase(pk, info, aad, pt)
        assert.deepEqual(request(5, [wasmEnc, sk, info, aad, wasmCt]), [pt])
      }
      sk.fill(0)
    }
  } finally {
    hpke.close()
  }
})

test('authentication failures have one IPC status and one WASM code', async (t) => {
  const hpke = await createHpke()
  t.after(hpke.close)
  const suite = hpke.suite()
  const [sk, pk] = request(1, [])
  const [wrong] = request(1, [])
  t.after(() => {
    sk.fill(0)
    wrong.fill(0)
  })
  const info = Buffer.of(1),
    aad = Buffer.of(2)
  const [enc, ct] = request(4, [pk, info, aad, Buffer.of(42)])
  const change = (bytes, index = 0) => {
    const copy = Buffer.from(bytes)
    copy[index] ^= 1
    return copy
  }
  for (const args of [
    [enc, wrong, info, aad, ct],
    [change(enc), sk, info, aad, ct],
    [enc, sk, change(info), aad, ct],
    [enc, sk, info, change(aad), ct],
    [enc, sk, info, aad, change(ct)],
    [enc, sk, info, aad, change(ct, 16)],
  ]) {
    request(5, args, 3)
    fails(() => suite.OpenBase(...args), 'OpenError')
  }
  for (const args of [
    [enc, sk, info, aad, ct.subarray(0, 15)],
    [enc.subarray(1), sk, info, aad, ct],
  ]) {
    request(5, args, 1)
    fails(() => suite.OpenBase(...args), 'InvalidInput')
  }
})

test('malformed fields, invalid public keys and metadata limits', () => {
  const invalid = Buffer.alloc(1184, 255)
  request(1, [empty], 1)
  request(2, [Buffer.alloc(2400)], 1)
  request(3, [invalid], 2)
  request(4, [invalid, empty, empty, empty], 2)
  request(4, [invalid, empty, empty], 1)
  const over = Buffer.alloc(1048577)
  request(4, [invalid, over, empty, empty], 6)
  request(4, [invalid, empty, over, empty], 6)
  request(5, [Buffer.alloc(1088), Buffer.alloc(64), empty, over, Buffer.alloc(16)], 6)
})

test('metadata and message bounds include the maximum size', () => {
  const [sk, pk] = request(1, [])
  const metadata = Buffer.alloc(1 << 20, 1)
  const pt = Buffer.alloc(16 << 20, 2)
  const [enc, ct] = request(4, [pk, metadata, metadata, pt])
  assert.equal(ct.length, pt.length + 16)
  const [opened] = request(5, [enc, sk, metadata, metadata, ct])
  assert.ok(opened.equals(pt))
  request(4, [pk, empty, empty, Buffer.alloc(pt.length + 1)], 6)
  request(5, [enc, sk, empty, empty, Buffer.alloc(ct.length + 1)], 6)
})

test('complete errors preserve framing, partial and oversized frames are fatal', () => {
  const frames = [
    empty,
    Buffer.of(1),
    Buffer.of(2, 1),
    Buffer.of(1, 0),
    Buffer.of(1, 2, 255, 255, 255, 255),
  ]
  const errors = [
    [255, 1],
    [255, 1],
    [1, 5],
    [0, 4],
    [2, 1],
  ]
  assert.deepEqual(
    run(Buffer.concat(frames.map(field))),
    Buffer.concat(errors.map(([op, status]) => field(Buffer.of(1, op, status)))),
  )
  for (const hex of ['00', '00000002', '0000000201', '02000001', 'ffffffff']) {
    assert.equal(run(Buffer.from(hex, 'hex'), 1).length, 0)
  }
  assert.equal(run(empty).length, 0)
})
