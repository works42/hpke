// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { copyFile, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../../', import.meta.url))
const temporary = await mkdtemp(join(tmpdir(), 'hpke-package-'))
const examples = ['single-message', 'consecutive-messages', 'export-secret']
const consumerOptions = { cwd: temporary, stdio: 'inherit', timeout: 30000 }

function runSample(input) {
  execFileSync(process.execPath, ['--input-type=module', '-'], {
    cwd: temporary,
    input,
    timeout: 30000,
  })
}

function checkTypes(file, ...options) {
  const tsc = join(root, 'node_modules/typescript/bin/tsc')
  const flags = [
    '--ignoreConfig',
    '--noEmit',
    '--strict',
    '--module',
    'NodeNext',
    '--target',
    'ES2022',
  ]
  execFileSync(process.execPath, [tsc, ...flags, ...options, file], consumerOptions)
}

try {
  const result = execFileSync(
    'npm',
    ['pack', '--ignore-scripts', '--json', '--pack-destination', temporary],
    { cwd: root, encoding: 'utf8' },
  )
  const [packed] = Object.values(JSON.parse(result))
  const sources = await readdir(join(root, 'src'), { recursive: true })
  const emitted = sources
    .filter((name) => name.endsWith('.ts') && !name.endsWith('.d.ts'))
    .flatMap((name) => [
      'dist/' + name.replace(/\.ts$/, '.js'),
      'dist/' + name.replace(/\.ts$/, '.d.ts'),
    ])
  assert.deepEqual(
    packed.files.map((file) => file.path).sort(),
    [
      'LICENSE',
      'LICENSE.openssl',
      'README.md',
      'package.json',
      'docs/conformance.md',
      'docs/errors.md',
      'docs/security-assurance.md',
      ...emitted,
      ...examples.map((name) => `examples/${name}.mjs`),
      'dist/wasm/hpke.mjs',
      'dist/wasm/hpke.browser.mjs',
      'dist/wasm/hpke.wasm',
      'dist/wasm/build.json',
    ].sort(),
    'Unexpected package contents',
  )
  await writeFile(join(temporary, 'package.json'), '{"private":true,"type":"module"}')
  const tarball = join(temporary, packed.filename)
  execFileSync(
    'npm',
    ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--no-package-lock', tarball],
    { cwd: temporary, timeout: 120000 },
  )
  const installed = join(temporary, 'node_modules', packed.name)
  runSample(`
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { HpkeError } from '@works42/hpke'
import { createHpke as createSlimHpke, HpkeError as SlimError } from '@works42/hpke/slim'
assert.equal(HpkeError, SlimError)
await assert.rejects(import('@works42/hpke/dist/wasm.js'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' })
await assert.rejects(createSlimHpke(), error => error instanceof HpkeError && error.code === 'InvalidInput')
const wasm = await readFile(new URL(import.meta.resolve('@works42/hpke/hpke.wasm')))
const hpke = await createSlimHpke({ wasm: await WebAssembly.compile(wasm) })
hpke.close()
`)
  for (const name of examples) {
    execFileSync(process.execPath, [join(installed, 'examples', name + '.mjs')], consumerOptions)
  }
  const readme = await readFile(join(installed, 'README.md'), 'utf8')
  const samples = [...readme.matchAll(/```js\n([\s\S]*?)```/g)]
  assert.ok(samples.length > 0, 'Expected at least one runnable JavaScript example in README.md')
  for (const [, code] of samples) runSample(code)

  const types = (await readFile(join(root, 'test/types.ts'), 'utf8'))
    .replace("'../src/index.js'", JSON.stringify(packed.name))
    .replace("'../src/slim.js'", JSON.stringify(packed.name + '/slim'))
  await writeFile(join(temporary, 'types.ts'), types)
  checkTypes('types.ts', '--lib', 'ES2022,DOM,ESNext.Disposable')
  await writeFile(
    join(temporary, 'es2022-consumer.ts'),
    `import { createHpke } from ${JSON.stringify(packed.name)}\nexport async function run() {\n  const hpke = await createHpke()\n  const [, ctx] = hpke.suite().SetupBaseS(new Uint8Array(1184), new Uint8Array())\n  ctx.close()\n  hpke.close()\n}\n`,
  )
  checkTypes('es2022-consumer.ts')
  // The release job publishes these exact bytes after all remaining checks pass.
  if (process.env.HPKE_TARBALL) await copyFile(tarball, process.env.HPKE_TARBALL)
  console.log(
    `Verified ${packed.filename}: exact file list, installed runtime, README samples and public types`,
  )
} finally {
  await rm(temporary, { recursive: true, force: true })
}
