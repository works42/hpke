// SPDX-License-Identifier: Apache-2.0
import { execFileSync } from 'node:child_process'

const image = process.env.HPKE_BROWSER_IMAGE
const args = ['node_modules/@playwright/test/cli.js', 'test', ...process.argv.slice(2)]
if (image) {
  const user = `${process.getuid()}:${process.getgid()}`
  const mount = `${process.cwd()}:/work`
  execFileSync('docker', [
    'run', '--rm', '--init', '--ipc=host', '--user', user, '-v', mount, '-w', '/work',
    '-e', 'CI=1', '-e', 'HPKE_TIMING', image, 'node', ...args,
  ], { stdio: 'inherit' })
} else {
  execFileSync(process.execPath, args, { stdio: 'inherit' })
}
