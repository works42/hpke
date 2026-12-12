// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdir, readFile, writeFile } from 'node:fs/promises'

const manifest = JSON.parse(
  await readFile(new URL('./security-inputs.json', import.meta.url), 'utf8'),
)

export async function securityInput(name, entry = manifest.files[name], override) {
  assert.ok(entry, `Unknown security input: ${name}`)
  const directory = new URL(`../../.local/security-inputs/${entry.sha256}/`, import.meta.url)
  const path = new URL(name, directory)
  let downloaded = false
  let raw
  try {
    raw = await readFile(override ?? path)
  } catch (error) {
    if (override || error.code !== 'ENOENT') throw error
    const response = await fetch(entry.url, { signal: AbortSignal.timeout(60000) })
    assert.ok(response.ok, `Security input HTTP ${response.status}: ${name}`)
    downloaded = true
    raw = new Uint8Array(await response.arrayBuffer())
  }
  assert.equal(
    createHash('sha256').update(raw).digest('hex'),
    entry.sha256,
    `Security input checksum mismatch: ${name}`,
  )
  if (downloaded) {
    await mkdir(directory, { recursive: true })
    await writeFile(path, raw)
  }
  return JSON.parse(new TextDecoder().decode(raw))
}
