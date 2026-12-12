// SPDX-License-Identifier: Apache-2.0
import { smoke } from './smoke.mjs'

globalThis.runHpkeTiming = async () => {
  const { timingSuite } = await import('./timing.mjs')
  const main = await timingSuite()
  const worker = new Worker(new URL('./timing-worker.mjs', import.meta.url), { type: 'module' })
  try {
    const result = await new Promise((resolve, reject) => {
      worker.onmessage = ({ data }) => (data.error ? reject(new Error(data.error)) : resolve(data))
      worker.onerror = (event) => reject(new Error(event.message))
      worker.postMessage({ samples: 20000 })
    })
    return { main, worker: result }
  } finally {
    worker.terminate()
  }
}

globalThis.runHpkeTests = async () => {
  const main = await smoke()
  const worker = new Worker(new URL('./worker.mjs', import.meta.url), { type: 'module' })
  try {
    const offloaded = await new Promise((resolve, reject) => {
      worker.onmessage = ({ data }) => (data.error ? reject(new Error(data.error)) : resolve(data))
      worker.onerror = (event) => reject(new Error(event.message))
      worker.postMessage('run')
    })
    return { main, worker: offloaded }
  } finally {
    worker.terminate()
  }
}
