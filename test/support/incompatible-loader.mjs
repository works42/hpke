// SPDX-License-Identifier: Apache-2.0
import create from '../../dist/wasm/hpke.mjs'

export default async function incompatibleLoader(options) {
  const native = await create(options)
  native._c2_hpke_abi_version = import.meta.url.endsWith('?missing') ? undefined : () => 0
  return native
}
