/* SPDX-License-Identifier: Apache-2.0 */
#include "bridge.h"
#ifdef __EMSCRIPTEN__
#include <emscripten.h>
#include <openssl/core_dispatch.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
/* The macro body is JavaScript; format it separately from the C provider. */
// clang-format off
EM_JS(int, host_random, (void *buf, size_t len), {
    try {
        if (!globalThis.crypto?.getRandomValues) {
            return 0;
        }
        const ptr = buf >>> 0;
        const total = len >>> 0;
        for (let i = 0; i < total; i += 65536) {
            globalThis.crypto.getRandomValues(
                HEAPU8.subarray(ptr + i, ptr + Math.min(i + 65536, total)));
        }
        return 1;
    } catch (_) {
        return 0;
    }
});
// clang-format on
static int random_bytes(void *ctx, int which, void *buf, size_t len, unsigned int strength)
{
    (void)ctx;
    (void)which;
    return strength <= 256 && host_random(buf, len);
}

static int provider_init(
    const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in, const OSSL_DISPATCH **out, void **ctx)
{
    static const OSSL_DISPATCH dispatch[] = {
        {OSSL_FUNC_PROVIDER_RANDOM_BYTES, (void (*)(void))random_bytes}, {0, NULL}};
    (void)handle;
    (void)in;
    *ctx = NULL;
    *out = dispatch;
    return 1;
}

int c2_hpke_init(void)
{
    static int initialized;
    static int builtin_added;
    static OSSL_PROVIDER *host, *defaults;
    if (initialized) {
        return 1;
    }
    if (defaults == NULL) {
        defaults = OSSL_PROVIDER_load(NULL, "default");
    }
    if (defaults == NULL) {
        return 0;
    }
    if (!builtin_added) {
        if (!OSSL_PROVIDER_add_builtin(NULL, "hpke-host", provider_init)) {
            return 0;
        }
        builtin_added = 1;
    }
    if (host == NULL) {
        host = OSSL_PROVIDER_load(NULL, "hpke-host");
    }
    if (host == NULL || !RAND_set1_random_provider(NULL, host)) {
        return 0;
    }
    initialized = 1;
    return 1;
}
#else
int c2_hpke_init(void)
{
    return 1;
}
#endif
