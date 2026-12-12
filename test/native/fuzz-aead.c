/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "aead.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 46) {
        return 0;
    }
    int aead = 1 + data[0] % 3;
    size_t aadlen = data[1] % (size - 45);
    const unsigned char *key = data + 2, *nonce = data + 34, *aad = data + 46;
    size_t msglen = size - 46 - aadlen;
    if (msglen > 4096 || aadlen > 4096) {
        return 0;
    }
    const unsigned char *message = aad + aadlen;
    unsigned char ciphertext[4112], plaintext[4096];
    assert(hpke_aead(aead, 1, key, nonce, message, msglen, aad, aadlen, ciphertext));
    assert(hpke_aead(aead, 0, key, nonce, ciphertext, msglen, aad, aadlen, plaintext));
    assert(memcmp(message, plaintext, msglen) == 0);
    ciphertext[msglen + data[0] % 16] ^= (unsigned char)(1u << (data[1] % 8));
    assert(!hpke_aead(aead, 0, key, nonce, ciphertext, msglen, aad, aadlen, plaintext));
    return 0;
}
