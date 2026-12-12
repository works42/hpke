/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HPKE_AEAD_H
#define HPKE_AEAD_H
#include <stddef.h>

enum {
    HPKE_AEAD_AES_128_GCM = 1,
    HPKE_AEAD_AES_256_GCM = 2,
    HPKE_AEAD_CHACHA20_POLY1305 = 3,
    HPKE_AEAD_EXPORT_ONLY = 0xffff
};

int hpke_aead(int aead, int sending, const unsigned char *key, const unsigned char nonce[12],
    const unsigned char *input, size_t len, const unsigned char *aad, size_t aadlen,
    unsigned char *out);
#endif
