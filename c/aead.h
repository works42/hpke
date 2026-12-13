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

/* Distinguish a rejected tag from failures setting up or running EVP. */
enum { HPKE_AEAD_ERROR = -1, HPKE_AEAD_REJECTED = 0, HPKE_AEAD_OK = 1 };

int hpke_aead_result(int aead, int sending, const unsigned char *key, const unsigned char nonce[12],
    const unsigned char *input, size_t len, const unsigned char *aad, size_t aadlen,
    unsigned char *out);

static inline int hpke_aead(int aead, int sending, const unsigned char *key,
    const unsigned char nonce[12], const unsigned char *input, size_t len, const unsigned char *aad,
    size_t aadlen, unsigned char *out)
{
    return hpke_aead_result(aead, sending, key, nonce, input, len, aad, aadlen, out) ==
        HPKE_AEAD_OK;
}
#endif
