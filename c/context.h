/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HPKE_CONTEXT_H
#define HPKE_CONTEXT_H
#include "bridge.h"

struct hpke_ctx {
    int kem, kdf, aead, mode, role, ready;
    uint64_t sequence;
    unsigned char key[32], nonce[12], exporter[64];
    /* Owned copies; setup consumes and clears PSK and deterministic IKM. */
    unsigned char *psk, *id, *authpub, *ikme;
    size_t psklen, idlen, authlen, ikmelen;
    EVP_PKEY *auth; /* Retained reference, released after setup or on close. */
};

int hpke_key_schedule(HPKE_CTX *ctx, const unsigned char *secret, size_t secretlen,
    const unsigned char *info, size_t infolen);

#define HPKE_AUTH_REJECTED (-3)
int hpke_open_result(HPKE_CTX *ctx, unsigned char *out, size_t cap, const unsigned char *in,
    size_t len, const unsigned char *aad, size_t aadlen);
#endif
