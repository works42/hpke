/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HPKE_H
#define HPKE_H
#include "algorithms.h"

#define HPKE_DEFAULT_KEM HPKE_KEM_MLKEM768
#define HPKE_TAG_SIZE 16

typedef struct {
    const unsigned char *data;
    size_t len;
} HpkeBytes;

typedef struct {
    unsigned char *data;
    size_t len;
} HpkeOutput;

typedef enum {
    HPKE_OK,
    HPKE_INVALID_INPUT,
    HPKE_INVALID_KEY,
    HPKE_AUTH_FAILED,
    HPKE_OUT_OF_MEMORY,
    HPKE_INTERNAL_ERROR
} HpkeStatus;

/* Default suite, single shot. Outputs are caller-owned, disjoint, exact-size
 * buffers. Provide a non-NULL output even for zero bytes. Use results only
 * on success and clear buffers after use, including on failure. */
HpkeStatus hpke_generate_key_pair(HpkeOutput sk, HpkeOutput pk);
HpkeStatus hpke_public_from_private(HpkeBytes sk, HpkeOutput pk);
HpkeStatus hpke_deserialize_public_key(HpkeBytes raw, HpkeOutput pk);
HpkeStatus hpke_seal_base(
    HpkeBytes pk, HpkeBytes info, HpkeBytes aad, HpkeBytes pt, HpkeOutput enc, HpkeOutput ct);
HpkeStatus hpke_open_base(
    HpkeBytes enc, HpkeBytes sk, HpkeBytes info, HpkeBytes aad, HpkeBytes ct, HpkeOutput pt);
#endif
