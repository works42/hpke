/* SPDX-License-Identifier: Apache-2.0 */
#include "hpke.h"
#include "aead.h"
#include "context.h"
#include "kdf.h"
#include <limits.h>
#include <openssl/err.h>
#include <openssl/proverr.h>
#include <string.h>

static HpkeStatus backend_error(void)
{
    return c2_hpke_take_alloc_failure() ? HPKE_OUT_OF_MEMORY : HPKE_INTERNAL_ERROR;
}

/* ML-KEM public key checks run inside provider import. Only validation and
 * encapsulation accept public keys. Scan all errors, giving OOM priority. */
static HpkeStatus public_key_error(void)
{
    HpkeStatus status = HPKE_INTERNAL_ERROR;
    unsigned long error;
    while ((error = ERR_get_error()) != 0) {
        if (ERR_GET_REASON(error) == ERR_R_MALLOC_FAILURE) {
            status = HPKE_OUT_OF_MEMORY;
        } else if (status == HPKE_INTERNAL_ERROR && ERR_GET_LIB(error) == ERR_LIB_PROV &&
            ERR_GET_REASON(error) == PROV_R_INVALID_KEY) {
            status = HPKE_INVALID_KEY;
        }
    }
    return status;
}

HpkeStatus hpke_generate_key_pair(HpkeOutput sk, HpkeOutput pk)
{
    const KemInfo *kem = kem_info(HPKE_DEFAULT_KEM);
    if (!sk.data || !pk.data || sk.len != kem->private_size || pk.len != kem->public_size) {
        return HPKE_INVALID_INPUT;
    }
    EVP_PKEY *key = c2_hpke_keygen(kem->id);
    int ok = key && c2_hpke_key_export(kem->id, key, 0, pk.data, pk.len) &&
        c2_hpke_key_export(kem->id, key, 1, sk.data, sk.len);
    HpkeStatus status = ok ? HPKE_OK : backend_error();
    EVP_PKEY_free(key);
    return status;
}

HpkeStatus hpke_public_from_private(HpkeBytes sk, HpkeOutput pk)
{
    const KemInfo *kem = kem_info(HPKE_DEFAULT_KEM);
    if (!sk.data || !pk.data || sk.len != kem->private_size || pk.len != kem->public_size) {
        return HPKE_INVALID_INPUT;
    }
    EVP_PKEY *key = c2_hpke_key_import(kem->id, sk.data, sk.len);
    int ok = key && c2_hpke_key_export(kem->id, key, 0, pk.data, pk.len);
    HpkeStatus status = ok ? HPKE_OK : backend_error();
    EVP_PKEY_free(key);
    return status;
}

HpkeStatus hpke_deserialize_public_key(HpkeBytes raw, HpkeOutput pk)
{
    if (!raw.data || !pk.data || raw.len != kem_info(HPKE_DEFAULT_KEM)->public_size ||
        pk.len != raw.len) {
        return HPKE_INVALID_INPUT;
    }
    if (!c2_hpke_public_validate(HPKE_DEFAULT_KEM, raw.data, raw.len)) {
        return public_key_error();
    }
    memcpy(pk.data, raw.data, raw.len);
    return HPKE_OK;
}

static HPKE_CTX *base_context(int role)
{
    return c2_hpke_ctx_new(
        HPKE_DEFAULT_KEM, HPKE_KDF_HKDF_SHA384, HPKE_AEAD_AES_256_GCM, HPKE_MODE_BASE, role);
}

static int valid_input(HpkeBytes input)
{
    return (input.data || !input.len) && input.len <= INT_MAX;
}

HpkeStatus hpke_seal_base(
    HpkeBytes pk, HpkeBytes info, HpkeBytes aad, HpkeBytes pt, HpkeOutput enc, HpkeOutput ct)
{
    const KemInfo *kem = kem_info(HPKE_DEFAULT_KEM);
    if (!pk.data || !enc.data || !ct.data || !valid_input(info) || !valid_input(aad) ||
        !valid_input(pt) || pk.len != kem->public_size || enc.len != kem->enc_size ||
        pt.len > INT_MAX - HPKE_TAG_SIZE || ct.len != pt.len + HPKE_TAG_SIZE) {
        return HPKE_INVALID_INPUT;
    }
    HPKE_CTX *ctx = base_context(HPKE_ROLE_SENDER);
    if (!ctx) {
        return HPKE_OUT_OF_MEMORY;
    }
    HpkeStatus status = HPKE_OK;
    if (!c2_hpke_encap(ctx, enc.data, enc.len, pk.data, pk.len, info.data, info.len)) {
        status = public_key_error();
    } else if (c2_hpke_seal(ctx, ct.data, ct.len, pt.data, pt.len, aad.data, aad.len) !=
        (int)ct.len) {
        status = backend_error();
    }
    c2_hpke_ctx_free(ctx);
    return status;
}

HpkeStatus hpke_open_base(
    HpkeBytes enc, HpkeBytes sk, HpkeBytes info, HpkeBytes aad, HpkeBytes ct, HpkeOutput pt)
{
    const KemInfo *kem = kem_info(HPKE_DEFAULT_KEM);
    if (!sk.data || !enc.data || !ct.data || !pt.data || !valid_input(info) || !valid_input(aad) ||
        sk.len != kem->private_size || enc.len != kem->enc_size || ct.len < HPKE_TAG_SIZE ||
        ct.len > INT_MAX - HPKE_TAG_SIZE || pt.len != ct.len - HPKE_TAG_SIZE) {
        return HPKE_INVALID_INPUT;
    }
    EVP_PKEY *key = c2_hpke_key_import(kem->id, sk.data, sk.len);
    if (!key) {
        return backend_error();
    }
    HPKE_CTX *ctx = base_context(HPKE_ROLE_RECIPIENT);
    HpkeStatus status;
    if (!ctx) {
        status = HPKE_OUT_OF_MEMORY;
    } else if (!c2_hpke_decap_key(ctx, kem->id, enc.data, enc.len, key, info.data, info.len)) {
        status = backend_error();
    } else {
        int n = hpke_open_result(ctx, pt.data, pt.len, ct.data, ct.len, aad.data, aad.len);
        if (n == HPKE_AUTH_REJECTED) {
            status = HPKE_AUTH_FAILED;
        } else {
            status = n == (int)pt.len ? HPKE_OK : backend_error();
        }
    }
    c2_hpke_ctx_free(ctx);
    EVP_PKEY_free(key);
    return status;
}
