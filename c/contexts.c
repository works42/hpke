/* SPDX-License-Identifier: Apache-2.0 */
#include "context.h"
#include "algorithms.h"
#include "kdf.h"
#include "aead.h"
#include <limits.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>

void c2_hpke_ctx_free(HPKE_CTX *ctx)
{
    if (ctx == NULL) {
        return;
    }
    OPENSSL_clear_free(ctx->psk, ctx->psklen);
    OPENSSL_clear_free(ctx->id, ctx->idlen);
    OPENSSL_clear_free(ctx->authpub, ctx->authlen);
    OPENSSL_clear_free(ctx->ikme, ctx->ikmelen);
    EVP_PKEY_free(ctx->auth);
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

HPKE_CTX *c2_hpke_ctx_new(int kem, int kdf, int aead, int mode, int role)
{
    ERR_clear_error();
    const KemInfo *descriptor = kem_info(kem);
    if (descriptor == NULL || !hpke_hash_size(kdf) ||
        (aead != HPKE_AEAD_AES_128_GCM && aead != HPKE_AEAD_AES_256_GCM &&
            aead != HPKE_AEAD_CHACHA20_POLY1305 && aead != HPKE_AEAD_EXPORT_ONLY) ||
        mode < HPKE_MODE_BASE || mode > HPKE_MODE_AUTH_PSK ||
        (role != HPKE_ROLE_SENDER && role != HPKE_ROLE_RECIPIENT) ||
        ((descriptor->kind == KEM_MLKEM || hpke_kdf_one_stage(kdf)) && (mode & HPKE_MODE_AUTH))) {
        return NULL;
    }
    HPKE_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL) {
        ctx->kem = kem;
        ctx->kdf = kdf;
        ctx->aead = aead;
        ctx->mode = mode;
        ctx->role = role;
    }
    return ctx;
}

int c2_hpke_psk(
    HPKE_CTX *ctx, const unsigned char *id, size_t idlen, const unsigned char *psk, size_t len)
{
    unsigned char *psk_copy = NULL, *id_copy = NULL;
    ERR_clear_error();
    if (ctx == NULL || ctx->ready || !(ctx->mode & HPKE_MODE_PSK) || ctx->psk != NULL ||
        id == NULL || !idlen || psk == NULL || len < 32 ||
        (hpke_kdf_one_stage(ctx->kdf) && (len > 65535 || idlen > 65535))) {
        return 0;
    }
    psk_copy = OPENSSL_memdup(psk, len);
    id_copy = psk_copy == NULL ? NULL : OPENSSL_memdup(id, idlen);
    if (psk_copy == NULL || id_copy == NULL) {
        OPENSSL_clear_free(psk_copy, len);
        OPENSSL_clear_free(id_copy, idlen);
        return 0;
    }
    ctx->psk = psk_copy;
    ctx->psklen = len;
    ctx->id = id_copy;
    ctx->idlen = idlen;
    return 1;
}

int c2_hpke_auth_key(HPKE_CTX *ctx, int kem, EVP_PKEY *key)
{
    ERR_clear_error();
    if (ctx == NULL || ctx->ready || ctx->auth != NULL || !(ctx->mode & HPKE_MODE_AUTH) ||
        ctx->role != HPKE_ROLE_SENDER || kem != ctx->kem || key == NULL ||
        !key_matches(kem_info(kem), key) || !EVP_PKEY_up_ref(key)) {
        return 0;
    }
    ctx->auth = key;
    return 1;
}

int c2_hpke_auth_public(HPKE_CTX *ctx, const unsigned char *pub, size_t len)
{
    ERR_clear_error();
    if (ctx == NULL || ctx->ready || ctx->authpub != NULL || !(ctx->mode & HPKE_MODE_AUTH) ||
        ctx->role != HPKE_ROLE_RECIPIENT || !c2_hpke_public_validate(ctx->kem, pub, len)) {
        return 0;
    }
    ctx->authpub = OPENSSL_memdup(pub, len);
    ctx->authlen = len;
    return ctx->authpub != NULL;
}

int c2_hpke_set_ikme(HPKE_CTX *ctx, const unsigned char *ikm, size_t len)
{
    if (ctx == NULL || ctx->ready || ctx->ikme != NULL || ikm == NULL) {
        return 0;
    }
    ctx->ikme = OPENSSL_memdup(ikm, len ? len : 1);
    ctx->ikmelen = len;
    return ctx->ikme != NULL;
}

static int derive_dh(EVP_PKEY *private_key, EVP_PKEY *public_key, unsigned char *out, size_t *len)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, private_key, NULL);
    int ok = ctx != NULL && EVP_PKEY_derive_init(ctx) > 0 &&
        EVP_PKEY_derive_set_peer(ctx, public_key) > 0 && EVP_PKEY_derive(ctx, out, len) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

/* RFC 9180 §4.1: authenticated DH appends the static sender exchange and key. */
static int dhkem_shared_secret(HPKE_CTX *ctx, EVP_PKEY *local, EVP_PKEY *remote,
    const unsigned char *enc, size_t enclen, const unsigned char *pkR, size_t pkRlen,
    unsigned char *secret, size_t *secretlen)
{
    unsigned char dhvalue[132] = {0}, eae[64] = {0}, kemctx[3 * 133];
    size_t first = 66, second = 66, used = enclen + pkRlen;
    int kdf = kem_info(ctx->kem)->kdf, ok = 0;
    const unsigned char suite[] = {
        'K', 'E', 'M', (unsigned char)(ctx->kem >> 8), (unsigned char)ctx->kem};
    EVP_PKEY *authpub = NULL;
    if (!derive_dh(local, remote, dhvalue, &first)) {
        goto done;
    }
    memcpy(kemctx, enc, enclen);
    memcpy(kemctx + enclen, pkR, pkRlen);
    if (ctx->mode & HPKE_MODE_AUTH) {
        if (ctx->role == HPKE_ROLE_SENDER) {
            if (ctx->auth == NULL || !derive_dh(ctx->auth, remote, dhvalue + first, &second) ||
                !c2_hpke_key_export(ctx->kem, ctx->auth, 0, kemctx + used, sizeof(kemctx) - used)) {
                goto done;
            }
        } else {
            authpub = hpke_public_import(ctx->kem, ctx->authpub, ctx->authlen);
            if (authpub == NULL || !derive_dh(local, authpub, dhvalue + first, &second)) {
                goto done;
            }
            memcpy(kemctx + used, ctx->authpub, ctx->authlen);
        }
        used += kem_info(ctx->kem)->public_size;
        first += second;
    }
    *secretlen = hpke_hash_size(kdf);
    ok = hpke_extract(kdf, suite, sizeof(suite), "eae_prk", NULL, 0, dhvalue, first, eae) &&
        hpke_expand(kdf, suite, sizeof(suite), "shared_secret", eae, *secretlen, kemctx, used,
            secret, *secretlen);
done:
    EVP_PKEY_free(authpub);
    OPENSSL_cleanse(dhvalue, sizeof(dhvalue));
    OPENSSL_cleanse(eae, sizeof(eae));
    return ok;
}

int c2_hpke_encap(HPKE_CTX *ctx, unsigned char *out, size_t capacity, const unsigned char *pub,
    size_t len, const unsigned char *info, size_t infolen)
{
    unsigned char secret[64] = {0};
    size_t secretlen = sizeof(secret), enclen = capacity;
    EVP_PKEY *remote = NULL, *local = NULL;
    EVP_PKEY_CTX *kem = NULL;
    int ok = 0;
    ERR_clear_error();
    if (ctx == NULL || ctx->ready || ctx->role != HPKE_ROLE_SENDER || out == NULL ||
        (info == NULL && infolen) ||
        ((ctx->mode & HPKE_MODE_PSK) && (ctx->psk == NULL || ctx->id == NULL)) ||
        ((ctx->mode & HPKE_MODE_AUTH) && ctx->auth == NULL) || !c2_hpke_init()) {
        return 0;
    }
    const KemInfo *descriptor = kem_info(ctx->kem);
    size_t expected = descriptor->enc_size;
    if (capacity < expected) {
        return 0;
    }
    remote = hpke_public_import(ctx->kem, pub, len);
    if (remote == NULL) {
        goto done;
    }
    if (descriptor->kind == KEM_MLKEM) {
        kem = EVP_PKEY_CTX_new_from_pkey(NULL, remote, NULL);
        if (kem == NULL || EVP_PKEY_encapsulate_init(kem, NULL) <= 0) {
            goto done;
        }
        if (ctx->ikme != NULL) {
            OSSL_PARAM params[] = {
                OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, ctx->ikme, ctx->ikmelen),
                OSSL_PARAM_END};
            if (ctx->ikmelen != C2_HPKE_MLKEM_SECRET_SIZE ||
                EVP_PKEY_CTX_set_params(kem, params) <= 0) {
                goto done;
            }
        }
        if (EVP_PKEY_encapsulate(kem, out, &enclen, secret, &secretlen) <= 0 ||
            enclen != expected || secretlen != C2_HPKE_MLKEM_SECRET_SIZE) {
            goto done;
        }
    } else {
        local = ctx->ikme != NULL ? c2_hpke_derive(ctx->kem, ctx->ikme, ctx->ikmelen)
                                  : c2_hpke_keygen(ctx->kem);
        if (local == NULL || !c2_hpke_key_export(ctx->kem, local, 0, out, capacity) ||
            !dhkem_shared_secret(ctx, local, remote, out, expected, pub, len, secret, &secretlen)) {
            goto done;
        }
    }
    ok = hpke_key_schedule(ctx, secret, secretlen, info, infolen);
done:
    EVP_PKEY_free(local);
    EVP_PKEY_free(remote);
    EVP_PKEY_CTX_free(kem);
    OPENSSL_cleanse(secret, sizeof(secret));
    return ok;
}

int c2_hpke_decap_key(HPKE_CTX *ctx, int kemid, const unsigned char *enc, size_t enclen,
    EVP_PKEY *key, const unsigned char *info, size_t infolen)
{
    unsigned char secret[64] = {0}, public[C2_HPKE_MAX_PUBLIC];
    size_t secretlen = sizeof(secret);
    EVP_PKEY *remote = NULL;
    EVP_PKEY_CTX *kem = NULL;
    int ok = 0;
    ERR_clear_error();
    if (ctx == NULL || ctx->ready || ctx->role != HPKE_ROLE_RECIPIENT || kemid != ctx->kem ||
        enc == NULL || key == NULL || !key_matches(kem_info(kemid), key) ||
        (info == NULL && infolen) ||
        ((ctx->mode & HPKE_MODE_PSK) && (ctx->psk == NULL || ctx->id == NULL)) ||
        ((ctx->mode & HPKE_MODE_AUTH) && ctx->authpub == NULL)) {
        return 0;
    }
    const KemInfo *descriptor = kem_info(kemid);
    if (enclen != descriptor->enc_size) {
        return 0;
    }
    if (descriptor->kind == KEM_MLKEM) {
        kem = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        if (kem == NULL || EVP_PKEY_decapsulate_init(kem, NULL) <= 0 ||
            EVP_PKEY_decapsulate(kem, secret, &secretlen, enc, enclen) <= 0 ||
            secretlen != C2_HPKE_MLKEM_SECRET_SIZE || ERR_peek_error() != 0) {
            goto done;
        }
    } else {
        remote = hpke_public_import(kemid, enc, enclen);
        size_t pklen = descriptor->public_size;
        if (remote == NULL || !c2_hpke_key_export(kemid, key, 0, public, sizeof(public)) ||
            !dhkem_shared_secret(
                ctx, key, remote, enc, enclen, public, pklen, secret, &secretlen)) {
            goto done;
        }
    }
    ok = hpke_key_schedule(ctx, secret, secretlen, info, infolen);
done:
    EVP_PKEY_free(remote);
    EVP_PKEY_CTX_free(kem);
    OPENSSL_cleanse(secret, sizeof(secret));
    return ok;
}

static int crypt_message(HPKE_CTX *ctx, int sending, unsigned char *out, size_t capacity,
    const unsigned char *in, size_t len, const unsigned char *aad, size_t aadlen)
{
    unsigned char nonce[12];
    ERR_clear_error();
    if (ctx == NULL || !ctx->ready ||
        ctx->role != (sending ? HPKE_ROLE_SENDER : HPKE_ROLE_RECIPIENT) ||
        ctx->aead == HPKE_AEAD_EXPORT_ONLY || out == NULL || (in == NULL && len) ||
        (aad == NULL && aadlen) || (!sending && len < 16) || len > INT_MAX - 16 ||
        aadlen > INT_MAX) {
        return -1;
    }
    size_t plainlen = sending ? len : len - 16, outlen = plainlen + (sending ? 16 : 0);
    if (capacity < outlen) {
        return -1;
    }
    if (ctx->sequence == UINT64_MAX) {
        return -2;
    }
    memcpy(nonce, ctx->nonce, 12);
    uint64_t seq = ctx->sequence;
    for (int i = 11; i >= 4; i--) {
        nonce[i] ^= (unsigned char)seq;
        seq >>= 8;
    }
    int result =
        hpke_aead_result(ctx->aead, sending, ctx->key, nonce, in, plainlen, aad, aadlen, out);
    OPENSSL_cleanse(nonce, sizeof(nonce));
    if (result != HPKE_AEAD_OK) {
        return result == HPKE_AEAD_REJECTED ? HPKE_AUTH_REJECTED : -1;
    }
    /* Authentication failure leaves this sequence available for a correct retry. */
    ctx->sequence++;
    return (int)outlen;
}

int c2_hpke_seal(HPKE_CTX *ctx, unsigned char *out, size_t cap, const unsigned char *in, size_t len,
    const unsigned char *aad, size_t aadlen)
{
    return crypt_message(ctx, 1, out, cap, in, len, aad, aadlen);
}
int hpke_open_result(HPKE_CTX *ctx, unsigned char *out, size_t cap, const unsigned char *in,
    size_t len, const unsigned char *aad, size_t aadlen)
{
    return crypt_message(ctx, 0, out, cap, in, len, aad, aadlen);
}
int c2_hpke_open(HPKE_CTX *ctx, unsigned char *out, size_t cap, const unsigned char *in, size_t len,
    const unsigned char *aad, size_t aadlen)
{
    int result = hpke_open_result(ctx, out, cap, in, len, aad, aadlen);
    return result == HPKE_AUTH_REJECTED ? -1 : result;
}
int c2_hpke_sequence(HPKE_CTX *ctx, unsigned char *out)
{
    if (ctx == NULL || out == NULL) {
        return 0;
    }
    uint64_t seq = ctx->sequence;
    for (int i = 7; i >= 0; i--) {
        out[i] = (unsigned char)seq;
        seq >>= 8;
    }
    return 1;
}

int c2_hpke_set_sequence(HPKE_CTX *ctx, const unsigned char *in)
{
    if (ctx == NULL || ctx->role == HPKE_ROLE_SENDER || in == NULL) {
        return 0;
    }
    ctx->sequence = 0;
    for (int i = 0; i < 8; i++) {
        ctx->sequence = (ctx->sequence << 8) | in[i];
    }
    return 1;
}

int c2_hpke_take_alloc_failure(void)
{
    unsigned long error;
    int failed = 0;
    while ((error = ERR_get_error()) != 0) {
        if (ERR_GET_REASON(error) == ERR_R_MALLOC_FAILURE) {
            failed = 1;
        }
    }
    return failed;
}

int c2_hpke_abi_version(void)
{
    return 0x48504b49;
}
