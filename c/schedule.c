/* SPDX-License-Identifier: Apache-2.0 */
#include "context.h"
#include "algorithms.h"
#include "kdf.h"
#include "aead.h"
#include <openssl/err.h>
#include <string.h>

static void suite_id(const HPKE_CTX *ctx, unsigned char out[10])
{
    const unsigned char suite[] = {'H', 'P', 'K', 'E', (unsigned char)(ctx->kem >> 8),
        (unsigned char)ctx->kem, (unsigned char)(ctx->kdf >> 8), (unsigned char)ctx->kdf,
        (unsigned char)(ctx->aead >> 8), (unsigned char)ctx->aead};
    memcpy(out, suite, sizeof(suite));
}

/* The new single-stage framework defines Base and PSK only. RFC 9180 Auth
 * remains available for traditional DHKEM suites using the original HKDFs. */
static int one_stage_schedule(HPKE_CTX *ctx, const unsigned char *suite, size_t suitelen,
    const unsigned char *secret, size_t secretlen, const unsigned char *info, size_t infolen)
{
    size_t n = hpke_hash_size(ctx->kdf);
    size_t keylen = ctx->aead == HPKE_AEAD_EXPORT_ONLY
        ? 0
        : ctx->aead == HPKE_AEAD_AES_128_GCM ? 16 : 32;
    size_t noncelen = ctx->aead == HPKE_AEAD_EXPORT_ONLY ? 0 : 12;
    size_t secrets_len = 4 + ctx->psklen + secretlen;
    size_t context_len = 5 + ctx->idlen + infolen;
    unsigned char *secrets = NULL, *context = NULL;
    /* 32-byte max AEAD key + 12-byte nonce + 64-byte SHAKE256 exporter */
    unsigned char derived[108] = {0};
    int ok = 0;
    if (ctx->mode > HPKE_MODE_PSK || ctx->psklen > 65535 || ctx->idlen > 65535 ||
        infolen > 65535 || secretlen > 65535 || keylen + noncelen + n > sizeof(derived)) {
        return 0;
    }
    secrets = OPENSSL_malloc(secrets_len);
    context = OPENSSL_malloc(context_len);
    if (secrets == NULL || context == NULL) {
        goto done;
    }
    secrets[0] = (unsigned char)(ctx->psklen >> 8);
    secrets[1] = (unsigned char)ctx->psklen;
    if (ctx->psklen) {
        memcpy(secrets + 2, ctx->psk, ctx->psklen);
    }
    secrets[2 + ctx->psklen] = (unsigned char)(secretlen >> 8);
    secrets[3 + ctx->psklen] = (unsigned char)secretlen;
    memcpy(secrets + 4 + ctx->psklen, secret, secretlen);
    context[0] = (unsigned char)ctx->mode;
    context[1] = (unsigned char)(ctx->idlen >> 8);
    context[2] = (unsigned char)ctx->idlen;
    if (ctx->idlen) {
        memcpy(context + 3, ctx->id, ctx->idlen);
    }
    context[3 + ctx->idlen] = (unsigned char)(infolen >> 8);
    context[4 + ctx->idlen] = (unsigned char)infolen;
    if (infolen) {
        memcpy(context + 5 + ctx->idlen, info, infolen);
    }
    ok = hpke_labeled_derive(ctx->kdf, suite, suitelen, secrets, secrets_len, "secret",
        context, context_len, derived, keylen + noncelen + n);
    if (ok) {
        memcpy(ctx->key, derived, keylen);
        memcpy(ctx->nonce, derived + keylen, noncelen);
        memcpy(ctx->exporter, derived + keylen + noncelen, n);
    }
done:
    OPENSSL_clear_free(secrets, secrets_len);
    OPENSSL_clear_free(context, context_len);
    OPENSSL_cleanse(derived, sizeof(derived));
    return ok;
}

/* Retain only the traffic key, base nonce and exporter secret after setup. */
int hpke_key_schedule(HPKE_CTX *ctx, const unsigned char *secret, size_t secretlen,
    const unsigned char *info, size_t infolen)
{
    unsigned char suite[10];
    suite_id(ctx, suite);
    /* 1-byte mode + two max 64-byte hash digests */
    unsigned char context[129], extracted[64] = {0};
    size_t n = hpke_hash_size(ctx->kdf), keylen = ctx->aead == HPKE_AEAD_AES_128_GCM ? 16 : 32;
    int ok = 0;
    if ((ctx->mode & HPKE_MODE_PSK) && (ctx->psk == NULL || ctx->id == NULL)) {
        goto cleanup;
    }
    if (hpke_kdf_one_stage(ctx->kdf)) {
        ok = one_stage_schedule(ctx, suite, sizeof(suite), secret, secretlen, info, infolen);
        goto cleanup;
    }
    if (1 + 2 * n > sizeof(context)) {
        goto cleanup;
    }
    context[0] = (unsigned char)ctx->mode;
    ok = hpke_extract(ctx->kdf, suite, sizeof(suite), "psk_id_hash", NULL, 0, ctx->id, ctx->idlen,
             context + 1) &&
        hpke_extract(
            ctx->kdf, suite, sizeof(suite), "info_hash", NULL, 0, info, infolen, context + 1 + n) &&
        hpke_extract(ctx->kdf, suite, sizeof(suite), "secret", secret, secretlen, ctx->psk,
            ctx->psklen, extracted) &&
        hpke_expand(ctx->kdf, suite, sizeof(suite), "exp", extracted, n, context, 1 + 2 * n,
            ctx->exporter, n);
    if (ok && ctx->aead != HPKE_AEAD_EXPORT_ONLY) {
        ok = hpke_expand(ctx->kdf, suite, sizeof(suite), "key", extracted, n, context, 1 + 2 * n,
                 ctx->key, keylen) &&
            hpke_expand(ctx->kdf, suite, sizeof(suite), "base_nonce", extracted, n, context,
                1 + 2 * n, ctx->nonce, 12);
    }
cleanup:
    OPENSSL_cleanse(extracted, sizeof(extracted));
    OPENSSL_clear_free(ctx->psk, ctx->psklen);
    ctx->psk = NULL;
    ctx->psklen = 0;
    OPENSSL_clear_free(ctx->id, ctx->idlen);
    ctx->id = NULL;
    ctx->idlen = 0;
    OPENSSL_clear_free(ctx->ikme, ctx->ikmelen);
    ctx->ikme = NULL;
    ctx->ikmelen = 0;
    EVP_PKEY_free(ctx->auth);
    ctx->auth = NULL;
    ctx->ready = ok;
    return ok;
}

int c2_hpke_export(
    HPKE_CTX *ctx, unsigned char *out, size_t len, const unsigned char *label, size_t labellen)
{
    ERR_clear_error();
    if (ctx == NULL || !ctx->ready || (label == NULL && labellen) || (out == NULL && len) ||
        labellen > PTRDIFF_MAX) {
        return 0;
    }
    unsigned char suite[10];
    suite_id(ctx, suite);
    if (hpke_kdf_one_stage(ctx->kdf)) {
        return hpke_labeled_derive(ctx->kdf, suite, sizeof(suite), ctx->exporter,
            hpke_hash_size(ctx->kdf), "sec", label, labellen, out, len);
    }
    return hpke_expand(ctx->kdf, suite, sizeof(suite), "sec", ctx->exporter,
        hpke_hash_size(ctx->kdf), label, labellen, out, len);
}
