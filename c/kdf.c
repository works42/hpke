/* SPDX-License-Identifier: Apache-2.0 */
#include "kdf.h"
#include <stdint.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

size_t hpke_hash_size(int kdf)
{
    switch (kdf) {
    case HPKE_KDF_HKDF_SHA256:
    case HPKE_KDF_SHAKE128:
        return 32;
    case HPKE_KDF_HKDF_SHA384:
        return 48;
    case HPKE_KDF_HKDF_SHA512:
    case HPKE_KDF_SHAKE256:
        return 64;
    default:
        return 0;
    }
}

int hpke_kdf_one_stage(int kdf)
{
    return kdf == HPKE_KDF_SHAKE128 || kdf == HPKE_KDF_SHAKE256;
}

size_t hpke_export_limit(int kdf)
{
    return hpke_kdf_one_stage(kdf) ? 65535 : 255 * hpke_hash_size(kdf);
}

/* Only RFC label encoding is assembled here. HKDF Extract and Expand run
 * through OpenSSL's public EVP_KDF implementation, without a fallback. */
static int labeled_hkdf(int kdf, int mode, const unsigned char *suite, size_t suitelen,
    const char *label, const unsigned char *salt, size_t saltlen,
    const unsigned char *key, size_t keylen, const unsigned char *input, size_t inputlen,
    unsigned char *out, size_t outlen)
{
    const char *digest = kdf == HPKE_KDF_HKDF_SHA256
        ? "SHA256"
        : kdf == HPKE_KDF_HKDF_SHA384 ? "SHA384" : "SHA512";
    int expanding = mode == EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    size_t offset = expanding ? 2 : 0;
    EVP_KDF *algorithm = NULL;
    EVP_KDF_CTX *ctx = NULL;
    unsigned char *encoded = NULL;
    int ok = 0;
    if (kdf < HPKE_KDF_HKDF_SHA256 || kdf > HPKE_KDF_HKDF_SHA512 || label == NULL ||
        (suitelen && suite == NULL) || (saltlen && salt == NULL) || (keylen && key == NULL) ||
        (inputlen && input == NULL) || (outlen && out == NULL)) {
        return 0;
    }
    size_t label_len = strlen(label), prefix = 7 + suitelen + label_len;
    if (prefix > PTRDIFF_MAX - offset || inputlen > PTRDIFF_MAX - prefix - offset ||
        (expanding && prefix + offset + inputlen > C2_HPKE_HKDF_MAX_INFO)) {
        return 0;
    }
    if (outlen == 0) {
        return 1;
    }
    encoded = OPENSSL_malloc(prefix + offset + inputlen);
    if (encoded == NULL) {
        goto done;
    }
    if (expanding) {
        encoded[0] = (unsigned char)(outlen >> 8);
        encoded[1] = (unsigned char)outlen;
    }
    memcpy(encoded + offset, "HPKE-v1", 7);
    memcpy(encoded + offset + 7, suite, suitelen);
    memcpy(encoded + offset + 7 + suitelen, label, label_len);
    if (inputlen) {
        memcpy(encoded + offset + prefix, input, inputlen);
    }
    algorithm = EVP_KDF_fetch(NULL, "HKDF", NULL);
    ctx = algorithm == NULL ? NULL : EVP_KDF_CTX_new(algorithm);
    OSSL_PARAM params[] = {
        OSSL_PARAM_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)digest, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, saltlen ? (void *)salt : (void *)"", saltlen),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY,
            expanding ? (keylen ? (void *)key : (void *)"") : encoded,
            expanding ? keylen : prefix + inputlen),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, expanding ? encoded : (void *)"",
            expanding ? prefix + offset + inputlen : 0),
        OSSL_PARAM_END,
    };
    ok = ctx != NULL && EVP_KDF_derive(ctx, out, outlen, params) > 0;
done:
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(algorithm);
    OPENSSL_clear_free(encoded, prefix + offset + inputlen);
    return ok;
}

int hpke_extract(int kdf, const unsigned char *suite, size_t suitelen, const char *label,
    const unsigned char *salt, size_t saltlen, const unsigned char *ikm, size_t ikmlen,
    unsigned char *out)
{
    if (out == NULL || kdf < HPKE_KDF_HKDF_SHA256 || kdf > HPKE_KDF_HKDF_SHA512) {
        return 0;
    }
    return labeled_hkdf(kdf, EVP_KDF_HKDF_MODE_EXTRACT_ONLY, suite, suitelen, label,
        salt, saltlen, NULL, 0, ikm, ikmlen, out, hpke_hash_size(kdf));
}

int hpke_expand(int kdf, const unsigned char *suite, size_t suitelen, const char *label,
    const unsigned char *prk, size_t prklen, const unsigned char *info, size_t infolen,
    unsigned char *out, size_t len)
{
    if (kdf < HPKE_KDF_HKDF_SHA256 || kdf > HPKE_KDF_HKDF_SHA512 || len > hpke_export_limit(kdf)) {
        return 0;
    }
    return labeled_hkdf(kdf, EVP_KDF_HKDF_MODE_EXPAND_ONLY, suite, suitelen, label,
        NULL, 0, prk, prklen, info, infolen, out, len);
}

/* hpke-hpke-06 section 4.4: stream label encoding into public OpenSSL SHAKE. */
int hpke_labeled_derive(int kdf, const unsigned char *suite, size_t suitelen,
    const unsigned char *ikm, size_t ikmlen, const char *label,
    const unsigned char *context, size_t contextlen, unsigned char *out, size_t len)
{
    if (!hpke_kdf_one_stage(kdf) || label == NULL || (suitelen && suite == NULL) ||
        len > 65535 || (ikmlen && ikm == NULL) || (contextlen && context == NULL) ||
        (len && out == NULL)) {
        return 0;
    }
    size_t label_len = strlen(label);
    if (label_len > 65535) {
        return 0;
    }
    unsigned char label_size[] = {(unsigned char)(label_len >> 8), (unsigned char)label_len};
    unsigned char output_size[] = {(unsigned char)(len >> 8), (unsigned char)len};
    EVP_MD_CTX *ctx = NULL;
    int ok = 0;
    if (!len) {
        return 1;
    }
    ctx = EVP_MD_CTX_new();
    ok = ctx != NULL &&
        EVP_DigestInit_ex(ctx, kdf == HPKE_KDF_SHAKE128 ? EVP_shake128() : EVP_shake256(), NULL) >
            0 &&
        (!ikmlen || EVP_DigestUpdate(ctx, ikm, ikmlen) > 0) &&
        EVP_DigestUpdate(ctx, "HPKE-v1", 7) > 0 &&
        EVP_DigestUpdate(ctx, suite, suitelen) > 0 &&
        EVP_DigestUpdate(ctx, label_size, sizeof(label_size)) > 0 &&
        EVP_DigestUpdate(ctx, label, label_len) > 0 &&
        EVP_DigestUpdate(ctx, output_size, sizeof(output_size)) > 0 &&
        (!contextlen || EVP_DigestUpdate(ctx, context, contextlen) > 0) &&
        EVP_DigestFinalXOF(ctx, out, len) > 0;
    EVP_MD_CTX_free(ctx);
    return ok;
}
