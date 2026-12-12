/* SPDX-License-Identifier: Apache-2.0 */
#include "bridge.h"
#include "algorithms.h"
#include "kdf.h"
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>

/* draft-ietf-hpke-pq-05 serializes ML-KEM private keys as (d,z) seeds. */
static EVP_PKEY *mlkem_import(
    const KemInfo *kem, const unsigned char *raw, size_t len, int private_key)
{
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, kem->name, NULL);
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(
        private_key ? OSSL_PKEY_PARAM_ML_KEM_SEED : OSSL_PKEY_PARAM_PUB_KEY, (void *)raw, len);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(
            ctx, &key, private_key ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY *c2_hpke_key_import(int kem, const unsigned char *raw, size_t len)
{
    const KemInfo *info = kem_info(kem);
    EVP_PKEY *key = NULL;
    EC_GROUP *group = NULL;
    EC_POINT *point = NULL;
    BIGNUM *private = NULL;
    BN_CTX *bnctx = NULL;
    OSSL_PARAM_BLD *builder = NULL;
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char public[C2_HPKE_MAX_PUBLIC];
    size_t publiclen;

    ERR_clear_error();
    if (info == NULL || raw == NULL || len != info->private_size) {
        return NULL;
    }
    if (info->kind == KEM_MLKEM) {
        return mlkem_import(info, raw, len, 1);
    }
    if (info->nid == NID_undef) {
        unsigned char scalar[C2_HPKE_MAX_PRIVATE];
        memcpy(scalar, raw, len);
        clamp_private(info, scalar);
        key = EVP_PKEY_new_raw_private_key_ex(NULL, info->name, NULL, scalar, len);
        OPENSSL_cleanse(scalar, sizeof(scalar));
        return key;
    }

    group = EC_GROUP_new_by_curve_name(info->nid);
    private = BN_bin2bn(raw, (int)len, NULL);
    bnctx = BN_CTX_new();
    if (group == NULL || private == NULL || bnctx == NULL) {
        goto done;
    }
    BN_set_flags(private, BN_FLG_CONSTTIME);
    if (BN_is_zero(private) || BN_cmp(private, EC_GROUP_get0_order(group)) >= 0) {
        goto done;
    }
    point = EC_POINT_new(group);
    if (point == NULL || EC_POINT_mul(group, point, private, NULL, NULL, bnctx) != 1) {
        goto done;
    }
    publiclen = EC_POINT_point2oct(
        group, point, POINT_CONVERSION_UNCOMPRESSED, public, sizeof(public), bnctx);
    builder = OSSL_PARAM_BLD_new();
    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (publiclen == 0 || builder == NULL || ctx == NULL ||
        !OSSL_PARAM_BLD_push_utf8_string(builder, OSSL_PKEY_PARAM_GROUP_NAME, info->name, 0) ||
        !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_PRIV_KEY, private) ||
        !OSSL_PARAM_BLD_push_octet_string(builder, OSSL_PKEY_PARAM_PUB_KEY, public, publiclen)) {
        goto done;
    }
    params = OSSL_PARAM_BLD_to_param(builder);
    if (params == NULL || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) <= 0) {
        EVP_PKEY_free(key);
        key = NULL;
    }
done:
    EVP_PKEY_CTX_free(ctx);
    if (params != NULL) {
        OSSL_PARAM *secret = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY);
        if (secret != NULL) {
            OPENSSL_cleanse(secret->data, secret->data_size);
        }
    }
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(builder);
    BN_clear_free(private);
    BN_CTX_free(bnctx);
    EC_POINT_free(point);
    EC_GROUP_free(group);
    return key;
}

int c2_hpke_key_export(int kem, EVP_PKEY *key, int private_key, unsigned char *out, size_t capacity)
{
    const KemInfo *info = kem_info(kem);
    BIGNUM *private = NULL;
    size_t len;
    int result;
    ERR_clear_error();
    if (info == NULL || key == NULL || out == NULL || (private_key != 0 && private_key != 1) ||
        !key_matches(info, key)) {
        return 0;
    }
    len = private_key ? info->private_size : info->public_size;
    if (capacity < len) {
        return 0;
    }
    if (!private_key) {
        return EVP_PKEY_get_octet_string_param(
                   key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, out, len, &len) &&
            len == info->public_size;
    }
    if (info->kind == KEM_MLKEM) {
        result = EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ML_KEM_SEED, out, len, &len) &&
            len == info->private_size;
        if (!result) {
            OPENSSL_cleanse(out, info->private_size);
        }
        return result;
    }
    if (info->nid == NID_undef) {
        if (!EVP_PKEY_get_raw_private_key(key, out, &len) || len != info->private_size) {
            OPENSSL_cleanse(out, info->private_size);
            return 0;
        }
        clamp_private(info, out);
        return 1;
    }
    if (!EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &private)) {
        OPENSSL_cleanse(out, info->private_size);
        return 0;
    }
    result = BN_bn2binpad(private, out, (int)len) == (int)len;
    if (!result) {
        OPENSSL_cleanse(out, info->private_size);
    }
    BN_clear_free(private);
    return result;
}

static EVP_PKEY *generate_key(int kem, const unsigned char *ikm, size_t len)
{
    const KemInfo *info = kem_info(kem);
    const unsigned char suite[] = {'K', 'E', 'M', (unsigned char)(kem >> 8), (unsigned char)kem};
    EVP_PKEY *key = NULL;
    unsigned char prk[64], candidate[C2_HPKE_MAX_PRIVATE];
    int kdf = info->kdf;
    ERR_clear_error();
    if (info->kind == KEM_MLKEM) {
        unsigned char seed[64];
        int ok;
        if (ikm == NULL) {
            ok = RAND_priv_bytes(seed, sizeof(seed)) == 1;
        } else {
            ok = hpke_labeled_derive(HPKE_KDF_SHAKE256, suite, sizeof(suite), ikm, len,
                "DeriveKeyPair", NULL, 0, seed, sizeof(seed));
        }
        if (ok) {
            key = mlkem_import(info, seed, sizeof(seed), 1);
        }
        OPENSSL_cleanse(seed, sizeof(seed));
        return key;
    }
    if (ikm == NULL) {
        if (RAND_priv_bytes(candidate, (int)info->private_size) != 1) {
            goto done;
        }
        key = c2_hpke_derive(kem, candidate, info->private_size);
    } else if (hpke_extract(kdf, suite, sizeof(suite), "dkp_prk", NULL, 0, ikm, len, prk)) {
        if (info->kind == KEM_ECX) {
            if (hpke_expand(kdf, suite, sizeof(suite), "sk", prk, hpke_hash_size(kdf), NULL, 0,
                    candidate, info->private_size)) {
                key = c2_hpke_key_import(kem, candidate, info->private_size);
            }
        } else {
            EC_GROUP *group = EC_GROUP_new_by_curve_name(info->nid);
            BIGNUM *scalar = BN_new();
            if (group == NULL || scalar == NULL) {
                EC_GROUP_free(group);
                BN_clear_free(scalar);
                goto done;
            }
            for (unsigned int i = 0; i < 256; i++) {
                unsigned char counter = (unsigned char)i;
                if (!hpke_expand(kdf, suite, sizeof(suite), "candidate", prk, hpke_hash_size(kdf),
                        &counter, 1, candidate, info->private_size)) {
                    break;
                }
                if (kem == HPKE_KEM_P521) {
                    candidate[0] &= 1;
                }
                if (BN_bin2bn(candidate, (int)info->private_size, scalar) == NULL) {
                    break;
                }
                if (!BN_is_zero(scalar) && BN_cmp(scalar, EC_GROUP_get0_order(group)) < 0) {
                    key = c2_hpke_key_import(kem, candidate, info->private_size);
                    break;
                }
            }
            EC_GROUP_free(group);
            BN_clear_free(scalar);
        }
    }
done:
    OPENSSL_cleanse(prk, sizeof(prk));
    OPENSSL_cleanse(candidate, sizeof(candidate));
    return key;
}

EVP_PKEY *c2_hpke_keygen(int kem)
{
    return kem_info(kem) == NULL || !c2_hpke_init() ? NULL : generate_key(kem, NULL, 0);
}

EVP_PKEY *c2_hpke_derive(int kem, const unsigned char *ikm, size_t len)
{
    if (kem_info(kem) == NULL || ikm == NULL) {
        return NULL;
    }
    return generate_key(kem, ikm, len);
}

/* Real ECX exchanges validate the peer through their own DH operation. */
EVP_PKEY *hpke_public_import(int kem, const unsigned char *raw, size_t len)
{
    const KemInfo *info = kem_info(kem);
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY_CTX *check = NULL;
    OSSL_PARAM params[3];
    int result = 0;
    ERR_clear_error();
    if (info == NULL || raw == NULL || len != info->public_size) {
        return NULL;
    }
    if (info->kind == KEM_MLKEM) {
        /* Provider import performs ML-KEM's modulus and length checks. */
        return mlkem_import(info, raw, len, 0);
    }
    if (info->kind == KEM_ECX) {
        return EVP_PKEY_new_raw_public_key_ex(NULL, info->name, NULL, raw, len);
    }
    if (raw[0] == 4) {
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        params[0] =
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)info->name, 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)raw, len);
        params[2] = OSSL_PARAM_construct_end();
        if (ctx != NULL && EVP_PKEY_fromdata_init(ctx) > 0 &&
            EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) > 0) {
            check = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
            result = check != NULL && EVP_PKEY_public_check(check) > 0;
        }
    }
    EVP_PKEY_CTX_free(check);
    EVP_PKEY_CTX_free(ctx);
    if (!result) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    return key;
}

int c2_hpke_public_validate(int kem, const unsigned char *raw, size_t len)
{
    EVP_PKEY *key = hpke_public_import(kem, raw, len);
    EVP_PKEY *probe = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char private[C2_HPKE_MAX_PRIVATE] = {1};
    unsigned char secret[C2_HPKE_MAX_PRIVATE];
    size_t secretlen = sizeof(secret);
    int valid = key != NULL;
    if (valid && kem_info(kem)->kind == KEM_ECX) {
        /* Serialization has no real exchange to reject low-order peers. */
        probe = c2_hpke_key_import(kem, private, kem_info(kem)->private_size);
        ctx = probe == NULL ? NULL : EVP_PKEY_CTX_new_from_pkey(NULL, probe, NULL);
        valid = ctx != NULL && EVP_PKEY_derive_init(ctx) > 0 &&
            EVP_PKEY_derive_set_peer(ctx, key) > 0 && EVP_PKEY_derive(ctx, secret, &secretlen) > 0;
    }
    OPENSSL_cleanse(secret, sizeof(secret));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(probe);
    EVP_PKEY_free(key);
    return valid;
}
