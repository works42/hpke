/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HPKE_KDF_H
#define HPKE_KDF_H
#include <stddef.h>
#define C2_HPKE_HKDF_MAX_INFO 32768

enum {
    HPKE_KDF_HKDF_SHA256 = 1,
    HPKE_KDF_HKDF_SHA384 = 2,
    HPKE_KDF_HKDF_SHA512 = 3,
    HPKE_KDF_SHAKE128 = 0x10,
    HPKE_KDF_SHAKE256 = 0x11
};

size_t hpke_hash_size(int kdf);
int hpke_kdf_one_stage(int kdf);
size_t hpke_export_limit(int kdf);
int hpke_extract(int kdf, const unsigned char *suite, size_t suitelen, const char *label,
    const unsigned char *salt, size_t saltlen, const unsigned char *ikm, size_t ikmlen,
    unsigned char *out);
int hpke_expand(int kdf, const unsigned char *suite, size_t suitelen, const char *label,
    const unsigned char *prk, size_t prklen, const unsigned char *info, size_t infolen,
    unsigned char *out, size_t len);
int hpke_labeled_derive(int kdf, const unsigned char *suite, size_t suitelen,
    const unsigned char *ikm, size_t ikmlen, const char *label,
    const unsigned char *context, size_t contextlen, unsigned char *out, size_t len);
#endif
