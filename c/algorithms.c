/* SPDX-License-Identifier: Apache-2.0 */
#include "algorithms.h"
#include "kdf.h"
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
static const KemInfo kems[] = {
    {HPKE_KEM_P256, NID_X9_62_prime256v1, HPKE_KDF_HKDF_SHA256, KEM_NIST, "prime256v1", 32, 65, 65},
    {HPKE_KEM_P384, NID_secp384r1, HPKE_KDF_HKDF_SHA384, KEM_NIST, "secp384r1", 48, 97, 97},
    {HPKE_KEM_P521, NID_secp521r1, HPKE_KDF_HKDF_SHA512, KEM_NIST, "secp521r1", 66, 133, 133},
    {HPKE_KEM_X25519, NID_undef, HPKE_KDF_HKDF_SHA256, KEM_ECX, "X25519", 32, 32, 32},
    {HPKE_KEM_X448, NID_undef, HPKE_KDF_HKDF_SHA512, KEM_ECX, "X448", 56, 56, 56},
    {HPKE_KEM_MLKEM512, NID_undef, 0, KEM_MLKEM, "ML-KEM-512", 64, 800, 768},
    {HPKE_KEM_MLKEM768, NID_undef, 0, KEM_MLKEM, "ML-KEM-768", 64, 1184, 1088},
    {HPKE_KEM_MLKEM1024, NID_undef, 0, KEM_MLKEM, "ML-KEM-1024", 64, 1568, 1568},
};

const KemInfo *kem_info(int id)
{
    for (size_t i = 0; i < sizeof(kems) / sizeof(kems[0]); i++) {
        if (kems[i].id == id) {
            return &kems[i];
        }
    }
    return NULL;
}

/* RFC 9180 section 7.1.2; called only for ECX keys. */
void clamp_private(const KemInfo *kem, unsigned char *raw)
{
    raw[0] &= kem->id == HPKE_KEM_X25519 ? 248 : 252;
    if (kem->id == HPKE_KEM_X25519) {
        raw[31] = (raw[31] & 127) | 64;
    } else {
        raw[55] |= 128;
    }
}

int key_matches(const KemInfo *kem, EVP_PKEY *key)
{
    char group[32];
    size_t len;
    if (kem->nid == NID_undef) {
        return EVP_PKEY_is_a(key, kem->name);
    }
    return EVP_PKEY_is_a(key, "EC") && EVP_PKEY_get_group_name(key, group, sizeof(group), &len) &&
        OBJ_txt2nid(group) == kem->nid;
}
