/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HPKE_ALGORITHMS_H
#define HPKE_ALGORITHMS_H
#include <openssl/evp.h>
#include <stddef.h>

enum {
    HPKE_KEM_P256 = 0x10,
    HPKE_KEM_P384 = 0x11,
    HPKE_KEM_P521 = 0x12,
    HPKE_KEM_X25519 = 0x20,
    HPKE_KEM_X448 = 0x21,
    HPKE_KEM_MLKEM512 = 0x40,
    HPKE_KEM_MLKEM768 = 0x41,
    HPKE_KEM_MLKEM1024 = 0x42
};

enum {
    HPKE_MODE_BASE = 0,
    HPKE_MODE_PSK = 1,
    HPKE_MODE_AUTH = 2,
    HPKE_MODE_AUTH_PSK = 3
};

enum { HPKE_ROLE_SENDER = 0, HPKE_ROLE_RECIPIENT = 1 };

#define C2_HPKE_MLKEM_SECRET_SIZE 32

typedef enum { KEM_NIST, KEM_ECX, KEM_MLKEM } KemKind;
typedef struct {
    int id, nid, kdf;
    KemKind kind;
    const char *name;
    size_t private_size, public_size, enc_size;
} KemInfo;

const KemInfo *kem_info(int id);
void clamp_private(const KemInfo *kem, unsigned char *raw);
int key_matches(const KemInfo *kem, EVP_PKEY *key);
/* Imports encoded keys and checks NIST points. ECX rejects all-zero secrets
 * during DH; standalone validation performs its own probe. Caller owns key. */
EVP_PKEY *hpke_public_import(int kem, const unsigned char *raw, size_t len);
#endif
