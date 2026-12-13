/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HPKE_BRIDGE_H
#define HPKE_BRIDGE_H
#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>

typedef struct hpke_ctx HPKE_CTX;

/* Internal interface shared by WASM and native builds. No public C ABI.
 * Returned keys/contexts are owned by the caller and freed with OpenSSL.
 * Byte pointers must reference the stated lengths in accessible memory.
 * Optional info/AAD/labels may be NULL only when their length is zero.
 */
#define C2_HPKE_MAX_PRIVATE 66
#define C2_HPKE_MAX_PUBLIC 1568

/* Key operations return NULL/0 on failure; export checks output capacity. */
EVP_PKEY *c2_hpke_keygen(int kem);
EVP_PKEY *c2_hpke_derive(int kem, const unsigned char *ikm, size_t len);
EVP_PKEY *c2_hpke_key_import(int kem, const unsigned char *raw, size_t len);
int c2_hpke_key_export(
    int kem, EVP_PKEY *key, int private_key, unsigned char *out, size_t capacity);
int c2_hpke_public_validate(int kem, const unsigned char *raw, size_t len);

/* Contexts copy PSK/public bytes and retain their own reference to auth keys.
 * Callers keep ownership of every argument passed to these functions. */
int c2_hpke_init(void);
HPKE_CTX *c2_hpke_ctx_new(int kem, int kdf, int aead, int mode, int role);
void c2_hpke_ctx_free(HPKE_CTX *ctx);
int c2_hpke_psk(
    HPKE_CTX *ctx, const unsigned char *id, size_t idlen, const unsigned char *psk, size_t len);
int c2_hpke_auth_key(HPKE_CTX *ctx, int kem, EVP_PKEY *key);
int c2_hpke_auth_public(HPKE_CTX *ctx, const unsigned char *pub, size_t len);
int c2_hpke_encap(HPKE_CTX *ctx, unsigned char *out, size_t capacity, const unsigned char *pub,
    size_t len, const unsigned char *info, size_t infolen);
int c2_hpke_decap_key(HPKE_CTX *ctx, int kem, const unsigned char *enc, size_t enclen,
    EVP_PKEY *key, const unsigned char *info, size_t infolen);

/* Seal/open return output length (including zero), -1 on failure, or -2 when
 * the sequence is exhausted. Failed operations do not advance the sequence. */
int c2_hpke_seal(HPKE_CTX *ctx, unsigned char *out, size_t capacity, const unsigned char *in,
    size_t len, const unsigned char *aad, size_t aadlen);
int c2_hpke_open(HPKE_CTX *ctx, unsigned char *out, size_t capacity, const unsigned char *in,
    size_t len, const unsigned char *aad, size_t aadlen);
/* L=0 still requires a successfully established context. */
int c2_hpke_export(
    HPKE_CTX *ctx, unsigned char *out, size_t len, const unsigned char *label, size_t labellen);
/* Consume errors from the immediately preceding HPKE operation. */
int c2_hpke_take_alloc_failure(void);
int c2_hpke_abi_version(void);
/* Sequence buffers contain exactly eight bytes, big endian. */
int c2_hpke_sequence(HPKE_CTX *ctx, unsigned char *out);

/* Test-only hooks, not imported by src/wasm.ts. */
int c2_hpke_set_ikme(HPKE_CTX *ctx, const unsigned char *ikm, size_t len);
int c2_hpke_set_sequence(HPKE_CTX *ctx, const unsigned char *in);
#endif
