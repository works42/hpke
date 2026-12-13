/* SPDX-License-Identifier: Apache-2.0 */
#include "aead.h"
#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>

/* OpenSSL owns every AEAD primitive, including GCM authentication. Callers
 * keep decrypted staging output private until this function reports success. */
int hpke_aead_result(int aead, int sending, const unsigned char *key, const unsigned char nonce[12],
    const unsigned char *input, size_t len, const unsigned char *aad, size_t aadlen,
    unsigned char *out)
{
    const EVP_CIPHER *cipher;
    EVP_CIPHER_CTX *ctx = NULL;
    int n = 0, final = 0, result = HPKE_AEAD_ERROR;
    if (len > INT_MAX - 16 || aadlen > INT_MAX || key == NULL || nonce == NULL || out == NULL ||
        (len && input == NULL) || (aadlen && aad == NULL) || (sending != 0 && sending != 1)) {
        return HPKE_AEAD_ERROR;
    }
    switch (aead) {
    case HPKE_AEAD_AES_128_GCM:
        cipher = EVP_aes_128_gcm();
        break;
    case HPKE_AEAD_AES_256_GCM:
        cipher = EVP_aes_256_gcm();
        break;
    case HPKE_AEAD_CHACHA20_POLY1305:
        cipher = EVP_chacha20_poly1305();
        break;
    default:
        return HPKE_AEAD_ERROR;
    }
    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL || !EVP_CipherInit_ex(ctx, cipher, NULL, key, nonce, sending)) {
        goto done;
    }
    if (aadlen && !EVP_CipherUpdate(ctx, NULL, &n, aad, (int)aadlen)) {
        goto done;
    }
    if (!sending && !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(input + len))) {
        goto done;
    }
    if (!EVP_CipherUpdate(ctx, out, &n, len ? input : (const unsigned char *)"", (int)len) ||
        n != (int)len) {
        goto done;
    }
    if (!EVP_CipherFinal_ex(ctx, out + n, &final)) {
        if (!sending) {
            result = HPKE_AEAD_REJECTED;
        }
        goto done;
    }
    if (final != 0) {
        goto done;
    }
    if (sending && !EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, out + len)) {
        goto done;
    }
    result = HPKE_AEAD_OK;
done:
    EVP_CIPHER_CTX_free(ctx);
    if (result != HPKE_AEAD_OK) {
        OPENSSL_cleanse(out, len + (sending ? 16 : 0));
    }
    return result;
}
