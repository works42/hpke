/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include "bridge.h"
#include "kdf.h"

/* Probe the decapsulation boundary independently of the exchange's mode.
 * Traditional same-length inputs may be valid points. ML-KEM must accept every
 * same-length ciphertext and use implicit rejection for invalid ciphertexts.
 * Return false on unexpected setup failures so fault-injection callers can
 * recover, while the fuzzer (without injected faults) treats them as failures.
 */
static int exercise_decap_inputs(int kem, EVP_PKEY *key, const unsigned char *enc, size_t enclen,
    const uint8_t *data, size_t size)
{
    unsigned char candidate[C2_HPKE_MAX_PUBLIC + 1], baseline[32], secret[32], repeated[32];
    HPKE_CTX *ctx = NULL;
    int ok = 0;
    assert(size > 0 && enclen <= C2_HPKE_MAX_PUBLIC);
    for (int trial = 0; trial < 7; trial++) {
        size_t len = enclen;
        memcpy(candidate, enc, enclen);
        candidate[enclen] = 0;
        if (trial == 1) {
            len = 0;
        }
        if (trial == 2) {
            len--;
        }
        if (trial == 3) {
            len++;
        }
        if (trial == 4) {
            memset(candidate, 0, enclen);
        }
        if (trial == 5) {
            for (size_t i = 0; i < enclen; i++) {
                candidate[i] = data[i % size];
            }
        }
        if (trial == 6) {
            candidate[data[0] % enclen] ^= 1u << (data[size - 1] % 8);
        }
        ctx = c2_hpke_ctx_new(kem, 1, 65535, 0, 1);
        if (ctx == NULL) {
            goto done;
        }
        int accepted = c2_hpke_decap_key(ctx, kem, candidate, len, key, NULL, 0);
        if (len != enclen || (trial == 4 && kem < 64)) {
            assert(!accepted);
            assert(!c2_hpke_export(ctx, secret, sizeof(secret), NULL, 0));
        } else if (accepted) {
            if (!c2_hpke_export(ctx, secret, sizeof(secret), NULL, 0)) {
                goto done;
            }
            if (trial == 0) {
                memcpy(baseline, secret, sizeof(baseline));
            }
            if (trial == 6 && kem >= 64) {
                assert(memcmp(baseline, secret, sizeof(secret)) != 0);
                c2_hpke_ctx_free(ctx);
                ctx = c2_hpke_ctx_new(kem, 1, 65535, 0, 1);
                if (ctx == NULL || !c2_hpke_decap_key(ctx, kem, candidate, len, key, NULL, 0) ||
                    !c2_hpke_export(ctx, repeated, sizeof(repeated), NULL, 0)) {
                    goto done;
                }
                assert(memcmp(secret, repeated, sizeof(secret)) == 0);
            }
        } else if (trial == 0 || kem >= 64) {
            goto done;
        } else {
            assert(!c2_hpke_export(ctx, secret, sizeof(secret), NULL, 0));
        }
        c2_hpke_ctx_free(ctx);
        ctx = NULL;
    }
    ok = 1;
done:
    c2_hpke_ctx_free(ctx);
    OPENSSL_cleanse(baseline, sizeof(baseline));
    OPENSSL_cleanse(secret, sizeof(secret));
    OPENSSL_cleanse(repeated, sizeof(repeated));
    return ok;
}

/* Return false only when allocation/provider setup failed. Used with injected
 * allocation failures as well as fully instrumented random-input fuzzing. */
static int exercise_hpke(const uint8_t *data, size_t size)
{
    const int kems[] = {16, 17, 18, 32, 33, 64, 65, 66};
    const int lengths[] = {32, 48, 66, 32, 56, 64, 64, 64};
    const int aeads[] = {1, 2, 3, 65535};
    const int kdfs[] = {1, 2, 3, 16, 17};
    if (size < 4) {
        return 1;
    }
    int index = data[0] % 8, kem = kems[index], nsk = lengths[index];
    int kdf = kdfs[data[1] % 5], aead = aeads[data[2] % 4];
    int mode = data[3] % (kem >= 64 || hpke_kdf_one_stage(kdf) ? 2 : 4);
    EVP_PKEY *receiver_key = NULL, *sender_key = NULL, *invalid = NULL;
    HPKE_CTX *sender = NULL, *receiver = NULL;
    unsigned char seed[66], private[66], public[C2_HPKE_MAX_PUBLIC],
        sender_public[C2_HPKE_MAX_PUBLIC];
    unsigned char enc[C2_HPKE_MAX_PUBLIC], ct[4112], pt[4096], secret1[64], secret2[64],
        sequence[8];
    const unsigned char aad[] = {0, 255, 17, 0};
    const unsigned char id[] = {0, 255, 0, 1};
    unsigned char psk[32];
    int ok = 0;
    size_t bodylen = size - 4 > 4096 ? 4096 : size - 4;
    const size_t public_lengths[] = {65, 97, 133, 32, 56, 800, 1184, 1568};
    const size_t enc_lengths[] = {65, 97, 133, 32, 56, 768, 1088, 1568};
    size_t npk = public_lengths[index], nenc = enc_lengths[index];
    for (int i = 0; i < nsk; i++) {
        seed[i] = data[(size_t)i % size] ^ (unsigned char)i;
    }
    memset(psk, 42, sizeof(psk));
    receiver_key = c2_hpke_derive(kem, seed, nsk);
    seed[0] ^= 0x55;
    sender_key = c2_hpke_derive(kem, seed, nsk);
    if (receiver_key == NULL || sender_key == NULL) {
        goto done;
    }
    if (!c2_hpke_key_export(kem, receiver_key, 0, public, sizeof(public)) ||
        !c2_hpke_key_export(kem, receiver_key, 1, private, sizeof(private)) ||
        !c2_hpke_key_export(kem, sender_key, 0, sender_public, sizeof(sender_public))) {
        goto done;
    }
    /* In-range pointers with malformed lengths, points and scalars. */
    invalid = c2_hpke_key_import(kem, data, size < (size_t)nsk ? size : (size_t)nsk);
    EVP_PKEY_free(invalid);
    invalid = NULL;
    (void)c2_hpke_public_validate(kem, data, size < npk ? size : npk);
    sender = c2_hpke_ctx_new(kem, kdf, aead, mode, 0);
    receiver = c2_hpke_ctx_new(kem, kdf, aead, mode, 1);
    if (sender == NULL || receiver == NULL) {
        goto done;
    }
    if ((mode & 1) &&
        (!c2_hpke_psk(sender, id, sizeof(id), psk, sizeof(psk)) ||
            !c2_hpke_psk(receiver, id, sizeof(id), psk, sizeof(psk)))) {
        goto done;
    }
    if (mode & 2) {
        if (c2_hpke_auth_key(sender, kem, sender_key) != 1 ||
            c2_hpke_auth_public(receiver, sender_public, npk) != 1) {
            goto done;
        }
    }
    if (c2_hpke_set_ikme(sender, seed, kem >= 64 ? 32 : nsk) != 1 ||
        !c2_hpke_encap(sender, enc, nenc, public, npk, aad, sizeof(aad)) ||
        !c2_hpke_decap_key(receiver, kem, enc, nenc, receiver_key, aad, sizeof(aad)) ||
        !exercise_decap_inputs(kem, receiver_key, enc, nenc, data, size)) {
        goto done;
    }
    if (!c2_hpke_export(sender, secret1, 64, aad, sizeof(aad)) ||
        !c2_hpke_export(receiver, secret2, 64, aad, sizeof(aad))) {
        goto done;
    }
    assert(memcmp(secret1, secret2, sizeof(secret1)) == 0);
    if (aead != 65535) {
        int length = c2_hpke_seal(sender, ct, sizeof(ct), data + 4, bodylen, aad, sizeof(aad));
        if (length < 0) {
            goto done;
        }
        ct[length - 1] ^= 1;
        assert(c2_hpke_open(receiver, pt, sizeof(pt), ct, length, aad, sizeof(aad)) == -1);
        if (!c2_hpke_sequence(receiver, sequence)) {
            goto done;
        }
        for (size_t i = 0; i < sizeof(sequence); i++) {
            assert(sequence[i] == 0);
        }
        ct[length - 1] ^= 1;
        int opened = c2_hpke_open(receiver, pt, sizeof(pt), ct, length, aad, sizeof(aad));
        if (opened < 0) {
            goto done;
        }
        assert(opened == (int)bodylen && memcmp(pt, data + 4, bodylen) == 0);
    }
    ok = 1;
done:
    c2_hpke_ctx_free(sender);
    c2_hpke_ctx_free(receiver);
    EVP_PKEY_free(receiver_key);
    EVP_PKEY_free(sender_key);
    OPENSSL_cleanse(seed, sizeof(seed));
    OPENSSL_cleanse(private, sizeof(private));
    OPENSSL_cleanse(pt, sizeof(pt));
    OPENSSL_cleanse(psk, sizeof(psk));
    OPENSSL_cleanse(secret1, sizeof(secret1));
    OPENSSL_cleanse(secret2, sizeof(secret2));
    return ok;
}
