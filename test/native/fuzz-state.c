/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "bridge.h"
#include "kdf.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) {
        return 0;
    }
    unsigned char seed[32] = {1}, public[32], enc[32], ciphertext[32], plaintext[16];
    unsigned char id[1] = {1}, sequence[8], before[8], left[32], right[32];
    const int kdfs[] = {1, 2, 3, 16, 17};
    int kdf = kdfs[data[2] % 5];
    int mode = data[0] % (hpke_kdf_one_stage(kdf) ? 2 : 4), aead = 1 + data[1] % 3;
    seed[1] = data[2];
    EVP_PKEY *key = c2_hpke_derive(32, seed, sizeof(seed));
    HPKE_CTX *sender = c2_hpke_ctx_new(32, kdf, aead, mode, 0);
    HPKE_CTX *receiver = c2_hpke_ctx_new(32, kdf, aead, mode, 1);
    assert(key != NULL && sender != NULL && receiver != NULL);
    assert(c2_hpke_key_export(32, key, 0, public, sizeof(public)));
    assert(c2_hpke_seal(sender, ciphertext, sizeof(ciphertext), seed, 1, NULL, 0) == -1);
    assert(!c2_hpke_export(receiver, right, sizeof(right), NULL, 0));
    if (mode & 1) {
        assert(c2_hpke_psk(sender, id, 1, seed, sizeof(seed)));
        assert(c2_hpke_psk(receiver, id, 1, seed, sizeof(seed)));
        assert(!c2_hpke_psk(sender, id, 1, seed, sizeof(seed)));
    }
    if (mode & 2) {
        assert(c2_hpke_auth_key(sender, 32, key));
        assert(c2_hpke_auth_public(receiver, public, sizeof(public)));
    }
    assert(c2_hpke_set_ikme(sender, seed, sizeof(seed)));
    assert(c2_hpke_encap(sender, enc, sizeof(enc), public, sizeof(public), NULL, 0));
    assert(c2_hpke_decap_key(receiver, 32, enc, sizeof(enc), key, NULL, 0));
    for (size_t i = 3; i < size && i < 67; i++) {
        assert(c2_hpke_sequence(sender, before));
        switch (data[i] % 6) {
        case 0:
        case 1:
            assert(c2_hpke_seal(sender, ciphertext, sizeof(ciphertext), seed, 1, NULL, 0) == 17);
            ciphertext[16] ^= 1;
            assert(c2_hpke_open(receiver, plaintext, sizeof(plaintext), ciphertext, 17, NULL, 0) == -1);
            assert(c2_hpke_sequence(receiver, sequence));
            assert(memcmp(sequence, before, 8) == 0);
            ciphertext[16] ^= 1;
            assert(c2_hpke_open(receiver, plaintext, sizeof(plaintext), ciphertext, 17, NULL, 0) == 1);
            assert(plaintext[0] == seed[0]);
            continue;
        case 2:
            assert(c2_hpke_open(sender, plaintext, sizeof(plaintext), ciphertext, 17, NULL, 0) == -1);
            assert(c2_hpke_seal(receiver, ciphertext, sizeof(ciphertext), seed, 1, NULL, 0) == -1);
            break;
        case 3:
            assert(!c2_hpke_encap(sender, enc, sizeof(enc), public, sizeof(public), NULL, 0));
            assert(!c2_hpke_decap_key(receiver, 32, enc, sizeof(enc), key, NULL, 0));
            assert(!c2_hpke_psk(sender, id, 1, seed, sizeof(seed)));
            assert(!c2_hpke_auth_key(sender, 32, key));
            break;
        case 4:
            assert(c2_hpke_seal(sender, ciphertext, 16, seed, 1, NULL, 0) == -1);
            assert(c2_hpke_open(receiver, plaintext, sizeof(plaintext), ciphertext, 15, NULL, 0) == -1);
            break;
        case 5:
            assert(c2_hpke_export(sender, left, sizeof(left), data + i, 1));
            assert(c2_hpke_export(receiver, right, sizeof(right), data + i, 1));
            assert(memcmp(left, right, sizeof(left)) == 0);
            break;
        }
        assert(c2_hpke_sequence(sender, sequence));
        assert(memcmp(sequence, before, 8) == 0);
        assert(c2_hpke_sequence(receiver, sequence));
        assert(memcmp(sequence, before, 8) == 0);
    }
    memset(sequence, 255, sizeof(sequence));
    assert(c2_hpke_set_sequence(receiver, sequence));
    assert(c2_hpke_open(receiver, plaintext, sizeof(plaintext), ciphertext, 17, NULL, 0) == -2);
    c2_hpke_ctx_free(sender);
    c2_hpke_ctx_free(receiver);
    EVP_PKEY_free(key);
    return 0;
}
