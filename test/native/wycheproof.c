/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include "aead.h"

static uint32_t read_integer(FILE *file)
{
    unsigned char bytes[4];
    assert(fread(bytes, 1, 4, file) == 4);
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
        ((uint32_t)bytes[2] << 8) | bytes[3];
}

static unsigned char *read_bytes(FILE *file, size_t length)
{
    assert(length <= 1024 * 1024);
    unsigned char *buffer = malloc(length + 32);
    assert(buffer != NULL);
    assert(fread(buffer, 1, length, file) == length);
    return buffer;
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    FILE *file = fopen(argv[1], "rb");
    assert(file != NULL);
    uint32_t count = read_integer(file);
    for (uint32_t i = 0; i < count; i++) {
        int aead = (int)read_integer(file);
        uint32_t case_id = read_integer(file);
        int valid = (int)read_integer(file);
        size_t keylen = read_integer(file), aadlen = read_integer(file);
        size_t msglen = read_integer(file), ctlen = read_integer(file);
        assert((aead == 1 && keylen == 16) || ((aead == 2 || aead == 3) && keylen == 32));
        assert(msglen == ctlen);
        unsigned char *key = read_bytes(file, keylen), *nonce = read_bytes(file, 12);
        unsigned char *aad = read_bytes(file, aadlen), *message = read_bytes(file, msglen);
        unsigned char *ciphertext = read_bytes(file, ctlen + 16);
        unsigned char *output = calloc(msglen + 32, 1);
        assert(output != NULL);
        int opened = hpke_aead(aead, 0, key, nonce, ciphertext, ctlen, aad, aadlen, output);
        if (opened != valid) {
            fprintf(stderr, "Wycheproof AEAD %d case %u expected %d, got %d\n",
                aead, case_id, valid, opened);
            abort();
        }
        if (valid) {
            assert(memcmp(output, message, msglen) == 0);
            assert(hpke_aead(aead, 1, key, nonce, message, msglen, aad, aadlen, output));
            assert(memcmp(output, ciphertext, ctlen + 16) == 0);
        }
        OPENSSL_cleanse(key, keylen);
        OPENSSL_cleanse(message, msglen);
        OPENSSL_cleanse(output, msglen + 32);
        free(key);
        free(nonce);
        free(aad);
        free(message);
        free(ciphertext);
        free(output);
    }
    assert(fgetc(file) == EOF);
    fclose(file);
    OPENSSL_cleanup();
    printf("Wycheproof AEAD: %u HPKE-compatible cases passed under ASan/UBSan\n", count);
    return 0;
}
