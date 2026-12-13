/* SPDX-License-Identifier: Apache-2.0 */
#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <openssl/err.h>
#include "common.h"
#include "kdf.h"
#include "ipc.h"

typedef union allocation Allocation;
union allocation {
    max_align_t alignment;
    struct {
        size_t size;
        Allocation *next, *previous;
    } meta;
};

static Allocation *live;
static size_t attempts, fail_at, failures;
static unsigned char *watched;
static size_t watched_len;
static int erased;
static void *audit_malloc(size_t size, const char *file, int line)
{
    (void)file;
    (void)line;
    if (++attempts == fail_at) {
        failures++;
        return NULL;
    }
    Allocation *block = malloc(sizeof(*block) + size);
    if (block == NULL) {
        return NULL;
    }
    block->meta.size = size;
    block->meta.previous = NULL;
    block->meta.next = live;
    if (live != NULL) {
        live->meta.previous = block;
    }
    live = block;
    return block + 1;
}

static void audit_free(void *ptr, const char *file, int line)
{
    (void)file;
    (void)line;
    if (ptr == NULL) {
        return;
    }
    if (ptr == watched) {
        for (size_t i = 0; i < watched_len; i++) {
            assert(((unsigned char *)ptr)[i] == 0);
        }
        erased++;
        watched = NULL;
    }
    Allocation *block = (Allocation *)ptr - 1;
    if (block->meta.previous != NULL) {
        block->meta.previous->meta.next = block->meta.next;
    } else {
        live = block->meta.next;
    }
    if (block->meta.next != NULL) {
        block->meta.next->meta.previous = block->meta.previous;
    }
    free(block);
}

static void *audit_realloc(void *ptr, size_t size, const char *file, int line)
{
    if (ptr == NULL) {
        return audit_malloc(size, file, line);
    }
    if (!size) {
        audit_free(ptr, file, line);
        return NULL;
    }
    void *next = audit_malloc(size, file, line);
    if (next == NULL) {
        return NULL;
    }
    Allocation *block = (Allocation *)ptr - 1;
    memcpy(next, ptr, size < block->meta.size ? size : block->meta.size);
    audit_free(ptr, file, line);
    return next;
}

static int candidate_mode, candidate_calls, fail_schedule;
int __real_hpke_expand(int, const unsigned char *, size_t, const char *, const unsigned char *,
    size_t, const unsigned char *, size_t, unsigned char *, size_t);
int __wrap_hpke_expand(int kdf, const unsigned char *suite, size_t suitelen, const char *label,
    const unsigned char *prk, size_t prklen, const unsigned char *info, size_t infolen,
    unsigned char *out, size_t len)
{
    if (fail_schedule) {
        return 0;
    }
    if (candidate_mode && strcmp(label, "candidate") == 0) {
        assert(infolen == 1 && info[0] == candidate_calls && candidate_calls < 256);
        candidate_calls++;
        memset(out, 0, len);
        if (candidate_mode == 1 && info[0] == 255) {
            out[len - 1] = 1;
        }
        return 1;
    }
    return __real_hpke_expand(kdf, suite, suitelen, label, prk, prklen, info, infolen, out, len);
}

static void boundaries(void)
{
    const int kems[] = {16, 17, 18, 32, 33, 64, 65, 66};
    const size_t nsk[] = {32, 48, 66, 32, 56, 64, 64, 64},
                 npk[] = {65, 97, 133, 32, 56, 800, 1184, 1568};
    unsigned char seed[66] = {42}, out[1568], enc[1568];
    for (size_t i = 0; i < 8; i++) {
        EVP_PKEY *key = c2_hpke_derive(kems[i], seed, nsk[i]);
        assert(key != NULL);
        assert(c2_hpke_key_import(kems[i], NULL, nsk[i]) == NULL);
        assert(!c2_hpke_public_validate(kems[i], NULL, npk[i]));
        for (int private_key = 0; private_key <= 1; private_key++) {
            size_t len = private_key ? nsk[i] : npk[i];
            memset(out, 0xa5, sizeof(out));
            assert(!c2_hpke_key_export(kems[i], key, private_key, out, len - 1));
            for (size_t j = 0; j < sizeof(out); j++) {
                assert(out[j] == 0xa5);
            }
            assert(!c2_hpke_key_export(kems[(i + 1) % 8], key, private_key, out, sizeof(out)));
        }
        assert(c2_hpke_key_export(kems[i], key, 0, out, sizeof(out)));
        HPKE_CTX *ctx = c2_hpke_ctx_new(kems[i], 1, 1, 0, 0);
        assert(ctx != NULL);
        assert(!c2_hpke_export(ctx, NULL, 0, NULL, 0));
        assert(c2_hpke_encap(ctx, enc, sizeof(enc), out, npk[i], NULL, 0));
        assert(c2_hpke_export(ctx, NULL, 0, NULL, 0));
        assert(!c2_hpke_export(ctx, NULL, 0, NULL, 1));
        assert(!c2_hpke_export(ctx, out, 32, out, (size_t)PTRDIFF_MAX + 1));
        assert(!c2_hpke_export(ctx, out, 8161, NULL, 0));
        Allocation *block = (Allocation *)ctx - 1;
        watched = (unsigned char *)ctx;
        watched_len = block->meta.size;
        c2_hpke_ctx_free(ctx);
        assert(watched == NULL);
        EVP_PKEY_free(key);
    }
    for (int i = 0; i < 3; i++) {
        for (int mode = 1; mode <= 2; mode++) {
            candidate_mode = mode;
            candidate_calls = 0;
            EVP_PKEY *key = c2_hpke_derive(kems[i], seed, nsk[i]);
            assert(candidate_calls == 256 && (mode == 1 ? key != NULL : key == NULL));
            EVP_PKEY_free(key);
            candidate_mode = 0;
        }
    }
    const int bad[] = {-1, 0, 65536, 0x10020};
    for (size_t i = 0; i < 4; i++) {
        assert(c2_hpke_keygen(bad[i]) == NULL);
        assert(c2_hpke_ctx_new(bad[i], 1, 1, 0, 0) == NULL);
        assert(c2_hpke_ctx_new(32, bad[i], 1, 0, 0) == NULL);
        assert(c2_hpke_ctx_new(32, 1, bad[i], 0, 0) == NULL);
    }
    assert(!c2_hpke_auth_key(NULL, 32, NULL));
    assert(!c2_hpke_set_sequence(NULL, NULL));
    assert(!c2_hpke_sequence(NULL, NULL));
    assert(!c2_hpke_decap_key(NULL, 32, NULL, 0, NULL, NULL, 0));
    /* Missing PSK or auth credentials must fail before key schedule succeeds. */
    EVP_PKEY *mlkem = c2_hpke_derive(65, seed, 64);
    assert(mlkem != NULL);
    assert(c2_hpke_key_export(65, mlkem, 0, out, sizeof(out)));
    HPKE_CTX *psk_missing = c2_hpke_ctx_new(65, 1, 1, 1, 0);
    assert(psk_missing != NULL);
    assert(!c2_hpke_encap(psk_missing, enc, sizeof(enc), out, 1184, NULL, 0));
    c2_hpke_ctx_free(psk_missing);
    HPKE_CTX *decap_bad_len = c2_hpke_ctx_new(65, 1, 1, 0, 1);
    assert(decap_bad_len != NULL);
    assert(!c2_hpke_decap_key(decap_bad_len, 65, enc, 1087, mlkem, NULL, 0));
    c2_hpke_ctx_free(decap_bad_len);
    EVP_PKEY_free(mlkem);
}

/* Fail the reply buffer, then the first backend allocation. Each failure
 * must be followed by a successful retry using the same request. */
static void check_ipc_request(unsigned char op, const HpkeBytes *fields, size_t count)
{
    unsigned char frame[2048] = {IPC_VERSION, op}, error[3];
    size_t len = 2;
    for (size_t i = 0; i < count; i++) {
        uint32_t size = htonl(fields[i].len);
        assert(len + 4 + fields[i].len <= sizeof(frame));
        memcpy(frame + len, &size, 4);
        memcpy(frame + len + 4, fields[i].data, fields[i].len);
        len += 4 + fields[i].len;
    }
    HpkeBytes request = {frame, len};
    HpkeOutput response;
    for (size_t i = 1; i <= 2; i++) {
        fail_at = attempts + i;
        ipc_dispatch(request, &response, error);
        fail_at = 0;
        assert(error[0] == IPC_VERSION && error[1] == op && error[2] == IPC_OUT_OF_MEMORY);
        assert(!response.data && !response.len);
        ERR_clear_error();
        ipc_dispatch(request, &response, error);
        assert(error[2] == IPC_OK);
        watched = response.data;
        watched_len = response.len;
        OPENSSL_clear_free(response.data, response.len);
        assert(watched == NULL);
    }
    if (op == IPC_SEAL_BASE || op == IPC_OPEN_BASE) {
        fail_schedule = 1;
        ipc_dispatch(request, &response, error);
        fail_schedule = 0;
        assert(error[2] == IPC_INTERNAL_ERROR);
        assert(!response.data && !response.len);
    }
    OPENSSL_cleanse(frame, len);
}

static void check_ipc_allocations(void)
{
    unsigned char sk[64], pk[1184], enc[1088], ct[17];
    HpkeBytes private_key = {sk, sizeof(sk)}, public_key = {pk, sizeof(pk)};
    HpkeBytes empty = {(const unsigned char *)"", 0}, pt = {(const unsigned char *)"x", 1};
    assert(hpke_generate_key_pair((HpkeOutput){sk, sizeof(sk)}, (HpkeOutput){pk, sizeof(pk)}) ==
        HPKE_OK);
    assert(hpke_seal_base(public_key, empty, empty, pt, (HpkeOutput){enc, sizeof(enc)},
               (HpkeOutput){ct, sizeof(ct)}) == HPKE_OK);
    HpkeBytes seal[] = {public_key, empty, empty, pt};
    HpkeBytes open[] = {{enc, sizeof(enc)}, private_key, empty, empty, {ct, sizeof(ct)}};
    check_ipc_request(IPC_GENERATE_KEY_PAIR, NULL, 0);
    check_ipc_request(IPC_PUBLIC_KEY, &private_key, 1);
    check_ipc_request(IPC_DESERIALIZE_PUBLIC_KEY, &public_key, 1);
    check_ipc_request(IPC_SEAL_BASE, seal, 4);
    check_ipc_request(IPC_OPEN_BASE, open, 5);
    OPENSSL_cleanse(sk, sizeof(sk));
}

int main(void)
{
    assert(CRYPTO_set_mem_functions(audit_malloc, audit_realloc, audit_free));
    boundaries();
    assert(erased == 8);
    unsigned char data[100];
    for (size_t i = 0; i < sizeof(data); i++) {
        data[i] = (unsigned char)i;
    }
    int count = 0;
    for (int i = 0; i < 640; i++) {
        data[0] = i % 8;
        data[1] = (i / 8) % 5;
        data[2] = (i / 40) % 4;
        data[3] = (i / 160) % 4;
        if ((data[0] >= 5 || data[1] >= 3) && data[3] >= 2) {
            continue;
        }
        assert(exercise_hpke(data, sizeof(data)));
        count++;
    }
    assert(count == 440);
    for (int profile = 0; profile < 6; profile++) {
        data[0] = profile == 0 || profile >= 4 ? 3 : (unsigned char)(profile + 4);
        data[1] = profile >= 4 ? 3 + profile % 2 : 1;
        data[2] = 1;
        data[3] = 3;
        for (size_t i = 1; i <= 256; i++) {
            fail_at = attempts + i;
            (void)exercise_hpke(data, sizeof(data));
            fail_at = 0;
            ERR_clear_error();
            assert(exercise_hpke(data, sizeof(data)));
        }
    }
    size_t core_failures = failures;
    check_ipc_allocations();
    assert(failures - core_failures == 10);
    OPENSSL_cleanup();
    assert(live == NULL);
    printf("ASan/UBSan: 440 configurations, context erasure, last derivation "
           "candidate and %zu core + %zu IPC allocation failures passed\n",
        core_failures, failures - core_failures);
    return 0;
}
