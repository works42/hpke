/* SPDX-License-Identifier: Apache-2.0 */
#include "ipc.h"
#include <arpa/inet.h>
#include <openssl/crypto.h>
#include <string.h>

enum { MAX_METADATA = 1024 * 1024, MAX_PLAINTEXT = 16 * 1024 * 1024 };

static IpcStatus ipc_status(HpkeStatus status)
{
    switch (status) {
    case HPKE_OK:
        return IPC_OK;
    case HPKE_INVALID_INPUT:
        return IPC_INVALID_INPUT;
    case HPKE_INVALID_KEY:
        return IPC_INVALID_KEY;
    case HPKE_AUTH_FAILED:
        return IPC_AUTH_FAILED;
    case HPKE_OUT_OF_MEMORY:
        return IPC_OUT_OF_MEMORY;
    case HPKE_INTERNAL_ERROR:
        return IPC_INTERNAL_ERROR;
    }
    return IPC_INTERNAL_ERROR;
}

static int read_fields(HpkeBytes input, HpkeBytes *fields, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        uint32_t len;
        if (input.len < 4) {
            return 0;
        }
        memcpy(&len, input.data, 4);
        len = ntohl(len);
        if (len > input.len - 4) {
            return 0;
        }
        fields[i] = (HpkeBytes){input.data + 4, len};
        input.data += 4 + len;
        input.len -= 4 + len;
    }
    return input.len == 0;
}

/* Reserve one frame and write results directly into its bounded fields.
 * The caller supplies the exact lengths. A zero-length field still has a prefix. */
static int prepare_response(
    unsigned char op, HpkeOutput *response, HpkeOutput *first, HpkeOutput *second)
{
    size_t len = 3 + 4 + first->len + (second ? 4 + second->len : 0);
    unsigned char *p = OPENSSL_malloc(len);
    if (!p) {
        return 0;
    }
    *response = (HpkeOutput){p, len};
    p[0] = IPC_VERSION;
    p[1] = op;
    p[2] = IPC_OK;
    uint32_t size = htonl(first->len);
    memcpy(p + 3, &size, 4);
    first->data = p + 7;
    if (second) {
        size = htonl(second->len);
        memcpy(first->data + first->len, &size, 4);
        second->data = first->data + first->len + 4;
    }
    return 1;
}

static IpcStatus execute(unsigned char op, HpkeBytes input, HpkeOutput *response)
{
    const KemInfo *kem = kem_info(HPKE_DEFAULT_KEM);
    HpkeOutput pk = {.len = kem->public_size};
    HpkeOutput enc = {.len = kem->enc_size};
    HpkeBytes args[5];

    switch (op) {
    case IPC_GENERATE_KEY_PAIR: {
        HpkeOutput sk = {.len = kem->private_size};
        if (input.len) {
            return IPC_INVALID_INPUT;
        }
        if (!prepare_response(op, response, &sk, &pk)) {
            return IPC_OUT_OF_MEMORY;
        }
        return ipc_status(hpke_generate_key_pair(sk, pk));
    }
    case IPC_PUBLIC_KEY:
    case IPC_DESERIALIZE_PUBLIC_KEY:
        if (!read_fields(input, args, 1)) {
            return IPC_INVALID_INPUT;
        }
        if (!prepare_response(op, response, &pk, NULL)) {
            return IPC_OUT_OF_MEMORY;
        }
        return ipc_status(op == IPC_PUBLIC_KEY ? hpke_public_from_private(args[0], pk)
                                               : hpke_deserialize_public_key(args[0], pk));
    case IPC_SEAL_BASE: {
        if (!read_fields(input, args, 4) || args[0].len != kem->public_size) {
            return IPC_INVALID_INPUT;
        }
        HpkeBytes info = args[1], aad = args[2], pt = args[3];
        if (info.len > MAX_METADATA || aad.len > MAX_METADATA || pt.len > MAX_PLAINTEXT) {
            return IPC_LIMIT_EXCEEDED;
        }
        HpkeOutput ct = {.len = pt.len + HPKE_TAG_SIZE};
        if (!prepare_response(op, response, &enc, &ct)) {
            return IPC_OUT_OF_MEMORY;
        }
        return ipc_status(hpke_seal_base(args[0], info, aad, pt, enc, ct));
    }
    case IPC_OPEN_BASE: {
        if (!read_fields(input, args, 5) || args[0].len != kem->enc_size ||
            args[1].len != kem->private_size || args[4].len < HPKE_TAG_SIZE) {
            return IPC_INVALID_INPUT;
        }
        HpkeBytes info = args[2], aad = args[3], ct = args[4];
        HpkeOutput pt = {.len = ct.len - HPKE_TAG_SIZE};
        if (info.len > MAX_METADATA || aad.len > MAX_METADATA || pt.len > MAX_PLAINTEXT) {
            return IPC_LIMIT_EXCEEDED;
        }
        if (!prepare_response(op, response, &pt, NULL)) {
            return IPC_OUT_OF_MEMORY;
        }
        return ipc_status(hpke_open_base(args[0], args[1], info, aad, ct, pt));
    }
    default:
        return IPC_UNSUPPORTED_OPERATION;
    }
}

void ipc_dispatch(HpkeBytes request, HpkeOutput *response, unsigned char error[3])
{
    *response = (HpkeOutput){0};
    error[0] = IPC_VERSION;
    error[1] = request.len < 2 ? IPC_MISSING_OPCODE : request.data[1];
    if (request.len < 2) {
        error[2] = IPC_INVALID_INPUT;
    } else if (request.data[0] != IPC_VERSION) {
        error[2] = IPC_UNSUPPORTED_VERSION;
    } else {
        error[2] = execute(error[1], (HpkeBytes){request.data + 2, request.len - 2}, response);
        if (error[2] != IPC_OK) {
            OPENSSL_clear_free(response->data, response->len);
            *response = (HpkeOutput){0};
        }
    }
}
