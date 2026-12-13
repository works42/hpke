/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HPKE_IPC_H
#define HPKE_IPC_H
#include "hpke.h"

#define IPC_VERSION 1
#define IPC_MAX_FRAME (32u * 1024 * 1024)

enum {
    IPC_READY = 0x00,
    IPC_GENERATE_KEY_PAIR = 0x01,
    IPC_PUBLIC_KEY = 0x02,
    IPC_DESERIALIZE_PUBLIC_KEY = 0x03,
    IPC_SEAL_BASE = 0x04,
    IPC_OPEN_BASE = 0x05,
    IPC_MISSING_OPCODE = 0xff
};

typedef enum {
    IPC_OK = 0x00,
    IPC_INVALID_INPUT = 0x01,
    IPC_INVALID_KEY = 0x02,
    IPC_AUTH_FAILED = 0x03,
    IPC_UNSUPPORTED_OPERATION = 0x04,
    IPC_UNSUPPORTED_VERSION = 0x05,
    IPC_LIMIT_EXCEEDED = 0x06,
    IPC_OUT_OF_MEMORY = 0x07,
    IPC_INTERNAL_ERROR = 0x08
} IpcStatus;

/* Process one complete payload. Clear-free response.data after writing.
 * On failure response is empty and only the three-byte error may be sent. */
void ipc_dispatch(HpkeBytes request, HpkeOutput *response, unsigned char error[3]);
#endif
