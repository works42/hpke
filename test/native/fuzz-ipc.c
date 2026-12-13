/* SPDX-License-Identifier: Apache-2.0 */
#include "ipc.h"
#include <assert.h>
#include <openssl/err.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    HpkeOutput response;
    unsigned char error[3];
    ipc_dispatch((HpkeBytes){data, size}, &response, error);
    if (error[2] == IPC_OK) {
        assert(size >= 2 && response.len >= 7 && response.len <= IPC_MAX_FRAME);
        assert(response.data[0] == IPC_VERSION && response.data[1] == data[1]);
        assert(response.data[2] == IPC_OK);
    } else {
        assert(!response.data && !response.len);
    }
    OPENSSL_clear_free(response.data, response.len);
    ERR_clear_error();
    return 0;
}
