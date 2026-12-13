/* SPDX-License-Identifier: Apache-2.0 */
#include "bridge.h"
#include "io.h"
#include "ipc.h"
#include <openssl/err.h>
#include <openssl/rand.h>
#include <signal.h>
#include <sys/prctl.h>

static int initialize(void)
{
    if (prctl(PR_SET_DUMPABLE, 0) != 0 || signal(SIGPIPE, SIG_IGN) == SIG_ERR || !c2_hpke_init()) {
        return 0;
    }
    unsigned char probe;
    int ok = RAND_priv_bytes(&probe, 1) == 1;
    OPENSSL_cleanse(&probe, 1);
    return ok;
}

int main(void)
{
    static const unsigned char ready[] = {IPC_VERSION, IPC_READY, IPC_OK};
    if (!initialize() || !write_frame(ready, sizeof(ready))) {
        return 1;
    }
    for (;;) {
        HpkeOutput request, response;
        unsigned char error[3];
        int result = read_frame(&request);
        if (result != 1) {
            return result == 0 ? 0 : 1;
        }
        ipc_dispatch((HpkeBytes){request.data, request.len}, &response, error);
        OPENSSL_clear_free(request.data, request.len);
        ERR_clear_error();
        int ok = error[2] == IPC_OK ? write_frame(response.data, response.len)
                                    : write_frame(error, sizeof(error));
        OPENSSL_clear_free(response.data, response.len);
        if (!ok) {
            return 1;
        }
    }
}
