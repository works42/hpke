/* SPDX-License-Identifier: Apache-2.0 */
#include "io.h"
#include "ipc.h"
#include <arpa/inet.h>
#include <errno.h>
#include <openssl/crypto.h>
#include <unistd.h>

static int read_exact(unsigned char *p, size_t len)
{
    size_t offset = 0;
    while (offset < len) {
        ssize_t n = read(STDIN_FILENO, p + offset, len - offset);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return n == 0 && offset == 0 ? 0 : -1;
        }
        offset += (size_t)n;
    }
    return 1;
}

int read_frame(HpkeOutput *frame)
{
    uint32_t prefix;
    int result = read_exact((unsigned char *)&prefix, sizeof(prefix));
    if (result != 1) {
        return result;
    }
    size_t len = ntohl(prefix);
    if (len > IPC_MAX_FRAME) {
        return -1;
    }
    unsigned char *data = len ? OPENSSL_malloc(len) : NULL;
    if (len && (!data || read_exact(data, len) != 1)) {
        OPENSSL_clear_free(data, len);
        return -1;
    }
    *frame = (HpkeOutput){data, len};
    return 1;
}

static int write_all(const unsigned char *p, size_t len)
{
    while (len) {
        ssize_t n = write(STDOUT_FILENO, p, len);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return 0;
        }
        p += n;
        len -= (size_t)n;
    }
    return 1;
}

int write_frame(const unsigned char *data, size_t len)
{
    uint32_t prefix = htonl(len);
    return len <= IPC_MAX_FRAME && write_all((const unsigned char *)&prefix, sizeof(prefix)) &&
        write_all(data, len);
}
