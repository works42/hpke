/* SPDX-License-Identifier: Apache-2.0 */
#include <stddef.h>
#include <stdint.h>
#include "common.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* This harness builds valid exchanges even when key-validation probes use
     * arbitrary bytes. Without fault injection, every exchange must succeed. */
    assert(exercise_hpke(data, size));
    return 0;
}
