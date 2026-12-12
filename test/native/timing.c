/* SPDX-License-Identifier: Apache-2.0 */
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include "aead.h"
#define DUDECT_IMPLEMENTATION
#include "dudect.h"

static int algorithm;
static volatile uint8_t result_sink;

void prepare_inputs(dudect_config_t *config, uint8_t *inputs, uint8_t *classes)
{
    randombytes(inputs, config->number_measurements * config->chunk_size);
    randombytes(classes, config->number_measurements);
    for (size_t i = 0; i < config->number_measurements; i++) {
        classes[i] &= 1;
        if (classes[i] == 0) {
            memset(inputs + i * config->chunk_size, 0, config->chunk_size);
        } else if (algorithm == -1) {
            inputs[i * config->chunk_size] = 1;
        }
    }
}

uint8_t do_one_computation(uint8_t *input)
{
    unsigned char output[272] = {1}, nonce[12] = {0}, message[256] = {0};
    if (algorithm == -1) {
        /* Deliberately leaking positive control, never linked into production. */
        volatile unsigned int accumulator = 0;
        for (unsigned int i = 0; i < (input[0] ? 1000u : 1u); i++) {
            accumulator += i;
        }
        result_sink = (uint8_t)accumulator;
    } else {
        assert(hpke_aead(algorithm, 1, input, nonce, message, sizeof(message), NULL, 0, output));
        result_sink = output[0];
    }
    return result_sink;
}

int main(int argc, char **argv)
{
    assert(argc == 3);
    algorithm = atoi(argv[1]);
    assert(algorithm == -1 || (algorithm >= 1 && algorithm <= 3));
    size_t batches = (size_t)strtoul(argv[2], NULL, 10);
    assert(batches >= 3);
    dudect_config_t config = {.chunk_size = 32, .number_measurements = 50000};
    dudect_ctx_t context;
    assert(dudect_init(&context, &config) == 0);
    int detected = 0;
    for (size_t i = 0; i < batches; i++) {
        if (dudect_main(&context) == DUDECT_LEAKAGE_FOUND) {
            detected = 1;
            break;
        }
    }
    ttest_ctx_t *maximum = max_test(&context);
    double sample_count = context.ttest_ctxs[0]->n[0] + context.ttest_ctxs[0]->n[1];
    double max_t = fabs(t_compute(maximum));
    assert(sample_count >= 10000 && isfinite(max_t));
    printf("{\"algorithm\":%d,\"rawSamples\":%.0f,\"maxT\":%.9f,"
           "\"threshold\":10,\"detected\":%s,\"positiveControl\":%s}\n",
        algorithm, sample_count, max_t, detected ? "true" : "false",
        algorithm == -1 ? "true" : "false");
    dudect_free(&context);
    OPENSSL_cleanup();
    return algorithm == -1 ? !detected : detected;
}
