/* SPDX-License-Identifier: Apache-2.0 */
#ifndef HPKE_IO_H
#define HPKE_IO_H
#include "hpke.h"

/* Returns 1 for a frame, 0 for clean EOF, -1 for a fatal stream error. */
int read_frame(HpkeOutput *frame);
int write_frame(const unsigned char *data, size_t len);
#endif
