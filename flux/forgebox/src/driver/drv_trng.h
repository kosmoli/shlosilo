#ifndef _DRV_TRNG_H
#define _DRV_TRNG_H

#include "stdint.h"
#include "stdbool.h"

void TrngInit(void);
void TrngGet(void *buf, uint32_t len);

#define TRNG_FILL_CHECKED_MAX_LEN 64U

/* Returns 0 on a complete healthy fill; returns -1 and zeroes buf on failure.
 * timeout_ms assumes osKernelGetTickCount() advances at 1000 Hz. */
int TrngFillChecked(void *buf, uint32_t len, uint32_t timeout_ms);

#endif
