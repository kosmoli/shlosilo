#include "drv_trng.h"
#include "mhscpu.h"
#include "sha256.h"
#include <string.h>

/* CMSIS-RTOS2 kernel clock.  Declared directly so this driver does not pull
 * the RTOS header set into every consumer; the firmware provides this symbol. */
extern uint32_t osKernelGetTickCount(void);

#ifdef TRNG_FILL_HOST_TEST
void TrngFillCheckedTestReset(void);
void TrngFillCheckedTestObserveBlock(const uint32_t block[4]);
void TrngFillCheckedTestObserveShaContext(const struct sha256_ctx *ctx);
void TrngFillCheckedTestAfterHash(void);
#endif

static bool g_trngInitialized;
static bool g_previousFillValid;
static uint8_t g_previousFillDigest[32];

static void WipeMemory(void *buf, uint32_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;

    for (uint32_t i = 0; i < len; i++) {
        p[i] = 0;
    }
}

static void WipeBlock(uint32_t block[4])
{
    volatile uint32_t *p = block;

    for (uint32_t i = 0; i < 4; i++) {
        p[i] = 0;
    }
#ifdef TRNG_FILL_HOST_TEST
    TrngFillCheckedTestObserveBlock(block);
#endif
}

static void WipeShaContext(struct sha256_ctx *ctx)
{
    WipeMemory(ctx, (uint32_t)sizeof(*ctx));
#ifdef TRNG_FILL_HOST_TEST
    TrngFillCheckedTestObserveShaContext(ctx);
#endif
}

#ifdef TRNG_FILL_HOST_TEST
void TrngFillCheckedTestReset(void)
{
    g_trngInitialized = false;
    g_previousFillValid = false;
    WipeMemory(g_previousFillDigest, sizeof(g_previousFillDigest));
}
#endif

static bool BlockPrefixIsNonzero(const uint32_t block[4], uint32_t len)
{
    const uint8_t *bytes = (const uint8_t *)block;
    uint8_t bits = 0;

    for (uint32_t i = 0; i < len; i++) {
        bits |= bytes[i];
    }
    return bits != 0;
}

static bool TrngAttackActive(void)
{
    return TRNG_GetITStatus(TRNG_IT_RNG0_ATTACK) != RESET;
}

void TrngInit(void)
{
    if (g_trngInitialized) {
        return;
    }
    SYSCTRL_APBPeriphClockCmd(SYSCTRL_APBPeriph_TRNG, ENABLE);
    SYSCTRL_APBPeriphResetCmd(SYSCTRL_APBPeriph_TRNG, ENABLE);
    g_trngInitialized = true;
}

void TrngGet(void *buf, uint32_t len)
{
    uint32_t buf4[4];

    for (uint32_t i = 0; i < len; i += 16) {
        TRNG_Start(TRNG0);
        while (0 != TRNG_Get(buf4, TRNG0));
        if (len - i >= 16) {
            memcpy((uint8_t *)buf + i, buf4, 16);
        } else {
            memcpy((uint8_t *)buf + i, buf4, len - i);
        }
    }
    /* Wipe the stack temp: buf4 holds raw TRNG blocks and must not linger
       after return (pool #46 hygiene gap, fixed 2026-10-28). Volatile walk
       so the compiler cannot dead-store-eliminate the wipe. */
    WipeBlock(buf4);
}

int TrngFillChecked(void *buf, uint32_t len, uint32_t timeout_ms)
{
    uint8_t *bytes = (uint8_t *)buf;
    uint32_t block[4] = {0, 0, 0, 0};
    struct sha256 digest = {0};
    struct sha256_ctx ctx = {0};
    uint32_t started = 0;

    if (buf == NULL) {
        goto fail;
    }
    if (len == 0 || len > TRNG_FILL_CHECKED_MAX_LEN) {
        if (len != 0) {
            WipeMemory(bytes, len);
        }
        goto fail;
    }
    if (timeout_ms == 0) {
        WipeMemory(bytes, len);
        goto fail;
    }

    started = osKernelGetTickCount();
    TrngInit();

    if (TrngAttackActive()) {
        goto fail;
    }

    for (uint32_t done = 0; done < len;) {
        uint32_t chunk = (len - done >= 16) ? 16 : (len - done);

        /* One deadline is created before initialization and never reset per
           block: a slow first block cannot buy the next block a fresh budget. */
        if ((uint32_t)(osKernelGetTickCount() - started) >= timeout_ms) {
            goto fail;
        }
        if (TrngAttackActive()) {
            goto fail;
        }

        TRNG_Start(TRNG0);
        for (;;) {
            if ((uint32_t)(osKernelGetTickCount() - started) >= timeout_ms) {
                goto fail;
            }
            if (TrngAttackActive()) {
                goto fail;
            }
            uint32_t status = TRNG_Get(block, TRNG0);
            if (TrngAttackActive()) {
                goto fail;
            }
            if (status == 0) {
                break;
            }
        }

        if (!BlockPrefixIsNonzero(block, chunk)) {
            goto fail;
        }
        for (uint32_t prior = 0; prior < done; prior += 16) {
            /* Prior entries are full source blocks.  Compare all 16 bytes even
               when the current block contributes only a partial tail. */
            if (memcmp(bytes + prior, block, 16) == 0) {
                goto fail;
            }
        }

        memcpy(bytes + done, block, chunk);
        done += chunk;
        WipeBlock(block);
    }

    if ((uint32_t)(osKernelGetTickCount() - started) >= timeout_ms) {
        goto fail;
    }

    /* Only a digest of the previous successful fill is retained.  The old
       digest is wiped before replacement; failed fills leave it intact so a
       retry cannot replay the last successful output. */
    sha256_init(&ctx);
    sha256_update(&ctx, bytes, len);
    sha256_done(&ctx, &digest);
#ifdef TRNG_FILL_HOST_TEST
    TrngFillCheckedTestAfterHash();
#endif
    if ((uint32_t)(osKernelGetTickCount() - started) >= timeout_ms ||
        TrngAttackActive()) {
        goto fail;
    }
    if (g_previousFillValid &&
        memcmp(digest.u.u8, g_previousFillDigest, sizeof(g_previousFillDigest)) == 0) {
        goto fail;
    }
    WipeMemory(g_previousFillDigest, sizeof(g_previousFillDigest));
    memcpy(g_previousFillDigest, digest.u.u8, sizeof(g_previousFillDigest));
    g_previousFillValid = true;

    WipeMemory(&digest, sizeof(digest));
    WipeShaContext(&ctx);
    WipeBlock(block);
    return 0;

fail:
    WipeMemory(&digest, sizeof(digest));
    WipeShaContext(&ctx);
    WipeBlock(block);
    if (bytes != NULL && len != 0) {
        WipeMemory(bytes, len);
    }
    return -1;
}
