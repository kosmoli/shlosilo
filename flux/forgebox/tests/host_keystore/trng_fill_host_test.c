#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "drv_trng.h"
#include "host_shims.h"
#include "sha256.h"

/* The header gains this prototype with the implementation.  Keeping the
 * declaration here as well lets the same test compile before the API exists. */
int TrngFillChecked(void *buf, uint32_t len, uint32_t timeout_ms);

/* TDD RED stub: before drv_trng.c implements the API, the weak definition is
 * linked and every behavioral assertion runs (rather than stopping at an
 * unresolved symbol).  The production strong definition replaces it. */
__attribute__((weak)) int TrngFillChecked(void *buf, uint32_t len, uint32_t timeout_ms)
{
    (void)buf;
    (void)len;
    (void)timeout_ms;
    return 0;
}

/* Host-shim test surface.  host_shims.h is intentionally unchanged so the
 * existing keystore oracle contract stays isolated. */
enum {
    HOST_TRNG_STREAM = 0,
    HOST_TRNG_TIMEOUT = 1,
    HOST_TRNG_DELAYED_SUCCESS = 2,
    HOST_TRNG_ZERO_AFTER_ONE = 3,
    HOST_TRNG_ATTACK = 4,
    HOST_TRNG_ATTACK_DURING_POLL = 5,
    HOST_TRNG_REPEAT_BLOCK = 6,
    HOST_TRNG_REPEAT_FILL = 7,
    HOST_TRNG_ATTACK_ON_SUCCESS = 8,
    HOST_TRNG_ZERO_FIRST_PREFIX = 9,
    HOST_TRNG_ZERO_TAIL_PREFIX = 10,
    HOST_TRNG_TAIL_PREFIX_MATCH = 11,
    HOST_TRNG_REPEAT_FULL_TAIL = 12
};

extern uint32_t g_host_trng_start_count;
extern uint32_t g_host_trng_get_count;
extern uint32_t g_host_trng_health_count;
extern uint32_t g_host_trng_init_count;
extern uint32_t g_host_trng_reset_count;
extern uint32_t g_host_trng_clock_ms;

void HostShimsTrngReset(void);
void HostShimsTrngSetMode(int mode);
void HostShimsTrngSetDelay(uint32_t busyPolls, uint32_t tickPerGet);
void HostShimsTrngSetRepeatPeriod(uint32_t blocks);
void HostShimsTrngSetInitTicks(uint32_t ticks);
void HostShimsTrngSetAttack(int armed);
void HostShimsTrngExpectedBlock(uint32_t index, uint8_t out[16]);

#ifdef TRNG_FILL_HOST_TEST
void TrngFillCheckedTestReset(void);
void TrngFillCheckedTestObserveBlock(const uint32_t block[4]);
void TrngFillCheckedTestObserveShaContext(const struct sha256_ctx *ctx);
void TrngFillCheckedTestAfterHash(void);

/* Allows the pre-fix suite to link and fail at runtime rather than at an
 * unresolved test-reset symbol.  The production strong reset replaces this. */
__attribute__((weak)) void TrngFillCheckedTestReset(void)
{
}
#endif

static unsigned g_checks;
static unsigned g_failures;
static uint32_t g_observed_block[4];
static unsigned g_block_observations;
static struct sha256_ctx g_observed_sha_ctx;
static unsigned g_sha_ctx_observations;

enum {
    AFTER_HASH_NONE = 0,
    AFTER_HASH_DEADLINE_EXACT,
    AFTER_HASH_DEADLINE_AFTER,
    AFTER_HASH_ATTACK
};

static int g_after_hash_mode;
static uint32_t g_after_hash_ticks;

#ifdef TRNG_FILL_HOST_TEST
void TrngFillCheckedTestObserveBlock(const uint32_t block[4])
{
    memcpy(g_observed_block, block, sizeof(g_observed_block));
    g_block_observations++;
}

void TrngFillCheckedTestObserveShaContext(const struct sha256_ctx *ctx)
{
    memcpy(&g_observed_sha_ctx, ctx, sizeof(g_observed_sha_ctx));
    g_sha_ctx_observations++;
}

void TrngFillCheckedTestAfterHash(void)
{
    if (g_after_hash_mode == AFTER_HASH_DEADLINE_EXACT ||
        g_after_hash_mode == AFTER_HASH_DEADLINE_AFTER) {
        g_host_trng_clock_ms += g_after_hash_ticks;
    } else if (g_after_hash_mode == AFTER_HASH_ATTACK) {
        HostShimsTrngSetAttack(1);
    }
}
#endif

static void ResetFixture(void)
{
#ifdef TRNG_FILL_HOST_TEST
    TrngFillCheckedTestReset();
#endif
    HostShimsTrngReset();
    memset(g_observed_block, 0, sizeof(g_observed_block));
    g_block_observations = 0;
    memset(&g_observed_sha_ctx, 0, sizeof(g_observed_sha_ctx));
    g_sha_ctx_observations = 0;
    g_after_hash_mode = AFTER_HASH_NONE;
    g_after_hash_ticks = 0;
}

#define CHECK(condition, ...)                                             \
    do {                                                                  \
        g_checks++;                                                       \
        if (!(condition)) {                                               \
            g_failures++;                                                 \
            fprintf(stderr, "FAIL %s:%u: ", __func__, (unsigned)__LINE__); \
            fprintf(stderr, __VA_ARGS__);                                 \
            fputc('\n', stderr);                                          \
        }                                                                 \
    } while (0)

/* The production driver calls this observation hook while its local block is
 * still alive, immediately after the volatile wipe. */
#define CHECK_OBSERVED_BLOCK_WIPED(label)                                   \
    do {                                                                  \
        int wiped = g_block_observations > 0;                              \
        for (uint32_t i = 0; i < 4; i++) {                                 \
            if (g_observed_block[i] != 0) {                                \
                wiped = 0;                                                \
            }                                                             \
        }                                                                 \
        CHECK(wiped, "%s: observed live TRNG temp block was not wiped", label); \
    } while (0)

static void CheckObservedShaContextWiped(const char *label)
{
    const uint8_t *bytes = (const uint8_t *)&g_observed_sha_ctx;
    int zero = 1;

    for (size_t i = 0; i < sizeof(g_observed_sha_ctx); i++) {
        if (bytes[i] != 0) {
            zero = 0;
        }
    }
    CHECK(g_sha_ctx_observations > 0, "%s: SHA context wipe hook was not called", label);
    CHECK(zero, "%s: observed live SHA context was not wiped", label);
}

static void CheckBytes(const uint8_t *actual, const uint8_t *expected,
                       size_t len, const char *label)
{
    CHECK(memcmp(actual, expected, len) == 0, "%s: byte mismatch", label);
}

static void CheckZero(const uint8_t *actual, size_t len, const char *label)
{
    int zero = 1;
    for (size_t i = 0; i < len; i++) {
        if (actual[i] != 0) {
            zero = 0;
        }
    }
    CHECK(zero, "%s: buffer was not wiped", label);
}

static void CheckScriptedBlock(const uint8_t *actual, uint32_t index,
                               size_t len, const char *label)
{
    uint8_t expected[16];
    HostShimsTrngExpectedBlock(index, expected);
    CheckBytes(actual, expected, len, label);
}

static void TestFullFillAndIdempotentInit(void)
{
    uint8_t out[64];
    uint8_t expected[16];

    ResetFixture();
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) == 0, "full fill rejected");
    CHECK_OBSERVED_BLOCK_WIPED("full fill success");
    CHECK(g_host_trng_init_count == 1, "init count %u, expected 1",
          g_host_trng_init_count);
    CHECK(g_host_trng_reset_count == 1, "reset count %u, expected 1",
          g_host_trng_reset_count);
    CHECK(g_host_trng_start_count == 4, "start count %u, expected 4",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 4, "get count %u, expected 4",
          g_host_trng_get_count);
    for (uint32_t i = 0; i < 4; i++) {
        HostShimsTrngExpectedBlock(i, expected);
        CheckBytes(out + i * 16, expected, 16, "full fill block");
    }

    CHECK(TrngFillChecked(out, 32, 100) == 0, "second full fill rejected");
    CHECK_OBSERVED_BLOCK_WIPED("second fill success");
    CHECK(g_host_trng_init_count == 1, "second fill reinitialized TRNG");
    CHECK(g_host_trng_reset_count == 1, "second fill re-reset TRNG");
    CHECK(g_host_trng_start_count == 6, "start count %u, expected 6",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 6, "get count %u, expected 6",
          g_host_trng_get_count);
    for (uint32_t i = 0; i < 2; i++) {
        HostShimsTrngExpectedBlock(i + 4, expected);
        CheckBytes(out + i * 16, expected, 16, "second fill block");
    }
}

static void TestShortAndPartialFill(void)
{
    uint8_t out[32];

    ResetFixture();
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, 7, 100) == 0, "short fill rejected");
    CHECK_OBSERVED_BLOCK_WIPED("short fill success");
    CHECK(g_host_trng_start_count == 1, "short start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 1, "short get count %u, expected 1",
          g_host_trng_get_count);
    CheckScriptedBlock(out, 0, 7, "short fill bytes");
    for (size_t i = 7; i < sizeof(out); i++) {
        CHECK(out[i] == 0xA5, "short fill wrote past requested length");
    }

    CHECK(TrngFillChecked(out, 19, 100) == 0, "partial fill rejected");
    CHECK_OBSERVED_BLOCK_WIPED("partial fill success");
    CHECK(g_host_trng_start_count == 3, "partial start count %u, expected 3",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 3, "partial get count %u, expected 3",
          g_host_trng_get_count);
    CheckScriptedBlock(out, 1, 16, "partial full block");
    CheckScriptedBlock(out + 16, 2, 3, "partial tail block");
    for (size_t i = 19; i < sizeof(out); i++) {
        CHECK(out[i] == 0xA5, "partial fill wrote past requested length");
    }
}

static void TestZeroRequestedShortPrefixRejected(void)
{
    uint8_t out[7];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_ZERO_FIRST_PREFIX);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "all-zero requested short prefix returned success");
    CHECK_OBSERVED_BLOCK_WIPED("zero-short-prefix failure");
    CHECK(g_host_trng_start_count == 1, "zero-short start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 1, "zero-short get count %u, expected 1",
          g_host_trng_get_count);
    CheckZero(out, sizeof(out), "zero-short-prefix output");
}

static void TestZeroRequestedTailPrefixRejected(void)
{
    uint8_t out[23];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_ZERO_TAIL_PREFIX);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "all-zero requested tail prefix returned success");
    CHECK_OBSERVED_BLOCK_WIPED("zero-tail-prefix failure");
    CHECK(g_host_trng_start_count == 2, "zero-tail start count %u, expected 2",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 2, "zero-tail get count %u, expected 2",
          g_host_trng_get_count);
    CheckZero(out, sizeof(out), "zero-tail-prefix output");
}

static void TestPartialTailMatchingPrefixSucceeds(void)
{
    uint8_t out[17];
    uint8_t first[16];
    uint8_t second[16];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_TAIL_PREFIX_MATCH);
    memset(out, 0xA5, sizeof(out));
    HostShimsTrngExpectedBlock(0, first);
    HostShimsTrngExpectedBlock(1, second);
    CHECK(memcmp(first + 1, second + 1, 15) != 0,
          "tail-repeat fixture blocks do not differ after byte 0");
    second[0] = first[0];

    CHECK(TrngFillChecked(out, sizeof(out), 100) == 0,
          "partial tail with matching first byte was falsely rejected");
    CHECK_OBSERVED_BLOCK_WIPED("partial-tail-prefix-match success");
    CHECK(g_host_trng_start_count == 2, "tail-match start count %u, expected 2",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 2, "tail-match get count %u, expected 2",
          g_host_trng_get_count);
    CheckBytes(out, first, 16, "tail-match full block");
    CHECK(out[16] == second[0], "tail-match requested tail byte mismatch");
}

static void TestOverallDeadlineSpansBlocks(void)
{
    uint8_t out[32];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_DELAYED_SUCCESS);
    HostShimsTrngSetDelay(2, 3);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 10) != 0,
          "overall deadline was reset for the second block");
    CHECK_OBSERVED_BLOCK_WIPED("overall deadline failure");
    CHECK(g_host_trng_start_count == 2, "deadline start count %u, expected 2",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 4, "deadline get count %u, expected 4",
          g_host_trng_get_count);
    CHECK(g_host_trng_clock_ms == 12, "deadline clock %u, expected 12",
          g_host_trng_clock_ms);
    CheckZero(out, sizeof(out), "overall deadline output");
}

static void TestBoundedTimeout(void)
{
    uint8_t out[16];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_TIMEOUT);
    HostShimsTrngSetDelay(0, 1);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 5) != 0, "timeout returned success");
    CHECK_OBSERVED_BLOCK_WIPED("timeout failure");
    CHECK(g_host_trng_start_count == 1, "timeout start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 5, "timeout get count %u, expected 5",
          g_host_trng_get_count);
    CHECK(g_host_trng_clock_ms == 5, "timeout clock %u, expected 5",
          g_host_trng_clock_ms);
    CheckZero(out, sizeof(out), "timeout output");
}

static void TestAllZeroAfterPartialFill(void)
{
    uint8_t out[24];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_ZERO_AFTER_ONE);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "all-zero block returned success");
    CHECK_OBSERVED_BLOCK_WIPED("all-zero failure");
    CHECK(g_host_trng_start_count == 2, "zero start count %u, expected 2",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 2, "zero get count %u, expected 2",
          g_host_trng_get_count);
    CheckZero(out, sizeof(out), "all-zero output");
}

static void TestAttackHealthBeforeStart(void)
{
    uint8_t out[16];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_ATTACK);
    HostShimsTrngSetAttack(1);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "attack/health state returned success");
    CHECK(g_host_trng_start_count == 0, "attack started the source");
    CHECK(g_host_trng_get_count == 0, "attack polled the source");
    CHECK(g_host_trng_health_count >= 1, "attack health state was not read");
    CheckZero(out, sizeof(out), "attack output");
}

static void TestAttackHealthDuringPoll(void)
{
    uint8_t out[16];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_ATTACK_DURING_POLL);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "attack raised during polling returned success");
    CHECK_OBSERVED_BLOCK_WIPED("attack-during-poll failure");
    CHECK(g_host_trng_start_count == 1, "poll attack start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 1, "poll attack get count %u, expected 1",
          g_host_trng_get_count);
    CHECK(g_host_trng_health_count >= 2, "poll attack health state was not re-read");
    CheckZero(out, sizeof(out), "poll attack output");
}

static void TestAttackHealthOnSuccessfulGet(void)
{
    uint8_t out[16];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_ATTACK_ON_SUCCESS);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "attack raised by a successful Get returned success");
    CHECK_OBSERVED_BLOCK_WIPED("attack-on-success failure");
    CHECK(g_host_trng_start_count == 1, "success attack start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 1, "success attack get count %u, expected 1",
          g_host_trng_get_count);
    CHECK(g_host_trng_health_count >= 1, "success attack health state was not read");
    CheckZero(out, sizeof(out), "success attack output");
}

static void TestRepeatedBlockWithinFill(void)
{
    uint8_t out[48];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_REPEAT_BLOCK);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "repeated 128-bit block returned success");
    CHECK_OBSERVED_BLOCK_WIPED("repeated-block failure");
    CHECK(g_host_trng_start_count == 3, "repeat start count %u, expected 3",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 3, "repeat get count %u, expected 3",
          g_host_trng_get_count);
    CheckZero(out, sizeof(out), "repeated-block output");
}

static void TestRepeatedOutputAcrossFills(void)
{
    uint8_t first[32];
    uint8_t second[32];
    uint8_t expected[16];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_REPEAT_FILL);
    HostShimsTrngSetRepeatPeriod(2);
    memset(first, 0xA5, sizeof(first));
    memset(second, 0xA5, sizeof(second));

    CHECK(TrngFillChecked(first, sizeof(first), 100) == 0,
          "first repeat-fill fixture was rejected");
    CHECK_OBSERVED_BLOCK_WIPED("first repeat-fill success");
    CHECK(g_host_trng_start_count == 2, "first repeat-fill start count %u",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 2, "first repeat-fill get count %u",
          g_host_trng_get_count);
    HostShimsTrngExpectedBlock(0, expected);
    CheckBytes(first, expected, 16, "first repeat-fill block 0");
    HostShimsTrngExpectedBlock(1, expected);
    CheckBytes(first + 16, expected, 16, "first repeat-fill block 1");

    CHECK(TrngFillChecked(second, sizeof(second), 100) != 0,
          "identical output across fills returned success");
    CHECK_OBSERVED_BLOCK_WIPED("cross-fill repeat failure");
    CHECK(g_host_trng_start_count == 4, "cross-fill start count %u, expected 4",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 4, "cross-fill get count %u, expected 4",
          g_host_trng_get_count);
    CheckZero(second, sizeof(second), "cross-fill repeat output");

    HostShimsTrngExpectedBlock(0, expected);
    CheckBytes(first, expected, 16, "first fill preserved block 0");
    HostShimsTrngExpectedBlock(1, expected);
    CheckBytes(first + 16, expected, 16, "first fill preserved block 1");
}

static void TestShaContextWipedOnSuccessAndFailure(void)
{
    uint8_t out[24];

    ResetFixture();
    memset(out, 0xA5, sizeof(out));
    CHECK(TrngFillChecked(out, 16, 100) == 0, "SHA-wipe success fixture rejected");
    CheckObservedShaContextWiped("SHA success");
    CHECK_OBSERVED_BLOCK_WIPED("SHA success block");

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_ZERO_AFTER_ONE);
    memset(out, 0xA5, sizeof(out));
    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "SHA-wipe failure fixture succeeded");
    CheckObservedShaContextWiped("SHA failure");
    CHECK_OBSERVED_BLOCK_WIPED("SHA failure block");
    CheckZero(out, sizeof(out), "SHA failure output");
}

static void TestNullZeroAndOversizedLen(void)
{
    uint8_t out[65];

    ResetFixture();
    CHECK(TrngFillChecked(NULL, 16, 100) != 0, "NULL buffer returned success");
    CHECK(g_host_trng_start_count == 0, "NULL buffer started the source");
    CHECK(g_host_trng_get_count == 0, "NULL buffer polled the source");

    ResetFixture();
    memset(out, 0xA5, sizeof(out));
    CHECK(TrngFillChecked(out, 0, 100) != 0, "zero length returned success");
    CHECK(g_host_trng_start_count == 0, "zero length started the source");
    CHECK(g_host_trng_get_count == 0, "zero length polled the source");

    ResetFixture();
    memset(out, 0xA5, sizeof(out));
    CHECK(TrngFillChecked(out, 65, 100) != 0, "oversized length returned success");
    CHECK(g_host_trng_start_count == 0, "oversized length started the source");
    CHECK(g_host_trng_get_count == 0, "oversized length polled the source");
    CheckZero(out, sizeof(out), "oversized output");
}

static void TestPartialTailFullBlockRepeatRejected(void)
{
    uint8_t out[17];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_REPEAT_FULL_TAIL);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "partial tail repeated the full prior source block");
    CHECK_OBSERVED_BLOCK_WIPED("full-block tail repeat failure");
    CHECK(g_host_trng_start_count == 2, "full-block tail start count %u, expected 2",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 2, "full-block tail get count %u, expected 2",
          g_host_trng_get_count);
    CheckZero(out, sizeof(out), "full-block tail repeat output");
}

static void TestFailedFillPreservesPreviousDigest(void)
{
    uint8_t out[32];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_REPEAT_FILL);
    HostShimsTrngSetRepeatPeriod(2);
    memset(out, 0xA5, sizeof(out));
    CHECK(TrngFillChecked(out, sizeof(out), 100) == 0,
          "digest-preservation seed fill failed");

    HostShimsTrngSetAttack(1);
    memset(out, 0xA5, sizeof(out));
    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "digest-preservation injected failure succeeded");
    CheckZero(out, sizeof(out), "digest-preservation failed output");

    HostShimsTrngSetAttack(0);
    memset(out, 0xA5, sizeof(out));
    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "failed fill discarded the previous successful digest");
    CHECK(g_host_trng_start_count == 4, "digest-preservation start count %u, expected 4",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 4, "digest-preservation get count %u, expected 4",
          g_host_trng_get_count);
    CheckZero(out, sizeof(out), "digest-preservation repeated output");
}

static void TestTickWrapDeadline(void)
{
    uint8_t out[16];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_TIMEOUT);
    HostShimsTrngSetDelay(0, 1);
    g_host_trng_clock_ms = UINT32_MAX - 2U;
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 5) != 0,
          "tick-wrap timeout returned success");
    CHECK(g_host_trng_start_count == 1, "tick-wrap start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 5, "tick-wrap get count %u, expected 5",
          g_host_trng_get_count);
    CheckZero(out, sizeof(out), "tick-wrap output");
}

static void TestInitTimeIncludedInDeadline(void)
{
    uint8_t out[16];

    ResetFixture();
    HostShimsTrngSetInitTicks(7);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 5) != 0,
          "initialization time was excluded from the deadline");
    CHECK(g_host_trng_init_count == 1, "init-deadline init count %u, expected 1",
          g_host_trng_init_count);
    CHECK(g_host_trng_start_count == 0, "init-deadline started the source");
    CHECK(g_host_trng_get_count == 0, "init-deadline polled the source");
    CHECK(g_host_trng_clock_ms == 7, "init-deadline clock %u, expected 7",
          g_host_trng_clock_ms);
    CheckZero(out, sizeof(out), "init-deadline output");
}

static void TestFinalGetSuccessAtDeadlineRejected(void)
{
    uint8_t out[16];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_DELAYED_SUCCESS);
    HostShimsTrngSetDelay(2, 3);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 9) != 0,
          "final Get success exactly at the deadline returned success");
    CHECK(g_host_trng_start_count == 1, "final-deadline start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 3, "final-deadline get count %u, expected 3",
          g_host_trng_get_count);
    CHECK(g_host_trng_clock_ms == 9, "final-deadline clock %u, expected 9",
          g_host_trng_clock_ms);
    CheckZero(out, sizeof(out), "final-deadline output");
    CHECK_OBSERVED_BLOCK_WIPED("final-deadline block");
}

static void TestFinalGetSuccessAfterDeadlineRejected(void)
{
    uint8_t out[16];

    ResetFixture();
    HostShimsTrngSetMode(HOST_TRNG_DELAYED_SUCCESS);
    HostShimsTrngSetDelay(2, 3);
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 8) != 0,
          "final Get success after the deadline returned success");
    CHECK(g_host_trng_start_count == 1, "final-overrun start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 3, "final-overrun get count %u, expected 3",
          g_host_trng_get_count);
    CHECK(g_host_trng_clock_ms == 9, "final-overrun clock %u, expected 9",
          g_host_trng_clock_ms);
    CheckZero(out, sizeof(out), "final-overrun output");
    CHECK_OBSERVED_BLOCK_WIPED("final-overrun block");
}

static void TestPostHashDeadlineExactRejected(void)
{
    uint8_t out[16];

    ResetFixture();
    g_after_hash_mode = AFTER_HASH_DEADLINE_EXACT;
    g_after_hash_ticks = 10;
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 10) != 0,
          "post-hash deadline boundary returned success");
    CHECK(g_host_trng_start_count == 1, "post-hash exact start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 1, "post-hash exact get count %u, expected 1",
          g_host_trng_get_count);
    CheckZero(out, sizeof(out), "post-hash exact output");
    CheckObservedShaContextWiped("post-hash exact");
}

static void TestPostHashDeadlineAfterRejected(void)
{
    uint8_t out[16];

    ResetFixture();
    g_after_hash_mode = AFTER_HASH_DEADLINE_AFTER;
    g_after_hash_ticks = 11;
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 10) != 0,
          "post-hash deadline overrun returned success");
    CheckZero(out, sizeof(out), "post-hash overrun output");
    CheckObservedShaContextWiped("post-hash overrun");
}

static void TestPostHashAttackRejected(void)
{
    uint8_t out[16];

    ResetFixture();
    g_after_hash_mode = AFTER_HASH_ATTACK;
    memset(out, 0xA5, sizeof(out));

    CHECK(TrngFillChecked(out, sizeof(out), 100) != 0,
          "post-hash attack state returned success");
    CHECK(g_host_trng_start_count == 1, "post-hash attack start count %u, expected 1",
          g_host_trng_start_count);
    CHECK(g_host_trng_get_count == 1, "post-hash attack get count %u, expected 1",
          g_host_trng_get_count);
    CheckZero(out, sizeof(out), "post-hash attack output");
    CheckObservedShaContextWiped("post-hash attack");
}

int main(void)
{
    TestFullFillAndIdempotentInit();
    TestShortAndPartialFill();
    TestZeroRequestedShortPrefixRejected();
    TestZeroRequestedTailPrefixRejected();
    TestPartialTailMatchingPrefixSucceeds();
    TestOverallDeadlineSpansBlocks();
    TestBoundedTimeout();
    TestAllZeroAfterPartialFill();
    TestAttackHealthBeforeStart();
    TestAttackHealthDuringPoll();
    TestAttackHealthOnSuccessfulGet();
    TestRepeatedBlockWithinFill();
    TestRepeatedOutputAcrossFills();
    TestShaContextWipedOnSuccessAndFailure();
    TestNullZeroAndOversizedLen();
    TestPartialTailFullBlockRepeatRejected();
    TestFailedFillPreservesPreviousDigest();
    TestTickWrapDeadline();
    TestInitTimeIncludedInDeadline();
    TestFinalGetSuccessAtDeadlineRejected();
    TestFinalGetSuccessAfterDeadlineRejected();
    TestPostHashDeadlineExactRejected();
    TestPostHashDeadlineAfterRejected();
    TestPostHashAttackRejected();

    printf("trng fill host test: %u checks, %u failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
