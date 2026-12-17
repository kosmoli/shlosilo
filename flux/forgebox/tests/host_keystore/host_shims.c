#include "host_shims.h"
#include <stddef.h>
#include "string.h"
#include "stdio.h"
#include "stdlib.h"
#include "sys/mman.h"
#include "sha256.h"
#include "drv_otp.h"
#include "se_manager.h"

#ifndef _HOST_SHADOW_MHSCPU_H
#include "mhscpu_trng.h"
#include "mhscpu_sysctrl.h"
#endif

/*
 * Host SE/OTP/TRNG sim - see host_shims.h for the determinism contract that
 * oracle_golden.py mirrors. Task-6 boundary: no real SE chip is touched here;
 * the real ATECC608B + DS28S60 communication lands in Task 7.
 */

static uint8_t g_pages[HOST_SIM_PAGE_COUNT][HOST_SIM_PAGE_LEN];
static uint32_t g_trngBlock;
static uint8_t *g_otpWindow;
static int g_failWritePage = -1;

#define OTP_WINDOW_BASE     0x40009000UL
#define OTP_WINDOW_SIZE     0x1000U

static void OtpWindowInit(void)
{
    if (g_otpWindow != NULL) {
        return;
    }
    g_otpWindow = mmap((void *)OTP_WINDOW_BASE, OTP_WINDOW_SIZE,
                       PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (g_otpWindow != (void *)OTP_WINDOW_BASE) {
        fprintf(stderr, "host_shims: mmap of fake OTP window failed\n");
        exit(1);
    }
}

void HostShimsReset(void)
{
    OtpWindowInit();
    memset(g_pages, 0xFF, sizeof(g_pages));
    memset(g_otpWindow, 0xFF, OTP_WINDOW_SIZE);
    g_trngBlock = 0;
    g_failWritePage = -1;
}

void HostShimsFailSeWritePage(uint8_t page)
{
    g_failWritePage = (int)page;
}

void HostShimsSeedOtp(const uint8_t *salt, const uint8_t *aesPiece)
{
    OtpWindowInit();
    memcpy(g_otpWindow + (OTP_ADDR_SALT - OTP_WINDOW_BASE), salt, 32);
    memcpy(g_otpWindow + (OTP_ADDR_AES_KEY - OTP_WINDOW_BASE), aesPiece, 32);
}

void HostShimsBlankOtpAesPiece(void)
{
    OtpWindowInit();
    memset(g_otpWindow + (OTP_ADDR_AES_KEY - OTP_WINDOW_BASE), 0xFF, 32);
}

uint8_t *HostSePage(uint8_t page)
{
    return g_pages[page];
}

/* ---- drv_trng.h: deterministic TRNG ---- */

#ifdef _HOST_SHADOW_MHSCPU_H

/* The keystore oracle build uses the shadow mhscpu.h and keeps the historical
 * counter stream byte-for-byte.  The checked-fill harness compiles the real
 * drv_trng.c against the vendor headers, so it must not also link these legacy
 * TrngInit/TrngGet substitutes. */
void TrngInit(void)
{
}

void TrngGet(void *buf, uint32_t len)
{
    uint8_t *out = (uint8_t *)buf;
    uint32_t done = 0;

    while (done < len) {
        uint8_t msg[26];
        struct sha256 h;
        uint32_t chunk = (len - done > 32) ? 32 : (len - done);

        memcpy(msg, "shlosilo-host-sim-trng", 22);
        msg[22] = (uint8_t)(g_trngBlock);
        msg[23] = (uint8_t)(g_trngBlock >> 8);
        msg[24] = (uint8_t)(g_trngBlock >> 16);
        msg[25] = (uint8_t)(g_trngBlock >> 24);
        sha256(&h, msg, sizeof(msg));
        memcpy(out + done, h.u.u8, chunk);
        done += chunk;
        g_trngBlock++;
    }
}

#else

/* ---- checked-fill hardware shim ----
 *
 * These symbols are separate from the deterministic TrngGet stream above.
 * Script state and counters are reset only by HostShimsTrngReset(), so tests
 * can exercise the production drv_trng.c without perturbing the keystore
 * oracle's g_trngBlock contract. */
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

uint32_t g_host_trng_epoch;
uint32_t g_host_trng_start_count;
uint32_t g_host_trng_get_count;
uint32_t g_host_trng_health_count;
uint32_t g_host_trng_init_count;
uint32_t g_host_trng_reset_count;
uint32_t g_host_trng_clock_ms;

static int g_host_trng_mode;
static int g_host_trng_attack;
static uint32_t g_host_trng_success_count;
static uint32_t g_host_trng_busy_polls;
static uint32_t g_host_trng_busy_poll_limit;
static uint32_t g_host_trng_tick_per_get;
static uint32_t g_host_trng_repeat_period = 2;
static uint32_t g_host_trng_init_ticks;

static void HostTrngScriptedBlock(uint32_t out[4], uint32_t epoch, uint32_t index)
{
    uint32_t x = 0x9e3779b9u ^ (epoch * 0x85ebca6bu) ^ (index * 0xc2b2ae35u);

    for (uint32_t i = 0; i < 4; i++) {
        x ^= x >> 16;
        x *= 0x7feb352du;
        x ^= x >> 15;
        x *= 0x846ca68bu;
        x ^= x >> 16;
        out[i] = x | 1u;
    }
}

void HostShimsTrngReset(void)
{
    g_host_trng_epoch++;
    g_host_trng_start_count = 0;
    g_host_trng_get_count = 0;
    g_host_trng_health_count = 0;
    g_host_trng_init_count = 0;
    g_host_trng_reset_count = 0;
    g_host_trng_clock_ms = 0;
    g_host_trng_mode = HOST_TRNG_STREAM;
    g_host_trng_attack = 0;
    g_host_trng_success_count = 0;
    g_host_trng_busy_polls = 0;
    g_host_trng_busy_poll_limit = 0;
    g_host_trng_tick_per_get = 0;
    g_host_trng_repeat_period = 2;
    g_host_trng_init_ticks = 0;
}

void HostShimsTrngSetMode(int mode)
{
    g_host_trng_mode = mode;
}

void HostShimsTrngSetDelay(uint32_t busyPolls, uint32_t tickPerGet)
{
    g_host_trng_busy_poll_limit = busyPolls;
    g_host_trng_tick_per_get = tickPerGet;
}

void HostShimsTrngSetRepeatPeriod(uint32_t blocks)
{
    g_host_trng_repeat_period = blocks;
}

void HostShimsTrngSetInitTicks(uint32_t ticks)
{
    g_host_trng_init_ticks = ticks;
}

void HostShimsTrngSetAttack(int armed)
{
    g_host_trng_attack = armed;
}

void HostShimsTrngExpectedBlock(uint32_t index, uint8_t out[16])
{
    uint32_t words[4];
    HostTrngScriptedBlock(words, g_host_trng_epoch, index);
    memcpy(out, words, sizeof(words));
}

uint32_t osKernelGetTickCount(void)
{
    return g_host_trng_clock_ms;
}

void SYSCTRL_APBPeriphClockCmd(uint32_t peripheral, FunctionalState state)
{
    if (peripheral == SYSCTRL_APBPeriph_TRNG && state == ENABLE) {
        g_host_trng_init_count++;
        g_host_trng_clock_ms += g_host_trng_init_ticks;
    }
}

void SYSCTRL_APBPeriphResetCmd(uint32_t peripheral, FunctionalState state)
{
    if (peripheral == SYSCTRL_APBPeriph_TRNG && state == ENABLE) {
        g_host_trng_reset_count++;
    }
}

void TRNG_Start(TRNG_ChannelTypeDef channel)
{
    (void)channel;
    g_host_trng_start_count++;
    g_host_trng_busy_polls = 0;
}

uint32_t TRNG_Get(uint32_t rand[4], TRNG_ChannelTypeDef channel)
{
    uint32_t index;

    (void)channel;
    g_host_trng_get_count++;
    for (uint32_t i = 0; i < 4; i++) {
        rand[i] = 0;
    }

    if (g_host_trng_mode == HOST_TRNG_TIMEOUT) {
        g_host_trng_clock_ms += g_host_trng_tick_per_get;
        return 1;
    }

    if (g_host_trng_mode == HOST_TRNG_DELAYED_SUCCESS) {
        if (g_host_trng_busy_polls < g_host_trng_busy_poll_limit) {
            g_host_trng_busy_polls++;
            g_host_trng_clock_ms += g_host_trng_tick_per_get;
            return 1;
        }
        g_host_trng_clock_ms += g_host_trng_tick_per_get;
    }

    if (g_host_trng_mode == HOST_TRNG_ATTACK_DURING_POLL) {
        g_host_trng_attack = 1;
        return 1;
    }

    index = g_host_trng_success_count;
    if (g_host_trng_mode == HOST_TRNG_ZERO_FIRST_PREFIX ||
        (g_host_trng_mode == HOST_TRNG_ZERO_TAIL_PREFIX && index == 1)) {
        uint8_t *bytes = (uint8_t *)rand;
        bytes[7] = 0x80;
        g_host_trng_success_count++;
        return 0;
    }
    if (g_host_trng_mode == HOST_TRNG_TAIL_PREFIX_MATCH) {
        uint32_t first[4];
        uint8_t *bytes = (uint8_t *)rand;
        HostTrngScriptedBlock(first, g_host_trng_epoch, 0);
        HostTrngScriptedBlock(rand, g_host_trng_epoch, index);
        bytes[0] = ((uint8_t *)first)[0];
        g_host_trng_success_count++;
        return 0;
    }
    if (g_host_trng_mode == HOST_TRNG_ZERO_AFTER_ONE && index >= 1) {
        g_host_trng_success_count++;
        return 0;
    }
    if (g_host_trng_mode == HOST_TRNG_REPEAT_BLOCK) {
        index = (index == 1) ? 1u : 0u;
    } else if (g_host_trng_mode == HOST_TRNG_REPEAT_FULL_TAIL) {
        index = 0;
    } else if (g_host_trng_mode == HOST_TRNG_REPEAT_FILL) {
        index %= g_host_trng_repeat_period;
    }

    HostTrngScriptedBlock(rand, g_host_trng_epoch, index);
    g_host_trng_success_count++;
    if (g_host_trng_mode == HOST_TRNG_ATTACK_ON_SUCCESS) {
        g_host_trng_attack = 1;
    }
    return 0;
}

ITStatus TRNG_GetITStatus(uint32_t flag)
{
    g_host_trng_health_count++;
    if (flag == TRNG_IT_RNG0_ATTACK) {
        return g_host_trng_attack ? SET : RESET;
    }
    return RESET;
}

#endif

/* ---- drv_otp.h / drv_mpu.h / assert.h / mhscpu_otp.h shims ---- */

void OTP_PowerOn(void)
{
}

void MpuSetOtpProtection(bool noAccess)
{
    (void)noAccess;
}

int32_t WriteOtpData(uint32_t addr, const uint8_t *data, uint32_t len)
{
    OtpWindowInit();
    if (addr < OTP_WINDOW_BASE || addr + len > OTP_WINDOW_BASE + OTP_WINDOW_SIZE) {
        return -1;
    }
    memcpy(g_otpWindow + (addr - OTP_WINDOW_BASE), data, len);
    return 0;
}

void ShowAssert(const char *file, uint32_t line)
{
    fprintf(stderr, "host_shims: ASSERT failed at %s:%u\n", file, line);
    exit(1);
}

/* ---- se_manager.h SE sim (Task-7 stubs replaced at link level) ---- */

static void HashPiece(uint8_t *out, const char *label, const char *password)
{
    uint8_t msg[128];
    size_t labelLen = strlen(label);
    size_t pwdLen = strlen(password);
    struct sha256 h;

    memcpy(msg, label, labelLen);
    memcpy(msg + labelLen, password, pwdLen);
    sha256(&h, msg, labelLen + pwdLen);
    memcpy(out, h.u.u8, 32);
}

int32_t SetNewKeyPieceToSE(uint8_t accountIndex, uint8_t *piece, const char *password)
{
    (void)accountIndex;
    HashPiece(piece, "shlosilo-host-sim-atecc-piece", password);
    HashPiece(piece + KEY_PIECE_LEN, "shlosilo-host-sim-ds28s60-piece", password);
    return 0;
}

int32_t GetKeyPieceFromSE(uint8_t accountIndex, uint8_t *piece, const char *password)
{
    return SetNewKeyPieceToSE(accountIndex, piece, password);
}

int32_t SE_HmacEncryptRead(uint8_t *data, uint8_t page)
{
    memcpy(data, g_pages[page], HOST_SIM_PAGE_LEN);
    return 0;
}

int32_t SE_HmacEncryptWrite(const uint8_t *data, uint8_t page)
{
    if ((int)page == g_failWritePage) {
        return HOST_SIM_WRITE_ERR;  /* fault injection: reject without storing */
    }
    memcpy(g_pages[page], data, HOST_SIM_PAGE_LEN);
    return 0;
}

/* ---- memory-wipe primitive (src/ram/user_memory.c) ----

   keystore.c wipes through `secure_fill` (volatile byte fill, so the compiler cannot drop it).
   The host test does not link the SRAM memory manager, so the one primitive it needs is provided
   here with the same semantics. If the manager is ever linked in, delete this and let the real
   one win instead of relying on duplicate-symbol order. */
void secure_fill(void *dest, int ch, size_t count)
{
    volatile uint8_t *v = (volatile uint8_t *)dest;
    uint8_t c = (uint8_t)ch;
    while (count-- > 0) {
        *v++ = c;
    }
}
