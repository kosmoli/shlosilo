/* product_task.c - the product-UI boot task (product flavor, SMOKE_SCREEN=0).
 *
 * Carries the duties the LVGL display task handles in the smoke flavor:
 * panel ownership (via shlosilo_ui), touch init, power button (long press =
 * restart) and the watchdog feed. Initialization order replicates the proven
 * smoke chain: ExtInterruptInit() first, then the touch probe/init on the
 * I2CIO bit-bang bus (no hardware I2C controller for the touch IC at probe
 * time).
 *
 * D2: the QR scan session. Entering the scan page runs QrDecodeInit() with a
 * 410 KiB PSRAM pool and then pumps QrDecodeProcess() frame by frame. Bus
 * note (PB0/PB1 shares the camera SCCB with the touch IC): the touch probe
 * uses bit-banged GPIO, while runtime touch reads and the camera SCCB both go
 * through hardware I2C0 - and everything here runs in this single task, so
 * the two never overlap on the bus. On exit, I2cInit() restores the known-
 * good bus configuration for the touch.
 */
#include "product_task.h"
#include <stdio.h>
#include <string.h>
#include "cmsis_os.h"
#include "FreeRTOS.h"
#include "task.h"
#include "psram_heap_4.h"
#include "mhscpu.h"
#include "mhscpu_gpio.h"
#include "mhscpu_wdt.h"
#include "drv_exti.h"
#include "drv_i2c.h"
#include "drv_qrdecode.h"
#include "drv_ft6336.h"
#include "drv_battery.h"
#include "drv_aw32001.h"
#include "user_memory.h"
#include "hal_touch.h"
#include "shlosilo_ui.h"
#include "ui_layout.h"
#include "review_wrap.h"
#include "shlosilo.h"
/* Generated projection of shlosilo's platform resource profile (build.rs writes it next
 * to shlosilo.h for this carrier only). The C side never chooses these numbers; it
 * mirrors them, and the fingerprint below proves both halves came from one profile. */
#include "shlosilo_limits.h"
#include "shlosilo_build_identity.h"
#include "crash_blackbox.h"
#include "crash_noinit.h"
#include "crash_store.h"
#include "demo_payload.h"
#include "err_code.h"
#include "se_smoke.h"
#include "drv_trng.h"

/* SRAM window handoff (shared with the K2-D Rust pool; implemented in
 * shlosilo/embedded_alloc_glue.c - not part of the FFI surface). */
size_t shlosilo_sram_pool_live_bytes(void);
void shlosilo_sram_pool_reset(void);

#define UI_POLL_MS                40
#define WDT_FEED_INTERVAL_MS      100
#define BUTTON_CHECK_INTERVAL_MS  50
#define BUTTON_LONG_PRESS_MS      3000

#define BUTTON_INT_PORT           GPIOE
#define BUTTON_INT_PIN            GPIO_Pin_14

/* QR scan session */
#define QR_POOL_BYTES             (410 * 1024)
#define QR_RESULT_MAX             4096
#define SCAN_INFO_EVERY_FRAMES    4

/* UR carousel session (F3 output side) */
#define CAROUSEL_FRAME_MS         450
/* Frame buffer: the FFI contract (c_abi.rs FRAME_BUF_MAX_LEN=1024) REJECTS
 * frame buffers shorter than 1024 even though a 200B-fragment frame is only
 * ~460 chars. The first carousel build used 576 here and bounced straight
 * back to the welcome page (ERR_BUFFER_TOO_SMALL on the first frame); keep
 * this >= the FFI minimum - scripts/test_carousel_ffi.py cross-checks the
 * two constants and round-trips the real payload at this exact size. */
#define CAROUSEL_FRAME_MAX        1024

/* Touch sampling slice: the carousel dwell is split into slices with a touch
 * poll each. A single poll per ~600 ms cycle missed most taps on device
 * (reported as "touch intermittently dead, no pattern"). */
#define CAROUSEL_TOUCH_SLICE_MS   20

typedef enum {
    SCAN_IDLE = 0,      /* not on the scan page (or exited) */
    SCAN_ACTIVE,        /* camera initialized, scanning frames */
    SCAN_FAILED,        /* on the scan page, init failed (exit to retry) */
} ScanState;

static void ProductTask(void *argument);
static void scan_enter(void);
static void scan_step(void);
static void scan_exit(void);
static void hold_failure_page(void);
static void seed_confirm_step(void);
static void key_session_close(void);
static void wipe_volatile_bytes(void *buf, unsigned n);
static void review_workspace_free(void);
static void review_request_release(void);
/* Task 5b seed-flow state (full definition below with the seed helpers;
 * tentative declaration here because ProductTask's exit leg consults it). */
static const struct KeySession *g_key_session;
/* tx2 wire fix (2026-10-17): pairing-beat wallet key image retention --
 * (wallet transfer index, true key image) pairs as derived while answering
 * the xmr-output -> xmr-keyimage leg. Handed to the session sign entry so
 * the signed container's wallet-transfer-indexed key_images array can prefer
 * TRUE key images over the conservative filler.
 *
 * Lifetime (fix36 revision): a transfer's key image is IMMUTABLE, so the
 * retention is never stale -- it survives sign-done/session close and merges
 * by transfer index across pairing scans (scanning the partial export after
 * the full one must not drop coverage). Cross-wallet contamination is caught
 * at sign time by the selected-index mismatch guard (KeyImageRecordMismatch:
 * a wrong-wallet record cannot match the derived key image).
 * a Cake Outputs(all) of 38 records broke the cap -> pairing refused -20 (silent).
 * 64 is headroom only; the real wall is the positional full-array protocol shape.
 * Endgames (persistent store + paging vs keystone-shape keyed map) = LuckyFox C/D
 * decision (pool #55). Over-cap refusal MUST be visibly reported.
 * The number itself comes from the Rust profile (mirrors PAIRING_RECORDS_MAX via the
 * generated shlosilo_limits.h) - never set it here. */
#define PAIRING_KI_MAX SHLOSILO_LIMITS_PAIRING_RECORDS_MAX
static struct WalletKiRecord g_pairing_ki[PAIRING_KI_MAX];
static unsigned int g_pairing_ki_n;
static struct WalletKiRecord g_pairing_ki_tmp[PAIRING_KI_MAX];
/* Task 8: which source opened the live session (1 = SE password unlock). The
 * seed-flow exit leg only tears down PLATE sessions ("a live plate session
 * outside the flow pages means the flow exited"); an SE session lives until
 * `se lock` or the sign-done close (v1: session per sign). */
static int g_key_from_se;
/* No-session prompt throttle (2026-10-09): the first-frame classification
 * drops key-needing frames without a session; this flag makes the prompt
 * fire once per state-entry instead of per frame. Cleared when a session
 * exists or on a fresh scan. (It replaced the 'intake halt' flag of the
 * same date: the classification layer made the halt dead weight.) */
static int g_no_session_prompted;
/* Failure latch (2026-10-09): after a pairing/sign failure the intake
 * stops re-collecting the same doomed message in a loop -- frames are
 * dropped until the QR leaves the view (status-slot miss-clear). */
static int g_ur_latch;
/* Consecutive frame rejections (2026-11-04). A single damaged or out-of-budget
 * frame must not reset a collection in progress: fountain streams re-send the
 * same equations, so dropping one frame costs nothing, while resetting costs a
 * full animation round — and a wallet whose stream always contains such frames
 * (Sparrow's seq climbing past our old cap) would never complete at all.
 * Three in a row still means "different message or broken stream" -> reset. */
static int g_ur_reject_run;
/* Sticky scan notice (2026-10-29, the silent-pairing-failure case): the
 * latch path RE-DRAWS this on every dropped frame, so whatever wipes the
 * scan-page text (preview repaint / next-frame notice), the very next frame
 * restores it -- a failure can never go silent again (split-code red line:
 * failures must be visible). */
static const char *g_scan_notice_l1;
static const char *g_scan_notice_l2;
static const char *g_scan_notice_l3;
static void scan_notice_sticky(const char *l1, const char *l2, const char *l3)
{
    g_scan_notice_l1 = l1;
    g_scan_notice_l2 = l2;
    g_scan_notice_l3 = l3;
    /* The notice OWNS the status slot: reset the collection progress first,
     * or draw_scan_live renders "scanning N%" over the notice title line
     * (2026-10-30 real-device batch: the title was masked while l2 alone
     * showed). Same pattern as no_session_prompt(). */
    UiScanProgress(0);
    UiScanInfo(l1, l2, l3, "");
}

/* Formatted variant of scan_notice_sticky: the notice is re-drawn on every
 * dropped frame, so its text must outlive the call — file-static one-notice
 * buffers. Every UR-intake failure goes through this: a failure that the next
 * idle repaint can wipe is a failure the operator never sees (2026-10-29 red
 * line, and the 2026-11-04 "nothing happens" report). */
static char g_notice_buf[3][48];

static void scan_notice_sticky_n(const char *l1, const char *l2, const char *l3)
{
    snprintf(g_notice_buf[0], sizeof(g_notice_buf[0]), "%s", l1 ? l1 : "");
    snprintf(g_notice_buf[1], sizeof(g_notice_buf[1]), "%s", l2 ? l2 : "");
    snprintf(g_notice_buf[2], sizeof(g_notice_buf[2]), "%s", l3 ? l3 : "");
    scan_notice_sticky(g_notice_buf[0], g_notice_buf[1], g_notice_buf[2]);
}

/* "psram <free>" — the intake workspace and payload come from the PSRAM heap;
 * if a previous session leaked it, this number is the evidence. */
static void psram_line(char *buf, unsigned cap)
{
    snprintf(buf, cap, "psram %u", (unsigned)PsramGetFreeHeapSize());
}


/* Fixed diagnostic vocabulary for pairing failures (injection red line:
 * no raw rc codes on screen). -21 = the container did not authenticate
 * under THIS wallet's keys = it is not this wallet's output. */
/* Pairing failure words moved to the single source of truth:
 * forms::failure_text (pool #57), rendered through
 * shlosilo_pairing_failure_reason / shlosilo_pairing_failure_hint. */
/* Phase 4: console-created wallet session ('key new') — NOT flow-owned (same
 * lifetime as an SE unlock: lives until 'se lock' / sign-done close), so it
 * survives UI navigation and the plate-export flow can run against it. */
static int g_key_console;
/* T5 Cake pairing: the QR page is currently showing the FLOW-OWNED pairing
 * output (xmr-keyimage, beat 2 of the four-beat cold-sign flow). The seed-flow
 * exit gate must not kill the plate session underneath it -- the sign request
 * (beat 3) is still coming. Self-clearing invariant: only meaningful while
 * the QR page is up (the idle loop drops it the moment the page changes), so
 * a real exit (back to welcome, any other page) falls back to the default
 * teardown. */
static int g_pairing_qr;
/* S2 account export: the QR page is showing a static single-frame export
 * payload (not the carousel). While set it owns the page the same way
 * g_pairing_qr does: the carousel must not take over, and the flow-exit gate
 * must not tear the session down under it. */
static int g_export_qr;
/* 1 = the export QR is a single static frame (text shape); 0 = the frame
 * carousel is rendering a UR payload. */
static int g_export_static;
/* UR export payload handed to the carousel (PSRAM; freed when the page closes). */
static uint8_t *g_export_payload;
static uint32_t g_export_len;
static char g_export_type[32];
/* Set when the operator asked for an export without a live key session: the
 * device has no stored seed, so the export leg starts with a plate scan and
 * resumes at the format list once the session opens. */
static int g_export_pending;
#define XP_LABEL_MAX 8
static const char *g_xp_labels[XP_LABEL_MAX];
static unsigned g_xp_label_n;
static void seed_plate_wipe(void);
static void carousel_enter(void);
static void carousel_step(void);
static void export_enter(void);
static void export_step(void);
static void export_payload_free(void);
static void carousel_exit(void);
static void power_button_init(void);
static void power_button_check(void);
static void product_status_tick(void);
static void product_charger_evt(void);

static uint32_t g_button_press_start = 0;
static bool g_button_pressed = false;

/* Charger insert/remove event latch: the PF15 EXTI (both edges, see
 * drv_exti.c) calls product_charger_evt in ISR context, which only sets a
 * flag; product_status_tick consumes it. Previously NOTHING consumed this
 * event (the callback was never registered), so "c" tracking relied on the
 * 5 s battery poll alone - up to 5 s late on plug/unplug. */
static volatile uint8_t g_charger_evt;

/* Scan session state */
static uint8_t *g_qr_pool = NULL;
static char g_qr_result[QR_RESULT_MAX];
static ScanState g_scan = SCAN_IDLE;
static uint32_t g_scan_frames = 0;

/* Carousel session state (F3 output side) */
typedef enum {
    CAROUSEL_IDLE = 0,
    CAROUSEL_ACTIVE,        /* encoding + animating UR frames */
    CAROUSEL_FAILED,        /* on the QR page but the session could not run */
} CarouselState;

static CarouselState g_carousel = CAROUSEL_IDLE;
static struct UrMultipartEncoder *g_ur_enc = NULL;
/* Z3.3c: encoder workspace (caller-owned; lives from begin to free) */
static uint8_t *g_ur_enc_ws = NULL;
static char g_ur_frame[CAROUSEL_FRAME_MAX];
static uint32_t g_ur_shown = 0;
static uint32_t g_ur_total = 0;

/* Shared input state: ONE press-edge tracker for every sampler (dwell
 * slices, band-flush waits, capture waits - the last two via the UiInputPoll
 * hook). Flags are consumed by the page loops. Sampling a press only from
 * the frame loop left ~200 ms blind windows per cycle (render + full flush),
 * which read as "touch intermittently dead" on device. */
static int g_touch_prev;
static int g_scan_abort_req;
static int g_ur_exit_req;
/* WP4 UX: QR page `camera` = leave the carousel straight into a new scan
 * (no detour through welcome). `wire` flips the view for the NEXT response. */
static int g_ur_scan_req;
static int g_back_press_x;
static int g_back_press_y;

/* W0-1 review gate state (declared here: product_touch_poll samples it). */
static int g_review_active;
static int g_review_wire_req;
static int g_review_cancel_req;
static unsigned g_review_page;
static unsigned g_review_pages;
/* Line i must not open a page when bit i is set (label/value pairs). Comes from the
 * library so the paginator never re-derives semantics; the geometry below is the
 * library's too (`shlosilo_review_page_count` / `_page_span`). */
static uint64_t g_review_break_mask;
static unsigned g_review_count;
/* Review storage is per-request: the packed lines are freed once rendered, while
 * the handle workspace stays live across the pages and into sign_run. */
static char *g_review_lines;
static unsigned g_review_lines_len;
/* Physical rows shown on the current review page. They contain wrapped copies
 * of recipient/data text, so they live at file scope only so review_render_wipe
 * can explicitly zero both the bytes and the UI-facing pointers on every exit. */
static char g_review_rows[UI_RV_LINES][REVIEW_WRAP_COLS + 1];
static const char *g_review_row_ptrs[UI_RV_LINES];
static uint8_t *g_review_ws;
static uint8_t *g_review_ws_raw;
static unsigned g_review_ws_len;
static struct ShlosiloReviewedRequest *g_review_handle;

/* Sample touch once; record a fresh press on `back` for whichever session is
 * active. Safe to call at any point (task context only - the touch read is a
 * ~0.2 ms I2C0 transaction, and nothing else on the bus runs concurrently). */
static void product_touch_poll(void)
{
    TouchStatus_t st;
    int down;

    if (g_scan != SCAN_ACTIVE && g_carousel != CAROUSEL_ACTIVE &&
        !g_review_active) {
        return;
    }
    if (TouchGetStatus(&st) != 0) {
        return;
    }
    down = st.touch ? 1 : 0;
    if (down && !g_touch_prev) {
        int tx = (int)st.x;
        int ty = (int)st.y;

        if (UiIsBackButton(tx, ty)) {
            g_back_press_x = tx;
            g_back_press_y = ty;
            /* WP4 UX `home`: one action — leave for welcome AND zeroize the
             * session, on every page (scan and carousel live here, the plain
             * UI pages route through handle_press). A live review borrows that
             * session, so release it before the KeySession disappears. */
            if (g_review_active) {
                review_request_release();
            }
            key_session_close();
            if (g_scan == SCAN_ACTIVE) {
                g_scan_abort_req = 1;
            }
            if (g_carousel == CAROUSEL_ACTIVE) {
                g_ur_exit_req = 1;
            }
            if (g_review_active) {
                g_review_cancel_req = 1;   /* home: cancel the review */
            }
        } else if (g_review_active && UiIsModeButton(tx, ty)) {
            /* `wire` on the review page: next page, or confirm on the last
             * one — the same key, its meaning decided by position. */
            g_review_wire_req = 1;
        } else if (g_carousel == CAROUSEL_ACTIVE && UiIsModeButton(tx, ty)) {
            /* `wire`: flip Indexed <-> Keyed for the NEXT generated response
             * (the status line repaints on the next frame). */
            ProductToggleWireView();
        } else if (g_carousel == CAROUSEL_ACTIVE && UiIsContinueButton(tx, ty)) {
            /* `camera`: straight back into scanning to catch the next request. */
            g_ur_scan_req = 1;
        }
    }
    g_touch_prev = down;
}

/* A (2026-10-02): the Z5.3 chunked BP+ path peaks at 148 KiB of stack
 * (smoke-battery measured `stk used 148K` on a 160 KiB task) and the product
 * task stacks the sign session on top of the UI loop - the old 16 KiB stack
 * smashed FreeRTOS heap neighbours on the first XMR sign. 192 KiB = measured
 * peak + headroom; the product flavor runs no LVGL so the 450 KiB SRAM heap
 * has room. Keep in sync with SHLOSILO_SMOKE_STACK_BYTES in
 * shlosilo_smoke_task.c when the sign stack shape changes. */
#define PRODUCT_TASK_STACK_BYTES  (192u * 1024u)

/* WDT feeder flag: see WdtGuardTask. */
static volatile uint8_t g_sign_busy;

/* A: watchdog feeder for the blocking sign call. The product task is this
 * flavor's only WDT feeder (the smoke flavor's display task plays that role),
 * and the ~18 s XMR sign blocks it in a compute-bound FFI call that never
 * yields - without this guard the 2 s WDT resets the board mid-sign.
 *
 * Priority is ABOVE product_ui on purpose (first device run, 2026-10-03:
 * the sign window reset the board): a lower/equal-priority feeder is not
 * deterministic - FreeRTOS never schedules a Normal task while the High
 * sign task stays runnable, and equal-priority time slicing is a config
 * accident (it is what saves the smoke flavor's feeder). Realtime
 * preempts every interval unconditionally. Gated on g_sign_busy: outside
 * a sign the product loop keeps feeding, so hangs still trip the watchdog.
 * The guard also keeps the power button's long-press restart live during
 * the sign (smoke parity). 4 KiB stack: the long-press path prints. */
static void WdtGuardTask(void *argument)
{
    (void)argument;
    for (;;) {
        if (g_sign_busy) {
            WDT_ReloadCounter();
            power_button_check();
        }
        osDelay(250);
    }
}

void CreateProductTask(void)
{
    static const osThreadAttr_t task_attr = {
        .name = "product_ui",
        .stack_size = PRODUCT_TASK_STACK_BYTES,
        .priority = osPriorityHigh,
    };
    static const osThreadAttr_t guard_attr = {
        .name = "wdt_guard",
        .stack_size = 4 * 1024,
        .priority = osPriorityRealtime,
    };
    osThreadNew(ProductTask, NULL, &task_attr);
    osThreadNew(WdtGuardTask, NULL, &guard_attr);
}

/* ---------------- boot fault-record replay (blackbox peek) ---------------- */

/* xmr_gen_cache_flash.c (flash persistence hooks, shared with the smoke task). */
extern void gc_flash_init(void);
extern const uint8_t *gc_load(const uint8_t *prefix, uint32_t prefix_len);
extern uint32_t gc_store(const uint8_t *prefix, uint32_t prefix_len,
                         const uint8_t *blob, uint32_t blob_len);

/* crash_blackbox.c (append-only crash record log): the blackbox
 * sector (CRASH_REC_BASE, the same 4KB record area the legacy 'RSLT'
 * fault/panic records used) holds an append-only log of sealed crash_rec_t
 * records - PHASE pins (pairing-phase heartbeat, silently left behind when
 * the leg hangs before returning), the leg-returned marker, PANIC or
 * HARDFAULT. Peek at boot and show the read-rule winner on the operator
 * "LAST CRASH" page; records are erased only on the operator's back tap (or
 * the healthy-state sector-full reclaim) - an unacknowledged crash must
 * replay on every boot. A plain "crash restart" without a record was not
 * a hard fault/panic (WDT starvation or power loss). */
static crash_rec_t g_crash_rec;
static int g_crash_pending;

extern void FLASH_EraseSector(uint32_t addr);
extern void CACHE_CleanAll(CACHE_TypeDef *cache);

static void fault_record_peek(void)
{
    /* QSPI write access first (smoke parity: without gc_flash_init the later
     * consume erase can silently fail and stale records replay forever). */
    crash_bb_init();

    /* Noinit marker first (zero-cost, best-effort: this board scrubs SRAM on
     * warm reset, so it rarely survives here -- see crash_noinit.c). */
    {
        crash_noinit_rec_t nr;
        if (crash_noinit_read(&nr)) {
            g_crash_rec.pc = nr.pc;
            g_crash_rec.lr = 0;
            g_crash_rec.xpsr = 0;
            g_crash_rec.cfsr = 0;
            g_crash_rec.type = (nr.type == CRASH_NOINIT_TYPE_PANIC)
                                   ? CRASH_REC_TYPE_PANIC
                                   : ((nr.type == CRASH_NOINIT_TYPE_HARDFAULT)
                                          ? CRASH_REC_TYPE_HARDFAULT
                                          : CRASH_REC_TYPE_PHASE);
            g_crash_rec.phase = nr.phase;
            g_crash_rec.loc[0] = '\0';
            g_crash_pending = 1;
            UiSetLast("prev crash (noinit)");
            return;
        }
    }
    if (!crash_bb_read(&g_crash_rec)) {
        return;     /* no live flash record (the QSPI path is dead here) */
    }
    g_crash_pending = 1;
    printf("PREV crash: type=%s pc=%08x lr=%08x xpsr=%08x cfsr=%08x phase=%u loc=%s\r\n",
           crash_rec_type_name(g_crash_rec.type),
           (unsigned)g_crash_rec.pc, (unsigned)g_crash_rec.lr,
           (unsigned)g_crash_rec.xpsr, (unsigned)g_crash_rec.cfsr,
           (unsigned)g_crash_rec.phase,
           g_crash_rec.loc[0] != '\0' ? g_crash_rec.loc : "-");
    UiSetLast("prev crash (see page)");
}

/* Fixed-template operator diagnostic page: type name + register lines + the
 * pairing-phase marker + the panic location. Addresses/hex are intentional
 * here (operator diagnostic surface, not the error prompt surface). */
static void crash_page_show(void)
{
    char l1[40], l2[40], l3[40], l4[40], l5[64];

    snprintf(l1, sizeof(l1), "TYPE %s", crash_rec_type_name(g_crash_rec.type));
    snprintf(l2, sizeof(l2), "PC %08X LR %08X",
             (unsigned)g_crash_rec.pc, (unsigned)g_crash_rec.lr);
    snprintf(l3, sizeof(l3), "PSR %08X CFSR %08X",
             (unsigned)g_crash_rec.xpsr, (unsigned)g_crash_rec.cfsr);
    if (g_crash_rec.phase == CRASH_PHASE_NONE) {
        snprintf(l4, sizeof(l4), "PHASE NONE");
    } else {
        snprintf(l4, sizeof(l4), "PHASE %u %s",
                 (unsigned)g_crash_rec.phase, crash_phase_name(g_crash_rec.phase));
    }
    snprintf(l5, sizeof(l5), "LOC %.48s",
             g_crash_rec.loc[0] != '\0' ? g_crash_rec.loc : "-");
    UiCrashInfo(l1, l2, l3, l4, l5);
    UiGotoPage(UI_PAGE_CRASH);
}

/* One firmware image, one resource profile: the Rust staticlib and this translation
 * unit must have been generated from the same `limits/<profile>.toml`. If they were not,
 * every FFI buffer length in this file is a guess, so refuse to run rather than sign
 * with mismatched ceilings. The operator sees a fixed line; the numbers go to the
 * console. */
static int limits_profile_matches(void)
{
    uint64_t lib = shlosilo_limits_fingerprint();
    if (lib == (uint64_t)SHLOSILO_LIMITS_FINGERPRINT) {
        return 1;
    }
    printf("limits: PROFILE MISMATCH lib=0x%016llx header=0x%016llx (profile %s)\r\n",
           (unsigned long long)lib,
           (unsigned long long)SHLOSILO_LIMITS_FINGERPRINT,
           SHLOSILO_LIMITS_PROFILE);
    return 0;
}

/* One firmware image, one ABI/profile/chain set: reject a stale or mixed C host
 * before crash replay, peripheral setup, UI, or any key/sign path can run. */
static int product_identity_matches(void)
{
    if (shlosilo_cabi_check(SHLOSILO_CABI_VERSION_MAJOR,
                            SHLOSILO_CABI_VERSION_MINOR,
                            SHLOSILO_CABI_VERSION_PATCH) != 0) {
        printf("build identity: C ABI mismatch - rebuild\r\n");
        return 0;
    }
    if (!limits_profile_matches()) {
        return 0;
    }
    if (shlosilo_build_chain_mask_ffi() != SHLOSILO_BUILD_CHAIN_MASK) {
        printf("build identity: chain mask mismatch - rebuild\r\n");
        return 0;
    }
    return 1;
}

static void product_identity_hold(void)
{
    UiSetLast("build identity mismatch - rebuild");
    for (;;) {
        WDT_ReloadCounter();
        osDelay(1000);
    }
}

static void ProductTask(void *argument)
{
    (void)argument;

    printf("product UI task started\r\n");
    WDT_ReloadCounter();
    if (!product_identity_matches()) {
        product_identity_hold();
    }
    fault_record_peek();
    /* Crash forensics: the Rust side forwards its per-output-loop phase
     * marker (forms/ffi/crash_phase.rs) into the same flash record area. */
    shlosilo_crash_phase_set_hook(crash_bb_phase);

    ExtInterruptInit();
    /* PF15 (charger insert/remove) EXTI -> immediate "c" refresh; see
     * product_charger_evt / product_status_tick. */
    RegisterChangerInsertCallback(product_charger_evt);
    /* One patient init (official-boot parity): TouchInit does reset ->
     * 300 ms settle -> probe -> configure, with a write-and-verify config.
     * The extra TouchOpen() that used to run here added a second reset with
     * an immediate I2C config - inside the chip's post-reset init window -
     * matching the "first tap after boot is swallowed" report. TouchOpen is
     * the wake-path re-open (low_power.c upstream); boot needs one clean init. */
    TouchInit(NULL);
    printf("touch probe: addr=0x%02X ok=%d\r\n",
           g_touch_probe_addr, g_touch_probe_ok);

    power_button_init();

    UiInit();
    UiSetInputPoll(product_touch_poll);
    UiShow();
    printf("ui: welcome page shown\r\n");
    /* Boot self-check: an unconsumed crash record owns the screen until the
     * operator acknowledges it (back tap -> erase + welcome). UiGotoPage can
     * silently skip the DRAW when the renderer buffers are not ready yet (or
     * lose the screen to a late async welcome flush) -- field-falsified as
     * "no LAST CRASH ever appears" three times. Re-assert the page for a
     * bounded window until it has provably held the screen. */
    uint32_t crash_reassert_until = osKernelGetTickCount() + 3000u;
    if (g_crash_pending) {
        crash_page_show();
    }

    Ft6336BootVerify();

    uint32_t last_wdt = osKernelGetTickCount();
    uint32_t last_btn = osKernelGetTickCount();

    while (1) {
        /* WP4 UX `home`: whatever branch ran last, a pending home press
         * always ends with a dead session (scan/carousel press the page-exit
         * flags through their own paths; this is the common drain). */
        if (UiTakeHomeRequest()) {
            UiTracePush("home_req consumed p%d", (int)UiGetPage());
            g_export_pending = 0;   /* a cancelled export never hijacks a later import */
            key_session_close();
            UiGotoPage(UI_PAGE_WELCOME);
        }
        /* S2 export: `wire` on the welcome page opens the format list. */
        if (UiTakeExportRequest()) {
            export_enter();
        }
        product_status_tick();

        /* Crash-page latching: keep re-asserting while inside the window so
         * a skipped draw or a late async flush cannot lose the page. */
        if (g_crash_pending && UiGetPage() == UI_PAGE_CRASH &&
            (int32_t)(crash_reassert_until - osKernelGetTickCount()) > 0) {
            static uint32_t crash_last_draw;
            if (osKernelGetTickCount() - crash_last_draw >= 200u) {
                crash_last_draw = osKernelGetTickCount();
                crash_page_show();
            }
        }

        /* Crash-page ack: consume (erase) the record, then route on. */
        if (UiGetPage() == UI_PAGE_CRASH && UiCrashAck() != 0) {
            crash_bb_consume();
            g_crash_pending = 0;
            printf("crash record consumed (back)\r\n");
            UiSetLast("crash record cleared");
            UiGotoPage(UI_PAGE_WELCOME);
        }

        if (g_scan == SCAN_ACTIVE) {
            WDT_ReloadCounter();
            scan_step();
            osDelay(5);
        } else if (g_carousel == CAROUSEL_ACTIVE) {
            carousel_step();
        } else {
            UiTick();
            if (UiGetPage() == UI_PAGE_EXPORT_LIST) {
                export_step();
            }

            /* Task 5b: a live plate session outside the flow pages (SCAN /
             * SIGN / CONFIRM) means the flow exited -- the key dies here
             * (the sign-done and confirm-reject legs close through the same
             * teardown). The page-set condition closes the same-tick
             * WELCOME->QR gap a page==WELCOME check would miss (a rapid
             * second tap could otherwise carry a live session into the
             * carousel); CONFIRM is exempt because the -23 recovery keeps
             * the old session live across a second plate's confirm page.
             * Task 8: this leg is for PLATE sessions only - an SE unlock is
             * not flow-owned (it lives until 'se lock' or the sign-done
             * close), so it survives UI navigation. Phase 4: a console
             * 'key new' wallet session is not flow-owned either (same
             * lifetime). */
            if (UiGetPage() != UI_PAGE_QR) {
                /* g_pairing_qr is only meaningful while the pairing output
                 * leg owns the QR page; drop it on any other page so a stale
                 * flag can never exempt a later non-pairing QR show. */
                g_pairing_qr = 0;
                /* Same for a static export frame; its payload may have been a
                 * Monero view key, so the QR scratch is wiped with it. */
                if (g_export_qr != 0) {
                    g_export_qr = 0;
                    g_export_static = 0;
                    UiWipePlateQr();
                }
                export_payload_free();
            }
            if (g_key_session != NULL && g_key_from_se == 0 && g_key_console == 0 &&
                UiGetPage() != UI_PAGE_SCAN &&
                UiGetPage() != UI_PAGE_SIGN && UiGetPage() != UI_PAGE_CONFIRM &&
                /* S2 export: the list and its static QR need the seed (the
                 * list to derive from, the QR only to have produced it), so
                 * they are flow-owned like the pages above. */
                UiGetPage() != UI_PAGE_EXPORT_LIST &&
                !(g_pairing_qr != 0 && UiGetPage() == UI_PAGE_QR) &&
                !(g_export_qr != 0 && UiGetPage() == UI_PAGE_QR)) {
                key_session_close();
                seed_plate_wipe();
                UiSetLast("key zeroized (exit)");
                UiGotoPage(UI_PAGE_WELCOME);    /* repaint the footer line */
            }
            if (UiGetPage() == UI_PAGE_SCAN && g_scan == SCAN_IDLE) {
                UiTracePush("auto scan_enter p%d", (int)UiGetPage());
                scan_enter();
            } else if (UiGetPage() == UI_PAGE_QR && g_carousel == CAROUSEL_IDLE &&
                       g_export_static == 0) {
                carousel_enter();
            }
            if (UiGetPage() == UI_PAGE_CONFIRM) {
                seed_confirm_step();
            }
            if (UiGetPage() != UI_PAGE_SCAN && g_scan == SCAN_FAILED) {
                g_scan = SCAN_IDLE;     /* left the scan page; allow a retry */
            }
            if (UiGetPage() != UI_PAGE_QR && g_carousel == CAROUSEL_FAILED) {
                g_carousel = CAROUSEL_IDLE;     /* left the QR page; allow retry */
            }

            /* Task 8 dev console (se_smoke.c, UART0 line-buffered): 'se
             * unlock <password>' / 'se lock' drive the SE key session on the
             * g_key_session route. POLLED HERE ONLY (idle branch): the
             * scan/carousel loops are busy with hardware. The password
             * transits the serial console - development convenience; the
             * product entry is the P4 UI.
             * The console is part of the SE module's source set, so it exists
             * only when the key-supply flavor includes the SE path (design
             * 密钥供给 §11): a plate-only build has no console consumer. */
#ifdef SHLOSILO_WITH_SE
            SeConsolePoll();
#endif

            osDelay(UI_POLL_MS);
        }

        uint32_t now = osKernelGetTickCount();
        if (now - last_btn >= BUTTON_CHECK_INTERVAL_MS) {
            last_btn = now;
            power_button_check();
        }
        if (now - last_wdt >= WDT_FEED_INTERVAL_MS) {
            last_wdt = now;
            WDT_ReloadCounter();
        }
    }
}

/* ---------------- gencache provisioning (BP+ generator tables) ---------------- */

/* The BP+ prove path needs the generator tables; on the device face
 * (no alloc-fallback) `BpPlusGenerators::new()` fails unless either the
 * persistence hook serves a flash blob or caller storage was provided
 * (shlosilo.h INV-2/3/4). Missing both makes PlusStatement::new return
 * None and lib.rs:265's expect panics - the 10-03 "signing crash" (the
 * panic task held the WDT feeder's CPU while High, so the watchdog also
 * reset the board; the hook replay now shows the panic instead).
 * Mirrors the smoke battery's provisioning (shlosilo_smoke_task.c):
 * gc hooks for the persisted blob (first sign pays the build+store,
 * later boots load it) + one emplacement storage set as the fallback. */

/* One provision per boot, before any sign. Buffers live forever (written
 * once at first generator use, read thereafter - the shlosilo.h contract). */
static uint8_t *g_gen_g;
static uint8_t *g_gen_h;
static uint8_t *g_gen_blob;

/* Diagnostic build switch (field diagnosis only): append the raw failure code
 * in hex to the result page. The shipping vocabulary never carries codes (split
 * -code red line), but when the code is one the word table does not map, the
 * screen is the ONLY diagnostic channel and "unknown code" is undiagnosable.
 * Same precedent as SHLOSILO_QR_TYPE_HEX: hex, one-off image, off by default. */
#ifndef SHLOSILO_SIGN_FAIL_HEX
#define SHLOSILO_SIGN_FAIL_HEX 0
#endif

static void gencache_prepare(void)
{
#if !defined(SHLOSILO_CHAIN_XMR)
    /* The generator cache exists to feed BP+ / CLSAG: it has nothing to serve in a build without
     * XMR, and the two entries that fill it are not in the archive at all. Announcing that on the
     * console keeps the boot log honest instead of looking like a provisioning failure. */
    printf("gencache: not built (no xmr chain)\r\n");
#else
    uint32_t g_sz = 0, h_sz = 0, b_sz = 0;

    if (g_gen_g != NULL) {
        return;     /* already provisioned this boot */
    }
    gc_flash_init();
    shlosilo_gen_cache_set_hooks(gc_load, gc_store);

    if (shlosilo_gencache_table_sizes(1, &g_sz, &h_sz, &b_sz) != 0 ||
        g_sz == 0 || g_sz > 2u * 1024u * 1024u ||
        h_sz == 0 || h_sz > 2u * 1024u * 1024u ||
        b_sz > 4u * 1024u * 1024u) {
        printf("gencache: sizes probe failed/insane (%u/%u/%u)\r\n",
               (unsigned)g_sz, (unsigned)h_sz, (unsigned)b_sz);
        return;     /* sign will fail with a diagnosable error */
    }
    g_gen_g = (uint8_t *)PsramMalloc(g_sz);
    g_gen_h = (uint8_t *)PsramMalloc(h_sz);
    g_gen_blob = (uint8_t *)PsramMalloc(b_sz);
    if (g_gen_g == NULL || g_gen_h == NULL || g_gen_blob == NULL) {
        printf("gencache: table alloc fail (%u/%u/%u)\r\n",
               (unsigned)g_sz, (unsigned)h_sz, (unsigned)b_sz);
        ExtFree(g_gen_g);
        ExtFree(g_gen_h);
        ExtFree(g_gen_blob);
        g_gen_g = g_gen_h = g_gen_blob = NULL;
        return;
    }
    int32_t rc = shlosilo_gencache_provide_table(1, g_gen_g, &g_sz,
                                                 g_gen_h, &h_sz,
                                                 g_gen_blob, &b_sz);
    printf("gencache: provide rc=%d (g=%u h=%u blob=%u)\r\n",
           (int)rc, (unsigned)g_sz, (unsigned)h_sz, (unsigned)b_sz);
#endif /* SHLOSILO_CHAIN_XMR */
}

/* ---------------- sign session (product XMR sign, A) ---------------- */

#define SIGN_TRNG_TIMEOUT_MS      1000u
#define SIGN_ENTROPY_FAIL_TEXT    "sign failed\nplease try again"
/* Inbound reassembly budget. NOT a memory budget: the fountain decoder completes
 * at decoded_count >= ceil(message / fragment), and it has UR_WS_DECODED_SLOTS
 * slots. With the 130-character fragments wallets send by default (bytewords
 * minimal: 4 chars per 2 bytes => ~65 B of data per part) the ceiling is
 * slots x 65 B. Raised together with the slots on 2026-11-15 (B-7): a real
 * 43-input Sparrow PSBT measured 61,138 B and needed ~941 parts, so the old
 * 256-slot / 16 KiB pair could neither assemble nor hold it. Now 1024 slots
 * (~65 KiB of parts) + 64 KiB here, which keeps the two numbers in step.
 * The buffer itself comes from ExtMalloc (PSRAM), so this costs no SRAM. */
/* Inbound UR payload budget: mirrors MULTIPART_PAYLOAD_MAX_LEN from the Rust profile. */
#define UR_PAYLOAD_MAX            SHLOSILO_LIMITS_UR_PAYLOAD_MAX

/* Multipart UR intake (QR flow into the sign page): the R3 decoder session
 * lives from the first scanned frame to completion/abort. */
static struct UrMultipartDecoder *g_ur_dec = NULL;
static uint8_t *g_ur_dec_ws = NULL;
static uint8_t *g_ur_payload = NULL;
static char g_ur_type[32];
/* Collection metrics for the real-wallet acceptance (pool 1-3: collect and
 * decode a real dynamic-UR animation within 15-20 s). Timed from the first
 * fed frame to reassembly complete; fed/dup counts expose the scan cadence. */
static uint32_t g_ur_t0_ms;
static unsigned g_ur_feed_cnt;
static unsigned g_ur_dup_cnt;
/* Inbound UR fragment length fixed by the first accepted frame (0 = unknown). Kept past
 * the intake reset so the review page - the screen a successful run leaves behind - can
 * report it: this is the number that tells us what a peer actually sends (pool #71), and
 * `ur_inbound_fragment_max` is currently sized from indirect evidence. */
static unsigned g_ur_frag_len;
static unsigned g_ur_collect_ms;

/* Sign result (feeds the output carousel on the QR page). */
static uint8_t *g_sign_out = NULL;
static unsigned g_sign_out_len = 0;
static char g_sign_out_type[32] = "bytes";

/* BP+ multiexp table scratch — the carrier half of the FFI scratch contract
 * (shlosilo_sign_scratch_len() / the trailing `scratch, scratch_len` pair on
 * the sign entries). The signer's temporary multiexp tables are re-read ~64
 * times per term, so where they live is a memory-TIER question before it is an
 * arithmetic one: the same loop measured 12.1 ms/term with the tables in the
 * PSRAM workspace tier against 5.2 ms/term in internal SRAM (pico2 sigbench,
 * CT multiexp). This static is that SRAM residency for forgebox: it lands in
 * .bss inside the on-chip window (SRAM @ 0x2000_0000, link-checked by the
 * `_ebss <= 0x20098800` assert in mh1903b.ld), never in the ExtMalloc/PSRAM
 * heap the workspaces use, and is never allocated or freed.
 *
 * SIZE: the C projection carries no macro for it, so it is derived here from
 * the two macros that DO carry the numbers, in the same shape as shlosilo.h's
 * SIGN_WS_BP_STRAUS_BYTES (= Rust `StrausScratch::storage_bytes`):
 *     terms * (16 * SHLOSILO_GENPOINT_SIZE)   vartime NAF5 table (16 x 160 B)
 *   + terms * 256                             the per-chunk doubling chain
 *   + 64                                      header/padding slack
 * `terms` is the PROFILE chunk (shlosilo_limits.h <- limits/forgebox.toml
 * sign_bp_chunk_terms = 16), not the sign_ws_bp_chunk_max ceiling (36 would
 * demand 101,440 B). At 16 terms this region is 45,120 B: the largest chunk
 * tier whose scratch demand still fits the 48 KiB size class this carrier
 * serves the BP+ hot set from (embedded_alloc_glue.c SRAM_POOL_MAX_ALLOC); the
 * 36-term tier needs 101,440 B and does not. The array itself is a plain .bss
 * static, so it is sized by the linker, not by that allocator threshold.
 * The authoritative number is still the runtime probe: g_bp_scratch_need holds
 * shlosilo_sign_scratch_len() and is checked against the array before use, so
 * a profile that ever outgrows the region falls back to the documented
 * (NULL, 0) path instead of overrunning it.
 *
 * ALIGNMENT: aligned(32). The ABI requires SHLOSILO_SIGN_SCRATCH_ALIGN (8);
 * 32 is a strict superset of that, so the region can never be refused for
 * misalignment.
 *
 * LIFETIME: used only inside one sign call (sign_run), which runs only on this
 * single product task — nothing else signs in this carrier, so the region is
 * never held concurrently and needs no lock. The signer neither retains the
 * pointer past the call nor aliases it with the workspace. */
#define BP_SCRATCH_TERMS   SHLOSILO_LIMITS_SIGN_BP_CHUNK_TERMS
#define BP_SCRATCH_BYTES \
    ((BP_SCRATCH_TERMS * (16 * SHLOSILO_GENPOINT_SIZE)) + (BP_SCRATCH_TERMS * 256) + 64)
static uint8_t g_bp_scratch[BP_SCRATCH_BYTES] __attribute__((aligned(32)));
static unsigned g_bp_scratch_need;  /* 0 = not resolved yet; else bytes to pass */
static int g_bp_scratch_bad;        /* resolved once: profile outgrew the array */

/* "This run's sign time" for the footer (see draw_footer). Written only by
 * sign_run, only when a signature was actually produced: a failed or refused
 * sign clears `known` so the page shows `sign -` rather than reporting the
 * previous run's number as if it were this one's. */
static volatile uint32_t g_last_sign_ms;
static volatile int g_last_sign_known;

/* ---------------- seed import (Task 5b): scan branch -> confirm -> key session ---------------- */

/* Seed-QR scan-flow classes (shlosilo_seed_qr_probe_ffi return codes). */
#define SEED_CLASS_NOTSEED        0
#define SEED_CLASS_STANDARD12     1
#define SEED_CLASS_STANDARD24     2
#define SEED_CLASS_COMPACT12      3
#define SEED_CLASS_COMPACT24      4
#define SEED_CLASS_UR             5
#define KEY_ERR_SLOT_OCCUPIED     (-23)
#define KEY_ERR_BUFFER_TOO_SMALL  (-20)
#define KEY_ERR_AUTH_FAILED       (-24)

/* The scanned plate bytes, held between scan and the confirmation decision
 * (the open call needs them; the plate itself is at most 96 bytes - the
 * budget here is pure slack). */
#define SEED_PLATE_MAX            1024
static uint8_t g_seed_plate[SEED_PLATE_MAX];
static unsigned g_seed_plate_len;

/* Wipe the staged plate bytes (they are raw entropy carriers). Called at
 * every terminal exit of the seed flow (confirm reject/continue, open
 * failure, flow exit) -- NOT from the -23 recovery leg, which re-reads the
 * plate for the reopen. Volatile walk defeats dead-store elimination. */
static void seed_plate_wipe(void)
{
    volatile uint8_t *p = g_seed_plate;
    unsigned i;
    for (i = 0; i < sizeof(g_seed_plate); i++) {
        p[i] = 0;
    }
    g_seed_plate_len = 0;
}

/* Key-source workspace (shlosilo_keysource_qr_ws_len() /
 * shlosilo_keysource_se_ws_len() bytes - one shared layout, Task 8): caller-
 * pinned static storage - BSS-zeroed at boot (the REQUIRED initial state),
 * stable address for the self-referential handle (shlosilo.h contract).
 * The 32-bit query is 171 bytes after cache retirement; 256 leaves 85 bytes
 * of alignment/headroom. The runtime query remains the authoritative check.
 * Shared by the QR plate flow and the SE unlock flow: one live session per
 * workspace (an open on a busy workspace answers -23). */
#define KEY_WS_MAX             256
static uint8_t g_key_ws[KEY_WS_MAX];

/* ---- Phase 4 acceptance ②: wallet staging ('key new' / 'key plate') ----
 *
 * The dev-console wallet-create + SeedQR plate-export face (the product UI
 * face is P4). Interface detail §2: EXPORT is deliberately not part of the
 * KeySource trait (import-only) — this is a separate output face built on
 * the plate-export FFI (shlosilo_seed_qr_encode_ffi, stack-buffer encoders)
 * plus the QR display face (UiShowPlateQr).
 *
 * The staging area holds the generated wallet's raw BIP-39 entropy in the
 * clear — plaintext-equivalent key material. Zeroization discipline is the
 * same as the plate scan flow: volatile wipe at EVERY teardown leg
 * (key_session_close below covers se lock / sign-done / flow exit), and the
 * bytes are never printed except by the explicit 'se dump' forensics. */
#define KEY_WALLET_MAX         32
static uint8_t g_key_wallet[KEY_WALLET_MAX];
static unsigned g_key_wallet_len;

/* Volatile walk (dead-store-elimination-proof — seed_plate_wipe idiom). */
static void key_wallet_wipe(void)
{
    volatile uint8_t *p = g_key_wallet;
    unsigned i;
    for (i = 0; i < sizeof(g_key_wallet); i++) {
        p[i] = 0;
    }
    g_key_wallet_len = 0;
}
/* The live session pointer from shlosilo_keysource_qr_open_ffi /
 * shlosilo_keysource_se_open_ffi - valid until the matching close. NULL = no
 * session. SE sessions and QR sessions ride this SAME sign route. */
static const struct KeySession *g_key_session = NULL;
/* Per-product-session identifier. It binds review/attempt lifetimes but is never
 * used as signing entropy. */
static uint8_t g_session_id[32];

/* WP4 (2026-11-02): the signed-set wire VIEW the device materializes.
 * 0 = INDEXED (wallet2 positional key_images array; the legacy shape),
 * 1 = KEYED   (empty positional array + tx_key_images map; the keystone-
 *               ecosystem shape validated by the official-firmware A/B test).
 * Selected on the QR page's mode button; applies to the NEXT generated
 * response (re-scan the request to apply a change). */
static unsigned g_wire_view = 0u;

unsigned ProductWireView(void)
{
    return g_wire_view;
}

void ProductToggleWireView(void)
{
    g_wire_view = g_wire_view ? 0u : 1u;
    printf("ui: wire view -> %s\r\n", g_wire_view ? "keyed" : "indexed");
}

static const char *seed_class_name(int cls)
{
    switch (cls) {
    case SEED_CLASS_STANDARD12: return "standard seed - 12 words";
    case SEED_CLASS_STANDARD24: return "standard seed - 24 words";
    case SEED_CLASS_COMPACT12:  return "compact seed - 12 words";
    case SEED_CLASS_COMPACT24:  return "compact seed - 24 words";
    default:                    return "seed plate";
    }
}

/* Close (zeroize) the live key session, whichever source opened it (Task 8:
 * the QR and SE glue entries share ONE teardown - see flux/keysource
 * ws.rs). The glue's close is total and idempotent, so calling it on a quiet
 * workspace is a defined no-op - it is also the single teardown used by every
 * exit leg (sign done, confirm reject, flow exit to welcome, se lock). Both
 * close entries run over the shared workspace: they are the same function
 * inside, the second call is the idempotent no-op. */
/* The single teardown funnel for KEY-BEARING state. Called on every exit leg
 * (home from any page, sign done, flow exit, import reject).
 *
 * IN the zeroize budget (things whose disclosure gives spending power):
 *   - the KeySession and the key material derived from it (the Rust side zeroizes
 *     on drop; the pointer is nulled here so no stale handle survives),
 *   - the seed-plate QR scratch (`UiWipePlateQr`: the plate is a plaintext seed),
 *   - the generated wallet structure (`key_wallet_wipe`).
 *
 * NOT in the budget (deliberately, and each for its own reason):
 *   - the UR intake (`g_ur_dec` / `g_ur_dec_ws` / `g_ur_payload`, PSRAM): a wallet's
 *     request is public data, not a key. It must still be dropped per REQUEST, not
 *     per session - see `ur_intake_reset`, which wipes and frees it, and which the
 *     review-cancel path and every new scan session now call. Leaving it to session
 *     teardown was the 2026-11-11 defect: a cancelled review kept the completed
 *     message alive and the next request was answered from it.
 *   - the pairing key-image retention (`g_pairing_ki`): key images are derivable
 *     from the seed, not secret, and immutable per transfer - the retention
 *     deliberately survives a session so a second scan keeps its coverage. The
 *     sign-side selected-index guard rejects wrong-wallet records.
 *   - the review line buffer (wiped by the review gate on its own way out, since it
 *     holds recipient addresses of the request being reviewed).
 */
static void key_session_close(void)
{
    if (g_key_session != NULL) {
        printf("seed: key session closed (zeroized)\r\n");
    }
    /* The glue's close is total for a non-NULL ws (only ws==NULL errs), so
     * the pointer dies unconditionally -- never keep a stale session. The SE
     * close exists only in a key-supply flavor that includes the SE path (a
     * plate-only build has no SE glue to close). */
    (void)shlosilo_keysource_qr_close_ffi(g_key_ws);
#ifdef SHLOSILO_WITH_SE
    (void)shlosilo_keysource_se_close_ffi(g_key_ws);
#endif
    g_key_session = NULL;
    g_key_from_se = 0;
    g_key_console = 0;
    wipe_volatile_bytes(g_session_id, sizeof(g_session_id));
    /* Pairing KI retention DELIBERATELY survives (fix36): a transfer's key
     * image is immutable, and the sign-side selected-index mismatch guard
     * rejects wrong-wallet records. Clearing here made every sign after the
     * first fall back to the conservative filler for no reason. */
    /* The plate QR scratch regions are plaintext-equivalent carriers too:
     * the single teardown funnel wipes them on every exit leg. */
    UiWipePlateQr();
    /* Phase 4: the generated wallet dies with the session (same teardown
     * discipline — one key-bearing state, one close). */
    key_wallet_wipe();
}

/* ---- Task 8: SE password unlock -> signing session ----
 *
 * v1 entry is the dev console ('se unlock <password>', se_smoke.c): the
 * password transits the serial console - DEVELOPMENT CONVENIENCE ONLY, the
 * product entry is the P4 UI. The unlocked session rides the SAME
 * g_key_session sign route as the plate flow (one route, two sources).
 * v1 account scope: account 0 (FindAccountByPassword is not ported yet -
 * multi-account unlock rides that port).
 *
 * Key-supply flavor (design 密钥供给 §11): the SE path is a replaceable module,
 * so this entry - and the Rust glue it calls - exist only when the build
 * includes it. A plate-only carrier has no SE credential to unlock. */

#ifdef SHLOSILO_WITH_SE
/* err_code.h ERR_KEYSTORE_AUTH pins the Rust-side constant in
 * flux/keysource/src/keysource/se.rs (the AuthFailed mapping). */
_Static_assert(ERR_KEYSTORE_AUTH == 20, "se.rs ERR_KEYSTORE_AUTH drift");

int ProductKeySeUnlock(const char *password)
{
    unsigned ws_need;
    int rc;

    if (password == NULL || password[0] == '\0') {
        return KEY_ERR_AUTH_FAILED;
    }
    if (g_key_session != NULL) {
        /* Unlock while unlocked = Capacity (-23): refused BEFORE any
         * credential attempt. Close first ('se lock' or the flow close). */
        printf("se unlock: refused, session already live (se lock first)\r\n");
        return KEY_ERR_SLOT_OCCUPIED;
    }
    ws_need = shlosilo_keysource_se_ws_len();
    if (ws_need > KEY_WS_MAX) {
        printf("se unlock: ws query %u > static %u\r\n",
               ws_need, (unsigned)KEY_WS_MAX);
        return KEY_ERR_BUFFER_TOO_SMALL;
    }
    /* Key derivation is a long CPU-bound key-open phase; feed the 2 s WDT. */
    g_sign_busy = 1;
    rc = shlosilo_keysource_se_open_ffi(g_key_ws, (unsigned)sizeof(g_key_ws),
                                        (const uint8_t *)password,
                                        (unsigned)strlen(password),
                                        &g_key_session);
    g_sign_busy = 0;
    if (rc != 0 || g_key_session == NULL) {
        /* Wrong password is a plain refusal (rc=-24, one shot - the glue
         * never retries): report and leave no session behind. */
        printf("se unlock: FAIL rc=%d\r\n", rc);
        key_session_close();
        return rc;
    }
    TrngGet(g_session_id, sizeof(g_session_id));
    g_key_from_se = 1;
    printf("se unlock: key session live (account 0)\r\n");
    return 0;
}
#endif /* SHLOSILO_WITH_SE */

/* Console 'se lock': close (zeroize) the live session, whichever source
 * opened it - the shared teardown above. Stays in every flavor on purpose:
 * it is the plate flow's close too, not an SE-only entry. */
void ProductKeyLock(void)
{
    key_session_close();
}

/* ---- Phase 4 acceptance ②: 'key new' / 'key plate' (dev console) ---- */

/* 'key new [12|24]': generate a fresh wallet from the on-chip TRNG.
 * Entropy (16/32 bytes) -> BIP-39 Mnemonic derivation + validation through
 * the plate-export FFI (forms crate; the checksum is derived at from_entropy and
 * re-verified on encode), staged in g_key_wallet, then round-tripped through
 * the SAME import path a scanned plate takes (shlosilo_keysource_qr_open_ffi)
 * so the wallet is immediately sign-capable and the export->import loop is
 * exercised on device. Returns 0 ok, -1 usage, -2 ws too small, else FFI rc. */
int ProductKeyNew(const char *arg)
{
    unsigned ws_need, ent_len = 32, plate_len = 0;
    uint8_t plate[96];
    int rc;

    if (arg != NULL && arg[0] != '\0') {
        if (strcmp(arg, "12") == 0) {
            ent_len = 16;
        } else if (strcmp(arg, "24") == 0) {
            ent_len = 32;
        } else {
            return -1;
        }
    }
    /* One wallet at a time: whatever was live dies first (zeroized). */
    key_session_close();

    TrngGet(g_key_wallet, ent_len);
    g_key_wallet_len = ent_len;

    /* Derive + validate through the export FFI (full BIP-39 path): a
     * generated wallet is proven plate-exportable from the start. The plate
     * bytes are transient here - wiped below at every exit. */
    rc = shlosilo_seed_qr_encode_ffi(SEED_QR_MODE_STANDARD,
                                     g_key_wallet, g_key_wallet_len,
                                     plate, sizeof(plate), &plate_len);
    if (rc != 0) {
        key_wallet_wipe();
        {
            volatile uint8_t *p = plate;
            unsigned i;
            for (i = 0; i < sizeof(plate); i++) {
                p[i] = 0;
            }
        }
        return rc;
    }
    ws_need = shlosilo_keysource_qr_ws_len();
    if (ws_need > KEY_WS_MAX) {
        printf("key new: ws query %u > static %u\r\n", ws_need, (unsigned)KEY_WS_MAX);
        {
            volatile uint8_t *p = plate;
            unsigned i;
            for (i = 0; i < sizeof(plate); i++) {
                p[i] = 0;
            }
        }
        key_wallet_wipe();
        return -2;
    }
    /* Round-trip import: the generated plate goes through the same validated
     * open a scanned plate takes (the -23 recovery cannot trigger here - the
     * close above guarantees a free workspace). */
    /* Key derivation is a long CPU-bound key-open phase; feed the 2 s WDT. */
    g_sign_busy = 1;
    rc = shlosilo_keysource_qr_open_ffi(g_key_ws, (unsigned)sizeof(g_key_ws),
                                        plate, plate_len, &g_key_session);
    g_sign_busy = 0;
    {
        /* Transient plate copy dies here (volatile walk). */
        volatile uint8_t *p = plate;
        unsigned i;
        for (i = 0; i < sizeof(plate); i++) {
            p[i] = 0;
        }
    }
    if (rc != 0 || g_key_session == NULL) {
        printf("key new: open failed rc=%d\r\n", rc);
        key_wallet_wipe();
        return (rc != 0) ? rc : -3;
    }
    TrngGet(g_session_id, sizeof(g_session_id));
    g_key_from_se = 0;
    g_key_console = 1;
    printf("key new: wallet live (%u words), session open\r\n",
           (ent_len == 16) ? 12u : 24u);
    return 0;
}

/* 'key plate [standard|compact]': render the staged wallet as a SeedQR QR on
 * the screen (standard = 48/96 %04d digits, compact = 16/32 raw entropy -
 * the SeedSigner plate family). Returns 0 ok, -1 usage, -2 no wallet, else
 * FFI rc. The payload is wiped after render; the SCREEN is the exposure. */
int ProductKeyPlate(const char *mode)
{
    uint8_t payload[96];
    unsigned len = 0;
    int compact = 0;
    int rc;

    if (mode != NULL && mode[0] != '\0') {
        if (strcmp(mode, "compact") == 0) {
            compact = 1;
        } else if (strcmp(mode, "standard") != 0) {
            return -1;
        }
    }
    if (g_key_wallet_len != 16 && g_key_wallet_len != 32) {
        return -2;
    }
    rc = shlosilo_seed_qr_encode_ffi(compact ? SEED_QR_MODE_COMPACT
                                             : SEED_QR_MODE_STANDARD,
                                     g_key_wallet, g_key_wallet_len,
                                     payload, sizeof(payload), &len);
    if (rc != 0) {
        /* Belt: the FFI writes nothing on error, but every terminal leg
         * wipes the payload buffer (same discipline as the success leg). */
        volatile uint8_t *p = payload;
        unsigned i;
        for (i = 0; i < sizeof(payload); i++) {
            p[i] = 0;
        }
        return rc;
    }
    UiShowPlateQr(payload, len);
    /* The QR symbol is on screen now - the payload copy dies here. */
    {
        volatile uint8_t *p = payload;
        unsigned i;
        for (i = 0; i < sizeof(payload); i++) {
            p[i] = 0;
        }
    }
    printf("key plate: %s SeedQR shown (%u bytes)\r\n",
           compact ? "compact" : "standard", len);
    return 0;
}

/* 'se dump' forensics (Phase 4 acceptance ③): hexdump the keysource ws
 * window - the raw bytes the workspace holds. BEFORE close the window shows
 * live key bytes; AFTER close it must read ALL ZERO (ws.rs ws_close wipes
 * the whole window). Prints key material to the serial console BY DESIGN -
 * the warning is in RunDump (se_smoke.c), and the dump is the acceptance
 * evidence for the zeroization claim. */
void ProductKeyWsDump(void)
{
    static const char hexd[] = "0123456789ABCDEF";
    unsigned n = shlosilo_keysource_qr_ws_len();
    unsigned i;

    if (n > KEY_WS_MAX) {
        n = KEY_WS_MAX;
    }
    printf("se dump: ws window %u bytes, session %s\r\n", n,
           (g_key_session != NULL) ? "LIVE" : "closed");
    for (i = 0; i < n; i += 16) {
        char hex[2 * 16 + 1];
        unsigned chunk = (n - i < 16) ? (n - i) : 16;
        unsigned j;
        for (j = 0; j < chunk; j++) {
            hex[2 * j] = hexd[g_key_ws[i + j] >> 4];
            hex[2 * j + 1] = hexd[g_key_ws[i + j] & 0xF];
        }
        hex[2 * chunk] = '\0';
        printf("  %04X: %s\r\n", i, hex);
    }
    printf("se dump: wallet staging %u bytes%s\r\n", g_key_wallet_len,
           (g_key_wallet_len == 0) ? " (wiped)" : "");
    for (i = 0; i < g_key_wallet_len; i += 16) {
        char hex[2 * 16 + 1];
        unsigned chunk = (g_key_wallet_len - i < 16) ? (g_key_wallet_len - i) : 16;
        unsigned j;
        for (j = 0; j < chunk; j++) {
            hex[2 * j] = hexd[g_key_wallet[i + j] >> 4];
            hex[2 * j + 1] = hexd[g_key_wallet[i + j] & 0xF];
        }
        hex[2 * chunk] = '\0';
        printf("  %04X: %s\r\n", i, hex);
    }
    /* Acceptance forensics: the plate QR scratch regions (payload buffer,
     * codeword buffer, framebuffer) were the blind spot of the ws-only view.
     * Count only -- the bytes themselves never print. Expect 0 after close. */
    printf("qr scratch residue: %u nonzero bytes\r\n",
           (unsigned)UiPlateQrResidueCount());
}

/* Confirm-page handler (product loop, while the page is up):
 * continue -> open the key session from the scanned bytes and resume
 * scanning; back -> reject (close if any) and resume scanning. */
static void seed_confirm_step(void)
{
    char msg[48];
    unsigned ws_need;
    int rc;

    rc = UiConfirmDecision();
    if (rc == 0) {
        return;
    }
    if (rc < 0) {
        /* back / reject: close ANY live session (idempotent) + rescan. */
        printf("seed: rejected -> close + rescan\r\n");
        key_session_close();
        seed_plate_wipe();
        UiSetLast("seed rejected");
        UiGotoPage(UI_PAGE_SCAN);
        return;
    }

    /* continue: open the session from the plate bytes still in hand (no
     * re-scan needed - the open runs full validation + BIP-39 checksum). */
    ws_need = shlosilo_keysource_qr_ws_len();
    if (ws_need > KEY_WS_MAX) {
        printf("seed: ws query %u > static %u\r\n",
               ws_need, (unsigned)KEY_WS_MAX);
        /* Same teardown semantics as reject: no session survives this leg. */
        key_session_close();
        seed_plate_wipe();
        UiSetLast("key ws too small");
        UiGotoPage(UI_PAGE_SCAN);
        return;
    }
    /* Key derivation is a long CPU-bound key-open phase; feed the 2 s WDT. */
    g_sign_busy = 1;
    rc = shlosilo_keysource_qr_open_ffi(g_key_ws, (unsigned)sizeof(g_key_ws),
                                        g_seed_plate, g_seed_plate_len,
                                        &g_key_session);
    g_sign_busy = 0;
    if (rc == KEY_ERR_SLOT_OCCUPIED) {
        /* Re-entry with a live session (confirm-continue on a second plate):
         * close the old session (zeroize) and reopen from the new scan
         * bytes - the sequence pinned by qr_ffi.rs
         * slot_occupied_recovery_close_then_reopen_yields_new_scan_keys. */
        printf("seed: slot occupied (-23) -> close old + reopen\r\n");
        key_session_close();
        g_sign_busy = 1;
        rc = shlosilo_keysource_qr_open_ffi(g_key_ws, (unsigned)sizeof(g_key_ws),
                                            g_seed_plate, g_seed_plate_len,
                                            &g_key_session);
        g_sign_busy = 0;
    }
    if (rc != 0 || g_key_session == NULL) {
        snprintf(msg, sizeof(msg), "seed open FAIL rc=%d", rc);
        printf("seed: open failed rc=%d\r\n", rc);
        key_session_close();
        seed_plate_wipe();
        UiSetLast(msg);
        UiGotoPage(UI_PAGE_SCAN);
        return;
    }
    TrngGet(g_session_id, sizeof(g_session_id));
    printf("seed: key session live (plate %u bytes)\r\n", g_seed_plate_len);
    /* Plate consumed: the session holds the derived keys now. */
    seed_plate_wipe();
    if (g_export_pending) {
        /* The export leg asked for this plate: resume at the format list. */
        g_export_pending = 0;
        UiSetLast("key session live - export");
        export_enter();
        return;
    }
    UiSetLast("key session live");
    UiGotoPage(UI_PAGE_SCAN);
}

/* Seed-class scan hit (class 1-4): leave the scan session and put the
 * confirmation page in front of the key work (the probe is zero-key; the
 * decode + session only run on confirm-continue). */
static void scan_seed_confirm(int cls, unsigned n)
{
    scan_exit();
    if (n > sizeof(g_seed_plate)) {
        n = sizeof(g_seed_plate);   /* defensive; plates are <= 96 bytes */
    }
    memcpy(g_seed_plate, g_qr_result, n);
    g_seed_plate_len = n;
    /* The QR result buffer is the second plaintext copy of the plate: it
     * dies here (the staging buffer is the only copy from now on). Same
     * volatile walk as seed_plate_wipe -- a bare memset could in principle
     * be removed by whole-program DSE. */
    {
        volatile char *q = g_qr_result;
        unsigned qi;
        for (qi = 0; qi < sizeof(g_qr_result); qi++) {
            q[qi] = 0;
        }
    }
    printf("seed: class %d (%s), %u bytes -> confirm page\r\n",
           cls, seed_class_name(cls), n);
    UiSeedConfirmInfo(seed_class_name(cls), UI_TXT_CONFIRM_SRC);
    UiGotoPage(UI_PAGE_CONFIRM);
    /* The entry tap's contact may still be resting: need a fresh press. */
    g_touch_prev = 1;
}

/* Volatile walk so the compiler cannot drop the wipe (same discipline as
 * seed_plate_wipe: a plain memset can be removed as dead stores). */
static void wipe_volatile_bytes(void *buf, unsigned n)
{
    volatile uint8_t *p = (volatile uint8_t *)buf;
    unsigned i;
    for (i = 0; i < n; i++) {
        p[i] = 0;
    }
}

/* The source callback is the only direct checked-TRNG call in this file. The
 * handle pipeline fixes the root size at 32 bytes. */
static int product_trng_fill(uint8_t *out, unsigned len, void *ctx)
{
    (void)ctx;
    if (out == NULL || len != 32u) {
        return -41;
    }
    return TrngFillChecked(out, len, SIGN_TRNG_TIMEOUT_MS);
}

/* Allocate one zeroed, 16-byte-aligned PSRAM block and retain the original
 * pointer for free. The extra 15 bytes cover alignment slack. */
static uint8_t *product_ws_alloc(unsigned need, uint8_t **raw_out)
{
    uint8_t *raw;
    uint8_t *ws;

    if (raw_out == NULL) {
        return NULL;
    }
    *raw_out = NULL;
    if (need == 0u || need > (unsigned)-1 - 15u) {
        return NULL;
    }
    raw = (uint8_t *)ExtMalloc(need + 15u);
    if (raw == NULL) {
        return NULL;
    }
    ws = (uint8_t *)(((uintptr_t)raw + 15u) & ~(uintptr_t)15u);
    memset(ws, 0, need);
    *raw_out = raw;
    return ws;
}

static void product_ws_free(uint8_t **raw_out, uint8_t *ws, unsigned len)
{
    if (raw_out == NULL || *raw_out == NULL) {
        return;
    }
    if (ws != NULL) {
        wipe_volatile_bytes(ws, len);
    }
    ExtFree(*raw_out);
    *raw_out = NULL;
}

/* Carve one disjoint, 16-byte-aligned region from an already aligned block. */
static int product_ws_carve(unsigned *offset, unsigned len, uint8_t *base,
                            uint8_t **region)
{
    unsigned pad;

    if (offset == NULL || region == NULL || base == NULL || len == 0u) {
        return 0;
    }
    pad = (16u - (*offset & 15u)) & 15u;
    if (*offset > (unsigned)-1 - pad) {
        return 0;
    }
    if (len > (unsigned)-1 - *offset - pad) {
        return 0;
    }
    *region = base + *offset + pad;
    *offset += pad + len;
    return 1;
}

/* Drop every trace of the request intake: the decoder object, its workspace and the
 * received request bytes.
 *
 * The payload is wallet-supplied (a PSBT, not key material), so it is not part of the
 * key zeroize budget - but it IS device state and it IS address data, and `ExtFree`
 * only returns the block to the PSRAM heap without clearing it. Wiping before the
 * free keeps the same rule the review line buffer already follows ("the blob can
 * contain a recipient address") and stops a later allocation from reading it back.
 */
static void ur_intake_reset(void)
{
    if (g_ur_dec != NULL) {
        shlosilo_ur_decode_free(g_ur_dec);
        g_ur_dec = NULL;
    }
    if (g_ur_dec_ws != NULL) {
        wipe_volatile_bytes(g_ur_dec_ws, shlosilo_ur_decode_ws_len());
    }
    ExtFree(g_ur_dec_ws);
    g_ur_dec_ws = NULL;
    if (g_ur_payload != NULL) {
        wipe_volatile_bytes(g_ur_payload, UR_PAYLOAD_MAX);
    }
    ExtFree(g_ur_payload);
    g_ur_payload = NULL;
    /* Teardown clears stale collection progress so a later failure line
     * ("scan failed" etc.) is not masked by "scanning N%" in the status
     * slot (2026-10-30, same family as the scan_notice_sticky fix). */
    UiScanProgress(0);
}

/* Map the signed set to its output UR type: XMR travels back as the official
 * registry type (8304), everything else as opaque bytes. T5: the pairing
 * receive leg reuses the same mapping face -- an `xmr-output` request is
 * answered with the `xmr-keyimage` container (registry type for the key-image
 * export). */
/* Answer under the name the request used. The mapping itself lives in forms
 * (`ur::type_table::reply_type`) — one table, host-tested, so adding an alias is
 * not a four-place edit in C. Whole-string matching there: `crypto-psbt-extend`
 * classifies as a BTC sign request but still answers as `bytes`. */
static void sign_out_type_for(const char *in_type)
{
    const char *reply = shlosilo_ur_type_reply_ffi(
        (const uint8_t *)in_type, in_type ? (unsigned)strlen(in_type) : 0u);

    snprintf(g_sign_out_type, sizeof(g_sign_out_type), "%s", reply);
}

/* device-timing clock callback (smoke parity: registers the ms source for
 * the Rust-side stage counters; weak no-op outside device-timing builds). */
static uint32_t product_tick_ms(void)
{
    return osKernelGetTickCount();
}

/* Free the per-attempt block and the review storage without touching any
 * consumed handle slot. */
static void sign_workspaces_free(uint8_t **ws_raw, uint8_t *ws, unsigned ws_len)
{
    product_ws_free(ws_raw, ws, ws_len);
    review_workspace_free();
}

/* Successful signing consumes the attempt; every nonzero outcome may still
 * own a live handle. Close it when present, then drop the caller's slot. */
static void sign_attempt_cleanup(int rc, ShlosiloPreparedAttempt **attempt)
{
    if (rc != 0 && attempt != NULL && *attempt != NULL) {
        (void)shlosilo_attempt_close_ffi(attempt);
    }
    if (attempt != NULL) {
        *attempt = NULL;
    }
}

/* Pairing follows the same consumed-on-success / live-on-failure rule. */
static void pairing_entropy_cleanup(int rc, ShlosiloRequestEntropy **entropy)
{
    if (rc != 0 && entropy != NULL && *entropy != NULL) {
        (void)shlosilo_request_entropy_close_ffi(entropy);
    }
    if (entropy != NULL) {
        *entropy = NULL;
    }
}

/* Pre-prepare failures may still own input handles. Close any that remain
 * live here; this helper is not called after successful prepare and never
 * prepares or signs. */
static void sign_prepare_failure_cleanup(ShlosiloEntropySource **source,
                                         ShlosiloRequestEntropy **entropy,
                                         ShlosiloPreparedAttempt **attempt,
                                         uint8_t **ws_raw, uint8_t *ws,
                                         unsigned ws_len)
{
    if (source != NULL && *source != NULL) {
        (void)shlosilo_entropy_source_close_ffi(source);
    }
    if (entropy != NULL && *entropy != NULL) {
        (void)shlosilo_request_entropy_close_ffi(entropy);
    }
    if (attempt != NULL && *attempt != NULL) {
        (void)shlosilo_attempt_close_ffi(attempt);
    }
    if (g_review_handle != NULL) {
        (void)shlosilo_review_close_ffi(&g_review_handle);
        g_review_handle = NULL;
    }
    product_ws_free(ws_raw, ws, ws_len);
    review_workspace_free();
}

/* Run one typed sign through the reviewed-request/prepared-attempt handle chain. */
static void sign_run(const char *type, const uint8_t *payload, unsigned plen)
{
    char l1[48], l2[48], l3[48], result[256];
    unsigned out_cap;
    unsigned out_len = 0;
    unsigned source_len, entropy_len, attempt_len, sign_len;
    unsigned ws_len = 0, ws_offset = 0;
    uint8_t *ws_raw = NULL;
    uint8_t *ws = NULL;
    uint8_t *source_ws = NULL;
    uint8_t *entropy_ws = NULL;
    uint8_t *attempt_ws = NULL;
    uint8_t *sign_ws = NULL;
    uint32_t t0, dt;
    int rc;
    /* Carrier BP+ table region (see g_bp_scratch): resolved once from the
     * signer's own probe, then handed to every sign entry that accepts it. */
    uint8_t *bp_scratch = NULL;
    unsigned bp_scratch_len = 0;
    struct ShlosiloEntropySource *source = NULL;
    struct ShlosiloRequestEntropy *entropy = NULL;
    struct ShlosiloPreparedAttempt *attempt = NULL;

    if (g_review_handle == NULL || g_key_session == NULL) {
        out_len = 0;
        g_sign_out_len = 0;
        g_last_sign_known = 0;
        UiSetSignMs(g_last_sign_ms, 0);
        g_sign_busy = 0;
        review_request_release();
        key_session_close();
        ur_intake_reset();
        UiSetPayload(SIGN_ENTROPY_FAIL_TEXT,
                     (uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT));
        hold_failure_page();
        return;
    }

    if (g_sign_out != NULL) {
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        g_sign_out_len = 0;
    }
    out_cap = shlosilo_sign_output_cap_ffi();
    source_len = shlosilo_entropy_source_ws_len();
    entropy_len = shlosilo_request_entropy_ws_len();
    attempt_len = shlosilo_attempt_ws_len();
    sign_len = shlosilo_sign_ws_len();
    {
        uint64_t total = (uint64_t)source_len + (uint64_t)entropy_len +
                         (uint64_t)attempt_len + (uint64_t)sign_len + 63u;
        if (out_cap == 0u || source_len == 0u || entropy_len == 0u ||
            attempt_len == 0u || sign_len == 0u ||
            total > (uint64_t)((unsigned)-1)) {
            review_request_release();
            key_session_close();
            ur_intake_reset();
            UiSetPayload(SIGN_ENTROPY_FAIL_TEXT,
                         (uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT));
            hold_failure_page();
            return;
        }
        ws_len = (unsigned)total;
    }
    g_sign_out = (uint8_t *)ExtMalloc(out_cap);
    ws = product_ws_alloc(ws_len, &ws_raw);
    if (g_sign_out == NULL || ws == NULL ||
        !product_ws_carve(&ws_offset, source_len, ws, &source_ws) ||
        !product_ws_carve(&ws_offset, entropy_len, ws, &entropy_ws) ||
        !product_ws_carve(&ws_offset, attempt_len, ws, &attempt_ws) ||
        !product_ws_carve(&ws_offset, sign_len, ws, &sign_ws)) {
        printf("sign: ws alloc fail (out=%u ws=%u)\r\n", out_cap, ws_len);
        review_request_release();
        product_ws_free(&ws_raw, ws, ws_len);
        ws = NULL;
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        g_sign_out_len = 0;
        key_session_close();
        ur_intake_reset();
        UiSetLast("sign: ws alloc fail");
        UiGotoPage(UI_PAGE_WELCOME);
        return;
    }

    snprintf(l1, sizeof(l1), "%s", type);
    snprintf(l2, sizeof(l2), "payload %u bytes", plen);
    snprintf(l3, sizeof(l3), "key: %s",
             (g_key_from_se != 0) ? "se unlock"
                                  : ((g_key_console != 0) ? "key new" : "plate scan"));
    UiSignInfo(l1, l2, l3);
    UiGotoPage(UI_PAGE_SIGN);

    /* BP+ generator tables must be ready before the prove path runs
     * (missing storage = the lib.rs:265 statement panic, 10-03). */
    gencache_prepare();

    /* device-timing (smoke parity): register the ms clock + reset counters
     * so the stage readouts have a time source on device-timing builds. */
    shlosilo_timing_reset();
    shlosilo_timing_set_clock_fn(product_tick_ms);

    /* Resolve the BP+ table region once (a pure probe: no RNG, no state).
     * Keeping it OUTSIDE the t0..dt window below so the footer number is the
     * signing call and nothing else. */
    if (!g_bp_scratch_bad) {
        if (g_bp_scratch_need == 0) {
            const unsigned scratch_need = shlosilo_sign_scratch_len();
            if (scratch_need <= (unsigned)sizeof(g_bp_scratch)) {
                g_bp_scratch_need = scratch_need;
            } else {
                /* The profile asked for more than the array holds: never pass
                 * a short region (the FFI would refuse it, or worse a mismatched
                 * length would let the signer write past the end). Stay on the
                 * documented fallback — workspace tier, identical output. */
                g_bp_scratch_bad = 1;
                printf("sign: bp scratch %u > static %u, PSRAM tier\r\n",
                       scratch_need, (unsigned)sizeof(g_bp_scratch));
            }
        }
        if (g_bp_scratch_need != 0) {
            bp_scratch = g_bp_scratch;
            bp_scratch_len = g_bp_scratch_need;
        }
    }

    printf("sign: start (ws=%u bp=%u) key=%s\r\n", sign_len, bp_scratch_len,
           (g_key_from_se != 0) ? "se unlock"
                                : ((g_key_console != 0) ? "key new" : "plate session"));
    /* The watchdog guard covers classification, acquisition, preparation, and
     * the blocking signer. No signer call is made unless every prior step passes. */
    g_sign_busy = 1;
    int requirement = shlosilo_review_entropy_requirement_ffi(g_review_handle);
    if (requirement < 0) {
        g_sign_busy = 0;
        out_len = 0;
        g_sign_out_len = 0;
        g_last_sign_known = 0;
        UiSetSignMs(g_last_sign_ms, 0);
        printf("sign: entropy requirement failed\r\n");
        sign_prepare_failure_cleanup(&source, &entropy, &attempt,
                                     &ws_raw, ws, ws_len);
        ws = NULL;
        wipe_volatile_bytes(g_sign_out, out_cap);
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        key_session_close();
        ur_intake_reset();
        UiSetPayload(SIGN_ENTROPY_FAIL_TEXT,
                     (uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT));
        hold_failure_page();
        return;
    }

    uint8_t attempt_id[32];
    rc = shlosilo_review_attempt_id_ffi(g_review_handle, attempt_id);
    if (rc != 0) {
        g_sign_busy = 0;
        out_len = 0;
        g_sign_out_len = 0;
        g_last_sign_known = 0;
        UiSetSignMs(g_last_sign_ms, 0);
        printf("sign: attempt id query failed\r\n");
        sign_prepare_failure_cleanup(&source, &entropy, &attempt,
                                     &ws_raw, ws, ws_len);
        ws = NULL;
        wipe_volatile_bytes(g_sign_out, out_cap);
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        key_session_close();
        ur_intake_reset();
        UiSetPayload(SIGN_ENTROPY_FAIL_TEXT,
                     (uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT));
        hold_failure_page();
        return;
    }

    entropy = NULL;
    if (requirement == 1) {
        rc = shlosilo_entropy_source_open_ffi(source_ws, source_len,
                                               product_trng_fill, NULL, &source);
        if (rc != 0) {
            g_sign_busy = 0;
            out_len = 0;
            g_sign_out_len = 0;
            g_last_sign_known = 0;
            UiSetSignMs(g_last_sign_ms, 0);
            printf("sign: entropy source open failed\r\n");
            sign_prepare_failure_cleanup(&source, &entropy, &attempt,
                                         &ws_raw, ws, ws_len);
            ws = NULL;
            wipe_volatile_bytes(g_sign_out, out_cap);
            ExtFree(g_sign_out);
            g_sign_out = NULL;
            key_session_close();
            ur_intake_reset();
            UiSetPayload(SIGN_ENTROPY_FAIL_TEXT,
                         (uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT));
            hold_failure_page();
            return;
        }
        rc = shlosilo_request_entropy_acquire_ffi(source, attempt_id,
                                                   entropy_ws, entropy_len,
                                                   &entropy);
        (void)shlosilo_entropy_source_close_ffi(&source);
        if (rc != 0) {
            g_sign_busy = 0;
            out_len = 0;
            g_sign_out_len = 0;
            g_last_sign_known = 0;
            UiSetSignMs(g_last_sign_ms, 0);
            printf("sign: entropy acquire failed\r\n");
            sign_prepare_failure_cleanup(&source, &entropy, &attempt,
                                         &ws_raw, ws, ws_len);
            ws = NULL;
            wipe_volatile_bytes(g_sign_out, out_cap);
            ExtFree(g_sign_out);
            g_sign_out = NULL;
            key_session_close();
            ur_intake_reset();
            UiSetPayload(SIGN_ENTROPY_FAIL_TEXT,
                         (uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT));
            hold_failure_page();
            return;
        }
    }

    rc = shlosilo_attempt_prepare_ffi(g_review_handle, entropy,
                                      attempt_ws, attempt_len, &attempt);
    if (rc != 0) {
        g_sign_busy = 0;
        out_len = 0;
        g_sign_out_len = 0;
        g_last_sign_known = 0;
        UiSetSignMs(g_last_sign_ms, 0);
        printf("sign: attempt prepare failed rc=%d\r\n", rc);
        sign_prepare_failure_cleanup(&source, &entropy, &attempt,
                                     &ws_raw, ws, ws_len);
        ws = NULL;
        wipe_volatile_bytes(g_sign_out, out_cap);
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        key_session_close();
        ur_intake_reset();
        UiSetPayload(SIGN_ENTROPY_FAIL_TEXT,
                     (uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT));
        hold_failure_page();
        return;
    }
    /* prepare consumed both inputs on success. */
    g_review_handle = NULL;
    entropy = NULL;

    t0 = osKernelGetTickCount();
    rc = shlosilo_sign_prepared_ffi(attempt, g_pairing_ki, g_pairing_ki_n,
                                    g_sign_out, out_cap, &out_len,
                                    sign_ws, sign_len,
                                    bp_scratch, bp_scratch_len);
    dt = osKernelGetTickCount() - t0;
    sign_attempt_cleanup(rc, &attempt);
    g_sign_busy = 0;
    sign_workspaces_free(&ws_raw, ws, ws_len);
    ws = NULL;
    /* Footer datum (QR page): publish this run's wall clock ONLY when the call
     * produced a signature. Any other outcome — refused, buffer too small, key
     * error — clears the "known" flag so the page reads `sign -` instead of
     * presenting the previous run's number as this run's. */
    if (rc == 0 && out_len > 0) {
        g_last_sign_ms = (uint32_t)dt;
        g_last_sign_known = 1;
    } else {
        g_last_sign_known = 0;
    }
    UiSetSignMs(g_last_sign_ms, g_last_sign_known != 0);
    /* Stack readings, hoisted: the success `last:` line and the failure text both
     * carry them (phase 7 measurement). */
    const unsigned hwm_w = (unsigned)uxTaskGetStackHighWaterMark(NULL);
    const unsigned used_k =
        (PRODUCT_TASK_STACK_BYTES - hwm_w * (unsigned)sizeof(StackType_t)) / 1024u;

    /* Diagnostic footnote: stack high-water mark across the sign (the A
     * acceptance reading). HWM = minimum ever free stack in words. */
    {
        /* function-scope: the success `last:` line and the failure text both carry it */
    }
    {
        printf("sign: rc=%d out=%u dt=%ums stk used ~%uK (hwm %uW)\r\n",
               rc, out_len, (unsigned)dt, used_k, hwm_w);
        if (rc == 0 && out_len > 0) {
            const char *in_type = type;
            g_sign_out_len = out_len;
            sign_out_type_for(in_type);
            snprintf(result, sizeof(result),
                     "sign ok: %u bytes in %ums\nout type: %s\n"
                     "ur collect: %u fr (%u dup) in %u.%us\n"
                     "stk used ~%uK (hwm %uW of %uK)",
                     out_len, (unsigned)dt, g_sign_out_type,
                     g_ur_feed_cnt, g_ur_dup_cnt,
                     (unsigned)(g_ur_dec != NULL
                                    ? shlosilo_ur_decode_fragment_len(g_ur_dec)
                                    : 0u),
                     (unsigned)(g_ur_collect_ms / 1000u),
                     (unsigned)((g_ur_collect_ms / 100u) % 10u),
                     used_k, hwm_w,
                     (unsigned)(PRODUCT_TASK_STACK_BYTES / 1024u));
        } else {
            g_sign_out_len = 0;
            wipe_volatile_bytes(g_sign_out, out_cap);
            ExtFree(g_sign_out);
            g_sign_out = NULL;
            /* User-facing failure text is a FIXED template (2026-10-09
             * injection red line): no rc codes, no QR-derived
             * strings, no payload bytes on screen -- the full diagnostic
             * dump goes to the developer console only.
             *
             * Split-code rule (2026-10-13 red line): one ambiguous failure
             * phrase per class, mapped through a fixed word table; unknown
             * codes collapse to the generic "unknown code" entry.  The old
             * single catch-all template hid the failure class on the only
             * diagnostic channel we have (the screen) -- 2026-10-26 the
             * intermittent sign failure could not be triaged because of it. */
            /* Fixed word table (split-code red line): the single source of truth is
             * forms::failure_text, rendered through the FFI lookup — the
             * mapping is pinned byte-exactly by tests/pin_failure_text.rs
             * (pool #57: the 2026-10-29 KI-cap case let a -20 failure wear
             * the -34 wording; the table now has a test face). */
            snprintf(result, sizeof(result), "%s", shlosilo_sign_failure_text(rc));
#if SHLOSILO_SIGN_FAIL_HEX
            {
                /* Field-diagnosis builds only: the raw code, so a photo of the
                 * result page identifies the class even when the word table has
                 * no entry for it. */
                char tail[24];
                snprintf(tail, sizeof(tail), "\ncode %04x",
                         (unsigned)(rc) & 0xffffu);
                strncat(result, tail, sizeof(result) - strlen(result) - 1);
            }
#endif
            printf("sign FAIL: rc=%d type=%s len %u head=%02x%02x%02x%02x "
                   "fr=%u dup=%u frag=%u stk=%uK\r\n",
                   rc, type, plen,
                   (plen > 0) ? payload[0] : 0u,
                   (plen > 1) ? payload[1] : 0u,
                   (plen > 2) ? payload[2] : 0u,
                   (plen > 3) ? payload[3] : 0u,
                   g_ur_feed_cnt, g_ur_dup_cnt,
                   (unsigned)(g_ur_dec != NULL
                                  ? shlosilo_ur_decode_fragment_len(g_ur_dec)
                                  : 0u),
                   used_k);
        }
        snprintf(l3, sizeof(l3), "stk used ~%uK", used_k);
        UiSetLast(l3);
    }

    /* Task 5b: sign done -> close (zeroize) -> back to the scan flow. The
     * plate key's job ends with the sign; the same teardown runs on every
     * exit leg (confirm reject / welcome housekeeping). */
    key_session_close();
    ur_intake_reset();
    /* Which reply types a wallet can scan back is the library's call, not this
     * file's: `ur::type_table::reply_goes_to_qr`. This used to be a strcmp chain
     * here (xmr-txsigned / crypto-psbt / psbt), which silently missed
     * `eth-signature` — a successful ETH sign then parked on the result page and the
     * signed container never reached the wallet. */
    if (g_sign_out_len > 0 &&
        shlosilo_ur_type_goes_to_qr_ffi((const uint8_t *)g_sign_out_type,
                                        (unsigned)strlen(g_sign_out_type)) != 0) {
        /* T5 beat 4: an XMR signed set goes straight to the QR carousel --
         * Cake's "scan QR code" step collects it (the rc/out/dt diagnostics
         * already went to the console above). The session is already closed
         * above, so the carousel's exit leg is a plain return to welcome. */
        printf("sign: done -> %s qr (result page skipped)\r\n",
               g_sign_out_type);
        /* Phase 7 measurement: the result page is skipped on success (the QR has the
         * screen), so the UR intake numbers ride the `last:` line instead - photo the
         * QR page and the fragment length is readable. */
        {
            char l3[48];
            snprintf(l3, sizeof(l3), "fr %u frag %u stk %uK",
                     g_ur_feed_cnt,
                     (unsigned)(g_ur_dec != NULL
                                    ? shlosilo_ur_decode_fragment_len(g_ur_dec)
                                    : 0u),
                     used_k);
            UiSetLast(l3);
        }
        UiGotoPage(UI_PAGE_QR);
        return;
    }
    printf("sign: done -> result page\r\n");
    /* Phase 7: the failure text is the only screen a failed run produces, so the intake
     * numbers go WITH it - a photo of this page then carries fr/dup/frag/stk, which is
     * exactly what a capacity diagnosis needs. */
    if (g_sign_out_len == 0) {
        char tail[96];
        snprintf(tail, sizeof(tail), "\nfr %u dup %u frag %u\nstk %uK hwm %uW",
                 g_ur_feed_cnt, g_ur_dup_cnt,
                 (unsigned)(g_ur_dec != NULL
                                ? shlosilo_ur_decode_fragment_len(g_ur_dec)
                                : 0u),
                 used_k, hwm_w);
        strncat(result, tail, sizeof(result) - strlen(result) - 1);
    }
    UiSetPayload(result, (uint32_t)strlen(result));
    UiTracePush("sign rc out_len=%u", (unsigned)g_sign_out_len);
    if (g_sign_out_len == 0) {
        /* No signed artifact: this is the failure template on screen, and the scan
         * loop would repaint over it (B-7, 2026-11-15). Hold it until `home`. */
        hold_failure_page();
    }
}

/* ---------------- Cake pairing leg (T5): xmr-output -> xmr-keyimage ---------------- */

/* Beat 1->2 of the four-beat cold-sign flow: the Cake `xmr-output` receive
 * leg. The device answers Cake DIRECTLY -- key images + accompanying
 * signatures are computed through the handle-backed pairing entry
 * (shlosilo_xmr_pairing_prepared_ffi; keys are borrowed from the live session,
 * never across the FFI), and the `xmr-keyimage` container goes onto the F3 QR
 * carousel for Cake's "scan QR code" step.
 *
 *   (1) scan Cake's xmr-output animation -> this function;
 *   (2) xmr-keyimage QR on the carousel (back tap -> back to scanning);
 *   (3) scan Cake's xmr-txunsigned animation -> sign_run;
 *   (4) xmr-txsigned QR on the carousel.
 *
 * Failure (any kind) = prompt + KEEP SCANNING: the frames cycle, so the next
 * animation round retries. There is no fixture-key fallback -- a keyless
 * device must not answer Cake at all. */
/* The Cake pairing leg is XMR's own exchange: it turns an `xmr-output` request into an
 * `xmr-keyimage` container through an entry point that a build without `chain-xmr` does not
 * carry. Compiled out here rather than stubbed, because "XMR is not in this build" is not a
 * special case: the routing branches below disappear with it and a scanned XMR request then
 * takes the same path as any chain this firmware does not implement (report the type, keep
 * scanning; a sign request is refused by the library with the unsupported-chain class). */
#if defined(SHLOSILO_CHAIN_XMR)
static void pairing_request_cleanup(ShlosiloEntropySource **source,
                                    ShlosiloRequestEntropy **entropy,
                                    uint8_t **ws_raw, uint8_t *ws,
                                    unsigned ws_len)
{
    if (source != NULL && *source != NULL) {
        (void)shlosilo_entropy_source_close_ffi(source);
    }
    if (entropy != NULL && *entropy != NULL) {
        (void)shlosilo_request_entropy_close_ffi(entropy);
    }
    product_ws_free(ws_raw, ws, ws_len);
}

/* Pure capacity probe: no session, payload, entropy, or output is touched. */
static unsigned product_pairing_ws_len(void)
{
    unsigned need = 0;
    unsigned ki_actual = 0;
    int rc = shlosilo_xmr_pairing_prepared_ffi(
        NULL, NULL, 0u, NULL, 0u, NULL, NULL,
        NULL, 0u, &need, NULL, 0u, NULL, 0u, &ki_actual);
    return rc == 0 ? need : 0u;
}

/* Early pairing failures keep the key session alive for the next beat. */
static void pairing_fail_keep_session(void)
{
    unsigned out_cap = shlosilo_sign_output_cap_ffi();
    if (g_sign_out != NULL) {
        if (out_cap != 0u) {
            wipe_volatile_bytes(g_sign_out, out_cap);
        }
        ExtFree(g_sign_out);
        g_sign_out = NULL;
    }
    g_sign_out_len = 0;
    g_last_sign_known = 0;
    UiSetSignMs(g_last_sign_ms, 0);
    g_ur_latch = 1;
    crash_bb_phase_clear();
    ur_intake_reset();
    scan_notice_sticky("pairing failed", "please try again", "keep scanning...");
}

static void pairing_run(const uint8_t *payload, unsigned plen)
{
    char l3[40];
    uint8_t attempt_id[32];
    uint8_t *ws_raw = NULL;
    uint8_t *ws = NULL;
    uint8_t *source_ws = NULL;
    uint8_t *entropy_ws = NULL;
    uint8_t *compute_ws = NULL;
    unsigned ws_len = 0, ws_offset = 0;
    unsigned out_cap, out_len = 0;
    unsigned source_len, entropy_len, compute_len;
    uint32_t t0, dt;
    int rc;
    struct ShlosiloEntropySource *source = NULL;
    struct ShlosiloRequestEntropy *entropy = NULL;

    if (g_key_session == NULL) {
        printf("pairing: no key session (payload %u), keep scanning\r\n", plen);
        scan_notice_sticky("pairing: need key", "no key session", "keep scanning...");
        ur_intake_reset();
        return;
    }

    /* Crash forensics phase trail (0 = enter pairing): sealed to the blackbox
     * append log before each key phase so a silent hang pins the hang point.
     * Retired (leg-returned marker) on EVERY return below - a surviving pin
     * means the leg never returned. */
    crash_bb_phase(CRASH_PHASE_PAIR_ENTER);

    rc = shlosilo_pairing_attempt_id_ffi(payload, plen, g_session_id, 0u,
                                         attempt_id);
    if (rc != 0) {
        printf("pairing: attempt id failed rc=%d\r\n", rc);
        out_len = 0;
        pairing_fail_keep_session();
        return;
    }

    out_cap = shlosilo_sign_output_cap_ffi();
    source_len = shlosilo_entropy_source_ws_len();
    entropy_len = shlosilo_request_entropy_ws_len();
    /* The pairing compute layout is profile-derived; query its pure probe
     * instead of assuming the sign workspace is always large enough. */
    compute_len = product_pairing_ws_len();
    {
        uint64_t total = (uint64_t)source_len + (uint64_t)entropy_len +
                         (uint64_t)compute_len + 63u;
        if (out_cap == 0u || source_len == 0u || entropy_len == 0u ||
            compute_len == 0u || total > (uint64_t)((unsigned)-1)) {
            printf("pairing: capacity query failed\r\n");
            out_len = 0;
            pairing_fail_keep_session();
            return;
        }
        ws_len = (unsigned)total;
    }
    if (g_sign_out != NULL) {
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        g_sign_out_len = 0;
    }
    g_sign_out = (uint8_t *)ExtMalloc(out_cap);
    ws = product_ws_alloc(ws_len, &ws_raw);
    if (g_sign_out == NULL || ws == NULL ||
        !product_ws_carve(&ws_offset, source_len, ws, &source_ws) ||
        !product_ws_carve(&ws_offset, entropy_len, ws, &entropy_ws) ||
        !product_ws_carve(&ws_offset, compute_len, ws, &compute_ws)) {
        printf("pairing: alloc fail (out=%u ws=%u)\r\n", out_cap, ws_len);
        product_ws_free(&ws_raw, ws, ws_len);
        ws = NULL;
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        g_sign_out_len = 0;
        crash_bb_phase_clear();
        ur_intake_reset();
        scan_notice_sticky("pairing: alloc FAIL", "keep scanning...", "");
        return;
    }
    crash_bb_phase(CRASH_PHASE_PAIR_ALLOC);     /* 1 = alloc done */

    snprintf(l3, sizeof(l3), "key: %s",
             (g_key_from_se != 0) ? "se unlock"
                                  : ((g_key_console != 0) ? "key new" : "plate scan"));
    UiScanInfo("pairing: output received", "computing key images...",
               "hold steady...", l3);
    printf("pairing: start (payload=%u ws=%u)\r\n", plen, compute_len);
    t0 = osKernelGetTickCount();

    /* The pairing FFI is the same class of blocking compute-bound call as the
     * sign FFI. Keep the watchdog guard fed across acquisition and compute. */
    g_sign_busy = 1;
    rc = shlosilo_entropy_source_open_ffi(source_ws, source_len,
                                           product_trng_fill, NULL, &source);
    if (rc != 0) {
        g_sign_busy = 0;
        out_len = 0;
        g_sign_out_len = 0;
        g_last_sign_known = 0;
        UiSetSignMs(g_last_sign_ms, 0);
        printf("pairing: entropy source open failed\r\n");
        g_ur_latch = 1;
        pairing_request_cleanup(&source, &entropy, &ws_raw, ws, ws_len);
        ws = NULL;
        wipe_volatile_bytes(g_sign_out, out_cap);
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        crash_bb_phase_clear();
        ur_intake_reset();
        scan_notice_sticky("pairing failed", "please try again", "keep scanning...");
        return;
    }
    rc = shlosilo_request_entropy_acquire_ffi(source, attempt_id,
                                               entropy_ws, entropy_len,
                                               &entropy);
    (void)shlosilo_entropy_source_close_ffi(&source);
    if (rc != 0) {
        g_sign_busy = 0;
        out_len = 0;
        g_sign_out_len = 0;
        g_last_sign_known = 0;
        UiSetSignMs(g_last_sign_ms, 0);
        printf("pairing: entropy acquire failed\r\n");
        /* Pairing keeps the live key session across beats; only this
         * request's workspace/output/intake are torn down. */
        g_ur_latch = 1;
        pairing_request_cleanup(&source, &entropy, &ws_raw, ws, ws_len);
        ws = NULL;
        wipe_volatile_bytes(g_sign_out, out_cap);
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        crash_bb_phase_clear();
        ur_intake_reset();
        scan_notice_sticky("pairing failed", "please try again", "keep scanning...");
        return;
    }

    unsigned int pair_n = 0;
    crash_bb_phase(CRASH_PHASE_PAIR_FFI_IN);    /* 2 = ffi enter */
    /* Final paint immediately before the FFI (2026-10-14): the frozen frame
     * must carry the firmware tag AND the death point. */
    UiScanInfo("P2 ffi-in", "starting ffi...", "", "");
    UiGotoPage(UiGetPage());
    rc = shlosilo_xmr_pairing_prepared_ffi(
        g_key_session, payload, plen, g_session_id, 0u, attempt_id, entropy,
        g_sign_out, out_cap, &out_len, compute_ws, compute_len,
        g_pairing_ki_tmp, PAIRING_KI_MAX, &pair_n);
    pairing_entropy_cleanup(rc, &entropy);
    if (rc == 0) {
        /* Union-merge by (wallet fingerprint, wallet transfer index) — the
         * fail-closed store policy lives in forms (business::ki_store: I1
         * any-live-record wallet-change clear / I2 (fp,idx) overwrite / I3
         * append-or-drop / I3b post-validation batch truncation / I4 whole-
         * batch fingerprint and duplicate-index validation), host-tested and
         * CI-pinned; this call is a thin array pass-through and the glue owns
         * only the storage. A partial export scanned after a full one must
         * not drop coverage; a scan from a DIFFERENT wallet (plate swapped
         * without a power cycle) voids the stale store first (the sign leg
         * additionally filters by the session fingerprint). A rejected merge
         * replaces `rc` so the existing pairing failure cleanup runs and no
         * key-image artifact is emitted. Keep the merge inside the legacy
         * watchdog/timing window. */
        rc = shlosilo_ki_store_merge_ffi(g_pairing_ki, (unsigned int)PAIRING_KI_MAX,
                                        &g_pairing_ki_n,
                                        g_pairing_ki_tmp, pair_n);
    }
    g_sign_busy = 0;
    crash_bb_phase(CRASH_PHASE_PAIR_FFI_OUT);   /* 4 = ffi back (3 is marked
                                                 * in-core before the
                                                 * per-output loop) */
    dt = osKernelGetTickCount() - t0;
    product_ws_free(&ws_raw, ws, ws_len);
    ws = NULL;

    if (rc != 0 || out_len == 0 || out_len > out_cap) {
        printf("pairing: FAIL rc=%d out=%u dt=%ums\r\n", rc, out_len, (unsigned)dt);
        scan_notice_sticky(
            "pairing failed", shlosilo_pairing_failure_reason(rc),
            shlosilo_pairing_failure_hint(rc));
        g_ur_latch = 1;
        g_last_sign_known = 0;
        UiSetSignMs(g_last_sign_ms, 0);
        wipe_volatile_bytes(g_sign_out, out_cap);
        ExtFree(g_sign_out);
        g_sign_out = NULL;
        g_sign_out_len = 0;
        crash_bb_phase_clear();
        ur_intake_reset();
        return;     /* still on the scan page: intake restarts fresh */
    }

    printf("pairing: ok %u bytes in %ums -> xmr-keyimage qr\r\n",
           out_len, (unsigned)dt);
    g_sign_out_len = out_len;
    sign_out_type_for("xmr-output");    /* -> xmr-keyimage */
    ur_intake_reset();

    /* Beat 2: the key-image QR rides the F3 carousel. The QR page is
     * flow-owned while this leg is showing (g_pairing_qr): the exit gate must
     * not kill the plate session underneath it -- the sign request is beat 3.
     * A real exit is the back tap in the carousel (-> scan page) or from the
     * scan page (-> welcome, where the gate tears the session down). */
    scan_exit();
    g_pairing_qr = 1;
    UiSetLast("key images ready - scan with Cake");
    UiGotoPage(UI_PAGE_QR);
    /* Leg returned: retire the phase trail with the leg-returned marker (a
     * crash AFTER this point carries its own record and a PHASE NONE
     * marker). */
    crash_bb_phase_clear();
}
#endif /* SHLOSILO_CHAIN_XMR */

/* Decode a single-frame `ur:` into (g_ur_type, g_ur_payload). Returns 0 on
 * success (payload length through plen_out), non-zero on failure (nothing is
 * kept; the caller keeps scanning). */
static int ur_single_decode(const char *text, unsigned *plen_out)
{
    unsigned plen = 0;

    if (g_ur_payload == NULL) {
        g_ur_payload = (uint8_t *)ExtMalloc(UR_PAYLOAD_MAX);
    }
    if (g_ur_payload == NULL) {
        printf("ur: single-frame payload alloc fail\r\n");
        scan_notice_sticky("ur: payload alloc FAIL", "", "");
        return -1;
    }
    if (shlosilo_ur_decode_uri_ffi(text, (uint8_t *)g_ur_type,
                                  (unsigned)sizeof(g_ur_type),
                                  g_ur_payload, UR_PAYLOAD_MAX,
                                  &plen) != 0) {
        printf("ur: single-frame decode FAIL\r\n");
        scan_notice_sticky("scan failed", "code not recognized", "");
        ExtFree(g_ur_payload);
        g_ur_payload = NULL;
        return -1;
    }
    *plen_out = plen;
    return 0;
}

/* Map a UR type to a FIXED display name (2026-10-09 injection hardening,
 * red line): QR-derived strings are ATTACKER-CONTROLLED and must
 * never reach the screen verbatim -- a crafted "type" could paint arbitrary
 * UI text (fake prompts). Unknown types all display as "unknown code". */
/* FNV-1a 32 → low 16 bits. Used only to give an UNKNOWN UR type a stable
 * four-hex code on screen: the type token is attacker-controlled text, so the
 * UI red line forbids echoing it verbatim, but without any handle a mismatch
 * is undiagnosable ("unknown code" for every possible cause). The code is a
 * pure function of the token (decoder-whitelisted charset: alnum and '-'),
 * never of the payload, and is reproduced offline by the same hash. */
static unsigned ur_type_code(const char *type)
{
    unsigned h = 2166136261u;

    if (type == NULL) {
        return 0;
    }
    while (*type != '\0') {
        h ^= (unsigned)(unsigned char)*type;
        h *= 16777619u;
        type++;
    }
    return h & 0xffffu;
}

/* Stable four-hex-digit code of a UR type token (FNV-1a/16). See the
 * unknown-type screen line: the operator reports this instead of the token. */
static unsigned ur_type_code(const char *type);

/* Diagnostic build switch: dump the decoded UR type token as hex on the scan
 * page (see ur_type_hex). Off in production; overridden with
 * -DSHLOSILO_QR_TYPE_HEX=1 for a one-off field-diagnosis image. */
#ifndef SHLOSILO_QR_TYPE_HEX
#define SHLOSILO_QR_TYPE_HEX 0
#endif

/* Diagnostic (SHLOSILO_QR_TYPE_HEX): render the decoded UR type token as hex.
 * Hex only — the operator can report it and we can decode it offline, while no
 * attacker-controlled text is ever drawn verbatim on screen. */
#if SHLOSILO_QR_TYPE_HEX
static const char *ur_type_hex(const char *type, char *out, unsigned cap)
{
    static const char digits[] = "0123456789abcdef";
    unsigned i, n, w = 0;

    if (type == NULL || cap < 3) {
        return "";
    }
    n = (unsigned)strlen(type);
    if (n > (cap - 1) / 2) {
        n = (cap - 1) / 2;
    }
    for (i = 0; i < n; i++) {
        out[w++] = digits[((unsigned char)type[i]) >> 4];
        out[w++] = digits[((unsigned char)type[i]) & 0x0f];
    }
    out[w] = '\0';
    return out;
}
#endif

/* Fixed screen phrase for a type. The vocabulary lives in forms
 * (`ur::type_table::display`): it is a closed set, so an unknown type says
 * "unknown code" and never echoes what the sender sent (2026-10-10 red line).
 * NULL = no type recorded yet -> same class phrase. */
static const char *ur_type_display(const char *type)
{
    return shlosilo_ur_type_display_ffi((const uint8_t *)type,
                                        type ? (unsigned)strlen(type) : 0u);
}

/* Sign-face type whitelist, shared by the single-frame and multipart
 * dispatch: only these types reach sign_run. Every other collected type
 * (the Cake exchange legs -- xmr-output is routed to pairing_run earlier,
 * xmr-keyimage is a device-OUT leg -- and anything unknown) is
 * prompt + keep scanning: the handle-backed sign path refuses foreign types,
 * and the sign FAIL leg closes the plate session underneath -- a session
 * must survive a stray exchange-leg QR (spec: prompt + keep scanning). */
static int ur_type_is_sign(const char *type)
{
    return shlosilo_ur_type_is_sign_ffi((const uint8_t *)type,
                                        type ? (unsigned)strlen(type) : 0u) != 0;
}

/* Known and deliberately UNSUPPORTED type (E-6: eth-batch-sign-request, UR type
 * 40404). Distinct from "not a sign request": the request is understood, so the
 * screen must say "not supported" instead of falling through to "unknown code".
 * The decision itself lives in forms (`ur::type_table::unsupported`, one row per
 * type); this wrapper only marshals. The three refusal lines are this file's fixed
 * words, and the first one mirrors that row's `display` phrase ("no batch signing",
 * pinned in tests/ur_type_table.rs -- keep the two in step). */
static int ur_type_unsupported(const char *type)
{
    return shlosilo_ur_type_unsupported_ffi((const uint8_t *)type,
                                            type ? (unsigned)strlen(type) : 0u) != 0;
}

/* ---------------- W0-1: sign-request review gate ---------------- */

/* The operator must see, and explicitly confirm, what the device is about to
 * sign. BTC/EVM requests are summarized by the forms review view
 * (`business::review` — fixed vocabulary plus canonically re-encoded
 * addresses/amounts) and shown four lines per page:
 *
 *   wire  → next page; ON THE LAST PAGE wire is the confirm key
 *   home  → cancel + zeroize the session (the common home drain does it)
 *
 * XMR unsigned requests use the same gate through the live key session, so the
 * review view is built from the session's stored view key rather than bypassing
 * operator confirmation.
 *
 * Fail-closed: when the summary cannot be built (no memory, parse failure,
 * FFI error) the request is NOT signed. A refused signature costs a retry; a
 * blind one costs the funds. */

#define REVIEW_PAGE_LINES 12u

/* Non-zero for the request types we can summarize into an operator-readable
 * review. XMR types are included so a missing required key fails closed. */
static int review_type_gated(const char *type)
{
    return shlosilo_ur_type_review_gated_ffi((const uint8_t *)type,
                                             type ? (unsigned)strlen(type) : 0u) != 0 ||
           shlosilo_ur_type_review_needs_key_ffi((const uint8_t *)type,
                                                 type ? (unsigned)strlen(type) : 0u) != 0;
}

/* idx-th NUL-separated line of the blob the FFI filled. */
static const char *review_line(unsigned idx)
{
    const char *p = g_review_lines;
    const char *end = g_review_lines + g_review_lines_len;
    unsigned n = 0;

    /* Bounded walk: a short or malformed blob must yield an empty line, never a
     * read past the buffer (the review path runs on the scan task's stack right
     * after a successful decode — an OOB walk there is a crash, and a crash is
     * indistinguishable from a bad firmware flash for the operator). */
    while (n < idx) {
        if (p >= end) {
            return "";
        }
        p += strlen(p) + 1;
        n++;
    }
    return (p < end) ? p : "";
}

static void review_render_wipe(void)
{
    memset(g_review_rows, 0, sizeof(g_review_rows));
    memset(g_review_row_ptrs, 0, sizeof(g_review_row_ptrs));
}

static void review_lines_free(void)
{
    if (g_review_lines != NULL) {
        wipe_volatile_bytes(g_review_lines, g_review_lines_len);
        ExtFree(g_review_lines);
        g_review_lines = NULL;
    }
    g_review_lines_len = 0;
}

/* Free request-owned storage without closing the review handle. */
static void review_workspace_free(void)
{
    product_ws_free(&g_review_ws_raw, g_review_ws, g_review_ws_len);
    g_review_ws = NULL;
    g_review_ws_len = 0;
    review_lines_free();
}

static void review_request_release(void)
{
    if (g_review_handle != NULL) {
        (void)shlosilo_review_close_ffi(&g_review_handle);
        g_review_handle = NULL;
    }
    review_workspace_free();
}

static int review_render(void)
{
    /* UiReviewShow takes an ARRAY OF POINTERS. Passing the char array itself
     * would make the callee reinterpret the first characters of each row as an
     * address (2026-11-05: the review page crashed the device the moment the
     * message completed). Keep the pointers and the storage in sync here. */
    char foot[48];
    /* The semantic line range of this page comes from the library: it owns the
     * glue semantics (a label and its value stay on one page). The carrier then
     * hard-wraps those semantic lines into physical rows without reordering. */
    unsigned first = 0;
    unsigned page_len = 0;
    unsigned k;
    unsigned n = 0;
    int last = (g_review_page + 1u >= g_review_pages);

    if (shlosilo_review_page_span(g_review_count, g_review_break_mask,
                                  REVIEW_PAGE_LINES, g_review_page,
                                  &first, &page_len) != 0) {
        UiSetLast("review unavailable - not signed");
        return 0;
    }

    for (k = 0; k < page_len; k++) {
        unsigned idx = first + k;
        const char *line;
        unsigned chunks;
        unsigned chunk;

        if (idx >= g_review_count) {
            break;
        }
        line = review_line(idx);
        chunks = review_wrap_count(line, REVIEW_WRAP_COLS);
        for (chunk = 0; chunk < chunks; chunk++) {
            if (n >= UI_RV_LINES) {
                UiSetLast("review unavailable - not signed");
                return 0;
            }
            if (!review_wrap_chunk(line, REVIEW_WRAP_COLS, chunk,
                                   g_review_rows[n], sizeof(g_review_rows[n]))) {
                UiSetLast("review unavailable - not signed");
                return 0;
            }
            g_review_row_ptrs[n] = g_review_rows[n];
            n++;
        }
    }
    snprintf(foot, sizeof(foot), "%u/%u  wire: %s", g_review_page + 1u,
             g_review_pages, last ? "sign" : "next");
    UiReviewShow(g_review_row_ptrs, n, foot);
    return 1;
}

/* Sixty seconds at the normal 20 ms review poll cadence. The second review is
 * bounded so a dead touch surface cannot keep a reviewed handle alive forever. */
#define REVIEW_CONFIRM_MAX_POLLS 3000u

/* Dedicated blind-calldata confirmation: fixed title plus the complete final
 * digest line, hard-wrapped into the same static rows as normal review. */
static int review_confirm_render(void)
{
    const char *digest;
    unsigned chunks;
    unsigned chunk;
    unsigned n = 0;

    if (g_review_count == 0u) {
        UiSetLast("review unavailable - not signed");
        return 0;
    }
    digest = review_line(g_review_count - 1u);
    if (digest[0] == '\0') {
        UiSetLast("review unavailable - not signed");
        return 0;
    }

    snprintf(g_review_rows[n], sizeof(g_review_rows[n]), "CONFIRM CALLDATA");
    g_review_row_ptrs[n] = g_review_rows[n];
    n++;
    chunks = review_wrap_count(digest, REVIEW_WRAP_COLS);
    for (chunk = 0; chunk < chunks; chunk++) {
        if (n >= UI_RV_LINES) {
            UiSetLast("review unavailable - not signed");
            return 0;
        }
        if (!review_wrap_chunk(digest, REVIEW_WRAP_COLS, chunk,
                               g_review_rows[n], sizeof(g_review_rows[n]))) {
            UiSetLast("review unavailable - not signed");
            return 0;
        }
        g_review_row_ptrs[n] = g_review_rows[n];
        n++;
    }
    UiReviewShow(g_review_row_ptrs, n, "wire: confirm");
    return 1;
}

/* 1 = operator confirmed (sign now), 0 = drop the request. */
static int review_gate(const char *type, const uint8_t *payload, unsigned plen)
{
    unsigned ws_need;
    unsigned used = 0, count = 0, flags = 0, in_out = 0;
    int rc;
    int confirmed = 0;

    int needs_key = shlosilo_ur_type_review_needs_key_ffi(
        (const uint8_t *)type, type ? (unsigned)strlen(type) : 0u) != 0;
    unsigned network = needs_key ? SHLOSILO_XMR_NETWORK : 0u;

    if (g_key_session == NULL && needs_key) {
        UiSetLast("review unavailable - not signed");
        return 0;                       /* fail closed: XMR needs the live view key */
    }

    ws_need = shlosilo_review_handle_ws_len(type);
    g_review_lines_len = shlosilo_review_lines_cap_ffi();
    if (ws_need == 0u || g_review_lines_len == 0u) {
        printf("review: capacity query failed (ws=%u lines=%u)\r\n",
               ws_need, g_review_lines_len);
        UiSetLast("review: out of memory - not signed");
        return 0;
    }
    g_review_ws = product_ws_alloc(ws_need, &g_review_ws_raw);
    g_review_ws_len = ws_need;
    g_review_lines = (char *)ExtMalloc(g_review_lines_len);
    if (g_review_ws == NULL || g_review_lines == NULL) {
        printf("review: ws alloc fail (ws=%u lines=%u)\r\n",
               ws_need, g_review_lines_len);
        review_workspace_free();
        UiSetLast("review: out of memory - not signed");
        return 0;
    }
    memset(g_review_lines, 0, g_review_lines_len);

    /* BTC/ETH keep network 0 and infer it from the request. XMR review uses the
     * compile-time network byte selected by SHLOSILO_XMR_NETWORK. */
    {
        ShlosiloSigningRequestContext ctx;
        ctx.type_tag = (const uint8_t *)type;
        ctx.type_tag_len = type ? (unsigned)strlen(type) : 0u;
        ctx.network_fallback = (uint8_t)network;
        ctx.tail_view = (uint8_t)g_wire_view;
        ctx.key_source_id = (uint8_t)(g_key_session != NULL ? 1u : 255u);
        ctx.account_id = NULL;

        /* XMR review runs multi-second CryptoNight. Keep the independent WDT
         * guard feeding until the page data is ready to paint. */
        g_review_handle = NULL;
        g_sign_busy = 1;
        rc = shlosilo_review_open_ffi(
            g_key_session, payload, plen, &ctx, g_session_id, 0u,
            g_review_ws, g_review_ws_len,
            (uint8_t *)g_review_lines, g_review_lines_len,
            &used, &count, &flags, &in_out,
            &g_review_break_mask, &g_review_handle);
        g_sign_busy = 0;
    }
    if (rc != 0 || count == 0) {
        printf("review: summary failed rc=%d count=%u\r\n", rc, count);
        review_request_release();
        if (rc != 0) {
            /* A request the device already knows it cannot sign (e.g. a PSBT whose
             * input carries no prevout, so the spent script is unknowable) must not
             * be offered for confirmation: asking the operator to authorise an
             * action that can only fail is worse than saying why up front. Show the
             * fixed failure text for this code - the same template the sign path
             * uses - and let `home` take the operator back to welcome. (This is
             * fail-fast, not a review-side warning: nothing below can succeed.) */
            const char *why = shlosilo_sign_failure_text(rc);
            UiSetPayload(why, (uint32_t)strlen(why));
            /* The page is put up here, but the HOLD belongs to the caller (one owner per
             * failure). Both used to hold: this function held until `home`, then returned
             * -1 and `scan_ur_hit` held again with the page already back on welcome - so the
             * operator saw welcome and the device sat in a second hold loop where only
             * `home` responded (real device, 2026-11-21: "after the error the welcome screen
             * is frozen, only home works"). */
            return -1;                  /* result page is up; caller must not sign */
        }
        UiSetLast("review unavailable - not signed");
        return 0;                       /* fail closed */
    }

    /* Every signing type owns a review handle, including ungated types. The
     * latter skip rendering but sign_run still consumes the handle below. */
    if (!review_type_gated(type)) {
        review_lines_free();
        return 1;
    }

    printf("review: %u lines flags=0x%x in=%u out=%u\r\n", (unsigned)count,
           (unsigned)flags, in_out >> 16, in_out & 0xffffu);

    /* Phase 7 readout: the inbound fragment length and frame count ride the status line of
     * the review page, which is the screen a *successful* run leaves on the device. That is
     * the only place an operator can photograph them - the sign path goes straight to
     * the QR carousel - and they are what `ur_inbound_fragment_max` should be sized from
     * (pool #71) instead of from indirect evidence. */
    {
        char d[40];
        snprintf(d, sizeof(d), "fr %u frag %u stk %uK", g_ur_feed_cnt, g_ur_frag_len,
                 (unsigned)((PRODUCT_TASK_STACK_BYTES - (unsigned)uxTaskGetStackHighWaterMark(NULL) * (unsigned)sizeof(StackType_t)) / 1024u));
        UiSetLast(d);
    }
    g_review_count = count;
    g_review_pages = shlosilo_review_page_count(count, g_review_break_mask, REVIEW_PAGE_LINES);
    if (g_review_pages == 0) {
        g_review_pages = 1;
    }
    g_review_page = 0;
    g_review_wire_req = 0;
    g_review_cancel_req = 0;
    g_touch_prev = 1;                   /* the entry tap is not a press */
    g_review_active = 1;
    UiTouchReset();
    /* Fill the line buffers BEFORE switching the page: UiReviewShow only
     * repaints when the review page is already current, so without the
     * UiGotoPage below the gate ran invisibly — the screen kept showing the
     * frozen scan page while the loop waited for `wire` (2026-11-05). */
    if (!review_render()) {
        g_review_active = 0;
        review_render_wipe();
        UiTouchReset();
        review_request_release();
        return 0;
    }
    UiGotoPage(UI_PAGE_REVIEW);

    while (g_review_active) {
        product_touch_poll();
        if (g_review_cancel_req) {
            printf("review: cancelled\r\n");
            break;
        }
        if (g_review_wire_req) {
            g_review_wire_req = 0;
            if (g_review_page + 1u >= g_review_pages) {
                confirmed = 1;          /* last page: wire confirms */
                printf("review: confirmed\r\n");
                break;
            }
            g_review_page++;
            if (!review_render()) {
                g_review_active = 0;
                review_render_wipe();
                UiTouchReset();
                review_request_release();
                break;
            }
        }
        WDT_ReloadCounter();            /* this loop owns the WDT while it runs */
        osDelay(20);
    }

    g_review_active = 0;
    g_review_wire_req = 0;
    g_review_cancel_req = 0;
    if (!confirmed) {
        review_request_release();
        review_render_wipe();
        UiTouchReset();
        return 0;
    }

    /* Blind calldata needs a second, independent confirmation of the exact
     * digest line. The first review press cannot authorize this branch. */
    if (flags & CALLDATA_CONFIRM) {
        confirmed = 0;
        g_review_wire_req = 0;
        g_review_cancel_req = 0;
        g_touch_prev = 1;               /* the first review press is stale */
        UiTouchReset();
        g_review_active = 1;
        if (!review_confirm_render()) {
            g_review_active = 0;
            review_render_wipe();
            UiTouchReset();
            review_request_release();
            return 0;
        }
        UiGotoPage(UI_PAGE_REVIEW);
        for (unsigned confirm_poll = 0;
             confirm_poll < REVIEW_CONFIRM_MAX_POLLS && g_review_active;
             confirm_poll++) {
            product_touch_poll();
            if (g_review_cancel_req) {
                break;
            }
            if (g_review_wire_req) {
                g_review_wire_req = 0;
                confirmed = 1;
                break;
            }
            WDT_ReloadCounter();
            osDelay(20);
        }
        g_review_active = 0;
        g_review_wire_req = 0;
        g_review_cancel_req = 0;
        if (!confirmed) {
            review_request_release();
            review_render_wipe();
            UiTouchReset();
            return 0;
        }
    }

    /* The rendered copies die here; the review handle and its workspace remain
     * live for sign_run to classify, prepare, and consume. */
    review_lines_free();
    review_render_wipe();
    g_review_count = 0;
    UiTouchReset();
    return confirmed;
}

/* No-session sign request: prompt once per state-entry + keep scanning.
 * Refinements (2026-10-09): prompt text is ASCII (UI font is ASCII-only --
 * CJK renders as '?' placeholders); re-prompts are throttled (the first-
 * frame classification drops the frames anyway, so per-frame prompting was
 * pure UART/screen spam); the prompt also lands on the persistent footer
 * (scan-info lines get overwritten by the next tick). */
static void no_session_prompt(void)
{
    if (g_no_session_prompted) {
        return;
    }
    g_no_session_prompted = 1;
    printf("ur: sign request without session -> import first\r\n");
    /* Single line in the STATUS slot (progress cleared so the slot shows
     * the prompt instead of a stale 'scanning N%'); redundant copy lines
     * removed per 2026-10-09 UI review. */
    UiScanProgress(0);
    UiScanInfo("scan seed plate first", "", "", "");
}

/* One scanned frame that starts with "ur:". Single-part frames sign right
 * away; multipart frames accumulate through the R3 fountain decoder until the
 * message completes, then sign the reassembled (type, payload). */
static void scan_ur_hit(const char *text)
{
    const char *slash1 = strchr(text, '/');
    const char *slash2 = (slash1 != NULL) ? strchr(slash1 + 1, '/') : NULL;
    char l3[40];
    unsigned accepted = 0;
    unsigned ws_need;
    int progress;

    /* Failure latch: a doomed message already failed once -- drop frames
     * until the QR leaves the view (the miss-clear re-arms).
     * 2026-10-29: also RE-DRAW the sticky notice every frame (the silent-
     * failure fix -- see g_scan_notice notes). */
    if (g_ur_latch) {
        if (g_scan_notice_l1 != NULL) {
            UiScanInfo(g_scan_notice_l1, g_scan_notice_l2, g_scan_notice_l3, "");
        }
        return;
    }

    /* A processed hit starts a new scan: the previous failure notice has
     * served its duty (2026-10-30 ruling: it persisted until this scan).
     * Only the sticky state is cleared; the display text yields to the new
     * scan's own lines as they are written. */
    g_scan_notice_l1 = NULL;

    /* ---- First-frame classification (2026-10-09, two-state
     * machine): the UR type is in EVERY frame header, so decide BEFORE
     * collecting anything -- the collector only runs for types this flow
     * consumes. ---- */
    {
        char ftype[32];
        static char skip_type[32];   /* throttle the not-consumable prompt */
        unsigned tn = (slash1 != NULL) ? (unsigned)(slash1 - (text + 3)) : 0;
        if (tn >= sizeof(ftype)) {
            tn = 0;
        }
        memcpy(ftype, text + 3, tn);
        ftype[tn] = '\0';
        /* BC-UR strings are case-insensitive and QR alphanumeric mode has no
         * lowercase, so a wallet may upper-case the whole UR (Sparrow sends
         * "UR:CRYPTO-PSBT/..."). Fold the token ONCE, here: every comparison
         * downstream (ur_type_is_sign / ur_type_display / the xmr-output leg)
         * speaks lowercase. Before this fold the classifier rejected the very
         * first frame of a keystone-ecosystem request as an unknown type and
         * returned before the collector ever ran. */
        for (unsigned fi = 0; fi < tn; fi++) {
            if (ftype[fi] >= 'A' && ftype[fi] <= 'Z') {
                ftype[fi] = (char)(ftype[fi] - 'A' + 'a');
            }
        }

        if (tn > 0) {
            int needs_keys = ur_type_is_sign(ftype) ||
                            strncasecmp(ftype, "xmr-output", 10) == 0;
            if (!needs_keys) {
                if (ur_type_unsupported(ftype)) {
                    /* Known and deliberately unsupported (E-6: batch signing).
                     * Fixed refusal words, NOT the "collected: ... / not a sign
                     * request" pass-through wording below: the request is
                     * understood and declined by policy, so re-scanning this QR
                     * will not help. Scanning itself keeps running -- the
                     * operator can aim at the next QR without pressing a key.
                     * No hex diagnostics here on purpose: the words are a fixed
                     * whitelist (2026-10-10 red line), not an echo of the UR.
                     * Throttled like the pass-through prompt below: a batch UR
                     * is multi-frame, so prompting per frame would repaint the
                     * same notice and flood the console once per frame. */
                    if (strncmp(skip_type, ftype, sizeof(skip_type)) != 0) {
                        snprintf(skip_type, sizeof(skip_type), "%s", ftype);
                        printf("ur: unsupported type, keep scanning\r\n");
                        scan_notice_sticky_n("no batch signing", "not supported",
                                             "scan another");
                    }
                    return;
                }
                /* Not a request this flow consumes (xmr-keyimage input,
                 * unknown exchange legs): drop at frame 1, prompt once per
                 * type. */
                if (strncmp(skip_type, ftype, sizeof(skip_type)) != 0) {
                    char l1[48], l2[48];
                    snprintf(skip_type, sizeof(skip_type), "%s", ftype);
                    snprintf(l1, sizeof(l1), "collected: %s", ur_type_display(ftype));
                    snprintf(l2, sizeof(l2), "not a sign request");
                    printf("ur: non-consumable type '%s', skip\r\n", ftype);
#if SHLOSILO_QR_TYPE_HEX
                    {
                        char hex[48];
                        char l3[48];
                        snprintf(l3, sizeof(l3), "t=%s len=%u",
                                 ur_type_hex(ftype, hex, sizeof(hex)),
                                 (unsigned)strlen(ftype));
                        printf("ur: type hex %s (len %u)\r\n", hex,
                               (unsigned)strlen(ftype));
                        scan_notice_sticky_n(l1, l2, l3);
                    }
#else
                    scan_notice_sticky_n(l1, l2, "keep scanning...");
#endif
                }
                return;
            }
            if (g_key_session == NULL) {
                /* Needs keys and the wallet is not imported: refuse at
                 * frame 1 (the old collect-then-check cycle was noise). */
                no_session_prompt();
                return;
            }
            skip_type[0] = '\0';
        }
    }

    /* A live session re-arms the no-session prompt throttle. */
    if (g_key_session != NULL) {
        g_no_session_prompted = 0;
        g_ur_latch = 0;
    }

    if (slash2 == NULL && strncasecmp(text, "ur:xmr-output", 13) == 0) {
        /* T5 beat 1 (single-frame form): a Cake pairing request. Decode the
         * (type, payload) pair and answer the pairing leg -- the session
         * check lives inside pairing_run, so a keyless device prompts and
         * keeps scanning. Prefix is 13 chars ("ur:xmr-output") so the
         * slash-less form is covered too. */
        unsigned plen = 0;
        if (ur_single_decode(text, &plen) == 0) {
            printf("ur: single-frame type=%s payload=%u (pairing)\r\n",
                   g_ur_type, plen);
#if defined(SHLOSILO_CHAIN_XMR)
            pairing_run(g_ur_payload, plen);
#else
            /* No XMR in this build: an exchange leg is just an unimplemented type, so fall through
             * to the same page every other unknown type gets (see the guard on pairing_run). */
            UiSetLast("request type not supported");
#endif
        }
        return;
    }
    if (slash2 == NULL && g_key_session == NULL) {
        /* No session: prompt and keep scanning. The type filter runs BEFORE
         * this guard, aligned with the multipart completion leg below -- a
         * non-sign single frame (xmr-keyimage, unknown, ...) with no session
         * is "not a sign request" + keep scanning, NOT "import a wallet
         * first". Only an actual sign request prompts the import. */
        unsigned plen = 0;
        if (ur_single_decode(text, &plen) != 0) {
            /* decode fail already prompted ("ur: decode FAIL") */
            return;
        }
        if (!ur_type_is_sign(g_ur_type)) {
            if (ur_type_unsupported(g_ur_type)) {
                /* Known and deliberately unsupported (E-6: batch signing): the
                 * fixed refusal, not the pass-through wording below. Scanning
                 * keeps running -- no key press to recover. */
                printf("ur: unsupported type, keep scanning\r\n");
                scan_notice_sticky_n("no batch signing", "not supported", "scan another");
                ur_intake_reset();
                return;
            }
            char l1[48];
            snprintf(l1, sizeof(l1), "collected: %s", ur_type_display(g_ur_type));
            printf("ur: non-sign single frame (no session), keep scanning\r\n");
#if SHLOSILO_QR_TYPE_HEX
            {
                char hex[48];
                char l3[48];
                snprintf(l3, sizeof(l3), "t=%s len=%u",
                         ur_type_hex(g_ur_type, hex, sizeof(hex)),
                         (unsigned)strlen(g_ur_type));
                printf("ur: type hex %s (len %u)\r\n", hex,
                       (unsigned)strlen(g_ur_type));
                scan_notice_sticky_n(l1, "not a sign request", l3);
            }
#else
            scan_notice_sticky_n(l1, "not a sign request", "keep scanning...");
#endif
            ur_intake_reset();
            return;
        }
        no_session_prompt();
        return;
    }
    if (slash2 == NULL) {
        /* Task 5b: single-frame request with a LIVE plate session. The
         * session sign face is typed-only and the fountain decoder rejects
         * single frames ("single frames go through ur_decode::decode"), so
         * extract (type, payload) through shlosilo_ur_decode_uri_ffi and run
         * the typed session sign on the pair. */
        unsigned plen = 0;
        if (ur_single_decode(text, &plen) == 0) {
            printf("ur: single-frame type=%s payload=%u (session sign)\r\n",
                   g_ur_type, plen);
            if (!ur_type_is_sign(g_ur_type)) {
                if (ur_type_unsupported(g_ur_type)) {
                    /* Known and deliberately unsupported (E-6: batch signing).
                     * Refuse with the fixed words and keep the plate session
                     * alive -- scanning continues, the sign request can still
                     * follow. */
                    printf("ur: unsupported type, keep scanning\r\n");
                    scan_notice_sticky_n("no batch signing", "not supported", "scan another");
                    ur_intake_reset();
                    return;
                }
                /* Exchange legs (xmr-keyimage, ...) and unknown types: the
                 * handle-backed sign path would refuse and the FAIL leg closes
                 * the plate session underneath. Prompt + keep scanning instead
                 * so the session survives until the sign request shows up. */
                char l1[48];
                snprintf(l1, sizeof(l1), "collected: %s", ur_type_display(g_ur_type));
                printf("ur: non-sign single frame, keep scanning\r\n");
#if SHLOSILO_QR_TYPE_HEX
                {
                    char hex[48];
                    char l3[48];
                    snprintf(l3, sizeof(l3), "t=%s len=%u",
                             ur_type_hex(g_ur_type, hex, sizeof(hex)),
                             (unsigned)strlen(g_ur_type));
                    printf("ur: type hex %s (len %u)\r\n", hex,
                           (unsigned)strlen(g_ur_type));
                    scan_notice_sticky_n(l1, "not a sign request", l3);
                }
#else
                scan_notice_sticky_n(l1, "not a sign request", "keep scanning...");
#endif
                ur_intake_reset();
                return;
            }
            scan_exit();
            int gate = review_gate(g_ur_type, g_ur_payload, plen);
            if (gate <= 0) {
                ur_intake_reset();
                if (gate == 0) {
                    UiGotoPage(UI_PAGE_WELCOME);
                    return;
                }
                /* gate < 0: review_gate put the fixed failure text on the
                 * result page; keep it there until `home` (B-7, 2026-11-15). */
                hold_failure_page();
                return;
            }
            sign_run(g_ur_type, g_ur_payload, plen);
        }
        return;
    }

    if (g_ur_dec == NULL) {
        ws_need = shlosilo_ur_decode_ws_len();
        g_ur_dec_ws = (uint8_t *)ExtMalloc(ws_need);
        g_ur_payload = (uint8_t *)ExtMalloc(UR_PAYLOAD_MAX);
        if (g_ur_dec_ws == NULL || g_ur_payload == NULL) {
            char p[48];
            printf("ur: intake ws alloc fail (%u)\r\n", ws_need);
            psram_line(p, sizeof(p));
            scan_notice_sticky_n("ur: ws alloc fail", p, "");
            ur_intake_reset();
            return;
        }
        g_ur_dec = shlosilo_ur_decode_new(g_ur_dec_ws, ws_need);
        if (g_ur_dec == NULL) {
            char p[48];
            printf("ur: decoder init fail\r\n");
            psram_line(p, sizeof(p));
            scan_notice_sticky_n("ur: decoder fail", p, "");
            ur_intake_reset();
            return;
        }
        printf("ur: multipart intake start (ws=%u)\r\n", ws_need);
        g_ur_t0_ms = osKernelGetTickCount();
        g_ur_feed_cnt = 0;
        g_ur_dup_cnt = 0;
        g_ur_collect_ms = 0;
        UiScanProgress(0);
    }

    {
    int feed_rc = shlosilo_ur_decode_feed(g_ur_dec, text, &accepted);
    if (feed_rc == 0) {
        g_ur_reject_run = 0;
    }
    if (feed_rc != 0 && ++g_ur_reject_run < 3) {
        /* Tolerate an isolated bad frame: keep the session, keep collecting. */
        printf("ur: frame dropped rc=%d (run=%d)\r\n", feed_rc, g_ur_reject_run);
        return;
    }
    if (feed_rc != 0) {
        g_ur_reject_run = 0;
        /* A rejected frame means it does not belong to the current session:
         * a message switch (the wallet UI toggles between two different
         * URs - e.g. Cake's Outputs(all)/(partial) - same type, different
         * checksum) or a malformed frame. Either way the session is stale;
         * reset so the next frame starts fresh instead of wedging the
         * intake on the old message forever. Frames cycle, so at most one
         * animation round is lost. */
        char p[48];
        char l2[48];
        printf("ur: frame rejected (accepted=%u) rc=%d len=%u\r\n", accepted,
               feed_rc, (unsigned)strlen(text));
#if SHLOSILO_QR_TYPE_HEX
        /* Field diagnosis: which check rejected the frame, and how many chars
         * the camera actually delivered (a dense QR that the decoder only
         * half-reads shows up here as a short len). */
        snprintf(l2, sizeof(l2), "rejected rc %d", feed_rc);
        snprintf(p, sizeof(p), "len %u", (unsigned)strlen(text));
        scan_notice_sticky_n("scan failed", l2, p);
#else
        psram_line(p, sizeof(p));
        scan_notice_sticky_n("scan failed", "code not recognized", p);
#endif
        ur_intake_reset();
        return;
    }
    }
    g_ur_feed_cnt++;
    if (!accepted) {
        g_ur_dup_cnt++;
    }
    progress = shlosilo_ur_decode_progress(g_ur_dec);
    /* Diagnostic (stagenet UR hunt): show the frag-seq slot of the frame
     * just fed ("S1-11".."S24-11") -- photos of this line prove whether the
     * fed texts repeat (capture stickiness) or cycle (intake bug). */
    snprintf(l3, sizeof(l3), "fr %u dup %u S%.*s", g_ur_feed_cnt, g_ur_dup_cnt,
             (int)(slash2 - (slash1 + 1)), slash1 + 1);
    UiScanInfo("ur multipart", "collecting frames", l3, "");
    UiScanProgress((uint8_t)progress);

    if (!shlosilo_ur_decode_complete(g_ur_dec)) {
        return;
    }

    {
        unsigned tlen = 0, plen = 0;
        if (shlosilo_ur_decode_type(g_ur_dec, (uint8_t *)g_ur_type,
                                    sizeof(g_ur_type), &tlen) != 0 ||
            shlosilo_ur_decode_payload(g_ur_dec, g_ur_payload,
                                       UR_PAYLOAD_MAX, &plen) != 0) {
            printf("ur: complete but extract fail (t=%u p=%u)\r\n", tlen, plen);
            /* Capacity, not corruption: the message reassembled fine but does not
             * fit this device's payload budget. Say it in the fixed vocabulary
             * (BufferTooSmall -> "request too large") and hold the page. */
            {
                /* -20 = ShlosiloErrorCode::BufferTooSmall (forms/error.rs); the C
                 * header documents the numeric code, the enum symbol is Rust-only. */
                const char *why = shlosilo_sign_failure_text(-20);
                UiSetPayload(why, (uint32_t)strlen(why));
            }
            ur_intake_reset();
            hold_failure_page();
            return;
        }
        g_ur_frag_len = shlosilo_ur_decode_fragment_len(g_ur_dec);
        printf("ur: complete type=%s payload=%u frag=%u\r\n", g_ur_type, plen,
               g_ur_frag_len);
        g_ur_collect_ms = osKernelGetTickCount() - g_ur_t0_ms;
        printf("ur: collected in %u ms (%u fr, %u dup)\r\n",
               (unsigned)g_ur_collect_ms, g_ur_feed_cnt, g_ur_dup_cnt);
        if (strncmp(g_ur_type, "xmr-output", 10) == 0) {
            /* T5 beat 1: Cake's output export -- the device answers the
             * pairing leg directly (xmr-keyimage QR out). Session check and
             * every failure prompt live inside pairing_run. */
#if defined(SHLOSILO_CHAIN_XMR)
            pairing_run(g_ur_payload, plen);
            return;
#else
            /* Same as above: without XMR this request is not a leg we implement. Fall through to
             * the generic "not a sign request" report and keep scanning. */
            printf("ur: xmr leg requested but not built\r\n");
#endif
        }
        if (!ur_type_is_sign(g_ur_type)) {
            /* Real-wallet flows animate exchange legs first (xmr-output,
             * xmr-keyimage, ...) which need key material this device does
             * not hold. Collect, report, and KEEP SCANNING so the sign
             * request (xmr-txunsigned) is caught whenever it appears. */
            char l1[48], l2[48];
            const char *disp = ur_type_display(g_ur_type);
            if (strcmp(disp, "unknown code") == 0) {
                /* Unknown types carry a stable diagnostic code (see
                 * ur_type_code) so the operator can report which one. */
                snprintf(l1, sizeof(l1), "collected: unknown code %04x",
                         ur_type_code(g_ur_type));
                printf("ur: unknown type code=%04x len=%u\r\n",
                       ur_type_code(g_ur_type), (unsigned)strlen(g_ur_type));
            } else {
                snprintf(l1, sizeof(l1), "collected: %s", disp);
            }
            snprintf(l2, sizeof(l2), "not a sign request");
            printf("ur: non-sign type, keep scanning\r\n");
#if SHLOSILO_QR_TYPE_HEX
            {
                char hex[48];
                char l3[48];
                snprintf(l3, sizeof(l3), "t=%s len=%u",
                         ur_type_hex(g_ur_type, hex, sizeof(hex)),
                         (unsigned)strlen(g_ur_type));
                printf("ur: type hex %s (len %u)\r\n", hex,
                       (unsigned)strlen(g_ur_type));
                UiScanInfo(l1, l2, l3, "");
            }
#else
            UiScanInfo(l1, l2, "keep scanning...", "");
#endif
            ur_intake_reset();
            return;
        }
        if (g_key_session == NULL) {
            /* A reassembled sign request must never reach a signer without a
             * live session. Prompt, reset the completed intake, and keep scanning. */
            no_session_prompt();
            ur_intake_reset();
            return;
        }
        scan_exit();
        int gate = review_gate(g_ur_type, g_ur_payload, plen);
        if (gate <= 0) {
            /* Cancelled at the review page: the decoder still holds the COMPLETE
             * message and g_ur_payload still holds its bytes. Leaving both alive
             * made the next request reuse this message - the review page kept
             * showing the cancelled transaction (2026-11-11 operator report), and
             * `wire` on the last page would have signed THAT one. */
            ur_intake_reset();
            if (gate == 0) {
                UiGotoPage(UI_PAGE_WELCOME);
            } else {
                /* gate < 0: the fail-fast text is up; hold it until `home`. The caller owns
                 * the hold (see the note in review_gate) - this leg used to rely on
                 * review_gate holding internally, which is what produced the double hold. */
                hold_failure_page();
            }
            return;
        }
        sign_run(g_ur_type, g_ur_payload, plen);
    }
}

/* ---------------- scan session ---------------- */

/* D2.4 experiment (2026-09-18): DECODE POOL IN SRAM.
 *
 * The official firmware hands the decode library the LVGL gram buffer in
 * SRAM (480x450x2B = 432,000 B); our integration used a PSRAM pool. With the
 * PSRAM pool the library runs ~11x slower (measured: dec 568 ms/frame vs the
 * official 49 ms on the same device) and never decodes a code - every pass
 * of the analyser (binarization, region labelling, pattern search) is a
 * random-access-heavy workload, and QSPI PSRAM latency makes that crawl.
 * Same library, same camera, same board: the pool memory is the difference.
 *
 * This build replicates the official memory situation: the 410 KiB pool is
 * placed in the free SRAM window after .bss. The K2-D Rust pool section
 * (0x20099000..0x200FC000) is unused in the product flavor (no FFI calls
 * reach the Rust allocator), so the window is genuinely free *for this
 * build*; the start address is guarded against .bss growth at runtime.
 *
 * Set to 0 to fall back to the PSRAM pool (A/B switch). */
#define QR_POOL_IN_SRAM     1
#define QR_POOL_SRAM_ADDR   0x20084000u   /* after .bss, ends 0x200EA800 < data_parser */

static void scan_enter(void)
{
    char l1[40];

    g_no_session_prompted = 0;  /* fresh scan re-arms the prompt */
    /* A scan session is a new request: drop any completed-but-unused message from
     * the previous one. Without this a cancelled review leaves a complete decoder
     * behind and the next wallet request is judged "already collected", so the
     * device re-renders (and would sign) the OLD transaction. */
    ur_intake_reset();

    UiTracePush("scan_enter gs=%d pool=%d", (int)g_scan, g_qr_pool != NULL);
    if (g_qr_pool == NULL) {
#if QR_POOL_IN_SRAM
        extern uint8_t _ebss;
        if ((uint32_t)&_ebss > QR_POOL_SRAM_ADDR) {
            /* .bss grew into the reserved window: pool placement is stale. */
            printf("scan: sram pool guard hit (ebss=%08X)\r\n",
                   (unsigned)(uint32_t)&_ebss);
            UiScanInfo("sram pool guard", "bss overlap", "", "");
            g_scan = SCAN_FAILED;
            return;
        }
        g_qr_pool = (uint8_t *)QR_POOL_SRAM_ADDR;
        printf("scan: pool @ %08X (SRAM experiment)\r\n",
               (unsigned)(uint32_t)g_qr_pool);
#else
        g_qr_pool = ExtMalloc(QR_POOL_BYTES);
        if (g_qr_pool == NULL) {
            printf("scan: pool alloc failed\r\n");
            UiScanInfo("pool alloc FAIL", "410K psram", "", "");
            g_scan = SCAN_FAILED;
            return;
        }
        printf("scan: pool @ %08X (PSRAM)\r\n", (unsigned)(uint32_t)g_qr_pool);
#endif
    }

#if QR_POOL_IN_SRAM
    /* SRAM window handoff: the K2-D Rust pool lives inside the decode
     * pool's address range (the two are time-shared; see
     * shlosilo/embedded_alloc_glue.c). Never start the decoder while Rust
     * allocations are live in the window. */
    if (shlosilo_sram_pool_live_bytes() != 0) {
        printf("scan: sram pool busy (%u live bytes)\r\n",
               (unsigned)shlosilo_sram_pool_live_bytes());
        UiScanInfo("sram busy", "rust allocs live", "", "");
        UiTracePush("SA FAIL srambusy live=%u",
                    (unsigned)shlosilo_sram_pool_live_bytes());
        g_scan = SCAN_FAILED;
        return;
    }
#endif

    UiScanInfo("camera init...", "", "", "");
    WDT_ReloadCounter();
    /* The decode library takes the pool as scratch and does not reset it on
     * init. After a previous session (and after scan_exit handed the window
     * back from Rust) the pool holds stale structures, and the second session
     * of a boot silently decoded nothing while the first one worked. Zero it
     * before every init: the live-bytes guard above already guarantees no
     * Rust allocation is resident in this window. */
    memset(g_qr_pool, 0, QR_POOL_BYTES);
    int32_t ret = QrDecodeInit(g_qr_pool);
    if (ret != DecodeInitSuccess) {
        printf("scan: QrDecodeInit ret=%d\r\n", (int)ret);
        snprintf(l1, sizeof(l1), "init FAIL ret=%d", (int)ret);
        UiScanInfo(l1, "check camera hw", "", "");
        UiTracePush("SA FAIL init ret=%d", (int)ret);
#if QR_POOL_IN_SRAM
        shlosilo_sram_pool_reset();     /* decoder may have written the window */
#endif
        g_scan = SCAN_FAILED;
        return;
    }

    printf("scan: camera up\r\n");
    g_scan_frames = 0;
    /* The entry tap's contact may still be resting: treat as already seen. */
    g_touch_prev = 1;
    g_scan_abort_req = 0;
    g_scan = SCAN_ACTIVE;
    /* Status slot starts EMPTY (2026-10-09 UI spec): 'scanning N%' only
     * while actually collecting; hints live on the metrics rows. */
    UiScanInfo("", "point camera at QR", "", "");
    UiTracePush("SA OK (camera up)");
}

static void scan_step(void)
{
    char l1[40], l2[40], l3[40];
    uint32_t cam, vR, vW, dec;
    int32_t n;
    static int g_scan_miss;

    WDT_ReloadCounter();
    n = QrDecodeProcess(g_qr_result, QR_RESULT_MAX - 1, 0);
    cam = QrDecodeGetCamTick();
    vR = QrDecodeGetViewRenderTick();
    vW = QrDecodeGetViewWaitTick();
    dec = QrDecodeGetDecodeTick();
    g_scan_frames++;

    /* Status-slot lifecycle (2026-10-30 device ruling; the
     * 2026-10-09 "slot reflects what the camera CURRENTLY sees" semantics is
     * retired): two consecutive no-decode frames mean the QR left the view
     * (debounced across animation flip gaps) and RE-ARM the retry state --
     * the display lines are NOT wiped here. The old wipe killed the sticky
     * failure notice within ~2 miss frames and made "scanning" flicker on
     * every flip gap. Display ownership now: a failure notice persists until
     * the next scan starts (scan_ur_hit clears it), a live collection keeps
     * its progress line through decode gaps, the idle hint persists. */
    if (n > 0) {
        g_scan_miss = 0;
    } else if (++g_scan_miss == 2) {
        g_no_session_prompted = 0;
        g_ur_latch = 0;
    }

    if (n > 0) {
        char msg[48];
        /* Task 5b: classify the scan BEFORE any leg runs (zero-key probe) -
         * seed plates (class 1-4) go to the confirmation page, `ur:`
         * transport (class 5) keeps the existing UR intake leg, everything
         * else (class 0) keeps the existing non-signing payload leg. */
        int cls = shlosilo_seed_qr_probe_ffi((const uint8_t *)g_qr_result,
                                            (unsigned)n);
        g_qr_result[n] = '\0';
        printf("scan: hit %d chars (seed class %d)\r\n", (int)n, cls);
        if (cls >= SEED_CLASS_STANDARD12 && cls <= SEED_CLASS_COMPACT24) {
            scan_seed_confirm(cls, (unsigned)n);
            return;
        }
        /* Case-insensitive: QR alphanumeric mode cannot carry lowercase, so a
         * wallet may hand us "UR:CRYPTO-PSBT/..." (Sparrow does). */
        if (cls == SEED_CLASS_UR || strncasecmp(g_qr_result, "ur:", 3) == 0) {
            /* QR flow into the sign page: single UR signs directly,
             * multipart frames accumulate first. */
            scan_ur_hit(g_qr_result);
            return;
        }
        snprintf(msg, sizeof(msg), "qr hit %d chars", (int)n);
        scan_exit();
        UiSetLast(msg);
        UiSetPayload(g_qr_result, (uint32_t)n);
        return;
    }

    /* Back aborts the scan. The press is sampled continuously - frame loop,
     * band flushes and capture waits all feed product_touch_poll - so a tap
     * lands even mid-frame. */
    product_touch_poll();
    if (g_scan_abort_req) {
        char msg[48];
        g_scan_abort_req = 0;
        scan_exit();
        ur_intake_reset();      /* abort cancels a partial UR intake too */
        snprintf(msg, sizeof(msg), "abort -> welcome (%d,%d)",
                 g_back_press_x, g_back_press_y);
        UiSetLast(msg);
        UiGotoPage(UI_PAGE_WELCOME);
        return;
    }

    /* Dev metrics removed from the product face (2026-10-10 review:
     * the frames/cam/focus rows kept covering failure messages and are
     * hunt instruments, not product UX -- bring them back behind a dev
     * toggle when a camera hunt needs them). */
}

static void scan_exit(void)
{
    UiTracePush("scan_exit gs=%d", (int)g_scan);
    QrDecodeDeinit();
    g_scan = SCAN_IDLE;

#if QR_POOL_IN_SRAM
    /* The decoder wrote over the shared SRAM window: drop the Rust pool
     * bookkeeping so the next Rust allocation rebuilds it from scratch
     * (the Rust side is unused while scanning; see embedded_alloc_glue.c). */
    shlosilo_sram_pool_reset();
#endif

    /* Camera teardown shares I2C0 (PB0/PB1) with the touch IC: restore the
     * known-good bus configuration before the next touch read. */
    I2cInit();
    UiTouchReset();
}

/* A failure the operator must actually SEE (B-7, 2026-11-15).
 *
 * The scan loop repaints UI_PAGE_SCAN on every step, so a failure page put up
 * from inside scan_step() was overwritten a frame later: in the B-7 run the
 * operator got a single flash of "request too large" and the evidence was gone.
 * Take the scan session down first, then own the task until `home` is pressed -
 * the failure stays on screen, and the next scan starts from a clean state. */
static void hold_failure_page(void)
{
    TouchStatus_t st;
    int prev = 1;

    if (g_scan == SCAN_ACTIVE) {
        scan_exit();
    }
    /* This loop never yields to the product loop, which is the only watchdog feeder in
     * this flavor - so holding a page without this guard reboots the board after ~2 s
     * (2026-11-17: the review-failure page held, then the device reset instead of waiting
     * for `home`). `g_sign_busy` makes the guard task feed while we sit here. */
    g_sign_busy = 1;
    UiTracePush("hold in gs=%d page=%d", (int)g_scan, (int)UiGetPage());
    for (;;) {
        if (TouchGetStatus(&st) == 0) {
            int down = st.touch ? 1 : 0;
            if (down && !prev && UiIsBackButton((int)st.x, (int)st.y)) {
                g_back_press_x = (int)st.x;
                g_back_press_y = (int)st.y;
                key_session_close();
                g_sign_busy = 0;
                UiTracePush("hold out (home)");
                UiGotoPage(UI_PAGE_WELCOME);
                return;
            }
            prev = down;
        }
        osDelay(UI_POLL_MS);
    }
}

/* ---------------- UR carousel session (F3 output side) ---------------- */

/* ---------------- S2 account export ("connect app") -------------------
 *
 * The six wire shapes live in forms (`business::export_format`); this side only
 * carries the choice. Labels come straight from the library so the menu and the
 * encoder cannot disagree about what format 3 is.
 */
static void export_payload_free(void)
{
    if (g_export_payload != NULL) {
        memset(g_export_payload, 0, g_export_len);  /* a view key may be in it */
        ExtFree(g_export_payload);
        g_export_payload = NULL;
    }
    g_export_len = 0;
    g_export_type[0] = '\0';
}

static void export_labels_load(void)
{
    unsigned n;

    if (g_xp_label_n != 0) {
        return;
    }
    n = shlosilo_export_format_count();
    if (n > XP_LABEL_MAX) {
        n = XP_LABEL_MAX;
    }
    for (unsigned i = 0; i < n; i++) {
        g_xp_labels[i] = shlosilo_export_format_label(i);
    }
    g_xp_label_n = n;
}

static void export_enter(void)
{
    /* Export needs the seed, which lives in the session: without one the
     * operator has to import a plate first. Say so instead of showing an
     * empty menu. */
    if (g_key_session == NULL) {
        /* No stored seed on this device: the export leg needs the plate. Arm
         * the resume flag and drop into the scanner; the accept path in
         * seed_confirm_step() opens the session and comes back here. */
        g_export_pending = 1;
        UiSetLast("export: scan seed plate");
        printf("export: no key session, plate scan armed\r\n");
        UiGotoPage(UI_PAGE_SCAN);
        return;
    }
    g_export_pending = 0;
    export_labels_load();
    if (g_xp_label_n == 0) {
        UiSetLast("export: no formats");
        return;
    }
    UiExportListShow(g_xp_labels, g_xp_label_n);
    printf("export: list open (%u formats)\r\n", g_xp_label_n);
}

/* Show the selected shape.
 *
 * The renderer follows the shape, not a guess: a UR message that needs more than
 * one 200-byte fragment animates in the frame carousel, everything else is one
 * static QR. That is the reference firmware's own rule on this hardware
 * (`FRAGMENT_MAX_LENGTH_DEFAULT = 200`, `probe_encode`), so a wallet sees the
 * same density a keystone device would send for the same payload.
 */
static void export_show(unsigned id)
{
    uint32_t cap = shlosilo_export_format_max_len();
    uint32_t actual = 0;
    const char *dev = "shlosilo";
    const char *ur_type = shlosilo_export_format_ur_type(id);
    uint8_t *buf;
    int rc;

    if (ur_type != NULL) {
        /* UR shape: hand payload + type to the carousel (it fragments). */
        buf = (uint8_t *)ExtMalloc(cap);
        if (buf == NULL) {
            UiSetLast("export: no buffer");
            UiGotoPage(UI_PAGE_WELCOME);
            return;
        }
        WDT_ReloadCounter();
        rc = shlosilo_export_format_payload_ffi(g_key_session, id,
                                               0 /* Bitcoin mainnet */,
                                               dev, dev, NULL, NULL, 0,
                                               buf, cap, &actual);
        WDT_ReloadCounter();
        if (rc != 0 || actual == 0 || actual >= cap) {
            printf("export: format %u payload failed rc=%d\r\n", id, rc);
            UiSetLast(shlosilo_sign_failure_text(rc));
            ExtFree(buf);
            UiGotoPage(UI_PAGE_WELCOME);
            return;
        }
        printf("export: format %u (%s) -> %u bytes, %u part(s)\r\n",
               id, ur_type, (unsigned)actual, (unsigned)((actual + 199) / 200));
        export_payload_free();
        g_export_payload = buf;
        g_export_len = actual;
        snprintf(g_export_type, sizeof(g_export_type), "%s", ur_type);
        g_export_qr = 1;
        g_export_static = 0;    /* the carousel runs */
        UiGotoPage(UI_PAGE_QR);
        UiSetLast("export: scan to connect");
        return;
    }

    /* Text shape: one static QR of the whole string. */
    buf = (uint8_t *)SramMalloc(cap);
    if (buf == NULL) {
        UiSetLast("export: no buffer");
        UiGotoPage(UI_PAGE_WELCOME);
        return;
    }
    memset(buf, 0, cap);
    WDT_ReloadCounter();
    rc = shlosilo_export_format_session_ffi(g_key_session, id,
                                           0 /* Bitcoin mainnet */,
                                           dev, dev, NULL, NULL, 0,
                                           buf, cap, &actual);
    WDT_ReloadCounter();
    if (rc != 0 || actual == 0 || actual >= cap) {
        /* Failure text is the fixed vocabulary; rc is the diagnostic channel. */
        printf("export: format %u failed rc=%d\r\n", id, rc);
        UiSetLast(shlosilo_sign_failure_text(rc));
        memset(buf, 0, cap);
        SramFree(buf);
        UiGotoPage(UI_PAGE_WELCOME);
        return;
    }
    buf[actual] = '\0';
    printf("export: format %u -> %u bytes (static)\r\n", id, (unsigned)actual);
    g_export_qr = 1;
    g_export_static = 1;
    /* UiShowQrFrame only renders - the page change is ours. */
    UiGotoPage(UI_PAGE_QR);
    UiShowQrFrame((const char *)buf, 0, 1);     /* copies into QR scratch */
    memset(buf, 0, cap);                        /* the view key was in there */
    SramFree(buf);
    UiSetLast("export: scan to connect");
}

/* Polled from the idle branch while the list page is up. */
static void export_step(void)
{
    int r = UiExportListTake();

    if (r == 0) {
        return;
    }
    if (r < 0) {
        UiSetLast("export: cancelled");
        UiGotoPage(UI_PAGE_WELCOME);
        return;
    }
    export_show(UiExportListCursor());
}

static void carousel_enter(void)
{
    /* The output side shows the signed set when a sign session produced one
     * (UR type mapped at sign time), else the canned demo payload. */
    /* An account export owns the page when it has a UR payload: the same
     * carousel that shows a signed set shows the export message, fragmented at
     * the same 200-byte part size. */
    int exporting = (g_export_qr != 0 && g_export_payload != NULL && g_export_len > 0);
    const uint8_t *payload = exporting ? g_export_payload
                           : (g_sign_out_len > 0) ? g_sign_out : g_demo_payload;
    unsigned payload_len = exporting ? g_export_len
                          : (g_sign_out_len > 0) ? g_sign_out_len
                                                 : (unsigned)DEMO_PAYLOAD_LEN;
    const char *type = exporting ? g_export_type
                      : (g_sign_out_len > 0) ? g_sign_out_type : DEMO_PAYLOAD_TYPE;

    if (shlosilo_sram_pool_live_bytes() != 0) {
        printf("carousel: sram pool busy\r\n");
        UiSetLast("ur: sram busy");
        g_carousel = CAROUSEL_FAILED;
        g_pairing_qr = 0;   /* failed show: the pairing flag must not survive
                             * into WELCOME (UiTick clears it only AFTER
                             * UiTick() has run -- a fresh back press could
                             * reach the QR demo page in the same tick with
                             * the stale exemption still set) */
        UiGotoPage(UI_PAGE_WELCOME);
        return;
    }
    /* The decode pool may hold scanner leftovers; hand the window back. */
    shlosilo_sram_pool_reset();

    unsigned enc_ws_need = shlosilo_ur_encode_ws_len();
    /* PSRAM heap_4 (ExtMalloc): bare malloc/free is newlib sbrk and grows
     * into the K2-D pool / diag region (the v9-v11 trap, and the same trap
     * v16 fixed on the smoke side). */
    g_ur_enc_ws = (uint8_t *)ExtMalloc(enc_ws_need);
    if (g_ur_enc_ws == NULL) {
        printf("carousel: encoder ws alloc fail (%u)\r\n", enc_ws_need);
        UiSetLast("ur: ws fail");
        g_carousel = CAROUSEL_FAILED;
        g_pairing_qr = 0;   /* see the sram-busy leg: no stale exemption */
        UiGotoPage(UI_PAGE_WELCOME);
        return;
    }
    /* Fragment length is a platform knob (the carrier owns the screen): the project
     * value comes from limits/<profile>.toml via shlosilo_limits.h, so the encoder and
     * the frame label below can never disagree about it. */
    g_ur_enc = shlosilo_ur_encode_begin(type, payload,
                                        payload_len,
                                        (unsigned)SHLOSILO_LIMITS_UR_ENCODE_FRAGMENT_LEN,
                                        g_ur_enc_ws, enc_ws_need);
    if (g_ur_enc == NULL) {
        ExtFree(g_ur_enc_ws);
        g_ur_enc_ws = NULL;
        printf("carousel: encoder begin failed\r\n");
        UiSetLast("ur: encoder fail");
        g_carousel = CAROUSEL_FAILED;
        g_pairing_qr = 0;   /* see the sram-busy leg: no stale exemption */
        UiGotoPage(UI_PAGE_WELCOME);
        return;
    }
    /* ONE formula: the encoder's own fragment count. This used to be
     * (payload_len + 199) / 200, which ignored the CBOR byte-string shell and the
     * fountain padding, so the on-screen "ur frame n/M" could be off by one. */
    g_ur_total = shlosilo_ur_encode_fragment_count(g_ur_enc);
    if (g_ur_total == 0) {
        /* Same shape as the begin-failure leg above: release and go home, do not
         * animate a zero-frame carousel. */
        shlosilo_ur_encode_free(g_ur_enc);
        g_ur_enc = NULL;
        ExtFree(g_ur_enc_ws);
        g_ur_enc_ws = NULL;
        printf("carousel: fragment count 0\r\n");
        UiSetLast("ur: encoder fail");
        g_carousel = CAROUSEL_FAILED;
        g_pairing_qr = 0;
        UiGotoPage(UI_PAGE_WELCOME);
        return;
    }
    g_ur_shown = 0;
    /* The entry tap may still be resting on `back`: treat the contact as
     * already seen so exiting needs a fresh press. */
    g_touch_prev = 1;
    g_ur_exit_req = 0;
    g_carousel = CAROUSEL_ACTIVE;
    printf("carousel: begin %s, %u frames\r\n", type,
           (unsigned)g_ur_total);
}

static void carousel_exit(void)
{
    if (g_ur_enc != NULL) {
        shlosilo_ur_encode_free(g_ur_enc);
        g_ur_enc = NULL;
    }
    ExtFree(g_ur_enc_ws);
    g_ur_enc_ws = NULL;
    g_carousel = CAROUSEL_IDLE;
    UiTouchReset();
}

/* Leave the carousel. T5 beat 2 (the pairing output leg) is flow-owned: its
 * back tap returns to the SCAN page so the SAME key session carries into
 * beat 3 (the xmr-txunsigned request). Every other carousel (demo / signed
 * set) exits to welcome -- for the beat-4 signed set the session is already
 * closed, and a live plate session at welcome is the flow-exit teardown. */
static void carousel_leave(const char *why)
{
    int pairing = g_pairing_qr;

    carousel_exit();
    g_pairing_qr = 0;
    if (pairing) {
        UiSetLast("keyimage sent - scan txunsigned");
        UiGotoPage(UI_PAGE_SCAN);
        return;
    }
    UiSetLast(why);
    UiGotoPage(UI_PAGE_WELCOME);
}

/* A fresh back press (sampled anywhere - dwell slices, band flush waits,
 * capture waits) asks to leave the carousel. */
static int carousel_exit_requested(void)
{
    product_touch_poll();
    if (g_ur_exit_req) {
        g_ur_exit_req = 0;
        return 1;
    }
    return 0;
}

static void carousel_step(void)
{
    unsigned int flen = 0;
    int rc;

    WDT_ReloadCounter();

    if (g_ur_scan_req) {
        g_ur_scan_req = 0;
        carousel_leave("carousel -> scan");
        UiGotoPage(UI_PAGE_SCAN);
        return;
    }
    if (carousel_exit_requested()) {
        carousel_leave("carousel -> welcome");
        return;
    }

    rc = shlosilo_ur_encode_next_cyclic(g_ur_enc, (uint8_t *)g_ur_frame,
                                        sizeof(g_ur_frame), &flen);
    if (rc != 0 || flen == 0 || flen >= sizeof(g_ur_frame)) {
        printf("carousel: frame error rc=%d len=%u\r\n", rc, flen);
        carousel_leave("ur: frame error");
        return;
    }
    g_ur_frame[flen] = '\0';

    /* The frame stream is cyclic (a wallet joining mid-cycle catches every
     * part on the next wrap): show the position WITHIN the cycle, wrapping
     * 1..N with it, instead of a counter that grows forever. */
    UiShowQrFrame(g_ur_frame, g_ur_shown % g_ur_total, g_ur_total);
    g_ur_shown++;

    /* Dwell in slices with a touch sample each: a single poll per cycle
     * missed most taps ("touch intermittently dead" on device). The render
     * and flush windows are covered by the UiInputPoll hook. */
    for (uint32_t t = 0; t < CAROUSEL_FRAME_MS; t += CAROUSEL_TOUCH_SLICE_MS) {
        if (carousel_exit_requested()) {
            carousel_leave("carousel -> welcome");
            return;
        }
        osDelay(CAROUSEL_TOUCH_SLICE_MS);
    }
}

/* ---------------- battery / charger housekeeping ---------------- */

/* PF15 charger EXTI callback (ISR context): latch only. */
static void product_charger_evt(void)
{
    g_charger_evt = 1;
}

/* Runs at the top of every loop pass (scan/carousel included): battery +
 * charger refresh for the corner readout. */
static void product_status_tick(void)
{
    static uint32_t last_batt;
    static uint32_t last_batt_pct;
    static uint8_t charger_shots;
    static uint32_t charger_shot_at;
    static bool batt_first = true;
    uint32_t now = osKernelGetTickCount();

    /* Battery percent algorithm on the official cadence (GetBatteryInterval,
     * 80 s): the first call runs right at boot and adopts a fresh measurement
     * (LoadBatteryPercent yields the invalid marker until then), so the
     * corner starts at the true level instead of a garbage byte. Runs before
     * the display push below, so the first paint is already the real value. */
    if (batt_first || now - last_batt_pct >= GetBatteryInterval()) {
        last_batt_pct = now;
        Aw32001RefreshState();
        BatteryIntervalHandler();
        UiSetBattery(GetBatterPercent(),
                     GetChargeState() != CHARGE_STATE_NOT_CHARGING);
    }

    /* Charger state + corner readout: refreshed every 5 s ("c" follows
     * plug/unplug within one tick; UiSetBattery repaints only on change). */
    if (batt_first || now - last_batt >= 5000) {
        last_batt = now;
        Aw32001RefreshState();
        UiSetBattery(GetBatterPercent(),
                     GetChargeState() != CHARGE_STATE_NOT_CHARGING);
    }
    batt_first = false;

    /* Charger event (EXTI-latched, both edges): two refresh shots - one
     * after a 250 ms settle (the AW32001 STATR needs a moment after a VBUS
     * edge; official waits 200 ms), one ~1 s later for slow chargers - so
     * "c" appears/disappears in well under a second. The 5 s periodic above
     * stays as the backstop. */
    if (g_charger_evt != 0) {
        g_charger_evt = 0;
        charger_shots = 2;
        charger_shot_at = now + 250;
    }
    if (charger_shots != 0 && (uint32_t)(now - charger_shot_at) < 0x80000000u) {
        charger_shots--;
        charger_shot_at = now + 1000;
        Aw32001RefreshState();
        UiSetBattery(GetBatterPercent(),
                     GetChargeState() != CHARGE_STATE_NOT_CHARGING);
    }
}

/* ---------------- power button ---------------- */

static void power_button_init(void)
{
    GPIO_InitTypeDef gpio_init = {0};

    SYSCTRL_APBPeriphClockCmd(SYSCTRL_APBPeriph_GPIO, ENABLE);
    gpio_init.GPIO_Pin = BUTTON_INT_PIN;
    gpio_init.GPIO_Mode = GPIO_Mode_IPU;
    gpio_init.GPIO_Remap = GPIO_Remap_1;
    GPIO_Init(BUTTON_INT_PORT, &gpio_init);
}

static void power_button_check(void)
{
    uint32_t now = osKernelGetTickCount();
    bool pressed = (GPIO_ReadInputDataBit(BUTTON_INT_PORT, BUTTON_INT_PIN) == Bit_RESET);

    if (!pressed) {
        g_button_pressed = false;
        return;
    }
    if (!g_button_pressed) {
        g_button_pressed = true;
        g_button_press_start = now;
        return;
    }
    if (now - g_button_press_start >= BUTTON_LONG_PRESS_MS) {
        printf("power button long press: restarting\r\n");
        NVIC_SystemReset();
    }
}

/* ---------------- L3 panic display ---------------- */

/* shlosilo_panic_hook - called by the staticlib's panic handler (the Rust
 * `no_std` side has no I/O; see flux/forgebox/staticlib/src/lib.rs). The
 * signature is declared "-> !" on the Rust side, so this never returns:
 * show the message on the panel and keep feeding the watchdog so the screen
 * stays readable (same contract as the smoke host's hook). */
void shlosilo_panic_hook(const uint8_t *msg, size_t len)
{
    char tmp[192];
    size_t n = len < sizeof(tmp) - 1 ? len : sizeof(tmp) - 1;

    __asm__ volatile("cpsie i");    /* panic may sit inside a critical section */
    memcpy(tmp, msg, n);
    tmp[n] = '\0';

    /* Persist before the screen (smoke parity: a panic that wedges the
     * display too would otherwise be lost). The blackbox seals a crash_rec_t
     * (type PANIC, best-effort PC/LR from the
     * hook's caller chain, the panic location string and the pairing-phase
     * marker) into the record sector the boot self-check replays. */
    crash_bb_write_panic(tmp, (uint32_t)n,
                         (uint32_t)(uintptr_t)__builtin_return_address(0), 0u);

    printf("PANIC: %s\r\n", tmp);
    UiPanic(tmp);

    while (1) {
        WDT_ReloadCounter();
        osDelay(100);
    }
}
