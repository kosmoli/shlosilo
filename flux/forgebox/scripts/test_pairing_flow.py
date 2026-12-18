#!/usr/bin/env python3
"""Host regression for the T5 Cake pairing leg in the product flow.

The four-beat cold-sign flow lives entirely in product_task.c. This test keeps
two halves:

  1. STATIC -- masked-C pins for dispatch, the handle-backed pairing chain,
     no-fixture routing, gate exemption/self-clear, carousel leave routing,
     output type mapping, and the fixed beat copy.
  2. DYNAMIC -- builds the real host staticlib and a C harness that exercises
     the frozen pairing probe/error shapes plus source/request-entropy
     lifecycle and callback-count contracts at the same ABI the firmware uses.

A full golden pairing run needs a live KeySession and a real xmr-output
container; those remain Rust-side test surfaces. The C-side contract is what
this harness can reach.

Run: python3 flux/forgebox/scripts/test_pairing_flow.py
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

from test_product_entropy import (
    block_span,
    compact,
    count_identifier,
    function_body,
    has_call,
    iter_calls,
    mask_c,
    mask_comments,
    ordered,
    raw_literal_present,
    split_args,
)

REPO = Path(__file__).resolve().parents[3]
PRODUCT_TASK = REPO / "flux/forgebox/src/tasks/product_task.c"
LIB = REPO / "target/release/libshlosilo.a"

REQUIRED_SYMBOLS = (
    "shlosilo_pairing_attempt_id_ffi",
    "shlosilo_xmr_pairing_prepared_ffi",
    "shlosilo_entropy_source_ws_len",
    "shlosilo_request_entropy_ws_len",
    "shlosilo_entropy_source_open_ffi",
    "shlosilo_entropy_source_close_ffi",
    "shlosilo_request_entropy_acquire_ffi",
    "shlosilo_request_entropy_close_ffi",
    "shlosilo_review_handle_ws_len",
    "shlosilo_review_lines_cap_ffi",
    "shlosilo_review_open_ffi",
    "shlosilo_review_entropy_requirement_ffi",
    "shlosilo_review_attempt_id_ffi",
    "shlosilo_review_close_ffi",
    "shlosilo_attempt_ws_len",
    "shlosilo_attempt_prepare_ffi",
    "shlosilo_attempt_close_ffi",
    "shlosilo_sign_prepared_ffi",
    "shlosilo_sign_output_cap_ffi",
)

HARNESS = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shlosilo.h"

typedef struct FillState {
    unsigned calls;
    int mode; /* 0 = healthy, 1 = unavailable, 2 = all-zero */
} FillState;

static int test_fill(uint8_t *out, unsigned len, void *ctx)
{
    FillState *state = (FillState *)ctx;
    state->calls++;
    if (len != 32u) {
        return -41;
    }
    if (state->mode == 1) {
        return -41;
    }
    if (state->mode == 2) {
        memset(out, 0, 32u);
        return 0;
    }
    for (unsigned i = 0; i < 32u; i++) {
        out[i] = (uint8_t)(i + 1u);
    }
    return 0;
}

static void release_raw(void *raw)
{
    free(raw);
}

int main(void)
{
    unsigned pair_ws_need = 0, actual = 0, ki_actual = 0;
    unsigned sign_ws_need = shlosilo_sign_ws_len();
    unsigned out_cap = shlosilo_sign_output_cap_ffi();
    uint8_t payload[3] = {1u, 2u, 3u};
    uint8_t session_id[32];
    uint8_t attempt_id[32], attempt_id_again[32], attempt_id_nonce[32];
    uint8_t *pair_ws, *sign_ws, *out;
    uint8_t *raw_pair_ws, *raw_sign_ws, *raw_out;
    int rc;

    if (shlosilo_entropy_source_ws_len() == 0u ||
        shlosilo_request_entropy_ws_len() == 0u ||
        shlosilo_attempt_ws_len() == 0u ||
        shlosilo_review_handle_ws_len("crypto-psbt") == 0u ||
        shlosilo_review_lines_cap_ffi() == 0u || out_cap == 0u) {
        printf("FAIL: capacity queries must be positive\n");
        return 1;
    }

    /* Pure prepared-pairing probe: ws == NULL reports the requirement and
     * touches no handle, key, payload, callback, or output. */
    rc = shlosilo_xmr_pairing_prepared_ffi(
        NULL, NULL, 0u, NULL, 0u, NULL, NULL, NULL, 0u,
        &pair_ws_need, NULL, 0u, NULL, 0u, &ki_actual);
    printf("pairing probe: rc=%d ws_need=%u ki=%u\n", rc, pair_ws_need, ki_actual);
    if (rc != 0 || pair_ws_need == 0u || ki_actual != 0u) {
        printf("FAIL: pure pairing probe contract\n");
        return 2;
    }

    /* Under-capacity is -20 and reports the requirement through out_len. */
    {
        uint8_t small[64] = {0};
        actual = 0u;
        ki_actual = 0u;
        rc = shlosilo_xmr_pairing_prepared_ffi(
            NULL, NULL, 0u, NULL, 0u, NULL, NULL, NULL, 0u,
            &actual, small, sizeof(small), NULL, 0u, &ki_actual);
        printf("pairing under-cap: rc=%d actual=%u\n", rc, actual);
        if (rc != -20 || actual != pair_ws_need) {
            printf("FAIL: pairing under-capacity contract\n");
            return 3;
        }
    }

    /* Null ordinary arguments remain -2; null opaque handles are -43. */
    rc = shlosilo_pairing_attempt_id_ffi(NULL, 0u, session_id, 0u, attempt_id);
    if (rc != -2) {
        printf("FAIL: pairing attempt-id null payload rc=%d\n", rc);
        return 4;
    }
    for (unsigned i = 0; i < 32u; i++) {
        session_id[i] = (uint8_t)(0x40u + i);
    }
    rc = shlosilo_pairing_attempt_id_ffi(payload, sizeof(payload), session_id, 0u, attempt_id);
    rc |= shlosilo_pairing_attempt_id_ffi(payload, sizeof(payload), session_id, 0u, attempt_id_again);
    rc |= shlosilo_pairing_attempt_id_ffi(payload, sizeof(payload), session_id, 1u, attempt_id_nonce);
    if (rc != 0 || memcmp(attempt_id, attempt_id_again, 32u) != 0 ||
        memcmp(attempt_id, attempt_id_nonce, 32u) == 0) {
        printf("FAIL: pairing attempt-id derivation/binding\n");
        return 5;
    }

    /* Source open is callback-free; failure leaves it retryable; successful
     * acquire invokes the callback exactly once and close clears the slot. */
    {
        unsigned source_need = shlosilo_entropy_source_ws_len();
        unsigned entropy_need = shlosilo_request_entropy_ws_len();
        uint8_t *source_ws = (uint8_t *)calloc(1u, source_need);
        uint8_t *entropy_ws = (uint8_t *)calloc(1u, entropy_need);
        ShlosiloEntropySource *source = NULL;
        ShlosiloRequestEntropy *entropy = NULL;
        FillState state = {0u, 1};

        if (source_ws == NULL || entropy_ws == NULL) {
            printf("FAIL: source/entropy allocation\n");
            return 6;
        }
        rc = shlosilo_entropy_source_open_ffi(NULL, 0u, test_fill, &state, &source);
        if (rc != -2 || source != NULL || state.calls != 0u) {
            printf("FAIL: source open null workspace contract\n");
            return 7;
        }
        rc = shlosilo_entropy_source_open_ffi(source_ws, source_need, test_fill, &state, &source);
        if (rc != 0 || source == NULL || state.calls != 0u) {
            printf("FAIL: source open must not invoke callback\n");
            return 8;
        }
        rc = shlosilo_request_entropy_acquire_ffi(NULL, attempt_id, entropy_ws,
                                                  entropy_need, &entropy);
        if (rc != -43 || entropy != NULL || state.calls != 0u) {
            printf("FAIL: acquire null source handle contract\n");
            return 9;
        }
        rc = shlosilo_request_entropy_acquire_ffi(source, attempt_id, entropy_ws,
                                                  entropy_need, &entropy);
        printf("source failure: rc=%d calls=%u entropy=%s\n",
               rc, state.calls, entropy == NULL ? "NULL" : "live");
        if (rc != -41 || entropy != NULL || state.calls != 1u) {
            printf("FAIL: source failure must call back exactly once and stay retryable\n");
            return 10;
        }
        state.mode = 0;
        rc = shlosilo_request_entropy_acquire_ffi(source, attempt_id, entropy_ws,
                                                  entropy_need, &entropy);
        if (rc != 0 || entropy == NULL || state.calls != 2u) {
            printf("FAIL: source retry/acquire contract\n");
            return 11;
        }
        rc = shlosilo_request_entropy_close_ffi(&entropy);
        if (rc != 0 || entropy != NULL) {
            printf("FAIL: request-entropy close must clear the slot\n");
            return 12;
        }
        rc = shlosilo_entropy_source_close_ffi(&source);
        if (rc != 0 || source != NULL) {
            printf("FAIL: source close must clear the slot\n");
            return 13;
        }
        free(source_ws);
        free(entropy_ws);
    }

    /* All-zero callback output is unhealthy (-42), still exactly one call. */
    {
        unsigned source_need = shlosilo_entropy_source_ws_len();
        unsigned entropy_need = shlosilo_request_entropy_ws_len();
        uint8_t *source_ws = (uint8_t *)calloc(1u, source_need);
        uint8_t *entropy_ws = (uint8_t *)calloc(1u, entropy_need);
        ShlosiloEntropySource *source = NULL;
        ShlosiloRequestEntropy *entropy = NULL;
        FillState state = {0u, 2};
        rc = shlosilo_entropy_source_open_ffi(source_ws, source_need, test_fill, &state, &source);
        rc |= shlosilo_request_entropy_acquire_ffi(source, attempt_id, entropy_ws,
                                                   entropy_need, &entropy);
        if (rc != -42 || entropy != NULL || state.calls != 1u) {
            printf("FAIL: all-zero entropy contract rc=%d calls=%u\n", rc, state.calls);
            return 14;
        }
        (void)shlosilo_entropy_source_close_ffi(&source);
        free(source_ws);
        free(entropy_ws);
    }

    /* Review/attempt query and prepare error shapes. */
    {
        unsigned attempt_need = shlosilo_attempt_ws_len();
        uint8_t *attempt_ws = (uint8_t *)calloc(1u, attempt_need);
        ShlosiloPreparedAttempt *attempt = NULL;
        uint8_t id_out[32];
        memset(id_out, 0xa5, sizeof(id_out));
        if (attempt_ws == NULL) {
            return 15;
        }
        rc = shlosilo_review_entropy_requirement_ffi(NULL);
        if (rc != -43) {
            printf("FAIL: NULL review requirement rc=%d\n", rc);
            return 16;
        }
        rc = shlosilo_review_attempt_id_ffi(NULL, id_out);
        for (unsigned i = 0; i < 32u; i++) {
            if (id_out[i] != 0u) {
                printf("FAIL: review attempt-id failure must zero output\n");
                return 17;
            }
        }
        if (rc != -43) {
            printf("FAIL: NULL review attempt-id rc=%d\n", rc);
            return 18;
        }
        rc = shlosilo_attempt_prepare_ffi(NULL, NULL, attempt_ws, attempt_need, &attempt);
        if (rc != -43 || attempt != NULL) {
            printf("FAIL: prepare NULL review rc=%d\n", rc);
            return 19;
        }
        free(attempt_ws);
    }

    /* Prepared sign keeps the pure probe, -20 under-capacity, -49 output
     * policy, and -43 null-handle discriminator. */
    actual = 0u;
    rc = shlosilo_sign_prepared_ffi(NULL, NULL, 0u, NULL, 0u, &actual,
                                    NULL, 0u, NULL, 0u);
    if (rc != 0 || actual != sign_ws_need) {
        printf("FAIL: sign prepared pure probe rc=%d actual=%u need=%u\n",
               rc, actual, sign_ws_need);
        return 20;
    }
    raw_sign_ws = (uint8_t *)malloc((size_t)sign_ws_need + 15u);
    raw_out = (uint8_t *)malloc((size_t)out_cap + 15u);
    if (raw_sign_ws == NULL || raw_out == NULL) {
        return 21;
    }
    memset(raw_sign_ws, 0, (size_t)sign_ws_need + 15u);
    memset(raw_out, 0, (size_t)out_cap + 15u);
    sign_ws = (uint8_t *)(((uintptr_t)raw_sign_ws + 15u) & ~(uintptr_t)15u);
    out = (uint8_t *)(((uintptr_t)raw_out + 15u) & ~(uintptr_t)15u);
    {
        uint8_t small[8] = {0xa5u, 0xa5u, 0xa5u, 0xa5u, 0xa5u, 0xa5u, 0xa5u, 0xa5u};
        actual = 0u;
        rc = shlosilo_sign_prepared_ffi(NULL, NULL, 0u, small, sizeof(small), &actual,
                                        sign_ws, sign_ws_need, NULL, 0u);
        if (rc != -49) {
            printf("FAIL: sign output-policy rc=%d\n", rc);
            return 22;
        }
        for (unsigned i = 0; i < sizeof(small); i++) {
            if (small[i] != 0u) {
                printf("FAIL: output-policy failure must sanitize output\n");
                return 23;
            }
        }
    }
    actual = 0u;
    rc = shlosilo_sign_prepared_ffi(NULL, NULL, 0u, out, out_cap, &actual,
                                    sign_ws, sign_ws_need, NULL, 0u);
    if (rc != -43) {
        printf("FAIL: sign NULL attempt rc=%d\n", rc);
        return 24;
    }
    release_raw(raw_sign_ws);
    release_raw(raw_out);

    /* Prepared pairing null-session guard with otherwise valid ranges. */
    raw_pair_ws = (uint8_t *)malloc((size_t)pair_ws_need + 15u);
    raw_out = (uint8_t *)malloc((size_t)out_cap + 15u);
    if (raw_pair_ws == NULL || raw_out == NULL) {
        return 25;
    }
    memset(raw_pair_ws, 0, (size_t)pair_ws_need + 15u);
    memset(raw_out, 0, (size_t)out_cap + 15u);
    pair_ws = (uint8_t *)(((uintptr_t)raw_pair_ws + 15u) & ~(uintptr_t)15u);
    out = (uint8_t *)(((uintptr_t)raw_out + 15u) & ~(uintptr_t)15u);
    actual = 0u;
    ki_actual = 0u;
    rc = shlosilo_xmr_pairing_prepared_ffi(
        NULL, payload, sizeof(payload), session_id, 0u, attempt_id, NULL,
        out, out_cap, &actual, pair_ws, pair_ws_need, NULL, 0u, &ki_actual);
    if (rc != -2) {
        printf("FAIL: prepared pairing NULL session rc=%d\n", rc);
        return 26;
    }
    release_raw(raw_pair_ws);
    release_raw(raw_out);

    printf("PASS: pairing/source/prepared FFI probe, error, and callback contracts\n");
    return 0;
}
"""


def fail(msg: str) -> NoReturn:
    sys.exit(f"FAIL: {msg}")


def block(src: str, opener: str) -> str:
    """Extract a brace-balanced block from masked C."""
    try:
        start = src.index(opener)
    except ValueError as exc:
        raise AssertionError(f"opener not found: {opener!r}") from exc
    span = block_span(src, start)
    return src[span.start : span.end]


def static_checks() -> None:
    raw = PRODUCT_TASK.read_text(encoding="utf-8")
    src = mask_c(raw)
    comments_masked = mask_comments(raw)

    def require(needle: str, what: str, flags: int = 0) -> re.Match:
        # Literal-bearing dispatch checks use the comment-masked view: strings
        # are real C arguments, while comments still cannot impersonate code.
        view = comments_masked if '"' in needle else src
        match = re.search(needle, view, flags)
        if not match:
            fail(f"product_task.c lost the {what} wiring: /{needle}/")
        return match

    def require_literal(literal: str, what: str) -> None:
        if not raw_literal_present(raw, comments_masked, literal):
            fail(f"product_task.c lost the {what} literal: {literal!r}")

    print("static: pairing leg wiring in product_task.c")

    require_literal('strncasecmp(text, "ur:xmr-output", 13) == 0',
                    "single-frame xmr-output dispatch")
    require(
        r'strncmp\s*\(\s*g_ur_type\s*,\s*"xmr-output"\s*,\s*10\s*\)\s*==\s*0'
        r"[\s\S]{0,400}?pairing_run\s*\(\s*g_ur_payload\s*,\s*plen\s*\)",
        "multipart xmr-output -> pairing_run dispatch",
    )
    require(
        r"ur_single_decode\s*\(\s*text\s*,\s*&plen\s*\)\s*==\s*0\s*\)"
        r"[\s\S]{0,400}?pairing_run\s*\(\s*g_ur_payload\s*,\s*plen\s*\)",
        "single-frame xmr-output -> pairing_run dispatch",
    )

    pairing = function_body(src, "pairing_run")
    if not pairing:
        fail("pairing_run not found")
    guard = re.search(r"if\s*\(\s*g_key_session\s*==\s*NULL\s*\)", pairing)
    attempt_id = iter_calls(pairing, "shlosilo_pairing_attempt_id_ffi")
    source_open = iter_calls(pairing, "shlosilo_entropy_source_open_ffi")
    acquire = iter_calls(pairing, "shlosilo_request_entropy_acquire_ffi")
    source_close = iter_calls(pairing, "shlosilo_entropy_source_close_ffi")
    prepared = iter_calls(pairing, "shlosilo_xmr_pairing_prepared_ffi")
    if guard is None or len(attempt_id) != 1 or guard.start() > attempt_id[0].start:
        fail("pairing_run must check g_key_session BEFORE deriving the attempt id")
    if not (
        len(source_open) == 1
        and len(acquire) == 1
        and len(source_close) == 1
        and len(prepared) == 1
        and ordered([attempt_id[0], source_open[0], acquire[0], source_close[0], prepared[0]])
    ):
        fail("pairing_run must use attempt-id -> source open -> acquire -> close -> prepared pairing")
    if len(split_args(source_open[0].args)) != 5 or compact(split_args(source_open[0].args)[2]) != "product_trng_fill":
        fail("pairing_run source open must use product_trng_fill")
    if len(split_args(acquire[0].args)) != 5 or compact(split_args(acquire[0].args)[1]) != compact(split_args(attempt_id[0].args)[4]):
        fail("pairing_run entropy must be bound to the derived attempt id")
    if len(split_args(prepared[0].args)) != 16:
        fail("prepared pairing call shape drifted")
    if count_identifier(pairing, "k_sign_idx12") or count_identifier(pairing, "g_fixture_sign_ok"):
        fail("pairing_run must never touch the fixture key")
    if count_identifier(src, "shlosilo_xmr_pairing_ffi"):
        fail("legacy pairing FFI remains in product_task.c")
    if "keep scanning" not in raw:
        fail("pairing_run failures must prompt + keep scanning")
    print("  ok: pairing_run is session-gated and handle-backed with no fixture fallback")

    if 'sign_out_type_for("xmr-output")' not in raw:
        fail("pairing_run must map its output type via sign_out_type_for")
    mapper = block(src, "static void sign_out_type_for(const char *in_type)")
    if "shlosilo_ur_type_reply_ffi" not in mapper:
        fail("sign_out_type_for must delegate the reply mapping to forms' one type table")
    if "UiGotoPage(UI_PAGE_QR)" not in pairing or "g_pairing_qr = 1" not in pairing:
        fail("pairing_run must show the QR page flow-owned (g_pairing_qr = 1)")
    print("  ok: beat 2 shows the xmr-keyimage QR through the F3 carousel")

    whitelist = block(src, "static int ur_type_is_sign(const char *type)")
    if "shlosilo_ur_type_is_sign_ffi" not in whitelist:
        fail("ur_type_is_sign must delegate to forms' one type table")
    if src.count("ur_type_is_sign(g_ur_type)") < 2:
        fail("single-frame AND multipart dispatch must both gate through ur_type_is_sign")
    print("  ok: sign whitelist shared (single + multipart), xmr-keyimage stays out")

    hit = block(src, "static void scan_ur_hit(const char *text)")
    pairing_pos = hit.find("strncasecmp(text,")
    fixture_pos = hit.find("sign_run(text, NULL, NULL, 0)")
    if pairing_pos < 0 or fixture_pos >= 0:
        fail("scan_ur_hit lost pairing dispatch or retained the fixture sign path")
    gate_pos = hit.find("!ur_type_is_sign(g_ur_type)")
    sign_pos = hit.find("sign_run(NULL, g_ur_type, g_ur_payload, plen)")
    if gate_pos < 0 or sign_pos < 0 or gate_pos > sign_pos:
        fail("single-frame session sign must gate through ur_type_is_sign BEFORE sign_run")
    if len(iter_calls(hit, "sign_run")) != 2:
        fail("scan_ur_hit must contain exactly the two live-session typed sign dispatches")
    print("  ok: pairing dispatch is fixture-free; both live sign dispatches stay gated")

    gate = re.search(
        r"if\s*\(UiGetPage\(\)\s*!=\s*UI_PAGE_QR\)\s*\{[\s\S]*?g_pairing_qr\s*=\s*0;"
        r"[\s\S]*?\}\s*[\s\S]*?if\s*\(g_key_session\s*!=\s*NULL\s*&&\s*g_key_from_se\s*==\s*0\s*&&"
        r"\s*g_key_console\s*==\s*0\s*&&[\s\S]*?g_pairing_qr\s*!=\s*0\s*&&"
        r"\s*UiGetPage\(\)\s*==\s*UI_PAGE_QR[\s\S]*?\)\s*\{([\s\S]*?)\n\s*\}",
        src,
    )
    if not gate:
        fail("flow-exit gate lost the pairing-QR exemption / self-clear")
    if "key_session_close()" not in gate.group(1) or "seed_plate_wipe()" not in gate.group(1):
        fail("flow-exit teardown must still close the session and wipe the plate")
    print("  ok: gate exempts the pairing QR page (self-clearing), teardown intact")

    carousel = block(src, "static void carousel_leave(const char *why)")
    if "g_pairing_qr = 0" not in carousel:
        fail("carousel_leave must clear the flow-owned flag on every exit")
    if not re.search(r"if\s*\(pairing\)[\s\S]*?UiGotoPage\(UI_PAGE_SCAN\)", carousel):
        fail("pairing carousel must return to the SCAN page (session -> beat 3)")
    if "UiGotoPage(UI_PAGE_WELCOME)" not in carousel:
        fail("non-pairing carousel must still exit to welcome")
    print("  ok: beat 2 exit -> scan page (session survives); other exits -> welcome")

    sign = function_body(src, "sign_run")
    if not sign:
        fail("sign_run not found")
    if "shlosilo_ur_type_goes_to_qr_ffi" not in sign:
        fail("sign_run must ask forms which reply types go to QR")
    query = sign.find("shlosilo_ur_type_goes_to_qr_ffi")
    if sign.find("UiGotoPage(UI_PAGE_QR)", query) < 0:
        fail("sign_run must send wallet-scannable replies to QR")
    print("  ok: beat 4 shows wallet-scannable signed replies on the QR page")

    for literal in (
        '"scan with Cake"',
        '"key images ready"',
        '"computing key images"',
        '"pairing: output received"',
        '"keep scanning"',
    ):
        require_literal(literal, "beat copy")
    print("  ok: four-beat copy strings present")


def dynamic_checks() -> None:
    print("building host staticlib (shlosilo-host-sim, release)...")
    build = subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-p", "shlosilo-host-sim", "--release"],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    if build.returncode != 0:
        print(build.stdout, end="")
        print(build.stderr, end="", file=sys.stderr)
        fail(f"host staticlib build failed ({build.returncode})")

    nm = subprocess.run(["nm", str(LIB)], capture_output=True, text=True, check=True).stdout
    missing = [symbol for symbol in REQUIRED_SYMBOLS if f" T {symbol}" not in nm]
    if missing:
        fail("handle-chain symbols missing from libshlosilo.a: " + ", ".join(missing))

    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        harness_c = Path(tmp) / "pairing_flow_test.c"
        harness_bin = Path(tmp) / "pairing_flow_test"
        harness_c.write_text(HARNESS, encoding="utf-8")
        compile_result = subprocess.run(
            [
                "gcc",
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-DSHLOSILO_CHAIN_BTC",
                "-DSHLOSILO_CHAIN_ETH",
                "-DSHLOSILO_CHAIN_XMR",
                "-o",
                str(harness_bin),
                str(harness_c),
                "-I",
                str(REPO),
                "-L",
                str(REPO / "target/release"),
                "-lshlosilo",
                "-lpthread",
                "-ldl",
                "-lm",
            ],
            capture_output=True,
            text=True,
        )
        if compile_result.returncode != 0:
            print(compile_result.stdout, end="")
            print(compile_result.stderr, end="", file=sys.stderr)
            fail(f"C harness compile failed ({compile_result.returncode})")
        result = subprocess.run([str(harness_bin)], capture_output=True, text=True)
        print(result.stdout, end="")
        if result.stderr:
            print(result.stderr, end="", file=sys.stderr)
        if result.returncode != 0:
            fail(f"C harness failed ({result.returncode})")
    print("pairing flow regression PASS")


def main() -> None:
    static_checks()
    dynamic_checks()


if __name__ == "__main__":
    main()
