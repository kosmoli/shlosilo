#!/usr/bin/env python3
"""Host regression for ForgeBox carousel and handle-chain FFI linkage.

Two independent host checks run against the real POSIX staticlib:

  1. CAROUSEL -- cross-check firmware CAROUSEL_FRAME_MAX against the FFI frame
     minimum, then run begin -> cyclic frames -> decoder -> payload equality at
     the firmware buffer size. One full cycle must suffice.
  2. HANDLE CHAIN -- require the new review/source/request-entropy/attempt/sign
     and pairing symbols to be linked, then exercise their frozen probe/error
     call shapes. This catches a stale host keep table before firmware callers
     start using the new ABI.

Run: python3 flux/forgebox/scripts/test_carousel_ffi.py
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

from test_product_entropy import count_identifier, has_call, mask_c

REPO = Path(__file__).resolve().parents[3]
PRODUCT_TASK = REPO / "flux/forgebox/src/tasks/product_task.c"
C_ABI = REPO / "forms/ffi/c_abi.rs"
LIB = REPO / "target/release/libshlosilo.a"

CAROUSEL_SYMBOLS = (
    "shlosilo_ur_encode_begin",
    "shlosilo_ur_encode_next_cyclic",
    "shlosilo_ur_decode_new",
    "shlosilo_ur_decode_payload",
)
HANDLE_SYMBOLS = (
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
    "shlosilo_pairing_attempt_id_ffi",
    "shlosilo_xmr_pairing_prepared_ffi",
)

CAROUSEL_HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shlosilo.h"
#include "demo_payload.h"

#ifndef CAROUSEL_FRAME_MAX
#error "CAROUSEL_FRAME_MAX must be defined (pass -DCAROUSEL_FRAME_MAX=<firmware value>)"
#endif

static uint8_t g_frame[CAROUSEL_FRAME_MAX];
static uint8_t g_out[8192];

/* ur:<type>/<seq>-<count>/<body> -> count */
static int frame_count_of(const char *frame)
{
    const char *p = strchr(frame, '/');
    if (p == NULL) {
        return -1;
    }
    p = strchr(p + 1, '-');
    if (p == NULL) {
        return -1;
    }
    return atoi(p + 1);
}

int main(void)
{
    struct UrMultipartEncoder *enc;
    struct UrMultipartDecoder *dec;
    unsigned int flen = 0, enc_ws_len = 0, dec_ws_len = 0;
    int rc, i, count = -1, fed = 0, maxlen = 0;
    uint8_t *enc_ws, *dec_ws;

    printf("firmware frame buffer: %d bytes; payload: %d bytes (%s)\n",
           CAROUSEL_FRAME_MAX, DEMO_PAYLOAD_LEN, DEMO_PAYLOAD_TYPE);

    enc_ws_len = shlosilo_ur_encode_ws_len();
    dec_ws_len = shlosilo_ur_decode_ws_len();
    enc_ws = (uint8_t *)malloc(enc_ws_len);
    dec_ws = (uint8_t *)malloc(dec_ws_len);
    if (enc_ws == NULL || dec_ws == NULL) {
        printf("FAIL: cannot allocate encoder/decoder workspaces\n");
        return 1;
    }
    enc = shlosilo_ur_encode_begin(DEMO_PAYLOAD_TYPE, g_demo_payload,
                                   DEMO_PAYLOAD_LEN, 200, enc_ws, enc_ws_len);
    if (enc == NULL) {
        printf("FAIL: encode_begin returned NULL\n");
        return 1;
    }

    /* Contract probe: a sub-minimum buffer must be rejected before a frame is
     * produced -- this is the exact device failure the firmware hit. */
    {
        static uint8_t small[512];
        unsigned int slen = 0;
        rc = shlosilo_ur_encode_next_cyclic(enc, small, sizeof(small), &slen);
        printf("probe: next_cyclic(512B) rc=%d (expect negative; frames must not be consumed)\n", rc);
        if (rc >= 0) {
            printf("FAIL: undersized carousel frame buffer was accepted\n");
            return 1;
        }
    }

    dec = shlosilo_ur_decode_new(dec_ws, dec_ws_len);
    if (dec == NULL) {
        printf("FAIL: decode_new returned NULL\n");
        return 1;
    }

    /* Round trip at the firmware's exact buffer size; guard well above any
     * plausible cycle count so a non-completing stream reports, not spins. */
    for (i = 0; i < 512 && !shlosilo_ur_decode_complete(dec); i++) {
        rc = shlosilo_ur_encode_next_cyclic(enc, g_frame, sizeof(g_frame), &flen);
        if (rc != 0) {
            printf("FAIL: next_cyclic rc=%d at frame %d\n", rc, i);
            return 2;
        }
        if (flen == 0 || flen + 1 > sizeof(g_frame)) {
            printf("FAIL: bad frame length %u\n", flen);
            return 2;
        }
        if (count < 0) {
            count = frame_count_of((const char *)g_frame);
            printf("frames per cycle: %d\n", count);
            if (count <= 0) {
                printf("FAIL: cannot parse frame count\n");
                return 2;
            }
        }
        if (i == 0 || i == count - 1) {
            printf("  frame %2d len=%3u: %.58s...\n", i, flen, g_frame);
        }
        if (flen > (unsigned int)maxlen) {
            maxlen = (int)flen;
        }
        rc = shlosilo_ur_decode_feed(dec, (const char *)g_frame, NULL);
        if (rc != 0) {
            printf("FAIL: decode_feed rc=%d\n", rc);
            return 2;
        }
        fed++;
    }

    if (!shlosilo_ur_decode_complete(dec)) {
        printf("FAIL: decoder not complete after %d frames (cycle=%d)\n", fed, count);
        return 3;
    }
    if (fed > count) {
        printf("FAIL: one cycle (%d frames) did not suffice; needed %d\n", count, fed);
        return 3;
    }

    {
        unsigned int olen = 0;
        rc = shlosilo_ur_decode_payload(dec, g_out, sizeof(g_out), &olen);
        if (rc != 0) {
            printf("FAIL: decode_payload rc=%d\n", rc);
            return 3;
        }
        if (olen != DEMO_PAYLOAD_LEN || memcmp(g_out, g_demo_payload, olen) != 0) {
            printf("FAIL: payload mismatch (%u vs %d bytes)\n", olen, DEMO_PAYLOAD_LEN);
            return 3;
        }
    }

    printf("PASS: %d frames (cycle %d), max frame len %d (< buffer %d), "
           "payload %d bytes byte-equal\n",
           fed, count, maxlen, CAROUSEL_FRAME_MAX, DEMO_PAYLOAD_LEN);

    shlosilo_ur_encode_free(enc);
    shlosilo_ur_decode_free(dec);
    free(enc_ws);
    free(dec_ws);
    return 0;
}
"""

HANDLE_HARNESS = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shlosilo.h"

typedef struct FillState {
    unsigned calls;
} FillState;

static int test_fill(uint8_t *out, unsigned len, void *ctx)
{
    FillState *state = (FillState *)ctx;
    state->calls++;
    if (len != 32u) {
        return -41;
    }
    for (unsigned i = 0; i < 32u; i++) {
        out[i] = (uint8_t)(0x80u + i);
    }
    return 0;
}

static uint8_t *aligned_zero(unsigned need)
{
    size_t size = ((size_t)need + 15u) & ~(size_t)15u;
    uint8_t *raw = (uint8_t *)aligned_alloc(16u, size);
    if (raw == NULL) {
        return NULL;
    }
    memset(raw, 0, size);
    return raw;
}

int main(void)
{
    unsigned source_need = shlosilo_entropy_source_ws_len();
    unsigned entropy_need = shlosilo_request_entropy_ws_len();
    unsigned attempt_need = shlosilo_attempt_ws_len();
    unsigned review_need = shlosilo_review_handle_ws_len("crypto-psbt");
    unsigned sign_need = shlosilo_sign_ws_len();
    unsigned out_cap = shlosilo_sign_output_cap_ffi();
    unsigned pair_need = 0, actual = 0, ki_actual = 0;
    uint8_t attempt_id[32];
    uint8_t session_id[32] = {0};
    uint8_t payload[2] = {1u, 2u};
    uint8_t *source_ws = aligned_zero(source_need);
    uint8_t *entropy_ws = aligned_zero(entropy_need);
    uint8_t *attempt_ws = aligned_zero(attempt_need);
    uint8_t *sign_ws = aligned_zero(sign_need);
    uint8_t *out = aligned_zero(out_cap);
    ShlosiloEntropySource *source = NULL;
    ShlosiloRequestEntropy *entropy = NULL;
    ShlosiloPreparedAttempt *attempt = NULL;
    ShlosiloReviewedRequest *reviewed = NULL;
    FillState state = {0u};
    int rc;

    if (source_ws == NULL || entropy_ws == NULL || attempt_ws == NULL ||
        sign_ws == NULL || out == NULL || review_need == 0u ||
        shlosilo_review_lines_cap_ffi() == 0u || out_cap == 0u) {
        printf("FAIL: handle capacity/allocation contract\n");
        return 1;
    }

    rc = shlosilo_pairing_attempt_id_ffi(payload, sizeof(payload), session_id, 0u, attempt_id);
    if (rc != 0) {
        printf("FAIL: pairing attempt-id query rc=%d\n", rc);
        return 2;
    }

    /* Source open is callback-free; acquire calls back exactly once. */
    rc = shlosilo_entropy_source_open_ffi(source_ws, source_need, test_fill, &state, &source);
    if (rc != 0 || source == NULL || state.calls != 0u) {
        printf("FAIL: source open/callback-free contract\n");
        return 3;
    }
    rc = shlosilo_request_entropy_acquire_ffi(source, attempt_id, entropy_ws,
                                              entropy_need, &entropy);
    if (rc != 0 || entropy == NULL || state.calls != 1u) {
        printf("FAIL: request-entropy acquire/callback-count contract\n");
        return 4;
    }
    rc = shlosilo_request_entropy_close_ffi(&entropy);
    rc |= shlosilo_entropy_source_close_ffi(&source);
    if (rc != 0 || entropy != NULL || source != NULL) {
        printf("FAIL: source/entropy close slot contract\n");
        return 5;
    }

    /* Prepared sign: pure probe, -20 under-capacity, -49 output policy, and
     * -43 for a null opaque handle. */
    actual = 0u;
    rc = shlosilo_sign_prepared_ffi(NULL, NULL, 0u, NULL, 0u, &actual,
                                    NULL, 0u, NULL, 0u);
    if (rc != 0 || actual != sign_need) {
        printf("FAIL: sign pure probe rc=%d actual=%u need=%u\n", rc, actual, sign_need);
        return 6;
    }
    {
        uint8_t small[64] = {0};
        actual = 0u;
        rc = shlosilo_sign_prepared_ffi(NULL, NULL, 0u, NULL, 0u, &actual,
                                        small, sizeof(small), NULL, 0u);
        if (rc != -20 || actual != sign_need) {
            printf("FAIL: sign under-capacity rc=%d actual=%u\n", rc, actual);
            return 7;
        }
    }
    {
        uint8_t small[8] = {0xa5u, 0xa5u, 0xa5u, 0xa5u, 0xa5u, 0xa5u, 0xa5u, 0xa5u};
        rc = shlosilo_sign_prepared_ffi(NULL, NULL, 0u, small, sizeof(small), &actual,
                                        sign_ws, sign_need, NULL, 0u);
        if (rc != -49) {
            printf("FAIL: sign output policy rc=%d\n", rc);
            return 8;
        }
        for (unsigned i = 0; i < sizeof(small); i++) {
            if (small[i] != 0u) {
                printf("FAIL: sign output-policy failure did not sanitize output\n");
                return 9;
            }
        }
    }
    rc = shlosilo_sign_prepared_ffi(NULL, NULL, 0u, out, out_cap, &actual,
                                    sign_ws, sign_need, NULL, 0u);
    if (rc != -43) {
        printf("FAIL: sign null attempt rc=%d\n", rc);
        return 10;
    }

    /* Prepared pairing keeps the same pure-probe/under-capacity convention. */
    rc = shlosilo_xmr_pairing_prepared_ffi(
        NULL, NULL, 0u, NULL, 0u, NULL, NULL, NULL, 0u,
        &pair_need, NULL, 0u, NULL, 0u, &ki_actual);
    if (rc != 0 || pair_need == 0u) {
        printf("FAIL: pairing pure probe rc=%d need=%u\n", rc, pair_need);
        return 11;
    }
    {
        uint8_t small[64] = {0};
        actual = 0u;
        rc = shlosilo_xmr_pairing_prepared_ffi(
            NULL, NULL, 0u, NULL, 0u, NULL, NULL, NULL, 0u,
            &actual, small, sizeof(small), NULL, 0u, &ki_actual);
        if (rc != -20 || actual != pair_need) {
            printf("FAIL: pairing under-capacity rc=%d actual=%u\n", rc, actual);
            return 12;
        }
    }

    /* Review/attempt null and out-param contracts. */
    {
        unsigned used = 0, count = 0, flags = 0, in_out = 0;
        uint64_t break_mask = 0;
        uint8_t id_out[32];
        memset(id_out, 0xa5, sizeof(id_out));
        rc = shlosilo_review_open_ffi(NULL, NULL, 0u, NULL, NULL, 0u,
                                      NULL, 0u, NULL, 0u, &used, &count,
                                      &flags, &in_out, &break_mask, &reviewed);
        if (rc != -2 || reviewed != NULL) {
            printf("FAIL: review_open null ordinary argument rc=%d\n", rc);
            return 13;
        }
        rc = shlosilo_review_entropy_requirement_ffi(NULL);
        if (rc != -43) {
            printf("FAIL: review requirement null handle rc=%d\n", rc);
            return 14;
        }
        rc = shlosilo_review_attempt_id_ffi(NULL, id_out);
        for (unsigned i = 0; i < sizeof(id_out); i++) {
            if (id_out[i] != 0u) {
                printf("FAIL: review attempt-id null handle did not zero output\n");
                return 15;
            }
        }
        if (rc != -43) {
            printf("FAIL: review attempt-id null handle rc=%d\n", rc);
            return 16;
        }
        rc = shlosilo_attempt_prepare_ffi(NULL, NULL, attempt_ws, attempt_need, &attempt);
        if (rc != -43 || attempt != NULL) {
            printf("FAIL: attempt prepare null review rc=%d\n", rc);
            return 17;
        }
    }

    rc = shlosilo_request_entropy_close_ffi(NULL);
    if (rc != -2) {
        printf("FAIL: entropy close null slot rc=%d\n", rc);
        return 18;
    }
    rc = shlosilo_attempt_close_ffi(NULL);
    if (rc != -2) {
        printf("FAIL: attempt close null slot rc=%d\n", rc);
        return 19;
    }

    printf("PASS: handle-chain linked symbols and frozen probe/error call shapes\n");
    return 0;
}
"""


def fail(message: str) -> NoReturn:
    sys.exit(f"FAIL: {message}")


def parse_c_define(path: Path, name: str) -> int:
    match = re.search(
        rf"#define\s+{name}\s+(\d+)", path.read_text(encoding="utf-8")
    )
    if not match:
        fail(f"cannot parse {name} from {path}")
    return int(match.group(1))


def parse_rust_const(path: Path, name: str) -> int:
    match = re.search(
        rf"const\s+{name}\s*:\s*usize\s*=\s*(\d+)", path.read_text(encoding="utf-8")
    )
    if not match:
        fail(f"cannot parse {name} from {path}")
    return int(match.group(1))


def build_host() -> None:
    print("building host staticlib (shlosilo-host-sim, release)...")
    result = subprocess.run(
        ["cargo", "build", "--offline", "--locked", "-p", "shlosilo-host-sim", "--release"],
        cwd=REPO,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(result.stdout, end="")
        print(result.stderr, end="", file=sys.stderr)
        fail(f"host staticlib build failed ({result.returncode})")


def require_symbols(symbols: tuple[str, ...]) -> None:
    nm = subprocess.run(
        ["nm", str(LIB)], capture_output=True, text=True, check=True
    ).stdout
    missing = [symbol for symbol in symbols if f" T {symbol}" not in nm]
    if missing:
        fail("symbols missing from libshlosilo.a: " + ", ".join(missing))


def compile_and_run(tmp: Path, name: str, source: str, defines: tuple[str, ...] = ()) -> None:
    harness_c = tmp / f"{name}.c"
    harness_bin = tmp / name
    harness_c.write_text(source, encoding="utf-8")
    command = [
        "gcc",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        *defines,
        "-o",
        str(harness_bin),
        str(harness_c),
        "-I",
        str(REPO),
        "-I",
        str(REPO / "flux/forgebox/src"),
        "-L",
        str(REPO / "target/release"),
        "-lshlosilo",
        "-lpthread",
        "-ldl",
        "-lm",
    ]
    compiled = subprocess.run(command, capture_output=True, text=True)
    if compiled.returncode != 0:
        print(compiled.stdout, end="")
        print(compiled.stderr, end="", file=sys.stderr)
        fail(f"{name} C harness compile failed ({compiled.returncode})")
    result = subprocess.run([str(harness_bin)], capture_output=True, text=True)
    print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    if result.returncode != 0:
        fail(f"{name} C harness failed ({result.returncode})")


def main() -> None:
    fw_buf = parse_c_define(PRODUCT_TASK, "CAROUSEL_FRAME_MAX")
    ffi_min = parse_rust_const(C_ABI, "FRAME_BUF_MAX_LEN")
    print(f"static check: firmware buffer {fw_buf} B vs FFI minimum {ffi_min} B")
    if fw_buf < ffi_min:
        fail(
            f"firmware frame buffer ({fw_buf}) < FFI minimum ({ffi_min}) - "
            "the carousel will bounce with BufferTooSmall"
        )

    product_src = mask_c(PRODUCT_TASK.read_text(encoding="utf-8"))
    if count_identifier(product_src, "SIGN_OUT_MAX") != 0 or not has_call(
        product_src, "shlosilo_sign_output_cap_ffi"
    ):
        fail(
            "product signed-output carousel input is not sized by "
            "shlosilo_sign_output_cap_ffi (legacy SIGN_OUT_MAX remains)"
        )

    build_host()
    require_symbols(CAROUSEL_SYMBOLS + HANDLE_SYMBOLS)
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        tmp_path = Path(tmp)
        compile_and_run(
            tmp_path,
            "carousel_ffi_test",
            CAROUSEL_HARNESS,
            (f"-DCAROUSEL_FRAME_MAX={fw_buf}",),
        )
        compile_and_run(
            tmp_path,
            "handle_chain_ffi_test",
            HANDLE_HARNESS,
            (
                "-DSHLOSILO_CHAIN_BTC",
                "-DSHLOSILO_CHAIN_ETH",
                "-DSHLOSILO_CHAIN_XMR",
            ),
        )
    print(f"carousel/handle FFI regression PASS (firmware buffer {fw_buf} B)")


if __name__ == "__main__":
    main()
