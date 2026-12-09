#!/usr/bin/env python3
"""Host regression for the T5 Cake pairing leg in the product flow.

Why this exists: the four-beat cold-sign flow lives entirely in
product_task.c (firmware C) -- beat 1 dispatch (xmr-output), beat 2 QR show
(xmr-keyimage), the flow-exit gate exemption that keeps the plate session
alive across the QR page, and the beat-2->3 return to the scan page. None of
that is exercised by the Rust test suite, and a wiring slip (gate kills the
session on the QR page / pairing falls into the fixture sign path / wrong
output type) compiles clean and only misbehaves on device.

This test closes the gap in two halves:
  1. STATIC -- pins the source-level wiring contract of product_task.c:
     dispatch, no-fixture pairing leg, gate exemption + self-clear, carousel
     leave routing (session survives beat 2->3, real exit still tears down),
     output type mapping, and the beat copy strings.
  2. DYNAMIC -- builds the real host staticlib and a C harness that calls
     shlosilo_xmr_pairing_ffi at the SAME call shape product_task.c uses
     (probe first, then the buffer/error contracts the firmware relies on).

Run: python3 flux/forgebox/scripts/test_pairing_flow.py
"""

import re
import subprocess
import sys
from pathlib import Path
from typing import NoReturn

REPO = Path(__file__).resolve().parents[3]
PRODUCT_TASK = REPO / "flux/forgebox/src/tasks/product_task.c"
LIB = REPO / "target/release/libshlosilo.a"

# The C harness: probe contract + error paths at the firmware's call shape.
# (A full golden pairing run needs a live KeySession + a real xmr-output
# container -- both are Rust-side test surfaces, pinned by
# tests/xmr_pairing_zero_alloc.rs / tests/xmr_keystone_cross_validation.rs.
# The C-side contract is what this harness can reach.)
HARNESS = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shlosilo.h"

int main(void)
{
    unsigned int ws_need = 0, actual = 0;
    uint8_t *ws_raw, *ws;
    int rc;

    /* (1) PURE PROBE: ws == NULL reports the workspace requirement and
     * touches nothing -- this is exactly how pairing_run gets ws_need. */
    rc = shlosilo_xmr_pairing_ffi(NULL, NULL, 0, NULL, 0,
                                  NULL, 0, &ws_need, NULL, 0, NULL, 0, NULL);
    printf("probe: rc=%d ws_need=%u\n", rc, ws_need);
    if (rc != 0 || ws_need == 0) {
        printf("FAIL: pure probe must return 0 with a positive requirement\n");
        return 1;
    }

    /* (2) under-capacity ws is refused BEFORE execution and reports the
     * requirement through actual_len (the firmware re-probes on this). */
    {
        static uint8_t small[64];
        actual = 0;
        rc = shlosilo_xmr_pairing_ffi(NULL, NULL, 0, NULL, 0,
                                      NULL, 0, &actual, small, sizeof(small), NULL, 0, NULL);
        printf("under-cap: rc=%d actual=%u (expect negative, actual==%u)\n",
               rc, actual, ws_need);
        if (rc >= 0 || actual != ws_need) {
            printf("FAIL: under-capacity ws must fail and report the requirement\n");
            return 2;
        }
    }

    /* (3) u128-aligned ws base at the requirement size, NULL session: the
     * null-pointer guard (firmware pairing_run checks g_key_session first;
     * this pins the FFI side refuses too -- a keyless device cannot answer). */
    ws_raw = (uint8_t *)malloc(ws_need + 15u);
    if (ws_raw == NULL) {
        printf("FAIL: cannot allocate %u B workspace\n", ws_need);
        return 3;
    }
    ws = (uint8_t *)(((uintptr_t)ws_raw + 15u) & ~(uintptr_t)15u);
    actual = 0;
    rc = shlosilo_xmr_pairing_ffi(NULL, NULL, 0, NULL, 0,
                                  NULL, 0, &actual, ws, ws_need, NULL, 0, NULL);
    printf("null session: rc=%d (expect negative)\n", rc);
    if (rc >= 0) {
        printf("FAIL: NULL session must be refused (no key, no answer)\n");
        free(ws_raw);
        return 4;
    }
    free(ws_raw);

    printf("PASS: pairing FFI probe/contract at the firmware call shape\n");
    return 0;
}
"""


def fail(msg: str) -> NoReturn:
    sys.exit(f"FAIL: {msg}")


def block(src: str, opener: str) -> str:
    """Extract the brace-balanced block that starts at `opener`."""
    i = src.index(opener)
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[i : j + 1]
    raise AssertionError(f"unbalanced block after {opener!r}")


def static_checks() -> None:
    src = PRODUCT_TASK.read_text(encoding="utf-8")

    def require(needle: str, what: str, flags: int = 0) -> re.Match:
        m = re.search(needle, src, flags)
        if not m:
            fail(f"product_task.c lost the {what} wiring: /{needle}/")
        return m

    print("static: pairing leg wiring in product_task.c")

    # -- beat 1 dispatch: BOTH UR shapes reach pairing_run -----------------
    # G2: 13-char prefix so the slash-less `ur:xmr-output` form is covered
    # too -- it must never reach the fixture sign path.
    require(r'strncasecmp\(text, "ur:xmr-output", 13\) == 0',
            "single-frame xmr-output dispatch (incl. slash-less form)")
    require(r'strncmp\(g_ur_type, "xmr-output", 10\) == 0[\s\S]{0,400}?pairing_run\(g_ur_payload, plen\)',
            "multipart xmr-output -> pairing_run dispatch")
    require(r'ur_single_decode\(text, &plen\) == 0\)[\s\S]{0,400}?pairing_run\(g_ur_payload, plen\)',
            "single-frame xmr-output -> pairing_run dispatch")

    # -- pairing leg: session-gated, NO fixture fallback -------------------
    pm = re.search(r"static void pairing_run\(const uint8_t \*payload, unsigned plen\)\n\{([\s\S]*?)\n\}", src)
    if not pm:
        fail("pairing_run not found")
    body = pm.group(1)
    guard = body.find("g_key_session == NULL")
    call = body.find("shlosilo_xmr_pairing_ffi(")
    if guard < 0 or call < 0 or guard > call:
        fail("pairing_run must check g_key_session BEFORE the FFI call")
    if "k_sign_idx12" in body:
        fail("pairing_run must never touch the fixture key (no fixture fallback)")
    if "keep scanning" not in body:
        fail("pairing_run failures must prompt + keep scanning")
    if "shlosilo_xmr_pairing_ffi(g_key_session, NULL, 0, NULL, 0" not in body:
        fail("pairing_run must take the ws requirement from the pure probe")
    print("  ok: pairing_run is session-gated with no fixture fallback")

    # -- beat 2 show: xmr-keyimage container on the F3 carousel ------------
    if 'sign_out_type_for("xmr-output")' not in body:
        fail("pairing_run must map its output type via sign_out_type_for")
    mapper = block(src, "static void sign_out_type_for(const char *in_type)")
    if "shlosilo_ur_type_reply_ffi" not in mapper:
        fail("sign_out_type_for must delegate the reply mapping to forms' one type table")
    if "UiGotoPage(UI_PAGE_QR)" not in body or "g_pairing_qr = 1" not in body:
        fail("pairing_run must show the QR page flow-owned (g_pairing_qr = 1)")
    print("  ok: beat 2 shows the xmr-keyimage QR through the F3 carousel")

    # -- non-sign types stay prompt + keep scanning (single + multipart) ----
    # The whitelist itself lives in forms' one type table; C only marshals the
    # query. Both dispatch legs must call this shared wrapper.
    wl = block(src, "static int ur_type_is_sign(const char *type)")
    if "shlosilo_ur_type_is_sign_ffi" not in wl:
        fail("ur_type_is_sign must delegate to forms' one type table")
    if src.count("ur_type_is_sign(g_ur_type)") < 2:
        fail("single-frame AND multipart dispatch must both gate through ur_type_is_sign")
    print("  ok: sign whitelist shared (single + multipart), xmr-keyimage stays out")

    # -- dispatch ORDER: pairing leg BEFORE the fixture path ---------------
    # N2: a bare/odd xmr-output must never fall through to the fixture sign
    # path (no fixture fallback on the pairing leg) -- pin the order, not
    # just the presence, so a re-shuffle cannot re-open the leak.
    sm = re.search(r"static void scan_ur_hit\(const char \*text\)\n\{([\s\S]*?)\n\}", src)
    if not sm:
        fail("scan_ur_hit not found")
    sbody = sm.group(1)
    ppos = sbody.find('strncasecmp(text, "ur:xmr-output", 13)')
    fpos = sbody.find("sign_run(text, NULL, NULL, 0)")
    if ppos < 0 or fpos < 0:
        fail("scan_ur_hit lost the pairing dispatch or the fixture sign path")
    if ppos > fpos:
        fail("pairing dispatch must run BEFORE the fixture path (no fixture leak)")
    gpos = sbody.find("!ur_type_is_sign(g_ur_type)")
    spos = sbody.find("sign_run(NULL, g_ur_type, g_ur_payload, plen)")
    if gpos < 0 or spos < 0 or gpos > spos:
        fail("single-frame session sign must gate through ur_type_is_sign BEFORE sign_run")
    print("  ok: pairing dispatch precedes the fixture path; single-frame sign gated")

    # -- the page gate: exemption + self-clear + teardown intact -----------
    gate = re.search(
        r"if \(UiGetPage\(\) != UI_PAGE_QR\) \{[\s\S]*?g_pairing_qr = 0;[\s\S]*?\}"
        r"[\s\S]*?if \(g_key_session != NULL && g_key_from_se == 0 && g_key_console == 0 &&"
        r"[\s\S]*?g_pairing_qr != 0 && UiGetPage\(\) == UI_PAGE_QR[\s\S]*?\)\s*\{"
        r"([\s\S]*?)\n            \}", src)
    if not gate:
        fail("flow-exit gate lost the pairing-QR exemption / self-clear")
    teardown = gate.group(1)
    if "key_session_close()" not in teardown or "seed_plate_wipe()" not in teardown:
        fail("flow-exit teardown must still close the session and wipe the plate")
    print("  ok: gate exempts the pairing QR page (self-clearing), teardown intact")

    # -- beat 2->3: carousel leave routes back to scanning -----------------
    cl = re.search(r"static void carousel_leave\(const char \*why\)\n\{([\s\S]*?)\n\}", src)
    if not cl:
        fail("carousel_leave not found")
    cbody = cl.group(1)
    if "g_pairing_qr = 0" not in cbody:
        fail("carousel_leave must clear the flow-owned flag on every exit")
    if not re.search(r"pairing\s*\)[\s\S]*?UiGotoPage\(UI_PAGE_SCAN\)", cbody):
        fail("pairing carousel must return to the SCAN page (session -> beat 3)")
    if "UiGotoPage(UI_PAGE_WELCOME)" not in cbody:
        fail("non-pairing carousel must still exit to welcome (real exit)")
    print("  ok: beat 2 exit -> scan page (session survives); other exits -> welcome")

    # -- beat 4: wallet-scannable replies go straight to the QR page --------
    sr = re.search(r"static void sign_run\(const char \*uri, const char \*type,[\s\S]*?\n\}", src)
    if not sr:
        fail("sign_run not found")
    if "shlosilo_ur_type_goes_to_qr_ffi" not in sr.group(0):
        fail("sign_run must ask forms which reply types go to QR")
    qr_query = sr.group(0).find("shlosilo_ur_type_goes_to_qr_ffi")
    qr_page = sr.group(0).find("UiGotoPage(UI_PAGE_QR)", qr_query)
    if qr_page < 0:
        fail("sign_run must send wallet-scannable replies (including xmr-txsigned) to QR")
    print("  ok: beat 4 shows wallet-scannable signed replies on the QR page")

    # -- beat copy strings in the image ------------------------------------
    for s in ("scan with Cake", "key images ready", "computing key images",
              "pairing: output received", "keep scanning"):
        if s not in src:
            fail(f"beat copy string missing: {s!r}")
    print("  ok: four-beat copy strings present")


def dynamic_checks() -> None:
    print("building host staticlib (shlosilo-host-sim, release)...")
    subprocess.run(["cargo", "build", "-p", "shlosilo-host-sim", "--release"],
                   cwd=REPO, check=True, capture_output=True)

    nm = subprocess.run(["nm", str(LIB)], capture_output=True, text=True, check=True).stdout
    if " T shlosilo_xmr_pairing_ffi" not in nm:
        fail("shlosilo_xmr_pairing_ffi missing from libshlosilo.a (keep table stale?)")

    harness_c = Path("/tmp/pairing_flow_test.c")
    harness_bin = Path("/tmp/pairing_flow_test")
    harness_c.write_text(HARNESS, encoding="utf-8")
    subprocess.run(
        ["gcc", "-O2", "-Wall", "-Wextra",
         "-DSHLOSILO_CHAIN_BTC", "-DSHLOSILO_CHAIN_ETH", "-DSHLOSILO_CHAIN_XMR",
         "-o", str(harness_bin), str(harness_c),
         "-I", str(REPO / "flux/forgebox/shlosilo"),
         "-L", str(REPO / "target/release"), "-lshlosilo",
         "-lpthread", "-ldl", "-lm"],
        check=True)

    out = subprocess.run([str(harness_bin)], capture_output=True, text=True)
    print(out.stdout, end="")
    if out.returncode != 0:
        print(out.stderr, end="", file=sys.stderr)
        sys.exit(out.returncode)
    print("pairing flow regression PASS")


def main() -> None:
    static_checks()
    dynamic_checks()


if __name__ == "__main__":
    main()
