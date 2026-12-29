#!/usr/bin/env python3
"""ForgeBox product startup identity gate regression.

The real C helpers are extracted from product_task.c, compiled against
controllable FFI/UI stubs, and exercised for ABI, limits, chain-mask and
full-fingerprint behavior. Masked-C source pins prove the gate runs before
UI/session startup and that failure holds the product in a WDT-fed loop with
fixed diagnostic-free UI copy.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

from test_product_entropy import (
    count_identifier,
    function,
    function_body,
    iter_calls,
    mask_c,
    mask_comments,
    raw_function_body,
)

REPO = Path(__file__).resolve().parents[3]
DEFAULT_SOURCE = REPO / "flux/forgebox/src/tasks/product_task.c"
DEFAULT_BUILD = REPO / "flux/forgebox/build.sh"
DEFAULT_HOST_GATE = REPO / "scripts/check_forgebox_host_scripts.sh"

failures: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    tag = "ok  " if condition else "FAIL"
    print(f"  [{tag}] {name}" + (f" -- {detail}" if detail and not condition else ""))
    if not condition:
        failures.append(name)


def call_positions(code: str, name: str) -> list[int]:
    return [call.start for call in iter_calls(code, name)]


def dynamic_harness(raw_src: str) -> tuple[bool, str]:
    helpers = {
        "limits_profile_matches": raw_function_body(raw_src, "limits_profile_matches"),
        "product_identity_matches": raw_function_body(raw_src, "product_identity_matches"),
        "product_identity_hold": raw_function_body(raw_src, "product_identity_hold"),
    }
    missing = [name for name, body in helpers.items() if not body]
    if missing:
        return False, "missing helpers: " + ", ".join(missing)

    source = r"""
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SHLOSILO_CABI_VERSION_MAJOR 0
#define SHLOSILO_CABI_VERSION_MINOR 10
#define SHLOSILO_CABI_VERSION_PATCH 0
#define SHLOSILO_LIMITS_PROFILE "forgebox"
#define SHLOSILO_LIMITS_FINGERPRINT 0x1111222233334444ULL
#define SHLOSILO_BUILD_CHAIN_MASK 7u
#define SHLOSILO_BUILD_FINGERPRINT 0xdeadbeefcafebabeULL

static int g_abi_rc;
static uint64_t g_limits;
static unsigned g_chain_mask;
static unsigned g_fingerprint_calls;
static const char *g_hold_message;
static unsigned g_wdt_calls;
static unsigned g_delay_calls;
static jmp_buf g_hold_exit;

static int32_t shlosilo_cabi_check(uint16_t major, uint16_t minor, uint16_t patch)
{
    (void)major;
    (void)minor;
    (void)patch;
    return g_abi_rc;
}

static uint64_t shlosilo_limits_fingerprint(void)
{
    return g_limits;
}

static unsigned shlosilo_build_chain_mask_ffi(void)
{
    return g_chain_mask;
}

static uint64_t shlosilo_build_fingerprint_ffi(void)
{
    g_fingerprint_calls++;
    return 0;
}

static void UiSetLast(const char *message)
{
    g_hold_message = message;
}

static void WDT_ReloadCounter(void)
{
    g_wdt_calls++;
}

static void osDelay(uint32_t milliseconds)
{
    (void)milliseconds;
    g_delay_calls++;
    longjmp(g_hold_exit, 1);
}

static int limits_profile_matches(void)
""" + helpers["limits_profile_matches"] + r"""

static int product_identity_matches(void)
""" + helpers["product_identity_matches"] + r"""

static void product_identity_hold(void)
""" + helpers["product_identity_hold"] + r"""

static int expect_identity(const char *label, int abi_rc, uint64_t limits,
                           unsigned chain_mask, int expected)
{
    g_abi_rc = abi_rc;
    g_limits = limits;
    g_chain_mask = chain_mask;
    g_fingerprint_calls = 0u;
    if (product_identity_matches() != expected) {
        printf("FAIL: %s identity result expected %d got %d\n", label, expected,
               product_identity_matches());
        return 1;
    }
    if (g_fingerprint_calls != 0u) {
        printf("FAIL: %s consulted full BUILD_FINGERPRINT\n", label);
        return 1;
    }
    return 0;
}

int main(void)
{
    /* Keep controllable FFI probes linked without invoking forbidden ones. */
    (void)&shlosilo_cabi_check;
    (void)&shlosilo_build_chain_mask_ffi;
    (void)&shlosilo_build_fingerprint_ffi;
    if (expect_identity("matching", 0, SHLOSILO_LIMITS_FINGERPRINT,
                        SHLOSILO_BUILD_CHAIN_MASK, 1) != 0) {
        return 1;
    }
    if (expect_identity("abi-mismatch", -1, SHLOSILO_LIMITS_FINGERPRINT,
                        SHLOSILO_BUILD_CHAIN_MASK, 0) != 0) {
        return 2;
    }
    if (expect_identity("limits-mismatch", 0, SHLOSILO_LIMITS_FINGERPRINT ^ 1u,
                        SHLOSILO_BUILD_CHAIN_MASK, 0) != 0) {
        return 3;
    }
    if (expect_identity("chain-mask-mismatch", 0, SHLOSILO_LIMITS_FINGERPRINT,
                        SHLOSILO_BUILD_CHAIN_MASK ^ 1u, 0) != 0) {
        return 4;
    }

    g_hold_message = NULL;
    g_wdt_calls = 0u;
    g_delay_calls = 0u;
    if (setjmp(g_hold_exit) == 0) {
        product_identity_hold();
        printf("FAIL: identity hold returned\n");
        return 5;
    }
    if (g_hold_message == NULL ||
        strcmp(g_hold_message, "build identity mismatch - rebuild") != 0) {
        printf("FAIL: identity hold UI copy is not the approved fixed message\n");
        return 6;
    }
    if (g_wdt_calls != 1u || g_delay_calls != 1u) {
        printf("FAIL: identity hold did not feed WDT before delay\n");
        return 7;
    }

    printf("PASS: real product identity helpers matching/abi/limits/chain/hold\n");
    return 0;
}
"""
    with tempfile.TemporaryDirectory(prefix="shlosilo-product-identity-") as tmp:
        c_path = Path(tmp) / "identity_harness.c"
        binary = Path(tmp) / "identity_harness"
        c_path.write_text(source)
        build = subprocess.run(
            ["cc", "-std=c99", "-Wall", "-Wextra", "-Werror", str(c_path), "-o", str(binary)],
            text=True,
            capture_output=True,
        )
        if build.returncode != 0:
            return False, "compile failed:\n" + build.stdout + build.stderr
        run = subprocess.run([str(binary)], text=True, capture_output=True)
        return run.returncode == 0, run.stdout + run.stderr


def main() -> int:
    source = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_SOURCE
    build_script = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else DEFAULT_BUILD
    print(f"== ForgeBox product startup identity ({source})")
    if not source.is_file():
        print(f"FAIL: source not found: {source}")
        return 1

    raw_src = source.read_text(encoding="utf-8")
    code = mask_c(raw_src)
    comments = mask_comments(raw_src)

    check(
        "explicit shlosilo_build_identity.h include",
        re.search(r'^\s*#\s*include\s+"shlosilo_build_identity\.h"', comments, re.M)
        is not None,
    )
    check("product_identity_matches helper exists", function(code, "product_identity_matches") is not None)
    check("product_identity_hold helper exists", function(code, "product_identity_hold") is not None)

    identity = function_body(code, "product_identity_matches")
    hold = function_body(code, "product_identity_hold")
    task = function_body(code, "ProductTask")

    check("identity gate checks ABI exactly once", len(iter_calls(identity, "shlosilo_cabi_check")) == 1)
    check("identity gate checks limits exactly once", len(iter_calls(identity, "limits_profile_matches")) == 1)
    check("identity gate checks chain mask exactly once", len(iter_calls(identity, "shlosilo_build_chain_mask_ffi")) == 1)
    check(
        "full BUILD_FINGERPRINT is absent from product runtime",
        count_identifier(code, "shlosilo_build_fingerprint_ffi") == 0
        and count_identifier(code, "SHLOSILO_BUILD_FINGERPRINT") == 0,
    )

    identity_positions = call_positions(task, "product_identity_matches")
    hold_positions = call_positions(task, "product_identity_hold")
    check("ProductTask calls identity gate exactly once", len(identity_positions) == 1)
    check("ProductTask calls identity hold exactly once", len(hold_positions) == 1)
    ordered_names = (
        "product_identity_matches",
        "product_identity_hold",
        "fault_record_peek",
        "shlosilo_crash_phase_set_hook",
        "ExtInterruptInit",
        "UiInit",
    )
    positions: list[int] = []
    for name in ordered_names:
        found = call_positions(task, name)
        check(f"ProductTask ordering anchor exists: {name}", len(found) == 1)
        if len(found) == 1:
            positions.append(found[0])
    check(
        "identity gate and hold precede crash/UI startup",
        len(positions) == len(ordered_names)
        and all(left < right for left, right in zip(positions, positions[1:])),
    )

    raw_hold = raw_function_body(raw_src, "product_identity_hold")
    check(
        "identity hold uses fixed diagnostic-free UI copy",
        '"build identity mismatch - rebuild"' in raw_hold,
    )
    check("identity hold feeds WDT", len(iter_calls(hold, "WDT_ReloadCounter")) == 1)
    check("identity hold delays in a loop", len(iter_calls(hold, "osDelay")) == 1)
    check("identity hold never returns", "for(;;)" in re.sub(r"\s+", "", hold))
    check("identity hold prints no internal diagnostics", len(iter_calls(hold, "printf")) == 0)

    build_text = build_script.read_text(encoding="utf-8") if build_script.is_file() else ""
    check(
        "probe flavor receives shlosilo_limits.h",
        re.search(
            r'cp\s+"\$APP_ROOT/shlosilo/shlosilo_limits\.h"\s+"\$SHLOSILO_DIR/shlosilo_limits\.h"',
            build_text,
        )
        is not None,
    )
    check(
        "probe flavor receives shlosilo_build_identity.h",
        re.search(
            r'cp\s+"\$APP_ROOT/shlosilo/shlosilo_build_identity\.h"\s+"\$SHLOSILO_DIR/shlosilo_build_identity\.h"',
            build_text,
        )
        is not None,
    )
    host_gate = DEFAULT_HOST_GATE.read_text(encoding="utf-8")
    check("ForgeBox host gate runs test_product_identity.py", "test_product_identity.py" in host_gate)

    dynamic_ok, dynamic_output = dynamic_harness(raw_src)
    print(dynamic_output.rstrip())
    check("real identity helper dynamic harness", dynamic_ok)

    print()
    if failures:
        print(f"FAIL: {len(failures)} product identity pin(s) broken: {', '.join(failures)}")
        return 1
    print("PASS: ForgeBox product startup identity contract holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
