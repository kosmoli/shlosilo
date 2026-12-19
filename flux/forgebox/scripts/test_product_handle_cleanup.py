#!/usr/bin/env python3
"""Execute the real ForgeBox post-FFI handle cleanup helpers.

The helper bodies are extracted from product_task.c with the existing masked-C
parser, compiled against close-counter stubs, and exercised across every
required RC plus live, empty, and null pointer slots. The stubs deliberately
return ERR_HANDLE_CONSUMED without clearing the slot so the harness proves the
production helper both tolerates that result and clears the caller's slot.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

from test_product_entropy import function, mask_c

REPO = Path(__file__).resolve().parents[3]
DEFAULT_SOURCE = REPO / "flux/forgebox/src/tasks/product_task.c"
HELPERS = ("sign_attempt_cleanup", "pairing_entropy_cleanup")

STUBS = r"""
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct ShlosiloPreparedAttempt {
    int unused;
} ShlosiloPreparedAttempt;

typedef struct ShlosiloRequestEntropy {
    int unused;
} ShlosiloRequestEntropy;

static unsigned g_attempt_close_calls;
static unsigned g_entropy_close_calls;
static ShlosiloPreparedAttempt **g_attempt_close_slot;
static ShlosiloRequestEntropy **g_entropy_close_slot;
static int g_close_result = -44; /* ERR_HANDLE_CONSUMED is harmless. */

static int shlosilo_attempt_close_ffi(ShlosiloPreparedAttempt **slot)
{
    g_attempt_close_calls++;
    g_attempt_close_slot = slot;
    return g_close_result;
}

static int shlosilo_request_entropy_close_ffi(ShlosiloRequestEntropy **slot)
{
    g_entropy_close_calls++;
    g_entropy_close_slot = slot;
    return g_close_result;
}
"""

HARNESS = r"""
static unsigned g_checks;

static int check_attempt(int rc, unsigned slot_mode)
{
    ShlosiloPreparedAttempt live_object = {0};
    ShlosiloPreparedAttempt *live = &live_object;
    ShlosiloPreparedAttempt *empty = NULL;
    ShlosiloPreparedAttempt **slot = NULL;
    unsigned expected;

    if (slot_mode == 1u) {
        slot = &live;
    } else if (slot_mode == 2u) {
        slot = &empty;
    }
    expected = (rc != 0 && slot != NULL && *slot != NULL) ? 1u : 0u;
    g_attempt_close_calls = 0u;
    g_attempt_close_slot = NULL;
    sign_attempt_cleanup(rc, slot);
    if (g_attempt_close_calls != expected) {
        printf("FAIL: sign cleanup rc=%d slot=%u close count expected %u got %u\n",
               rc, slot_mode, expected, g_attempt_close_calls);
        return 1;
    }
    g_checks++;
    if (g_attempt_close_calls != 0u) {
        if (g_attempt_close_slot != slot) {
            printf("FAIL: sign cleanup rc=%d slot=%u close received wrong slot pointer\n",
                   rc, slot_mode);
            return 1;
        }
        g_checks++;
    }
    if (slot != NULL && *slot != NULL) {
        printf("FAIL: sign cleanup rc=%d slot=%u did not clear the slot\n",
               rc, slot_mode);
        return 1;
    }
    g_checks++;
    return 0;
}

static int check_entropy(int rc, unsigned slot_mode)
{
    ShlosiloRequestEntropy live_object = {0};
    ShlosiloRequestEntropy *live = &live_object;
    ShlosiloRequestEntropy *empty = NULL;
    ShlosiloRequestEntropy **slot = NULL;
    unsigned expected;

    if (slot_mode == 1u) {
        slot = &live;
    } else if (slot_mode == 2u) {
        slot = &empty;
    }
    expected = (rc != 0 && slot != NULL && *slot != NULL) ? 1u : 0u;
    g_entropy_close_calls = 0u;
    g_entropy_close_slot = NULL;
    pairing_entropy_cleanup(rc, slot);
    if (g_entropy_close_calls != expected) {
        printf("FAIL: pairing cleanup rc=%d slot=%u close count expected %u got %u\n",
               rc, slot_mode, expected, g_entropy_close_calls);
        return 1;
    }
    g_checks++;
    if (g_entropy_close_calls != 0u) {
        if (g_entropy_close_slot != slot) {
            printf("FAIL: pairing cleanup rc=%d slot=%u close received wrong slot pointer\n",
                   rc, slot_mode);
            return 1;
        }
        g_checks++;
    }
    if (slot != NULL && *slot != NULL) {
        printf("FAIL: pairing cleanup rc=%d slot=%u did not clear the slot\n",
               rc, slot_mode);
        return 1;
    }
    g_checks++;
    return 0;
}

int main(void)
{
    static const int rcs[] = {-2, -43, -20, -49, -46, 0};
    unsigned cases = 0u;

    for (unsigned i = 0; i < sizeof(rcs) / sizeof(rcs[0]); i++) {
        for (unsigned slot_mode = 0; slot_mode < 3u; slot_mode++) {
            if (check_attempt(rcs[i], slot_mode) != 0 ||
                check_entropy(rcs[i], slot_mode) != 0) {
                return 1;
            }
            cases += 2u;
        }
    }
    printf("PASS: real product handle cleanup helpers cases=%u checks=%u\n",
           cases, g_checks);
    return 0;
}
"""


def fail(message: str) -> NoReturn:
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def extract_helpers(source: Path) -> str:
    code = mask_c(source.read_text(encoding="utf-8"))
    extracted = []
    for name in HELPERS:
        item = function(code, name)
        if item is None:
            fail(f"could not extract real function {name} from {source}")
        extracted.append(code[item.start : item.body.end])
    return "\n\n".join(extracted)


def compile_and_run(tmp: Path, name: str, helpers: str) -> tuple[int, str, str]:
    c_path = tmp / f"{name}.c"
    exe_path = tmp / name
    c_path.write_text(STUBS + "\n" + helpers + "\n" + HARNESS, encoding="utf-8")
    command = [
        "gcc",
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-o",
        str(exe_path),
        str(c_path),
    ]
    compiled = subprocess.run(command, capture_output=True, text=True, check=False)
    if compiled.returncode != 0:
        print(compiled.stdout, end="")
        print(compiled.stderr, end="", file=sys.stderr)
        fail(f"{name} harness compile failed")
    result = subprocess.run([str(exe_path)], capture_output=True, text=True, check=False)
    return result.returncode, result.stdout, result.stderr


def main() -> int:
    source = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_SOURCE
    print(f"== ForgeBox real handle cleanup helpers ({source})")
    helpers = extract_helpers(source)
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp_dir:
        tmp = Path(tmp_dir)
        rc, stdout, stderr = compile_and_run(tmp, "product_handle_cleanup_baseline", helpers)
        print(stdout, end="")
        if stderr:
            print(stderr, end="", file=sys.stderr)
        if rc != 0:
            fail(f"baseline handle cleanup harness exited {rc}")
        print("handle cleanup baseline: rc=0 cases=36 checks=82")

        mutants = (
            (
                "sign_old_narrow_guard",
                helpers.replace(
                    "if (rc != 0 && attempt != NULL && *attempt != NULL) {",
                    "if ((rc == -20 || rc == -49) && attempt != NULL && *attempt != NULL) {",
                    1,
                ),
                "FAIL: sign cleanup rc=-2 slot=1 close count expected 1 got 0",
            ),
            (
                "pairing_old_narrow_guard",
                helpers.replace(
                    "if (rc != 0 && entropy != NULL && *entropy != NULL) {",
                    "if (rc == -20 && entropy != NULL && *entropy != NULL) {",
                    1,
                ),
                "FAIL: pairing cleanup rc=-2 slot=1 close count expected 1 got 0",
            ),
            (
                "sign_wrong_close_slot",
                helpers.replace(
                    "shlosilo_attempt_close_ffi(attempt);",
                    "shlosilo_attempt_close_ffi(NULL);",
                    1,
                ),
                "FAIL: sign cleanup rc=-2 slot=1 close received wrong slot pointer",
            ),
        )
        for name, mutated, expected in mutants:
            if mutated == helpers:
                fail(f"mutation {name} did not apply")
            rc, stdout, stderr = compile_and_run(tmp, name, mutated)
            print(stdout, end="")
            if stderr:
                print(stderr, end="", file=sys.stderr)
            if rc == 0 or expected not in stdout:
                fail(f"mutation {name} rc={rc}, expected nonzero and {expected!r}")
            print(f"handle cleanup mutation {name}: rc={rc} (expected)")

    print("PASS: executable product handle cleanup contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
