#!/usr/bin/env python3
"""Execute the real ForgeBox smoke workspace teardown helper.

smoke_ws_free is extracted from shlosilo_smoke_task.c with the existing masked-C
parser. The compiled harness poisons the complete allocation and requires the
PsramFree stub to observe every byte zeroed. Skip-wipe, short-wipe, and
wrong-pointer mutants must fail at runtime.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

from test_product_entropy import compact, function, iter_calls, mask_c

REPO = Path(__file__).resolve().parents[3]
DEFAULT_SOURCE = REPO / "flux/forgebox/src/tasks/shlosilo_smoke_task.c"

STUBS = r"""
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint8_t *g_expected_ptr;
static size_t g_alloc_need;
static void *g_wiped_ptr;
static size_t g_wiped_len;
static unsigned g_wipe_calls;
static unsigned g_free_calls;
static int g_wrong_free;
static int g_free_saw_zero;

static void secure_wipe(void *buf, size_t len)
{
    g_wipe_calls++;
    g_wiped_ptr = buf;
    g_wiped_len = len;
    if (buf != NULL) {
        memset(buf, 0, len);
    }
}

static void PsramFree(void *ptr)
{
    g_free_calls++;
    if (ptr != g_expected_ptr) {
        g_wrong_free = 1;
        return;
    }
    g_free_saw_zero = 1;
    for (size_t i = 0; i < g_alloc_need; i++) {
        if (g_expected_ptr[i] != 0u) {
            g_free_saw_zero = 0;
            return;
        }
    }
}
"""

HARNESS = r"""
static uint8_t g_workspace[257];
static unsigned g_checks;

int main(void)
{
    g_expected_ptr = g_workspace;
    g_alloc_need = sizeof(g_workspace);
    for (size_t i = 0; i < sizeof(g_workspace); i++) {
        g_workspace[i] = (uint8_t)((i % 255u) + 1u);
    }
    g_wipe_calls = 0u;
    g_free_calls = 0u;
    g_wrong_free = 0;
    g_free_saw_zero = 0;
    g_wiped_ptr = NULL;
    g_wiped_len = 0u;

    smoke_ws_free(g_workspace, sizeof(g_workspace));
    if (g_wrong_free != 0) {
        printf("FAIL: PsramFree received wrong pointer\n");
        return 1;
    }
    g_checks++;
    if (g_free_saw_zero == 0) {
        printf("FAIL: PsramFree observed non-zero workspace bytes\n");
        return 1;
    }
    g_checks++;
    if (g_wipe_calls != 1u) {
        printf("FAIL: expected exactly one secure_wipe call\n");
        return 1;
    }
    g_checks++;
    if (g_wiped_ptr != g_workspace || g_wiped_len != sizeof(g_workspace)) {
        printf("FAIL: secure_wipe did not receive the full workspace range\n");
        return 1;
    }
    g_checks++;
    if (g_free_calls != 1u) {
        printf("FAIL: expected exactly one PsramFree call\n");
        return 1;
    }
    g_checks++;
    for (size_t i = 0; i < sizeof(g_workspace); i++) {
        if (g_workspace[i] != 0u) {
            printf("FAIL: workspace byte %zu remains non-zero\n", i);
            return 1;
        }
    }
    g_checks++;

    {
        unsigned wipes = g_wipe_calls;
        unsigned frees = g_free_calls;
        smoke_ws_free(NULL, 123u);
        if (g_wipe_calls != wipes || g_free_calls != frees) {
            printf("FAIL: null workspace was not a no-op\n");
            return 1;
        }
        g_checks += 2u;
    }

    g_alloc_need = 0u;
    g_wipe_calls = 0u;
    g_free_calls = 0u;
    g_wrong_free = 0;
    g_free_saw_zero = 0;
    smoke_ws_free(g_workspace, 0u);
    if (g_wipe_calls != 1u || g_free_calls != 1u ||
        g_wrong_free != 0 || g_free_saw_zero == 0) {
        printf("FAIL: non-null zero-length workspace did not wipe/free\n");
        return 1;
    }
    g_checks += 4u;

    printf("PASS: real smoke workspace teardown cases=3 checks=%u\n", g_checks);
    return 0;
}
"""


def fail(message: str) -> NoReturn:
    print(f"FAIL: {message}", file=sys.stderr)
    raise SystemExit(1)


def extract_helper(source: Path) -> str:
    code = mask_c(source.read_text(encoding="utf-8"))
    item = function(code, "smoke_ws_free")
    if item is None:
        fail(f"could not extract real function smoke_ws_free from {source}")
    return code[item.start : item.body.end]


def check_call_sites(source: Path) -> None:
    code = mask_c(source.read_text(encoding="utf-8"))
    helper = function(code, "smoke_ws_free")
    if helper is None:
        fail("smoke_ws_free definition is missing")
    direct = [
        call
        for call in iter_calls(code, "PsramFree")
        if compact(call.args) == "ws_raw"
        and not helper.body.start <= call.start < helper.body.end
    ]
    helper_calls = [
        call
        for call in iter_calls(code, "smoke_ws_free")
        if not helper.start <= call.start < helper.body.end
    ]
    if direct:
        fail(f"direct PsramFree(ws_raw) call sites remain: {len(direct)}")
    if len(helper_calls) != 3 or any(
        compact(call.args) != "ws_raw,alloc_need" for call in helper_calls
    ):
        fail(f"expected three smoke_ws_free(ws_raw, alloc_need) call sites, got {len(helper_calls)}")
    print("smoke workspace call sites: direct_free=0 helper_calls=3")


def compile_and_run(tmp: Path, name: str, helper: str) -> tuple[int, str, str]:
    c_path = tmp / f"{name}.c"
    exe_path = tmp / name
    c_path.write_text(STUBS + "\n" + helper + "\n" + HARNESS, encoding="utf-8")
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
    print(f"== ForgeBox real smoke workspace teardown ({source})")
    helper = extract_helper(source)
    check_call_sites(source)
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp_dir:
        tmp = Path(tmp_dir)
        rc, stdout, stderr = compile_and_run(tmp, "smoke_workspace_baseline", helper)
        print(stdout, end="")
        if stderr:
            print(stderr, end="", file=sys.stderr)
        if rc != 0:
            fail(f"baseline smoke workspace harness exited {rc}")
        print("smoke workspace baseline: rc=0 cases=3 checks=12")

        mutants = (
            (
                "skip_wipe",
                helper.replace(
                    "secure_wipe(ws_raw, alloc_need);",
                    "(void)secure_wipe;\n        (void)alloc_need;",
                    1,
                ),
                "FAIL: PsramFree observed non-zero workspace bytes",
            ),
            (
                "short_wipe",
                helper.replace(
                    "secure_wipe(ws_raw, alloc_need);",
                    "secure_wipe(ws_raw, alloc_need - 1u);",
                    1,
                ),
                "FAIL: PsramFree observed non-zero workspace bytes",
            ),
            (
                "wrong_free_pointer",
                helper.replace(
                    "PsramFree(ws_raw);",
                    "PsramFree(ws_raw + 1u);",
                    1,
                ),
                "FAIL: PsramFree received wrong pointer",
            ),
        )
        for name, mutated, expected in mutants:
            if mutated == helper:
                fail(f"mutation {name} did not apply")
            rc, stdout, stderr = compile_and_run(tmp, name, mutated)
            print(stdout, end="")
            if stderr:
                print(stderr, end="", file=sys.stderr)
            if rc == 0 or expected not in stdout:
                fail(f"mutation {name} rc={rc}, expected nonzero and {expected!r}")
            print(f"smoke workspace mutation {name}: rc={rc} (expected)")

    print("PASS: executable smoke workspace teardown contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
