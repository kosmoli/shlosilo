#!/usr/bin/env python3
"""Execute the real ForgeBox product workspace helpers.

The function bodies are extracted from product_task.c with the same C parser
used by the source-route regressions. They are compiled against malloc-backed
ExtMalloc/ExtFree and wipe stubs, then exercised for alignment, zeroing,
overflow rejection, carving, wipe length, and raw-pointer ownership.
"""

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NoReturn

from test_product_entropy import function, mask_c

REPO = Path(__file__).resolve().parents[3]
SOURCE = REPO / "flux/forgebox/src/tasks/product_task.c"
HELPERS = ("product_ws_alloc", "product_ws_free", "product_ws_carve")

STUBS = r"""
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t *g_alloc_base;
static uint8_t *g_alloc_raw;
static unsigned g_alloc_calls;
static unsigned g_free_calls;
static int g_wrong_free;
static int g_free_saw_zero;
static void *g_freed_ptr;
static void *g_wiped_ptr;
static unsigned g_wiped_len;

static void *ExtMalloc(size_t len)
{
    g_alloc_calls++;
    g_alloc_base = (uint8_t *)malloc(len + 1u);
    if (g_alloc_base == NULL) {
        return NULL;
    }
    memset(g_alloc_base, 0xa5, len + 1u);
    g_alloc_raw = g_alloc_base + 1u;
    return g_alloc_raw;
}

static void wipe_volatile_bytes(void *buf, unsigned len)
{
    g_wiped_ptr = buf;
    g_wiped_len = len;
    if (buf != NULL) {
        memset(buf, 0, len);
    }
}

static void ExtFree(void *ptr)
{
    g_free_calls++;
    if (ptr != g_alloc_raw) {
        g_wrong_free = 1;
        return;
    }
    if (g_wiped_ptr != NULL && g_wiped_len != 0u) {
        const uint8_t *bytes = (const uint8_t *)g_wiped_ptr;
        g_free_saw_zero = 1;
        for (unsigned i = 0; i < g_wiped_len; i++) {
            if (bytes[i] != 0u) {
                g_free_saw_zero = 0;
                break;
            }
        }
    }
    g_freed_ptr = ptr;
    free(g_alloc_base);
    g_alloc_base = NULL;
    g_alloc_raw = NULL;
}
"""

HARNESS = r"""
int main(void)
{
    uint8_t *raw = (uint8_t *)(uintptr_t)1u;
    uint8_t *ws;

    ws = product_ws_alloc(0u, &raw);
    if (ws != NULL || raw != NULL) {
        printf("FAIL: allocator accepted zero length\n");
        return 1;
    }
    ws = product_ws_alloc(UINT_MAX, &raw);
    if (ws != NULL || raw != NULL) {
        printf("FAIL: allocator accepted UINT_MAX overflow\n");
        return 2;
    }
    if (product_ws_alloc(16u, NULL) != NULL) {
        printf("FAIL: allocator accepted a null raw out-param\n");
        return 3;
    }
    if (g_alloc_calls != 0u) {
        printf("FAIL: rejected allocations reached ExtMalloc\n");
        return 4;
    }

    ws = product_ws_alloc(256u, &raw);
    if (ws == NULL || raw == NULL) {
        printf("FAIL: workspace allocation failed\n");
        return 5;
    }
    if (((uintptr_t)ws & 15u) != 0u) {
        printf("FAIL: workspace is not 16-byte aligned\n");
        return 6;
    }
    if (raw != g_alloc_raw) {
        printf("FAIL: raw pointer was not preserved\n");
        return 7;
    }
    for (unsigned i = 0; i < 256u; i++) {
        if (ws[i] != 0u) {
            printf("FAIL: workspace not zero-initialized\n");
            return 8;
        }
    }

    {
        unsigned offset = 0u;
        uint8_t *region = (uint8_t *)(uintptr_t)1u;
        if (product_ws_carve(&offset, 0u, ws, &region) != 0 || offset != 0u) {
            printf("FAIL: carve accepted zero length\n");
            return 9;
        }
        if (product_ws_carve(NULL, 1u, ws, &region) != 0 ||
            product_ws_carve(&offset, 1u, ws, NULL) != 0 ||
            product_ws_carve(&offset, 1u, NULL, &region) != 0) {
            printf("FAIL: carve accepted a null argument\n");
            return 10;
        }
        offset = UINT_MAX;
        if (product_ws_carve(&offset, 1u, ws, &region) != 0) {
            printf("FAIL: carve offset overflow accepted\n");
            return 11;
        }
        offset = 1u;
        if (product_ws_carve(&offset, UINT_MAX, ws, &region) != 0) {
            printf("FAIL: carve length overflow accepted\n");
            return 12;
        }
    }

    {
        const unsigned lengths[] = {1u, 17u, 33u, 65u, 2u, 3u};
        unsigned offset = 0u;
        uint8_t *previous_end = ws;
        for (unsigned i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
            uint8_t *region = NULL;
            if (!product_ws_carve(&offset, lengths[i], ws, &region)) {
                printf("FAIL: valid carve %u rejected\n", i);
                return 13;
            }
            if (((uintptr_t)region & 15u) != 0u) {
                printf("FAIL: carved region %u is not 16-byte aligned\n", i);
                return 14;
            }
            if (region < ws || region + lengths[i] > ws + 256u) {
                printf("FAIL: carved region %u is out of bounds\n", i);
                return 15;
            }
            if (i != 0u && region < previous_end) {
                printf("FAIL: carved region %u overlaps its predecessor\n", i);
                return 16;
            }
            previous_end = region + lengths[i];
        }
        if (offset > 256u) {
            printf("FAIL: carved regions exceed the workspace\n");
            return 17;
        }
    }

    memset(ws, 0x5a, 256u);
    g_wiped_ptr = NULL;
    g_wiped_len = 0u;
    g_free_calls = 0u;
    g_wrong_free = 0;
    g_free_saw_zero = 0;
    product_ws_free(&raw, ws, 256u);
    if (raw != NULL) {
        printf("FAIL: product_ws_free did not clear the raw slot\n");
        return 18;
    }
    if (g_free_calls != 1u || g_wrong_free != 0 || g_freed_ptr == NULL) {
        printf("FAIL: ExtFree did not receive original raw pointer\n");
        return 19;
    }
    if (g_wiped_ptr == NULL || ((uintptr_t)g_wiped_ptr & 15u) != 0u ||
        g_wiped_len != 256u || g_free_saw_zero == 0) {
        printf("FAIL: workspace was not wiped for its full length\n");
        return 20;
    }

    printf("PASS: real product workspace helpers\n");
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
    helpers = extract_helpers(SOURCE)
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp_dir:
        tmp = Path(tmp_dir)
        rc, stdout, stderr = compile_and_run(tmp, "product_workspace_baseline", helpers)
        print(stdout, end="")
        if stderr:
            print(stderr, end="", file=sys.stderr)
        if rc != 0:
            fail(f"baseline workspace harness exited {rc}")
        print("workspace baseline: rc=0")

        mutants = (
            (
                "skip_allocator_memset",
                helpers.replace("memset(ws, 0, need);", "/* memset removed */", 1),
                "FAIL: workspace not zero-initialized",
            ),
            (
                "free_aligned_pointer",
                helpers.replace("ExtFree(*raw_out);", "ExtFree(ws);", 1),
                "FAIL: ExtFree did not receive original raw pointer",
            ),
            (
                "break_carve_length_guard",
                helpers.replace(
                    "if (len > (unsigned)-1 - *offset - pad) {",
                    "if (0) {",
                    1,
                ),
                "FAIL: carve length overflow accepted",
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
                fail(
                    f"mutation {name} rc={rc}, expected nonzero and {expected!r}"
                )
            print(f"workspace mutation {name}: rc={rc} (expected)")

    print("PASS: executable product workspace helper contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
