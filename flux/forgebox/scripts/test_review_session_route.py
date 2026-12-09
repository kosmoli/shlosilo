#!/usr/bin/env python3
"""Source-route regression for ForgeBox session-bound review.

The review/sign wiring lives in firmware C and is not directly callable from
the host suite. Pin the routing contract at the source level, like the existing
no-session and pairing flow tests:

  * both review classification queries participate in the gate;
  * a live session selects the session review ABI and its typed workspace;
  * no-session XMR is refused through the review-unavailable path;
  * keyless BTC/ETH keep the old review ABI;
  * a reviewed digest is published only after a successful review and is the
    only digest passed to session signing;
  * both live-session dispatch paths review before signing and return on a
    failed/cancelled gate;
  * no-session dispatch prompts and stops before the normal sign path, with
    the explicit fixture arm kept separate.

Run: python3 flux/forgebox/scripts/test_review_session_route.py
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PRODUCT_TASK = REPO / "flux/forgebox/src/tasks/product_task.c"
UI_LAYOUT = REPO / "flux/forgebox/src/ui/ui_layout.h"
SHLOSILO_UI = REPO / "flux/forgebox/src/ui/shlosilo_ui.c"
CMAKE = REPO / "flux/forgebox/CMakeLists.txt"
BUILD_SH = REPO / "flux/forgebox/build.sh"
REVIEW_WRAP = REPO / "flux/forgebox/src/tasks/review_wrap.h"

fails = []


def pin(name: str, cond: bool, detail: str = "") -> None:
    tag = "ok  " if cond else "FAIL"
    print(f"  [{tag}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def block_at(src: str, start: int) -> str:
    """Extract the brace-balanced block beginning at `start`."""
    depth = 0
    for j in range(start, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return src[start : j + 1]
    raise AssertionError(f"unbalanced block at offset {start}")


def block(src: str, opener: str, start: int = 0) -> str:
    """Extract the brace-balanced block that starts at `opener`."""
    return block_at(src, src.index(opener, start))


def compact(src: str) -> str:
    return re.sub(r"\s+", "", src)


def c_define(path: Path, name: str) -> int:
    match = re.search(rf"^#define\s+{name}\s+(\d+)", path.read_text(encoding="utf-8"), re.M)
    if not match:
        raise AssertionError(f"missing numeric define {name} in {path}")
    return int(match.group(1))


WRAP_HARNESS = r"""
#include <stdio.h>
#include <string.h>
#include "review_wrap.h"

static int check(const char *label, const char *text)
{
    char joined[105];
    size_t used = 0;
    unsigned chunks = review_wrap_count(text, REVIEW_WRAP_COLS);

    if (chunks != 2) {
        fprintf(stderr, "%s: expected 2 chunks, got %u\n", label, chunks);
        return 1;
    }
    for (unsigned i = 0; i < chunks; i++) {
        char chunk[REVIEW_WRAP_COLS + 1];
        size_t len;
        if (!review_wrap_chunk(text, REVIEW_WRAP_COLS, i, chunk, sizeof(chunk))) {
            fprintf(stderr, "%s: chunk %u refused\n", label, i);
            return 1;
        }
        len = strlen(chunk);
        if (len == 0 || len > REVIEW_WRAP_COLS) {
            fprintf(stderr, "%s: chunk %u has bad length %zu\n", label, i, len);
            return 1;
        }
        memcpy(joined + used, chunk, len);
        used += len;
    }
    joined[used] = '\0';
    if (used != strlen(text) || strcmp(joined, text) != 0) {
        fprintf(stderr, "%s: loss/duplication after rejoin\n", label);
        return 1;
    }
    printf("%s: %u chunks, %zu bytes lossless\n", label, chunks, used);
    return 0;
}

int main(void)
{
    char address[100];
    char max_line[105];
    const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    for (size_t i = 0; i < 99; i++) {
        address[i] = alphabet[i % (sizeof(alphabet) - 1)];
    }
    address[99] = '\0';
    for (size_t i = 0; i < 104; i++) {
        max_line[i] = alphabet[(i * 7 + 3) % (sizeof(alphabet) - 1)];
    }
    max_line[104] = '\0';

    if (check("99-char address", address) != 0) {
        return 1;
    }
    if (check("104-char max line", max_line) != 0) {
        return 2;
    }
    puts("PASS: review_wrap splits 99/104-char lines losslessly into 2 chunks");
    return 0;
}
"""


def compiled_wrap_check() -> bool:
    if not REVIEW_WRAP.is_file():
        print("  review_wrap.h missing")
        return False
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        harness_c = Path(tmp) / "review_wrap_test.c"
        harness_bin = Path(tmp) / "review_wrap_test"
        harness_c.write_text(WRAP_HARNESS, encoding="utf-8")
        try:
            subprocess.run(
                [
                    "gcc",
                    "-std=c11",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-I",
                    str(REVIEW_WRAP.parent),
                    "-o",
                    str(harness_bin),
                    str(harness_c),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            result = subprocess.run(
                [str(harness_bin)], capture_output=True, text=True, check=False
            )
        except subprocess.CalledProcessError as exc:
            print(exc.stderr or exc.stdout or str(exc))
            return False
    print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    return result.returncode == 0


def reviews_before_sign(path: str) -> bool:
    if path.count("review_gate(") != 1 or path.count("sign_run(") != 1:
        return False
    review = path.index("review_gate(")
    sign = path.index("sign_run(")
    return 0 <= review < sign


def gate_failure_returns_before_sign(path: str) -> bool:
    review = path.find("review_gate(")
    if review < 0:
        return False
    guard_at = path.find("if (gate <= 0)", review + 1)
    sign_at = path.find("sign_run(", review + 1)
    if guard_at < 0 or sign_at < 0 or guard_at >= sign_at:
        return False
    guard = block(path, "if (gate <= 0)", guard_at)
    return "return;" in guard and guard_at + len(guard) <= sign_at


def main() -> int:
    src = PRODUCT_TASK.read_text(encoding="utf-8")
    gated = block(src, "static int review_type_gated(const char *type)")
    gate = block(
        src,
        "static int review_gate(const char *type, const uint8_t *payload, unsigned plen)",
    )
    sign = block(src, "static void sign_run(const char *uri, const char *type,")

    print("== ForgeBox review session route (product_task.c)")

    gated_c = compact(gated)
    pin(
        "review_type_gated ORs review_gated with review_needs_key",
        gated_c.count("shlosilo_ur_type_review_gated_ffi(") == 1
        and gated_c.count("shlosilo_ur_type_review_needs_key_ffi(") == 1
        and "!=0||shlosilo_ur_type_review_needs_key_ffi(" in gated_c,
    )

    ws_query = "shlosilo_review_session_ws_len("
    pin(
        "review workspace budget is queried for the request type before allocation",
        ws_query in gate and gate.index(ws_query) < gate.index("ExtMalloc(ws_need)"),
    )

    try:
        no_key = block(gate, "if (g_key_session == NULL")
    except (ValueError, AssertionError):
        no_key = ""
    pin(
        "no-session key-needing review fails closed through review-unavailable",
        "needs_key" in no_key
        and 'UiSetLast("review unavailable - not signed");' in no_key
        and "return 0;" in no_key
        and (
            not no_key
            or gate.index("int needs_key = shlosilo_ur_type_review_needs_key_ffi(")
            < gate.index(no_key)
            < gate.index(ws_query)
        ),
    )

    try:
        live = block(gate, "if (g_key_session != NULL)")
    except (ValueError, AssertionError):
        live = ""
    keyless = ""
    if live:
        live_end = gate.index(live) + len(live)
        try:
            keyless = block(gate[live_end:], "else")
        except (ValueError, AssertionError):
            pass
    pin(
        "live-session review calls shlosilo_review_session_ffi with the session",
        "shlosilo_review_session_ffi(g_key_session," in compact(live)
        and "shlosilo_review_ffi(" not in live,
    )
    pin(
        "no-session keyless review keeps shlosilo_review_ffi",
        "shlosilo_review_ffi(" in keyless
        and "shlosilo_review_session_ffi(" not in keyless,
    )
    pin(
        "both review ABIs publish into g_reviewed_digest",
        "g_reviewed_digest" in live and "g_reviewed_digest" in keyless,
    )

    pin(
        "review invalidates the old digest before classification",
        gate.index("g_reviewed_valid = 0;") < gate.index("review_type_gated(type)"),
    )
    pin(
        "review publishes the digest only after a non-empty successful summary",
        gate.index("g_reviewed_valid = 1;")
        > gate.index("if (rc != 0 || count == 0)")
        and gate.index("g_reviewed_valid = 1;") < gate.index("review_render("),
    )
    pin(
        "review page rendering and review-page routing are preserved",
        "review_render(" in gate and "UiGotoPage(UI_PAGE_REVIEW);" in gate,
    )

    sign_calls = list(re.finditer(r"shlosilo_sign_session_view_ffi\(", sign))
    sign_call = ""
    if len(sign_calls) == 1:
        call_match = re.search(
            r"shlosilo_sign_session_view_ffi\(.*?\);", sign, flags=re.DOTALL
        )
        if call_match:
            sign_call = call_match.group(0)
    pin(
        "session sign receives only a published reviewed digest",
        len(sign_calls) == 1
        and "(g_reviewed_valid!=0)?g_reviewed_digest:NULL" in compact(sign_call),
    )
    pin(
        "session sign consumes the reviewed digest after the attempt",
        bool(sign_call)
        and "g_reviewed_valid = 0;" in sign[sign.index(sign_call) + len(sign_call) :],
    )

    # Dispatch-level contract: review_gate's own fail-closed branch is only
    # defense in depth if scan_ur_hit can still reach sign_run after a refusal.
    hit = block(src, "static void scan_ur_hit(const char *text)")
    single_matches = list(re.finditer(r"if \(slash2 == NULL[^)]*\) \{", hit))
    no_session_matches = list(
        re.finditer(r"if \(g_key_session == NULL\) \{", hit)
    )
    single_no_session = ""
    single_live = ""
    if len(single_matches) == 2:
        single_no_session = block_at(hit, single_matches[0].start())
        single_live = block_at(hit, single_matches[1].start())
    multi_no_session = ""
    if len(no_session_matches) == 2:
        multi_no_session = block_at(hit, no_session_matches[1].start())
    multi_live = ""
    if multi_no_session:
        multi_live = hit[hit.index(multi_no_session) + len(multi_no_session) :]

    pin(
        "scan_ur_hit keeps two review-gated live sign dispatches",
        len(list(re.finditer(r"review_gate\(", hit))) == 2
        and len(list(re.finditer(r"sign_run\(", hit))) == 4,
    )
    pin(
        "single-frame live-session path calls review_gate before sign_run",
        reviews_before_sign(single_live),
    )
    pin(
        "multipart live-session path calls review_gate before sign_run",
        reviews_before_sign(multi_live),
    )
    pin(
        "single-frame gate<=0 branch returns before sign_run",
        gate_failure_returns_before_sign(single_live),
    )
    pin(
        "multipart gate<=0 branch returns before sign_run",
        gate_failure_returns_before_sign(multi_live),
    )

    # Keep the explicit one-shot fixture arm separate from the normal
    # no-session refusal. Single-frame decoding creates no multipart intake;
    # the multipart completion path must reset that intake before returning.
    single_fixture = ""
    single_refusal = ""
    if single_no_session:
        try:
            single_fixture = block(single_no_session, "if (g_fixture_sign_ok)")
            single_refusal = single_no_session[
                single_no_session.index(single_fixture) + len(single_fixture) :
            ]
        except (ValueError, AssertionError):
            pass
    multi_fixture = ""
    multi_refusal = ""
    if multi_no_session:
        try:
            multi_fixture = block(multi_no_session, "if (g_fixture_sign_ok)")
            multi_refusal = multi_no_session[
                multi_no_session.index(multi_fixture) + len(multi_fixture) :
            ]
        except (ValueError, AssertionError):
            pass
    pin(
        "single-frame no-session path prompts + returns before normal sign_run",
        bool(single_fixture)
        and "sign_run(" in single_fixture
        and "no_session_prompt();" in single_refusal
        and "return;" in single_refusal
        and single_refusal.index("no_session_prompt();")
        < single_refusal.index("return;")
        and "sign_run(" not in single_refusal,
    )
    pin(
        "multipart no-session path prompts + resets intake + returns before normal sign_run",
        bool(multi_fixture)
        and "sign_run(" in multi_fixture
        and "no_session_prompt();" in multi_refusal
        and "ur_intake_reset();" in multi_refusal
        and "return;" in multi_refusal
        and multi_refusal.index("no_session_prompt();")
        < multi_refusal.index("ur_intake_reset();")
        < multi_refusal.index("return;")
        and "sign_run(" not in multi_refusal,
    )

    gate_c = compact(gate)
    wdt_set = gate_c.find("g_sign_busy=1;")
    wdt_clear = gate_c.find("g_sign_busy=0;")
    session_review = gate_c.find("shlosilo_review_session_ffi(")
    keyless_review = gate_c.find("shlosilo_review_ffi(")
    pin(
        "WDT busy flag covers both review FFI branches",
        gate.count("g_sign_busy = 1;") == 1
        and gate.count("g_sign_busy = 0;") == 1
        and 0 <= wdt_set < session_review
        and 0 <= wdt_set < keyless_review
        and session_review < wdt_clear
        and keyless_review < wdt_clear
        and wdt_clear < gate_c.index("ExtFree(g_review_ws)"),
    )
    pin(
        "XMR review uses SHLOSILO_XMR_NETWORK while keyless review keeps network 0",
        "intneeds_key=shlosilo_ur_type_review_needs_key_ffi(" in gate_c
        and "unsignednetwork=needs_key?SHLOSILO_XMR_NETWORK:0u;" in gate_c
        and "shlosilo_review_session_ffi(g_key_session,type,payload,plen,network,fp_ptr,"
        in gate_c
        and "shlosilo_review_ffi(type,payload,plen,0,fp_ptr," in gate_c,
    )

    cmake_src = CMAKE.read_text(encoding="utf-8")
    build_src = BUILD_SH.read_text(encoding="utf-8")
    pin(
        "CMake validates XMR network 90/91/92 and emits the compile definition",
        'set(SHLOSILO_XMR_NETWORK "90" CACHE STRING' in cmake_src
        and 'MATCHES "^(90|91|92)$"' in cmake_src
        and "SHLOSILO_XMR_NETWORK=${SHLOSILO_XMR_NETWORK}" in cmake_src,
    )
    pin(
        "build.sh defaults XMR network to 90 and passes the env setting to CMake",
        'SHLOSILO_XMR_NETWORK="${SHLOSILO_XMR_NETWORK:-90}"' in build_src
        and "90|91|92" in build_src
        and "-DSHLOSILO_XMR_NETWORK=${SHLOSILO_XMR_NETWORK}" in build_src,
    )

    ui_layout_src = UI_LAYOUT.read_text(encoding="utf-8")
    ui_src = SHLOSILO_UI.read_text(encoding="utf-8")
    pin(
        "review layout allows 24 physical rows at 18 px pitch",
        c_define(UI_LAYOUT, "UI_RV_LINES") == 24
        and c_define(UI_LAYOUT, "UI_RV_LINE_PITCH") == 18
        and "_Static_assert(UI_RV_FOOT_Y >= UI_RV_BODY_Y0 + UI_RV_LINES * UI_RV_LINE_PITCH"
        in ui_src
        and "_Static_assert(UI_RV_FOOT_Y + UI_FONT_GLYPH_H <= UI_FOOTER_L1_Y" in ui_src,
    )
    pin(
        "review storage holds 56 chars plus NUL and keeps the static assert",
        c_define(SHLOSILO_UI, "LIVE_LINE_BYTES") == 57
        and c_define(SHLOSILO_UI, "REVIEW_LINE_BUDGET") == 56
        and "static const char *g_rv_lines[UI_RV_LINES];" in ui_src
        and "_Static_assert(LIVE_LINE_BYTES > REVIEW_LINE_BUDGET" in ui_src,
    )
    pin(
        "forms pagination remains 12 semantic lines per page",
        c_define(PRODUCT_TASK, "REVIEW_PAGE_LINES") == 12,
    )

    try:
        render = block(src, "static int review_render(void)")
    except (ValueError, AssertionError):
        render = ""
    render_c = compact(render)
    pin(
        "review_render hard-wraps semantic lines with review_wrap helpers",
        "staticintreview_render(void)" in compact(src)
        and "review_wrap_count(" in render_c
        and "review_wrap_chunk(" in render_c
        and "UI_RV_LINES" in render_c,
    )
    try:
        overflow = block(render, "if (n >= UI_RV_LINES)")
    except (ValueError, AssertionError):
        overflow = ""
    pin(
        "review_render fails closed on physical-row overflow",
        'UiSetLast("review unavailable - not signed");' in overflow
        and "return0;" in compact(overflow),
    )
    render_guards = list(re.finditer(r"if \(!review_render\(\)\)", gate))
    guard_blocks = [block_at(gate, match.start()) for match in render_guards]
    pin(
        "review_gate honors render failure before rendering or signing",
        len(guard_blocks) == 2
        and all("g_reviewed_valid = 0;" in guard for guard in guard_blocks)
        and all("return 0;" in guard or "break;" in guard for guard in guard_blocks),
    )

    try:
        wipe = block(src, "static void review_render_wipe(void)")
    except (ValueError, AssertionError):
        wipe = ""
    wipe_c = compact(wipe)
    loop = block_at(gate, gate.index("while (g_review_active)"))
    after_loop = gate[gate.index(loop) + len(loop) :]
    pin(
        "wrapped review rows are file-scope and wiped on every render exit",
        "staticcharg_review_rows[UI_RV_LINES][REVIEW_WRAP_COLS+1];" in compact(src)
        and "staticconstchar*g_review_row_ptrs[UI_RV_LINES];" in compact(src)
        and "memset(g_review_rows,0,sizeof(g_review_rows));" in wipe_c
        and "memset(g_review_row_ptrs,0,sizeof(g_review_row_ptrs));" in wipe_c
        and len(guard_blocks) == 2
        and all("review_render_wipe();" in guard for guard in guard_blocks)
        and "review_render_wipe();" in after_loop
        and after_loop.index("memset(g_review_lines, 0, sizeof(g_review_lines));")
        < after_loop.index("review_render_wipe();"),
    )

    pin("compiled review_wrap harness preserves 99/104-char lines", compiled_wrap_check())

    print()
    if fails:
        print(f"FAIL: {len(fails)} pin(s) broken: {', '.join(fails)}")
        return 1
    print("PASS: ForgeBox review session route wiring contract holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
