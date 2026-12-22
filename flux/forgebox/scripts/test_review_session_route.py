#!/usr/bin/env python3
"""Source-route regression for ForgeBox session-bound review handles.

The review/sign wiring lives in firmware C and is not directly callable from
the host suite. Pin the routing contract at the source level:

  * both review classification queries still participate in the gate;
  * review_open builds the exact view and publishes one live review handle,
    including for ungated signing types;
  * the handle stays live across review pages and is closed on cancel, open
    failure, render failure, and every other returning path;
  * no reviewed-digest global or legacy review/sign ABI remains;
  * both live-session dispatch paths review before signing and return on a
    failed/cancelled gate;
  * no-session dispatch prompts and stops before the normal sign path, with
    no fixture arm or fallback;
  * existing pagination, wrapping, layout, network selection, and fixed copy
    remain intact.

Run: python3 flux/forgebox/scripts/test_review_session_route.py
"""

import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from test_product_entropy import (
    block_span,
    compact,
    count_identifier,
    expand_local_helpers,
    failure_span_for_call,
    function_body,
    function_signature,
    has_call,
    is_zero_literal,
    iter_calls,
    mask_c,
    mask_comments,
    raw_function_body,
    raw_literal_present,
    split_args,
)

REPO = Path(__file__).resolve().parents[3]
PRODUCT_TASK = REPO / "flux/forgebox/src/tasks/product_task.c"
UI_LAYOUT = REPO / "flux/forgebox/src/ui/ui_layout.h"
SHLOSILO_UI = REPO / "flux/forgebox/src/ui/shlosilo_ui.c"
CMAKE = REPO / "flux/forgebox/CMakeLists.txt"
BUILD_SH = REPO / "flux/forgebox/build.sh"
REVIEW_WRAP = REPO / "flux/forgebox/src/tasks/review_wrap.h"

fails: list[str] = []


def pin(name: str, cond: bool, detail: str = "") -> None:
    tag = "ok  " if cond else "FAIL"
    print(f"  [{tag}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def c_define(path: Path, name: str) -> int:
    match = re.search(
        rf"^#define\s+{name}\s+(\d+)", path.read_text(encoding="utf-8"), re.M
    )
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


def block(src: str, opener: str) -> str:
    try:
        start = src.index(opener)
    except ValueError as exc:
        raise AssertionError(f"opener not found: {opener!r}") from exc
    span = block_span(src, start)
    return src[span.start : span.end]


def dispatch_reviews_before_sign(path: str) -> bool:
    reviews = list(re.finditer(r"\breview_gate\s*\(", path))
    signs = list(re.finditer(r"\bsign_run\s*\(", path))
    if len(reviews) != 1 or len(signs) != 1 or reviews[0].start() >= signs[0].start():
        return False
    between = path[reviews[0].end() : signs[0].start()]
    guard = re.search(r"if\s*\(\s*gate\s*<=\s*0\s*\)", between)
    return guard is not None and "return;" in between[guard.start() :]


def contains_in_order(text: str, *tokens: str) -> bool:
    position = 0
    for token in tokens:
        found = text.find(token, position)
        if found < 0:
            return False
        position = found + len(token)
    return True


def main() -> int:
    raw = PRODUCT_TASK.read_text(encoding="utf-8")
    src = mask_c(raw)
    comments_masked = mask_comments(raw)
    gated = function_body(src, "review_type_gated")
    gate = function_body(src, "review_gate")
    sign = function_body(src, "sign_run")

    print("== ForgeBox review session route (product_task.c)")

    gated_c = compact(gated)
    pin(
        "review_type_gated ORs review_gated with review_needs_key",
        gated_c.count("shlosilo_ur_type_review_gated_ffi(") == 1
        and gated_c.count("shlosilo_ur_type_review_needs_key_ffi(") == 1
        and "!=0||shlosilo_ur_type_review_needs_key_ffi(" in gated_c,
    )
    pin(
        "legacy review/sign FFI symbols are absent",
        all(
            count_identifier(src, name) == 0
            for name in (
                "shlosilo_review_ffi",
                "shlosilo_review_session_ffi",
                "shlosilo_review_ws_len",
                "shlosilo_review_session_ws_len",
                "shlosilo_sign_session_view_ffi",
                "shlosilo_sign_session_ffi",
                "shlosilo_sign_ur_ffi",
                "shlosilo_sign_typed_ffi",
                "shlosilo_sign_ffi",
            )
        ),
    )
    pin(
        "reviewed-digest global state is absent",
        count_identifier(src, "g_reviewed_digest") == 0
        and count_identifier(src, "g_reviewed_valid") == 0,
    )
    pin(
        "fixture fallback/arm symbols are absent",
        all(
            count_identifier(src, name) == 0
            for name in ("g_fixture_sign_ok", "ProductSignFixtureArm", "k_sign_idx12")
        ),
    )

    touch = function_body(src, "product_touch_poll")
    back_match = re.search(r"if\s*\(\s*UiIsBackButton\s*\(", touch)
    back = touch[block_span(touch, back_match.start()).start : block_span(touch, back_match.start()).end] if back_match else ""
    review_releases = iter_calls(back, "review_request_release")
    session_closes = iter_calls(back, "key_session_close")
    release_guarded = False
    for guard in re.finditer(r"if\s*\(\s*g_review_active\s*\)", back):
        guarded = back[block_span(back, guard.start()).start : block_span(back, guard.start()).end]
        release_guarded = release_guarded or has_call(guarded, "review_request_release")
    pin(
        "Home/back releases the live review handle before closing its KeySession",
        len(review_releases) == 1
        and len(session_closes) == 1
        and review_releases[0].end < session_closes[0].start
        and release_guarded,
        f"releases={len(review_releases)} closes={len(session_closes)} guarded={release_guarded}",
    )

    opens = iter_calls(gate, "shlosilo_review_open_ffi")
    closes = sorted(
        iter_calls(gate, "shlosilo_review_close_ffi")
        + iter_calls(gate, "review_request_release"),
        key=lambda call: call.start,
    )
    release_body = function_body(src, "review_request_release")
    release_scope = expand_local_helpers(src, release_body)
    pin(
        "review_request_release closes the handle and frees every review workspace",
        has_call(release_scope, "shlosilo_review_close_ffi")
        and has_call(release_scope, "review_workspace_free")
        and has_call(release_scope, "product_ws_free")
        and has_call(release_scope, "review_lines_free"),
    )
    pin(
        "review_gate opens exactly one review handle",
        len(opens) == 1,
        f"count={len(opens)}",
    )
    open_args = split_args(opens[0].args) if opens else []
    pin(
        "review_open has the frozen sixteen-argument shape",
        len(open_args) == 16
        and [compact(arg) for arg in open_args[:3]]
        == ["g_key_session", "payload", "plen"]
        and compact(open_args[4]) == "g_session_id"
        and is_zero_literal(open_args[5])
        and compact(open_args[14]).startswith("&")
        and compact(open_args[15]).startswith("&"),
    )
    pin(
        "review_open is bound to the product session id and nonce zero",
        len(open_args) == 16
        and compact(open_args[4]) == "g_session_id"
        and is_zero_literal(open_args[5]),
    )
    pin(
        "review workspace budget is queried before open/allocation",
        has_call(gate, "shlosilo_review_handle_ws_len")
        and bool(opens)
        and gate.index("shlosilo_review_handle_ws_len") < opens[0].start,
    )
    pin(
        "review lines use the FFI capacity query",
        has_call(gate, "shlosilo_review_lines_cap_ffi")
        and bool(opens)
        and gate.index("shlosilo_review_lines_cap_ffi") < opens[0].start
        and count_identifier(src, "SHLOSILO_LIMITS_REVIEW_LINES_MAX") == 0,
    )
    pin(
        "review context stages type/network/tail/key-source/account facts",
        count_identifier(gate, "ShlosiloSigningRequestContext") >= 1
        and all(
            count_identifier(gate, field) >= 1
            for field in (
                "type_tag",
                "type_tag_len",
                "network_fallback",
                "tail_view",
                "key_source_id",
                "account_id",
            )
        ),
    )

    gated_call = re.search(r"\breview_type_gated\s*\(", gate)
    pin(
        "review handle opens before the ungated-type decision",
        bool(opens) and gated_call is not None and opens[0].end < gated_call.start(),
    )
    ungated_match = re.search(
        r"if\s*\(\s*(?:!\s*review_type_gated\s*\(\s*type\s*\)|"
        r"review_type_gated\s*\(\s*type\s*\)\s*==\s*0)\s*\)",
        gate,
    )
    ungated = (
        gate[block_span(gate, ungated_match.start()).start : block_span(gate, ungated_match.start()).end]
        if ungated_match
        else ""
    )
    ungated_scope = expand_local_helpers(src, ungated)
    pin(
        "ungated review frees lines but keeps the handle live without rendering",
        bool(ungated)
        and has_call(ungated, "review_lines_free")
        and not has_call(ungated_scope, "shlosilo_review_close_ffi")
        and not has_call(ungated_scope, "review_workspace_free")
        and not has_call(ungated_scope, "product_ws_free")
        and not has_call(ungated, "review_request_release")
        and re.search(r"\breturn\s+1\s*;", ungated) is not None
        and not has_call(ungated, "review_render")
        and "UI_PAGE_REVIEW" not in ungated,
    )

    try:
        no_key = block(gate, "if (g_key_session == NULL")
    except (ValueError, AssertionError):
        no_key = ""
    no_key_guard = re.search(
        r"if\s*\([^)]*g_key_session\s*==\s*NULL[^)]*needs_key[^)]*\)", gate
    ) or re.search(r"if\s*\([^)]*needs_key[^)]*g_key_session\s*==\s*NULL[^)]*\)", gate)
    pin(
        "no-session key-needing review fails closed through review-unavailable",
        no_key_guard is not None
        and raw_literal_present(
            raw_function_body(raw, "review_gate"),
            mask_comments(raw_function_body(raw, "review_gate")),
            '"review unavailable - not signed"',
        )
        and re.search(r"\breturn\s+0\s*;", no_key) is not None
        and (not opens or no_key_guard.start() < opens[0].start),
    )

    open_failure = failure_span_for_call(gate, opens[0]) if opens else None
    open_failure_text = gate[open_failure.start : open_failure.end] if open_failure else ""
    open_failure_scope = expand_local_helpers(src, open_failure_text)
    pin("review_open failure branch found", open_failure is not None)
    pin(
        "review_open failure never renders or signs",
        not has_call(open_failure_text, "review_render")
        and not has_call(open_failure_text, "sign_run"),
    )
    pin(
        "review_open failure closes any published handle and wipes/frees workspace",
        has_call(open_failure_scope, "shlosilo_review_close_ffi")
        and has_call(open_failure_scope, "wipe_volatile_bytes")
        and has_call(open_failure_scope, "ExtFree"),
    )
    pin(
        "review_open failure preserves fixed failure vocabulary",
        has_call(open_failure_text, "shlosilo_sign_failure_text")
        or raw_literal_present(
            raw_function_body(raw, "review_gate"),
            mask_comments(raw_function_body(raw, "review_gate")),
            '"review unavailable - not signed"',
        ),
    )

    first_render = gate.find("review_render(")
    review_page = gate.find("UiGotoPage(UI_PAGE_REVIEW)")
    loop_match = re.search(r"while\s*\(\s*g_review_active\s*\)", gate)
    open_failure_match = re.search(
        r"if\s*\(\s*rc\s*!=\s*0\s*\|\|\s*count\s*==\s*0\s*\)", gate
    )
    open_failure_span = block_span(gate, open_failure_match.start()) if open_failure_match else None
    pin(
        "review handle stays live until the first rendered page",
        bool(opens)
        and 0 < first_render
        and opens[0].end < first_render < review_page
        and not any(
            opens[0].end < call.start < first_render
            and not (
                open_failure_span is not None
                and open_failure_span.start <= call.start < open_failure_span.end
            )
            for call in closes
        ),
    )
    pin(
        "review handle stays live across the review page loop",
        bool(opens)
        and review_page > first_render
        and loop_match is not None
        and review_page < loop_match.start()
        and not any(review_page < call.start < loop_match.start() for call in closes),
    )
    loop = block_span(gate, loop_match.start()) if loop_match else None
    after_loop = gate[loop.end :] if loop else ""
    cancel_match = re.search(r"if\s*\(\s*!\s*confirmed\s*\)", after_loop)
    cancel_span = block_span(after_loop, cancel_match.start()) if cancel_match else None
    cancel_text = after_loop[cancel_span.start : cancel_span.end] if cancel_span else ""
    cancel_scope = expand_local_helpers(src, cancel_text)
    pin(
        "cancelled review closes the handle and frees the request workspace before return",
        bool(cancel_span)
        and has_call(cancel_scope, "shlosilo_review_close_ffi")
        and has_call(cancel_scope, "wipe_volatile_bytes")
        and has_call(cancel_scope, "ExtFree")
        and re.search(r"\breturn\s+0\s*;", cancel_text) is not None,
    )
    pin(
        "confirmed review keeps the handle live for sign_run",
        bool(cancel_span)
        and loop is not None
        and not any(
            loop.end <= call.start < loop.end + cancel_span.start
            for call in closes
        )
        and re.search(r"\breturn\s+confirmed\s*;", after_loop) is not None,
    )

    confirm_match = re.search(
        r"if\s*\(\s*flags\s*&\s*CALLDATA_CONFIRM\s*\)", gate
    )
    confirm_span = block_span(gate, confirm_match.start()) if confirm_match else None
    confirm_text = gate[confirm_span.start : confirm_span.end] if confirm_span else ""
    pin(
        "CALLDATA_CONFIRM branches after the normal review loop",
        confirm_match is not None
        and confirm_span is not None
        and loop is not None
        and confirm_match.start() > loop.end
        and not has_call(confirm_text, "sign_run")
        and not has_call(confirm_text, "shlosilo_attempt_prepare_ffi"),
    )
    pin(
        "blind calldata resets the first confirmation before the second loop",
        re.search(r"\bconfirmed\s*=\s*0\s*;", confirm_text) is not None
        and re.search(r"\bg_review_wire_req\s*=\s*0\s*;", confirm_text) is not None
        and re.search(r"\bg_touch_prev\s*=\s*1\s*;", confirm_text) is not None
        and has_call(confirm_text, "UiTouchReset"),
    )
    confirm_loop_match = re.search(r"for\s*\([^;]*;[^;]*;[^)]*\)", confirm_text)
    confirm_loop = (
        block_span(confirm_text, confirm_loop_match.start())
        if confirm_loop_match
        else None
    )
    confirm_loop_text = (
        confirm_text[confirm_loop.start : confirm_loop.end] if confirm_loop else ""
    )
    pin(
        "blind calldata uses a bounded second review loop",
        bool(confirm_loop)
        and confirm_loop_match is not None
        and "REVIEW_CONFIRM_MAX_POLLS" in compact(confirm_loop_match.group(0))
        and "g_review_active" in compact(confirm_loop_match.group(0))
        and has_call(confirm_loop_text, "product_touch_poll")
        and has_call(confirm_loop_text, "WDT_ReloadCounter")
        and has_call(confirm_loop_text, "osDelay"),
    )
    pin(
        "the second loop requires a fresh wire press or cancellation",
        re.search(r"\bconfirmed\s*=\s*1\s*;", confirm_loop_text) is not None
        and re.search(r"\bbreak\s*;", confirm_loop_text) is not None
        and "g_review_wire_req" in compact(confirm_loop_text)
        and "g_review_cancel_req" in compact(confirm_loop_text),
    )

    confirm_render = function_body(src, "review_confirm_render")
    confirm_render_raw = raw_function_body(raw, "review_confirm_render")
    pin(
        "review_confirm_render shows the fixed title and final digest line",
        bool(confirm_render)
        and "review_line(g_review_count-1u)" in compact(confirm_render)
        and has_call(confirm_render, "review_wrap_count")
        and has_call(confirm_render, "review_wrap_chunk")
        and has_call(confirm_render, "UiReviewShow")
        and raw_literal_present(
            confirm_render_raw,
            mask_comments(confirm_render_raw),
            '"CONFIRM CALLDATA"',
        )
        and raw_literal_present(
            confirm_render_raw,
            mask_comments(confirm_render_raw),
            '"wire: confirm"',
        ),
    )
    confirm_render_guard = re.search(
        r"if\s*\(\s*!\s*review_confirm_render\s*\(\s*\)\s*\)", confirm_text
    )
    confirm_render_failure = (
        block_span(confirm_text, confirm_render_guard.start())
        if confirm_render_guard
        else None
    )
    confirm_render_failure_text = (
        confirm_text[confirm_render_failure.start : confirm_render_failure.end]
        if confirm_render_failure
        else ""
    )
    confirm_render_failure_scope = expand_local_helpers(src, confirm_render_failure_text)
    pin(
        "confirmation render failure closes/wipes/frees and stops before sign",
        bool(confirm_render_failure)
        and has_call(confirm_render_failure_scope, "shlosilo_review_close_ffi")
        and has_call(confirm_render_failure_scope, "wipe_volatile_bytes")
        and has_call(confirm_render_failure_scope, "ExtFree")
        and has_call(confirm_render_failure_text, "review_render_wipe")
        and has_call(confirm_render_failure_text, "UiTouchReset")
        and re.search(r"\breturn\s+0\s*;", confirm_render_failure_text) is not None,
    )
    second_cancel_match = (
        re.search(r"if\s*\(\s*!\s*confirmed\s*\)", confirm_text[confirm_loop.end :])
        if confirm_loop is not None
        else None
    )
    second_cancel = (
        block_span(confirm_text, confirm_loop.end + second_cancel_match.start())
        if second_cancel_match
        else None
    )
    second_cancel_text = (
        confirm_text[second_cancel.start : second_cancel.end] if second_cancel else ""
    )
    second_cancel_scope = expand_local_helpers(src, second_cancel_text)
    pin(
        "cancelling the second confirmation closes/wipes/frees and returns zero",
        bool(second_cancel)
        and has_call(second_cancel_scope, "shlosilo_review_close_ffi")
        and has_call(second_cancel_scope, "wipe_volatile_bytes")
        and has_call(second_cancel_scope, "ExtFree")
        and has_call(second_cancel_text, "review_render_wipe")
        and has_call(second_cancel_text, "UiTouchReset")
        and re.search(r"\breturn\s+0\s*;", second_cancel_text) is not None,
    )
    pin(
        "only the second confirmation reaches the live-handle return",
        bool(confirm_span)
        and bool(confirm_loop)
        and bool(second_cancel)
        and confirm_loop.end < second_cancel.start
        and re.search(
            r"\breturn\s+confirmed\s*;", gate[confirm_span.end :]
        ) is not None,
    )

    render_guards = list(re.finditer(r"if\s*\(\s*!review_render\s*\(\s*\)\s*\)", gate))
    guard_blocks = [block_span(gate, match.start()) for match in render_guards]
    render_failure_ok = bool(guard_blocks)
    for span in guard_blocks:
        text = gate[span.start : span.end]
        scope = expand_local_helpers(src, text)
        render_failure_ok = (
            render_failure_ok
            and has_call(scope, "shlosilo_review_close_ffi")
            and has_call(scope, "wipe_volatile_bytes")
            and has_call(scope, "ExtFree")
            and has_call(text, "review_render_wipe")
            and (re.search(r"\breturn\s+0\s*;", text) is not None or "break;" in text)
        )
    pin(
        "both review_render failure branches close/wipe/free and stop the flow",
        len(guard_blocks) == 2 and render_failure_ok,
        f"branches={len(guard_blocks)}",
    )

    review_handle = compact(open_args[15]).lstrip("&") if len(open_args) == 16 else ""
    requirements = iter_calls(sign, "shlosilo_review_entropy_requirement_ffi")
    attempt_ids = iter_calls(sign, "shlosilo_review_attempt_id_ffi")
    prepares = iter_calls(sign, "shlosilo_attempt_prepare_ffi")
    pin(
        "sign_run consumes the exact review handle opened by review_gate",
        bool(review_handle)
        and len(requirements) == 1
        and compact(split_args(requirements[0].args)[0]) == review_handle
        and len(attempt_ids) == 1
        and compact(split_args(attempt_ids[0].args)[0]) == review_handle
        and len(prepares) == 1
        and compact(split_args(prepares[0].args)[0]) == review_handle,
        f"review_handle={review_handle!r}",
    )
    pin(
        "sign_run remains typed-only",
        compact(function_signature(src, "sign_run")).replace("unsignedint", "unsigned")
        == "staticvoidsign_run(constchar*type,constuint8_t*payload,unsignedplen)",
    )

    hit = function_body(src, "scan_ur_hit")
    review_calls = list(re.finditer(r"\breview_gate\s*\(", hit))
    sign_calls = list(re.finditer(r"\bsign_run\s*\(", hit))
    pin(
        "scan_ur_hit keeps exactly two live review/sign dispatches",
        len(review_calls) == 2 and len(sign_calls) == 2,
        f"review={len(review_calls)} sign={len(sign_calls)}",
    )
    dispatch_ok = len(review_calls) == 2 and len(sign_calls) == 2
    for review_call, sign_call in zip(review_calls, sign_calls):
        between = hit[review_call.end() : sign_call.start()]
        guard = re.search(r"if\s*\(\s*gate\s*<=\s*0\s*\)", between)
        dispatch_ok = (
            dispatch_ok
            and review_call.start() < sign_call.start()
            and guard is not None
            and "return;" in between[guard.start() :]
        )
    pin(
        "both live dispatch paths return on gate failure before sign_run",
        dispatch_ok,
    )

    render = function_body(src, "review_render")
    render_c = compact(render)
    pin(
        "review_render hard-wraps semantic lines with review_wrap helpers",
        bool(render)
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
        raw_literal_present(
            raw_function_body(raw, "review_render"),
            mask_comments(raw_function_body(raw, "review_render")),
            '"review unavailable - not signed"',
        )
        and re.search(r"\breturn\s+0\s*;", overflow) is not None,
    )

    wipe = function_body(src, "review_render_wipe")
    wipe_c = compact(wipe)
    pin(
        "wrapped review rows are file-scope and wiped on every render exit",
        "staticcharg_review_rows[UI_RV_LINES][REVIEW_WRAP_COLS+1];" in compact(src)
        and "staticconstchar*g_review_row_ptrs[UI_RV_LINES];" in compact(src)
        and "memset(g_review_rows,0,sizeof(g_review_rows));" in wipe_c
        and "memset(g_review_row_ptrs,0,sizeof(g_review_row_ptrs));" in wipe_c
        and all(
            has_call(gate[span.start : span.end], "review_render_wipe")
            for span in guard_blocks
        )
        and "review_render_wipe();" in after_loop
        and (
            has_call(expand_local_helpers(src, after_loop), "wipe_volatile_bytes")
            or re.search(r"\bmemset\s*\(", after_loop) is not None
        ),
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
        and re.search(
            r"_Static_assert\s*\(\s*UI_RV_FOOT_Y\s*>=\s*UI_RV_BODY_Y0\s*\+\s*"
            r"UI_RV_LINES\s*\*\s*UI_RV_LINE_PITCH",
            ui_src,
        )
        is not None
        and re.search(
            r"_Static_assert\s*\(\s*UI_RV_FOOT_Y\s*\+\s*UI_FONT_GLYPH_H\s*<=\s*"
            r"UI_FOOTER_L1_Y",
            ui_src,
        )
        is not None,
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

    pin("compiled review_wrap harness preserves 99/104-char lines", compiled_wrap_check())

    print()
    if fails:
        print(f"FAIL: {len(fails)} pin(s) broken: {', '.join(fails)}")
        return 1
    print("PASS: ForgeBox review handle route wiring contract holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
