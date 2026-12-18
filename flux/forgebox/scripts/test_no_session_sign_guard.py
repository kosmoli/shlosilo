#!/usr/bin/env python3
"""Host regression for the ForgeBox no-session sign guard.

The scan dispatch lives entirely in product_task.c. This test pins the
source-level routing contract with comments and literals masked:

  1. single-frame no-session sign requests prompt and keep scanning;
  2. multipart no-session completions prompt, reset intake, and keep scanning;
  3. neither path can reach sign_run, a fixture key, or a fixture arm;
  4. the dev console has no 'sign fixture' command or ProductSignFixtureArm
     wiring;
  5. live-session paths still review before the two typed sign dispatches;
  6. fixed prompt/failure copy, QR classification, latch behavior, and session
     lifecycle remain intact.

DYNAMIC half: not reachable from the host -- the guard is pure firmware C
routing (scan frame -> sign_run), with no FFI surface to drive it. The
on-device check remains: scan a sign request with no seed session and observe
"scan seed plate first" plus continued scanning.

Run: python3 flux/forgebox/scripts/test_no_session_sign_guard.py
"""

import re
import sys
from pathlib import Path

from test_product_entropy import (
    block_span,
    compact,
    count_identifier,
    function_body,
    has_call,
    iter_calls,
    mask_c,
    mask_comments,
    raw_function_body,
    raw_literal_present,
    ui_call_present,
)

REPO = Path(__file__).resolve().parents[3]
PRODUCT_TASK = REPO / "flux/forgebox/src/tasks/product_task.c"
SE_SMOKE = REPO / "flux/forgebox/src/tasks/se_smoke.c"
FAILURE_TEXT = REPO / "forms/failure_text.rs"

fails: list[str] = []


def pin(name: str, cond: bool, detail: str = "") -> None:
    tag = "ok  " if cond else "FAIL"
    print(f"  [{tag}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def block(src: str, opener: str) -> str:
    try:
        start = src.index(opener)
    except ValueError as exc:
        raise AssertionError(f"opener not found: {opener!r}") from exc
    span = block_span(src, start)
    return src[span.start : span.end]


def main() -> int:
    raw = PRODUCT_TASK.read_text(encoding="utf-8")
    src = mask_c(raw)
    comments_masked = mask_comments(raw)
    se_raw = SE_SMOKE.read_text(encoding="utf-8")
    se = mask_c(se_raw)
    se_comments_masked = mask_comments(se_raw)
    failure_src = FAILURE_TEXT.read_text(encoding="utf-8")

    print("== no-session sign guard (product_task.c)")

    prompt = function_body(src, "no_session_prompt")
    prompt_raw = raw_function_body(raw, "no_session_prompt")
    pin(
        "prompt lives in the STATUS slot (l1) with progress cleared",
        ui_call_present(prompt_raw, prompt, "UiScanProgress(0);")
        and ui_call_present(
            prompt_raw,
            prompt,
            'UiScanInfo("scan seed plate first", "", "", "");',
        ),
    )
    scan_step = function_body(src, "scan_step")
    pin(
        "status-slot lifecycle: QR out of view clears slot + re-arms prompt",
        count_identifier(src, "g_scan_miss") >= 1
        and count_identifier(scan_step, "g_no_session_prompted") >= 1
        and re.search(r"g_no_session_prompted\s*=\s*0\s*;", scan_step) is not None,
    )
    pin(
        "status slot empty by default + dev metrics removed from product face",
        ui_call_present(
            raw,
            src,
            'UiScanInfo("", "point camera at QR", "", "");',
        )
        and count_identifier(src, "UiScanMetrics") == 0
        and not raw_literal_present(raw, comments_masked, '"scanning..."'),
    )
    pin(
        "no-session prompt throttled once per state-entry",
        re.search(r"g_no_session_prompted\s*=\s*1\s*;", prompt) is not None
        and re.search(r"if\s*\(\s*g_no_session_prompted\s*\)", prompt) is not None
        and re.search(r"g_no_session_prompted\s*=\s*0\s*;", scan_step) is not None,
    )
    prompt_start = raw.find("static void no_session_prompt")
    hit_start = raw.find("static void scan_ur_hit")
    pin(
        "UI strings stay ASCII (font is ASCII-only)",
        prompt_start >= 0
        and hit_start > prompt_start
        and not any(ord(char) > 127 for char in raw[prompt_start:hit_start]),
    )

    hit = function_body(src, "scan_ur_hit")
    feed = hit.find("shlosilo_ur_decode_feed")
    classify = hit.find("ur_type_is_sign(ftype)")
    no_session_prompt = hit.find("no_session_prompt();")
    pin(
        "first-frame key-needing classification precedes the collector",
        0 <= classify < no_session_prompt < feed,
        f"classify={classify} prompt={no_session_prompt} feed={feed}",
    )
    pin(
        "frame-1 refusal for key-needing types without a session",
        0 <= no_session_prompt < feed
        and re.search(r"if\s*\(\s*g_key_session\s*==\s*NULL\s*\)", hit[:feed]) is not None,
    )

    single = block(hit, "if (slash2 == NULL && g_key_session == NULL)")
    pin(
        "single-frame no-session path contains no signer/fixture call",
        not has_call(single, "sign_run")
        and count_identifier(single, "g_fixture_sign_ok") == 0
        and count_identifier(single, "k_sign_idx12") == 0,
    )
    pin(
        "single-frame no-session path prompts and returns",
        has_call(single, "no_session_prompt")
        and re.search(r"\breturn\s*;", single) is not None,
    )
    type_filter = re.search(r"!\s*ur_type_is_sign\s*\(\s*g_ur_type\s*\)", single)
    prompt_call = re.search(r"\bno_session_prompt\s*\(", single)
    pin(
        "single-frame type filter runs before the no-session prompt",
        type_filter is not None
        and prompt_call is not None
        and type_filter.start() < prompt_call.start()
        and raw_literal_present(raw, comments_masked, '"not a sign request"'),
    )

    no_session_guards = list(re.finditer(r"if\s*\(\s*g_key_session\s*==\s*NULL\s*\)", hit))
    if not no_session_guards:
        multipart_guard = ""
    else:
        span = block_span(hit, no_session_guards[-1].start())
        multipart_guard = hit[span.start : span.end]
    pin(
        "multipart no-session path prompts, resets intake, and returns",
        has_call(multipart_guard, "no_session_prompt")
        and has_call(multipart_guard, "ur_intake_reset")
        and re.search(r"\breturn\s*;", multipart_guard) is not None
        and multipart_guard.index("no_session_prompt();")
        < multipart_guard.index("ur_intake_reset();")
        < multipart_guard.rindex("return;"),
    )
    pin(
        "multipart no-session path contains no signer/fixture call",
        not has_call(multipart_guard, "sign_run")
        and count_identifier(multipart_guard, "g_fixture_sign_ok") == 0
        and count_identifier(multipart_guard, "k_sign_idx12") == 0,
    )

    sign_calls = iter_calls(hit, "sign_run")
    typed_sign_calls = [
        call
        for call in sign_calls
        if compact(call.args) == "NULL,g_ur_type,g_ur_payload,plen"
    ]
    pin(
        "scan dispatch has exactly two typed live-session sign_run sites",
        len(sign_calls) == 2
        and len(typed_sign_calls) == 2
        and "sign_run(text," not in hit,
        f"count={len(sign_calls)}",
    )
    review_sites = list(re.finditer(r"\breview_gate\s*\(", hit))
    sign_sites = list(re.finditer(r"\bsign_run\s*\(", hit))
    live_route_ok = len(review_sites) == 2 and len(sign_sites) == 2
    for review_site, sign_site in zip(review_sites, sign_sites):
        between = hit[review_site.end() : sign_site.start()]
        guard = re.search(r"if\s*\(\s*gate\s*<=\s*0\s*\)", between)
        live_route_ok = (
            live_route_ok
            and review_site.start() < sign_site.start()
            and guard is not None
            and "return;" in between[guard.start() :]
        )
    pin(
        "both live-session sign paths follow a returning review gate",
        live_route_ok,
    )

    pin(
        "product_task.c has no fixture fallback/arm symbols",
        all(
            count_identifier(src, name) == 0
            for name in ("g_fixture_sign_ok", "ProductSignFixtureArm", "k_sign_idx12")
        ),
    )
    pin(
        "dev console has no fixture arm symbol or wiring",
        count_identifier(se, "ProductSignFixtureArm") == 0
        and count_identifier(se, "RunSignFixture") == 0
        and count_identifier(se, "g_fixture_sign_ok") == 0,
    )
    pin(
        "dev console has no 'sign fixture' command/help text",
        not raw_literal_present(se_raw, se_comments_masked, '"sign fixture"')
        and not raw_literal_present(se_raw, se_comments_masked, '"sign fixture (one-shot legacy anchor sign)"')
        and not raw_literal_present(se_raw, se_comments_masked, '"sign fixture - arm one-shot legacy fixture-key sign"'),
    )

    pin(
        "prompt copy remains the single line 'scan seed plate first'",
        raw_literal_present(prompt_raw, mask_comments(prompt_raw), '"scan seed plate first"')
        and not raw_literal_present(prompt_raw, mask_comments(prompt_raw), '"scan the plate first"'),
    )

    print("== injection red line (QR-derived text / failure templates)")
    pin(
        "UR type display goes through the fixed-name mapper",
        count_identifier(src, "ur_type_display") >= 4
        and count_identifier(src, "%.16s") == 0,
    )
    pin(
        "sign failure screen uses the fixed failure vocabulary",
        has_call(src, "shlosilo_sign_failure_text")
        and raw_literal_present(
            raw,
            comments_masked,
            '"sign failed\\nplease try again"',
        ),
    )
    pin(
        "scan failures are fixed templates",
        raw_literal_present(raw, comments_masked, '"scan failed"')
        and raw_literal_present(raw, comments_masked, '"code not recognized"')
        and has_call(src, "scan_notice_sticky")
        and has_call(src, "scan_notice_sticky_n"),
    )

    pairing = function_body(src, "pairing_run")
    pin(
        "failure latch: set on pairing fail, frames dropped, cleared on QR-away",
        re.search(r"\bg_ur_latch\s*=\s*1\s*;", pairing) is not None
        and re.search(r"if\s*\(\s*g_ur_latch\s*\)", hit) is not None
        and re.search(r"\bg_ur_latch\s*=\s*0\s*;", scan_step) is not None,
    )
    pin(
        "pairing failure vocabulary split by class",
        '\"OUTPUT FORMAT NOT RECOGNIZED\"' in failure_src
        and '\"OUTPUT SIGNATURE CHECK FAILED\"' in failure_src
        and '\"OUTPUT NOT FROM THIS SEED\"' in failure_src,
    )

    print()
    if fails:
        print(f"FAIL: {len(fails)} pin(s) broken: {', '.join(fails)}")
        return 1
    print("PASS: no-session sign guard wiring contract holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
