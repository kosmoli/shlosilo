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

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
PRODUCT_TASK = REPO / "flux/forgebox/src/tasks/product_task.c"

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
        "shlosilo_ur_type_review_needs_key_ffi(" in no_key
        and 'UiSetLast("review unavailable - not signed");' in no_key
        and "return 0;" in no_key
        and (not no_key or gate.index(no_key) < gate.index(ws_query)),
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
        and gate.index("g_reviewed_valid = 1;") < gate.index("review_render();"),
    )
    pin(
        "review page rendering and review-page routing are preserved",
        "review_render();" in gate and "UiGotoPage(UI_PAGE_REVIEW);" in gate,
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

    print()
    if fails:
        print(f"FAIL: {len(fails)} pin(s) broken: {', '.join(fails)}")
        return 1
    print("PASS: ForgeBox review session route wiring contract holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
