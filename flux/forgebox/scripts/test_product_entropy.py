#!/usr/bin/env python3
"""Static host regression for ForgeBox product-attempt entropy.

The product signing and pairing legs are firmware C and are not callable from
the host test suite. This guard therefore pins their source-level safety
contract using two explicit views of the same C source:

  * structural checks run on C with comments and literals blanked, preserving
    offsets and newlines, so comments/strings cannot impersonate code;
  * UI literal checks run separately on the raw source and verify the matching
    code skeleton in the masked view.

Pinned contract:
  * no constant 0x77 entropy in sign_run or pairing_run;
  * one checked TRNG fill per attempt, after allocation and before the
    entropy-consuming signer FFI;
  * every signer FFI actually receives the entropy buffer and its length;
  * g_sign_busy is set before acquisition and cleared on both outcomes;
  * acquisition failure returns before the signer, clears every output datum,
    wipes entropy, performs the leg's existing teardown, and shows fixed
    generic operator text;
  * entropy is volatile-wiped after the signer on every returning path;
  * the pre-existing success/failure copy and session routing remain intact.

Run from the repository root:
    python3 flux/forgebox/scripts/test_product_entropy.py

An optional source path lets the same regression check a disposable mutation
copy without touching the working tree:
    python3 flux/forgebox/scripts/test_product_entropy.py /path/to/product_task.c
"""

import re
import sys
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
DEFAULT_SOURCE = REPO / "flux/forgebox/src/tasks/product_task.c"

SIGN_FFI_NAMES = (
    "shlosilo_sign_session_view_ffi",
    "shlosilo_sign_ur_ffi",
    "shlosilo_sign_typed_ffi",
)
PAIR_FFI_NAME = "shlosilo_xmr_pairing_ffi"
FILL_NAME = "TrngFillChecked"
WIPE_NAME = "wipe_volatile_bytes"
FILL_ARGS = "entropy,sizeof(entropy),SIGN_TRNG_TIMEOUT_MS"
WIPE_ARGS = "entropy,sizeof(entropy)"

fails: list[str] = []


@dataclass(frozen=True)
class Call:
    name: str
    start: int
    end: int
    args: str


@dataclass(frozen=True)
class Span:
    start: int
    end: int


def pin(name: str, cond: bool, detail: str = "") -> None:
    tag = "ok  " if cond else "FAIL"
    print(f"  [{tag}] {name}" + (f" -- {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


def _blank(match: re.Match[str]) -> str:
    return "".join("\n" if ch == "\n" else " " for ch in match.group(0))


def mask_comments(src: str) -> str:
    """Blank comments only; preserve literals for preprocessor/UI checks."""
    return re.sub(r"//[^\n]*|/\*.*?\*/", _blank, src, flags=re.S)


def mask_c(src: str) -> str:
    """Blank comments and literals while preserving offsets and newlines."""
    return re.sub(
        r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
        _blank,
        src,
        flags=re.S,
    )


def compact(text: str) -> str:
    return re.sub(r"\s+", "", text)


def block_span(code: str, start: int) -> Span:
    """Return a brace-balanced span from an already-masked C view."""
    opening = code.find("{", start)
    if opening < 0:
        raise AssertionError(f"no opening brace at/after offset {start}")
    depth = 0
    for pos in range(opening, len(code)):
        if code[pos] == "{":
            depth += 1
        elif code[pos] == "}":
            depth -= 1
            if depth == 0:
                return Span(opening, pos + 1)
    raise AssertionError(f"unbalanced block at offset {start}")


def function_span(code: str, name: str) -> Span | None:
    match = re.search(rf"static\s+void\s+{re.escape(name)}\s*\(", code)
    if not match:
        return None
    return block_span(code, match.start())


def balanced_paren_span(code: str, opening: int) -> Span:
    """Return a balanced-parenthesis span from an already-masked C view."""
    if opening >= len(code) or code[opening] != "(":
        raise AssertionError(f"expected '(' at offset {opening}")
    depth = 0
    for pos in range(opening, len(code)):
        if code[pos] == "(":
            depth += 1
        elif code[pos] == ")":
            depth -= 1
            if depth == 0:
                return Span(opening, pos + 1)
    raise AssertionError(f"unbalanced parentheses at offset {opening}")


def iter_calls(code: str, names: str | tuple[str, ...]) -> list[Call]:
    """Find real calls and extract balanced argument text from masked C."""
    if isinstance(names, str):
        names = (names,)
    alternation = "|".join(re.escape(name) for name in names)
    pattern = re.compile(rf"\b(?P<name>{alternation})\s*\(")
    calls: list[Call] = []
    for match in pattern.finditer(code):
        opening = match.end() - 1
        try:
            parens = balanced_paren_span(code, opening)
        except AssertionError:
            continue
        calls.append(
            Call(
                name=match.group("name"),
                start=match.start(),
                end=parens.end,
                args=code[opening + 1 : parens.end - 1],
            )
        )
    return calls


def split_args(args: str) -> list[str]:
    """Split top-level C arguments; nested calls/initializers stay intact."""
    parts: list[str] = []
    depth = 0
    start = 0
    for pos, ch in enumerate(args):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(args[start:pos].strip())
            start = pos + 1
    parts.append(args[start:].strip())
    return parts


def has_arg(call: Call, expected: str) -> bool:
    return any(compact(arg) == compact(expected) for arg in split_args(call.args))


def has_call(code: str, name: str) -> bool:
    return bool(iter_calls(code, name))


def call_with_args(code: str, name: str, expected_args: str) -> bool:
    return any(
        call.name == name and compact(call.args) == compact(expected_args)
        for call in iter_calls(code, name)
    )


def exact_wipes(code: str) -> list[Call]:
    return [
        call
        for call in iter_calls(code, WIPE_NAME)
        if compact(call.args) == WIPE_ARGS
    ]


def fill_failure_span(code: str, fill: Call) -> Span | None:
    """Locate the real `if (TrngFillChecked(...) != 0)` body in masked C."""
    for match in re.finditer(r"\bif\s*\(", code):
        opening = match.end() - 1
        try:
            parens = balanced_paren_span(code, opening)
        except AssertionError:
            continue
        condition = code[opening + 1 : parens.end - 1]
        if not (parens.start < fill.start and fill.end <= parens.end):
            continue
        if re.search(r"!=\s*0\s*$", condition) is None:
            continue
        return block_span(code, match.start())
    return None


def actual_signer_calls(name: str, code: str) -> list[Call]:
    if name == "sign_run":
        return iter_calls(code, SIGN_FFI_NAMES)
    calls: list[Call] = []
    for call in iter_calls(code, PAIR_FFI_NAME):
        args = split_args(call.args)
        if len(args) >= 3 and [compact(arg) for arg in args[:3]] == [
            "g_key_session",
            "payload",
            "plen",
        ]:
            calls.append(call)
    return calls


def one_assignment(text: str, pattern: str) -> bool:
    return len(re.findall(pattern, text)) == 1


def search_pos(text: str, pattern: str) -> int:
    match = re.search(pattern, text)
    return match.start() if match else -1


def raw_literal_present(raw: str, comments_masked: str, literal: str) -> bool:
    """Read UI text from raw source, rejecting matches that exist only in comments."""
    return literal in raw and literal in comments_masked


def ui_call_present(raw: str, masked: str, expected: str) -> bool:
    """Require both the exact raw UI literals and real masked call structure."""
    return expected in raw and mask_c(expected) in masked


def check_leg(name: str, raw_body: str, masked_body: str) -> Span | None:
    print(f"== {name} (structural checks: masked C)")
    body = masked_body
    if not body:
        pin(f"{name}: function found", False)
        return None

    pin(
        f"{name}: no constant 0x77 entropy",
        re.search(r"\b0[xX]77[uUlL]*\b", body) is None,
    )
    pin(
        f"{name}: no raw TrngGet acquisition",
        not iter_calls(body, "TrngGet"),
    )

    fills = iter_calls(body, FILL_NAME)
    valid_fill = len(fills) == 1 and compact(fills[0].args) == FILL_ARGS
    pin(
        f"{name}: exactly one checked fill with the fixed timeout",
        valid_fill,
        f"calls={len(fills)} args={[compact(call.args) for call in fills]}",
    )
    fill = fills[0] if len(fills) == 1 else None

    ffis = actual_signer_calls(name, body)
    pin(
        f"{name}: entropy-consuming signer FFI present",
        len(ffis) == (3 if name == "sign_run" else 1),
        f"count={len(ffis)}",
    )
    pin(
        f"{name}: every signer FFI receives the entropy buffer and length",
        bool(ffis)
        and all(has_arg(call, "entropy") and has_arg(call, "sizeof(entropy)") for call in ffis),
    )
    pin(
        f"{name}: checked fill precedes every signer FFI",
        fill is not None and all(fill.start < ffi.start for ffi in ffis),
    )

    if name == "sign_run":
        alloc_patterns = (
            r"g_sign_out\s*=\s*\(uint8_t\s*\*\)\s*ExtMalloc\s*\(\s*SIGN_OUT_MAX\s*\)\s*;",
            r"ws\s*=\s*\(uint8_t\s*\*\)\s*ExtMalloc\s*\(\s*ws_need\s*\)\s*;",
            r"gencache_prepare\s*\(\s*\)\s*;",
        )
    else:
        alloc_patterns = (
            r"ws_raw\s*=\s*\(uint8_t\s*\*\)\s*ExtMalloc\s*\(\s*ws_need\s*\+\s*15u\s*\)\s*;",
            r"crash_bb_phase\s*\(\s*CRASH_PHASE_PAIR_ALLOC\s*\)\s*;",
        )
    alloc_positions = [search_pos(body, pattern) for pattern in alloc_patterns]
    pin(
        f"{name}: checked fill follows review/allocation setup",
        fill is not None and all(pos >= 0 and pos < fill.start for pos in alloc_positions),
    )

    busy_set = list(re.finditer(r"\bg_sign_busy\s*=\s*1\s*;", body))
    pin(
        f"{name}: g_sign_busy is set once before acquisition",
        len(busy_set) == 1 and fill is not None and busy_set[0].start() < fill.start,
    )

    failure_span = fill_failure_span(body, fill) if fill is not None else None
    failure = body[failure_span.start : failure_span.end] if failure_span else ""
    pin(f"{name}: checked-fill failure branch found", failure_span is not None)
    pin(
        f"{name}: failure branch precedes the signer and returns",
        failure_span is not None
        and all(failure_span.end <= ffi.start for ffi in ffis)
        and re.search(r"\breturn\s*;", failure) is not None,
    )
    pin(
        f"{name}: failure branch never calls a signer FFI",
        failure_span is not None and not actual_signer_calls(name, failure),
    )
    pin(
        f"{name}: failure clears local/global output and known timing",
        one_assignment(failure, r"\bout_len\s*=\s*0\s*;")
        and one_assignment(failure, r"\bg_sign_out_len\s*=\s*0\s*;")
        and one_assignment(failure, r"\bg_last_sign_known\s*=\s*0\s*;")
        and call_with_args(failure, "UiSetSignMs", "g_last_sign_ms,0"),
    )
    pin(
        f"{name}: failure clears g_sign_busy before returning",
        one_assignment(failure, r"\bg_sign_busy\s*=\s*0\s*;"),
    )
    pin(
        f"{name}: failure wipes entropy",
        len(exact_wipes(failure)) == 1,
    )

    wipes = exact_wipes(body)
    pin(
        f"{name}: one failure wipe plus one post-FFI wipe",
        len(wipes) == 2 and len(exact_wipes(failure)) == 1,
        f"count={len(wipes)}",
    )
    success_wipe: Call | None = None
    if len(wipes) == 2 and failure_span is not None:
        outside = [
            wipe
            for wipe in wipes
            if not (failure_span.start <= wipe.start < failure_span.end)
        ]
        success_wipe = outside[0] if len(outside) == 1 else None
    pin(
        f"{name}: entropy is wiped after every signer FFI",
        success_wipe is not None
        and all(ffi.end < success_wipe.start for ffi in ffis)
        and all(
            re.search(r"\breturn\s*;", body[ffi.end : success_wipe.start]) is None
            for ffi in ffis
        ),
    )
    pin(
        f"{name}: g_sign_busy is cleared after the signer",
        success_wipe is not None
        and any(
            match.start() > max((ffi.end for ffi in ffis), default=-1)
            and match.start() < success_wipe.start
            for match in re.finditer(r"\bg_sign_busy\s*=\s*0\s*;", body)
        ),
    )

    if name == "sign_run":
        pin(
            "sign_run: failure frees workspace/output and consumes review",
            call_with_args(failure, "ExtFree", "ws")
            and call_with_args(failure, "ExtFree", "g_sign_out")
            and one_assignment(failure, r"\bg_sign_out\s*=\s*NULL\s*;")
            and one_assignment(failure, r"\bg_reviewed_valid\s*=\s*0\s*;"),
        )
        pin(
            "sign_run: failure uses existing session/intake teardown",
            has_call(failure, "key_session_close") and has_call(failure, "ur_intake_reset"),
        )
        pin(
            "sign_run: failure holds the fixed result page for retry after home",
            call_with_args(
                failure,
                "UiSetPayload",
                "SIGN_ENTROPY_FAIL_TEXT,(uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT)",
            )
            and has_call(failure, "hold_failure_page"),
        )
        pin(
            "sign_run: failure cannot append diagnostics to operator text",
            not has_call(failure, "strncat")
            and not has_call(failure, "snprintf")
            and not has_call(failure, "shlosilo_sign_failure_text"),
        )
        close_match = re.search(r"\bkey_session_close\s*\(", body[success_wipe.start :]) if success_wipe else None
        reset_match = re.search(r"\bur_intake_reset\s*\(", body[success_wipe.start :]) if success_wipe else None
        close_pos = success_wipe.start + close_match.start() if close_match and success_wipe else -1
        reset_pos = success_wipe.start + reset_match.start() if reset_match and success_wipe else -1
        pin(
            "sign_run: existing post-FFI session/intake teardown preserved",
            success_wipe is not None and close_pos > success_wipe.start and reset_pos > close_pos,
        )
    else:
        pin(
            "pairing_run: failure frees aligned workspace/output",
            call_with_args(failure, "ExtFree", "ws_raw")
            and call_with_args(failure, "ExtFree", "g_sign_out")
            and one_assignment(failure, r"\bg_sign_out\s*=\s*NULL\s*;"),
        )
        pin(
            "pairing_run: failure resets intake and crash phase, stays on scan",
            has_call(failure, "ur_intake_reset")
            and has_call(failure, "crash_bb_phase_clear")
            and not call_with_args(failure, "UiGotoPage", "UI_PAGE_WELCOME")
            and not has_call(failure, "hold_failure_page"),
        )
        pin(
            "pairing_run: entropy failure preserves the live pairing session",
            not has_call(failure, "key_session_close"),
        )
        pin(
            "pairing_run: failure cannot call dynamic pairing failure text",
            not has_call(failure, "shlosilo_pairing_failure_reason")
            and not has_call(failure, "shlosilo_pairing_failure_hint"),
        )
        pin(
            "pairing_run: existing FFI failure vocabulary preserved",
            call_with_args(body, "shlosilo_pairing_failure_reason", "rc")
            and call_with_args(body, "shlosilo_pairing_failure_hint", "rc"),
        )
        pin(
            "pairing_run: existing success session/QR routing preserved",
            one_assignment(body, r"\bg_pairing_qr\s*=\s*1\s*;")
            and not has_call(body, "key_session_close"),
        )

    return failure_span


def check_leg_ui(name: str, raw_body: str, masked_body: str, failure_span: Span | None) -> None:
    """UI literal checks are deliberately separate and read the raw source."""
    print(f"== {name} (UI literal checks: raw C)")
    comments_masked = mask_comments(raw_body)
    if name == "sign_run":
        pin(
            "sign_run: existing success copy preserved",
            raw_literal_present(
                raw_body,
                comments_masked,
                '"sign ok: %u bytes in %ums\\nout type: %s\\n"',
            ),
        )
        return

    raw_failure = raw_body[failure_span.start : failure_span.end] if failure_span else ""
    pin(
        "pairing_run: failure shows only fixed generic operator text",
        ui_call_present(
            raw_failure,
            masked_body[failure_span.start : failure_span.end] if failure_span else "",
            'scan_notice_sticky("pairing failed", "please try again", "keep scanning...");',
        ),
    )
    pin(
        "pairing_run: existing success copy preserved",
        ui_call_present(
            raw_body,
            masked_body,
            'UiSetLast("key images ready - scan with Cake");',
        ),
    )


def main() -> int:
    source = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_SOURCE
    if not source.is_file():
        print(f"FAIL: source not found: {source}")
        return 1
    raw_src = source.read_text(encoding="utf-8")
    code_src = mask_c(raw_src)
    comments_masked_src = mask_comments(raw_src)
    print(f"== ForgeBox product entropy ({source})")
    print("== global structural checks (masked C)")

    pin(
        "drv_trng.h is included",
        re.search(r'^\s*#\s*include\s+"drv_trng\.h"', comments_masked_src, re.M)
        is not None,
    )
    timeout_defs = re.findall(
        r"^\s*#\s*define\s+SIGN_TRNG_TIMEOUT_MS\s+(\S+)",
        comments_masked_src,
        re.M,
    )
    pin(
        "overall entropy timeout is fixed at 1000 ms",
        len(timeout_defs) == 1 and timeout_defs[0].lower() in {"1000", "1000u"},
        f"definitions={timeout_defs}",
    )
    pin(
        "g_sign_busy remains a cross-task volatile flag",
        re.search(r"static\s+volatile\s+uint8_t\s+g_sign_busy\s*;", code_src)
        is not None,
    )

    print("== global UI literal checks (raw C)")
    sign_failure_define = re.compile(
        r'^\s*#\s*define\s+SIGN_ENTROPY_FAIL_TEXT\s+'
        r'"sign failed\\nplease try again"\s*$',
        re.M,
    )
    pin(
        "fixed sign entropy-failure copy is generic and diagnostic-free",
        sign_failure_define.search(raw_src) is not None
        and sign_failure_define.search(comments_masked_src) is not None,
    )

    failure_spans: dict[str, Span | None] = {}
    masked_bodies: dict[str, str] = {}
    for name in ("sign_run", "pairing_run"):
        span = function_span(code_src, name)
        if span is None:
            check_leg(name, "", "")
            check_leg_ui(name, "", "", None)
            failure_spans[name] = None
            continue
        raw_body = raw_src[span.start : span.end]
        masked_body = code_src[span.start : span.end]
        masked_bodies[name] = masked_body
        failure_spans[name] = check_leg(name, raw_body, masked_body)
        check_leg_ui(name, raw_body, masked_body, failure_spans[name])

    pin(
        "existing sign FFI failure vocabulary preserved",
        call_with_args(masked_bodies.get("sign_run", ""), "shlosilo_sign_failure_text", "rc"),
    )

    print()
    if fails:
        print(f"FAIL: {len(fails)} pin(s) broken: {', '.join(fails)}")
        return 1
    print("PASS: ForgeBox product entropy acquisition contract holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
