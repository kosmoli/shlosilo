#!/usr/bin/env python3
"""Static host regression for the ForgeBox handle-chain entropy contract.

The product signing and pairing legs are firmware C and are not callable from
the host test suite. This guard therefore pins their source-level safety
contract using two explicit views of the same C source:

  * structural checks run on C with comments and literals blanked, preserving
    offsets and newlines, so comments/strings cannot impersonate code;
  * UI literal checks run separately on the raw source and verify the matching
    code skeleton in the masked view.

Pinned contract:
  * no legacy sign/review/pairing entry or fixture-key symbol remains;
  * the only direct TrngFillChecked call is inside product_trng_fill;
  * each Once request opens a source, acquires request entropy bound to the
    reviewed attempt id, then closes the source before prepare/sign;
  * deterministic requests prepare with NULL entropy;
  * live handles are closed on failure, consumed slots are cleared, and
    caller workspaces are wiped;
  * output/review capacities come from the FFI queries;
  * existing fixed UI copy, QR routing, session/intake teardown, timing
    diagnostics, KI merge, and pairing-beat ownership remain intact.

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

LEGACY_FFI_NAMES = (
    "shlosilo_sign_ffi",
    "shlosilo_sign_ur_ffi",
    "shlosilo_sign_typed_ffi",
    "shlosilo_sign_session_ffi",
    "shlosilo_sign_session_view_ffi",
    "shlosilo_review_ffi",
    "shlosilo_review_session_ffi",
    "shlosilo_review_ws_len",
    "shlosilo_review_session_ws_len",
    "shlosilo_xmr_pairing_ffi",
)
FIXTURE_SYMBOLS = (
    "g_fixture_sign_ok",
    "ProductSignFixtureArm",
    "k_sign_idx12",
)
FILL_NAME = "TrngFillChecked"
WIPE_NAME = "wipe_volatile_bytes"
TEARDOWN_ONLY_HELPERS = {"key_session_close", "ur_intake_reset"}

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


@dataclass(frozen=True)
class Function:
    name: str
    start: int
    opening_brace: int
    body: Span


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


def is_zero_literal(text: str) -> bool:
    return compact(text) in {"0", "0u", "0ul", "0ull", "UINT64_C(0)"}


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


def iter_functions(code: str) -> list[Function]:
    """Find function definitions, not prototypes, in masked C."""
    pattern = re.compile(
        r"\b(?:static\s+)?(?:(?:void|int|unsigned(?:\s+int)?|uint32_t|bool)\s+|uint8_t\s*\*\s*)"
        r"([A-Za-z_]\w*)\s*\("
    )
    found: list[Function] = []
    for match in pattern.finditer(code):
        opening = match.end() - 1
        try:
            parens = balanced_paren_span(code, opening)
        except AssertionError:
            continue
        pos = parens.end
        while pos < len(code) and code[pos].isspace():
            pos += 1
        if pos >= len(code) or code[pos] != "{":
            continue
        try:
            body = block_span(code, pos)
        except AssertionError:
            continue
        found.append(Function(match.group(1), match.start(), pos, body))
    return found


def function(code: str, name: str) -> Function | None:
    return next((item for item in iter_functions(code) if item.name == name), None)


def function_span(code: str, name: str) -> Span | None:
    item = function(code, name)
    return item.body if item else None


def function_body(code: str, name: str) -> str:
    span = function_span(code, name)
    return code[span.start : span.end] if span else ""


def raw_function_body(raw_src: str, name: str) -> str:
    span = function_span(mask_c(raw_src), name)
    return raw_src[span.start : span.end] if span else ""


def function_signature(code: str, name: str) -> str:
    item = function(code, name)
    return code[item.start : item.opening_brace] if item else ""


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


def call_with_args(code: str, name: str, expected_args: str) -> bool:
    return any(
        call.name == name and compact(call.args) == compact(expected_args)
        for call in iter_calls(code, name)
    )


def has_call(code: str, name: str) -> bool:
    return bool(iter_calls(code, name))


def count_identifier(code: str, name: str) -> int:
    return len(re.findall(rf"\b{re.escape(name)}\b", code))


def assignment_var_for_call(code: str, call: Call) -> str | None:
    prefix = code[max(0, call.start - 240) : call.start]
    match = re.search(r"([A-Za-z_]\w*)\s*=\s*$", prefix)
    return match.group(1) if match else None


def failure_span_for_call(code: str, call: Call) -> Span | None:
    """Find a post-call `rc != 0`/`rc < 0` guard, or a direct call guard."""
    var = assignment_var_for_call(code, call)
    failure_compare = r"(?:!=\s*0|<\s*0)"
    for match in re.finditer(r"\bif\s*\(", code):
        opening = match.end() - 1
        try:
            parens = balanced_paren_span(code, opening)
        except AssertionError:
            continue
        condition = code[opening + 1 : parens.end - 1]
        direct = call.start >= parens.start and call.end <= parens.end
        assigned = (
            var is not None
            and match.start() >= call.end
            and re.search(rf"\b{re.escape(var)}\s*{failure_compare}\b", condition)
        )
        if (direct or assigned) and re.search(failure_compare, condition):
            return block_span(code, match.start())
    return None


def containing_if_condition(code: str, call: Call) -> str:
    """Return the innermost if condition whose block contains call."""
    best_start = -1
    condition = ""
    for match in re.finditer(r"\bif\s*\(", code):
        opening = match.end() - 1
        try:
            parens = balanced_paren_span(code, opening)
            span = block_span(code, match.start())
        except AssertionError:
            continue
        if span.start <= call.start < span.end and match.start() > best_start:
            best_start = match.start()
            condition = code[opening + 1 : parens.end - 1]
    return condition


def once_span_for_requirement(code: str, requirement_call: Call) -> Span | None:
    """Find the Once branch for an assigned entropy-requirement query."""
    var = assignment_var_for_call(code, requirement_call)
    if var is None:
        return None
    for match in re.finditer(r"\bif\s*\(", code):
        opening = match.end() - 1
        try:
            parens = balanced_paren_span(code, opening)
        except AssertionError:
            continue
        condition = compact(code[opening + 1 : parens.end - 1])
        if re.search(rf"\b{re.escape(var)}\s*(?:==\s*1|!=0|>0)\b", condition):
            return block_span(code, match.start())
    return None


def success_guard_span(code: str) -> Span | None:
    """Find the common `rc != 0 || session == NULL` failure guard."""
    for match in re.finditer(r"\bif\s*\(", code):
        opening = match.end() - 1
        try:
            parens = balanced_paren_span(code, opening)
        except AssertionError:
            continue
        condition = compact(code[opening + 1 : parens.end - 1])
        if "rc!=0" in condition and "g_key_session==NULL" in condition:
            return block_span(code, match.start())
    return None


def expand_local_helpers(
    code: str,
    body: str,
    depth: int = 3,
    excluded_names: set[str] | None = None,
) -> str:
    """Include local helper bodies for cleanup assertions."""
    excluded = set(excluded_names or ())
    scopes = [body]
    seen: set[str] = set()
    frontier = [body]
    for _ in range(depth):
        next_frontier: list[str] = []
        for scope in frontier:
            for item in iter_functions(code):
                if (
                    item.name in seen
                    or item.name in excluded
                    or item.name in {"sign_run", "pairing_run", "review_gate"}
                    or not has_call(scope, item.name)
                ):
                    continue
                seen.add(item.name)
                helper = code[item.body.start : item.body.end]
                scopes.append(helper)
                next_frontier.append(helper)
        frontier = next_frontier
        if not frontier:
            break
    return "\n".join(scopes)


def raw_literal_present(raw: str, comments_masked: str, literal: str) -> bool:
    """Read UI text from raw source, rejecting matches that exist only in comments."""
    return literal in raw and literal in comments_masked


def ui_call_present(raw: str, masked: str, expected: str) -> bool:
    """Require both the exact raw UI literals and real masked call structure."""
    return expected in raw and mask_c(expected) in masked


def ordered(calls: list[Call]) -> bool:
    return all(left.end <= right.start for left, right in zip(calls, calls[1:]))


def check_session_identity(code: str, comments_masked: str) -> None:
    print("== session identity (masked C)")
    pin(
        "g_session_id is a 32-byte product-session identifier",
        re.search(r"static\s+uint8_t\s+g_session_id\s*\[\s*32\s*\]\s*;", code)
        is not None,
    )
    close = function_body(code, "key_session_close")
    pin(
        "key_session_close zeroizes g_session_id",
        call_with_args(
            expand_local_helpers(code, close),
            WIPE_NAME,
            "g_session_id,sizeof(g_session_id)",
        )
        or call_with_args(
            expand_local_helpers(code, close),
            "memset",
            "g_session_id,0,sizeof(g_session_id)",
        ),
    )

    open_names = (
        "shlosilo_keysource_qr_open_ffi",
        "shlosilo_keysource_se_open_ffi",
    )
    for name in ("ProductKeySeUnlock", "ProductKeyNew", "seed_confirm_step"):
        body = function_body(code, name)
        opens = iter_calls(body, open_names)
        guard = success_guard_span(body)
        pin(
            f"{name}: generates g_session_id after the successful key-source open",
            bool(opens)
            and guard is not None
            and call_with_args(
                expand_local_helpers(code, body[guard.end :]),
                "TrngGet",
                "g_session_id,sizeof(g_session_id)",
            ),
            f"open_calls={len(opens)} guard={bool(guard)}",
        )


def check_callback(code: str) -> None:
    print("== entropy callback (masked C)")
    callback = function_body(code, "product_trng_fill")
    fills = iter_calls(code, FILL_NAME)
    callback_fills = iter_calls(callback, FILL_NAME)
    pin("product_trng_fill callback wrapper exists", bool(callback))
    pin(
        "TrngFillChecked appears exactly once in product_task.c",
        len(fills) == 1,
        f"calls={len(fills)}",
    )
    pin(
        "the only TrngFillChecked call is inside product_trng_fill",
        len(callback_fills) == 1 and len(fills) == 1,
    )
    pin(
        "product_trng_fill uses the fixed timeout and returns a status",
        len(callback_fills) == 1
        and len(split_args(callback_fills[0].args)) == 3
        and compact(split_args(callback_fills[0].args)[2]) == "SIGN_TRNG_TIMEOUT_MS"
        and re.search(r"\breturn\b", callback) is not None,
    )


def check_workspace_carving(code: str) -> None:
    print("== request workspace carving (masked C)")
    sign = function_body(code, "sign_run")
    pairing = function_body(code, "pairing_run")
    review = function_body(code, "review_gate")
    combined = expand_local_helpers(code, "\n".join((review, sign, pairing)))

    queries = (
        "shlosilo_review_handle_ws_len",
        "shlosilo_entropy_source_ws_len",
        "shlosilo_request_entropy_ws_len",
        "shlosilo_attempt_ws_len",
        "shlosilo_sign_ws_len",
        "shlosilo_sign_scratch_len",
        "shlosilo_review_lines_cap_ffi",
        "shlosilo_sign_output_cap_ffi",
    )
    for query in queries:
        pin(f"workspace/capacity query is wired: {query}", has_call(combined, query))

    pin(
        "review lines no longer use the limits-header projection",
        count_identifier(code, "SHLOSILO_LIMITS_REVIEW_LINES_MAX") == 0,
    )
    pin(
        "signed output no longer uses the limits-header projection",
        count_identifier(code, "SIGN_OUT_MAX") == 0
        and count_identifier(code, "SHLOSILO_LIMITS_SIGN_OUTPUT_BYTES") == 0,
    )

    allocators = [
        item.name
        for item in iter_functions(code)
        if has_call(code[item.body.start : item.body.end], "ExtMalloc")
        and re.search(
            r"\+\s*(?:15[uUlL]*|0[xX][fF][uUlL]*)\s*\).*?&\s*~\s*\(uintptr_t\)\s*(?:15[uUlL]*|0[xX][fF][uUlL]*)",
            code[item.body.start : item.body.end],
            re.S,
        )
    ]
    pin("a 16-byte-aligned PSRAM workspace allocator/carver exists", bool(allocators))
    for name, body in (("review_gate", review), ("sign_run", sign), ("pairing_run", pairing)):
        scope = expand_local_helpers(code, body)
        direct_align = re.search(
            r"\+\s*(?:15[uUlL]*|0[xX][fF][uUlL]*)\s*\).*?&\s*~\s*\(uintptr_t\)\s*(?:15[uUlL]*|0[xX][fF][uUlL]*)",
            scope,
            re.S,
        )
        helper_align = any(has_call(body, helper) for helper in allocators)
        pin(
            f"{name}: workspace is 16-byte aligned",
            bool(direct_align or helper_align),
        )
        zero_calls = [
            call
            for call in iter_calls(scope, "memset")
            if len(split_args(call.args)) == 3
            and compact(split_args(call.args)[1]) == "0"
            and compact(split_args(call.args)[0])
            not in {"g_review_lines", "g_review_rows", "g_review_row_ptrs"}
        ]
        pin(
            f"{name}: workspace is zero-initialized before handle use",
            bool(zero_calls),
        )

    review_opens = iter_calls(review, "shlosilo_review_open_ffi")
    review_line_zeroes = [
        call
        for call in iter_calls(review, "memset")
        if len(split_args(call.args)) == 3
        and compact(split_args(call.args)[0]) == "g_review_lines"
        and compact(split_args(call.args)[1]) == "0"
    ]
    pin(
        "review_gate: packed review lines are zeroed before review_open",
        len(review_opens) == 1
        and any(call.end < review_opens[0].start for call in review_line_zeroes),
    )


def check_sign(code: str, raw_src: str) -> None:
    print("== sign_run handle chain (masked C)")
    body = function_body(code, "sign_run")
    if not body:
        pin("sign_run: function found", False)
        return

    signature = compact(function_signature(code, "sign_run")).replace(
        "unsignedint", "unsigned"
    )
    pin(
        "sign_run is typed-only",
        signature
        == "staticvoidsign_run(constchar*type,constuint8_t*payload,unsignedplen)",
        signature,
    )
    pin("sign_run: no uri/fixture branch remains", count_identifier(body, "uri") == 0)
    pin(
        "sign_run: signed output capacity comes from shlosilo_sign_output_cap_ffi",
        has_call(body, "shlosilo_sign_output_cap_ffi")
        and count_identifier(body, "SIGN_OUT_MAX") == 0,
    )

    requirement_calls = iter_calls(body, "shlosilo_review_entropy_requirement_ffi")
    attempt_id_calls = iter_calls(body, "shlosilo_review_attempt_id_ffi")
    source_opens = iter_calls(body, "shlosilo_entropy_source_open_ffi")
    acquires = iter_calls(body, "shlosilo_request_entropy_acquire_ffi")
    source_closes = iter_calls(body, "shlosilo_entropy_source_close_ffi")
    prepares = iter_calls(body, "shlosilo_attempt_prepare_ffi")
    signs = iter_calls(body, "shlosilo_sign_prepared_ffi")
    sign_cleanups = iter_calls(body, "sign_attempt_cleanup")
    attempt_closes = iter_calls(body, "shlosilo_attempt_close_ffi")
    entropy_closes = iter_calls(body, "shlosilo_request_entropy_close_ffi")
    review_closes = iter_calls(body, "shlosilo_review_close_ffi")

    pin(
        "sign_run: queries the reviewed entropy requirement exactly once",
        len(requirement_calls) == 1,
        f"count={len(requirement_calls)}",
    )
    pin(
        "sign_run: queries the reviewed attempt id exactly once",
        len(attempt_id_calls) == 1
        and len(split_args(attempt_id_calls[0].args)) == 2
        and compact(split_args(attempt_id_calls[0].args)[1]) != "NULL",
        f"count={len(attempt_id_calls)}",
    )
    pin(
        "sign_run: one source open/acquire/close chain",
        len(source_opens) == 1 and len(acquires) == 1 and len(source_closes) == 1,
        f"open={len(source_opens)} acquire={len(acquires)} close={len(source_closes)}",
    )
    pin(
        "sign_run: source open uses product_trng_fill",
        len(source_opens) == 1
        and len(split_args(source_opens[0].args)) == 5
        and compact(split_args(source_opens[0].args)[2]) == "product_trng_fill",
    )
    pin(
        "sign_run: acquire is bound to the reviewed attempt id",
        len(acquires) == 1
        and len(split_args(acquires[0].args)) == 5
        and compact(split_args(acquires[0].args)[1])
        == compact(split_args(attempt_id_calls[0].args)[1])
        if acquires and attempt_id_calls
        else False,
    )
    pin(
        "sign_run: source open -> acquire -> close ordering",
        len(source_opens) == 1
        and len(acquires) == 1
        and len(source_closes) == 1
        and ordered([source_opens[0], acquires[0], source_closes[0]]),
    )
    pin(
        "sign_run: exactly one attempt_prepare and one sign_prepared",
        len(prepares) == 1 and len(signs) == 1,
        f"prepare={len(prepares)} sign={len(signs)}",
    )
    pin(
        "sign_run: prepare precedes sign and receives review/entropy/workspace",
        len(prepares) == 1
        and len(split_args(prepares[0].args)) == 5
        and compact(split_args(prepares[0].args)[0])
        == compact(split_args(requirement_calls[0].args)[0])
        and compact(split_args(prepares[0].args)[1]) != "NULL"
        and len(signs) == 1
        and prepares[0].end < signs[0].start,
    )
    pin(
        "sign_run: sign_prepared has the frozen ten-argument shape",
        len(signs) == 1
        and len(split_args(signs[0].args)) == 10
        and compact(split_args(signs[0].args)[0])
        == compact(split_args(prepares[0].args)[4]).lstrip("&")
        and has_arg(signs[0], "g_pairing_ki")
        and has_arg(signs[0], "g_pairing_ki_n"),
    )

    once = once_span_for_requirement(body, requirement_calls[0]) if requirement_calls else None
    once_text = body[once.start : once.end] if once else ""
    pin("sign_run: Once requirement branch found", once is not None)
    pin(
        "sign_run: source chain is inside the Once branch",
        bool(once_text)
        and len(iter_calls(once_text, "shlosilo_entropy_source_open_ffi")) == 1
        and len(iter_calls(once_text, "shlosilo_request_entropy_acquire_ffi")) == 1
        and len(iter_calls(once_text, "shlosilo_entropy_source_close_ffi")) == 1,
    )
    pin(
        "sign_run: deterministic path starts with NULL entropy",
        re.search(r"\bentropy\s*=\s*NULL\s*;", body[: once.start] if once else body)
        is not None,
    )
    pin(
        "sign_run: source closes before attempt_prepare",
        len(source_closes) == 1
        and len(prepares) == 1
        and source_closes[0].end < prepares[0].start,
    )

    requirement_failure = (
        failure_span_for_call(body, requirement_calls[0]) if requirement_calls else None
    )
    requirement_failure_text = (
        body[requirement_failure.start : requirement_failure.end]
        if requirement_failure
        else ""
    )
    requirement_failure_scope = expand_local_helpers(code, requirement_failure_text)
    requirement_failure_workspace_scope = expand_local_helpers(
        code,
        requirement_failure_text,
        excluded_names=TEARDOWN_ONLY_HELPERS,
    )
    pin(
        "sign_run: entropy-requirement-query-failure branch found",
        requirement_failure is not None,
    )
    pin(
        "sign_run: entropy requirement query failure precedes source acquisition/signing",
        requirement_failure is not None
        and all((source_opens, acquires, prepares, signs))
        and requirement_failure.end < source_opens[0].start
        and requirement_failure.end < acquires[0].start
        and requirement_failure.end < prepares[0].start
        and requirement_failure.end < signs[0].start
        and not has_call(requirement_failure_text, "shlosilo_entropy_source_open_ffi")
        and not has_call(requirement_failure_text, "shlosilo_request_entropy_acquire_ffi")
        and not has_call(requirement_failure_text, "shlosilo_attempt_prepare_ffi")
        and not has_call(requirement_failure_text, "shlosilo_sign_prepared_ffi"),
    )
    pin(
        "sign_run: entropy requirement query failure closes review handle",
        has_call(requirement_failure_scope, "shlosilo_review_close_ffi"),
    )
    pin(
        "sign_run: entropy requirement query failure clears outputs and timing",
        re.search(r"\bout_len\s*=\s*0\s*;", requirement_failure_text) is not None
        and re.search(r"\bg_sign_out_len\s*=\s*0\s*;", requirement_failure_text)
        is not None
        and re.search(r"\bg_last_sign_known\s*=\s*0\s*;", requirement_failure_text)
        is not None
        and call_with_args(
            requirement_failure_text, "UiSetSignMs", "g_last_sign_ms,0"
        ),
    )
    pin(
        "sign_run: entropy requirement query failure wipes/frees request workspaces",
        has_call(requirement_failure_workspace_scope, WIPE_NAME)
        and has_call(requirement_failure_workspace_scope, "ExtFree"),
    )
    pin(
        "sign_run: entropy requirement query failure preserves session/intake teardown and fixed copy",
        has_call(requirement_failure_text, "key_session_close")
        and has_call(requirement_failure_text, "ur_intake_reset")
        and call_with_args(
            requirement_failure_text,
            "UiSetPayload",
            "SIGN_ENTROPY_FAIL_TEXT,(uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT)",
        )
        and has_call(requirement_failure_text, "hold_failure_page"),
    )

    attempt_id_failure = (
        failure_span_for_call(body, attempt_id_calls[0]) if attempt_id_calls else None
    )
    attempt_id_failure_text = (
        body[attempt_id_failure.start : attempt_id_failure.end]
        if attempt_id_failure
        else ""
    )
    attempt_id_failure_scope = expand_local_helpers(code, attempt_id_failure_text)
    attempt_id_failure_workspace_scope = expand_local_helpers(
        code,
        attempt_id_failure_text,
        excluded_names=TEARDOWN_ONLY_HELPERS,
    )
    pin("sign_run: attempt-id-query-failure branch found", attempt_id_failure is not None)
    pin(
        "sign_run: attempt-id query failure precedes source acquisition/signing",
        attempt_id_failure is not None
        and all((source_opens, acquires, prepares, signs))
        and attempt_id_failure.end < source_opens[0].start
        and attempt_id_failure.end < acquires[0].start
        and attempt_id_failure.end < prepares[0].start
        and attempt_id_failure.end < signs[0].start
        and not has_call(attempt_id_failure_text, "shlosilo_entropy_source_open_ffi")
        and not has_call(attempt_id_failure_text, "shlosilo_request_entropy_acquire_ffi")
        and not has_call(attempt_id_failure_text, "shlosilo_attempt_prepare_ffi")
        and not has_call(attempt_id_failure_text, "shlosilo_sign_prepared_ffi"),
    )
    pin(
        "sign_run: attempt-id query failure closes review handle",
        has_call(attempt_id_failure_scope, "shlosilo_review_close_ffi"),
    )
    pin(
        "sign_run: attempt-id query failure clears outputs and timing",
        re.search(r"\bout_len\s*=\s*0\s*;", attempt_id_failure_text) is not None
        and re.search(r"\bg_sign_out_len\s*=\s*0\s*;", attempt_id_failure_text)
        is not None
        and re.search(r"\bg_last_sign_known\s*=\s*0\s*;", attempt_id_failure_text)
        is not None
        and call_with_args(attempt_id_failure_text, "UiSetSignMs", "g_last_sign_ms,0"),
    )
    pin(
        "sign_run: attempt-id query failure wipes/frees request workspaces",
        has_call(attempt_id_failure_workspace_scope, WIPE_NAME)
        and has_call(attempt_id_failure_workspace_scope, "ExtFree"),
    )
    pin(
        "sign_run: attempt-id query failure preserves session/intake teardown and fixed copy",
        has_call(attempt_id_failure_text, "key_session_close")
        and has_call(attempt_id_failure_text, "ur_intake_reset")
        and call_with_args(
            attempt_id_failure_text,
            "UiSetPayload",
            "SIGN_ENTROPY_FAIL_TEXT,(uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT)",
        )
        and has_call(attempt_id_failure_text, "hold_failure_page"),
    )

    source_open_failure = (
        failure_span_for_call(body, source_opens[0]) if source_opens else None
    )
    source_open_failure_text = (
        body[source_open_failure.start : source_open_failure.end]
        if source_open_failure
        else ""
    )
    source_open_failure_scope = expand_local_helpers(code, source_open_failure_text)
    source_open_failure_workspace_scope = expand_local_helpers(
        code,
        source_open_failure_text,
        excluded_names=TEARDOWN_ONLY_HELPERS,
    )
    pin("sign_run: source-open-failure branch found", source_open_failure is not None)
    pin(
        "sign_run: source open failure calls no acquire/prepare/sign FFI",
        source_open_failure is not None
        and not has_call(source_open_failure_text, "shlosilo_request_entropy_acquire_ffi")
        and not has_call(source_open_failure_text, "shlosilo_attempt_prepare_ffi")
        and not has_call(source_open_failure_text, "shlosilo_sign_prepared_ffi"),
    )
    pin(
        "sign_run: source open failure closes review handle",
        has_call(source_open_failure_scope, "shlosilo_review_close_ffi"),
    )
    pin(
        "sign_run: source open failure clears outputs and timing",
        re.search(r"\bout_len\s*=\s*0\s*;", source_open_failure_text) is not None
        and re.search(r"\bg_sign_out_len\s*=\s*0\s*;", source_open_failure_text)
        is not None
        and re.search(r"\bg_last_sign_known\s*=\s*0\s*;", source_open_failure_text)
        is not None
        and call_with_args(
            source_open_failure_text, "UiSetSignMs", "g_last_sign_ms,0"
        ),
    )
    pin(
        "sign_run: source open failure wipes/frees request workspaces",
        has_call(source_open_failure_workspace_scope, WIPE_NAME)
        and has_call(source_open_failure_workspace_scope, "ExtFree"),
    )
    pin(
        "sign_run: source open failure preserves session/intake teardown and fixed copy",
        has_call(source_open_failure_text, "key_session_close")
        and has_call(source_open_failure_text, "ur_intake_reset")
        and call_with_args(
            source_open_failure_text,
            "UiSetPayload",
            "SIGN_ENTROPY_FAIL_TEXT,(uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT)",
        )
        and has_call(source_open_failure_text, "hold_failure_page"),
    )

    acquire_failure = failure_span_for_call(body, acquires[0]) if acquires else None
    acquire_failure_text = (
        body[acquire_failure.start : acquire_failure.end] if acquire_failure else ""
    )
    acquire_scope = expand_local_helpers(code, acquire_failure_text)
    pin("sign_run: acquire-failure branch found", acquire_failure is not None)
    pin(
        "sign_run: acquire failure calls no prepare/sign FFI",
        not has_call(acquire_failure_text, "shlosilo_attempt_prepare_ffi")
        and not has_call(acquire_failure_text, "shlosilo_sign_prepared_ffi"),
    )
    pin(
        "sign_run: acquire failure closes source/review/entropy handles",
        has_call(acquire_scope, "shlosilo_entropy_source_close_ffi")
        and has_call(acquire_scope, "shlosilo_review_close_ffi")
        and has_call(acquire_scope, "shlosilo_request_entropy_close_ffi"),
    )
    pin(
        "sign_run: acquire failure clears outputs and timing",
        re.search(r"\bout_len\s*=\s*0\s*;", acquire_failure_text) is not None
        and re.search(r"\bg_sign_out_len\s*=\s*0\s*;", acquire_failure_text) is not None
        and re.search(r"\bg_last_sign_known\s*=\s*0\s*;", acquire_failure_text) is not None
        and call_with_args(acquire_failure_text, "UiSetSignMs", "g_last_sign_ms,0"),
    )
    pin(
        "sign_run: acquire failure wipes/frees request workspaces",
        has_call(acquire_scope, WIPE_NAME) and has_call(acquire_scope, "ExtFree"),
    )
    pin(
        "sign_run: acquire failure preserves session/intake teardown and fixed copy",
        has_call(acquire_failure_text, "key_session_close")
        and has_call(acquire_failure_text, "ur_intake_reset")
        and call_with_args(
            acquire_failure_text,
            "UiSetPayload",
            "SIGN_ENTROPY_FAIL_TEXT,(uint32_t)strlen(SIGN_ENTROPY_FAIL_TEXT)",
        )
        and has_call(acquire_failure_text, "hold_failure_page"),
    )

    prepare_failure = failure_span_for_call(body, prepares[0]) if prepares else None
    prepare_failure_text = (
        body[prepare_failure.start : prepare_failure.end] if prepare_failure else ""
    )
    prepare_scope = expand_local_helpers(code, prepare_failure_text)
    pin("sign_run: prepare-failure branch found", prepare_failure is not None)
    pin(
        "sign_run: prepare failure never reaches sign_prepared",
        not has_call(prepare_failure_text, "shlosilo_sign_prepared_ffi"),
    )
    pin(
        "sign_run: prepare failure closes attempt/review/entropy handles",
        has_call(prepare_scope, "shlosilo_attempt_close_ffi")
        and has_call(prepare_scope, "shlosilo_review_close_ffi")
        and has_call(prepare_scope, "shlosilo_request_entropy_close_ffi"),
    )
    pin(
        "sign_run: prepare failure wipes/frees request workspaces",
        has_call(prepare_scope, WIPE_NAME) and has_call(prepare_scope, "ExtFree"),
    )
    pin(
        "sign_run: prepare failure clears g_sign_busy",
        re.search(r"\bg_sign_busy\s*=\s*0\s*;", prepare_failure_text) is not None,
    )

    pin(
        "sign_run: every nonzero sign outcome uses attempt cleanup before busy/free",
        len(signs) == 1
        and len(sign_cleanups) == 1
        and compact(sign_cleanups[0].args) == "rc,&attempt"
        and signs[0].end < sign_cleanups[0].start
        and any(
            match.start() > sign_cleanups[0].end
            for match in re.finditer(r"\bg_sign_busy\s*=\s*0\s*;", body)
        )
        and any(
            call.start > sign_cleanups[0].end
            for call in iter_calls(body, "sign_workspaces_free")
        ),
        f"cleanup_calls={len(sign_cleanups)}",
    )
    sign_cleanup_helper = function_body(code, "sign_attempt_cleanup")
    sign_helper_closes = iter_calls(sign_cleanup_helper, "shlosilo_attempt_close_ffi")
    sign_helper_clear = re.search(r"\*\s*attempt\s*=\s*NULL\s*;", sign_cleanup_helper)
    sign_helper_guard = (
        compact(containing_if_condition(sign_cleanup_helper, sign_helper_closes[0]))
        if sign_helper_closes
        else ""
    )
    pin(
        "sign_attempt_cleanup: all-nonzero live-handle guard closes before slot clear",
        compact(function_signature(code, "sign_attempt_cleanup"))
        == "staticvoidsign_attempt_cleanup(intrc,ShlosiloPreparedAttempt**attempt)"
        and len(sign_helper_closes) == 1
        and sign_helper_guard == "rc!=0&&attempt!=NULL&&*attempt!=NULL"
        and sign_helper_clear is not None
        and sign_helper_closes[0].end < sign_helper_clear.start(),
        sign_helper_guard,
    )
    pin(
        "sign_run: prepared attempt slot is cleared by post-sign cleanup",
        len(signs) == 1 and len(sign_cleanups) == 1,
    )
    post_prepare_success = (
        body[prepare_failure.end :]
        if prepare_failure
        else (body[prepares[0].end :] if prepares else "")
    )
    post_prepare_scope = expand_local_helpers(code, post_prepare_success)
    pin(
        "sign_run: successful prepare clears consumed review/entropy handle slots",
        len(prepares) == 1
        and len(signs) == 1
        and re.search(r"\bg_review_handle\s*=\s*NULL\s*;", post_prepare_scope)
        is not None
        and re.search(r"\bentropy\s*=\s*NULL\s*;", post_prepare_scope) is not None
        and not has_call(post_prepare_scope, "shlosilo_review_close_ffi")
        and not has_call(post_prepare_scope, "shlosilo_request_entropy_close_ffi"),
    )
    pin(
        "sign_run: request entropy is closed on acquisition/prepare failure",
        has_call(acquire_scope, "shlosilo_request_entropy_close_ffi")
        and has_call(prepare_scope, "shlosilo_request_entropy_close_ffi"),
        f"close_calls={len(entropy_closes)}",
    )
    pin(
        "sign_run: review handle is closed on acquisition/prepare failure",
        has_call(acquire_scope, "shlosilo_review_close_ffi")
        and has_call(prepare_scope, "shlosilo_review_close_ffi"),
        f"close_calls={len(review_closes)}",
    )
    busy_set = re.search(r"\bg_sign_busy\s*=\s*1\s*;", body)
    pin(
        "sign_run: g_sign_busy is set once before acquisition",
        len(re.findall(r"\bg_sign_busy\s*=\s*1\s*;", body)) == 1
        and bool(acquires)
        and busy_set is not None
        and busy_set.start() < acquires[0].start,
    )
    sign_tail = expand_local_helpers(code, body[signs[0].end :]) if signs else ""
    pin(
        "sign_run: g_sign_busy is cleared after acquire failure and signing",
        re.search(r"\bg_sign_busy\s*=\s*0\s*;", acquire_failure_text) is not None
        and re.search(r"\bg_sign_busy\s*=\s*0\s*;", sign_tail) is not None,
    )

    raw_body = raw_function_body(raw_src, "sign_run")
    comments_masked = mask_comments(raw_body)
    print("== sign_run UI/routing (raw C)")
    pin(
        "sign_run: existing success copy preserved",
        raw_literal_present(
            raw_body,
            comments_masked,
            '"sign ok: %u bytes in %ums\\nout type: %s\\n"',
        ),
    )
    pin(
        "sign_run: existing sign failure vocabulary preserved",
        call_with_args(body, "shlosilo_sign_failure_text", "rc"),
    )
    pin(
        "sign_run: existing QR routing preserved",
        has_call(body, "shlosilo_ur_type_goes_to_qr_ffi")
        and call_with_args(body, "UiGotoPage", "UI_PAGE_QR"),
    )
    pin(
        "sign_run: existing post-FFI session/intake teardown preserved",
        has_call(body, "key_session_close") and has_call(body, "ur_intake_reset"),
    )


def check_pairing(code: str, raw_src: str) -> None:
    print("== pairing_run handle chain (masked C)")
    body = function_body(code, "pairing_run")
    if not body:
        pin("pairing_run: function found", False)
        return

    guard = re.search(r"if\s*\(\s*g_key_session\s*==\s*NULL\s*\)", body)
    attempt_ids = iter_calls(body, "shlosilo_pairing_attempt_id_ffi")
    source_opens = iter_calls(body, "shlosilo_entropy_source_open_ffi")
    acquires = iter_calls(body, "shlosilo_request_entropy_acquire_ffi")
    source_closes = iter_calls(body, "shlosilo_entropy_source_close_ffi")
    pairings = iter_calls(body, "shlosilo_xmr_pairing_prepared_ffi")
    pairing_cleanups = iter_calls(body, "pairing_entropy_cleanup")
    entropy_closes = iter_calls(body, "shlosilo_request_entropy_close_ffi")

    pin(
        "pairing_run: session guard precedes attempt-id and pairing FFI",
        guard is not None
        and bool(attempt_ids)
        and guard.start() < attempt_ids[0].start
        and bool(pairings)
        and guard.start() < pairings[0].start,
    )
    pin(
        "pairing_run: no fixture key/fallback",
        count_identifier(body, "k_sign_idx12") == 0
        and count_identifier(body, "g_fixture_sign_ok") == 0,
    )
    pin(
        "pairing_run: output capacity comes from shlosilo_sign_output_cap_ffi",
        has_call(body, "shlosilo_sign_output_cap_ffi")
        and count_identifier(body, "SIGN_OUT_MAX") == 0,
    )
    capacity_queries = [
        call
        for name in (
            "shlosilo_sign_output_cap_ffi",
            "shlosilo_entropy_source_ws_len",
            "shlosilo_request_entropy_ws_len",
            "product_pairing_ws_len",
        )
        for call in iter_calls(body, name)
    ]
    old_output_frees = [
        call
        for call in iter_calls(body, "ExtFree")
        if has_arg(call, "g_sign_out")
    ]
    new_output_alloc = next(
        (
            call
            for call in iter_calls(body, "ExtMalloc")
            if split_args(call.args) and compact(split_args(call.args)[0]) == "out_cap"
        ),
        None,
    )
    capacity_guard = re.search(
        r"if\s*\([^)]*out_cap\s*==\s*0[^)]*compute_len\s*==\s*0",
        body,
    )
    capacity_span = block_span(body, capacity_guard.start()) if capacity_guard else None
    pin(
        "pairing_run: old output is freed after capacity validation and before allocation",
        len(capacity_queries) == 4
        and capacity_span is not None
        and bool(old_output_frees)
        and new_output_alloc is not None
        and capacity_span.end < old_output_frees[0].start < new_output_alloc.start,
        f"queries={len(capacity_queries)} old_frees={len(old_output_frees)}",
    )
    pairing_ws_queries = iter_calls(body, "product_pairing_ws_len")
    pairing_ws_allocs = iter_calls(body, "product_ws_alloc")
    pin(
        "pairing_run: product_pairing_ws_len is queried once before allocation",
        len(pairing_ws_queries) == 1
        and len(pairing_ws_allocs) == 1
        and pairing_ws_queries[0].end < pairing_ws_allocs[0].start,
        f"queries={len(pairing_ws_queries)} allocs={len(pairing_ws_allocs)}",
    )
    pairing_ws_helper = function_body(code, "product_pairing_ws_len")
    pairing_probes = iter_calls(pairing_ws_helper, "shlosilo_xmr_pairing_prepared_ffi")
    probe_args = split_args(pairing_probes[0].args) if pairing_probes else []
    pin(
        "product_pairing_ws_len: one pure fifteen-argument pairing probe",
        len(pairing_probes) == 1
        and len(probe_args) == 15
        and all(compact(probe_args[index]) == "NULL" for index in (0, 1, 3, 5, 6, 7, 10, 12))
        and all(is_zero_literal(probe_args[index]) for index in (2, 4, 8, 11, 13))
        and compact(probe_args[9]) != "NULL"
        and compact(probe_args[14]) != "NULL"
        and re.search(
            r"\breturn\s+rc\s*==\s*0\s*\?\s*need\s*:\s*0u\s*;",
            pairing_ws_helper,
        )
        is not None,
        f"probes={len(pairing_probes)} args={len(probe_args)}",
    )
    pin(
        "pairing_run: direct prepared pairing call remains exactly one",
        len(pairings) == 1,
        f"count={len(pairings)}",
    )
    pin(
        "pairing_run: derives the attempt id from payload/session/nonce zero",
        len(attempt_ids) == 1
        and len(split_args(attempt_ids[0].args)) == 5
        and [compact(arg) for arg in split_args(attempt_ids[0].args)[:3]]
        == ["payload", "plen", "g_session_id"]
        and is_zero_literal(split_args(attempt_ids[0].args)[3]),
    )
    pin(
        "pairing_run: one source open/acquire/close chain",
        len(source_opens) == 1 and len(acquires) == 1 and len(source_closes) == 1,
        f"open={len(source_opens)} acquire={len(acquires)} close={len(source_closes)}",
    )
    pin(
        "pairing_run: source open uses product_trng_fill",
        len(source_opens) == 1
        and len(split_args(source_opens[0].args)) == 5
        and compact(split_args(source_opens[0].args)[2]) == "product_trng_fill",
    )
    pin(
        "pairing_run: acquire is bound to the pairing attempt id",
        len(acquires) == 1
        and len(attempt_ids) == 1
        and compact(split_args(acquires[0].args)[1])
        == compact(split_args(attempt_ids[0].args)[4]),
    )
    pin(
        "pairing_run: attempt-id -> source open -> acquire -> close -> prepared pairing",
        len(attempt_ids) == 1
        and len(source_opens) == 1
        and len(acquires) == 1
        and len(source_closes) == 1
        and len(pairings) == 1
        and ordered(
            [
                attempt_ids[0],
                source_opens[0],
                acquires[0],
                source_closes[0],
                pairings[0],
            ]
        ),
    )
    pin(
        "pairing_run: prepared pairing has the frozen fifteen-argument shape",
        len(pairings) == 1
        and len(split_args(pairings[0].args)) == 15
        and [compact(arg) for arg in split_args(pairings[0].args)[:4]]
        == [
            "g_key_session",
            "payload",
            "plen",
            "g_session_id",
        ]
        and is_zero_literal(split_args(pairings[0].args)[4])
        and compact(split_args(pairings[0].args)[5])
        == compact(split_args(attempt_ids[0].args)[4])
        and compact(split_args(pairings[0].args)[6])
        == compact(split_args(acquires[0].args)[4]).lstrip("&")
        and has_arg(pairings[0], "g_pairing_ki_tmp")
        and has_arg(pairings[0], "PAIRING_KI_MAX")
        and has_arg(pairings[0], "&pair_n"),
    )
    post_pairing = body[pairings[0].end :] if pairings else ""
    post_pairing_scope = expand_local_helpers(code, post_pairing)
    post_pairing_ki = iter_calls(body, "shlosilo_ki_store_merge_ffi")
    post_pairing_busy_clears = [
        match
        for match in re.finditer(r"\bg_sign_busy\s*=\s*0\s*;", body)
        if pairings and match.start() > pairings[0].end
    ]
    pin(
        "pairing_run: every nonzero pairing outcome uses entropy cleanup before KI/busy",
        len(pairings) == 1
        and len(pairing_cleanups) == 1
        and compact(pairing_cleanups[0].args) == "rc,&entropy"
        and pairings[0].end < pairing_cleanups[0].start
        and len(post_pairing_ki) == 1
        and pairing_cleanups[0].end < post_pairing_ki[0].start
        and len(post_pairing_busy_clears) == 1
        and post_pairing_ki[0].end < post_pairing_busy_clears[0].start(),
        f"cleanup_calls={len(pairing_cleanups)}",
    )
    pairing_cleanup_helper = function_body(code, "pairing_entropy_cleanup")
    pairing_helper_closes = iter_calls(
        pairing_cleanup_helper, "shlosilo_request_entropy_close_ffi"
    )
    pairing_helper_clear = re.search(
        r"\*\s*entropy\s*=\s*NULL\s*;", pairing_cleanup_helper
    )
    pairing_helper_guard = (
        compact(containing_if_condition(pairing_cleanup_helper, pairing_helper_closes[0]))
        if pairing_helper_closes
        else ""
    )
    pin(
        "pairing_entropy_cleanup: all-nonzero live-handle guard closes before slot clear",
        compact(function_signature(code, "pairing_entropy_cleanup"))
        == "staticvoidpairing_entropy_cleanup(intrc,ShlosiloRequestEntropy**entropy)"
        and len(pairing_helper_closes) == 1
        and pairing_helper_guard == "rc!=0&&entropy!=NULL&&*entropy!=NULL"
        and pairing_helper_clear is not None
        and pairing_helper_closes[0].end < pairing_helper_clear.start(),
        pairing_helper_guard,
    )
    pin(
        "pairing_run: request entropy slot is cleared by post-pairing cleanup",
        len(pairings) == 1 and len(pairing_cleanups) == 1,
    )

    acquire_failure = failure_span_for_call(body, acquires[0]) if acquires else None
    acquire_failure_text = (
        body[acquire_failure.start : acquire_failure.end] if acquire_failure else ""
    )
    acquire_scope = expand_local_helpers(code, acquire_failure_text)
    pin("pairing_run: acquire-failure branch found", acquire_failure is not None)
    pin(
        "pairing_run: acquire failure calls no prepared pairing FFI",
        not has_call(acquire_failure_text, "shlosilo_xmr_pairing_prepared_ffi"),
    )
    pin(
        "pairing_run: acquire failure closes source/entropy handles",
        has_call(acquire_scope, "shlosilo_entropy_source_close_ffi")
        and has_call(acquire_scope, "shlosilo_request_entropy_close_ffi"),
    )
    pin(
        "pairing_run: acquire failure clears outputs and wipes/frees workspaces",
        re.search(r"\bout_len\s*=\s*0\s*;", acquire_failure_text) is not None
        and re.search(r"\bg_sign_out_len\s*=\s*0\s*;", acquire_failure_text) is not None
        and re.search(r"\bg_last_sign_known\s*=\s*0\s*;", acquire_failure_text) is not None
        and has_call(acquire_scope, WIPE_NAME)
        and has_call(acquire_scope, "ExtFree"),
    )
    pin(
        "pairing_run: acquire failure preserves the live pairing session",
        not has_call(acquire_failure_text, "key_session_close"),
    )
    pin(
        "pairing_run: acquire failure resets intake/crash phase and stays on scan",
        has_call(acquire_failure_text, "ur_intake_reset")
        and has_call(acquire_failure_text, "crash_bb_phase_clear")
        and not has_call(acquire_failure_text, "hold_failure_page"),
    )

    ki_merges = iter_calls(body, "shlosilo_ki_store_merge_ffi")
    pin(
        "pairing_run: KI merge remains on successful prepared pairing",
        len(ki_merges) == 1
        and compact(containing_if_condition(body, ki_merges[0])) == "rc==0",
        f"merges={len(ki_merges)}",
    )
    ki_merge_rc = assignment_var_for_call(body, ki_merges[0]) if len(ki_merges) == 1 else None
    merge_failure = failure_span_for_call(body, ki_merges[0]) if len(ki_merges) == 1 else None
    merge_failure_text = body[merge_failure.start : merge_failure.end] if merge_failure else ""
    merge_failure_scope = expand_local_helpers(code, merge_failure_text)
    pin(
        "pairing_run: KI merge rejection propagates through the existing rc",
        ki_merge_rc == "rc",
        f"assignment={ki_merge_rc}",
    )
    pin(
        "pairing_run: nonzero KI merge rc takes failure cleanup and emits no artifact",
        merge_failure is not None
        and has_call(merge_failure_scope, WIPE_NAME)
        and has_call(merge_failure_scope, "ExtFree")
        and has_call(merge_failure_scope, "ur_intake_reset")
        and has_call(merge_failure_scope, "crash_bb_phase_clear")
        and not has_call(merge_failure_scope, "UiGotoPage")
        and re.search(r"\bg_pairing_qr\s*=\s*1\s*;", merge_failure_scope) is None,
    )
    post_pairing_busy_clears = [
        match
        for match in re.finditer(r"\bg_sign_busy\s*=\s*0\s*;", body)
        if pairings and match.start() > pairings[0].end
    ]
    pin(
        "pairing_run: KI merge completes before the watchdog window closes",
        len(ki_merges) == 1
        and len(post_pairing_busy_clears) == 1
        and bool(pairings)
        and pairings[0].end < ki_merges[0].start < post_pairing_busy_clears[0].start(),
        f"merges={len(ki_merges)} clears={len(post_pairing_busy_clears)}",
    )
    pin(
        "pairing_run: existing failure vocabulary preserved",
        call_with_args(body, "shlosilo_pairing_failure_reason", "rc")
        and call_with_args(body, "shlosilo_pairing_failure_hint", "rc"),
    )
    pin(
        "pairing_run: existing success session/QR routing preserved",
        re.search(r"\bg_pairing_qr\s*=\s*1\s*;", body) is not None
        and not has_call(body, "key_session_close")
        and call_with_args(body, "UiGotoPage", "UI_PAGE_QR"),
    )

    raw_body = raw_function_body(raw_src, "pairing_run")
    comments_masked = mask_comments(raw_body)
    print("== pairing_run UI (raw C)")
    pin(
        "pairing_run: existing success copy preserved",
        ui_call_present(
            raw_body,
            body,
            'UiSetLast("key images ready - scan with Cake");',
        ),
    )
    pin(
        "pairing_run: failure shows only fixed generic operator text",
        ui_call_present(
            raw_body,
            body,
            'scan_notice_sticky("pairing failed", "please try again", "keep scanning...");',
        ),
    )


def parser_self_test() -> bool:
    sample = mask_c(
        r"""
static uint8_t *product_ws_alloc(unsigned need, uint8_t **raw_out)
{
    return raw_out;
}
static uint8_t *product_ws_free(unsigned need);
"""
    )
    names = [item.name for item in iter_functions(sample)]
    return names == ["product_ws_alloc"] and "returnraw_out;" in compact(
        function_body(sample, "product_ws_alloc")
    )


def helper_expansion_self_test() -> bool:
    sample = mask_c(
        r"""
static void storage_cleanup(void)
{
    wipe_volatile_bytes(buf, 8);
    ExtFree(buf);
}
static void leaf_cleanup(void)
{
    storage_cleanup();
}
static void middle_cleanup(void)
{
    leaf_cleanup();
}
static void top_cleanup(void)
{
    middle_cleanup();
}
"""
    )
    expanded = expand_local_helpers(sample, function_body(sample, "top_cleanup"))
    return has_call(expanded, "wipe_volatile_bytes") and has_call(expanded, "ExtFree")


def main() -> int:
    print("== C function parser self-test")
    pin(
        "C function parser recognizes pointer-returning definitions",
        parser_self_test(),
    )
    pin(
        "C helper expansion follows three-level cleanup chains",
        helper_expansion_self_test(),
    )
    source = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else DEFAULT_SOURCE
    if not source.is_file():
        print(f"FAIL: source not found: {source}")
        return 1
    raw_src = source.read_text(encoding="utf-8")
    code_src = mask_c(raw_src)
    comments_masked_src = mask_comments(raw_src)
    print(f"== ForgeBox product handle-chain entropy ({source})")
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
    for name in LEGACY_FFI_NAMES:
        pin(f"legacy FFI symbol absent: {name}", count_identifier(code_src, name) == 0)
    for name in FIXTURE_SYMBOLS:
        pin(f"fixture symbol absent: {name}", count_identifier(code_src, name) == 0)
    pin(
        "reviewed-digest global state is absent",
        count_identifier(code_src, "g_reviewed_digest") == 0
        and count_identifier(code_src, "g_reviewed_valid") == 0,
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

    check_session_identity(code_src, comments_masked_src)
    check_callback(code_src)
    check_workspace_carving(code_src)
    check_sign(code_src, raw_src)
    check_pairing(code_src, raw_src)

    print()
    if fails:
        print(f"FAIL: {len(fails)} pin(s) broken: {', '.join(fails)}")
        return 1
    print("PASS: ForgeBox product handle-chain entropy contract holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
