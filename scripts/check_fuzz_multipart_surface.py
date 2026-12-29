#!/usr/bin/env python3
"""Gate the multipart decoder fuzz target's production no-alloc source shape.

The target must consume strict UTF-8 newline-delimited frames through the
caller-workspace decoder APIs.  Rust comments and literals are masked before
structural checks so prose cannot satisfy (or violate) the gate.  The checked
in seed corpus is also validated as five deterministic scenarios rather than
merely checked for file existence.

Usage:
    python3 scripts/check_fuzz_multipart_surface.py --self-test
    python3 scripts/check_fuzz_multipart_surface.py
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

from gen_ffi_keep import mask_comments_and_strings


REPO = Path(__file__).resolve().parent.parent
TARGET = REPO / "fuzz/fuzz_targets/multipart_decoder.rs"
CORPUS = REPO / "fuzz/seedcorpus/multipart_decoder"
README = "README.md"
SCENARIOS = (
    "single_valid",
    "duplicate",
    "over_budget_reset",
    "failure_cleanup",
    "invalid_utf8",
)
MALFORMED_FRAME = "ur:bytes/1-1/!"
VALID_FRAME_RE = re.compile(
    r"^ur:[a-z0-9-]+/[1-9][0-9]*-[1-9][0-9]*/[a-z]+$"
)
FRAME_COUNT_RE = re.compile(
    r"^ur:[a-z0-9-]+/[1-9][0-9]*-([1-9][0-9]*)/[a-z]+$"
)
DECODER_IDENTIFIER_RE = re.compile(r"\bUrMultipartDecoder\b")
RUST_IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
FORBIDDEN_DECODER_METHODS = ("new", "receive_frame", "payload")
FIXED_POOL_SLOTS = 8
OVER_BUDGET_FRAMES = 3
RESET_FIRST_COUNT = 2
RESET_THIRD_COUNT = 1


def _call_spans(code: str, callee: str) -> list[tuple[int, int, str]]:
    """Return (start, close-paren, argument-text) for real masked calls."""
    spans: list[tuple[int, int, str]] = []
    pattern = re.compile(re.escape(callee) + r"\s*\(")
    for match in pattern.finditer(code):
        open_paren = code.find("(", match.start())
        depth = 0
        for index in range(open_paren, len(code)):
            char = code[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    spans.append(
                        (match.start(), index, code[open_paren + 1 : index])
                    )
                    break
    return spans


def _matching_brace(code: str, open_brace: int) -> int | None:
    depth = 0
    for index in range(open_brace, len(code)):
        if code[index] == "{":
            depth += 1
        elif code[index] == "}":
            depth -= 1
            if depth == 0:
                return index
    return None


def _loop_span(code: str) -> tuple[re.Match[str], int, int] | None:
    match = re.search(
        r"\bfor\s+[A-Za-z_][A-Za-z_0-9]*\s+in\s+[^;{}]*\.\s*split\s*\(",
        code,
        re.DOTALL,
    )
    if match is None:
        return None
    open_brace = code.find("{", match.end())
    if open_brace < 0:
        return None
    close_brace = _matching_brace(code, open_brace)
    if close_brace is None:
        return None
    return match, open_brace, close_brace


def _fixed_array(code: str, name: str) -> re.Match[str] | None:
    return re.search(
        rf"\blet\s+mut\s+{re.escape(name)}\s*=\s*\[\s*0u8\s*;\s*([0-9]+)\s*\]\s*;",
        code,
    )


def _skip_whitespace(code: str, index: int) -> int:
    while index < len(code) and code[index].isspace():
        index += 1
    return index


def _skip_angle_group(code: str, index: int) -> int | None:
    """Skip one balanced `<...>` group, including nested generic arguments."""
    if index >= len(code) or code[index] != "<":
        return None
    depth = 0
    while index < len(code):
        char = code[index]
        if char == "<":
            depth += 1
        elif char == ">":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return None


def _decoder_forbidden_calls(code: str) -> list[str]:
    """Find forbidden associated calls through plain/generic/qualified paths."""
    found: set[str] = set()
    for decoder in DECODER_IDENTIFIER_RE.finditer(code):
        index = decoder.end()
        while True:
            index = _skip_whitespace(code, index)
            if index >= len(code):
                break
            if code[index] == "<":
                next_index = _skip_angle_group(code, index)
                if next_index is None:
                    break
                index = next_index
                continue
            if code[index] == ">":
                # Closing angle of an outer qualified type such as
                # `<UrMultipartDecoder<'static>>`.
                index += 1
                continue
            if not code.startswith("::", index):
                break
            index = _skip_whitespace(code, index + 2)
            if index < len(code) and code[index] == "<":
                next_index = _skip_angle_group(code, index)
                if next_index is None:
                    break
                index = next_index
                continue
            method = RUST_IDENTIFIER_RE.match(code, index)
            if method is None:
                break
            name = method.group(0)
            after_name = _skip_whitespace(code, method.end())
            if (
                name in FORBIDDEN_DECODER_METHODS
                and after_name < len(code)
                and code[after_name] == "("
            ):
                found.add(name)
            break
    return [name for name in FORBIDDEN_DECODER_METHODS if name in found]


def check_source(text: str) -> list[str]:
    """Return all source-surface violations for one Rust target."""
    code = mask_comments_and_strings(text, mask_strings=True, rust=True)
    comments_masked = mask_comments_and_strings(
        text, mask_strings=False, rust=True
    )
    violations: list[str] = []

    forbidden = (
        (r"\bfrom_utf8_lossy\b", "forbidden from_utf8_lossy"),
        (r"\.\s*receive_frame\s*\(", "forbidden convenience receive_frame"),
        (r"\.\s*payload\s*\(", "forbidden convenience payload"),
        (r"\bString\b", "forbidden allocating String"),
        (r"\bVec\b", "forbidden allocating Vec"),
        (r"\balloc\s*::", "forbidden alloc::"),
    )
    for pattern, message in forbidden:
        if re.search(pattern, code):
            violations.append(message)

    decoder_calls = _decoder_forbidden_calls(code)
    if "new" in decoder_calls:
        violations.append("forbidden allocating UrMultipartDecoder::new")
    if "receive_frame" in decoder_calls:
        violations.append("forbidden UFCS UrMultipartDecoder::receive_frame")
    if "payload" in decoder_calls:
        violations.append("forbidden UFCS UrMultipartDecoder::payload")

    utf8 = re.search(
        r"\blet\s+Ok\(\s*[A-Za-z_][A-Za-z_0-9]*\s*\)\s*=\s*"
        r"core::str::from_utf8\s*\(\s*data\s*\)\s*else\s*\{\s*return\s*;\s*\}",
        code,
        re.DOTALL,
    )
    if utf8 is None:
        violations.append("missing strict core::str::from_utf8(data) + immediate return")

    if re.search(r"\bUrMultipartDecoder\s*::\s*with_ws\s*\(", code) is None:
        violations.append("missing UrMultipartDecoder::with_ws")
    if re.search(r"\bFountainWs\s*\{", code) is None:
        violations.append("missing FountainWs caller workspace")
    if (
        re.search(r"\bUrDecodeWsLayout\s*::\s*compute\s*\(", code) is None
        or ".sensitive_spans" not in code
    ):
        violations.append("missing production sensitive_spans scratch derivation")
    if ".min(" not in code or "frame_scratch.len()" not in code:
        violations.append("missing fixed-array clamp for production scratch length")

    for pool in ("decoded", "buffer", "queue", "received"):
        pattern = re.compile(
            rf"\blet\s+mut\s+{pool}\s*=\s*core::array::from_fn::<"
            r"[^;]*?,\s*8\s*,\s*_>",
            re.DOTALL,
        )
        if pattern.search(code) is None:
            violations.append(f"missing fixed 8-slot {pool} pool")

    if _fixed_array(code, "frame_scratch") is None:
        violations.append("missing fixed stack frame_scratch array")
    if _fixed_array(code, "payload") is None:
        violations.append("missing fixed stack payload array")

    loop = _loop_span(code)
    if loop is None:
        violations.append("missing newline split loop")
        return violations
    loop_match, body_open, body_close = loop

    split_at = code.find(".split", loop_match.start())
    if split_at >= 0:
        split_tail = comments_masked[split_at:]
        if re.match(r"\.\s*split\s*\(\s*'\\n'\s*\)", split_tail) is None:
            violations.append("split loop must use the newline character delimiter")
    else:
        violations.append("split loop must use the newline character delimiter")

    body = code[body_open + 1 : body_close]
    if re.search(r"\.\s*is_empty\s*\(\s*\)", body) is None or "continue" not in body:
        violations.append("split loop must skip empty lines")
    if re.search(
        r"let\s+_\s*=\s*[A-Za-z_][A-Za-z_0-9]*\s*\.\s*receive_frame_with\s*\(",
        body,
    ) is None:
        violations.append("split loop must discard receive_frame_with errors and continue")

    receive_calls = _call_spans(code, ".receive_frame_with")
    if not receive_calls:
        violations.append("missing receive_frame_with call")
    else:
        scratch_ok = False
        for start, _close, args in receive_calls:
            if not (body_open < start < body_close):
                continue
            if re.search(
                r"&\s*mut\s+frame_scratch\s*\[\s*\.\.\s*scratch_len\s*\]",
                args,
            ):
                scratch_ok = True
        if not scratch_ok:
            violations.append("receive_frame_with must use the clamped fixed scratch slice")

    payload_calls = _call_spans(code, ".payload_into")
    if not payload_calls:
        violations.append("missing payload_into call")
    else:
        in_loop = any(body_open < start < body_close for start, _close, _args in payload_calls)
        after_loop = any(start > body_close for start, _close, _args in payload_calls)
        if not in_loop or not after_loop:
            violations.append("payload_into must run on completion and once after the loop")
        for _start, _close, args in payload_calls:
            if re.search(r"&\s*mut\s+payload(?:\s*\[\s*\.\.\s*\])?", args) is None:
                violations.append("payload_into must use the fixed stack payload array")
                break

    complete_calls = list(re.finditer(r"\.\s*complete\s*\(\s*\)", code))
    if not any(body_open < match.start() < body_close for match in complete_calls):
        violations.append("missing complete() check inside the split loop")
    if not any(match.start() > body_close for match in complete_calls):
        violations.append("missing final complete() check after the split loop")

    if utf8 is not None and utf8.start() > loop_match.start():
        violations.append("UTF-8 validation must happen before the split loop")
    return violations


def _decode_text(name: str, data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{name} must be valid UTF-8") from exc


def _lines(name: str, data: bytes) -> list[str]:
    text = _decode_text(name, data)
    lines = text.splitlines()
    if not lines or any(not line for line in lines):
        raise ValueError(f"{name} must contain non-empty newline-delimited lines")
    return lines


def _valid_frame(line: str) -> bool:
    return VALID_FRAME_RE.fullmatch(line) is not None


def _frame_count(line: str) -> int | None:
    match = FRAME_COUNT_RE.fullmatch(line)
    return int(match.group(1)) if match else None


def validate_corpus_files(files: dict[str, bytes]) -> list[str]:
    """Validate the five scenario shapes from an in-memory directory snapshot."""
    violations: list[str] = []
    actual = set(files)
    expected = set(SCENARIOS) | {README}
    missing = sorted(expected - actual)
    unexpected = sorted(actual - expected)
    if missing:
        violations.append("missing corpus files: " + ", ".join(missing))
    if unexpected:
        violations.append("unexpected corpus files: " + ", ".join(unexpected))
    if missing:
        return violations

    parsed: dict[str, list[str]] = {}
    for name in SCENARIOS:
        if name == "invalid_utf8":
            continue
        try:
            parsed[name] = _lines(name, files[name])
        except ValueError as exc:
            violations.append(str(exc))
            parsed[name] = []

    single = parsed.get("single_valid", [])
    if len(single) != 1:
        violations.append("single_valid must contain exactly one line")
    elif not _valid_frame(single[0]):
        violations.append("single_valid line is not a multipart UR frame")
    elif _frame_count(single[0]) != RESET_THIRD_COUNT:
        violations.append(f"single_valid frame count must be {RESET_THIRD_COUNT}")

    duplicate = parsed.get("duplicate", [])
    if len(duplicate) != 2:
        violations.append("duplicate must contain exactly two lines")
    elif duplicate[0] != duplicate[1]:
        violations.append("duplicate lines must be equal")
    elif not all(_valid_frame(line) for line in duplicate):
        violations.append("duplicate lines must be valid multipart UR frames")

    over = parsed.get("over_budget_reset", [])
    if len(over) != OVER_BUDGET_FRAMES:
        violations.append(
            f"over_budget_reset must contain exactly {OVER_BUDGET_FRAMES} frames"
        )
    else:
        if not all(_valid_frame(line) for line in over):
            violations.append("over_budget_reset frames must be valid multipart UR frames")
        if len(single) == 1:
            if over[2] != single[0]:
                violations.append("over_budget_reset third frame must equal single_valid")
            if over[0] == single[0]:
                violations.append("over_budget_reset first frame must differ from single_valid")
        first_count = _frame_count(over[0])
        if first_count != RESET_FIRST_COUNT:
            violations.append(
                f"over_budget_reset first frame count must be {RESET_FIRST_COUNT}"
            )
        middle_count = _frame_count(over[1])
        if middle_count is None or middle_count <= FIXED_POOL_SLOTS:
            violations.append(
                f"over_budget_reset middle frame count must be > {FIXED_POOL_SLOTS}"
            )
        third_count = _frame_count(over[2])
        if third_count != RESET_THIRD_COUNT:
            violations.append(
                f"over_budget_reset third frame count must be {RESET_THIRD_COUNT}"
            )

    cleanup = parsed.get("failure_cleanup", [])
    if len(cleanup) != 3:
        violations.append("failure_cleanup must contain exactly three lines")
    else:
        if not _valid_frame(cleanup[0]) or not _valid_frame(cleanup[2]):
            violations.append("failure_cleanup first and third lines must be valid frames")
        if cleanup[1] != MALFORMED_FRAME:
            violations.append("failure_cleanup middle line must be the malformed UR fixture")
        if cleanup[0] != cleanup[2]:
            violations.append("failure_cleanup valid frames must be equal")

    try:
        files["invalid_utf8"].decode("utf-8")
    except UnicodeDecodeError:
        pass
    else:
        violations.append("invalid_utf8 must not be valid UTF-8")
    return violations


def read_corpus(directory: Path = CORPUS) -> dict[str, bytes]:
    if not directory.is_dir():
        return {}
    return {
        path.name: path.read_bytes()
        for path in directory.iterdir()
        if path.is_file()
    }


VALID_TARGET = r'''#![no_main]
use libfuzzer_sys::fuzz_target;
use shlosilo::encoding::fountain::{FountainWs, IdxKey, IdxSet};
use shlosilo::ur::ur_multipart::{UrDecodeWsLayout, UrMultipartDecoder};

fuzz_target!(|data: &[u8]| {
    let Ok(input) = core::str::from_utf8(data) else { return; };
    let mut decoded = core::array::from_fn::<Option<usize>, 8, _>(|_| None);
    let mut buffer = core::array::from_fn::<Option<(IdxSet, usize)>, 8, _>(|_| None);
    let mut queue = core::array::from_fn::<Option<usize>, 8, _>(|_| None);
    let mut received = core::array::from_fn::<Option<IdxKey>, 8, _>(|_| None);
    let mut message = [0u8; 512];
    let mut equations = [0u8; 8 * 64];
    let mut index_scratch = [0u16; 16];
    let mut frame_scratch = [0u8; 4096];
    let mut payload = [0u8; 512];
    let layout = UrDecodeWsLayout::compute();
    let scratch_len = layout.sensitive_spans[4].1.min(frame_scratch.len());
    let mut dec = UrMultipartDecoder::with_ws(FountainWs {
        decoded: &mut decoded,
        buffer: &mut buffer,
        queue: &mut queue,
        received: &mut received,
        message: &mut message,
        equations: &mut equations,
        index_scratch: &mut index_scratch,
    });
    for line in input.split('\n') {
        if line.is_empty() { continue; }
        let _ = dec.receive_frame_with(line, &mut frame_scratch[..scratch_len]);
        if dec.complete() {
            let _ = dec.payload_into(&mut payload);
        }
    }
    if dec.complete() {
        let _ = dec.payload_into(&mut payload);
    }
});
'''


def _valid_corpus_fixture() -> dict[str, bytes]:
    valid = "ur:bytes/1-1/abcd"
    incomplete = "ur:bytes/1-2/abcd"
    overload = "ur:bytes/1-13/abcd"
    return {
        "single_valid": (valid + "\n").encode(),
        "duplicate": ((valid + "\n") * 2).encode(),
        "over_budget_reset": (incomplete + "\n" + overload + "\n" + valid + "\n").encode(),
        "failure_cleanup": (valid + "\n" + MALFORMED_FRAME + "\n" + valid + "\n").encode(),
        "invalid_utf8": b"\xff\n\xfe",
        README: b"self-test fixture\n",
    }


def _expect_source_failure(text: str, expected: str) -> None:
    violations = check_source(text)
    assert any(expected in violation for violation in violations), (
        f"expected source violation {expected!r}, got {violations!r}"
    )


def _expect_corpus_failure(files: dict[str, bytes], expected: str) -> None:
    violations = validate_corpus_files(files)
    assert any(expected in violation for violation in violations), (
        f"expected corpus violation {expected!r}, got {violations!r}"
    )


def self_test() -> None:
    required_mutations = (
        ("with_ws", "UrMultipartDecoder::with_ws", "UrMultipartDecoder::new", "missing UrMultipartDecoder::with_ws"),
        ("workspace", "FountainWs", "CallerWorkspace", "missing FountainWs"),
        ("receive", ".receive_frame_with(", ".receive_frame_with_removed(", "missing receive_frame_with"),
        ("payload", ".payload_into(", ".payload_into_removed(", "missing payload_into"),
        ("utf8", "core::str::from_utf8(data)", "core::str::from_utf8_removed(data)", "missing strict core::str::from_utf8"),
        ("scratch array", "let mut frame_scratch = [0u8; 4096];", "let mut frame_scratch = Default::default();", "missing fixed stack frame_scratch array"),
        ("payload array", "let mut payload = [0u8; 512];", "let mut payload = Default::default();", "missing fixed stack payload array"),
        ("split loop", "for line in input.split('\\n') {", "for line in input {", "missing newline split loop"),
        ("sensitive spans", ".sensitive_spans", ".sensitive_regions", "missing production sensitive_spans"),
        ("scratch clamp", ".min(frame_scratch.len())", ".max(frame_scratch.len())", "missing fixed-array clamp"),
        ("complete", ".complete()", ".complete_removed()", "missing complete() check"),
        ("empty-line skip", ".is_empty()", ".is_empty_removed()", "must skip empty lines"),
    )
    assert check_source(VALID_TARGET) == [], check_source(VALID_TARGET)
    assert _decoder_forbidden_calls(VALID_TARGET) == []
    assert _decoder_forbidden_calls(
        "<UrMultipartDecoder<'static, Outer<Inner>>>::new("
    ) == ["new"], "balanced-angle scanner missed nested generic arguments"
    for name, old, new, expected in required_mutations:
        assert VALID_TARGET.count(old) >= 1, f"self-test anchor missing: {name}"
        mutated = VALID_TARGET.replace(old, new)
        _expect_source_failure(mutated, expected)

    forbidden_insertions = (
        ("lossy", "let _ = core::str::from_utf8_lossy(data);\n", "forbidden from_utf8_lossy"),
        ("receive", "let _ = dec.receive_frame(b\"x\");\n", "forbidden convenience receive_frame"),
        ("payload", "let _ = dec.payload();\n", "forbidden convenience payload"),
        (
            "allocating constructor",
            "let _leak = UrMultipartDecoder\n    ::new();\n",
            "forbidden allocating UrMultipartDecoder::new",
        ),
        (
            "qualified allocating constructor",
            "let _leak = <UrMultipartDecoder>::new();\n",
            "forbidden allocating UrMultipartDecoder::new",
        ),
        (
            "generic allocating constructor",
            "let _leak = UrMultipartDecoder::<'_>::new();\n",
            "forbidden allocating UrMultipartDecoder::new",
        ),
        (
            "static qualified allocating constructor",
            "let _leak = <UrMultipartDecoder<'static>>::new();\n",
            "forbidden allocating UrMultipartDecoder::new",
        ),
        (
            "UFCS receive",
            "let _ = UrMultipartDecoder\n    ::receive_frame(&mut dec, \"x\");\n",
            "forbidden UFCS UrMultipartDecoder::receive_frame",
        ),
        (
            "qualified UFCS receive",
            "let _ = <UrMultipartDecoder>::receive_frame(&mut dec, \"x\");\n",
            "forbidden UFCS UrMultipartDecoder::receive_frame",
        ),
        (
            "generic UFCS receive",
            "let _ = UrMultipartDecoder::<'_>::receive_frame(&mut dec, \"x\");\n",
            "forbidden UFCS UrMultipartDecoder::receive_frame",
        ),
        (
            "static qualified UFCS receive",
            "let _ = <UrMultipartDecoder<'static>>::receive_frame(&mut dec, \"x\");\n",
            "forbidden UFCS UrMultipartDecoder::receive_frame",
        ),
        (
            "UFCS payload",
            "let _ = UrMultipartDecoder\n    ::payload(&dec);\n",
            "forbidden UFCS UrMultipartDecoder::payload",
        ),
        (
            "qualified UFCS payload",
            "let _ = <UrMultipartDecoder>::payload(&dec);\n",
            "forbidden UFCS UrMultipartDecoder::payload",
        ),
        (
            "generic UFCS payload",
            "let _ = UrMultipartDecoder::<'_>::payload(&dec);\n",
            "forbidden UFCS UrMultipartDecoder::payload",
        ),
        (
            "static qualified UFCS payload",
            "let _ = <UrMultipartDecoder<'static>>::payload(&dec);\n",
            "forbidden UFCS UrMultipartDecoder::payload",
        ),
        ("String", "let _ = String::new();\n", "forbidden allocating String"),
        ("Vec", "let _ = Vec::<u8>::new();\n", "forbidden allocating Vec"),
        ("alloc", "let _ = alloc::alloc;\n", "forbidden alloc::"),
    )
    anchor = "fuzz_target!(|data: &[u8]| {\n"
    driver_anchor = "    for line in input.split('\\n') {\n"
    for name, insertion, expected in forbidden_insertions:
        insertion_anchor = driver_anchor if name in {
            "allocating constructor",
            "qualified allocating constructor",
            "generic allocating constructor",
            "static qualified allocating constructor",
            "UFCS receive",
            "qualified UFCS receive",
            "generic UFCS receive",
            "static qualified UFCS receive",
            "UFCS payload",
            "qualified UFCS payload",
            "generic UFCS payload",
            "static qualified UFCS payload",
        } else anchor
        mutated = VALID_TARGET.replace(insertion_anchor, insertion + insertion_anchor, 1)
        _expect_source_failure(mutated, expected)

    spoof = VALID_TARGET.replace(
        anchor,
        anchor
        + '// String Vec alloc:: from_utf8_lossy .receive_frame( .payload(\n'
        + '/* String Vec alloc:: from_utf8_lossy .receive_frame( .payload( */\n'
        + 'let _ = "String Vec alloc:: from_utf8_lossy .receive_frame( .payload(";\n'
        + 'let _ = r#"String Vec alloc:: from_utf8_lossy .receive_frame( .payload("#;\n',
        1,
    )
    assert check_source(spoof) == [], check_source(spoof)

    required_spoof = VALID_TARGET.replace(".payload_into(", ".payload_into_removed(")
    required_spoof = required_spoof.replace(
        anchor,
        anchor
        + '// .payload_into(&mut payload);\n'
        + 'let _ = ".payload_into(&mut payload)";\n'
        + 'let _ = r#".payload_into(&mut payload)"#;\n',
        1,
    )
    _expect_source_failure(required_spoof, "missing payload_into")

    files = _valid_corpus_fixture()
    assert validate_corpus_files(files) == [], validate_corpus_files(files)

    missing = dict(files)
    missing.pop("single_valid")
    _expect_corpus_failure(missing, "missing corpus files")

    extra = dict(files)
    extra["seed0"] = b"x"
    _expect_corpus_failure(extra, "unexpected corpus files")

    bad_single = dict(files)
    bad_single["single_valid"] = b"ur:bytes/1-1/abcd\nur:bytes/1-1/abcd\n"
    _expect_corpus_failure(bad_single, "single_valid must contain exactly one line")

    bad_single_count = dict(files)
    bad_single_count["single_valid"] = b"ur:bytes/1-2/abcd\n"
    _expect_corpus_failure(bad_single_count, "single_valid frame count must be 1")

    bad_duplicate = dict(files)
    bad_duplicate["duplicate"] = b"ur:bytes/1-1/abcd\nur:bytes/1-1/abce\n"
    _expect_corpus_failure(bad_duplicate, "duplicate lines must be equal")

    bad_over_length = dict(files)
    bad_over_length["over_budget_reset"] += b"ur:bytes/1-1/abcd\n"
    _expect_corpus_failure(bad_over_length, "must contain exactly 3 frames")

    bad_over_first_count = dict(files)
    bad_over_first_count["over_budget_reset"] = (
        b"ur:bytes/1-1/abcd\nur:bytes/1-13/abcd\nur:bytes/1-1/abcd\n"
    )
    _expect_corpus_failure(bad_over_first_count, "first frame count must be 2")

    bad_over_middle_count = dict(files)
    bad_over_middle_count["over_budget_reset"] = (
        b"ur:bytes/1-2/abcd\nur:bytes/1-1/abcd\nur:bytes/1-1/abcd\n"
    )
    _expect_corpus_failure(bad_over_middle_count, "middle frame count must be > 8")

    bad_over_third_count = dict(files)
    bad_over_third_count["over_budget_reset"] = (
        b"ur:bytes/1-2/abcd\nur:bytes/1-13/abcd\nur:bytes/1-2/abcd\n"
    )
    _expect_corpus_failure(bad_over_third_count, "third frame count must be 1")

    bad_over_reuse = dict(files)
    bad_over_reuse["over_budget_reset"] = (
        b"ur:bytes/1-2/abcd\nur:bytes/1-13/abcd\nur:bytes/1-1/abce\n"
    )
    _expect_corpus_failure(bad_over_reuse, "third frame must equal single_valid")

    bad_cleanup = dict(files)
    bad_cleanup["failure_cleanup"] = b"ur:bytes/1-1/abcd\nur:bytes/1-1/abcd\nur:bytes/1-1/abcd\n"
    _expect_corpus_failure(bad_cleanup, "middle line must be the malformed UR fixture")

    bad_utf8 = dict(files)
    bad_utf8["invalid_utf8"] = b"valid utf8\n"
    _expect_corpus_failure(bad_utf8, "invalid_utf8 must not be valid UTF-8")

    print(
        "PASS: source self-test "
        f"({len(required_mutations)} required removals, "
        f"{len(forbidden_insertions)} forbidden insertions, comment/string/raw-string masking)"
    )
    print("PASS: corpus self-test (12 shape-failure controls)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="run source and corpus mutation self-tests only",
    )
    args = parser.parse_args()
    if args.self_test:
        self_test()
        return 0

    violations = check_source(TARGET.read_text(encoding="utf-8"))
    violations.extend(validate_corpus_files(read_corpus()))
    if violations:
        for violation in violations:
            print(f"FAIL: {violation}", file=sys.stderr)
        return 1
    print("PASS: production no-alloc multipart fuzz surface and 5 corpus scenarios")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
