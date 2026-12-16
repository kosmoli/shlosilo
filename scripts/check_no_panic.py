#!/usr/bin/env python3
"""No-panic gate for `forms/` (the portable, hardware-agnostic core).

Rule (Kosmo, 2026-11-15): a panic is only acceptable for something we could not
possibly foresee, and even then only in `flux/` (the per-carrier I/O layer, where a
panic kills one device build). `forms/` is shared by every carrier, so it must
answer every input with a `Result` - including capacity failures, which are
*recoverable* (the wallet can ask the user to spend fewer coins) and therefore must
never abort.

Scope, conservative:
  * test-only items (`#[cfg(test)]`, `#[cfg(all(test, ...))]`, `#[test]`,
    `#[prop]`, etc.) are removed in place by bracket matching; later production
    code is retained and original line numbers are preserved;
  * `cfg` predicates are removed only when they provably cannot compile without
    `test`; `cfg(all(not(test), ...))` and indeterminate predicates are kept;
  * strings, chars, raw strings, line comments and nested block comments are
    masked before matching so their brackets cannot confuse the scanner;
  * compile-time assertions (`const _: () = assert!(..)`) are ignored - they
    cannot panic at runtime; comments and literals are masked, not line-filtered;
  * `debug_assert*` is reported for information but not enforced (release builds
    compile it out; the enforced surface is what ships).

Budgets:
  * panic-class macros (`panic!`, `assert!`, `assert_eq!`, `assert_ne!`,
    `unreachable!`, `todo!`) must be **zero**;
  * `unwrap()` / `expect(` / `unimplemented!()` have fixed upper bounds. Any
    increase is an explicitly approved spec change; reviewers must check the
    base diff rather than assuming the script enforces monotonicity.
    `unwrap`/`expect` use a conservative identifier-occurrence ratchet: false
    positives such as declarations or imports require manual review, while
    method, qualified-path, generic, trait, free-call and turbofish forms cannot
    hide.
"""
import bisect
import os
import re
import sys

ROOT = "forms"
PANIC_CLASS = re.compile(
    r"(?<!debug_)\b(?:panic|assert|assert_eq|assert_ne|unreachable|todo)\s*!\s*[(!{]"
)
DEBUG_CLASS = re.compile(r"\bdebug_assert(?:_eq|_ne)?\s*!\s*[(!{]")
RATCHET = {
    # Fixed upper bounds. Any increase requires explicit spec approval and base-diff review.
    # unwrap/expect deliberately count any identifier occurrence, not call syntax.
    # Conservative false positives (declarations, imports, or `fn unwrap(...)`)
    # require manual review; avoiding false negatives is the priority.
    "unimplemented!": (re.compile(r"\bunimplemented\s*!\s*[({]"), 0),
    "unwrap()": (re.compile(r"\bunwrap\b"), 35),
    "expect(": (re.compile(r"\bexpect\b"), 28),
}
TEST_ATTR_RE = re.compile(
    r"#\s*\[\s*(?:(?P<cfg>cfg)\s*\(|(?:test|prop|rstest|quickcheck)\s*\])"
)
CFG_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*|[(),=]|\S")
COMPILE_TIME_ASSERT = re.compile(r"\bconst\s+_\s*:")
RAW_STRING_RE = re.compile(r"(?<![A-Za-z0-9_])(?:br|cr|r)(#*)\"")
CHAR_LITERAL_RE = re.compile(
    r"'(?:\\(?:['\"\\nrt0]|x[0-9A-Fa-f]{2}|u\{[0-9A-Fa-f_]+\})|[^'\\\r\n])'"
)


def _mask_noncode(text):
    """Blank comments and literals while preserving offsets and newlines."""
    out = list(text)
    n = len(text)

    def blank(start, end):
        for i in range(start, end):
            if out[i] not in "\r\n":
                out[i] = " "

    i = 0
    while i < n:
        if text.startswith("//", i):
            end = text.find("\n", i + 2)
            if end < 0:
                end = n
            blank(i, end)
            i = end
            continue
        if text.startswith("/*", i):
            depth = 1
            end = i + 2
            while end < n and depth:
                if text.startswith("/*", end):
                    depth += 1
                    end += 2
                elif text.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            blank(i, end)
            i = end
            continue
        raw = RAW_STRING_RE.match(text, i)
        if raw:
            closing = '"' + raw.group(1)
            end = text.find(closing, raw.end())
            end = n if end < 0 else end + len(closing)
            blank(i, end)
            i = end
            continue
        if text[i] == '"':
            end = i + 1
            while end < n:
                if text[end] == "\\":
                    end += 2
                    continue
                if text[end] == '"':
                    end += 1
                    break
                end += 1
            blank(i, end)
            i = end
            continue
        if text[i] == "'":
            char = CHAR_LITERAL_RE.match(text, i)
            if char:
                blank(i, char.end())
                i = char.end()
                continue
        i += 1
    return "".join(out)


def _mask_compile_time_assertions(text):
    """Blank only compile-time assertion statements, not the rest of their line."""
    out = list(text)
    for match in COMPILE_TIME_ASSERT.finditer(text):
        depth = 0
        end = match.end()
        while end < len(text):
            char = text[end]
            if char in "([{":
                depth += 1
            elif char in ")]}":
                if depth > 0:
                    depth -= 1
            elif char == ";" and depth == 0:
                end += 1
                break
            end += 1
        for i in range(match.start(), end):
            if out[i] not in "\r\n":
                out[i] = " "
    return "".join(out)


def _match_pair(text, start, opening, closing):
    depth = 0
    for i in range(start, len(text)):
        if text[i] == opening:
            depth += 1
        elif text[i] == closing:
            depth -= 1
            if depth == 0:
                return i + 1
    return len(text)


def _attribute_group_start(text, pos):
    """Include adjacent attributes that belong to the same item."""
    start = pos
    while start > 0:
        while start > 0 and text[start - 1].isspace():
            start -= 1
        if start < 2 or text[start - 1] != "]":
            break
        depth = 0
        i = start - 1
        while i >= 0:
            if text[i] == "]":
                depth += 1
            elif text[i] == "[":
                depth -= 1
                if depth == 0:
                    break
            i -= 1
        if i > 0 and text[i - 1] == "#":
            start = i - 1
            continue
        break
    return start


def _skip_layout_and_attributes(text, pos):
    i = pos
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i < len(text) and text[i] == "#":
            opening = text.find("[", i)
            if opening < 0:
                break
            i = _match_pair(text, opening, "[", "]")
            continue
        break
    return i


def _item_end(text, start):
    """End of a Rust item/statement, ignoring brackets in masked literals."""
    stack = []
    pairs = {")": "(", "]": "[", "}": "{"}
    i = start
    while i < len(text):
        char = text[i]
        if char in "([{":
            stack.append(char)
        elif char in ")]}":
            if stack and stack[-1] == pairs[char]:
                stack.pop()
            if not stack and char == "}":
                return i + 1
        elif not stack and char in ";,":
            return i + 1
        i += 1
    return len(text)


def _cfg_not(value):
    return None if value is None else not value


def _cfg_all(values):
    if any(value is False for value in values):
        return False
    if all(value is True for value in values):
        return True
    return None


def _cfg_any(values):
    if any(value is True for value in values):
        return True
    if all(value is False for value in values):
        return False
    return None


def _cfg_test_only(predicate):
    """Return True only when the cfg predicate cannot compile without `test`.

    Evaluate with `test = false`; every other cfg atom is unknown. A definite
    false result proves the item is test-only, while unknown results are kept.
    """
    tokens = CFG_TOKEN_RE.findall(predicate)
    pos = 0

    def parse():
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("missing cfg predicate")
        token = tokens[pos]
        pos += 1
        if token in ("all", "any"):
            if pos >= len(tokens) or tokens[pos] != "(":
                raise ValueError("expected cfg predicate list")
            pos += 1
            values = []
            if pos < len(tokens) and tokens[pos] != ")":
                while True:
                    values.append(parse())
                    if pos < len(tokens) and tokens[pos] == ",":
                        pos += 1
                        continue
                    break
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError("unterminated cfg predicate list")
            pos += 1
            return _cfg_all(values) if token == "all" else _cfg_any(values)
        if token == "not":
            if pos >= len(tokens) or tokens[pos] != "(":
                raise ValueError("expected negated cfg predicate")
            pos += 1
            value = parse()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError("unterminated negated cfg predicate")
            pos += 1
            return _cfg_not(value)
        if token == "test":
            return False
        # Feature/target atoms are independent of `test`. String values have
        # already been masked, so consume an optional value token if present.
        if pos < len(tokens) and tokens[pos] == "=":
            pos += 1
            if pos < len(tokens) and tokens[pos] not in (",", ")"):
                pos += 1
        return None

    try:
        result = parse()
    except ValueError:
        return False
    return pos == len(tokens) and result is False


def strip_test_scaffolding(text):
    """Blank test-only items in place while preserving production line numbers.

    Attributes are matched only in masked code, so comments, strings, chars and
    raw strings cannot create fake items or unbalance brace matching. Each
    test-only `cfg` predicate / `#[test]` / `#[prop]` item is removed from its
    attribute group through the end of the item; later production code stays
    intact.
    """
    masked = _mask_noncode(text)
    removed = bytearray(len(text))
    i = 0
    while i < len(masked):
        match = TEST_ATTR_RE.search(masked, i)
        if not match:
            break
        start = _attribute_group_start(masked, match.start())
        if match.group("cfg"):
            opening = masked.find("(", match.start(), match.end())
            attribute_end = _match_pair(masked, opening, "(", ")")
            if attribute_end > len(masked) or masked[attribute_end - 1] != ")":
                i = attribute_end
                continue
            if not _cfg_test_only(masked[opening + 1 : attribute_end - 1]):
                i = attribute_end
                continue
        else:
            opening = masked.find("[", match.start(), match.end())
            attribute_end = _match_pair(masked, opening, "[", "]")
        item_start = _skip_layout_and_attributes(masked, attribute_end)
        if item_start >= len(masked):
            end = len(masked)
        else:
            end = _item_end(masked, item_start)
            trailing = end
            while trailing < len(masked) and masked[trailing].isspace():
                trailing += 1
            if trailing < len(masked) and masked[trailing] == ";":
                end = trailing + 1
        for index in range(start, end):
            removed[index] = 1
        i = end

    out = list(text)
    for i, drop in enumerate(removed):
        if drop and out[i] not in "\r\n":
            out[i] = " "
    return "".join(out)


def scan_production(text):
    """Scan already-stripped production text and return masked code plus hits."""
    masked = _mask_compile_time_assertions(_mask_noncode(text))
    line_starts = [0]
    line_starts.extend(i + 1 for i, char in enumerate(masked) if char == "\n")
    counts = {name: 0 for name in RATCHET}
    panic_hits = []
    debug_hits = 0
    for match in PANIC_CLASS.finditer(masked):
        start = match.start()
        lineno = bisect.bisect_right(line_starts, start)
        line_start = masked.rfind("\n", 0, start) + 1
        line_end = masked.find("\n", start)
        if line_end < 0:
            line_end = len(masked)
        panic_hits.append((lineno, match.group(0), masked[line_start:line_end].strip()[:100]))
    debug_hits = sum(1 for _match in DEBUG_CLASS.finditer(masked))
    for key, (pattern, _budget) in RATCHET.items():
        counts[key] = sum(1 for _match in pattern.finditer(masked))
    return counts, panic_hits, debug_hits, masked


def self_test():
    """Prove the scanner keeps production items between repeated test attrs."""
    fixture = """
struct Example {
    #[cfg(test)]
    #[cfg(test)]
    test_only_field: u8,
}

const PRODUCTION_CONST_AFTER_TEST_ATTRS: usize = 7;

impl Example {
    #[cfg(test)]
    #[cfg(test)]
    fn test_only_method(&self) {}

    fn production_method(&self) -> usize {
        PRODUCTION_CONST_AFTER_TEST_ATTRS
    }
}

fn lexer_probe() {
    let _ = "} #[cfg(test)] mod fake {";
    let _ = r#"} mod fake { assert!(raw_marker); }"#;
    let _ = '}';
    // #[cfg(test)] mod commented { assert!(comment_marker); }
    /* nested /* } */ #[cfg(test)] mod blocked { assert!(block_marker); } */
}

#[cfg(test)]
mod tests {
    #[test]
    fn sample() {
        assert!(sample_test_only);
    }
}

#[cfg(test)]
mod shadow {
    assert!(false);
}

fn sign() {
    assert!(true);
}
"""
    prod = strip_test_scaffolding(fixture)
    assert "PRODUCTION_CONST_AFTER_TEST_ATTRS" in prod, "production const was truncated"
    assert "fn production_method" in prod, "production method was truncated"
    assert "mod tests" not in prod, "EOF test module was not removed"
    assert "mod shadow" not in prod, "inline test module was not removed"
    assert "fn sign()" in prod, "production after inline test module was truncated"
    assert "assert!(true)" in prod, "production assert after inline test module was removed"
    assert "assert!(false)" not in prod, "inline test assert was not removed"
    assert "assert!(sample_test_only)" not in prod, "EOF test body was not removed"
    assert "fn lexer_probe" in prod, "production lexer fixture was removed"
    assert "assert!(raw_marker)" in prod, "raw string content was treated as code"

    scan_fixture = """
const _: () = ();
unimplemented!();

fn production_scan(value: Option<u8>, word: &mut u8) {
    *word = value.expect("production expect");
    let _ = Option :: unwrap(value);
    let _ = Option::<u8>::unwrap(value);
    let _ = <Option<u8>>::unwrap(value);
    let _ = Option :: < u8 > :: unwrap(value);
    let _ = Result::<u8, ()>::expect(Ok(1u8), "ufcs expect");
    let _ = <Result<u8, ()>>::expect(Ok(1u8), "full ufcs expect");
    assert !(true);
    unimplemented!{}
    unimplemented !{}
    unimplemented!
    ();
    assert!
    (true);
    x.unwrap
    ();
    x.expect
    ("multiline expect");
    <Option<
    u8
    >>::unwrap(x);
    <Option<u8>>::unwrap
    (x);
    let _ = Option::<[u8; 16]>::unwrap(value);
    let _ = core::option::Option::unwrap(value);
    let _ = <T as Trait>::unwrap(value);
    let _ = unwrap(value);
    let _ = Result::<u8, [u8; 16]>::expect(Ok(1u8), "array expect");
    let _ = core::result::Result::<u8, ()>::expect(Ok(1u8), "qualified expect");
    let _ = <T as Trait>::expect(value, "trait expect");
    let _ = expect(value, "free expect");
    let _ = Option::unwrap::<u8>(value);
    fn unwrap(value: Option<u8>) -> u8 { 0 }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sample() {
        let _ = Some(1u8).expect("test expect");
    }
}
"""
    scan_prod = strip_test_scaffolding(scan_fixture)
    counts, _hits, _debug, masked = scan_production(scan_prod)
    assert counts["expect("] == 8, "method/UFCS/generic/qualified/trait/free expect forms were not counted"
    assert counts["unwrap()"] == 13, "identifier occurrence ratchet missed turbofish/declaration forms"
    assert counts["unimplemented!"] == 4, "brace/whitespace/post-const/multiline unimplemented was not counted"
    assert sum("assert" in macro for _lineno, macro, _line in _hits) == 2, "spaced/multiline assert macros were not counted"
    assert sum(not char.isspace() for char in masked) < sum(
        not char.isspace() for char in _mask_noncode(scan_fixture)
    ), "masked production was not smaller than input"

    cfg_fixture = """
#[cfg(all(test, feature = "prim-scalar-reduce"))]
mod conditional_tests {
    fn helper(value: Option<u8>) -> u8 {
        value.expect("cfg-all test-only expect")
    }

    fn test_panic() {
        panic!("cfg-all test-only panic");
    }
}

#[cfg(all(test, not(feature = "prim-scalar-reduce")))]
mod conditional_tests_without_feature {
    fn helper(value: Option<u8>) -> u8 {
        value.expect("cfg-all-not-feature test-only expect")
    }
}

#[cfg(all(not(test), feature = "prim-scalar-reduce"))]
mod production_without_test {
    fn helper(value: Option<u8>) -> u8 {
        value.expect("cfg-not-test production expect")
    }

    fn production_panic() {
        panic!("cfg-not-test production panic");
    }
}

#[cfg(any(test, feature = "prim-scalar-reduce"))]
mod production_or_test {
    fn helper(value: Option<u8>) -> u8 {
        value.expect("cfg-any production expect")
    }
}

fn production_after_cfg_all(value: Option<u8>) {
    let _ = value.expect("cfg-all production expect");
    assert!(true);
}
"""
    cfg_prod = strip_test_scaffolding(cfg_fixture)
    cfg_counts, cfg_hits, _cfg_debug, _cfg_masked = scan_production(cfg_prod)
    assert "mod conditional_tests" not in cfg_prod, "cfg(all(test, ...)) module was not removed"
    assert "mod conditional_tests_without_feature" not in cfg_prod, "cfg(all(test, not(...))) module was not removed"
    assert "fn production_after_cfg_all" in cfg_prod, "production after cfg(all(test, ...)) was truncated"
    assert "mod production_without_test" in cfg_prod, "cfg(all(not(test), ...)) production module was removed"
    assert "mod production_or_test" in cfg_prod, "cfg(any(test, ...)) production module was removed"
    assert cfg_counts["expect("] == 3, "cfg(test)-only expect was counted or production expect was lost"
    assert sum("panic" in macro for _lineno, macro, _line in cfg_hits) == 1, "cfg(test)-only panic was counted or production panic was lost"
    assert sum("assert" in macro for _lineno, macro, _line in cfg_hits) == 1, "production assert after cfg(all(test, ...)) was lost"
    assert "cfg-all test-only expect" not in cfg_prod, "cfg(all(test, ...)) expect leaked into production"
    assert "cfg-all test-only panic" not in cfg_prod, "cfg(all(test, ...)) panic leaked into production"
    assert len(cfg_prod.splitlines()) == len(cfg_fixture.splitlines()), "cfg stripping changed line numbers"
    print("NOPANIC_SELFTEST: PASS")


def main():
    self_test()
    if "--self-test" in sys.argv[1:]:
        return 0
    counts = {name: 0 for name in RATCHET}
    panic_hits = []
    debug_hits = 0
    scanned = 0
    scanned_chars = 0
    scanned_lines = 0
    production_chars = 0
    production_lines = 0
    production_code_chars = 0
    for dirpath, _, files in os.walk(ROOT):
        for name in sorted(files):
            if not name.endswith(".rs"):
                continue
            path = os.path.join(dirpath, name)
            scanned += 1
            text = open(path, errors="replace").read()
            scanned_chars += len(text)
            scanned_lines += len(text.splitlines())
            prod = strip_test_scaffolding(text)
            production_chars += len(prod)
            production_lines += len(prod.splitlines())
            file_counts, file_hits, file_debug, masked = scan_production(prod)
            production_code_chars += sum(not char.isspace() for char in masked)
            debug_hits += file_debug
            for key in counts:
                counts[key] += file_counts[key]
            for lineno, macro, line in file_hits:
                panic_hits.append((f"{path}:{lineno}", macro, line))

    failures = []
    if panic_hits:
        failures.append(f"{len(panic_hits)} panic-class macro(s) in forms/ production code (budget 0):")
        for where, macro, text in panic_hits:
            failures.append(f"    {where}  {macro}  {text}")
    for key, (_pattern, budget) in RATCHET.items():
        if counts[key] > budget:
            failures.append(
                f"{key}: {counts[key]} > fixed upper bound {budget} "
                f"(any increase requires explicit spec approval and base-diff review)"
            )

    print(f"scanned {scanned} files under {ROOT}/ (production items only, line numbers preserved)")
    print(
        f"  input      chars={scanned_chars} lines={scanned_lines}"
    )
    print(
        f"  production chars={production_chars} lines={production_lines} "
        f"non_ws_chars={production_code_chars}"
    )
    for key, (_p, budget) in RATCHET.items():
        print(f"  ratchet {key:16s} {counts[key]:3d} / {budget}")
    print(f"  info    debug_assert*   {debug_hits:3d} (compiled out of release; not enforced)")
    if failures:
        print()
        for line in failures:
            print(line)
        print("NOPANIC=1")
        return 1
    print("NOPANIC=0")
    return 0


if __name__ == "__main__":
    sys.exit(main())
