#!/usr/bin/env python3
"""Enforce the Phase 2 handle-backed RNG Rust/C-ABI surface.

The production signing/review/pairing surface must be handle-backed. This gate
checks real Rust exports, C declarations, keep-table references, and linked
artifacts; comments and historical prose are not surface evidence. The optional
external compile probe checks the same Rust contract from a downstream crate.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
import gen_ffi_keep  # noqa: E402
import header_chain_surface  # noqa: E402

LEGACY = {
    "shlosilo_sign_ffi",
    "shlosilo_sign_ur_ffi",
    "shlosilo_sign_typed_ffi",
    "shlosilo_sign_session_ffi",
    "shlosilo_sign_session_view_ffi",
    "shlosilo_review_ffi",
    "shlosilo_review_session_ffi",
    "shlosilo_xmr_pairing_ffi",
    "shlosilo_review_ws_len",
    "shlosilo_review_session_ws_len",
}

XMR_ONLY = {"shlosilo_xmr_pairing_prepared_ffi"}
REQUIRED_BASE = {
    "shlosilo_entropy_source_ws_len",
    "shlosilo_request_entropy_ws_len",
    "shlosilo_review_handle_ws_len",
    "shlosilo_attempt_ws_len",
    "shlosilo_review_lines_cap_ffi",
    "shlosilo_sign_output_cap_ffi",
    "shlosilo_entropy_source_open_ffi",
    "shlosilo_entropy_source_close_ffi",
    "shlosilo_request_entropy_acquire_ffi",
    "shlosilo_request_entropy_close_ffi",
    "shlosilo_review_open_ffi",
    "shlosilo_review_close_ffi",
    "shlosilo_review_entropy_requirement_ffi",
    "shlosilo_review_attempt_id_ffi",
    "shlosilo_attempt_prepare_ffi",
    "shlosilo_attempt_close_ffi",
    "shlosilo_sign_prepared_ffi",
    "shlosilo_pairing_attempt_id_ffi",
}
REQUIRED = REQUIRED_BASE | XMR_ONLY

# Safe-Rust production surface frozen by Task 2.6. These names may remain only
# behind private/crate-internal visibility or an exact test-only cfg(test).
RAW_RUST_NAMES = frozenset(
    {
        "sign",
        "sign_reviewed",
        "sign_reviewed_ws_views",
        "sign_reviewed_ws",
        "sign_with_entropy",
        "sign_with_entropy_records",
        "sign_with_entropy_ws",
        "sign_with_entropy_ws_views",
        "sign_with_network",
        "check_network",
        "process_output_export",
        "process_output_export_with_records",
        "process_output_export_session",
        "purpose_rng",
        "RngPurpose",
    }
)
ALLOWED_PUBLIC_RUST_NAMES = frozenset(
    {
        "sign_prepared",
        "review_and_classify",
        "preflight",
        "SigningRequestContext",
        "SignInput",
        "WalletKiRecord",
        "SignWs",
        "SignWsLayout",
        "carve_sign_ws",
        "process_output_export_with_entropy",
        "process_output_export_with_entropy_keys",
        "PairingWs",
        "pairing_ws_len",
        "carve_pairing_ws",
        "OutputExportOutcome",
        "PairingEntropyError",
        "REQUEST_MAGIC",
        "export_encrypt_rng",
        "ENTROPY_MIN_LEN",
        "wallet_fingerprint",
        "wallet_fingerprint_from_seed",
        "verify_reviewed",
    }
)
RUST_SURFACE_FILES = (
    "forms/business/sign.rs",
    "forms/business/xmr_pairing.rs",
    "forms/chain/xmr/signing_rng.rs",
    "forms/business/mod.rs",
    "forms/lib.rs",
)
RAW_RUST_PROBE_PATHS = {
    "sign": "shlosilo::business::sign::sign",
    "sign_reviewed": "shlosilo::business::sign::sign_reviewed",
    "sign_reviewed_ws_views": "shlosilo::business::sign::sign_reviewed_ws_views",
    "sign_reviewed_ws": "shlosilo::business::sign::sign_reviewed_ws",
    "sign_with_entropy": "shlosilo::business::sign::sign_with_entropy",
    "sign_with_entropy_records": "shlosilo::business::sign::sign_with_entropy_records",
    "sign_with_entropy_ws": "shlosilo::business::sign::sign_with_entropy_ws",
    "sign_with_entropy_ws_views": "shlosilo::business::sign::sign_with_entropy_ws_views",
    "sign_with_network": "shlosilo::business::sign::sign_with_network",
    "check_network": "shlosilo::business::sign::check_network",
    "process_output_export": "shlosilo::business::xmr_pairing::process_output_export",
    "process_output_export_with_records": (
        "shlosilo::business::xmr_pairing::process_output_export_with_records"
    ),
    "process_output_export_session": (
        "shlosilo::business::xmr_pairing::process_output_export_session"
    ),
    "purpose_rng": "shlosilo::chain::xmr::signing_rng::purpose_rng",
    "RngPurpose": "shlosilo::chain::xmr::signing_rng::RngPurpose",
}

EXPECTED_CABI_VERSION = (0, 11, 0)
EXPECTED_CABI_VERSION_STRING = "v0.11.0\\0"

HEADER_RE = re.compile(r"\b(shlosilo_[a-z0-9_]+)\s*\(")
KEEP_RE = re.compile(
    r"Addr\s*\(\s*(?:shlosilo|shlosilo_flux_keysource)::[A-Za-z0-9_:]*::"
    r"(shlosilo[a-z0-9_]+)\s+as\s+\*const"
)
NM_RE = re.compile(r"shlosilo_[a-z0-9_]+")


def header_names(text: str) -> set[str]:
    masked = gen_ffi_keep.mask_comments_and_strings(text, mask_strings=True, rust=False)
    return set(HEADER_RE.findall(masked))


def header_names_for_chains(text: str, chains: set[str]) -> set[str]:
    """Reuse the header gate's chain-guard model instead of duplicating it."""
    items, error = header_chain_surface.scan(text)
    if error:
        raise RuntimeError(f"header chain surface: {error}")
    return {
        item[2]
        for item in header_chain_surface.exposed(items, chains)
        if item[1] == "proto"
    }


def keep_names(text: str) -> set[str]:
    masked = gen_ffi_keep.mask_comments_and_strings(text, mask_strings=True, rust=True)
    return set(KEEP_RE.findall(masked))


def source_names() -> set[str]:
    """Use the keep generator's production parser as the single source of truth."""
    return {name for name, _module, _cfg in gen_ffi_keep.collect()}


def parse_nm_output(text: str) -> set[str]:
    names = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        kind, symbol = parts[-2:]
        if kind in {"U", "u", "w", "v"}:
            continue
        if NM_RE.fullmatch(symbol):
            names.add(symbol)
    return names


def archive_names(path: Path) -> set[str]:
    try:
        result = subprocess.run(
            ["nm", "-g", "--defined-only", str(path)],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError as error:
        raise RuntimeError(f"cannot run nm for {path}: {error}") from error
    if result.returncode != 0:
        detail = result.stderr.strip() or f"exit {result.returncode}"
        raise RuntimeError(f"nm failed for {path}: {detail}")
    return parse_nm_output(result.stdout)


def check_names(
    label: str,
    names: set[str],
    *,
    required: set[str],
    legacy: set[str] = LEGACY,
    xmr_required: bool = True,
    check_xmr_absence: bool = False,
) -> list[str]:
    errors = []
    for name in sorted(legacy & names):
        errors.append(f"{label}: legacy symbol present: {name}")
    for name in sorted(required - names):
        errors.append(f"{label}: required symbol missing: {name}")
    if check_xmr_absence and not xmr_required:
        for name in sorted(XMR_ONLY & names):
            errors.append(f"{label}: chain-xmr symbol present without chain-xmr: {name}")
    return errors


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise RuntimeError(f"cannot read {path}: {error}") from error


def cabi_version_from_source(text: str) -> tuple[int, int, int, str]:
    """Read the Rust ABI constants without accepting comment/string spoofs."""
    masked = gen_ffi_keep.mask_comments_and_strings(
        text, mask_strings=False, rust=True
    )
    code = gen_ffi_keep.mask_comments_and_strings(
        text, mask_strings=True, rust=True
    )
    numbers = []
    for field in ("MAJOR", "MINOR", "PATCH"):
        name = f"SHLOSILO_CABI_VERSION_{field}"
        match = re.search(
            rf"^[ \t]*pub[ \t]+const[ \t]+{name}[ \t]*:[ \t]*u16[ \t]*=[ \t]*([0-9]+)[ \t]*;",
            code,
            re.MULTILINE,
        )
        if match is None:
            raise RuntimeError(f"source: missing or invalid {name}")
        numbers.append(int(match.group(1)))

    string_name = "SHLOSILO_CABI_VERSION_STRING"
    declaration = re.search(
        rf"^[ \t]*pub[ \t]+const[ \t]+{string_name}\b[^\n;]*;",
        code,
        re.MULTILINE,
    )
    if declaration is None:
        raise RuntimeError(f"source: missing or invalid {string_name}")
    declaration_text = masked[declaration.start() : declaration.end()]
    match = re.search(
        rf'^[ \t]*pub[ \t]+const[ \t]+{string_name}[ \t]*:[ \t]*&str[ \t]*=[ \t]*"(v[0-9]+\.[0-9]+\.[0-9]+\\0)"[ \t]*;',
        declaration_text,
        re.MULTILINE,
    )
    if match is None:
        raise RuntimeError(f"source: missing or invalid {string_name}")
    return numbers[0], numbers[1], numbers[2], match.group(1)


def cabi_version_from_header(text: str) -> tuple[int, int, int]:
    """Read the generated C ABI macros without accepting comment/string spoofs."""
    masked = gen_ffi_keep.mask_comments_and_strings(
        text, mask_strings=True, rust=False
    )
    numbers = []
    for field in ("MAJOR", "MINOR", "PATCH"):
        name = f"SHLOSILO_CABI_VERSION_{field}"
        match = re.search(
            rf"^[ \t]*#[ \t]*define[ \t]+{name}[ \t]+([0-9]+)\b",
            masked,
            re.MULTILINE,
        )
        if match is None:
            raise RuntimeError(f"header: missing or invalid {name}")
        numbers.append(int(match.group(1)))
    return numbers[0], numbers[1], numbers[2]


def check_cabi_version(
    source_text: str, header_text: str, label: str = "cabi-version"
) -> list[str]:
    """Require the frozen Rust/header ABI version and aggregate all drift."""
    errors: list[str] = []
    source_version = None
    header_version = None
    try:
        source_version = cabi_version_from_source(source_text)
    except RuntimeError as error:
        errors.append(f"{label}: {error}")
    try:
        header_version = cabi_version_from_header(header_text)
    except RuntimeError as error:
        errors.append(f"{label}: {error}")

    expected_text = ".".join(str(part) for part in EXPECTED_CABI_VERSION)
    if source_version is not None:
        found_text = ".".join(str(part) for part in source_version[:3])
        if source_version[:3] != EXPECTED_CABI_VERSION:
            errors.append(
                f"{label}: source: expected ABI {expected_text}, found {found_text}"
            )
        if source_version[3] != EXPECTED_CABI_VERSION_STRING:
            errors.append(
                f"{label}: source: expected ABI string {EXPECTED_CABI_VERSION_STRING!r}, "
                f"found {source_version[3]!r}"
            )
    if header_version is not None:
        found_text = ".".join(str(part) for part in header_version)
        if header_version != EXPECTED_CABI_VERSION:
            errors.append(
                f"{label}: header: expected ABI {expected_text}, found {found_text}"
            )
    if source_version is not None and header_version is not None:
        if source_version[:3] != header_version:
            source_text_version = ".".join(str(part) for part in source_version[:3])
            header_text_version = ".".join(str(part) for part in header_version)
            errors.append(
                f"{label}: source/header mismatch: source ABI {source_text_version}, "
                f"header ABI {header_text_version}"
            )
    return errors


class _UseTreeParser:
    """Small Rust use-tree parser for public re-export leaves and globs."""

    TOKEN_RE = re.compile(
        r"::|r#[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*|[{}*,]"
    )

    def __init__(self, text: str):
        self.tokens = self.TOKEN_RE.findall(text)
        self.index = 0

    def parse(self) -> list[tuple[str, tuple[str, ...], str | None]]:
        items = self._tree(())
        if self.index != len(self.tokens):
            raise ValueError(f"unparsed use-tree tokens: {self.tokens[self.index:]}")
        return items

    def _peek(self) -> str | None:
        if self.index >= len(self.tokens):
            return None
        return self.tokens[self.index]

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise ValueError("unexpected end of use tree")
        self.index += 1
        return token

    @staticmethod
    def _segment(token: str) -> str:
        return token[2:] if token.startswith("r#") else token

    def _tree(
        self, prefix: tuple[str, ...]
    ) -> list[tuple[str, tuple[str, ...], str | None]]:
        if self._peek() == "{":
            return self._list(prefix)

        path = list(prefix)
        if self._peek() == "::":
            self._take()
        while self._peek() is not None:
            token = self._take()
            path.append(self._segment(token))
            if self._peek() == "::":
                self._take()
                if self._peek() == "{":
                    return self._list(tuple(path))
                if self._peek() == "*":
                    self._take()
                    return [("glob", tuple(path), None)]
                continue
            break

        if self._peek() == "as":
            self._take()
            alias = self._segment(self._take())
            return [("leaf", tuple(path), alias)]
        if self._peek() == "*":
            self._take()
            return [("glob", tuple(path), None)]
        return [("leaf", tuple(path), None)]

    def _list(
        self, prefix: tuple[str, ...]
    ) -> list[tuple[str, tuple[str, ...], str | None]]:
        if self._take() != "{":
            raise ValueError("expected use-tree '{'")
        items: list[tuple[str, tuple[str, ...], str | None]] = []
        while self._peek() not in (None, "}"):
            items.extend(self._tree(prefix))
            if self._peek() == ",":
                self._take()
                continue
            if self._peek() != "}":
                raise ValueError("expected ',' or '}' in use tree")
        if self._take() != "}":
            raise ValueError("unterminated use tree")
        return items


def _attributes_before(code: str, item_start: int) -> list[str]:
    """Return contiguous outer attributes immediately before an item."""
    attributes: list[str] = []
    cursor = item_start
    while True:
        while cursor > 0 and code[cursor - 1].isspace():
            cursor -= 1
        if cursor == 0 or code[cursor - 1] != "]":
            break
        depth = 1
        start = cursor - 2
        while start >= 0 and depth:
            if code[start] == "]":
                depth += 1
            elif code[start] == "[":
                depth -= 1
            start -= 1
        if depth:
            break
        attributes.append(code[start:cursor])
        cursor = start
    attributes.reverse()
    return attributes


def _exact_test_only(attributes: list[str]) -> bool:
    cfg_attributes = [
        attribute
        for attribute in attributes
        if re.match(r"^#\[\s*cfg\s*\(", attribute)
    ]
    return len(cfg_attributes) == 1 and re.sub(
        r"\s+", "", cfg_attributes[0]
    ) == "#[cfg(test)]"


def _display_use_path(path: tuple[str, ...]) -> str:
    parts = [part for part in path if part not in {"", "crate", "self", "super"}]
    return "::".join(parts)


@dataclass(frozen=True)
class RustSurfaceViolation:
    path: str
    line: int
    kind: str
    name: str


def scan_rust_public_surface(
    text: str, path: str = "<fixture>"
) -> list[RustSurfaceViolation]:
    """Find public raw Rust definitions/re-exports after full-file masking."""
    code = gen_ffi_keep.mask_comments_and_strings(
        text, mask_strings=True, rust=True
    )
    raw_names = "|".join(re.escape(name) for name in sorted(RAW_RUST_NAMES))
    definition_patterns = (
        (
            "public fn",
            re.compile(
                rf"(?<![A-Za-z0-9_])pub\s+"
                rf"(?:(?:unsafe|const|async|extern)\s+)*fn\s+"
                rf"(?:r#)?({raw_names})\b"
            ),
        ),
        (
            "public enum",
            re.compile(
                rf"(?<![A-Za-z0-9_])pub\s+enum\s+"
                rf"(?:r#)?({raw_names})\b"
            ),
        ),
    )
    found: list[tuple[int, str, str]] = []
    for kind, pattern in definition_patterns:
        for match in pattern.finditer(code):
            if _exact_test_only(_attributes_before(code, match.start())):
                continue
            line = code.count("\n", 0, match.start()) + 1
            found.append((line, kind, match.group(1)))

    public_use = re.compile(r"(?<![A-Za-z0-9_])pub\s+use\b")
    raw_glob_modules = (
        "business::sign",
        "business::xmr_pairing",
        "chain::xmr::signing_rng",
    )
    for match in public_use.finditer(code):
        if _exact_test_only(_attributes_before(code, match.start())):
            continue
        end = code.find(";", match.end())
        if end < 0:
            raise ValueError(f"{path}: unterminated public use statement")
        try:
            items = _UseTreeParser(code[match.end() : end]).parse()
        except ValueError as error:
            raise ValueError(f"{path}: {error}") from error
        line = code.count("\n", 0, match.start()) + 1
        for item_kind, use_path, alias in items:
            if item_kind == "glob":
                display = _display_use_path(use_path)
                if any(
                    display == module or display.endswith("::" + module)
                    for module in raw_glob_modules
                ):
                    found.append((line, "public glob re-export", display))
                continue
            imported = use_path[-1] if use_path else ""
            exported = alias or imported
            for name in sorted({imported, exported} & RAW_RUST_NAMES):
                found.append((line, "public re-export", name))

    return [
        RustSurfaceViolation(path=path, line=line, kind=kind, name=name)
        for line, kind, name in sorted(found, key=lambda item: (item[0], item[1], item[2]))
    ]


def rust_surface_errors(repo: Path = REPO) -> list[str]:
    errors: list[str] = []
    for relative in RUST_SURFACE_FILES:
        path = repo / relative
        for item in scan_rust_public_surface(read_text(path), relative):
            errors.append(
                f"rust-production-surface:{item.path}:{item.line}: "
                f"{item.kind}: {item.name}"
            )
    return errors


def _rust_surface_self_test() -> None:
    """Exercise the production Rust surface parser with spoof and cfg controls."""
    assert RAW_RUST_NAMES.isdisjoint(ALLOWED_PUBLIC_RUST_NAMES)

    def hits(source: str) -> list[tuple[str, str]]:
        return [
            (item.kind, item.name)
            for item in scan_rust_public_surface(source, "fixture.rs")
        ]

    clean = "\n".join(
        [
            "fn sign() {}",
            "pub(super) fn sign_reviewed() {}",
            "pub(in crate::business) fn sign_reviewed_ws() {}",
            "pub(crate) fn check_network() {}",
            "pub(crate) enum RngPurpose { TxKey }",
        ]
    )
    assert hits(clean) == [], hits(clean)

    assert hits("pub fn sign() {}") == [("public fn", "sign")]
    assert hits("pub unsafe extern \"C\" fn sign_with_entropy() {}") == [
        ("public fn", "sign_with_entropy")
    ]
    assert hits("pub enum RngPurpose { TxKey }") == [("public enum", "RngPurpose")]

    reexport = "\n".join(
        [
            "pub use crate::business::sign::{sign, sign_reviewed as reviewed};",
            "pub use crate::business::xmr_pairing::process_output_export_session;",
            "pub use crate::chain::xmr::signing_rng::RngPurpose as Purpose;",
        ]
    )
    assert hits(reexport) == [
        ("public re-export", "sign"),
        ("public re-export", "sign_reviewed"),
        ("public re-export", "process_output_export_session"),
        ("public re-export", "RngPurpose"),
    ], hits(reexport)
    assert hits("pub use crate::business::sign::*;") == [
        ("public glob re-export", "business::sign")
    ]

    comment_spoof = "\n".join(
        [
            "// pub fn sign() {}",
            "/* outer /* inner */ pub enum RngPurpose { TxKey } */",
            "fn sign_reviewed() {}",
        ]
    )
    assert hits(comment_spoof) == [], hits(comment_spoof)

    string_spoof = "\n".join(
        [
            'const NORMAL: &str = "pub fn sign() {}";',
            'const RAW: &str = r#"',
            "pub use crate::business::sign::sign;",
            'pub enum RngPurpose { TxKey }',
            '"#;',
            "pub fn sign_reviewed() {}",
        ]
    )
    assert hits(string_spoof) == [("public fn", "sign_reviewed")], hits(string_spoof)

    feature_gated = "\n".join(
        [
            '#[cfg(feature = "chain-xmr")]',
            "pub fn sign_with_entropy_ws_views() {}",
        ]
    )
    assert hits(feature_gated) == [
        ("public fn", "sign_with_entropy_ws_views")
    ], hits(feature_gated)

    test_only = "\n".join(
        [
            "#[cfg(test)]",
            "pub fn sign() {}",
            "#[allow(dead_code)]",
            "#[cfg(test)]",
            "pub enum RngPurpose { TxKey }",
        ]
    )
    assert hits(test_only) == [], hits(test_only)
    assert hits('#[cfg(any(test, feature = "chain-xmr"))]\npub fn sign() {}') == [
        ("public fn", "sign")
    ]

    sanctioned = "\n".join(
        [
            "pub use crate::types::sign_input::SignInput;",
            "pub fn sign_prepared() {}",
            "pub fn review_and_classify() {}",
            "pub fn preflight() {}",
            "pub struct SigningRequestContext;",
            "pub enum SignInput { Seed }",
            "pub struct WalletKiRecord;",
            "pub struct SignWs;",
            "pub struct SignWsLayout;",
            "pub fn carve_sign_ws() {}",
            "pub fn process_output_export_with_entropy() {}",
            "pub fn process_output_export_with_entropy_keys() {}",
            "pub struct PairingWs;",
            "pub fn pairing_ws_len() {}",
            "pub fn carve_pairing_ws() {}",
            "pub enum OutputExportOutcome { Done }",
            "pub enum PairingEntropyError { Failed }",
            "pub const REQUEST_MAGIC: &[u8] = &[];",
            "pub fn export_encrypt_rng() {}",
            "pub const ENTROPY_MIN_LEN: usize = 16;",
            "pub fn wallet_fingerprint() {}",
            "pub fn wallet_fingerprint_from_seed() {}",
            "pub fn verify_reviewed() {}",
        ]
    )
    assert hits(sanctioned) == [], hits(sanctioned)


def self_test() -> int:
    """Prove each extractor and both rejection directions before trusting it."""
    try:
        _rust_surface_self_test()
        with tempfile.TemporaryDirectory(prefix="rng-surface-selftest-") as tmp:
            root = Path(tmp)
            (root / "lib.rs").write_text(
                "\n".join(
                    [
                        "// pub extern \"C\" fn shlosilo_sign_ffi() {}",
                        "/*",
                        "pub extern \"C\" fn shlosilo_sign_ur_ffi() {}",
                        "*/",
                        "/* outer /* inner */ pub extern \"C\" fn shlosilo_sign_session_ffi() {} */",
                        "const _: &str = r#\"",
                        "pub extern \"C\" fn shlosilo_sign_typed_ffi() {}",
                        "\"#;",
                        "pub extern \"C\" fn shlosilo_review_open_ffi() {}",
                        "#[cfg(test)]",
                        "pub extern \"C\" fn shlosilo_test_only() {}",
                    ],
                ),
                encoding="utf-8",
            )
            names = {name for name, _module, _cfg in gen_ffi_keep.collect_root(root, "fixture")}
            assert "shlosilo_review_open_ffi" in names, names
            assert "shlosilo_sign_ffi" not in names, names
            assert "shlosilo_sign_ur_ffi" not in names, names
            assert "shlosilo_sign_session_ffi" not in names, names
            assert "shlosilo_sign_typed_ffi" not in names, names
            assert "shlosilo_test_only" not in names, names

        comment_only = gen_ffi_keep.mask_comments_and_strings(
            'let marker = "// not a comment"; // real comment',
            mask_strings=False,
            rust=True,
        )
        assert '"// not a comment"' in comment_only, comment_only
        assert "real comment" not in comment_only, comment_only

        valid_cabi_source = "\n".join(
            [
                "pub const SHLOSILO_CABI_VERSION_MAJOR: u16 = 0;",
                "pub const SHLOSILO_CABI_VERSION_MINOR: u16 = 11;",
                "pub const SHLOSILO_CABI_VERSION_PATCH: u16 = 0;",
                'pub const SHLOSILO_CABI_VERSION_STRING: &str = "v0.11.0\\0";',
            ]
        )
        valid_cabi_header = "\n".join(
            [
                "#define SHLOSILO_CABI_VERSION_MAJOR 0",
                "#define SHLOSILO_CABI_VERSION_MINOR 11",
                "#define SHLOSILO_CABI_VERSION_PATCH 0",
            ]
        )
        assert cabi_version_from_source(valid_cabi_source) == (
            0,
            11,
            0,
            EXPECTED_CABI_VERSION_STRING,
        )
        assert cabi_version_from_header(valid_cabi_header) == EXPECTED_CABI_VERSION
        assert not check_cabi_version(valid_cabi_source, valid_cabi_header)

        stale_cabi_source = valid_cabi_source.replace(
            "SHLOSILO_CABI_VERSION_MINOR: u16 = 11",
            "SHLOSILO_CABI_VERSION_MINOR: u16 = 10",
        ).replace('"v0.11.0\\0"', '"v0.10.0\\0"')
        stale_cabi_header = valid_cabi_header.replace(
            "SHLOSILO_CABI_VERSION_MINOR 11", "SHLOSILO_CABI_VERSION_MINOR 10"
        )
        stale_source_errors = check_cabi_version(stale_cabi_source, valid_cabi_header)
        assert any(
            "expected ABI 0.11.0, found 0.10.0" in error for error in stale_source_errors
        ), stale_source_errors
        assert any("source/header mismatch" in error for error in stale_source_errors)
        stale_header_errors = check_cabi_version(valid_cabi_source, stale_cabi_header)
        assert any(
            "expected ABI 0.11.0, found 0.10.0" in error for error in stale_header_errors
        ), stale_header_errors
        assert any("source/header mismatch" in error for error in stale_header_errors)

        string_only_stale_source = valid_cabi_source.replace(
            '"v0.11.0\\0"', '"v0.10.0\\0"'
        )
        string_only_errors = check_cabi_version(
            string_only_stale_source, valid_cabi_header
        )
        assert not any(
            "expected ABI 0.11.0, found" in error for error in string_only_errors
        ), string_only_errors
        assert any(
            "expected ABI string" in error and "v0.10.0" in error
            for error in string_only_errors
        ), string_only_errors

        combined_string_spoof_source = "\n".join(
            [
                'const _: &str = r#"',
                'pub const SHLOSILO_CABI_VERSION_STRING: &str = "v0.11.0\\0";',
                '"#;',
                "pub const SHLOSILO_CABI_VERSION_MAJOR: u16 = 0;",
                "pub const SHLOSILO_CABI_VERSION_MINOR: u16 = 11;",
                "pub const SHLOSILO_CABI_VERSION_PATCH: u16 = 0;",
                'pub const SHLOSILO_CABI_VERSION_STRING: &str = "v0.10.0\\0";',
            ]
        )
        combined_string_spoof_errors = check_cabi_version(
            combined_string_spoof_source, valid_cabi_header
        )
        assert combined_string_spoof_errors, (
            "raw-string fake must not hide the real stale ABI string"
        )
        assert any(
            "expected ABI string" in error and "v0.10.0" in error
            for error in combined_string_spoof_errors
        ), combined_string_spoof_errors

        comment_spoof_source = "\n".join(
            f"// {line}" for line in valid_cabi_source.splitlines()
        )
        comment_spoof_header = "\n".join(
            f"/* {line} */" for line in valid_cabi_header.splitlines()
        )
        string_spoof_source = "\n".join(
            [
                'const _: &str = r#"',
                "pub const SHLOSILO_CABI_VERSION_MAJOR: u16 = 0;",
                "pub const SHLOSILO_CABI_VERSION_MINOR: u16 = 11;",
                "pub const SHLOSILO_CABI_VERSION_PATCH: u16 = 0;",
                'pub const SHLOSILO_CABI_VERSION_STRING: &str = "v0.11.0\\0";',
                '"#;',
            ]
        )
        string_spoof_header = "\n".join(
            [
                '#define SPOOF "' + "\\",
                "#define SHLOSILO_CABI_VERSION_MAJOR 0" + "\\",
                "#define SHLOSILO_CABI_VERSION_MINOR 11" + "\\",
                "#define SHLOSILO_CABI_VERSION_PATCH 0" + "\\",
                '";',
            ]
        )
        for label, parser, spoof in (
            ("source comment spoof", cabi_version_from_source, comment_spoof_source),
            ("header comment spoof", cabi_version_from_header, comment_spoof_header),
            ("source string spoof", cabi_version_from_source, string_spoof_source),
            ("header string spoof", cabi_version_from_header, string_spoof_header),
        ):
            try:
                parser(spoof)
            except RuntimeError:
                pass
            else:
                raise AssertionError(f"{label} must not satisfy the ABI parser")

        header = header_names(
            "\n".join(
                [
                    "/* int shlosilo_sign_ffi(void); */",
                    "/*",
                    "int shlosilo_sign_ur_ffi(void);",
                    "*/",
                    "// int shlosilo_review_ffi(void);",
                    "#define NOTE \"int shlosilo_sign_typed_ffi(void);\"",
                    "int shlosilo_review_open_ffi(void);",
                ],
            ),
        )
        assert header == {"shlosilo_review_open_ffi"}, header

        guarded_header = "\n".join(
            [
                "/*",
                "int shlosilo_sign_session_view_ffi(void);",
                "*/",
                "int shlosilo_review_open_ffi(void);",
                "#if defined(SHLOSILO_CHAIN_XMR)",
                "int shlosilo_xmr_pairing_prepared_ffi(void);",
                "#endif",
            ],
        )
        assert header_names_for_chains(guarded_header, {"btc"}) == {
            "shlosilo_review_open_ffi"
        }
        assert header_names_for_chains(guarded_header, {"xmr"}) == {
            "shlosilo_review_open_ffi",
            "shlosilo_xmr_pairing_prepared_ffi",
        }

        keep = keep_names(
            "\n".join(
                [
                    "// Addr(shlosilo::ffi::c_abi::shlosilo_sign_ffi as *const ()),",
                    "const _: &str = \"Addr(shlosilo::ffi::c_abi::shlosilo_sign_ur_ffi as *const ())\";",
                    "Addr(shlosilo::ffi::rng_source::shlosilo_review_open_ffi as *const ()),",
                ],
            ),
        )
        assert keep == {"shlosilo_review_open_ffi"}, keep

        nm = parse_nm_output(
            "0000000000000000 T shlosilo_sign_ffi\n"
            "0000000000000000 T shlosilo_review_open_ffi\n"
            "                 U shlosilo_attempt_prepare_ffi\n",
        )
        assert nm == {"shlosilo_sign_ffi", "shlosilo_review_open_ffi"}, nm

        assert check_names(
            "mutation",
            {"shlosilo_review_open_ffi", "shlosilo_sign_ffi"},
            required={"shlosilo_review_open_ffi"},
        ), "legacy insertion must fail"
        assert check_names(
            "mutation",
            {"shlosilo_review_open_ffi"},
            required={"shlosilo_review_open_ffi", "shlosilo_attempt_prepare_ffi"},
        ), "required removal must fail"
        assert check_names(
            "mutation",
            {"shlosilo_review_open_ffi", "shlosilo_xmr_pairing_prepared_ffi"},
            required={"shlosilo_review_open_ffi"},
            xmr_required=False,
            check_xmr_absence=True,
        ), "xmr symbol without chain-xmr must fail"
        assert not check_names(
            "control",
            {"shlosilo_review_open_ffi"},
            required={"shlosilo_review_open_ffi"},
            xmr_required=False,
            check_xmr_absence=True,
        ), "clean control must pass"
    except (AssertionError, RuntimeError) as error:
        print(f"FAIL: surface self-test: {error}", file=sys.stderr)
        return 1
    print("RNG_SURFACE_SELFTEST_OK")
    return 0


CAPABILITY_PROBE_IMPORTS = """#![allow(unused_imports)]
use shlosilo::SignInput as RootSignInput;
use shlosilo::business::review_binding::verify_reviewed;
use shlosilo::business::sign::{
    carve_sign_ws, preflight, review_and_classify, sign_prepared, SigningRequestContext,
    SignInput, SignWs, SignWsLayout, WalletKiRecord, wallet_fingerprint,
    wallet_fingerprint_from_seed,
};
use shlosilo::business::xmr_pairing::{
    carve_pairing_ws, pairing_ws_len, OutputExportOutcome, PairingEntropyError, PairingWs,
    process_output_export_with_entropy, process_output_export_with_entropy_keys, REQUEST_MAGIC,
};
use shlosilo::chain::xmr::signing_rng::{export_encrypt_rng, ENTROPY_MIN_LEN};
"""


def _probe_manifest(repo: Path) -> str:
    root_manifest = tomllib.loads(read_text(repo / "Cargo.toml"))
    patches = root_manifest.get("patch", {}).get("crates-io", {})
    lines = [
        "[package]",
        'name = "shlosilo-rng-surface-probe"',
        'version = "0.0.0"',
        'edition = "2021"',
        "",
        "[workspace]",
        "",
        "[dependencies]",
        f"shlosilo = {{ path = {json.dumps(str(repo.resolve()))} }}",
        "",
        "[patch.crates-io]",
    ]
    for name, specification in sorted(patches.items()):
        path = specification.get("path")
        if path is None:
            raise RuntimeError(f"probe cannot mirror non-path patch {name}")
        lines.append(
            f"{json.dumps(name)} = {{ path = {json.dumps(str((repo / path).resolve()))} }}"
        )
    return "\n".join(lines) + "\n"


def _write_probe_command_log(
    path: Path, command: list[str], cwd: Path, result: subprocess.CompletedProcess[str]
) -> None:
    path.write_text(
        "\n".join(
            [
                f"cwd={cwd}",
                f"command={' '.join(command)}",
                f"rc={result.returncode}",
                "--- stdout ---",
                result.stdout,
                "--- stderr ---",
                result.stderr,
            ]
        ),
        encoding="utf-8",
    )


def run_compile_probe(probe_dir: Path) -> bool:
    """Compile capability imports and require every raw import to fail."""
    repo = REPO.resolve()
    probe_dir = probe_dir.resolve()
    if probe_dir == repo or repo in probe_dir.parents:
        raise ValueError("--probe-dir must be outside the repository")
    if probe_dir.exists() and any(probe_dir.iterdir()):
        raise ValueError(f"--probe-dir must be empty: {probe_dir}")

    crate = probe_dir / "crate"
    (crate / "src" / "bin").mkdir(parents=True, exist_ok=True)
    (crate / "Cargo.toml").write_text(_probe_manifest(repo), encoding="utf-8")
    (crate / "src" / "lib.rs").write_text(
        CAPABILITY_PROBE_IMPORTS, encoding="utf-8"
    )
    root_lock = repo / "Cargo.lock"
    if root_lock.is_file():
        shutil.copy2(root_lock, crate / "Cargo.lock")

    controls: list[tuple[str, str, str, str]] = []
    for index, name in enumerate(sorted(RAW_RUST_NAMES)):
        for scope, import_path in (
            ("module", RAW_RUST_PROBE_PATHS[name]),
            ("root", f"shlosilo::{name}"),
        ):
            bin_name = f"raw_{index:02d}_{name}_{scope}"
            source = (
                "#![allow(unused_imports)]\n"
                f"use {import_path};\n"
                "fn main() {}\n"
            )
            (crate / "src" / "bin" / f"{bin_name}.rs").write_text(
                source, encoding="utf-8"
            )
            controls.append((name, scope, import_path, bin_name))

    head = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo,
        check=False,
        capture_output=True,
        text=True,
    )
    (probe_dir / "repo-head.txt").write_text(head.stdout, encoding="utf-8")

    env = os.environ.copy()
    env.pop("SHLOSILO_LIMITS", None)
    env.pop("CARGO_TARGET_DIR", None)
    env["CARGO_TARGET_DIR"] = str(repo / "target")
    env["CARGO_TERM_COLOR"] = "never"
    (probe_dir / "probe-env.txt").write_text(
        "SHLOSILO_LIMITS=<unset>\n"
        f"CARGO_TARGET_DIR={env['CARGO_TARGET_DIR']}\n"
        "CARGO_TERM_COLOR=never\n",
        encoding="utf-8",
    )

    positive_command = ["cargo", "check", "--offline", "--lib"]
    positive = subprocess.run(
        positive_command,
        cwd=crate,
        check=False,
        capture_output=True,
        text=True,
        env=env,
    )
    _write_probe_command_log(
        probe_dir / "positive-capability.log", positive_command, crate, positive
    )
    if positive.returncode != 0:
        summary = {
            "repo": str(repo),
            "head": head.stdout.strip(),
            "positive": {"rc": positive.returncode, "verdict": "FAIL"},
            "negative": [],
            "public_raw_names": [],
            "ok": False,
        }
        (probe_dir / "results.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
        print("COMPILE_PROBE_POSITIVE=FAIL", file=sys.stderr)
        print(
            "FAIL: compile-probe: capability API control did not compile; "
            "negative controls were not run",
            file=sys.stderr,
        )
        return False
    print("COMPILE_PROBE_POSITIVE=PASS", flush=True)

    expected_import_error = re.compile(r"error\[E(?:0432|0433|0603)\]")
    results: list[dict[str, object]] = []
    public_raw: set[str] = set()
    unexpected_failures: list[str] = []
    for name, scope, import_path, bin_name in controls:
        command = [
            "cargo",
            "check",
            "--offline",
            "--locked",
            "--bin",
            bin_name,
        ]
        result = subprocess.run(
            command,
            cwd=crate,
            check=False,
            capture_output=True,
            text=True,
            env=env,
        )
        log_path = probe_dir / f"negative-{bin_name}.log"
        _write_probe_command_log(log_path, command, crate, result)
        diagnostic = result.stdout + result.stderr
        if result.returncode == 0:
            verdict = "PUBLIC"
            public_raw.add(name)
        elif expected_import_error.search(diagnostic) and name in diagnostic:
            verdict = "PASS"
        else:
            verdict = "UNEXPECTED_FAILURE"
            unexpected_failures.append(f"{name}:{scope}")
        results.append(
            {
                "name": name,
                "scope": scope,
                "path": import_path,
                "rc": result.returncode,
                "verdict": verdict,
                "log": log_path.name,
            }
        )

    passed = sum(item["verdict"] == "PASS" for item in results)
    ok = not public_raw and not unexpected_failures
    summary = {
        "repo": str(repo),
        "head": head.stdout.strip(),
        "positive": {"rc": positive.returncode, "verdict": "PASS"},
        "negative": results,
        "public_raw_names": sorted(public_raw),
        "unexpected_failures": unexpected_failures,
        "ok": ok,
    }
    (probe_dir / "results.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    summary_lines = [
        "COMPILE_PROBE_POSITIVE=PASS",
        f"COMPILE_PROBE_NEGATIVE_PASS={passed}",
        f"COMPILE_PROBE_NEGATIVE_TOTAL={len(results)}",
        f"COMPILE_PROBE_PUBLIC_RAW={','.join(sorted(public_raw)) or '-'}",
        f"COMPILE_PROBE_UNEXPECTED={','.join(unexpected_failures) or '-'}",
        f"COMPILE_PROBE_{'OK' if ok else 'FAIL'}",
    ]
    (probe_dir / "compile-probe-summary.log").write_text(
        "\n".join(summary_lines) + "\n", encoding="utf-8"
    )
    for line in summary_lines:
        print(line, file=sys.stderr if not ok else sys.stdout)
    if public_raw:
        print(
            "FAIL: compile-probe: raw names remain publicly importable: "
            + ", ".join(sorted(public_raw)),
            file=sys.stderr,
        )
    if unexpected_failures:
        print(
            "FAIL: compile-probe: negative controls failed for an unexpected reason: "
            + ", ".join(unexpected_failures),
            file=sys.stderr,
        )
    return ok


def parse_chains(value: str) -> set[str]:
    chains = {item.strip() for item in value.split(",") if item.strip()}
    unknown = chains - {"btc", "eth", "xmr"}
    if unknown:
        raise ValueError(f"unknown chain(s): {', '.join(sorted(unknown))}")
    return chains


def run(args: argparse.Namespace) -> int:
    chains = parse_chains(args.chains)
    xmr_required = "xmr" in chains
    supplied_header = args.header is not None
    supplied_keep = bool(args.keep)
    header_required = REQUIRED_BASE | (XMR_ONLY if (xmr_required or not supplied_header) else set())
    keep_required = REQUIRED_BASE | (XMR_ONLY if (xmr_required or not supplied_keep) else set())
    errors: list[str] = []

    try:
        errors.extend(rust_surface_errors())
        source_text = read_text(REPO / "forms/ffi/version.rs")
        tracked_header_text = read_text(REPO / "shlosilo.h")
        errors.extend(check_cabi_version(source_text, tracked_header_text))
        errors.extend(
            check_names(
                "rust-source",
                source_names(),
                required=REQUIRED,
                xmr_required=True,
            ),
        )

        header_path = args.header or REPO / "shlosilo.h"
        header_text = tracked_header_text
        if supplied_header:
            header_text = read_text(header_path)
            errors.extend(
                check_cabi_version(
                    source_text, header_text, label=f"cabi-version:{header_path}"
                )
            )
        header_chains = chains if supplied_header else {"btc", "eth", "xmr"}
        errors.extend(
            check_names(
                f"header:{header_path}",
                header_names_for_chains(header_text, header_chains),
                required=header_required,
                xmr_required=xmr_required if supplied_header else True,
                check_xmr_absence=supplied_header,
            ),
        )

        keep_paths = args.keep or [REPO / "flux/forgebox/staticlib/src/lib.rs"]
        for path in keep_paths:
            errors.extend(
                check_names(
                    f"keep:{path}",
                    keep_names(read_text(path)),
                    required=keep_required,
                    xmr_required=xmr_required if supplied_keep else True,
                    check_xmr_absence=supplied_keep,
                ),
            )

        errors.extend(
            check_names(
                "keep:host-sim",
                keep_names(read_text(REPO / "flux/host-sim/staticlib/src/lib.rs")),
                required=set(),
                xmr_required=False,
            ),
        )

        for path in args.archive or []:
            errors.extend(
                check_names(
                    f"archive:{path}",
                    archive_names(path),
                    required=REQUIRED_BASE | (XMR_ONLY if xmr_required else set()),
                    xmr_required=xmr_required,
                    check_xmr_absence=True,
                ),
            )
        for path in args.archive_legacy_free or []:
            errors.extend(
                check_names(
                    f"archive:{path}",
                    archive_names(path),
                    required=set(),
                    xmr_required=False,
                ),
            )
    except (RuntimeError, ValueError) as error:
        errors.append(str(error))

    probe_ok = True
    if args.compile_probe:
        try:
            probe_ok = run_compile_probe(args.probe_dir)
        except (OSError, RuntimeError, ValueError) as error:
            errors.append(f"compile-probe: {error}")
            probe_ok = False

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
    if errors or not probe_ok:
        return 1
    print("RNG_SURFACE_OK")
    if args.compile_probe:
        print("RNG_SURFACE_COMPILE_PROBE_OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run extractor/mutation self-tests")
    parser.add_argument(
        "--compile-probe",
        action="store_true",
        help="also compile an external downstream crate (opt-in; uses cargo)",
    )
    parser.add_argument(
        "--probe-dir",
        type=Path,
        help="empty directory outside the repo for generated probe source/lock/logs",
    )
    parser.add_argument("--header", type=Path, help="check a supplied header instead of the tracked one")
    parser.add_argument(
        "--keep",
        type=Path,
        action="append",
        help="check a supplied keep table instead of the tracked ForgeBox table (repeatable)",
    )
    parser.add_argument(
        "--archive",
        type=Path,
        action="append",
        help="require the full frozen surface in a linked artifact (repeatable)",
    )
    parser.add_argument(
        "--archive-legacy-free",
        type=Path,
        action="append",
        help="require only legacy absence in a linked test-harness artifact (repeatable)",
    )
    parser.add_argument("--chains", default="btc,eth,xmr", help="comma list: btc,eth,xmr")
    args = parser.parse_args()
    if args.compile_probe and args.probe_dir is None:
        parser.error("--compile-probe requires --probe-dir")
    if args.probe_dir is not None and not args.compile_probe:
        parser.error("--probe-dir requires --compile-probe")
    if args.self_test and (args.compile_probe or args.probe_dir is not None):
        parser.error("--self-test cannot be combined with --compile-probe/--probe-dir")
    if args.self_test:
        return self_test()
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
