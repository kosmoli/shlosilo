#!/usr/bin/env python3
"""Enforce the Phase 2 handle-backed RNG C-ABI surface.

The production signing/review/pairing surface must be handle-backed. This gate
checks real Rust exports, C declarations, keep-table references, and linked
artifacts; comments and historical prose are not surface evidence.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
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

EXPECTED_CABI_VERSION = (0, 9, 0)
EXPECTED_CABI_VERSION_STRING = "v0.9.0\\0"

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


def self_test() -> int:
    """Prove each extractor and both rejection directions before trusting it."""
    try:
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
                "pub const SHLOSILO_CABI_VERSION_MINOR: u16 = 9;",
                "pub const SHLOSILO_CABI_VERSION_PATCH: u16 = 0;",
                'pub const SHLOSILO_CABI_VERSION_STRING: &str = "v0.9.0\\0";',
            ]
        )
        valid_cabi_header = "\n".join(
            [
                "#define SHLOSILO_CABI_VERSION_MAJOR 0",
                "#define SHLOSILO_CABI_VERSION_MINOR 9",
                "#define SHLOSILO_CABI_VERSION_PATCH 0",
            ]
        )
        assert cabi_version_from_source(valid_cabi_source) == (
            0,
            9,
            0,
            EXPECTED_CABI_VERSION_STRING,
        )
        assert cabi_version_from_header(valid_cabi_header) == EXPECTED_CABI_VERSION
        assert not check_cabi_version(valid_cabi_source, valid_cabi_header)

        stale_cabi_source = valid_cabi_source.replace(
            "SHLOSILO_CABI_VERSION_MINOR: u16 = 9",
            "SHLOSILO_CABI_VERSION_MINOR: u16 = 8",
        ).replace('"v0.9.0\\0"', '"v0.8.0\\0"')
        stale_cabi_header = valid_cabi_header.replace(
            "SHLOSILO_CABI_VERSION_MINOR 9", "SHLOSILO_CABI_VERSION_MINOR 8"
        )
        stale_source_errors = check_cabi_version(stale_cabi_source, valid_cabi_header)
        assert any(
            "expected ABI 0.9.0, found 0.8.0" in error for error in stale_source_errors
        ), stale_source_errors
        assert any("source/header mismatch" in error for error in stale_source_errors)
        stale_header_errors = check_cabi_version(valid_cabi_source, stale_cabi_header)
        assert any(
            "expected ABI 0.9.0, found 0.8.0" in error for error in stale_header_errors
        ), stale_header_errors
        assert any("source/header mismatch" in error for error in stale_header_errors)

        string_only_stale_source = valid_cabi_source.replace(
            '"v0.9.0\\0"', '"v0.8.0\\0"'
        )
        string_only_errors = check_cabi_version(
            string_only_stale_source, valid_cabi_header
        )
        assert not any(
            "expected ABI 0.9.0, found" in error for error in string_only_errors
        ), string_only_errors
        assert any(
            "expected ABI string" in error and "v0.8.0" in error
            for error in string_only_errors
        ), string_only_errors

        combined_string_spoof_source = "\n".join(
            [
                'const _: &str = r#"',
                'pub const SHLOSILO_CABI_VERSION_STRING: &str = "v0.9.0\\0";',
                '"#;',
                "pub const SHLOSILO_CABI_VERSION_MAJOR: u16 = 0;",
                "pub const SHLOSILO_CABI_VERSION_MINOR: u16 = 9;",
                "pub const SHLOSILO_CABI_VERSION_PATCH: u16 = 0;",
                'pub const SHLOSILO_CABI_VERSION_STRING: &str = "v0.8.0\\0";',
            ]
        )
        combined_string_spoof_errors = check_cabi_version(
            combined_string_spoof_source, valid_cabi_header
        )
        assert combined_string_spoof_errors, (
            "raw-string fake must not hide the real stale ABI string"
        )
        assert any(
            "expected ABI string" in error and "v0.8.0" in error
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
                "pub const SHLOSILO_CABI_VERSION_MINOR: u16 = 9;",
                "pub const SHLOSILO_CABI_VERSION_PATCH: u16 = 0;",
                'pub const SHLOSILO_CABI_VERSION_STRING: &str = "v0.9.0\\0";',
                '"#;',
            ]
        )
        string_spoof_header = "\n".join(
            [
                '#define SPOOF "' + "\\",
                "#define SHLOSILO_CABI_VERSION_MAJOR 0" + "\\",
                "#define SHLOSILO_CABI_VERSION_MINOR 9" + "\\",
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

    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print("RNG_SURFACE_OK")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="run extractor/mutation self-tests")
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
    if args.self_test:
        return self_test()
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
