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
        errors.extend(
            check_names(
                "rust-source",
                source_names(),
                required=REQUIRED,
                xmr_required=True,
            ),
        )

        header_path = args.header or REPO / "shlosilo.h"
        header_chains = chains if supplied_header else {"btc", "eth", "xmr"}
        errors.extend(
            check_names(
                f"header:{header_path}",
                header_names_for_chains(read_text(header_path), header_chains),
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
