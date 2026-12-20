//! Retirement guard for the superseded production full-window subaddress cache.
//!
//! This is a source-face invariant, not a runtime cache test: the cache type,
//! session field/accessors, constructors, and carrier build hooks must not
//! return under a different spelling.

use std::fs;
use std::path::{Path, PathBuf};

const RETIRED_SYMBOLS: &[&str] = &[
    "MoneroSubaddressCache",
    "SUBADDRESS_CACHE_ENTRIES",
    "subaddr_cache",
    "subaddress_cache",
    "has_subaddress_cache",
    "set_subaddress_cache",
    "build_subaddress_cache",
    "prepare_session_signing_cache",
    "LAST_SIGN_INPUT_CACHE",
];

fn collect_rust_sources(dir: &Path, files: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).expect("read production source directory");
    for entry in entries {
        let entry = entry.expect("read production source entry");
        let path = entry.path();
        let file_type = entry.file_type().expect("read production source file type");
        if file_type.is_dir() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if matches!(name.as_ref(), "target" | "build" | "vendor" | "external") {
                continue;
            }
            collect_rust_sources(&path, files);
        } else if file_type.is_file() && path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

#[test]
fn production_full_window_subaddress_cache_is_retired() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(
        !root.join("forms/types/subaddress_cache.rs").exists(),
        "retired cache storage file still exists"
    );

    let mut files = Vec::new();
    for dir in ["forms", "flux"] {
        collect_rust_sources(&root.join(dir), &mut files);
    }
    assert!(
        !files.is_empty(),
        "source-face scan collected no Rust files"
    );

    let mut hits = Vec::new();
    for path in files {
        let source = fs::read_to_string(&path).expect("read production Rust source");
        for symbol in RETIRED_SYMBOLS {
            if source.contains(symbol) {
                hits.push(format!("{}: {symbol}", path.display()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "retired production cache surface remains:\n{}",
        hits.join("\n")
    );
}
