# RNG Contract Task 2.4 — ABI Version and Production Gates

> **For Hermes:** Use subagent-driven-development to implement this plan task-by-task. Each task requires spec-compliance review, then quality review, before commit.

**Goal:** Freeze the Phase 2 handle-backed C ABI at `v0.9.0` and make the RNG surface, test-support isolation, chain-subset, and ForgeBox allocation gates run in CI as well as locally.

**Architecture:** The Rust ABI constants remain the source of truth. cbindgen projects them into `shlosilo.h`; the existing surface gate gains an explicit `0.9.0` ratchet so Rust/header drift or a stale ABI fails before a C host links. CI calls the same gate scripts as `scripts/gates_run.sh` rather than duplicating assertions.

**Tech Stack:** Rust `no_std`, cbindgen 0.27.0, Python 3 stdlib, GitHub Actions, PyYAML for the one-off wiring probe.

**Authoritative specs:**
- `docs/superpowers/specs/2026-12-18-rng-contract-interface.md` §9.4 and the ABI-version note.
- `docs/superpowers/plans/2026-12-18-systemic-rng-contract.md` Task 2.4.
- `docs/superpowers/plans/2026-12-19-rng-contract-task2-3d.md` (CI wiring deferred here).

---

## Scope

- Bump `SHLOSILO_CABI_VERSION_MINOR` and `SHLOSILO_CABI_VERSION_STRING` from `0.8.0` to `0.9.0`.
- Add a Rust-source/header ABI-version consistency check to `scripts/check_rng_surface.py`, with negative self-tests.
- Regenerate `shlosilo.h` with pinned cbindgen.
- Add CI steps for RNG test-support isolation, the RNG handle-backed surface, C chain-subset compilation, ForgeBox sign-path allocation, and linked RNG surface artifacts.
- Run the exact local counterparts of every new CI step.

## Non-goals

- No new or changed ABI function signatures beyond the version bump.
- No device changes or flashing.
- No vendor, dependency, limits, or runtime-version changes.
- No release/tag, push, or main integration in this task.

## Current evidence

- `forms/ffi/version.rs` and `shlosilo.h` currently declare ABI `0.8.0`.
- `scripts/gates_run.sh` already runs `RNGTESTSUPPORT` and `RNGSURFACE`; the new ABI check belongs inside `check_rng_surface.py`, so no second local gate is needed.
- CI already runs `gen_ffi_keep.py --check`, `check_header.sh`, and `check_header_per_combo.sh`.
- CI does not yet run `check_rng_test_support.py`, `check_rng_surface.py`, `check_c_chain_subset.sh`, or `forgebox_noalloc_check.sh`.
- Baseline `cargo test --offline -p shlosilo --lib ffi::version` passes 5 tests.

---

## Task 1 — ABI version ratchet in the surface gate (RED)

**Files:**
- Modify: `scripts/check_rng_surface.py`

**Steps:**

1. Add `EXPECTED_CABI_VERSION = (0, 9, 0)` and `EXPECTED_CABI_VERSION_STRING = "v0.9.0\\0"` near the frozen surface sets.
2. Add `cabi_version_from_source(text)`:
   - Mask comments with `gen_ffi_keep.mask_comments_and_strings(..., mask_strings=False, rust=True)`.
   - Parse the three `pub const SHLOSILO_CABI_VERSION_*: u16 = <n>;` declarations.
   - Parse `SHLOSILO_CABI_VERSION_STRING: &str = "v<major>.<minor>.<patch>\\0";`.
   - Return `(major, minor, patch, string)` or raise `RuntimeError` with the missing/invalid field.
3. Add `cabi_version_from_header(text)`:
   - Mask comments/strings with `rust=False`.
   - Parse the three `#define SHLOSILO_CABI_VERSION_* <n>` macros.
   - Return `(major, minor, patch)` or raise `RuntimeError`.
4. Add `check_cabi_version(source_text, header_text, label="cabi-version")`:
   - Require source numbers and string to equal `(0, 9, 0)` / `"v0.9.0\\0"`.
   - Require header numbers to equal the same tuple.
   - Require source and header tuples to match.
   - Return a list of human-readable errors; do not assert, so the real gate can aggregate failures.
5. Extend `self_test()` with synthetic cases:
   - Valid `0.9.0` source/header returns no errors.
   - Stale `0.8.0` source or header returns errors naming the expected/found version.
   - Source/header mismatch returns an error.
   - Commented-out or string-spoofed declarations do not satisfy the parser.
6. In `run()`, read `forms/ffi/version.rs` and the tracked `shlosilo.h` (plus a supplied `--header` when present) and extend `errors` with `check_cabi_version(...)`.
7. Run `python3 scripts/check_rng_surface.py --self-test` and confirm `RNG_SURFACE_SELFTEST_OK`.
8. Run `python3 scripts/check_rng_surface.py` on the unchanged tree and capture the expected RED: the tree is still ABI `0.8.0`.

**Acceptance:** self-test green; real gate red with an explicit `expected 0.9.0` / `found 0.8.0` diagnostic.

## Task 2 — Bump ABI and regenerate the header (GREEN)

**Files:**
- Modify: `forms/ffi/version.rs`
- Modify: `shlosilo.h` (regenerated only)

**Steps:**

1. Add a 2026-12-19 history comment: Phase 2 removes the legacy signing/review/pairing exports and replaces them with the handle-backed source/review/prepared surface; the strict-equality minor moves `8 -> 9`.
2. Set `SHLOSILO_CABI_VERSION_MINOR = 9`.
3. Set `SHLOSILO_CABI_VERSION_STRING = "v0.9.0\\0"`.
4. Update `cabi_version_constants` to expect minor `9` and string `"v0.9.0\\0"`; add the Phase 2 history line.
5. Run `env -u SHLOSILO_LIMITS cargo test --offline -p shlosilo --lib ffi::version`; require 5 passed / 0 failed.
6. Regenerate with `cbindgen --config cbindgen.toml --crate shlosilo --output shlosilo.h`.
7. Run `bash scripts/check_header.sh`, `python3 scripts/gen_ffi_keep.py --check`, and `python3 scripts/check_rng_surface.py`; require all green.

**Acceptance:** version tests 5/5; header byte-equal; surface gate reports `RNG_SURFACE_OK` with ABI `0.9.0`.

## Task 3 — CI wiring (RED → GREEN)

**Files:**
- Modify: `.github/workflows/ci.yml`

**Steps:**

1. Write a one-off PyYAML probe in the acceptance directory that asserts these exact step contracts:
   - `test` job: `RNG test-support isolation` runs `python3 scripts/check_rng_test_support.py --self-test` and `python3 scripts/check_rng_test_support.py`.
   - `test` job: `RNG handle-backed ABI surface` runs `python3 scripts/check_rng_surface.py --self-test` and `python3 scripts/check_rng_surface.py`.
   - `appearances` job: `C chain-subset compile gate` runs `bash scripts/check_c_chain_subset.sh` immediately after `forgebox full image (MH1903 C host, smoke/product callers)`; the script reuses the configured `flags.make` and requires the ARM compiler on `PATH`.
   - `appearances` job: `ForgeBox sign path allocation gate` runs `bash scripts/forgebox_noalloc_check.sh` after the pico2 artifacts exist.
   - `appearances` job: `RNG handle-backed ABI surface (linked artifacts)` runs `python3 scripts/check_rng_surface.py --archive flux/forgebox/shlosilo/libshlosilo.a --archive-legacy-free target/release/libshlosilo.a` after host-sim.
2. Run the probe before editing CI; capture RED listing the missing steps.
3. Add the steps:
   - In `test`, place RNG test-support isolation and the source/header/keep surface check near the existing no-panic/FFI gates.
   - In `appearances`, place the chain-subset step immediately after `forgebox full image (MH1903 C host, smoke/product callers)` so the configured `flags.make` exists and the ARM compiler is on `PATH`.
   - Place the ForgeBox allocation step after `pico2 heap-free flavor (no allocator)`.
   - Place the linked surface step immediately after `host-sim (POSIX) staticlib + keep gate + link + run`.
4. Run the probe again; require 5/5 step contracts.
5. Parse the workflow with `yaml.safe_load` and confirm the `on` trigger remains `push: [main]` plus `pull_request`; do not add a branch-push trigger.

**Acceptance:** wiring probe 5/5; workflow YAML parses; no duplicate assertions or branch-only CI trigger.

## Task 4 — Local verification and reviews

**Commands:**

```bash
python3 scripts/check_rng_surface.py --self-test
python3 scripts/check_rng_surface.py \
  --archive flux/forgebox/shlosilo/libshlosilo.a \
  --archive-legacy-free target/release/libshlosilo.a
python3 scripts/check_rng_test_support.py --self-test
python3 scripts/check_rng_test_support.py
env -u SHLOSILO_LIMITS cargo test --offline -p shlosilo --lib ffi::version
bash scripts/check_header.sh
bash scripts/check_header_per_combo.sh
python3 scripts/gen_ffi_keep.py --check
bash scripts/check_c_chain_subset.sh
bash scripts/forgebox_noalloc_check.sh
cargo fmt --all -- --check
git diff --check
```

**Review order:** spec-compliance review, then quality review. Reviewers must verify the ABI ratchet goes red on `0.8.0`, CI calls the same scripts as local gates, and no device/vendor/dependency/limits scope was touched.

**Commit:** one implementation commit for the gate + version + header + CI wiring, using an English Conventional Commit message. Record gate HEAD and branch HEAD separately if a docs-only closeout follows.
