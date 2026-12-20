# Task 3 receipt — retire production full-window subaddress cache

- Repository: `/home/komo/works/shlosilo-poc4-xmr-ownership-o1`
- Branch: `fix/xmr-subaddress-ownership-o1`
- Base HEAD: `59f525ee6ed806bcd4425956a8dd88b6a7f51f20`
- Worktree: dirty by design; no commit, push, full `gates_run.sh`, hardware, or vendor action was performed.

## Outcome

The production `9 × 201` session cache is removed. `SignInput::Session` still borrows the live session seed, retained exact-index ownership remains authoritative for `Wallet2Owned`, and no-record callers still use the legacy exact scan. Key-open paths no longer build a subaddress table; entropy drop/publication ordering is unchanged.

A new source-face regression, `tests/xmr_full_window_cache_retired.rs`, failed before the migration because `forms/types/subaddress_cache.rs` existed and now passes while scanning `forms/` and `flux/` for retired symbols.

## File changes

| File | Change |
|---|---|
| `forms/types/subaddress_cache.rs` | Deleted cache storage type and 1,809-entry constant. |
| `forms/types/mod.rs` | Removed cache module and re-export. |
| `forms/types/key_session.rs` | Removed `subaddr_cache`, constructor initialization, all cache accessors, and cache-only size/storage test; seed/key Drop behavior unchanged. |
| `forms/types/sign_input.rs` | Removed `subaddress_cache()`; `Session` still borrows `KeySession` for signing. |
| `forms/chain/xmr/subaddress.rs` | Removed cache builder/hash/sort/binary-search path; `destination_subaddress_index` is now the no-cache legacy exact scan; retained-index predicate remains; cache-only tests removed and lookup tests renamed. |
| `forms/business/sign.rs` | Removed `prepare_session_signing_cache` and cache plumbing through XMR sign wrappers; `destination_ownership_index` no longer takes a cache and falls back to exact scan only when no fingerprint-matching record exists; retained I1–I5 logic unchanged; Session/resolver tests updated. |
| `forms/ffi/rng_source.rs` | Rebind regression now proves the same live `Session` pointer and seed survive without any cache build. |
| `flux/keysource/src/keysource/qr.rs` | Removed cache build and cache assertions; staged entropy is still dropped before session publication. |
| `flux/keysource/src/keysource/se.rs` | Removed cache build; secret wipe before publication unchanged. |
| `flux/keysource/src/keysource/ffi.rs` | Removed direct QR FFI cache build; entropy drop before publication unchanged. |
| `flux/keysource/tests/qr_cache.rs` | Deleted cache-only FFI test. |
| `flux/keysource/tests/se_ffi.rs` | Removed cache assertion and now-unused import. |
| `flux/luckyfox/src/product.rs` | Removed plate-import cache build. |
| `flux/luckyfox/src/scan.rs` | Removed cache assertion; session seed assertion remains. |
| `flux/pico2/src/console.rs` | Removed cached-session policy wording; critical-section comments now name key derivation/signing. |
| `flux/pico2/src/console_session.rs` | Removed cache build; renamed selector to `derive_key_session`; tests prove key equality, entropy-length policy, mnemonic drop, and zeroization without claiming a cache. |
| `flux/pico2/src/xmr_job.rs` | Removed cache build/assertion; production seam test still proves `SignInput::Session`. |
| `flux/pico2/src/sign_pool.rs` | Removed cache-only test atomic and instrumentation; Session routing assertion remains. |
| `tests/xmr_wallet2_owned_ecdh_parity.rs` | Removed cache builder/preparer calls; all signature/ECDH/true-KI/change assertions remain. |
| `tests/xmr_full_window_cache_retired.rs` | Added cache-symbol/file absence gate. |
| `docs/superpowers/evidence/2026-12-20-xmr-retained-subaddress-task3/pico2-source-harness/{Cargo.toml,src/lib.rs}` | Preserved reproducible direct-source pico2 harness used for the baseline-blocked host package. |

No ForgeBox production key-open hook existed in source. `flux/forgebox/src/tasks/product_task.c::KEY_WS_MAX` remains unchanged for Task 4's measured budget decision.

## Verification commands and results

Counts below are parsed from the named raw logs in this directory.

| Command | RC | Result / log |
|---|---:|---|
| `cargo test --offline --locked --test xmr_full_window_cache_retired` (pre-migration) | 101 | Expected red: cache file still existed; `red-cache-absence.log`. |
| `cargo test --offline --locked --test xmr_full_window_cache_retired` | 0 | 1 passed; `green-cache-absence-final-2.log` (earlier green: `green-cache-absence.log`, `green-cache-absence-final.log`). |
| `cargo fmt --all -- --check` (initial) | 1 | Formatting diffs only; `fmt-check-initial.log`. |
| `cargo fmt --all` | 0 | Applied formatting; `fmt-apply.log`. |
| `cargo fmt --all -- --check` (final) | 0 | Clean; `fmt-check-final-2.log` (earlier final: `fmt-check-final.log`). |
| `cargo test --offline --locked -p shlosilo --lib chain::xmr::subaddress` | 0 | 18 passed; `test-subaddress-final.log`. |
| `cargo test --offline --locked -p shlosilo --lib types::key_session` | 0 | 5 passed; `test-key-session.log`. |
| `cargo test --offline --locked -p shlosilo --lib business::sign::tests::session_sign_input_borrows_seed` | 0 | 1 passed; `test-session-input.log`. |
| `cargo test --offline --locked -p shlosilo --lib business::sign::retained_ownership_tests::retained_resolver_falls_back_only_without_matching_fingerprint -- --exact` | 0 | 1 passed; registration listed first in `list-retained-resolver-final.log`; `test-retained-resolver-final.log`. |
| `cargo test --offline --locked -p shlosilo --lib ffi::rng_source::tests::rebind_preserves_session_input` | 0 | 1 passed; `test-session-rebind.log`. |
| `cargo test --offline --locked -p shlosilo --all-features --test xmr_wallet2_owned_ecdh_parity` | 0 | 14 passed; `test-xmr-wallet2-ecdh-parity.log`. |
| `cargo test --offline --locked -p shlosilo-flux-keysource --all-features` | 0 | 54 passed; `test-keysource-final.log`. |
| `cargo test --offline --locked -p shlosilo-flux-shell` | 0 | 44 passed; `test-shell.log`. |
| `SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox` | 0 | 506 passed, 1 ignored; `test-luckyfox.log`. |
| `cargo test --offline --locked -p shlosilo-pico2 --bin shlosilo-pico2` | 101 | Baseline host dependency conflict: `critical-section` enables both `restore-state-bool` and `restore-state-u8`; `test-pico2-host.log`. |
| `PICO2_CONSOLE_SRC=<repo>/flux/pico2/src/console.rs cargo test --offline --manifest-path docs/superpowers/evidence/2026-12-20-xmr-retained-subaddress-task3/pico2-source-harness/Cargo.toml` | 0 | Direct real-source harness: 24 passed; `test-pico2-evidence-harness.log`. The same harness was first run from scratch; `test-pico2-direct-source.log` preserves that green. Its initial run correctly exposed a bad source-pin offset and missing compile-time console path, then was fixed; `test-pico2-direct-source-initial.log` preserves that red. |
| `cargo check --offline --locked -p shlosilo` | 0 | Default face; `check-root-default.log`. |
| `cargo check --offline --locked -p shlosilo --no-default-features --features chain-xmr` | 0 | XMR-only library face; `check-root-xmr-only.log`. |
| `cargo check --offline --locked -p shlosilo --no-default-features --features chain-xmr --all-targets` | 101 | Baseline unchanged example `probe_leg2_keyimages` has no `main` in this feature face; `check-root-xmr-only-all-targets.log`. |
| `SHLOSILO_LIMITS=pico2 cargo check --offline --locked -p shlosilo-pico2 --no-default-features --features console,chain-xmr --target thumbv8m.main-none-eabihf` | 0 | Device compile; `check-pico2-xmr-device.log`. |
| `SHLOSILO_LIMITS=forgebox cargo check --offline --locked -p shlosilo-forgebox --no-default-features --features se,chain-xmr --target thumbv7em-none-eabihf` | 0 | Device compile, no alloc-fallback; `check-forgebox-xmr-device.log`. |
| `cargo clippy --offline --locked -p shlosilo --all-targets --all-features --no-deps -- -D warnings` | 0 | `clippy-root-all-features-final.log` (earlier: `clippy-root-all-features.log`). |
| `cargo clippy --offline --locked -p shlosilo-flux-keysource --all-targets --all-features --no-deps -- -D warnings` | 0 | `clippy-keysource.log`. |
| `SHLOSILO_LIMITS=luckyfox cargo clippy --offline --locked -p shlosilo-flux-luckyfox --all-targets --no-deps -- -D warnings` | 0 | `clippy-luckyfox.log`. |
| `SHLOSILO_LIMITS=pico2 cargo clippy --offline --locked -p shlosilo-pico2 --no-default-features --features console,chain-xmr --target thumbv8m.main-none-eabihf --bin shlosilo-pico2 --no-deps -- -D warnings` | 101 | Baseline reduced-feature warnings in `console.rs`/`console_session.rs` (unused bench-only items); `clippy-pico2-xmr-device.log`. |
| `SHLOSILO_LIMITS=pico2 cargo clippy --offline --locked -p shlosilo-pico2 --all-features --target thumbv8m.main-none-eabihf --bin shlosilo-pico2 --no-deps -- -D warnings` | 0 | `clippy-pico2-all-features-device.log`. |
| `SHLOSILO_LIMITS=forgebox cargo clippy --offline --locked -p shlosilo-forgebox --all-features --target thumbv7em-none-eabihf --lib --no-deps -- -D warnings` | 0 | `clippy-forgebox-device.log`. |
| `bash scripts/check_chainaxis_scope.sh` | 0 | `CHAINAXIS_SCOPE: OK`; `check-chainaxis-scope.log`. |
| `python3 scripts/check_no_panic.py` | 0 | `NOPANIC=0`; `check-no-panic.log`. |
| `cargo clippy --offline --locked -p shlosilo --lib --no-deps -- -D clippy::panic` | 0 | `clippy-panic-default.log`. |
| `cargo clippy --offline --locked -p shlosilo --lib --all-features --no-deps -- -D clippy::panic` | 0 | `clippy-panic-all-features.log`. |
| `git diff --check` | 0 | Clean; `diff-check-final.log`. |

## Spec-review remediation

- Regenerated `shlosilo.h` with pinned cbindgen after removing the cached-map documentation; `scripts/check_header.sh` passes (`header-green.log`).
- Strengthened `session_sign_input_borrows_seed` to require `SeedMaterial::Borrowed` and pointer identity with the live session seed. Mutating the Session branch to manufacture an `Owned` seed fails the named assertion (`mutation-session-owned-seed-red.log`); restored green is `session-borrow-green.log`.

## Parent fresh verification

- `cargo test --offline --all-features --no-fail-fast`: RC 0; 155 targets, 1944 passed, 0 failed, 45 ignored (`parent-root-all-features.log`).
- `cargo test --offline --no-default-features --all-targets --no-run`: RC 0 (`parent-no-default-compile.log`).
- Keysource 54 passed, shell 44 passed, LuckyFox 506 passed / 1 ignored (`parent-keysource.log`, `parent-shell.log`, `parent-luckyfox.log`).
- Root strict clippy, default/all-features panic lint, no-panic ratchet and chain-axis scope: RC 0.
- pico2 XMR device compile, ForgeBox no-alloc XMR device compile, and the direct real-source pico2 harness (24 passed): RC 0.

## Deviations and baseline blockers

- Added the plan's I8 cache-symbol absence gate as a persistent integration test.
- No ForgeBox key-open cache hook was present to delete; only the Task 4 budget constant remains.
- pico2 package-level host tests are blocked by the repository's known `critical-section` feature collision. Evidence is split into direct real-source harness tests, device-target compile, and device all-features clippy; the harness is not reported as a package-level pass.
- pico2 XMR-only strict clippy is blocked by pre-existing bench-only unused items in the reduced feature face. The all-features device clippy passes.
- XMR-only root `--all-targets` check is blocked by the unchanged `probe_leg2_keyimages` example lacking `main`; default root check, all-features all-targets clippy, XMR-only library check, and targeted runtime suites pass.

## Remaining cache-name hits

- `docs/superpowers/specs/2026-12-20-xmr-subaddress-cache-design.md`, `docs/superpowers/plans/2026-12-20-xmr-subaddress-cache.md`, the retained-index plan, old review dispositions, and Task 1/2 evidence intentionally retain historical cache names.
- `tests/xmr_full_window_cache_retired.rs` contains the retired symbol strings as the absence guard itself.
- Ignored generated `flux/forgebox/build-no-se/mh1903.map` contains old symbols from a previous build; it is not source and was left untouched.
- `flux/forgebox/src/tasks/product_task.c::KEY_WS_MAX = 12288` is cache-era capacity reserved for Task 4 measurement, not a build hook.

## Remaining work

- Task 4: measure final `KeySession`/keysource/ForgeBox windows, then decide `KEY_WS_MAX` and QR-pool placement; update LuckyFox stack evidence.
- Task 5: full root all-features/no-default suites, complete `gates_run.sh`, final spec/quality reviews, clean delivery builds, firmware noalloc checks, and operator-gated same-request A/B.
