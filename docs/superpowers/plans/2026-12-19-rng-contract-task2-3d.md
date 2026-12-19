# Task 2.3d — Remove legacy production exports

**Status:** Complete in `53beff23`; docs closeout in `f553a1c7`.

**Branch:** `feat/rng-contract-126-phase2`

**Start HEAD:** `63e64007277e8834fc92c1351339c45c6eb9c487`

**Prerequisite fix:** `29c7db41` ports the A2-06 bound-profile tail-view guard to `review_open` before this task removes the legacy view entry.

## Goal

Remove every legacy signing/review/pairing export listed in interface §9.1 after all production callers have migrated, and make the absence enforceable at the source, header, keep-table, and linked-artifact faces.

## Non-goals

- No ABI version bump: `v0.8.0 -> v0.9.0` belongs to Task 2.4. No release/tag is cut between the tasks.
- No device changes or flashing.
- No vendor, dependency, or limits changes.
- No redesign of the handle lifecycle; Task 2.5 audits that boundary.

## Frozen removal set

- `shlosilo_sign_ffi`
- `shlosilo_sign_ur_ffi`
- `shlosilo_sign_typed_ffi`
- `shlosilo_sign_session_ffi`
- `shlosilo_sign_session_view_ffi`
- `shlosilo_review_ffi`
- `shlosilo_review_session_ffi`
- `shlosilo_xmr_pairing_ffi`
- `shlosilo_review_ws_len` (legacy no-argument query)
- `shlosilo_review_session_ws_len`

The plain Rust helpers `review_ws_len()` and `review_session_ws_len_for()` stay; non-legacy code uses them.

## Required handle-backed surface

All §9.4 functions and the six runtime capacity queries:

- `shlosilo_entropy_source_ws_len`
- `shlosilo_request_entropy_ws_len`
- `shlosilo_review_handle_ws_len`
- `shlosilo_attempt_ws_len`
- `shlosilo_review_lines_cap_ffi`
- `shlosilo_sign_output_cap_ffi`
- `shlosilo_entropy_source_open_ffi`
- `shlosilo_entropy_source_close_ffi`
- `shlosilo_request_entropy_acquire_ffi`
- `shlosilo_request_entropy_close_ffi`
- `shlosilo_review_open_ffi`
- `shlosilo_review_close_ffi`
- `shlosilo_review_entropy_requirement_ffi`
- `shlosilo_review_attempt_id_ffi`
- `shlosilo_attempt_prepare_ffi`
- `shlosilo_attempt_close_ffi`
- `shlosilo_sign_prepared_ffi`
- `shlosilo_pairing_attempt_id_ffi`
- `shlosilo_xmr_pairing_prepared_ffi` (`chain-xmr` only)

## Current inventory

Full evidence: `~/works/shlosilo-acceptance/rng-contract-126-20261217/phase2/task2-3d/inventory.md`.

Production callers are already handle-backed. The only production reference to a removed query is `forms/ffi/rng_source.rs:227`, which must call internal `c_abi::review_ws_len()`.

Generated holders:

- `cbindgen.toml:115-118` explicitly lists four legacy sign exports.
- `shlosilo.h` is regenerated; `flux/forgebox/shlosilo/shlosilo.h` is an ignored build copy.
- ForgeBox keep table removes `flux/forgebox/staticlib/src/lib.rs:140,150,168-170,178-181,247`.
- Host-sim keep table removes `flux/host-sim/staticlib/src/lib.rs:33`; array length 34 -> 33.
- `scripts/gen_ffi_keep.py` has no hardcoded legacy list; regeneration is sufficient.

Legacy-only helpers that became dead after removal: `LEGACY_PSBT_MAX_LEN`,
`REVIEWED_DIGEST_LEN`, and `SignKeySource`/`sign_typed_core`/`finish_sign_ffi`.
Keep `review_type_str()` and `carve_review_workspace()` because handle-backed
production code still uses them, along with `resolve_scratch`,
`optional_bytes_in`, `mnemonic_count_usize`, and `pack_review_view`.

## Test migration matrix

Legend: **(a)** migrate behavior to the handle-backed equivalent; **(b)** retire legacy-only signature/misuse/optional semantics; **(c)** keep non-legacy coverage and remove only legacy blocks.

| File | Action |
|---|---|
| `tests/p002_ffi_boundary.rs` | (c) Retire legacy mnemonic-count/network-wrap tests; split the null-outparam test and keep the export half. |
| `tests/review_view.rs` | (c) Retire only `review_ffi_rejects_xmr_types`; handle review intentionally supports XMR with a session. |
| `tests/session_review.rs` | (c) Retire the legacy workspace query test and `mod legacy_task_2_3d`; keep the handle tests. |
| `tests/ffi_len_ceiling.rs` | (c) Retire legacy misaligned-review acceptance; add handle misalignment rejection. |
| `tests/key_session_ffi.rs` | (c) Migrate deterministic ETH parity to the handle chain; retire the short-raw-entropy misuse test. |
| `tests/f1_cabi_sign_smoke.rs` | (c) Migrate typed XMR refusal to prepared sign; A2-06 is already handle-backed in `29c7db41`; retire legacy source pins. |
| `flux/keysource/tests/qr_ffi.rs` | (c) Migrate typed/session parity to QR-open -> handle chain oracle. |
| `tests/ffi_rng_review_contract.rs` | (c) Replace the no-arg review query assertion with the handle query. |
| `forms/ffi/c_abi.rs` unit tests | (a) Migrate typed sign, probes, ETH oracle, and XMR pairing; (b) retire legacy signature/cap/raw-entropy/optional-digest pins; (c) keep all non-signing coverage. |

Named replacement coverage required before deleting unique legacy behavior:

1. `bound_profile_rejects_mismatched_tail_view_before_entropy` and `bound_profile_accepts_own_tail_view` — landed in `29c7db41`.
2. `review_open_rejects_misaligned_workspace_without_publishing_handle`.
3. `ffi_sign_prepared_eth_end_to_end_matches_direct_oracle`.
4. `ffi_xmr_pairing_prepared_e2e_matches_independent_key_image_and_retention`.
5. `f1_prepared_sign_refuses_xmr_without_records`.
6. `qr_session_sign_matches_handle_chain_oracle`.
7. Frozen ABI signature pins for `review_open`, `attempt_prepare`, `sign_prepared`, and `xmr_pairing_prepared`.
8. A direct C-ABI attempt-id binding name for the review/request identity property.

Intentionally unrepresented after removal: negative mnemonic counts, `c_uint` network narrowing, the legacy 2048-byte sign cap, short raw-entropy slices, and optional NULL review-digest semantics.

## Surface gate design

Create `scripts/check_rng_surface.py` with a self-test mode.

Assertions:

1. Production Rust export names contain every required handle symbol and none of the ten legacy symbols.
2. The tracked or supplied C header declares every required symbol and none of the legacy symbols.
3. The ForgeBox keep table references every required symbol and none of the legacy symbols. The host-sim keep table references no legacy symbols; its required subset stays enforced by the host-sim build/run tests.
4. The ForgeBox linked staticlib defines every required symbol and none of the legacy symbols. The host-sim linked staticlib defines no legacy symbols; its required subset stays enforced by the host-sim build/run tests.
5. For a supplied subset header/keep/archive, `shlosilo_xmr_pairing_prepared_ffi` is present exactly when `chain-xmr` is declared.

Implementation rules:

- Reuse `scripts/gen_ffi_keep.py`'s production parser for Rust source extraction and `scripts/header_chain_surface.py` for chain-guarded C header visibility; do not grow a second divergent parser.
- Mask comments and literals across the whole file before line-based parsing, preserving newlines and the `extern "C"` token. Self-tests must cover line comments, nested/multiline block comments, raw strings, and prototype/keep-shaped string spoofing.
- Strip comments/string literals before header/keep scans so historical prose and guard strings do not create false positives.
- Check actual declarations/definitions/keep references/`nm` symbols, not arbitrary documentation mentions.
- Self-tests must prove each extractor sees a real symbol, ignores a comment-only symbol, and fails when a legacy symbol is inserted or a required symbol is removed.
- Missing `nm` or an unreadable artifact is a hard failure, not a skipped check.

Integration:

- Add `python3 scripts/check_rng_surface.py --self-test && python3 scripts/check_rng_surface.py` to `scripts/gates_run.sh` as `RNGSURFACE`.
- Call the gate from `scripts/check_header_per_combo.sh` for each generated header/keep pair.
- CI wiring remains Task 2.4; the local gate lands here so the RED/GREEN cycle is enforceable now.

## Ordered steps

1. Add the surface gate and self-tests; run `--self-test` (expected GREEN) and the real gate (expected RED on legacy presence); commit the gate separately.
2. Migrate/retire test blocks per the matrix; change `forms/ffi/rng_source.rs:227` to `c_abi::review_ws_len()`.
3. Remove the ten legacy exports, the four cbindgen entries, and newly dead helpers. Preserve all non-signing/query/pagination/session/codec exports.
4. Regenerate `shlosilo.h`, the ForgeBox keep table, and the noalloc report; update the host-sim keep table.
5. Update `scripts/check_header_per_combo.sh`, `scripts/forgebox_noalloc_check.sh`, `scripts/check_c_chain_subset.sh`, `flux/forgebox/CMakeLists.txt`, guard lists, current docs, and stale comments.
6. Run the surface gate, header/keep/per-combo, noalloc, chain-subset, root all-features, and host-sim checks.
7. Spec review followed by quality review; both must pass before the closing commit.

## Verification

- `python3 scripts/check_rng_surface.py --self-test`
- `python3 scripts/check_rng_surface.py`
- `bash scripts/check_header.sh`
- `bash scripts/check_header_per_combo.sh`
- `python3 scripts/gen_ffi_keep.py --check`
- `bash scripts/forgebox_noalloc_check.sh`
- `bash scripts/check_c_chain_subset.sh`
- `cargo test --offline -p shlosilo --all-features --no-fail-fast`
- `bash flux/host-sim/build.sh && bash scripts/check_hostsim.sh`
- `cargo fmt --all -- --check`
- `git diff --check`

## Constraints

- No commit/push by subagents.
- Strict TDD: surface gate RED before production removal; each migrated behavior keeps a named regression.
- Every `NAME=rc` nonzero must be explained or fixed.
- Historical comments may mention removed symbols; the gate checks actual surface artifacts.
- The worktree starts clean except for intentional task edits; do not stash/clean unrelated work.
