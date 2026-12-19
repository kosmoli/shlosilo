# Task 2.6 — Rust production API surface closure

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task. Each task requires spec-compliance review, then quality review, before commit.

**Goal:** Remove the safe-Rust raw-entropy/unreviewed-request bypass and make the capability path the only production business API.

**Architecture:** `sign_prepared` remains the only production signing entry. Pairing keeps the frozen `RequestEntropy` + attempt-id consumer APIs. Raw signers become crate-internal; unused compatibility wrappers are deleted. Production carriers stage request identity and entropy before calling forms. Integration tests and examples use a shared helper that calls only the public capability API.

**Tech Stack:** Rust (no_std + std tests), Python source/CI gates, C host regressions, existing pico2/ForgeBox build gates.

**Confirmed decision (Kosmo, 2026-12-19):** raw helpers use minimum visibility — private, `pub(super)`, `pub(in …)`, then `pub(crate)` only for real cross-module production use. Test-only helpers use `#[cfg(test)]`. Unused compatibility wrappers are deleted. Low-level unit tests stay; integration tests and examples migrate to the public capability API. Production call chains must not bypass `PreparedAttempt`.

## Execution status

- Task 1 (source-face RED gate + external compile probe) and Task 2 (shared capability helpers + parity/pairing contracts) are complete in `05e1d389`; the helper module-registration plan correction is `a319c7c4`.
- Clean committed-tree verification: `RNG_SURFACE_SELFTEST_OK`; real source gate intentionally RED with 15 violations / 14 unique raw names; compile probe positive control PASS, 15/30 negative controls PASS, 14 public raw names, 0 unexpected; capability tests 12 passed / 0 failed; targeted clippy `-D warnings` PASS.
- Evidence: `~/works/shlosilo-acceptance/rng-contract-126-20261217/phase2/task2-6/integration/`.
- Task 3 pico2 production migration is complete in `74b6d35d`. Parent verification: direct-source harness 20/20, pico2 capacity 1/1, build/device/noalloc/flavor/oracle 16 steps with `FAILURES=0`, and all wipe/capacity mutations red→green. Initial dual review found two test-integration issues; both were fixed and the focused re-review returned spec PASS / quality APPROVED (`deleg_6c73194b`). Evidence: `phase2/task2-6/pico2/parent-verification.md`, `parent-review-disposition.md`, `parent-spec-rereview.md`, `parent-quality-rereview.md`.
- Task 4 classification is complete (`deleg_47335ba6`): 118 actual raw call sites, 63 in the original approved groups / 41 files, 55 outside. Parent disposition adds `tests/key_session_ffi.rs` to G4, making Task 4 64 calls / 42 files; resolves `tx2_cake_real_unsigned.bin` as a stagenet reproduction of the mainnet tx2 shape; and removes/corrects the absent `tools/psbt-oracle/finalize_cmp.sh` documentation reference. G1–G4 briefs are ready in `phase2/task2-6/task4/`; Task 4 is complete.
- Task 5 is complete in `db7888a7`. Parent verification: 20 steps `FAILURES=0`; root 151 suites / 1901 passed / 0 failed / 45 ignored; source-face gate and compile probe green (30/30 negative); header/keep unchanged; spec PASS and quality APPROVED. Evidence: `phase2/task2-6/task5/CLOSEOUT.md`, `parent-verification.md`, and review reports.
- Task 4 G1 is complete in `0c4cba87`. Parent verification: forms typed-envelope regression 1/1, 13 G1 targets 62 passed / 0 failed / 0 ignored, fmt and targeted clippy PASS. The authorized ETH classification fix and EIP-712 network identity hardening are included; spec PASS and quality APPROVED. Evidence: `phase2/task2-6/task4/g1/parent-verification.md`, `parent-spec-review.md`, `parent-quality-review.md`, `parent-spec-rereview.md`, `parent-quality-rereview.md`.
- Task 4 G2/G3/G4 are complete: G2 `b834d950` (85 passed / 0 failed / 22 ignored), G3 `bd2110a1` (30 passed / 0 failed / 2 ignored), G4 `92c62c31` (155 passed / 0 failed / 1 ignored; 24/24 artifact hashes unchanged). All spec/quality reviews passed. Evidence: `phase2/task2-6/task4/g2/`, `g3/`, `g4/` closeouts and parent verification/review reports.
- Task 6 matrix follow-ups are complete: `d57ca60615f80c4572f543174f469d879fcbb68c` (lib/ETH review gates) and `5e6479dc4d898c763b273dc8f35c60f6397c18da` (remaining full-suite p102/psbt_type_alias/review_view gates). Clean pre-Task5 control `84d2a6e5` reproduced every failure. Final targeted counts: BTC-only 627/0 plus p102 5/0, psbt_type_alias 4/0, review_view 12/0; ETH-only review 4/0 plus p102 5/0; all-on review 31/0 plus p102 6/0, psbt_type_alias 6/0, review_view 15/0; both BTC unit oracles 1/0; fmt PASS. Evidence: `phase2/task2-6/matrix-gates/`, `matrix-gates-2/`, and `final-verify/control-pre5/ATTRIBUTION.md`.
- Complete: final clean-HEAD batch at `d0141c123dc8faa126cdac53309afb1179b6cba7` ran 23/23 steps with `FAILURES=0`; root 151 suites / 1901 passed / 0 failed / 45 ignored; seven-chain matrix BTC 1042/0/6, ETH 983/0/9, XMR 1264/0/42; pico2 harness 19/19; SDK 47 checks; ForgeBox noalloc `REACHABLE-CLEAN`. Task 2.6 spec review PASS and quality review APPROVED. The subsequent full Task 2.5 spec re-review PASS and quality re-review APPROVED closed F-01–F-05. Final Task 2.6 manifest: 228 files, SHA-256 `83030756a25cf6b1f5a9189fc42dcf8f1e7376705f4445b894b432759e6d7b5b`.

## Non-goals

- No C-ABI signature/header/version change. `shlosilo.h` must remain byte-identical.
- No new chain support, no new Taproot entropy job on pico2, no new pairing retention on pico2.
- No dependency, vendor, limits-profile, or device/flash change without separate approval.
- No full `scripts/gates_run.sh` run by implementers; parent owns final integration and full verification.
- No commit/push by subagents.

## Inventory and evidence

- Full machine-generated hit list: `~/works/shlosilo-acceptance/rng-contract-126-20261217/phase2/task2-6/raw-api-inventory.md` and `.json`.
- Counts are search hits (definitions + calls + comments), not deduplicated call sites.
- Production raw callers:
  - `flux/pico2/src/console.rs:2068` — `sign_with_entropy` (BTC/ETH console).
  - `flux/pico2/src/sign_pool.rs:320` — `sign_with_entropy_ws` (XMR measured stretch).
  - `flux/pico2/src/sign_smoke.rs:279` — `sign_with_entropy` (bench boot smoke).
- `flux/luckyfox/src/carrier.rs:7349` is a `#[cfg(test)]` call to `sign_reviewed_ws`, not production. Shell production already uses `sign_prepared`; C FFI production already uses the handle-backed entries.

## Visibility table

| Item | Final visibility | Reason |
|---|---|---|
| `sign_prepared` | public | Frozen only production signing entry. |
| `review_and_classify`, `preflight`, `SigningRequestContext`, `SignInput`, `WalletKiRecord`, `SignWs`, `SignWsLayout`, `carve_sign_ws` | public | Frozen carrier review/workspace API. |
| `process_output_export_with_entropy`, `process_output_export_with_entropy_keys`, `PairingWs`, `pairing_ws_len`, `carve_pairing_ws`, `OutputExportOutcome`, `PairingEntropyError`, `REQUEST_MAGIC` | public | Frozen pairing capability API. |
| `export_encrypt_rng` | public | Deliberate sanctioned exception: the frozen reconciliation list names only `purpose_rng`/`RngPurpose` for crate-private conversion; this helper is the export-envelope derivation used by the pairing capability path and fixture re-encryption, not a signing/pairing entry. |
| `ENTROPY_MIN_LEN` | public | LuckyFox uses it in a compile-time carrier assertion; Phase 3 Task 3.2 owns the 32-byte root change. |
| `wallet_fingerprint`, `wallet_fingerprint_from_seed`, `verify_reviewed` | public | Pure utilities, not signing/pairing entries. |
| `purpose_rng`, `RngPurpose` | `pub(crate)` | Explicit §8 reconciliation requirement; removes the general-purpose raw RNG surface. |
| `sign_with_entropy_ws_views` | private | Crate-internal raw signer behind `sign_prepared`. |
| `process_output_export_with_records` | private | Crate-internal raw pairing signer behind the capability consumer. |
| `sign`, `sign_reviewed`, `sign_reviewed_ws_views`, `sign_reviewed_ws`, `sign_with_entropy`, `sign_with_entropy_records`, `sign_with_entropy_ws`, `sign_with_network`, `check_network` | delete | Legacy compatibility wrappers. The `sign_with_network`/`check_network` caller-declared BTC mainnet-only / ETH fallback policy is retired; frozen capability classification makes the request-derived network authoritative. |
| `process_output_export`, `process_output_export_session` | delete | No production callers after migration; old raw-RNG wrappers. |

The source-face gate must encode this table. `export_encrypt_rng`, `ENTROPY_MIN_LEN`, `wallet_fingerprint*`, and `verify_reviewed` are allowed; the deleted/private raw names are not allowed to be public or publicly re-exported.

## Task 1 — Source-face RED gate + external compile probe

**Files:**
- Modify: `scripts/check_rng_surface.py`
- Modify: `scripts/gates_run.sh`
- Modify: `.github/workflows/ci.yml`

**Steps:**
1. Extend the existing masked Rust parser (`gen_ffi_keep.mask_comments_and_strings`) with a public-surface scanner for `forms/business/sign.rs`, `forms/business/xmr_pairing.rs`, `forms/chain/xmr/signing_rng.rs`, `forms/business/mod.rs`, and `forms/lib.rs`.
2. Reject explicit public definitions and public re-exports of the raw name set. Allow private, `pub(super)`, `pub(in …)`, `pub(crate)`, and exact test-only `#[cfg(test)]` helpers. Feature-gated public raw helpers remain violations.
3. Mask comments, normal strings, and raw strings. Add self-tests for: clean minimized control, public raw function, public re-export, comment spoof, string/raw-string spoof, feature-gated public raw function, `#[cfg(test)] pub` allowance, `pub(crate)` allowance, and the sanctioned exceptions.
4. Add the check to `run()` so the existing local/CI RNG surface step enforces it. Update the step names/comments to mention the Rust production surface.
5. Add an opt-in `--compile-probe` mode (plus `--probe-dir`) that generates an external crate, proves the capability API imports compile, and proves every raw name fails to import. Run it only in final local verification, not the fast CI step.
6. Run the real gate on the current tree and archive the expected RED log listing the current public raw surface. Run `--self-test` and require `RNG_SURFACE_SELFTEST_OK`.

**Acceptance:**
- `python3 scripts/check_rng_surface.py --self-test` passes.
- `python3 scripts/check_rng_surface.py` fails on the current public raw surface with a precise list.
- The compile probe has a positive capability control and negative raw controls; it is runnable after migration.

## Task 2 — Shared public capability helpers + parity characterization

**Files:**
- Create: `tests/common/capability_sign.rs`
- Create: `tests/common/capability_pairing.rs`
- Create: `tests/capability_sign_parity.rs` (temporary migration gate)
- Create: `tests/capability_pairing_contract.rs`

**Steps:**
1. Build a self-contained `capability_sign` helper that uses only public forms API. It must be includable from root tests, desktop/keysource tests, and examples via `#[path = "..."] mod capability_sign;` without depending on `tests/common/mod.rs` constants or private crates. Do not also register these self-contained helpers in `tests/common/mod.rs`; duplicate module registration breaks the standalone inclusion contract and triggers `clippy::duplicate_mod`.
2. Provide:
   - `sign(input, tag, payload, entropy, out)` — same shape as the old common raw entry; allocates a caller workspace and a max-cap temporary output, then copies to `out`.
   - `sign_with_options(...)` — network, tail, KI records, key-source, session id, nonce, review digest, account id.
   - `sign_with_workspace(...)` — caller-provided `SignWs`/scratch for workspace-specific tests.
   - `review_and_prepare(...)` — returns a public `PreparedAttempt` for preflight/attempt-binding tests.
3. Defaults: request-appropriate mainnet fallback, `TailView::CAKE`, `KEY_SOURCE_SEED`, fixed `SessionIdentity`, nonce 0, empty review digest, `account_id = None`. `EntropyRequirement::None` ignores supplied entropy; `Once` requires exactly 32 bytes and constructs `RequestEntropy::from_platform`.
4. Use volatile scrub guards for workspace/root temporaries on every exit. Do not add a production dependency.
5. Build a self-contained `capability_pairing` helper that derives `AttemptId`, constructs `RequestEntropy`, and calls `process_output_export_with_entropy_keys`. Provide a business-error wrapper for tests that only need `ShlosiloError`.
6. Add a temporary parity test comparing the old raw signer and the new capability path byte-for-byte for valid BTC ECDSA, ETH EIP-1559, XMR CLSAG, and XMR KEYED fixtures with the same 32-byte root. Use separate workspaces. Mark it “records current behavior”; archive its raw log and remove it when the raw APIs are deleted.
7. Add a capability pairing contract test that verifies attempt binding, key images, record retention, and signature/wire semantics against an independent oracle or stored golden — never helper-vs-itself.

**Acceptance:**
- Parity test passes with zero byte differences on all selected fixtures.
- Pairing contract test passes and contains an independent oracle/golden assertion.
- Helpers compile from an external crate context and use no private forms API.

## Task 3 — Production pico2 migration

**Status:** ✅ complete in `74b6d35d`; spec PASS, quality APPROVED. Parent direct-source harness 20/20, capacity 1/1, build/device/noalloc/flavor/oracle 16 steps `FAILURES=0`, mutation red→green. The host package `critical-section` conflict remains a pre-existing baseline blocker.

**Files:**
- Create: `flux/pico2/src/sign_capability.rs`
- Modify: `flux/pico2/src/sign_pool.rs`
- Modify: `flux/pico2/src/console.rs`
- Modify: `flux/pico2/src/sign_smoke.rs`
- Modify: `flux/pico2/src/main.rs`
- Modify: `flux/pico2/README.md`

**Steps:**
1. Add a no-alloc `sign_capability` module:
   - restore `Mnemonic` once into `SecretBytes<64>` and use `SignInput::Seed`;
   - build `SigningRequestContext`, empty review digest, fixed session id, fresh atomic nonce;
   - call `review_and_classify`, construct `RequestEntropy` only for `Once`, call `PreparedAttempt::prepare`, then `sign_prepared`;
   - use the first 32 bytes of the pico2 conditioned buffer as the forms root; the second 32 bytes stays carrier assurance data. Existing 32-byte `xmrseed` A/B fixtures remain byte-identical.
2. Carve the static sign arena into `SignWs` + a `SIGN_OUTPUT_BUF_MAX_LEN` temporary output. Sign into the temporary output, then copy into the caller’s existing smaller buffer. Update `note_capacity` to require `SignWsLayout.total + SIGN_OUTPUT_BUF_MAX_LEN <= SIGN_ARENA_BYTES`.
3. Add volatile wipe-on-drop for `SignArena` and `BpScratch`. Add a host microbenchmark for the wipe cost and report binary-size/total-sign-time impact; device timing remains part of the later unified hardware regression.
4. Keep `sign_pool::sign_stretch` named and `#[inline(never)]`; generalize it to tag/network/optional entropy and route both XMR and BTC/ETH through the capability helper.
5. Console BTC/ETH passes no entropy. If preflight classifies `Once` (Taproot), refuse without signing; do not add a new entropy job in this task. XMR continues through the existing deferred TRNG job.
6. Bench boot smoke uses the public capability API with a heap max-cap temporary output and a scrub guard, then copies into the existing 512-byte report buffer. Bench-only allocation is acceptable; production remains no-alloc.
7. Add regressions for root selection, nonce uniqueness, output copy/capacity, arena/scratch wipe, Taproot refusal without entropy, and the combined arena capacity check.
8. Update the pico2 README entropy-assurance paragraph: the first 32 bytes of the two conditioned outputs is the forms root, the second 32 bytes remains carrier assurance data, and the bench `xmrseed` override accepts exactly 32 or 64 bytes.

**Task 3 implementation contract (parent, 2026-12-19):**
- `sign_capability` is no-alloc. It exposes seed-only `review_and_prepare(&[u8;64], ...)`, `sign_with_workspace(input: SignInput, ...)`, and `copy_output`; `sign_with_workspace` owns the one-time `Mnemonic` → `SecretBytes<64>` restore, requires `out.len() >= SIGN_OUTPUT_BUF_MAX_LEN`, and reuses one `SignWs` for `review_and_classify` → `sign_prepared`.
- Keep `sign_pool::sign_stretch` named and `#[inline(never)]` with signature `(input: SignInput<'_>, tag: UrTypeTag, network: Network, payload: &[u8], entropy: Option<&[u8]>, out: &mut [u8])`. It carves `SignWsLayout.total + SIGN_OUTPUT_BUF_MAX_LEN` from the static arena, signs into the max-cap tail, then copies into the caller's smaller buffer.
- Supplied entropy is length-validated before review: exactly 32 or 64 bytes is accepted, other lengths return `EntropyInjectionInvalid` before review/sign. Deterministic requests ignore valid supplied entropy; `Once` uses only the first 32 bytes and returns `EntropyInjectionInvalid` when entropy is absent, before any caller-output write.
- Use a fixed non-secret `SessionIdentity` and a fresh target-supported atomic nonce (`AtomicU32`/`AtomicUsize`; `thumbv8m.main-none-eabihf` has no `AtomicU64`). Never derive session/nonce material from signing entropy.
- The package-level host test is baseline-blocked by the `critical-section` feature conflict. Reproduce that blocker on the clean worktree, then use a direct-source host harness that includes the real production files and mirrors the root `[patch.crates-io]`; do not change dependencies. Real device-target builds remain mandatory.
- Wipe-on-drop covers normal and error returns; document the abort/hard-fault limitation. Require removal mutations for the arena wipe, scratch wipe, and combined-capacity guard, with restoration by `cp` plus SHA-256 verification.

**Acceptance:**
- Production, bench, and perf pico2 flavors build.
- `scripts/pico2_sign_noalloc_check.sh` passes; archive its `/tmp` logs and restore the tracked report with SHA-256 verification.
- `scripts/check_pico2_flavors.sh` passes.
- 32-byte fixed-entropy A/B outputs remain byte-identical; production TRNG signatures are fresh and not golden-pinned to the old 64-byte raw path.

## Task 4 — Integration tests and examples migration

**Status:** Complete. G1 `0c4cba87`, G2 `b834d950`, G3 `bd2110a1`, G4 `92c62c31`; all spec/quality reviews passed and parent verification is green.

**Source of truth:** the full hit list in `raw-api-inventory.md`. Split into disjoint file groups; no group may edit another group’s files or the shared helper.

**Groups:**
- BTC/ETH deterministic and review tests: `p63_btc_sign`, `btc_legacy_p2pkh_core_gold`, `cake_*`, `eth_keystone_cross_validation`, `eth_metamask_interop`, `eip712_review_page`, `review_sign_agreement`, `ur_inject_matrix`, `psbt_43_inputs_end_to_end`, `p2sh_p2wpkh_device_path`, `p2tr_device_path`.
- XMR record/workspace/keyed tests: `p1_06_xmr_business`, `p64_xmr_multi_input`, `e_case_walker`, `golden_vin_order_1024`, `golden_wallet2_bytes`, `pin_import_key_images_pollution`, `pin_signed_key_images_wallet_indexed`, `tx2_whitebox_tools`, `tx_key_images_wallet2_view`, `xmr_leg3_keyed_sign`, `rng_preflight_contract`, `xmr_device_blob_verify`, `xmr_device_peak_fixture`, `xmr_subaddr_sign_roundtrip`, `pico2_smoke_parity`.
- Pairing tests/examples: `pin_details_pool_over8`, `real_fixture`, `ur_layer_probe`, `pin_failure_text`, `wp0b_ki_sync_matrix`, `wp0c_malformed_inputs`, `epee_domain_probe`, `examples/probe_leg2_keyimages.rs`.
- Cross-crate/oracle tests: `flux/desktop/tests/multipart.rs`, `flux/keysource/tests/qr_ffi.rs`, `flux/luckyfox/src/carrier.rs` test module, `examples/dump_sdk_artifacts.rs`, `examples/dump_signed_psbt.rs`, `tests/key_session_ffi.rs`.

**Rules:**
- Use the shared public capability helpers; no raw forms calls remain in integration tests/examples.
- Preserve test intent. Tests dedicated to removed wrappers are deleted or converted to capability contract tests, not kept alive by public shims.
- Any signing entropy shorter than 32 bytes is migrated to an explicit 32-byte fixture. Every changed golden gets an entry in `GOLDEN_ACCOUNTING.md`: old/new hash, reason, and independent oracle.
- Update stale example docs (for example, a referenced oracle script that is absent).
- `tx2_cake_real_unsigned.bin` is a stagenet reproduction of the mainnet tx2 shape; use `Network::MoneroStagenet` and correct the fixture README. Remove/correct the absent `tools/psbt-oracle/finalize_cmp.sh` reference; do not restore it with fabricated output.
- Keep ignored tests ignored, but ensure they compile.
- Run each group’s targeted tests and archive RED/GREEN logs. Parent runs the complete root suite and external oracles after integration.

## Task 5 — forms visibility minimization and wrapper deletion

**Status:** Complete in `db7888a7`; spec PASS / quality APPROVED; parent verification 20 steps `FAILURES=0`; stale raw-API documentation cleanup `3f781cce`.

**Files:**
- Modify: `forms/business/sign.rs`
- Modify: `forms/business/xmr_pairing.rs`
- Modify: `forms/business/review_binding.rs`
- Modify: `forms/ffi/c_abi.rs`
- Modify: `forms/chain/xmr/signing_rng.rs`
- Modify: `forms/lib.rs`
- Modify (docs/comments only): `forms/business/review.rs`
- Modify (docs/comments only): `forms/chain/eth/eip712_pool.rs`
- Modify (docs/comments only): `forms/tx/tx_normalize.rs`
- Modify (docs/comments only): `forms/types/caps.rs`

**Steps:**
1. Make `sign_with_entropy_ws_views` and `process_output_export_with_records` private.
2. Delete the wrappers listed in the visibility table. Rewrite internal unit tests to call the private raw signer or the public capability API; add narrow `#[cfg(test)]` helpers only where they preserve genuine low-level coverage.
3. Add the frozen §9.7 final-boundary guard to `sign_prepared`: after unpacking the attempt and checking entropy binding, re-check `request == identity.payload` and recompute `identity.request_digest() == reviewed.request_digest()` before workspace/preflight/output work. Return `ReviewedPayloadMismatch` for byte/digest mismatch (identity errors → `InvariantViolation`); the by-value attempt is consumed and output remains untouched. Rewrite `review_binding.rs`’s old `sign_reviewed*` tests as immutable-mirror constructor tests plus a `sign_prepared` revalidation test; keep pure `verify_reviewed` tests; add a guard-removal mutation.
4. Migrate the `c_abi.rs` direct-sign oracle to the public capability API.
5. Make `RngPurpose` and `purpose_rng` `pub(crate)`; keep `export_encrypt_rng` public as the sanctioned exception.
6. Update docs/comments: `sign_prepared` is the only production signing entry; remove stale “legacy entry” wording.
7. Run fmt, root tests, clippy, no-panic, source-face gate, and compile probe. `shlosilo.h` must not change.

**Task 5 parent dispositions (2026-12-19, from `deleg_5f286410`):**
- B1 resolved: retire the legacy BTC mainnet-only `check_network` policy. Frozen §1.1 makes the request-derived network authoritative; convert `sign_with_network_btc_rejects_testnet` into a capability inference test using a real testnet/signet PSBT. Do not add a mainnet guard.
- B2 resolved: add the §9.7 `sign_prepared` request/identity digest guard specified in step 3. This closes an existing safe-Rust final-boundary gap; it does not change legitimate request bytes.
- B3 sequencing: Task 3 and Task 4 must land first; delete temporary `tests/capability_sign_parity.rs` before Task 5.
- B4 scope: `forms/lib.rs` and the four docs/comments-only forms files are now allowed.
- Evidence: `phase2/task2-6/task5-classification/REPORT.md`, `inventory.*`, `test-migration-map.*`, and `abi-surface.json`; manifest verification passed.

## Task 6 — Integration, full matrix, and reviews

**Parent-owned:**
1. Integrate patches in order: gate/helper → pico2 production → test/example groups → forms minimization.
2. Run `python3 scripts/check_rng_surface.py --self-test`, the real surface gate, and `--compile-probe` with an archived probe directory.
3. Run root all-features tests, the seven-combination `scripts/check_chain_axes.sh`, default/all-features clippy, no-panic, pico2 flavors/noalloc, ForgeBox/host-sim builds, and the SDK gate.
4. Review `GOLDEN_ACCOUNTING.md`; no unexplained golden drift.
5. Run Task 2.6 spec review, then quality review. After both pass, run the full Task 2.5 spec and quality re-reviews to close F-01.
6. Only then may Phase 2 closeout/full gates/CI/device acceptance start.

## Final report

Report changed files, deleted public symbols, caller inventory closure, parity/golden accounting, source-face and compile-probe logs, full matrix results, pico2 wipe/size measurements, deviations, remaining items, and `git status --short`.
