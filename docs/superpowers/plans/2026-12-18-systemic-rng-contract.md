# Systemic RNG Contract (A+C) Implementation Plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task. Each task requires spec-compliance review, then quality review, before commit.

**Goal:** Replace reusable raw entropy with fresh-per-request platform entropy, affine review/entropy/attempt capabilities, normative identity and derivation encodings, and failure-atomic signing across Rust, shell, C-ABI, and all carriers.

**Architecture:** Platform/carrier owns entropy I/O and health checks. `forms` remains pure and consumes `ReviewedRequest`, `RequestEntropy`, and `PreparedAttempt`. `flux/shell` owns confirmation and explicit deterministic/randomized branching. C-ABI exposes generation-checked opaque handles and removes raw-entropy production entry points.

**Tech Stack:** Rust `no_std`, `zeroize`, `hkdf`, `sha2`, `rand_chacha`, Keccak-256, C11, existing ForgeBox/Pico2/LuckyFox carriers, TDD, mutation testing, independent Python/C vectors.

**Authoritative specs:**
- `docs/superpowers/specs/2026-12-17-systemic-rng-contract-design.md` (`b00f25dd`)
- `docs/superpowers/specs/2026-12-18-rng-contract-interface.md` (`7feb4f62`)

---

## Approved implementation constraints (Kosmo, 2026-12-18)

1. Phase 0 must define the overall TRNG deadline, cross-fill health-state lifetime, and zero entropy acquisition for deterministic ECDSA.
2. Phase 1/2 migration dependencies must be explicit. Temporary internal adapters are allowed only with recorded removal points; intermediate firmware is never release-marked.
3. Phase 2 requires a separate unsafe/FFI boundary audit covering handle type mismatch, workspace reinitialization, memory overlap, callback re-entry, and TOCTOU.
4. Phase 3 must add multi-block RNG stream boundary/consumption vectors, protocol-specific scalar rejection rules, and a lifecycle audit of derived RNG and secret intermediates.
5. Maintain a full migration coverage matrix of random consumers and production entry points.
6. Record Flash, RAM, stack, workspace, scratch, and staging cost deltas per carrier; preserve no_std/zero-alloc and real hardware budgets.
7. Mutations must be caught by the intended safety test; unrelated compile errors do not count as behavioral proof.
8. #126 closes only after full gates, CI, external protocol oracle, and real-device acceptance pass; #123 resumes afterward.
9. No legacy production API/ABI compatibility burden and no unnecessary runtime complexity.
10. If implementation conflicts with the frozen spec, record evidence and land an explicit design decision; never silently change the security contract.

## Phase 0 — ForgeBox P0: remove public constant entropy

### Task 0.1 — Checked TRNG fill API

**Objective:** Add a fail-closed, timeout-bounded, health-checked entropy fill primitive without changing the C-ABI.

**Status:** ✅ 完成（`998daa83`；checked TRNG 205/0；keystore 106/0；规格/质量复审 PASS）。

**Files:**
- Modify: `flux/forgebox/src/driver/drv_trng.h`
- Modify: `flux/forgebox/src/driver/drv_trng.c`
- Modify: `flux/forgebox/tests/host_keystore/host_shims.c`
- Create: `flux/forgebox/tests/host_keystore/trng_fill_host_test.c`

**Steps:**
1. Write host tests for full fill, timeout, all-zero, attack/health, repeated block within one fill, repeated output across fills, and volatile wipe.
2. Run the host test and confirm it fails because `TrngFillChecked` does not exist.
3. Implement `int TrngFillChecked(void *buf, uint32_t len, uint32_t timeout_ms)`:
   - idempotent `TrngInit`;
   - poll `TRNG_Get` per 16-byte block until deadline;
   - reject attack/health, all-zero, and repeated blocks;
   - keep a zeroizing digest of the previous fill for cross-fill repeat detection;
   - volatile-wipe temporary blocks and output on every failure path.
4. Extend host shims with scripted success/timeout/zero/attack/repeat modes and call counters.
5. Run the host test; require all cases pass.

**Verification:**
- `bash flux/forgebox/tests/host_keystore/run.sh` — expected: all host tests pass, including new TRNG cases.
- `git diff --check` — expected: clean.

### Task 0.2 — Replace ForgeBox constant entropy

**Objective:** Remove `0x77×32` from product signing and pairing.

**Status:** ✅ 完成（`07e9348f`；新回归 53/0；no-session/pairing/review 回归通过；规格/质量复审 PASS）。

**Files:**
- Modify: `flux/forgebox/src/tasks/product_task.c`
- Create: `flux/forgebox/scripts/test_product_entropy.py`

**Steps:**
1. Add a regression/static assertion that `sign_run` and `pairing_run` contain no `memset(entropy, 0x77, ...)`.
2. Run it and confirm it fails on the current constant.
3. Replace both constant fills with `TrngFillChecked(..., SIGN_TRNG_TIMEOUT_MS)` after review/allocation and immediately before FFI.
4. On failure: do not call signer, set output length zero, sanitize written secret regions, show fixed generic text, and return to a retryable scan state.
5. Volatile-wipe entropy after FFI on every return path.
6. Run the static assertion and host product-flow regressions.

**Verification:**
- `bash scripts/check_forgebox_host_scripts.sh` — expected: PASS.
- `bash flux/forgebox/build.sh` — expected: successful firmware build.
- `git diff --check` — expected: clean.

### Task 0.3 — Phase 0 gate and evidence

**Objective:** Make the P0 fix non-regressible.

**Status:** ✅ 完成（`ece7cfb3`；host 批 PASS；固件构建 exit 0；规格/质量复审 PASS）。

**Files:**
- Modify: `scripts/check_forgebox_host_scripts.sh`
- Modify: `scripts/gates_run.sh`

**Steps:**
1. Add a static gate rejecting constant entropy in product sign/pairing.
2. Add the new TRNG host test to the ForgeBox host script batch.
3. Run the ForgeBox host script and build gate.
4. Record HEAD, artifact SHA, and logs under `~/works/shlosilo-acceptance/rng-contract-126-20261218/phase0/`.

**Verification:**
- `PYTHON=<venv-with-Pillow-and-zxing-cpp> bash scripts/check_forgebox_host_scripts.sh` — expected: PASS.
- `bash flux/forgebox/build.sh` — expected: PASS.
- Full gate batch is deferred to Phase 4; do not claim 53/53 from Phase 0 alone.

---

## Phase 1 — Rust capabilities, identity, and shell entropy seam

### Task 1.1 — Identity registry and canonical request encoding

**Objective:** Implement the normative request identity bytes and registries.

**Files:**
- Create: `forms/rng/mod.rs`
- Create: `forms/rng/identity.rs`
- Modify: `forms/lib.rs`
- Create: `tests/rng_identity_vectors.rs`

**Steps:**
1. Write fixed vectors for account-bound and accountless request digests, including chain/network/algorithm/tail/key-source/path/type/payload.
2. Write rejection tests for unknown discriminants, path length mismatch, overflow, non-canonical varint, and illegal booleans.
3. Run tests; confirm compile/runtime red.
4. Implement `AccountIdentity`, `SessionIdentity`, `AttemptId`, `RequestIdentity`, `ReviewDigest`, `RequestDigest`, and canonical encoders per interface note §5.
5. Run tests; require exact vector matches and all negative cases rejected.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test rng_identity_vectors` — expected: all vectors pass.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --lib rng::identity` — expected: nonzero passed count.

### Task 1.2 — Affine request/entropy/attempt capabilities

**Objective:** Add `RequestEntropy`, `ReviewedRequest`, and `PreparedAttempt`.

**Files:**
- Create: `forms/rng/request.rs`
- Modify: `forms/rng/mod.rs`
- Create: `tests/rng_capability_contract.rs`

**Steps:**
1. Write compile-fail/runtime tests for:
   - `RequestEntropy` and `ReviewedRequest` are not `Clone`/`Copy`;
   - review A cannot sign request B;
   - entropy with a different `attempt_id` cannot prepare an attempt;
   - canceled/failed attempt tokens cannot be reused;
   - deterministic and randomized preparation enforce `EntropyRequirement`.
2. Run tests; confirm red.
3. Implement the types and constructors from interface note §1.
4. Make `RequestEntropy::from_platform` the only production constructor; keep fields private.
5. Run tests; require all positive/negative cases pass.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test rng_capability_contract` — expected: PASS.
- `cargo fmt --all -- --check` — expected: clean.

### Task 1.3 — Forms preflight and `sign_prepared`

**Objective:** Route production signing through `EntropyRequirement` and `PreparedAttempt`, with request, key material, UR type, and tail view bound into the review capability.

**Interface correction (approved 2026-12-18):** the original `sign_prepared(attempt, output)` shape cannot carry key material or the zero-heap `SignWs`/scratch/KI context. The frozen interface is corrected before implementation; see `2026-12-18-rng-contract-interface.md` §1 and the parent design §3.5.

**Files:**
- Create: `forms/types/sign_input.rs`
- Modify: `forms/types/mod.rs`
- Modify: `forms/rng/request.rs`
- Modify: `tests/rng_capability_contract.rs`
- Modify: `forms/business/sign.rs`
- Modify: `forms/business/review_binding.rs`
- Create: `tests/rng_preflight_contract.rs`

**Steps:**
1. Move `SignInput` to `forms/types/sign_input.rs`; re-export it from `business::sign` so existing imports remain valid without making `rng` depend on `business`.
2. Update `ReviewedRequest::review(request, identity, sign_input, tail, review_model, session_id, attempt_nonce)` to bind key material and tail view, parse `UrTypeTag` from the identity type-tag bytes, and preserve the request/payload equality guard.
3. Add tests proving ECDSA returns `EntropyRequirement::None`, XMR/BIP-340 return `Once`, and malformed/tail/output-capacity failures occur before acquisition.
4. Add tests proving randomized algorithms reject deterministic entry and vice versa, including direct construction of the public `PreparedAttempt` variants.
5. Run tests; confirm red.
6. Implement `preflight(reviewed, output_cap, psbt_arena, psbt_recs)` and `sign_prepared(attempt, ki_records, ws, scratch, output)`. `preflight` requires `output_cap >= SIGN_OUTPUT_BUF_MAX_LEN`, scans every BTC input, and returns `PrevoutMissing` for missing input maps/UTXOs. `sign_prepared` revalidates attempt ID and preflight policy before calling the existing signer; BTC requires `ws = Some(...)` to prevent alloc-fallback double parsing/leakage.
7. Keep legacy wrappers as migration-only until their carrier tasks land; Task 2.3 removes the raw-entropy production surface and adds absence gates. The dev-only `test-support` crate is for fixed/scripted entropy fixtures, not for keeping production wrappers alive.
8. Run tests and existing business sign tests.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test rng_capability_contract` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test rng_preflight_contract` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --lib business::sign` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo check --offline -p shlosilo --no-default-features --lib` — expected: PASS.

### Task 1.4 — Dev-only test-support crate

**Objective:** Provide fixed/scripted entropy without feature-unification leakage.

**Files:**
- Create: `tests/support/rng-test-support/Cargo.toml`
- Create: `tests/support/rng-test-support/src/lib.rs`
- Create: `tests/rng_test_support_contract.rs`
- Modify: root `Cargo.toml` workspace `exclude` and dev-dependency section
- Modify: `Cargo.lock` (generated by Cargo)
- Create: `scripts/check_rng_test_support.py`
- Modify: `scripts/gates_run.sh`

**Steps:**
1. Create a separate, workspace-excluded dev-only crate providing fixed and scripted public test roots. Keep it dependency-free to avoid a root dev-dependency cycle and Cargo feature unification; root tests construct `RequestEntropy` only through `from_platform`.
2. Add it as a root dev-dependency; keep it out of workspace members and every production manifest.
3. Add a gate that parses every non-support Cargo manifest (including probes/fuzz/vendor), rejects all dependency references except the root dev-dependency, verifies workspace membership through `cargo metadata`, scans build/firmware files, and runs `cargo tree -e normal,build --workspace`.
4. Add support-crate tests for ordering/exhaustion, a root integration test that wraps fixed/scripted roots with `RequestEntropy::from_platform`, and gate helper self-tests for alias/target/tree-node detection.
5. Run the gate and tests; mutate disposable manifests/files to add a support-crate dependency, a target-table reference, and a firmware literal, proving each is rejected; restore and re-green.

**Verification:**
- `python3 scripts/check_rng_test_support.py --self-test` — expected: PASS.
- `python3 scripts/check_rng_test_support.py` — expected: PASS.
- `cargo tree --offline -p shlosilo-flux-luckyfox -e normal,build` — expected: no test-support crate.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test rng_capability_contract` — expected: PASS using dev-only support.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test rng_test_support_contract` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo test --offline -p rng-test-support` — expected: PASS.

### Task 1.5 — Shell carrier entropy seam and state machine

**Objective:** Acquire entropy after confirmation and branch explicitly by `EntropyRequirement`.

**Files:**
- Modify: `forms/rng/request.rs`
- Modify: `forms/business/review.rs`
- Modify: `forms/business/sign.rs`
- Create: `tests/rng_review_classify_contract.rs`
- Modify: `flux/shell/Cargo.toml`
- Modify: `flux/shell/src/error.rs`
- Modify: `flux/shell/src/surface.rs`
- Modify: `flux/shell/src/flow.rs`
- Modify: `flux/shell/src/lib.rs`
- Create: `flux/shell/tests/rng_lifecycle.rs`
- Modify: all `ShellConfig` constructors and shell test carriers under `flux/`

**Steps:**
1. Add `ReviewDigest::from_canonical_segments`, `ReviewedRequest::review_with_digest`, `business::review::review_digest`, and `business::sign::review_and_classify` exactly per interface §1.1. `account_id = None` derives `Keccak256("shlosilo/account/v1" || key_source_id || seed)` from the bound `SignInput`; the low-level accountless encoding stays unchanged. Keep the existing low-level `review` API for callers that already own a canonical model.
2. Add tests proving mixed BTC classification, raw type-tag preservation, canonical review-line hashing, empty-review behavior, deterministic account derivation (same seed/source stable, different seed/source distinct), effective request-network identity (BTC inferred network, ETH payload chain ID, unknown ETH chain ID refusal, same-chain fallback/default), and zero entropy reads on classification failure. Keep BTC-only imports/helpers feature-gated so all seven chain-subset faces compile.
3. Run tests; confirm red.
4. Add `Carrier::fill_entropy() -> Option<[u8; 32]>` with a default `None`, add `ShellError::EntropyUnavailable`, remove `ShellConfig.entropy`, and add `ShellConfig.session_id`.
5. In the shell, build the review digest from the exact `ReviewView`, call `review_and_classify` only after confirmation, branch explicitly on `EntropyRequirement`, wrap fresh carrier entropy with the reviewed attempt ID, and call `sign_prepared`.
6. Pairing acquires entropy only after dedupe; deterministic signing never calls the source; cancel/classification/source failure drops the review token without signing; signing failure consumes the prepared attempt and publishes no artifact.
7. Update every `ShellConfig` constructor and shell test carrier. LuckyFox removes the process-lifetime entropy handoff; its per-request source implementation is Task 1.6. Use non-secret process/time-derived session IDs where a carrier needs a fresh session value.
8. Run shell tests and device-face checks.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test rng_review_classify_contract` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test rng_preflight_contract` — expected: PASS.
- `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-shell` — expected: PASS.
- `SHLOSILO_LIMITS=pico2 cargo check --offline -p shlosilo-flux-shell --no-default-features --target thumbv7em-none-eabihf` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo check --offline --workspace` — expected: PASS after constructor migration.

### Task 1.6 — LuckyFox per-request entropy

**Objective:** Remove process-lifetime root entropy.

**Files:**
- Modify: `flux/luckyfox/src/entropy.rs`
- Modify: `flux/luckyfox/src/main.rs`
- Modify: `flux/luckyfox/src/carrier.rs`

**Steps:**
1. Add tests asserting two requests call the source twice and receive different entropy; duplicate exchange calls zero.
2. Run tests; confirm red.
3. Implement `HwrngEntropySource::fill_request` using `/dev/hwrng` on device and `/dev/urandom` on host.
4. Remove the process-level `Zeroizing<[u8;32]>` root and pass a source handle to shell.
5. Ensure all source buffers are zeroizing and all failure paths remain retryable.
6. Run LuckyFox tests and armv7 musl build.

**Verification:**
- `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox` — expected: PASS.
- `RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" SHLOSILO_LIMITS=luckyfox cargo build --offline --release -p shlosilo-flux-luckyfox --target armv7-unknown-linux-musleabihf` — expected: PASS.

### Task 1.7 — Pico2 failure-state and zeroization fix

**Objective:** Make every XMR job exit retryable and wipe entropy.

**Files:**
- Modify: `flux/pico2/src/console.rs`
- Modify: `flux/pico2/src/sign_pool.rs`

**Steps:**
1. Add tests for no-session, missing payload, PSRAM unavailable, TRNG failure, signer failure, and success; assert `sign_pending=false` and entropy wiped on every exit.
2. Run tests; confirm red.
3. Replace the plain entropy array with a zeroizing guard.
4. Move `sign_pending=false` into a single exit guard or exhaustive match so no early return bypasses it.
5. Run pico2 tests and target checks.

**Verification:**
- `SHLOSILO_LIMITS=pico2 cargo test --offline -p shlosilo-flux-pico2` — expected: PASS.
- Pico2 thumb target check — expected: PASS.

### Task 1.8 — Desktop explicit unavailable source

**Objective:** Keep desktop fail-closed for randomized operations.

**Files:**
- Modify: `flux/desktop/src/main.rs`
- Modify: `flux/desktop/tests/roundtrip.rs`

**Steps:**
1. Implement `EntropySource` as `Unavailable` for desktop.
2. Assert ECDSA still signs with zero source calls and XMR fails before signer.
3. Run desktop tests.

**Verification:**
- `cargo test --offline -p shlosilo-flux-desktop` — expected: PASS.

---

## Phase 2 — C-ABI handles and carrier migration

Authoritative interface: `docs/superpowers/specs/2026-12-18-rng-contract-interface.md` §9 (Phase 2 freeze). The provisional identity-bytes review shape in §3 is superseded.

### Task 2.1 — Generic handle header and generation

**Objective:** Implement ABA-safe, one-handle-per-workspace opaque handles.

**Files:**
- Create: `forms/ffi/rng_handle.rs`
- Modify: `forms/ffi/mod.rs`
- Create: `tests/ffi_rng_handle_contract.rs`
- Modify: `shlosilo.h` (regenerated only if the public alignment constant is projected)

**Steps:**
1. Write tests for double-consume, stale generation, workspace reuse, generation overflow, alias rejection, kind mismatch, callback re-entry, and close out-param clearing from a non-NULL sentinel.
2. Run tests; confirm red.
3. Implement the §9.2 header/state/kind/generation model, `SHLOSILO_RNG_HANDLE_ALIGN`, validation, zeroization, and terminal overflow poisoning using `core` only.
4. Run tests plus `cargo check --offline --no-default-features --features chain-btc,chain-eth,chain-xmr`.
5. If cbindgen projects the public alignment constant, regenerate `shlosilo.h`; do not add any `extern "C"` entry in this task.

**Verification:**
- `cargo test --offline -p shlosilo --test ffi_rng_handle_contract` — nonzero passed count.
- `cargo clippy --offline -p shlosilo --all-targets -- -D warnings`.

### Task 2.2 — Source/review/prepare/sign and pairing FFI

**Objective:** Add the §9.4 handle-backed production functions without removing the legacy exports yet.

**Files:**
- Create: `forms/ffi/rng_source.rs`
- Modify: `forms/ffi/rng_handle.rs` (typed raw take/consume and busy set/clear helpers for handle-backed C-ABI operations)
- Modify: `forms/ffi/c_abi.rs`
- Modify: `forms/ffi/error_code.rs`
- Modify: `forms/ffi/mod.rs`
- Modify: `forms/rng/identity.rs`
- Modify: `forms/rng/request.rs` (crate-internal Seed accessor and test-only identity corruption accessors)
- Modify: `forms/business/xmr_pairing.rs`
- Create: `tests/ffi_rng_source_contract.rs`
- Create: `tests/ffi_rng_review_contract.rs`
- Create: `tests/ffi_rng_pairing_contract.rs`
- Modify: `tests/ffi_rng_handle_contract.rs` (raw busy/take/consume regressions)
- Modify: `cbindgen.toml`
- Modify: `shlosilo.h` (regenerated)
- Modify: `scripts/gen_ffi_keep.py`
- Modify: `flux/forgebox/staticlib/src/lib.rs` (regenerated keep table)

**Frozen signature correction (approved 2026-12-18):** `shlosilo_xmr_pairing_prepared_ffi` takes `session_id[32]` and `attempt_nonce` immediately after `payload_len`, enabling the §9.6 pairing attempt-id recomputation.

**Steps:**
1. Write C-host/Rust tests for callback count, pure-probe zero-call, callback failure, all-zero rejection, re-entry, review context classification, exact review lines plus handle, requirement query, attempt mismatch, prepared sign, request mutation after callback, pairing attempt-id derivation, and pairing entropy consumption.
2. Run tests; confirm red.
3. Implement §9.4 functions, runtime workspace queries (`shlosilo_entropy_source_ws_len`, `shlosilo_request_entropy_ws_len`, `shlosilo_review_handle_ws_len`, `shlosilo_attempt_ws_len`), `ShlosiloSigningRequestContext`, error codes `-41..-50`, and the §9.6 pairing attempt binding. The legacy no-argument `shlosilo_review_ws_len(void)` was kept until Task 2.3d and is now removed. Add typed raw take/consume and busy set/clear helpers to `rng_handle.rs`: validate the handle, move the payload with `ptr::read`, clear ownership, volatile-wipe the vacated bytes, and transition to `Consumed` without dropping the moved value; busy helpers must set/clear `reserved2` bit 0 only after typed validation and preserve all other header fields.
4. Add the forms-owned pairing `RequestEntropy` consumer used by both shell and C-ABI.
5. Regenerate header/keep and inspect the diff.

**Verification:**
- `cargo test --offline -p shlosilo --test ffi_rng_source_contract --test ffi_rng_review_contract --test ffi_rng_pairing_contract` — each target reports nonzero passed.
- `cargo test --offline -p shlosilo --test ffi_rng_handle_contract` — typed raw take/consume regression stays green.
- `cargo clippy --offline -p shlosilo --all-targets -- -D warnings`.
- `cargo check --offline --no-default-features --features chain-btc,chain-eth,chain-xmr`.
- `bash scripts/check_header.sh`.

### Task 2.3a — Migrate Rust shell pairing to `RequestEntropy`

**Objective:** Remove the shell's raw-root pairing RNG path.

**Files:**
- Modify: `forms/business/xmr_pairing.rs` (if not completed in Task 2.2)
- Modify: `flux/shell/src/flow.rs`
- Modify: `flux/shell/tests/rng_lifecycle.rs`

**Steps:**
1. Add tests proving pairing uses the forms-owned pairing attempt id, consumes one `RequestEntropy`, performs zero entropy reads on duplicate/refusal, and remains retryable after source failure.
2. Run tests; confirm red.
3. Replace direct `export_encrypt_rng(root, ...)` with the forms pairing capability consumer.
4. Run shell tests and the shell device-face check.

**Verification:**
- `cargo test --offline -p shlosilo-flux-shell`.
- `SHLOSILO_LIMITS=pico2 cargo check --offline -p shlosilo-flux-shell --no-default-features --target thumbv7em-none-eabihf`.

### Task 2.3b-pre — Expose reviewed signing attempt ID

**Status:** ✅ 完成，commit `16d0c242`；pure query + alias-safe payload derivation 落地。四 contracts 106/0、BTC 75/0、ETH 85/0、XMR 80/0、root all-features 1899/0/45 ignored、真实集成测试 Miri review/source 2/2，规格/质量双审 PASS。证据：`~/works/shlosilo-acceptance/rng-contract-126-20261217/phase2/task2-3b-pre/REPORT-alias-soundness.md`。

**Objective:** Add a pure query that returns the signing attempt id already stored in a live review handle, so C callers can acquire request entropy bound to the exact reviewed request without duplicating forms classification/digest logic.

**Files:**
- Modify: `forms/ffi/rng_source.rs`
- Modify: `tests/ffi_rng_review_contract.rs`
- Modify: `cbindgen.toml`
- Modify: `shlosilo.h` (regenerated)
- Modify: `flux/forgebox/staticlib/src/lib.rs` (regenerated keep table)
- Modify: `flux/host-sim/staticlib/src/lib.rs` (only if a migrated host-sim caller uses the query; current deterministic host-sim does not)
- Modify: `docs/superpowers/specs/2026-12-18-rng-contract-interface.md` (§9.4/§9.7)

**Steps:**
1. Add contract tests for successful 32-byte output, null output, null/stale/consumed review handles, zeroized output on failure, no entropy callback, no review consumption, and repeated queries.
2. Implement `shlosilo_review_attempt_id_ffi(const ShlosiloReviewedRequest *, uint8_t out_attempt_id[32])` using the existing validated review-handle read path.
3. Regenerate header and keep tables; inspect the exact diff.
4. Run the review/handle/source contracts, no-panic scan, default/all-features panic-clippy, header/keep checks, and BTC/ETH/XMR-only contract targets.
5. Quality rework: audit every handle-consuming FFI cast. Derive payload pointers from the validated handle's stored workspace (aliases are copyable), cover copied-handle aliases at the public boundary, and add targeted real-code Miri evidence.

**Verification:**
- `cargo test --offline -p shlosilo --test ffi_rng_review_contract --test ffi_rng_handle_contract --test ffi_rng_source_contract`.
- `python3 scripts/check_no_panic.py`.
- `cargo clippy --offline -p shlosilo --lib --no-deps -- -D clippy::panic` and the `--all-features` variant.
- `bash scripts/check_header.sh` and `python3 scripts/gen_ffi_keep.py --check`.

### Task 2.3b — Migrate Rust FFI tests, host-sim, and probes

**Status:** Complete in `82209d0b`. Shared helper + contract `a0767331`; reviewed attempt-id query + alias-safe payload derivation `16d0c242`; host capacity queries + host-sim keysource/handle-chain migration `957c9dc2`; remaining Rust/C callers, ForgeBox smoke PSRAM payloads, and explicit Task 2.3d legacy-only regressions `82209d0b`. Root all-features 1905/0/45 ignored; default ForgeBox `build.sh no_sign` and host-sim build/run green; spec and quality reviews PASS/APPROVED.

**Objective:** Move every Rust/C host caller to the handle chain while legacy exports still exist.

**Files (complete inventory; includes callers found after the Phase 2 base):**
- Create: `tests/common/rng_ffi.rs` (shared host FFI test/example helper module; no new crate or dependency)
- Create: `tests/rng_ffi_helper_contract.rs` (shared helper RAII, consumed-handle, and retryability regressions)
- Modify: `tests/p002_ffi_boundary.rs`
- Modify: `tests/ffi_scratch_contract.rs`
- Modify: `tests/review_view.rs`
- Modify: `tests/session_review.rs`
- Modify: `tests/ffi_len_ceiling.rs`
- Modify: `tests/key_session_ffi.rs`
- Modify: `tests/f1_cabi_sign_smoke.rs`
- Modify: `tests/xmr_sign_zero_alloc.rs`
- Modify: `tests/transport_limits.rs`
- Modify: `tests/cake_real_container_probe.rs`
- Modify: `tests/ur_layer_probe.rs`
- Modify: `tests/epee_domain_probe.rs`
- Modify: `tests/pin_pairing_records_cap.rs`
- Modify: `tests/xmr_pairing_zero_alloc.rs`
- Modify: `tests/p102_multipart_budget.rs`
- Modify: `tests/psbt_type_alias.rs`
- Modify: `examples/review_eth_erc20.rs`
- Modify: `flux/host-sim/sim_l3.c`
- Modify: `flux/host-sim/staticlib/Cargo.toml` (internal `shlosilo-flux-keysource` dependency for a real test KeySession)
- Modify: `flux/host-sim/staticlib/src/lib.rs`
- Modify: `flux/forgebox/staticlib/src/lib.rs` (verify/regenerate if needed)
- Modify: `flux/forgebox/src/tasks/shlosilo_smoke_task.c`
- Modify: `flux/keysource/tests/qr_ffi.rs`

Legacy unit tests inside `forms/ffi/c_abi.rs` are not host callers; they move/retire with the legacy exports in Task 2.3d. `flux/forgebox/src/tasks/product_task.c` remains Task 2.3c.

**Legacy-only coverage deferred to Task 2.3d (approved 2026-12-18):**
- `tests/p002_ffi_boundary.rs`: legacy sign count/null/network/out-param/`u32::MAX` boundary tests; export coverage stays unchanged.
- `tests/review_view.rs`: `review_ffi_rejects_xmr_types` only; the glue-mask and line/meta FFI tests still migrate to `review_open`.
- `tests/session_review.rs`: `review_needs_key_ffi_*`, `review_session_ws_len_*`, and legacy probe/short-workspace tests tied to the old signatures; behavior-equivalent `review_open` tests still migrate. MFP-dependent BTC `CHANGE`-label and legacy digest out-param assertions remain legacy-only regressions; Task 2.3d must port them to a replacement API or explicitly record the semantic loss.
- `tests/ffi_len_ceiling.rs`: `review_ffi_accepts_misaligned_workspace` only.
- `tests/key_session_ffi.rs`: typed/session byte-parity tests and `session_sign_xmr_short_entropy_hits_misuse_guard` only.
- `flux/keysource/tests/qr_ffi.rs`: `qr_session_sign_matches_typed_entry_byte_for_byte` only.
- `tests/f1_cabi_sign_smoke.rs`: `f1_typed_entry_refuses_xmr_without_records` only; real-fixture/tamper coverage migrates after Task 2.3b-pre. The A2-06 bound-profile view guard remains a legacy-only regression; Task 2.3d must port it to a replacement API or explicitly record the semantic loss.

**Task 2.3b-pre complete:** `shlosilo_review_attempt_id_ffi` is available for ForgeBox randomized XMR smoke and the real XMR fixture/tamper path in `tests/f1_cabi_sign_smoke.rs`. Host-sim's approved internal keysource dependency and fixed CompactSeedQR test session landed in `957c9dc2`.

**Host-sim capacity gap — resolved in `957c9dc2`:** `limits/host.toml` has `c_header = 0`, while `build.rs` hardcodes the generated limits-header destination to the ForgeBox tree. Enabling the host projection would overwrite ForgeBox's header. The pure `shlosilo_review_lines_cap_ffi()` and `shlosilo_sign_output_cap_ffi()` queries now provide exact host capacities; host-sim sizes its decoded payload buffer from the input URI length. No limits/profile change.

**API-mandated expectation migration:** `sign_prepared` enforces a minimum output capacity, not the legacy exact cap. `out_cap < SIGN_OUTPUT_BUF_MAX_LEN` is `-49`; larger buffers are accepted. `transport_limits` therefore pins the below-minimum refusal and at/above-minimum acceptance instead of the legacy `cap + 1` refusal.

**Steps:**
1. Add a small shared test helper that opens a real `KeySession` and executes review → optional entropy → prepare → sign/pairing through the new FFI, plus a dedicated helper contract target for RAII, consumed-handle, and retryability regressions.
2. Migrate each caller; preserve byte goldens, error precedence, probe behavior, and no-alloc evidence.
3. Run root integration tests, host-sim, and the touched probe targets.
4. Record any caller that cannot migrate without a production change as a blocker; do not delete coverage to make the tree green.

**Verification:**
- `cargo test --offline -p shlosilo --test rng_ffi_helper_contract`.
- `cargo test --offline -p shlosilo --all-features --no-fail-fast`.
- `bash scripts/check_header.sh`.
- Host-sim build/link/run through the repository script.

### Task 2.3b-fix1 — Caller migration review remediation

**Status:** Complete in `82209d0b`. All five findings are fixed; the later WP4 golden/source-gate/null-slot quality findings are also closed. Targeted 28/0, XMR-only 11/0, root all-features 1905/0/45 ignored, default ForgeBox build green; four quality mutations red with cp/SHA restore; spec PASS and quality APPROVED. Smoke-enabled full link remains the documented pre-existing source-set blocker.

**Required fixes:**
1. **Critical — ForgeBox smoke stack:** move the 61,440-byte decoded payload arrays out of `smoke_sign_eth_prepared` / `smoke_sign_xmr_prepared` stack frames into the existing PSRAM allocation, keep the buffer live through signing, and wipe it before freeing the allocation.
2. **Important — ForgeBox smoke cleanup:** on multipart workspace allocation failure, close the KeySession and free `ws_raw` before returning.
3. **Important — KI-count guard:** replace the null-attempt control in `sign_session_rejects_absurd_ki_records_count` with a real deterministic XMR attempt. The absurd count must remain `-2`; the valid-count control must reach a post-count semantic failure (`KeyImageRecordsMissing` / `-34`, or request-identity `-46` if mutation is used) and consume the attempt.
4. **Important — review semantics/binding coverage:** preserve the MFP-dependent BTC `CHANGE`-label and legacy digest out-param assertions as explicit legacy-only regressions deferred to Task 2.3d. Handle-backed parity remains keyless and must say so; do not silently compare a keyless view as MFP coverage.
5. **Important — f1 WP4 callers:** migrate unbound Indexed/Keyed/out-of-range view checks to the handle chain. Isolate the A2-06 bound-profile view guard as an explicit legacy-only Task 2.3d regression.

**Allowed files:** `flux/forgebox/src/tasks/shlosilo_smoke_task.c`, `tests/ffi_len_ceiling.rs`, `tests/session_review.rs`, `tests/f1_cabi_sign_smoke.rs`, and this plan. Prefer no shared-helper or production API change.

**Acceptance:** targeted Rust tests; BTC/ETH/XMR-only faces for touched targets; root all-features; ForgeBox `build.sh no_sign`; fmt/diff/no-panic/panic-clippy/header/keep as affected. Spec and quality re-review must both pass before commit.

### Task 2.3c-pre — Restore BTC MFP in handle-backed review

**Status:** Complete in `e9275f8a`. Handle-backed BTC review derives the MFP from the bound session, preserves `TO YOU`/`CHANGE` classification and review-digest binding, and leaves the C ABI unchanged. Both PSBT type names are covered; spec PASS, quality APPROVED; root all-features 1905/0/45 ignored.

**Objective:** Prevent the product migration from labeling BTC change as an outgoing payment. `review_open` previously passed `master_fingerprint=None`, and forms classifies every BTC output as foreign in that case. Derive the fingerprint from the bound session inside forms and thread it into BTC review construction.

**Files:** `forms/ffi/rng_source.rs`, `tests/ffi_rng_review_contract.rs`, `tests/session_review.rs`, this plan, and the interface spec. No C-ABI/header/keep change.

**Steps:**
1. Add a handle-backed BTC regression asserting the session-derived MFP produces the same `CHANGE` classification as the legacy session review with an explicit MFP; run red.
2. Derive the MFP from `KeySession::seed()` through the existing `master_fingerprint_from_seed` helper and pass it to BTC review construction. Leave XMR/ETH behavior unchanged.
3. Re-run BTC/ETH/XMR review contracts, single-chain faces, root all-features, no-panic, and fmt/diff checks.

**Acceptance:** Handle-backed BTC review with a live session preserves change/self-payment classification and review-digest binding; keyless behavior remains unchanged; no C-ABI surface change; spec and quality reviews pass before Task 2.3c starts.

### Task 2.3c — Migrate ForgeBox C product flow

**Status:** Complete in `20a3e71c`. The ForgeBox product flow now uses session-bound review/source/request-entropy/prepared-attempt handles; the no-session fixture fallback and console arm are removed. Clean-tree host gate, ForgeBox build, chain-subset, and root all-features (149 suites / 1905 passed / 0 failed / 45 ignored) are green; spec re-review PASS and quality re-review APPROVED.

Detailed implementation plan: `docs/superpowers/plans/2026-12-18-rng-contract-task2-3c.md`.

**Objective:** Replace direct `TrngFillChecked` + raw-entropy FFI calls with source/review/entropy/attempt handles.

**Files:**
- Modify: `flux/forgebox/src/tasks/product_task.c`
- Modify: `flux/forgebox/src/tasks/se_smoke.c`
- Modify: `flux/forgebox/scripts/test_product_entropy.py`
- Modify: `flux/forgebox/scripts/test_pairing_flow.py`
- Modify: `flux/forgebox/scripts/test_carousel_ffi.py`
- Modify: `flux/forgebox/scripts/test_review_session_route.py`
- Modify: `flux/forgebox/scripts/test_no_session_sign_guard.py`
- Add: `flux/forgebox/scripts/test_product_workspace.py`
- Modify: `scripts/check_forgebox_host_scripts.sh`

**Steps:**
1. Update C-host tests to assert handle lifecycle, callback count, no raw entropy buffer, review close on cancel, and no signer/pairing call on acquisition failure.
2. Add the `TrngFillChecked` callback wrapper and per-request source open/acquire/close.
3. Keep the review handle alive across review pages and through ungated confirmation until `sign_run` consumes it; close it on every cancel/refusal/failure path.
4. For `Once`, query `shlosilo_review_attempt_id_ffi` and acquire request entropy bound to that id before prepare; deterministic requests pass NULL entropy.
5. Route signing and pairing through prepare/sign and pairing-prepared handles.
6. Remove the no-session fixture signing fallback from production.
7. Run ForgeBox C-host regressions and the full ForgeBox build.

**Verification:**
- `bash scripts/check_forgebox_host_scripts.sh` (includes the executable workspace helper test).
- `bash flux/forgebox/build.sh no_sign`.
- `bash scripts/check_c_chain_subset.sh`.
- `cargo test --offline -p shlosilo --all-features --no-fail-fast`.

### Task 2.3d — Remove legacy production exports

**Status:** Complete in `53beff23`. The ten legacy signing/review/pairing exports are removed; surface/noalloc/keep/header gates are updated; the A2-06 bound-profile tail-view guard has named reject/accept regressions. Clean-tree root 150 suites / 1889 passed / 0 failed / 45 ignored; ForgeBox/host-sim builds, chain-subset, surface/header/keep/noalloc gates green; spec PASS and quality APPROVED. Detailed plan: `docs/superpowers/plans/2026-12-19-rng-contract-task2-3d.md`.

**Prerequisite:** `29c7db41` ports the A2-06 bound-profile tail-view guard to `review_open`; the legacy view entry can then be removed without dropping the invariant.

**Objective:** Delete every signing/review/pairing entry listed in interface §9.1 after all callers migrate.

**Files:**
- Create: `scripts/check_rng_surface.py`
- Modify: `scripts/gates_run.sh`
- Modify: `forms/ffi/c_abi.rs`
- Modify: `forms/ffi/version.rs`
- Modify: `cbindgen.toml`
- Modify: `shlosilo.h` (regenerated)
- Modify: `scripts/gen_ffi_keep.py`
- Modify: `flux/forgebox/staticlib/src/lib.rs` (regenerated)
- Modify: `flux/host-sim/staticlib/src/lib.rs`
- Modify: `scripts/forgebox_noalloc_check.sh`
- Modify: `scripts/check_header_per_combo.sh`
- Modify: `scripts/check_c_chain_subset.sh`
- Modify: `probes/noalloc/forgebox_report.json` only if the repository tracks the regenerated report
- Modify/retire legacy-only tests: `tests/p002_ffi_boundary.rs`, `tests/review_view.rs`, `tests/session_review.rs`, `tests/ffi_len_ceiling.rs`, `tests/key_session_ffi.rs`, `tests/f1_cabi_sign_smoke.rs`, `flux/keysource/tests/qr_ffi.rs`

**Steps:**
1. Add a surface gate asserting the old symbols are absent from source/header/keep/linked staticlib and the §9.4 symbols are present. Include the legacy no-argument `shlosilo_review_ws_len(void)` in the absence set; the handle-backed `shlosilo_review_handle_ws_len(const char *)` remains.
2. Run it and confirm red.
3. Remove the legacy exports and their declarations.
4. Regenerate header/keep/noalloc entries and inspect the exact diff.
5. Run root tests, host-sim, header/keep/per-combo, chain-subset, and ForgeBox no-alloc checks.

**Verification:**
- New surface gate PASS.
- `bash scripts/check_header.sh`.
- `bash scripts/check_header_per_combo.sh`.
- `bash scripts/forgebox_noalloc_check.sh`.

### Task 2.4 — ABI version and production gates

**Status:** Complete in `f65753a2`. ABI `0.9.0` is frozen by the Rust/header ratchet; RNG test-support, surface, chain-subset, ForgeBox allocation, and linked-surface gates are wired into CI with clean-runner ordering. Targeted parent verification printed `FAILURES=0`; spec PASS and quality APPROVED. Detailed plan: `docs/superpowers/plans/2026-12-19-rng-contract-task2-4.md`.

**Objective:** Freeze the new exported surface and prevent regression/leakage.

**Files:**
- Modify: `forms/ffi/version.rs`
- Modify: `scripts/gates_run.sh`
- Modify: `.github/workflows/ci.yml`
- Modify: `scripts/check_header.sh` or the new surface gate from Task 2.3d

**Steps:**
1. Bump ABI `v0.8.0 -> v0.9.0` and update version tests/header.
2. Wire handle lifecycle, source/review presence, legacy absence, and test-support isolation into local gates and CI.
3. Run header/keep/version tests and the relevant CI job locally where possible.

**Verification:**
- `bash scripts/check_header.sh`.
- `cargo test --offline -p shlosilo --lib ffi::version`.
- `git diff --check`.

### Task 2.5 — Unsafe/FFI boundary audit

**Status:** ✅ 只读规格审计完成（`8ccebcfa`）；规格审 **REQUEST_CHANGES**。F-02~F-05 已闭环（`35db4368`），F-01 待 Task 2.6。证据：`~/works/shlosilo-acceptance/rng-contract-126-20261217/phase2/task2-5/SPEC_REVIEW.md`、`REMEDIATION.md`、`remediation/REPORT.md`；详细返工计划：`docs/superpowers/plans/2026-12-19-rng-contract-task2-5-remediation.md`。

**Objective:** Independently audit the final Phase 2 diff against interface §9.

**Scope:**
- Handle type mismatch and alias rejection.
- Workspace reinitialization, alignment, capacity, and generation overflow.
- Memory overlap and out-param clearing.
- Callback re-entry and TOCTOU request mutation.
- Zeroization on every close/consume/failure path.
- No legacy production entry remains.

**Audit result:** C handle core、alias/generation/full-tail、pure probes、minimum output policy、ten legacy C exports、nineteen required symbols、ABI `0.9.0` 均通过。阻塞项如下；父级已逐条对照源码复核。

| ID | 级别 | 结论 | Proposed disposition |
|---|---|---|---|
| F-01 | Critical | 公共 Rust `sign` / `sign_reviewed*` / `sign_with_entropy*` / `process_output_export*` 仍接受 raw entropy 或独立 unreviewed request；pico2 生产路径仍直接调用。违反 interface §9.1 与父设计 I1/I6。 | 架构级 API 迁移，提议单独立 **Task 2.6**；Phase 2 closeout 前必须闭环。 |
| F-02 | Important | ForgeBox 只在 `-20/-49`（sign）或 `-20`（pairing）关闭 handle，遗漏其他 pre-consumption `-2`/handle-error 出口。 | 当前聚焦返工轮修复。 |
| F-03 | Important | ForgeBox smoke 在正常与早期失败 teardown 中未 full-wipe 合并 PSRAM block 就 `PsramFree`。 | 当前聚焦返工轮修复。 |
| F-04 | Minor | busy source 被 callback 重新 open 时返回 `-43`，冻结契约要求 `-50`。 | 当前聚焦返工轮修复。 |
| F-05 | Minor | base-to-HEAD `git diff --check` 因 Task 2.3d 计划行尾空格为红，且状态仍写 `In progress`。 | 当前聚焦返工轮修复。 |

**Approved order (Kosmo, 2026-12-19):** 先修 F-02/F-03/F-04/F-05，并做 focused spec + quality 复审；再执行 F-01 的 Task 2.6；最后重跑完整 Task 2.5 双审。双审通过前不启动 Phase 2 全量门禁、CI 或真机验收。

**Focused remediation complete:** F-02~F-05 已提交 `35db4368`；spec PASS、quality APPROVED（含 close-slot 测试加固后双复审）；干净提交树最终批 12/12 rc=0、`FAILURES=0`，ForgeBox 干净件 SHA-256 `b01f2b0c85eadd291fe262bbe6267e6f25c9b9b7de41cd5ec448e67b347343b3`。F-01 仍是 Task 2.6 阻塞项。

**Verification:**
- Read-only spec review followed by quality review; both must PASS/APPROVE before full gates.
- F-01 关闭前，Task 2.5 不得标记 complete。

---

### Task 2.6 — Rust production API surface closure（approved as separate task）

**Status:** Kleo 已于 2026-12-19 批准单独立项并拍板最小可见性；详细计划：`docs/superpowers/plans/2026-12-19-rng-contract-task2-6.md`。Task 1 source-face RED gate/compile probe 与 Task 2 shared capability helpers/parity 已完成并提交 `05e1d389`（helper 模块注册计划修正 `a319c7c4`，基线文档 `fae72e1a`）；干净提交树基线自测通过，真实 gate/compile probe 按预期 RED（15 public violations / 14 unique raw names），capability tests 12/12、targeted clippy `-D warnings` 通过。Task 3 pico2 生产迁移已完成（`74b6d35d`，spec PASS / quality APPROVED）；父级 direct-source harness 20/20、capacity 1/1、构建/设备/noalloc/flavor/oracle 16 步 `FAILURES=0`、wipe/capacity mutation 红→绿；首轮双审发现的两项测试集成问题已修复并由 `deleg_6c73194b` 定点复审通过。Task 4 调用点分类 `deleg_47335ba6` 已完成：118 个真实 raw 调用，原批准组 63 调用/41 文件；父级将 `tests/key_session_ffi.rs` 并入 G4 后 Task 4 为 64 调用/42 文件，并裁定 `tx2_cake_real_unsigned.bin` 为 mainnet tx2 形状的 stagenet 复现、缺失 `finalize_cmp.sh` 仅修文档；G1–G4 已完成：G1 `0c4cba87`（spec PASS / quality APPROVED；父级 forms regression 1/1、13 target 62/0/0、fmt/clippy PASS）、G2 `b834d950`（85/0/22）、G3 `bd2110a1`（30/0/2）、G4 `92c62c31`（155/0/1，24/24 artifacts）；全部 spec/quality 通过。Task 5 forms-internal 分类 `deleg_5f286410` 已完成（166 refs/31 tests），父级处置 `83d04590` 退役 legacy BTC 主网-only `check_network`、要求 §9.7 `sign_prepared` digest guard、扩展 forms 允许范围。共享 pairing helper 新增 `pair_with_workspace_traced`，contract 6/0、targeted clippy PASS（`c7a0bb3c`）。下一步：删除临时 parity harness → Task 5 → Task 2.6 双审 → Task 2.5 完整双审。F-01 关闭前 Phase 2 不得 closeout。分支 HEAD 以 vault `todo/README.md` 为准。

**Objective:** Remove the safe-Rust raw-entropy/unreviewed-request bypass and make the capability path the only production business API.

**Approved scope:**
- Inventory every production, test, example, probe, and benchmark caller of `sign`, `sign_reviewed*`, `sign_with_entropy*`, and raw-RNG `process_output_export*`.
- Make the raw signer and raw-RNG pairing helpers crate-private or test-only; migrate production carriers (at least pico2 console/sign pool/sign smoke) to `ReviewedRequest` / `RequestEntropy` / `PreparedAttempt`.
- Migrate integration tests/examples that cannot access crate-private helpers to the public capability API, or move genuinely internal tests into the owning module.
- Add a source-face gate that rejects public raw-entropy/unreviewed production entry points and proves the gate is wired into local gates and CI.
- Preserve all seven chain-subset compile faces and the no-alloc/device-face constraints.

**Confirmed visibility decision (Kosmo, 2026-12-19):** raw helpers 按最小可见性处理——优先 private、`pub(super)`、`pub(in …)`，确有跨模块生产调用需求才用 `pub(crate)`；仅供测试的 helper 用 `#[cfg(test)]`；无实际用途的旧兼容 wrapper 直接删除。保留底层独立单元测试，integration tests 与 examples 全部迁到 public capability API；生产调用链不得绕过 `PreparedAttempt`。

**Verification (to be expanded in the Task 2.6 plan):**
- Full caller inventory with zero unclassified production call sites.
- Source-face gate RED on the current tree, GREEN after migration, plus mutation proof.
- Root all-features tests and BTC/ETH/XMR-only contract targets.
- Default/all-features clippy, no-panic gate, device-target checks for every touched carrier.
- Spec review PASS, then quality review APPROVED.

---

## Phase 3 — Normative derivation v2

### Task 3.1 — Conform canonical construction encoding

**Objective:** Make `write_construction_data` conform to authoritative Appendix A.

**Files:**
- Modify: `forms/chain/xmr/signed_txset.rs`
- Create: `tests/xmr_construction_encoding_vectors.rs`

**Steps:**
1. Add independent Python/C vectors for all construction fields.
2. Add rejection tests for `Option::None` source holes, illegal booleans, non-canonical varints, overflow, and trailing bytes.
3. Run tests; confirm red.
4. Update the writer to count present sources only after rejecting holes and to enforce canonical rules.
5. Run tests and existing XMR serialization tests.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test xmr_construction_encoding_vectors` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --lib chain::xmr::signed_txset` — expected: PASS.

### Task 3.2 — RequestDigest/context v2 and KDF pipeline

**Objective:** Implement the normative request/transaction context and RNG derivation.

**Files:**
- Modify: `forms/chain/xmr/signing_rng.rs`
- Modify: `forms/business/sign.rs`
- Create: `tests/rng_kdf_vectors.rs`

**Steps:**
1. Add cross-language vectors for root entropy → HKDF seed → first 64 stream bytes for every purpose.
2. Add tests for request digest, tx ordinal, context v2, zero scalar rejection, and export nonce/k order.
3. Run tests; confirm red.
4. Implement 32-byte root requirement, explicit HKDF salt/info, ChaCha20Rng stream semantics, and typed contexts.
5. Make `purpose_rng`/`RngPurpose` crate-private.
6. Run tests.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test rng_kdf_vectors` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --lib chain::xmr::signing_rng` — expected: PASS.

### Task 3.3 — Schnorr aux v2 and zero-scalar hardening

**Objective:** Bind production Schnorr aux to request/input/sighash and reject zero scalars.

**Files:**
- Modify: `forms/business/sign.rs`
- Modify: `forms/signature/schnorr_secp256k1.rs`
- Modify: `forms/chain/xmr/signed_txset.rs`
- Modify: `forms/chain/xmr/key_image_export.rs`

**Steps:**
1. Add tests for per-input aux separation, missing source failure, zero nonce/scalar injection, and no silent zero-aux fallback.
2. Run tests; confirm red.
3. Derive aux with a versioned domain bound to request digest, input index, and sighash.
4. Add zero-scalar rejection/retry to TxKey, CLSAG, Monero Schnorr, and key-image signatures.
5. Run tests.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --lib business::sign` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --lib chain::xmr` — expected: PASS.

### Task 3.4 — Regenerate affected goldens

**Objective:** Update internal fixed-entropy goldens without weakening external oracles.

**Files:**
- Modify: `tests/golden_wallet2_bytes.rs`
- Modify: `tests/fixtures/README.md`
- Modify: affected `tests/fixtures/*.bin`

**Steps:**
1. Archive old fixtures and record SHA.
2. Regenerate only through the real current production business entry using the dev-only fixed source.
3. Preserve external wallet2/device deterministic-region assertions.
4. Update fixture README sizes/SHA/provenance.
5. Run golden and root all-features tests.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test golden_wallet2_bytes` — expected: PASS.
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --all-features` — expected: PASS.

---

## Phase 4 — Regression, mutation, and acceptance

### Task 4.1 — Lifecycle and mutation suite

**Objective:** Cover the full RNG/attempt contract.

**Files:**
- Create: `tests/rng_request_contract.rs`
- Create: `tests/rng_process_restart.rs`
- Create: `flux/shell/tests/rng_lifecycle.rs`
- Modify: `scripts/gates_run.sh`

**Steps:**
1. Implement the full matrix: consecutive, duplicate, retry, failure before/during/after acquisition, process restart, callback mutation, account switch, algorithm mismatch, and output policy.
2. Add mutations for process cache, raw API reintroduction, token Clone, stale retry, silent zero-aux, partial artifact, ignored ordinal, source call by ECDSA, generation removal, skipped re-verification, and attempt mismatch acceptance.
3. Run each mutation and require the expected test to fail; restore and re-green.
4. Add the suite to local gates and CI.

**Verification:**
- All new test targets pass with nonzero passed counts.
- Mutation log records exact failing test names and restoration hashes.

### Task 4.2 — Full gates and CI

**Objective:** Validate the integrated branch on the real gate batch.

**Steps:**
1. Copy `scripts/gates_run.sh` to the evidence directory and change only `cd` and `/tmp/g_` paths.
2. Run with `env -u SHLOSILO_LIMITS -u CARGO_TARGET_DIR`.
3. Inspect every `NAME=rc`; any nonzero blocks completion.
4. Push the branch and run CI if the workflow trigger requires it.
5. Record actual HEAD, gate count, CI run id, and artifact SHAs.

**Verification:**
- Full gate summary: every entry zero.
- CI: all jobs success.
- Worktree clean except pre-existing main-tree noise in the main checkout.

### Task 4.3 — Device validation

**Objective:** Prove the contract on real carriers.

**Steps:**
1. LuckyFox: two independent signing sessions, duplicate request, failure/retry, process restart; verify source call counts and random-field differences.
2. ForgeBox: sign/pairing with real TRNG, induced source failure, no signer call, retry, zeroization.
3. Pico2: TRNG failure recovery and `sign_pending` reset.
4. Record screen/log evidence and artifact identities.

**Verification:**
- Real device receipts bound to artifact SHA and actual HEAD.
- No test transactions on production daemons; use approved test wallets/nodes only.

## Completion criteria

- No production raw-entropy API remains.
- Every randomness-consuming attempt uses one fresh platform fill and one `PreparedAttempt`.
- Review A / Sign B and attempt mismatch are impossible through safe APIs and rejected at C-ABI.
- Canonical identity/construction/KDF vectors match independent implementations.
- Failure atomicity, zeroization scope, and per-carrier output policy are tested.
- Full gates and CI are green; available carriers have real-device receipts.
