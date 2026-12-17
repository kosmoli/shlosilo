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

### Task 2.1 — Generic handle header and generation

**Objective:** Implement ABA-safe opaque handles.

**Files:**
- Create: `forms/ffi/rng_handle.rs`
- Modify: `forms/ffi/mod.rs`
- Create: `tests/ffi_rng_handle_contract.rs`

**Steps:**
1. Write tests for double-consume, stale generation, workspace reuse, generation overflow, alias rejection, and re-entry.
2. Run tests; confirm red.
3. Implement `ShlosiloHandle { workspace, generation }`, workspace header, occupancy, and generation checks.
4. Define overflow as terminal workspace invalidation.
5. Run tests.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test ffi_rng_handle_contract` — expected: PASS.

### Task 2.2 — Source/review/prepare/sign FFI

**Objective:** Expose the new production C-ABI surface.

**Files:**
- Create: `forms/ffi/rng_source.rs`
- Modify: `forms/ffi/c_abi.rs`
- Modify: `forms/ffi/error_code.rs`
- Create: `tests/ffi_rng_source_contract.rs`

**Steps:**
1. Write C-host tests for callback count, pure probe zero-call, failure output length, TOCTOU re-verification, attempt mismatch, and prepared sign.
2. Run tests; confirm red.
3. Implement the functions from interface note §3 and error codes -41..-49.
4. Ensure callbacks cannot re-enter and request digest is re-verified after the last callback.
5. Run tests.

**Verification:**
- `SHLOSILO_LIMITS=host cargo test --offline -p shlosilo --test ffi_rng_source_contract` — expected: PASS.
- `bash scripts/check_header.sh` — expected: PASS after regeneration.

### Task 2.3 — Remove raw-entropy production FFI and migrate ForgeBox

**Objective:** Delete old raw-entropy entry points and move ForgeBox to handles.

**Files:**
- Modify: `forms/ffi/c_abi.rs`
- Modify: `flux/forgebox/staticlib/src/lib.rs`
- Modify: `flux/forgebox/src/tasks/product_task.c`
- Modify: `scripts/gen_ffi_keep.py`

**Steps:**
1. Add a compile/link gate asserting old raw-entropy symbols are absent from default production builds.
2. Run it and confirm it fails.
3. Migrate ForgeBox sign/pairing to source/review/prepared handles.
4. Remove old raw-entropy production functions and declarations.
5. Regenerate header and keep table; inspect the exact diff before committing.
6. Run ForgeBox build and C-host regressions.

**Verification:**
- `bash scripts/check_header.sh` — expected: PASS.
- `bash scripts/check_forgebox_host_scripts.sh` — expected: PASS.
- `bash flux/forgebox/build.sh` — expected: PASS.

### Task 2.4 — ABI version and production gates

**Objective:** Freeze the new exported surface and prevent test-support leakage.

**Files:**
- Modify: `forms/ffi/version.rs`
- Modify: `scripts/check_header.sh`
- Modify: `scripts/gates_run.sh`
- Modify: `.github/workflows/ci.yml`

**Steps:**
1. Bump ABI version according to removed/changed exports.
2. Add gates for raw-symbol absence, test-support absence, handle lifecycle, and source/review entry presence.
3. Run header/keep/version tests and the relevant CI job locally where possible.

**Verification:**
- `bash scripts/check_header.sh` — expected: PASS.
- `cargo test --offline -p shlosilo --lib ffi::version` — expected: PASS.
- `git diff --check` — expected: clean.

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
