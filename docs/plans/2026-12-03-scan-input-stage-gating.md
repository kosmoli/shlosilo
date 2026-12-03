# Scan Input Stage Gating Implementation Plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Prevent XMR paired-stage plate/pairing input from resetting or reusing session state; accept only `xmr-txunsigned` after pairing.

**Architecture:** Add one early stage predicate in `ProductUiState::handle_text`, before plate decoding and before any session mutation. Keep the existing plate semantics for all pre-pairing stages and keep the file/dry-run request path on `request_type_allowed`.

**Tech Stack:** Rust, existing LuckyFox product state machine, cargo tests, scripted product dry-run.

**Spec:** `docs/superpowers/specs/2026-12-03-scan-input-stage-gating-design.md`

---

### Task 1: Gate paired-stage text before plate classification

**Objective:** Reject every non-`xmr-txunsigned` input while `xmr_paired` is true, without changing the live session or stage.

**Files:**
- Modify: `flux/luckyfox/src/product.rs`
- Test: `flux/luckyfox/src/product.rs` unit tests

**Step 1: Replace the old-behavior test with failing regressions**

Replace `replacing_the_plate_resets_the_post_pairing_filter` with tests that:

1. Pair the state, scan the same valid plate, assert `ConsumedWith("WRONG QR: UNSIGNED TX")`, unchanged seed, and `xmr_paired == true`.
2. Pair the state, scan a different valid plate, assert the same rejection, unchanged seed, no replacement, and `xmr_paired == true`.
3. Pair the state, scan malformed plate bytes, assert the same rejection and unchanged stage.
4. Pair the state, scan `ur:xmr-output/1-1/bad`, assert the same rejection and no staged request.
5. After a rejected plate, scan `ur:xmr-txunsigned/1-1/bad` and assert `TextAction::Pass`.

Use the existing `PLATE_A`, `PLATE_B`, and `expected_session` test helpers. Keep the pre-pairing same/different plate tests unchanged.

**Step 2: Run the targeted tests and verify red**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox product::tests::paired_stage -- --test-threads=1
```

Expected: the new paired-stage tests fail because the current code accepts the plate and clears `xmr_paired`.

**Step 3: Add the minimal stage gate**

In `ProductUiState::handle_text`, add the stage gate at the very top, before `decode_bip39_plate` and before any branch-specific notice reset:

```rust
if state.xmr_paired && !bytes_has_ur_type(bytes, "xmr-txunsigned") {
    state.clear_notice();
    return TextAction::ConsumedWith(state.wrong_unsigned());
}
```

Do not add a new enum, page, timer, or state field.

**Step 4: Run the targeted tests and verify green**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox product::tests:: -- --test-threads=1
```

Expected: all product unit tests pass, including the unchanged pre-pairing plate tests.

**Step 5: Run crate-level checks**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo clippy --offline -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
```

Expected: all commands exit 0.

---

### Task 2: Prove the real dry-run sequence cannot re-pair after a plate

**Objective:** Cover the complete camera-script sequence `plate -> pairing -> plate -> pairing` through the shared product loop.

**Files:**
- Modify: `flux/luckyfox/tests/product_dry_run.rs`

**Step 1: Add the integration regression**

Add a test that runs the real LuckyFox binary in `--product-dry-run --rows 6` mode with this script shape:

```text
input camera
scan plate <24-word plate derived from public fixture entropy [0x22; 32]>
scan request tests/fixtures/ki1020_req_frames.txt
scan plate <different valid standard plate>
scan request tests/fixtures/ki1020_req_frames.txt
```

The first plate must be the owner of `ki1020_req_frames.txt` (the same public `[0x22; 32]` entropy used by `tests/golden_ki_pairing_1020.rs`), otherwise the first pairing leg is not a valid positive control. Use `ABANDON_PLATE` or the existing Sparrow fixture plate as the different second plate. Let the script queue exhaust; do not add `scan cancel`.

Assert:

- exactly four scan receipts, in order: `KEY LOADED`, `COMPUTING`, `WRONG QR: UNSIGNED TX`, `WRONG QR: UNSIGNED TX`;
- every receipt keeps `KEY SESSION ALIVE`;
- exactly two `DRY-SCAN plate` events were consumed;
- exactly one `emit: xmr-keyimage`;
- no `KEY REPLACED`;
- no plate text appears in stdout or stderr;
- the script is exhausted without `scan cancel`.

**Step 2: Run the integration test and verify green**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --test product_dry_run paired_stage_rejects_plate_and_repeated_pairing -- --test-threads=1
```

Expected after Task 1: one key-image emission, fixed unsigned-stage rejection, live session retained.

**Step 3: Prove the regression test can fail**

After Task 1 is committed, back up `flux/luckyfox/src/product.rs`, temporarily disable only the early paired-stage guard, and rerun the integration test. The test must fail at runtime on the second plate/pairing assertions (not at compile time). Restore the backup and rerun to green. Do not keep the mutation or any backup file in the working tree.

**Step 4: Run the full LuckyFox suite**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox -- --test-threads=1
```

Expected: all tests pass; report exact passed/failed/ignored counts.

---

### Task 3: Documentation and skill baseline sync

**Objective:** Make the new product rule the single current baseline.

**Files:**
- Modify: `docs/superpowers/specs/2026-12-03-scan-session-feedback-design.md` (already marked partially superseded)
- Modify: `docs/superpowers/specs/2026-12-03-scan-input-stage-gating-design.md` status after verification
- Sync both specs to Obsidian `shlosilo/todo/`
- Modify: `shlosilo/todo/README.md` in the vault
- Modify: `shlosilo/todo/shlosilo-待决与待验池.md` in the vault
- Modify: skill `shlosilo-phase-implementation` reference `references/luckyfox-product-flow.md`

**Steps:**

1. Change the new spec status from proposed to approved/implemented only after Tasks 1–2 and fresh verification pass.
2. Update the skill baseline rows that currently say any scan state accepts a plate: plate replacement is pre-pairing only; XMR paired stage accepts only `xmr-txunsigned`.
3. Sync the repo specs byte-identically to the vault and verify SHA-256.
4. Register the new in-progress/completed item in the vault index and ledger according to its final state.
5. Re-read the vault copies and confirm the old spec's superseded marker survived.

---

### Final Verification

Run the repository's full gate suite from a clean committed tree, then build the LuckyFox ARMv7 firmware and verify `--identity` on-device before requesting device verification.

```bash
git status --short
git rev-parse HEAD
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox -- --test-threads=1
RUSTFLAGS="-C linker=rust-lld" cargo build --release --offline --target armv7-unknown-linux-musleabihf -p shlosilo-flux-luckyfox
```

Device acceptance sequence:

1. Plate -> pairing -> same plate: `WRONG QR: UNSIGNED TX`, session retained.
2. Plate -> pairing -> different plate: `WRONG QR: UNSIGNED TX`, session retained.
3. Plate -> pairing -> pairing again: `WRONG QR: UNSIGNED TX`, no second key-image output.
4. Plate -> pairing -> valid unsigned: normal review/sign flow.
