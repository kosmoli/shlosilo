# Scan Session Feedback and UI Case Implementation Plan

> **For Hermes:** Use subagent-driven-development to implement this plan task-by-task. Do not commit, push, run the full gate batch, or touch hardware from a subagent.

**Goal:** Fix plate re-scan/session replacement feedback, make wrong-stage notices expire when the camera is idle, and uppercase fixed LuckyFox/shared-forms UI text without changing request-derived data.

**Architecture:** Keep the existing scan stop/restart boundary for retention safety. Add a boolean plate-consumption latch to `ProductUiState`, preserve its notice across scan restart, and clear transient notices on the existing two-capture no-symbol debounce. Uppercase fixed vocabulary at text-construction time; preserve dynamic review values explicitly.

**Tech Stack:** Rust, no_std forms core, LuckyFox std carrier, existing `ReviewView`, `failure_text`, and `export_format` vocabularies.

---

## Task 1: Plate identity feedback and transient-notice lifecycle

**Objective:** Same plate reports `KEY LOADED` without mutating the session; a different plate reports `KEY REPLACED`; repeated plate frames cannot restart the scan; wrong-stage notices clear after two no-QR captures.

**Files:**
- Modify: `forms/failure_text.rs`
- Modify: `tests/pin_failure_text.rs`
- Modify: `flux/luckyfox/src/product.rs`
- Modify: `flux/luckyfox/src/carrier.rs`
- Modify: `flux/luckyfox/tests/product_dry_run.rs`
- Modify: `flux/luckyfox/README.md`
- Modify: `docs/superpowers/specs/2026-12-03-scan-session-feedback-design.md` only if implementation reveals a concrete spec error

### Step 1: Write failing tests

Add product tests proving:

1. `same_plate_reports_loaded_without_replacing_session`
   - Import plate A.
   - Import plate A again while latched.
   - Session seed is unchanged.
   - Notice is `KEY LOADED`.
   - Repeat action is `TextAction::ConsumedWith("KEY LOADED")`, not `Stop`.
2. `different_plate_reports_replaced_and_latches_new_session`
   - Import plate A, then plate B before the latch clears.
   - Session seed equals B.
   - Notice is `KEY REPLACED`.
3. `different_plate_replaces_even_while_notice_is_active`
   - Import plate A, then plate B before two no-QR captures occur.
   - Session seed equals B.
   - Notice is `KEY REPLACED`.
   - The latch is re-armed for B.
4. `non_plate_symbol_clears_plate_latch`
   - Import a plate, then classify a non-plate symbol.
   - Latch is false and normal wrong-stage handling runs.
5. `begin_scan_preserves_latched_notice_but_clears_active_type`
   - Set active UR type and latched plate notice.
   - `begin_scan()` clears the type and preserves notice/latch.
6. `clear_notice_clears_plate_latch`
   - Set latch and notice, call `clear_notice()`, assert both are clear.

Add carrier/scan tests proving:

7. `wrong_stage_notice_clears_after_two_no_symbol_captures`
   - Page notice `WRONG QR: UNSIGNED TX`, non-idle.
   - First `Qr::None`: notice remains.
   - Second `Qr::None`: notice clears and page becomes idle.
8. `latched_plate_notice_survives_scan_restart`
   - `scan_product` initialization preserves a latched `KEY LOADED`/`KEY REPLACED` notice in `ScanPage.notice`.
9. Retention-clear ordering test remains green and still proves old memory/KI/history are cleared after a plate replacement stop.

Add byte-exact pins for `KEY LOADED` and `KEY REPLACED`.

### Step 2: Run tests and verify RED

```bash
cargo test --offline --locked -p shlosilo --test pin_failure_text
cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox
cargo test --offline --locked -p shlosilo-flux-luckyfox --test product_dry_run
```

Expected: new tests fail because the latch/helpers/strings do not exist or behavior is absent. Record non-zero test counts.

### Step 3: Implement minimal state-machine changes

In `forms/failure_text.rs` add:

```rust
pub fn seed_scan_key_loaded() -> &'static CStr { c"KEY LOADED" }
pub fn seed_scan_key_replaced() -> &'static CStr { c"KEY REPLACED" }
```

In `ProductUiState`:

- Add `pub plate_latched: bool`, initialized false.
- Add `begin_scan()`: always `clear_active_type()`; call `clear_notice()` only when not latched.
- Add `latch_plate(words)`: set notice and `plate_latched = true`.
- Make `clear_notice()` clear both notice and latch.
- Add `key_loaded()` / `key_replaced()` fixed-word helpers.

In `handle_text`:

- Decode/classify plate candidates before clearing notice state.
- Construct the candidate session and compare its seed with the live session seed.
- Same seed: keep the session unchanged. If a plate notice is already latched, preserve it; otherwise latch `KEY LOADED`. Return `ConsumedWith` and do not clear retention.
- Different seed with a live session: replace the session, call `state.plate_imported()`, latch `KEY REPLACED`, and return `Stop`.
- No live session: create the session, call `state.plate_imported()`, latch `KEY LOADED`, and return `Stop`.
- Share this logic across BIP-39, StandardSeedQR and CompactSeedQR with one helper.
- For non-plate input, clear notice/latch before existing stage validation.

In `LuckyFoxCarrier::scan_product`:

- Replace unconditional `state.clear_notice()` with `state.begin_scan()`.
- Initialize camera `ScanPage.notice` from `state.notice` while latched; otherwise `None`.

In `BoardScan::next_bytes`:

- After `decode_idle`, when the result is `Qr::None` and `idle_misses >= 2`, clear `page.notice` and product notice/latch state.
- Do not clear `COMPUTING`; that state has no subsequent capture path.

Update dry-run output expectations and README behavior descriptions.

### Step 4: Run tests and verify GREEN

```bash
cargo test --offline --locked -p shlosilo --test pin_failure_text
cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox
cargo test --offline --locked -p shlosilo-flux-luckyfox --test product_dry_run
cargo fmt --all -- --check
```

Expected: all targeted tests pass with non-zero counts; fmt clean.

---

## Task 2: Uppercase fixed UI vocabulary, preserve dynamic values

**Objective:** All fixed LuckyFox/shared-forms UI text is uppercase ASCII; addresses, signed messages, typed-data dynamic strings, export payloads, logs, and build identity remain unchanged.

**Files:**
- Modify: `forms/failure_text.rs`
- Modify: `forms/business/review.rs`
- Modify: `forms/ur/codec/account_text.rs`
- Modify: `forms/business/export_format.rs` (tests only if labels come from `screen_label`)
- Modify: `flux/luckyfox/src/carrier.rs`
- Modify: `flux/luckyfox/src/main.rs`
- Modify: `tests/pin_failure_text.rs`
- Modify: affected forms/LuckyFox tests and `flux/luckyfox/README.md`

### Step 1: Write failing case-policy tests

Add tests proving:

1. Every `failure_text` entry returned to the UI is uppercase ASCII.
2. `ReviewView::push_str` / `push_fmt` uppercase fixed labels such as `send`, `change`, `value`, `gas limit`, `chain`, `domain`, `erc20 transfer`.
3. `ReviewView::push_wrapped` preserves a mixed-case BTC address, XMR address, EIP-55 address, and signed message byte-for-byte.
4. Typed-data dynamic field/type/string values preserve case, including short values that do not use `push_wrapped`.
5. Known-selector function names preserve case.
6. LuckyFox scan/main/export/error/footer/count labels are uppercase.
7. Export screen labels are uppercase while exported payload bytes are unchanged.

### Step 2: Run tests and verify RED

```bash
cargo test --offline --locked -p shlosilo --lib business::review
cargo test --offline --locked -p shlosilo --test pin_failure_text
cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox
```

Expected: case-policy tests fail against current lowercase vocabulary.

### Step 3: Implement uppercase at text construction

In `forms/failure_text.rs`:

- Uppercase every fixed user-facing `CStr` literal.
- Keep diagnostic/log text outside these functions unchanged.

In `ReviewView`:

- Make `push_str` and `push_fmt` ASCII-uppercase the constructed line.
- Make `push_wrapped` preserve case for every chunk.
- Add `push_str_preserve_case` and `push_fmt_preserve_case` for dynamic typed-data/function-name text.
- Update `td_str`, `td_fmt`, and `td_labeled` to use preserve-case helpers; uppercase static format/label literals at their call sites.
- Update `D::KnownSelector` and `D::ShapeMismatch` to preserve `name`.
- Uppercase the static XMR prefix passed to `push_prefixed_wrapped` (`"TO: "`).

In `forms/ur/codec/account_text.rs`:

- Uppercase `screen_label()` and `screen_label_cstr()` literals only.
- Do not change exported URI/JSON/CBOR bytes.

In LuckyFox:

- Uppercase `SCAN_PROMPT`, `SCAN_FOOTER`, `SCAN_PRODUCT_FOOTER`, `SCAN_PRODUCT_FAILURE_FOOTER`.
- Uppercase `frames`, `decoded`, `dup` format labels.
- Uppercase main/export/error page strings and status/footer strings in `main.rs`.
- Update fallback literals such as `"SCAN QR"`.

Do not add runtime uppercasing in `panel.rs` or `layout.rs`.

### Step 4: Update affected pins/docs and verify GREEN

```bash
cargo test --offline --locked -p shlosilo --lib business::review
cargo test --offline --locked -p shlosilo --test pin_failure_text
cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox
cargo test --offline --locked -p shlosilo-flux-luckyfox --test product_dry_run
cargo fmt --all -- --check
```

Expected: all targeted tests pass; dynamic-value tests prove byte preservation.

---

## Task 3: Integration verification and review

**Objective:** Prove the two changes compose, preserve no-alloc/no-panic constraints, and do not regress other carriers.

**Steps:**

1. Run cheap full-surface checks:

```bash
SHLOSILO_LIMITS=luckyfox cargo clippy --offline --all-targets -p shlosilo-flux-luckyfox -- -D warnings
cargo clippy --offline --all-targets -p shlosilo -- -D warnings
cargo fmt --all -- --check
git diff --check
```

2. Dispatch spec-compliance review of the complete diff against the approved design.
3. Dispatch code-quality review after spec compliance passes.
4. Fix all findings and rerun both reviews.
5. Run the full repository gate batch from an acceptance worktree, recording every step and non-zero count.
6. Commit only after all reviews and gates pass.
7. Cross-build LuckyFox firmware, deploy, and ask Kosmo to verify the three real-device scenarios.
