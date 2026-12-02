# Scan Input State Machine Implementation Plan

> **For Hermes:** Use subagent-driven-development to implement this plan task-by-task.

**Goal:** Keep LuckyFox scanning alive across wrong-stage and malformed QR input, and make the second row distinguish idle aiming from active decoding.

**Architecture:** Add a product-owned active UR type that is committed only after the assembler accepts a frame. Reject later frames of a different type before assembly. Let a complete single-frame request supersede an incomplete multipart set. Add a debounced idle flag to the scan page so `point camera at QR` is shown until decoding actually starts.

**Tech Stack:** Rust, existing `shlosilo` forms vocabulary, LuckyFox carrier/scan modules, Cargo tests.

---

### Task 1: Pin the idle vocabulary and composer

**Objective:** Add the fixed `point camera at QR` phrase and make the product scan composer choose it while idle.

**Files:**
- Modify: `forms/failure_text.rs`
- Modify: `tests/pin_failure_text.rs`
- Modify: `flux/luckyfox/src/carrier.rs`

**Step 1: Write failing tests**

- Pin `seed_scan_point_to_qr()` byte-exactly in `tests/pin_failure_text.rs`; assert ASCII and `len <= 21` like the neighboring scan strings.
- In `carrier.rs`, update `product_scan_page_keeps_the_live_view_and_changes_only_product_text` so a live idle page expects `point camera at QR`, then setting `page.idle = false` expects `scanning`.

**Step 2: Verify red**

Run: `cargo test --offline -p shlosilo --test pin_failure_text`
Expected: FAIL — missing `seed_scan_point_to_qr`.

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox product_scan_page_keeps_the_live_view_and_changes_only_product_text`
Expected: FAIL — composer still returns `scanning` while idle.

**Step 3: Implement**

- Add `pub const fn seed_scan_point_to_qr() -> &'static CStr` returning `c"point camera at QR"`.
- Add `idle: bool` to `ScanPage`; `ScanPage::product()` initializes it to `true`.
- In `product_scan_lines`, choose `page.notice`, else `point camera at QR` when `session_live && idle`, else `scanning` when live, else `scan seed plate first`.

**Step 4: Verify green**

Run the two commands from Step 2. Expected: all selected tests pass.

### Task 2: Track and enforce the active UR type

**Objective:** Prevent a different UR type from entering an active multipart set while preserving the set and session.

**Files:**
- Modify: `flux/luckyfox/src/product.rs`
- Modify: `flux/luckyfox/src/carrier.rs`

**Step 1: Write failing tests**

Add product tests proving:

- `request_type_allowed("", false)` and a type longer than 64 bytes are rejected.
- After `state.accept_type("xmr-output")`, `handle_text` consumes an `xmr-txunsigned` frame as `wrong qr`.
- A same-type frame still passes.
- `state.clear_active_type()` re-allows a different type.
- `plate_imported()`, `pairing_finished()`, `camera()`, and `main()` clear the active type.

Add a carrier regression test using the real Sparrow fixture:

- Accept the first `crypto-psbt` frame through `product_before_ur`.
- Feed a valid `xmr-output` single-frame string; expect `TextAction::ConsumedWith("wrong qr")`.
- Confirm the active type and session remain unchanged.

**Step 2: Verify red**

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox active_type`
Expected: FAIL — API/behavior missing.

**Step 3: Implement**

- Add private `active_type: [u8; 64]` and `active_type_len: usize` fields to `ProductUiState`.
- Add `clear_active_type()`, `accept_type(&str)`, and `type_matches_active(&str)`.
- Clear the active type on every transition that starts a new scan or invalidates the old request.
- In `handle_text`, after the existing stage/type policy check, reject a type that does not match the active type with `state.wrong_qr()`.
- In `product_before_ur`, set `page.idle = false` for every decoded symbol before classification.

**Step 4: Verify green**

Run the Task 2 test command. Expected: all selected tests pass.

### Task 3: Commit accepted types and recover from shape changes

**Objective:** Let the assembler tell the product which type it accepted, and make a valid single-frame request replace an incomplete multipart set.

**Files:**
- Modify: `flux/luckyfox/src/scan.rs`
- Modify: `flux/luckyfox/src/carrier.rs`

**Step 1: Write failing tests**

- Replace `two_shapes_in_one_session_are_rejected_with_forms_words` with `a_single_frame_message_supersedes_an_incomplete_multipart_set`; expect the single-frame payload, not `Outcome::Failed`.
- Add a `Scripted` recorder for `accepted_type` callbacks and prove the first accepted multipart frame reports its type.
- Add a carrier-level test proving `BoardScan`'s product state receives the accepted type through the new callback.

**Step 2: Verify red**

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox single_frame_message_supersedes`
Expected: FAIL — current code returns `Outcome::Failed`.

**Step 3: Implement**

- Add `Frames::accepted_type(&mut self, _type_name: &str) {}` with a default no-op.
- In `assemble`, call `frames.accepted_type(type_name)` when a multipart frame is newly accepted and when a single-frame message is accepted.
- Remove the `if multi { Outcome::Failed { UrPayloadInvalidCbor } }` branch; a valid single-frame message now completes and supersedes the partial set.
- Override `accepted_type` in `BoardScan` to call `product.state.accept_type(type_name)` in product mode.

**Step 4: Verify green**

Run the Task 3 test command. Expected: all selected tests pass.

### Task 4: Debounce idle status, sync docs, and verify the whole crate

**Objective:** Return to `point camera at QR` only after two consecutive no-symbol decodes, then run all LuckyFox tests and checks.

**Files:**
- Modify: `flux/luckyfox/src/carrier.rs`
- Modify: `flux/luckyfox/README.md`
- Modify: `docs/superpowers/specs/2026-12-02-scan-status-feedback-design.md`

**Step 1: Write failing tests**

Add a pure helper and tests for decode-idle debouncing:

- one no-symbol decode keeps the page non-idle;
- two consecutive no-symbol decodes make it idle;
- a decoded symbol resets the miss count and clears idle;
- a skipped decode cadence turn does not change idle state.

**Step 2: Verify red**

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox decode_idle`
Expected: FAIL — helper missing.

**Step 3: Implement**

- Add `idle_misses` to `BoardScan` and a pure `decode_idle` helper.
- On a decoded symbol: reset misses and set `page.idle = false`.
- On a decoded no-symbol capture: increment misses; set `page.idle = true` at two.
- On `Qr::Skip`: leave idle state unchanged.
- Reset `page.idle = true` and `state.clear_active_type()` at `scan_product` entry.
- Update LuckyFox README and the earlier scan-status spec to describe `point camera at QR`, active-type rejection, and single-frame supersession.

**Step 4: Verify green**

Run:

```bash
cargo test --offline -p shlosilo --test pin_failure_text
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --test product_dry_run
SHLOSILO_LIMITS=luckyfox cargo clippy --offline -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo fmt --all -- --check
```

Expected: all tests pass, clippy clean, fmt clean. Report exact passed counts; zero-test filters are failures.
