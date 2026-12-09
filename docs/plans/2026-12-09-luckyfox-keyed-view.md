# LuckyFox explicit keyed XMR view implementation plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Give LuckyFox an explicit keyed XMR exit so wallet2 leg-3 transfers can be signed without pairing legs, while indexed remains the default.

**Architecture:** Forms exposes a reviewed-sign entry that accepts `TailView`; the shell owns a neutral `WireView` selector and validates bound profiles; LuckyFox enables the Keystone dialect, accepts a CLI initial value, and toggles the selector with the MAIN two-key chord.

**Tech Stack:** Rust `no_std` forms + flux shell, LuckyFox ARMv7 carrier, existing real wallet2 fixtures and 47-gate batch.

---

### Task 1: Forms reviewed-sign view entry

**Status:** ✅ Completed in `7f2c12a` (spec + quality PASS; 13 keyed-sign tests, 8 review-binding tests, pico2 `thumbv7em` no_std check, clippy/fmt/diff check green).

**Objective:** Add a reviewed-sign entry that preserves digest-before-workspace ordering while accepting the caller's tail view.

**Files:**
- Modify: `forms/business/sign.rs`
- Modify: `forms/business/review_binding.rs`
- Modify: `tests/xmr_leg3_keyed_sign.rs`

**Steps:**
1. Add a test in `forms/business/review_binding.rs` that calls `sign_reviewed_ws_views(TailView::KEYED, ...)` with a deliberately mismatched reviewed digest, an unusable seed and a zero-length output buffer. Assert `ReviewedPayloadMismatch`, proving the digest gate runs before seed/workspace work.
2. Add a test in `tests/xmr_leg3_keyed_sign.rs` that calls `sign_reviewed_ws_views(TailView::KEYED, ...)` on `NEVER_PAIRED` with no retention and a valid `ReviewedDigest`. Decrypt and parse the signed plaintext; assert empty positional key images and 16 keyed entries.
3. Run the two tests and capture the expected compile-red for the missing API.
4. Implement `sign_reviewed_ws_views` with the frozen signature from the design. Make `sign_reviewed_ws` delegate to it with `TailView::CAKE`; do not change any other signing logic.
5. Run `cargo test --test xmr_leg3_keyed_sign`, `cargo test --lib review_binding`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --all -- --check`, and `git diff --check`.

**Acceptance:** digest mismatch refuses before workspace work; valid keyed reviewed sign produces the same tail as `sign_with_entropy_ws_views`; old `sign_reviewed_ws` behavior is unchanged.

### Task 2: Shell `WireView` seam

**Status:** ✅ Completed in `6d51210` (spec + quality PASS; shell feature-on 17, default 14, desktop 12, LuckyFox 336+15 tests; shell `thumbv7em` no_std check, clippy/fmt/diff check green). Refusal-order tests are mutation-verified.

**Objective:** Thread a neutral wire-view selector through the shell without changing indexed defaults or pairing semantics.

**Files:**
- Modify: `flux/shell/src/flow.rs`
- Modify: `flux/shell/src/lib.rs`
- Modify: `flux/shell/tests/review_gate.rs`
- Modify: `flux/shell/tests/single_request.rs`
- Modify: `flux/desktop/src/main.rs`
- Modify: `flux/desktop/tests/roundtrip.rs`
- Modify: `flux/luckyfox/src/main.rs` constructors only
- Modify: `flux/luckyfox/src/carrier.rs` test constructors only

**Steps:**
1. Add failing shell tests:
   - `WireView::Keyed` signs `NEVER_PAIRED` through `run_once` with no pairing records and emits `xmr-txsigned`;
   - a Keystone-bound session with `WireView::Indexed` refuses before review;
   - a Cake-bound session with `WireView::Keyed` refuses before review;
   - default constructors still select `WireView::Indexed`.
2. Add `WireView` to `flow.rs` and re-export it from `lib.rs`. Implement `tail_view()` through `profile::tail_view` exactly as frozen.
3. Add `pub wire_view: WireView` to `ShellConfig`. Replace `validate_cake_profile` with `validate_tail_view(tail)`; keep a `validate_cake_profile` wrapper for the pairing path if that keeps the call sites clear.
4. In the sign branch, resolve the selected tail only for XMR review-gated requests, validate the bound session before parse/review, and call `sign_reviewed_ws_views`. For BTC/ETH keep `TailView::CAKE`.
5. Update every `ShellConfig` constructor in the allowed files to `WireView::Indexed` except the keyed test.
6. Run `cargo test -p shlosilo-flux-shell --features profile-keystone`, `cargo test -p shlosilo-flux-desktop`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --all -- --check`, and `git diff --check`.

**Acceptance:** keyed no-pairing shell sign works; bound-profile mismatch refuses before review; pairing remains Cake-shaped; every existing constructor preserves indexed behavior.

### Task 3: LuckyFox CLI and MAIN toggle

**Status:** ✅ Completed in `813f8ea` (spec + quality PASS; LuckyFox 338+15 tests, shell 17, desktop 12; ARMv7 cross-check, clippy/fmt/diff check green).

**Objective:** Add the explicit CLI initial value and the product MAIN chord toggle with exact UI text.

**Files:**
- Modify: `flux/luckyfox/Cargo.toml`
- Modify: `flux/luckyfox/src/main.rs`
- Modify: `flux/luckyfox/src/product.rs`
- Modify: `flux/luckyfox/src/dry_run.rs`

**Steps:**
1. Add failing tests:
   - `parse(["--wire-view", "keyed", "--dump-frames", "--in", "x", "--seed-hex", <valid 128-hex>])` selects `WireView::Keyed`;
   - invalid values and a missing value are refused;
   - `map_product_input(ProductPage::Main, Input::Chord { .. })` returns `ProductInput::ToggleWireView`;
   - `ProductUiState::toggle_wire_view()` flips Indexed/Keyed and leaves page/session-related fields unchanged;
   - MAIN page text is exactly `WIRE INDEXED` or `WIRE KEYED` plus `BOTH=WIRE`;
   - dry-run `input wire` parses as `ProductInput::ToggleWireView`.
2. Enable `shlosilo/profile-keystone` in the LuckyFox dependency.
3. Add `wire_view: WireView` to `Options`, default `Indexed`; parse `--wire-view indexed|keyed`; include it in the redacted `Debug` output and usage text.
4. Add `wire_view` to `ProductUiState`, `ToggleWireView` to `ProductInput`, the MAIN chord mapping, and the state toggle method.
5. Change `product_page_text`/`draw_product_page` to accept the current view and render the exact lines. Keep `K1 EXPORT K2 CAMERA` unchanged.
6. Add `input wire` to the dry-run grammar and usage.
7. Run LuckyFox unit tests, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --all -- --check`, and `git diff --check`.

**Acceptance:** CLI and UI select the same neutral view; indexed remains default; MAIN chord does not collide with existing gestures; exact text is pinned.

### Task 4: LuckyFox production wiring and integration

**Status:** ✅ Completed in `d121399` (spec + quality PASS; product dry-run 11, LuckyFox 338+16, shell 17; ARMv7 cross-check, clippy/fmt/diff check green). Real 76-frame fixture sha256 `77704ed3…`.

**Objective:** Pass the selected view through every LuckyFox shell entry and prove the product loop can sign keyed without pairing.

**Files:**
- Modify: `flux/luckyfox/src/main.rs`
- Modify: `flux/luckyfox/tests/product_dry_run.rs`
- Create: `tests/fixtures/xmr_leg3_never_paired_frames.txt`
- Modify: `tests/fixtures/README.md`
- Modify: `flux/luckyfox/README.md`
- Modify: `docs/plans/2026-12-09-xmr-leg3-transfers.md`

**Steps:**
1. Add a production dry-run test that starts from `WireView::Indexed`, scripts `input wire`, scans the public lab plate and the real never-paired UR frame file, and asserts an `xmr-txsigned` artifact is emitted. Decode/decrypt the artifact and assert the keyed tail shape.
2. Initialize `state.wire_view` from `options.wire_view`; handle `ProductInput::ToggleWireView` on MAIN by toggling and repainting; pass `state.wire_view` in the product sign `ShellConfig`.
3. Pass `options.wire_view` in review, dump-pages and dump-frames `ShellConfig` constructors.
4. Update LuckyFox README: CLI flag, default, MAIN chord, runtime-only scope, and the fact that keyed mode can sign leg-3 without pairing.
5. Update the #116 plan Task 5 with the LuckyFox keyed sub-task and evidence links.
6. Run the LuckyFox test suite, shell/desktop tests, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --all -- --check`, and `git diff --check`.

**Acceptance:** every LuckyFox sign entry receives the selected view; the shared product loop proves keyed no-pairing signing; indexed behavior remains the default.

### Task 5: Full verification and real-device acceptance

**Status:** pending

**Objective:** Re-run the complete gate batch, build clean artifacts, and finish two-carrier acceptance.

**Steps:**
1. Run the path-corrected 47-gate batch in this worktree with `SHLOSILO_LIMITS` and `CARGO_TARGET_DIR` unset.
2. Build clean ForgeBox stagenet and LuckyFox artifacts; record identity, sha256, limits profile and reachable symbols.
3. On LuckyFox, run `--dump-frames --wire-view keyed` for never-paired and after-pairing; decode the signed frames and compare transfer KIs with the archived wallet2 oracle.
4. Deploy the new LuckyFox product binary using the board recovery procedure. Have the operator scan the seed plate and request, confirm review, copy the signed QR, and obtain wallet acceptance/txid.
5. Connect ForgeBox, flash the stagenet image, select keyed, and run the same no-pairing product flow. Capture signed artifact and wallet acceptance/txid.
6. Update the handoff/pool only after device evidence exists.

**Acceptance:** 47/47 gates green; both carriers complete the keyed two-leg flow with a real wallet; indexed regression remains unchanged.
