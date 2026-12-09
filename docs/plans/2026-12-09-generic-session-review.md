# Generic session-bound review implementation plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Add one forms-level session-bound review API shared by the LuckyFox shell and the ForgeBox C carrier, so XMR review policy/content is implemented once and ForgeBox stops blind-signing XMR.

**Architecture:** forms owns `ReviewKeys`, `ReviewWorkspace`, and `build_request`; the shell keeps call order and removes its XMR-specific derivation branch; the C ABI projects the same API through a new session review entry while preserving the old keyless entry.

**Tech Stack:** Rust `no_std` + existing zero-heap review/sign workspaces, C ABI/cbindgen, BusyBox/C carrier, existing host and device gates.

---

### Task 1: Forms generic session review API

**Status:** ✅ Completed in `96578f4` (spec + quality PASS; 54 targeted tests green).

**Objective:** Add `ReviewKeys`, `ReviewWorkspace`, and `build_request` with XMR/BTC/ETH dispatch and line-identical behavior.

**Files:**
- Modify: `forms/business/review.rs`
- Create: `tests/session_review.rs`

**Steps:**
1. Write `tests/session_review.rs` against the new API. Cover:
   - XMR session review equals `build_xmr_request` for the lab fixture.
   - XMR `ReviewKeys::Seed` equals `build_xmr_request` after the same forms derivation.
   - XMR `ReviewKeys::None` preserves `ChainKindUnsupported`.
   - Wrong session seed returns `SeedMismatch` and no page.
   - BTC session review equals keyless `build` for the Sparrow fixture.
   - ETH session review equals keyless `build` for the existing EIP-712 fixture.
2. Run `cargo test --test session_review` and capture the expected compile-red for the missing API.
3. Implement the types and `build_request` in `forms/business/review.rs`. Reuse `monero_keys`, `build_xmr_request`, and `build`; do not parse XMR in the review module.
4. Run the new test, then `cargo test --test xmr_review_page --test review_view --test session_review`.
5. Run `cargo clippy -p shlosilo --all-targets --no-deps -- -D warnings` and `cargo fmt --all -- --check`.

**Acceptance:** all targeted tests pass with non-zero counts; XMR/BTC/ETH line parity is exact; no allocation is added.

### Task 2: Switch LuckyFox shell to the generic API

**Status:** ✅ Completed in `0556513` (spec + quality PASS; 363 passed, 1 ignored).

**Objective:** Remove the XMR-specific key-derivation branch from `flux/shell` and call `review::build_request`.

**Files:**
- Modify: `flux/shell/src/flow.rs`
- Modify: shell tests only if a fixture helper needs the new workspace struct.

**Steps:**
1. Run the existing shell/LuckyFox review tests as a baseline and record counts.
2. Replace the `if review::needs_view_key(tag) { ... } else { ... }` branch with one `review::build_request` call. Build `ReviewWorkspace` from the existing `review_arena`, `review_recs`, `review_typed`, and `sign_ws` spans.
3. Keep `validate_cake_profile()` before review. Keep pagination, action handling, digest binding, and signing unchanged.
4. Remove the review-only key derivation and update the flow module diagram; keep the pairing export helper and its imports.
5. Run shell tests, LuckyFox tests, clippy, and fmt. Confirm XMR `--dump-pages` output is unchanged for the lab fixture.

**Acceptance:** no review-path `monero_keys` or `build_xmr_request` reference remains in `flux/shell` (the pairing export helper remains); all existing review-page tests remain green.

### Task 3: C-ABI session review exports and generated surfaces

**Status:** ✅ Completed in `9193459` (spec + quality PASS; 44 targeted + 5 version tests green).

**Objective:** Expose the generic review API to C with exact workspace sizing and preserve the old keyless ABI.

**Files:**
- Modify: `forms/ffi/type_table_abi.rs`
- Modify: `forms/ffi/c_abi.rs`
- Modify: `forms/ffi/version.rs`
- Modify: `tests/review_view.rs` and/or `tests/session_review.rs`
- Regenerate: `shlosilo.h`
- Regenerate: `flux/forgebox/staticlib/src/lib.rs`

**Steps:**
1. Add FFI tests for `shlosilo_ur_type_review_needs_key_ffi`, `shlosilo_review_session_ws_len`, and `shlosilo_review_session_ffi`:
   - needs-key true for XMR unsigned, false for BTC/ETH/unknown;
   - XMR workspace equals sign workspace, BTC/ETH equals review workspace;
   - session FFI line/meta/digest parity with the Rust API;
   - wrong seed, null session, and short workspace fail closed.
2. Run the tests and capture compile-red for the missing exports.
3. Implement the three exports. The session FFI preserves the existing probe rule (`ws == NULL` reports required bytes), validates the session after the probe, packs lines/digest through the same helper as the old review FFI, and returns `ERR_NULL_POINTER` for a null session on a real call.
4. Bump `SHLOSILO_CABI_VERSION_MINOR` 7 -> 8 and update its pin test.
5. Regenerate `shlosilo.h` with `cbindgen --config cbindgen.toml --crate shlosilo --output shlosilo.h`.
6. Regenerate the keep table with `python3 scripts/gen_ffi_keep.py`.
7. Run `bash scripts/check_header.sh`, `python3 scripts/gen_ffi_keep.py --check`, the FFI tests, clippy, and fmt.

**Acceptance:** header and keep table are byte-current; old `shlosilo_review_ffi` signature is unchanged; new exports are present and reachable.

### Task 4: Route ForgeBox XMR review through the session ABI

**Status:** ✅ Completed in `961c4da`; runtime hardening in `a0aaa6e` (spec + integration PASS; 30 route pins green, mutation-verified).

**Objective:** Make ForgeBox review XMR with the live session while leaving keyless behavior unchanged.

**Files:**
- Modify: `flux/forgebox/src/tasks/product_task.c`
- Create: `flux/forgebox/scripts/test_review_session_route.py`

**Steps:**
1. Add a focused source-route test that fails before the change: `review_type_gated` must consult both review queries; a live-session review must call `shlosilo_review_session_ffi`; no-session XMR must fail closed; the reviewed digest must still reach `shlosilo_sign_session_view_ffi`.
2. Run the test and capture the expected red.
3. Update `review_type_gated()` to OR `review_gated` with `review_needs_key`.
4. In `review_gate()`, query `shlosilo_review_session_ws_len(type)`, allocate that workspace, and call `shlosilo_review_session_ffi` when `g_key_session != NULL`. Keep `shlosilo_review_ffi` for no-session keyless calls. If XMR needs a key and no session exists, return the existing fail-closed review-unavailable path.
5. Preserve `g_reviewed_valid`, digest publication/consumption, page rendering, and sign routing.
6. Run the route test, build the ForgeBox host/firmware target, and run the existing review/UI tests that are currently green.

**Acceptance:** ForgeBox XMR reaches the session review entry; BTC/ETH line behavior is unchanged; no sign occurs without a published reviewed digest.

### Task 5: Full verification and real-device acceptance

**Status:** ✅ Complete — host/gate and ForgeBox real-device acceptance passed.

**Real-device evidence (2026-12-09):**
- ForgeBox screen identity: `fw v1.0.0 350ae77` / `shlosilo v0.5.0-poc4+350ae77`.
- Review page shows the full 95-character mainnet address over two rows, send
  `0.00123302 XMR`, fee `0.00000307 XMR`, and `1/1 wire: sign`.
- Txid `8575f9dde2b7e4698a9fe5b85237942043026745bbe36afbbf7aead18f7a9458`
  is mined in mainnet block `3824079` (3 confirmations at query), 1535 B;
  `double_spend_seen=false` and `txnFee=30700000` piconero matches the screen.
- Evidence: `~/works/shlosilo-forgebox-session-review-20261209/`.

**Host-side evidence (2026-12-09):**
- Full worktree gate batch: **47/47 exit 0** after integration fixes.
- Whole-branch integration review: **APPROVED**.
- Clean mainnet image: identity `350ae77`, `SHLOSILO_XMR_NETWORK=90`,
  `mh1903.bin` sha256 `734e0e8e…`, OTA sha256 `8153b46f…`; container verification
  `mark/compressed_hash/compressed_signature/original_hash/original_signature` all true.
- Clean stagenet acceptance image: identity `350ae77`, `SHLOSILO_XMR_NETWORK=91`,
  raw sha256 `119b4e76…`, OTA sha256 `1e56336c…`; container verification all true.
- LuckyFox `--dump-pages` oracle: 2 pages, sha256 `0a576eca…`.
- Host C-ABI probe (`shlosilo_review_session_ffi`, network 91): 7 semantic lines;
  after LuckyFox 21-column wrap, 11/11 rows match the oracle exactly.
- ForgeBox route suite: **30/30 pins**, including compiled lossless-wrap harness and
  mutation checks for WDT, network, overflow, and wipe paths.

**Objective:** Prove the shared API across host, C ABI, LuckyFox, and ForgeBox hardware.

**Steps:**
1. Review the complete diff and run LuckyFox tests, shell tests, forms tests, clippy, fmt, header/keep gates, and the full 47-gate batch in this worktree.
2. Build a clean ForgeBox firmware artifact and record commit identity, SHA-256, and container verification.
3. Produce LuckyFox `--dump-pages` output for the lab XMR fixture as the page oracle.
4. Flash/run ForgeBox and execute XMR scan -> review -> confirm -> sign. Capture the review pages and compare line-for-line with the LuckyFox oracle.
5. Record the signed artifact and wallet acceptance; update the handoff and pool only after the device evidence exists.

**Acceptance:** all host/gate checks green; ForgeBox displays the same XMR review lines as LuckyFox and signs only after confirmation.
