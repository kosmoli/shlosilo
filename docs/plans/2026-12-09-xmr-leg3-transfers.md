# XMR leg-3 transfers implementation plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Let keyed XMR signing consume wallet2's unsigned `new_transfers` segment so pairing legs become optional, while indexed behaviour stays unchanged.

**Architecture:** Optional strict transfers parsing behind a new sign-path entry; one shared per-detail key-image primitive; caller-owned transfer pool in `SignWs`; keyed map fill = new outputs ∪ leg-3 transfers ∪ fp-matched retention, de-duplicated by output pubkey.

**Tech Stack:** Rust `no_std` + existing zero-heap `SignWs`/`UnsignedTxPools`, real wallet2 fixtures, existing host/device gates.

---

### Task 1: Real fixtures and strict transfers parser

**Status:** ✅ Completed in `bfaddc9` (spec + quality PASS; 66 passed, 2 existing ignored).

**Objective:** Add real leg-3 fixtures and a strict optional parse entry without changing the lightweight review parser.

**Files:**
- Create: `tests/fixtures/xmr_leg3_never_paired.bin`
- Create: `tests/fixtures/xmr_leg3_after_pairing.bin`
- Create: `tests/fixtures/xmr_leg3_offset8.bin`
- Modify: `tests/fixtures/README.md`
- Modify: `forms/chain/xmr/unsigned_txset.rs`
- Create: `tests/xmr_leg3_transfers.rs`

**Steps:**
1. Copy the three archived real fixtures verbatim and record source + sha256 in `tests/fixtures/README.md`.
2. Write `tests/xmr_leg3_transfers.rs` against a new `deserialize_unsigned_tx_with_transfers` API. Assert:
   - never-paired: `offset=0`, `size=14`, 14 details;
   - after-pairing: `offset=14`, `size=14`, 0 details;
   - offset8: `offset=8`, `size=10`, 2 details;
   - every detail's pubkey/tx pubkey/additional keys validate;
   - malformed trailing bytes and an invalid curve point refuse;
   - the existing `deserialize_unsigned_tx` still returns `transfers: None` and ignores the remainder.
3. Run `cargo test --test xmr_leg3_transfers` and capture the expected compile-red for the missing API/field.
4. Implement `UnsignedTx.transfers: Option<ExportedTransferDetails<'a>>`, the internal optional parse, and `ExportedTransferDetails::validate_curve_points`. Update only the existing `UnsignedTx { txes }` constructors to set `transfers: None`.
5. Run the new test plus `cargo test --test p63_xmr_unsigned --test golden_wallet2_bytes --test xmr_sign_reuse_determinism`.

**Acceptance:** real tuple values match the probe receipt; present malformed transfers fail closed; review path allocation and behaviour are unchanged.

### Task 2: Extract the shared key-image primitive

**Status:** ✅ Completed in `6d6928d` (spec + quality PASS; 30 passed).

**Objective:** Reuse the exact pairing derivation in signing without changing pairing bytes.

**Files:**
- Modify: `forms/chain/xmr/key_image_export.rs`
- Modify: `forms/chain/xmr/output_export.rs` only if a visibility re-export is required.

**Steps:**
1. Add a test that calls the new `compute_key_image` helper and compares its image with the image returned by the existing `compute_key_image_with_signature` for the same valid detail.
2. Run it and capture compile-red.
3. Extract the existing candidate-matching + `I = input_sk · Hp(P)` body into `pub(crate) fn compute_key_image`; make the signature function call it unchanged.
4. Run the new test and the full pairing test target.

**Acceptance:** pairing output remains byte-identical; no second derivation implementation exists.

### Task 3: Caller-owned transfer pool and keyed fill

**Status:** ✅ Completed in `9488cb9` (spec + quality PASS; 56 passed, 1 existing ignored; pico2 `thumbv7em` no_std check, clippy, fmt and diff check green). Mixed positional/keyed tail-view combinations fail closed before workspace work.

**Objective:** Parse transfers in the sign workspace and fill the keyed map from them.

**Files:**
- Modify: `forms/types/caps.rs`
- Modify: `forms/business/sign.rs`
- Modify: `tests/profile_views.rs` and/or create `tests/xmr_leg3_keyed_sign.rs`

**Steps:**
1. Add red tests proving:
   - keyed sign with no retention succeeds on the never-paired fixture and emits transfer KIs in `tx_key_images`;
   - keyed sign with no retention succeeds on the after-pairing empty-suffix fixture;
   - indexed sign on the same uncovered input still returns `KeyImageRecordMissing`;
   - a transfer pubkey already present from a new output or retained record appears once.
2. Run the tests and capture the expected failure/compile-red.
3. Add `SIGN_WS_TRANSFERS=128`, `SignWs.transfers`, layout offset/carve, and pass the pool to `deserialize_unsigned_tx_with_transfers`.
4. Fill keyed `tx_key_images` in order: new outputs, leg-3 transfers, non-duplicate fp-matched retention. Check capacity before push.
5. Apply the positional gap refusal only to `WalletIndexedFull`; keep selected-source mismatch checks for both views.
6. Run the new tests and existing golden/profile/sign tests.

**Acceptance:** keyed no-retention signing works; indexed policy and all existing golden bytes are unchanged; duplicates cannot enter the keyed map.

### Task 4: Capacity widening and budget proof

**Status:** ✅ Completed in `2a90cab` (spec + quality PASS; 15 targeted tests, header/keep checks green). Host-pointer `SignWsLayout::total = 3,018,023 B` for host/luckyfox/forgebox/pico2; all four `fits=true`. Device-target reports remain Task 5 evidence.

**Objective:** Size the sign workspace for the full accepted plaintext and keyed-map union after the structure is green.

**Files:**
- Modify: `forms/types/caps.rs`
- Modify: `tests/transport_limits.rs` and/or layout tests.

**Steps:**
1. Add a layout test asserting `SIGN_WS_PLAIN == UR_PAYLOAD_MAX` and `SIGN_WS_TKI >= SIGN_WS_SPLITS + SIGN_WS_TRANSFERS + SIGN_WS_RETAINED`.
2. Run it and capture the expected red.
3. Set `SIGN_WS_PLAIN = crate::limits::UR_PAYLOAD_MAX` and `SIGN_WS_TKI` to the measured union (320 with current caps).
4. Run layout/transport tests and report `SignWsLayout::compute().total` for luckyfox/forgebox/pico2.

**Acceptance:** every accepted plaintext fits the decrypt scratch; worst-case distinct keyed entries fit; reported totals remain within each carrier's declared PSRAM/heap budget.

### Task 5: Full verification and real-device acceptance

**Objective:** Prove the two-leg keyed flow on host and real hardware.

**Steps:**
1. Run the full 47-gate batch in this worktree with a path-corrected gate script and clean environment.
2. Build clean ForgeBox and LuckyFox artifacts; record identity, sha256, limits profile and symbol reachability.
3. Drive the real never-paired and after-pairing fixtures through the production sign entry with no retention; decode the signed container and compare the keyed map with wallet2's own `sign_transfer` output for the same fixture.
4. On ForgeBox and LuckyFox, run `xmr-txunsigned -> review -> confirm -> xmr-txsigned` with no pairing legs; capture the signed artifact and wallet acceptance/txid.
5. Update the handoff and pool only after device evidence exists.

#### LuckyFox keyed carrier sub-task

- [x] Thread `--wire-view indexed|keyed` through Product, review, dump-pages and dump-frames;
  MAIN chord toggles and repaints `WIRE INDEXED` / `WIRE KEYED`. Implementation:
  [`flux/luckyfox/src/main.rs`](../../flux/luckyfox/src/main.rs); operator contract:
  [`flux/luckyfox/README.md`](../../flux/luckyfox/README.md).
- [x] Prove the shared product loop can sign the real never-paired leg-3 request without an
  `xmr-keyimage` leg, then decode/decrypt the signed UR and assert empty positional key images
  plus 16 keyed entries. Test:
  [`product_dry_run.rs::product_dry_run_keyed_view_signs_real_leg3_without_pairing`](../../flux/luckyfox/tests/product_dry_run.rs);
  fixture: [`xmr_leg3_never_paired_frames.txt`](../../tests/fixtures/xmr_leg3_never_paired_frames.txt)
  (source/hash: [`tests/fixtures/README.md`](../../tests/fixtures/README.md)).
- Evidence:
  - host RED: `SHLOSILO_LIMITS=luckyfox cargo test -p shlosilo-flux-luckyfox --test
    product_dry_run product_dry_run_keyed_view_signs_real_leg3_without_pairing -- --exact`
    → `0 passed; 1 failed`, panicked at `input wire repaints MAIN keyed`.
  - host GREEN: the same exact test → `1 passed; 0 failed`; the full `product_dry_run` target
    → `11 passed; 0 failed`.
  - LuckyFox full suite → `338 + 11 + 3 + 2 = 354 passed; 1 ignored` (unit,
    `product_dry_run`, `review_overflow`, `xmr_review_pages`).
  - shell `--features profile-keystone` → `2 + 9 + 5 + 1 = 17 passed`;
    `cargo clippy --all-targets -- -D warnings`, `cargo fmt --all -- --check`, and
    `git diff --check` → exit 0.
  - clean LuckyFox device artifact identity / sha256 / limits profile: _pending Task 5_
  - on-device never-paired and after-pairing signed-frame decode: _pending Task 5_
  - wallet acceptance / txid: _pending Task 5_

**Acceptance:** host/gate checks green; both carriers complete the two-leg flow with a real wallet; indexed regression remains unchanged.
