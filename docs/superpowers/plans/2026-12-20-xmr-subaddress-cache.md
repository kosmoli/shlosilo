# XMR subaddress cache implementation plan

> **For Hermes:** Execute task-by-task with TDD. Crypto/security-sensitive implementation stays in the parent agent; only mechanical fixture/doc work may be delegated.

**Goal:** Remove the 31 s indexed subaddress scan from the signing window without changing wallet2 ownership semantics, and emit true Monero key images.

**Architecture:** A compact, session-owned fingerprint index maps subaddress spend public keys to `(major, minor)`. Production session callers carry the cache through `SignInput::Session`; direct seed/mnemonic callers retain the exact-scan fallback. The indexed tail remains `WalletIndexedFull + Wallet2Owned`.

**Tech Stack:** Rust no_std, fixed arrays, Keccak-256, existing Monero derivation helpers, existing `SecretScalar` owners.

---

### Task 1: Cache data type and KeySession storage

**Files:**
- Create: `forms/types/subaddress_cache.rs`
- Modify: `forms/types/mod.rs`
- Modify: `forms/types/key_session.rs`
- Test: `forms/types/key_session.rs` inline tests

**Steps:**
1. Add failing size/layout and drop-zeroization tests for `MoneroSubaddressCache` and its `Option` field in `KeySession`.
2. Implement `pub(crate) struct MoneroSubaddressCache { pub(crate) hashes: [u32; 1809], pub(crate) indices: [u16; 1809] }` with `Zeroize`.
3. Add `#[cfg(feature = "chain-xmr")] subaddr_cache: Option<MoneroSubaddressCache>` to `KeySession`, plus crate-private setter/getter.
4. Run `cargo test --offline -p shlosilo --lib types::key_session` and require nonzero passed count.

### Task 2: Cache build, lookup, collision safety, fallback

**Files:**
- Modify: `forms/chain/xmr/mod.rs` if needed
- Modify: `forms/chain/xmr/subaddress.rs`
- Test: `forms/chain/xmr/subaddress.rs` inline tests

**Steps:**
1. Add failing KATs for all window corners, outside-window miss, forced hash collision, and no-cache fallback.
2. Implement `build_subaddress_cache(&mut KeySession)` using `derive_subaddress_spend_pub` and Keccak fingerprints; insertion-sort parallel arrays.
3. Implement `destination_subaddress_index(...) -> Option<(u32,u32)>`; cache hits require full spend-pub recomputation.
4. Keep `wallet_owns_destination` as a boolean wrapper.
5. Run `cargo test --offline -p shlosilo --lib chain::xmr::subaddress` and require nonzero passed count.

### Task 3: Session signing input and cache plumbing

**Files:**
- Modify: `forms/types/sign_input.rs`
- Modify: `forms/business/sign.rs`
- Modify: `forms/rng/request.rs`
- Modify: `flux/shell/src/flow.rs`
- Modify: `forms/ffi/c_abi.rs`
- Modify: `forms/ffi/rng_source.rs`
- Tests: existing sign/review/FFI contract targets

**Steps:**
1. Add failing tests proving `SignInput::Session` borrows the session seed and exposes the cache to the XMR sign path.
2. Add `SignInput::Session(&KeySession)` and update exhaustive matches.
3. Pass `Option<&MoneroSubaddressCache>` through private XMR sign wrappers; public C ABI signatures stay unchanged.
4. Switch production shell/FFI session callers to `SignInput::Session`; leave seed/mnemonic test callers unchanged.
5. Fix legacy indexed tail classification to use positional policy rather than equality with `TailView::CAKE`; add three-legal-combination tests.
6. Run targeted sign/review/FFI tests and strict clippy for touched targets.

### Task 4: True key-image recomputation

**Files:**
- Modify: `forms/business/sign.rs`
- Modify: `forms/chain/xmr/subaddress.rs` if a helper is needed
- Test: `tests/pin_signed_key_images_wallet_indexed.rs`
- Test: `tests/tx_key_images_wallet2_view.rs`

**Steps:**
1. Add failing independent receiver-oracle tests for main-address change and wallet-owned subaddress change; assert map KI equals `(spend + m + hs)·Hp(P)` and `x·G == P`.
2. Replace the old `hs·Hp(P)` formula with `SecretScalar` addition and full identity verification.
3. Ensure ECDH intermediates are `Zeroizing`/`SecretBytes` owners.
4. Add mutation evidence: zero KI, omit `m`, and skip `x·G == P` each turn a named test red.
5. Run indexed map, wallet2 view, keyed sign, and signer unit tests.

### Task 5: Build cache at import/unlock and carrier budgets

**Files:**
- Modify: `flux/keysource/src/keysource/qr.rs`
- Modify: `flux/keysource/src/keysource/se.rs`
- Modify: `flux/luckyfox/src/main.rs` and/or product import module
- Modify: `flux/forgebox/src/tasks/product_task.c`
- Tests: keysource, LuckyFox product import, ForgeBox host script guards

**Steps:**
1. Add failing tests proving QR/SE open and LuckyFox import populate the cache before publishing the session.
2. Call `build_subaddress_cache` in those production import paths under `chain-xmr`.
3. Raise ForgeBox `KEY_WS_MAX` to 16384; keep the runtime query guard.
4. Set/clear `g_sign_busy` around key-open cache builds on every exit path; add source/runtime guard tests.
5. Measure `KeySession`/keysource workspace size and LuckyFox stack impact; record actual numbers.
6. Run keysource tests, LuckyFox product tests, ForgeBox host-script tests, and thumbv7em checks.

### Task 6: Documentation, goldens, full verification, A/B

**Files:**
- Modify: `docs/superpowers/specs/2026-12-09-xmr-leg3-transfers-design.md`
- Modify: relevant vault investigation/design notes
- Regenerate only goldens whose approved semantics changed

**Steps:**
1. Update I12 docs to describe cache-backed exact ownership and true KI formula; remove all `AllOutputs` claims.
2. Run root `--all-features`, no-default all-targets, strict clippy, no_std, layout/memory reports, and full gates on the final committed tree.
3. Build clean ForgeBox firmware with identity/hash receipt.
4. Run same-firmware import/sign A/B: record cache-build time, sign time, output hash, artifact SHA, and txid. Keep historical ~20 s attribution unproven unless supported.
5. Dispatch final protocol and quality reviews against the final patch/evidence identity.

## Acceptance invariants

1. Cache lookup never returns ownership without a full 32-byte spend-public-key match.
2. A present cache miss does not fall back to the 1,809-derivation scan.
3. No-cache behavior is byte-equivalent to the previous exact scan.
4. Indexed signatures still emit only wallet-owned outputs.
5. Every emitted map KI satisfies the receiver oracle and `x·G == P`.
6. Production session signing does not perform the ownership scan.
7. No heap/global state is added; device faces compile and memory budgets are recorded.
8. All legal tail combinations classify correctly; mixed tuples still refuse before signing.
