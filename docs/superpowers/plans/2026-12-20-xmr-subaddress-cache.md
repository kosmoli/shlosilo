# XMR subaddress cache implementation plan

> **Historical:** Superseded by `2026-12-20-xmr-retained-subaddress-indices.md`. The production cache and all key-open construction were retired in `4a4fbc15`; do not execute this plan.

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
5. Fix legacy indexed tail classification to use positional policy rather than equality with `TailView::CAKE`; add tests for the two legal combinations and both mixed refusals.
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
- Modify: `flux/luckyfox/src/product.rs`
- Modify: `flux/forgebox/src/tasks/product_task.c`
- Tests: keysource, LuckyFox product import, ForgeBox host script guards

**Steps:**
1. Add failing tests proving QR/SE open and LuckyFox import populate the cache before publishing the session.
2. Call `prepare_session_signing_cache` in those production import paths; forms owns the `chain-xmr` dispatch, so carrier production code stays chain-neutral. Cover the direct QR FFI entry as well as the trait path.
3. Raise ForgeBox `KEY_WS_MAX` to 12,288 and move the fixed QR pool to `0x20086000`; keep the runtime query guard and linker assert. The measured keysource workspace is 11,047 bytes and the linked `_ebss` is `0x200850d4`.
4. Set/clear `g_sign_busy` around key-open cache builds on every exit path; add source/runtime guard tests. The smoke flavor is excluded because `helloworld_task.c` has an independent always-on WDT feeder.
5. Drop staged entropy immediately after session derivation and before cache construction. LuckyFox passes an already-derived session into the import helper; identical live seeds skip the rebuild.
6. Measure `KeySession`/keysource workspace size and LuckyFox stack impact; record actual numbers. Measured QR keysource workspace: 11,047 B; the pre-review LuckyFox armv7 `import_plate` frame candidate is archived as 22,800 B (36 + 22,764) versus the 34,000 B clean `f2fb903d` control, but R8 changed the function and requires a fresh final-candidate measurement.
7. Run keysource tests, LuckyFox product tests, ForgeBox host-script tests, and thumbv7em checks.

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

### Task 7: Independent-review remediation and final evidence

**Files:** review disposition, forms/carrier/tests listed under R1–R14 in `docs/superpowers/reviews/2026-12-20-xmr-subaddress-cache-review.md`.

**Steps:**
1. Unify signer and cold-map ECDH derivation in one `OutputDerivationPlan`; prove both real-fixture shapes against the independent receiver oracle.
2. Build the cache in the direct QR FFI before publication; preserve `SignInput::Session` through capability rebind; add pico2 Session routing and derive `KEY_SOURCE_SESSION` from the Session variant.
3. Zeroize secret intermediates, sort the collision fixture, add Seed-vs-Session byte parity, and move LuckyFox entropy drop before cache construction.
4. Decide ownership by derived identity, not `is_subaddress`; retain the red/green regression for a misflagged owned subaddress.
5. Retain mutation red proofs for zero KI, omitted `m`, removed `x·G == P`, and removed full-key cache comparison.
6. Fix the zeroizing `SigningKey` rebuild that allocated on drop, right-size the ForgeBox key workspace and QR pool placement, and retain the noalloc/link evidence.
7. Close R12–R14: share the exact per-output-key predicate, validate main/subaddress view-key formulas before ownership/signing, and keep ECDH `shared`/`8Ra` plus decompressed shared points in `SecretBytes`/`Zeroizing` owners. Retain the R12/R13 mutation red proofs and R14 owner-pin/Drop tests.
8. Re-run final device-face checks, full gates, dual review, clean firmware build, and same-firmware A/B. R1–R14, final dual-review remediation, and the final post-remediation 55/55 gate batch are complete; clean firmware build and same-firmware A/B remain pending.

## Acceptance invariants

1. Cache lookup never returns ownership without a full 32-byte spend-public-key match.
2. A present cache miss does not fall back to the 1,809-derivation scan.
3. For valid address key pairs, no-cache behavior is byte-equivalent to the previous exact scan; malformed view keys are rejected by R13 on every path.
4. Indexed signatures still emit only wallet-owned outputs.
5. Every `Wallet2Owned` map KI satisfies the receiver oracle and `x·G == P`; `AllPlusRetained` keeps its existing all-output contract.
6. Production session signing does not perform the ownership scan.
7. No heap/global state is added; device faces compile and memory budgets are recorded.
8. All legal tail combinations classify correctly; mixed tuples still refuse before signing.
9. The shared per-output-key predicate matches wallet2 for standard and subaddress destinations under additional keys; main/subaddress view-key mismatches fail closed before ownership or signing.
10. ECDH shared bytes/points and `8Ra` remain owned from creation; owner-field and live-object Drop regressions stay green.
