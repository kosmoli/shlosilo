# XMR subaddress cache / true-KI review disposition

**Date:** 2026-12-20

**Review:** two independent read-only subagent reviews of the uncommitted `fix/xmr-subaddress-ownership-o1` patch

**Rule:** verify each finding against production source before changing it; blockers first, then same-round important/low-cost items.

**Overall state:** R1–R14 and all remediation rounds are code-complete on the current candidate. The post-REV7 gate batch is green (55/55, no missing/unexpected/duplicate/nonzero), and protected generated files were restored byte-for-byte. Final read-only re-review, clean firmware build, and same-firmware A/B remain pending.

| ID | Severity | Verified evidence | Disposition | Status | Acceptance |
|---|---|---|---|---|---|
| R1 | Blocker | `forms/business/sign.rs` always derived `r · dest.view_public_key`; `tx_signer.rs` uses `view_sec · TxPub` for change and per-output `r_i · view_pub` when additional keys apply. Real-fixture `Wallet2Owned` probes failed with `InvariantViolation`. | Accept. Mirror the signer’s exact output-derivation context in the KI helper through one shared planner. | targeted green | Two real-fixture regressions (single external subaddress + main change; additional keys + owned subaddress change) sign successfully and match the independent receiver KI oracle. |
| R2 | Blocker | `flux/keysource/src/keysource/ffi.rs` published `KeySession` directly; ForgeBox product calls this FFI, so the cache was `None`. | Accept. Build the cache in the real QR FFI path before publication and drop entropy immediately after derivation. | targeted green | A test through `shlosilo_keysource_qr_open_ffi` observes `has_subaddress_cache() == true`. |
| R3 | High | `forms/ffi/rng_source.rs::rebind_reviewed_slot` reconstructed every review as `SignInput::Seed`, discarding the session cache during prepare. | Accept. Rebind the same input variant; keep Mnemonic rejection. | targeted green | Session review → rebind → prepared attempt retains `SignInput::Session` and its cache; Seed and Mnemonic behavior unchanged. |
| R4 | High | `flux/pico2/src/sign_capability.rs` exhaustively matched only Seed/Mnemonic; device check failed with E0004. Session routing also hardcoded `KEY_SOURCE_SEED`. | Accept. Route Session through the same capability path without downgrading it, and derive the key-source discriminant from the input variant. | device check + direct-source harness green | `SHLOSILO_LIMITS=pico2 cargo check -p shlosilo-pico2 --no-default-features --features chain-btc --target thumbv8m.main-none-eabihf` passes; the direct-source harness proves Session uses `KEY_SOURCE_SESSION` and Seed uses `KEY_SOURCE_SEED`. |
| R5 | High | Bare secret copies existed in cache build / `calc_subaddress_m` / `derive_subaddress_spend_pub` / true-KI `m` handling. | Accept. Borrow or own every secret-bearing intermediate from creation. `calc_subaddress_m` now returns `Zeroizing<[u8; 32]>`; hash-to-scalar has an internal zeroizing path; subaddress/key-offset scalars and byte buffers are owned. | targeted green; strict clippy green | No bare named `[u8; 32]`/`Scalar` secret binding remains on the reviewed paths; 17 subaddress tests, Keystone KAT, and wallet2/parity tests pass. |
| R6 | Medium | Collision fixture was unsorted, so binary search never reached the colliding entry. | Accept. Use a sorted duplicate-fingerprint fixture that forces full-key comparison. | mutation green/red complete | Collision test returns `None`; removing the full-key comparison makes it return false owner `Some((0, 1))`. |
| R7 | Medium | Source guard covers only `product_task.c`; smoke QR open is outside that file. Smoke flavor has an independent always-on WDT feeder in `helloworld_task.c`, so the product busy flag does not apply. Session test only checked accessors. | Partially accept. Keep product guard scope explicit, add real FFI/rebind/Session signing evidence, and add Seed-vs-Session byte parity. Smoke call is covered by the independent feeder, not `g_sign_busy`. | targeted green | QR FFI cache assertion, Session rebind cache assertion, Seed-vs-Session signed-byte parity, and explicit smoke-feeder note. |
| R8 | Medium | QR trait entropy was dropped after cache build; LuckyFox plate entropy remained live across import cache build. | Accept. QR trait already fixed; LuckyFox now derives the session, drops the owned entropy, and only then calls the cache-building import helper. | targeted green | The import helper accepts an already-derived `Result<KeySession, _>` and cannot retain the plaintext entropy owner across cache construction. |
| R9 | High | Self-found during R1–R8 verification: `wallet_owns_destination` returned foreign immediately when `is_subaddress == false`, so a wallet-owned subaddress misflagged as ordinary was omitted from the cold map. | Accept and upgrade. Ownership is derived spend-public-key map membership; the request flag is only a classification hint. | red/green complete | A wallet-owned subaddress flagged both `true` and `false` is found; the pre-fix test failed at the new `false`-flag assertion. |
| R10 | High | Self-found during final noalloc verification: `Ed25519Scalar::zeroize` rebuilt a `SigningKey` through `from_keypair_bytes`; zeroized bytes fail validation and the boxed error allocated 32 bytes on every drop. | Accept. Drop the old key in place, then install a valid all-zero seed key; add a zeroize semantics regression. | red/green complete | `derive_key_images_zero_alloc` steady-state allocations fall from 8 to 0; root all-features and the new zeroize unit test pass. |
| R11 | High | Self-found during the first correct-worktree gate run: 16,384-byte `KEY_WS_MAX` pushed `_ebss` to `0x200860d4`, overlapping the fixed QR pool at `0x20084000`; ForgeBox link failed. | Accept. Right-size `KEY_WS_MAX` to 12,288 (measured workspace 11,047) and move the QR pool to `0x20086000`; update the linker assert. | link + downstream gates green | `_ebss = 0x200850d4`, 3,884 bytes below the QR pool; ForgeBox noalloc, keystore-surface, and SE-isolation checks pass. |
| R12 | High | Independent protocol review: the wire signer uses per-output `r_i·A_v` only for subaddress destinations when additional keys are active; the cold-map KI helper used `r_i` for every non-change output. A standard own output mixed with subaddresses therefore recomputed the wrong `hs/P`. | Accept. Put the additional-key selection predicate on `OutputDerivationPlan` and consume it in both paths. | red/green complete | New real-fixture shape with an external subaddress, a non-change own main-address output, and change signs and matches the independent receiver KI oracle; reverting the shared predicate makes it red. |
| R13 | Blocker | Independent quality review: ownership compared only spend public keys. A destination with a valid own spend pub but a replaced view pub was accepted even though wallet2 derives the output spend key from the ECDH derivation and would not credit it. | Accept. Validate main `view_pub == view_sec·G` and subaddress `view_pub == view_sec·sub_spend_pub` before ownership acceptance; reject malformed change before signing. | red/green complete | Main and subaddress view-key mismatch regressions fail closed; valid main/subaddress controls still pass. Removing either ownership or change precheck makes the named regression red. |
| R14 | High | Independent quality review: ECDH `shared`/`8Ra` and decompressed shared points were plain arrays/points; `OutputDerivationPlan.change_eight_ra` and `OutputDerivation.eight_ra` also left unzeroized copies. | Accept. Use `SecretBytes`/`Zeroizing` owners from creation and borrow the plan secret instead of copying it. | type-red + behavior green | Owner-field pins fail to compile against the old array fields; live-object Drop tests observe nonzero `8Ra` before Drop and all-zero storage after Drop. |

## Final dual-review remediation

The final read-only spec and quality reviews returned `REQUEST_CHANGES`. Findings were verified against production source before any fix.

| ID | Severity | Verified evidence | Disposition | Status | Acceptance |
|---|---|---|---|---|---|
| XMR-01 | High | pico2 `run_sign_xmr_job` still obtains `Mnemonic` and `Pico2Platform::sign` constructs `SignInput::Mnemonic`; the new Session branch is not on the production job path. | Accept. Store a cache-bearing `KeySession` in the pico2 console and make the real XMR job sign through `SignInput::Session`. | device check + direct-source harness green | Production job seam test observes Session + cache; pico2 BTC-only and XMR device-target checks pass. Package host tests remain blocked by the known `critical-section` baseline conflict. |
| XMR-02 | High | `calc_output_key_offset`, `derive_input_spend_key`, `derive_key_image_with_offset`, and `derive_input_from_source` keep ECDH points/offsets/scalars in plain temporaries; `tx_signer` clears `key_offset` only on the success path. | Accept. Add owner-returning variants, migrate production callers, and remove success-path-only cleanup. | targeted green | Owner-returning offset/hash/point-mul Drop tests pass; 19 subaddress tests, signer/parity and noalloc remain green. |
| XMR-03 / F-05 | Low | Design/plan/review status and LuckyFox historical frame numbers disagree. | Accept. Synchronize status and mark historical measurements consistently. | complete | Three documents cite R1–R14, all remediation rounds, and `final-gates-r23`; LuckyFox candidate is the archived 22,800 B; only clean firmware build/A-B remain pending. |
| F-01 | High | `AllPlusRetained` does not build `OutputDerivationPlan` and calls the KI helper with `None`, so change/additional-key shapes can emit map keys that differ from signed outputs. | Accept. Build/reuse the planner for both tails and validate every map key against the signed prefix; keep AllPlus KI semantics hs-only. | red/green complete | Keyed real-fixture regressions for single-subaddress+change and additional-key subaddress/change; pre-fix 2/2 red, post-fix 2/2 green. |
| F-02 | Medium | New KI helper still calls plain-returning `hash_to_scalar`; secret point multiplication returns plain byte slots before owner construction. | Accept. Use the zeroizing hash entry and an owner-returning secret point-multiplication API on secret paths. | targeted green | `mul_point_secret` and `hash_to_scalar_zeroizing` are used on secret paths; both owner Drop tests pass. |
| F-03 | Medium | Seed-vs-Session byte parity does not prove the cache is consumed; QR/rebind tests only prove cache presence. | Accept. Add a production-entry cache-consumption regression with a deliberate present-cache miss and a Seed control. | red/green complete | Session miss is final while Seed still finds the owned output; forcing cache propagation to `None` makes the test red (1 vs 0). |
| F-04 | Medium | QR FFI review tests still open with `KEY_SOURCE_SEED` and use a Mnemonic oracle although production now uses Session. | Accept. Move the real FFI test to Session and add a Seed/Session identity contrast. | targeted green | Session attempt identity is asserted; Seed/Session discriminant difference is pinned; qr_ffi 17/17 and keysource package tests pass. |
| F-06 | Low | ForgeBox allocator/FreeRTOS comments still name the old `0x20084000` QR pool window. | Accept. Update comments to the current `0x20086000..0x200EC800` layout. | complete | Comments match linker/pool definitions; no code change. |
| XMR-04 | High | BTC/ETH-only builds cannot construct `KeySession::from_mnemonic` because they do not enable Monero primitives; the console had already removed its Mnemonic fallback. | Accept. Keep a chain-neutral console session enum: cached `KeySession` on XMR builds, mnemonic indices on non-XMR builds. | device checks + runtime harness green | BTC-only runtime fallback test passes without XMR primitives; BTC/ETH/XMR console+bench device checks pass. |
| XMR-05 | High | `Pico2Platform::sign` and first-use cache build ran inside `CONSOLE.lock`, whose critical section spans the whole closure. | Accept. Move console state out of the lock during command/sign work; XMR job takes session ownership at start and restores it on Drop. | source pins + harness green | `Pico2Platform::sign` contains no `CONSOLE.lock`; command processing uses a short take/restore guard; 16/16 XMR job harness tests pass. |
| XMR-06 | Medium | XMR job re-read `CONSOLE.session` after awaits; bench `entropy` could replace the key mid-job. | Accept. Fix session ownership for the whole job and reject session mutation while `sign_pending`. | source pin green | `cmd_entropy` rejects replacement before assignment while `sign_pending`; the job owns one captured session until Drop. |
| XMR-07 | Low | Help/error still advertised 20/28-byte entropy although cached Session policy accepts only 16/32 bytes. | Accept. Update console help/error to the actual 16/32-byte cached-session policy. | complete | Help/error now state 16/32 bytes. |
| DOC-01 | Low | Final 55/55 evidence predates the LF normalization, so it was not bound to the then-current tree. | Accept. Re-run the final batch after the last source edit and update pointers only afterward. | complete | `final-gates-r23` is the latest completed 55/55 batch, with `FAILURES=0` and byte-identical generated-file restoration. |
| DOC-02 | Low | Docs said three legal tail combinations and unconditional no-cache byte equivalence; implementation has two legal combinations and R13 rejects malformed view keys. | Accept. Correct the docs to two legal + two mixed refusals and valid-key-pair-scoped equivalence. | complete | Design/plan/review wording matches `validate_tail_view` and R13. |
| F-07 | High | `mul_point_secret` and `calc_output_key_offset_owned` created plain EdwardsPoint products before wrapping compressed bytes. | Accept. Bind the product point in `Zeroizing<EdwardsPoint>` before cofactor/compression. | final gate green | Shared-point products are owner-bound before cofactor/compression; owner Drop regressions and the full 55/55 batch pass. |
| F-08 | High | `key_image_export::derive_candidate` converted the owned offset back to a plain `Scalar` and added it to a plain spend scalar. | Accept. Construct `Zeroizing<Scalar>` owners directly for offset/spend arithmetic. | targeted green | Candidate path constructs `Zeroizing<Scalar>` for both operands; wallet2 key-image target passes. |
| F-09 | Low | `lab`/`patched_fixture` were duplicated between the shared fixture and parity integration test. | Accept. Use one shared fixture implementation from both consumers. | targeted green | Parity integration test includes the shared fixture and delegates to its patcher; 7/7 parity tests pass. |
| F-10 | Low | pico2 key-source test only called the discriminant helper, not real review/prepare identity construction. | Accept. Exercise `review_and_prepare_input` and assert identity plus Seed/Session attempt-id contrast. | direct-source harness green | `reviewed_identity_uses_session_discriminant` walks the real capability path; 7/7 harness tests pass. |

## Final re-review remediation

The first final spec+quality re-review returned `REQUEST_CHANGES`. Findings were verified against production source before any fix.

| ID | Severity | Verified evidence | Disposition | Status | Acceptance |
|---|---|---|---|---|---|
| REV3-01 | High | Three production cofactor results were plain `EdwardsPoint` temporaries before compression. | Accept. Add one owner-returning cofactor/compression helper and route all secret-point sites through it. | red/green complete | `cofactor_compress` keeps the cofactor point in `Zeroizing`; removing that owner makes `cofactor_compress_keeps_the_point_owner_until_compression` red. |
| REV3-02 | Medium | Spend/view public-key derivation and view-tag/payment-id staging still created plain secret scalars or stack copies on the production XMR path. | Accept. Use `SecretScalar`/`Zeroizing` from creation and zeroize hash staging. | targeted green | `SecretScalar` derives spend/view pubs; `eight_ra` returns `SecretBytes`; view-tag/payment-id/stealth staging is `Zeroizing`; source-shape regression passes. |
| REV3-03 | Medium | pico2 kept a plain mnemonic/index copy alive across cache construction and logged raw mnemonic indices. | Accept. Consume mnemonic before cache build, store fallback indices in `Zeroizing`, and stop logging indices. | harness green | Cached path drops mnemonic before cache build; fallback indices zeroize on Drop; raw index log removed; BTC-only and all-chain harnesses pass. |
| REV3-04 | Medium | AllPlus tests compared only map pubkeys, so zero or true KIs could pass. | Accept. Independently compute `hs·Hp(P)` for each signed output and assert full `(P, KI)` entries. | red/green complete | Independent ECDH reproduces every stealth address and `(P, KI)`; zero-KI and owned-true-KI mutations each make both AllPlus tests red; restored 7/7 green. |
| REV3-05 | Low | F-10 attempt-id contrast used two fresh nonces, so it could pass without key-source binding. | Accept. Add an internal fixed-nonce prepare helper and use the same nonce in both arms. | harness green | Session/Seed attempt ids differ under nonce `0x5a5a_5a5a_1234_5678`; identity fields remain asserted. |
| REV3-06 | Low | Help/error claimed 16/32 for every bench subset while non-XMR mnemonic fallback accepts 20/24/28. | Accept. Select help/error by `CHAIN_XMR` and test all non-XMR mnemonic lengths. | harness + device green | XMR accepts only 16/32; non-XMR fallback round-trips 16/20/24/28/32; BTC/ETH/XMR device checks pass. |
| REV3-07 | Low | Plan cited 23,376 B instead of archived 22,800 B; review acceptance still cited r14. | Accept. Correct both pointers to the archived measurement and r17. | complete | Design/plan/review agree on 22,800 B and `final-gates-r23`. |

## Second final re-review remediation

The next read-only spec+quality re-review returned `REQUEST_CHANGES`. Findings were verified against production source before any fix.

| ID | Severity | Verified evidence | Disposition | Status | Acceptance |
|---|---|---|---|---|---|
| REV4-01 | Medium | `derive_output` and `calc_output_key_offset_owned` still inlined secret cofactor multiplication outside `cofactor_compress`. | Accept. Route both production sites through the owner helper and add a production-site source/mutation regression. | red/green complete | Both sites call `cofactor_compress`; reverting either call makes `production_cofactor_sites_use_the_owner_helper` red; restored test and targeted suites pass. |
| REV4-02 | High | Bench `[rx]` logging echoed entropy commands; parse failure left partial entropy bytes, and the command copy used a plain stack buffer. | Accept. Redact secret commands before logging, parse into `Zeroizing`, wipe command copies, and add no-secret-log/zeroize regressions. | source pins + device green | `entropy`/`xmrseed` log only `[redacted secret command]`; command copy, line storage, and entropy parse buffer zeroize; 19/19 XMR job harness tests and three-subset device checks pass. |
| REV4-03 | Medium | `Pico2Platform::finish` called `release_ur_session` inside `CONSOLE.lock`, including a 3 MiB workspace wipe. | Accept. Move decoder/workspace out under the short lock and wipe after unlocking. | source pin + device green | Lock body only takes decoder/workspace; drop and 3 MiB wipe happen after unlock; ordering regression passes. |
| REV4-04 | Low | DOC-01 still cited `final-gates-r17` after r19 became final. | Accept. Update the pointer to r19. | complete | DOC-01 now cites the completed post-REV7 batch `final-gates-r23`. |
| REV4-05 | Low | `rebind_rejects_non_seed_without_touching_slot` now rejects Mnemonic specifically, not every non-Seed input. | Accept. Rename the test to match its actual contract. | complete | Test is now `rebind_rejects_mnemonic_without_touching_slot`. |

## Third final re-review remediation

The next quality re-review returned `REQUEST_CHANGES` while the spec re-review was `APPROVED`. Findings were verified against production source before any fix.

| ID | Severity | Verified evidence | Disposition | Status | Acceptance |
|---|---|---|---|---|---|
| REV5-01 | High | Production export encrypt/decrypt, input-spend derivation, tx-builder amount encryption, and subaddress addition still created plain secret scalars/shared keys before owner construction. | Accept. Use `SecretScalar`/`Zeroizing`/`SecretBytes` from creation at all four sites and add owner-removal mutation regressions. | red/green complete | Export/decrypt view scalars, input-spend sum, and tx-builder shared keys are owner-bound; removing each owner makes `reviewed_secret_paths_build_owners_directly` red; restored 11/11 secret-scalar tests pass. |
| REV5-02 | Medium | Change amount mask, view-tag digest, and PID digest still used bare stack arrays on production paths. | Accept. Construct hash/mask results directly in `Zeroizing` and add removal mutation red. | red/green complete | Change amount hash/mask, view-tag/PID digests are `Zeroizing`; removing the change-mask owner makes `production_mask_and_digest_results_stay_in_owners` red; view-tag source regression passes. |
| REV5-03 | Medium | Finish ordering test checked presence but not `lock_end < drop(decoder) < wipe`, so reorderings could stay green. | Accept. Assert exact order and add wipe-before-lock / wipe-before-decoder-drop mutations. | red/green complete | Test asserts `lock_end < drop(decoder) < wipe`; both wipe-inside-lock and wipe-before-decoder-drop mutations turn it red; restored 19/19 harness passes. |

## Fourth final re-review remediation

The next spec+quality re-review returned `REQUEST_CHANGES`. Findings were verified against production source before any fix.

| ID | Severity | Verified evidence | Disposition | Status | Acceptance |
|---|---|---|---|---|---|
| REV6-01 | Medium | `derive_simplified_shared_key` created plain digest/byte temporaries before the caller wrapped the result. | Accept. Add an owner-returning helper, keep the plain wrapper test-only, and mutate the helper internals. | red/green complete | Production uses `derive_simplified_shared_key_owned`; digest and byte buffer are owner-bound; delayed-owner mutation is runtime-red and restored tests pass. |
| REV6-02 | High | Change `8Ra` was copied out of the plan with `expose()` and rewrapped; several hash owners were rewrapped from dereferenced temporaries. | Accept. Borrow the plan owner through `OutInfo`, and move hash owners with `SecretBytes::take`/direct owner use. | red/green complete | Change outputs borrow `plan.change_eight_ra` through `OutInfo::eight_ra`; hash owners move with `take` or direct use; plan-copy and both hash-rewrap mutations are runtime-red. |
| REV6-03 | Medium | Two REV5 mutations were compile-red, and source assertions allowed delayed plain bindings. | Accept. Strengthen assertions and rerun compilable owner-removal/delay mutations that reach runtime. | complete | Eight compilable REV6 mutations reached the named runtime assertion; logs contain no `error[E`; all files restored with matching SHA-256. |

## Fifth final re-review remediation

The next quality re-review returned `REQUEST_CHANGES` while the spec re-review was `APPROVED`. Findings were verified against test and production source before any fix.

| ID | Severity | Verified evidence | Disposition | Status | Acceptance |
|---|---|---|---|---|---|
| REV7-01 | Medium | Redaction source pin did not prove `if secret_command` controls the redacted branch; `if false` could stay green. | Accept. Assert the condition, redacted branch, and `else` normal echo; add an `if false` runtime-red mutation. | red/green complete | Test pins `if secret_command`, redacted body, and `else` echo; `if false` mutation is runtime-red and restored 19/19 harness passes. |
| REV7-02 | Medium | Line-wipe source pin required only one `fill(0)`, not stale/overflow/normal paths; persistent line storage was a plain array. | Accept. Store the line in `Zeroizing`, pin each path, and remove each wipe in separate mutations. | red/green complete | `ConsoleLine` has a const constructor and volatile Drop wipe; stale/overflow/normal wipes are individually pinned; all three removal mutations are runtime-red. |
| REV7-03 | Medium | Mnemonic Drop test read a `*const Zeroizing<[u16; 24]>` after `drop_in_place`, reading a dropped wrapper. | Accept. Capture the inner array pointer before drop and read only the array storage afterward. | complete | Test captures the inner array pointer, drops the wrapper, then reads only `[u16; 24]` storage; BTC-only and all-chain harnesses pass. |
| REV7-04 | Low | `limits/forgebox.toml` still described `0x20084000` as current and tier 8 as current maximum. | Accept. Mark the old address historical and remove the unmeasured current-maximum claim. | complete | Comment records `0x20084000` as historical, names current `0x20086000`, and makes no new maximum-tier claim. |

## Sixth final re-review remediation

The next spec+quality re-review returned `REQUEST_CHANGES`. Findings were verified against production and test source before any fix.

| ID | Severity | Verified evidence | Disposition | Status | Acceptance |
|---|---|---|---|---|---|
| REV8-01 | Medium | Session-replacement test accepted any `return;` between guard and assignment, including unrelated parse/construct returns. | Accept. Bind the assertion to the complete `if self.sign_pending { … return; }` block and mutate only the guard return. | complete | Guard-return deletion is runtime-red; restored XMR job harness passes 19/19. |
| REV8-02 | High | Change validation checked only view-key consistency, not spend-public-key ownership. | Accept. Require cache/exact-scan spend ownership for change at the production signing boundary while retaining the view guard. | complete | Foreign-spend/matching-view change is refused before signing for Seed and Session with no artifact; removing the ownership check is runtime-red. |
| REV8-03 | Medium | Amount mask became a plain `u64`; PID mask became a plain `[u8; 8]`. | Accept. XOR amount bytes inside owners and return PID mask as `Zeroizing<[u8; 8]>`; strengthen owner regressions. | complete | No plain mask binding remains; amount-mask regression mutation is runtime-red; secret-scalar suite passes 12/12. |
| REV8-04 | Medium | Overflow only marked the line and deferred wiping until newline/stale input. | Accept. Wipe immediately on overflow through the shared volatile cleanup path and add direct no-newline behavior coverage. | complete | `ConsoleLine` now owns append/wipe/drop; no-newline overflow behavior is directly tested; removing immediate wipe is runtime-red. |

## Seventh final re-review remediation

The next quality re-review returned `REQUEST_CHANGES`; the spec reviewer approved REV8 closure. The new findings were checked against production source and the local Monero oracle before fixing.

| ID | Severity | Verified evidence | Disposition | Status | Acceptance |
|---|---|---|---|---|---|
| FINAL-01 | High | Both new change guards ran even when wallet2 leaves `change_dts` at its zero default for a no-change sweep. | Accept. Gate change validation on a non-zero change amount, matching wallet2's actual-change rule; add stock-shape Seed/Session regressions. | complete | Stock no-change Seed/Session sign with non-zero output; removing either production ownership/view guard is runtime-red. |
| FINAL-02 | Medium | Guard pin accepted any `return;` inside the guard, including a conditional unrelated return. | Accept. Pin the exact unconditional guard statement sequence and mutate to a conditional return. | complete | Conditional-return mutation is runtime-red; restored harness remains 19/19. |
| FINAL-03 | Medium | Mask pin banned selected spellings but did not reject a plain dereference copy of the mask. | Accept. Pin owner-indexed XOR usage and forbid mask dereference copies; mutate both amount and PID paths. | complete | Amount and PID plain-copy mutations are runtime-red; restored owner suite remains 12/12. |
| FINAL-01-MULTITX-CHANGE | High | Cross-transaction change consistency still compared zero-default change entries, unlike wallet2/RPC which only compares non-zero change. | Accept. Compare only non-zero change address/flags; add mixed zero/non-zero acceptance and differing non-zero rejection regressions. | complete | Mixed zero/non-zero set validates; differing non-zero change remains rejected; removing the amount gate is runtime-red. |
| FINAL-04-ZERO-CHANGE-ALIAS | High | Zero-amount change still participated in signer/planner/business change classification by address alone, so a recipient aliasing the zero change address could be reviewed as recipient but signed with change ECDH. | Accept. Gate every change classification on `change_dts.amount > 0` and add production review→sign Seed/Session regression with independent receiver ECDH. | complete | External, owned-subaddress, and mixed additional-key aliases sign as recipients; planner/signer/business guard-removal mutations are runtime-red. |

## Mutation evidence

All mutations used `cp` backups plus SHA-256 and were restored with `cp`; the restored oracle test is green.

| Mutation | Named regression | Observed red |
|---|---|---|
| Emit zero KI | `business::sign::tests::output_key_image_oracle_covers_main_and_subaddress` | `main/subaddress receiver oracle`: all-zero actual vs expected non-zero KI. |
| Omit `m` from `x` | same | `true key image`: `InvariantViolation`. |
| Remove `x·G == P` guard | same | `x·G == P guard rejects a mismatched destination`: received `Ok((stealth, image))` instead of `InvariantViolation`. |
| Remove full spend-public-key comparison on cache hit | `chain::xmr::subaddress::cache_tests::cache_collision_requires_full_spend_pub_match` | false owner `Some((0, 1))` instead of `None`. |
| Revert per-output-key predicate to every non-change output | `wallet2_owned_additional_keys_standard_self_pay_uses_main_tx_key` | receiver oracle: derived spend key does not open the own main-address output. |
| Disable ownership view-key check | `chain::xmr::subaddress::wallet_ownership_tests::wallet_ownership_requires_matching_view_public_key` | foreign main view pub accepted as owned. |
| Disable change view-key precheck | `wallet2_owned_rejects_change_with_mismatched_view_key` | mismatched change view key signed instead of fail-closed. |
| Restore old plain-array `8Ra` fields | `output_plan_change_eight_ra_is_owned_and_drop_zeroizes` / `output_derivation_eight_ra_is_owned_and_drop_zeroizes` | compile red: expected `SecretBytes<32>`, found `[u8; 32]`. |
| Remove `Zeroizing` around the cofactor point | `types::secret_scalar::tests::cofactor_compress_keeps_the_point_owner_until_compression` | source-shape assertion red. |
| Emit zero KI for every AllPlus output | `allplus_single_subaddress_map_matches_signed_outputs` / `allplus_additional_subaddress_map_matches_signed_outputs` | both red at output 0: actual all-zero KI vs independent non-zero KI. |
| Use true receiver KI for owned AllPlus outputs | same two AllPlus tests | both red at the owned change output: true KI differs from hs-only KI. |
| Revert `derive_output` to inline cofactor | `types::secret_scalar::tests::production_cofactor_sites_use_the_owner_helper` | source-shape assertion red. |
| Revert `calc_output_key_offset_owned` to inline cofactor | same | source-shape assertion red. |
| Remove export view-scalar owner | `types::secret_scalar::tests::reviewed_secret_paths_build_owners_directly` | source-shape assertion red. |
| Remove decrypt view-scalar owner | same | source-shape assertion red. |
| Remove input-spend sum owner | same | source-shape assertion red. |
| Return tx-builder shared key through plain `hash_to_scalar` | same | source-shape assertion red. |
| Remove change amount-mask owner | `types::secret_scalar::tests::production_mask_and_digest_results_stay_in_owners` | source-shape assertion red. |
| Move workspace wipe inside `CONSOLE.lock` | `production_finish_wipes_workspace_outside_the_console_lock` | exact-order assertion red. |
| Wipe workspace before dropping decoder | same | exact-order assertion red. |
| Delay export/decrypt view-scalar owner behind a plain binding | `types::secret_scalar::tests::reviewed_secret_paths_build_owners_directly` | runtime assertion red; no compile error. |
| Delay input-spend sum owner | same | runtime assertion red; no compile error. |
| Delay tx-builder shared-key owner | same | runtime assertion red; no compile error. |
| Delay simplified-key digest/byte owners | same | runtime assertion red; no compile error. |
| Copy planned `8Ra` with `expose()` and rewrap | `types::secret_scalar::tests::planned_eight_ra_is_borrowed_not_copied` | runtime assertion red; no compile error. |
| Rewrap hash owner from `*hashed` | `types::secret_scalar::tests::production_mask_and_digest_results_stay_in_owners` | runtime assertion red; no compile error. |
| Rewrap business hash owner | `types::secret_scalar::tests::planned_eight_ra_is_borrowed_not_copied` | runtime assertion red; no compile error. |
| Change redaction condition to `if false` | `production_console_redacts_secret_command_logs` | runtime assertion red; no compile error. |
| Remove stale-line wipe | `production_console_zeroizes_command_and_entropy_buffers` | runtime assertion red; no compile error. |
| Remove overflow-line wipe | same | runtime assertion red; no compile error. |
| Remove normal-line wipe | same | runtime assertion red; no compile error. |
| Delete only the `sign_pending` guard return | `production_console_rejects_session_replacement_during_sign` | `guard_body.contains("return;")` runtime assertion red; no compile error. |
| Remove change spend-public-key ownership check | `wallet2_owned_rejects_foreign_change_spend_with_matching_view` | expected `InvariantViolation`, received `KeyImageRecordMissing`; runtime red; no compile error. |
| Reintroduce plain `u64` amount mask | `types::secret_scalar::tests::production_mask_and_digest_results_stay_in_owners` | `!derive.contains("u64::from_le_bytes")` runtime assertion red; no compile error. |
| Remove immediate overflow wipe | `console_session::tests::overflow_wipes_line_immediately_without_newline` | buffer remained non-zero; runtime red; no compile error. |
| Replace guard return with `if self.session.is_none() { return; }` | `production_console_rejects_session_replacement_during_sign` | exact guard-line assertion red; no compile error. |
| Add `let plain_mask = *mask8` and consume it | `types::secret_scalar::tests::production_mask_and_digest_results_stay_in_owners` | owner-indexed amount XOR assertion red; no compile error. |
| Add `let plain_pid_mask = *xor` and consume it | same | owner-indexed PID XOR assertion red; no compile error. |
| Remove business change-ownership amount gate | `wallet2_owned_accepts_stock_no_change_sweep` | `InvariantViolation`; runtime red; no compile error. |
| Remove signer change-view amount gate | same | `InvariantViolation`; runtime red; no compile error. |
| Remove cross-transaction non-zero-change gate | `txset_change_consistency_ignores_zero_default` | mixed zero/non-zero set rejected; runtime red; no compile error. |
| Remove planner zero-change classification gate | `zero_change_alias_is_signed_as_recipient` | independent ECDH assertion red; no compile error. |
| Remove signer zero-change classification gate | same | independent ECDH assertion red; no compile error. |
| Remove business KI zero-change classification gate | `zero_change_mixed_alias_uses_recipient_ecdh_and_true_ki` | `InvariantViolation`; runtime red; no compile error. |

## Evidence logs

Directory: `/home/komo/works/shlosilo-acceptance/rng-contract-126-20261217/phase2/closeout/forgebox-perf/`

- R1/R2: `probe-cake.log`, `review-r1-*`, `review-r2-*`, `tests/xmr_wallet2_owned_ecdh_parity.rs` results.
- R3: `review-r3-red-3.log`, `review-r3-green.log`.
- R4: `review-r4-red.log`, `review-r4-green.log`, `review-pico2-identity-red-2.log`, `review-pico2-identity-green.log` (direct-source harness; package tests remain subject to the known `critical-section` baseline conflict).
- R5: `review-r5-zeroization-green-3.log` (17 subaddress + 1 Keystone KAT + 3 wallet2/parity tests).
- R6: `review-r6-collision-mutation-red-2.log`, `review-r5-r6-green-2.log`.
- R7: `review-r7-parity-green.log`, `review-r3-green.log`, QR FFI cache regression.
- R8: `review-r8-luckyfox-green.log`.
- R9: `review-ownership-flag-red.log`, `review-ownership-flag-green.log`.
- R10: `review-noalloc-alloc32-before-derive-gdb.log`, `review-noalloc-zeroize-fix-green.log`, `review-ed25519-zeroize-unit-green-2.log`, `review-root-all-features-3.log`.
- R11: `gates-worktree/g_forgebox.log` (failed 16 KiB layout), `review-forgebox-link-after-pool-move.log`, `review-forgebox-noalloc-green.log`, `review-forgebox-keystore-surface-green.log`, `review-forgebox-se-isolation-green.log`.
- R12: `review-r12-r14-r12-parity.log`, `review-r12-mutation-red.log`, `review-r12-mutation-restored-green.log`.
- R13: `review-r13-subaddress-suite-green-2.log`, `review-r13-sign-reject-green-2.log`, `review-r13-mutation-ownership-red.log`, `review-r13-mutation-signer-red.log`, and both `review-r13-mutation-*-restored-green.log` logs.
- R14: `review-r14-owner-red.log` (old array fields fail the owner pins), `review-r14-owner-green.log`, `review-r12-r14-r14-owners.log`.
- R12–R14 combined targeted batch: `review-r12-r14-targeted.sh` and `review-r12-r14-*.log` (5 parity + 18 subaddress + 2 owner + 1 noalloc, all green).
- Final dual-review remediation: `review-f01-allplus-red.log`, `review-f01-allplus-green.log`, `review-f03-cache-consumption-mutation-red.log`, `review-f03-cache-consumption-green.log`, `review-f04-qr-ffi-session-green.log`, `review-xmr01-pico2-btc-check.log`, `review-xmr01-pico2-xmr-check.log`, `review-xmr01-pico2-session-harness-green.log`, and `review-post-dual-*.log`.
- Second-round remediation: `review-r16-console-session-btc.log` (BTC-only fallback runtime), `review-r16-pico2-harness.log` (7/7), `review-r16-xmr-job-harness.log` (16/16), `review-r16-pico2-{btc,eth,xmr}-check.log` (all RC=0), `review-r16-parity.log` (7/7), `review-r16-cache-consumption.log`, `review-r16-keyimages.log`, and `review-r16-subaddr-roundtrip.log`.
- Clippy remediation after the first final batch: `review-r17-pico2-clippy.log`, `review-r17-clippy.log`, `review-r17-console-session-btc.log`, `review-r17-pico2-harness.log`, `review-r17-xmr-job-harness.log`, and `review-r17-pico2-{btc,eth,xmr}-check.log` (all RC=0).
- REV3 targeted verification: `review-r19-secret-scalar.log` (8/8), `review-r19-view-tag.log` (7/7), `review-r19-console-session-btc.log`, `review-r19-pico2-harness.log`, `review-r19-xmr-job-harness.log`, `review-r19-pico2-clippy.log`, `review-r19-clippy.log`, `review-r19-pico2-{btc,eth,xmr}-check.log`, `review-r19-root-check.log`, `review-r19-cache-consumption.log`, `review-r19-keyimages.log`, `review-r19-subaddr-roundtrip.log`, and `review-r19-golden-recognition.log` (all RC=0).
- REV3 mutation evidence: `review-r18-allplus-zero-ki-red.log`, `review-r18-allplus-true-ki-red.log`, `review-r18-parity-restored-green.log` (7/7), `review-r19-cofactor-owner-red.log`, and `review-r19-cofactor-owner-green.log`.
- REV4 targeted verification: `review-r21-secret-scalar.log`, `review-r21-xmr-job-harness.log` (19/19), `review-r21-pico2-clippy.log`, `review-r21-clippy.log`, `review-r21-pico2-{btc,eth,xmr}-check.log`, `review-r21-root-check.log`, `review-r21-parity.log` (7/7), `review-r21-cache-consumption.log`, `review-r21-keyimages.log`, `review-r21-subaddr-roundtrip.log`, and `review-r21-golden-recognition.log` (all RC=0).
- REV4 mutation evidence: `review-r21-cofactor-signer-red.log`, `review-r21-cofactor-subaddress-red.log`, and `review-r21-cofactor-sites-green.log`.
- REV5 targeted verification: `review-r22-secret-scalar.log` (11/11), `review-r22-view-tag.log` (7/7), `review-r22-xmr-job-harness.log` (19/19), `review-r22-parity.log` (7/7), `review-r22-keyimages.log`, `review-r22-cache-consumption.log`, `review-r22-golden-recognition.log`, `review-r22-pico2-clippy.log`, `review-r22-clippy.log`, and `review-r22-pico2-{btc,eth,xmr}-check.log` (all RC=0).
- REV5 mutation evidence: `review-r22-export-view-owner-red.log`, `review-r22-decrypt-view-owner-red.log`, `review-r22-input-spend-sum-owner-red.log`, `review-r22-builder-shared-key-owner-red.log`, `review-r22-change-mask-owner-red.log`, `review-r22-finish-wipe-inside-lock-red.log`, and `review-r22-finish-wipe-before-decoder-drop-red.log`; all files restored with matching SHA-256.
- REV6 targeted verification: `review-r23-secret-scalar.log` (12/12), `review-r23-view-tag.log` (7/7), `review-r23-parity.log` (7/7), `review-r23-keyimages.log`, `review-r23-cache-consumption.log`, `review-r23-golden-recognition.log`, `review-r23-xmr-job-harness.log` (19/19), `review-r23-pico2-clippy.log`, `review-r23-clippy.log`, and `review-r23-pico2-{btc,eth,xmr}-check.log` (all RC=0).
- REV6 mutation evidence: `review-r23-export-delayed-view-owner-red.log`, `review-r23-decrypt-delayed-view-owner-red.log`, `review-r23-input-spend-delayed-sum-owner-red.log`, `review-r23-builder-delayed-shared-key-owner-red.log`, `review-r23-simplified-delayed-owner-red.log`, `review-r23-planned-eight-ra-copy-red.log`, `review-r23-hash-owner-rewrap-red.log`, and `review-r23-business-hash-owner-rewrap-red.log`; all are runtime assertion red with no compile errors and matching SHA-256 restore.
- REV7 targeted verification: `review-r24-console-session-btc.log`, `review-r24-pico2-harness.log`, `review-r24-xmr-job-harness.log` (19/19), `review-r24-pico2-clippy.log`, and `review-r24-clippy.log` (all RC=0).
- REV7 mutation evidence: `review-r24-redaction-if-false-red.log`, `review-r24-stale-wipe-removed-red.log`, `review-r24-overflow-wipe-removed-red.log`, and `review-r24-normal-wipe-removed-red.log`; all are runtime assertion red with no compile errors and matching SHA-256 restore.
- REV8 targeted verification: `review-r25-parity.log` (8/8), `review-r25-secret-scalar.log` (12/12), `review-r25-console-session-btc.log` (5/5), `review-r25-pico2-harness.log` (10/10), `review-r25-xmr-job-harness.log` (19/19), `review-r25-pico2-clippy.log`, `review-r25-clippy.log`, and `review-r25-pico2-{btc,eth,xmr}-check.log` (all RC=0).
- REV8 mutation evidence: `review-r25-mutation-guard-red.log`, `review-r25-mutation-ownership-red.log`, `review-r25-mutation-mask-red.log`, and `review-r25-mutation-overflow-red.log`; all are runtime assertion red with no compile errors and matching SHA-256 restore.
- FINAL targeted verification: `review-r26-parity.log` (9/9), `review-r26-secret-scalar.log` (12/12), `review-r26-console-session-btc.log` (5/5), `review-r26-xmr-job-harness.log` (19/19), `review-r26-pico2-clippy.log`, `review-r26-clippy.log`, and `review-r26-pico2-{btc,eth,xmr}-check.log` (all RC=0).
- FINAL mutation evidence: `review-r26-mutation-guard-conditional-red.log`, `review-r26-mutation-amount-copy-red.log`, `review-r26-mutation-pid-copy-red.log`, `review-r26-mutation-nochange-business-red.log`, and `review-r26-mutation-nochange-signer-red.log`; all are runtime assertion red with no compile errors and matching SHA-256 restore.
- FINAL multi-tx change evidence: `review-r27-multitx-red.log` (mixed zero/non-zero failed before fix), `review-r27-multitx-green.log` (2/2 after fix), and `review-r27-mutation-multitx-red.log` (removing the non-zero gate is runtime-red with matching SHA-256 restore).
- FINAL zero-change alias evidence: `review-r28-alias-red.log` (original external alias failed independent ECDH), `review-r28-alias-green.log` (3/3 after fix), and `review-r28-mutation-{planner,signer,business}-alias-red.log` (all runtime-red with matching SHA-256 restore). The mixed fixture uses a valid standard `view_pub = view·G`; an earlier fixture incorrectly used subaddress `view·spend_pub` for the standard recipient and was discarded as a fixture bug.
- FINAL-04 targeted verification: `review-r28-parity.log` (12/12), `review-r28-secret-scalar.log` (12/12), `review-r28-xmr-job-harness.log` (19/19), and `review-r28-clippy.log` (RC=0).
- FINAL root-cause control: `review-r26-mutation-nochange-semantic-red.log` is **green**. Removing only the semantic-validator amount gate does not reproduce the rejection; the zero default decompresses and validates. This proves the blocking sites were the business ownership guard and signer view guard, not the semantic validator. The semantic gate remains as wallet2-aligned hardening, not as the claimed root cause.
- Final root all-features: `final-gates-r28/g_testall.log` (RC=0).
- Final dirty-tree gate batch: `final-gates-r28/summary.raw.log` and `final-gates-r28/summary.parsed.json` (55 expected steps, 55 actual, no missing/unexpected/duplicate/nonzero). `final-gates-r28/generated-restore-worktree.log` independently proves every protected generated file matches its pre-batch backup. Final verdict: `final-gates-r28/verify-summary.log` (`FAILURES=0`).
- Previous final batch: `final-gates-r27/summary.parsed.json`; **historical: 55/55, predates FINAL-04-ZERO-CHANGE-ALIAS.**
- Previous final batch: `final-gates-r26/summary.parsed.json`; **historical: 55/55, predates FINAL-01-MULTITX-CHANGE.**
- Previous final batch: `final-gates-r25/summary.parsed.json`; **historical: 55/55, predates FINAL-01..03.**
- Previous final batch: `final-gates-r23/summary.parsed.json`; **historical: 55/55, predates REV7 and REV8.**
- Previous final batch: `final-gates-r24/summary.parsed.json`; **historical/red: the old cache-consumption test expected a zero map after an empty-cache sign; the new exact change-ownership guard correctly fails closed. Updated the test to require rejection with zero output; `review-r25-cache-consumption.log` and `review-r25-chainaxes.log` are green.**
- Previous final batch: `final-gates-r18/summary.parsed.json`; **historical/red: FIXTURES flagged the then-untracked self-referencing source, and LOCKS flagged the temporary zeroize dependency change. Fixed by tracking the source and re-exporting `Zeroizing` from core; Cargo.lock is unchanged.**
- Earlier final batch: `final-gates-r17/summary.parsed.json`; **historical: predates REV3.**
- Earlier 55/55 batch: `final-gates-r14/summary.raw.log` and `final-gates-r14/summary.parsed.json`; **historical: this batch predates the final dual-review remediation.**
- Earlier 55/55 batch: `gates-worktree-summary-3.log` and `gates-worktree-summary-3.parsed.json`; raw logs in `gates-worktree-3/`. **Historical: this batch predates R12–R14.**
- No-default all-targets: `review-no-default-all-targets-green.log`. Strict no-default clippy remains baseline-blocked by pre-existing no-chain lints in `forms/business/sign.rs`; the normal full gate clippy step is green.
- True-KI mutations: `review-zero-ki-mutation-red.log`, `review-omit-m-mutation-red.log`, `review-remove-xg-guard-mutation-red.log`, `review-mutations-restored-green.log`.

## Final approval

- Final read-only spec re-review: **APPROVED**; all REV8 and FINAL findings closed, no frozen-spec drift.
- Final read-only quality/security re-review: **APPROVED**; no open findings.
- Gate identity: dirty-tree `final-gates-r28` at HEAD `f2fb903da766b46a1b7a6cbe2a242003d1472cde`, 55/55, `FAILURES=0`; only this ledger changed after the batch.
- Delivery scope: branch-only push of `fix/xmr-subaddress-ownership-o1`; no merge into `main`. Clean firmware build and same-firmware device A/B remain separate follow-up evidence.

## Notes

- `AllPlusRetained` intentionally keeps the legacy `hs·Hp(P)` shape; it is not a wallet2 cold-map input and is outside R1’s true-KI invariant.
- The historical ~20 s attribution remains unproven; this review does not revive the withdrawn ordinary-address narrative.
- The LuckyFox static-frame measurement in the design document predates the R8 ownership refactor and must be re-measured on the final candidate before it is cited as current evidence.
- `scripts/gates_run.sh` hardcodes `cd ~/works/shlosilo-poc4`. Worktree verification uses a copied script with only that `cd` changed to the worktree path; the copy and its diff are archived with the evidence.
