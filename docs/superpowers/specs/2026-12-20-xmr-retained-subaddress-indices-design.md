# Retained exact subaddress indices replace the full-window cache

**Date:** 2026-12-20
**Status:** Implemented through `641625d3`; final integrated spec/quality reviews approved. Full gate batch green; clean delivery builds and operator-gated hardware A/B pending.
**Supersedes:** `2026-12-20-xmr-subaddress-cache-design.md` and its full-window cache production wiring. The true-key-image, exact ownership, zero-change and secret-owner fixes remain in force.

## Decision

Retain the exact `(major, minor)` already present in every parsed `xmr-output` transfer detail in `WalletKiRecord`. At signing time, resolve wallet-owned new outputs by directly deriving only the retained candidates and comparing the complete destination key pair. Remove the production `9 × 201` session cache and every key-open cache build.

The wallet2 output export carries the exact indices (`wallet2.cpp:14118-14119`), and `forms/chain/xmr/output_export.rs` already parses them. Pairing currently drops them while forming `WalletKiRecord`; the signed request's `subaddr_indices` describes selected inputs and is not a substitute for output indices. Trezor's host protocol likewise supplies explicit output subaddress indices and derives them directly; Cupcake delegates persisted key images to wallet2.

## Wire and retention contract

1. Append `subaddress_major: u32` and `subaddress_minor: u32` to the `repr(C)` `WalletKiRecord`, after `out_pub`. The layout grows from 76 to 84 bytes; bump the C ABI from `v0.9.0` to `v0.10.0` because the public retention struct changes.
2. Pairing copies `ExportedTransferDetail.major/minor` into the matching record in the same parse pass. Every constructor must set the fields explicitly from its real provenance. A missing record means no retained index; there is no sentinel value in a present record.
3. `ki_store_merge` copies whole records unchanged. Fingerprint filtering remains authoritative: records from another wallet are not candidates.
4. The main address is `(0,0)` and remains recognizable by its exact main spend/view key pair. A subaddress candidate is accepted only after deriving its spend public key, comparing all 32 bytes, and validating `view_pub == view_sec · sub_spend_pub`.
5. For `Wallet2Owned`, if at least one fingerprint-matching retained record exists, resolve only against those exact indices. A retained-index miss is final and does not trigger the 1,809-derivation scan. If no fingerprint-matching record exists, preserve the legacy exact-scan fallback for direct Seed/Mnemonic and uninitialized callers.
6. The non-zero change guard uses the same resolver as new-output ownership. Zero-change/sweep behavior is unchanged.
7. `AllPlusRetained` keeps its existing hs-only key-image contract and does not consult retained ownership indices.

## Security invariants

- I1: A retained index is a candidate, never ownership evidence. Full spend-public-key and view-key validation is mandatory.
- I2: Foreign-wallet records cannot influence ownership or change acceptance.
- I3: A present retained-record set never falls back to the full-window scan on a miss.
- I4: No-record callers retain the previous exact-scan behavior.
- I5: True `Wallet2Owned` KIs remain `(spend_sec + m + hs)·Hp(P)` after `x·G == P`; `AllPlusRetained` remains hs-only.
- I6: Pairing response order and `transfer_idx = offset + i` remain unchanged; only the two exact index fields are added.
- I7: No heap, global state, RNG change, or signing-wire change is introduced.
- I8: Production session/key-open paths perform no subaddress table construction.

## Carrier and memory impact

`KeySession` loses the 10,856-byte cache plus `Option` overhead. The added two `u32` fields grow each retention slot by 8 bytes. ForgeBox's cache-only workspace growth and QR-pool relocation must be reverted only after the runtime query and linker windows are measured on the final candidate. LuckyFox/pico2 key-open returns to session derivation without a long cache-build phase; retain their entropy-drop ordering and production `SignInput::Session` routing.

## Required evidence

- Pairing tests with non-zero, multi-record `(major,minor)` values prove exact propagation and unchanged response bytes/order.
- Business review→sign tests cover retained main/subaddress ownership, retained miss with Seed control, no-record exact scan, foreign fingerprint, malformed view pair, non-zero change and zero-change sweep.
- Existing true-KI, ECDH, owner/Drop, RNG and noalloc regressions remain green.
- `repr(C)` mirror/offset pins, cbindgen header/surface/keep gates, ABI-version source/header pins and C syntax probe pass.
- Root all-features, no-default all-targets, strict clippy, no-panic scan, device-target checks and the complete final gate batch pass.
- Final spec and quality reviews bind the final diff and evidence identity. Firmware A/B is same-request baseline versus final retained-index candidate; the earlier cache A/B is historical only.

## Non-goals

- No wallet2/Cake/upstream protocol change.
- No persistent index store or lookahead cache.
- No change to positional `key_images`, retained-transfer semantics, tail classification, signed transaction bytes, or entropy derivation.
- No merge to main without the user's later integration decision.