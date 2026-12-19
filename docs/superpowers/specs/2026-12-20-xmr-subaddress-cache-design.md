# XMR subaddress ownership cache and true key-image repair

**Date:** 2026-12-20  
**Status:** Approved for implementation  
**Supersedes:** the uncommitted `AllOutputs` prototype; the frozen I12 positional contract remains `WalletIndexedFull + Wallet2Owned`.

## Problem

ForgeBox production `1845012` signed in 44,665 ms. Diagnostic `51fc4d2` measured 46,258 ms, with transaction phase 6 at 31,300 ms. The indexed path calls `wallet_owns_destination()` for every subaddress destination and scans 1,809 candidate derivations.

The user reports that historical ~20 s tests also used 8-prefixed subaddresses. The claim that historical tests used main addresses was withdrawn. The scan is a proven current cost; the historical delta remains unproven until same-firmware A/B.

An independent review also found that the existing `tx_key_images` recomputation is not a real Monero key image: it computes `hs·Hp(P)` instead of `(spend_sec + m + hs)·Hp(P)`. wallet2 blindly imports supplied cold-map entries and may mark them known in watch-only/background/multisig scans, so this is a correctness blocker.

## Decision

Build the exact 1,809-entry subaddress ownership table once during key import/unlock, keep it with the live `KeySession`, and use O(log n) lookup during signing. Preserve exact wallet2 ownership semantics and emit only wallet-owned outputs with true key images.

The `AllOutputs` prototype is rejected. External outputs do not carry a recipient spend secret, and owned subaddress outputs require their `(major, minor)` index; an all-output map cannot be made correct without ownership evidence.

## Cache representation

`MoneroSubaddressCache` is a data-only type in `forms/types` so `KeySession` does not depend on the chain layer.

- `SUBADDRESS_CACHE_ENTRIES = 9 * 201 = 1809`.
- `hashes: [u32; 1809]`: first four bytes of `keccak256(subaddress_spend_pub)`, sorted ascending.
- `indices: [u16; 1809]`: packed cache index, `major = index / 201`, `minor = index % 201`.
- Size: `1809 * (4 + 2) = 10,854 bytes`, plus `Option`/alignment overhead in `KeySession`.
- The hash is only a filter. Every hit recomputes the candidate spend public key with `derive_subaddress_spend_pub` and compares all 32 bytes before returning ownership. A collision can cost one extra derivation; it cannot create a false positive.
- Cache construction derives all 1,809 spend public keys in index order, hashes them, then insertion-sorts the parallel arrays. No heap, no global state.
- The cache covers exactly the existing lookahead window. A miss means foreign; no fallback scan is needed when the cache is present.
- `KeySession` zeroizes the cache on drop. The cache contains public data, but keeping one cleanup owner avoids a second unmanaged copy.

## Ownership API

`forms/chain/xmr/subaddress.rs` owns all derivation and lookup logic:

- `build_subaddress_cache(session: &mut KeySession) -> Result<()>` populates the session cache.
- `destination_subaddress_index(cache: Option<&MoneroSubaddressCache>, main_spend_pub, main_view_sec, dest) -> Option<(u32, u32)>` returns `(0,0)` for the main address, a cache/fallback hit for a subaddress, or `None`.
- `wallet_owns_destination` remains a boolean wrapper for existing callers/tests.
- With `cache == None`, lookup performs the existing exact scan. This preserves direct `Seed`/`Mnemonic` API behavior.

## Signing input and production wiring

Add `SignInput::Session(&KeySession)` alongside `Seed` and `Mnemonic`.

- `resolve_seed` borrows `session.seed()` for the new variant.
- The XMR sign path borrows `session.subaddress_cache()` and passes it to key-image recomputation.
- Production C and Rust session callers use `SignInput::Session`; direct seed/mnemonic callers keep the exact-scan fallback.
- No C ABI function signature changes. `KeySession` remains opaque in `shlosilo.h`; `shlosilo_keysource_*_ws_len()` grows through the existing runtime query.
- `flux/keysource` builds the cache after QR/SE entropy derivation and before publishing the live session.
- LuckyFox builds the cache when a product session is imported.

## True key-image formula

For each wallet-owned destination:

1. Recompute the signer's exact ECDH point using the shared `transaction_pub_key`, `recipient_ecdh_bytes`, and `change_ecdh_bytes` helpers.
2. Derive `hs = Hs(8Ra || varint(i))`.
3. Look up `(major, minor)`; derive `m = Hs("SubAddr" || 0x00 || view_sec || major || minor)` for non-main addresses.
4. Form the one-time spend secret `x = spend_sec + m + hs` through `SecretScalar` owners.
5. Verify `x·G == stealth_address` before emitting the key image.
6. Emit `KI = x·Hp(stealth_address)`.

External destinations remain excluded from `Wallet2Owned`. Capacity remains bounded by the number of new destinations.

## Carrier impact

- ForgeBox `KEY_WS_MAX` rises from 4096 to 16384. The runtime query remains authoritative and the existing capacity guard stays in place.
- ForgeBox key-open calls set `g_sign_busy` around the long cache build and clear it on every exit, so the existing WDT guard feeds the board. The sign path's busy semantics are unchanged.
- LuckyFox `Option<KeySession>` grows by about 11 KB on the product-loop stack. The Linux stack budget must be measured; if it is not acceptable, move the session to carrier-owned storage without changing the forms contract.
- No new heap allocation is introduced in forms or keysource.

## Tests and gates

1. Cache KAT: known main/subaddress indices, exact window corners `(0,0)`, `(0,200)`, `(8,200)`, and outside-window rejection.
2. Hash-collision test: force two entries to the same fingerprint and prove full-key verification prevents false ownership.
3. Cache-miss test with a present cache performs no scan and returns foreign.
4. Fallback test with no cache matches the legacy exact scan.
5. True KI oracle: independently derive `x = spend + m + hs` and compare map KIs for main-address change and wallet-owned subaddress change.
6. Mutation evidence: zero KI, ignore `m`, ignore cache index, and skip `x·G == P` must each turn a named test red.
7. Legacy indexed tail classification is keyed by positional policy, not equality with `TailView::CAKE`; all three legal tail combinations are covered.
8. ECDH secret intermediates use `Zeroizing`/`SecretBytes` owners.
9. Root all-features, no-default all-targets, strict clippy, thumbv7em no_std, layout/memory reports, and full gates remain mandatory.
10. ForgeBox A/B records import time, sign time, output hash, and on-screen artifact identity. The historical ~20 s attribution stays unproven unless the A/B supports it.

## Non-goals

- No upstream wallet2/Cake protocol change.
- No all-output cold-map placeholders.
- No persistent flash cache; the cache lives only for the current key session.
- No change to the positional `key_images` gap policy or retained-transfer semantics.
