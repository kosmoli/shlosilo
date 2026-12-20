# XMR subaddress ownership cache and true key-image repair

**Date:** 2026-12-20  
**Status:** Superseded by `2026-12-20-xmr-retained-subaddress-indices-design.md`; the production full-window cache was retired in `4a4fbc15`. Retained as historical design/evidence only.
**Supersedes:** the uncommitted `AllOutputs` prototype; the frozen I12 positional contract remains `WalletIndexedFull + Wallet2Owned`.

## Problem

ForgeBox production `1845012` signed in 44,665 ms. Diagnostic `51fc4d2` measured 46,258 ms, with transaction phase 6 at 31,300 ms. The indexed path calls `wallet_owns_destination()` for every subaddress destination and scans 1,809 candidate derivations.

The user reports that historical ~20 s tests also used 8-prefixed subaddresses. The claim that historical tests used main addresses was withdrawn. The scan is a proven current cost; the historical delta remains unproven until same-firmware A/B.

An independent review also found that the existing `tx_key_images` recomputation is not a real Monero key image: it computes `hs·Hp(P)` instead of `(spend_sec + m + hs)·Hp(P)`. wallet2 blindly imports supplied cold-map entries and may mark them known in watch-only/background/multisig scans, so this is a correctness blocker.

## Decision

Build the exact 1,809-entry subaddress ownership table once during key import/unlock, keep it with the live `KeySession`, and use O(log n) lookup during signing. Preserve exact wallet2 ownership semantics and emit only wallet-owned outputs with true key images. Ownership is derived spend-public-key map membership; `is_subaddress` is only a request classification hint and must never suppress an exact match.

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
- `calc_subaddress_m` returns `Zeroizing<[u8; 32]>`; callers borrow or own secret scalars and byte buffers from creation rather than leaving bare named copies on the stack.
- Ownership validates the address key pair before accepting a spend-public-key match: main addresses require `view_pub == view_sec·G`; subaddresses require `view_pub == view_sec·sub_spend_pub`. The signer applies the same check to change before signing. Change must additionally pass exact spend-public-key ownership at the business signing boundary (cache lookup for `SignInput::Session`, exact scan for `SignInput::Seed`); a matching view key alone is insufficient. `change_dts.amount == 0` is wallet2's no-change/sweep default and must skip change curve/text/view/ownership guards. Cross-transaction change consistency compares only non-zero change entries; zero-default no-change transactions do not participate.

## Signing input and production wiring

Add `SignInput::Session(&KeySession)` alongside `Seed` and `Mnemonic`.

- `resolve_seed` borrows `session.seed()` for the new variant.
- The XMR sign path borrows `session.subaddress_cache()` and passes it to key-image recomputation.
- Production C and Rust session callers use `SignInput::Session`; direct seed/mnemonic callers keep the exact-scan fallback.
- No C ABI function signature changes. `KeySession` remains opaque in `shlosilo.h`; `shlosilo_keysource_*_ws_len()` grows through the existing runtime query.
- `flux/keysource` builds the cache after QR/SE entropy derivation and before publishing the live session. The direct QR FFI entry does the same; staged entropy is dropped before cache construction.
- LuckyFox derives the session, drops the owned plate entropy, and only then builds the cache before publishing the new session. An identical live seed is detected before any cache rebuild.
- Capability rebinding preserves `SignInput::Session` and its cache; it never downgrades a session review to `SignInput::Seed`.

## True key-image formula

For each wallet-owned destination in `Wallet2Owned`:

1. Recompute the signer's exact ECDH point through the shared `OutputDerivationPlan`, consumed by both `tx_signer.rs` and the cold-map KI helper. Change uses `view_sec · TxPub`; a non-change output uses per-output `r_i · A_v` only when additional keys are active and the destination is a subaddress, otherwise `r · A_v`.
2. Derive `hs = Hs(8Ra || varint(i))`.
3. Look up `(major, minor)`; derive `m = Hs("SubAddr" || 0x00 || view_sec || major || minor)` for non-main addresses.
4. Form the one-time spend secret `x = spend_sec + m + hs` through `SecretScalar` owners.
5. Verify `x·G == stealth_address` before emitting the key image.
6. Emit `KI = x·Hp(stealth_address)`.

External destinations remain excluded from `Wallet2Owned`. Capacity remains bounded by the number of new destinations.

`AllPlusRetained` is a different consumer contract: it preserves the existing all-output keyed shape, including external outputs for which no receiver spend secret exists. Those entries are not wallet2 cold-map inputs and are outside the true-KI invariant above.

## Carrier impact

- ForgeBox `KEY_WS_MAX` rises from 4096 to 12,288. The runtime query remains authoritative and the existing capacity guard stays in place; the measured QR keysource workspace is 11,047 bytes. The QR decode pool moves from `0x20084000` to `0x20086000` (end `0x200EC800`, still below the parser section at `0x200FC000`). The linked candidate has `_ebss = 0x200850d4`, leaving 3,884 bytes before the pool.
- ForgeBox key-open calls set `g_sign_busy` around the long cache build and clear it on every exit, so the existing WDT guard feeds the board. The sign path's busy semantics are unchanged.
- LuckyFox `KeySession` carries the 10,854-byte cache. The pre-review armv7 release measurement of `product::import_plate` was a 22,800-byte static frame (36 saved-register bytes + 22,764) versus a 34,000-byte clean `f2fb903d` control. R8 changed the import ownership shape, so those numbers are historical only; the final candidate must be re-measured before use. Static frame size is not a runtime stack high-water measurement.
- No new heap allocation is introduced in forms or keysource.

## Tests and gates

1. Cache KAT: known main/subaddress indices, exact window corners `(0,0)`, `(0,200)`, `(8,200)`, and outside-window rejection.
2. Hash-collision test: force two entries to the same fingerprint and prove full-key verification prevents false ownership.
3. Cache-miss test with a present cache performs no scan and returns foreign.
4. Fallback test with no cache matches the legacy exact scan.
5. True KI oracle: independently derive `x = spend + m + hs` and compare `Wallet2Owned` map KIs for main-address change and wallet-owned subaddress change.
6. Mutation evidence: zero KI, omit `m`, and skip `x·G == P` must each turn a named test red.
7. Legacy indexed tail classification is keyed by positional policy, not equality with `TailView::CAKE`; the two legal tail combinations are covered and both mixed tuples are refused.
8. ECDH secret intermediates use `Zeroizing`/`SecretBytes` owners. `Ed25519Scalar::zeroize` must not allocate: it drops the old key in place and installs a valid all-zero seed key.
9. Production wiring regressions exercise the real QR FFI, review→prepare rebind, pico2 Session routing and key-source discriminant, LuckyFox entropy lifetime, and Seed-vs-Session signed-byte parity.
10. Root all-features, no-default all-targets, strict clippy, thumbv7em no_std, layout/memory reports, and full gates remain mandatory.
11. R12–R14 regressions cover mixed additional-key standard self-pay, main/subaddress view-key mismatch fail-closed behavior, and owned `8Ra` fields with live-object Drop zeroization. Reverting the shared per-output predicate or either view-key guard must produce a named red; restoring plain-array `8Ra` fields must fail the owner pins.
12. ForgeBox A/B records import time, sign time, output hash, and on-screen artifact identity. The historical ~20 s attribution stays unproven unless the A/B supports it.

## Non-goals

- No upstream wallet2/Cake protocol change.
- No all-output cold-map placeholders.
- No persistent flash cache; the cache lives only for the current key session.
- No change to the positional `key_images` gap policy or retained-transfer semantics.
