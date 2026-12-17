# Systemic RNG Contract Design (A+C)

Date: 2026-12-17

Status: **approved direction — A+C combined; spec revision pending review**

Issue: #126

Baseline: `shlosilo-poc4 @ 1f4f962650245fad3da35675b486f2691069b90e`

## 1. Problem

#125 fixed one CLSAG context-binding defect. The systemic audit showed the broader contract is still missing:

- ForgeBox product signing/pairing uses public constant entropy `0x77×32` (P0).
- LuckyFox reuses one process-lifetime entropy slice across requests.
- pico2 has failure-state and zeroization gaps.
- Rust/shell/C-ABI accept reusable raw entropy slices/pointers.
- Review/sign binding and request-entropy lifetime are not represented as one-shot capabilities.

This design combines:

- **A — platform fresh-per-request entropy + forms-owned one-shot `RequestEntropy`.**
- **C — one-shot `ReviewedRequest` + `RequestEntropy` attempt typestate.**

A owns entropy freshness/lifetime. C owns reviewed-byte identity, full request identity, and attempt consumption.

## 2. Architecture boundaries

- **Platform/carrier** owns entropy I/O, health checks, freshness, and low-level wiping.
- **flux/shell** owns operator authorization and the product state machine.
- **forms** remains a pure function core: no I/O, no global state, no clock/entropy acquisition.
- **C-ABI** is the I/O boundary where opaque source/review handles may call caller callbacks.

Non-goals:

- proving silicon entropy quality at runtime;
- changing nonce algorithms or consensus/wire semantics;
- adding new chains or signature algorithms;
- retaining production raw-entropy compatibility APIs.

## 3. Rust capability model

### 3.1 `ReviewedRequest`

- Created by the review path from the exact request rendered to the operator.
- Binds two distinct digests:
  - `ReviewDigest`: canonical semantic content actually shown to the operator;
  - `RequestDigest`: complete canonical signing input.
- `RequestIdentity` covers every input that can change the signature or its meaning: chain, network, algorithm variant, UR type, tail view/dialect, account/session identity, derivation path/key source, and complete payload.
- Rust `ReviewedRequest<'a>` holds an immutable request reference or parsed request. The signing entry does **not** accept an independent `SignInput`.
- C-ABI review handles store both digests and request identity. A sign entry may accept the payload again only to verify `RequestDigest` before consuming the handle.
- `!Clone + !Copy`; consumed by one signing attempt.
- Does **not** contain `approved: bool` and does not authorize signing. Authorization remains shell flow state.
- A retry after a failed attempt requires a new `ReviewedRequest` token.

### 3.2 `RequestEntropy`

- Private root entropy, `!Clone + !Copy`, `ZeroizeOnDrop`.
- Production construction goes through a narrow `from_platform` boundary owned by the platform integration. This constructor is a trust boundary, not a freshness proof; forms does not call I/O.
- Consumed by the first randomness-consuming operation.
- No general-purpose raw-entropy signing API remains in production builds.
- Fixed/scripted constructors live in a **dev-only test-support crate**, not a Cargo feature, so workspace feature unification cannot enable them in production.
- Official platform callers, source freshness, and the absence of constant/fabricated entropy are enforced by source contract tests and static gates, not by claiming the type system can verify entropy quality.

### 3.3 Capability semantics

Rust ownership gives **affine**, not linear, capabilities:

- a capability may be used at most once through safe Rust;
- a successful signing attempt must consume every required capability;
- cancel/failure invalidates the attempt logically and drops the capabilities;
- `core::mem::forget` can skip `Drop`, so zeroization remains best-effort rather than unconditional.

### 3.4 Signing entry shape

```rust
// Deterministic algorithms (current ECDSA).
pub fn sign_reviewed(
    reviewed: ReviewedRequest<'_>,
    output: &mut [u8],
) -> Result<usize>;

// Randomized algorithms (XMR, production Schnorr aux).
pub fn sign_reviewed_with_entropy(
    reviewed: ReviewedRequest<'_>,
    entropy: RequestEntropy,
    output: &mut [u8],
) -> Result<usize>;
```

`ReviewedRequest` already owns or immutably borrows the request, so callers cannot pair review A with request B.

## 4. Shell state machine

Forms preflight returns a typed `EntropyRequirement`:

```rust
pub enum EntropyRequirement {
    None,
    Once,
}
```

The shell branches explicitly:

```text
Idle
  → Reviewed(ReviewedRequest)
  → Confirmed
  → Preflight
      ├─ EntropyRequirement::None
      │    → SigningDeterministic
      │
      └─ EntropyRequirement::Once
           → EntropyAcquired(RequestEntropy)
           → SigningRandomized
  → Succeeded | Failed | Cancelled
```

Rules:

- algorithm/entropy classification is owned by forms preflight, not duplicated in each carrier;
- review/malformed/capacity failure: zero entropy reads;
- cancel before acquisition: drop review token, no signer call;
- entropy acquisition failure: drop review token, no signer call, retryable;
- signing/proof/encryption failure: all attempt capabilities consumed, no artifact published, retryable;
- success: artifact may be emitted only after the full operation returns success;
- duplicate exchange: dedupe before token creation and entropy acquisition;
- duplicate sign in a new session: new review token and new entropy;
- process restart: no token or entropy state survives.

## 5. C-ABI

### 5.1 Opaque handles

- `ShlosiloEntropySource`: reusable caller-owned source handle wrapping a fill callback and context.
- `ShlosiloRequestEntropy`: one-shot handle created by acquiring from a source.
- `ShlosiloReviewedRequest`: one-shot handle created by review and consumed by signing.
- Handles are capacity-checked, generation-tagged, and invalidated on close/consume/failure.

### 5.2 Lifecycle rules

- copying a C pointer does not copy the capability: any alias of a consumed/closed/failed handle must fail;
- workspace reuse must not make an old handle valid again: handles carry a generation and occupancy state;
- callback re-entry into the same signing operation is forbidden;
- caller-owned workspace alignment, capacity, lifetime, and single-threaded access constraints are explicit;
- source close/failure wipes owned source state; request-entropy consume/failure wipes acquired entropy;
- pure capacity probes never call the callback.

### 5.3 Production surface

- new source-handle sign/pairing/export entries;
- new reviewed-handle sign entry;
- old raw-entropy production entries are removed, not merely deprecated;
- dev-only test-support crate may expose fixed-entropy helpers for host tests only;
- header and keep table are regenerated from the new surface; ABI version is bumped according to removed/changed exported functions.

### 5.4 Callback contract

- callback must fill the entire output or return failure;
- failure clears output length and follows the failure-atomicity policy in §9;
- source handle may be reused for later requests; each acquisition creates a new one-shot request-entropy handle.

## 6. Derivation contract

### 6.1 Hash and domain rules

- Hash: original Keccak-256, 32-byte output; not SHA3-256.
- Domain strings are ASCII/UTF-8 bytes with no NUL terminator.
- All lengths/counts are unsigned integers with explicit width and little-endian encoding.
- Length/count conversion overflow is rejected; no truncation or wrapping is permitted.
- The specification is authoritative. `write_construction_data` is an implementation that must conform to it.

### 6.2 Request identity v2

```text
request_digest =
  Keccak256("shlosilo/request/v2"
         || chain_id(u8)
         || network_id(u8)
         || algorithm_id(u16 LE)
         || tail_view(u8)
         || account_id[32]
         || derivation_path_len(u16 LE)
         || derivation_path
         || type_tag_len(u32 LE)
         || type_tag
         || payload_len(u64 LE)
         || payload)
```

`account_id` is a stable 32-byte account/session identity. Operations without an account use an explicit operation-domain encoding, not an implicit zero identity.

### 6.3 XMR transaction context v2

```text
tx_context_v2 =
  Keccak256("shlosilo/xmr/tx-context/v2"
         || request_digest[32]
         || tx_ordinal(u32 LE)
         || construction_len(u64 LE)
         || canonical_construction_bytes)
```

- `tx_ordinal` is zero-based in canonical request transaction order.
- `canonical_construction_bytes` follows Appendix A.
- Rust and an independent Python/C implementation must agree on fixed test vectors.

### 6.4 Other domains

- TxKey, BP+, CLSAG remain distinct purpose domains.
- CLSAG keeps one `Clsag(0)` stream per transaction, consumed sequentially across inputs.
- Export/pairing keep complete container/request binding.
- Schnorr aux uses a versioned domain bound to request digest, input index, and sighash.

## 7. Entropy source contract

Each randomness-consuming request obtains one fresh fill.

Required checks:

- full fill or failure;
- timeout;
- all-zero output rejection;
- hardware attack/health state rejection where available;
- repeated 128-bit block rejection within a single fill;
- cross-fill repeated-output detection where the platform can keep state:
  - keep only a zeroizing digest of the previous fill, not the raw entropy;
  - reject an identical digest on the next fill;
  - reset on process restart; this does not solve cross-restart faults;
- fail-closed with no signer call;
- owned buffers wiped on every exit path.

These checks detect limited failure modes; they do not prove entropy quality. Silicon/source assurance remains a separate validation activity.

## 8. Zeroization guarantee scope

`ZeroizeOnDrop` is a best-effort physical wipe of the owned buffer on normal/error/panic-unwind paths.

It does **not** promise elimination of:

- compiler-generated stack moves/copies;
- HKDF internal state;
- derived RNG internal state;
- FFI input/output buffers;
- C temporary buffers;
- abort/exception-reset residue;
- capability leakage through `core::mem::forget`.

Mitigations are separate and explicit: minimize copies, use zeroizing wrappers, explicit volatile wipe at C boundaries, avoid secret logging, and add forensic tests for observable buffers.

## 9. Failure atomicity and output policy

Entropy acquisition, derivation, signing, proof generation, and encryption are one failure-atomic operation.

Mandatory global guarantee — **logical atomicity**:

- no partial valid artifact is published;
- failure returns an error and output length zero;
- no RNG/view state survives for retry;
- retry enters a new request-entropy lifecycle;
- shell/carrier state returns to a defined retryable or terminal state.

Mandatory hygiene — **sanitized failure**:

- sensitive intermediate material and any written secret-bearing region are wiped;
- pico2 `sign_pending` is cleared on every exit path.

Optional per-carrier guarantee — **transactional output**:

- the entire caller output buffer remains byte-identical after failure;
- this requires staging memory or an equivalent transactional writer and is enabled only where the carrier budget explicitly allows it;
- LuckyFox/ForgeBox/pico2 must quantify the extra memory before enabling it.

Zero allocation does not mean zero extra memory. The implementation plan must state the chosen output policy and staging cost per carrier.

## 10. Test strategy

- Continuous signatures: one fresh fill per randomness-consuming request; ECDSA zero fills.
- Identical request + fresh entropy: random fields differ; deterministic regions remain equal.
- Fixed entropy: golden byte identity through the dev-only test-support crate.
- Review A / Sign B: rejected by request identity.
- Failure before/during/after acquisition: exact source-call count, output policy, retry behavior.
- Duplicate exchange/sign semantics.
- Process restart.
- C callback/handle lifecycle, double-consume, stale workspace handle, re-entry, pure probe zero-call.
- Context v2 cross-language byte vectors and ordinal boundaries.
- TRNG timeout/all-zero/attack/health/repeated-block/cross-fill-repeat injection.
- Production build gate proving the dev-only test-support crate is absent.
- Mutation tests: process-level cache, raw API reintroduction, token Clone, stale retry state, silent zero-aux, partial artifact publication, ignored transaction ordinal, deterministic signer calling source.

## 11. Acceptance invariants

- I1: production business APIs do not accept raw entropy or an independent unreviewed request.
- I2: each randomness-consuming request performs exactly one fresh fill; ECDSA performs zero.
- I3: `ReviewedRequest` and `RequestEntropy` are affine capabilities; successful attempts consume them, retries require new tokens.
- I4: logical atomicity and sanitized failure hold across entropy, derivation, signing, proof, and encryption.
- I5: request and XMR context v2 follow the published canonical byte formats.
- I6: old raw-entropy production entry points are absent from default builds and official carriers.
- I7: C handles reject aliases after consume/close/failure, stale workspace generations, and re-entry.
- I8: process restart does not inherit token/source state.
- I9: external protocol oracle and wire semantics remain unchanged; internal golden changes are explicitly accounted for.
- I10: zeroization claims are scoped honestly and observable buffers are forensically tested.
- I11: production builds cannot enable the dev-only test-support crate through feature unification.
- I12: `EntropyRequirement` is produced by forms preflight and shell branches are explicit.

## Appendix A — Canonical construction encoding v2

All integers are little-endian. `uleb128` is the canonical Monero varint: minimal encoding, at most 10 bytes, no overflow.

1. `sources_count`: `uleb128`
2. For each present source, in order:
   - `outputs_count`: `uleb128`
   - for each ring output:
     - `field_count`: `u8 = 0x02`
     - `index`: `uleb128`
     - `dest`: 32 bytes
     - `mask`: 32 bytes
   - `real_output`: `u64 LE`
   - `real_out_tx_key`: 32 bytes
   - `additional_tx_keys_count`: `uleb128`
   - each additional tx key: 32 bytes
   - `real_output_in_tx_index`: `u64 LE`
   - `amount`: `u64 LE`
   - `rct`: `u8` (`0` or `1`)
   - `mask`: 32 bytes
   - multisig `k`: 32 bytes
   - multisig `l`: 32 bytes
   - multisig `r`: 32 bytes
   - multisig `ki`: 32 bytes
3. `change_dts`: destination entry
4. `splitted_dsts_count`: `uleb128`, followed by that many destination entries
5. `selected_transfers_count`: `uleb128`, followed by that many `uleb128` values
6. `extra_len`: `uleb128`, followed by raw extra bytes
7. `unlock_time`: `u64 LE`
8. `use_rct`: `u8`
9. RCT config:
   - `version`: `uleb128`
   - `range_proof_type`: `uleb128`
   - `bp_version`: `uleb128`
10. `dests_count`: `uleb128`, followed by that many destination entries
11. `subaddr_account`: `u32 LE`
12. `subaddr_indices_count`: `uleb128`, followed by that many `uleb128` values

Destination entry:

1. `original_len`: `uleb128`
2. `original`: raw address bytes
3. `amount`: `uleb128`
4. `spend_public_key`: 32 bytes
5. `view_public_key`: 32 bytes
6. `is_subaddress`: `u8` (`0` or `1`)
7. `is_integrated`: `u8` (`0` or `1`)

Canonicalization rules:

- `Option::None` holes in the source list are rejected before encoding; `sources_count` equals the number of present entries.
- booleans outside `0/1` are rejected.
- all counts and lengths are checked before conversion or buffer writes.
- the encoder must be deterministic and reject trailing/ambiguous input rather than normalize silently.
