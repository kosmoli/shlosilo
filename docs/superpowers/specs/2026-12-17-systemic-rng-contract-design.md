# Systemic RNG Contract Design (A+C)

Date: 2026-12-17  
Status: **approved direction — A+C combined**  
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

C is not a successor to A; it is orthogonal. A owns entropy freshness/lifetime. C owns reviewed-byte identity and attempt consumption.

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

- Created by the review path from the exact request bytes rendered to the operator.
- Contains the reviewed digest and request identity needed by signing.
- `!Clone + !Copy`; consumed by a signing attempt.
- Does **not** contain `approved: bool` and does not authorize signing. Authorization remains shell flow state.
- A retry after a failed attempt requires a new `ReviewedRequest` token.

### 3.2 `RequestEntropy`

- Private root entropy, `!Clone + !Copy`, `ZeroizeOnDrop`.
- Production construction goes through a narrow `from_platform` boundary owned by the platform integration. This constructor is a trust boundary, not a freshness proof; forms does not call I/O.
- Consumed by the first randomness-consuming operation.
- No general-purpose raw-entropy signing API remains in production builds.
- Fixed/scripted constructors exist only behind `test-support`.
- Official platform callers, source freshness, and the absence of constant/fabricated entropy are enforced by source contract tests and static gates, not by claiming the type system can verify entropy quality.

### 3.3 Signing entry shape

Conceptually:

```rust
// Deterministic algorithms (current ECDSA).
pub fn sign_reviewed(
    reviewed: ReviewedRequest,
    request: SignInput<'_>,
    output: &mut [u8],
) -> Result<usize>;

// Randomized algorithms (XMR, production Schnorr aux).
pub fn sign_reviewed_with_entropy(
    reviewed: ReviewedRequest,
    request: SignInput<'_>,
    entropy: RequestEntropy,
    output: &mut [u8],
) -> Result<usize>;
```

Algorithm-specific rules:

- ECDSA: consumes `ReviewedRequest`; does not acquire or consume `RequestEntropy`.
- XMR signing/export/pairing: consumes request-bound entropy exactly once per operation.
- BIP-340: production aux is derived from request entropy with typed context; no silent zero-aux fallback.
- Deterministic tests use explicit `test-support` sources, not production raw constructors.

## 4. Shell state machine

```text
Idle
  → Reviewed(ReviewedRequest)
  → Confirmed
  → EntropyAcquired(RequestEntropy)
  → Signing(reviewed, entropy)
  → Succeeded | Failed | Cancelled
```

Rules:

- review/malformed/capacity failure: zero entropy reads;
- cancel before acquisition: drop review token, no signer call;
- entropy acquisition failure: drop review token, no signer call, retryable;
- signing/proof/encryption failure: both tokens consumed, no partial artifact, retryable;
- success: artifact may be emitted only after the full operation returns success;
- duplicate exchange: dedupe before token creation and entropy acquisition;
- duplicate sign in a new session: new review token and new entropy;
- process restart: no token or entropy state survives.

## 5. C-ABI

### 5.1 Opaque handles

- `ShlosiloEntropySource`: caller-owned workspace handle wrapping a fill callback and context.
- `ShlosiloReviewedRequest`: caller-owned workspace handle created by the review entry and consumed by signing.
- Handles are single-use, capacity-checked, and invalidated on close/failure.

### 5.2 Production surface

- New source-handle sign/pairing/export entries.
- New reviewed-handle sign entry.
- Old raw-entropy production entries are removed, not merely deprecated.
- `test-support` may expose fixed-entropy helpers for host tests only.
- Header and keep table are regenerated from the new surface; ABI version is bumped according to the removed/changed exported functions.

### 5.3 Callback contract

- callback must fill the entire output or return failure;
- pure capacity probes never call the callback;
- failure clears output length and leaves caller sentinels unchanged;
- source handle close/failure wipes owned state.

## 6. Derivation contract

### 6.1 XMR context v2

```text
request_digest =
  Keccak("shlosilo/xmr/request/v2"
         || type_tag_len(u32 LE)
         || type_tag
         || payload_len(u64 LE)
         || payload)

tx_context_v2 =
  Keccak("shlosilo/xmr/tx-context/v2"
         || request_digest[32]
         || tx_ordinal(u32 LE)
         || construction_len(u64 LE)
         || canonical_construction_bytes)
```

- `tx_ordinal` is zero-based in canonical request transaction order.
- `canonical_construction_bytes` is the normative `write_construction_data` encoding.
- The encoding, field order, integer widths, endianness, and length prefixes are published as byte-level specification.
- Rust and an independent Python/C implementation must agree on fixed test vectors.

### 6.2 Other domains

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
- abort/exception-reset residue.

Mitigations are separate and explicit: minimize copies, use zeroizing wrappers, explicit volatile wipe at C boundaries, avoid secret logging, and add forensic tests for observable buffers.

## 9. Failure atomicity

Entropy acquisition, derivation, signing, proof generation, and encryption are one failure-atomic operation:

- no partial valid artifact is published;
- no RNG/view state survives for retry;
- retry enters a new request-entropy lifecycle;
- shell/carrier state returns to a defined retryable or terminal state;
- pico2 `sign_pending` is cleared on every exit path;
- C output sentinels remain unchanged on failure.

## 10. Test strategy

- Continuous signatures: one fresh fill per randomness-consuming request; ECDSA zero fills.
- Identical request + fresh entropy: random fields differ; deterministic regions remain equal.
- Fixed entropy: golden byte identity under `test-support`.
- Failure before/during/after acquisition: exact source-call count, sentinel preservation, retry behavior.
- Duplicate exchange/sign semantics.
- Process restart.
- C callback/handle lifecycle and pure probe zero-call.
- Context v2 cross-language byte vectors and ordinal boundaries.
- TRNG timeout/all-zero/attack/health/repeated-block injection.
- Mutation tests: process-level cache, raw API reintroduction, token Clone, stale retry state, silent zero-aux, partial artifact publication.

## 11. Acceptance invariants

- I1: production business APIs do not accept raw entropy.
- I2: each randomness-consuming request performs exactly one fresh fill; ECDSA performs zero.
- I3: `ReviewedRequest` and `RequestEntropy` are one-shot capabilities; retry requires new tokens.
- I4: source failures are fail-closed and do not publish partial artifacts.
- I5: XMR context v2 follows the published canonical byte format.
- I6: old raw-entropy production entry points are absent from default builds and official carriers.
- I7: failure-atomicity holds across entropy, derivation, signing, proof, and encryption stages.
- I8: process restart does not inherit token/source state.
- I9: external protocol oracle and wire semantics remain unchanged; internal golden changes are explicitly accounted for.
- I10: zeroization claims are scoped honestly and observable buffers are forensically tested.
