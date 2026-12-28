# Systemic RNG Contract Design (A+C)

Date: 2026-12-17

Status: **architecture frozen — A+C combined; final normative clarifications**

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
- Rust `ReviewedRequest<'a>` holds an immutable request reference, the bound `SignInput`, the parsed `UrTypeTag`, and the canonical `TailView`. The signing entry does **not** accept an independent request or `SignInput`.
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
- `RequestEntropy` carries an `attempt_id` derived from the reviewed request identity and the current session/attempt nonce. Entropy acquired for one attempt cannot be attached to another.

### 3.3 `PreparedAttempt`

- `PreparedAttempt` is the single capability consumed by the signer.
- It is created only after review, confirmation, and forms preflight.
- Deterministic variant contains only `ReviewedRequest`.
- Randomized variant contains `ReviewedRequest` plus `RequestEntropy`; construction verifies that both carry the same `attempt_id`.
- Fields are private; callers cannot extract or recombine capabilities.
- Cancel/failure drops the prepared attempt; retry requires a new review token, preflight, and entropy lifecycle.

### 3.4 Capability semantics

Rust ownership gives **affine**, not linear, capabilities:

- a capability may be used at most once through safe Rust;
- a successful signing attempt must consume every required capability;
- cancel/failure invalidates the attempt logically and drops the capabilities;
- `core::mem::forget` can skip `Drop`, so zeroization remains best-effort rather than unconditional.

### 3.5 Signing entry shape

```rust
pub fn sign_prepared(
    attempt: PreparedAttempt<'_>,
    ki_records: &[WalletKiRecord],
    ws: Option<&mut SignWs<'_>>,
    scratch: Option<&mut [u8]>,
    output: &mut [u8],
) -> Result<usize>;
```

`PreparedAttempt` already owns the immutable reviewed request, bound key material, and, when required, the entropy bound to the same attempt. Callers cannot pair review A with request B or reuse entropy from a canceled/failed attempt. `ki_records`, workspace, and scratch remain carrier-owned operational context; they do not select the request or key material.

`preflight(&ReviewedRequest, output_cap, psbt_arena, psbt_recs) -> Result<EntropyRequirement>` performs request normalization, chain/tail validation, output-capacity pre-check, and BTC PSBT parsing before any entropy acquisition. `output_cap` must be at least `SIGN_OUTPUT_BUF_MAX_LEN`; carriers already size outbound buffers from this ABI-visible constant. BTC parsing scans every input, returns `PrevoutMissing` for a missing input map/UTXO, and returns `Once` only when at least one input spends a P2TR script; ECDSA-only BTC and ETH return `None`; XMR returns `Once`. `sign_prepared` requires a caller workspace for BTC so the alloc-fallback convenience path cannot parse the same PSBT twice.

## 4. Shell state machine

Forms preflight returns a typed `EntropyRequirement`:

```rust
pub enum EntropyRequirement {
    None,
    Once,
}
```

The shell uses a forms-owned high-level `review_and_classify` entry rather than constructing `RequestIdentity` itself. Forms classifies the algorithm (including mixed BTC inputs), validates the request/tail/output contract, derives the effective request network (never a cross-chain fallback), derives a stable account commitment from the bound key material when the carrier supplies no account ID, hashes the canonical review-line segments, and returns both the reviewed capability and `EntropyRequirement`. The complete payload remains authoritative for request details; the shell profile uses an empty derivation path, while the bound `SignInput` and derived account commitment commit key material.

`ShellConfig` carries a fresh non-secret `SessionIdentity`; one signing attempt per session uses nonce zero. `Carrier::fill_entropy() -> Option<[u8; 32]>` is the only entropy I/O seam and defaults to unavailable. The shell copies returned bytes into a zeroizing owner immediately, binds them to `ReviewedRequest.attempt_id`, and never accepts a reusable entropy slice. Pairing acquires entropy only after exchange deduplication; signing acquires it only after confirmation and successful classification.

```text
Idle
  → Reviewed(ReviewedRequest)
  → Confirmed
  → Preflight
      ├─ EntropyRequirement::None
      │    → SigningDeterministic
      │
      └─ EntropyRequirement::Once
           → EntropyAcquired(RequestEntropy bound to attempt_id)
           → PreparedAttempt
  → Signing(PreparedAttempt)
  → Succeeded | Failed | Cancelled
```

Rules:

- algorithm/entropy classification is owned by forms preflight, not duplicated in each carrier;
- review/malformed/capacity failure: zero entropy reads;
- cancel before acquisition: drop review token, no signer call;
- entropy acquisition failure: drop review token, no signer call, retryable;
- signing/proof/encryption failure: prepared attempt consumed, no artifact published, retryable;
- success: artifact may be emitted only after the full operation returns success;
- duplicate exchange: dedupe before token creation and entropy acquisition;
- duplicate sign in a new session: new review token and new entropy;
- process restart: no token or entropy state survives.

## 5. C-ABI

### 5.1 Opaque handles

- `ShlosiloEntropySource`: reusable caller-owned source handle wrapping a fill callback and context.
- `ShlosiloRequestEntropy`: one-shot handle created by acquiring from a source and bound to an attempt id.
- `ShlosiloReviewedRequest`: one-shot handle created by review.
- `ShlosiloPreparedAttempt`: one-shot handle combining review and optional request entropy for the same attempt.
- Every handle logically contains both a workspace pointer and a generation value. The workspace stores its current generation and occupancy state; every access compares the caller-held generation with the workspace generation.
- Generation overflow invalidates the workspace and requires reinitialization; wraparound is forbidden.
- The caller must provide a valid, live, correctly aligned workspace for the entire call. Invalid pointers/lifetimes are a C caller precondition, not a recoverable error.

### 5.2 Lifecycle rules

- copying a C pointer does not copy the capability: any alias of a consumed/closed/failed handle must fail;
- ABA is prevented because the generation lives in the handle value and in the workspace, and both are compared;
- workspace reuse/reinitialization cannot make an old handle valid again;
- callback re-entry into the same signing operation is forbidden;
- caller-owned workspace alignment, capacity, lifetime, and single-threaded access constraints are explicit;
- source close/failure wipes owned source state; request-entropy consume/failure wipes acquired entropy;
- pure capacity probes never call the callback.

### 5.3 Input immutability and TOCTOU

- From request identity verification through signing completion, the caller must keep request payload and identity memory immutable.
- Callbacks must not mutate request memory.
- The implementation re-verifies `RequestDigest` after the last callback that can observe or influence request memory and before consuming the request.
- These are explicit C caller preconditions plus implementation re-verification; the C-ABI does not claim memory-safety against a caller that races or mutates buffers concurrently.
- A caller may provide an immutable snapshot workspace; the implementation verifies and consumes the snapshot when this mode is selected.

### 5.4 Production surface

- new source-handle sign/pairing/export entries;
- new review-handle creation, attempt-preparation, and prepared-attempt sign entries;
- old raw-entropy production entries are removed, not merely deprecated;
- dev-only test-support crate may expose fixed-entropy helpers for host tests only;
- header and keep table are regenerated from the new surface; ABI version is bumped according to removed/changed exported functions.

### 5.5 Callback contract

- callback must fill the entire output or return failure;
- failure clears output length and follows the failure-atomicity policy in §9;
- source handle may be reused for later requests; each acquisition creates a new one-shot request-entropy handle bound to an attempt id.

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
         || key_source_id(u8)
         || account_id[32]
         || derivation_path_len(u16 LE)
         || derivation_path
         || type_tag_len(u32 LE)
         || type_tag
         || payload_len(u64 LE)
         || payload
         || IF evm_chain_id != 0 THEN
              "shlosilo/request/v2/evm-chain-id"
              || evm_chain_id(u64 LE)
            END)
```

`AccountIdentity` is a stable 32-byte identity committed to the key source and account index. `SessionIdentity` is a separate per-session value used for attempt/handle lifetime, not as a substitute for account identity. `key_source_id` explicitly identifies the provenance class; `account_id` commits to the concrete source/account binding.

Operations without an account use a distinct domain and omit account fields:

```text
request_digest_no_account =
  Keccak256("shlosilo/request/v2/no-account"
         || chain_id(u8)
         || network_id(u8)
         || algorithm_id(u16 LE)
         || tail_view(u8)
         || type_tag_len(u32 LE)
         || type_tag
         || payload_len(u64 LE)
         || payload
         || IF evm_chain_id != 0 THEN
              "shlosilo/request/v2/evm-chain-id"
              || evm_chain_id(u64 LE)
            END)
```

`evm_chain_id` is the real EIP-155 chain ID, separate from the `Network` family discriminant. Zero means no payload EVM chain ID: non-ETH requests, personal-sign requests, and typed data without `domain.chainId`. A nonzero value is accepted even when the chain ID is unknown; `network_id` is then only a chain-family fallback (EthereumMainnet for unknown nonzero IDs), not the EVM chain identity. Known IDs `1`, `11155111`, and `5` retain their EthereumMainnet, EthereumSepolia, and EthereumGoerli mappings. Chain ID `0` and any envelope/payload chain-ID mismatch are rejected with `NetworkUnrecognized`.

Numeric registries, derivation-path encoding, account/key-source rules, and the `ReviewDigest` domain are defined in Appendix B.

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

### 6.5 RNG derivation contract

- TxKey, BP+, CLSAG remain distinct purpose domains.
- CLSAG keeps one `Clsag(0)` stream per transaction, consumed sequentially across inputs.
- Export/pairing keep complete container/request binding.
- Schnorr aux uses a versioned domain bound to request digest, input index, and sighash.
- Root entropy, HKDF parameters, stream initialization, consumption order, scalar sampling, and test-vector requirements are defined in Appendix C.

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
- C callback/handle lifecycle, double-consume, stale workspace handle, ABA, re-entry, callback mutation/TOCTOU, pure probe zero-call.
- Attempt mismatch, canceled-attempt entropy reuse, account/key-source switch, algorithm-entry mismatch.
- Context v2 cross-language byte vectors, ordinal boundaries, overflow, non-canonical varint, and illegal enum rejection.
- KDF cross-language vectors from root entropy through purpose stream and scalar samples.
- TRNG timeout/all-zero/attack/health/repeated-block/cross-fill-repeat injection.
- Production build gate proving the dev-only test-support crate is absent.
- Mutation tests: process-level cache, raw API reintroduction, token Clone, stale retry state, silent zero-aux, partial artifact publication, ignored transaction ordinal, deterministic signer calling source, handle generation removal, skipped post-callback re-verification, attempt-id mismatch acceptance.

## 11. Acceptance invariants

- I1: production business APIs do not accept raw entropy or an independent unreviewed request.
- I2: each randomness-consuming attempt that passes preflight and enters entropy acquisition performs exactly one fresh fill; ECDSA performs zero.
- I3: `ReviewedRequest`, `RequestEntropy`, and `PreparedAttempt` are affine capabilities; successful attempts consume `PreparedAttempt`, retries require new tokens, and entropy is bound to the same attempt id.
- I4: logical atomicity and sanitized failure hold across entropy, derivation, signing, proof, and encryption.
- I5: request and XMR context v2 follow the published canonical byte formats.
- I6: old raw-entropy production entry points are absent from default builds and official carriers.
- I7: C handles reject aliases after consume/close/failure, stale workspace generations, ABA, re-entry, and post-verification request mutation.
- I8: process restart does not inherit token/source state.
- I9: external protocol oracle and wire semantics remain unchanged; internal golden changes are explicitly accounted for.
- I10: zeroization claims are scoped honestly and observable buffers are forensically tested.
- I11: production builds cannot enable the dev-only test-support crate through feature unification.
- I12: `EntropyRequirement` is produced by forms preflight and shell branches are explicit.
- I13: identity registries, account/session/key-source semantics, ReviewDigest domain, and the full RNG derivation pipeline are normatively specified and covered by independent vectors.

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
8. `construction_flags`: `u8` bitfield (serialized under the historical field name `use_rct` in wallet2):
   - bit 0 (`0x01`): RingCT enabled;
   - bit 1 (`0x02`): view tags enabled;
   - known mask: `0x03`; values `0..=3` are canonical and preserved byte-for-byte;
   - unknown bits are rejected. Semantic signing policy may impose additional requirements (the current Bulletproof+ signer requires bit 0).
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
- boolean fields outside `0/1` are rejected; `construction_flags` rejects bits outside the known mask `0x03`;
- all counts and lengths are checked before conversion or buffer writes.
- the encoder must be deterministic and reject trailing/ambiguous input rather than normalize silently.

> **Spec correction (2026-12-28, evidence-backed):** earlier drafts modeled the historical `use_rct` byte as a boolean. Monero `wallet2::tx_construction_data` serializes `construction_flags` under that name: bit 0 is `use_rct`, bit 1 is `use_view_tags` (`src/wallet/wallet2.h:554–595` in Monero commit `fb5b06bd3bf84bb44a3998b6a6def5ce63752903`). Real wallet2 fixtures carry `3`. Appendix A therefore preserves the full known bitfield and rejects unknown bits; actual boolean fields remain strict `0/1`.

## Appendix B — Identity registry and encoding

### B.1 Numeric registries

- `chain_id`: existing `ChainKind` discriminant (`Btc=0`, `Eth=1`, `Xmr=9`; other values only when implemented).
- `network_id`: existing `Network` discriminant (`BitcoinMainnet=0`, `BitcoinTestnet=1`, `EthereumMainnet=10`, `MoneroMainnet=90`, `MoneroStagenet=91`, `MoneroTestnet=92`; other values only when implemented).
- `algorithm_id`:
  - `1` = ECDSA-secp256k1
  - `2` = BIP-340 Schnorr
  - `3` = Monero CLSAG
  - `4` = Monero Schnorr
  - `5` = MuSig2 (future; rejected until implemented)
- `tail_view`: `0` = Indexed/CAKE, `1` = Keyed, `255` = not applicable.
- `key_source_id`: `0` = seed, `1` = ephemeral session, `2` = SE, `3` = physical/dice entropy, `255` = not applicable.

Unknown or unimplemented discriminants are rejected; they are never silently mapped to a default.

### B.2 Derivation path

`derivation_path` is `path_len(u16 LE) || path_bytes`, where `path_bytes` is a sequence of `u32 LE` components. The component count must equal `path_len / 4`; overflow, trailing bytes, and non-canonical encodings are rejected.

### B.3 Account, session, and key source

- `AccountIdentity[32]` commits to key source, account index, and the account's stable public identity.
- `SessionIdentity[32]` is fresh per product session and is used only for attempt/handle lifetime.
- `attempt_id = Keccak256("shlosilo/attempt/v2" || RequestDigest || SessionIdentity || attempt_nonce(u64 LE))`.
- A key-source or account switch invalidates outstanding review/prepared handles.

### B.4 ReviewDigest

`ReviewDigest = SHA-256("shlosilo/review/v2" || canonical_review_model_bytes)`.

`canonical_review_model_bytes` is the versioned semantic page model produced by the forms review renderer: chain/network/algorithm/account identity plus every displayed value, unit, risk flag, and page ordering. It is not the raw QR payload. The review-model encoding is versioned independently and covered by fixed vectors.

## Appendix C — RNG derivation pipeline

### C.1 Root entropy

- Exactly 32 bytes for production request entropy.
- Secret, fresh per randomness-consuming attempt, sourced through the platform contract.
- All-zero, short, repeated, unhealthy, or failed fills are rejected.

### C.2 KDF

- Algorithm: HKDF-SHA256.
- IKM: 32-byte root entropy.
- Salt: 32 zero bytes.
- OKM length: 32 bytes.
- Info: `label || context[32] || purpose_index(u32 LE) || sub_index(u32 LE)`.
- Labels:
  - TxKey: `shlosilo/xmr/tx-key`
  - BP+: `shlosilo/xmr/bulletproof+`
  - CLSAG: `shlosilo/xmr/clsag`
  - Export: `shlosilo/xmr/export-encrypt`
  - Export key-image signatures: `shlosilo/xmr/export-key-image`
- Purpose indices: TxKey `0`, BP+ `1`, CLSAG `2`, Export `3`, Export key-image `4`; CLSAG production uses subindex `0`.

### C.3 Stream

- Generator: ChaCha20Rng, 20-round ChaCha, 32-byte seed, 64-bit block counter, 64-bit stream id initialized to zero, little-endian word layout as specified by `rand_chacha 0.3.1`.
- Each purpose starts at stream position zero.
- Consumption is sequential; a purpose stream is never reset midway through a transaction.
- Counter wrap is forbidden; request-size caps must keep it unreachable.

### C.4 Consumption and scalar sampling

- TxKey `r`: 32 bytes from TxKey stream, reduced modulo the Ed25519 scalar order `l`; zero is rejected and sampling retries.
- BP+ and CLSAG: 64-byte wide samples reduced modulo `l`; zero scalars are rejected and sampling retries.
- Monero Schnorr `k`: 32-byte sample reduced modulo `l`; `k=0`, `c=0`, or `r=0` rejects the sample and retries.
- Key-image Schnorr: `k` is a 32-byte reduced sample; `k=0`, `c=0`, or `r=0` rejects the sample and retries. The auxiliary scalar may use a 64-byte wide sample but must also reject zero.
- Export nonce: 8-byte little-endian value consumed before Schnorr `k`.
- CLSAG consumes one stream across all inputs in canonical order.

### C.5 Export context v2

```text
export_context_v2 =
  Keccak256("shlosilo/xmr/export-encrypt/ctx-v2"
         || request_binding[32]
         || container_or_payload)
```

- Signed txset export: `request_binding = RequestDigest`; `container_or_payload` is the canonical serialized signed txset.
- Pairing export: `request_binding = pairing_attempt_id`; `container_or_payload` is the exact pairing payload.
- The export stream consumes the 8-byte little-endian nonce value first, then the 32-byte Schnorr `k` sample. Wire nonce bytes remain big-endian for Monero container compatibility.
- Per-output key-image accompanying signatures use the independent `ExportKeyImage` purpose stream with the same context, consumed sequentially (32-byte nonzero `k` per output). They never consume the envelope `ExportEncrypt` stream.

### C.6 Zeroization and vectors

- Root entropy, HKDF seed, RNG state, and scalar samples use best-effort zeroizing owners; §8 defines the guarantee boundary.
- Fixed vectors must cover: root entropy → HKDF seed → first 64 stream bytes for every purpose; scalar sampling boundaries; zero rejection; export nonce/k order.
- Rust and an independent Python/C implementation must produce identical vectors.

### C.7 Taproot auxiliary randomness v2

```text
taproot_aux_v2 = HKDF-SHA256(
  IKM = request_entropy[32],
  salt = 32 zero bytes,
  info = "shlosilo/btc/taproot-aux/v2"
      || RequestDigest[32]
      || input_index(u32 LE)
      || bip341_sighash[32],
  OKM length = 32
)
```

- BIP-340 `aux_rand` is the 32-byte OKM. Missing or non-32-byte request entropy is `EntropyInjectionInvalid`; there is no silent all-zero fallback.
- The derivation happens after the PSBT signer computes the BIP-341 sighash, so both the reviewed request and the exact signed input are bound.
- Input index is the PSBT input ordinal, not a wallet-derived address index.
- Fixed vectors must cover different request digests, input indices, and sighashes; each changed field must change `taproot_aux_v2`.
