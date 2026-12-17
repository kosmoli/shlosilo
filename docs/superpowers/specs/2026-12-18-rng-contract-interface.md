# RNG Contract Interface Decisions (A+C)

Date: 2026-12-18  
Status: **implementation interface freeze**  
Issue: #126  
Parent spec: `2026-12-17-systemic-rng-contract-design.md` (`b00f25dd`)

## 1. Rust types

```rust
pub struct AccountIdentity(pub [u8; 32]);
pub struct SessionIdentity(pub [u8; 32]);
pub struct AttemptId(pub [u8; 32]);

pub enum EntropyRequirement {
    None,
    Once,
}

pub struct RequestEntropy {
    root: Zeroizing<[u8; 32]>,
    attempt_id: AttemptId,
}

pub struct ReviewedRequest<'a> {
    request: &'a [u8],
    review_digest: ReviewDigest,
    request_digest: RequestDigest,
    identity: RequestIdentity<'a>,
    attempt_id: AttemptId,
    sign_input: SignInput<'a>,
    type_tag: UrTypeTag,
    tail: TailView,
}

pub enum PreparedAttempt<'a> {
    Deterministic(ReviewedRequest<'a>),
    Randomized {
        reviewed: ReviewedRequest<'a>,
        entropy: RequestEntropy,
    },
}
```

Construction rules:

- `RequestEntropy::from_platform(root: [u8; 32], attempt_id: AttemptId) -> Self` is the single trusted production boundary. It does not prove freshness.
- `ReviewedRequest::review(request, identity, sign_input, tail, review_model, session_id, attempt_nonce)` computes both digests and `attempt_id`, parses `UrTypeTag` from the identity's opaque type-tag bytes, and binds the supplied key material and tail view.
- `PreparedAttempt::prepare(reviewed, requirement, entropy)` verifies `entropy.attempt_id == reviewed.attempt_id` and the preflight requirement.
- `preflight(reviewed, output_cap, psbt_arena, psbt_recs) -> Result<EntropyRequirement>` validates the request and classifies entropy use before acquisition. It requires `output_cap >= SIGN_OUTPUT_BUF_MAX_LEN`, rejects missing BTC prevouts with `PrevoutMissing`, and scans all BTC inputs before returning the aggregate entropy policy.
- `sign_prepared(attempt, ki_records, ws, scratch, output) -> Result<usize>` is the only production signing entry. It revalidates the prepared attempt and consumes the bound request/key material. BTC requires `ws = Some(...)`; the no-workspace alloc-fallback convenience path is rejected to avoid double parsing and double pool leakage.

### 1.1 High-level review/classification for carriers

```rust
pub struct SigningRequestContext<'a> {
    pub type_tag: UrTypeTag,
    pub type_tag_bytes: &'a [u8],
    pub network: Network,
    pub tail: TailView,
    pub key_source_id: u8,
    pub account_id: Option<[u8; 32]>,
}

pub fn review_and_classify<'a>(
    request: &'a [u8],
    context: SigningRequestContext<'a>,
    sign_input: SignInput<'a>,
    review_digest: ReviewDigest,
    session_id: SessionIdentity,
    attempt_nonce: u64,
    output_cap: usize,
    psbt_arena: Option<&mut [u8]>,
    psbt_recs: Option<PreflightRecs<'_>>,
) -> Result<(ReviewedRequest<'a>, EntropyRequirement)>;
```

`review_and_classify` owns algorithm classification and identity construction so carriers do not duplicate PSBT rules. BTC uses the ECDSA algorithm ID for ECDSA-only inputs and the BIP-340 ID whenever any input is P2TR; the complete payload still distinguishes mixed from all-Taproot requests. The shell profile leaves `derivation_path` empty because the complete payload is authoritative. `account_id = None` means the high-level signing API derives a stable account commitment from the bound `SignInput` and `key_source_id`; it does not select the low-level accountless domain. The commitment is `Keccak256("shlosilo/account/v1" || key_source_id || seed)`. `type_tag_bytes` preserves the raw UR type bytes.

`SigningRequestContext.network` is a fallback, not the identity value. The effective identity network is request-derived: BTC uses the same PSBT derivation coin-type inference as the review face; ETH transaction/typed-data requests use their payload chain ID and reject unknown IDs; XMR uses the selected network. When the request carries no network, the fallback is used only if it belongs to the same chain, otherwise the chain default (BTC mainnet, ETH mainnet, XMR mainnet) is used. This keeps the identity consistent with the review and signer instead of committing a cross-chain fallback.

`ReviewDigest::from_canonical_segments` hashes `shlosilo/review/v2 || u64_le(len) || segment` for each segment. `business::review::review_digest(&ReviewView)` applies it to the exact displayed lines. Non-review-gated requests use the empty segment list; authorization remains the shell flow's decision.

## 2. C-ABI handles

```c
typedef struct {
    void *workspace;
    uint64_t generation;
} ShlosiloHandle;

typedef struct ShlosiloEntropySource ShlosiloEntropySource;
typedef struct ShlosiloRequestEntropy ShlosiloRequestEntropy;
typedef struct ShlosiloReviewedRequest ShlosiloReviewedRequest;
typedef struct ShlosiloPreparedAttempt ShlosiloPreparedAttempt;
```

Rules:

- generation exists in both the handle value and workspace header;
- every access compares both generations and occupancy state;
- generation overflow invalidates the workspace; wraparound is forbidden;
- consumed/closed/failed handles reject all aliases;
- workspace reinitialization invalidates old handles;
- invalid pointers/lifetimes remain caller precondition;
- callback re-entry into the active operation is forbidden.

## 3. C-ABI functions

```c
int shlosilo_entropy_source_open_ffi(
    uint8_t *ws, unsigned ws_len,
    int (*fill)(uint8_t *out, unsigned out_len, void *ctx),
    void *ctx, ShlosiloEntropySource **out_source);

int shlosilo_entropy_source_close_ffi(ShlosiloEntropySource **source);

int shlosilo_request_entropy_acquire_ffi(
    ShlosiloEntropySource *source,
    const uint8_t attempt_id[32],
    uint8_t *ws, unsigned ws_len,
    ShlosiloRequestEntropy **out_entropy);

int shlosilo_review_open_ffi(
    const uint8_t *request, unsigned request_len,
    const uint8_t *identity, unsigned identity_len,
    const uint8_t *review_model, unsigned review_model_len,
    const uint8_t session_id[32], uint64_t attempt_nonce,
    uint8_t *ws, unsigned ws_len,
    ShlosiloReviewedRequest **out_review);

int shlosilo_attempt_prepare_ffi(
    ShlosiloReviewedRequest *reviewed,
    ShlosiloRequestEntropy *entropy, /* NULL for deterministic */
    uint8_t *ws, unsigned ws_len,
    ShlosiloPreparedAttempt **out_attempt);

int shlosilo_sign_prepared_ffi(
    ShlosiloPreparedAttempt *attempt,
    uint8_t *out, unsigned out_cap, unsigned *out_len,
    uint8_t *ws, unsigned ws_len);
```

Pairing/export use the same source/request-entropy acquisition but do not require a review handle unless the product flow includes operator review.

## 4. Error codes

New stable negative C-ABI codes:

| Code | Name | Meaning |
|---:|---|---|
| -41 | `ERR_ENTROPY_UNAVAILABLE` | source missing/failed/timed out |
| -42 | `ERR_ENTROPY_UNHEALTHY` | health/attack/all-zero/repeated output |
| -43 | `ERR_HANDLE_INVALID` | null/closed/unknown handle |
| -44 | `ERR_HANDLE_CONSUMED` | one-shot handle already consumed |
| -45 | `ERR_HANDLE_GENERATION` | stale generation/ABA |
| -46 | `ERR_REQUEST_IDENTITY` | request digest/identity mismatch |
| -47 | `ERR_ATTEMPT_MISMATCH` | review/entropy attempt ids differ |
| -48 | `ERR_ENTROPY_REQUIREMENT` | deterministic/randomized entry mismatch |
| -49 | `ERR_OUTPUT_POLICY` | transactional/sanitized output contract violated |

Existing `ReviewedPayloadMismatch=-17`, `BufferTooSmall=-20`, and `InvariantViolation=-99` remain unchanged.

## 5. Identity registry

- `chain_id`: existing `ChainKind` (`Btc=0`, `Eth=1`, `Xmr=9`).
- `network_id`: existing `Network` discriminants.
- `algorithm_id`: ECDSA `1`, BIP-340 `2`, CLSAG `3`, Monero Schnorr `4`, MuSig2 `5` (future/rejected).
- `tail_view`: Indexed `0`, Keyed `1`, N/A `255`.
- `key_source_id`: seed `0`, session `1`, SE `2`, physical/dice `3`, N/A `255`.
- derivation path: `u16 LE length || u32 LE components`.
- AccountIdentity commits to key source + account index + stable public identity.
- SessionIdentity is per product session and only binds attempt/handle lifetime.
- `attempt_id = Keccak256("shlosilo/attempt/v2" || RequestDigest || SessionIdentity || attempt_nonce(u64 LE))`.

## 6. RNG pipeline

- Root entropy: exactly 32 bytes.
- HKDF-SHA256, salt 32 zero bytes, OKM 32 bytes.
- Info: `label || context[32] || purpose_index(u32 LE) || sub_index(u32 LE)`.
- Stream: `rand_chacha 0.3.1` `ChaCha20Rng`, 20 rounds, 32-byte seed, 64-bit block counter, stream id 0.
- TxKey/BP+/CLSAG/Export labels and indices are fixed in the parent spec.
- Zero scalars are rejected and sampled again.
- Export nonce is 8-byte little-endian and consumed before Schnorr `k`.

## 7. Output policy

- Global: logical atomicity + sanitized failure.
- Per carrier: transactional output only after staging memory is quantified and approved.
- C failure returns `*out_len = 0`; secret-bearing written regions are sanitized.

## 8. Reconciliation list

- `ReviewedDigest` remains a data type; `ReviewedRequest` is the new affine wrapper.
- Old raw-entropy production APIs are removed after all carriers migrate.
- `purpose_rng` and `RngPurpose` become crate-private.
- `write_construction_data` is conformed to the authoritative Appendix A encoding, including rejection of `Option::None` source holes.
- Test-support moves to a dev-only crate and uses the same `from_platform` boundary.
