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

`SigningRequestContext.network` is a fallback, not the identity value. The effective identity network is request-derived: BTC uses the same PSBT derivation coin-type inference as the review face; ETH transaction/typed-data requests accept any nonzero payload chain ID, store the real EIP-155 ID in `RequestIdentity.evm_chain_id`, and keep known IDs `1`, `11155111`, and `5` mapped to EthereumMainnet, EthereumSepolia, and EthereumGoerli. Other nonzero IDs use EthereumMainnet as a neutral chain-family fallback while `evm_chain_id` carries the real identity. Chain ID `0` and envelope/payload chain-ID mismatches are rejected with `NetworkUnrecognized`. Personal-sign requests and typed data without `domain.chainId` remain chainless (`evm_chain_id = 0`). XMR uses the selected network. When the request carries no network, the fallback is used only if it belongs to the same chain, otherwise the chain default (BTC mainnet, ETH mainnet, XMR mainnet) is used. This keeps the identity consistent with the review and signer instead of committing a cross-chain fallback.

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
- `network_id`: existing `Network` discriminants; for ETH this is only the chain-family fallback, not the EIP-155 identity.
- `evm_chain_id: u64`: `0` for non-ETH, personal-sign, or typed data without `domain.chainId`; otherwise the real EIP-155 chain ID. Unknown nonzero IDs are accepted, known `1`/`11155111`/`5` keep their EthereumMainnet/Sepolia/Goerli mappings, and other nonzero IDs use EthereumMainnet as a neutral fallback. Chain `0` and envelope/payload mismatches are rejected.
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
- TxKey/BP+/CLSAG/Export/ExportKeyImage labels and indices are fixed in the parent spec.
- Zero scalars are rejected and sampled again.
- Export nonce is 8-byte little-endian and consumed before Schnorr `k`.
- Pairing per-output key-image signatures use the independent `ExportKeyImage` stream; the envelope `ExportEncrypt` stream is reserved for nonce then `k`.
- XMR transaction context v2 is `Keccak256("shlosilo/xmr/tx-context/v2" || RequestDigest || tx_ordinal(u32 LE) || construction_len(u64 LE) || canonical_construction_bytes)`.
- Export context v2 is `Keccak256("shlosilo/xmr/export-encrypt/ctx-v2" || request_binding[32] || container_or_payload)`; signed txset uses `RequestDigest` plus the canonical signed container, pairing uses the pairing attempt id plus the exact payload. Wire nonce bytes remain big-endian.
- Taproot `aux_rand` is `HKDF-SHA256(IKM=request_entropy[32], salt=32 zero bytes, info="shlosilo/btc/taproot-aux/v2" || RequestDigest || input_index(u32 LE) || bip341_sighash[32], OKM=32)`; missing/non-32-byte entropy is rejected with no zero fallback.

## 7. Output policy

- Global: logical atomicity + sanitized failure.
- Per carrier: transactional output only after staging memory is quantified and approved.
- C failure returns `*out_len = 0`; secret-bearing written regions are sanitized.

## 8. Reconciliation list

- `ReviewedDigest` remains a data type; `ReviewedRequest` is the new affine wrapper.
- Old raw-entropy production APIs are removed after all carriers migrate.
- `purpose_rng` and `RngPurpose` become crate-private.
- `write_construction_data` is conformed to the authoritative Appendix A encoding, including rejection of `Option::None` source holes. The historical `use_rct` byte is wallet2's `construction_flags` bitfield (`0x01` RingCT, `0x02` view tags); known values `0..=3` are preserved and unknown bits are rejected.
- Test-support moves to a dev-only crate and uses the same `from_platform` boundary.

## 9. Phase 2 interface freeze — handle-backed production surface (2026-12-18)

Status: frozen for implementation. This section supersedes the provisional identity-bytes `shlosilo_review_open_ffi` shape in §3 and completes the operational parameters that §3 omitted. §2 handle rules and §4 error codes remain authoritative; §9.5 adds `-50` for callback re-entry.

### 9.1 Production entry policy

- Every production signing or pairing operation uses `source -> request-entropy -> prepared-attempt` handles. No production entry accepts a reusable raw-entropy slice.
- Remove `shlosilo_sign_ffi`, `shlosilo_sign_ur_ffi`, `shlosilo_sign_typed_ffi`, `shlosilo_sign_session_ffi`, `shlosilo_sign_session_view_ffi`, `shlosilo_review_ffi`, `shlosilo_review_session_ffi`, and `shlosilo_xmr_pairing_ffi` after all callers migrate. This includes the deterministic `shlosilo_sign_ffi`: leaving it would preserve a production path that bypasses `ReviewedRequest`/`PreparedAttempt`.
- Remove the no-session fixture signing fallback from `flux/forgebox/src/tasks/product_task.c`. Host-only tests construct a real `KeySession`; production review/sign always borrows a live session.
- Keep the non-signing surface: `shlosilo_sign_ws_len`, scratch queries, UR codecs, key-source/session handles, account/export entries, type-policy queries, and review pagination helpers.

### 9.2 Handle workspace model

- One live handle occupies one caller-owned workspace. The workspace begins with an internal `#[repr(C)]` header: `magic: u32 = 0x5348_4c53`, `state: u8`, `kind: u8`, `reserved: u16`, `generation: u64`, `payload_len: u32`, `reserved2: u32`.
- States: `Empty=0`, `Occupied=1`, `Consumed=2`, `Closed=3`, `Failed=4`, `Poisoned=5`. Kinds: `Source=1`, `RequestEntropy=2`, `ReviewedRequest=3`, `PreparedAttempt=4`.
- The caller zero-initializes the workspace before first use and aligns it to `SHLOSILO_RNG_HANDLE_ALIGN = 8`. `open` initializes a zero header; reusing a closed/consumed/failed workspace increments its generation and invalidates every old alias. An occupied workspace, wrong kind, bad magic, or poisoned state is rejected.
- Generation `u64::MAX` is terminal: the workspace becomes `Poisoned`; wraparound is forbidden.
- Every opaque handle stores the workspace pointer and the generation issued at open. Every access checks pointer, alignment, minimum length, magic, kind, state, and both generations.
- Opaque handle pointers are copyable aliases. After reading and validating the handle value, implementations must derive payload access from the handle's stored workspace and typed payload offset; they must not cast the caller's alias pointer itself to a payload type.
- Capacity is a runtime query, never an ABI constant:
  ```c
  unsigned shlosilo_entropy_source_ws_len(void);
  unsigned shlosilo_request_entropy_ws_len(void);
  unsigned shlosilo_review_handle_ws_len(const char *type_name); /* 0 = unknown type */
  unsigned shlosilo_attempt_ws_len(void);
  unsigned shlosilo_review_lines_cap_ffi(void);
  unsigned shlosilo_sign_output_cap_ffi(void);
  ```

The handle-backed review query uses `shlosilo_review_handle_ws_len`. The legacy
no-argument `shlosilo_review_ws_len` and `shlosilo_review_session_ws_len` are
removed in Task 2.3d; `shlosilo_review_handle_ws_len` is the only C
review-workspace query.
`review_lines_cap_ffi` and `sign_output_cap_ffi` are pure profile-derived
capacity queries; they do not call entropy, access handles, or depend on the
chain axis.

- The review workspace contains the handle plus the existing type-dependent review/PSBT workspace. The sign workspace remains the separate `shlosilo_sign_ws_len()` allocation.
- C callers must keep each workspace live and unaliased for the handle lifetime. Request bytes and the borrowed `KeySession` must stay live and immutable until the review/attempt is consumed or closed. These are explicit C preconditions; the handle checks do not claim to prove pointer liveness.

### 9.3 High-level review context

The carrier does not serialize `RequestIdentity` and does not classify PSBT inputs. It supplies only staged presentation/key-source facts:

```c
typedef struct {
    const uint8_t *type_tag;
    unsigned type_tag_len;
    uint8_t network_fallback;
    uint8_t tail_view;
    uint8_t key_source_id;
    const uint8_t *account_id; /* NULL = derive from the bound KeySession seed */
} ShlosiloSigningRequestContext;
```

`type_tag`, context, and `account_id` need only be valid during `shlosilo_review_open_ffi`; forms copies them into the review workspace. `request` and `session` remain borrowed for the handle lifetime. Forms parses the raw type tag, classifies algorithm/network/tail, derives the stable account commitment when requested, builds the exact `ReviewView`, hashes its canonical lines, and creates the `ReviewedRequest`.

For BTC, `review_open` derives the master fingerprint from the bound `KeySession` when one is present and uses it for output ownership/change classification. The C context and ABI stay unchanged; keyless callers still receive no ownership classification. The derived fingerprint affects review lines and the review digest, not `RequestIdentity` or `AttemptId`.

### 9.4 Frozen C-ABI functions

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

int shlosilo_request_entropy_close_ffi(ShlosiloRequestEntropy **entropy);

int shlosilo_review_open_ffi(
    const struct KeySession *session,
    const uint8_t *request, unsigned request_len,
    const ShlosiloSigningRequestContext *context,
    const uint8_t session_id[32], uint64_t attempt_nonce,
    uint8_t *ws, unsigned ws_len,
    uint8_t *out_lines, unsigned out_lines_len,
    unsigned *out_used, unsigned *out_line_count,
    unsigned *out_flags, unsigned *out_in_out,
    uint64_t *out_break_mask,
    ShlosiloReviewedRequest **out_review);

int shlosilo_review_close_ffi(ShlosiloReviewedRequest **reviewed);

int shlosilo_review_entropy_requirement_ffi(
    const ShlosiloReviewedRequest *reviewed); /* 0=None, 1=Once, negative=error */

int shlosilo_review_attempt_id_ffi(
    const ShlosiloReviewedRequest *reviewed,
    uint8_t out_attempt_id[32]);

int shlosilo_attempt_prepare_ffi(
    ShlosiloReviewedRequest *reviewed,
    ShlosiloRequestEntropy *entropy, /* NULL for deterministic */
    uint8_t *ws, unsigned ws_len,
    ShlosiloPreparedAttempt **out_attempt);

int shlosilo_attempt_close_ffi(ShlosiloPreparedAttempt **attempt);

int shlosilo_sign_prepared_ffi(
    ShlosiloPreparedAttempt *attempt,
    const struct WalletKiRecord *ki_records, unsigned ki_records_len,
    uint8_t *out, unsigned out_cap, unsigned *out_len,
    uint8_t *ws, unsigned ws_len,
    uint8_t *scratch, unsigned scratch_len);

int shlosilo_pairing_attempt_id_ffi(
    const uint8_t *payload, unsigned payload_len,
    const uint8_t session_id[32], uint64_t attempt_nonce,
    uint8_t out_attempt_id[32]);

int shlosilo_xmr_pairing_prepared_ffi(
    const struct KeySession *session,
    const uint8_t *payload, unsigned payload_len,
    const uint8_t session_id[32], uint64_t attempt_nonce,
    const uint8_t expected_attempt_id[32],
    ShlosiloRequestEntropy *entropy,
    uint8_t *out, unsigned out_cap, unsigned *out_len,
    uint8_t *ws, unsigned ws_len,
    struct WalletKiRecord *ki_records_out, unsigned ki_records_cap,
    unsigned *ki_records_actual);
```

Lifecycle details:

- Every pointer-to-pointer out-param is set to `NULL` before validation. Close entries set `*handle = NULL` first, then validate the incoming handle.
- `attempt_prepare` validates its output workspace before consuming inputs. After that point it consumes both review and entropy on success or semantic failure; mismatch returns `-47`, requirement mismatch returns `-48`.
- `sign_prepared` and `xmr_pairing_prepared` retain the existing pure-probe convention: `ws == NULL` writes the required workspace length to `*out_len` and returns before handle validation, parsing, key access, callback, or signer. Under-capacity returns `-20` with the required length and leaves the attempt/entropy valid for a retry.
- Once actual signing/pairing begins, the attempt/entropy is consumed on every outcome. Failure sets lengths to zero and sanitizes written output. `out_cap < SIGN_OUTPUT_BUF_MAX_LEN` is `-49`; workspace under-capacity remains `-20`.
- `prepare` moves review/entropy state into the attempt workspace. The review and entropy workspaces may be closed/freed after successful prepare; the attempt workspace must remain live until sign/close.
- `review_open` writes the exact review lines/flags and the one-shot review handle in the same call. The handle does not authorize signing; the product state machine still owns confirmation.
- `review_attempt_id` is a pure query over the live review handle: it validates the handle, zeros `out_attempt_id` before validation, writes the stored 32-byte signing attempt id on success, and never calls entropy, parses the request, accesses key material, or consumes the review. C callers use it to acquire request entropy bound to the exact reviewed request before `attempt_prepare`.
- Output ranges cleared before validation (`out_entropy`, `out_attempt_id`) must not overlap either the canonical workspace or the storage holding the caller-visible handle value.

### 9.5 Callback and error contract

- `fill` returns `0` after writing all 32 bytes, `-41` for unavailable/timeout, or `-42` for unhealthy. Other negative results map to `-41`. Acquire rejects an all-zero root with `-42`.
- The source workspace is marked busy before the callback. Re-entering any handle operation on that workspace returns `-50` (`ERR_HANDLE_REENTRY`).
- Source open never calls the callback; acquire calls it exactly once; all `*_ws_len` and requirement/attempt-id queries never call it.
- New stable codes: `-41..-49` exactly as §4, plus `-50 ERR_HANDLE_REENTRY`. Null opaque handles use `-43`; null ordinary arguments remain `-2`; stale generation uses `-45`; consumed/closed aliases use `-44`.

### 9.6 Pairing attempt binding

```text
pairing_attempt_id =
  Keccak256("shlosilo/pairing-attempt/v1"
         || payload_len(u64 LE) || payload
         || session_id[32] || attempt_nonce(u64 LE))
```

The shell and ForgeBox use nonce zero per product session; the domain separates pairing from signing. The generic acquire binds the fresh root to this id. `xmr_pairing_prepared` receives `session_id` and `attempt_nonce` explicitly, recomputes the id from the exact payload/session/nonce, and compares it with both `expected_attempt_id` and the entropy handle's bound attempt id before consuming entropy. The Rust shell pairing path uses the same forms-owned helper and a `RequestEntropy` consumer instead of deriving an export RNG directly from a raw root.

### 9.7 TOCTOU and failure atomicity

- Review open stores the request digest and borrowed request/session pointers in the review workspace. The caller must not mutate request or session memory while the handle lives.
- Sign prepared recomputes the request digest after the last callback and before consuming the request. A mismatch returns `-46`, consumes the attempt, and publishes no artifact.
- Close/consume/failure paths zeroize handle-owned secret state. Source failure leaves the source retryable unless it is explicitly closed; request-entropy and prepared-attempt handles are one-shot.

### 9.8 ForgeBox lifecycle freeze

- ForgeBox opens a source per randomness-consuming request, acquires one request-entropy handle, then closes the source immediately. No process-level entropy cache is introduced.
- The review handle lives across the review pages and is closed on cancel/refusal/failure. Confirmation queries the entropy requirement, acquires entropy only for `Once`, prepares the attempt, and signs.
- Pairing keeps the key session across beats but uses a fresh source/request-entropy pair per exchange.
- The no-session fixture fallback is removed from production. C-host regressions that need a signing key open a real test `KeySession` through the existing key-source surface.

### 9.9 Migration coverage matrix

| Old surface | Replacement |
|---|---|
| `shlosilo_sign_ffi`, `shlosilo_sign_ur_ffi`, `shlosilo_sign_typed_ffi` | `review_open` → optional `request_entropy_acquire` → `attempt_prepare` → `sign_prepared` |
| `shlosilo_sign_session_ffi`, `shlosilo_sign_session_view_ffi` | same handle chain, with `KeySession` borrowed by `review_open` |
| `shlosilo_review_ffi`, `shlosilo_review_session_ffi` | `shlosilo_review_open_ffi` (view + handle) |
| `shlosilo_xmr_pairing_ffi` | `pairing_attempt_id` → `request_entropy_acquire` → `xmr_pairing_prepared` |
| Direct `TrngFillChecked` in `product_task.c` | callback passed to `entropy_source_open` |
| Rust shell pairing raw-root RNG | forms pairing attempt id + `RequestEntropy` consumer |

ABI version moves from `v0.8.0` to `v0.9.0` because the exported signing/review/pairing set is removed and replaced.
