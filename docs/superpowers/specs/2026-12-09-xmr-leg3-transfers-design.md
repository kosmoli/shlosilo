# XMR leg-3 transfers for the keyed tail — design

Date: 2026-12-09
Status: implementation approved (pool #116)

## Goal

Let the keyed XMR sign path consume the `new_transfers` segment already carried by
wallet2's unsigned request, so a signer can produce the pubkey-keyed tail without
xmr-output / xmr-keyimage pairing retention. The indexed path keeps its existing
full-coverage policy and is not claimed as a beneficiary.

## Wire facts

`unsigned_tx_set` v2 serializes `txes` followed by `new_transfers`:
`(offset, total, details)`. `dump_tx_to_str` calls `export_outputs()` with the
default `all=false`, so the segment is a suffix: `details[i]` is wallet transfer
`offset + i`. After one pairing round the prefix is known and the segment may be
empty even though `total` remains the wallet's full transfer count.

Real stagenet fixtures (public lab entropy `0x22×32`):

| fixture | offset | total | count | sha256 |
|---|---:|---:|---:|---|
| `xmr_leg3_never_paired.bin` | 0 | 14 | 14 | `e7c79790…` |
| `xmr_leg3_after_pairing.bin` | 14 | 14 | 0 | `5a14229d…` |
| `xmr_leg3_offset8.bin` | 8 | 10 | 2 | `aa174432…` |

## Decisions

### D1 — optional parse, not a mandatory review cost

`UnsignedTx<'a>` gains:

```rust
pub transfers: Option<ExportedTransferDetails<'a>>,
```

`deserialize_unsigned_tx(bytes, pools)` remains the lightweight review/parser
entry and returns `transfers: None`; it keeps today's behaviour of ignoring the
remainder. A new `deserialize_unsigned_tx_with_transfers(bytes, pools,
details_out)` is used by the sign path. When a details pool is supplied:

- an absent remainder is accepted as empty for compatibility with our existing
  test serializer, which intentionally writes only the `txes` segment;
- a present remainder must parse with exact consumption;
- all output pubkeys, tx pubkeys and additional tx keys must decompress;
- malformed or over-cap input returns `Err`, never truncation.

This keeps the review workspace unchanged while making the sign path strict about
the data it consumes.

### D2 — one key-image primitive, two consumers

Extract the existing per-detail key-image derivation from
`compute_key_image_with_signature` into two shared pieces:
`derive_input_sk(view_sk, spend_sk, detail)` and
`key_image_from_input_sk(detail, input_sk)`. `compute_key_image` derives once
and returns the image; the pairing path derives once and reuses the same
`input_sk` for both the image and the existing ring signature. Candidate
selection remains main-tx-key first, then the indexed additional key, with
output-pubkey matching.

### D3 — caller-owned transfer pool

`SignWs` gains `transfers: &mut [ExportedTransferDetail]`. New cap:
`SIGN_WS_TRANSFERS = 128`. The layout query and carve remain the single source of
truth; no carrier-local size is introduced.

### D4 — keyed fill order and de-duplication

For `TxKeyImagesView::AllPlusRetained`, the tail is filled in this order:

1. all new outputs (existing behaviour);
2. leg-3 transfer details, each mapped to `output_pubkey -> key_image`;
3. fp-matched retained records not already present.

De-duplication is by output pubkey, matching wallet2's map assignment. A retained
record that disagrees with a freshly derived value still refuses. Capacity is
checked before every push; over-cap is `BufferTooSmall`.

### D5 — positional gap policy is view-specific

`KeyImagesPositionalView::WalletIndexedFull` keeps the existing poison-fill and
`KeyImageRecordMissing` gap refusal. `KeyImagesPositionalView::Empty` does not
require positional coverage: its safety comes from the signed transaction's own
vin key images plus the keyed map. Selected-source mismatch checks remain active.
Indexed behaviour and its pairing requirement are unchanged.

The only accepted combinations are `(WalletIndexedFull, Wallet2Owned)` and
`(Empty, AllPlusRetained)`. Both mixed pairs are rejected with
`ShlosiloErrorKind::BufferKindMismatch` before seed derivation or workspace work.

For `Wallet2Owned`, output ownership is exact: production sessions resolve the
retained `(major, minor)` indices captured during pairing, derive only those
candidates, and compare the full spend public key plus the wallet view-key
relation. A matching-record miss is final. Callers without matching records use
the legacy exact scan; no key-open subaddress cache is built. Ownership is
derived spend-public-key equality; `is_subaddress` is only a classification
hint and cannot suppress an exact match. `AllPlusRetained` does not consult
ownership because its contract includes every output.

### D6 — capacity widening lands after structure

Initial structural work keeps `SIGN_WS_PLAIN` and `SIGN_WS_TKI` unchanged so the
parser/fill can be tested independently. The follow-up capacity task sets:

- `SIGN_WS_PLAIN = UR_PAYLOAD_MAX` (61,440 B on the product profiles), because the
  decrypt scratch must hold any accepted plaintext container;
- `SIGN_WS_TKI = SIGN_WS_SPLITS + SIGN_WS_TRANSFERS + SIGN_WS_RETAINED` (currently
  64 + 128 + 128 = 320), the worst-case distinct keyed-map union.

Both constants remain Rust-internal layout breakdown and are excluded from the
generated C header. The C ABI exposes only the aggregate workspace requirement
through `shlosilo_sign_ws_len()`; C carriers query that function rather than
reproducing either expression.

Measured before the change: `ExportedTransferDetail` is 368 B, 128 entries are
47,104 B, and `SignWsLayout::compute().total` is 2,921,767 B on the host. The
workspace is caller-owned PSRAM/heap on ForgeBox and LuckyFox; the review path
does not allocate the new pool.

### D7 — wallet2 cold-map entries carry true receiver key images

For every wallet-owned output in `Wallet2Owned`, derive
`x = spend_sec + m + hs`, verify `x·G == P`, then emit `KI = x·Hp(P)`. The main
address uses `m = 0`; a subaddress uses the exact `(major, minor)` recovered by
the ownership lookup. A mismatch is `InvariantViolation`. The former
`hs·Hp(P)` value is not a receiver key image and must not enter wallet2's cold
map. The signer and cold-map helper share one `OutputDerivationPlan`, so change
and additional-key ECDH rules cannot drift: a non-change output uses `r_i·A_v`
only when additional keys are active and the destination is a subaddress;
otherwise it uses `r·A_v`. Ownership first validates the address key pair
(`view_pub = view_sec·G` for main, `view_pub = view_sec·sub_spend_pub` for a
subaddress), and the signer applies the same check to change. Secret
intermediates, including ECDH shared bytes/points and `8Ra`, are borrowed or
owned by `Zeroizing`/`SecretBytes`/`SecretScalar` from creation. `Ed25519Scalar::zeroize` drops the old key in place and installs a valid all-zero seed key; it must not take the allocating `from_keypair_bytes` error path. `AllPlusRetained` keeps its existing all-output shape and is outside this invariant.

## Acceptance

- Parser tests consume the three real fixtures and assert offset/total/count,
  exact consumption, curve validation, and absent-remainder compatibility.
- Keyed signing with no retention succeeds on the never-paired fixture and on the
  after-pairing empty-suffix fixture; indexed signing still refuses uncovered
  positions.
- Keyed map de-duplication and capacity refusal are pinned.
- Existing indexed/keyed golden tests remain byte-identical except for the
  approved `Wallet2Owned` true-KI correction; unchanged container regions are
  proven identical and the superseded fixtures are archived.
- Retained-index propagation/resolver tests, cache-retirement source guard,
  production QR FFI/rebind/Session routing, Seed-vs-Session byte parity, and the
  zero-KI, omit-`m`, and remove-`x·G == P` mutation red proofs are retained.
- Mixed additional-key standard self-pay matches the independent receiver
  oracle; main/subaddress view-key mismatch regressions fail closed; owned
  `8Ra` fields expose live-object Drop zeroization. Reverting the per-output
  predicate or either view-key guard produces a named red.
- `Ed25519Scalar::zeroize` is allocation-free and idempotent; the key-image
  noalloc runtime test reports zero steady-state allocations.
- Full gate batch, clean ForgeBox and LuckyFox builds, and real-device
  two-leg `xmr-txunsigned -> xmr-txsigned` acceptance with a real wallet and txid.

## Non-goals

- No wallet/protocol change and no request to make `export_outputs(all=true)`.
- No persistent transfer store.
- No new KeySource variant and no indexed pairing-saving claim.
