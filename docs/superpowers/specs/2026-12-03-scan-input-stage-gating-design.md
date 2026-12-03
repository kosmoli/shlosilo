# Scan Input Stage Gating Design

**Status:** Implemented and device-verified (2026-12-03)

**Scope:** LuckyFox product scan input classification; shared product dry-run behavior

**Supersedes:** The “any scan state accepts a plate” rule in `2026-12-03-scan-session-feedback-design.md` D1/D2/D3 and its state-table rows for plate import after XMR pairing

## Implementation Evidence

- Task 1: `2895cbe` adds the top-of-`handle_text` paired-stage gate and unit coverage.
- Task 2: `784d4e6` adds the real owner-plate dry-run regression for plate → pairing → plate → pairing.
- Host verification: full LuckyFox suite passed (283 unit + 7 dry-run + 2 review-page tests; 1 ignored), clippy `--all-targets -D warnings` passed, fmt and diff checks passed, and the full 46-step gate batch passed on clean HEAD `88db1c1`.
- Regression potency: disabling only the paired-stage guard made the dry-run test fail on the second plate and reproduce `SIGN FAILED`; restoring the guard returned the test to green.
- Device verification: firmware `v0.5.0-poc4+88db1c1` (SHA-256 `3cc7ff020d4b477d124949ad310dd20d22789b479f462bb35ddb689515b6831c`) completed the four-step sequence. The final real transaction run emitted one 8996 B `xmr-keyimage` (SHA-256 prefix `13705356bbbcbf95`) and one 6967 B `xmr-txsigned` (prefix `1c3621bd528c6fab`). No new OOM occurred after tmpfs test artifacts were removed.

## Problem Evidence

A device run loaded a plate, completed XMR pairing, then scanned another plate during the unsigned-transaction stage. The device accepted the plate, cleared `xmr_paired`, and accepted the pairing request again. The log shows three `xmr-keyimage` emissions with the same digest. A later signing attempt reached the fixed `SIGN FAILED` page.

The code path explains the state corruption:

- `flux/luckyfox/src/product.rs::handle_text` decodes BIP-39/Standard/Compact plates before it evaluates the current UR stage.
- `ProductUiState::plate_imported` sets `xmr_paired = false`.
- The existing test `replacing_the_plate_resets_the_post_pairing_filter` pins this old behavior.

The exact cryptographic refusal is not logged, but the state transition that permits stale pairing/KI state to be reused after a session change is confirmed.

## Decision D5 — Gate scan inputs by product stage

Stage validation runs before plate decoding and before any session, active-type, staged-request, or retention mutation. The normal input-start notice reset still applies.

| Product stage | Accepted inputs | Rejected input notice |
|---|---|---|
| No live key session | Valid seed plate only | `WRONG QR: SEED PLATE` |
| Live session, pre-pairing | Seed plate plus the protocol request for the active flow | `WRONG QR` |
| XMR pairing complete; unsigned stage | `xmr-txunsigned` only | `WRONG QR: UNSIGNED TX` |

For BTC and ETH, the pre-pairing request is the unsigned transaction/signing request. For XMR, the pre-pairing request is the pairing request; after it completes, the only accepted input is `xmr-txunsigned`.

In the XMR unsigned stage, every non-`xmr-txunsigned` input is rejected before classification, including:

- same-seed plate;
- different-seed plate;
- malformed or unreadable plate;
- `xmr-output`, `xmr-keyimage`, BTC/ETH requests;
- unknown or malformed QR text.

Rejection returns `TextAction::ConsumedWith("WRONG QR: UNSIGNED TX")`. The normal input-start notice reset still applies: any prior transient notice is replaced by this fixed rejection and the plate latch is cleared. Rejection leaves all of the following unchanged:

- live `KeySession` and its seed;
- `xmr_paired`;
- active UR type;
- staged request and pairing/KI retention.

The existing two-no-symbol debounce clears the transient notice and returns the row to `POINT CAMERA AT QR`.

## Pre-pairing Plate Semantics

The approved plate behavior remains unchanged before XMR pairing:

- No session: valid plate creates a session and shows `KEY LOADED`.
- Same seed: keep the session, consume without stop, show `KEY LOADED`.
- Different seed: replace the session, show `KEY REPLACED`, and use the existing stop/retention-clear path.
- Invalid plate: keep the session and show the existing fixed rejection vocabulary.

BTC/ETH therefore continue to allow plate replacement while waiting for a signing request. XMR allows it only while waiting for the pairing request.

## Implementation Shape

Add one stage predicate at the top of `handle_text`:

1. If `state.xmr_paired` is true, accept only bytes whose extracted UR type is `xmr-txunsigned` (ASCII case-insensitive).
2. Otherwise run the existing plate and UR classification unchanged.
3. Keep the file/dry-run request path on the same `request_type_allowed` predicate.

No new page, row, timer, persistent state, or UI vocabulary is introduced.

## Acceptance Tests

1. Paired stage + same plate: `WRONG QR: UNSIGNED TX`; session seed unchanged; `xmr_paired` remains true.
2. Paired stage + different plate: same rejection; session seed unchanged; no stop/restart.
3. Paired stage + malformed plate: same rejection; session and stage unchanged.
4. Paired stage + pairing/output/keyimage request: same rejection; no staging and no new key-image emission.
5. Paired stage + `xmr-txunsigned`: passes, including uppercase UR type.
6. Paired stage + rejected input + valid unsigned: the valid request still passes and clears the notice.
7. Pre-pairing same/different plate tests retain their current `KEY LOADED` / `KEY REPLACED` behavior.
8. Product dry-run covers plate → pairing → plate → pairing using the pairing fixture's real owner plate (`[0x22; 32]` entropy) and proves the second pairing is rejected without a second `xmr-keyimage` emission.
9. Full forms + LuckyFox tests, clippy, fmt, and the repository gate suite pass.

## Non-Goals

- No change to signing, derivation, pairing, or export payload bytes.
- No change to the six-row layout or fixed UI vocabulary.
- No change to BTC/ETH pre-pairing plate replacement.
