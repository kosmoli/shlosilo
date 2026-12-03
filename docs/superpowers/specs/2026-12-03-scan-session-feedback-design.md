# Scan Session Feedback and UI Case Design

**Status:** Approved for implementation (2026-12-03)

**Scope:** LuckyFox product carrier + shared forms review/failure/export vocabulary

**Supersedes:** The sticky-notice rule in `2026-12-02-scan-input-state-machine-design.md` and the lowercase UI examples in `2026-12-02-scan-status-feedback-design.md`

**Partially superseded by:** `2026-12-03-scan-input-stage-gating-design.md` D5. Plate import is no longer accepted after XMR pairing; the “Any scan state” plate rows below are historical for that stage.

## Problem Evidence

Two device observations expose separate state-machine defects:

1. After a seed plate is imported, the same plate remains in the camera field. The current handler returns `TextAction::Stop`, the product loop clears retention and re-enters scanning, and `before_ur` marks the page non-idle before classification. The plate is decoded again, so the UI repeatedly shows `scanning` even though no new request can advance. A different plate already replaces the session, but there is no explicit feedback and the old plate can immediately replace it back.
2. `wrong qr` is stored as a page notice. The two-capture no-symbol debounce changes `idle` back to true but never clears the notice, so `wrong qr` remains on screen after the operator moves the camera away.

## Decisions

### D1 — Compare plate identity before replacing the session

A valid BIP-39, StandardSeedQR or CompactSeedQR plate is decoded into a candidate `KeySession`. Compare the candidate seed with the live session seed:

- Same seed: keep the existing session unchanged and show `KEY LOADED`.
- Different seed with a live session: replace the session and show `KEY REPLACED`.
- No live session: create the session and show `KEY LOADED`.
- Invalid plate: keep the existing session unchanged and keep the existing fixed rejection vocabulary.

The comparison is local and non-constant-time; it reveals only equality to the operator and does not cross a trust boundary.

### D2 — Keep a plate notice active until the camera leaves it

After a successful plate import, set `ProductUiState.plate_latched = true` and keep the corresponding notice. The latch stores no plate material and is not an identity lock.

- While latched, a valid plate with the same seed is consumed with the current notice. It must not stop/restart the scan or replace the session.
- A valid plate with a different seed is accepted immediately: clear the latch, replace the session, show `KEY REPLACED`, and use the existing stop path to clear old retention.
- A decoded non-plate symbol clears the latch and is processed normally.
- Two consecutive decoded captures with no QR symbol clear the latch and its notice.
- Leaving the scan page through main/camera/export/review/sign/error transitions clears the latch.

This models the physical fact that the camera sees one symbol at a time and prevents same-plate loops without storing plate material in UI state.

### D3 — Preserve the plate notice across the existing stop/restart boundary

Session creation or replacement still returns `TextAction::Stop`; this is required because the product loop clears the old session's memory/KI/history after the scan returns. Same-seed confirmation returns `ConsumedWith` and does not clear retention. On the next scan entry after creation/replacement:

- Clear the active UR type as usual.
- Preserve `notice` and `plate_latched` when the latch is set.
- Initialize the camera page with that preserved notice.

No request may be staged before the existing retention-clear path has run.

### D4 — Transient notices expire on the idle debounce

`WRONG QR`, `WRONG QR: SEED PLATE`, `WRONG QR: UNSIGNED TX`, `KEY LOADED`, and `KEY REPLACED` are transient. After two consecutive `Qr::None` decode results, clear both the page notice and the product notice/latch. `COMPUTING` is set only after assembly has ended and is therefore unaffected.

The six-row layout remains unchanged.

## State Machine

| Current state | Event | Next state | Session / retention | Second row |
|---|---|---|---|---|
| Idle, no session | No QR ×2 | Idle | unchanged | `SCAN SEED PLATE FIRST` |
| Idle, live session | No QR ×2 | Idle | unchanged | `POINT CAMERA AT QR` |
| Any scan state | Valid plate, same seed | Plate latched | keep session; existing stop path clears retention | `KEY LOADED` |
| Any scan state | Valid plate, no live session | Plate latched | create session; existing stop path clears retention | `KEY LOADED` |
| Any scan state | Valid plate, different live seed | Plate latched | replace session; existing stop path clears old retention | `KEY REPLACED` |
| Plate latched | Valid plate, same seed | Plate latched | unchanged; consume without stop | same plate notice |
| Plate latched | Valid plate, different seed | Plate latched (new notice) | replace session; existing stop path clears old retention | `KEY REPLACED` |
| Plate latched | Decoded non-plate | Normal scan | clear latch; classify symbol | normal/wrong-stage notice |
| Plate latched | No QR ×2 | Idle | unchanged | `POINT CAMERA AT QR` or need-session |
| Any active scan | Wrong-stage QR | Wrong notice | unchanged | fixed `WRONG QR: ...` |
| Wrong notice | No QR ×2 | Idle | unchanged | `POINT CAMERA AT QR` or need-session |
| Request complete | Assembled | Computing | staged request | `COMPUTING` |

## Interface Details

```rust
pub struct ProductUiState {
    // existing fields...
    pub plate_latched: bool,
}

impl ProductUiState {
    /// Start a camera scan. Preserve a latched plate notice across the retention-clear restart.
    pub fn begin_scan(&mut self);

    /// Record a successful plate import and its user-facing result.
    pub fn latch_plate(&mut self, words: &'static str);

    /// Clear transient notice state and the plate latch.
    pub fn clear_notice(&mut self);
}
```

`handle_text` classifies/decodes a plate before clearing notice state. Same-seed plates return `TextAction::ConsumedWith` and preserve the session; session creation/replacement uses a shared `import_plate` helper for BIP-39/Standard/Compact paths and returns `Stop` only when retention must be cleared.

`LuckyFoxCarrier::scan_product` calls `state.begin_scan()` and initializes `ScanPage.notice` from `state.notice` only while `plate_latched` is true.

`BoardScan::next_bytes` clears `ScanPage.notice` and product notice state when `Qr::None` reaches the existing two-miss idle threshold.

## Exact UI Vocabulary

All fixed UI strings are ASCII uppercase and at most 21 bytes:

- `SCAN QR`
- `KEY SESSION ALIVE`
- `COMPUTING`
- `SCANNING`
- `POINT CAMERA AT QR`
- `SEED PLATE UNREADABLE`
- `SEED PLATE REJECTED`
- `SCAN SEED PLATE FIRST`
- `WRONG QR`
- `WRONG QR: SEED PLATE`
- `WRONG QR: UNSIGNED TX`
- `KEY LOADED`
- `KEY REPLACED`

LuckyFox static pages/footer/count labels are uppercased at their source, including `SCAN REQUEST`, `HOME: CANCEL`, `HOLD K1=HOME`, `ANY KEY=HOME`, `FRAMES`, `DECODED`, `DUP`, `READY`, `K1 EXPORT K2 CAMERA`, `EXPORT`, `BOTH SELECT`, `HOLD K1 HOME`, `K1 PREV K2 NEXT`, `ERROR`, `ANY KEY HOME`, and `ANY=HOME`.

## Uppercase Policy

Uppercase applies only to fixed UI vocabulary. Request-derived content is byte-preserved:

- addresses (BTC, XMR, EIP-55);
- signed message text;
- typed-data field names, type names, and string values;
- exported payloads and QR contents;
- logs, build identity, network identifiers, and diagnostic output.

Implementation is at text-construction time, not in the panel renderer:

- `ReviewView::push_str` / `push_fmt` uppercase fixed vocabulary.
- `ReviewView::push_wrapped` preserves case for long dynamic values.
- New preserve-case helpers carry dynamic typed-data/function-name strings without transformation.
- Shared failure text and export screen labels are uppercased at their literal source.

No heuristic based on address shape is allowed.

## Non-Goals

- No seventh row and no layout change.
- No change to UR type judgment or request staging.
- No change to seed derivation, signing, or export payload bytes.
- No ForgeBox/Pico2 carrier-specific page rewrite in this round; they inherit shared forms vocabulary.
- No runtime allocation in forms production paths.

## Acceptance Tests

1. Same plate imported twice: session seed unchanged, first result `KEY LOADED`, repeat consumed without `Stop`.
2. Plate A then plate B while the plate notice is active: session seed becomes B, result `KEY REPLACED`, and the latch is re-armed for B.
3. Latched plate plus two no-QR captures: latch/notice clear and idle prompt returns.
4. Latched plate plus decoded non-plate: latch clears and normal stage validation runs.
5. Wrong-stage QR followed by two no-QR captures: `WRONG QR: UNSIGNED TX` clears to `POINT CAMERA AT QR`.
6. Existing retention-clear ordering remains intact after plate replacement.
7. Every fixed UI string is uppercase ASCII and ≤21 bytes where the scan row limit applies.
8. BTC/XMR/ETH addresses, signed messages, and typed-data dynamic strings remain byte-identical.
9. Full forms + LuckyFox tests, clippy, fmt, and the repository gate suite pass.
