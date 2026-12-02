# Product scan status feedback

Status: approved design, implementation pending.

## Problem

The product scan page's second text row is blank while a key session is live. A QR that does not belong to the current stage can therefore look like a camera aiming problem: the operator gets no confirmation that the symbol was decoded but rejected. The existing post-XMR-pairing filter prevents stale QR types from poisoning request assembly, but its wording only names the next action and does not say that the scanned QR was wrong.

## Scope

Change only the LuckyFox product scan page's fixed second text row and the product controller's fixed notices. Keep the six-row layout, live view, frame counters, duplicate counter, session-liveness row, key mapping, and request assembly unchanged.

## State table

| Condition | Second-row text |
|---|---|
| No live key session, no transient notice | `scan seed plate first` |
| Live key session, no transient notice | `scanning` |
| No live session; a request UR or unrelated non-UR QR was decoded | `wrong qr: seed plate` |
| Live session; an unrelated non-UR QR was decoded | `wrong qr` |
| Live session; an unknown or explicitly unsupported UR type was decoded | `wrong qr` |
| XMR pairing complete; a UR other than `xmr-txunsigned` was decoded | `wrong qr: unsigned tx` |
| Request assembly completed | `computing` |

All strings are fixed ASCII vocabulary and fit the 21-column body row. No QR-derived text or UR type name is displayed.

## Transitions

- Scan entry clears the transient notice; the default row is derived from the actual `Option<KeySession>`.
- Every decoded QR clears the previous notice before classification.
- A valid plate stops the scan and creates or replaces the session; the next scan defaults to `scanning`.
- A valid request frame passes to the assembler and returns the row to its default state.
- A rejected symbol sets its fixed notice and is consumed before assembly.
- Captures with no symbol do not clear a notice, preventing flicker while the operator moves the camera.
- Known pairing and signing UR types continue to pass through forms' `ur::type_table`; unknown and explicitly unsupported types are consumed as `wrong qr`.

## Non-goals

- No new rows, pages, animations, sounds, or camera behavior.
- No change to the diagnostic `--scan` layout.
- No change to request assembly, signing, review, or export semantics.
- No raw UR type names, error codes, paths, or payload bytes on screen.

## Verification

- Add failing tests for the default `scanning` row, each wrong-stage notice, unknown/unsupported UR rejection, known pairing pass-through, and notice clearing.
- Pin every new fixed string byte-exactly and assert ASCII plus `len <= 21`.
- Run the LuckyFox crate tests and clippy, then the full gate batch.
- Rebuild after commit, verify the on-device identity string, and repeat the XMR output/key-image -> unsigned transaction scan on the board.
