# Product scan input and status feedback

Status: implemented.

## Problem

The product scan page used to say `scanning` even while the operator was still aiming, and a
decoded symbol that did not belong to the active request could look like a camera problem. The
assembler also treated a valid single-frame request after an incomplete multipart set as damaged
CBOR, and the product controller allowed a different known UR type to enter the active set where
it could be ignored.

## Scope

Change the LuckyFox product scan input state machine and its fixed second text row. Keep the
six-row layout, live view, frame counters, duplicate counter, session-liveness row, key mapping,
signing, review, and export semantics. The request-assembly change is deliberately narrow: a
valid complete single-frame request allowed at the current stage and matching the active UR type
supersedes an incomplete multipart set.

## State table

The transient notice has highest priority; otherwise the row is derived from session liveness
and the idle debounce.

| Condition | Second-row text |
|---|---|
| No live key session, idle, no transient notice | `scan seed plate first` |
| Live key session, idle before the first symbol or after the no-symbol debounce, no transient notice | `point camera at QR` |
| Live key session, active after a decoded symbol, no transient notice | `scanning` |
| No live session; a request UR or unrelated non-UR QR was decoded | `wrong qr: seed plate` |
| Live session; an unrelated non-UR QR was decoded | `wrong qr` |
| Live session; an unknown or explicitly unsupported UR type was decoded | `wrong qr` |
| Live session; a different known UR type from the active set was decoded | `wrong qr` |
| XMR pairing complete; a UR other than `xmr-txunsigned` was decoded | `wrong qr: unsigned tx` |
| Request assembly completed | `computing` |

All strings are fixed ASCII vocabulary and fit the 21-column body row. No QR-derived text or UR
type name is displayed.

## Input state machine

- Scan entry clears the transient notice and active UR type, and resets the page to idle.
- Every decoded symbol clears idle before product classification. A decoded no-symbol capture
  leaves an already-idle page idle; once active, the first such capture keeps `scanning` and
  the second consecutive one returns to `point camera at QR`. A transient notice still
  overrides the default row.
- The first assembler-accepted frame latches its exact UR type. Later frames must match that
  type ASCII-case-insensitively; a different known type is consumed as `wrong qr` before
  assembly, preserving the active set and key session.
- Empty type names and names longer than 64 bytes are rejected before the existing stage/type
  table policy is applied.
- After XMR output -> key-image pairing, only `xmr-txunsigned` remains allowed.
- A valid complete single-frame request that is allowed at the current stage and matches the
  active UR type is assembled immediately and supersedes any incomplete multipart set; the two
  shapes are not a fatal mixed-session error.
- New-scan and invalidating product transitions clear the latched type: main, camera, both
  export entries, sign completion, pairing completion, signed transaction, export emit, error,
  and plate import.
- A decoded symbol resets the miss count and clears idle. One decoded capture with no symbol
  keeps an active scan in `scanning` and leaves an idle scan at `point camera at QR`; two
  consecutive decoded no-symbol captures return an active scan to `point camera at QR`.
  Captures skipped by the view cadence do not call the debounce and do not change its state.
- Captures with no symbol do not clear a transient notice, preventing flicker while the operator
  moves the camera.

## Non-goals

- No new rows, pages, animations, sounds, or camera hardware changes.
- No change to the diagnostic `--scan` layout.
- No change to signing, review, export, dependency, vendor, or limits behavior.
- No raw UR type names, error codes, paths, or payload bytes on screen.

## Verification

- Pin every fixed scan string byte-exactly and assert ASCII plus `len <= 21`.
- Cover idle defaults and debounce, active-type acceptance/rejection and reset transitions,
  post-pairing filtering, real Sparrow multipart fixtures, accepted-type callbacks, and
  single-frame supersession.
- Run `pin_failure_text`, the LuckyFox binary tests, `product_dry_run`, LuckyFox all-target
  clippy with `-D warnings`, and `cargo fmt --all -- --check`.
