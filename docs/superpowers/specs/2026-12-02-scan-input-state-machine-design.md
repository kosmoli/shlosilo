# Scan input state machine hardening

Status: approved; complete single-frame requests allowed at the current stage and matching the active UR type supersede incomplete multipart sets.

## Evidence

- Forgebox starts its scan status slot empty and shows `point camera at QR` on the metrics row (`flux/forgebox/src/tasks/product_task.c:2892-2895`). `scanning N%` is only painted while frames are being collected (`flux/forgebox/src/ui/shlosilo_ui.c:282-286`).
- The LuckyFox log for commit `b43f90c` contains one scan session that accepted 12 of 22 `xmr-output` frames, then ignored 90 frames, then recorded `qr=ok` immediately before `sign failed / request container damaged`.
- The supplied static pairing QR decodes as a single-frame `ur:xmr-output/...` message.
- `flux/luckyfox/src/scan.rs:297-303` currently treats any valid single-frame UR arriving during multipart collection as `UrPayloadInvalidCbor` and ends the scan. The payload is not damaged; the session contains two message shapes.
- `flux/luckyfox/src/product.rs:310-317` only restricts UR types after XMR pairing. Before pairing, every known supported type passes, so an `xmr-txunsigned` frame can enter an active `xmr-output` set and be ignored by the fountain decoder.

## Proposed state machine

1. Scan entry clears the active UR type and starts in `idle`.
2. A decoded symbol clears `idle` before classification. A decoded no-symbol capture leaves an already-idle page idle; once active, two consecutive decoded captures with no symbol return to `idle`. Skipped decode cadence turns do not count.
3. The second row is, in priority order: transient fixed notice; `point camera at QR` while idle with a live session; `scanning` while a live session has decoded input; `scan seed plate first` without a session.
4. The first accepted request frame records its exact UR type. Later frames with a different type are consumed as `wrong qr` before assembly, preserving the active set and key session.
5. Malformed or contradictory frames of the same active type remain non-fatal and do not replace the active type.
6. After XMR pairing, only `xmr-txunsigned` may enter assembly.
7. A complete single-frame request that is allowed at the current stage and matches the active UR type, arriving during multipart collection, discards the incomplete set and is accepted.

## Approved decision

When a complete, valid single-frame request that is allowed at the current stage and matches the active UR type arrives while a multipart set is incomplete, discard the incomplete multipart set and accept the single-frame request. The scan continues normally and the operator does not need to cancel or rebuild the session.

## Security invariants

- No QR text, UR type name, payload byte, path, or error code reaches the screen.
- Wrong-stage input cannot change the active UR type, frame counts, retained key images, or key session.
- A shape change is not reported as container damage.
- Recoverable input errors keep the scan page alive; capacity/resource failures remain fail-closed.
- The active type is set only after the assembler accepts a frame, never from an unvalidated header.

## Verification plan

- Red tests for: idle `point camera at QR`; transition to `scanning` only after decode; two-miss idle return; wrong-type frame during active multipart collection; valid single-frame arrival during multipart collection; session and active-set survival after rejection.
- Byte-exact pin and ASCII/length check for `point camera at QR`.
- Re-run the supplied single-frame pairing QR after a partial multipart set on the board and confirm no failure page.
- Re-run an `xmr-output` partial set, scan an `xmr-txunsigned` frame, confirm `wrong qr`, then finish the original `xmr-output` set.
