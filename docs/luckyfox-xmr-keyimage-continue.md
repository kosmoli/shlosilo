# LuckyFox XMR key-image continuation

## Problem

`xmr-keyimage` is presented in a full-screen QR carousel after the first XMR camera leg. The current carousel accepts only the two-key chord to continue scanning. Dismissing with a K1 hold returns to `MAIN` and zeroizes the key session. An operator who has not finished copying the key images therefore cannot start the unsigned-transaction leg without importing the seed plate again.

## Decision

Add a continuation gesture that exists only for the `xmr-keyimage` carousel:

- K2 short press exits the carousel with `CarouselExit::Next`.
- `CarouselExit::Next` maps to `ProductDecision::ContinueScan`.
- `ContinueScan` keeps the key session, key-image records, and exchange history intact, then opens the camera for the unsigned transaction.
- The two-key chord keeps its existing `ContinueScan` meaning.
- K1 hold keeps its existing `MAIN` plus zeroize meaning.
- K1 short press remains ignored.
- No other carousel type gains this gesture.

## State machine

```text
xmr-keyimage carousel
  ├─ K2 short press ──> Next ──> ContinueScan ──> SCAN(unsigned transaction)
  ├─ K1+K2 chord ─────> Chord ─> ContinueScan ──> SCAN(unsigned transaction)
  ├─ K1 hold >= 700 ms ─> Cancel ─> MAIN + zeroize
  └─ K1 short press ──> ignored
```

The transition reuses the existing `ProductUiState::pairing_finished()` path. It must not call `teardown_product`, clear the session, clear retained key images, or reset exchange history.

## Implementation seams

- `CarouselPolicy` gains a `Pairing` variant used only by `carousel_policy("xmr-keyimage")`.
- `CarouselExit` gains a `Next` variant.
- `carousel_exit` maps a K2-down state to `Next` only under `CarouselPolicy::Pairing`; chord and hold retain priority.
- `classify_product_result` maps `(Exchange, new_emit, Next)` to `ContinueScan`.
- `run_carousel` continues to call `settle_keys` before returning so the K2 press that dismisses the QR cannot be consumed again by the resumed scan page.

## Regression requirements

1. `xmr-keyimage` selects `CarouselPolicy::Pairing`; other types keep their existing policy.
2. Under `Pairing`, K2 short press returns `Next`, K1 short press returns nothing, chord returns `Chord`, and K1 hold returns `Cancel`.
3. `classify_product_result` maps `Next` to `ContinueScan`.
4. The existing product-loop transition remains the only path: no new teardown or session-clearing branch.
5. Full gate batch remains green.
6. On hardware, copy a key-image carousel with K2 and verify the next scan accepts `xmr-txunsigned` without re-scanning a plate.

## Non-goals

- No generic any-key dismissal for pairing carousels.
- No K2 long-press semantics.
- No new screen or footer; the carousel remains a full-screen QR.
- No change to signed-transaction zeroize timing.
