# Task 2.3c — ForgeBox product handle migration

## Goal

Replace the product flow's legacy raw-entropy review/sign/pairing calls with per-request `source → request-entropy → prepared-attempt` handles, remove the no-session fixture fallback, and preserve the existing UI/state-machine behavior and fixed failure vocabulary.

## Non-goals

- No forms crypto, chain-policy, vendor, limits, or device-UI changes.
- No new production C ABI and no legacy export removal; Task 2.3d owns export deletion.
- No fixture-key production fallback and no process-level entropy cache.

## Current inventory

- `review_gate` calls `shlosilo_review_session_ffi` / `shlosilo_review_ffi`, publishes `g_reviewed_digest`, and frees the review workspace before the review pages.
- `sign_run` calls `TrngFillChecked` directly, then `shlosilo_sign_session_view_ffi` or the no-session `shlosilo_sign_ur_ffi` / `shlosilo_sign_typed_ffi` fixture path.
- `pairing_run` calls `TrngFillChecked` directly, then `shlosilo_xmr_pairing_ffi`.
- `scan_ur_hit` has single-frame and multipart no-session fixture-arm branches.
- `key_session_close` closes only the key-source session; it has no request-handle cleanup.
- C-host regressions pin the legacy call shapes and fixture arm.

## Target lifecycle

### Product session

- Generate a 32-byte `g_session_id` once after every successful key-source open; use `attempt_nonce = 0` for the product session.
- Zeroize `g_session_id` in `key_session_close`.
- The session ID is an identifier, not signing entropy; it does not introduce an entropy cache.

### Per request

- Allocate each phase's workspaces from a zero-initialized, 16-byte-aligned PSRAM allocation. The review allocation stays live across pages into `sign_run`; sign/pairing allocate their own source/entropy/attempt/compute block. Keep allocations disjoint and live until handles are consumed/closed.
- Keep the request payload and `KeySession` live until every review/attempt handle is consumed or closed.
- Size output with `shlosilo_sign_output_cap_ffi()` and review lines with `shlosilo_review_lines_cap_ffi()`.
- Close live handles, clear consumed handle slots, then wipe/free the allocations on every exit.

### Review

- `review_gate` always opens a review handle for a sign request, including ungated types.
- UI-gated types keep the handle alive across pages; ungated types return confirmed without rendering and also keep it live for `sign_run`.
- Cancel, render failure, open failure, and prepare failure close/discard the review and free the request block.
- Remove `g_reviewed_digest` / `g_reviewed_valid`; the review handle is the binding.

### Sign

- Make `sign_run` typed-only; remove the `uri` fixture branch.
- Query the entropy requirement. For `Once`, open a source with a `product_trng_fill` callback, acquire entropy bound to `shlosilo_review_attempt_id_ffi`, then close the source immediately.
- Prepare the attempt and call `shlosilo_sign_prepared_ffi`; deterministic requests pass NULL entropy.
- Close the attempt only for retryable pre-sign failures (`-20` / `-49`); after actual signing clear the consumed slot.
- Preserve success/failure copy, QR routing, stack/timing diagnostics, session close, and intake reset.

### Pairing

- Derive the pairing attempt ID with `shlosilo_pairing_attempt_id_ffi`.
- Query the exact pairing workspace through a helper using the frozen prepared-pairing pure probe (`ws = NULL`); do not assume `sign_ws >= pairing_ws` across profiles.
- Open/acquire/close a fresh source per exchange and call `shlosilo_xmr_pairing_prepared_ffi`.
- Close request entropy only on retryable pre-pairing failure (`-20`); clear the consumed slot after actual pairing.
- Preserve KI-store merge, beat-2 QR ownership, session survival across beats, and failure/retry behavior.

### Failure and teardown

- Acquisition failure calls no signer/pairing FFI, clears outputs, wipes workspaces, and shows only fixed generic text.
- Every returning path closes live handles before freeing memory.
- Remove `g_fixture_sign_ok`, `ProductSignFixtureArm`, and the `sign fixture` dev-console wiring; no-session sign requests prompt and keep scanning.

## Subtasks

### 2.3c.1 — C-host regressions first

Modify `flux/forgebox/scripts/test_product_entropy.py`, `test_pairing_flow.py`, `test_review_session_route.py`, `test_no_session_sign_guard.py`, and `test_carousel_ffi.py` only as needed.

New pins:

- No legacy sign/review/pairing call remains in `product_task.c`.
- No direct `TrngFillChecked` remains outside the source callback.
- Source open → acquire → close ordering and callback count.
- Review handle remains live across pages and closes on cancel/failure.
- Requirement/attempt-ID/prepare/sign ordering and consumed-attempt cleanup.
- Pairing attempt-ID binding and prepared pairing call.
- No fixture fallback or fixture-arm symbol.
- Workspace zeroing/alignment and failure-path frees.

Dynamic harnesses exercise the new FFI probe/error contracts at the same call shapes. Run red before production edits.

### 2.3c.2 — Workspace and session helpers

- Add a small workspace carver with overflow/alignment checks and a host test.
- Add session-ID generation/zeroization at key-source open/close.
- No heap allocation on the device task stack.

### 2.3c.3 — Review handle migration

- Replace legacy review calls with `shlosilo_review_open_ffi`.
- Store the review handle/workspace in the per-request state.
- Keep the existing pagination/rendering/input loop and fixed copy.

### 2.3c.4 — Prepared sign migration

- Replace `sign_run` with the typed handle chain.
- Add the TRNG callback wrapper and per-request source lifecycle.
- Preserve all existing result/QR/intake/session behavior.

### 2.3c.5 — Prepared pairing migration

- Replace the legacy pairing call with attempt-ID + source/entropy + `shlosilo_xmr_pairing_prepared_ffi`.
- Preserve KI merge and four-beat flow ownership.

### 2.3c.6 — Remove fixture fallback

- Delete the fixture arm, product entry, and console command.
- Update no-session regressions to require prompt + keep scanning with no signer call.

### 2.3c.7 — Verification and review

- `bash scripts/check_forgebox_host_scripts.sh`
- `bash flux/forgebox/build.sh no_sign`
- `bash scripts/check_c_chain_subset.sh`
- Root all-features, fmt/diff/no-panic/clippy as affected.
- Spec review followed by quality/unsafe review before commit.

## Acceptance

- Product review/sign/pairing use only handle-backed production entries.
- No raw entropy buffer crosses a production FFI boundary.
- No-session requests never sign.
- Review cancel/failure and acquisition failure leave no live handle or workspace.
- BTC change classification remains correct through the Task 2.3c-pre MFP derivation.
- Existing fixed UI text, QR routing, KI retention, and session lifetime are preserved.
