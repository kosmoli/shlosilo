# LuckyFox wallet interop fixes implementation plan

> **For Hermes:** Use subagent-driven-development to implement this plan task-by-task.

**Goal:** Fix the signed-QR carousel exiting on the confirm chord, keep active multipart scans in `SCANNING`, and add non-sensitive diagnostics for ignored UR frames.

**Architecture:** Keep the product state machine and decode cadence unchanged. Add test-only scripted key/panel hooks, settle keys before interactive output pages, make carousel exits depend on fresh input events rather than stale held levels, derive the scan context from active collection state, and log only validated UR header metadata.

**Tech Stack:** Rust, existing LuckyFox carrier tests, `cargo test`/`clippy`/`fmt`.

---

### Task 1: Active collection keeps `SCANNING`

**Files:** Modify `flux/luckyfox/src/carrier.rs`.

**Step 1: Write failing test**

Add `carrier::tests::product_scan_active_collection_keeps_scanning_through_idle_gap` in the existing `carrier.rs` test module. Construct a product `ScanPage` with `session_live = true`, `idle = true`, `total = Some(59)`, `duplicates = 82`, and call `product_scan_lines(&page, 48)`. Assert `lines[1] == shlosilo::failure_text::seed_scan_scanning()` and the count rows remain `FRAMES 48/59` / `DECODED 130 DUP 82`.

**Step 2: Run red**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox carrier::tests::product_scan_active_collection_keeps_scanning_through_idle_gap -- --exact --test-threads=1
```

Expected: runtime assertion failure because the current composer selects `POINT CAMERA AT QR`.

**Step 3: Implement**

Change only the context selection in `product_scan_lines`: when a multipart set is active (`page.total.is_some()`), a live session uses `scanning` even if `page.idle` is true. Preserve notice priority and the no-session hint.

**Step 4: Run green**

Same command; expect 1 passed. Then run the full LuckyFox suite serially.

### Task 2: Settle keys before interactive output pages

**Files:** Modify `flux/luckyfox/src/keys.rs`, `flux/luckyfox/src/panel.rs`, `flux/luckyfox/src/carrier.rs`.

**Step 1: Add test-only hooks**

- `Keys`: add `#[cfg(test)] scripted_samples: Option<VecDeque<KeyState>>`; initialize `None` in `detached`; add `detached_scripted(samples: Vec<KeyState>)`; make `sample()` consume scripted states before touching GPIO and feed them through the real gesture state machine.
- `Panel`: add `#[cfg(test)] show_ok: bool`; initialize `false` in `detached`; add `detached_ok()`; make `show()` return `Ok(())` immediately only when `cfg(test)` and `show_ok` is true. Existing detached-panel failure tests must remain unchanged.

**Step 2: Write failing tests**

Add two tests in `carrier.rs`:

- `carrier::tests::interactive_carousel_ignores_previous_page_confirm_chord`: script `[both down, idle, idle, K2 down, idle]`; run a one-frame carousel with `cycles = 0`, `dwell_ms = 1`, `CarouselPolicy::AnyKey`; assert exit is `CarouselExit::AnyKey` (the fresh K2 press), not `Chord`.
- `carrier::tests::static_qr_wait_ignores_previous_page_confirm_chord`: same script; call `wait_for_key` with `CarouselPolicy::AnyKey`; assert `CarouselExit::AnyKey`.

Both tests must fail at runtime on the current code because the first dwell consumes the old chord.

**Step 3: Implement**

- In `run_carousel`, when `playback.cycles == 0`, call `Self::settle_keys(keys)` before the first frame/dwell.
- In `wait_for_key`, call `Self::settle_keys(keys)` before the loop and before returning an interactive exit. Remove the now-redundant outer post-settle from the static QR caller.
- Change `carousel_exit` to accept fresh press-edge booleans instead of `KeyState` levels. A key held from the previous page must not dismiss the current page, even if the bounded settle times out.
- Add `eprintln!` diagnostics on carousel exit/completion with exit variant and elapsed milliseconds. Do not log payloads.

**Step 4: Run green**

Run each new test by fully qualified exact name, then the full LuckyFox suite serially.

### Task 3: Log ignored UR headers without payloads

**Files:** Modify `flux/luckyfox/src/scan.rs`.

**Step 1: Write failing test**

Add `scan::tests::ur_ignore_trace_reports_header_without_payload` using `ur:xmr-output/12-59/PAYLOAD_SENTINEL`. Assert the trace contains `type=xmr-output`, `seq=12`, `total=59`, `body=16`, and does not contain `PAYLOAD_SENTINEL`.

**Step 2: Run red**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox scan::tests::ur_ignore_trace_reports_header_without_payload -- --exact --test-threads=1
```

Expected: compile failure because the helper does not exist.

**Step 3: Implement**

Add a small pure helper that validates bounded decimal `seq`/`total` fields, sanitizes the type token to a bounded ASCII whitelist, and computes body length after the second `/`. Emit `scan: ignored ur <trace>` only on recoverable UR decode rejection paths. Never include the body or decoded bytes. Rate-limit these diagnostics to the first ignored UR and every 64th per assemble session.

**Step 4: Run green**

Same command; expect 1 passed. Then run the full LuckyFox suite serially.

### Task 4: Quality-review hardening

**Files:** Modify `flux/luckyfox/src/{carrier.rs,keys.rs,scan.rs}`.

**Step 1: Write failing regressions**

- `keys::tests::scripted_key_reader_fails_closed_when_samples_run_out`: after the scripted queue empties, `sample()` returns `UnexpectedEof` containing `scripted`; it must not fall back to GPIO.
- `carrier::tests::interactive_carousel_ignores_confirm_chord_held_past_settle` and `carrier::tests::static_qr_wait_ignores_confirm_chord_held_past_settle`: hold both keys for more than the real 500 ms settle window, then release and press K2. Assert the fresh K2 result and `keys.scripted_remaining() <= 1`, proving the page did not exit on stale held levels.
- `scan::tests::ur_ignore_trace_redacts_non_decimal_header_fields`: `ur:bytes/SECRET-42/x` must not contain `SECRET`; trace `seq=- total=42 body=1`.
- `scan::tests::ur_ignore_trace_sanitizes_control_characters_in_type` and `scan::tests::ur_ignore_trace_bounds_type_and_decimal_fields`: control characters, overlong types, and overlong numeric fields are sanitized or redacted.
- `scan::tests::ignored_ur_diagnostics_trace_first_and_every_64th`: traces occur for ignored counts 1, 64, 128, and 192 only.

**Step 2: Run red**

Each new test must fail at runtime on the pre-hardening code. A compile failure is not RED evidence for behavior regressions.

**Step 3: Implement**

- Make scripted input fail closed on exhaustion and expose `#[cfg(test)] scripted_remaining()`.
- Make `dwell` track fresh press edges and pass them to `carousel_exit`; do not pass stale `KeyState` levels.
- Sanitize and bound ignored-UR trace fields; rate-limit recoverable diagnostics without changing progress counts or screen text.

**Step 4: Run green**

Run each regression by fully qualified exact name, then the full LuckyFox suite serially.

### Task 5: Parent verification and device A/B preparation

**Owner:** Parent agent, not the implementer.

- Review the complete diff for scope, spec compliance, test-only leakage, and code quality.
- Run `cargo fmt --all -- --check`.
- Run `SHLOSILO_LIMITS=luckyfox cargo clippy --offline -p shlosilo-flux-luckyfox --all-targets -- -D warnings`.
- Run the full LuckyFox test suite with `--test-threads=1`.
- Commit with an English Conventional Commit message.
- Build `armv7-unknown-linux-musleabihf` release with `RUSTFLAGS="-C linker=rust-lld"` and `SHLOSILO_LIMITS=luckyfox`.
- Deploy, verify host/device sha256 and `--identity`.
- Keep default `--decode-every 4`; prepare the user-run A/B against `--decode-every 1` with fresh scan sessions.
