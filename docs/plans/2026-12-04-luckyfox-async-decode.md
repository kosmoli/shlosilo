# LuckyFox Async QR Decode Implementation Plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task. Subagents do not commit; the parent reviews, runs gates, and commits.

**Goal:** Move LuckyFox QR decoding off the capture/render thread without changing `flux/shell`, forms, protocol behavior, camera geometry, or full-field preview.

**Architecture:** A single decode worker owns one reusable `Zeroizing<Vec<u8>>` snapshot. The main thread keeps capturing, running AE, painting, and polling keys; it submits the latest frame only when the worker is free. One in-flight decode, no queue, no stale-frame backlog.

**Tech Stack:** Rust std threads/channels, `zeroize`, existing `rxing` 0.9.4, existing V4L2/ISP/panel code, host tests plus RV1103 musl cross-build.

**Approved design:** `~/Documents/Obsidian Vault/shlosilo/todo/shlosilo-设计-LuckyFox扫码transport异步解码-2026-12-04.md`

**Interface source of truth:** `~/Documents/Obsidian Vault/shlosilo/todo/shlosilo-接口细节决定-LuckyFox扫码transport异步解码-2026-12-04.md`

**Base commit:** `a805de7f0a4597ec4a64dfe66bfcf4270638b608`

**Worktree:** `/home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/worktree-async-decode`

**Branch:** `feat/luckyfox-async-decode`

---

## Guardrails

- Do not modify `flux/shell`, `scan::Frames`, `scan::assemble`, forms, C-ABI, product vocabulary, camera geometry, AE, rxing version, or decode hints.
- Do not add a CLI flag, feature, second decode path, frame queue, center crop, or resolution change.
- Do not commit from subagents. Parent reviews diff, runs commands, and commits.
- Every code task ends green before commit. Use English Conventional Commits and English code comments.
- Device work is parent/manual only; subagents do not touch adb, the board, or production processes.

## Task 0: Create a clean worktree and verify the base

**Objective:** Isolate this work from the existing dirty LuckyFox worktrees.

**Files:** none.

**Step 1: Create the worktree**

```bash
git -C /home/komo/works/shlosilo-poc4 worktree add \
  -b feat/luckyfox-async-decode \
  /home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/worktree-async-decode \
  a805de7f0a4597ec4a64dfe66bfcf4270638b608
```

**Step 2: Verify clean base**

```bash
cd /home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/worktree-async-decode
git status --short --branch
git rev-parse HEAD
```

Expected: clean `feat/luckyfox-async-decode` at `a805de7f0a4597ec4a64dfe66bfcf4270638b608`.

**Step 3: Add the approved plan to the branch**

```bash
mkdir -p docs/plans
cp /home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/implementation-plan.md \
  docs/plans/2026-12-04-luckyfox-async-decode.md
git add docs/plans/2026-12-04-luckyfox-async-decode.md
git commit -m "docs(luckyfox): plan asynchronous QR decoding"
```

**Step 4: Run the cheap baseline**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --test product_dry_run
SHLOSILO_LIMITS=luckyfox cargo clippy --offline --locked -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
```

Expected: all pass.

## Task 1: Add timestamp and source-frame fields to the synchronous scan log

**Objective:** Instrument the current synchronous path so the A/B baseline can measure capture gaps without changing decode behavior.

**Files:**
- Modify: `flux/luckyfox/src/carrier.rs`
- Test: `flux/luckyfox/src/carrier.rs::tests::the_scan_log_line_carries_the_fields_a_scan_is_read_by`

**Step 1: Write the failing log test**

Update the existing test to call:

```rust
scan_log_line(12, 345, Some(7), Qr::None, Some(12), &progress)
```

Expected string:

```text
scan 12: t=345 7 ms qr=none src=12 accepted=3 duplicate=1 ignored=0 seen=4 total=23
```

Add skip coverage:

```rust
scan_log_line(6, 180, None, Qr::Skip, None, &Progress::default())
```

Expected:

```text
scan 6: t=180 - ms qr=skip src=- accepted=0 duplicate=0 ignored=0 seen=0 total=-
```

**Step 2: Run red**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox the_scan_log_line_carries_the_fields_a_scan_is_read_by -- --test-threads=1
```

Expected: compile failure because `scan_log_line` lacks `t_ms` and `src_frame`.

**Step 3: Implement the signature and format**

```rust
fn scan_log_line(
    captures: usize,
    t_ms: u128,
    decode_ms: Option<u128>,
    qr: Qr,
    src_frame: Option<usize>,
    progress: &Progress,
) -> String
```

Format exactly as pinned above. Add `started: Instant` and `decoded_frame: Option<usize>` to `BoardScan`; initialize them in `new`. In synchronous `next_bytes`, set `decoded_frame = Some(self.captures + 1)` before incrementing on decode turns and `None` on skip turns. Pass `self.started.elapsed().as_millis()` from `progress`.

**Step 4: Run green**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox the_scan_log_line_carries_the_fields_a_scan_is_read_by -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox -- --test-threads=1
```

**Step 5: Parent review and commit**

```bash
git add flux/luckyfox/src/carrier.rs
git commit -m "test(luckyfox): timestamp scan captures and decode sources"
```

## Task 2: Verify product-path TEMP-DIAG I/O is absent

**Objective:** Confirm the clean base and implementation branch contain no unconditional raw dump or full-plane focus scan.

**Discovery:** The analyzed log came from an uncommitted worktree whose diff added `TEMP-DIAG`. Clean base `a805de7` does not contain that block, so this task is verification-only unless the implementation branch reintroduces it.

**Files:** none expected; modify `flux/luckyfox/src/carrier.rs` only if the zero-hit check fails.

**Step 1: Verify zero matches**

```bash
rg -n "TEMP-DIAG|scan-dump|scan dump|focus_score" flux/luckyfox/src/carrier.rs
```

Expected: no matches, exit 1.

**Step 2: Run tests**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo clippy --offline --locked -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
```

**Step 3: Parent review**

If zero matches and tests pass, mark complete with no code commit. If matches exist, delete only the diagnostic block, rerun checks, and commit separately.

## Task 3A: Port the measured decode/AE baseline into the branch

**Objective:** Restore the exact decode and AE changes used by the analyzed 68/68 log, without the TEMP-DIAG instrumentation.

**Discovery:** Clean base `a805de7` predates the measured worktree changes. The analyzed log came from `a805de7` plus uncommitted HybridBinarizer + 2x full-field downsample + scratch buffer + AE `CLIP_TARGET_FALLOFF=16` changes. Task 4 cannot be performed verbatim until these are present.

**Source worktree (read-only):** `/home/komo/works/shlosilo-acceptance/xmr-review-semantic-gate/worktree-a805de7`

**Allowed target files:**
- Modify: `flux/luckyfox/src/carrier.rs`
- Modify: `flux/luckyfox/src/main.rs`
- Modify: `flux/luckyfox/src/preview.rs`
- Modify: `flux/luckyfox/Cargo.toml`
- Modify: `Cargo.lock`
- Modify: `flux/luckyfox/README.md`
- Add: `flux/luckyfox/tests/fixtures/qr-phone-gain174-1920x1080.raw`

**Step 1: Port decode changes**

From the source worktree diff, port only:

- `OtsuLevelBinarizer` -> `HybridBinarizer`.
- `DECODE_DOWNSAMPLE_MIN_WIDTH` / `DECODE_DOWNSAMPLE_MIN_HEIGHT`.
- `downsample2_average`.
- `decode_symbol_with_scratch` and test-only `decode_symbol`.
- `BoardScan.decode_scratch` field, initialization, and synchronous call.
- The two decode tests and the real phone fixture.

Do **not** port the `TEMP-DIAG` block, `scan ae:` line, `/root/scan-dump.raw` write, or `scan dump:` logs.

**Step 1b: Harden the ported decode path**

Review hardening, without changing the measured even-sized camera path:

- Validate `width * height` with `checked_mul` and reject any plane-length mismatch before indexing or mutating scratch.
- Only downsample when both dimensions are even; odd dimensions use full-resolution decode.
- Add direct known-answer scratch reuse coverage, bottom-right binary FOV coverage through the production downsample path, single-axis odd-dimension cases, and a truncated-plane no-panic/no-scratch-mutation test.
- Update `flux/luckyfox/README.md` and the adjacent carrier test documentation from Otsu to Hybrid + full-field 2x downsample; replace the stale log example with the current `t=`/`src=` field schema.

**Step 2: Port AE changes**

Port the source `preview.rs` diff: `CLIP_TARGET_FALLOFF` 4 -> 16, its documentation, and the updated/new AE tests. Do not change any other AE logic.

**Step 3: Port dependency changes**

Remove the `otsu_level` feature from `flux/luckyfox/Cargo.toml`. Regenerate `Cargo.lock` offline; the expected lock diff removes rxing's image/imageproc-only dependency closure. Do not hand-edit the lockfile.

**Step 4: Verify exact scope**

```bash
rg -n "TEMP-DIAG|scan-dump|scan dump|focus_score" flux/luckyfox/src/carrier.rs
```

Expected: no matches, exit 1.

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --test product_dry_run
SHLOSILO_LIMITS=luckyfox cargo clippy --offline --locked -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
```

Expected: 302 unit tests passed, 1 ignored; 7 product dry-run tests passed.

**Step 5: Parent review and commit**

```bash
git add Cargo.lock flux/luckyfox/Cargo.toml flux/luckyfox/README.md flux/luckyfox/src/carrier.rs flux/luckyfox/src/main.rs flux/luckyfox/src/preview.rs flux/luckyfox/tests/fixtures/qr-phone-gain174-1920x1080.raw
git commit -m "perf(luckyfox): restore measured QR decode and AE baseline"
```

## Task 3: Build and capture the synchronous A/B baseline

**Objective:** Produce the baseline binary and log from the ported measured decode/AE state, with diagnostics off and timestamp instrumentation on.

**Files:**
- Create: `/home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/baseline/`

**Step 1: Cross-build**

```bash
cd /home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/worktree-async-decode
RUSTFLAGS="-C linker=rust-lld" SHLOSILO_LIMITS=luckyfox \
  cargo build --offline --locked --release \
  --target armv7-unknown-linux-musleabihf \
  -p shlosilo-flux-luckyfox
```

Expected output:

```text
target/armv7-unknown-linux-musleabihf/release/shlosilo-flux-luckyfox
```

**Step 2: Archive binary and identity**

```bash
mkdir -p /home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/baseline
cp target/armv7-unknown-linux-musleabihf/release/shlosilo-flux-luckyfox \
  /home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/baseline/
sha256sum /home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/baseline/shlosilo-flux-luckyfox
```

**Step 3: Parent/device run**

Follow `luckfox-pico-dev` deployment rules: archive old board artifacts, push to `/root/lfx-bringup`, verify board-side sha256, run `--identity`, start product mode with `setsid nohup`, run the same 68-frame Cake animation, pull the log to `baseline/product-sync.log`.

Record `VmRSS`, thread count, capture count, decode attempts, hit rate, completion time, and cancel latency.

**Step 4: Analyze baseline**

Update the analyzer in Task 8 first if necessary, or use the current analyzer for counts and a small timestamp-aware pass for gaps. Archive `MANIFEST.sha256` beside the binary and log.

No commit: device evidence lives under `~/works/shlosilo-acceptance/`.

## Task 4: Move decode code into `decode_worker.rs` without behavior change

**Objective:** Give the worker a clean module boundary before adding concurrency.

**Files:**
- Create: `flux/luckyfox/src/decode_worker.rs`
- Modify: `flux/luckyfox/src/main.rs`
- Modify: `flux/luckyfox/src/carrier.rs`

**Step 1: Add the module declaration**

In `main.rs` module list:

```rust
mod decode_worker;
```

**Step 2: Move the decode implementation and tests**

Move from `carrier.rs` to `decode_worker.rs`:

- `decoded_payload`
- `DECODE_DOWNSAMPLE_MIN_WIDTH` / `DECODE_DOWNSAMPLE_MIN_HEIGHT`
- `downsample2_average`
- `decode_symbol_with_scratch`
- test-only `decode_symbol`
- `binary_qr_y_plane`
- `decode_symbol_round_trips_binary_compact_seed_qr_bytes`
- `decode_symbol_reads_a_real_phone_frame_with_local_thresholding`
- `downsample2_average_matches_known_answers_and_reuses_scratch`
- `decode_symbol_keeps_the_full_camera_field_of_view`
- `decode_symbol_keeps_the_bottom_right_camera_field_of_view`
- `decode_symbol_skips_downsample_for_odd_frame_dimensions`
- `decode_symbol_rejects_truncated_large_plane_without_touching_scratch`
- `a_symbol_in_a_frame_decodes_back_to_its_text`

Add the rxing imports and `Zeroizing` import in the new module. Remove rxing imports from `carrier.rs`.

**Step 3: Keep the synchronous call working through a temporary import**

Make `decode_symbol_with_scratch` `pub(super)` and add `use crate::decode_worker::decode_symbol_with_scratch;` to `carrier.rs`. The existing synchronous `next_bytes` call and `decode_scratch` stay unchanged in this task. Task 6 removes this temporary import and call when the worker is wired in. The moved tests must still compile and pass unchanged.

**Step 4: Run green**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo clippy --offline --locked -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
```

**Step 5: Parent review and commit**

```bash
git add flux/luckyfox/src/decode_worker.rs flux/luckyfox/src/main.rs flux/luckyfox/src/carrier.rs
git commit -m "refactor(luckyfox): isolate QR decode implementation"
```

## Task 5: Add worker/mailbox tests and implement `DecodeWorker`

**Objective:** Implement the approved single-buffer worker with deterministic nonblocking tests.

**Files:**
- Modify: `flux/luckyfox/src/decode_worker.rs`
- Test: `flux/luckyfox/src/decode_worker.rs::tests`

**Step 1: Add failing tests**

Implement the seven approved tests:

1. `drop_disconnects_and_joins_after_inflight_decode_finishes`
2. `submit_latest_reuses_returned_plane_without_allocating_in_capture_path`
3. `submit_latest_returns_false_while_busy_and_preserves_the_only_buffer`
4. `submit_latest_rejects_wrong_plane_length_without_consuming_buffer` (also pin zero/overflow geometry rejection from `new`)
5. `poll_returns_none_while_busy_then_the_outcome_with_frame_timing_and_payload`
6. `worker_panic_is_observed_as_worker_stopped`
7. `worker_new_decodes_a_synthetic_qr_and_reuses_the_snapshot` (production `DecodeWorker::new` entry, exact payload, buffer reuse)

Use `DecodeWorker::with_decoder` and channel gates. Example gate shape:

```rust
let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
let decoder = move |plane: &[u8], _width: u32, _height: u32, _scratch: &mut Vec<u8>| {
    started_tx.send(plane.first().copied().unwrap_or(0)).unwrap();
    release_rx.recv().unwrap();
    None
};
let mut worker = DecodeWorker::with_decoder(4, 4, decoder).unwrap();
```

Poll helper for tests:

```rust
fn await_outcome(worker: &mut DecodeWorker) -> DecodeOutcome {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match worker.poll().unwrap() {
            Some(outcome) => return outcome,
            None => {
                assert!(std::time::Instant::now() < deadline, "worker timed out");
                std::thread::yield_now();
            }
        }
    }
}
```

**Step 2: Run red**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox decode_worker -- --test-threads=1
```

Expected: compile failure because `DecodeWorker` and `DecodeOutcome` do not exist.

**Step 3: Implement the approved interface**

Copy the exact types, constants, method signatures, ownership rules, and worker loop from the interface decision note §3–4. Key requirements:

- `DECODE_STACK_BYTES = 512 * 1024`.
- `jobs: Option<SyncSender<DecodeJob>>`.
- `WorkerAnswer` carries the snapshot back internally.
- `poll()` recycles the snapshot and returns only `DecodeOutcome`.
- `submit_latest()` restores the buffer on `Full` or `Disconnected`.
- `Drop` takes the sender, drops it, then joins.
- Worker never logs or touches hardware.

**Step 4: Run green**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox decode_worker -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo clippy --offline --locked -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
```

Expected: 309 unit tests passed, 1 ignored.

**Step 5: Parent review and commit**

```bash
git add flux/luckyfox/src/decode_worker.rs
git commit -m "feat(luckyfox): add single-buffer async decode worker"
```

## Task 6: Wire `BoardScan` to the worker

**Objective:** Remove synchronous rxing from the capture/render thread.

**Files:**
- Modify: `flux/luckyfox/src/carrier.rs`
- Modify: `flux/luckyfox/src/decode_worker.rs` (remove staged `cfg_attr(not(test), allow(dead_code))` attributes after integration)
- Test: `flux/luckyfox/src/carrier.rs::tests`

**Step 1: Add failing cadence/log tests**

- Keep `the_view_cadence_decodes_one_capture_in_n`.
- Add a pure helper or test-only assertion for the 1-based submission rule:
  `(frame_no - 1).is_multiple_of(decode_every)`, first frame submits.
- Production must call the helper with `payload.is_some()` directly; do not duplicate the
  payload-suppression condition outside the helper.
- Extend the cadence test with a deterministic mixed completion/submission sequence where a due
  frame already carrying a payload is not resubmitted.
- Update log tests if Task 1 did not already finalize `src` behavior, including a case where the
  current capture ordinal differs from the completing source frame.

**Step 2: Run red**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox the_view_cadence_decodes_one_capture_in_n -- --test-threads=1
```

Expected: fail if the new submission helper is absent.

**Step 3: Implement `BoardScan` integration**

Follow interface decision note §5 exactly:

- `BoardScan::new(...) -> io::Result<BoardScan<'_>>`.
- Replace `decode_scratch` with `decode: DecodeWorker`.
- Keep `started` and `decoded_frame` from Task 1.
- `next_bytes` polls the worker, updates `decode_ms/qr/decoded_frame`, advances idle debounce, and submits only when no payload and the 1-based cadence matches.
- `WorkerStopped` resets `decode_ms`, `qr`, and `decoded_frame`, marks `dead`, logs `scan: decoder worker stopped`, and returns without emitting stale decode state.
- `stage_scan_with_product` handles constructor `Err` with `scan: decoder worker: {error}` and returns without staging.

**Step 4: Run green**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --test product_dry_run
SHLOSILO_LIMITS=luckyfox cargo clippy --offline --locked -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
```

**Step 5: Parent review and commit**

```bash
git add flux/luckyfox/src/carrier.rs flux/luckyfox/src/decode_worker.rs
git commit -m "feat(luckyfox): decode QR frames off the render thread"
```

## Task 7: Update comments, usage docs, and the log analyzer

**Objective:** Make the new semantics readable and keep old/new logs analyzable.

**Files:**
- Modify: `flux/luckyfox/src/carrier.rs` module docs and `DEFAULT_DECODE_EVERY` docs
- Modify: `flux/luckyfox/src/main.rs` scan log example
- Modify: `flux/luckyfox/README.md` scan timing/source semantics
- Modify: `/home/komo/works/shlosilo-acceptance/xmr-review-semantic-gate/analyze_scan_session.py`
- Add: `/home/komo/works/shlosilo-acceptance/xmr-review-semantic-gate/test_analyze_scan_session.py`

**Step 1: Update Rust docs**

- `BoardScan` is no longer "one capture, one decode, one page per turn".
- `decode_every` is a submission throttle; actual rate is worker-limited.
- The scan log example includes `t=` and `src=`.
- State that worker decode never blocks paint/key polling.
- Treat the old fps table as a synchronous pre-async baseline, not the current runtime claim.

**Step 2: Update analyzer regex**

Accept both old and new lines:

```python
LINE = re.compile(
    r"^scan (?P<n>\d+):(?: t=(?P<t>\d+))? (?P<ms>-|\d+) ms "
    r"qr=(?P<qr>ok|none|skip)(?: src=(?P<src>-|\d+))? "
    r"accepted=(?P<accepted>\d+) duplicate=(?P<duplicate>\d+) "
    r"ignored=(?P<ignored>\d+) seen=(?P<seen>\d+) total=(?P<total>-|\d+)$"
)
```

Add `t: int | None` and `src: int | None` to `Row`. When `t` exists, print capture-gap p50/p95/max. Keep existing session counts and tail report unchanged.

**Step 3: Verify old and new logs**

```bash
python3 /home/komo/works/shlosilo-acceptance/xmr-review-semantic-gate/analyze_scan_session.py \
  /home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/product-hybrid-down2-ae16.log

python3 /home/komo/works/shlosilo-acceptance/xmr-review-semantic-gate/test_analyze_scan_session.py -v
```

Expected: the real old log parses with no timing table; unit fixtures cover both old and new line
formats, including `t`/`src` parsing and capture-gap statistics. The real synchronous baseline log
is parsed in Task 9 after the operator supplies the 68-frame run; do not synthesize a device log.

**Step 4: Run checks and commit**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox -- --test-threads=1
cargo fmt --all -- --check
git diff --check
python3 /home/komo/works/shlosilo-acceptance/xmr-review-semantic-gate/test_analyze_scan_session.py -v
git add flux/luckyfox/src/carrier.rs flux/luckyfox/src/main.rs flux/luckyfox/README.md
git commit -m "docs(luckyfox): describe asynchronous scan decode semantics"
```

The analyzer lives outside the repo; archive its updated copy and a `MANIFEST.sha256` in the evidence directory.

**Completed:** `fd3e57e` (`docs(luckyfox): describe asynchronous scan decode semantics`). Final parent verification: 7 analyzer tests passed; real old log parsed without `capture_gap_ms`; 309 LuckyFox tests passed/1 ignored; fmt and diff checks exit 0. Spec review PASS; quality review APPROVED. Analyzer archive: `evidence/task7-analyzer/` (`analyze_scan_session.py` sha256 `c340013af17e314b2eea3a5a3ed6d8c267eca837d646f6137a7b781e7214402f`; `test_analyze_scan_session.py` sha256 `21d4b23c4701f506ac99639bc4df94fc4b6338382cbf2bd652ae71d9f10a4656`).

## Task 8: Full host gates and musl cross-build

**Objective:** Prove the complete repository and LuckyFox target still build.

**Files:** none.

**Step 1: Run LuckyFox full surface**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline --locked -p shlosilo-flux-luckyfox -- --test-threads=1
SHLOSILO_LIMITS=luckyfox cargo clippy --offline --locked -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
```

**Step 2: Cross-build**

```bash
RUSTFLAGS="-C linker=rust-lld" SHLOSILO_LIMITS=luckyfox \
  cargo build --offline --locked --release \
  --target armv7-unknown-linux-musleabihf \
  -p shlosilo-flux-luckyfox
```

Expected: exit 0 and a fresh binary. Do not infer success from an old file; check exit code and mtime.

**Step 3: Run the full gate batch through a worktree-safe wrapper**

Do not run `scripts/gates_run.sh` directly: it hardcodes `~/works/shlosilo-poc4`. Copy it into the evidence directory, patch the `cd` to the new worktree, and patch log paths away from `/tmp`. Run it and inspect every `NAME=$?` line. Expected: every exit code 0.

**Step 4: Parent review**

Review the complete diff for:

- no synchronous `decode_symbol_with_scratch` call in `carrier.rs`;
- no `TEMP-DIAG`, raw dump, or product `focus_score`;
- one snapshot buffer and one in-flight job only;
- no hardware/product state crossing the worker boundary;
- no changes outside `flux/luckyfox` and the external analyzer/evidence.

No commit unless the review finds a fix; if fixed, commit separately with an English Conventional Commit.

## Task 9: Device A/B and acceptance

**Objective:** Prove the architecture improves render cadence without regressing collection.

**Files:**
- Create: `/home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/async/`

**Step 1: Archive and deploy the new binary**

Follow Task 3 deployment rules. Verify board-side sha256 and `--identity` before running.

**Step 2: Capture runtime facts**

During the same 68-frame Cake animation, record:

- `/proc/<pid>/status`: `Threads`, `VmRSS`;
- capture interval p50/p95/max from `t=`;
- decode submission rate, hit rate, completion time;
- cancel latency;
- preview video/photos for tearing/stutter;
- no `/root/scan-dump.raw` writes.

**Step 3: Analyze**

```bash
python3 /home/komo/works/shlosilo-acceptance/xmr-review-semantic-gate/analyze_scan_session.py \
  /home/komo/works/shlosilo-acceptance/luckyfox-qr-decode-architecture/async/product-async.log
```

Compare against `baseline/product-sync.log`.

**Step 4: Acceptance**

- 68/68 collected.
- Hit rate no more than 2 percentage points below synchronous baseline.
- Completion time no worse than baseline.
- Capture p95/max gaps improve and no longer spike with `decode_ms`.
- Default product path writes zero raw dumps.
- Memory increase ≤4 MiB including snapshot and worker stack.
- Full-field preview unchanged; operator confirms no periodic tearing/stutter.

If any criterion fails, stop and report the exact metric; do not tune multiple variables at once.

## Task 10: Close out

**Objective:** Leave a clean branch and durable evidence.

**Step 1: Update vault status**

- Mark the design and interface pages implemented only after acceptance passes.
- Move pool #113 to closed with commit and receipt paths.
- Update `todo/README.md`.

**Step 2: Archive evidence**

Ensure `baseline/` and `async/` each contain binary, log, analysis output, and `MANIFEST.sha256`.

**Step 3: Final parent checks**

```bash
git status --short --branch
git log --oneline --decorate -10
git diff --check
```

Expected: clean worktree, all commits on `feat/luckyfox-async-decode`, evidence archived.
