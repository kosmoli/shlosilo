# Task 2.5 focused remediation plan (F-02–F-05)

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task. Each task requires spec-compliance review, then quality review, before commit.

**Goal:** Close the verified ForgeBox handle-cleanup, smoke-wipe, source-reentry, and documentation findings without expanding into the separate F-01 Rust API migration.

**Architecture:** Keep the frozen C ABI and handle state machine unchanged. Extract two tiny post-FFI cleanup helpers so every nonzero outcome closes a still-live handle before workspace free; extract one smoke workspace teardown helper so every combined PSRAM free is preceded by a full volatile wipe. Fix source reopen to report the frozen reentry code.

**Tech Stack:** C11, Python host harnesses, Rust contract tests, existing ForgeBox host-script gate.

**Approved order:** Kosmo confirmed on 2026-12-19: fix F-02–F-05 in this focused round; F-01 is separately scheduled as Task 2.6 before Phase 2 closeout.

## Non-goals

- No F-01 public Rust API removal or pico2 migration in this round.
- No P-02/P-03/P-04/P-05/P-06 follow-ups in this round.
- No ABI/signature/header changes, dependency changes, vendor/limits changes, device changes, or flashing.
- No full `scripts/gates_run.sh` run by the implementer; parent owns final verification.
- No commit/push by the implementer.

## Task 1 — F-02: close every still-live handle on nonzero sign/pairing outcomes

**Files:**
- Modify: `flux/forgebox/src/tasks/product_task.c`
- Modify: `flux/forgebox/scripts/test_product_entropy.py`
- Create: `flux/forgebox/scripts/test_product_handle_cleanup.py`
- Modify: `scripts/check_forgebox_host_scripts.sh`

**Steps:**
1. Add a real-code C host regression that extracts the new cleanup helpers from `product_task.c`, compiles them against close-counter stubs, and fails on the current inline RC guards because the helpers do not exist.
2. Add `sign_attempt_cleanup(int rc, ShlosiloPreparedAttempt **attempt)` and `pairing_entropy_cleanup(int rc, ShlosiloRequestEntropy **entropy)` near the existing cleanup helpers.
3. Each helper must:
   - call the matching close FFI when `rc != 0`, the slot pointer is non-null, and `*slot != NULL`;
   - always clear a non-null slot to `NULL`;
   - never call close on `rc == 0` because successful prepare/sign/pairing already consumed the handle;
   - tolerate close returning `ERR_HANDLE_CONSUMED` for post-consumption failures.
4. Replace the inline sign guard at the current `product_task.c:1826-1829` with `sign_attempt_cleanup(rc, &attempt);`.
5. Replace the inline pairing guard at the current `product_task.c:2199-2202` with `pairing_entropy_cleanup(rc, &entropy);`.
6. Preserve ordering exactly: sign cleanup remains before `g_sign_busy = 0`; pairing cleanup remains before KI merge and before `g_sign_busy = 0`.
7. Update `test_product_entropy.py` to pin the helper call and its all-nonzero semantics instead of the incomplete `-20/-49` and `-20` guard strings.
8. Extend the host regression truth table to cover at least: `rc = -2` with live handle, `rc = -43` with live handle, `rc = -20`, `rc = -49`, `rc = -46`, `rc = 0`, and null slot pointer.
9. Add mutations that restore the old narrow guards and require the new host regression to fail at the close-count assertion.

**Acceptance:**
- `python3 flux/forgebox/scripts/test_product_handle_cleanup.py` passes; RED/GREEN and mutation logs are archived.
- `python3 flux/forgebox/scripts/test_product_entropy.py` passes.
- The source pins prove cleanup occurs before workspace free and before the watchdog window closes.

## Task 2 — F-03: full volatile wipe before every smoke PSRAM free

**Files:**
- Modify: `flux/forgebox/src/tasks/shlosilo_smoke_task.c`
- Create: `flux/forgebox/scripts/test_smoke_workspace.py`
- Modify: `scripts/check_forgebox_host_scripts.sh`

**Steps:**
1. Add a real-code host regression that extracts `smoke_ws_free` from `shlosilo_smoke_task.c`, compiles it against `secure_wipe`/`PsramFree` stubs, seeds the full allocation with poison, and fails until the helper exists and wipes all bytes before free.
2. Add `static void smoke_ws_free(uint8_t *ws_raw, size_t alloc_need)` near the smoke workspace allocation code.
3. The helper must call `secure_wipe(ws_raw, alloc_need)` before `PsramFree(ws_raw)` whenever `ws_raw != NULL`; null input is a no-op.
4. Replace every `PsramFree(ws_raw)` in the smoke task with `smoke_ws_free(ws_raw, alloc_need)`, including the allocation/carve failure path, multipart allocation failure path, and normal teardown.
5. Remove the now-redundant standalone `secure_wipe(payload_buf, payload_need)` immediately before the normal full-block wipe; do not remove unrelated wipes.
6. Add mutations for skipped wipe, short wipe (`alloc_need - 1`), and wrong free pointer; each must fail the poison observation.

**Acceptance:**
- `python3 flux/forgebox/scripts/test_smoke_workspace.py` passes; RED/GREEN and mutation logs are archived.
- Static assertion proves no direct `PsramFree(ws_raw)` remains in the smoke task.
- `bash flux/forgebox/build.sh no_sign` still compiles/links (parent may run this final check).

## Task 3 — F-04: busy source reopen returns `ERR_HANDLE_REENTRY`

**Files:**
- Modify: `forms/ffi/rng_handle.rs`
- Modify: `forms/ffi/rng_source.rs`
- Modify: `tests/ffi_rng_source_contract.rs`

**Steps:**
1. Add a contract test whose entropy callback re-enters `shlosilo_entropy_source_open_ffi` on the same live source workspace and asserts the recorded rc is `ERR_HANDLE_REENTRY` (`-50`). Run it and confirm the current implementation returns `ERR_HANDLE_INVALID` (`-43`).
2. In `HandleWorkspace::open`, when a valid nonzero header is `Occupied`, check the busy flag before returning `Occupied`; return `Reentry` when the busy flag is set. Preserve existing kind/state behavior for non-busy occupied workspaces.
3. In `open_error_code`, map `HandleError::Reentry` to `ERR_HANDLE_REENTRY`.
4. Keep the existing close-reentry regression and add/retain the assertion that the outer acquire still succeeds and the source payload is byte-unchanged.

**Acceptance:**
- `env -u SHLOSILO_LIMITS cargo test --offline -p shlosilo --all-features --test ffi_rng_source_contract` passes with a nonzero passed count.
- `env -u SHLOSILO_LIMITS cargo test --offline -p shlosilo --all-features --test ffi_rng_handle_contract` passes.
- RED log shows `left: -43 right: -50` (or equivalent) before the fix.

## Task 4 — F-05: Task 2.3d plan hygiene

**Files:**
- Modify: `docs/superpowers/plans/2026-12-19-rng-contract-task2-3d.md`

**Steps:**
1. Change `Status: In progress` to the completed status with implementation `53beff23` and docs closeout `f553a1c7`.
2. Remove trailing whitespace from the header lines.
3. Run `git diff --check` and `git diff --check 74f1f02d..HEAD` after the remediation commit sequence; both must exit 0.

**Acceptance:**
- No trailing whitespace in the touched plan.
- Plan status matches the main plan and closeout evidence.

## Final implementer report

Report exact files changed, every command with real output and passed count, RED/GREEN evidence paths, mutations applied and observed failure text, deviations, remaining items, and `git status --short`. Do not commit or push.

## Completion

- Implementation commit: `35db4368bbd42d0fd702f2f829e66cd4e5e85a80`.
- Focused spec review: PASS (`deleg_79bf212b`).
- Focused quality review: APPROVED (`deleg_80496fcd`), with one non-blocking test-hardening note.
- Test-only close-slot hardening: `deleg_bf672014`; narrow spec re-review PASS (`deleg_9b937efd`), narrow quality re-review APPROVED (`deleg_e740c040`).
- Final clean committed-tree batch: 12/12 rc=0, `FAILURES=0`; worktree clean before and after.
- Counts: handle cleanup 36 cases / 82 checks; smoke 3 cases / 12 checks; product entropy 132 ok / 0 fail; source contract 12/0; handle contract 55/0; ForgeBox host scripts PASS; C chain subset OK.
- Clean ForgeBox artifact SHA-256: `b01f2b0c85eadd291fe262bbe6267e6f25c9b9b7de41cd5ec448e67b347343b3`.
- Full report and raw evidence: `~/works/shlosilo-acceptance/rng-contract-126-20261217/phase2/task2-5/remediation/REPORT.md`.
- Remaining: F-01 is Task 2.6 and still blocks Phase 2 closeout; P-02 was not included in this round.
