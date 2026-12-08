# LuckyFox rkaiq default implementation plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Make rkaiq the only product default while keeping `--ae self` as an emergency fallback, with fail-closed daemon preflight and tested launch/rollback wrappers.

**Architecture:** The carrier keeps owning V4L2/rxing and never manages processes. A board-side wrapper owns the rkaiq daemon lifecycle. External mode verifies the daemon before opening the camera.

**Tech Stack:** Rust (std only), POSIX/BusyBox shell, existing LuckyFox carrier.

---

### Task 1: Default CLI to rkaiq and add daemon preflight

**Objective:** Default camera modes to External and refuse to start External mode without the expected daemon.

**Files:**
- Modify: `flux/luckyfox/src/main.rs`
- Create: `flux/luckyfox/src/rkaiq.rs`
- Modify: `flux/luckyfox/src/preview.rs` comments only

**Steps:**
1. Change `ae_flag_defaults_to_self_and_accepts_only_the_two_named_owners` to expect External by default and rename it.
2. Add `rkaiq` module tests for a live matching pidfile, missing pidfile, malformed pid, dead pid, and wrong executable. Use a temp pidfile and the current test process as the live fixture.
3. Run `cargo test -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox rkaiq` and verify the new tests fail for the expected missing module/default.
4. Implement `rkaiq::daemon_ready(pidfile, expected_exe) -> io::Result<()>` using `/proc/<pid>/exe`.
5. Call preflight from `main()` for Product, Preview, and Review only when `--scan` is set and `ae == External`.
6. Run the targeted tests, then the full LuckyFox test set and clippy.

**Acceptance commands:**
- `cargo test -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox`
- `cargo clippy -p shlosilo-flux-luckyfox --all-targets --no-deps -- -D warnings`

### Task 2: Add product launch and rollback wrappers with mock lifecycle tests

**Objective:** Provide a supported rkaiq product entrypoint and a one-command self fallback.

**Files:**
- Create: `flux/luckyfox/scripts/product_launch.sh`
- Create: `flux/luckyfox/scripts/start_product.sh`
- Create: `flux/luckyfox/scripts/rollback_self.sh`
- Create: `flux/luckyfox/scripts/test_product_launch.sh`

**Steps:**
1. Write `test_product_launch.sh` against a fake `LUCKFOX_ROOT` and `LUCKFOX_PROC_ROOT`. Fake daemon/carrier executables create their own `/proc/<pid>/exe` symlinks and stay alive.
2. Verify the test fails because the launch scripts do not exist.
3. Implement `product_launch.sh rkaiq|self` with pidfile checks, reuse/start/cleanup logic, explicit markers, and no pattern-based kills.
4. Implement the two thin entrypoints.
5. Run `sh -n` on every script and run the mock lifecycle test. It must cover: fresh rkaiq start + cleanup, healthy daemon reuse + preservation, and self rollback stopping rkaiq.

**Acceptance commands:**
- `for f in flux/luckyfox/scripts/*.sh; do sh -n "$f"; done`
- `sh flux/luckyfox/scripts/test_product_launch.sh`

### Task 3: Update operator documentation

**Objective:** Make the product default and recovery command unambiguous.

**Files:**
- Modify: `flux/luckyfox/README.md`

**Steps:**
1. Replace the experimental-default section with the product default: rkaiq.
2. Document `start_product.sh` as the supported entrypoint and `rollback_self.sh` as emergency-only.
3. Document the fail-closed preflight and the 2026-12-09 mainnet acceptance evidence.
4. Run Markdown diff check and grep for stale claims that self is the default.

**Acceptance commands:**
- `git diff --check`
- `! grep -n "default is \`--ae self\`\|self-controlled loop remains the default" flux/luckyfox/README.md`

### Task 4: Parent verification and on-board regression

**Objective:** Produce a clean artifact and prove both launch paths on the real board.

**Steps:**
1. Review the final diff and run LuckyFox tests/clippy in the worktree.
2. Run the full 47-gate batch with a worktree-corrected script and clean environment.
3. Build armv7 release with `SHLOSILO_LIMITS=luckyfox` and `RUSTFLAGS="-C linker=rust-lld"`; archive binary, SHA-256, and identity.
4. Deploy to the board, run `start_product.sh`, verify daemon/carrier PID/exe/args, and perform a real QR decode smoke.
5. Exit the wrapper and verify it cleans up the daemon it started.
6. Run `rollback_self.sh`, verify `ae SelfControlled` and no rkaiq daemon, then restore the normal product.
7. Update the handoff and case manifest with the final commit and receipts.
