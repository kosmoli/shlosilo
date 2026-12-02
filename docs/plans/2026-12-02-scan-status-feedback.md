# Product Scan Status Feedback Implementation Plan

> **For Hermes:** Use subagent-driven-development to implement this plan task-by-task. The parent agent reviews, runs gates, commits, builds, and performs board verification.

**Goal:** Make the LuckyFox product scan page's second row explicitly distinguish normal scanning from wrong-stage or unsupported QR input without changing the six-row layout.

**Architecture:** Keep all user-visible words in `forms/failure_text.rs`. Let `flux/luckyfox/src/product.rs` classify inbound QR bytes using forms' `ur::type_table`, and let `flux/luckyfox/src/carrier.rs` derive the default row from the actual key-session state. Unknown or unsupported UR types are consumed before assembly; known signing and pairing types continue through.

**Tech Stack:** Rust, `no_std`-compatible fixed vocabulary, existing LuckyFox product controller and scan-page composer, Cargo tests/clippy, existing full gate batch.

---

### Task 1: Add fixed status vocabulary and byte-exact pins

**Objective:** Introduce the approved fixed strings and pin their exact bytes, ASCII-only shape, and 21-column limit.

**Files:**
- Modify: `forms/failure_text.rs`
- Modify: `tests/pin_failure_text.rs`

**Step 1: Write failing pins**

Replace the old `seed_scan_not_plate` / `seed_scan_need_unsigned` imports and assertions with:

```rust
seed_scan_scanning, seed_scan_wrong_plate, seed_scan_wrong_qr, seed_scan_wrong_unsigned,
```

Add assertions:

```rust
assert_eq!(seed_scan_scanning().to_bytes(), b"scanning");
assert_eq!(seed_scan_wrong_plate().to_bytes(), b"wrong qr: seed plate");
assert_eq!(seed_scan_wrong_qr().to_bytes(), b"wrong qr");
assert_eq!(seed_scan_wrong_unsigned().to_bytes(), b"wrong qr: unsigned tx");

for words in [
    seed_scan_scanning(),
    seed_scan_wrong_plate(),
    seed_scan_wrong_qr(),
    seed_scan_wrong_unsigned(),
] {
    let text = words.to_str().unwrap();
    assert!(text.is_ascii(), "{text}");
    assert!(text.len() <= 21, "{text}");
}
```

**Step 2: Verify red**

Run: `cargo test --offline -p shlosilo --test pin_failure_text`

Expected: compile failure because the new functions do not exist.

**Step 3: Implement minimal vocabulary**

In `forms/failure_text.rs`, replace `seed_scan_not_plate` and `seed_scan_need_unsigned` with:

```rust
/// Normal product scanning with a live key session.
pub fn seed_scan_scanning() -> &'static CStr {
    c"scanning"
}

/// A decoded QR was not valid for the current stage.
pub fn seed_scan_wrong_qr() -> &'static CStr {
    c"wrong qr"
}

/// A request or unrelated QR arrived before a seed plate.
pub fn seed_scan_wrong_plate() -> &'static CStr {
    c"wrong qr: seed plate"
}

/// XMR pairing completed; a different UR type arrived.
pub fn seed_scan_wrong_unsigned() -> &'static CStr {
    c"wrong qr: unsigned tx"
}
```

Keep `seed_scan_need_session()` unchanged as the no-session default.

**Step 4: Verify green**

Run: `cargo test --offline -p shlosilo --test pin_failure_text`

Expected: all tests pass.

---

### Task 2: Classify wrong-stage QR input in the product controller

**Objective:** Show explicit wrong-stage notices and reject unknown/unsupported UR types before assembly while preserving known signing and pairing types.

**Files:**
- Modify: `flux/luckyfox/src/product.rs`

**Step 1: Write failing tests**

Add or update tests in `product.rs`:

- `unrelated_qr_without_session_uses_wrong_plate`
- `unrelated_qr_with_session_uses_wrong_qr`
- `unknown_ur_with_session_uses_wrong_qr`
- `unsupported_ur_with_session_uses_wrong_qr`
- `known_pairing_ur_still_passes`
- `request_type_allowed_distinguishes_stage_and_known_types`

Update the post-pairing tests to expect `wrong qr: unsigned tx`.

**Step 2: Verify red**

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --lib product::tests`

Expected: new assertions fail against the old notices and pass-through behavior.

**Step 3: Implement minimal controller changes**

Replace `not_plate()` / `need_unsigned()` with:

```rust
pub fn wrong_qr(&mut self) -> &'static str {
    let words = fixed_words(failure_text::seed_scan_wrong_qr());
    self.notice = Some(words);
    words
}

pub fn wrong_plate(&mut self) -> &'static str {
    let words = fixed_words(failure_text::seed_scan_wrong_plate());
    self.notice = Some(words);
    words
}

pub fn wrong_unsigned(&mut self) -> &'static str {
    let words = fixed_words(failure_text::seed_scan_wrong_unsigned());
    self.notice = Some(words);
    words
}
```

Add a byte-level UR type extractor and a shared pure policy:

```rust
fn ur_type_name(bytes: &[u8]) -> Option<&str> {
    if bytes.len() < 4 || !bytes[..3].eq_ignore_ascii_case(b"ur:") {
        return None;
    }
    let rest = &bytes[3..];
    let end = rest.iter().position(|byte| *byte == b'/')?;
    core::str::from_utf8(&rest[..end]).ok()
}

pub(crate) fn request_type_allowed(type_name: &str, xmr_paired: bool) -> bool {
    if xmr_paired {
        return type_name.eq_ignore_ascii_case("xmr-txunsigned");
    }
    let info = shlosilo::ur::type_table::info(type_name);
    info != shlosilo::ur::type_table::UNKNOWN && !info.unsupported
}
```

Update `handle_text`:

- No session + `UrTransport` or `NotSeed` -> `state.wrong_plate()`.
- Live session + `NotSeed` -> `state.wrong_qr()`.
- Live session + `xmr_paired` + non-`xmr-txunsigned` -> `state.wrong_unsigned()`.
- Live session + unknown/unsupported UR type -> `state.wrong_qr()`.
- Known allowed UR -> `TextAction::Pass`.

**Step 4: Verify green**

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --lib product::tests`

Expected: all product controller tests pass.

---

### Task 3: Derive the normal row from session state

**Objective:** Show `scanning` whenever a live session has no transient notice, while preserving the no-session default and all fixed row positions.

**Files:**
- Modify: `flux/luckyfox/src/carrier.rs`

**Step 1: Write failing renderer tests**

Update `product_scan_page_keeps_the_live_view_and_changes_only_product_text` so the live-session/no-notice expectation is:

```rust
vec![
    String::from("scanning"),
    String::from("frames 99"),
    String::from("decoded 99 dup 0"),
    String::from("key session alive"),
]
```

Add a focused test that a wrong-QR notice overrides `scanning` and a subsequent valid frame clears it.

**Step 2: Verify red**

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --lib the_product_scan_page_keeps_the_live_view_and_changes_only_product_text`

Expected: the live-session row is still blank.

**Step 3: Implement minimal composer change**

In `product_scan_lines`, load `seed_scan_scanning()` and use:

```rust
let context = page.notice.unwrap_or(if page.session_live {
    scanning
} else {
    need_session
});
```

**Step 4: Verify green**

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --lib`

Expected: all LuckyFox library tests pass.

---

### Task 4: Keep host dry-run parity

**Objective:** Ensure scripted requests obey the same stage/type policy and print the same fixed notices as the camera path.

**Files:**
- Modify: `flux/luckyfox/src/carrier.rs`

**Step 1: Write failing dry-run tests**

Add a test that a scripted `xmr-output` request after `pairing_finished()` is consumed with `wrong qr: unsigned tx`, is not staged, and leaves the session alive. Add a no-session request test expecting `wrong qr: seed plate`.

**Step 2: Verify red**

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --lib dry_run`

Expected: the old path stages the request or prints the old notice.

**Step 3: Implement minimal dry-run changes**

- No session + scripted request -> `state.wrong_plate()`.
- After `RequestSource::take()`, call `product::request_type_allowed(&type_name, state.xmr_paired)`.
- If false, print the matching fixed notice (`wrong_unsigned` when paired, otherwise `wrong_qr`) and continue without staging.

**Step 4: Verify green**

Run: `SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --lib`

Expected: all LuckyFox library tests pass.

---

### Task 5: Update carrier documentation and run full verification

**Objective:** Document the new status semantics and prove the change across tests, clippy, formatting, the full gate batch, and the board.

**Files:**
- Modify: `flux/luckyfox/README.md`
- Modify: `docs/superpowers/specs/2026-12-02-scan-status-feedback-design.md`

**Step 1: Update docs**

Rewrite the README scan-page paragraph to say:

- no session defaults to `scan seed plate first`;
- a live session defaults to `scanning`;
- wrong-stage QR input shows `wrong qr: seed plate`, `wrong qr`, or `wrong qr: unsigned tx`;
- unknown/unsupported UR types are consumed before assembly;
- notices clear on the next decoded QR and captures with no symbol do not clear them.

Mark the design status implemented after verification.

**Step 2: Cheap checks**

Run:

```bash
cargo fmt --all -- --check
SHLOSILO_LIMITS=luckyfox cargo clippy --offline --all-targets -p shlosilo-flux-luckyfox -- -D warnings
cargo test --offline -p shlosilo --test pin_failure_text
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox
```

Expected: all pass with non-zero test counts.

**Step 3: Full gate batch**

Run the worktree-safe wrapper:

```bash
bash /home/komo/works/shlosilo-acceptance/luckyfox-product-flow-ux-2026-12-01/scan-layout-2026-12-02/gates_run_worktree.sh
```

Expected: all 46 counters are zero.

**Step 4: Commit, build, and verify identity**

Parent agent only:

```bash
git add forms/failure_text.rs tests/pin_failure_text.rs flux/luckyfox/src/product.rs flux/luckyfox/src/carrier.rs flux/luckyfox/README.md docs/superpowers/specs/2026-12-02-scan-status-feedback-design.md
git commit -m "feat(luckyfox): report scan stage and wrong QR input"
SHLOSILO_LIMITS=luckyfox RUSTFLAGS="-C linker=rust-lld" cargo build --release --offline --target armv7-unknown-linux-musleabihf -p shlosilo-flux-luckyfox
```

Verify the ELF identity string equals the new HEAD and record SHA-256.

**Step 5: Board A/B**

Push the new binary, verify `--identity`, start the product process, and repeat:

1. Scan the 22-frame XMR output/key-image exchange.
2. Scan the supplied 18-frame unsigned transaction.
3. Confirm the second row shows `scanning` during normal collection.
4. Before the correct unsigned QR, show a stale output/key-image or unrelated QR and confirm `wrong qr: unsigned tx`.
5. Confirm the unsigned set reaches `frames 18/18` and enters review.
