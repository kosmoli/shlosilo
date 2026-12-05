# Product Scan Preview Aim Frame Implementation Plan

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Draw the existing measured 70% short-side corner aim frame on the product scan page's live camera preview.

**Architecture:** Expose the existing preview overlay renderer as `Preview::draw_view_at_with_aim_frame`, keep `draw_view_at` as the plain-view benchmark path, and call the overlay renderer from the product scan page. The overlay is applied to a 1152 B (`VIEW_BYTES`) copy of the packed view, so binarization and decoding remain unchanged.

**Tech Stack:** Rust, existing LuckyFox `Preview` and `Panel` rendering, Cargo tests/clippy/fmt, armv7 musl cross-build.

---

### Task 1: Pin the public overlay renderer with a failing test

**Objective:** Prove the new public method draws inverted corners without mutating the binarized view.

**Files:**
- Modify: `flux/luckyfox/src/preview.rs`

**Step 1: Write failing test**

Add inside `preview::tests`:

```rust
#[test]
fn draw_view_at_with_aim_frame_preserves_the_binarized_view() {
    let mut preview = Preview::new(VIEW_WIDTH, VIEW_HEIGHT, 800, 128)
        .expect("a 128x72 capture is exactly the view");
    preview.frame_mut().fill(255);
    preview.analyze(Sampling::Full).expect("a processed frame");
    let before = *preview.bits();

    let mut panel = Panel::detached();
    preview.draw_view_at_with_aim_frame(&mut panel, 0);

    assert_eq!(preview.bits(), &before, "the overlay must not mutate the view");
    let (x0, y0, _, _) = target_corners(VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT)[0];
    let column = (x0 + 8) as i32;
    assert_ne!(
        panel.pixel(column, y0 as i32),
        panel.pixel(column, (y0 + 5) as i32),
        "the top arm is inverted relative to the picture below it"
    );
}
```

**Step 2: Run test to verify failure**

Run:

```sh
cargo test -p shlosilo-flux-luckyfox preview::tests::draw_view_at_with_aim_frame_preserves_the_binarized_view -- --exact
```

Expected: compile failure because `draw_view_at_with_aim_frame` does not exist.

**Step 3: Implement minimal method**

Rename the existing private `draw_view_with_aim_frame` to public `draw_view_at_with_aim_frame`, update `Preview::draw` to call it, and revise the method docs so it is the shared preview/scan overlay rather than preview-only.

```rust
pub fn draw_view_at_with_aim_frame(&self, panel: &mut Panel, top: usize) {
    let mut view = self.bits;
    invert_target_frame(&mut view, VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT);
    self.blit_view(panel, top, &view);
}
```

**Step 4: Run test to verify pass**

Run the same exact test command.

Expected: `1 passed`.

**Step 5: Commit**

```sh
git add flux/luckyfox/src/preview.rs
git commit -m "feat(luckyfox): expose aim frame view renderer"
```

### Task 2: Switch the product scan preview to the shared overlay

**Objective:** Prove the product scan page draws the same aim frame as `--preview`, then make the production call.

**Files:**
- Modify: `flux/luckyfox/src/carrier.rs`
- Modify: `flux/luckyfox/README.md`

**Step 1: Rewrite the carrier regression test**

Replace `the_scan_page_shows_the_picture_without_the_aim_frame` with:

```rust
/// The product scan page uses the same measured aim frame as `--preview`, at its own
/// vertical offset. The frame must be present, and the rest of the picture must match.
#[test]
fn the_scan_page_shows_the_same_aim_frame_as_preview() {
    let mut preview = Preview::new(640, 360, 1000, 60000).expect("a preview over 360p");
    for pixel in preview.frame_mut().iter_mut() {
        *pixel = 128;
    }
    let report = preview
        .analyze(preview::Sampling::Strided)
        .expect("a frame analyses");

    let mut scan = Panel::detached();
    draw_scan_product(&mut scan, Some(&mut preview), &ScanPage::product(), 0);
    let mut aim = Panel::detached();
    preview.draw(&mut aim, &report);

    let row_bytes = crate::panel::ROW_BYTES;
    let scan_view = &scan.frame()[..SCAN_VIEW_HEIGHT * row_bytes];
    let aim_view = &aim.frame()
        [preview::VIEW_TOP * row_bytes..(preview::VIEW_TOP + preview::VIEW_HEIGHT) * row_bytes];
    assert_eq!(scan_view, aim_view, "both pages draw the same picture and frame");

    let (x0, y0, _, _) = preview::target_corners(
        preview::VIEW_WIDTH,
        preview::VIEW_HEIGHT,
        preview::TARGET_PCT,
    )[0];
    let column = (x0 + 8) as i32;
    assert_ne!(
        scan.pixel(column, SCAN_VIEW_TOP as i32 + y0 as i32),
        scan.pixel(column, SCAN_VIEW_TOP as i32 + (y0 + 5) as i32),
        "the scan page's top arm is inverted relative to the picture below it"
    );
}
```

**Step 2: Run test to verify failure**

Run:

```sh
cargo test -p shlosilo-flux-luckyfox carrier::tests::the_scan_page_shows_the_same_aim_frame_as_preview -- --exact
```

Expected: runtime failure at `assert_eq!(scan_view, aim_view)` because the scan page still draws the plain view.

**Step 3: Change the production call**

In `draw_scan_product`, replace:

```rust
preview.draw_view_at(panel, SCAN_VIEW_TOP);
```

with:

```rust
preview.draw_view_at_with_aim_frame(panel, SCAN_VIEW_TOP);
```

Update the carrier module comment to say the live product view carries the same measured aim frame as `--preview`.

**Step 4: Update operator documentation**

In `flux/luckyfox/README.md`, change the product scan paragraph to say the live view carries the same 70% short-side corner aim frame as `--preview`.

**Step 5: Run test to verify pass**

Run the same exact carrier test command.

Expected: `1 passed`.

**Step 6: Commit**

```sh
git add flux/luckyfox/src/carrier.rs flux/luckyfox/README.md
git commit -m "feat(luckyfox): show aim frame on product scan preview"
```

### Task 3: Full verification and device confirmation

**Objective:** Prove the change does not alter decoding, geometry, failure pages, or build health.

**Files:**
- No production changes expected.

**Step 1: Run default and benchmark test suites**

```sh
cargo test -p shlosilo-flux-luckyfox
cargo test -p shlosilo-flux-luckyfox --features render-bench
```

Expected: all tests pass in both configurations.

**Step 2: Run lint and formatting checks**

```sh
cargo clippy -p shlosilo-flux-luckyfox --all-targets -- -D warnings
cargo clippy -p shlosilo-flux-luckyfox --all-targets --features render-bench -- -D warnings
cargo fmt --all -- --check
```

Expected: no diagnostics.

**Step 3: Build both armv7 musl binaries**

```sh
SHLOSILO_LIMITS=luckyfox RUSTFLAGS="-C linker=rust-lld" cargo build -p shlosilo-flux-luckyfox --release --target armv7-unknown-linux-musleabihf
SHLOSILO_LIMITS=luckyfox RUSTFLAGS="-C linker=rust-lld" cargo build -p shlosilo-flux-luckyfox --release --target armv7-unknown-linux-musleabihf --features render-bench
```

Expected: both builds succeed.

**Step 4: Deploy and confirm on device**

Deploy the default binary to `/root/luckyfox`, verify `/proc/<pid>/exe` matches the deployed file, enter the product scan page, and confirm the four inverted corners are visible over the live preview. Run one real 68-frame scan and confirm `68/68` with no panic/error.

**Step 5: Record evidence**

Save the binary sha256, device log, and observed frame geometry under the active acceptance directory. Update the implementation record and closeout note with the result.
