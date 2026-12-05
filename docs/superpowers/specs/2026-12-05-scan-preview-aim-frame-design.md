# Product Scan Preview Aim Frame Design

Status: approved by Kosmo, 2026-12-05.

## Problem

The product scan page shows the live camera picture without a size target. The diagnostic
`--preview` mode already draws a measured aim frame, but its renderer is private and the scan page
calls the plain-view method. Operators therefore cannot tell from the product scan page whether the
QR is large enough to sample reliably.

## Decision

Reuse the existing aim-frame geometry and polarity on the product scan page's live preview.

- The target is a centred square of 70% of the view's short side.
- On the 128x72 view this is a 50x50 square, corresponding to about 750x750 pixels in the
  1920x1080 capture.
- Draw only four L-shaped corners, with 12 px arms and 1 px lines.
- Invert the corner pixels relative to the picture so the frame remains visible over both bright
  phone screens and dark QR modules.
- Keep the binarized view unchanged; apply the overlay to a 1152 B (`VIEW_BYTES`) copy at draw time.
- Failure pages continue to drop the live view and remain unchanged.

The 70% target is a sampling margin, not an aesthetic proportion. For a v25 symbol with its quiet
zone (125 modules), 750 px gives about 6.0 px/module, above the measured 4.4 px/module floor. Larger
symbols are not monotonically easier because sampling phase can still cause failures.

## Interface

Expose the existing overlay renderer as:

```rust
pub fn draw_view_at_with_aim_frame(&self, panel: &mut Panel, top: usize)
```

`Preview::draw` and product scan rendering both call this method. The request `--scan` page shares
this same live-view renderer and therefore the same aim frame; failure pages still drop the view.
`draw_view_at` remains the plain view used only by the `render-bench` feature for benchmarks that
need the unmodified picture.

## Non-goals

- No change to capture geometry, downsampling, binarization, exposure, or decoding.
- No new configuration knob for the target percentage.
- No overlay on failure pages or non-camera pages.
- No full rectangle or filled corner boxes.

## Verification

- A preview-level test proves the new public method draws the inverted corners and leaves
  `Preview::bits` unchanged.
- A carrier-level test proves the product scan page draws the same aim frame as `--preview`, at the
  scan page's own vertical offset.
- Existing failure-page and view-geometry tests remain green.
- Run the LuckyFox crate's default and `render-bench` tests, clippy, formatting, and both armv7 musl
  builds with `SHLOSILO_LIMITS=luckyfox`. Flash the device and confirm the frame is visible on the live
  product scan preview without changing decode behaviour.
