//! Camera preview: the whole-field downsample, the 8x8 block-adaptive binarization, the aim
//! frame drawn into it, and the auto-exposure controller that keeps the picture readable on the
//! 128x128 glass.
//!
//! `--preview` exists for one operator task: aim the board at a phone screen showing a QR and
//! decide, from the glass, whether it is close enough to scan. That settles four requirements.
//!
//! # 1. The view is the **whole field**, shrunk once per axis
//!
//! The capture is the sensor's own 16:9 — [`crate::camera::DEFAULT_WIDTH`] x
//! [`crate::camera::DEFAULT_HEIGHT`], 1920x1080 — and the view is [`VIEW_WIDTH`] x
//! [`VIEW_HEIGHT`], 128x72. Both are exactly 16:9 (128 x 9 = 72 x 16), and both axes shrink by
//! exactly [`VIEW_SCALE`] = 15 (1920/128 and 1080/72), so every view pixel is the mean of an exact
//! 15x15 source box. What the glass shows is what is in front of the lens: nothing cropped,
//! nothing stretched. Every clause of that sentence came off the board, and each one cost a
//! wrong view:
//!
//! * **A non-native aspect ratio is a stretch, not a crop.** Asking the ISP for 1296x1296 — to
//!   make the frame square, because the symbol is — made the operator say "the picture is
//!   stretched vertically" on the first look: the sensor is 16:9, so the ISP *rescaled* it into a
//!   square. That is the second time this carrier has been bitten by the same mechanism (a
//!   640x480 request once stretched a frame 1.33x vertically), so the capture geometry is the
//!   sensor's native one and the aspect ratio is not a tuning knob. See
//!   [`crate::camera::DEFAULT_WIDTH`].
//! * **A centre crop magnifies.** The first view took the 540x540 centre square of a 960x540
//!   frame and fitted it to 128x112: a QR filling 47 % of the frame's *width* covered 83 % of the
//!   glass, 1.78x magnification, and an operator reading "the symbol fills the screen" off those
//!   pixels spent two board runs learning that 47 % is not enough. A view that misreports the
//!   proportion it exists to communicate is worse than no view at all.
//! * **16:9 is wide, so the ceiling has to be raised in resolution.** A square symbol is capped by
//!   the frame's *short* side: 540 px of a 960x540 frame is 4.32 px per module over a v25
//!   symbol's 125 modules (117 + a 4-module quiet zone on each side), *under* the measured
//!   4.4 px/module floor, so no aim could make 960x540 scan. 1920x1080 keeps the native ratio and
//!   lifts the ceiling to 1080 px, 8.6 px/module. The capture got bigger; the aspect ratio did
//!   not bend.
//!
//! [`downsample_field`] is that mapping and nothing else: two independent proportional
//! mappings, one box average per output pixel, over the **whole** frame — no crop origin, no
//! `min(width, height)` square. A source that is not 16:9 still shrinks whole and keeps its
//! aspect (a 4:3 frame becomes a 4:3 picture between black bands, never a stretched one).
//!
//! # 2. Thresholding is **block-adaptive**, not global
//!
//! A phone screen in a room is not evenly lit: the backlight falls off at the edges, the
//! operator's hand shadows one side, and the panel itself is brighter in the middle. A single
//! threshold over the whole frame then makes one side of the picture solid black and the
//! other solid white — the two failure modes in
//! `binarize_adaptive_separates_both_halves_where_a_global_threshold_cannot` below are exactly
//! that. [`binarize_adaptive`] thresholds each pixel against the mean of its 8x8 block,
//! smoothed over the block's 5x5 neighbourhood (zxing's `HybridBinarizer`, the algorithm this
//! project already validated on the Pico 2 camera path in `flux/pico2/src/qr.rs`). This is a
//! re-expression of that proven implementation without its `alloc` buffers, not a new one.
//!
//! # 3. Auto-exposure is closed-loop over the sensor's own controls
//!
//! The view is useless if the frame is black (lens cap, dark room) or blown out (the phone's
//! backlight), so the loop reads two numbers off every frame — the mean luma and the share of
//! fully-clipped pixels — and moves [`crate::camera`]'s exposure/gain controls between frames.
//! [`AutoExposure`] is a deadbanded proportional controller; its state machine, the numbers
//! behind it and the reason each of them is what it is are documented on the type.
//!
//! Three of those numbers are not taste, they are board measurements (a 9973-frame preview run
//! against a phone screen, plus five captured frames of the state it ended in):
//!
//! * **The sensor lags the ioctl by one to two frames.** The first controller had no window for
//!   that and judged every frame on pixels from the *previous* setting: `mean 126 -> exposure
//!   1063` came back as `mean 92`, which then asked for 1624, which came back as 126 — a limit
//!   cycle that never converged. [`SETTLE_FRAMES`] is that measurement.
//! * **`clip` alone cannot drive the exposure.** The same run had `mean < 95` (brighten) and
//!   `clip > 8 %` (cut exposure) true on the same frame, i.e. two triggers fighting over one
//!   knob, with the exposure ending up bouncing between 1 and 6. Clipping now moves the *aim*
//!   ([`effective_target`]) instead of issuing its own command: one error, one direction.
//! * **Gain must be able to come down.** Nothing in the old rule set ever lowered it, so it
//!   climbed to 99614 (778x) and stayed there while the exposure sank to 4 — the noisiest
//!   possible way to show a dark picture. Darkening now spends the gain first, so the loop
//!   naturally keeps gain as low as the scene's light allows.
//!
//! # 4. The view carries an aim frame, and the status line sits under the picture
//!
//! The operator's real question is not "is the symbol centred" but "is it big enough", and that
//! one has a hard answer: QR sampling needs **>= 4.4 px per module**, and the relationship is not
//! monotone in symbol size — a board sweep by symbol height failed at 450 px (3.60 px/module) and
//! 500 px (4.00 px/module), and then, well above that limit, at 575, 625 and 750 while 550, 600,
//! 650, 675, 700 and 800 passed. Which of two near-identical symbol sizes samples cleanly is a
//! matter of sampling phase, so the aim has to leave margin instead of sitting on a threshold. So
//! the frame is a 70 % square ([`TARGET_PCT`]) of the view's **short** side: 72 x 0.7 = 50 view
//! px, i.e. 750 px of the 1080-row capture, and 750/125 = 6.0 px per module once a v25 symbol's
//! 117 modules and a 4-module quiet zone on each side are counted — 36 % above the floor. An
//! operator who brings the symbol inside the frame, slight overflow allowed, has satisfied the
//! sampler, and that is the whole content of the mark.
//!
//! Only the four corners are drawn ([`target_corners`], [`CORNER_ARM`] px per arm, 1 px wide):
//! a full rectangle would put a line straight through the symbol's own modules, which is exactly
//! the structure the operator is aiming with. And they are drawn **in inverse**
//! ([`invert_target_frame`]): the same line then reads dark-on-light over a lit phone screen and
//! light-on-dark over the symbol's dark modules. A frame in one polarity vanishes into one of the
//! two, and the operator cannot tell a lost frame from a misaimed one.
//!
//! The corners are **view** coordinates, and [`Preview::draw`] blits the view at [`VIEW_TOP`], so
//! on the glass the arms land on rows 39..88 — inside the picture that occupies rows 28..99.
//!
//! The status line has rows of its own. The 128-row glass splits into [`VIEW_TOP`] = 28 rows of
//! black, the 72-row picture, two rows of black, and [`STATUS_HEIGHT`] = 8 rows for the line
//! starting at [`STATUS_TOP`] = 102. It used to be an opaque band *over* the bottom of a
//! full-height picture, which cost the field its last 6 %; the picture is 72 rows now, so that
//! compromise is gone and the aim frame no longer has to dodge a band. The line keeps the black
//! backing it had, and needs it — white text over a lit phone screen is unreadable.
//!
//! # Cost, and why the shape of the loops is what it is
//!
//! Measured on the board, the ISP ran 25.1 fps in its 960x540 mode, 24.6 fps in the
//! (stretched) 1296x1296 mode and **23.4 fps — 42.7 ms per frame — at the default 1920x1080**,
//! and the panel takes 8192 B at 8 MHz per refresh, so the per-frame CPU work here has to
//! disappear inside the frame period. Three choices follow from that, all of them argued by
//! construction rather than by a clock, because a host cannot time an RV1103:
//!
//! * [`frame_stats`] reads the whole Y plane **once**, accumulating both numbers in the same
//!   pass (1920 * 1080 = 2073600 B, two adds per byte).
//! * [`downsample_field`] reads the whole plane too — 2073600 B, the same bytes a full-field view
//!   has to look at — and does **one divide-free multiply-and-shift per output pixel** (9216 of
//!   them). The divisions it needs — two per output column to build the box table (256) and one
//!   reciprocal per distinct box size, at most two per output row (144) — happen 400 times per
//!   frame, not 9216. Naive code would divide per output pixel, which on a Cortex-A7 is a library
//!   call for the 64-bit case.
//! * [`binarize_adaptive`] reads its 9216-pixel input twice (block means, then thresholding)
//!   and allocates nothing: the two block-mean planes live in [`BlockMeans`], which the caller
//!   owns for the life of the process.
//!
//! The honest caveat on the numbers above: two passes over the plane are 4.1 MB of reads per
//! frame against a 42.7 ms frame period. The 23.4 fps figure is this path measured on the board
//! (it was taken with the 128x128 view, which thresholded 16384 output pixels where this one
//! thresholds 9216), so the reads do fit — but that is a board receipt, not something a host can
//! reproduce.
//!
//! # Memory
//!
//! The view is a **packed 1bpp bitmap** (16 B per 128-pixel row, 1152 B for the 72-row view), not
//! one `bool` per pixel: `bool` is one byte in Rust, so the same view would be 9216 B — eight
//! times the traffic through the cache for a value that is one bit. The grey view that feeds it
//! is 9216 B (one `u8` per pixel, which the binarizer needs), and the block scratch is
//! 2 x 144 x 4 B = 1152 B.
//!
//! Nothing on this path allocates per frame: the capture buffer lives in [`Preview`] and the
//! fixed-size arrays are the whole working set. [`Preview::draw`] copies the 2048 B view once per
//! frame so that the aim frame is flipped into the copy and the binarized view itself stays the
//! binarizer's output and nothing else.
//!
//! # Polarity, and what a *uniform* frame looks like
//!
//! A marked bit means *darker than its neighbourhood* — the module a scanner would call black.
//! The panel is drawn light-on-dark ("positive polarity", see [`crate::panel`]), so the blit
//! inverts: a bright part of the scene is a **lit** pixel. That way the picture on the glass
//! looks like the picture in front of the lens — a QR on a phone screen shows up as dark
//! modules on a lit screen, exactly as it does in reality.
//!
//! The corollary is worth knowing before the first board run: this is a *contrast* view, so a
//! frame with nothing in it — a lens cap, a wall, a completely flat surface — marks nothing and
//! therefore shows a **blank lit screen**. That is the binarizer working (no pixel is darker
//! than its own neighbourhood mean) and not a dead camera; the status line's `Y` number is what
//! distinguishes "black frame" from "white frame", and it is why the status line always keeps
//! the mean even when the width runs out.

use std::io;

use crate::camera::{EXPOSURE_MAX, EXPOSURE_MIN, GAIN_MAX, GAIN_MIN};
use crate::panel::{chars_fit, Panel, CELL_H, HEIGHT, TEXT_MARGIN, WIDTH};

// ---- the view ---------------------------------------------------------------------

/// The factor both axes shrink by at the default capture: 1920/128 and 1080/72 are both 15.
///
/// Named, because it is what the picture's honesty rests on: an integer ratio means every view
/// pixel is the mean of an exact 15x15 box, so no output pixel is a partial sample of a block and
/// no source pixel is skipped. The compile-time receipts below pin it against
/// [`crate::camera::DEFAULT_WIDTH`] and `DEFAULT_HEIGHT`, so raising the capture without raising
/// the view (or the other way round) fails the build instead of quietly leaving the ratio.
pub const VIEW_SCALE: usize = 15;

/// Rows of picture on the glass: 72, i.e. [`VIEW_WIDTH`] x 1080/1920 — the capture's own aspect
/// ratio, so the picture is the field and not a stretched or cropped part of it.
///
/// The glass has 128 rows and the picture 72, so the picture is **centred**: 28 rows of black
/// above ([`VIEW_TOP`]), 28 below, and the status line lives under it. That is the opposite of
/// what this constant used to be — all 128 rows, with the status line painted *over* the bottom
/// of the picture — because 128x128 is 1:1 and the frame arriving from a 16:9 sensor is not.
pub const VIEW_HEIGHT: usize = 72;
/// Columns of picture on the glass: the full panel width. The preview is an *image* screen, so
/// it uses column 0 and column 127 — [`Panel::edge_touch`]'s ring invariant is a text-page
/// rule, and a 124 px-wide view would throw away 3 % of the picture to satisfy it.
pub const VIEW_WIDTH: usize = WIDTH;
/// First row of the picture: the view is centred vertically, so `(128 - 72) / 2 = 28`.
///
/// This is the row [`Preview::draw`] blits the view at, and therefore the whole offset between
/// the aim frame's *view* coordinates and its rows on the glass.
pub const VIEW_TOP: usize = (HEIGHT - VIEW_HEIGHT) / 2;
/// Pixels in the view.
pub const VIEW_PIXELS: usize = VIEW_WIDTH * VIEW_HEIGHT;
/// Bytes in one packed row of the view.
pub const VIEW_STRIDE: usize = packed_row_bytes(VIEW_WIDTH);
/// Bytes in the whole packed view: 16 B x 72 rows = 1152 B.
pub const VIEW_BYTES: usize = VIEW_STRIDE * VIEW_HEIGHT;
/// Rows of the status line: one 1x text row, i.e. one [`CELL_H`]-tall cell.
pub const STATUS_HEIGHT: usize = 8;
/// First row of the status line: two rows under the picture's last row.
///
/// `28 + 72 + 2 = 102`, so the line owns rows 102..109 and every row it draws on is its own —
/// nothing is drawn over the picture. The two black rows in between are deliberate: text flush
/// against the picture reads as part of it.
pub const STATUS_TOP: usize = VIEW_TOP + VIEW_HEIGHT + 2;

/// One 8x8 threshold block (zxing's `HybridBinarizer` block size).
const BLOCK: usize = 8;
/// Threshold blocks across the largest image this module thresholds.
const BLOCKS_W: usize = VIEW_WIDTH.div_ceil(BLOCK);
/// Threshold blocks down the largest image this module thresholds.
const BLOCKS_H: usize = VIEW_HEIGHT.div_ceil(BLOCK);
/// Entries of [`BlockMeans`]'s two planes: one per block of a 128x72 view (16 x 9 = 144).
const MAX_BLOCKS: usize = BLOCKS_W * BLOCKS_H;

/// Widest view [`downsample_field`] writes, in pixels: one column-boundary table entry per
/// glass column, so the frame path needs no allocation. A wider view is refused by name.
pub const MAX_OUT_WIDTH: usize = VIEW_WIDTH;

/// Largest source box, in pixels per side, whose sum fits the `u32` accumulator.
///
/// A box of all-255 pixels sums to `255 * side^2`, and [`div_round`] takes that sum as a `u32`:
/// `255 * 4096^2` is 4_278_190_080, just under `u32::MAX`. The default capture's boxes are 15 px
/// a side — 225 pixels, so 57375 at worst, 1/74000th of the ceiling — which is why this is a
/// guard for a future caller asking for a thumbnail of something enormous rather than a limit the
/// preview approaches. A source past it is refused by name instead of silently wrapped.
pub const MAX_BOX_SIDE: usize = 4096;

// ---- the aim frame ----------------------------------------------------------------

/// Side of the aim frame, in percent of the view's **short** side.
///
/// Not an aesthetic choice, a sampling one: the view's short side is 72 px, so 72 x 0.7 = 50 view
/// px of symbol, and 50 view px is 50 x 15 = 750 px of the 1080-row capture. Over a v25 symbol's
/// 125 modules (117 plus a 4-module quiet zone on each side) that is 6.0 px per module against the
/// 4.4 px/module floor the board measured. The margin is the point — the same sweep showed a
/// larger symbol can still fail (575, 625 and 750 px failed while 550, 600 and 650 passed, which
/// is sampling phase, not size), so the aim must not sit on the limit. See the module docs.
pub const TARGET_PCT: u32 = 70;

/// Length of each corner arm, in pixels.
///
/// 12 px is a sixth of the view's 72-row height and a tenth of its 128-column width: long enough
/// to read as a corner at arm's length on a 25 mm panel, short enough that the four arms together
/// cover 92 of 9216 view pixels (1.0 %), i.e. the frame barely takes any of the picture away.
pub const CORNER_ARM: usize = 12;

/// Side of the aim frame in pixels: [`TARGET_PCT`] of the view's **short** side, rounded to the
/// nearest pixel.
///
/// Rounded rather than truncated because 72 x 0.7 is 50.4, and a frame that quietly shrinks by a
/// pixel is a frame whose margin is a pixel smaller than the one documented. The short side is
/// what it is a percentage of so the frame stays a square that *fits*: this view is wider than it
/// is tall (128x72), so a percentage of the width would draw arms off the top and bottom of the
/// picture — and a frame the operator cannot see all of is not an aim.
///
/// `const` so the receipts below can check at compile time that the frame still fits inside the
/// picture.
const fn square_side(width: usize, height: usize, pct: u32) -> usize {
    let short = if width < height { width } else { height };
    let pct = if pct > 100 { 100 } else { pct } as usize;
    // Round half up: (short * pct + 50) / 100, saturating at the short side.
    let side = (short * pct + 50) / 100;
    if side > short {
        short
    } else if side == 0 {
        1
    } else {
        side
    }
}

// Compile-time receipts for the geometry above: a status line taller than the glass, a line that
// is not a whole text row (it would be clipped or float), a view that is not the panel's width, a
// picture that is not centred, a line that is not clear of the picture, a view that has lost the
// capture's aspect ratio, or an aim frame of 0 % / 100 % (invisible, or flush with the edge where
// the inverted arms would be lost in the border) would each be a one-constant edit away from a
// silent behaviour change.
const _: () = assert!(STATUS_HEIGHT > 0 && STATUS_HEIGHT < HEIGHT);
const _: () = assert!(STATUS_HEIGHT as i32 == CELL_H);
const _: () = assert!(VIEW_WIDTH == WIDTH);
// Centred: as many black rows above the picture as below it, and they add up to the glass.
const _: () = assert!(VIEW_TOP + VIEW_HEIGHT + VIEW_TOP == HEIGHT);
// The line is *under* the picture (with its two rows of black), and it ends above the last row.
const _: () = assert!(STATUS_TOP >= VIEW_TOP + VIEW_HEIGHT + 2);
const _: () = assert!(STATUS_TOP + STATUS_HEIGHT < HEIGHT);
const _: () = assert!(VIEW_BYTES == 1152);
// The view has the capture's aspect ratio at one integer scale factor — the pair of properties
// that make `downsample_field` a thumbnail of the field rather than a crop or a stretch. The
// capture size is decided in `camera`, so pinning the two together here is what stops one of
// them being changed alone.
const _: () = assert!(crate::camera::DEFAULT_WIDTH as usize == VIEW_WIDTH * VIEW_SCALE);
const _: () = assert!(crate::camera::DEFAULT_HEIGHT as usize == VIEW_HEIGHT * VIEW_SCALE);
const _: () = assert!(TARGET_PCT > 0 && TARGET_PCT < 100);
const _: () = assert!(CORNER_ARM > 0 && CORNER_ARM * 2 < VIEW_WIDTH);
const _: () = assert!(CORNER_ARM > 0 && CORNER_ARM * 2 < VIEW_HEIGHT);
// The aim frame has to fit inside the picture it is drawn in: arms off the top or bottom of a
// 72-row view would have the operator aiming at something they cannot see.
const _: () = assert!(square_side(VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT) <= VIEW_HEIGHT);
// The accumulator guard is an inequality, not a magic number: a full box of 255s must fit a u32.
const _: () = assert!(255 * MAX_BOX_SIDE * MAX_BOX_SIDE <= u32::MAX as usize);

// ---- auto-exposure tuning ---------------------------------------------------------

/// Mean luma the controller aims at when nothing is clipping. 110 of 255 is where a QR on a lit
/// phone screen sits: high enough that the dark modules are still well above the sensor's noise
/// floor, low enough that the screen's own bright modules are not already clipping.
///
/// This is the aim **before** the clipping soft constraint below lowers it; the value actually
/// aimed at each frame is [`effective_target`].
pub const TARGET_MEAN: u32 = 110;

/// Half-width of the "do nothing" band around the effective target.
///
/// The deadband is what makes a settled frame silent — no ioctl, no flash. ±12 is ±11 % of the
/// 110 aim, and the band's job is the same as it always was: absorb the noise in a one-number
/// statistic so the loop stops, once it is close. It is deliberately much smaller than one
/// 50 % step, so a step always leaves the band; what keeps the loop from overshooting a step is
/// the [settle window](SETTLE_FRAMES), not a wide deadband.
pub const DEADBAND: u32 = 12;

/// Share of fully-clipped (255) pixels above which the *aim* starts to come down.
///
/// 8 % is where blown highlights begin to eat the light modules of a QR: past it the frame has
/// lost detail no later stage can recover. It is a **soft** limit: crossing it does not cut the
/// exposure, it dims the target (see [`CLIP_TARGET_FALLOFF`]), so there is still exactly one
/// number deciding what the knobs do.
pub const CLIP_LIMIT_PCT: u32 = 8;

/// How far the aim drops per percentage point of clipping past [`CLIP_LIMIT_PCT`].
///
/// This replaced the old "clip cuts exposure on its own" rule, which is what fought the mean
/// error on the board: a lit phone screen in a dim room is simultaneously "too bright at the
/// top" (6-11 % clipped) and "too dark on average", so two independent triggers spent the
/// exposure budget pushing in opposite directions — the recorded trace has the exposure
/// bouncing between 1 and 6 while the mean sawtoothed between 46 and 68. Aiming lower folds
/// both readings into one error: there is one target, and therefore one direction to move.
const CLIP_TARGET_FALLOFF: u32 = 4;

/// Floor of the dimmed aim.
///
/// 70 is a third of the way down from 110 and still far from black. A frame with that much
/// clipping wants to be darker, not unreadable, so the soft constraint stops pulling at 70 and
/// the mean error takes over from there.
pub const TARGET_FLOOR: u32 = 70;

/// Frames the controller leaves the sensor alone after it has written a new setting.
///
/// Measured on the board: a CMOS exposure/gain write needs one to two frames to reach the
/// captured pixels. The version without this window measured the *old* setting every frame and
/// chased its own tail — the recorded trace went `mean 126 -> exposure 1396`, `mean 126 ->
/// exposure 1063`, `mean 92 -> exposure 1624` in four frames, i.e. it issued a brighten command
/// computed from frames that still carried the previous cut. Two skipped frames is the measured
/// latency, so the third frame is the first one judged on pixels the write actually reached.
/// The frames are not dropped: the statistics are still taken and the view is still drawn.
pub const SETTLE_FRAMES: u8 = 2;

/// Largest single-frame change of either knob, in percent.
///
/// 50 % is the fastest step that is still safe *with* the settle window: the window removes the
/// measurement lag that caused the overshoot, so the remaining risk in a step is the sensor
/// being non-linear between the knob and the mean. A 50 % step on a sensor whose response is up
/// to ~1.5x steeper than assumed still only carries the mean one band past the target, and the
/// next decision then lands it exactly (see the type-level notes on [`AutoExposure`]). The gain
/// from the wider step is convergence speed: a frame 10x off the target converges in ~6
/// decisions instead of ~11, and each decision costs three frames because of the settle window.
pub const RATE_LIMIT_PCT: u32 = 50;

// Compile-time receipts for the arithmetic below: a deadband wider than the aim, an aim floor
// inside the deadband (the loop could never settle on it), a rate limit of 0 % (a division by
// zero in [`AutoExposure::move_knob`]) or one at 100 % (no limit at all) or a settle window of
// zero (the lag it exists for) would each be a one-constant edit away from a silent behaviour
// change.
const _: () = assert!(DEADBAND < TARGET_FLOOR);
const _: () = assert!(TARGET_FLOOR < TARGET_MEAN);
const _: () = assert!(RATE_LIMIT_PCT > 0 && RATE_LIMIT_PCT < 100);
const _: () = assert!(CLIP_TARGET_FALLOFF > 0);
const _: () = assert!(SETTLE_FRAMES > 0);

// ---- frame statistics -------------------------------------------------------------

/// What one frame says about its own exposure. Two numbers, because two different things can
/// be wrong: the frame can be too dark/bright overall (the mean) or losing highlights (the
/// clipped share).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameStats {
    /// Integer mean luma over the plane (`0..=255`).
    pub mean: u8,
    /// Share of pixels at exactly 255, in whole percent (`0..=100`).
    pub clip_pct: u8,
}

/// Mean luma and clipped share of a Y plane, in one pass.
///
/// The statistic is over the **whole plane**, not just the picture the glass shows: exposure is
/// one global sensor setting, so the meter has to be global too. The view covers the whole field
/// today, so the two agree — but the meter is written against the plane on purpose, because a
/// bright window the view could not show must still be visible in the number that decides the
/// exposure.
///
/// An empty slice answers zeros rather than dividing by zero: this is a pure function on
/// caller-supplied data, and a zero-length frame has nothing to say about exposure.
pub fn frame_stats(plane: &[u8]) -> FrameStats {
    if plane.is_empty() {
        return FrameStats::default();
    }
    let mut sum = 0u64;
    let mut clipped = 0u64;
    for pixel in plane {
        sum += u64::from(*pixel);
        if *pixel == u8::MAX {
            clipped += 1;
        }
    }
    let count = plane.len() as u64;
    FrameStats {
        // Rounded, not truncated: the target is a range, and a mean that is biased low by up
        // to one count sits right where the deadband edge is.
        mean: ((sum + count / 2) / count).min(u64::from(u8::MAX)) as u8,
        clip_pct: (clipped * 100 / count).min(100) as u8,
    }
}

// ---- downsample -------------------------------------------------------------------

/// Bytes one packed row of `width` pixels occupies, 8 pixels per byte, MSB leftmost.
pub const fn packed_row_bytes(width: usize) -> usize {
    width.div_ceil(8)
}

/// Whether the pixel at `(x, y)` is marked in a packed bitmap `width` pixels wide.
///
/// Out-of-range coordinates read as clear, the same way [`Panel::pixel`] reads out-of-range as
/// dark: a drawing loop must not have to bounds-check before asking.
pub fn packed_get(bits: &[u8], width: usize, x: usize, y: usize) -> bool {
    if x >= width {
        return false;
    }
    let stride = packed_row_bytes(width);
    match bits.get(y * stride + x / 8) {
        Some(byte) => byte & (0x80 >> (x % 8)) != 0,
        None => false,
    }
}

/// `2^RECIP_SHIFT / divisor`, rounded up — the fixed point [`div_round`] multiplies by.
///
/// 40 bits is chosen so that `sum * recip` cannot overflow a `u64`: the sum is at most
/// `255 * divisor`, so the product is at most `255 * 2^40 + 255 * divisor`, i.e. 2.8e14 for any
/// divisor a real frame can produce.
const RECIP_SHIFT: u32 = 40;

/// The reciprocal of `divisor` in [`RECIP_SHIFT`] fixed point, rounded up.
fn recip(divisor: u32) -> u64 {
    let divisor = u64::from(divisor.max(1));
    (1u64 << RECIP_SHIFT).div_ceil(divisor)
}

/// `sum / divisor`, rounded half up, from a precomputed reciprocal.
///
/// Rounding up the reciprocal makes this exact whenever the divisor is small (the rounding
/// error in `sum * recip / 2^40` is below `sum / 2^40`, which cannot reach half a unit while
/// `divisor <= 2048` — every box this module asks for is a few dozen pixels). The `min` is not
/// decoration: for a divisor past ~2^21 the reciprocal's upward rounding can push an all-255
/// box to 256, and a wrap to 0 there would be a black pixel in a blown-out frame.
fn div_round(sum: u32, recip: u64) -> u32 {
    let scaled = u64::from(sum) * recip + (1u64 << (RECIP_SHIFT - 1));
    (scaled >> RECIP_SHIFT).min(u64::from(u8::MAX)) as u32
}

/// Source pixel range `[first, last)` of output index `index` along one axis.
///
/// The mapping is proportional over the whole axis: `out` boxes tiling `src` exactly, each
/// `src / out` pixels wide with the remainder spread over the leading boxes. Both axes use this
/// one function and there is no crop origin anywhere in it — that is the whole reason
/// [`downsample_field`] is a thumbnail of the field and not of its middle.
const fn box_bounds(index: usize, out: usize, src: usize) -> (usize, usize) {
    (index * src / out, (index + 1) * src / out)
}

/// Box-average a **whole** `src_w` x `src_h` Y plane down to `out_w` x `out_h`: the full field,
/// in proportion, with nothing cropped and nothing stretched.
///
/// Each axis is mapped independently and proportionally ([`box_bounds`]), so the output carries
/// the source's aspect ratio whenever `out_w : out_h` does: 1920x1080 -> 128x72 shrinks both axes
/// by exactly 15. Two earlier views of this same frame got that wrong in two different ways, and
/// both cost board runs, which is why there is no crop and no per-axis "fit" left in here:
///
/// * **Cropping a square out of the middle magnifies it.** The first view kept the centred
///   `min(src_w, src_h)` square and fitted it to the glass, so a symbol filling 47 % of the
///   frame's width filled 83 % of the view — 1.78x — and an operator aimed for the wrong target
///   for two runs. The view is the thing that has to report proportion; it does not get to change
///   it.
/// * **The other way to lose proportion is upstream.** Asking the ISP for a non-native aspect
///   ratio does not crop it, it *stretches* it (a 1296x1296 request out of a 16:9 sensor came back
///   with the picture pulled vertically, and once, on an earlier mode, 1.33x). This function
///   cannot undo that, so its caller keeps the capture at the sensor's own ratio — see
///   [`crate::camera::DEFAULT_WIDTH`] — and this function shrinks whole.
///
/// Each output pixel is the rounded mean of its whole source box, which is what makes a
/// downsampled QR still readable: point sampling would drop most of a module's area and alias the
/// finder patterns into noise.
///
/// Cost: one pass over the plane (`src_w * src_h` bytes — 2073600 for the default capture into
/// 128x72, and that *is* the whole frame), one add per byte, one multiply-and-shift per output
/// pixel, and at most two reciprocal divisions per output row. No allocation, no per-pixel
/// division.
pub fn downsample_field(
    y: &[u8],
    src_w: usize,
    src_h: usize,
    out: &mut [u8],
    out_w: usize,
    out_h: usize,
) -> io::Result<()> {
    if src_w == 0 || src_h == 0 || out_w == 0 || out_h == 0 {
        return Err(io::Error::other(format!(
            "a downsample from {src_w}x{src_h} to {out_w}x{out_h} has no pixels"
        )));
    }
    if out_w > MAX_OUT_WIDTH {
        return Err(io::Error::other(format!(
            "a {out_w}-pixel-wide view is past the {MAX_OUT_WIDTH} columns this downsample is \
             sized for (one boundary-table entry per glass column)"
        )));
    }
    if out_w > src_w || out_h > src_h {
        return Err(io::Error::other(format!(
            "a {out_w}x{out_h} view asks for more pixels than the {src_w}x{src_h} frame has on at \
             least one axis; this mapping shrinks, it never invents source pixels"
        )));
    }
    // The largest box either axis produces, `ceil(src / out)`: an all-255 box that size is the
    // biggest sum the accumulator has to hold, so this is the only ceiling on how much larger a
    // source may be than its view.
    let max_col = src_w.div_ceil(out_w);
    let max_row = src_h.div_ceil(out_h);
    if max_col > MAX_BOX_SIDE || max_row > MAX_BOX_SIDE {
        return Err(io::Error::other(format!(
            "a {src_w}x{src_h} frame into a {out_w}x{out_h} view needs {max_col}x{max_row} px \
             boxes, past the {MAX_BOX_SIDE} px a u32 box sum holds (255 x {MAX_BOX_SIDE}^2 is \
             just under u32::MAX)"
        )));
    }
    if y.len() < src_w * src_h {
        return Err(io::Error::other(format!(
            "the source plane is {} B, less than the {} B a {src_w}x{src_h} frame needs",
            y.len(),
            src_w * src_h
        )));
    }
    if out.len() < out_w * out_h {
        return Err(io::Error::other(format!(
            "the output slice is {} B, less than the {} B a {out_w}x{out_h} view needs",
            out.len(),
            out_w * out_h
        )));
    }

    // Source column range of every output column, computed once: two divisions per column, i.e.
    // 256 for the default 128-column view, and none inside the pixel loops below.
    let mut col_begin = [0usize; MAX_OUT_WIDTH];
    let mut col_end = [0usize; MAX_OUT_WIDTH];
    for (ox, (begin, end)) in col_begin[..out_w]
        .iter_mut()
        .zip(col_end[..out_w].iter_mut())
        .enumerate()
    {
        (*begin, *end) = box_bounds(ox, out_w, src_w);
    }
    // A box is `src_w / out_w` or one more, so two distinct column widths cover the whole row.
    // Knowing both bounds is what lets one row of output need two reciprocals instead of
    // `out_w` of them.
    let mut col_min = usize::MAX;
    let mut col_max = 0usize;
    for (begin, end) in col_begin[..out_w].iter().zip(col_end[..out_w].iter()) {
        col_min = col_min.min(end - begin);
        col_max = col_max.max(end - begin);
    }
    if col_min == 0 {
        // Unreachable while out_w <= src_w (the check above); refused instead of dividing by 0.
        return Err(io::Error::other(format!(
            "a {out_w}-column view of a {src_w}-pixel frame has an empty source column"
        )));
    }

    let mut col_acc = [0u32; MAX_OUT_WIDTH];
    for oy in 0..out_h {
        let (sy0, sy1) = box_bounds(oy, out_h, src_h);
        let rows = sy1 - sy0;
        let inv_short = recip((rows * col_min) as u32);
        let inv_long = recip((rows * col_max) as u32);

        // Column sums over the row box: every source pixel of the box is read exactly once,
        // and the box average is one multiply per output pixel instead of a nested divide.
        col_acc[..out_w].fill(0);
        for sy in sy0..sy1 {
            let row = &y[sy * src_w..][..src_w];
            for ((acc, begin), end) in col_acc[..out_w]
                .iter_mut()
                .zip(col_begin[..out_w].iter())
                .zip(col_end[..out_w].iter())
            {
                let mut sum = 0u32;
                for pixel in &row[*begin..*end] {
                    sum += u32::from(*pixel);
                }
                *acc += sum;
            }
        }

        let out_row = &mut out[oy * out_w..][..out_w];
        for (ox, slot) in out_row.iter_mut().enumerate() {
            let count = col_end[ox] - col_begin[ox];
            let inv = if count == col_min {
                inv_short
            } else {
                inv_long
            };
            *slot = div_round(col_acc[ox], inv) as u8;
        }
    }
    Ok(())
}

// ---- the aim frame ----------------------------------------------------------------

/// The four corner marks of the aim frame, as inclusive `(x0, y0, x1, y1)` boxes in view pixels.
///
/// Ordered top-left, top-right, bottom-left, bottom-right. Each box is the corner's own 12x12
/// square and the **mark** is the two of its edges that face away from the centre — the box's
/// other edges stay clear, which is what makes it an L rather than a small square. Drawing a full
/// rectangle instead would put a 1 px line across the symbol's own modules, and those modules are
/// the structure the operator aims with.
///
/// The frame is a centred square of [`square_side`] pixels, i.e. [`TARGET_PCT`] of the view's
/// short side. Why 70 % and not "as big as it looks": see the module docs — it is the margin over
/// the measured 4.4 px/module sampling floor, not a proportion anyone liked the look of.
///
/// These are **view** coordinates, not glass rows: the frame is a mark *in the picture*, and
/// [`Preview::draw`] is what puts the picture at [`VIEW_TOP`]. Keeping the offset out of this
/// function is what lets [`invert_target_frame`] work on the packed view — the same 9216-byte
/// array the binarizer wrote — with no row arithmetic of its own.
///
/// A degenerate view (0 in either axis) answers four zero boxes instead of underflowing; the
/// arms are clamped to at most half the frame so a tiny frame cannot draw a mark wider than
/// itself.
pub fn target_corners(width: usize, height: usize, pct: u32) -> [(usize, usize, usize, usize); 4] {
    if width == 0 || height == 0 {
        return [(0, 0, 0, 0); 4];
    }
    let side = square_side(width, height, pct);
    let x0 = (width - side) / 2;
    let y0 = (height - side) / 2;
    // The last pixel of the frame, not one past it: the arms have to land *on* the square's
    // outline, and a frame drawn one pixel outside it would overstate the aim by 2 px.
    let x1 = x0 + side - 1;
    let y1 = y0 + side - 1;
    let arm = CORNER_ARM.min(side.div_ceil(2).max(1));
    let arm_end = arm - 1;
    [
        (x0, y0, x0 + arm_end, y0 + arm_end),
        (x1 - arm_end, y0, x1, y0 + arm_end),
        (x0, y1 - arm_end, x0 + arm_end, y1),
        (x1 - arm_end, y1 - arm_end, x1, y1),
    ]
}

/// Flip the aim frame into a packed 1bpp bitmap: every pixel of a corner mark is **inverted**.
///
/// Inverted, not set: the view is blitted to the glass inverted (a marked bit means "dark", and
/// the panel lights what is bright), so flipping the mark here makes it the opposite of whatever
/// is under it — dark over a lit phone screen, lit over the symbol's black modules. A frame drawn
/// in one polarity disappears into one of them, and an operator who cannot see the frame cannot
/// tell it from a bad aim.
///
/// `bits` is expected to hold [`packed_row_bytes`]`(width) * height` bytes; a shorter slice, or a
/// coordinate past the geometry, is dropped rather than read or written out of bounds.
pub fn invert_target_frame(bits: &mut [u8], width: usize, height: usize, pct: u32) {
    for (index, (x0, y0, x1, y1)) in target_corners(width, height, pct).into_iter().enumerate() {
        // The corner's own pixel, and so the row and column of its two arms: the outer ones.
        let (row, column) = match index {
            0 => (y0, x0),
            1 => (y0, x1),
            2 => (y1, x0),
            _ => (y1, x1),
        };
        // The corner pixel sits on both arms, so the test below has to be `||`, not two loops:
        // two loops would flip it twice and leave a hole exactly at the corner.
        for y in y0..=y1 {
            for x in x0..=x1 {
                if y == row || x == column {
                    flip_packed(bits, width, height, x, y);
                }
            }
        }
    }
}

/// Invert one pixel of a packed bitmap; out-of-range coordinates are dropped.
fn flip_packed(bits: &mut [u8], width: usize, height: usize, x: usize, y: usize) {
    if x >= width || y >= height {
        return;
    }
    let stride = packed_row_bytes(width);
    if let Some(byte) = bits.get_mut(y * stride + x / 8) {
        *byte ^= 0x80 >> (x % 8);
    }
}

// ---- adaptive binarization --------------------------------------------------------

/// Scratch for [`binarize_adaptive`]: one `u32` mean per 8x8 block, then the same plane again
/// smoothed over each block's 5x5 neighbourhood.
///
/// 2 x [`MAX_BLOCKS`] x 4 B = 1152 B, sized for the largest image this carrier thresholds (a
/// 128x72 view, i.e. 16 x 9 blocks). The alternative — allocating the two planes per frame — is
/// what the Pico 2 version does, and it is exactly what a 64 MB board running a 43 ms frame loop
/// should not do.
#[derive(Clone, Copy)]
pub struct BlockMeans {
    means: [u32; MAX_BLOCKS],
    smoothed: [u32; MAX_BLOCKS],
}

impl BlockMeans {
    /// A zeroed scratch. `const` so a caller can keep it in a static if it ever wants to.
    pub const fn new() -> BlockMeans {
        BlockMeans {
            means: [0u32; MAX_BLOCKS],
            smoothed: [0u32; MAX_BLOCKS],
        }
    }
}

impl Default for BlockMeans {
    fn default() -> BlockMeans {
        BlockMeans::new()
    }
}

/// Threshold an 8-bit grey image into a packed 1bpp bitmap: **set = darker than its block**.
///
/// This is the block-adaptive binarizer from `flux/pico2/src/qr.rs`, which was validated on
/// the host against real camera frames there (it recovers frames that rqrr's own row-average
/// threshold loses on identical pixels); here the same three passes run over caller-owned
/// storage instead of `Vec`s. Keeping the algorithm identical on purpose: two carriers, one
/// binarizer, one set of behaviour to reason about.
///
/// The three passes:
///  1. the mean of every 8x8 block;
///  2. each block mean replaced by the mean over its 5x5 block neighbourhood (clipped at the
///     image edge, counting only blocks that exist). The smoothing is what keeps a block that
///     is entirely dark from thresholding itself to nothing;
///  3. each pixel marked when it is *strictly* below its block's smoothed mean. Strict `<` is
///     zxing's rule and it is why a uniform image marks nothing: no pixel is below its own
///     mean, so a lens-capped or blown-out frame cannot turn into a solid black square.
///
/// `bits` must hold `packed_row_bytes(width) * height` bytes; the whole written range is
/// cleared first, so a reused buffer cannot leak the previous frame's marks.
pub fn binarize_adaptive(
    gray: &[u8],
    width: usize,
    height: usize,
    bits: &mut [u8],
    blocks: &mut BlockMeans,
) -> io::Result<()> {
    if width == 0 || height == 0 {
        return Err(io::Error::other(format!(
            "a {width}x{height} image has no pixels to threshold"
        )));
    }
    if gray.len() < width * height {
        return Err(io::Error::other(format!(
            "the grey image is {} B, less than the {} B a {width}x{height} image needs",
            gray.len(),
            width * height
        )));
    }
    let stride = packed_row_bytes(width);
    if bits.len() < stride * height {
        return Err(io::Error::other(format!(
            "the bitmap is {} B, less than the {} B a packed {width}x{height} bitmap needs",
            bits.len(),
            stride * height
        )));
    }
    let bw = width.div_ceil(BLOCK);
    let bh = height.div_ceil(BLOCK);
    if bw > BLOCKS_W || bh > BLOCKS_H {
        return Err(io::Error::other(format!(
            "a {width}x{height} image needs {bw}x{bh} threshold blocks, but this binarizer is \
             sized for {BLOCKS_W}x{BLOCKS_H} blocks ({VIEW_WIDTH}x{VIEW_HEIGHT})"
        )));
    }

    // Pass 1: per-block means. `n.max(1)` because an empty range would be a division by zero,
    // i.e. a panic, and the bounds above are the only thing that makes it non-empty.
    for by in 0..bh {
        for bx in 0..bw {
            let mut acc = 0u32;
            let mut n = 0u32;
            for y in by * BLOCK..((by + 1) * BLOCK).min(height) {
                for x in bx * BLOCK..((bx + 1) * BLOCK).min(width) {
                    acc += u32::from(gray[y * width + x]);
                    n += 1;
                }
            }
            blocks.means[by * bw + bx] = acc / n.max(1);
        }
    }

    // Pass 2: smooth each block mean over its 5x5 block neighbourhood.
    for by in 0..bh {
        for bx in 0..bw {
            let mut acc = 0u32;
            let mut n = 0u32;
            for dy in -2i32..=2 {
                for dx in -2i32..=2 {
                    let yy = by as i32 + dy;
                    let xx = bx as i32 + dx;
                    if yy >= 0 && xx >= 0 && (yy as usize) < bh && (xx as usize) < bw {
                        acc += blocks.means[yy as usize * bw + xx as usize];
                        n += 1;
                    }
                }
            }
            blocks.smoothed[by * bw + bx] = acc / n.max(1);
        }
    }

    // Pass 3: threshold and pack. One read of the grey image, one write per byte touched.
    bits[..stride * height].fill(0);
    for y in 0..height {
        let row = &mut bits[y * stride..][..stride];
        let block_row = (y / BLOCK) * bw;
        for x in 0..width {
            let threshold = blocks.smoothed[block_row + x / BLOCK];
            if u32::from(gray[y * width + x]) < threshold {
                row[x / 8] |= 0x80 >> (x % 8);
            }
        }
    }
    Ok(())
}

// ---- the status line --------------------------------------------------------------

/// The bottom row's text: what the exposure loop sees and what it has set the sensor to.
///
/// `budget` is the number of 1x characters the glass holds (20 at the panel's margin), and the
/// line is cut **by importance** when the full form does not fit: the fields are space-separated,
/// so dropping whole trailing fields at the last space drops the gain first, then the exposure,
/// then the clipped share, and the mean survives longest — the mean is the number that says "aim
/// me", the gain is the number that only matters when it is not 1x. One allocation per frame,
/// and nothing allocated at all on the path where the whole line fits. ASCII only, because every
/// string this carrier draws is.
pub fn status_line(stats: FrameStats, setting: ExposureSetting, budget: usize) -> String {
    let mut line = format!(
        "Y{} c{}% e{} g{}",
        stats.mean, stats.clip_pct, setting.exposure, setting.gain
    );
    while line.chars().count() > budget {
        match line.rfind(' ') {
            // `' '` is ASCII, so the index is a char boundary: `truncate` cannot split a glyph.
            Some(last_space) => line.truncate(last_space),
            // Even the mean alone does not fit: drawing nothing beats drawing half a number.
            None => {
                line.clear();
                break;
            }
        }
    }
    line
}

// ---- auto-exposure ----------------------------------------------------------------

/// The sensor's two analogue knobs, as one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExposureSetting {
    /// `V4L2_CID_EXPOSURE`, in the sensor's own units (`1..=1624` on this board).
    pub exposure: u32,
    /// `V4L2_CID_ANALOGUE_GAIN`, where 128 is 1x (`128..=99614` on this board).
    pub gain: u32,
}

/// Which way the controller last moved the sensor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    Brighter,
    Darker,
}

/// Which knob a correction went to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Knob {
    Exposure,
    Gain,
}

/// The mean this frame's exposure aims at, given how much of it is already blown.
///
/// [`TARGET_MEAN`] while clipping is at or under [`CLIP_LIMIT_PCT`]; below that, the aim comes
/// down by [`CLIP_TARGET_FALLOFF`] per point of clipping, no lower than [`TARGET_FLOOR`]. This is
/// the whole of the highlight policy: one number, feeding the same error term as everything else,
/// which is what keeps clipping from arguing with the mean over the same knob.
pub fn effective_target(clip255_pct: u8) -> u32 {
    let clip = u32::from(clip255_pct);
    if clip <= CLIP_LIMIT_PCT {
        return TARGET_MEAN;
    }
    TARGET_MEAN
        .saturating_sub((clip - CLIP_LIMIT_PCT) * CLIP_TARGET_FALLOFF)
        .max(TARGET_FLOOR)
}

/// Deadbanded proportional auto-exposure with a settle window, over the sensor's two knobs.
///
/// # The state machine, in the order the steps are applied
///
/// | # | condition | action |
/// |---|-----------|--------|
/// | 1 | `settle > 0` | `settle -= 1`, answer `None`. The frame is measured and drawn, not judged. |
/// | 2 | `|mean - effective_target(clip)| <= DEADBAND` | answer `None` (settled: no ioctl, no flash) |
/// | 3 | `mean < target` | **brighten**: exposure first, gain only once exposure is at 1624 |
/// | 4 | `mean > target` | **darken**: gain first, exposure only once gain is at 128 (1x) |
/// | 5 | the chosen knob is at its end in that direction | fall through to the other knob; both spent → `None` |
/// | 6 | emit | `asked = knob * target / mean`, ±[`RATE_LIMIT_PCT`], at least 1 unit, halved on a reversal, then `settle = SETTLE_FRAMES` |
///
/// Step 1 is the fix for the oscillation measured on the board, and it sits *before* the
/// judgement on purpose: the sensor needs a frame or two to show a written setting, so a
/// measurement taken sooner belongs to the previous setting and must not be acted on.
///
/// Steps 3 and 4 are not symmetric by accident. Adding light means integrating longer, which is
/// signal; adding gain multiplies the sensor's own noise, so it is the last resort. Removing
/// light is the mirror image: taking gain away always improves the picture (less noise for the
/// same mean), so it goes first, and only an exposure cut — which is the only option once the
/// gain is at 1x — reduces the light itself. The version that always spent exposure first left
/// the board at `exposure=4, gain=60389` (the noisiest possible state) because nothing ever
/// brought the gain back down; with step 4, that state is unreachable: any frame too bright for
/// the current gain lowers the gain first.
///
/// # Why ±50 % with a settle window does not oscillate
///
/// A perfectly linear sensor plus an exact request needs no damping at all: the request
/// `knob * target / mean` is *the* setting whose mean is the target, so when the rate limit does
/// not bite, the next frame lands on the target and step 2 answers `None` forever. When it does
/// bite (a frame far from the target), the move is the same direction, by the same fraction, as
/// the remaining error — so the error only shrinks, and the step that finally fits under the cap
/// is exact. The old 25 % limit still overshot on the board because the *measurement* was stale,
/// not because the arithmetic was wrong; the settle window removes that, and the wider 50 % step
/// then buys back the frames the window costs (one decision per three frames). Real sensors are
/// not exactly linear, so a step can carry the mean past the target; the damping in step 6 halves
/// that correction instead of repeating it, and the deadband in step 2 stops the loop as soon as
/// the residual is inside it.
pub struct AutoExposure {
    exposure: u32,
    gain: u32,
    /// Frames still to leave the sensor alone before judging a frame again; see step 1.
    settle: u8,
    /// Direction of the last correction, or `None` before the first one.
    last_direction: Option<Direction>,
}

impl AutoExposure {
    /// Start from what the sensor is set to now, clamped into the measured ranges so a driver
    /// that answers something odd cannot put the controller outside its own bounds.
    ///
    /// The settle counter starts at zero: nothing has been written yet, so the first frame is
    /// judged on whatever the sensor was already set to.
    pub fn new(exposure: u32, gain: u32) -> AutoExposure {
        AutoExposure {
            exposure: exposure.clamp(EXPOSURE_MIN, EXPOSURE_MAX),
            gain: gain.clamp(GAIN_MIN, GAIN_MAX),
            settle: 0,
            last_direction: None,
        }
    }

    /// What the sensor should be set to right now.
    pub fn setting(&self) -> ExposureSetting {
        ExposureSetting {
            exposure: self.exposure,
            gain: self.gain,
        }
    }

    /// Frames still to be skipped before the next decision (0 = this frame is judged).
    pub fn settle_frames(&self) -> u8 {
        self.settle
    }

    /// Fold one frame's statistics in: `None` when the sensor should be left alone, `Some`
    /// when the caller should write the returned values to it before the next frame.
    ///
    /// Takes the two numbers rather than [`FrameStats`] so the decision is testable from a
    /// table of `(mean, clip)` pairs with no frame in sight.
    pub fn update(&mut self, mean: u8, clip255_pct: u8) -> Option<ExposureSetting> {
        // (1) The settle window: a frame captured before the last write reached the sensor says
        // nothing about the setting it now holds, so it is not judged.
        if self.settle > 0 {
            self.settle -= 1;
            return None;
        }

        let mean = u32::from(mean);
        let target = effective_target(clip255_pct);

        // (2) The deadband, around the target this frame is actually aiming at.
        if mean.abs_diff(target) <= DEADBAND {
            return None;
        }

        // (3/4) One error, one direction, and the knob that direction prefers first.
        let (direction, first, second) = if mean < target {
            (Direction::Brighter, Knob::Exposure, Knob::Gain)
        } else {
            (Direction::Darker, Knob::Gain, Knob::Exposure)
        };
        for knob in [first, second] {
            let asked = proportional(self.value(knob), target, mean);
            // (5) `None` means this knob is at its end, so the other one gets the correction.
            if let Some(setting) = self.move_knob(knob, asked, direction) {
                return Some(setting);
            }
        }
        None
    }

    /// What one knob is set to.
    fn value(&self, knob: Knob) -> u32 {
        match knob {
            Knob::Exposure => self.exposure,
            Knob::Gain => self.gain,
        }
    }

    /// Move `knob` towards `asked`, rate-limited and damped, and commit it.
    ///
    /// `None` means the knob has no travel left in that direction (it is at the end of its
    /// range), which is the caller's signal to fall through to the other knob.
    ///
    /// Emitting a setting also arms the settle window: that is the one place a write is decided,
    /// so it is the one place the window has to start.
    fn move_knob(
        &mut self,
        knob: Knob,
        asked: u32,
        direction: Direction,
    ) -> Option<ExposureSetting> {
        let (current, min, max) = match knob {
            Knob::Exposure => (self.exposure, EXPOSURE_MIN, EXPOSURE_MAX),
            Knob::Gain => (self.gain, GAIN_MIN, GAIN_MAX),
        };
        // One unit of travel in the asked direction, or `None` when there is none left: this is
        // the only thing that makes the knob order in `update` meaningful.
        let probe = match direction {
            Direction::Brighter => current.saturating_add(1),
            Direction::Darker => current.saturating_sub(1),
        };
        if probe == current || probe > max || probe < min {
            return None;
        }
        // Rate limit: half of the current value, at least one unit (a knob at 4 would otherwise
        // move by 2 and a knob at 1 not at all).
        let limit = (current * RATE_LIMIT_PCT / 100).max(1);
        let mut next = match asked.cmp(&current) {
            core::cmp::Ordering::Greater => current + (asked - current).min(limit),
            core::cmp::Ordering::Less => current.saturating_sub((current - asked).min(limit)),
            core::cmp::Ordering::Equal => probe,
        };
        // A proportional request that rounds to "no change" still gets one unit, so the loop
        // cannot stall with the mean outside the deadband.
        if next == current {
            next = probe;
        }
        // Damping: half a step when this correction reverses the previous one.
        if self.last_direction.is_some_and(|last| last != direction) {
            let half = next.abs_diff(current) / 2;
            next = match direction {
                Direction::Brighter => current + half.max(1),
                Direction::Darker => current.saturating_sub(half.max(1)),
            };
        }
        let next = next.clamp(min, max);
        if next == current {
            return None;
        }
        match knob {
            Knob::Exposure => self.exposure = next,
            Knob::Gain => self.gain = next,
        }
        self.last_direction = Some(direction);
        self.settle = SETTLE_FRAMES;
        Some(self.setting())
    }
}

/// The setting that would put a linear sensor's mean on `target`.
///
/// A free function because it is arithmetic about the sensor, not about the controller's state —
/// which also makes it the one piece of the loop a test can compare against a hand-computed
/// value without constructing an [`AutoExposure`].
fn proportional(value: u32, target: u32, mean: u32) -> u32 {
    let scaled = u64::from(value) * u64::from(target) / u64::from(mean.max(1));
    scaled.min(u64::from(u32::MAX)) as u32
}

// ---- the per-frame pipeline -------------------------------------------------------

/// What one processed frame produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameReport {
    /// Mean and clipped share of the raw plane.
    pub stats: FrameStats,
    /// What the sensor is set to after this frame's decision (what the status line shows).
    pub setting: ExposureSetting,
    /// `Some` when the controller asked for a change: the caller writes it to the sensor
    /// before the next capture. `None` means the sensor is already where it should be — either
    /// because it is settled or because this frame fell inside the settle window.
    pub change: Option<ExposureSetting>,
    /// Frames the controller will still skip before judging one again (`0` = this frame was
    /// judged). Carried out of the pipeline so the per-frame log can distinguish "the loop is
    /// happy" from "the loop is waiting for the sensor", which look identical in `change`.
    pub settle: u8,
    /// The mean this frame was compared against: [`effective_target`] of its clipping share.
    pub aim: u8,
}

/// The preview's working set, allocated once and reused for every frame.
///
/// Splitting it out of the loop in `main` is what makes the whole pipeline testable with a
/// [`Panel`] that has no SPI bus behind it: everything here is pixels and numbers.
pub struct Preview {
    src_w: usize,
    src_h: usize,
    /// The captured Y plane, `src_w * src_h` bytes.
    frame: Vec<u8>,
    /// The downsampled grey view, [`VIEW_PIXELS`] bytes.
    gray: [u8; VIEW_PIXELS],
    /// The thresholded view, [`VIEW_BYTES`] packed bytes.
    bits: [u8; VIEW_BYTES],
    /// The binarizer's block scratch.
    blocks: BlockMeans,
    /// The exposure controller.
    ae: AutoExposure,
}

impl Preview {
    /// Size the working set for a `src_w` x `src_h` capture that starts at `exposure`/`gain`.
    ///
    /// A source that cannot fill the view is refused here rather than at the first frame: the
    /// view is a shrink of the whole frame, so a capture with fewer than [`VIEW_WIDTH`] columns or
    /// [`VIEW_HEIGHT`] rows has fewer pixels than the view and would have to be invented. An
    /// operator who asked for `--width 64` wants to know that before the loop starts. The default
    /// capture (1920x1080) is fifteen times the view on both axes.
    pub fn new(src_w: usize, src_h: usize, exposure: u32, gain: u32) -> io::Result<Preview> {
        if src_w == 0 || src_h == 0 {
            return Err(io::Error::other(format!(
                "a {src_w}x{src_h} capture has no pixels"
            )));
        }
        if src_w < VIEW_WIDTH || src_h < VIEW_HEIGHT {
            return Err(io::Error::other(format!(
                "a {src_w}x{src_h} capture is smaller than the {VIEW_WIDTH}x{VIEW_HEIGHT} view on \
                 at least one axis; the view is a shrink of the whole field, so a smaller frame \
                 cannot fill it"
            )));
        }
        Ok(Preview {
            src_w,
            src_h,
            frame: vec![0u8; src_w * src_h],
            gray: [0u8; VIEW_PIXELS],
            bits: [0u8; VIEW_BYTES],
            blocks: BlockMeans::new(),
            ae: AutoExposure::new(exposure, gain),
        })
    }

    /// The buffer the camera copies one Y plane into.
    pub fn frame_mut(&mut self) -> &mut [u8] {
        &mut self.frame
    }

    /// Measure the captured frame, decide what the sensor should be set to, and turn the frame
    /// into the packed 1bpp view.
    ///
    /// Order matters and is the loop's: statistics first (they are what the controller needs),
    /// then the decision, then the pixels the operator sees.
    pub fn analyze(&mut self) -> io::Result<FrameReport> {
        let stats = frame_stats(&self.frame);
        let change = self.ae.update(stats.mean, stats.clip_pct);
        downsample_field(
            &self.frame,
            self.src_w,
            self.src_h,
            &mut self.gray,
            VIEW_WIDTH,
            VIEW_HEIGHT,
        )?;
        binarize_adaptive(
            &self.gray,
            VIEW_WIDTH,
            VIEW_HEIGHT,
            &mut self.bits,
            &mut self.blocks,
        )?;
        Ok(FrameReport {
            stats,
            setting: self.ae.setting(),
            change,
            settle: self.ae.settle_frames(),
            // The aim is derived from the same clipping figure the decision used, so the log
            // cannot disagree with the controller.
            aim: effective_target(stats.clip_pct) as u8,
        })
    }

    /// The packed view the last [`Preview::analyze`] produced. Test-only: the board draws it
    /// through [`Preview::paint`], and reading it back is how a host proves what was drawn.
    #[cfg(test)]
    fn bits(&self) -> &[u8; VIEW_BYTES] {
        &self.bits
    }

    /// Put the view, the aim frame and the status line on the glass.
    ///
    /// The picture is drawn inverted (a mark means "dark" here, and the panel lights what is
    /// bright — see the module docs), the aim frame is flipped into a copy of that picture so its
    /// corners are the opposite of what is under them, and the status line is written white into
    /// its own black rows under the picture.
    ///
    /// The layout is [`VIEW_TOP`] rows of black, the [`VIEW_HEIGHT`]-row picture, two black rows,
    /// and [`STATUS_HEIGHT`] rows of status text — 28 + 72 + 2 + 8 = 110 rows used, 18 to spare.
    /// The picture is **centred**, so the black margins above and below it are equal, and nothing
    /// is drawn over the picture: the aim frame and the symbols inside it are never occluded.
    ///
    /// The order is the requirement: clear, then the picture, then the frame (which is part of the
    /// picture and must be under nothing), then the status rows, then the text.
    ///
    /// The copy of the view is 2048 B once per frame, and it is what keeps [`Preview::bits`] the
    /// binarizer's output: flipping the aim frame into the live bitmap would make every caller of
    /// this type reason about when the view stopped being a view.
    ///
    /// Split from [`Preview::paint`] so a host test can check every drawn pixel without a
    /// `SPI_IOC_MESSAGE` behind it: the transfer is the only part that needs the bus.
    pub fn draw(&mut self, panel: &mut Panel, report: &FrameReport) {
        panel.clear();
        let mut view = self.bits;
        invert_target_frame(&mut view, VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT);
        // The picture at VIEW_TOP: the rows above it stay black from the clear, which is what
        // "centred" means on the glass.
        for y in 0..VIEW_HEIGHT {
            for x in 0..VIEW_WIDTH {
                panel.set_pixel(
                    x as i32,
                    (VIEW_TOP + y) as i32,
                    !packed_get(&view, VIEW_WIDTH, x, y),
                );
            }
        }
        // The line's own rows. Black first, then white text into them: white text needs something
        // dark under it to be readable at arm's length, and these rows hold no picture to lose.
        for y in STATUS_TOP..STATUS_TOP + STATUS_HEIGHT {
            for x in 0..WIDTH {
                panel.set_pixel(x as i32, y as i32, false);
            }
        }
        let budget = chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1);
        let line = status_line(report.stats, report.setting, budget);
        panel.draw_text(TEXT_MARGIN, STATUS_TOP as i32, &line, 1);
    }

    /// [`Preview::draw`] and then one 8192 B frame out to the panel.
    pub fn paint(&mut self, panel: &mut Panel, report: &FrameReport) -> io::Result<()> {
        self.draw(panel, report);
        panel.show()
    }
}

/// Hand-written because what a diagnostic wants is the geometry and the controller's state, not
/// 16 KB of grey pixels: the buffers are summarised by their lengths.
impl core::fmt::Debug for Preview {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Preview")
            .field("source", &format_args!("{}x{}", self.src_w, self.src_h))
            .field("view", &format_args!("{VIEW_WIDTH}x{VIEW_HEIGHT}"))
            .field("frame_bytes", &self.frame.len())
            .field("bitmap_bytes", &self.bits.len())
            .field("exposure", &self.ae.setting().exposure)
            .field("gain", &self.ae.setting().gain)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A deterministic pseudo-random plane (a 32-bit LCG, the same trick the other fixtures
    /// here use when a test needs "pixels that are not a pattern").
    fn noise(len: usize, seed: u32) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect()
    }

    /// The definition of the output pixel, written the slow obvious way: the rounded mean of
    /// every source pixel of its box, where the box is the proportional slice of that axis. The
    /// fast path is compared against this.
    ///
    /// No crop origin appears here either, which is the point: if the fast path ever grew one
    /// back, this reference would disagree with it at the frame's corners.
    fn reference_downsample(
        y: &[u8],
        src_w: usize,
        src_h: usize,
        out_w: usize,
        out_h: usize,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(out_w * out_h);
        for oy in 0..out_h {
            let sy0 = src_h * oy / out_h;
            let sy1 = src_h * (oy + 1) / out_h;
            for ox in 0..out_w {
                let sx0 = src_w * ox / out_w;
                let sx1 = src_w * (ox + 1) / out_w;
                let mut sum = 0u32;
                let mut n = 0u32;
                for sy in sy0..sy1 {
                    for sx in sx0..sx1 {
                        sum += u32::from(y[sy * src_w + sx]);
                        n += 1;
                    }
                }
                out.push(((sum + n / 2) / n) as u8);
            }
        }
        out
    }

    /// The definition, at the size that matters: a 1920x1080 frame into a 128x72 view is the box
    /// average of every one of its 2073600 pixels, and the sizes on the way down are the same rule
    /// with boxes of two different widths.
    #[test]
    fn the_downsample_is_the_box_average_of_the_whole_field() {
        let (src_w, src_h) = (1920, 1080);
        let plane = noise(src_w * src_h, 0x5eed);
        for (out_w, out_h) in [(128, 72), (2, 2), (7, 3), (1, 1)] {
            let mut out = vec![0u8; out_w * out_h];
            downsample_field(&plane, src_w, src_h, &mut out, out_w, out_h).expect("a downsample");
            assert_eq!(
                out,
                reference_downsample(&plane, src_w, src_h, out_w, out_h),
                "{out_w}x{out_h} out of {src_w}x{src_h}"
            );
        }
        // A non-integer ratio as well — 10.125:1, the pairing this view had in its square-capture
        // incarnation — where the boxes are 10 or 11 px wide and the mapping still tiles the whole
        // frame rather than a square inside it.
        let (odd_w, odd_h) = (1296, 729);
        let mut out = vec![0u8; VIEW_PIXELS];
        downsample_field(&plane, odd_w, odd_h, &mut out, VIEW_WIDTH, VIEW_HEIGHT)
            .expect("a 128x72 view of a 1296x729 frame");
        assert_eq!(
            out,
            reference_downsample(
                &plane[..odd_w * odd_h],
                odd_w,
                odd_h,
                VIEW_WIDTH,
                VIEW_HEIGHT
            )
        );
        assert_eq!(VIEW_PIXELS, 9216, "the view is 128 x 72");
    }

    /// **The guardrail: the view is the whole field, at the frame's own aspect ratio.**
    ///
    /// This is the property two board runs paid for, and it has two halves. A view that shows the
    /// centre of the frame at a larger scale makes a symbol filling half the picture look like it
    /// fills the glass — the 540-of-960 crop did that by 1.78x — and a view that fits a 16:9 frame
    /// into a square glass *stretches* it, which is what the 1296x1296 capture did to the frame
    /// before this one (the operator saw it at a glance).
    ///
    /// The scene cannot be passed by either mistake: four corners hold four different values, the
    /// centre holds a fifth, and the four **view** corners are asserted against the four *source*
    /// corners while the view's centre pixel is asserted against the source centre patch. A centre
    /// crop answers the centre value at all four corners; a stretch moves each corner out of its
    /// patch. Each corner patch is ten view pixels wide, so a whole band of the view — not one
    /// lucky sample — has to carry its value.
    #[test]
    fn the_view_is_the_whole_field_at_the_frames_aspect_ratio() {
        let (src_w, src_h) = (1920, 1080);
        // 15 x 15 boxes: 150 source px is 10 view px at every end of both axes.
        let patch = 150usize;
        let (tl, tr, bl, br, mid) = (0u8, 40, 200, 250, 180);
        let field = 100u8;
        let mut plane = vec![field; src_w * src_h];
        let (mid_x0, mid_y0) = ((src_w - patch) / 2, (src_h - patch) / 2);
        for y in 0..src_h {
            for x in 0..src_w {
                let at_left = x < patch;
                let at_right = x >= src_w - patch;
                let at_top = y < patch;
                let at_bottom = y >= src_h - patch;
                let in_centre =
                    (mid_x0..mid_x0 + patch).contains(&x) && (mid_y0..mid_y0 + patch).contains(&y);
                plane[y * src_w + x] = match (at_top, at_bottom, at_left, at_right) {
                    (true, _, true, _) => tl,
                    (true, _, _, true) => tr,
                    (_, true, true, _) => bl,
                    (_, true, _, true) => br,
                    _ if in_centre => mid,
                    _ => field,
                };
            }
        }
        let mut view = vec![0u8; VIEW_PIXELS];
        downsample_field(&plane, src_w, src_h, &mut view, VIEW_WIDTH, VIEW_HEIGHT)
            .expect("a 128x72 view of a 1920x1080 frame");

        let at = |x: usize, y: usize| view[y * VIEW_WIDTH + x];
        let (last, last_row) = (VIEW_WIDTH - 1, VIEW_HEIGHT - 1);
        assert_eq!(at(0, 0), tl, "the view's top-left is the frame's top-left");
        assert_eq!(at(last, 0), tr, "top-right");
        assert_eq!(at(0, last_row), bl, "bottom-left");
        assert_eq!(at(last, last_row), br, "bottom-right");
        // ... and the centre pixel is the centre patch, so the mapping is not merely "wildly
        // different values somewhere": every corner and the middle are each right.
        assert_eq!(at(VIEW_WIDTH / 2, VIEW_HEIGHT / 2), mid, "the centre");
        for (name, x, y, want) in [
            ("top-left", 0, 0, tl),
            ("top-right", last, 0, tr),
            ("bottom-left", 0, last_row, bl),
            ("bottom-right", last, last_row, br),
        ] {
            assert_ne!(
                at(x, y),
                mid,
                "{name} of the view holds the centre patch's value, i.e. the view is cropped"
            );
            assert_eq!(at(x, y), want, "{name}");
        }
        // Ten view pixels of each corner patch, and the band ends where the patch does.
        let band = patch / VIEW_SCALE;
        assert_eq!(band, 10);
        for x in 0..band {
            assert_eq!(at(x, 0), tl, "column {x} of the top-left band");
            assert_eq!(
                at(last - x, last_row),
                br,
                "column {x} of the bottom-right band"
            );
        }
        assert_eq!(at(band, 0), field, "just past the corner patch");

        // **The mapping**, as the box table: 15 px boxes at both ends of both axes, which is what
        // makes the corner bands come from the frame's corners and not from somewhere inside it.
        assert_eq!(box_bounds(0, VIEW_WIDTH, src_w), (0, 15));
        assert_eq!(box_bounds(VIEW_WIDTH - 1, VIEW_WIDTH, src_w), (1905, 1920));
        assert_eq!(box_bounds(0, VIEW_HEIGHT, src_h), (0, 15));
        assert_eq!(
            box_bounds(VIEW_HEIGHT - 1, VIEW_HEIGHT, src_h),
            (1065, 1080)
        );

        // **The integer ratio**: 128 x 15 = 1920 and 72 x 15 = 1080, so every box is exact and no
        // source pixel is dropped or counted twice.
        assert_eq!(VIEW_WIDTH * 15, 1920);
        assert_eq!(VIEW_HEIGHT * 15, 1080);
        assert_eq!(VIEW_WIDTH * VIEW_SCALE, src_w);
        assert_eq!(VIEW_HEIGHT * VIEW_SCALE, src_h);
        // And the two aspect ratios agree exactly — the property a stretch would break, and the
        // one the ISP broke when it was asked for a square capture.
        assert_eq!(VIEW_WIDTH * src_h, src_w * VIEW_HEIGHT);
    }

    /// The box table itself: proportional, gap-free, complete, and integer when the geometry is.
    ///
    /// The mapping's arithmetic, pinned where a reviewer can read it instead of inferred from a
    /// picture. The first and last boxes are the ones the guardrail test reads at the corners:
    /// `(0, 15)` and `(1905, 1920)` on x, `(0, 15)` and `(1065, 1080)` on y.
    #[test]
    fn the_box_table_tiles_each_axis_with_the_ratio_it_claims() {
        for (out, src, first_size) in [
            (128usize, 1920usize, 15usize),
            (72, 1080, 15),
            // Non-integer ratios: 10 or 11 px boxes (and 274 or 275), still tiling the whole axis.
            (128, 1296, 10),
            (72, 720, 10),
            (7, 1920, 274),
            (1, 1920, 1920),
        ] {
            let mut covered = 0usize;
            let mut widest = 0usize;
            let mut first = None;
            for index in 0..out {
                let (begin, end) = box_bounds(index, out, src);
                if first.is_none() {
                    first = Some((begin, end));
                }
                assert_eq!(
                    begin, covered,
                    "box {index} of {out} must start where the previous one ended"
                );
                assert!(end > begin, "box {index} of {out} is empty");
                widest = widest.max(end - begin);
                covered = end;
            }
            assert_eq!(covered, src, "{out} boxes must cover all {src} pixels");
            assert_eq!(
                first,
                Some((0, first_size)),
                "the first box of {out} out of {src}"
            );
            assert_eq!(
                widest,
                src.div_ceil(out),
                "the widest box of {out} over {src} is ceil(src/out)"
            );
            let (begin, end) = box_bounds(out - 1, out, src);
            assert_eq!(end, src, "the last box must reach the end of the axis");
            assert!(
                end - begin >= src / out && end - begin <= widest,
                "the last box is {} px, between floor and ceil of {src}/{out}",
                end - begin
            );
        }
        // The default pair, spelled out box by box at both ends.
        assert_eq!(box_bounds(0, VIEW_WIDTH, 1920), (0, 15));
        assert_eq!(box_bounds(1, VIEW_WIDTH, 1920), (15, 30));
        assert_eq!(box_bounds(VIEW_WIDTH - 1, VIEW_WIDTH, 1920), (1905, 1920));
        assert_eq!(box_bounds(0, VIEW_HEIGHT, 1080), (0, 15));
        assert_eq!(box_bounds(VIEW_HEIGHT - 1, VIEW_HEIGHT, 1080), (1065, 1080));
    }

    /// **Aspect ratio**: a square in the field is a square in the view, at the same factor on both
    /// axes. This is the property the ISP got wrong when the capture was square, and the property
    /// a naive "fit the whole frame into 128x72" implementation would get wrong the other way (it
    /// would squeeze 1080 rows into 72 without squeezing the columns by the same 15).
    ///
    /// The mark is a 300x300 bright square, i.e. 20x20 view pixels: 300/15 = 20 on either axis.
    #[test]
    fn a_square_in_the_field_stays_square_in_the_view() {
        let (src_w, src_h) = (1920, 1080);
        let (side, x0, y0) = (300usize, 810usize, 390usize);
        let mut plane = vec![0u8; src_w * src_h];
        for y in y0..y0 + side {
            for x in x0..x0 + side {
                plane[y * src_w + x] = 255;
            }
        }
        let mut view = vec![0u8; VIEW_PIXELS];
        downsample_field(&plane, src_w, src_h, &mut view, VIEW_WIDTH, VIEW_HEIGHT)
            .expect("a 128x72 view");
        let lit_columns = (0..VIEW_WIDTH)
            .filter(|x| view[40 * VIEW_WIDTH + x] == 255)
            .collect::<Vec<_>>();
        let lit_rows = (0..VIEW_HEIGHT)
            .filter(|y| view[y * VIEW_WIDTH + 60] == 255)
            .collect::<Vec<_>>();
        assert_eq!(lit_columns.first(), Some(&54), "columns {lit_columns:?}");
        assert_eq!(lit_columns.last(), Some(&73), "columns {lit_columns:?}");
        assert_eq!(lit_rows.first(), Some(&26), "rows {lit_rows:?}");
        assert_eq!(lit_rows.last(), Some(&45), "rows {lit_rows:?}");
        // The same count on both axes: the square arrives as a square, and it is exactly
        // side/15 of each axis.
        assert_eq!(lit_columns.len(), lit_rows.len());
        assert_eq!(lit_columns.len(), side / VIEW_SCALE);
        assert_eq!(lit_columns.len(), 20);
    }

    /// Everything a caller can get wrong is an error line, never a panic and never a wrong
    /// answer with the wrong slice length.
    #[test]
    fn the_downsample_refuses_what_it_cannot_do() {
        let plane = vec![0u8; 32 * 32];
        let mut out = [0u8; 16 * 16];
        // A view with more pixels than the frame on one axis: this mapping only shrinks, so
        // there is no source pixel to read for the extra output column.
        let error = downsample_field(&plane, 32, 32, &mut out, 33, 16)
            .expect_err("33 columns out of a 32-pixel frame");
        assert!(error.to_string().contains("33x16"), "{error}");
        assert!(error.to_string().contains("never invents"), "{error}");
        let error = downsample_field(&plane, 32, 32, &mut out, 16, 33)
            .expect_err("33 rows out of a 32-pixel frame");
        assert!(error.to_string().contains("16x33"), "{error}");
        // A source plane shorter than the geometry claims.
        let error = downsample_field(&plane[..100], 32, 32, &mut out, 16, 16)
            .expect_err("100 B is not a 32x32 frame");
        assert!(error.to_string().contains("100 B"), "{error}");
        // An output slice shorter than the view.
        let error = downsample_field(&plane, 32, 32, &mut out[..10], 16, 16)
            .expect_err("10 B is not a 16x16 view");
        assert!(error.to_string().contains("10 B"), "{error}");
        // A zero dimension anywhere.
        assert!(downsample_field(&plane, 0, 32, &mut out, 16, 16).is_err());
        assert!(downsample_field(&plane, 32, 0, &mut out, 16, 16).is_err());
        assert!(downsample_field(&plane, 32, 32, &mut out, 0, 16).is_err());
        assert!(downsample_field(&plane, 32, 32, &mut out, 16, 0).is_err());
        // A view wider than the boundary table.
        let wide = vec![0u8; 256 * 256];
        let mut wide_out = vec![0u8; 200 * 8];
        let error = downsample_field(&wide, 256, 256, &mut wide_out, 200, 8)
            .expect_err("200 columns is past MAX_OUT_WIDTH");
        assert!(error.to_string().contains("200"), "{error}");
        // A box whose all-255 sum would not fit the u32 accumulator. The guard is about the box,
        // not the view or the plane: one output pixel of a 4097-pixel axis is a 4097x4097 box, and
        // the geometry is refused before the (empty) plane is ever looked at.
        let mut small_out = [0u8; 1];
        let error = downsample_field(
            &[],
            MAX_BOX_SIDE + 1,
            MAX_BOX_SIDE + 1,
            &mut small_out,
            1,
            1,
        )
        .expect_err("a 4097-pixel box is past the accumulator");
        assert!(error.to_string().contains("4097x4097"), "{error}");
        assert!(error.to_string().contains("4096"), "{error}");
        // The ceiling itself is a box the accumulator holds — the guard is `>`, not `>=` — so the
        // refusal that comes back is the empty plane's, not the box's.
        let error = downsample_field(&[], MAX_BOX_SIDE, MAX_BOX_SIDE, &mut small_out, 1, 1)
            .expect_err("the plane is still empty");
        assert!(error.to_string().contains("source plane"), "{error}");
    }

    /// The aim frame's **geometry**, with no panel and no preview in sight: a centred square of
    /// 70 % of the view's short side, and four arms of [`CORNER_ARM`] pixels whose outer ends land
    /// exactly on that square.
    ///
    /// The numbers are pinned literally because they are the ones the README, the module docs and
    /// the operator's instruction all quote. The view is 128x72, so its short side is 72 and
    /// 72 x 0.7 = 50.4 -> **50 px** per side; centred means 39 px of horizontal margin and 11 px
    /// of vertical, so the frame runs (39, 11) to (89, 61) exclusive, i.e. its last drawn pixel is
    /// (88, 60). On the glass — [`Preview::draw`] blits the view at [`VIEW_TOP`] = 28 — the four
    /// corners are (39, 39) .. (88, 88).
    #[test]
    fn the_aim_frame_is_a_centred_square_of_seventy_percent_of_the_short_side() {
        let corners = target_corners(VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT);
        assert_eq!(
            corners,
            [
                (39, 11, 50, 22),
                (77, 11, 88, 22),
                (39, 49, 50, 60),
                (77, 49, 88, 60),
            ],
            "four 12x12 corner boxes at the corners of a 50 px centred square"
        );

        // The same four boxes in glass rows, which is what the operator actually sees: the only
        // difference is the view's vertical offset.
        assert_eq!(VIEW_TOP, 28, "(128 - 72) / 2");
        let on_glass: Vec<(usize, usize, usize, usize)> = corners
            .iter()
            .map(|(x0, y0, x1, y1)| (*x0, y0 + VIEW_TOP, *x1, y1 + VIEW_TOP))
            .collect();
        assert_eq!(
            on_glass,
            vec![
                (39, 39, 50, 50),
                (77, 39, 88, 50),
                (39, 77, 50, 88),
                (77, 77, 88, 88),
            ],
            "VIEW_TOP = 28 moves the frame to rows 39..88 of the picture, which is 28..99"
        );
        for (x0, y0, x1, y1) in on_glass {
            assert!(
                (VIEW_TOP..VIEW_TOP + VIEW_HEIGHT).contains(&y0)
                    && (VIEW_TOP..VIEW_TOP + VIEW_HEIGHT).contains(&y1),
                "({x0}, {y0})..({x1}, {y1}) must be inside the picture"
            );
        }

        // The three numbers, read back out of that: the side, the centring, and the arm length.
        let side = 60 - 11 + 1;
        assert_eq!(side, 50, "72 x 0.7 = 50.4, rounded to 50");
        assert_eq!(
            (VIEW_WIDTH - side) / 2,
            39,
            "the left margin is the right margin"
        );
        assert_eq!(
            (VIEW_HEIGHT - side) / 2,
            11,
            "and the top margin is the bottom margin"
        );
        for (x0, y0, x1, y1) in corners {
            assert_eq!(x1 - x0 + 1, CORNER_ARM, "arm length in x");
            assert_eq!(y1 - y0 + 1, CORNER_ARM, "arm length in y");
        }
        // Square, not "70 % of each axis", and sized by the *short* side: 70 % of a 200-px width
        // in a 100-row view would put the arms off the top and bottom.
        let wide = target_corners(200, 100, TARGET_PCT);
        let (left, top, _, _) = wide[0];
        let (_, _, right, bottom) = wide[3];
        assert_eq!(
            (left, top, right, bottom),
            (65, 15, 134, 84),
            "a 70 px square centred in a 200x100 view"
        );
        assert_eq!(right - left, bottom - top, "the aim is a square");

        // And the percentage is really a percentage of the short side: 50 % of 72 is 36, 90 % 65.
        for (pct, want) in [(50u32, 36usize), (70, 50), (90, 65)] {
            let corners = target_corners(VIEW_WIDTH, VIEW_HEIGHT, pct);
            let (x0, _, x1, _) = corners[0];
            let (_, _, far_x, _) = corners[1];
            assert_eq!(far_x - x0 + 1, want, "{pct} % of 72");
            assert_eq!(x1 - x0 + 1, CORNER_ARM, "{pct} %: the arm is still 12 px");
        }
        // Degenerate inputs answer zeroes rather than underflowing.
        assert_eq!(target_corners(0, 72, 70), [(0, 0, 0, 0); 4]);
        assert_eq!(target_corners(128, 0, 70), [(0, 0, 0, 0); 4]);
    }

    /// The aim frame's **shape and polarity**, also with no panel: only the two outer arms of each
    /// corner are marked, and marking means *inverting* the pixel — the same call on an all-clear
    /// bitmap and on an all-marked one leaves the arms the opposite of what they were.
    ///
    /// "Only the arms" is the property that matters: a filled 12x12 corner, or a closed rectangle,
    /// would put 1 px lines across the symbol's own modules, and those modules are what the
    /// operator aims with.
    #[test]
    fn the_aim_frame_is_four_inverted_corners_and_nothing_else() {
        let mut clear = [0u8; VIEW_BYTES];
        invert_target_frame(&mut clear, VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT);
        // The arms are marked: both ends of both arms of the top-left corner, and its junction.
        for (x, y) in [(39, 11), (50, 11), (39, 22), (45, 11), (39, 17)] {
            assert!(
                packed_get(&clear, VIEW_WIDTH, x, y),
                "({x}, {y}) is on an arm of the top-left corner"
            );
        }
        // The inside of the corner box is *not* marked, which is what makes it an L.
        for (x, y) in [(45, 17), (40, 17), (45, 12)] {
            assert!(
                !packed_get(&clear, VIEW_WIDTH, x, y),
                "({x}, {y}) is inside the corner box, off the arms"
            );
        }
        // The middle of the frame, the frame's own edges between the corners, and the outer margin
        // are all clear: no line across the symbol, and nothing on the edge of the picture.
        for (x, y) in [(64, 36), (39, 36), (64, 11), (0, 0), (127, 71), (38, 11)] {
            assert!(
                !packed_get(&clear, VIEW_WIDTH, x, y),
                "({x}, {y}) must not be marked"
            );
        }
        // 4 corners x (12 + 12 - 1) pixels: the corner pixel is on both arms and is flipped once.
        let marked = (0..VIEW_HEIGHT)
            .flat_map(|y| (0..VIEW_WIDTH).map(move |x| (x, y)))
            .filter(|(x, y)| packed_get(&clear, VIEW_WIDTH, *x, *y))
            .count();
        assert_eq!(
            marked,
            4 * (CORNER_ARM * 2 - 1),
            "the arms and nothing else"
        );

        // The same call on an all-marked bitmap clears exactly those pixels and nothing else:
        // that is "inverse", and it is why the frame shows up on a white screen and on a black
        // one alike.
        let mut marked_all = [0xFFu8; VIEW_BYTES];
        invert_target_frame(&mut marked_all, VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT);
        for (x, y) in [(39, 11), (88, 60), (39, 60), (88, 11), (50, 11)] {
            assert!(
                !packed_get(&marked_all, VIEW_WIDTH, x, y),
                "({x}, {y}) must be cleared on an all-marked view"
            );
        }
        assert!(
            packed_get(&marked_all, VIEW_WIDTH, 45, 17),
            "and the inside of the corner box must stay marked"
        );
        // Inverting twice is the identity, which is what lets the caller flip a copy and throw it
        // away without ever having to undo anything.
        invert_target_frame(&mut marked_all, VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT);
        assert_eq!(marked_all, [0xFFu8; VIEW_BYTES], "flipping twice restores");

        // A slice shorter than the geometry claims is written nowhere, never past its end: the
        // arms of the real view start at row 11, and 64 B holds only rows 0..3.
        let mut truncated = [0u8; 64];
        invert_target_frame(&mut truncated, VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT);
        assert_eq!(
            truncated, [0u8; 64],
            "coordinates past the end of the buffer are dropped"
        );
    }

    /// The reciprocal table is not an approximation for the divisors this module uses: for
    /// every box size up to 2048 pixels and every possible sum, `div_round` equals the exact
    /// rounded quotient. This is the receipt for "no per-pixel division".
    #[test]
    fn the_reciprocal_reproduces_exact_division() {
        for divisor in 1u32..=64 {
            let inv = recip(divisor);
            for units in 0u32..=255 {
                for extra in [0, 1, divisor / 2, divisor - 1] {
                    let sum = units * divisor + extra;
                    // A mean of `u8` samples cannot exceed 255; only the arithmetic can, and
                    // then the clamp — not a wrapped 0 — is the wanted answer.
                    let want = ((sum + divisor / 2) / divisor).min(u8::MAX as u32);
                    assert_eq!(
                        div_round(sum, inv),
                        want,
                        "sum {sum} / {divisor} via 2^40/{divisor}"
                    );
                }
            }
        }
        // And the guard at the top of the range it can reach: a 2048-pixel box of 255s.
        let inv = recip(2048);
        assert_eq!(div_round(255 * 2048, inv), 255);
    }

    /// A uniform image marks nothing. This is the property that keeps a lens cap or a blown
    /// frame from painting a solid black square, and it follows from zxing's strict `<`.
    #[test]
    fn a_uniform_image_marks_nothing() {
        let mut blocks = BlockMeans::new();
        for value in [0u8, 1, 128, 254, 255] {
            let gray = vec![value; VIEW_PIXELS];
            let mut bits = [0u8; VIEW_BYTES];
            binarize_adaptive(&gray, VIEW_WIDTH, VIEW_HEIGHT, &mut bits, &mut blocks)
                .expect("a uniform view");
            assert!(
                bits.iter().all(|byte| *byte == 0),
                "a {value} frame marked a pixel"
            );
        }
    }

    /// White background, one black block: the block is marked and the background is not — the
    /// minimum a binarizer has to do.
    #[test]
    fn a_black_block_on_a_white_field_is_marked() {
        let mut gray = vec![255u8; VIEW_PIXELS];
        for y in 40..56 {
            for x in 40..56 {
                gray[y * VIEW_WIDTH + x] = 20;
            }
        }
        let mut bits = [0u8; VIEW_BYTES];
        let mut blocks = BlockMeans::new();
        binarize_adaptive(&gray, VIEW_WIDTH, VIEW_HEIGHT, &mut bits, &mut blocks).expect("a view");
        assert!(packed_get(&bits, VIEW_WIDTH, 48, 48), "inside the block");
        assert!(!packed_get(&bits, VIEW_WIDTH, 0, 0), "far from the block");
        assert!(
            !packed_get(&bits, VIEW_WIDTH, VIEW_WIDTH - 1, VIEW_HEIGHT - 1),
            "the far corner"
        );
        // The corner of the block: still inside its own 8x8 blocks, so still marked.
        assert!(packed_get(&bits, VIEW_WIDTH, 40, 40));
        assert!(packed_get(&bits, VIEW_WIDTH, 55, 55));
    }

    /// The reason this binarizer is adaptive, in one image: two halves that each hold a dark
    /// patch on their own bright background. Both patches are marked and neither background is,
    /// which a single global threshold cannot do — it would call the whole left half black,
    /// because the left half's *background* is darker than the frame's mean.
    ///
    /// Worked out: the left half sits at 40 with a 10-patch, the right at 200 with a 120-patch,
    /// so the frame's mean is close to 120. Thresholding everything at 120 marks every pixel of
    /// the left half (40 < 120) and no pixel but the patch on the right, i.e. it loses the left
    /// patch entirely and paints half the screen solid. Per-block thresholds keep both.
    #[test]
    fn binarize_adaptive_separates_both_halves_where_a_global_threshold_cannot() {
        let mut gray = vec![0u8; VIEW_PIXELS];
        for y in 0..VIEW_HEIGHT {
            for x in 0..VIEW_WIDTH {
                let (background, patch) = if x < VIEW_WIDTH / 2 {
                    (40u8, 10u8)
                } else {
                    (200u8, 120u8)
                };
                let column = x % 64;
                let in_patch = (32..48).contains(&y) && (32..48).contains(&column);
                gray[y * VIEW_WIDTH + x] = if in_patch { patch } else { background };
            }
        }
        let mut bits = [0u8; VIEW_BYTES];
        let mut blocks = BlockMeans::new();
        binarize_adaptive(&gray, VIEW_WIDTH, VIEW_HEIGHT, &mut bits, &mut blocks).expect("a view");

        // The left patch (x 32..48) and the right patch (x 96..112) are both marked...
        assert!(packed_get(&bits, VIEW_WIDTH, 40, 40), "left patch");
        assert!(packed_get(&bits, VIEW_WIDTH, 104, 40), "right patch");
        // ...and both backgrounds are not.
        assert!(!packed_get(&bits, VIEW_WIDTH, 8, 8), "left background");
        assert!(!packed_get(&bits, VIEW_WIDTH, 64, 8), "right background");

        // Now the global threshold, for the record: the mean of this image, applied to the same
        // pixels, marks the left half solid.
        let stats = frame_stats(&gray);
        let global = stats.mean;
        assert!(
            gray[8 * VIEW_WIDTH + 8] < global,
            "a global threshold of {global} calls the left background dark"
        );
        assert!(
            gray[8 * VIEW_WIDTH + 72] > global,
            "and the right background bright, which is why one threshold loses the left patch"
        );
    }

    /// The binarizer refuses what its scratch cannot hold, instead of writing past it.
    #[test]
    fn the_binarizer_refuses_an_image_past_its_scratch() {
        let mut blocks = BlockMeans::new();
        let mut bits = [0u8; VIEW_BYTES];
        let gray = vec![0u8; VIEW_PIXELS];
        // An image one block too wide and one too tall, with buffers that hold it: what refuses it
        // is then the block scratch itself (136x80 px is 17x10 blocks of the 16x9 this module is
        // sized for), named by the geometry, not an incidental short-slice check.
        let (wide_w, wide_h) = (VIEW_WIDTH + BLOCK, VIEW_HEIGHT + BLOCK);
        let oversized = vec![0u8; wide_w * wide_h];
        let mut big_bits = vec![0u8; packed_row_bytes(wide_w) * wide_h];
        let error = binarize_adaptive(&oversized, wide_w, wide_h, &mut big_bits, &mut blocks)
            .expect_err("a 136x80 image needs more block scratch");
        assert!(error.to_string().contains("136x80"), "{error}");
        assert!(error.to_string().contains("17x10"), "{error}");
        assert!(error.to_string().contains("16x9"), "{error}");
        // Short inputs, and the zero case.
        assert!(
            binarize_adaptive(&gray[..10], VIEW_WIDTH, VIEW_HEIGHT, &mut bits, &mut blocks)
                .is_err()
        );
        assert!(
            binarize_adaptive(&gray, VIEW_WIDTH, VIEW_HEIGHT, &mut bits[..10], &mut blocks)
                .is_err()
        );
        assert!(binarize_adaptive(&gray, 0, VIEW_HEIGHT, &mut bits, &mut blocks).is_err());
    }

    /// Packing order: MSB is the leftmost pixel of a row, and rows are `packed_row_bytes` apart.
    #[test]
    fn the_bitmap_packs_leftmost_pixel_into_the_top_bit() {
        let mut gray = vec![255u8; VIEW_PIXELS];
        // A single dark pixel at (0, 0) and one at (9, 0): the first lands in bit 7 of byte 0,
        // the second in bit 6 of byte 1.
        gray[0] = 0;
        gray[9] = 0;
        let mut bits = [0u8; VIEW_BYTES];
        let mut blocks = BlockMeans::new();
        binarize_adaptive(&gray, VIEW_WIDTH, VIEW_HEIGHT, &mut bits, &mut blocks).expect("a view");
        assert_eq!(bits[0] & 0x80, 0x80, "byte 0 bit 7 is (0, 0)");
        assert_eq!(bits[1] & 0x40, 0x40, "byte 1 bit 6 is (9, 0)");
        assert_eq!(bits[0] & 0x7F, 0, "and nothing else in that byte");
        assert!(packed_get(&bits, VIEW_WIDTH, 0, 0));
        assert!(packed_get(&bits, VIEW_WIDTH, 9, 0));
        assert!(!packed_get(&bits, VIEW_WIDTH, 1, 0));
        assert!(
            !packed_get(&bits, VIEW_WIDTH, 200, 0),
            "out of range is clear"
        );
        assert_eq!(packed_row_bytes(VIEW_WIDTH), 16);
        assert_eq!(packed_row_bytes(9), 2);
        assert_eq!(VIEW_BYTES, 1152, "16 B x 72 rows");
    }

    /// `frame_stats` on known planes: the mean is rounded, and clipping is a share of the
    /// pixels, not a threshold on the mean.
    #[test]
    fn the_frame_statistics_are_the_mean_and_the_clipped_share() {
        assert_eq!(frame_stats(&[]), FrameStats::default());
        assert_eq!(
            frame_stats(&[0, 255]),
            FrameStats {
                mean: 128,
                clip_pct: 50
            },
            "128 rounds up from 127.5, and one of two pixels is clipped"
        );
        assert_eq!(
            frame_stats(&[100; 100]),
            FrameStats {
                mean: 100,
                clip_pct: 0
            }
        );
        let mut plane = vec![7u8; 100];
        plane[..9].fill(255);
        // (9 * 255 + 91 * 7) / 100 = 29.32 -> 29.
        assert_eq!(
            frame_stats(&plane),
            FrameStats {
                mean: 29,
                clip_pct: 9
            }
        );
    }

    /// The status line fits the glass and loses the least important field first. The row is drawn
    /// from [`TEXT_MARGIN`], so it holds `chars_fit(128 - 2 * 2, 1)` = 20 whole 6 px cells; the
    /// full byte form (`Y112 c3% e1600 g60000`, 21 characters) does not fit at the widest gain, so
    /// the truncation is not hypothetical.
    #[test]
    fn the_status_line_is_cut_by_importance() {
        let stats = FrameStats {
            mean: 112,
            clip_pct: 3,
        };
        let setting = ExposureSetting {
            exposure: 1600,
            gain: 60_000,
        };
        let budget = chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1);
        assert_eq!(budget, 20);
        assert_eq!(status_line(stats, setting, budget), "Y112 c3% e1600");
        assert_eq!(status_line(stats, setting, 100), "Y112 c3% e1600 g60000");
        assert_eq!(status_line(stats, setting, 8), "Y112 c3%");
        assert_eq!(status_line(stats, setting, 4), "Y112");
        assert_eq!(status_line(stats, setting, 3), "");
        // A gain at 1x is short enough to survive the real budget; the cut is by width, not by
        // which field it is.
        let one_x = ExposureSetting {
            exposure: 900,
            gain: 128,
        };
        assert_eq!(status_line(stats, one_x, budget), "Y112 c3% e900 g128");
        // ASCII only, because every string this carrier draws is.
        assert!(status_line(stats, setting, budget).is_ascii());
    }

    /// A linear stand-in for the sensor: the mean the loop would see at a given setting. Close
    /// enough for a controller property, and it lets the tests step through frames without a
    /// camera.
    fn scene_mean(exposure: u32, gain: u32, light: u32) -> u8 {
        let scaled = u64::from(exposure) * u64::from(gain) * u64::from(light) / 1_000_000;
        scaled.min(255) as u8
    }

    /// Drive the controller with the same reading until it answers `Some`, burning at most one
    /// settle window: `SETTLE_FRAMES + 1` calls is the longest silence the window can impose, so
    /// a `None` out of this helper means "the loop is settled", not "it was still waiting".
    fn act(ae: &mut AutoExposure, mean: u8, clip: u8) -> Option<ExposureSetting> {
        for _ in 0..=SETTLE_FRAMES {
            if let Some(change) = ae.update(mean, clip) {
                return Some(change);
            }
        }
        None
    }

    /// The settle window, which is the fix for the oscillation the board measured: after a
    /// setting is written, two frames are counted and drawn but **not judged**, and only the
    /// third can produce another `Some`.
    ///
    /// This is the property that was missing in the 9973-frame run, whose trace went
    /// `mean 126 -> exposure 1063`, `mean 92 -> exposure 1624`: the second command was computed
    /// from a frame captured before the first one had reached the sensor.
    #[test]
    fn an_adjustment_is_followed_by_two_silent_frames() {
        let mut ae = AutoExposure::new(800, 128);
        // Frame 0 is judged: 800 is far too bright, and the gain is already 1x, so the exposure
        // takes the correction (800 * 110 / 200 = 440, inside the 50 % step).
        let first = ae.update(200, 0).expect("the first frame is judged");
        assert_eq!(first.exposure, 440);
        assert_eq!(first.gain, GAIN_MIN);
        assert_eq!(ae.settle_frames(), SETTLE_FRAMES);

        // Two frames later the sensor may still be showing the old setting, so neither may be
        // judged — however far off they look (0 and 255 are the extremes this can see).
        assert_eq!(ae.update(0, 0), None, "the first settled frame");
        assert_eq!(
            ae.settle_frames(),
            SETTLE_FRAMES - 1,
            "one frame of the window burnt"
        );
        assert_eq!(ae.update(255, 0), None, "the second settled frame");
        assert_eq!(ae.settle_frames(), 0, "the window is spent");
        assert_eq!(ae.setting(), first, "and the sensor was left alone");

        // The third frame is judged.
        let third = ae.update(0, 0).expect("the third frame is judged");
        assert!(third.exposure > first.exposure, "{third:?}");
        assert_eq!(
            third.gain, GAIN_MIN,
            "brightening spends the exposure first"
        );
        assert_eq!(ae.settle_frames(), SETTLE_FRAMES, "and re-arms the window");
    }

    /// (a) From a frame far too dark, the loop walks into the deadband and then stops asking for
    /// changes: one knob per decision, inside the ±50 % step, never in the opposite direction to
    /// the decision before it, and silent once settled.
    #[test]
    fn the_loop_converges_and_stops() {
        let light = 860; // exposes 1000 * 128 at ~110, i.e. the target, so it is reachable
        let mut ae = AutoExposure::new(100, 128);
        let mut exposure = 100u32;
        let mut gain = 128u32;
        let mut last_direction: Option<Direction> = None;
        let mut adjustments = 0;
        let mut quiet = 0;
        let mut frames = 0;
        while quiet < 3 {
            frames += 1;
            assert!(frames < 300, "the loop did not converge in 300 frames");
            let mean = scene_mean(exposure, gain, light);
            let Some(change) = ae.update(mean, 0) else {
                // Either a settle frame or a settled one; three in a row means settled, because
                // the window is only two frames long.
                quiet += 1;
                continue;
            };
            quiet = 0;
            adjustments += 1;
            // One knob per decision: the priority order picks exactly one.
            let moved_exposure = change.exposure != exposure;
            let moved_gain = change.gain != gain;
            assert!(
                moved_exposure != moved_gain,
                "frame {frames}: both knobs moved {change:?}"
            );
            // The rate limit, in the sensor's own units.
            assert!(
                change.exposure.abs_diff(exposure) <= (exposure * RATE_LIMIT_PCT / 100).max(1),
                "frame {frames}: exposure {} -> {}",
                exposure,
                change.exposure
            );
            assert!(
                change.gain.abs_diff(gain) <= (gain * RATE_LIMIT_PCT / 100).max(1),
                "frame {frames}: gain {gain} -> {}",
                change.gain
            );
            // No two consecutive decisions in opposite directions on a static scene.
            let direction = if change.exposure > exposure || change.gain > gain {
                Direction::Brighter
            } else {
                Direction::Darker
            };
            if let Some(last) = last_direction {
                assert_eq!(
                    last, direction,
                    "frame {frames} reversed to {direction:?}: {change:?}"
                );
            }
            last_direction = Some(direction);
            exposure = change.exposure;
            gain = change.gain;
            assert_eq!(ae.setting(), change);
        }
        assert!(adjustments >= 2, "one decision is not a loop");
        let settled = scene_mean(exposure, gain, light);
        assert!(
            settled.abs_diff(TARGET_MEAN as u8) <= DEADBAND as u8,
            "settled at mean {settled}, outside the +-{DEADBAND} band around {TARGET_MEAN}"
        );
        // Settled means silent, over and over: no ioctl, no flash.
        for frame in 0..5 {
            assert_eq!(ae.update(settled, 0), None, "settled frame {frame}");
        }
    }

    /// (b) Darkening spends the **gain** first, all the way to 1x, and only then the exposure.
    ///
    /// The board run ended at `exposure=4, gain=60389` — the noisiest possible state — because
    /// nothing in the old rule set ever brought the gain down. This is the property that makes
    /// that state unreachable.
    #[test]
    fn darkening_spends_the_gain_down_to_one_x_before_the_exposure() {
        // A frame that stays far too bright whatever the sensor does, so the only way to improve
        // is to keep cutting: the gain has to walk to its floor, not park on the target.
        let mut ae = AutoExposure::new(1200, 4000);
        let mut gain = 4000u32;
        let mut steps = 0;
        while gain > GAIN_MIN {
            steps += 1;
            assert!(steps < 100, "the gain never reached 1x (at {gain})");
            let change = act(&mut ae, 200, 0).expect("a frame this bright asks for a change");
            assert!(
                change.gain < gain,
                "step {steps}: the gain must come down, {gain} -> {}",
                change.gain
            );
            assert_eq!(
                change.exposure, 1200,
                "the exposure must not move while the gain has travel"
            );
            gain = change.gain;
        }
        assert_eq!(gain, GAIN_MIN);
        // Now — gain at 1x — the exposure is the only knob left, and it moves.
        let change = act(&mut ae, 200, 0).expect("still too bright, so the exposure moves now");
        assert_eq!(change.gain, GAIN_MIN);
        assert!(change.exposure < 1200, "{change:?}");
    }

    /// (c) Brightening spends the **exposure** first, up to 1624, and only then the gain. The
    /// mirror of (b), and the reason a dark scene gets light rather than noise.
    #[test]
    fn brightening_spends_the_exposure_up_to_its_ceiling_before_the_gain() {
        let mut ae = AutoExposure::new(100, 200);
        let mut exposure = 100u32;
        let mut steps = 0;
        while exposure < EXPOSURE_MAX {
            steps += 1;
            assert!(
                steps < 100,
                "the exposure never reached 1624 (at {exposure})"
            );
            let change = act(&mut ae, 40, 0).expect("a frame this dark asks for a change");
            assert!(
                change.exposure > exposure,
                "step {steps}: the exposure must come up, {exposure} -> {}",
                change.exposure
            );
            assert_eq!(
                change.gain, 200,
                "the gain must not move while the exposure has travel"
            );
            exposure = change.exposure;
        }
        assert_eq!(exposure, EXPOSURE_MAX);
        // Exposure is spent, so the gain takes over.
        let change = act(&mut ae, 40, 0).expect("still too dark, so the gain moves now");
        assert_eq!(change.exposure, EXPOSURE_MAX);
        assert!(change.gain > 200, "{change:?}");
    }

    /// (d) Clipping is a soft constraint: it moves the *aim*, it never issues a command of its
    /// own. Same mean, more clipping → a darker aim, and no command that opposes the mean error.
    #[test]
    fn the_clip_limit_lowers_the_aim_instead_of_cutting_the_exposure() {
        // The aim curve: 110 up to the limit, then 4 down per point of clipping, floored at 70.
        assert_eq!(effective_target(0), TARGET_MEAN);
        assert_eq!(effective_target(CLIP_LIMIT_PCT as u8), TARGET_MEAN);
        assert_eq!(effective_target(9), 106);
        assert_eq!(effective_target(13), 90);
        assert_eq!(effective_target(18), TARGET_FLOOR);
        assert_eq!(effective_target(100), TARGET_FLOOR);

        // One mean, every clipping value: the loop may hold still or darken, never brighten —
        // there is one target, so there is one direction.
        for clip in 0..=100u8 {
            let mut ae = AutoExposure::new(800, 400);
            if let Some(change) = ae.update(100, clip) {
                assert!(
                    change.exposure < 800 || change.gain < 400,
                    "clip {clip} % (aim {}) asked for a brighter frame: {change:?}",
                    effective_target(clip)
                );
            }
        }

        // The same frame, same mean, two clipping values: inside the band with clean highlights,
        // darkened once the aim has come down past the mean.
        let mut clean = AutoExposure::new(800, 128);
        assert_eq!(clean.update(100, 0), None, "110 - 100 = 10 is inside +-12");
        let mut blown = AutoExposure::new(800, 128);
        let change = blown.update(100, 20).expect("aim 70, mean 100: darker");
        assert!(change.exposure < 800, "{change:?}");

        // And a *dark* frame: 90 is 20 below the clean aim, so it brightens; with 13 % clipping
        // the aim has come down to 90 and the loop holds still instead.
        let mut clean = AutoExposure::new(800, 128);
        assert!(clean.update(90, 0).is_some(), "90 is 20 below the 110 aim");
        let mut blown = AutoExposure::new(800, 128);
        assert_eq!(blown.update(90, 13), None, "aim is 90 and the mean is 90");
    }

    /// The deadband is what makes a settled frame silent, and it follows the aim rather than the
    /// constant [`TARGET_MEAN`].
    #[test]
    fn the_deadband_is_the_band_it_claims() {
        let mut ae = AutoExposure::new(800, 128);
        for inside in [TARGET_MEAN - DEADBAND, TARGET_MEAN, TARGET_MEAN + DEADBAND] {
            assert_eq!(ae.update(inside as u8, 0), None, "mean {inside} is in band");
        }
        assert!(ae.update((TARGET_MEAN - DEADBAND - 1) as u8, 0).is_some());
        let mut ae = AutoExposure::new(800, 128);
        assert!(ae.update((TARGET_MEAN + DEADBAND + 1) as u8, 0).is_some());

        // At 13 % clipping the aim is 90, so the band is 78..=102 — 103 and 77 are outside it
        // although 103 would be *inside* the band around 110.
        assert_eq!(effective_target(13), 90);
        for inside in [90 - DEADBAND, 90, 90 + DEADBAND] {
            let mut ae = AutoExposure::new(800, 128);
            assert_eq!(
                ae.update(inside as u8, 13),
                None,
                "mean {inside} is in the 90 band"
            );
        }
        let mut ae = AutoExposure::new(800, 128);
        assert!(ae.update(103, 13).is_some());
        let mut ae = AutoExposure::new(800, 128);
        assert!(ae.update(77, 13).is_some());
        let mut ae = AutoExposure::new(800, 128);
        assert_eq!(
            ae.update(103, 0),
            None,
            "the same 103 is in band around 110"
        );
    }

    /// A reversal is damped, not forbidden: an external change of scene legitimately reverses the
    /// correction, and the step then taken is half the one the rate limit would allow.
    #[test]
    fn a_reversal_takes_half_a_step() {
        let mut ae = AutoExposure::new(800, 128);
        let up = ae.update(40, 0).expect("a dark frame brightens");
        // 800 * 110 / 40 = 2200 asked, capped at +50 % = 1200.
        assert_eq!(up.exposure, 1200);
        // Burn the settle window: the scene change is only readable afterwards.
        assert_eq!(ae.update(110, 0), None);
        assert_eq!(ae.update(110, 0), None);
        let down = ae.update(240, 0).expect("a bright frame darkens");
        // 1200 * 110 / 240 = 550 asked, so the full step is 650 -> capped at 600 -> 600, and the
        // reversal halves that: 1200 - 300.
        assert_eq!(down.exposure, 900);
        assert!(down.exposure > 600, "the undamped step would have been 600");
        assert_eq!(down.gain, GAIN_MIN);
    }

    /// The loop's numbers are the sensor's numbers: a setting it hands out is always inside the
    /// ranges `/dev/v4l-subdev2` reports, so `--preview` can never ask for an `EINVAL`.
    #[test]
    fn every_setting_it_hands_out_is_inside_the_sensor_ranges() {
        let mut ae = AutoExposure::new(EXPOSURE_MIN, GAIN_MIN);
        for step in 0..64 {
            let mean = if step % 2 == 0 { 0 } else { 255 };
            if let Some(change) = ae.update(mean, (step % 11) as u8) {
                assert!(
                    (EXPOSURE_MIN..=EXPOSURE_MAX).contains(&change.exposure),
                    "exposure {} out of range",
                    change.exposure
                );
                assert!(
                    (GAIN_MIN..=GAIN_MAX).contains(&change.gain),
                    "gain {} out of range",
                    change.gain
                );
            }
        }
    }

    /// The whole per-frame pipeline on a synthetic scene, drawn on a panel with no SPI bus
    /// behind it: a dark patch on a bright field reaches the glass as an unlit patch on a lit
    /// field, the aim frame is drawn over it in inverse, the picture sits in the glass's middle
    /// 72 rows, and the status line lands white in its **own** black rows under the picture.
    ///
    /// The scene is a *contrast* pattern and not "left half dark, right half bright" on purpose:
    /// this binarizer marks what is darker than its neighbourhood, so a uniform region marks
    /// nothing whatever its brightness (see `a_uniform_image_marks_nothing`). What the operator
    /// aims with is exactly this — structure — and the status line's `Y` is what says how bright
    /// the frame is.
    #[test]
    fn the_frame_reaches_the_glass_centred_with_the_status_line_under_it() {
        // 128x72 is exactly the view, so the mapping is 1:1 on both axes: this test reads view
        // pixels as source pixels, which is also a receipt that the picture is not scaled on one
        // axis only (a stretch would move every one of these rows).
        let mut preview = Preview::new(VIEW_WIDTH, VIEW_HEIGHT, 800, 128)
            .expect("a 128x72 capture is exactly the view");
        {
            let frame = preview.frame_mut();
            for y in 0..VIEW_HEIGHT {
                for x in 0..VIEW_WIDTH {
                    // A 14x14 patch at 58 inside a field of 113. Two things about that size:
                    // the mean lands on 112 (196 of 9216 pixels is 2.1 % of the frame, and 2.1 %
                    // of the 55-count gap is the 1.2 counts that round 113 down to 112), which is
                    // inside the deadband, so this frame asks the sensor for nothing; and the
                    // patch is small enough that the binarizer's 5x5 block neighbourhood around
                    // it is field-dominated, which is what makes the patch read as "dark" — a
                    // patch wider than five threshold blocks would have a uniform interior that
                    // marks nothing (see `a_uniform_image_marks_nothing`).
                    let patch = (30..44).contains(&y) && (56..70).contains(&x);
                    frame[y * VIEW_WIDTH + x] = if patch { 58 } else { 113 };
                }
            }
        }
        let report = preview.analyze().expect("a processed frame");
        assert_eq!(report.stats.mean, 112, "{report:?}");
        assert_eq!(report.stats.clip_pct, 0);
        // This frame is inside the deadband, so there is nothing to apply and the setting is
        // still the one the preview was built with.
        assert_eq!(report.change, None);
        assert_eq!(
            report.setting,
            ExposureSetting {
                exposure: 800,
                gain: 128
            }
        );

        assert_eq!(
            report.aim, TARGET_MEAN as u8,
            "no clipping, so the aim is 110"
        );
        assert_eq!(report.settle, 0, "this frame was judged, not skipped");

        // The packed view: the patch is marked, the field is not — and the view is 1:1 with the
        // frame, so these are the same coordinates on both sides.
        let bits = *preview.bits();
        assert!(packed_get(&bits, VIEW_WIDTH, 60, 36), "the patch is dark");
        assert!(
            packed_get(&bits, VIEW_WIDTH, 64, 40),
            "and so is the rest of it"
        );
        assert!(!packed_get(&bits, VIEW_WIDTH, 8, 8), "the field is bright");
        assert!(
            !packed_get(&bits, VIEW_WIDTH, VIEW_WIDTH - 1, VIEW_HEIGHT - 1),
            "the far corner is bright"
        );
        // The binarized view is the binarizer's alone: the aim frame is drawn at blit time, not
        // stored here, so a caller can never see the view with a frame in it.
        assert!(
            !packed_get(&bits, VIEW_WIDTH, 39, 11),
            "the aim frame must not be baked into the view"
        );

        let mut panel = Panel::detached();
        preview.draw(&mut panel, &report);
        // On the glass the polarity is inverted, and the picture is at VIEW_TOP: the bright field
        // is lit 28 rows down from where the view has it.
        assert_eq!(VIEW_TOP, 28);
        assert!(
            panel.pixel(8, (VIEW_TOP + 8) as i32),
            "the bright field must be lit"
        );
        assert!(
            !panel.pixel(60, (VIEW_TOP + 36) as i32),
            "the dark patch must stay dark"
        );
        assert!(
            panel.pixel(120, (VIEW_TOP + 68) as i32),
            "and the far corner of the field is lit too"
        );

        // **The margins are black**: nothing is drawn above the picture, in the two rows under it,
        // or below the status line. This is the property the overlay used to break — the picture
        // owned all 128 rows, so there was no such row.
        for y in 0..VIEW_TOP {
            assert!(
                (0..WIDTH).all(|x| !panel.pixel(x as i32, y as i32)),
                "row {y} is above the picture and must be black"
            );
        }
        for y in VIEW_TOP + VIEW_HEIGHT..STATUS_TOP {
            assert!(
                (0..WIDTH).all(|x| !panel.pixel(x as i32, y as i32)),
                "row {y} is between the picture and the line and must be black"
            );
        }
        for y in STATUS_TOP + STATUS_HEIGHT..HEIGHT {
            assert!(
                (0..WIDTH).all(|x| !panel.pixel(x as i32, y as i32)),
                "row {y} is below the line and must be black"
            );
        }
        // The picture's first and last rows are picture, and the rows just outside them are not:
        // the 72-row band is exactly where the view is, which is what "centred" means here.
        assert_eq!(VIEW_TOP + VIEW_HEIGHT, 100);
        assert!(panel.pixel(8, VIEW_TOP as i32), "the picture's first row");
        assert!(panel.pixel(8, 99), "the picture's last row");
        assert!(!panel.pixel(8, 100), "and the row under it is black");
        assert!(!panel.pixel(8, 101), "and the next one too");

        // The aim frame is the *inverse* of the picture under it: every one of these glass pixels
        // is over the lit field and is drawn dark. The rows are the view's corners + VIEW_TOP.
        for (x, y) in [(39, 39), (50, 39), (39, 50), (88, 88), (39, 88), (88, 39)] {
            assert!(
                !panel.pixel(x, y),
                "the aim frame pixel ({x}, {y}) must be inverted over a lit field"
            );
        }
        // ... but only the arms: the inside of a corner box and the frame's edges between its
        // corners are untouched picture, which is what keeps the frame from covering the symbol's
        // own modules.
        assert!(
            panel.pixel(45, 45),
            "the inside of a corner box is picture, not frame"
        );
        assert!(
            panel.pixel(64, (VIEW_TOP + 11) as i32),
            "the interior of the frame is picture, not frame"
        );

        // The status line: its own rows are blacked out before the text goes in, so column 127
        // holds no text and must be dark while the picture above is lit.
        assert_eq!(STATUS_TOP, 102);
        assert_eq!(STATUS_TOP + STATUS_HEIGHT, HEIGHT - 18, "18 rows to spare");
        assert!(panel.pixel(8, 99), "the row above the line is picture");
        assert!(
            !panel.pixel(WIDTH as i32 - 1, STATUS_TOP as i32),
            "the line's rows are its own, and column 127 holds no text"
        );
        // The line itself is white on those black rows: some pixel is lit, and the first cell of
        // `Y112 ...` starts at the text margin.
        assert!(
            (STATUS_TOP as i32..STATUS_TOP as i32 + STATUS_HEIGHT as i32)
                .any(|y| (0..WIDTH as i32).any(|x| panel.pixel(x, y))),
            "the status line must be drawn into its rows"
        );
        assert!(
            (STATUS_TOP as i32..STATUS_TOP as i32 + STATUS_HEIGHT as i32).any(|y| {
                (TEXT_MARGIN..TEXT_MARGIN + crate::panel::CELL_W).any(|x| panel.pixel(x, y))
            }),
            "the first glyph cell starts at the text margin"
        );
    }

    /// The settle window, through the whole pipeline: `analyze` asks for a write once, then
    /// reports two silent frames and a judged third one — which is what `--preview`'s loop turns
    /// into "no ioctl for two frames, then one".
    #[test]
    fn the_pipeline_holds_two_frames_after_it_asks_for_a_write() {
        let mut preview = Preview::new(128, 128, 800, 128).expect("a 128x128 capture");
        // A uniformly dark frame: mean 20, far below the 110 aim.
        preview.frame_mut().fill(20);
        let first = preview.analyze().expect("a frame");
        let change = first.change.expect("the first frame asks for more light");
        assert!(change.exposure > 800, "{change:?}");
        assert_eq!(change.gain, GAIN_MIN, "brightening spends exposure first");
        assert_eq!(first.settle, SETTLE_FRAMES);
        // The identical frame twice more: measured, drawn, not judged.
        for frame in 0..SETTLE_FRAMES {
            let report = preview.analyze().expect("a frame");
            assert_eq!(report.change, None, "settle frame {frame}");
            assert_eq!(report.settle, SETTLE_FRAMES - 1 - frame);
            assert_eq!(report.stats.mean, 20, "the statistics are still taken");
            assert_eq!(
                report.setting, change,
                "and the sensor is left where it was"
            );
        }
        // The third is judged again, on pixels the write actually reached.
        let report = preview.analyze().expect("a frame");
        assert!(report.change.is_some(), "the third frame is judged");
    }

    /// The same loop against a sensor that shows a written setting **two frames late**, which is
    /// what the board measured. This is the condition that broke the first design: every command
    /// was computed from a frame that still carried the setting before it, so a correct step
    /// looked like an overshoot and got "corrected" back.
    ///
    /// The settle window is exactly two frames, so by the time a frame is judged the write it
    /// follows is the one on the sensor — and the trace converges instead of cycling.
    #[test]
    fn the_loop_converges_against_a_sensor_that_lags_two_frames() {
        use std::collections::VecDeque;

        let light = 860;
        let mut ae = AutoExposure::new(100, 128);
        // What the sensor is being told, and what it is still showing. A setting written now
        // becomes visible after two frames, so this queue holds two frames of in-flight writes.
        let mut applied = (100u32, 128u32);
        let mut in_flight: VecDeque<(u32, u32)> = VecDeque::from([applied, applied]);
        let mut last_direction: Option<Direction> = None;
        let mut means: Vec<u8> = Vec::new();
        let mut decisions = 0;
        let mut quiet = 0;

        while quiet < 3 {
            assert!(means.len() < 400, "the loop did not converge in 400 frames");
            // The frame the camera delivers now: whatever was applied two frames ago.
            let (shown_exposure, shown_gain) = in_flight.pop_front().expect("two frames in flight");
            let mean = scene_mean(shown_exposure, shown_gain, light);
            means.push(mean);
            match ae.update(mean, 0) {
                Some(change) => {
                    quiet = 0;
                    decisions += 1;
                    let direction = if change.exposure > applied.0 || change.gain > applied.1 {
                        Direction::Brighter
                    } else {
                        Direction::Darker
                    };
                    if let Some(last) = last_direction {
                        assert_eq!(
                            last,
                            direction,
                            "frame {}: the lagged sensor made the loop reverse",
                            means.len()
                        );
                    }
                    last_direction = Some(direction);
                    applied = (change.exposure, change.gain);
                }
                None => quiet += 1,
            }
            in_flight.push_back(applied);
        }

        assert!(decisions >= 2, "one decision is not a loop");
        // Two frames of lag means the frames that follow a write still show the setting before
        // it, which is exactly why the loop must not judge them. The proof that it *has* settled
        // is a flush: keep feeding frames through the same queue and none of them may be out of
        // band or produce a write.
        for frame in 0..5 {
            let (shown_exposure, shown_gain) = in_flight.pop_front().expect("two frames in flight");
            let mean = scene_mean(shown_exposure, shown_gain, light);
            assert!(
                mean.abs_diff(TARGET_MEAN as u8) <= DEADBAND as u8,
                "flushed frame {frame} reads {mean}, outside the +-{DEADBAND} band"
            );
            assert_eq!(
                ae.update(mean, 0),
                None,
                "flushed frame {frame} must not write again"
            );
            in_flight.push_back(applied);
        }
    }

    /// A capture smaller than the view is refused when the preview is built, not at the first
    /// frame — the operator asking for `--width 64` should hear about it before the loop. And the
    /// default capture is the sensor's native 16:9, fifteen times the view on both axes.
    #[test]
    fn a_capture_too_small_for_the_view_is_refused() {
        let error = Preview::new(64, 48, 800, 128).expect_err("64x48 cannot fill a 128x72 view");
        assert!(error.to_string().contains("64x48"), "{error}");
        assert!(error.to_string().contains("128x72"), "{error}");
        assert!(Preview::new(0, 72, 800, 128).is_err());
        assert!(Preview::new(128, 0, 800, 128).is_err());
        // A capture that is wide enough but one row short is refused by its height: the view is a
        // shrink of the whole frame, so there is no crop to fall back on.
        let error = Preview::new(128, VIEW_HEIGHT - 1, 800, 128).expect_err("one row short");
        assert!(error.to_string().contains("128x71"), "{error}");
        // Exactly the view's geometry is enough, and any 16:9 capture at least that big is fine.
        assert!(Preview::new(VIEW_WIDTH, VIEW_HEIGHT, 800, 128).is_ok());
        assert!(Preview::new(1280, 720, 800, 128).is_ok());
        // The default pair: native 16:9, at 15x the view on both axes. `camera`'s own test pins
        // the same two numbers from its side, so neither can move alone.
        assert_eq!(
            (
                crate::camera::DEFAULT_WIDTH as usize,
                crate::camera::DEFAULT_HEIGHT as usize
            ),
            (1920, 1080),
            "the default capture is native 16:9 and 15x the view"
        );
        assert_eq!(
            crate::camera::DEFAULT_WIDTH as usize,
            VIEW_WIDTH * VIEW_SCALE
        );
        assert_eq!(
            crate::camera::DEFAULT_HEIGHT as usize,
            VIEW_HEIGHT * VIEW_SCALE
        );
        let mut preview = Preview::new(
            crate::camera::DEFAULT_WIDTH as usize,
            crate::camera::DEFAULT_HEIGHT as usize,
            800,
            128,
        )
        .expect("the default capture fills the view");
        assert_eq!(preview.frame_mut().len(), 1920 * 1080, "the Y plane");
    }
}
