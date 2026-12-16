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
//!   ([`effective_target`]) instead of issuing its own command: one error, one direction. If the
//!   lowered aim still leaves the mean inside the deadband, high clipping pulls that one target
//!   below the band. The measured `mean=76`, `clip=12%` failure sat at aim 70 and false-converged;
//!   it now targets 63 and keeps darkening.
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
//! # 5. A short press is the shutter, and the receipt is on the glass
//!
//! Aiming is a two-handed job — one hand holds the board, the other holds the phone — and the
//! gesture that is easiest to produce is the one the operator wants most often, which is "keep
//! this frame". A short press of either key is therefore the **shutter**. The run ends only
//! when K1 is held past [`crate::keys::CANCEL_HOLD_MS`] (700 ms, above the measured 433-587 ms
//! tap; the earlier 1288-1717 ms deliberate holds now cross this threshold) or both keys are
//! pressed inside the 80 ms chord window; K2Hold is temporarily ignored. This shutter mapping
//! belongs only to diagnostic `--preview`: Product's scan view has no short-press action, only
//! `HOLD K1=HOME`. This module does not read keys — the mapping is `main`'s, because it is what
//! the *mode* means — it owns the receipt those gestures produce.
//!
//! A shutter writes the current frame's **bare Y plane** — `width * height` bytes, no chroma and
//! no header — into a ring of [`SHOT_SLOTS`] files ([`shutter_path`]) under `--shots`, so a host
//! can `dd` or `ffmpeg` one without knowing a container this carrier invented. Eight slots and
//! not "as many as fit": old frames are dropped in a fixed order instead of by a full disk, and
//! the operator can always name the last one.
//!
//! Both feedbacks are required and neither is redundant. [`shot_notice`] replaces the status
//! line for [`SHOT_NOTICE`], because the operator is *looking at the glass* and that is where
//! "did it land" has to be answered; the `shutter:` line on stderr carries the full path and the
//! byte count, because that is what a host reads after the run. A failure shows `shot N err`
//! **and** leaves the slot number where it was: a shutter that failed is one the operator will
//! press again, and a receipt they believe when nothing was written is the one failure mode this
//! feature must not have.
//!
//! # 6. The status line leads with a focus score, because the glass cannot show focus
//!
//! Aiming is not only "is the symbol big enough" (§4) but "is it in focus", and the second
//! question is the one this screen used to leave unanswered. A measured shutter frame says why:
//! geometry at 8 px per module — nearly twice the 4.4 px/module floor — and both decoders failed,
//! `detect()` finding no quad at all, because the lens was not focused on the screen. A 128x72
//! view cannot report that: an out-of-focus symbol still looks like a symbol, only softer, and
//! "softer" at 1/15 scale is not a judgement anyone can make by eye at arm's length.
//!
//! So every frame carries a number for it. [`focus_score`] is the mean absolute first-order
//! gradient of the **raw** Y plane over a centred quarter-area window, and it goes on the status
//! line **first** and unconditionally. The operator moves the board towards and away from the
//! screen until `F` peaks, and that distance is the focus. Two properties are load-bearing, both
//! of them in that function's own docs: the window is centred and small, because the frame's
//! edges are where the lens's barrel distortion and the screen's bezel live rather than the
//! subject; and the metric is **relative** — its baseline depends on what is in front of the
//! lens, so only its variation within one scene means anything and no absolute threshold on it
//! can say "sharp".
//!
//! It is measured on the raw plane and not on the view for the same reason it exists: the 15x15
//! box average into the view removes exactly the high frequency that separates focused from
//! blurred. Measuring the thumbnail would measure the downsampler.
//!
//! The line then has three fields, in the order the operator needs them — `F{focus} Y{mean}
//! c{clip}%` — and it is cut from the *end*: `c` goes first, `Y` next, `F` never ([`status_line`]
//! is that rule). Exposure, gain and the settle counter left the glass: the loop owns them, the
//! operator cannot act on them, and every character they cost is one the focus score cannot have.
//! They stay on stderr's per-frame line, which keeps every field it had and adds `focus=` to them,
//! because that log is what a host measures a distance sweep by.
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
//! * [`focus_score`] reads a 480x270 window of the plane — 129600 B of 2073600, 6 % of it — at a
//!   **step of 2** on both axes, i.e. 32400 samples of three reads and two subtracts each, and
//!   the window's rows are contiguous, so the pass is ~130 KB of buffer-local traffic. There is
//!   no divide inside either loop; the single divide per frame is the final mean.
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
//! fixed-size arrays are the whole working set. [`Preview::draw`] copies the [`VIEW_BYTES`] view once
//! per frame so that the aim frame is flipped into the copy and the binarized view itself stays the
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
//! distinguishes "black frame" from "white frame", and it is why the line keeps the mean next in
//! importance after the focus score, dropping the clipped share before it when the width runs out.

use core::fmt::Write as _;

use std::fs::{self, File};
use std::io;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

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
/// This is the aim **before** the clipping policy below lowers it; the value actually
/// aimed at each frame starts from [`effective_target`] and may be pulled lower to escape the
/// deadband when highlights are still clipped.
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
/// lost detail no later stage can recover. It is a **hard** limit encoded through the target,
/// not a second exposure trigger: crossing it dims the target (see [`CLIP_TARGET_FALLOFF`]), and
/// if that target is still inside the deadband it is pulled below the band. There is always
/// exactly one target deciding what the knobs do.
pub const CLIP_LIMIT_PCT: u32 = 8;

/// How far the aim drops per percentage point of clipping past [`CLIP_LIMIT_PCT`].
///
/// This replaced the old "clip cuts exposure on its own" rule, which is what fought the mean
/// error on the board: a lit phone screen in a dim room is simultaneously "too bright at the
/// top" (6-11 % clipped) and "too dark on average", so two independent triggers spent the
/// exposure budget pushing in opposite directions — the recorded trace has the exposure
/// bouncing between 1 and 6 while the mean sawtoothed between 46 and 68. Aiming lower folds
/// both readings into one error: there is one target, and therefore one direction to move.
///
/// The slope also has to clear the deadband. With the old value of 4, a measured `mean=92`,
/// `clip=13%` frame produced `aim=90`; `92` was inside `90 +- DEADBAND`, so the loop called
/// that frame settled while its highlights were still clipped. The product path later settled
/// at `mean=93`, `clip=10%`, which the intermediate value of 8 also accepted (`aim=94`). At 16
/// those two frames aim at [`TARGET_FLOOR`] (70) and 78 respectively, outside their false
/// converged bands. A brighter phone at a worse position still produced `mean=76`, `clip=12%`:
/// aim 70 is inside `76 +- DEADBAND`, so the target is additionally pulled below the band in
/// [`AutoExposure::update`]. The slope alone cannot guarantee escape for every mean.
const CLIP_TARGET_FALLOFF: u32 = 16;

/// Floor of the dimmed base aim.
///
/// 70 is a third of the way down from 110 and still far from black. The base curve stops pulling
/// at 70; if high clipping still leaves the mean inside the deadband, [`AutoExposure::update`]
/// may pull the effective target lower so highlight recovery can continue.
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
    // The full-plane meter is the hot path. Accumulate each 16-byte block in narrow locals,
    // then fold those locals into the wide totals; no block can overflow a u32.
    let mut sum = 0u64;
    let mut clipped = 0u64;
    let (chunks, remainder) = plane.as_chunks::<16>();
    for chunk in chunks {
        let mut block_sum = 0u32;
        let mut block_clipped = 0u32;
        block_sum += chunk[0] as u32;
        block_sum += chunk[1] as u32;
        block_sum += chunk[2] as u32;
        block_sum += chunk[3] as u32;
        block_sum += chunk[4] as u32;
        block_sum += chunk[5] as u32;
        block_sum += chunk[6] as u32;
        block_sum += chunk[7] as u32;
        block_sum += chunk[8] as u32;
        block_sum += chunk[9] as u32;
        block_sum += chunk[10] as u32;
        block_sum += chunk[11] as u32;
        block_sum += chunk[12] as u32;
        block_sum += chunk[13] as u32;
        block_sum += chunk[14] as u32;
        block_sum += chunk[15] as u32;
        block_clipped += (chunk[0] == u8::MAX) as u32;
        block_clipped += (chunk[1] == u8::MAX) as u32;
        block_clipped += (chunk[2] == u8::MAX) as u32;
        block_clipped += (chunk[3] == u8::MAX) as u32;
        block_clipped += (chunk[4] == u8::MAX) as u32;
        block_clipped += (chunk[5] == u8::MAX) as u32;
        block_clipped += (chunk[6] == u8::MAX) as u32;
        block_clipped += (chunk[7] == u8::MAX) as u32;
        block_clipped += (chunk[8] == u8::MAX) as u32;
        block_clipped += (chunk[9] == u8::MAX) as u32;
        block_clipped += (chunk[10] == u8::MAX) as u32;
        block_clipped += (chunk[11] == u8::MAX) as u32;
        block_clipped += (chunk[12] == u8::MAX) as u32;
        block_clipped += (chunk[13] == u8::MAX) as u32;
        block_clipped += (chunk[14] == u8::MAX) as u32;
        block_clipped += (chunk[15] == u8::MAX) as u32;
        sum += block_sum as u64;
        clipped += block_clipped as u64;
    }
    for &pixel in remainder {
        sum += u64::from(pixel);
        clipped += (pixel == u8::MAX) as u64;
    }
    let count = plane.len() as u64;
    FrameStats {
        // Rounded, not truncated: the target is a range, and a mean that is biased low by up
        // to one count sits right where the deadband edge is.
        mean: ((sum + count / 2) / count).min(u64::from(u8::MAX)) as u8,
        clip_pct: (clipped * 100 / count).min(100) as u8,
    }
}

/// [`frame_stats`] over every `stride`-th pixel.
///
/// Exposure is one global sensor setting, so the meter has to be global — and a *sample* of a
/// global quantity is still global. The aiming path uses this: reading 3 M pixels to estimate a
/// mean is a large part of a frame's budget on this SoC, while one pixel in sixteen estimates the
/// same mean to well inside the controller's deadband. The measuring path keeps `stride = 1`,
/// because a number that decides an exposure should be the number the whole plane gives.
pub fn frame_stats_sampled(plane: &[u8], stride: usize) -> FrameStats {
    if plane.is_empty() {
        return FrameStats::default();
    }
    let stride = stride.max(1);
    let mut sum = 0u64;
    let mut clipped = 0u64;
    let mut count = 0u64;
    for pixel in plane.iter().step_by(stride) {
        sum += u64::from(*pixel);
        if *pixel == u8::MAX {
            clipped += 1;
        }
        count += 1;
    }
    FrameStats {
        // Rounded, not truncated: the target is a range, and a mean that is biased low by up
        // to one count sits right where the deadband edge is.
        mean: ((sum + count / 2) / count).min(u64::from(u8::MAX)) as u8,
        clip_pct: (clipped * 100 / count).min(100) as u8,
    }
}

// ---- focus ------------------------------------------------------------------------

/// The focus window is `1 / FOCUS_DIVISOR` of the frame on **each** axis: a quarter of the width
/// by a quarter of the height, i.e. a sixteenth of the area, centred.
///
/// Four, and both halves of that are deliberate. A *quarter of each axis* is 480x270 of the
/// default 1920x1080 capture: the aim frame (§4) is the middle 50 view px of a 72-row view, i.e.
/// the middle 70 % of the short side, so a window that is a quarter of each axis sits comfortably
/// inside it — the number measures the part of the picture the operator is being told to fill. And
/// it is **centred** rather than full-frame because the frame's edges carry the lens's barrel
/// distortion and, at this working distance, the screen's own bezel; both are high-frequency
/// structure that is not the subject, and a full-frame metric would reward a sharp bezel as much
/// as a sharp symbol.
pub const FOCUS_DIVISOR: usize = 4;

/// Pixels skipped between focus samples on each axis.
///
/// Two, so the pass costs a quarter of the window's 129600 pixels — 240 x 135 = 32400 samples —
/// while every sample still reads a gradient pair (`x + 1`, `y + stride`) that is *inside* the
/// window, so no sample straddles its border. Halving the samples again would start to miss
/// structure at the module scale; sampling every pixel would buy nothing the operator could see,
/// on a window four times the size of the whole 128x72 view.
pub const FOCUS_STEP: usize = 2;

/// How sharp the **centre** of the frame is: the mean absolute first-order gradient of the Y
/// plane over a centred quarter-area window ([`FOCUS_DIVISOR`]), sampled at [`FOCUS_STEP`].
///
/// # This is a *relative* number, and that is the whole design
///
/// Its job is to be **maximised by hand**. The operator holds the board up to the screen and walks
/// it towards and away until `F` peaks; that distance is where the lens is focused, and the number
/// exists because the 128x72 view cannot answer the question by eye. So compare `F` with `F` from
/// a moment ago, in the same scene, and look for the peak.
///
/// It is **not** an absolute sharpness verdict, and no threshold on it means "sharp":
///
/// * The baseline is the scene's own contrast. A blank wall is nearly 0, a dense symbol on a lit
///   screen is tens, and there is no calibration that makes one number comparable with the other.
/// * The scale is "mean luma counts of gradient per sampled pixel", not a sharpness unit anyone
///   can quote: it depends on the exposure the loop happens to be at, because a brighter frame has
///   larger gradients for the same focus.
/// * The cut-off frequency is the sensor's, not the lens's: past Nyquist, a defocused image and a
///   focused one both lose their finest detail and `F` saturates.
///
/// What it *does* say, and what the board measured it must say: a frame at 8 px per module —
/// comfortably past the 4.4 px/module sampling floor — can still be undecodable because it is not
/// in focus, and this number is the difference between that frame and a decodable one.
///
/// # The metric, and why it is the raw plane
///
/// `|gx| + |gy|` with forward differences, `gx = y[x+1] - y[x]` and `gy = y[x+stride] - y[x]`,
/// averaged over the samples. The measurement is of **high frequency**, which is exactly what the
/// 15x15 box average into the view removes, so it is taken on the raw plane: measuring the view
/// would measure the downsampler. A Laplacian-style stencil is sharper on paper but needs a wider
/// stencil or a multiply per pixel, and with 32400 samples to spend inside a 43 ms frame the
/// first-order absolute gradient is the cheaper monotone-in-blur choice — two compares per sample.
///
/// Integer arithmetic and one `u64` accumulator, so no float ever enters the device path. The mean
/// truncates, so a value of 0 means "no gradient at all" and a perfectly flat window (a lens cap, a
/// blank wall, a defocused sheet of paper) answers **exactly** 0.
///
/// # The honest caveat about [`FOCUS_STEP`]
///
/// Reading every second pixel is a **sampling grid**, so a pattern whose edges are phase-locked to
/// it can hide from it: a 4-pixel checkerboard puts every vertical edge at `x % 4 == 3`, and a
/// step of 2 from an even origin never reads that column, so a synthetic frame of exactly that
/// pattern scores 0 however sharp it is. Real scenes do not lock like that — a symbol's module
/// pitch on the sensor is never an exact even number of pixels, and the optical scale drifts
/// across the frame — but a bar pattern printed at a pixel-exact pitch could, which would read as
/// "no focus" at that one distance. The cost of the mitigation is four times this pass (every
/// pixel instead of every second), and the failure it mitigates is a synthetic target rather than
/// a screen, so the step stands; if a board run ever shows a dead spot at one distance, this
/// paragraph is the first thing to test.
///
/// # Degenerate input
///
/// Everything that cannot be measured answers 0 rather than panicking, because this is a pure
/// function on caller-supplied data: a zero or sub-window axis, a window too small to hold one
/// gradient pair, a plane shorter than `width * height` says it is, or a `width * height` that
/// does not fit in a `usize`.
pub fn focus_score(plane: &[u8], width: usize, height: usize) -> u32 {
    let Some(pixels) = width.checked_mul(height) else {
        return 0;
    };
    if width < FOCUS_DIVISOR || height < FOCUS_DIVISOR || plane.len() < pixels {
        return 0;
    }
    let win_w = width / FOCUS_DIVISOR;
    let win_h = height / FOCUS_DIVISOR;
    // A window one pixel wide (or tall) holds no gradient pair at all: a 4-pixel-wide frame is the
    // smallest that produces a window, and it cannot answer this question.
    if win_w < 2 || win_h < 2 {
        return 0;
    }
    let x0 = (width - win_w) / 2;
    let y0 = (height - win_h) / 2;
    let x_end = x0 + win_w;
    let y_end = y0 + win_h;

    let mut sum = 0u64;
    let mut samples = 0u64;
    let mut y = y0;
    // `y + 1 < y_end` and the same for x: the neighbours a sample reads are the sample's own
    // window, so the measured gradients never reach outside it (which is the guardrail the
    // centre-only test stands on).
    while y + 1 < y_end {
        let row = &plane[y * width..][..width];
        let below = &plane[(y + 1) * width..][..width];
        let mut x = x0;
        while x + 1 < x_end {
            let centre = u32::from(row[x]);
            sum += u64::from(u32::from(row[x + 1]).abs_diff(centre));
            sum += u64::from(u32::from(below[x]).abs_diff(centre));
            samples += 1;
            x += FOCUS_STEP;
        }
        y += FOCUS_STEP;
    }
    if samples == 0 {
        return 0;
    }
    (sum / samples).min(u64::from(u32::MAX)) as u32
}

// Compile-time receipts: a step of 0 would loop forever, and a divisor under 4 would make the
// window too small to hold a gradient pair on any sane frame — both would be a one-constant edit
// away from a silent behaviour change.
const _: () = assert!(FOCUS_STEP > 0);
const _: () = assert!(FOCUS_DIVISOR >= 4);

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

/// The geometry and capacity checks both downsamplers need.
///
/// Shared rather than duplicated: two views of the same frame that disagreed about what a legal
/// source size is would be a way to paint a picture that is not the field.
fn check_downsample(
    y: &[u8],
    src_w: usize,
    src_h: usize,
    out: &[u8],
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
    Ok(())
}

/// A nearest-pixel view: one source pixel per output pixel, from the centre of that pixel's box.
///
/// Same geometry as [`downsample_field`] — same [`box_bounds`] mapping, so the same full field in
/// the same proportion, nothing cropped and nothing stretched — and a very different amount of
/// work. The box average reads **every** source pixel (3 M per 2304x1296 frame, which measured
/// ~40 ms on this SoC and is most of the aiming page's frame budget); this reads one pixel per
/// cell, 9 K for a 128x72 view.
///
/// What it gives up is noise rejection, and on the aiming page that is the right thing to give up:
/// the picture exists so an operator can point a camera at a symbol, not so anyone can grade the
/// optics. The measuring page (`--preview`) keeps the box average, because there the numbers are
/// the subject.
pub fn downsample_field_strided(
    y: &[u8],
    src_w: usize,
    src_h: usize,
    out: &mut [u8],
    out_w: usize,
    out_h: usize,
) -> io::Result<()> {
    check_downsample(y, src_w, src_h, out, out_w, out_h)?;
    for oy in 0..out_h {
        let (row_begin, row_end) = box_bounds(oy, out_h, src_h);
        // The middle row of the cell: `box_bounds` is half-open, so this is the source row the
        // output row stands for.
        let sy = row_begin + (row_end - row_begin) / 2;
        let source_row = &y[sy * src_w..(sy + 1) * src_w];
        let out_row = &mut out[oy * out_w..(oy + 1) * out_w];
        for (ox, cell) in out_row.iter_mut().enumerate() {
            let (col_begin, col_end) = box_bounds(ox, out_w, src_w);
            *cell = source_row[col_begin + (col_end - col_begin) / 2];
        }
    }
    Ok(())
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
    check_downsample(y, src_w, src_h, out, out_w, out_h)?;

    // Integer ratios tile the plane into identical boxes, so the proportional boundary table
    // below is unnecessary. Every source pixel is still read once and the rounding is unchanged.
    if src_w.is_multiple_of(out_w) && src_h.is_multiple_of(out_h) {
        let box_w = src_w / out_w;
        let box_h = src_h / out_h;
        let inv = recip((box_w * box_h) as u32);
        let mut col_acc = [0u32; MAX_OUT_WIDTH];
        for oy in 0..out_h {
            col_acc[..out_w].fill(0);
            for sy in oy * box_h..(oy + 1) * box_h {
                let row = &y[sy * src_w..][..src_w];
                for (acc, chunk) in col_acc[..out_w].iter_mut().zip(row.chunks_exact(box_w)) {
                    let mut sum = 0u32;
                    for &pixel in chunk {
                        sum += u32::from(pixel);
                    }
                    *acc += sum;
                }
            }
            let out_row = &mut out[oy * out_w..][..out_w];
            for (slot, &sum) in out_row.iter_mut().zip(&col_acc[..out_w]) {
                *slot = div_round(sum, inv) as u8;
            }
        }
        return Ok(());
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
/// function is what lets [`invert_target_frame`] work on the packed view — the same
/// [`VIEW_BYTES`] packed array the binarizer wrote — with no row arithmetic of its own.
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

/// The bottom row's text: the focus score, the frame's brightness, and how much of it is blown.
///
/// Three fields, most useful first. `budget` is the number of 1x characters the glass holds (20 at
/// the panel's margin), and the order is the operator's own question order while aiming:
///
/// * **`F`** — the focus score ([`focus_score`]). The whole task this screen exists for is "move
///   until it is sharp", so this is the number they watch. It is **never** dropped: not by the
///   width and not at any budget, because a line without it cannot answer the question the run
///   exists for. Half a number would be a lie and drawing nothing would be worse, so when the
///   field alone does not fit it is still emitted whole and the line ends there.
/// * **`Y`** — the mean luma, next: the number that says "aim me" (too dark, too bright, or
///   readable), and on a blank lit screen the only thing that distinguishes a black frame from a
///   white one (see the module docs).
/// * **`c`** — the clipped share, last: a highlight warning, useful when a phone's backlight is
///   eating the bright modules, and the first field a narrow line gives up — a clipped frame shows
///   up in `Y` climbing and in the picture blowing out anyway.
///
/// Exposure, gain and the settle counter are **not** on this line any more. They are the loop's
/// business and the loop handles them; an operator cannot act on either, and at 128 px of glass
/// every character they cost is one the focus score cannot have. They remain on stderr's per-frame
/// line, which is where a host debugging the loop reads them.
///
/// So truncation is "drop the least useful field that does not fit", in the order above: `c`
/// first, then `Y`, and `F` at every width. Every field is ASCII (a marker, decimal digits and at
/// most one `%`), so the character count is the byte count and no cut can split a glyph. One
/// allocation per frame whatever the width — the line is grown in place, never formatted twice.
pub fn status_line(stats: FrameStats, focus: u32, budget: usize) -> String {
    let mut line = String::with_capacity(budget.min(32));
    // Unconditional: see the type-level docs. `String`'s `fmt::Write` cannot fail, so the result
    // is dropped rather than unwrapped — no panic path on a per-frame path.
    let _ = write!(&mut line, "F{focus}");
    for (marker, value, suffix) in [
        ('Y', u32::from(stats.mean), ""),
        ('c', u32::from(stats.clip_pct), "%"),
    ] {
        // Space + marker + digits + suffix, checked before anything is written so a field that
        // does not fit leaves no partial text behind.
        if line.len() + 2 + decimal_len(value) + suffix.len() <= budget {
            let _ = write!(&mut line, " {marker}{value}{suffix}");
        }
    }
    line
}

/// Characters a field's number costs on the line: its decimal digits, with `0` costing one.
///
/// Needed because the fit of a field has to be decided *before* it is written: formatting into a
/// temporary and measuring that would be a second allocation per field, per frame.
fn decimal_len(value: u32) -> usize {
    if value == 0 {
        1
    } else {
        value.ilog10() as usize + 1
    }
}

// ---- the shutter ------------------------------------------------------------------

/// Where a shutter writes when `--shots` is not given.
///
/// The rootfs, and deliberately not `/tmp`: the board's `/tmp` is a 16 MiB tmpfs (16,777,216 B)
/// and the ring alone is 16,588,800 B — 99 % of it — before the capture buffers, the log and
/// whatever `adb` is doing are counted. A ring there would starve the loop it exists to serve, or
/// fail part way round. `/root/lfx-bringup/` is where this carrier's bring-up artifacts already
/// land, so a host pulls shots out of the same tree as the logs that describe them.
pub const DEFAULT_SHOTS_DIR: &str = "/root/lfx-bringup/shots";

/// Slots in the shutter's ring: `shutter_0000.raw` .. `shutter_0007.raw`.
///
/// Eight is the size that makes the ring a *cache* rather than an archive: 8 x 2073600 B is
/// 16.6 MB of a rootfs that also carries the binary and the logs. The trade is the one a ring
/// always makes — the ninth press overwrites the oldest frame — and it is the right trade here,
/// because the alternative (keep writing until the disk is full) is a *failure* on the press
/// after the one that mattered, while a ring always holds the last eight.
pub const SHOT_SLOTS: usize = 8;

/// How long the status line shows a shutter's receipt before the exposure fields come back.
///
/// Two seconds is about one operator glance: the shutter is pressed while looking at the
/// *subject*, not the glass, so the acknowledgement has to survive the moment it takes to look
/// back. It is also short enough that the exposure numbers — the reason the line exists — are
/// not hidden for long enough to matter while aiming.
pub const SHOT_NOTICE: Duration = Duration::from_secs(2);

/// Extension of the in-progress file a shutter writes before renaming it onto its slot.
const SHOT_TEMP_SUFFIX: &str = ".part";

// Compile-time receipts: a ring of zero slots would be a division by zero in
// [`ShotRing::advance`], and more than 10000 of them would not fit the four digits
// [`shutter_path`] pads to — nor, at 13 characters, the status line's 20 cells — so the names
// would stop sorting in ring order or stop being readable at all.
const _: () = assert!(SHOT_SLOTS > 0 && SHOT_SLOTS <= 10_000);

/// The status line's temporary text after a shutter: `shot 3 ok` or `shot 3 err`.
///
/// The slot and the verdict, never the path. The operator's question at that instant is "did it
/// land", not "where did it go", and the path is on stderr where a host can read all of it. That
/// is also what keeps this text a fixed shape — a `--shots` directory of any length renders the
/// same characters, so no truncation rule is needed for the visible line.
pub fn shot_notice(slot: usize, ok: bool) -> String {
    format!("shot {slot} {}", if ok { "ok" } else { "err" })
}

/// The shutter's slot counter: which of the [`SHOT_SLOTS`] files the next shutter writes.
///
/// Two calls rather than one "take a number", because the number may only move for a file that
/// actually landed: [`ShotRing::slot`] asks, [`ShotRing::advance`] is the receipt. A failed
/// shutter that still advanced would spend a slot on nothing — the ring would rotate past a shot
/// nobody took, and the operator would have no way to say which of the files is the frame they
/// pressed for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShotRing {
    next: usize,
}

impl ShotRing {
    /// Start at slot 0, i.e. the first press of a run writes `shutter_0000.raw`.
    pub const fn new() -> ShotRing {
        ShotRing { next: 0 }
    }

    /// The slot the next shutter writes, without claiming it.
    pub fn slot(&self) -> usize {
        self.next
    }

    /// Move past the slot [`ShotRing::slot`] last answered, wrapping to 0 after the last one.
    ///
    /// Call this only after a write that landed. That is the whole of the no-advance rule from
    /// the caller's side, which is why it is a separate call instead of a side effect of
    /// [`ShotRing::slot`].
    pub fn advance(&mut self) {
        self.next = (self.next + 1) % SHOT_SLOTS;
    }
}

/// Where slot `slot` of `dir` lives: `<dir>/shutter_0003.raw`.
///
/// Four digits, zero-padded: the names sort in ring order in a directory listing, and a host
/// script can `dd if=<dir>/shutter_0003.raw` without globbing. The name carries **no geometry** —
/// the byte count is the capture's `width * height`, which the run's own `shutter:` line on
/// stderr states and a host therefore already knows. The padding is a constant rather than
/// derived from [`SHOT_SLOTS`] so that changing the ring size never renames files that a host
/// script is already reading.
pub fn shutter_path(dir: &Path, slot: usize) -> PathBuf {
    dir.join(format!("shutter_{slot:04}.raw"))
}

/// What one shutter did: the slot it used, the file it aimed at, and whether the bytes landed.
///
/// `slot` is the slot that was *asked for*, so a failure carries the number the next press will
/// try again rather than a number that moved.
pub struct ShotReceipt {
    /// The ring slot this shutter used.
    pub slot: usize,
    /// The file the bytes were meant for (not the temporary name they went through).
    pub path: PathBuf,
    /// Bytes written (`width * height` of the capture) when the whole plane landed, or why it
    /// did not.
    pub outcome: io::Result<usize>,
}

impl ShotReceipt {
    /// Whether the frame is on the medium.
    pub fn landed(&self) -> bool {
        self.outcome.is_ok()
    }

    /// The one stderr line this shutter leaves: the full path and the byte count when it landed,
    /// the reason when it did not.
    ///
    /// This line, not the glass, is a host's judgement of a press — it is the only thing that
    /// survives the run and names a file — so it is a pure function of the receipt and its two
    /// shapes are pinned by tests.
    pub fn describe(&self) -> String {
        match &self.outcome {
            Ok(bytes) => format!(
                "shutter: {} -> {} ({bytes} B)",
                self.slot,
                self.path.display()
            ),
            Err(error) => format!("shutter: {} failed: {error}", self.slot),
        }
    }
}

/// The shutter's whole state: where the files go, which slot is next, and the copy of the frame
/// the write reads from.
///
/// The copy is why [`Shutter::shoot`] takes a slice it does not keep. What it is handed is the
/// buffer the camera filled ([`Preview::frame_mut`]), which `camera` has already copied out of
/// its MMAP and requeued the buffer for; copying it once more into this type's own
/// `y_bytes`-sized buffer is what makes the file's *contents* a property of the instant of the
/// press and not of how long the filesystem takes. It costs 2.07 MB per press (not per frame),
/// which on a 64 MB board is one buffer allocated once at start-up.
pub struct Shutter {
    dir: PathBuf,
    ring: ShotRing,
    /// The frame copy: `y_bytes` bytes, allocated once.
    buffer: Vec<u8>,
}

impl Shutter {
    /// Point the shutter at `dir`, creating it if it is not there, and size the copy buffer.
    ///
    /// A directory that cannot be created is an error for the whole mode, not a warning: the
    /// shutter is the action `--preview` exists for now, so a mistyped `--shots` has to stop the
    /// run with one line at start-up rather than turn every later press into `shot N err` on a
    /// screen the operator cannot debug.
    pub fn new(dir: PathBuf, y_bytes: usize) -> io::Result<Shutter> {
        // A zero-byte frame would "save" an empty file and report success, which is the receipt
        // this feature exists to never give: refused where the size comes from, not at the press.
        if y_bytes == 0 {
            return Err(io::Error::other(String::from(
                "a shutter for a 0-byte frame has nothing to save",
            )));
        }
        fs::create_dir_all(&dir)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?;
        Ok(Shutter {
            dir,
            ring: ShotRing::new(),
            buffer: vec![0u8; y_bytes],
        })
    }

    /// The directory the shots land in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Which slot the next shutter writes. Test-only, the way [`Preview::bits`] is: the board
    /// reads the slot it used off the receipt, and the next press's slot is not something a run
    /// has ever needed to know — only a test wants to see the ring standing still after a failure.
    #[cfg(test)]
    pub fn ring(&self) -> ShotRing {
        self.ring
    }

    /// Save `plane` into the next slot.
    ///
    /// The slot number advances only when the whole plane landed, so a failed shutter is retried
    /// by the next press at the same slot — and because the bytes go to a temporary name that is
    /// renamed into place, that retry has not already destroyed what the slot held.
    pub fn shoot(&mut self, plane: &[u8]) -> ShotReceipt {
        let slot = self.ring.slot();
        let path = shutter_path(&self.dir, slot);
        let outcome = self.save(&path, plane);
        if outcome.is_ok() {
            self.ring.advance();
        }
        ShotReceipt {
            slot,
            path,
            outcome,
        }
    }

    /// Copy the frame into this shutter's buffer, write all of it, and rename it into place.
    ///
    /// Both halves of that matter. The write goes to `<path>.part` and reaches the slot's own
    /// name only after every byte and the flush are in, so a failed shutter cannot truncate the
    /// good shot the slot already held (the ring has not advanced, so the operator's next press
    /// comes straight back to this slot), and a host reading `shutter_0003.raw` while the board
    /// is shooting never sees half a frame.
    fn save(&mut self, path: &Path, plane: &[u8]) -> io::Result<usize> {
        if plane.len() != self.buffer.len() {
            return Err(io::Error::other(format!(
                "the frame is {} B but this shutter's buffer is {} B; the capture geometry \
                 cannot change while the preview is running",
                plane.len(),
                self.buffer.len()
            )));
        }
        self.buffer.copy_from_slice(plane);
        let temp = shot_temp_path(path);
        match write_plane(&temp, &self.buffer) {
            Ok(bytes) => match fs::rename(&temp, path) {
                Ok(()) => Ok(bytes),
                // Every byte is in the `.part`, so it is kept and named: a frame that cannot be
                // renamed is still a frame the operator can recover, and the receipt has to say
                // where to look. A *failed write* is the other case — whatever reached the
                // temporary file is a fragment, so it goes.
                Err(error) => Err(io::Error::new(
                    error.kind(),
                    format!("{error} (all {bytes} B are in {})", temp.display()),
                )),
            },
            Err(error) => {
                let _ = fs::remove_file(&temp);
                Err(error)
            }
        }
    }
}

/// The temporary name a shutter writes through: `shutter_0003.raw` -> `shutter_0003.raw.part`.
fn shot_temp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(SHOT_TEMP_SUFFIX);
    PathBuf::from(name)
}

/// Write every byte of `plane` to `path`, counting them, and flush.
///
/// The count is why this is a loop and not `write_all`: a partial write is ordinary (the kernel
/// takes what it will), so the loop finishes the frame, and a write that stops making progress
/// comes back as `the write stalled after N of M B` — a number the receipt can print, not a short
/// file that looks shot. Fewer than `plane.len()` bytes is never an `Ok`. `sync_all` is what
/// makes `ok` honest — the page cache is not the flash, and the operator's next move is to pull
/// this file off the board.
fn write_plane(path: &Path, plane: &[u8]) -> io::Result<usize> {
    let mut file = File::create(path)?;
    let mut written = 0usize;
    while written < plane.len() {
        let count = file.write(&plane[written..])?;
        if count == 0 {
            return Err(io::Error::other(format!(
                "the write stalled after {written} of {} B",
                plane.len()
            )));
        }
        written += count;
    }
    file.sync_all()?;
    Ok(written)
}

/// A shutter's receipt as the status line shows it: which slot, whether it landed, and the
/// instant after which the exposure fields come back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ShotNotice {
    slot: usize,
    ok: bool,
    until: Instant,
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

/// The base mean this frame's exposure aims at, given how much of it is already blown.
///
/// [`TARGET_MEAN`] while clipping is at or under [`CLIP_LIMIT_PCT`]; below that, the aim comes
/// down by [`CLIP_TARGET_FALLOFF`] per point of clipping, no lower than [`TARGET_FLOOR`]. This
/// curve shapes the one target that feeds the same error term as everything else, which is what
/// keeps clipping from arguing with the mean over the same knob. [`AutoExposure::update`] may
/// pull this base target lower when high clipping would otherwise settle inside the deadband.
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
/// Before step 2, clipping above [`CLIP_LIMIT_PCT`] may pull the target below
/// `mean - DEADBAND - 1`. That encodes highlight recovery as a hard constraint without adding a
/// second direction: the ordinary error term still chooses the knob order and the proportional
/// step. The measured `mean=76`, `clip=12%` frame needs this escape; the base aim of 70 alone is
/// inside its deadband.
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
        let mut target = effective_target(clip255_pct);
        if u32::from(clip255_pct) > CLIP_LIMIT_PCT {
            // Highlight recovery is a hard constraint, but it must not become a second direction
            // fighting the mean. Pull the one effective target below the deadband instead, so the
            // normal error -> direction path keeps darkening until the highlights recover or both
            // knobs are spent. The measured bright-screen failure sits at mean=76 / clip=12: the
            // ordinary aim of 70 is inside the +-12 band and would false-converge here.
            target = target.min(mean.saturating_sub(DEADBAND + 1));
        }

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

/// How much of the frame an analysis reads.
///
/// Two pages use [`Preview`], and they want opposite halves of the trade:
///
/// * `--preview` is a **measurement**: its status line prints the mean, the clipped share and the
///   focus score, and the stderr line is what a distance sweep is judged by. It reads everything
///   ([`Sampling::Full`]).
/// * `--scan` is an **aiming aid**: its picture exists so an operator can point a camera at a
///   symbol. It samples ([`Sampling::Strided`]) — a pixel per cell instead of a box average, and a
///   sampled mean for the exposure — which is what lets the picture stay smooth while the decoder
///   spends 150-220 ms per frame elsewhere.
///
/// The framing is identical either way, because both use the same [`box_bounds`] mapping: what
/// differs is resolution of detail and noise, never which part of the field is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sampling {
    /// Every source pixel, box-averaged: the measurement the preview prints.
    Full,
    /// One source pixel per view cell, sampled mean: the picture the scan page shows.
    Strided,
}

/// Pixel spacing the sampled meter uses: one in sixteen.
///
/// A 2304x1296 plane has 3 M pixels; at this stride the meter reads 187 K of them, which estimates
/// a global mean to a fraction of a count — far inside [`DEADBAND`], the width the controller
/// ignores.
pub const SAMPLE_STRIDE: usize = 16;

// ---- the per-frame pipeline -------------------------------------------------------

/// What one processed frame produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameReport {
    /// Mean and clipped share of the raw plane.
    pub stats: FrameStats,
    /// How sharp the centre of the frame is: [`focus_score`] of the raw plane, at the capture's
    /// own resolution. The number the status line leads with and the one the operator watches
    /// while moving the board — see [`focus_score`] for why it is relative and must not be read as
    /// an absolute sharpness verdict.
    pub focus: u32,
    /// What the sensor is set to after this frame's decision: what the caller writes to it, and
    /// what the per-frame stderr line reports. **Not** on the glass any more — see
    /// [`status_line`] for why the exposure and gain left the line.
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

/// Who owns the sensor's exposure/gain decision.
///
/// `External` (rkaiq) is the product default: an official rkaiq 3A daemon owns
/// the controls, so the preview only measures and draws and never asks the
/// caller to write the sensor. `SelfControlled` is the diagnostic/emergency
/// fallback: [`Preview`] runs the measured deadbanded controller and the caller
/// writes its requests to the sensor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExposureControl {
    SelfControlled,
    External,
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
    /// Who is allowed to turn the controller's decision into a sensor write.
    exposure_control: ExposureControl,
    /// The last shutter's receipt, while it is still inside its [`SHOT_NOTICE`] window. Takes
    /// the status line's place, not the picture's: what the operator is aiming at must never be
    /// covered by an acknowledgement.
    notice: Option<ShotNotice>,
}

impl Preview {
    /// Size the working set for a `src_w` x `src_h` capture that starts at `exposure`/`gain`.
    ///
    /// A source that cannot fill the view is refused here rather than at the first frame: the
    /// view is a shrink of the whole frame, so a capture with fewer than [`VIEW_WIDTH`] columns or
    /// [`VIEW_HEIGHT`] rows has fewer pixels than the view and would have to be invented. An
    /// operator who asked for `--width 64` wants to know that before the loop starts. The default
    /// capture (1920x1080) is fifteen times the view on both axes.
    #[cfg(test)]
    pub fn new(src_w: usize, src_h: usize, exposure: u32, gain: u32) -> io::Result<Preview> {
        Self::new_with_control(
            src_w,
            src_h,
            exposure,
            gain,
            ExposureControl::SelfControlled,
        )
    }

    /// Same working set, with an explicit owner for the exposure decision.
    ///
    /// `External` is the product default: the caller still opens the sensor node to read the
    /// current setting, but no decision made here is ever written back. `SelfControlled` is the
    /// diagnostic/emergency fallback, where the caller writes the controller's requests.
    pub fn new_with_control(
        src_w: usize,
        src_h: usize,
        exposure: u32,
        gain: u32,
        exposure_control: ExposureControl,
    ) -> io::Result<Preview> {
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
            exposure_control,
            notice: None,
        })
    }

    /// The frame the camera last filled — the one on the glass, and what a shutter saves.
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// The buffer the camera copies one Y plane into.
    ///
    /// This is also what a shutter writes — through [`Shutter`], which copies it first — so the
    /// frame on the glass and the frame in the file are the same frame.
    pub fn frame_mut(&mut self) -> &mut [u8] {
        &mut self.frame
    }

    /// Put a shutter's receipt on the status line for [`SHOT_NOTICE`].
    ///
    /// Called after the write, so `ok` means the bytes are on the medium: an acknowledgement is
    /// worse than none if it can be shown for a frame that was never saved.
    pub fn notice_shot(&mut self, slot: usize, ok: bool) {
        self.notice = Some(ShotNotice {
            slot,
            ok,
            until: Instant::now() + SHOT_NOTICE,
        });
    }

    /// The text the status line shows in place of the exposure fields, while a receipt is still
    /// inside its window.
    ///
    /// `now` is a parameter and not a call to [`Instant::now`] inside, so the two-second window
    /// is checkable against a chosen instant instead of by sleeping for two seconds.
    fn notice_text(&self, now: Instant) -> Option<String> {
        let notice = self.notice?;
        if now < notice.until {
            Some(shot_notice(notice.slot, notice.ok))
        } else {
            None
        }
    }

    /// Measure the captured frame, decide what the sensor should be set to, and turn the frame
    /// into the packed 1bpp view.
    ///
    /// Order matters and is the loop's: statistics first (they are what the controller needs),
    /// then the decision, then the pixels the operator sees.
    pub fn analyze(&mut self, sampling: Sampling) -> io::Result<FrameReport> {
        #[cfg(feature = "render-bench")]
        let analyze_started = Instant::now();
        let stats = match sampling {
            Sampling::Full => frame_stats(&self.frame),
            Sampling::Strided => frame_stats_sampled(&self.frame, SAMPLE_STRIDE),
        };
        #[cfg(feature = "render-bench")]
        let stats_us = analyze_started.elapsed().as_micros();
        // Measured on the raw plane, before anything is shrunk: the focus score is a high
        // frequency measurement and the view's box average would remove exactly what it measures.
        // The aiming path does not measure it at all — it has no status line to print it on, and
        // scanning the centre window is real time that the picture wants (see [`Sampling`]).
        #[cfg(feature = "render-bench")]
        let focus_started = Instant::now();
        let focus = match sampling {
            Sampling::Full => focus_score(&self.frame, self.src_w, self.src_h),
            Sampling::Strided => 0,
        };
        #[cfg(feature = "render-bench")]
        let focus_us = focus_started.elapsed().as_micros();
        #[cfg(feature = "render-bench")]
        let ae_started = Instant::now();
        let change = match self.exposure_control {
            ExposureControl::SelfControlled => self.ae.update(stats.mean, stats.clip_pct),
            ExposureControl::External => None,
        };
        #[cfg(feature = "render-bench")]
        let ae_us = ae_started.elapsed().as_micros();
        #[cfg(feature = "render-bench")]
        let downsample_started = Instant::now();
        match sampling {
            Sampling::Full => downsample_field(
                &self.frame,
                self.src_w,
                self.src_h,
                &mut self.gray,
                VIEW_WIDTH,
                VIEW_HEIGHT,
            )?,
            Sampling::Strided => downsample_field_strided(
                &self.frame,
                self.src_w,
                self.src_h,
                &mut self.gray,
                VIEW_WIDTH,
                VIEW_HEIGHT,
            )?,
        };
        #[cfg(feature = "render-bench")]
        let downsample_us = downsample_started.elapsed().as_micros();
        #[cfg(feature = "render-bench")]
        let binarize_started = Instant::now();
        binarize_adaptive(
            &self.gray,
            VIEW_WIDTH,
            VIEW_HEIGHT,
            &mut self.bits,
            &mut self.blocks,
        )?;
        #[cfg(feature = "render-bench")]
        let binarize_us = binarize_started.elapsed().as_micros();
        #[cfg(feature = "render-bench")]
        println!(
            "bench analyze stats_us={stats_us} focus_us={focus_us} ae_us={ae_us} \
             downsample_us={downsample_us} binarize_us={binarize_us} total_us={}",
            analyze_started.elapsed().as_micros()
        );
        Ok(FrameReport {
            stats,
            focus,
            setting: self.ae.setting(),
            change,
            settle: match self.exposure_control {
                ExposureControl::SelfControlled => self.ae.settle_frames(),
                ExposureControl::External => 0,
            },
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
    /// The text is either the aiming line — the focus score, the mean and the clipped share, see
    /// [`status_line`] — or, for [`SHOT_NOTICE`] after a press, the shutter's receipt
    /// (`shot 3 ok`). Both are one 1x row and both live in the same rows, so a receipt costs the
    /// picture nothing.
    ///
    /// The copy of the view is [`VIEW_BYTES`] once per frame, and it is what keeps [`Preview::bits`] the
    /// binarizer's output: flipping the aim frame into the live bitmap would make every caller of
    /// this type reason about when the view stopped being a view.
    ///
    /// Split from [`Preview::paint`] so a host test can check every drawn pixel without a
    /// `SPI_IOC_MESSAGE` behind it: the transfer is the only part that needs the bus.
    pub fn draw(&mut self, panel: &mut Panel, report: &FrameReport) {
        panel.clear();
        self.draw_view_at_with_aim_frame(panel, VIEW_TOP);
        // The line's own rows. Black first, then white text into them: white text needs something
        // dark under it to be readable at arm's length, and these rows hold no picture to lose.
        for y in STATUS_TOP..STATUS_TOP + STATUS_HEIGHT {
            for x in 0..WIDTH {
                panel.set_pixel(x as i32, y as i32, false);
            }
        }
        let budget = chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1);
        // A shutter's receipt takes the line for its two seconds. It is drawn in the line's own
        // rows and nowhere else: the acknowledgement must never cover the picture the operator
        // is aiming with, and the exposure numbers it replaces are not going anywhere.
        let line = match self.notice_text(Instant::now()) {
            Some(notice) => notice,
            None => status_line(report.stats, report.focus, budget),
        };
        panel.draw_text(TEXT_MARGIN, STATUS_TOP as i32, &line, 1);
    }

    /// Paint the plain, unmarked live view into rows `top..top + VIEW_HEIGHT`, and nothing else.
    ///
    /// This is the renderer used by the `render-bench` benchmark. Diagnostic preview and product
    /// scan use [`Preview::draw_view_at_with_aim_frame`].
    ///
    /// The live picture is the **full field** at 15x, never a centre crop: a cropped view shows a
    /// larger image than the sensor sees, which once turned "the symbol fills 47% of the frame"
    /// into what looked like 83% and cost two rounds of misdiagnosis.
    #[cfg(feature = "render-bench")]
    pub fn draw_view_at(&self, panel: &mut Panel, top: usize) {
        self.blit_view(panel, top, &self.bits);
    }

    /// Paint the live view with the shared preview/scan aim frame into rows
    /// `top..top + VIEW_HEIGHT`, and nothing else.
    ///
    /// The overlay is the middle [`TARGET_PCT`] square's four corner marks, their pixels flipped
    /// in polarity so they remain visible over both a lit phone screen and the symbol's dark
    /// modules. Both `--preview` and `--scan` use this renderer; a caller that needs the unmarked
    /// picture uses `Preview::draw_view_at`.
    ///
    /// The frame is flipped into a copy of the binarized view, so [`Preview::bits`] stays the
    /// binarizer's output for decoding and plain-view rendering.
    pub fn draw_view_at_with_aim_frame(&self, panel: &mut Panel, top: usize) {
        let mut view = self.bits;
        invert_target_frame(&mut view, VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT);
        self.blit_view(panel, top, &view);
    }

    /// Put one packed 128x72 bitmap on the glass at row `top`, lit pixel = module.
    fn blit_view(&self, panel: &mut Panel, top: usize, view: &[u8]) {
        for y in 0..VIEW_HEIGHT {
            for x in 0..VIEW_WIDTH {
                panel.set_pixel(
                    x as i32,
                    (top + y) as i32,
                    !packed_get(view, VIEW_WIDTH, x, y),
                );
            }
        }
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

    /// External 3A owns the sensor: the preview still measures and draws, but must never
    /// produce a write request that would fight the external controller.
    #[test]
    fn external_exposure_control_never_asks_for_a_sensor_write() {
        let mut preview =
            Preview::new_with_control(640, 360, 1000, 60000, ExposureControl::External)
                .expect("a preview over 360p");
        for pixel in preview.frame_mut().iter_mut() {
            *pixel = 255;
        }
        let report = preview.analyze(Sampling::Strided).expect("analyze");
        assert_eq!(report.change, None);
        assert_eq!(report.settle, 0);
    }

    /// The aiming view shows the same field as the measuring view: same corners, same centre,
    /// same proportions — the difference is detail, never framing. That is the whole licence for
    /// reading one pixel per cell instead of three million per frame.
    #[test]
    fn the_strided_view_frames_the_field_like_the_measured_one() {
        let (src_w, src_h) = (320usize, 180usize);
        let patch = 10usize;
        let (tl, tr, bl, br, mid, field) = (10u8, 60, 110, 160, 200, 240);
        let mut plane = vec![field; src_w * src_h];
        for y in 0..src_h {
            for x in 0..src_w {
                let left = x < patch;
                let right = x >= src_w - patch;
                let top = y < patch;
                let bottom = y >= src_h - patch;
                let centre = (src_w / 2 - patch..src_w / 2 + patch).contains(&x)
                    && (src_h / 2 - patch..src_h / 2 + patch).contains(&y);
                plane[y * src_w + x] = match (top, bottom, left, right, centre) {
                    (true, _, true, _, _) => tl,
                    (true, _, _, true, _) => tr,
                    (_, true, true, _, _) => bl,
                    (_, true, _, true, _) => br,
                    (_, _, _, _, true) => mid,
                    _ => field,
                };
            }
        }

        let mut measured = vec![0u8; VIEW_PIXELS];
        downsample_field(&plane, src_w, src_h, &mut measured, VIEW_WIDTH, VIEW_HEIGHT)
            .expect("the measuring view");
        let mut aimed = vec![0u8; VIEW_PIXELS];
        downsample_field_strided(&plane, src_w, src_h, &mut aimed, VIEW_WIDTH, VIEW_HEIGHT)
            .expect("the aiming view");

        let (last, last_row) = (VIEW_WIDTH - 1, VIEW_HEIGHT - 1);
        for (name, x, y, want) in [
            ("top-left", 0, 0, tl),
            ("top-right", last, 0, tr),
            ("bottom-left", 0, last_row, bl),
            ("bottom-right", last, last_row, br),
            ("centre", VIEW_WIDTH / 2, VIEW_HEIGHT / 2, mid),
        ] {
            assert_eq!(aimed[y * VIEW_WIDTH + x], want, "aimed {name}");
            assert_eq!(measured[y * VIEW_WIDTH + x], want, "measured {name}");
        }
        // Both views agree about most of the field, not just five pixels: the sampling is a
        // different reading of the same picture, so the two can only differ at edges between
        // patches (where the centre of a cell may land on either side).
        let differing = measured
            .iter()
            .zip(aimed.iter())
            .filter(|(a, b)| a != b)
            .count();
        assert!(
            differing <= VIEW_PIXELS / 20,
            "{differing} of {VIEW_PIXELS} cells disagree; the two views are the same picture"
        );
    }

    /// The sampled meter estimates the same global mean: that is what lets the aiming page keep the
    /// exposure loop running without reading three million pixels per frame.
    #[test]
    fn the_sampled_meter_agrees_with_the_full_one() {
        let (src_w, src_h) = (640usize, 360usize);
        // A gradient with a clipped band, so both the mean and the clipped share are non-trivial.
        let mut plane = vec![0u8; src_w * src_h];
        for y in 0..src_h {
            for x in 0..src_w {
                plane[y * src_w + x] = if y < 20 {
                    u8::MAX
                } else {
                    (x * 255 / src_w) as u8
                };
            }
        }
        let full = frame_stats(&plane);
        let sampled = frame_stats_sampled(&plane, SAMPLE_STRIDE);
        // Judged against the controller's own tolerances rather than a number picked here: it
        // ignores an error smaller than `DEADBAND` counts, and it reacts to clipping only as it
        // approaches `CLIP_LIMIT_PCT`. A sample that stays inside half of each is a sample the
        // exposure loop cannot tell from the full read — which is the only thing this test needs
        // to be true, since the aim page's meter feeds that loop.
        assert!(
            u32::from(full.mean.abs_diff(sampled.mean)) <= DEADBAND / 2,
            "mean {} vs {} (deadband {DEADBAND})",
            full.mean,
            sampled.mean
        );
        assert!(
            u32::from(full.clip_pct.abs_diff(sampled.clip_pct)) <= CLIP_LIMIT_PCT / 2,
            "clip {}% vs {}% (limit {CLIP_LIMIT_PCT}%)",
            full.clip_pct,
            sampled.clip_pct
        );
        // Stride 1 is exactly the full meter, so the aiming path cannot quietly skip a pixel it
        // was asked to read.
        assert_eq!(frame_stats_sampled(&plane, 1), full);
    }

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

    #[test]
    fn frame_stats_matches_stride_one_for_every_short_length() {
        for len in 0..=65 {
            let plane = noise(len, 0x5eed);
            assert_eq!(
                frame_stats(&plane),
                frame_stats_sampled(&plane, 1),
                "length {len}"
            );
        }
    }

    #[test]
    fn frame_stats_matches_stride_one_for_an_all_clipped_plane() {
        let plane = vec![u8::MAX; 4099];
        assert_eq!(frame_stats(&plane), frame_stats_sampled(&plane, 1));
    }

    #[test]
    fn frame_stats_matches_stride_one_for_a_large_noise_plane() {
        let plane = noise(1920 * 1080, 0xc0ffee);
        assert_eq!(frame_stats(&plane), frame_stats_sampled(&plane, 1));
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

    #[test]
    fn uniform_box_downsample_matches_reference_for_integer_ratios() {
        let cases = [
            (1, 1, 1, 1),
            (15, 15, 1, 1),
            (1920, 1080, 128, 72),
            (64, 48, 8, 6),
            (63, 42, 7, 6),
            (32, 18, 4, 3),
            (16, 16, 4, 4),
        ];
        for (src_w, src_h, out_w, out_h) in cases {
            let plane = noise(src_w * src_h, 0x5eed);
            let mut out = vec![0u8; out_w * out_h];
            downsample_field(&plane, src_w, src_h, &mut out, out_w, out_h)
                .expect("an integer-ratio downsample");
            assert_eq!(
                out,
                reference_downsample(&plane, src_w, src_h, out_w, out_h),
                "{src_w}x{src_h} into {out_w}x{out_h}"
            );
        }
    }

    #[test]
    fn proportional_downsample_matches_reference_for_non_integer_ratios() {
        let cases = [(1296, 729, 128, 72), (1920, 1080, 7, 3), (100, 100, 6, 4)];
        for (src_w, src_h, out_w, out_h) in cases {
            let plane = noise(src_w * src_h, 0xc0ffee);
            let mut out = vec![0u8; out_w * out_h];
            downsample_field(&plane, src_w, src_h, &mut out, out_w, out_h)
                .expect("a proportional downsample");
            assert_eq!(
                out,
                reference_downsample(&plane, src_w, src_h, out_w, out_h),
                "{src_w}x{src_h} into {out_w}x{out_h}"
            );
        }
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

    // ---- the focus score -------------------------------------------------------

    /// A checkerboard of `cell`-pixel squares, `low` and `high` alternating.
    ///
    /// The test's stand-in for "a screen full of structure": the one thing a focus metric can have
    /// an exact expectation about, since every gradient in it is a known step at a known spacing.
    fn checkerboard(width: usize, height: usize, cell: usize, low: u8, high: u8) -> Vec<u8> {
        (0..width * height)
            .map(|index| {
                let (x, y) = (index % width, index / width);
                if (x / cell + y / cell).is_multiple_of(2) {
                    high
                } else {
                    low
                }
            })
            .collect()
    }

    /// One separable `[1, 2, 1] / 4` blur pass, integer, edges replicated.
    ///
    /// A blur is what defocus *is* at the sensor's scale, so this is the test's model of "the
    /// board is further from the screen". Edges replicate rather than darken because a frame's
    /// border is not a black wall, and it keeps every pass's output in the input's range.
    fn blur_once(plane: &[u8], width: usize, height: usize) -> Vec<u8> {
        let mean3 = |left: u8, middle: u8, right: u8| -> u8 {
            ((u16::from(left) + 2 * u16::from(middle) + u16::from(right)) / 4) as u8
        };
        let mut horizontal = vec![0u8; plane.len()];
        for y in 0..height {
            let row = &plane[y * width..][..width];
            for x in 0..width {
                horizontal[y * width + x] = mean3(
                    row[x.saturating_sub(1)],
                    row[x],
                    row[(x + 1).min(width - 1)],
                );
            }
        }
        let mut out = vec![0u8; plane.len()];
        for y in 0..height {
            let up = y.saturating_sub(1);
            let down = (y + 1).min(height - 1);
            for x in 0..width {
                out[y * width + x] = mean3(
                    horizontal[up * width + x],
                    horizontal[y * width + x],
                    horizontal[down * width + x],
                );
            }
        }
        out
    }

    /// **The property the operator uses it for**: more blur, lower score, every step of the way.
    ///
    /// The number's whole job is to have a peak at the focused distance, so it has to fall off in
    /// the direction the operator will move. The pattern is [`noise`] — what a dense symbol on a
    /// lit screen looks like at the sensor's scale — blurred by repeated `[1, 2, 1]` passes.
    ///
    /// Noise and not a checkerboard, for a reason worth knowing: [`FOCUS_STEP`] is 2, so a
    /// checkerboard whose edges sit on a fixed pixel phase can be **invisible** to the sampling
    /// grid (4-px cells put every edge on `x % 4 == 3`, and the grid never reads that phase). A
    /// real scene is not phase-locked like that — the module pitch of a symbol projected onto the
    /// sensor is never an exact even number of pixels — but a test pattern can be, and one that
    /// aliases to zero would prove nothing about blur. [`focus_score`]'s docs state the caveat.
    #[test]
    fn the_focus_score_falls_monotonically_as_the_frame_is_blurred() {
        let (w, h) = (320usize, 240usize);
        let mut frame = noise(w * h, 0xf0c5);
        let mut scores = vec![focus_score(&frame, w, h)];
        for pass in 1..=5 {
            frame = blur_once(&frame, w, h);
            let score = focus_score(&frame, w, h);
            assert!(
                score < scores[scores.len() - 1],
                "blur pass {pass} did not lower the score: {scores:?} -> {score}"
            );
            scores.push(score);
        }
        assert!(
            scores[0] > scores[scores.len() - 1] * 4,
            "the score must collapse with blur, not drift: {scores:?}"
        );

        // The same ordering with no blur at all: three patterns of one amplitude whose only
        // difference is frequency. Finer structure is more gradient per pixel, so a metric that
        // measures high frequency has to rank them in this order. The cell widths are **odd** on
        // purpose: a step of 2 walks every residue class of an odd modulus and would miss one of
        // an even one (see above).
        let coarse = focus_score(&checkerboard(w, h, 7, 20, 235), w, h);
        let medium = focus_score(&checkerboard(w, h, 5, 20, 235), w, h);
        let fine = focus_score(&checkerboard(w, h, 3, 20, 235), w, h);
        assert!(
            fine > medium && medium > coarse,
            "3-px {fine}, 5-px {medium}, 7-px {coarse}: finer detail must score higher"
        );
        assert!(coarse > 0, "even the 7-px pattern is structure: {coarse}");
    }

    /// A frame with no structure has no focus energy — and every input that cannot be measured
    /// answers 0 instead of panicking.
    #[test]
    fn a_flat_frame_has_no_focus_energy() {
        for value in [0u8, 1, 128, 200, 255] {
            let frame = vec![value; 320 * 240];
            assert_eq!(
                focus_score(&frame, 320, 240),
                0,
                "a uniform {value} frame has no gradient at all"
            );
        }
        // Degenerate geometry. "There is nothing to measure" is a number, not a crash.
        assert_eq!(focus_score(&[], 1920, 1080), 0, "an empty plane");
        assert_eq!(focus_score(&[], 0, 0), 0, "a zero frame");
        assert_eq!(focus_score(&[7], 1, 1), 0, "one pixel has no pair");
        assert_eq!(
            focus_score(&[0u8; 16], 4, 4),
            0,
            "a 4x4 frame's window is 1x1"
        );
        assert_eq!(
            focus_score(&[0u8; 12], 4, 3),
            0,
            "a 3-row frame has no window"
        );
        assert_eq!(
            focus_score(&[0u8; 100], 32, 32),
            0,
            "100 B is not a 32x32 frame"
        );
        assert_eq!(
            focus_score(&[0u8; 4], usize::MAX, usize::MAX),
            0,
            "a geometry whose pixel count overflows is unmeasurable"
        );
        // A plane longer than the geometry is fine: only `width * height` bytes are read.
        let mut long = vec![0u8; 320 * 240 + 500];
        long[..320 * 240].copy_from_slice(&checkerboard(320, 240, 4, 20, 235));
        assert_eq!(
            focus_score(&long, 320, 240),
            focus_score(&checkerboard(320, 240, 4, 20, 235), 320, 240),
            "the trailing bytes are not part of the frame"
        );
    }

    /// **The guardrail: only the centre is measured.**
    ///
    /// The frame's edges are where the lens's barrel distortion and the screen's own bezel live,
    /// and neither is what the operator is focusing on — so a frame that is high-frequency
    /// everywhere *but* the middle has to score zero. A full-frame metric would report the busy
    /// border as focus and send the operator looking for a distance that does not exist.
    #[test]
    fn the_focus_score_reads_only_the_centre_of_the_frame() {
        let (w, h) = (320usize, 240usize);
        let (win_w, win_h) = (w / FOCUS_DIVISOR, h / FOCUS_DIVISOR);
        assert_eq!((win_w, win_h), (80, 60), "a quarter of each axis");
        let (x0, y0) = ((w - win_w) / 2, (h - win_h) / 2);
        assert_eq!((x0, y0), (120, 90), "and centred");
        // The highest frequency a frame can carry (a 1-px checkerboard) everywhere except the
        // window, which is flat.
        let busy = checkerboard(w, h, 1, 0, 255);
        let mut busy_edges = busy.clone();
        for y in y0..y0 + win_h {
            for x in x0..x0 + win_w {
                busy_edges[y * w + x] = 128;
            }
        }
        assert_eq!(
            focus_score(&busy_edges, w, h),
            0,
            "the centre is flat, so there is nothing in focus to report, however busy the border is"
        );
        // The mirror image: the same structure only inside the window scores as much as a frame
        // that is busy all over, so the border contributes exactly nothing.
        let mut busy_centre = vec![128u8; w * h];
        for y in y0..y0 + win_h {
            for x in x0..x0 + win_w {
                busy_centre[y * w + x] = busy[y * w + x];
            }
        }
        let centre = focus_score(&busy_centre, w, h);
        assert_eq!(
            centre,
            focus_score(&busy, w, h),
            "a flat border must not move the number at all"
        );
        assert!(centre > 200, "a 1-px checkerboard is the maximum: {centre}");
    }

    /// The default capture's window, as numbers: a centred 480x270 with 240 x 135 = **32400**
    /// samples, and it sits inside the aim frame's own footprint.
    ///
    /// The count is arithmetic from the same two constants the loop uses, so a change to the
    /// divisor or the step shows up here as a cost change rather than as a silent 4x. Naming it
    /// also pins the claim the module docs make about this pass's share of a frame.
    #[test]
    fn the_focus_window_at_the_default_capture_is_a_centred_quarter() {
        let (w, h) = (
            crate::camera::DEFAULT_WIDTH as usize,
            crate::camera::DEFAULT_HEIGHT as usize,
        );
        assert_eq!((w, h), (1920, 1080));
        let (win_w, win_h) = (w / FOCUS_DIVISOR, h / FOCUS_DIVISOR);
        assert_eq!((win_w, win_h), (480, 270), "a quarter of each axis");
        let samples = ((win_w - 1) / FOCUS_STEP + 1) * ((win_h - 1) / FOCUS_STEP + 1);
        assert_eq!(samples, 32_400, "240 x 135 samples");
        assert!(
            samples * 100 / (win_w * win_h) == 25,
            "a step of 2 reads a quarter of the window's {} pixels",
            win_w * win_h
        );
        // Inside the aim frame: the aim square is 70 % of the view's short side, i.e. the middle
        // 750 of the capture's 1080 rows, and the window is the middle 270 of them — so the part
        // of the picture the operator is told to fill is the part being measured.
        let aim_px = square_side(VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT) * VIEW_SCALE;
        assert_eq!(aim_px, 750);
        assert!(win_h < aim_px && win_w < aim_px, "window {win_w}x{win_h}");
    }

    /// The pipeline carries the score out of the **raw** plane: `analyze` fills `FrameReport::focus`
    /// with [`focus_score`] of the capture, and a sharper frame of the same scene scores higher.
    ///
    /// This is the seam the board reads: the number on the glass and the number on stderr's
    /// per-frame line are both this field, so they cannot disagree.
    #[test]
    fn the_pipeline_reports_the_focus_of_the_raw_plane() {
        let (w, h) = (320usize, 240usize);
        // Noise, not a checkerboard: see `the_focus_score_falls_monotonically_as_the_frame_is_blurred`
        // for why a fixed-phase pattern is not a safe fixture for a step-2 metric.
        let sharp = noise(w * h, 0x5eed);
        let blurred = blur_once(&blur_once(&sharp, w, h), w, h);
        let mut preview = Preview::new(w, h, 800, 128).expect("a 320x240 capture");

        preview.frame_mut().copy_from_slice(&sharp);
        let sharp_report = preview.analyze(Sampling::Full).expect("a frame");
        assert_eq!(sharp_report.focus, focus_score(&sharp, w, h));

        preview.frame_mut().copy_from_slice(&blurred);
        let blurred_report = preview.analyze(Sampling::Full).expect("a frame");
        assert_eq!(blurred_report.focus, focus_score(&blurred, w, h));
        assert!(
            blurred_report.focus < sharp_report.focus,
            "two blur passes must read lower: {} vs {}",
            blurred_report.focus,
            sharp_report.focus
        );

        // And it is the field the aimed line leads with, at the real budget.
        let budget = chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1);
        let line = status_line(sharp_report.stats, sharp_report.focus, budget);
        assert!(
            line.starts_with(&format!("F{} ", sharp_report.focus)),
            "{line} must lead with the focus score"
        );
        // The picture is still the picture: measuring focus must not replace the view.
        assert_eq!(preview.bits().len(), VIEW_BYTES);
        assert!(
            preview.bits().iter().any(|byte| *byte != 0),
            "the binarized view of a noisy frame is not empty"
        );
    }

    /// The status line fits the glass, leads with the focus score, and loses the least important
    /// field first. The row is drawn from [`TEXT_MARGIN`], so it holds `chars_fit(128 - 2 * 2, 1)`
    /// = 20 whole 6 px cells — wide enough for the whole aimed line today, which is exactly why
    /// the truncation rule has to be pinned by test rather than observed on the glass.
    #[test]
    fn the_status_line_is_cut_by_importance_and_never_loses_the_focus() {
        let stats = FrameStats {
            mean: 98,
            clip_pct: 11,
        };
        let budget = chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1);
        assert_eq!(budget, 20, "20 cells at 1x, from the panel's own call");

        // The full form, and the shape the operator reads: focus, mean, clipped share.
        assert_eq!(status_line(stats, 37, budget), "F37 Y98 c11%");
        assert_eq!(status_line(stats, 37, 100), "F37 Y98 c11%");
        assert_eq!(
            status_line(stats, 37, 12).len(),
            12,
            "the full line is 12 characters (F37 Y98 c11%), so the real 20-cell budget has 8 to \
             spare and the cut only ever shows up on a narrower glass"
        );

        // Narrower: `c` goes first, then `Y`, and `F` stays *whole* at every width.
        assert_eq!(status_line(stats, 37, 11), "F37 Y98");
        assert_eq!(status_line(stats, 37, 12), "F37 Y98 c11%");
        assert_eq!(status_line(stats, 37, 7), "F37 Y98");
        assert_eq!(status_line(stats, 37, 6), "F37");
        assert_eq!(status_line(stats, 37, 3), "F37");
        for width in 0..=2 {
            assert_eq!(
                status_line(stats, 37, width),
                "F37",
                "F37 does not fit {width} cells, and it is still the whole field: half a number \
                 would be a lie and an empty line answers nothing"
            );
        }
        // The same, with a five-digit score, so the rule is about importance and not about the
        // digits happening to be short.
        assert_eq!(status_line(stats, 12_345, 100), "F12345 Y98 c11%");
        assert_eq!(status_line(stats, 12_345, 12), "F12345 Y98");
        assert_eq!(status_line(stats, 12_345, 6), "F12345");
        // A steady frame: a zero score and no clipping are still drawn, not dropped.
        assert_eq!(
            status_line(
                FrameStats {
                    mean: 0,
                    clip_pct: 0
                },
                0,
                budget
            ),
            "F0 Y0 c0%"
        );
        // Every field of every line this can produce is ASCII, because everything this carrier
        // draws is, and the fit rule measures bytes.
        for focus in [0u32, 7, 37, 255, 510, 100_000, u32::MAX] {
            for clip in [0u8, 9, 100] {
                let line = status_line(
                    FrameStats {
                        mean: 255,
                        clip_pct: clip,
                    },
                    focus,
                    budget,
                );
                assert!(line.is_ascii(), "{line}");
                assert!(line.starts_with(&format!("F{focus}")), "{line}");
            }
        }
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

    /// The aim curve is monotonic: same mean, more clipping never asks for a brighter frame. The
    /// curve only shapes the target; `update` keeps one target and one direction.
    #[test]
    fn the_clip_limit_lowers_the_aim_monotonically() {
        // The aim curve: 110 up to the limit, then 16 down per point of clipping, floored at 70.
        assert_eq!(effective_target(0), TARGET_MEAN);
        assert_eq!(effective_target(CLIP_LIMIT_PCT as u8), TARGET_MEAN);
        assert_eq!(effective_target(9), 94);
        assert_eq!(effective_target(10), 78);
        assert_eq!(effective_target(13), TARGET_FLOOR);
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

        // A dark average does not excuse blown highlights: 90 is 20 below the clean aim, but
        // 9% clipping pulls the effective target below the deadband and the loop darkens.
        let mut clean = AutoExposure::new(800, 128);
        assert!(clean.update(90, 0).is_some(), "90 is 20 below the 110 aim");
        let mut blown = AutoExposure::new(800, 128);
        let change = blown
            .update(90, 9)
            .expect("9% clipping must leave the lowered deadband");
        assert!(change.exposure < 800, "{change:?}");
    }

    /// The highlight constraint must not create a false converged point. A frame can sit inside
    /// the deadband around the lowered aim while its bright modules are still clipped; that is
    /// mechanical convergence, not a usable exposure. The effective target is therefore pulled
    /// below the deadband whenever clipping exceeds the limit, without adding a second direction.
    /// Two measured product frames are the regression: `mean=92`, `clip=13%` (old aim 90) and
    /// `mean=93`, `clip=10%` (the intermediate aim 94).
    #[test]
    fn high_clipping_does_not_settle_inside_the_lowered_deadband() {
        let mut ae = AutoExposure::new(EXPOSURE_MAX, 266);
        let change = ae
            .update(92, 13)
            .expect("13% clipping must move the aim outside the false converged band");
        assert_eq!(
            change.exposure, EXPOSURE_MAX,
            "darkening spends the gain before the exposure"
        );
        assert!(
            change.gain < 266,
            "the highlighted frame must get darker: {change:?}"
        );

        let mut ae = AutoExposure::new(EXPOSURE_MAX, 182);
        let change = ae
            .update(93, 10)
            .expect("the product path's 10% clipping frame must also darken");
        assert_eq!(change.exposure, EXPOSURE_MAX, "{change:?}");
        assert!(
            change.gain < 182,
            "the product frame must get darker: {change:?}"
        );
    }

    /// The measured bright-screen failure: gain is already at 1x and the lowered aim's deadband
    /// contains the mean, but 12% of the frame is clipped and rxing cannot read the QR. Clipping
    /// past the limit is a hard constraint: the controller must keep darkening until the highlights
    /// recover or both knobs are spent, even when the mean says "close enough".
    #[test]
    fn high_clipping_darkens_even_inside_the_lowered_deadband() {
        let mut ae = AutoExposure::new(1353, GAIN_MIN);
        let change = ae
            .update(76, 12)
            .expect("the measured 76/12 frame must not false-converge");
        assert_eq!(change.gain, GAIN_MIN, "gain is already at 1x");
        assert!(
            change.exposure < 1353,
            "the only remaining knob must reduce exposure: {change:?}"
        );

        // A dark average does not excuse blown highlights: the hard constraint still darkens,
        // spending gain before exposure just like every other darkening decision.
        let mut ae = AutoExposure::new(800, 400);
        let change = ae
            .update(60, 20)
            .expect("20% clipping must darken even below the lowered aim");
        assert_eq!(change.exposure, 800, "gain still has travel");
        assert!(
            change.gain < 400,
            "the highlighted frame must get darker: {change:?}"
        );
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

        // At or below the clipping limit the ordinary deadband still follows the lowered aim.
        for clip in 0..=CLIP_LIMIT_PCT as u8 {
            let target = effective_target(clip);
            for inside in [
                target.saturating_sub(DEADBAND),
                target,
                target.saturating_add(DEADBAND),
            ] {
                let mut ae = AutoExposure::new(800, 128);
                assert_eq!(
                    ae.update(inside as u8, clip),
                    None,
                    "clip {clip}: mean {inside} is in the {} band",
                    target
                );
            }
        }

        // Past the limit the effective target is pulled below that ordinary band, so even its
        // center and edges must produce a darkening command instead of false convergence.
        for clip in (CLIP_LIMIT_PCT as u8 + 1)..=13 {
            let target = effective_target(clip);
            for inside in [
                target.saturating_sub(DEADBAND),
                target,
                target.saturating_add(DEADBAND),
            ] {
                let mut ae = AutoExposure::new(800, 128);
                let change = ae
                    .update(inside as u8, clip)
                    .expect("high clipping must leave the ordinary deadband");
                assert!(
                    change.exposure < 800,
                    "clip {clip}, mean {inside}: {change:?}"
                );
            }
        }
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

    /// The shared preview/scan overlay is a blit-time copy: drawing the aim frame changes the
    /// panel, never the binarized view the next frame and any plain-view caller work from.
    #[test]
    fn draw_view_at_with_aim_frame_preserves_the_binarized_view() {
        let mut preview = Preview::new(VIEW_WIDTH, VIEW_HEIGHT, 800, 128).expect("a preview");
        preview.frame_mut().fill(255);
        preview.analyze(Sampling::Full).expect("a processed frame");
        let before = *preview.bits();

        let mut panel = Panel::detached();
        preview.draw_view_at_with_aim_frame(&mut panel, 0);
        assert_eq!(preview.bits(), &before);

        let (x0, y0, _, _) = target_corners(VIEW_WIDTH, VIEW_HEIGHT, TARGET_PCT)[0];
        let column = x0 + 8;
        assert_ne!(
            panel.pixel(column as i32, y0 as i32),
            panel.pixel(column as i32, (y0 + 5) as i32),
            "the aim frame must differ from the picture below it"
        );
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
        let report = preview.analyze(Sampling::Full).expect("a processed frame");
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
        let first = preview.analyze(Sampling::Full).expect("a frame");
        let change = first.change.expect("the first frame asks for more light");
        assert!(change.exposure > 800, "{change:?}");
        assert_eq!(change.gain, GAIN_MIN, "brightening spends exposure first");
        assert_eq!(first.settle, SETTLE_FRAMES);
        // The identical frame twice more: measured, drawn, not judged.
        for frame in 0..SETTLE_FRAMES {
            let report = preview.analyze(Sampling::Full).expect("a frame");
            assert_eq!(report.change, None, "settle frame {frame}");
            assert_eq!(report.settle, SETTLE_FRAMES - 1 - frame);
            assert_eq!(report.stats.mean, 20, "the statistics are still taken");
            assert_eq!(
                report.setting, change,
                "and the sensor is left where it was"
            );
        }
        // The third is judged again, on pixels the write actually reached.
        let report = preview.analyze(Sampling::Full).expect("a frame");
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

    // ---- the shutter ------------------------------------------------------------

    /// A scratch directory under the system temp dir, unique per test.
    ///
    /// No `tempfile` crate: this carrier takes no third-party dependency that is not already in
    /// the workspace, and a name built from the process id and the test's own name is unique
    /// enough for a directory that is removed before the test returns.
    fn scratch_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lfx-shutter-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    /// **The ring**: ten presses wrap `0..7, 0, 1`, and asking again without a landed write
    /// answers the same slot. The second half is the whole of "a failed shutter does not advance
    /// the number" as far as the counter is concerned; the failure test below is the same rule
    /// through a write that really failed.
    #[test]
    fn the_shutter_number_wraps_through_eight_slots_and_holds_still_without_a_landed_write() {
        assert_eq!(SHOT_SLOTS, 8);
        let mut ring = ShotRing::new();
        let mut taken = Vec::new();
        for _ in 0..10 {
            taken.push(ring.slot());
            ring.advance();
        }
        assert_eq!(taken, vec![0, 1, 2, 3, 4, 5, 6, 7, 0, 1]);
        // A shutter that failed never calls `advance`, so five questions in a row are one slot.
        let held = ring.slot();
        for _ in 0..5 {
            assert_eq!(ring.slot(), held);
        }
    }

    /// The file name, which is a host script's contract: the directory plus four digits, in ring
    /// order, and no geometry in it — the byte count is on the `shutter:` line instead.
    #[test]
    fn a_shot_path_is_the_directory_and_a_four_digit_slot() {
        let dir = Path::new("/root/lfx-bringup/shots");
        assert_eq!(
            shutter_path(dir, 3),
            PathBuf::from("/root/lfx-bringup/shots/shutter_0003.raw")
        );
        assert_eq!(
            shutter_path(dir, 0),
            PathBuf::from("/root/lfx-bringup/shots/shutter_0000.raw")
        );
        assert_eq!(
            shutter_path(dir, 7),
            PathBuf::from("/root/lfx-bringup/shots/shutter_0007.raw")
        );
        // Every slot of the ring is the same width, zero-padded, and sorts in ring order: a
        // listing of the directory reads 0000..0007.
        let mut names = Vec::new();
        for slot in 0..SHOT_SLOTS {
            let name = shutter_path(dir, slot)
                .file_name()
                .expect("a file name")
                .to_string_lossy()
                .into_owned();
            assert_eq!(name.len(), "shutter_0000.raw".len(), "{name}");
            assert!(name.starts_with("shutter_0"), "{name}");
            assert!(name.ends_with(".raw"), "{name}");
            names.push(name);
        }
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "the names sort in ring order");
    }

    /// The receipt's text: the slot and the verdict, nothing a `--shots` path could widen, and
    /// short enough for the glass's own budget. There is no truncation rule to get wrong because
    /// the path never enters the text.
    #[test]
    fn the_shot_notice_is_the_slot_and_the_verdict() {
        assert_eq!(shot_notice(3, true), "shot 3 ok");
        assert_eq!(shot_notice(3, false), "shot 3 err");
        assert_eq!(shot_notice(0, true), "shot 0 ok");
        assert_eq!(shot_notice(7, false), "shot 7 err");
        // The glass's budget, from the same call `Preview::draw` makes.
        let budget = chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1);
        assert_eq!(budget, 20);
        for slot in 0..SHOT_SLOTS {
            for ok in [true, false] {
                let notice = shot_notice(slot, ok);
                assert!(notice.is_ascii(), "{notice}");
                assert!(
                    notice.len() <= budget,
                    "{notice} is {} characters, past the {budget} the line holds",
                    notice.len()
                );
                assert!(!notice.contains('/'), "{notice} must not carry a path");
            }
        }
        // A slot one past the ring (only reachable by a caller bug) is still just digits, so the
        // worst case is bounded by the four-digit padding.
        assert_eq!(shot_notice(9_999, true), "shot 9999 ok");
        assert!(shot_notice(9_999, false).len() <= budget);
    }

    /// The receipt takes the status line for exactly [`SHOT_NOTICE`] and then gives it back.
    ///
    /// `notice_text` takes the instant to judge at, so this is checked without sleeping: a
    /// second in it is still there, a millisecond past two seconds the exposure line is back.
    #[test]
    fn the_receipt_holds_the_line_for_two_seconds_and_then_the_exposure_returns() {
        assert_eq!(
            SHOT_NOTICE,
            Duration::from_secs(2),
            "the two seconds the operator was told"
        );
        let mut preview = Preview::new(VIEW_WIDTH, VIEW_HEIGHT, 800, 128).expect("a preview");
        assert_eq!(
            preview.notice_text(Instant::now()),
            None,
            "nothing has been shot yet, so the line shows the exposure"
        );
        preview.notice_shot(3, false);
        let now = Instant::now();
        assert_eq!(preview.notice_text(now).as_deref(), Some("shot 3 err"));
        assert_eq!(
            preview.notice_text(now + SHOT_NOTICE / 2).as_deref(),
            Some("shot 3 err"),
            "still inside the window"
        );
        assert_eq!(
            preview.notice_text(now + SHOT_NOTICE),
            None,
            "the window is `now < until`: at two seconds it is over"
        );
        assert_eq!(
            preview.notice_text(now + SHOT_NOTICE + Duration::from_millis(1)),
            None
        );
        // A second shutter replaces the receipt rather than queueing behind it: the newest press
        // is the one the operator is waiting to see acknowledged.
        preview.notice_shot(4, true);
        assert_eq!(
            preview.notice_text(Instant::now()).as_deref(),
            Some("shot 4 ok")
        );
    }

    /// The receipt reaches the glass — the operator-facing half of the requirement — in the status
    /// line's own rows and nowhere else, checked pixel by pixel against a panel drawn by hand with
    /// the same text.
    #[test]
    fn a_receipt_is_drawn_into_the_status_rows_and_the_picture_is_untouched() {
        let mut preview = Preview::new(VIEW_WIDTH, VIEW_HEIGHT, 800, 128).expect("a preview");
        preview.frame_mut().fill(113);
        let report = preview.analyze(Sampling::Full).expect("a frame");

        let mut exposure = Panel::detached();
        preview.draw(&mut exposure, &report);
        preview.notice_shot(3, true);
        let mut receipt = Panel::detached();
        preview.draw(&mut receipt, &report);

        // Above the line, the two screens are the same screen: an acknowledgement never covers
        // the picture the operator is aiming with.
        for y in 0..STATUS_TOP as i32 {
            for x in 0..WIDTH as i32 {
                assert_eq!(
                    receipt.pixel(x, y),
                    exposure.pixel(x, y),
                    "({x}, {y}) is above the status line and must not change"
                );
            }
        }
        // The line's rows hold what `shot 3 ok` drawn by hand would put there...
        let mut expected = Panel::detached();
        expected.draw_text(TEXT_MARGIN, STATUS_TOP as i32, &shot_notice(3, true), 1);
        for y in STATUS_TOP as i32..(STATUS_TOP + STATUS_HEIGHT) as i32 {
            for x in 0..WIDTH as i32 {
                assert_eq!(
                    receipt.pixel(x, y),
                    expected.pixel(x, y),
                    "({x}, {y}) in the status row"
                );
            }
        }
        // ... which is not the exposure line the same frame drew before, and it is drawn (some
        // pixel in those rows is lit).
        assert!(
            (STATUS_TOP as i32..(STATUS_TOP + STATUS_HEIGHT) as i32)
                .any(|y| (0..WIDTH as i32).any(|x| receipt.pixel(x, y) != exposure.pixel(x, y))),
            "the receipt must replace the exposure line, not sit beside it"
        );
        assert!(
            (STATUS_TOP as i32..(STATUS_TOP + STATUS_HEIGHT) as i32)
                .any(|y| (0..WIDTH as i32).any(|x| receipt.pixel(x, y))),
            "the receipt must actually be drawn"
        );
    }

    /// A shutter on a real filesystem: a 2x2 frame of four distinct bytes goes in, comes back byte
    /// for byte at exactly `width * height` long, and the ring moves on.
    #[test]
    fn a_shot_round_trips_through_the_filesystem() {
        let dir = scratch_dir("round-trip");
        let mut shutter = Shutter::new(dir.clone(), 4).expect("a shutter directory");
        // 2x2: four pixels, not a pattern. The point is that no byte is added or dropped — no
        // header, no chroma plane, nothing this carrier invented.
        let plane = [0u8, 17, 128, 255];
        let first = shutter.shoot(&plane);
        assert!(first.landed(), "{}", first.describe());
        assert_eq!(first.slot, 0);
        assert_eq!(first.path, dir.join("shutter_0000.raw"));
        assert_eq!(
            first.outcome.as_ref().ok().copied(),
            Some(4),
            "the receipt counts the bytes it wrote"
        );
        assert_eq!(fs::read(&first.path).expect("the shot"), plane.to_vec());
        assert_eq!(
            fs::metadata(&first.path).expect("a file").len(),
            4,
            "exactly the frame and not one byte more"
        );
        // The receipt's line is the only thing a host has after the run: the full path and the
        // real byte count, pinned.
        assert_eq!(
            first.describe(),
            format!("shutter: 0 -> {} (4 B)", first.path.display())
        );
        // A landed write advances, so the next press writes the next slot...
        assert_eq!(shutter.ring().slot(), 1);
        let second = shutter.shoot(&[1u8, 2, 3, 4]);
        assert!(second.landed(), "{}", second.describe());
        assert_eq!(second.slot, 1);
        assert_eq!(second.path, dir.join("shutter_0001.raw"));
        // ... and leaves the previous shot alone.
        assert_eq!(
            fs::read(&first.path).expect("the first shot"),
            plane.to_vec()
        );
        // No temporary file survives a landed shot: the directory holds slots and nothing else.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .expect("a readable scratch directory")
            .map(|entry| entry.expect("a directory entry").file_name())
            .filter(|name| name.to_string_lossy().ends_with(SHOT_TEMP_SUFFIX))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        // A frame that is not the size the shutter was built for is refused, and refused without
        // advancing: a geometry change mid-run is a bug that must not spend a slot.
        let wrong = shutter.shoot(&[0u8; 3]);
        assert!(!wrong.landed(), "{}", wrong.describe());
        assert_eq!(wrong.slot, 2);
        assert_eq!(shutter.ring().slot(), 2);
        fs::remove_dir_all(&dir).expect("the scratch directory is ours to remove");
    }

    /// The sizes that matter, once: a shutter of the **default 1920x1080 capture** writes exactly
    /// 2,073,600 B and the receipt says so. The 2x2 round trip above proves the bytes are the
    /// frame's; this proves the number a host's `ffmpeg -f rawvideo -pix_fmt gray -s 1920x1080`
    /// depends on, and that the receipt and the notice agree about the press.
    #[test]
    fn a_shot_of_the_default_capture_is_exactly_the_y_plane() {
        let dir = scratch_dir("full-frame");
        let (width, height) = (
            crate::camera::DEFAULT_WIDTH as usize,
            crate::camera::DEFAULT_HEIGHT as usize,
        );
        let mut preview = Preview::new(width, height, 800, 128).expect("the default capture");
        // Structure, not a fill: a byte-order or offset mistake would show up mid-frame.
        for (index, byte) in preview.frame_mut().iter_mut().enumerate() {
            *byte = (index % 251) as u8;
        }
        let plane = preview.frame().to_vec();
        let mut shutter = Shutter::new(dir.clone(), plane.len()).expect("a shutter directory");
        let receipt = shutter.shoot(preview.frame());
        assert!(receipt.landed(), "{}", receipt.describe());
        assert_eq!(
            receipt.describe(),
            format!(
                "shutter: 0 -> {} (2073600 B)",
                shutter_path(&dir, 0).display()
            )
        );
        assert_eq!(
            fs::metadata(&receipt.path).expect("a file").len(),
            2_073_600,
            "the Y plane of a 1920x1080 frame"
        );
        assert_eq!(
            fs::read(&receipt.path).expect("the shot"),
            plane,
            "every byte of the plane, in order, and nothing else"
        );
        // What the operator sees for this press.
        preview.notice_shot(receipt.slot, receipt.landed());
        assert_eq!(
            preview.notice_text(Instant::now()).as_deref(),
            Some("shot 0 ok")
        );
        fs::remove_dir_all(&dir).expect("the scratch directory is ours to remove");
    }

    /// **A failed shutter is visible and costs nothing.** The one behaviour the operator must
    /// never get is a receipt for a frame that was not written, so a failure (a) does not advance
    /// the slot, (b) does not destroy or truncate what that slot held, and (c) comes back as an
    /// error the caller draws and prints.
    #[test]
    fn a_failed_shot_keeps_its_slot_and_the_file_that_was_there() {
        let dir = scratch_dir("failure");
        fs::create_dir_all(&dir).expect("the scratch directory");
        let slot_path = shutter_path(&dir, 0);
        // What a previous run left in slot 0.
        let previous = [7u8, 8, 9];
        fs::write(&slot_path, previous).expect("the previous shot");
        let mut shutter = Shutter::new(dir.clone(), previous.len()).expect("a shutter directory");

        // Make slot 0 impossible to write without touching permissions (a test that runs as root
        // cannot rely on those): a *directory* sits where the shutter's temporary file goes, so
        // `File::create` fails with EISDIR.
        let blocked = shot_temp_path(&slot_path);
        fs::create_dir_all(&blocked).expect("an obstacle in the way of the write");
        let failed = shutter.shoot(&[1u8, 2, 3]);
        assert!(!failed.landed(), "{}", failed.describe());
        assert_eq!(failed.slot, 0, "a failed shutter does not advance the ring");
        assert_eq!(shutter.ring().slot(), 0, "so the next press retries slot 0");
        assert!(
            failed.describe().starts_with("shutter: 0 failed: "),
            "the failure line names the slot and the reason: {}",
            failed.describe()
        );
        assert_eq!(failed.path, slot_path, "and the slot it was aiming at");
        // The good shot is still there, byte for byte: this is what the temporary-name write
        // buys, and why the ring must not advance over a failure.
        assert_eq!(
            fs::read(&slot_path).expect("the previous shot"),
            previous.to_vec(),
            "a failed shutter must not truncate the shot the slot already held"
        );

        // With the obstacle gone, the same press lands — in the same slot, which is what "the
        // number did not advance" means for an operator who just presses again.
        fs::remove_dir_all(&blocked).expect("the obstacle");
        let retried = shutter.shoot(&[4u8, 5, 6]);
        assert!(retried.landed(), "{}", retried.describe());
        assert_eq!(retried.slot, 0, "the retry is the same slot");
        assert_eq!(
            fs::read(&slot_path).expect("the retry"),
            vec![4u8, 5, 6],
            "and the slot now holds the frame that landed"
        );
        assert_eq!(shutter.ring().slot(), 1, "only now has the ring moved on");
        fs::remove_dir_all(&dir).expect("the scratch directory is ours to remove");
    }

    /// The default directory is the bring-up tree on the rootfs, and the reason is the board's
    /// `/tmp`: a 16 MiB tmpfs leaves 188 KB once the ring is in it.
    #[test]
    fn the_default_shot_directory_does_not_fit_in_the_boards_tmp() {
        assert_eq!(DEFAULT_SHOTS_DIR, "/root/lfx-bringup/shots");
        let ring_bytes = SHOT_SLOTS
            * crate::camera::DEFAULT_WIDTH as usize
            * crate::camera::DEFAULT_HEIGHT as usize;
        assert_eq!(ring_bytes, 16_588_800, "8 x 2073600 B");
        let tmpfs = 16 * 1024 * 1024;
        assert_eq!(
            tmpfs - ring_bytes,
            188_416,
            "a 16 MiB tmpfs would hold the ring and 184 KiB of nothing else"
        );
        assert!(
            ring_bytes * 100 / tmpfs > 95,
            "the ring alone is 98 % of /tmp, which is why it is not written there"
        );
    }
}
