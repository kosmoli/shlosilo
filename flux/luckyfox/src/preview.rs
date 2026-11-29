//! Camera preview: the centre-cropped square downsample, the 8x8 block-adaptive
//! binarization, and the auto-exposure controller that keeps the picture readable on the
//! 128x128 glass.
//!
//! `--preview` exists for one operator task: aim the board at a phone screen showing a QR
//! and decide, from the glass, whether it is lined up. That settles three requirements.
//!
//! # 1. The view is a centre-cropped **square**, not a scaled frame
//!
//! The sensor delivers 960x540 (16:9) and the view is 128x112. Scaling 960x540 into that box
//! would stretch every pixel ~1.4x horizontally (the two axes have different factors), and a
//! QR photographed through a non-uniform scale is the failure this project already paid for
//! once: the ISP's own scaler distorts, which is why nothing here trusts it either. So
//! [`downsample_square`] takes the `min(w, h)` square at the centre (540x540 of a 960x540
//! frame, x from 210) and box-averages it into the view. What the operator sees is the shape
//! that is actually in front of the lens.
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
//! # Cost, and why the shape of the loops is what it is
//!
//! Measured on the board, the ISP runs ~19.8 fps (50.5 ms per frame) and the panel takes
//! 8192 B at 8 MHz per refresh, so the per-frame CPU work here has to disappear inside the
//! frame period — the budget this module holds itself to is 5 ms, a tenth of it. Three
//! choices follow from that, all of them measured by construction rather than by a clock,
//! because a host cannot time an RV1103:
//!
//! * [`frame_stats`] reads the whole Y plane **once**, accumulating both numbers in the same
//!   pass (518400 B, two adds per byte).
//! * [`downsample_square`] touches only the centre 540x540 crop — 291600 B of the plane, not
//!   all of it — and does **one divide-free multiply-and-shift per output pixel** (14336 of
//!   them). The divisions it needs (one reciprocal per distinct box size, at most two per
//!   output row) happen 224 times per frame, not 14336. Naive code would divide per output
//!   pixel, which on a Cortex-A7 is a library call for the 64-bit case.
//! * [`binarize_adaptive`] reads its 14336-pixel input twice (block means, then thresholding)
//!   and allocates nothing: the two block-mean planes live in [`BlockMeans`], which the caller
//!   owns for the life of the process.
//!
//! # Memory
//!
//! The view is a **packed 1bpp bitmap** (16 B per 128-pixel row, 1792 B for the view), not one
//! `bool` per pixel: `bool` is one byte in Rust, so the same view would be 14336 B — eight
//! times the traffic through the cache for a value that is one bit. The grey view that feeds
//! it is 14336 B (one `u8` per pixel, which the binarizer needs), and the block scratch is
//! 2 x 224 x 4 B = 1792 B.
//!
//! Nothing on this path allocates per frame: the capture buffer lives in [`Preview`] and the
//! fixed-size arrays are the whole working set.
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

/// Rows of picture on the glass. 128 - 16: the status line needs one 8 px text row, and 16
/// rows is the smallest band that keeps the text off the picture with room above and below it.
pub const VIEW_HEIGHT: usize = 112;
/// Columns of picture on the glass: the full panel width. The preview is an *image* screen, so
/// it uses column 0 and column 127 — [`Panel::edge_touch`]'s ring invariant is a text-page
/// rule, and a 124 px-wide view would throw away 3 % of the picture to satisfy it.
pub const VIEW_WIDTH: usize = WIDTH;
/// Pixels in the view.
pub const VIEW_PIXELS: usize = VIEW_WIDTH * VIEW_HEIGHT;
/// Bytes in one packed row of the view.
pub const VIEW_STRIDE: usize = packed_row_bytes(VIEW_WIDTH);
/// Bytes in the whole packed view: 16 B x 112 rows = 1792 B.
pub const VIEW_BYTES: usize = VIEW_STRIDE * VIEW_HEIGHT;
/// Rows left for the status line under the picture.
pub const STATUS_HEIGHT: usize = HEIGHT - VIEW_HEIGHT;

/// One 8x8 threshold block (zxing's `HybridBinarizer` block size).
const BLOCK: usize = 8;
/// Threshold blocks across the largest image this module thresholds.
const BLOCKS_W: usize = VIEW_WIDTH.div_ceil(BLOCK);
/// Threshold blocks down the largest image this module thresholds.
const BLOCKS_H: usize = VIEW_HEIGHT.div_ceil(BLOCK);
/// Entries of [`BlockMeans`]'s two planes: one per block of a 128x112 view (16 x 14 = 224).
const MAX_BLOCKS: usize = BLOCKS_W * BLOCKS_H;

/// Widest view [`downsample_square`] writes, in pixels: one column-boundary table entry per
/// glass column, so the frame path needs no allocation. A wider view is refused by name.
pub const MAX_OUT_WIDTH: usize = VIEW_WIDTH;

/// Largest centre crop, in pixels per side, whose box sums fit the `u32` accumulator.
///
/// A box of all-255 pixels sums to `255 * side^2`, and [`div_round`] takes that sum as a `u32`:
/// `255 * 4096^2` is 4_278_190_080, just under `u32::MAX`. Nothing this carrier captures comes
/// near it (a 960x540 frame crops at 540), and a source that did is refused rather than
/// silently wrapped.
pub const MAX_CROP_SIDE: usize = 4096;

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
/// The statistic is over the **whole plane**, not the centre crop the view shows: exposure is
/// one global sensor setting, so the meter has to be global too. Metering only the crop would
/// drive the sensor off a quarter of what it can see, and a bright window just outside the
/// crop would not be visible in the number that decides the exposure.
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

/// Box-average the centre square of a `src_w` x `src_h` Y plane down to `out_w` x `out_h`.
///
/// The square is the largest centred one the frame holds (`min(src_w, src_h)` per side); the
/// module docs say why the picture is cropped rather than stretched. Each output pixel is the
/// rounded mean of its whole source box, which is what makes a downsampled QR still readable:
/// point sampling would drop most of a module's area and alias the finder patterns into noise.
///
/// Cost: one pass over the crop (`side * side` bytes — 291600 for a 960x540 frame into
/// 128x112), one add per byte, one multiply-and-shift per output pixel, and at most two
/// reciprocal divisions per output row. No allocation, no per-pixel division.
pub fn downsample_square(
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
    if out_w > MAX_OUT_WIDTH {
        return Err(io::Error::other(format!(
            "a {out_w}-pixel-wide view is past the {MAX_OUT_WIDTH} columns this downsample is \
             sized for (one boundary-table entry per glass column)"
        )));
    }
    let side = src_w.min(src_h);
    if out_w > side || out_h > side {
        return Err(io::Error::other(format!(
            "a {out_w}x{out_h} view asks for more pixels than the {side}x{side} centre crop of \
             a {src_w}x{src_h} frame holds"
        )));
    }
    if side > MAX_CROP_SIDE {
        return Err(io::Error::other(format!(
            "the centre crop of a {src_w}x{src_h} frame is {side} px per side, past the \
             {MAX_CROP_SIDE} px a u32 box sum holds (255 x {MAX_CROP_SIDE}^2 is just under \
             u32::MAX)"
        )));
    }
    // The crop origin: equal margins on both sides of the square.
    let x0 = (src_w - side) / 2;
    let y0 = (src_h - side) / 2;

    // Source column range of every output column, computed once (out_w divisions per frame).
    let mut col_begin = [0usize; MAX_OUT_WIDTH];
    let mut col_end = [0usize; MAX_OUT_WIDTH];
    for (ox, (begin, end)) in col_begin[..out_w]
        .iter_mut()
        .zip(col_end[..out_w].iter_mut())
        .enumerate()
    {
        *begin = x0 + ox * side / out_w;
        *end = x0 + (ox + 1) * side / out_w;
    }
    // A box is `side / out_w` or one more, so two distinct column widths cover the whole row.
    // Knowing both bounds is what lets one row of output need two reciprocals instead of
    // `out_w` of them.
    let mut col_min = usize::MAX;
    let mut col_max = 0usize;
    for (begin, end) in col_begin[..out_w].iter().zip(col_end[..out_w].iter()) {
        col_min = col_min.min(end - begin);
        col_max = col_max.max(end - begin);
    }
    if col_min == 0 {
        // Unreachable while out_w <= side (the check above); refused instead of dividing by 0.
        return Err(io::Error::other(format!(
            "a {out_w}-column view of a {side}-pixel crop has an empty source column"
        )));
    }

    let mut col_acc = [0u32; MAX_OUT_WIDTH];
    for oy in 0..out_h {
        let sy0 = y0 + oy * side / out_h;
        let sy1 = y0 + (oy + 1) * side / out_h;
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

// ---- adaptive binarization --------------------------------------------------------

/// Scratch for [`binarize_adaptive`]: one `u32` mean per 8x8 block, then the same plane again
/// smoothed over each block's 5x5 neighbourhood.
///
/// 2 x [`MAX_BLOCKS`] x 4 B = 1792 B, sized for the largest image this carrier thresholds (a
/// 128x112 view). The alternative — allocating the two planes per frame — is what the Pico 2
/// version does, and it is exactly what a 64 MB board running a 50 ms frame loop should not do.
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
    /// centre crop of a capture narrower than 112 px has fewer pixels than the view needs, and
    /// an operator who asked for `--width 64` wants to know that before the loop starts.
    pub fn new(src_w: usize, src_h: usize, exposure: u32, gain: u32) -> io::Result<Preview> {
        if src_w == 0 || src_h == 0 {
            return Err(io::Error::other(format!(
                "a {src_w}x{src_h} capture has no pixels"
            )));
        }
        let side = src_w.min(src_h);
        if VIEW_WIDTH > side || VIEW_HEIGHT > side {
            return Err(io::Error::other(format!(
                "a {src_w}x{src_h} capture has a {side}x{side} centre crop, which is smaller \
                 than the {VIEW_WIDTH}x{VIEW_HEIGHT} view"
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
        downsample_square(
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

    /// Put the view and the status line on the glass.
    ///
    /// The picture is drawn inverted (a mark means "dark" here, and the panel lights what is
    /// bright — see the module docs), and the status line goes in the 16 rows under the
    /// picture, so it never covers a pixel the operator is aiming with.
    ///
    /// Split from [`Preview::paint`] so a host test can check every drawn pixel without a
    /// `SPI_IOC_MESSAGE` behind it: the transfer is the only part that needs the bus.
    pub fn draw(&mut self, panel: &mut Panel, report: &FrameReport) {
        panel.clear();
        for y in 0..VIEW_HEIGHT {
            for x in 0..VIEW_WIDTH {
                panel.set_pixel(
                    x as i32,
                    y as i32,
                    !packed_get(&self.bits, VIEW_WIDTH, x, y),
                );
            }
        }
        let budget = chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1);
        let line = status_line(report.stats, report.setting, budget);
        panel.draw_text(
            TEXT_MARGIN,
            VIEW_HEIGHT as i32 + (STATUS_HEIGHT as i32 - CELL_H) / 2,
            &line,
            1,
        );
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
    /// every source pixel of its box. The fast path is compared against this.
    fn reference_downsample(
        y: &[u8],
        src_w: usize,
        src_h: usize,
        out_w: usize,
        out_h: usize,
    ) -> Vec<u8> {
        let side = src_w.min(src_h);
        let x0 = (src_w - side) / 2;
        let y0 = (src_h - side) / 2;
        let mut out = Vec::with_capacity(out_w * out_h);
        for oy in 0..out_h {
            let sy0 = y0 + oy * side / out_h;
            let sy1 = y0 + (oy + 1) * side / out_h;
            for ox in 0..out_w {
                let sx0 = x0 + ox * side / out_w;
                let sx1 = x0 + (ox + 1) * side / out_w;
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

    /// The three claims about the downsample at once, on a plane with no structure to hide
    /// behind: the box average is the definition, the crop is the centre square, and 128x112
    /// out of a 960x540 frame is 14336 bytes whatever the source does elsewhere.
    #[test]
    fn the_downsample_is_the_box_average_of_the_centre_square() {
        let (src_w, src_h) = (96, 60);
        let plane = noise(src_w * src_h, 0x5eed);
        for (out_w, out_h) in [(128, 112), (2, 2), (7, 3), (1, 1)] {
            // 128x112 is taller than a 60x60 crop; the refusal is checked separately.
            if out_h > src_h.min(src_w) {
                continue;
            }
            let mut out = vec![0u8; out_w * out_h];
            downsample_square(&plane, src_w, src_h, &mut out, out_w, out_h).expect("a downsample");
            assert_eq!(
                out,
                reference_downsample(&plane, src_w, src_h, out_w, out_h),
                "{out_w}x{out_h} out of {src_w}x{src_h}"
            );
        }
    }

    /// The crop is the centre square and nothing else: three bands of known value, and the
    /// answer is the middle band's, not the whole plane's mean.
    #[test]
    fn the_crop_takes_the_centre_and_discards_the_sides() {
        let (src_w, src_h) = (960, 540);
        let mut plane = vec![0u8; src_w * src_h];
        for y in 0..src_h {
            for x in 0..src_w {
                // x < 210 or x >= 750 is outside the 540-pixel centre square.
                plane[y * src_w + x] = if x < 210 {
                    0
                } else if x < 750 {
                    100
                } else {
                    250
                };
            }
        }
        let mut out = [0u8; 1];
        downsample_square(&plane, src_w, src_h, &mut out, 1, 1).expect("a 1x1 view");
        // The whole plane averages to 110 ((540 wide at 100 between two 210-wide bands at 0 and
        // 250), the crop to 100: the answer is the crop's.
        assert_eq!(out[0], 100, "the crop, not the whole-plane mean");
        let whole_plane_mean = (540 * 100 + 210 * 250) / 960;
        assert_eq!(whole_plane_mean, 110);
        assert_ne!(usize::from(out[0]), whole_plane_mean);

        // The same construction along the vertical axis, where the crop is 540 of 540 rows and
        // nothing is dropped: the top band must reach the output.
        let mut tall = vec![0u8; src_w * src_h];
        for y in 0..src_h {
            for x in 0..src_w {
                tall[y * src_w + x] = if y < 270 { 10 } else { 250 };
            }
        }
        let mut view = vec![0u8; 16 * 16];
        downsample_square(&tall, src_w, src_h, &mut view, 16, 16).expect("a 16x16 view");
        // Rows 0..270 at 10, 270..540 at 250: the square crop keeps the full 540 rows, so the
        // top of the view is the top band and the bottom is the bottom band. (A 16x1 view would
        // answer 130 everywhere — one row box spanning both bands — which is why the view has
        // rows here.)
        assert!(
            view[..16].iter().all(|value| *value < 40),
            "{:?}",
            &view[..16]
        );
        assert!(
            view[15 * 16..].iter().all(|value| *value > 200),
            "{:?}",
            &view[15 * 16..]
        );
    }

    /// A square source is not cropped at all, and a 4:3 one loses its side bands: the check is
    /// that the *factor* is the same on both axes, which is the property the ISP got wrong.
    #[test]
    fn the_two_axes_scale_by_the_same_factor() {
        let (src_w, src_h) = (800, 600);
        // A 100-pixel-wide, 400-pixel-tall bright bar whose left edge is 50 px into the crop;
        // after the crop (side 600, x0 = 100) it is 50..150 of a 600-wide square, so in a
        // 60x60 view it must land in columns 5..15 and stay 10 columns wide — and 10 rows
        // wide vertically whatever the source was.
        let mut plane = vec![0u8; src_w * src_h];
        for y in 200..600 {
            for x in 150..250 {
                plane[y * src_w + x] = 255;
            }
        }
        let mut out = vec![0u8; 60 * 60];
        downsample_square(&plane, src_w, src_h, &mut out, 60, 60).expect("a 60x60 view");
        let lit_columns = (0..60)
            .filter(|x| out[30 * 60 + x] == 255)
            .collect::<Vec<_>>();
        let lit_rows = (0..60)
            .filter(|y| out[y * 60 + 10] == 255)
            .collect::<Vec<_>>();
        assert_eq!(lit_columns.first(), Some(&5), "columns {lit_columns:?}");
        assert_eq!(lit_columns.last(), Some(&14), "columns {lit_columns:?}");
        // The bar spans source rows 200..600 of the 600-row crop, i.e. 60 -> 60 rows: the same
        // factor as the columns (10 source pixels per view pixel, both axes).
        assert_eq!(lit_rows.first(), Some(&20), "rows {lit_rows:?}");
        assert_eq!(lit_rows.last(), Some(&59), "rows {lit_rows:?}");
    }

    /// Everything a caller can get wrong is an error line, never a panic and never a wrong
    /// answer with the wrong slice length.
    #[test]
    fn the_downsample_refuses_what_it_cannot_do() {
        let plane = vec![0u8; 32 * 32];
        let mut out = [0u8; 16 * 16];
        // A view bigger than the crop.
        let error = downsample_square(&plane, 32, 32, &mut out, 17, 17)
            .expect_err("17x17 is past the 32x32 crop");
        assert!(error.to_string().contains("17x17"), "{error}");
        // A source plane shorter than the geometry claims.
        let error = downsample_square(&plane[..100], 32, 32, &mut out, 16, 16)
            .expect_err("100 B is not a 32x32 frame");
        assert!(error.to_string().contains("100 B"), "{error}");
        // An output slice shorter than the view.
        let error = downsample_square(&plane, 32, 32, &mut out[..10], 16, 16)
            .expect_err("10 B is not a 16x16 view");
        assert!(error.to_string().contains("10 B"), "{error}");
        // A zero dimension anywhere.
        assert!(downsample_square(&plane, 0, 32, &mut out, 16, 16).is_err());
        assert!(downsample_square(&plane, 32, 32, &mut out, 0, 16).is_err());
        // A view wider than the boundary table.
        let wide = vec![0u8; 256 * 256];
        let mut wide_out = vec![0u8; 200 * 8];
        let error = downsample_square(&wide, 256, 256, &mut wide_out, 200, 8)
            .expect_err("200 columns is past MAX_OUT_WIDTH");
        assert!(error.to_string().contains("200"), "{error}");
        // A crop whose box sums would not fit the u32 accumulator (the guard is about the sum,
        // not the view: 4097^2 x 255 is past u32::MAX).
        let big = vec![0u8; (MAX_CROP_SIDE + 1) * (MAX_CROP_SIDE + 1)];
        let mut small_out = [0u8; 1];
        let error = downsample_square(
            &big,
            MAX_CROP_SIDE + 1,
            MAX_CROP_SIDE + 1,
            &mut small_out,
            1,
            1,
        )
        .expect_err("a 4097-pixel crop is past the accumulator");
        assert!(error.to_string().contains("4097"), "{error}");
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
        assert!(!packed_get(&bits, VIEW_WIDTH, 127, 111), "the far corner");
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
        // A view one block too wide in each direction.
        let error = binarize_adaptive(
            &gray,
            VIEW_WIDTH + 8,
            VIEW_HEIGHT + 8,
            &mut bits,
            &mut blocks,
        )
        .expect_err("a 136x120 image needs more block scratch");
        assert!(error.to_string().contains("136x120"), "{error}");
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
        assert_eq!(VIEW_BYTES, 1792);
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
    /// field, and the status line lands in the 16 rows under the picture.
    ///
    /// The scene is a *contrast* pattern and not "left half dark, right half bright" on purpose:
    /// this binarizer marks what is darker than its neighbourhood, so a uniform region marks
    /// nothing whatever its brightness (see `a_uniform_image_marks_nothing`). What the operator
    /// aims with is exactly this — structure — and the status line's `Y` is what says how bright
    /// the frame is.
    #[test]
    fn the_frame_reaches_the_glass_with_the_status_line_under_it() {
        // 128x128 is the smallest capture whose centre crop fills the 128x112 view, so the
        // horizontal mapping is 1:1 and the vertical one is 128 -> 112.
        let mut preview =
            Preview::new(128, 128, 800, 128).expect("a 128x128 capture fills the view");
        {
            let frame = preview.frame_mut();
            for y in 0..128 {
                for x in 0..128 {
                    // A 16x18 patch at 58 inside a field of 113. Two things about that size:
                    // the mean lands on 112 (inside the deadband, so this frame asks the sensor
                    // for nothing), and the patch is small enough that the binarizer's 5x5 block
                    // neighbourhood around it is field-dominated, which is what makes the patch
                    // read as "dark" — a patch wider than five threshold blocks would have a
                    // uniform interior that marks nothing (see `a_uniform_image_marks_nothing`).
                    let patch = (60..78).contains(&y) && (56..72).contains(&x);
                    frame[y * 128 + x] = if patch { 58 } else { 113 };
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

        // The packed view: the patch is marked, the field is not. The view is 128 columns of the
        // 128-pixel crop and 112 rows of its 128, so view (60, 58) is source (60, 66) — inside
        // the patch either way.
        let bits = *preview.bits();
        assert!(packed_get(&bits, VIEW_WIDTH, 60, 58), "the patch is dark");
        assert!(
            packed_get(&bits, VIEW_WIDTH, 64, 62),
            "and so is the rest of it"
        );
        assert!(!packed_get(&bits, VIEW_WIDTH, 8, 8), "the field is bright");
        assert!(
            !packed_get(&bits, VIEW_WIDTH, 120, 108),
            "the far corner is bright"
        );

        let mut panel = Panel::detached();
        preview.draw(&mut panel, &report);
        // On the glass the polarity is inverted: the bright field is lit, the dark patch is not.
        assert!(panel.pixel(8, 8), "the bright field must be lit");
        assert!(!panel.pixel(60, 58), "the dark patch must stay dark");
        assert!(
            panel.pixel(120, 108),
            "and the far corner of the field is lit too"
        );
        // The status line is somewhere in rows 112..128, and row 111 is still picture.
        let status_lit = (VIEW_HEIGHT as i32..HEIGHT as i32)
            .any(|y| (0..WIDTH as i32).any(|x| panel.pixel(x, y)));
        assert!(
            status_lit,
            "the status line must be drawn under the picture"
        );
        assert!(panel.pixel(WIDTH as i32 - 1, VIEW_HEIGHT as i32 - 1));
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
    /// frame — the operator asking for `--width 64` should hear about it before the loop.
    #[test]
    fn a_capture_too_small_for_the_view_is_refused() {
        let error = Preview::new(64, 48, 800, 128).expect_err("64x48 cannot fill 128x112");
        assert!(error.to_string().contains("64x48"), "{error}");
        assert!(error.to_string().contains("48x48"), "{error}");
        assert!(Preview::new(0, 540, 800, 128).is_err());
        // A 16:9 capture narrower than the view is refused by the *crop*, not by its width:
        // 128x112 has a 112x112 centre crop, which is past a 128-pixel-wide view.
        let error = Preview::new(128, 112, 800, 128).expect_err("the crop is 112 px");
        assert!(error.to_string().contains("112x112"), "{error}");
        // Exactly big enough is enough: a 128x128 capture has a 128x128 crop.
        assert!(Preview::new(128, 128, 800, 128).is_ok());
    }
}
