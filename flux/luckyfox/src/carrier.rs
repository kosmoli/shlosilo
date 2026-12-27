//! [`LuckyFoxCarrier`]: this board's own I/O behind the shell's carrier seam.
//!
//! `shlosilo_flux_shell::Carrier` is the whole contract — pixels out, keys in, transport in,
//! fresh request entropy in, artifact out — and this file is the only place the two meet.
//! What is *not* here is the point of the seam: no review text is chosen, no page is broken, no
//! request is parsed, no artifact is framed. Those are forms' and the shell's
//! (`flux/shell/src/surface.rs`).
//!
//! # What this carrier owns
//!
//! * **Pixels.** The rows of a page are produced by [`crate::layout`] and painted here; the
//!   geometry (a 2x title row, 1x body rows, `n/m` on the footer row) is this carrier's
//!   because the glass is.
//! * **Keys.** K1 = Prev, K2 = Next, both within 80 ms = Confirm, K1 held 700 ms = Cancel
//!   (see [`Carrier::action`]).
//! * **Transport.** Two of them, behind [`Transport`]: `--in` reads a file of `ur:` frames
//!   ([`crate::request::RequestSource`]) and `--scan` reads them off the camera in front of the
//!   operator ([`BoardScan`]). Both end in [`crate::scan::assemble`], over pools allocated
//!   per scan, so the two transports can never disagree about which frames form one message or
//!   which words a failure gets.
//! * **Entropy.** [`crate::entropy::HwrngEntropySource`] reads `/dev/hwrng` on board builds and
//!   `/dev/urandom` on host builds. The carrier owns the reusable handle, while every randomized
//!   request gets a fresh read; deterministic legs never call it and board builds never fall back.
//! * **Its own memory.** The seven spans the shell borrows are [`crate::memory::ShellMemory`],
//!   owned next to the carrier (the borrow rule of `run_once` is why it cannot be *inside*
//!   it). The last of them, the key-image retention pool, is what carries a pairing leg's
//!   records into the signing leg of the same session (design 2026-11-30 §2 I2).
//!
//! # Three platforms, one flow
//!
//! [`Platform::Board`] paints the glass and reads the two keys. [`Platform::Dump`] prints the
//! rows the glass would get — same [`crate::layout::compose`], no panel, no keys — and pages
//! forward until the last page, so a review can be compared against another carrier on the
//! same fixture with no hardware in the loop. The dump is not a second renderer: it is the
//! same rows, written to stdout instead of painted.
//!
//! [`Platform::DumpFrames`] is the outbound mirror image: it walks the same review, confirms
//! it (auto-confirm, because its subject is the artifact, not the pages), signs, and prints
//! the artifact's UR frames one per line — no panel opens, no key is read. That is what makes
//! the frame stream comparable against another carrier on the same request and the same seed.
//!
//! # The outbound leg (M3a)
//!
//! [`Carrier::emit`] still says what arrived (type, byte count, digest of the payload), and
//! then hands the artifact over: [`crate::carousel::Carousel`] has forms frame it into a UR
//! frame set. Legacy/diagnostic frames use 1 px/module; product UR frames use the selected
//! frozen density tier. Each frame stays on the glass for its dwell (`--dwell-ms` on legacy
//! paths, the selected S1/S2/S3 speed on product UR), the set repeats `cycles` times (0 =
//! until the applicable exit gesture). One line per frame says exactly what went to the
//! glass, **including the QR version and module count the frame landed on**: legibility on
//! this panel is not monotonic in version (measured: v20 reads, v22 does not, v24/v25 read
//! again), so that number must be in the log rather than hidden behind "a QR was drawn".
//!
//! # The inbound leg (M3b)
//!
//! `--review --scan` turns the board into a scanner. [`BoardScan`] is the hardware half of
//! [`crate::scan::Frames`]: one capture ([`Camera::capture_y`]), one auto-exposure decision (the
//! same controller `--preview` runs, over the same sensor controls), a nonblocking poll/submit of
//! the asynchronous decode worker, and one page on the glass at most every 100 ms. The worker
//! owns rxing and permits at most one decode in flight; the carrier never waits for a decode, so
//! decoding never blocks painting or key polling.
//!
//! The diagnostic scan page is fixed text and the assembler's frame count, and that is a rule
//! rather than a layout:
//!
//! ```text
//! SCAN REQUEST          the prompt row, always
//! FRAMES 3/23            reconstructed source fragments / declared source fragments
//! HOME: CANCEL          the one gesture this page has
//! ```
//!
//! Before a usable header arrives the count is just `FRAMES 3`; a single-frame message reports
//! `FRAMES 1/1`. The numerator is the decoder's solved-fragment count, so it reaches the total
//! exactly when assembly completes. Redundant fountain equations may make the diagnostic
//! `DECODED` count larger, but they never push the progress numerator past the total. Nothing
//! decoded ever reaches this page — no QR text, no UR type name, no payload byte, no error code —
//! because a QR the camera happens to be pointed at carries whatever its author chose, and the
//! glass is not a place to draw another party's characters (the same red line
//! `forms::failure_text` draws).
//!
//! Product scanning keeps the same live view and carries the same measured aim frame as
//! `--preview`, but uses the fixed six-row composer documented at [`product_scan_lines`]: prompt,
//! context, FRAMES, DECODED/DUP, actual-session liveness and footer. Its non-count words come only
//! from forms' fixed vocabulary. A session that fails replaces the running block with those fixed
//! words and keeps them: the words are the reason the operator is looking at a dead screen, so no
//! later frame may paint a count over them ([`ScanPage::failure`] is sticky for exactly that
//! reason).
//!
//! Every capture leaves one line on stderr, because the board has no console and the glass
//! cannot say why a scan is not finishing. This is a placeholder schema, not device output:
//!
//! ```text
//! scan <n>: t=<t_ms> <decode_ms|-> ms qr=<ok|none|skip> src=<frame|-> accepted=<n> solved=<n> duplicate=<n> ignored=<n> seen=<n> total=<n|->
//! ```
//!
//! `t` is the session's elapsed time in milliseconds and `n` is the capture ordinal. `decode_ms`
//! is the last completed full decode-path time (downsample when used plus rxing) observed by this
//! turn, and `src` is the source capture ordinal for that completion. Both are `-` when no decode
//! completed this turn; because the worker is asynchronous, a completion may belong to an earlier
//! capture. `qr` says whether that completion read a symbol, and the remaining fields say where
//! the session stands. It is the only place those numbers survive the run.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(test)]
use shlosilo_flux_shell::flow::ReviewLayout;
use shlosilo_flux_shell::qr_controls::AdjustMode;
use shlosilo_flux_shell::{
    Action, Carrier, OutPiece, Page, Request, ShellError, CALLDATA_CONFIRM_LABEL,
    CALLDATA_CONFIRM_TITLE,
};
use zeroize::Zeroizing;

use crate::camera::{Camera, SensorControls};
use crate::carousel::{Carousel, CarouselError};
use crate::decode_worker::{DecodeWorker, WorkerStopped};
use crate::dry_run::ScriptedScan;
use crate::entropy::HwrngEntropySource;
use crate::keys::{Input, KeyEdge, KeyId, Keys, CANCEL_HOLD_MS};
use crate::layout::{self, Composed, BODY_SCALE};
#[cfg(test)]
use crate::layout::{review_row_cost, REVIEW_BODY_ROWS};
use crate::panel::{Panel, CELL_H, TEXT_MARGIN, WIDTH};
use crate::preview::{self, ExposureControl, Preview};
use crate::product::{
    handle_text, request_type_allowed, ProductInput, ProductPage, ProductUiState,
};
use crate::qr::{QrError, QrFrame};
use crate::qr_controls::{
    default_controls, density_label, density_spec, map_input, speed_dwell_ms, speed_label,
    DensityLevel, QrControlEvent, QrControls, QrScreenKind, SpeedLevel,
};
use crate::request::RequestSource;
use crate::scan::{self, Frames, Outcome, Pools, Progress, Step, TextAction};
use shlosilo::types::key_session::KeySession;

/// How the panel carousel runs.
///
/// The two numbers are the operator's, not the protocol's: `--dwell-ms` is how long one
/// legacy/diagnostic or static-text frame stays on the glass (a phone camera needs a moment
/// to lock on, and a frame that changes faster than the camera's frame time is a frame nobody
/// scans), and `--cycles` is how many times the set is repeated (0 = until the applicable
/// exit gesture). Product UR carousels derive dwell from the selected speed level instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Playback {
    /// Legacy/diagnostic and static-text milliseconds each frame stays on the glass.
    pub dwell_ms: u64,
    /// Repeats of the whole frame set; 0 = until the applicable exit gesture.
    pub cycles: usize,
}

impl Default for Playback {
    fn default() -> Self {
        Playback {
            dwell_ms: DEFAULT_DWELL_MS,
            cycles: DEFAULT_CYCLES,
        }
    }
}

/// How an artifact carousel stopped, for the product loop's next-screen decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarouselExit {
    /// A single key dismissed an any-key carousel.
    AnyKey,
    /// K2 continued a pairing carousel so the product loop can scan the next leg.
    Next,
    /// The two-key chord dismissed the carousel.
    Chord,
    /// K1's cancel hold, K2's Home hold on final QR pages, or a key-read failure dismissed the
    /// carousel.
    Cancel,
    /// A fixed-cycle playback reached the end of its last pass.
    Completed,
}

/// What one product-carousel dwell changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProductDwell {
    None,
    DensityChanged,
    SpeedChanged,
    ModeChanged,
    Exit(CarouselExit),
}

/// What one static-text product dwell changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StaticTextDwell {
    None,
    DensityChanged,
    Exit(CarouselExit),
}

/// Which operator gesture dismisses a legacy/diagnostic artifact carousel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CarouselPolicy {
    /// Either key down is enough (legacy signed artifacts).
    AnyKey,
    /// K2 continues scanning; the two-key chord also confirms (legacy pairing replies).
    Pairing,
    /// Only the deliberate two-key chord is enough (static-text exports).
    Chord,
}

/// Static-text exports are watched while another party copies them: one key cannot dismiss them.
const EXPORT_CAROUSEL_POLICY: CarouselPolicy = CarouselPolicy::Chord;

/// Legacy pairing replies keep the scan page's records alive until the operator continues with
/// K2 or confirms with a chord; other legacy signed artifacts may be dismissed with either key.
/// Product UR screens bypass this policy and use [`product_qr_screen`].
fn carousel_policy(type_name: &str) -> CarouselPolicy {
    match type_name {
        "xmr-keyimage" => CarouselPolicy::Pairing,
        _ => CarouselPolicy::AnyKey,
    }
}

/// Select the control-policy screen for an immediate product UR artifact.
///
/// This is product-only. Legacy/diagnostic carousels continue to use
/// [`carousel_policy`] unchanged.
fn product_qr_screen(type_name: &str) -> QrScreenKind {
    match type_name {
        "xmr-keyimage" => QrScreenKind::KeyImages,
        _ => QrScreenKind::SignedTx,
    }
}

/// Pure carousel exit rule shared by every watched dwell.
///
/// Only fresh input events observed by the current dwell count. A key held from an earlier page
/// is deliberately not an exit: the pre-settle drain owns that stale gesture.
fn carousel_exit(
    policy: CarouselPolicy,
    k1_pressed: bool,
    k2_pressed: bool,
    chord: bool,
    hold: bool,
) -> Option<CarouselExit> {
    if hold {
        return Some(CarouselExit::Cancel);
    }
    if chord {
        return Some(CarouselExit::Chord);
    }
    match policy {
        CarouselPolicy::AnyKey if k1_pressed || k2_pressed => Some(CarouselExit::AnyKey),
        CarouselPolicy::Pairing if k2_pressed => Some(CarouselExit::Next),
        CarouselPolicy::AnyKey | CarouselPolicy::Pairing | CarouselPolicy::Chord => None,
    }
}

/// Default dwell per frame: 120 ms.
pub const DEFAULT_DWELL_MS: u64 = 120;
/// How long a transient QR control feedback page stays on the glass.
pub const QR_FEEDBACK_MS: u64 = 400;
/// Default number of passes over the frame set: until the applicable exit gesture.
///
/// The artifact on the glass exists to be **scanned by the other party**, so the set has to stay
/// up until the operator says otherwise. A fixed number of passes is a measurement run's
/// setting (it makes a capture scriptable and short), not the product's: three passes of one
/// frame at 120 ms is 0.36 s, which no wallet can catch. `--cycles N` still pins a count.
pub const DEFAULT_CYCLES: usize = 0;
/// How long a dismissing press has to be let go of before the scan page owns the keys again.
const SETTLE_KEYS_MS: u64 = 500;

/// Where a run's pages go, and who answers the actions.
pub enum Platform {
    /// The board: paint the glass, read K1/K2.
    ///
    /// The panel is boxed because it owns the 8 KiB frame buffer: a carrier is moved into
    /// `run_once` by reference but built on the stack, and an 8 KiB enum beside an 8-byte one
    /// is the shape clippy's `large_enum_variant` exists to point at.
    Board { panel: Box<Panel>, keys: Keys },
    /// No hardware: print the rows the glass would get and page forward.
    ///
    /// The number in the header is `ShellConfig::rows_per_page` (the shell's line count), so
    /// a dump says which pagination produced it.
    Dump { rows_per_page: usize },
    /// No hardware either, and no pages: stdout belongs to the artifact's UR frame stream.
    ///
    /// Nothing here opens a panel or a key device, and no page text is printed, so a run of
    /// this platform produces exactly one thing: the frames, one per line, then `frames: N`.
    DumpFrames,
    /// The real product loop with scripted inputs and scans, and pages printed like `Dump`.
    DryRun { rows_per_page: usize },
}

/// Why a page could not be shown.
#[derive(Debug)]
enum RenderError {
    /// The composed page lit the outer pixel ring; the payload is the edge's name.
    Edge(&'static str),
    /// The panel or its bus refused something.
    Io(io::Error),
}

fn render_failure_screen(error: &RenderError) -> &'static str {
    match error {
        RenderError::Edge(_) => "PAGE TOO WIDE",
        RenderError::Io(_) => "PANEL ERROR",
    }
}

/// The complete board page for a review that cannot be shown in full.
///
/// Fixed vocabulary only: no payload text, page geometry or other internal detail may reach
/// this screen. The carrier waits for one semantic key action and then cancels.
const OVERFLOW_SCREEN: [&str; 2] = ["PAGE TOO LONG", "CANCELLED"];

impl From<io::Error> for RenderError {
    fn from(error: io::Error) -> Self {
        RenderError::Io(error)
    }
}

/// What [`Carrier::emit`] was handed, for the caller's report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Emitted {
    /// UR type name the artifact was published under.
    pub type_name: String,
    /// Payload bytes forms produced.
    pub bytes: usize,
    /// SHA-256 of those bytes, the same value the receipt line prints the first 8 bytes of.
    ///
    /// Carried so a test can pin the artifact itself rather than its length: a byte count is
    /// satisfied by too much, and the whole point of the entries that produce it is that their
    /// output must not move when the flow around them does.
    pub digest: Option<[u8; 32]>,
}

// ---- the scan page -----------------------------------------------------------------

/// The scan page's prompt row: what this screen is.
const SCAN_PROMPT: &str = "SCAN REQUEST";
/// The scan page's footer row: the one gesture this page has.
const SCAN_FOOTER: &str = "HOME: CANCEL";
/// Product scanning keeps the operator's home gesture available while a session is live.
const SCAN_PRODUCT_FOOTER: &str = "HOLD K1=HOME";
/// A failed scan has already ended the session normally, so either key returns home.
const SCAN_PRODUCT_FAILURE_FOOTER: &str = "ANY KEY=HOME";
/// Where the live view sits: the very top of the glass, so the rows it needs come off the top
/// rather than out of the middle. `--preview` centres the same picture because its status line is
/// one row; a scan has a prompt, a count and a footer underneath.
const SCAN_VIEW_TOP: usize = 0;
/// Rows the view occupies: preview's own 128x72 — the whole 16:9 field, downsampled 15x.
const SCAN_VIEW_HEIGHT: usize = preview::VIEW_HEIGHT;
/// Pixel row the scan text block starts at when the view is up (one blank row under the picture).
const SCAN_STATUS_TOP: i32 = (SCAN_VIEW_TOP + SCAN_VIEW_HEIGHT) as i32 + 2;
/// Status rows after the prompt: the scan text block reserves one row for the prompt, then
/// uses everything below it down to the bottom footer.
const SCAN_STATUS_ROWS: usize = ((layout::FOOTER2_TOP - SCAN_STATUS_TOP) / CELL_H) as usize - 1;
/// Rows a *failure* may use: the whole body, because a failure page drops the view.
///
/// A failure's words are 2-5 rows of ASCII, and the one thing the block must never do is reach
/// the row that says how to leave the page. Keeping the picture up would leave four rows and cut
/// the five-row entries in half, so the picture goes and the words get the page.
const SCAN_WORDS_ROWS: usize = layout::ROWS_MAX;

/// How often a capture is submitted to the asynchronous decoder (`--decode-every`).
///
/// The two jobs on this page have very different costs: keeping the viewfinder moving is one
/// downsample, one binarize and one 8 KiB panel write (~16 ms measured), while reading a symbol
/// out of a 2304x1296 plane is 150-220 ms of rxing.
///
/// ## Synchronous pre-async baseline
///
/// Before decode moved to a worker, decoding inline pinned the whole loop to the decoder's rate
/// (~6 fps) and the picture — the thing the operator is aiming with — stuttered. The following
/// table is that synchronous baseline, not a measurement of the current asynchronous runtime.
/// Measured on the board (RV1103), 12 s per cell, `fps` counted from the capture lines; the
/// columns are `--decode-every` values:
///
/// | geometry | none | 1 | 2 | 4 | 6 | 8 |
/// |---|---|---|---|---|---|---|
/// | 1920x1080 | 24 fps | — | — | **16 fps / ~4 decodes per s** | 18 | 19 |
/// | 2304x1296 | 24 fps | 4 fps | 9 | 13 | 15 | 17 |
///
/// Two facts out of that baseline explain the default's origin. The picture's own floor is 24 fps
/// at either geometry (the cost is the 8 KiB panel write and the per-pixel plot, not the capture),
/// and one decode costs ~115 ms at 1080p / ~170 ms at 1296p — twenty times a frame of picture.
/// In that synchronous loop, decode rate and picture rate were the same budget spent two ways.
///
/// In that baseline, 4 was the default because the sensor's own 1920x1080 default geometry gave
/// ~16 fps of picture (2.7x the decode-bound 6 fps it had before) while still decoding four times
/// a second. Four a second was not the constraint in practice: the recorded acceptance run needed
/// 260 captures — 42 s of aiming — to collect a two-frame message and read a symbol only 7 times,
/// so the operator's hand, not the decoder, set the pace.
///
/// ## Asynchronous submission throttle
///
/// `--decode-every` is now a submission throttle, not a completion throttle. The carrier polls the
/// worker without waiting and submits a capture when due; actual decode rate is worker-limited,
/// while capture, painting and key polling continue at the picture's rate. Cadence 1 makes every
/// capture due, but a turn that polls a payload-ready completion or finds the worker busy still
/// submits nothing. A no-symbol completion leaves the payload empty and does not suppress a due
/// submission; at most one decode remains in flight.
///
/// The shipped default is 1: every capture is eligible for submission. Fixed cadences such as 5
/// sample a sequential UR carousel on a rational subset (200 ms against Feather's 80 ms frame
/// period reached only 24 of 60 frames), and a deterministic nudge merely changes that alias.
/// The worker already owns a single-buffer queue, so backpressure — not a fixed capture cadence —
/// sets the actual decode rate while capture, AE, logging and painting keep their own semantics.
pub const DEFAULT_DECODE_EVERY: usize = 1;

/// Maximum scan-page repaint rate. Captures and decode submissions keep their own cadence;
/// only the glass is throttled, so a 25 fps camera does not stream full frames over SPI forever.
const SCAN_REPAINT_INTERVAL: Duration = Duration::from_millis(100);

/// The first and final scan frames are forced; all others wait for the repaint interval.
fn scan_repaint_due(elapsed: Duration, force: bool) -> bool {
    force || elapsed >= SCAN_REPAINT_INTERVAL
}

// Compile-time receipts for the page above: the fixed product status has four rows under its
// prompt, and neither the running block nor the failure words can reach the footer row.
const _: () = assert!(SCAN_STATUS_ROWS >= 4);
const _: () =
    assert!(SCAN_STATUS_TOP + (1 + SCAN_STATUS_ROWS) as i32 * CELL_H <= layout::FOOTER2_TOP);
const _: () = assert!(SCAN_VIEW_TOP + SCAN_VIEW_HEIGHT <= SCAN_STATUS_TOP as usize);
// The prompt row and the count row both fit under the picture, and a failure page has strictly
// more rows than a scanning one (the view is what the difference buys).
const _: () = assert!(SCAN_STATUS_TOP + 2 * CELL_H <= layout::FOOTER2_TOP);
const _: () = assert!(SCAN_WORDS_ROWS > SCAN_STATUS_ROWS);

/// What one capture turn's worker poll answered — three states, because the log distinguishes a
/// completed decode that held no symbol from a turn with no completed decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Qr {
    /// Decoded, and a symbol was read.
    Ok,
    /// Decoded, and the source frame held no symbol.
    None,
    /// No decode completed this turn because none was due, the worker was still running, or the
    /// worker stopped.
    Skip,
}

/// Advance the product scan's idle debounce for one capture.
///
/// Returns the next consecutive no-symbol count and whether the page should say it is idle.
/// A symbol clears both. An already-idle page stays idle on the first no-symbol decode; an
/// active page enters idle on the second consecutive no-symbol decode. A turn with no completed
/// decode returns the incoming state unchanged.
fn decode_idle(misses: usize, idle: bool, qr: Qr) -> (usize, bool) {
    match qr {
        Qr::Skip => (misses, idle),
        Qr::Ok => (0, false),
        Qr::None => {
            let misses = misses.saturating_add(1);
            (misses, idle || misses >= 2)
        }
    }
}

/// Advance the idle debounce and clear a transient product notice only after two
/// consecutive decoded captures held no symbol.
fn advance_decode_idle(
    page: &mut ScanPage,
    product: Option<&mut ProductScan<'_>>,
    misses: usize,
    qr: Qr,
) -> (usize, bool) {
    let next = decode_idle(misses, page.idle, qr);
    page.idle = next.1;
    if qr == Qr::None && next.0 >= 2 && page.product {
        page.notice = None;
        if let Some(product) = product {
            product.state.clear_notice();
        }
    }
    next
}

/// Whether a 1-based capture should be submitted to the decoder.
fn decode_submission_due(frame_no: usize, decode_every: usize, payload_ready: bool) -> bool {
    frame_no != 0
        && decode_every != 0
        && !payload_ready
        && (frame_no - 1).is_multiple_of(decode_every)
}

/// The scan page's state that has to outlive one capture: failure, notices and actual-session
/// liveness.
///
/// It lives beside the camera (not inside the session loop) because the words are only known
/// when [`scan::assemble`] *returns*, i.e. after the loop that printed the counts is over, and
/// the page has to keep showing them afterwards. Failure words remain sticky so a later frame's
/// count cannot paint over the reason the scan stopped. Transient product notices clear after
/// two consecutive decoded captures with no symbol; `COMPUTING` is set after assembly and is
/// unaffected.
#[derive(Default)]
struct ScanPage {
    /// forms' fixed failure words, once the session has failed; `None` while it is running.
    ///
    /// `&'static str` and not a `String` on purpose: the only text that may reach this page is
    /// compile-time vocabulary ([`scan::words`]), so the type is the red line.
    failure: Option<&'static str>,
    /// Transient product notice, chosen from forms' fixed vocabulary by the caller.
    /// Failure words are the sticky field; this notice clears when the product notice lifecycle ends.
    notice: Option<&'static str>,
    /// Product mode keeps the live view, selects the product prompt/footer, and enables the
    /// fixed six-row status composer.
    product: bool,
    /// Whether the caller's actual `Option<KeySession>` was live at scan entry or classification.
    session_live: bool,
    /// Product scanning is aiming rather than actively reading until a symbol is decoded.
    idle: bool,
    /// Frames declared by the current UR set, once its first usable header arrives.
    total: Option<usize>,
    /// Distinct fountain equations received during the current product scan.
    accepted: usize,
    /// Repeated valid UR frames observed during the current product scan.
    duplicates: usize,
}

impl ScanPage {
    fn product() -> ScanPage {
        ScanPage {
            failure: None,
            notice: None,
            product: true,
            session_live: false,
            idle: true,
            total: None,
            accepted: 0,
            duplicates: 0,
        }
    }

    fn product_scan(state: &ProductUiState, session_live: bool) -> ScanPage {
        ScanPage {
            notice: if state.plate_latched {
                state.notice
            } else {
                None
            },
            session_live,
            ..ScanPage::product()
        }
    }
}

/// Apply product classification and mirror its notice into the scan page.
fn product_before_ur(
    bytes: &[u8],
    session: Option<&mut Option<KeySession>>,
    state: &mut ProductUiState,
    page: &mut ScanPage,
) -> TextAction {
    let session = session.expect("product scan has a session slot");
    page.idle = false;
    let action = handle_text(bytes, session, state);
    page.session_live = session.is_some();
    page.notice = state.notice;
    action
}

/// Classify one pre-UR text and repaint the notice with the assembler's solved count.
///
/// The callback receives the page after classification so production can paint without borrowing
/// the whole scanner, and tests can observe the exact count the glass would receive.
fn product_before_ur_repainting(
    bytes: &[u8],
    session: Option<&mut Option<KeySession>>,
    state: &mut ProductUiState,
    page: &mut ScanPage,
    solved: usize,
    repaint: impl FnOnce(&ScanPage, usize),
) -> TextAction {
    let action = product_before_ur(bytes, session, state, page);
    repaint(page, solved);
    action
}

/// Choose the review status slot without touching the shell's rows.
fn contextual_status(
    product_mode: bool,
    page: usize,
    pages: usize,
    status: Option<&str>,
) -> Option<&str> {
    if product_mode && status.is_none() && pages > 1 {
        Some(if page == pages {
            "K1 BACK BOTH SIGN"
        } else {
            "K1 BACK K2 NEXT"
        })
    } else {
        status
    }
}

/// Apply the carrier's contextual footer without changing any other composed row.
///
/// Multi-page review keeps the full action in FOOT1 and moves the page indicator to
/// FOOT2 beside the home hint. The dedicated calldata confirmation page is the
/// single-page exception: it shows the confirm gesture and keeps the home/page
/// indicator. Non-review and explicit-status pages keep their existing footer shape.
fn apply_contextual_footer(composed: &mut Composed<'_>, page: &Page<'_>, product_review: bool) {
    if product_review
        && page.status.is_none()
        && page.title == Some(CALLDATA_CONFIRM_TITLE)
        && page.lines.first().copied() == Some(CALLDATA_CONFIRM_LABEL)
    {
        composed.footer[0] = "BOTH SIGN".to_owned();
        composed.footer[1] = layout::footer_text_with_status("HOLD K1 HOME", page.page, page.pages);
        return;
    }
    if let Some(status) = contextual_status(product_review, page.page, page.pages, page.status) {
        composed.footer[0] = status.to_owned();
        if product_review && page.status.is_none() && page.pages > 1 {
            composed.footer[1] =
                layout::footer_text_with_status("HOLD K1 HOME", page.page, page.pages);
        }
    }
}

/// The scan page's status block: the solved-fragment count, optional decode metrics, or forms'
/// failure words.
///
/// The failure branch is **verbatim**: forms' words *are* the user-facing vocabulary for a
/// failure class, so they are wrapped to the glass and never edited, abbreviated or joined with
/// anything this carrier invented. The running branch keeps a transient product notice above the
/// counts. `FRAMES <n>` is the *solved* count: original source fragments the fountain decoder has
/// reconstructed. It reaches the declared total exactly when assembly is complete. Product mode
/// adds `DECODED <accepted + duplicates> DUP <duplicates>` as scan-activity diagnostics; those
/// counts may exceed the total because a sender can emit redundant equations.
///
/// Nothing decoded can reach this function: it takes counts and forms' `&'static str`, so the
/// UR type name, the QR text and the payload bytes have no path here at all.
fn scan_status_lines(failure: Option<&'static str>, solved: usize, rows_cap: usize) -> Vec<String> {
    scan_status_lines_with_total(failure, None, solved, None, 0, None, rows_cap)
}

/// The same status block with the set size declared by the UR header.
fn scan_status_lines_with_total(
    failure: Option<&'static str>,
    notice: Option<&'static str>,
    solved: usize,
    total: Option<usize>,
    accepted: usize,
    duplicates: Option<usize>,
    rows_cap: usize,
) -> Vec<String> {
    let mut rows = Vec::new();
    match failure {
        Some(words) => {
            for line in words.lines() {
                for row in layout::wrap_line(line, layout::BODY_COLS) {
                    rows.push(row.to_owned());
                }
            }
        }
        None => {
            if let Some(text) = notice {
                for row in layout::wrap_line(text, layout::BODY_COLS) {
                    rows.push(row.to_owned());
                }
            }
            if notice.is_none() || duplicates.is_some() {
                rows.push(match total {
                    Some(total) => format!("FRAMES {solved}/{total}"),
                    None => format!("FRAMES {solved}"),
                });
            }
            if let Some(duplicates) = duplicates {
                rows.push(format!(
                    "DECODED {} DUP {duplicates}",
                    accepted + duplicates
                ));
            }
        }
    }
    // A vocabulary entry taller than the block is a bug in forms' own table rather than
    // something to show half of; the cut is a guard so the glass cannot be overrun, and
    // `the_scan_page_says_only_counts_and_forms_words` pins the entries this path can reach.
    rows.truncate(rows_cap);
    rows
}

/// Compose the running product scan as five fixed text rows; the separately drawn footer is
/// row six: prompt, context, frames, decoded and actual-session liveness.
///
/// The context row is the transient notice when one exists; otherwise a live session shows
/// `POINT CAMERA AT QR` while idle before a multipart set is active and `SCANNING` after a
/// decode or while collecting an active set, or the need-session hint. Counts and liveness
/// never move when that notice changes.
fn product_scan_lines(page: &ScanPage, solved: usize) -> [String; 5] {
    let need_session = shlosilo::failure_text::seed_scan_need_session()
        .to_str()
        .expect("forms scan notice is UTF-8");
    let point_to_qr = shlosilo::failure_text::seed_scan_point_to_qr()
        .to_str()
        .expect("forms scan notice is UTF-8");
    let scanning = shlosilo::failure_text::seed_scan_scanning()
        .to_str()
        .expect("forms scan notice is UTF-8");
    let alive = shlosilo::failure_text::seed_scan_alive()
        .to_str()
        .expect("forms scan notice is UTF-8");
    let context = page.notice.unwrap_or(if page.session_live {
        if page.idle && page.total.is_none() {
            point_to_qr
        } else {
            scanning
        }
    } else {
        need_session
    });
    let frames = match page.total {
        Some(total) => format!("FRAMES {solved}/{total}"),
        None => format!("FRAMES {solved}"),
    };
    let mut lines = std::array::from_fn(|_| String::new());
    lines[0] = scan_prompt(page).to_owned();
    lines[1] = context.to_owned();
    lines[2] = frames;
    lines[3] = format!(
        "DECODED {} DUP {}",
        page.accepted + page.duplicates,
        page.duplicates
    );
    lines[4] = if page.session_live {
        alive.to_owned()
    } else {
        String::new()
    };
    lines
}

/// Compose the running scan status from the same page state the renderer draws.
fn scan_status_lines_for_page(page: &ScanPage, solved: usize) -> Vec<String> {
    if page.product && page.failure.is_none() {
        return product_scan_lines(page, solved)
            .into_iter()
            .skip(1)
            .collect();
    }
    scan_status_lines_with_total(
        page.failure,
        page.notice,
        solved,
        page.total,
        page.accepted,
        page.product.then_some(page.duplicates),
        SCAN_STATUS_ROWS,
    )
}

/// Compose every text row a scan page draws, in draw order.
///
/// Product scanning uses the fixed product composer above and adds the footer separately.
/// Diagnostic scanning keeps its compact prompt/count layout. A failure keeps forms' words only
/// and drops the prompt, matching the board's preview-free failure page.
fn scan_page_lines(page: &ScanPage, solved: usize) -> Vec<String> {
    if page.failure.is_some() {
        return scan_status_lines_for_page(page, solved);
    }
    let mut lines = Vec::with_capacity(6);
    lines.push(scan_prompt(page).to_owned());
    lines.extend(scan_status_lines_for_page(page, solved));
    lines
}

/// Paint the scan page: the live view, the count or the failure's words, and the footer.
///
/// Split from [`draw_scan`] the way [`LuckyFoxCarrier::paint`] is split from `compose_into`:
/// this half needs a bus, the other half needs nothing, so the page's geometry is testable on a
/// host.
fn paint_scan(
    panel: &mut Panel,
    view: Option<&mut Preview>,
    failure: Option<&'static str>,
    solved: usize,
) -> io::Result<()> {
    draw_scan(panel, view, failure, solved);
    panel.show()
}

/// Paint a product scan page and push the frame.
fn paint_scan_product(
    panel: &mut Panel,
    view: Option<&mut Preview>,
    page: &ScanPage,
    solved: usize,
) -> io::Result<()> {
    draw_scan_product(panel, view, page, solved);
    panel.show()
}

/// Paint a product scan once, and latch a refused panel so later captures do not retry it.
fn paint_scan_product_checked(
    panel: &mut Panel,
    preview: &mut Preview,
    page: &ScanPage,
    solved: usize,
    panel_ok: &mut bool,
) {
    if !*panel_ok {
        return;
    }
    if let Err(error) = paint_scan_product(panel, Some(preview), page, solved) {
        eprintln!("scan: panel: {error}");
        *panel_ok = false;
    }
}

/// Draw the scan page into the panel's frame buffer and check its outer ring.
///
/// Two layouts, and which one is up is the session's state rather than a style choice:
///
/// * scanning — the live view on top, then the prompt, then the count. The operator is aiming a
///   camera at a symbol they cannot see otherwise; without the picture "have I got it in frame"
///   is a guess, and a guess is what makes an operator give up on a working scanner.
/// * failed — the view goes and the words get the whole body, because forms' vocabulary for a
///   broken set runs to five rows and the point of that page is to be read.
///
/// All of it is 1x ASCII drawn inside [`TEXT_MARGIN`], which is what keeps the ring dark; the
/// check is this carrier's habit of proving its own invariant instead of trusting it (a lit ring
/// is reported on stderr and the page is still shown — a scan is not worth stopping over a
/// pixel).
fn draw_scan(
    panel: &mut Panel,
    view: Option<&mut Preview>,
    failure: Option<&'static str>,
    solved: usize,
) {
    draw_scan_product(
        panel,
        view,
        &ScanPage {
            failure,
            ..ScanPage::default()
        },
        solved,
    );
}

/// The scan page's prompt, selected by its layout.
fn scan_prompt(page: &ScanPage) -> &'static str {
    if page.product {
        shlosilo::failure_text::seed_scan_prompt()
            .to_str()
            .unwrap_or("SCAN QR")
    } else {
        SCAN_PROMPT
    }
}

/// The product scan footer changes once the scan has ended in failure.
fn scan_product_footer(failed: bool) -> &'static str {
    if failed {
        SCAN_PRODUCT_FAILURE_FOOTER
    } else {
        SCAN_PRODUCT_FOOTER
    }
}

/// The scan page's footer, selected by its layout.
fn scan_footer(page: &ScanPage) -> &'static str {
    if page.product {
        scan_product_footer(page.failure.is_some())
    } else {
        SCAN_FOOTER
    }
}

/// Draw either the request scanner or the product scanner with its live view intact.
fn draw_scan_product(
    panel: &mut Panel,
    view: Option<&mut Preview>,
    page: &ScanPage,
    solved: usize,
) {
    panel.clear();
    match page.failure {
        None => {
            if let Some(preview) = view {
                preview.draw_view_at_with_aim_frame(panel, SCAN_VIEW_TOP);
            }
            panel.draw_text(TEXT_MARGIN, SCAN_STATUS_TOP, scan_prompt(page), BODY_SCALE);
            let status = scan_status_lines_for_page(page, solved);
            let rows: Vec<&str> = status.iter().map(String::as_str).collect();
            panel.draw_lines_at(TEXT_MARGIN, SCAN_STATUS_TOP + CELL_H, &rows, BODY_SCALE);
        }
        Some(words) => {
            let status = scan_status_lines(Some(words), solved, SCAN_WORDS_ROWS);
            let rows: Vec<&str> = status.iter().map(String::as_str).collect();
            panel.draw_lines_at(TEXT_MARGIN, layout::BODY_TOP, &rows, BODY_SCALE);
        }
    }
    panel.draw_text(
        TEXT_MARGIN,
        layout::FOOTER2_TOP,
        scan_footer(page),
        BODY_SCALE,
    );
    // The dark outer ring is a *text* rule: a page whose words ran to the edge would be a layout
    // bug, and a QR needs its quiet zone. A viewfinder is a picture of the sensor's whole field
    // and is deliberately full-bleed — cropping it to keep two rows of border black would show
    // an operator a field the camera does not have, which is the mistake that once turned 47%
    // into what looked like 83%. So the check runs on the words-only page only.
    if page.failure.is_some() {
        if let Some(edge) = panel.edge_touch() {
            eprintln!("scan: page lit the panel's {edge} (outer ring must stay dark)");
        }
    }
}

/// Where a request comes from: the recorded set, or the camera.
///
/// One enum rather than two carriers, because everything after the request — review, keys,
/// artifact, carousel — is identical for both, and a second carrier would be a second place for
/// the review flow to drift. The camera arm owns what only a camera needs: the capture node, the
/// sensor node its exposure loop writes, the controller's state (which has to survive between
/// captures), and the scan page's sticky failure. Decoder pools are local to each scan.
enum Transport {
    /// `--in`: a file of `ur:` frames, decoded by [`crate::request`].
    File(RequestSource),
    /// `--scan`: the camera in front of the operator.
    Camera {
        /// The open V4L2 capture node.
        camera: Camera,
        /// The sub-device the auto-exposure loop writes `exposure`/`analogue_gain` on.
        sensor: SensorControls,
        /// The viewfinder *and* the exposure controller in one: `--preview`'s own type. A scan
        /// needs the live picture as much as the aiming mode does (an operator aiming a camera
        /// has no other way to know where this board is pointing), and both pages must make the
        /// same exposure decision, so this is that type rather than a second one beside it.
        ///
        /// Boxed for the reason `Platform::Board` boxes its panel: `Preview` carries the
        /// downsample and binarize arrays inline (~10 KB), and an enum whose other variant is a
        /// `PathBuf` would otherwise be sized by the picture.
        preview: Box<Preview>,
        /// The scan page's state, which outlives a session.
        page: ScanPage,
        /// How often a capture is submitted for decoding (`--decode-every`) — a submission
        /// throttle, not a completion throttle; see [`DEFAULT_DECODE_EVERY`].
        decode_every: usize,
    },
}

/// Product resources borrowed together for one scan session.
struct ProductScan<'a> {
    session: &'a mut Option<KeySession>,
    state: &'a mut ProductUiState,
}

/// The two scan-policy knobs that are not camera geometry.
///
/// Kept together so adding another policy does not turn the carrier constructors
/// into positional-argument lotteries; the camera node, sensor node and geometry
/// remain explicit because they are the hardware identity of the scan.
#[derive(Clone, Copy, Debug)]
pub struct ScanOptions {
    pub decode_every: usize,
    pub exposure_control: ExposureControl,
}

/// Everything [`BoardScan::new`] needs from its caller.
struct BoardScanArgs<'a> {
    camera: &'a mut Camera,
    sensor: &'a mut SensorControls,
    panel: &'a mut Panel,
    keys: &'a mut Keys,
    preview: &'a mut Preview,
    page: &'a mut ScanPage,
    product: Option<ProductScan<'a>>,
    decode_every: usize,
}

/// The board behind [`scan::Frames`]: one capture per turn, at most one decode in flight, one
/// page per repaint interval of the loop.
///
/// It holds the four hardware handles it needs mutably for the length of a session — camera,
/// sensor, glass, keys — plus the Y-plane buffer (`camera.y_bytes()`, allocated once), the
/// decoder worker, and the numbers the log line needs. The loop, the fountain decoder and the
/// pools are [`crate::scan`]'s; this type is the pixels and the buttons.
struct BoardScan<'a> {
    camera: &'a mut Camera,
    sensor: &'a mut SensorControls,
    panel: &'a mut Panel,
    keys: &'a mut Keys,
    /// The viewfinder and exposure controller, carried across captures (and across sessions: a
    /// second scan starts from where the first one left the sensor).
    preview: &'a mut Preview,
    /// The scan page's sticky failure.
    page: &'a mut ScanPage,
    /// Borrowed for the duration of a product scan; never stored in the carrier.
    product: Option<ProductScan<'a>>,
    /// Captures taken this session — the log line's ordinal, not the page's count (that one is
    /// the assembler's `accepted`, and the two numbers differ on purpose).
    captures: usize,
    /// When this scan session started, for the log line's elapsed timestamp.
    started: Instant,
    /// When the glass was last painted; capture and decode cadences are independent of it.
    last_paint: Instant,
    /// Capture that supplied the last completed decode; `None` when no decode completed this turn.
    decoded_frame: Option<usize>,
    /// How often this session submits captures for decoding (see [`DEFAULT_DECODE_EVERY`]).
    /// This throttles submissions, not completions.
    decode_every: usize,
    /// Milliseconds the last completed decode took; `None` when no decode completed this turn.
    decode_ms: Option<u128>,
    /// The worker-owned QR decoder and its single in-flight snapshot.
    decode: DecodeWorker,
    /// Consecutive completed decodes with no symbol; captures without a completion do not count.
    idle_misses: usize,
    /// What the last completed decode answered.
    qr: Qr,
    /// Set when a device failed. The loop's next [`Frames::cancelled`] poll answers `true`, so
    /// a dead camera or a refused sensor control ends the scan instead of leaving the operator
    /// aiming at a frozen picture that never resolves.
    dead: bool,
    /// Cleared once the glass has refused a frame: the scan does not need pixels, so a panel
    /// that fails is reported once rather than once per capture.
    panel_ok: bool,
}

impl<'a> BoardScan<'a> {
    /// Wrap the board's handles. The capture buffer belongs to [`Preview`], which is also what
    /// turns it into the picture on the glass, so there is no second allocation here.
    fn new(args: BoardScanArgs<'a>) -> io::Result<BoardScan<'a>> {
        let BoardScanArgs {
            camera,
            sensor,
            panel,
            keys,
            preview,
            page,
            product,
            decode_every,
        } = args;
        camera.drain_queued()?;
        let decode = DecodeWorker::new(camera.width(), camera.height())?;
        Ok(BoardScan {
            camera,
            sensor,
            panel,
            keys,
            preview,
            page,
            product,
            captures: 0,
            started: Instant::now(),
            last_paint: Instant::now(),
            decoded_frame: None,
            decode_every: decode_every.max(1),
            decode_ms: None,
            decode,
            idle_misses: 0,
            qr: Qr::Skip,
            dead: false,
            panel_ok: true,
        })
    }

    /// Repaint the scan page, unless the glass has already refused a frame.
    fn show_page(&mut self, solved: usize) {
        paint_scan_product_checked(
            self.panel,
            &mut *self.preview,
            self.page,
            solved,
            &mut self.panel_ok,
        );
    }

    /// Put a session's failure on the glass and keep it there.
    ///
    /// Called with [`Outcome::Failed`]'s own words, after the assembler has returned: the page
    /// shows them verbatim and nothing this carrier invents.
    fn fail(&mut self, words: &'static str) {
        self.page.failure = Some(words);
        // The count is not drawn on a failure page, so the number here is immaterial.
        self.show_page(0);
    }
}

impl Frames for BoardScan<'_> {
    /// Classify plate bytes in product mode before the assembler sees them as UR.
    fn before_ur(&mut self, bytes: &[u8], solved: usize) -> TextAction {
        if !self.page.product {
            return TextAction::Pass;
        }
        let Self {
            panel,
            preview,
            page,
            product,
            panel_ok,
            ..
        } = self;
        let product = product
            .as_mut()
            .expect("product scan has session and UI state");
        product_before_ur_repainting(
            bytes,
            Some(&mut product.session),
            product.state,
            page,
            solved,
            |page, solved| paint_scan_product_checked(panel, preview, page, solved, panel_ok),
        )
    }

    /// Latch the first accepted UR type in product mode before another symbol arrives.
    fn accepted_type(&mut self, type_name: &str) {
        if !self.page.product {
            return;
        }
        let product = self
            .product
            .as_mut()
            .expect("product scan has session and UI state");
        product.state.accept_type(type_name);
    }

    /// Capture one frame, poll a completed decode, and submit the current frame when due.
    ///
    /// The capture is the only place this path touches hardware, and every failure in it is
    /// reported once on stderr and then ends the scan: a camera that stopped delivering, or a
    /// sensor that refuses a control, is not "this frame held no symbol", and answering `None`
    /// as if it were would leave the operator aiming at a picture that is not coming.
    fn next_bytes(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        if let Err(error) = self.camera.capture_y(self.preview.frame_mut()) {
            eprintln!("scan: camera: {error}");
            self.dead = true;
            return None;
        }
        // One call does the metering, the exposure decision, and the downsample + binarize that
        // becomes the picture on the glass. The scan page and `--preview` therefore look at the
        // same pixels and make the same decision by construction rather than by two
        // implementations that agree today.
        let report = match self.preview.analyze(preview::Sampling::Strided) {
            Ok(report) => report,
            Err(error) => {
                eprintln!("scan: preview: {error}");
                self.dead = true;
                return None;
            }
        };
        // The write has to reach the sensor before the *next* capture, so it happens here rather
        // than after the page is painted: the sensor must be settled by the time the frame that
        // judges it arrives.
        if let Some(change) = report.change {
            if let Err(error) = self
                .sensor
                .set_exposure(change.exposure)
                .and_then(|()| self.sensor.set_gain(change.gain))
            {
                eprintln!("scan: sensor: {error}");
                self.dead = true;
                return None;
            }
        }

        let frame_no = self.captures + 1;
        self.captures = frame_no;
        let mut payload = None;
        match self.decode.poll() {
            Ok(Some(outcome)) => {
                self.decode_ms = Some(outcome.decode_ms);
                self.qr = if outcome.payload.is_some() {
                    Qr::Ok
                } else {
                    Qr::None
                };
                self.decoded_frame = Some(outcome.frame_no);
                let (misses, idle) = advance_decode_idle(
                    self.page,
                    self.product.as_mut(),
                    self.idle_misses,
                    self.qr,
                );
                (self.idle_misses, self.page.idle) = (misses, idle);
                payload = outcome.payload;
            }
            Ok(None) => {
                self.decode_ms = None;
                self.qr = Qr::Skip;
                self.decoded_frame = None;
            }
            Err(WorkerStopped) => {
                self.decode_ms = None;
                self.qr = Qr::Skip;
                self.decoded_frame = None;
                eprintln!("scan: decoder worker stopped");
                self.dead = true;
                return None;
            }
        }
        if decode_submission_due(frame_no, self.decode_every, payload.is_some()) {
            let plane = self.preview.frame();
            let _ = self.decode.submit_latest(frame_no, plane);
        }
        payload
    }

    /// Read the keys once and answer whether the operator asked to stop.
    ///
    /// The diagnostic scanner keeps its historical any-K1-press cancel. Product scanning
    /// advertises `HOLD K1=HOME`, so there a tap is only a tap: cancellation requires
    /// [`Input::K1Hold`] (or a dead key device). Queued gestures are always drained so a tap or
    /// chord spent on the scan page cannot leak into the review page and become `Prev` or
    /// `Confirm`.
    fn cancelled(&mut self) -> bool {
        if self.dead {
            return true;
        }
        let state = match self.keys.sample() {
            Ok(state) => state,
            Err(error) => {
                // A dead key device is a cancel for the same reason it is in `action`: a screen
                // nobody can leave is worse than a scan that stopped early.
                eprintln!("scan: keys: {error}");
                self.dead = true;
                return true;
            }
        };
        scan_cancel(self.page.product, state.k1_down, self.keys.pending())
    }

    /// Put the counts on the glass and one line in the log.
    ///
    /// The line itself is [`scan_log_line`], pinned by a test: the board has no console, so
    /// this line *is* the run's record and its shape is a contract.
    fn progress(&mut self, progress: &Progress, step: Option<Step>) {
        eprintln!(
            "{}",
            scan_log_line(
                self.captures,
                self.started.elapsed().as_millis(),
                self.decode_ms,
                self.qr,
                self.decoded_frame,
                progress,
            )
        );
        self.page.total = progress.total;
        self.page.accepted = progress.accepted;
        self.page.duplicates = progress.duplicates;
        if self.page.product && step == Some(Step::Complete) {
            self.page.notice = Some(
                shlosilo::failure_text::seed_scan_computing()
                    .to_str()
                    .expect("forms scan notice is UTF-8"),
            );
        }
        let force_paint = self.captures == 1 || step == Some(Step::Complete);
        if scan_repaint_due(self.last_paint.elapsed(), force_paint) {
            self.show_page(progress.display_solved());
            self.last_paint = Instant::now();
        }
    }
}

/// Decide whether one scan poll cancels, after draining every queued gesture.
///
/// Product mode accepts only a completed K1 hold; the diagnostic scanner retains its
/// any-K1-press behaviour. The boolean level catches a press that is still down, while the
/// queued events catch taps and holds that began and ended between two captures.
fn scan_cancel(product: bool, k1_down: bool, pending: impl IntoIterator<Item = Input>) -> bool {
    let mut cancelled = !product && k1_down;
    for input in pending {
        match input {
            Input::K1Hold { .. } => cancelled = true,
            Input::Edge(event)
                if !product && event.key == KeyId::K1 && event.edge == KeyEdge::Pressed =>
            {
                cancelled = true;
            }
            _ => {}
        }
    }
    cancelled
}

/// One capture turn, as the log records it: the ordinal, session timestamp, the last completed
/// decode-path time and source capture (when a completion was polled this turn), whether rxing
/// read a symbol, and the session's counts.
///
/// Pure on purpose, the way `layout::overflow_message` is: the operator reads this line off a
/// file under `/root` after the run, so its fields are what the run can be judged by — a missing
/// `duplicate` or a `qr=` that stopped appearing would make a stuck scan look like a working one.
/// `accepted`/`solved`/`duplicate`/`ignored` are the assembler's counts ([`Progress`]) and `captures` is
/// this carrier's own (a capture that held nothing still advances it, which is exactly what makes
/// "the camera is delivering, the decoder is not seeing" distinguishable from "the camera
/// stopped"). `src_frame` identifies the capture that supplied the completion polled this turn,
/// so an asynchronous result cannot be mistaken for a decode of the current capture.
fn scan_log_line(
    captures: usize,
    t_ms: u128,
    decode_ms: Option<u128>,
    qr: Qr,
    src_frame: Option<usize>,
    progress: &Progress,
) -> String {
    let ms = match decode_ms {
        Some(ms) => ms.to_string(),
        // A turn with no completed decode has no decode time: printing the previous one would
        // report a measurement this turn did not observe.
        None => String::from("-"),
    };
    format!(
        "scan {captures}: t={t_ms} {ms} ms qr={qr} src={src_frame} accepted={accepted} \
         solved={solved} duplicate={duplicate} ignored={ignored} seen={seen} total={total}",
        qr = match qr {
            Qr::Ok => "ok",
            Qr::None => "none",
            Qr::Skip => "skip",
        },
        src_frame = src_frame.map_or_else(|| String::from("-"), |frame| frame.to_string()),
        accepted = progress.accepted,
        solved = progress.solved,
        duplicate = progress.duplicates,
        ignored = progress.ignored,
        seen = progress.seen,
        total = progress
            .total
            .map_or_else(|| String::from("-"), |total| total.to_string()),
    )
}

/// This board (or its headless stand-in) as a shell carrier.
pub struct LuckyFoxCarrier {
    platform: Platform,
    /// Where the one request comes from: a file, or the camera.
    transport: Transport,
    /// The request a camera session assembled, held so [`Carrier::next_request`] can lend it.
    ///
    /// The camera's session ends before the shell is handed anything (it borrows the camera, the
    /// sensor, the glass and the keys mutably while it runs), and `Request` borrows its two
    /// fields, so the bytes have to live in the carrier rather than in a session local.
    staged: Option<(String, Vec<u8>)>,
    /// The staged request has not yet been handed to the shell.
    staged_ready: bool,
    /// The latest product scan ended in forms' fixed failure vocabulary.
    scan_failed: bool,
    /// The latest product scan stopped after completing a plate import, not a request.
    scan_stopped: bool,
    /// Product page and scan behavior, selected by the product controller.
    product_mode: bool,
    /// Scripted product-page inputs, in their original order.
    scripted_inputs: VecDeque<ProductInput>,
    /// Scripted product scans, in their original order.
    scripted_scans: VecDeque<ScriptedScan>,
    /// Set when either scripted queue is exhausted; the shared loop then finishes successfully.
    dry_run_finished: bool,
    /// The page last drawn, for [`Platform::Dump`]'s scripted paging.
    last_page: Option<(usize, usize)>,
    /// Whether the last drawn page exceeded the glass and was replaced by the failure page.
    ///
    /// This is the action gate: an overflowing page may neither advance nor confirm on any
    /// platform. It is reset by every [`Carrier::draw`] from that page's composition.
    page_overflow: bool,
    /// Artifacts retained for reporting, in order.
    ///
    /// A session may answer exchange legs before it signs (design 2026-11-30 §2 I5), so "what
    /// left" is a sequence rather than one value: [`LuckyFoxCarrier::emitted`] answers the
    /// last one (the thing a wallet scans next). One-shot modes keep the whole sequence; the
    /// long-running product mode keeps only the latest entry so pairing legs cannot grow RAM
    /// without bound. [`LuckyFoxCarrier::emits`] counts every artifact either way.
    emitted: Vec<Emitted>,
    /// Total artifacts emitted, including entries product mode no longer retains.
    emitted_count: usize,
    /// Frames the carousel put on the glass (or printed), `None` when it did not run.
    frames: Option<usize>,
    /// A signed artifact retained only until the caller has dropped its key session.
    ///
    /// The payload copy is zeroized on every drop path: flush, discard, replacement, or the
    /// carrier itself being dropped.
    deferred: Option<(String, Zeroizing<Vec<u8>>)>,
    /// Set by [`Carrier::sign_finished`]; the next [`Carrier::emit`] retains instead of showing.
    defer_next_emit: bool,
    /// How the most recent carousel presentation stopped.
    last_carousel_exit: Option<CarouselExit>,
    /// How the panel carousel runs (`--dwell-ms` / `--cycles`).
    playback: Playback,
    /// Platform entropy handle. It owns no cached root; each fill opens the platform node anew.
    entropy: HwrngEntropySource,
    /// Runtime density/speed selection for the three product UR screens.
    qr_controls: QrControls,
}

impl LuckyFoxCarrier {
    /// Wire the board's panel, its keys and a request transport together.
    pub fn new(panel: Panel, keys: Keys, source: RequestSource) -> LuckyFoxCarrier {
        LuckyFoxCarrier {
            platform: Platform::Board {
                panel: Box::new(panel),
                keys,
            },
            transport: Transport::File(source),
            staged: None,
            staged_ready: false,
            scan_failed: false,
            scan_stopped: false,
            product_mode: false,
            scripted_inputs: VecDeque::new(),
            scripted_scans: VecDeque::new(),
            dry_run_finished: false,
            emitted: Vec::new(),
            emitted_count: 0,
            last_page: None,
            page_overflow: false,
            frames: None,
            deferred: None,
            defer_next_emit: false,
            last_carousel_exit: None,
            playback: Playback::default(),
            entropy: HwrngEntropySource,
            qr_controls: default_controls(),
        }
    }

    /// The same board, scanning instead of reading a file: the camera on `device` and the
    /// sensor node on `sensor` are opened **here**.
    ///
    /// Opening at construction is the whole point of this constructor: a board whose
    /// `/dev/video11` is not up, whose sub-device has no `analogue_gain`, or whose sensor cannot
    /// be read is a start-up failure with one ASCII line, not a scan page that sits at
    /// `FRAMES 0` for ever. The capture geometry is the caller's (`--width`/`--height`, default
    /// [`crate::camera::DEFAULT_WIDTH`] x [`crate::camera::DEFAULT_HEIGHT`]) for the reason `preview` gives:
    /// asking the ISP for a ratio it does not have *stretches* the picture, and a stretched
    /// symbol is a symbol that will not decode. It is a parameter rather than a constant because
    /// pixels per module decide whether a symbol is readable at all, and the sensor's full
    /// 2304x1296 is worth measuring against 1920x1080 on the glass-side of a scan. The scan page
    /// goes on the glass before the first capture, so the operator is looking at
    /// `SCAN REQUEST / FRAMES 0 / HOME: CANCEL` while the first frame is being decoded rather
    /// than at a dark screen that looks like a crash.
    pub fn scanning(
        panel: Panel,
        keys: Keys,
        device: &str,
        sensor: &str,
        width: u32,
        height: u32,
        options: ScanOptions,
    ) -> io::Result<LuckyFoxCarrier> {
        let camera = Camera::open(device, width, height)
            .map_err(|error| io::Error::new(error.kind(), format!("camera: {error}")))?;
        // Read-write and proven at open time: `SensorControls::open` already asks for both
        // controls, so "this node has no analogue_gain" is a start-up line.
        let mut controls = SensorControls::open(sensor)
            .map_err(|error| io::Error::new(error.kind(), format!("sensor: {error}")))?;
        let exposure = controls
            .exposure()
            .map_err(|error| io::Error::new(error.kind(), format!("sensor: {error}")))?;
        let gain = controls
            .gain()
            .map_err(|error| io::Error::new(error.kind(), format!("sensor: {error}")))?;

        eprintln!(
            "scan: {device} driver {:?} card {:?} ({}x{} NV12, {} B of Y per capture) sensor \
             {sensor} exposure {exposure} gain {gain} ae {:?} decode every {} capture(s)",
            camera.driver(),
            camera.card(),
            camera.width(),
            camera.height(),
            camera.y_bytes(),
            options.exposure_control,
            options.decode_every.max(1),
        );

        let mut panel = panel;
        // The viewfinder (and its exposure controller) owns the capture buffer, so it has to be
        // built here: `Preview` sizes itself from the geometry the camera just negotiated.
        let mut preview = Preview::new_with_control(
            camera.width() as usize,
            camera.height() as usize,
            exposure,
            gain,
            options.exposure_control,
        )
        .map_err(|error| io::Error::new(error.kind(), format!("preview: {error}")))?;
        // The page goes up before the first capture, picture area still blank: an operator
        // looking at a dark screen cannot tell "starting" from "crashed".
        paint_scan(&mut panel, Some(&mut preview), None, 0)?;

        Ok(Self::scanning_from_transport(
            panel,
            keys,
            Transport::Camera {
                camera,
                sensor: controls,
                preview: Box::new(preview),
                page: ScanPage::default(),
                decode_every: options.decode_every.max(1),
            },
        ))
    }

    /// Assemble the scanning carrier after its camera transport is open.
    ///
    /// Kept separate from device I/O so the production constructor's policy
    /// initialization is testable without a camera or sensor node.
    fn scanning_from_transport(panel: Panel, keys: Keys, transport: Transport) -> LuckyFoxCarrier {
        LuckyFoxCarrier {
            platform: Platform::Board {
                panel: Box::new(panel),
                keys,
            },
            transport,
            staged: None,
            staged_ready: false,
            scan_failed: false,
            scan_stopped: false,
            product_mode: false,
            scripted_inputs: VecDeque::new(),
            scripted_scans: VecDeque::new(),
            dry_run_finished: false,
            emitted: Vec::new(),
            emitted_count: 0,
            last_page: None,
            page_overflow: false,
            frames: None,
            deferred: None,
            defer_next_emit: false,
            last_carousel_exit: None,
            playback: Playback::default(),
            entropy: HwrngEntropySource,
            qr_controls: default_controls(),
        }
    }

    /// The same camera transport in product mode: plate classification and review status text.
    pub fn product_scanning(
        panel: Panel,
        keys: Keys,
        device: &str,
        sensor: &str,
        width: u32,
        height: u32,
        options: ScanOptions,
    ) -> io::Result<LuckyFoxCarrier> {
        let mut carrier =
            LuckyFoxCarrier::scanning(panel, keys, device, sensor, width, height, options)?;
        let Platform::Board { panel, .. } = &mut carrier.platform else {
            unreachable!("scanning constructs a board")
        };
        let Transport::Camera { page, preview, .. } = &mut carrier.transport else {
            unreachable!("scanning constructs a camera transport")
        };
        *page = ScanPage::product();
        paint_scan_product(panel, Some(preview.as_mut()), page, 0)?;
        carrier.product_mode = true;
        Ok(carrier)
    }

    /// A carrier with no hardware behind it: pages are printed, actions page forward.
    ///
    /// Used by `--dump-pages`, which must run on a host with no `/dev/spidev0.0` and no
    /// exportable pin, and which never confirms (so nothing is ever signed).
    pub fn dump(rows_per_page: usize, source: RequestSource) -> LuckyFoxCarrier {
        LuckyFoxCarrier {
            platform: Platform::Dump { rows_per_page },
            transport: Transport::File(source),
            staged: None,
            staged_ready: false,
            scan_failed: false,
            scan_stopped: false,
            product_mode: false,
            scripted_inputs: VecDeque::new(),
            scripted_scans: VecDeque::new(),
            dry_run_finished: false,
            emitted: Vec::new(),
            emitted_count: 0,
            last_page: None,
            page_overflow: false,
            frames: None,
            deferred: None,
            defer_next_emit: false,
            last_carousel_exit: None,
            playback: Playback::default(),
            entropy: HwrngEntropySource,
            qr_controls: default_controls(),
        }
    }

    /// A carrier with no hardware and no pages: it signs and prints the artifact's UR frames.
    ///
    /// Used by `--dump-frames`. No panel is opened and no key device is read, which is what
    /// lets a host run this and diff the frame stream against `flux/desktop`'s `--out`.
    pub fn dump_frames(source: RequestSource) -> LuckyFoxCarrier {
        LuckyFoxCarrier {
            platform: Platform::DumpFrames,
            transport: Transport::File(source),
            staged: None,
            staged_ready: false,
            scan_failed: false,
            scan_stopped: false,
            product_mode: false,
            scripted_inputs: VecDeque::new(),
            scripted_scans: VecDeque::new(),
            dry_run_finished: false,
            emitted: Vec::new(),
            emitted_count: 0,
            last_page: None,
            page_overflow: false,
            frames: None,
            deferred: None,
            defer_next_emit: false,
            last_carousel_exit: None,
            playback: Playback::default(),
            entropy: HwrngEntropySource,
            qr_controls: default_controls(),
        }
    }

    /// The real product loop without hardware: scripted inputs and scans, printed pages.
    pub fn product_dry_run(
        rows_per_page: usize,
        inputs: VecDeque<ProductInput>,
        scans: VecDeque<ScriptedScan>,
    ) -> LuckyFoxCarrier {
        LuckyFoxCarrier {
            platform: Platform::DryRun { rows_per_page },
            transport: Transport::File(RequestSource::none()),
            staged: None,
            staged_ready: false,
            scan_failed: false,
            scan_stopped: false,
            product_mode: true,
            scripted_inputs: inputs,
            scripted_scans: scans,
            dry_run_finished: false,
            emitted: Vec::new(),
            emitted_count: 0,
            last_page: None,
            page_overflow: false,
            frames: None,
            deferred: None,
            defer_next_emit: false,
            last_carousel_exit: None,
            playback: Playback::default(),
            entropy: HwrngEntropySource,
            qr_controls: default_controls(),
        }
    }

    /// Set how the panel carousel runs (`--dwell-ms`, `--cycles`).
    pub fn with_playback(mut self, playback: Playback) -> LuckyFoxCarrier {
        self.playback = playback;
        self
    }

    /// The last artifact emitted (`None` = nothing left the carrier).
    pub fn emitted(&self) -> Option<&Emitted> {
        self.emitted.last()
    }

    /// Artifacts retained for this run, in order.
    ///
    /// One-shot modes keep every entry. Product mode keeps only the latest entry to bound
    /// memory; use [`LuckyFoxCarrier::emits`] for the total count.
    pub fn emitted_all(&self) -> &[Emitted] {
        &self.emitted
    }

    /// Frames that reached the glass (or the dump), if the carousel ran.
    pub fn frames(&self) -> Option<usize> {
        self.frames
    }

    /// How the most recent carousel presentation stopped.
    pub fn last_carousel_exit(&self) -> Option<CarouselExit> {
        self.last_carousel_exit
    }

    /// Whether the latest product scan ended with forms' fixed failure vocabulary.
    pub fn scan_failed(&self) -> bool {
        self.scan_failed
    }

    /// Whether the latest product scan stopped after a completed plate import.
    ///
    /// Request assembly, cancellation, failure and scripted exhaustion all leave this false.
    pub fn scan_stopped(&self) -> bool {
        self.scan_stopped
    }

    /// Whether this carrier is the hardware-free product dry-run platform.
    pub fn is_dry_run(&self) -> bool {
        matches!(self.platform, Platform::DryRun { .. })
    }

    /// Whether a scripted queue was exhausted and the shared product loop should finish.
    pub fn dry_run_finished(&self) -> bool {
        self.dry_run_finished
    }

    /// Read one product-page gesture through the page-specific mapping.
    ///
    /// Product pages keep their vocabulary in [`crate::product::map_product_input`]; the
    /// carrier only supplies the board's key stream. A non-board carrier has no operator and
    /// reports that as an I/O error instead of inventing a product action.
    pub fn next_product_input(&mut self, page: ProductPage) -> io::Result<ProductInput> {
        if matches!(self.platform, Platform::DryRun { .. }) {
            let input = self.scripted_inputs.pop_front().unwrap_or_else(|| {
                self.dry_run_finished = true;
                ProductInput::None
            });
            return Ok(input);
        }
        let Platform::Board { keys, .. } = &mut self.platform else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "product input requires a board",
            ));
        };
        let input = keys.next()?;
        Ok(crate::product::map_product_input(page, input))
    }

    /// Whether a signed artifact is retained and ready to flush after session teardown.
    pub(crate) fn has_deferred_emit(&self) -> bool {
        self.deferred.is_some()
    }

    /// Present a signed artifact retained by [`Carrier::sign_finished`], if there is one.
    ///
    /// The caller invokes this only after dropping its key session. Deferred signed
    /// artifacts use the `SignedTx` QR controls even when their UR type would have
    /// selected another immediate-product screen. The retained payload remains inside
    /// [`Zeroizing`] until presentation returns, then is wiped on drop; a second call
    /// without a new deferred artifact does nothing. Returns the presented type name
    /// only when presentation produced frames.
    pub fn flush_deferred_emit(&mut self) -> Option<String> {
        self.defer_next_emit = false;
        let (type_name, bytes) = self.deferred.take()?;
        self.present_product_out(
            &OutPiece {
                type_name: &type_name,
                bytes: bytes.as_slice(),
            },
            QrScreenKind::SignedTx,
        );
        self.frames.is_some().then_some(type_name)
    }

    /// Present one plain-text export as a single static QR.
    ///
    /// Text shapes are already their wire representation, so there is no UR framing step and
    /// the bytes are never rewritten. Product board playback uses density-only `ExportText`
    /// controls with requested-to-higher fallback; non-product board playback keeps the legacy
    /// chord-only policy. `DumpFrames` and `DryRun` validate the selected density plus fallback,
    /// then print the original text as the one-frame artifact stream. Returns false when
    /// encoding, painting or dumping fails.
    pub fn present_static_text(&mut self, text: &str) -> bool {
        self.frames = None;
        self.last_carousel_exit = None;
        let playback = self.playback;
        let product = self.product_mode;
        let (frames, last_carousel_exit) = match &mut self.platform {
            Platform::Dump { .. } => {
                eprintln!("static qr: no panel here (--dump-pages never exports)");
                (None, None)
            }
            Platform::DumpFrames => {
                let encoding = match encode_static_text(text, self.qr_controls.density()) {
                    Ok(encoding) => encoding,
                    Err(error) => {
                        eprintln!("{error}");
                        return false;
                    }
                };
                log_static_text(text, encoding.drawn());
                let stdout = io::stdout();
                let mut sink = stdout.lock();
                if let Err(error) = write_static_text_output(&mut sink, text) {
                    eprintln!("dump-frames: {error}");
                    return false;
                }
                (Some(1), None)
            }
            Platform::DryRun { .. } => {
                let encoding = match encode_static_text(text, self.qr_controls.density()) {
                    Ok(encoding) => encoding,
                    Err(error) => {
                        eprintln!("{error}");
                        return false;
                    }
                };
                log_static_text(text, encoding.drawn());
                let stdout = io::stdout();
                let mut sink = stdout.lock();
                if let Err(error) = write_static_text_output(&mut sink, text) {
                    eprintln!("product-dry-run: {error}");
                    return false;
                }
                (Some(1), Some(CarouselExit::Chord))
            }
            Platform::Board { panel, keys } => {
                if product {
                    let result = Self::run_static_text_carousel(
                        panel,
                        keys,
                        text,
                        playback,
                        &mut self.qr_controls,
                    );
                    match result {
                        Some((frames, exit)) => (Some(frames), Some(exit)),
                        None => (None, None),
                    }
                } else {
                    let (version, modules) = match draw_legacy_static_text(panel, text) {
                        Ok(drawn) => drawn,
                        Err(error) => {
                            eprintln!("{error}");
                            return false;
                        }
                    };
                    eprintln!(
                        "static qr: chars={} version={version} modules={modules} px={modules}",
                        text.len()
                    );
                    if let Err(error) = panel.show() {
                        eprintln!("panel: {error}");
                        return false;
                    }
                    let exit = Self::wait_for_key(keys, playback.dwell_ms, EXPORT_CAROUSEL_POLICY);
                    (Some(1), Some(exit))
                }
            }
        };
        self.frames = frames;
        self.last_carousel_exit = last_carousel_exit;
        frames.is_some()
    }

    /// Present a raw account-export payload through the product UR carousel.
    ///
    /// Account exports use the `ExportUr` QR controls: short keys adjust the selected
    /// density/speed level, the chord changes mode, and long K1 or K2 returns home. Returns
    /// false when framing or rendering fails.
    pub fn present_export_ur(&mut self, type_name: &str, payload: &[u8]) -> bool {
        self.frames = None;
        self.last_carousel_exit = None;
        self.present_product_out(
            &OutPiece {
                type_name,
                bytes: payload,
            },
            QrScreenKind::ExportUr,
        );
        self.frames.is_some()
    }

    /// Drop a deferred artifact without displaying it and clear the presentation state.
    ///
    /// This is the failed-sign path: [`Carrier::sign_finished`] runs for refusals too, and the
    /// flag must not leak into the next pairing reply. Taking the buffer drops its
    /// [`Zeroizing`] owner immediately, so the bytes are wiped rather than merely unlinked.
    pub fn discard_deferred_emit(&mut self) {
        self.defer_next_emit = false;
        drop(self.deferred.take());
        self.frames = None;
        self.last_carousel_exit = None;
    }

    /// How many artifacts [`Carrier::emit`] has taken this run.
    ///
    /// A session may answer exchange legs before it signs (design 2026-11-30 §2 I5), so "what
    /// left" is a sequence: `0` = nothing, `1` = one artifact (the BTC/ETH shape), `> 1` = a
    /// pairing reply and then the signed artifact. [`LuckyFoxCarrier::emitted`] keeps the last
    /// one, which is the one a wallet scans.
    pub fn emits(&self) -> usize {
        self.emitted_count
    }

    /// Bytes the UR decode pools hold for one scan (the memory a device build would put in
    /// statics). The camera reports the layout without allocating pools; each scan owns them
    /// only until [`LuckyFoxCarrier::stage_scan_with_product`] returns.
    ///
    /// On the run line next to the shell's workspace total, because a carrier has to be able
    /// to say what its run costs — the two numbers together are the M2 memory story.
    pub fn request_pool_bytes(&self) -> usize {
        match &self.transport {
            Transport::File(source) => source.pool_bytes(),
            Transport::Camera { .. } => Pools::layout_bytes(),
        }
    }

    /// Scan with caller-owned product resources borrowed only for this session.
    ///
    /// Returns whether a request was assembled and staged for `next_request`.
    pub fn scan_product(
        &mut self,
        session: &mut Option<KeySession>,
        state: &mut ProductUiState,
    ) -> bool {
        self.staged = None;
        self.staged_ready = false;
        self.scan_failed = false;
        self.scan_stopped = false;
        state.begin_scan();
        if self.is_dry_run() {
            let Platform::DryRun { rows_per_page } = self.platform else {
                unreachable!("is_dry_run selected the dry-run platform")
            };
            loop {
                let Some(scan) = self.scripted_scans.pop_front() else {
                    self.dry_run_finished = true;
                    return false;
                };
                match scan {
                    ScriptedScan::Plate(text) => {
                        println!("DRY-SCAN plate");
                        let action = handle_text(text.as_bytes(), session, state);
                        self.scan_stopped = matches!(action, TextAction::Stop);
                        let page = ScanPage {
                            notice: state.notice,
                            session_live: session.is_some(),
                            ..ScanPage::product()
                        };
                        Self::print_product_scan(rows_per_page, &page, 0);
                        if self.scan_stopped {
                            return false;
                        }
                        continue;
                    }
                    ScriptedScan::Request(path) => {
                        state.clear_notice();
                        if session.is_none() {
                            state.wrong_plate();
                            let page = ScanPage {
                                notice: state.notice,
                                session_live: false,
                                ..ScanPage::product()
                            };
                            Self::print_product_scan(rows_per_page, &page, 0);
                            continue;
                        }
                        let mut source = RequestSource::file(path);
                        if let Some((type_name, payload)) = source.take() {
                            if !request_type_allowed(type_name, state.xmr_paired) {
                                let notice = if state.xmr_paired {
                                    state.wrong_unsigned()
                                } else {
                                    state.wrong_qr()
                                };
                                let page = ScanPage {
                                    notice: Some(notice),
                                    session_live: session.is_some(),
                                    ..ScanPage::product()
                                };
                                Self::print_product_scan(rows_per_page, &page, 0);
                                continue;
                            }
                            self.stage_request(type_name.to_owned(), payload.to_vec());
                            self.staged_ready = true;
                            let progress = source.progress();
                            let computing = shlosilo::failure_text::seed_scan_computing()
                                .to_str()
                                .expect("forms scan notice is UTF-8");
                            let page = ScanPage {
                                notice: Some(computing),
                                session_live: session.is_some(),
                                total: progress.total,
                                accepted: progress.accepted,
                                duplicates: progress.duplicates,
                                ..ScanPage::product()
                            };
                            Self::print_product_scan(rows_per_page, &page, progress.solved);
                            return true;
                        } else {
                            self.scan_failed = true;
                            let page = ScanPage {
                                failure: Some(scan::words(
                                    shlosilo::error::ShlosiloErrorKind::UrPayloadInvalidCbor,
                                )),
                                session_live: session.is_some(),
                                ..ScanPage::product()
                            };
                            Self::print_product_scan(rows_per_page, &page, 0);
                            return false;
                        }
                    }
                    ScriptedScan::Cancel => {
                        let page = ScanPage {
                            notice: Some("CANCELLED"),
                            session_live: session.is_some(),
                            ..ScanPage::product()
                        };
                        Self::print_product_scan(rows_per_page, &page, 0);
                        return false;
                    }
                }
            }
        }
        if let Transport::Camera { page, .. } = &mut self.transport {
            *page = ScanPage::product_scan(state, session.is_some());
        }
        self.stage_scan_with_product(Some(ProductScan { session, state }));
        self.staged_ready = self.staged.is_some();
        self.staged_ready
    }

    /// Run one camera session and stage what it assembled (development transport).
    fn stage_scan(&mut self) {
        self.stage_scan_with_product(None);
    }

    /// Store an assembled request without marking it ready for deferred lending.
    fn stage_request(&mut self, type_name: String, payload: Vec<u8>) {
        self.staged = Some((type_name, payload));
    }

    /// Run one camera session and stage what it assembled.
    ///
    /// Split out of [`Carrier::next_request`] so the borrows stay honest: a session needs the
    /// camera, the sensor, the glass and the keys at once — three disjoint fields of this
    /// carrier — while the request it produces has to outlive all of them, which is why it lands
    /// in `staged` instead of being lent straight out.
    ///
    /// Every ending is one ASCII line, and only a completed message stages anything:
    ///
    /// * [`Outcome::Assembled`] — the request is staged and the shell reviews it;
    /// * [`Outcome::Cancelled`] — the operator pressed K1; nothing was assembled;
    /// * [`Outcome::Failed`] — the set could not be finished; the scan page already carries
    ///   forms' fixed words for it ([`BoardScan::fail`]), and they are repeated on stderr so the
    ///   log says why the run stopped.
    fn stage_scan_with_product(&mut self, product: Option<ProductScan<'_>>) {
        let Transport::Camera {
            camera,
            sensor,
            preview,
            page,
            decode_every,
        } = &mut self.transport
        else {
            return;
        };
        let Platform::Board { panel, keys } = &mut self.platform else {
            // Unreachable: `scanning` is the only constructor of the camera transport and it
            // always builds a board. Said plainly rather than panicking on a board-less carrier.
            eprintln!("scan: a camera transport needs the board's panel and keys");
            return;
        };

        // The decoder pools are the bulk of a scan's memory. Keep them in this call's scope so
        // every ending, including a worker-start failure, releases them before the next screen.
        let mut pools = Pools::new();
        let outcome = {
            let mut frames = match BoardScan::new(BoardScanArgs {
                camera,
                sensor,
                panel,
                keys,
                preview: preview.as_mut(),
                page,
                product,
                decode_every: *decode_every,
            }) {
                Ok(frames) => frames,
                Err(error) => {
                    eprintln!("scan: decoder worker: {error}");
                    return;
                }
            };
            let outcome = scan::assemble(&mut pools, &mut frames);
            // The session's last act, while it still holds the glass: a failure stays on the
            // page, with its reason, after the loop that produced it is gone.
            if let Outcome::Failed { words } = &outcome {
                frames.fail(words);
            }
            outcome
        };

        self.scan_failed = matches!(&outcome, Outcome::Failed { .. });
        self.scan_stopped = matches!(&outcome, Outcome::Stopped);
        match outcome {
            Outcome::Assembled {
                type_name, payload, ..
            } => self.stage_request(type_name, payload),
            Outcome::Cancelled => {
                eprintln!("scan: cancelled at the scan page (nothing was assembled)");
            }
            Outcome::Stopped => {
                eprintln!("scan: stopped after handling non-request text");
            }
            Outcome::Failed { words } => {
                // One line, not the vocabulary's three: this is a log line, and the glass
                // already carries the words in their own shape.
                eprintln!("scan: {}", words.replace('\n', " / "));
            }
        }
    }

    /// Record one artifact and print its receipt on the platform's receipt stream.
    fn note_artifact(&mut self, out: &OutPiece<'_>) {
        // `fmt::Write` (not `io::Write`) is what formats into a String; both traits are in
        // scope under their own names, so this one is imported anonymously.
        use core::fmt::Write as _;

        let digest = shlosilo::encoding::sha256::hash(out.bytes);
        let mut hex = String::with_capacity(16);
        match &digest {
            Ok(bytes) => {
                for byte in bytes.iter().take(8) {
                    let _ = write!(hex, "{byte:02x}");
                }
            }
            Err(error) => {
                eprintln!("sha256: {:?}", error.kind);
                hex.push('-');
            }
        }
        let receipt = format!(
            "emit: {} {} bytes sha256={hex}",
            out.type_name,
            out.bytes.len()
        );
        match &self.platform {
            Platform::DumpFrames => eprintln!("{receipt}"),
            _ => println!("{receipt}"),
        }
        self.emitted_count += 1;
        if self.product_mode {
            self.emitted.clear();
        }
        self.emitted.push(Emitted {
            type_name: out.type_name.to_owned(),
            bytes: out.bytes.len(),
            digest: digest.ok(),
        });
    }

    /// Paint a composed page on the glass.
    ///
    /// Every row is drawn at the scale [`crate::layout`] assigned it, the footer row last, and
    /// the whole page is then checked against the panel's own outer-ring invariant rather
    /// than trusted: a page that lit row 0/127 or column 0/127 is reported, not shown.
    fn paint(panel: &mut Panel, composed: &Composed<'_>) -> Result<(), RenderError> {
        Self::compose_into(panel, composed)?;
        panel.show()?;
        Ok(())
    }

    /// Draw a composed page into the panel's frame buffer and verify the outer ring.
    ///
    /// Split from [`LuckyFoxCarrier::paint`] on purpose: this half needs no bus and no pin,
    /// so the geometry is testable on a host (`panel.show` is what drives DC/RST).
    fn compose_into(panel: &mut Panel, composed: &Composed<'_>) -> Result<(), RenderError> {
        panel.clear();
        let origins = layout::origins(&composed.rows);
        for (row, y) in composed.rows.iter().zip(origins) {
            if row.selected {
                panel.fill_rect(
                    TEXT_MARGIN,
                    y,
                    WIDTH as i32 - 2 * TEXT_MARGIN,
                    CELL_H * row.scale as i32,
                    true,
                );
                panel.draw_text_inverse(TEXT_MARGIN, y, row.text, row.scale);
            } else {
                panel.draw_text(TEXT_MARGIN, y, row.text, row.scale);
            }
        }
        panel.draw_text(
            TEXT_MARGIN,
            layout::FOOTER_TOP,
            &composed.footer[0],
            BODY_SCALE,
        );
        panel.draw_text(
            TEXT_MARGIN,
            layout::FOOTER2_TOP,
            &composed.footer[1],
            BODY_SCALE,
        );
        panel
            .edge_touch()
            .map_or(Ok(()), |edge| Err(RenderError::Edge(edge)))
    }

    /// Print a composed page exactly as the glass would show it.
    ///
    /// The format is the one `--dump-pages` documents: a header naming the page and the
    /// pagination that produced it, then one `NNN|`-prefixed line per unselected wrapped row
    /// (`SEL|` for rows of the selected input line) in draw order, then the two footer rows as
    /// `FOOT1|` and `FOOT2|`. Nothing here reformats text — the strings are the strings
    /// [`crate::layout`] handed the panel.
    fn print(rows_per_page: usize, composed: &Composed<'_>, page: &Page<'_>) -> io::Result<()> {
        Self::print_with_footer(rows_per_page, composed, page, false)
    }

    /// Print a page, keeping the scan receipt's historical single `FOOT|` row.
    fn print_with_footer(
        rows_per_page: usize,
        composed: &Composed<'_>,
        page: &Page<'_>,
        scan_receipt: bool,
    ) -> io::Result<()> {
        let stdout = io::stdout();
        let mut out = stdout.lock();
        writeln!(
            out,
            "PAGE {}/{} (rows={rows_per_page})",
            page.page, page.pages
        )?;
        for (index, row) in composed.rows.iter().enumerate() {
            if row.selected {
                writeln!(out, "SEL|{}", row.text)?;
            } else {
                writeln!(out, "{index:03}|{}", row.text)?;
            }
        }
        if scan_receipt {
            writeln!(out, "FOOT|{}", composed.footer[0])?;
        } else {
            writeln!(out, "FOOT1|{}", composed.footer[0])?;
            writeln!(out, "FOOT2|{}", composed.footer[1])?;
        }
        writeln!(out)?;
        out.flush()
    }

    /// Print one product-scan receipt through the same row composer and page format as `Dump`.
    fn print_product_scan(rows_per_page: usize, scan_page: &ScanPage, solved: usize) {
        let rows = scan_page_lines(scan_page, solved);
        let lines: Vec<&str> = rows.iter().map(String::as_str).collect();
        let page = Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 1,
            status: Some(scan_footer(scan_page)),
        };
        let composed = layout::compose(&page);
        if let Err(error) = Self::print_with_footer(rows_per_page, &composed, &page, true) {
            eprintln!("product-dry-run: {error}");
        }
    }

    /// Choose the UR shape for the caller's product boundary.
    fn new_carousel<'a>(out: &OutPiece<'a>, product: bool) -> Result<Carousel<'a>, CarouselError> {
        if product {
            Carousel::new_product(out.type_name, out.bytes)
        } else {
            Carousel::new(out.type_name, out.bytes)
        }
    }

    /// Print the frame texts, one per line, then `frames: N`.
    ///
    /// This is the stream `--dump-frames` exists for: the same frames the board would show,
    /// in the same order, with nothing else on stdout -- so it can be diffed character for
    /// character against another carrier's `--out`. Every frame is encoded on the way (that is
    /// how [`Drawn`] gets its numbers), so a dumped frame is also known to be drawable, and the
    /// same `frame i/n chars=.. version=.. modules=.. px=..` line the board prints goes to
    /// stderr: on stdout it would be a sixth shape a diff has to understand.
    ///
    /// Returns the frame count, or `None` when the artifact could not be framed (the reason is
    /// already one ASCII line on stderr).
    fn print_frames_with(out: &OutPiece<'_>, product: bool) -> Option<usize> {
        let mut carousel = match Self::new_carousel(out, product) {
            Ok(carousel) => carousel,
            Err(error) => {
                eprintln!("{}", error.message());
                return None;
            }
        };
        let frames = carousel.frames();
        let stdout = io::stdout();
        let mut sink = stdout.lock();
        for _ in 0..frames {
            // The text borrows the carousel's own buffer: ask for it, write it, ask again.
            let (text, drawn) = match carousel.next_frame() {
                Ok(frame) => frame,
                Err(error) => {
                    eprintln!("{}", error.message());
                    return None;
                }
            };
            eprintln!(
                "frame {}/{frames} chars={} version={} modules={} px={}",
                drawn.index, drawn.chars, drawn.version, drawn.modules, drawn.px
            );
            if let Err(error) = writeln!(sink, "{text}") {
                eprintln!("dump-frames: {error}");
                return None;
            }
        }
        // The count last: a comparison script can read it instead of counting lines.
        let closed = writeln!(sink, "frames: {frames}").and_then(|()| sink.flush());
        if let Err(error) = closed {
            eprintln!("dump-frames: {error}");
            return None;
        }
        Some(frames)
    }

    /// Present one artifact immediately, recording the frame count and exit reason.
    ///
    /// The policy is a board concern: dumps keep their existing scripted behavior and never
    /// report an interactive carousel exit.
    fn present_out(&mut self, out: &OutPiece<'_>, policy: CarouselPolicy) {
        self.present_out_with(out, policy, false);
    }

    /// Present one artifact, selecting the product UR shape only when requested.
    fn present_out_with(&mut self, out: &OutPiece<'_>, policy: CarouselPolicy, product: bool) {
        let playback = self.playback;
        let (frames, last_carousel_exit) = match &mut self.platform {
            Platform::Dump { .. } => {
                eprintln!("emit: no panel here (--dump-pages never signs, so this is a bug)");
                (None, None)
            }
            Platform::DumpFrames => (Self::print_frames_with(out, product), None),
            Platform::DryRun { .. } => {
                let frames = Self::print_frames_with(out, product);
                let exit = frames.is_some().then_some(CarouselExit::Chord);
                (frames, exit)
            }
            Platform::Board { panel, keys } => {
                let result = if product {
                    Self::run_carousel_with(panel, keys, out, playback, policy, true)
                } else {
                    Self::run_carousel(panel, keys, out, playback, policy)
                };
                match result {
                    Some((frames, exit)) => (Some(frames), Some(exit)),
                    None => (None, None),
                }
            }
        };
        self.frames = frames;
        self.last_carousel_exit = last_carousel_exit;
    }

    /// Present one product UR artifact with its screen-specific controls.
    ///
    /// Headless platforms keep their existing non-interactive behavior. Only the board
    /// path consumes keys, and it never uses the legacy any-key/chord dismissal policy.
    fn present_product_out(&mut self, out: &OutPiece<'_>, screen: QrScreenKind) {
        let playback = self.playback;
        let (frames, last_carousel_exit) = match &mut self.platform {
            Platform::Dump { .. } => {
                eprintln!("emit: no panel here (--dump-pages never signs, so this is a bug)");
                (None, None)
            }
            Platform::DumpFrames => (Self::print_frames_with(out, true), None),
            Platform::DryRun { .. } => {
                let frames = Self::print_frames_with(out, true);
                let exit = frames.is_some().then_some(CarouselExit::Chord);
                (frames, exit)
            }
            Platform::Board { panel, keys } => {
                let result = Self::run_product_carousel(
                    panel,
                    keys,
                    out,
                    playback,
                    screen,
                    &mut self.qr_controls,
                );
                match result {
                    Some((frames, exit)) => (Some(frames), Some(exit)),
                    None => (None, None),
                }
            }
        };
        self.frames = frames;
        self.last_carousel_exit = last_carousel_exit;
    }

    /// Run the frame set on the glass: each frame drawn for `playback.dwell_ms`, the set
    /// repeated `playback.cycles` times (0 = until the policy's dismissing gesture), one log
    /// line per frame.
    ///
    /// Every line names the frame and the numbers of the symbol that was actually drawn
    /// (`version=`, `modules=`, `px=`) -- a version that reads badly through a phone camera is
    /// then visible in the log instead of being a mystery on the glass. Returns the frame
    /// count and how the carousel stopped, or `None` if any frame failed.
    fn run_carousel(
        panel: &mut Panel,
        keys: &mut Keys,
        out: &OutPiece<'_>,
        playback: Playback,
        policy: CarouselPolicy,
    ) -> Option<(usize, CarouselExit)> {
        Self::run_carousel_with(panel, keys, out, playback, policy, false)
    }

    /// Run a frame set with the UR shape selected by the caller's product boundary.
    fn run_carousel_with(
        panel: &mut Panel,
        keys: &mut Keys,
        out: &OutPiece<'_>,
        playback: Playback,
        policy: CarouselPolicy,
        product: bool,
    ) -> Option<(usize, CarouselExit)> {
        let started = Instant::now();
        let mut carousel = match Self::new_carousel(out, product) {
            Ok(carousel) => carousel,
            Err(error) => {
                eprintln!("{}", error.message());
                return None;
            }
        };
        let frames = carousel.frames();
        eprintln!(
            "carousel: {frames} frame(s) of <= {} B (ur:{}), dwell {} ms, {}",
            carousel.fragment_len(),
            out.type_name,
            playback.dwell_ms,
            match playback.cycles {
                0 => String::from("until a key is pressed"),
                1 => String::from("1 cycle"),
                cycles => format!("{cycles} cycles"),
            }
        );

        if playback.cycles == 0 {
            Self::settle_keys(keys);
        }
        let mut passes = 0usize;
        loop {
            let first_pass = passes == 0;
            // A one-frame set looks the same on every pass, so re-drawing and re-logging it is
            // just noise in the log and traffic on the SPI bus; a set with more than one frame
            // has to keep cycling.
            let repaint = first_pass || frames > 1;
            for _ in 0..frames {
                if repaint {
                    // `draw` advances the carousel itself: one call, one frame.
                    let drawn = match carousel.draw(panel) {
                        Ok(drawn) => drawn,
                        Err(error) => {
                            eprintln!("{}", error.message());
                            return None;
                        }
                    };
                    if first_pass {
                        // Exactly what went to the glass, by number -- once per frame, on the
                        // pass that reports the set.
                        println!(
                            "frame {}/{frames} chars={} version={} modules={} px={}",
                            drawn.index, drawn.chars, drawn.version, drawn.modules, drawn.px
                        );
                    }
                    if let Err(error) = panel.show() {
                        eprintln!("panel: {error}");
                        return None;
                    }
                }
                // `--cycles 0` watches the keys while the frame is up; a fixed run spends
                // the dwell in one sleep and completes without an interactive exit.
                let watch = match playback.cycles {
                    0 => Some(&mut *keys),
                    _ => None,
                };
                if let Some(exit) = Self::dwell(playback.dwell_ms, watch, policy) {
                    // The gesture that dismisses the carousel is *this* page's key, not the
                    // scan page's. It has to be let go of and taken off the queue here, or
                    // the scan that resumes underneath reads the same press as its own
                    // cancel — which ends the session and throws away the pairing leg's
                    // key-image records (measured on the board: `scan: cancelled at the scan
                    // page` right after the carousel, then a fresh session with nothing
                    // retained).
                    Self::settle_keys(keys);
                    eprintln!(
                        "carousel: exit={exit:?} elapsed_ms={}",
                        started.elapsed().as_millis()
                    );
                    return Some((frames, exit));
                }
            }
            passes += 1;
            if playback.cycles != 0 && passes >= playback.cycles {
                eprintln!(
                    "carousel: exit=Completed elapsed_ms={}",
                    started.elapsed().as_millis()
                );
                return Some((frames, CarouselExit::Completed));
            }
        }
    }

    /// Run a product frame set with runtime density/speed controls.
    ///
    /// Product playback keeps [`Playback::cycles`] semantics: zero watches fresh key
    /// events until Home/Continue (or a key failure), while a fixed cycle count sleeps
    /// each speed-selected dwell and completes without interaction. Density changes
    /// rebuild the carousel and redraw frame one; speed changes affect later dwells only.
    fn run_product_carousel(
        panel: &mut Panel,
        keys: &mut Keys,
        out: &OutPiece<'_>,
        playback: Playback,
        screen: QrScreenKind,
        controls: &mut QrControls,
    ) -> Option<(usize, CarouselExit)> {
        Self::run_product_carousel_with_logger(
            panel,
            keys,
            out,
            playback,
            screen,
            controls,
            |line| {
                println!("{line}");
            },
        )
    }

    fn run_product_carousel_with_logger(
        panel: &mut Panel,
        keys: &mut Keys,
        out: &OutPiece<'_>,
        playback: Playback,
        screen: QrScreenKind,
        controls: &mut QrControls,
        mut log: impl FnMut(String),
    ) -> Option<(usize, CarouselExit)> {
        let started = Instant::now();
        let mut carousel = match Carousel::new_product_with_density(
            out.type_name,
            out.bytes,
            controls.density(),
        ) {
            Ok(carousel) => carousel,
            Err(error) => {
                eprintln!("{}", error.message());
                return None;
            }
        };
        let mut frames = carousel.frames();
        if !Self::settle_product_keys(keys) {
            eprintln!("carousel: keys did not settle before product presentation");
            return None;
        }
        let until = match screen {
            QrScreenKind::KeyImages => "until Home/Continue",
            QrScreenKind::SignedTx | QrScreenKind::ExportUr | QrScreenKind::ExportText => {
                "until Home"
            }
        };
        eprintln!(
            "carousel: {frames} frame(s) of <= {} B (ur:{}), dwell {} ms, {}",
            carousel.fragment_len(),
            out.type_name,
            speed_dwell_ms(controls.speed()),
            match playback.cycles {
                0 => until.to_owned(),
                1 => String::from("1 cycle"),
                cycles => format!("{cycles} cycles"),
            }
        );

        let mut passes = 0usize;
        let mut logged_initial_pass = false;
        let mut force_repaint = false;
        'passes: loop {
            let first_pass = passes == 0;
            let repaint = first_pass || frames > 1;
            let mut frame_index = 0;
            while frame_index < frames {
                if repaint || force_repaint {
                    force_repaint = false;
                    let drawn = match carousel.draw(panel) {
                        Ok(drawn) => drawn,
                        Err(error) => {
                            eprintln!("{}", error.message());
                            return None;
                        }
                    };
                    if !logged_initial_pass {
                        log(format!(
                            "frame {}/{frames} chars={} version={} modules={} px={}",
                            drawn.index, drawn.chars, drawn.version, drawn.modules, drawn.px
                        ));
                    }
                    if let Err(error) = panel.show() {
                        eprintln!("panel: {error}");
                        return None;
                    }
                }
                let watch = match playback.cycles {
                    0 => Some(&mut *keys),
                    _ => None,
                };
                match Self::product_dwell(
                    speed_dwell_ms(controls.speed()),
                    watch,
                    screen,
                    controls,
                    &mut carousel,
                ) {
                    ProductDwell::None => {}
                    ProductDwell::DensityChanged => {
                        frames = carousel.frames();
                        if let Err(error) = show_qr_feedback(
                            panel,
                            QrControlEvent::DensityChanged(controls.density()),
                        ) {
                            eprintln!("panel: {error}");
                            return None;
                        }
                        force_repaint = true;
                        logged_initial_pass = true;
                        continue 'passes;
                    }
                    ProductDwell::SpeedChanged => {
                        if let Err(error) =
                            show_qr_feedback(panel, QrControlEvent::SpeedChanged(controls.speed()))
                        {
                            eprintln!("panel: {error}");
                            return None;
                        }
                        force_repaint = true;
                    }
                    ProductDwell::ModeChanged => {
                        if let Err(error) =
                            show_qr_feedback(panel, QrControlEvent::ModeChanged(controls.mode()))
                        {
                            eprintln!("panel: {error}");
                            return None;
                        }
                        force_repaint = true;
                    }
                    ProductDwell::Exit(exit) => {
                        let exit = Self::settle_product_exit(keys, exit);
                        eprintln!(
                            "carousel: exit={exit:?} elapsed_ms={}",
                            started.elapsed().as_millis()
                        );
                        return Some((frames, exit));
                    }
                }
                frame_index += 1;
            }
            logged_initial_pass = true;
            passes += 1;
            if playback.cycles != 0 && passes >= playback.cycles {
                let exit = Self::settle_product_exit(keys, CarouselExit::Completed);
                eprintln!(
                    "carousel: exit={exit:?} elapsed_ms={}",
                    started.elapsed().as_millis()
                );
                return Some((frames, exit));
            }
        }
    }

    /// Run a static-text product export with density-only controls.
    ///
    /// The text is never rewritten. A density change redraws the single symbol through
    /// the same requested-to-higher fallback helper; chord is a policy no-op, while either
    /// hold returns home.
    fn run_static_text_carousel(
        panel: &mut Panel,
        keys: &mut Keys,
        text: &str,
        playback: Playback,
        controls: &mut QrControls,
    ) -> Option<(usize, CarouselExit)> {
        if !Self::settle_product_keys(keys) {
            eprintln!("static qr: keys did not settle before product presentation");
            return None;
        }
        let drawn = match draw_static_text(panel, text, controls.density()) {
            Ok(drawn) => drawn,
            Err(error) => {
                eprintln!("{error}");
                return None;
            }
        };
        log_static_text(text, drawn);
        if let Err(error) = panel.show() {
            eprintln!("panel: {error}");
            return None;
        }

        loop {
            match Self::static_text_dwell(playback.dwell_ms.max(1), Some(keys), controls) {
                StaticTextDwell::None => {}
                StaticTextDwell::DensityChanged => {
                    let (encoding, event) =
                        match encode_static_text_with_feedback(text, controls.density()) {
                            Ok(result) => result,
                            Err(error) => {
                                eprintln!("{error}");
                                return None;
                            }
                        };
                    if let Err(error) = show_qr_feedback(panel, event) {
                        eprintln!("panel: {error}");
                        return None;
                    }
                    let drawn = encoding.drawn();
                    encoding.frame.blit(panel);
                    log_static_text(text, drawn);
                    if let Err(error) = panel.show() {
                        eprintln!("panel: {error}");
                        return None;
                    }
                }
                StaticTextDwell::Exit(exit) => {
                    let exit = Self::settle_product_exit(keys, exit);
                    eprintln!("static qr: exit={exit:?}");
                    return Some((1, exit));
                }
            }
        }
    }

    /// Spend one static-text dwell consuming only fresh product key events.
    fn static_text_dwell(
        dwell_ms: u64,
        watch: Option<&mut Keys>,
        controls: &mut QrControls,
    ) -> StaticTextDwell {
        let Some(keys) = watch else {
            thread::sleep(Duration::from_millis(dwell_ms));
            return StaticTextDwell::None;
        };
        let deadline = Instant::now() + Duration::from_millis(dwell_ms);
        while Instant::now() < deadline {
            match keys.sample() {
                Ok(_) => {}
                Err(error) => {
                    eprintln!("keys: {error}");
                    return StaticTextDwell::Exit(CarouselExit::Cancel);
                }
            }
            let mut density_changed = false;
            while let Some(input) = keys.pending() {
                let Some(control) = map_input(input) else {
                    continue;
                };
                match controls.apply(QrScreenKind::ExportText, control) {
                    QrControlEvent::None => {}
                    QrControlEvent::DensityChanged(_) => density_changed = true,
                    QrControlEvent::SpeedChanged(_) | QrControlEvent::ModeChanged(_) => {}
                    QrControlEvent::Home => return StaticTextDwell::Exit(CarouselExit::Cancel),
                    QrControlEvent::Continue => {}
                }
            }
            if density_changed {
                return StaticTextDwell::DensityChanged;
            }
            thread::sleep(Duration::from_millis(10));
        }
        StaticTextDwell::None
    }

    /// Log the live product control state after a density/speed/mode change.
    fn log_product_controls(event: QrControlEvent, controls: &QrControls, carousel: &Carousel<'_>) {
        eprintln!(
            "carousel: {event:?} density={:?} speed={:?} mode={:?} frames={}",
            controls.density(),
            controls.speed(),
            controls.mode(),
            carousel.frames()
        );
    }

    /// Spend one product frame's dwell consuming only fresh key events.
    fn product_dwell(
        dwell_ms: u64,
        watch: Option<&mut Keys>,
        screen: QrScreenKind,
        controls: &mut QrControls,
        carousel: &mut Carousel<'_>,
    ) -> ProductDwell {
        let Some(keys) = watch else {
            thread::sleep(Duration::from_millis(dwell_ms));
            return ProductDwell::None;
        };
        let deadline = Instant::now() + Duration::from_millis(dwell_ms);
        while Instant::now() < deadline {
            match keys.sample() {
                Ok(_) => {}
                Err(error) => {
                    eprintln!("keys: {error}");
                    return ProductDwell::Exit(CarouselExit::Cancel);
                }
            }
            while let Some(input) = keys.pending() {
                let Some(control) = map_input(input) else {
                    continue;
                };
                let event = controls.apply(screen, control);
                match event {
                    QrControlEvent::None => {}
                    QrControlEvent::DensityChanged(level) => {
                        if let Err(error) = carousel.set_density(level) {
                            eprintln!("{}", error.message());
                            return ProductDwell::Exit(CarouselExit::Cancel);
                        }
                        Self::log_product_controls(event, controls, carousel);
                        return ProductDwell::DensityChanged;
                    }
                    QrControlEvent::SpeedChanged(_) => {
                        Self::log_product_controls(event, controls, carousel);
                        return ProductDwell::SpeedChanged;
                    }
                    QrControlEvent::ModeChanged(_) => {
                        Self::log_product_controls(event, controls, carousel);
                        return ProductDwell::ModeChanged;
                    }
                    QrControlEvent::Home => return ProductDwell::Exit(CarouselExit::Cancel),
                    QrControlEvent::Continue => return ProductDwell::Exit(CarouselExit::Next),
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        ProductDwell::None
    }

    /// Spend one frame's dwell on the glass.
    ///
    /// With `watch` the wait is sampled every 10 ms. Pending gesture events are drained on
    /// every sample so a chord is still recognized when both keys have already been released;
    /// only press edges observed during this dwell dismiss the page, never levels held from
    /// before it. A key device that fails returns [`CarouselExit::Cancel`], because a carousel
    /// nobody can stop is worse than a carousel that stopped early.
    fn dwell(
        dwell_ms: u64,
        watch: Option<&mut Keys>,
        policy: CarouselPolicy,
    ) -> Option<CarouselExit> {
        let Some(keys) = watch else {
            thread::sleep(Duration::from_millis(dwell_ms));
            return None;
        };
        let deadline = Instant::now() + Duration::from_millis(dwell_ms);
        while Instant::now() < deadline {
            match keys.sample() {
                Ok(_) => {}
                Err(error) => {
                    eprintln!("keys: {error}");
                    return Some(CarouselExit::Cancel);
                }
            }
            let mut k1_pressed = false;
            let mut k2_pressed = false;
            let mut chord = false;
            let mut hold = false;
            while let Some(input) = keys.pending() {
                match input {
                    Input::Chord { .. } => chord = true,
                    Input::K1Hold { .. } => hold = true,
                    Input::K2Hold { .. } => {}
                    Input::Edge(event) if event.edge == KeyEdge::Pressed => match event.key {
                        KeyId::K1 => k1_pressed = true,
                        KeyId::K2 => k2_pressed = true,
                    },
                    Input::Edge(_) => {}
                }
            }
            if let Some(exit) = carousel_exit(policy, k1_pressed, k2_pressed, chord, hold) {
                return Some(exit);
            }
            thread::sleep(Duration::from_millis(10));
        }
        None
    }

    /// Hold one static symbol until the selected key policy dismisses it.
    fn wait_for_key(keys: &mut Keys, dwell_ms: u64, policy: CarouselPolicy) -> CarouselExit {
        Self::settle_keys(keys);
        loop {
            if let Some(exit) = Self::dwell(dwell_ms.max(1), Some(keys), policy) {
                Self::settle_keys(keys);
                return exit;
            }
        }
    }

    /// Hand the keys back in the state the next page expects: nothing held, nothing queued.
    ///
    /// A carousel dismisses on a *press*, but the page that follows acts on *edges* — and the
    /// scan page reads a held key as its cancel. So the press is waited out (bounded, so a stuck
    /// key cannot hang the run) and the events it produced are drained. This is the same reason
    /// the scan page drains its own queue after a K1 cancel: one physical press must not be
    /// spent twice by two pages.
    fn settle_keys(keys: &mut Keys) {
        let deadline = Instant::now() + Duration::from_millis(SETTLE_KEYS_MS);
        while Instant::now() < deadline {
            if keys.sample().is_err() {
                break;
            }
            let state = keys.state();
            if !state.k1_down && !state.k2_down {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        while keys.pending().is_some() {}
    }

    /// Settle product-page keys without letting a stale single-key gesture leak forward.
    ///
    /// The longer deadline covers a real hold threshold plus the ordinary settle window.
    /// Pending events are drained on every sample, and success requires an observed sample
    /// with both keys released. Timeout or I/O failure is fail-closed.
    fn settle_product_keys(keys: &mut Keys) -> bool {
        let deadline =
            Instant::now() + Duration::from_millis(CANCEL_HOLD_MS as u64 + SETTLE_KEYS_MS);
        loop {
            match keys.sample() {
                Ok(_) => {}
                Err(error) => {
                    eprintln!("keys: {error}");
                    while keys.pending().is_some() {}
                    return false;
                }
            }
            while keys.pending().is_some() {}
            let state = keys.state();
            if !state.k1_down && !state.k2_down {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Settle keys after a product exit without changing the operator's semantic choice.
    ///
    /// Drain queued events without waiting for release. Hold and chord gestures already own
    /// their releases in `Keys`, so the next page cannot spend the same gesture twice; blocking
    /// here would only delay the semantic exit. Preserve `Next` on `KeyImages` and `Cancel` on
    /// final pages exactly as the operator chose.
    fn settle_product_exit(keys: &mut Keys, exit: CarouselExit) -> CarouselExit {
        while keys.pending().is_some() {}
        exit
    }

    /// The headless answer: turn the page while there is one, then `then`.
    ///
    /// `--dump-pages` ends with [`Action::Cancel`] (it never signs) and `--dump-frames` with
    /// [`Action::Confirm`] (its subject is the artifact). Both must make progress, which is
    /// what the seam requires of any action source without an operator.
    fn scripted(last_page: Option<(usize, usize)>, then: Action) -> Action {
        match last_page {
            Some((page, pages)) if page < pages => Action::Next,
            _ => then,
        }
    }

    /// Draw one page, optionally marking an input line as the current selection.
    ///
    /// Every wrapped row belonging to `selected_line` is rendered as selected.
    /// This compatibility wrapper preserves the original infallible API; the
    /// shell's review path uses [`LuckyFoxCarrier::draw_with_selection_checked`].
    pub fn draw_with_selection(&mut self, page: &Page<'_>, selected_line: Option<usize>) {
        let _ = self.draw_with_selection_checked(page, selected_line);
    }

    /// Draw one page and fail closed when it cannot be shown in full.
    pub fn draw_with_selection_checked(
        &mut self,
        page: &Page<'_>,
        selected_line: Option<usize>,
    ) -> Result<(), ShellError> {
        // Wrapping first: the guard below must see the rows this page actually needs, not the
        // lines the shell paginated.
        let mut composed = layout::compose_with_selection(page, selected_line);
        // `--dump-pages` is the host mirror of product review, so it must print the same
        // contextual actions as the board even though it is not the product lifecycle.
        let product_review = self.product_mode || matches!(&self.platform, Platform::Dump { .. });
        apply_contextual_footer(&mut composed, page, product_review);
        report_overflow(&composed);
        self.last_page = Some((page.page, page.pages));
        self.page_overflow = composed.overflow.is_some();

        if self.page_overflow {
            match &mut self.platform {
                Platform::Board { panel, .. } => {
                    panel.clear();
                    panel.draw_block_centred(&OVERFLOW_SCREEN, BODY_SCALE);
                    if let Err(error) = panel.show() {
                        eprintln!("panel: {error}");
                        return Err(ShellError::RenderFailed);
                    }
                }
                // Headless stdout is either the page dump or the artifact frame stream. Neither
                // may receive a truncated review; the fixed stderr diagnostic above is enough.
                Platform::Dump { .. } | Platform::DumpFrames | Platform::DryRun { .. } => {}
            }
            return Err(ShellError::RenderFailed);
        }

        match &mut self.platform {
            Platform::Dump { rows_per_page } | Platform::DryRun { rows_per_page } => {
                if let Err(error) = Self::print(*rows_per_page, &composed, page) {
                    eprintln!("dump: {error}");
                    return Err(ShellError::RenderFailed);
                }
            }
            Platform::DumpFrames => {
                // stdout belongs to the frame stream in this platform, so the pages a signing
                // operator would have seen are walked but not printed: `--dump-frames` is
                // about the artifact, `--dump-pages` is about the rows.
            }
            Platform::Board { panel, .. } => {
                if let Err(error) = Self::paint(panel, &composed) {
                    // One ASCII line on stderr: what failed, and (for a layout overflow)
                    // which edge proved it. The screen is then given a plain failure line — a
                    // page that overflowed the glass or a bus that refused the frame is not
                    // something the operator may mistake for a review.
                    let report = match &error {
                        RenderError::Edge(edge) => format!(
                            "panel: text page lit the panel's {edge} (outer ring must stay dark)"
                        ),
                        RenderError::Io(error) => format!("panel: {error}"),
                    };
                    let screen = render_failure_screen(&error);
                    eprintln!("{report}");
                    panel.clear();
                    panel.draw_block_centred(&[screen], BODY_SCALE);
                    if let Err(error) = panel.show() {
                        eprintln!("panel: {error}");
                    }
                    return Err(ShellError::RenderFailed);
                }
            }
        }
        Ok(())
    }
}

/// One static-text QR encoding plus the density tier that actually fit.
pub struct StaticTextEncoding {
    pub frame: QrFrame,
    pub effective_density: DensityLevel,
}

/// Geometry of the static-text frame that was actually encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticTextDrawn {
    pub effective_density: DensityLevel,
    pub version: u8,
    pub modules: usize,
    pub module_px: usize,
    pub drawn_px: usize,
}

/// Encode static text at the requested density, falling forward to higher tiers.
///
/// The text bytes are passed unchanged to [`QrFrame::encode_scaled`]. The first
/// successful tier is the effective density; if D3 fails, its error is returned.
pub fn encode_static_text(
    text: &str,
    requested: DensityLevel,
) -> Result<StaticTextEncoding, QrError> {
    let mut level = requested;
    loop {
        let spec = density_spec(level);
        match QrFrame::encode_scaled(text, spec.version, spec.module_px) {
            Ok(frame) => {
                return Ok(StaticTextEncoding {
                    frame,
                    effective_density: level,
                })
            }
            Err(error) if level == DensityLevel::L3 => return Err(error),
            Err(_) => level = DensityLevel::L3,
        }
    }
}

impl StaticTextEncoding {
    fn drawn(&self) -> StaticTextDrawn {
        StaticTextDrawn {
            effective_density: self.effective_density,
            version: self.frame.version(),
            modules: self.frame.modules(),
            module_px: self.frame.module_px(),
            drawn_px: self.frame.drawn_px(),
        }
    }
}

/// Encode static text and select feedback from the density that actually fit.
fn encode_static_text_with_feedback(
    text: &str,
    requested: DensityLevel,
) -> Result<(StaticTextEncoding, QrControlEvent), QrError> {
    let encoding = encode_static_text(text, requested)?;
    let event = QrControlEvent::DensityChanged(encoding.effective_density);
    Ok((encoding, event))
}

/// Fixed transient feedback lines for a QR control event.
///
/// `None`, Home and Continue deliberately have no feedback page.
pub fn feedback_lines(event: QrControlEvent) -> Option<&'static [&'static str]> {
    static D2_FEEDBACK: [&str; 2] = [density_label(DensityLevel::L2), "RESCAN"];
    static D3_FEEDBACK: [&str; 2] = [density_label(DensityLevel::L3), "RESCAN"];
    static S1_FEEDBACK: [&str; 1] = [speed_label(SpeedLevel::L1)];
    static S2_FEEDBACK: [&str; 1] = [speed_label(SpeedLevel::L2)];
    static S3_FEEDBACK: [&str; 1] = [speed_label(SpeedLevel::L3)];

    match event {
        QrControlEvent::DensityChanged(level) => Some(match level {
            DensityLevel::L2 => &D2_FEEDBACK,
            DensityLevel::L3 => &D3_FEEDBACK,
        }),
        QrControlEvent::SpeedChanged(level) => Some(match level {
            SpeedLevel::L1 => &S1_FEEDBACK,
            SpeedLevel::L2 => &S2_FEEDBACK,
            SpeedLevel::L3 => &S3_FEEDBACK,
        }),
        QrControlEvent::ModeChanged(AdjustMode::Density) => Some(&["DENSITY"]),
        QrControlEvent::ModeChanged(AdjustMode::Speed) => Some(&["SPEED"]),
        QrControlEvent::None | QrControlEvent::Home | QrControlEvent::Continue => None,
    }
}

/// Replace the QR with a full-screen transient feedback page for 400 ms.
pub fn show_qr_feedback(panel: &mut Panel, event: QrControlEvent) -> io::Result<()> {
    show_qr_feedback_with_sleep(panel, event, thread::sleep)
}

fn show_qr_feedback_with_sleep(
    panel: &mut Panel,
    event: QrControlEvent,
    mut sleep: impl FnMut(Duration),
) -> io::Result<()> {
    let Some(lines) = feedback_lines(event) else {
        return Ok(());
    };
    panel.clear();
    panel.draw_block_centred(lines, BODY_SCALE);
    panel.show()?;
    sleep(Duration::from_millis(QR_FEEDBACK_MS));
    Ok(())
}

fn log_static_text(text: &str, drawn: StaticTextDrawn) {
    eprintln!(
        "static qr: chars={} density={:?} version={} modules={} px={} module_px={}",
        text.len(),
        drawn.effective_density,
        drawn.version,
        drawn.modules,
        drawn.drawn_px,
        drawn.module_px
    );
}

/// Draw static text with density fallback and report the tier that actually fit.
fn draw_static_text(
    panel: &mut Panel,
    text: &str,
    requested: DensityLevel,
) -> Result<StaticTextDrawn, QrError> {
    let encoding = encode_static_text(text, requested)?;
    let drawn = encoding.drawn();
    encoding.frame.blit(panel);
    Ok(drawn)
}

/// Draw static text through the unchanged legacy/diagnostic encoder.
fn draw_legacy_static_text(panel: &mut Panel, text: &str) -> Result<(u8, usize), QrError> {
    let frame = QrFrame::encode(text)?;
    frame.blit(panel);
    Ok((frame.version(), frame.modules()))
}

/// Write the one-frame static-text artifact stream without rewriting its bytes.
fn write_static_text_output(sink: &mut impl Write, text: &str) -> io::Result<()> {
    writeln!(sink, "{text}\nframes: 1")?;
    sink.flush()
}

/// One fixed ASCII line on stderr when a page needed more rows than the glass holds.
///
/// The page is not degraded into a truncated review: the carrier replaces it with a fixed
/// failure screen on the board, prints nothing to stdout in headless modes, and cancels.
fn report_overflow(composed: &Composed<'_>) {
    if let Some(overflow) = &composed.overflow {
        eprintln!("{}", layout::overflow_message(overflow));
    }
}

impl Carrier for LuckyFoxCarrier {
    /// Hand the shell the next request this carrier's transport has for it.
    ///
    /// # One request per call, one session per run
    ///
    /// The shell runs a *session*: it may ask for a request more than once, because the XMR
    /// flow is an exchange leg followed by a signing leg, and the operator scans them one
    /// after the other without a power cycle (design 2026-11-30 §3.3). So there is no latch
    /// here any more:
    ///
    /// * `--in` hands over the file's next assembled message
    ///   ([`crate::request::RequestSource::take`]) — a file is a stream of messages, and the
    ///   end of it is [`None`];
    /// * `--scan` runs one camera session per call and stages what it assembled; the
    ///   operator's cancel (K1 at the scan page) or a set that cannot be finished is
    ///   [`None`], which ends the session. The staged message is **cleared first**, so a
    ///   cancelled session can never lend the previous one's bytes.
    ///
    /// [`None`] therefore always means "this run has nothing more to hand over", which is
    /// what the shell reads as the end of the session. A mode with no transport answers
    /// `None` too — the honest outcome.
    fn next_request(&mut self) -> Option<Request<'_>> {
        // Product scans stage explicitly; lend that stage once before considering a new scan.
        if self.staged_ready {
            self.staged_ready = false;
            let (type_name, payload) = self.staged.as_ref()?;
            return Some(Request {
                type_name: type_name.as_str(),
                payload: payload.as_slice(),
            });
        }

        // The camera first, because its session needs the whole carrier and stages its request
        // into `self.staged`: a scan borrows the camera, the sensor, the glass and the keys
        // mutably for as long as it runs, and `Request` borrows its two fields, so the bytes have
        // to outlive the session.
        if matches!(&self.transport, Transport::Camera { .. }) {
            self.staged = None;
            self.stage_scan();
            let (type_name, payload) = self.staged.as_ref()?;
            return Some(Request {
                type_name: type_name.as_str(),
                payload: payload.as_slice(),
            });
        }

        // The file transport stages and lends its request in one step: the bytes live in the
        // `RequestSource`, so the borrow the shell gets is the carrier's own.
        let Transport::File(source) = &mut self.transport else {
            return None;
        };
        let (type_name, payload) = source.take()?;
        Some(Request { type_name, payload })
    }

    fn draw(&mut self, page: &Page<'_>) {
        self.draw_with_selection(page, None);
    }

    fn draw_checked(&mut self, page: &Page<'_>) -> Result<(), ShellError> {
        self.draw_with_selection_checked(page, None)
    }

    /// Read the next semantic action.
    ///
    /// | operator gesture | action |
    /// |---|---|
    /// | K1 down and up (tap) | [`Action::Prev`] |
    /// | K2 down and up (tap) | [`Action::Next`] |
    /// | both keys down within 80 ms | [`Action::Confirm`] |
    /// | K1 held for 700 ms | [`Action::Cancel`] |
    /// | K2 held for 700 ms | no action (temporary; [`crate::keys::Input::K2Hold`] is ignored) |
    ///
    /// K1 is the back/abort key and K2 the forward/confirm key; the chord exists because
    /// confirming is the one action that must not be reachable by a single stray press, and
    /// a deliberate two-finger press was measured to land within 31 ms.
    ///
    /// A press edge carries no action on its own (it is reported so a diagnostic page can
    /// see it). A chord, K1Hold, or K2Hold owns its release, so that release reports no second
    /// action. A chord keeps ownership through partial releases and re-presses until both keys
    /// are up; one gesture must never produce two actions.
    ///
    /// This blocks while it waits: an operator may look at a page for a minute. A key device
    /// that *fails* is the case the seam's "make progress" rule is about, so a read error
    /// answers [`Action::Cancel`] rather than waiting forever.
    ///
    /// [`Platform::Dump`] has no operator: it turns the page until the last one and then
    /// answers [`Action::Cancel`], so `--dump-pages` prints every page and signs nothing.
    /// [`Platform::DumpFrames`] turns the pages the same way and then answers
    /// [`Action::Confirm`]: its subject is the artifact, so it must reach the signature.
    ///
    /// An overflowing page is the exception on every platform: it answers [`Action::Cancel`]
    /// without advancing or confirming. On the board the fixed failure screen stays up until
    /// one semantic key action acknowledges it.
    fn action(&mut self) -> Action {
        let last_page = self.last_page;
        let overflow = self.page_overflow;
        let keys = match &mut self.platform {
            Platform::Board { keys, .. } => keys,
            Platform::Dump { .. } => {
                return if overflow {
                    Action::Cancel
                } else {
                    Self::scripted(last_page, Action::Cancel)
                };
            }
            Platform::DumpFrames => {
                return if overflow {
                    Action::Cancel
                } else {
                    Self::scripted(last_page, Action::Confirm)
                };
            }
            Platform::DryRun { .. } => {
                return if overflow {
                    Action::Cancel
                } else {
                    Self::scripted(last_page, Action::Confirm)
                };
            }
        };
        loop {
            match keys.next() {
                Ok(Input::Chord { .. }) => {
                    return if overflow {
                        Action::Cancel
                    } else {
                        Action::Confirm
                    };
                }
                Ok(Input::K1Hold { .. }) => return Action::Cancel,
                Ok(Input::K2Hold { .. }) => continue,
                Ok(Input::Edge(event)) => match (event.key, event.edge) {
                    (crate::keys::KeyId::K1, KeyEdge::Released) => {
                        return if overflow {
                            Action::Cancel
                        } else {
                            Action::Prev
                        };
                    }
                    (crate::keys::KeyId::K2, KeyEdge::Released) => {
                        return if overflow {
                            Action::Cancel
                        } else {
                            Action::Next
                        };
                    }
                    // Press edges: nothing to do yet, keep waiting.
                    _ => continue,
                },
                Err(error) => {
                    eprintln!("keys: {error}");
                    return Action::Cancel;
                }
            }
        }
    }

    /// Read one fresh root for a randomized request from the carrier's platform source.
    ///
    /// The shell calls this only after review/classification and exchange deduplication. A source
    /// error is mapped to the shell's fail-closed `None`; the handle retains no failure state, so
    /// the next randomized request can retry. The shell/product loop prints the single failure line.
    fn fill_entropy(&mut self) -> Option<[u8; 32]> {
        self.entropy.fill_request().ok().map(|root| *root)
    }

    /// The shell calls this after every signing attempt, before a refusal page or an emit.
    /// A successful artifact is therefore retained until the caller has dropped its session;
    /// a failed attempt is cleared by [`LuckyFoxCarrier::discard_deferred_emit`].
    fn sign_finished(&mut self) {
        self.defer_next_emit = self.product_mode;
    }

    /// Take the artifact: say what arrived, then put it on the glass as a QR carousel.
    ///
    /// The first line is the checkable receipt (`type`, byte count, first 16 hex of the
    /// payload digest). It goes to stdout, except in [`Platform::DumpFrames`] where stdout is
    /// the frame stream that gets diffed and the receipt therefore goes to stderr.
    ///
    /// Then the artifact leaves as what a wallet can actually scan:
    ///
    /// * [`Platform::Board`] runs [`crate::carousel::Carousel`] on the panel -- every frame
    ///   drawn for its legacy or speed-selected dwell, the set repeated `cycles` times (0 =
    ///   until the applicable exit gesture), one log line per frame. The last frame stays on
    ///   the glass, so what the operator is left looking at is the artifact itself.
    /// * [`Platform::DumpFrames`] prints the frame texts, one per line, then `frames: N`.
    /// * [`Platform::Dump`] has no panel to run anything on, and `--dump-pages` stops before
    ///   signing, so this cannot be reached by construction; it says so instead of inventing
    ///   a carousel.
    fn emit(&mut self, out: &OutPiece<'_>) {
        self.note_artifact(out);

        if self.defer_next_emit {
            self.defer_next_emit = false;
            self.deferred = Some((out.type_name.to_owned(), Zeroizing::new(out.bytes.to_vec())));
            self.frames = None;
            self.last_carousel_exit = None;
            return;
        }
        let product = self.product_mode;
        if product {
            self.present_product_out(out, product_qr_screen(out.type_name));
        } else {
            self.present_out(out, carousel_policy(out.type_name));
        }
    }
}

// Rust resolves an inline module's `#[path]` against a synthetic
// `carrier/tests/` directory, so this test-only helper module stays beside the
// inline test module. Production builds do not compile it.
#[cfg(test)]
#[allow(dead_code)]
#[path = "../../../tests/common/capability_sign.rs"]
mod capability_sign;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::capability_sign;
    use super::*;
    use crate::keys::{KeyState, Keys};
    use crate::product::ProductUiState;
    use crate::scan::TextAction;
    use shlosilo::types::key_session::KeySession;
    use shlosilo_flux_shell::qr_controls::{
        AdjustMode, DensityLevel, QrControlEvent, QrControlInput, QrScreenKind, SpeedLevel,
    };

    #[test]
    fn scan_repaint_throttle_waits_for_the_interval() {
        assert!(!scan_repaint_due(Duration::from_millis(99), false));
        assert!(scan_repaint_due(Duration::from_millis(100), false));
        assert!(scan_repaint_due(Duration::from_millis(101), false));
    }

    #[test]
    fn scan_repaint_force_paints_first_and_final_frames() {
        assert!(scan_repaint_due(Duration::ZERO, true));
        assert!(scan_repaint_due(Duration::from_millis(1), true));
    }

    #[test]
    fn checked_draw_reports_overflow_as_render_failed() {
        let mut carrier = LuckyFoxCarrier::dump(64, RequestSource::none());
        let lines = vec!["X"; layout::ROWS_MAX + 1];
        let page = Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 1,
            status: None,
        };
        assert_eq!(carrier.draw_checked(&page), Err(ShellError::RenderFailed));
        assert!(carrier.page_overflow);
    }

    #[test]
    fn render_failure_screen_is_uppercase_for_an_edge_overflow() {
        assert_eq!(
            render_failure_screen(&RenderError::Edge("top")),
            "PAGE TOO WIDE"
        );
    }

    #[test]
    fn render_failure_screen_is_uppercase_for_an_io_failure() {
        assert_eq!(
            render_failure_screen(&RenderError::Io(std::io::Error::other("bus"))),
            "PANEL ERROR"
        );
    }

    #[test]
    fn decode_idle_requires_two_consecutive_no_symbol_decodes() {
        assert_eq!(decode_idle(0, false, Qr::None), (1, false));
        assert_eq!(decode_idle(1, false, Qr::None), (2, true));
        assert_eq!(decode_idle(0, true, Qr::None), (1, true));
        assert_eq!(decode_idle(1, true, Qr::None), (2, true));
        assert_eq!(decode_idle(2, true, Qr::None), (3, true));
    }

    #[test]
    fn decode_idle_symbol_resets_misses_and_clears_idle() {
        assert_eq!(decode_idle(2, true, Qr::Ok), (0, false));
    }

    #[test]
    fn skipped_decode_cadence_does_not_change_idle_state() {
        assert_eq!(decode_idle(1, false, Qr::Skip), (1, false));
        assert_eq!(decode_idle(2, true, Qr::Skip), (2, true));
    }

    #[test]
    fn wrong_stage_notice_clears_after_two_no_symbol_captures() {
        let mut state = ProductUiState::new();
        state.camera();
        let words = state.wrong_unsigned();
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let mut page = ScanPage {
            notice: Some(words),
            session_live: true,
            idle: false,
            ..ScanPage::product()
        };
        let mut product = ProductScan {
            session: &mut session,
            state: &mut state,
        };

        assert_eq!(
            advance_decode_idle(&mut page, Some(&mut product), 0, Qr::None),
            (1, false)
        );
        assert_eq!(page.notice, Some("WRONG QR: UNSIGNED TX"));
        assert_eq!(product.state.notice, Some("WRONG QR: UNSIGNED TX"));

        assert_eq!(
            advance_decode_idle(&mut page, Some(&mut product), 1, Qr::None),
            (2, true)
        );
        assert_eq!(page.notice, None);
        assert_eq!(product.state.notice, None);
        assert!(!product.state.plate_latched);
        assert_eq!(product_scan_lines(&page, 0)[1], "POINT CAMERA AT QR");
    }

    #[test]
    fn latched_plate_notice_clears_after_two_no_symbol_captures() {
        let mut state = ProductUiState::new();
        state.camera();
        state.latch_plate("KEY LOADED");
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let mut page = ScanPage {
            notice: Some("KEY LOADED"),
            session_live: true,
            idle: false,
            ..ScanPage::product()
        };
        let mut product = ProductScan {
            session: &mut session,
            state: &mut state,
        };

        assert!(product.state.plate_latched);
        assert_eq!(
            advance_decode_idle(&mut page, Some(&mut product), 0, Qr::None),
            (1, false)
        );
        assert_eq!(page.notice, Some("KEY LOADED"));
        assert_eq!(product.state.notice, Some("KEY LOADED"));
        assert!(product.state.plate_latched);

        assert_eq!(
            advance_decode_idle(&mut page, Some(&mut product), 1, Qr::None),
            (2, true)
        );
        assert_eq!(page.notice, None);
        assert_eq!(product.state.notice, None);
        assert!(!product.state.plate_latched);
        assert_eq!(product_scan_lines(&page, 0)[1], "POINT CAMERA AT QR");
    }

    #[test]
    fn latched_plate_notice_survives_scan_restart() {
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), VecDeque::new());
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let mut state = ProductUiState::new();
        state.camera();
        state.accept_type("crypto-psbt");
        state.latch_plate("KEY LOADED");

        assert!(!carrier.scan_product(&mut session, &mut state));

        assert_eq!(state.notice, Some("KEY LOADED"));
        assert!(state.plate_latched);
        assert!(state.type_matches_active("xmr-output"));
        let page = ScanPage::product_scan(&state, session.is_some());
        assert_eq!(page.notice, Some("KEY LOADED"));
        assert!(page.session_live);
    }

    #[test]
    fn product_scan_entry_clears_the_active_type() {
        let scans = VecDeque::from([crate::dry_run::ScriptedScan::Cancel]);
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), scans);
        let mut session = None;
        let mut state = ProductUiState::new();
        state.camera();
        state.accept_type("crypto-psbt");
        assert!(!state.type_matches_active("xmr-output"));

        assert!(!carrier.scan_product(&mut session, &mut state));

        assert!(state.type_matches_active("xmr-output"));
    }

    /// A carrier whose screen is a frame buffer and whose transport is empty: the page
    /// geometry — the one thing that could silently overflow the glass — is testable here
    /// without a bus, a camera or a request.
    fn detached() -> LuckyFoxCarrier {
        LuckyFoxCarrier::new(Panel::detached(), Keys::detached(), RequestSource::none())
    }

    #[test]
    fn production_carrier_constructors_use_generated_qr_defaults() {
        let carriers = [
            LuckyFoxCarrier::new(Panel::detached(), Keys::detached(), RequestSource::none()),
            LuckyFoxCarrier::scanning_from_transport(
                Panel::detached(),
                Keys::detached(),
                Transport::File(RequestSource::none()),
            ),
            LuckyFoxCarrier::dump(6, RequestSource::none()),
            LuckyFoxCarrier::dump_frames(RequestSource::none()),
            LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), VecDeque::new()),
        ];
        for (index, carrier) in carriers.iter().enumerate() {
            assert_eq!(
                carrier.qr_controls.density(),
                crate::qr_controls::default_density(),
                "constructor {index} density"
            );
            assert_eq!(
                carrier.qr_controls.speed(),
                crate::qr_controls::default_speed(),
                "constructor {index} speed"
            );
        }
    }

    /// A board carousel that draws one complete pass and cannot wait for input forever.
    fn one_cycle() -> LuckyFoxCarrier {
        LuckyFoxCarrier::new(
            Panel::detached(),
            Keys::detached_scripted(vec![KeyState::default(); 2]),
            RequestSource::none(),
        )
        .with_playback(Playback {
            dwell_ms: 0,
            cycles: 1,
        })
    }

    fn expected_carousel_frame(type_name: &str, payload: &[u8], product: bool) -> Vec<u8> {
        let mut panel = Panel::detached();
        let mut carousel = if product {
            Carousel::new_product(type_name, payload).expect("the product artifact is framable")
        } else {
            Carousel::new(type_name, payload).expect("the legacy artifact is framable")
        };
        carousel
            .draw(&mut panel)
            .expect("the expected frame is drawable");
        panel.frame().to_vec()
    }

    #[test]
    fn immediate_emit_uses_multipart_only_in_product_mode() {
        for product in [true, false] {
            for (type_name, payload) in [
                ("xmr-keyimage", b"pairing reply".as_slice()),
                ("xmr-txsigned", b"signed artifact".as_slice()),
            ] {
                let mut carrier = LuckyFoxCarrier::new(
                    Panel::detached_ok(),
                    Keys::detached_scripted(vec![KeyState::default(); 2]),
                    RequestSource::none(),
                )
                .with_playback(Playback {
                    dwell_ms: 0,
                    cycles: 1,
                });
                carrier.product_mode = product;
                carrier.emit(&OutPiece {
                    type_name,
                    bytes: payload,
                });
                assert_eq!(carrier.frames(), Some(1), "product={product} {type_name}");
                let Platform::Board { panel, .. } = &carrier.platform else {
                    unreachable!("this test constructed a board carrier")
                };
                assert!(
                    panel.frame()
                        == expected_carousel_frame(type_name, payload, product).as_slice(),
                    "product={product} {type_name}"
                );
            }
        }
    }

    #[test]
    fn product_export_ur_uses_multipart_shape() {
        let mut carrier = LuckyFoxCarrier::new(
            Panel::detached_ok(),
            Keys::detached_scripted(vec![KeyState::default(); 2]),
            RequestSource::none(),
        )
        .with_playback(Playback {
            dwell_ms: 0,
            cycles: 1,
        });
        carrier.product_mode = true;
        assert!(carrier.present_export_ur("xmr-output", b"account export"));
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        assert!(
            panel.frame()
                == expected_carousel_frame("xmr-output", b"account export", true).as_slice()
        );
    }

    fn previous_confirm_then_k2() -> Vec<KeyState> {
        let both = KeyState {
            k1_down: true,
            k2_down: true,
        };
        let idle = KeyState::default();
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        vec![both, idle, idle, k2, idle]
    }

    /// A stale confirm chord, two idle samples to reset gesture ownership, then a fresh chord.
    fn fresh_chord_after_stale_chord(stale_chord_samples: usize) -> Vec<KeyState> {
        let both = KeyState {
            k1_down: true,
            k2_down: true,
        };
        let idle = KeyState::default();
        let mut samples = vec![both; stale_chord_samples];
        samples.extend([idle, idle, both, idle]);
        samples
    }

    /// Hold the old confirm chord beyond the real settle window, then release it twice and
    /// press K2. More than one settle window's worth of samples keeps an early exit observable
    /// even after the carousel's post-exit settle has drained its own share.
    fn held_confirm_then_k2() -> Vec<KeyState> {
        let both = KeyState {
            k1_down: true,
            k2_down: true,
        };
        let idle = KeyState::default();
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let mut samples = vec![both; 160];
        samples.extend([idle, idle, k2, idle]);
        samples
    }

    #[test]
    fn interactive_carousel_ignores_previous_page_confirm_chord() {
        let mut panel = Panel::detached_ok();
        let mut keys = Keys::detached_scripted(previous_confirm_then_k2());
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: b"signed artifact",
        };

        let (frames, exit) = LuckyFoxCarrier::run_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 1,
                cycles: 0,
            },
            CarouselPolicy::AnyKey,
        )
        .expect("the carousel renders");

        assert_eq!(frames, 1);
        assert_eq!(exit, CarouselExit::AnyKey);
    }

    #[test]
    fn static_qr_wait_ignores_previous_page_confirm_chord() {
        let mut keys = Keys::detached_scripted(fresh_chord_after_stale_chord(1));
        let exit = LuckyFoxCarrier::wait_for_key(&mut keys, 1, EXPORT_CAROUSEL_POLICY);
        assert_eq!(exit, CarouselExit::Chord);
    }

    #[test]
    fn interactive_carousel_ignores_confirm_chord_held_past_settle() {
        let mut panel = Panel::detached_ok();
        let mut keys = Keys::detached_scripted(held_confirm_then_k2());
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: b"signed artifact",
        };
        let started = Instant::now();

        let (frames, exit) = LuckyFoxCarrier::run_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 1,
                cycles: 0,
            },
            CarouselPolicy::AnyKey,
        )
        .expect("the carousel renders");

        assert_eq!(frames, 1);
        assert_eq!(exit, CarouselExit::AnyKey);
        assert!(started.elapsed() >= Duration::from_millis(SETTLE_KEYS_MS));
        assert!(
            keys.scripted_remaining() <= 1,
            "stale held levels dismissed the carousel with {} scripted samples left",
            keys.scripted_remaining()
        );
    }

    #[test]
    fn static_qr_wait_ignores_confirm_chord_held_past_settle() {
        let mut keys = Keys::detached_scripted(fresh_chord_after_stale_chord(160));
        let started = Instant::now();
        let exit = LuckyFoxCarrier::wait_for_key(&mut keys, 1, EXPORT_CAROUSEL_POLICY);

        assert_eq!(exit, CarouselExit::Chord);
        assert!(started.elapsed() >= Duration::from_millis(SETTLE_KEYS_MS));
        assert!(
            keys.scripted_remaining() <= 1,
            "stale held levels dismissed the static QR with {} scripted samples left",
            keys.scripted_remaining()
        );
    }

    #[test]
    fn interactive_carousel_pairing_ignores_confirm_chord_held_past_settle() {
        let mut panel = Panel::detached_ok();
        let mut keys = Keys::detached_scripted(held_confirm_then_k2());
        let out = OutPiece {
            type_name: "xmr-keyimage",
            bytes: b"pairing reply",
        };

        let (frames, exit) = LuckyFoxCarrier::run_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 1,
                cycles: 0,
            },
            CarouselPolicy::Pairing,
        )
        .expect("the carousel renders");

        assert_eq!(frames, 1);
        assert_eq!(exit, CarouselExit::Next);
        assert!(
            keys.scripted_remaining() <= 1,
            "stale held levels dismissed the pairing carousel with {} scripted samples left",
            keys.scripted_remaining()
        );
    }

    #[test]
    fn product_qr_screen_dispatch_and_key_table_match_d5() {
        assert_eq!(product_qr_screen("xmr-keyimage"), QrScreenKind::KeyImages);
        for type_name in ["xmr-txsigned", "crypto-psbt", "eth-signature", "xmr-output"] {
            assert_eq!(
                product_qr_screen(type_name),
                QrScreenKind::SignedTx,
                "{type_name}"
            );
        }

        for kind in [
            QrScreenKind::SignedTx,
            QrScreenKind::ExportUr,
            QrScreenKind::ExportText,
            QrScreenKind::KeyImages,
        ] {
            let mut controls = default_controls();
            assert_eq!(
                controls.apply(kind, QrControlInput::Decrease),
                QrControlEvent::DensityChanged(DensityLevel::L2),
                "{kind:?} short K1"
            );
            assert_eq!(
                controls.apply(kind, QrControlInput::Increase),
                QrControlEvent::DensityChanged(DensityLevel::L3),
                "{kind:?} short K2"
            );
            assert_eq!(
                controls.apply(kind, QrControlInput::ToggleMode),
                if kind == QrScreenKind::ExportText {
                    QrControlEvent::None
                } else {
                    QrControlEvent::ModeChanged(AdjustMode::Speed)
                },
                "{kind:?} chord"
            );
            assert_eq!(
                controls.apply(kind, QrControlInput::Home),
                QrControlEvent::Home,
                "{kind:?} long K1"
            );
            assert_eq!(
                controls.apply(kind, QrControlInput::Continue),
                if kind == QrScreenKind::KeyImages {
                    QrControlEvent::Continue
                } else {
                    QrControlEvent::Home
                },
                "{kind:?} long K2"
            );
        }
    }

    fn product_payload(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    fn expected_product_frame(payload: &[u8], density: DensityLevel, index: usize) -> Vec<u8> {
        expected_product_frame_for("xmr-txsigned", payload, density, index)
    }

    fn expected_product_frame_for(
        type_name: &str,
        payload: &[u8],
        density: DensityLevel,
        index: usize,
    ) -> Vec<u8> {
        let mut carousel = Carousel::new_product_with_density(type_name, payload, density)
            .expect("the expected product artifact is framable");
        for _ in 1..index {
            carousel.next_frame().expect("the expected prior frame");
        }
        let mut panel = Panel::detached();
        carousel.draw(&mut panel).expect("the expected frame draws");
        panel.frame().to_vec()
    }

    fn expected_feedback_frame(lines: &[&str]) -> Vec<u8> {
        let mut panel = Panel::detached();
        panel.clear();
        panel.draw_block_centred(lines, BODY_SCALE);
        panel.frame().to_vec()
    }

    #[test]
    fn qr_feedback_lines_match_the_fixed_labels() {
        assert_eq!(
            feedback_lines(QrControlEvent::DensityChanged(DensityLevel::L2)),
            Some(&["D2", "RESCAN"][..])
        );
        assert_eq!(
            feedback_lines(QrControlEvent::DensityChanged(DensityLevel::L3)),
            Some(&["D3", "RESCAN"][..])
        );
        assert_eq!(
            feedback_lines(QrControlEvent::SpeedChanged(SpeedLevel::L1)),
            Some(&["S1"][..])
        );
        assert_eq!(
            feedback_lines(QrControlEvent::SpeedChanged(SpeedLevel::L2)),
            Some(&["S2"][..])
        );
        assert_eq!(
            feedback_lines(QrControlEvent::SpeedChanged(SpeedLevel::L3)),
            Some(&["S3"][..])
        );
        assert_eq!(
            feedback_lines(QrControlEvent::ModeChanged(AdjustMode::Density)),
            Some(&["DENSITY"][..])
        );
        assert_eq!(
            feedback_lines(QrControlEvent::ModeChanged(AdjustMode::Speed)),
            Some(&["SPEED"][..])
        );
        for event in [
            QrControlEvent::None,
            QrControlEvent::Home,
            QrControlEvent::Continue,
        ] {
            assert_eq!(feedback_lines(event), None, "{event:?}");
        }
    }

    #[test]
    fn show_qr_feedback_replaces_the_qr_with_a_full_screen_text_frame() {
        let mut panel = Panel::detached_ok();
        QrFrame::encode_scaled("feedback oracle", 25, 1)
            .expect("the QR frame fits")
            .blit(&mut panel);
        let qr = panel.frame().to_vec();

        let mut sleeps = Vec::new();
        show_qr_feedback_with_sleep(
            &mut panel,
            QrControlEvent::DensityChanged(DensityLevel::L2),
            |duration| sleeps.push(duration),
        )
        .expect("feedback renders");

        let mut expected = Panel::detached();
        expected.clear();
        expected.draw_block_centred(&["D2", "RESCAN"], BODY_SCALE);
        assert_eq!(sleeps, vec![Duration::from_millis(400)]);
        assert_eq!(panel.frame(), expected.frame());
        assert_ne!(panel.frame(), qr.as_slice());

        for event in [
            QrControlEvent::None,
            QrControlEvent::Home,
            QrControlEvent::Continue,
        ] {
            let mut panel = Panel::detached_ok();
            let mut sleeps = Vec::new();
            show_qr_feedback_with_sleep(&mut panel, event, |duration| sleeps.push(duration))
                .expect("no-op feedback succeeds");
            assert!(sleeps.is_empty(), "{event:?} must not sleep");
            assert!(panel.show_history().is_empty(), "{event:?} must not show");
        }
    }

    #[test]
    fn product_carousel_real_keys_ignore_stale_chord_and_restart_density_at_frame_one() {
        let both = KeyState {
            k1_down: true,
            k2_down: true,
        };
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(vec![both, idle, idle, k1, idle]);
        let payload = product_payload(2_000);
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: &payload,
        };
        let mut controls = default_controls();
        let mut panel = Panel::detached_ok();
        let started = Instant::now();

        let (frames, exit) = LuckyFoxCarrier::run_product_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 120,
                cycles: 0,
            },
            QrScreenKind::SignedTx,
            &mut controls,
        )
        .expect("the product carousel renders");

        assert_eq!(exit, CarouselExit::Cancel, "the scripted key stream ended");
        assert!(started.elapsed() >= Duration::from_millis(QR_FEEDBACK_MS));
        assert_ne!(
            exit,
            CarouselExit::Chord,
            "a product chord must not dismiss"
        );
        assert_ne!(exit, CarouselExit::AnyKey, "a product tap must not dismiss");
        assert!(
            frames > 1,
            "the density change must rebuild a multi-frame set"
        );
        assert_eq!(controls.density(), DensityLevel::L2);
        assert_eq!(controls.mode(), AdjustMode::Density);
        assert_eq!(
            panel.frame(),
            expected_product_frame(&payload, DensityLevel::L2, 1).as_slice(),
            "a density change must redraw frame one of the rebuilt set"
        );
        let history = panel.show_history();
        assert_eq!(history.len(), 3, "initial QR, feedback, rebuilt frame one");
        assert_eq!(
            history[0].as_slice(),
            expected_product_frame(&payload, DensityLevel::L3, 1).as_slice()
        );
        assert_eq!(
            history[1].as_slice(),
            expected_feedback_frame(&["D2", "RESCAN"]).as_slice()
        );
        assert_eq!(
            history[2].as_slice(),
            expected_product_frame(&payload, DensityLevel::L2, 1).as_slice()
        );
    }

    #[test]
    fn product_carousel_single_frame_logs_only_initial_pass_and_idle_does_not_repaint() {
        let idle = KeyState::default();
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let mut samples = vec![idle, idle, k1, idle, k1, idle];
        samples.extend(vec![idle; 20]);
        let mut keys = Keys::detached_scripted(samples);
        let payload = product_payload(8);
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: &payload,
        };
        let mut controls = default_controls();
        let mut panel = Panel::detached_ok();
        let mut logs = Vec::new();

        let (frames, exit) = LuckyFoxCarrier::run_product_carousel_with_logger(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 120,
                cycles: 0,
            },
            QrScreenKind::SignedTx,
            &mut controls,
            |line| logs.push(line),
        )
        .expect("the product carousel renders");

        assert_eq!(frames, 1);
        assert_eq!(exit, CarouselExit::Cancel);
        assert_eq!(controls.density(), DensityLevel::L2);
        let mut initial = Carousel::new_product_with_density(
            "xmr-txsigned",
            &payload,
            crate::qr_controls::default_density(),
        )
        .expect("the initial frame is framable");
        let drawn = initial
            .draw(&mut Panel::detached())
            .expect("the initial frame draws");
        assert_eq!(
            logs,
            vec![format!(
                "frame {}/1 chars={} version={} modules={} px={}",
                drawn.index, drawn.chars, drawn.version, drawn.modules, drawn.px
            )],
            "density restarts must not repeat initial-pass frame geometry"
        );

        let history = panel.show_history();
        assert_eq!(
            history.len(),
            3,
            "initial QR plus one feedback/redraw pair; the boundary tap is a no-op"
        );
        assert_eq!(
            history[0].as_slice(),
            expected_product_frame(&payload, crate::qr_controls::default_density(), 1).as_slice()
        );
        assert_eq!(
            history[1].as_slice(),
            expected_feedback_frame(&["D2", "RESCAN"]).as_slice()
        );
        assert_eq!(
            history[2].as_slice(),
            expected_product_frame(&payload, DensityLevel::L2, 1).as_slice(),
            "later idle passes must not redraw the one-frame set"
        );
    }

    #[test]
    fn product_carousel_logs_every_frame_of_the_initial_multi_frame_pass() {
        let payload = product_payload(2_000);
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: &payload,
        };
        let mut expected_carousel =
            Carousel::new_product_with_density("xmr-txsigned", &payload, DensityLevel::L3)
                .expect("the initial frame set is framable");
        let expected_frames = expected_carousel.frames();
        let mut expected_logs = Vec::new();
        for _ in 0..expected_frames {
            let drawn = expected_carousel
                .draw(&mut Panel::detached())
                .expect("the expected frame draws");
            expected_logs.push(format!(
                "frame {}/{expected_frames} chars={} version={} modules={} px={}",
                drawn.index, drawn.chars, drawn.version, drawn.modules, drawn.px
            ));
        }
        let mut keys = Keys::detached_scripted(vec![KeyState::default()]);
        let mut controls = default_controls();
        let mut panel = Panel::detached_ok();
        let mut logs = Vec::new();

        let (frames, exit) = LuckyFoxCarrier::run_product_carousel_with_logger(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 1,
                cycles: 1,
            },
            QrScreenKind::SignedTx,
            &mut controls,
            |line| logs.push(line),
        )
        .expect("the product carousel renders");

        assert_eq!(frames, expected_frames);
        assert_eq!(exit, CarouselExit::Completed);
        assert_eq!(
            logs, expected_logs,
            "the whole initial pass keeps its stdout"
        );
    }

    #[test]
    fn product_dwell_speed_change_does_not_rebuild_the_carousel() {
        let both = KeyState {
            k1_down: true,
            k2_down: true,
        };
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut samples = vec![both, idle, k2, idle];
        samples.extend(vec![idle; 20]);
        let mut keys = Keys::detached_scripted(samples);
        let payload = product_payload(2_000);
        let mut carousel =
            Carousel::new_product_with_density("xmr-txsigned", &payload, DensityLevel::L3)
                .expect("the product artifact is framable");
        let (_, first) = carousel.next_frame().expect("the first frame");
        assert_eq!(first.index, 1);
        let mut controls = default_controls();

        assert_eq!(
            LuckyFoxCarrier::product_dwell(
                120,
                Some(&mut keys),
                QrScreenKind::SignedTx,
                &mut controls,
                &mut carousel,
            ),
            ProductDwell::ModeChanged
        );
        assert_eq!(controls.mode(), AdjustMode::Speed);
        assert_eq!(
            LuckyFoxCarrier::product_dwell(
                120,
                Some(&mut keys),
                QrScreenKind::SignedTx,
                &mut controls,
                &mut carousel,
            ),
            ProductDwell::SpeedChanged
        );
        assert_eq!(controls.speed(), SpeedLevel::L3);
        assert_eq!(controls.density(), DensityLevel::L3);
        let (_, second) = carousel.next_frame().expect("the second frame");
        assert_eq!(
            second.index, 2,
            "a speed change must not rebuild the carousel at frame one"
        );
    }

    #[test]
    fn product_carousel_speed_feedback_restores_the_next_qr_frame() {
        let idle = KeyState::default();
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let mut keys = Keys::detached_scripted(vec![idle, idle, k2, idle]);
        let payload = product_payload(4_000);
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: &payload,
        };
        let mut controls = default_controls();
        assert_eq!(
            controls.apply(QrScreenKind::SignedTx, QrControlInput::ToggleMode),
            QrControlEvent::ModeChanged(AdjustMode::Speed)
        );
        let mut panel = Panel::detached_ok();
        let started = Instant::now();

        let (_, exit) = LuckyFoxCarrier::run_product_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 120,
                cycles: 0,
            },
            QrScreenKind::SignedTx,
            &mut controls,
        )
        .expect("the product carousel renders");

        assert_eq!(exit, CarouselExit::Cancel);
        assert!(started.elapsed() >= Duration::from_millis(QR_FEEDBACK_MS));
        assert_eq!(controls.speed(), SpeedLevel::L3);
        assert_eq!(
            panel.frame(),
            expected_product_frame(&payload, DensityLevel::L3, 2).as_slice()
        );
        let history = panel.show_history();
        assert_eq!(history.len(), 3, "initial QR, speed feedback, next QR");
        assert_eq!(
            history[0].as_slice(),
            expected_product_frame(&payload, DensityLevel::L3, 1).as_slice()
        );
        assert_eq!(
            history[1].as_slice(),
            expected_feedback_frame(&["S3"]).as_slice()
        );
        assert_eq!(
            history[2].as_slice(),
            expected_product_frame(&payload, DensityLevel::L3, 2).as_slice()
        );
    }

    #[test]
    fn product_carousel_mode_feedback_restores_the_next_qr_frame() {
        let both = KeyState {
            k1_down: true,
            k2_down: true,
        };
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(vec![idle, both, idle]);
        let payload = product_payload(4_000);
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: &payload,
        };
        let mut controls = default_controls();
        let mut panel = Panel::detached_ok();
        let started = Instant::now();

        let (_, exit) = LuckyFoxCarrier::run_product_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 120,
                cycles: 0,
            },
            QrScreenKind::SignedTx,
            &mut controls,
        )
        .expect("the product carousel renders");

        assert_eq!(exit, CarouselExit::Cancel);
        assert!(started.elapsed() >= Duration::from_millis(QR_FEEDBACK_MS));
        assert_eq!(controls.mode(), AdjustMode::Speed);
        assert_eq!(
            panel.frame(),
            expected_product_frame(&payload, DensityLevel::L3, 2).as_slice()
        );
        let history = panel.show_history();
        assert_eq!(history.len(), 3, "initial QR, mode feedback, next QR");
        assert_eq!(
            history[0].as_slice(),
            expected_product_frame(&payload, DensityLevel::L3, 1).as_slice()
        );
        assert_eq!(
            history[1].as_slice(),
            expected_feedback_frame(&["SPEED"]).as_slice()
        );
        assert_eq!(
            history[2].as_slice(),
            expected_product_frame(&payload, DensityLevel::L3, 2).as_slice()
        );
    }

    #[test]
    fn product_key_settle_drains_stale_press_and_release() {
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(vec![k1, idle]);

        assert!(LuckyFoxCarrier::settle_product_keys(&mut keys));
        assert_eq!(keys.state(), idle);
        assert!(keys.pending().is_none());
    }

    #[test]
    fn product_key_settle_times_out_on_a_stuck_key() {
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let mut keys = Keys::detached_scripted(vec![k1; 300]);
        let started = Instant::now();

        assert!(!LuckyFoxCarrier::settle_product_keys(&mut keys));
        assert!(started.elapsed() >= Duration::from_millis(CANCEL_HOLD_MS as u64 + SETTLE_KEYS_MS));
        assert!(keys.pending().is_none());
    }

    #[test]
    fn product_exit_settle_preserves_continue_when_keys_do_not_settle() {
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(vec![idle]);
        assert_eq!(
            LuckyFoxCarrier::settle_product_exit(&mut keys, CarouselExit::Next),
            CarouselExit::Next
        );

        let held_k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let mut keys = Keys::detached_scripted(vec![held_k2]);
        assert_eq!(
            LuckyFoxCarrier::settle_product_exit(&mut keys, CarouselExit::Next),
            CarouselExit::Next,
            "a K2 continue must not become MAIN just because the key stayed down"
        );

        let mut keys = Keys::detached_scripted(Vec::new());
        assert_eq!(
            LuckyFoxCarrier::settle_product_exit(&mut keys, CarouselExit::Next),
            CarouselExit::Next,
            "key-device failure must not rewrite the operator's continue choice"
        );
    }

    #[test]
    fn product_carousel_unsettled_start_fails_closed_without_drawing() {
        for cycles in [0, 1] {
            let mut panel = Panel::detached_ok();
            let before = panel.frame().to_vec();
            let mut keys = Keys::detached_scripted(Vec::new());
            let out = OutPiece {
                type_name: "xmr-txsigned",
                bytes: b"signed artifact",
            };
            let mut controls = default_controls();

            let result = LuckyFoxCarrier::run_product_carousel(
                &mut panel,
                &mut keys,
                &out,
                Playback {
                    dwell_ms: 120,
                    cycles,
                },
                QrScreenKind::SignedTx,
                &mut controls,
            );

            assert!(
                result.is_none(),
                "cycles={cycles}: startup must report failure"
            );
            assert_eq!(panel.frame(), before.as_slice());
            assert_eq!(controls.density(), DensityLevel::L3);
        }
    }

    #[test]
    fn product_export_ur_unsettled_start_reports_failure_without_drawing() {
        let mut carrier = LuckyFoxCarrier::new(
            Panel::detached_ok(),
            Keys::detached_scripted(Vec::new()),
            RequestSource::none(),
        );
        carrier.product_mode = true;
        let before = {
            let Platform::Board { panel, .. } = &carrier.platform else {
                unreachable!("this test constructed a board carrier")
            };
            panel.frame().to_vec()
        };

        assert!(!carrier.present_export_ur("xmr-output", b"account export"));
        assert_eq!(carrier.frames(), None);
        assert_eq!(carrier.last_carousel_exit(), None);
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        assert_eq!(panel.frame(), before.as_slice());
    }

    #[test]
    fn product_export_ur_feedback_show_failure_reports_no_presentation() {
        let idle = KeyState::default();
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let mut carrier = LuckyFoxCarrier::new(
            Panel::detached_with_show_fail_at(2),
            Keys::detached_scripted(vec![idle, idle, k1, idle]),
            RequestSource::none(),
        );
        carrier.product_mode = true;
        let payload = b"account export";

        assert!(!carrier.present_export_ur("xmr-output", payload));
        assert_eq!(carrier.frames(), None);
        assert_eq!(carrier.last_carousel_exit(), None);
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        let history = panel.show_history();
        assert_eq!(
            history.len(),
            1,
            "only the initial QR was successfully shown"
        );
        assert_eq!(
            history[0].as_slice(),
            expected_product_frame_for("xmr-output", payload, DensityLevel::L3, 1).as_slice()
        );
        assert_eq!(
            panel.frame(),
            expected_feedback_frame(&["D2", "RESCAN"]).as_slice(),
            "the failed second show is the density feedback page"
        );
    }

    #[test]
    fn deferred_flush_unsettled_start_reports_failure_without_drawing() {
        let mut carrier = LuckyFoxCarrier::new(
            Panel::detached_ok(),
            Keys::detached_scripted(Vec::new()),
            RequestSource::none(),
        );
        carrier.product_mode = true;
        Carrier::sign_finished(&mut carrier);
        carrier.emit(&OutPiece {
            type_name: "xmr-txsigned",
            bytes: b"signed artifact",
        });
        assert!(carrier.has_deferred_emit());
        assert_eq!(carrier.frames(), None);
        let before = {
            let Platform::Board { panel, .. } = &carrier.platform else {
                unreachable!("this test constructed a board carrier")
            };
            panel.frame().to_vec()
        };

        assert_eq!(carrier.flush_deferred_emit(), None);
        assert!(!carrier.has_deferred_emit());
        assert_eq!(carrier.frames(), None);
        assert_eq!(carrier.last_carousel_exit(), None);
        assert_eq!(carrier.emits(), 1);
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        assert_eq!(panel.frame(), before.as_slice());
    }

    #[test]
    fn product_carousel_settles_stale_k1_release_before_fresh_tap() {
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(vec![k1, idle, idle, k1, idle]);
        keys.sample().expect("the stale K1 press");
        std::thread::sleep(std::time::Duration::from_millis(600));
        let payload = product_payload(2_000);
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: &payload,
        };
        let mut controls = default_controls();
        let mut panel = Panel::detached_ok();

        let (_, exit) = LuckyFoxCarrier::run_product_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 120,
                cycles: 0,
            },
            QrScreenKind::SignedTx,
            &mut controls,
        )
        .expect("the product carousel renders");

        assert_eq!(exit, CarouselExit::Cancel);
        assert_eq!(
            controls.density(),
            DensityLevel::L2,
            "only the fresh tap adjusts"
        );
        assert_eq!(controls.mode(), AdjustMode::Density);
        assert_eq!(keys.state(), idle);
        assert!(keys.pending().is_none());
    }

    #[test]
    fn product_carousel_settles_stale_k2_hold_before_fresh_tap() {
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(vec![k2, k2, idle, k1, idle]);
        keys.sample().expect("the stale K2 press");
        std::thread::sleep(std::time::Duration::from_millis(
            CANCEL_HOLD_MS as u64 + 100,
        ));
        keys.sample().expect("the stale K2 hold");
        let payload = product_payload(2_000);
        let out = OutPiece {
            type_name: "xmr-keyimage",
            bytes: &payload,
        };
        let mut controls = default_controls();
        let mut panel = Panel::detached_ok();

        let (_, exit) = LuckyFoxCarrier::run_product_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 120,
                cycles: 0,
            },
            QrScreenKind::KeyImages,
            &mut controls,
        )
        .expect("the product carousel renders");

        assert_eq!(
            exit,
            CarouselExit::Cancel,
            "the stale K2Hold must not Continue"
        );
        assert_eq!(
            controls.density(),
            DensityLevel::L2,
            "only the fresh tap adjusts"
        );
        assert_eq!(controls.mode(), AdjustMode::Density);
        assert_eq!(keys.state(), idle);
        assert!(keys.pending().is_none());
    }

    fn product_hold_samples(key: KeyState) -> Vec<KeyState> {
        // The scripted settle loop advances one sample per 10 ms step. Keep enough held samples
        // to cross the hold threshold, but few enough to drain before the 1200 ms settle deadline.
        // The final idle models the release after the exit; post-exit handling must leave it for
        // the gesture state machine to swallow.
        let held_samples = CANCEL_HOLD_MS as usize / 10 + 10;
        let mut samples = Vec::with_capacity(held_samples + 2);
        samples.push(KeyState::default());
        samples.extend(vec![key; held_samples]);
        samples.push(KeyState::default());
        samples
    }

    #[test]
    fn product_carousel_k1_hold_cancels_before_release() {
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(product_hold_samples(k1));
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: b"signed artifact",
        };
        let mut controls = default_controls();
        let mut panel = Panel::detached_ok();

        let (_, exit) = LuckyFoxCarrier::run_product_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 120,
                cycles: 0,
            },
            QrScreenKind::SignedTx,
            &mut controls,
        )
        .expect("the product carousel renders");

        assert_eq!(exit, CarouselExit::Cancel);
        assert_eq!(
            controls.density(),
            DensityLevel::L3,
            "a hold must not tap first"
        );
        assert_eq!(keys.state(), k1, "Home fires while K1 is still held");
        assert!(keys.pending().is_none());
        assert!(keys.scripted_remaining() >= 1, "the release sample remains");
        while keys.state() != idle {
            keys.sample().expect("the held/release sample");
        }
        assert!(
            keys.pending().is_none(),
            "the hold-owned release must not leak as a tap"
        );
        assert_eq!(keys.scripted_remaining(), 0);
    }

    #[test]
    fn product_carousel_keyimages_k2_hold_continues_before_release() {
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(product_hold_samples(k2));
        let out = OutPiece {
            type_name: "xmr-keyimage",
            bytes: b"pairing reply",
        };
        let mut controls = default_controls();
        let mut panel = Panel::detached_ok();

        let (_, exit) = LuckyFoxCarrier::run_product_carousel(
            &mut panel,
            &mut keys,
            &out,
            Playback {
                dwell_ms: 120,
                cycles: 0,
            },
            QrScreenKind::KeyImages,
            &mut controls,
        )
        .expect("the product carousel renders");

        assert_eq!(exit, CarouselExit::Next);
        assert_eq!(
            controls.density(),
            DensityLevel::L3,
            "a hold must not tap first"
        );
        assert_eq!(keys.state(), k2, "Continue fires while K2 is still held");
        assert!(keys.pending().is_none());
        assert!(keys.scripted_remaining() >= 1, "the release sample remains");
        while keys.state() != idle {
            keys.sample().expect("the held/release sample");
        }
        assert!(
            keys.pending().is_none(),
            "the hold-owned release must not leak as a tap"
        );
        assert_eq!(keys.scripted_remaining(), 0);
    }

    #[test]
    fn product_carousel_final_ur_k2_hold_exits_before_the_sentinel_k1_tap() {
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        for (type_name, screen) in [
            ("xmr-txsigned", QrScreenKind::SignedTx),
            ("crypto-hdkey", QrScreenKind::ExportUr),
        ] {
            let mut samples = product_hold_samples(k2);
            samples.extend([k1, idle]);
            let mut keys = Keys::detached_scripted(samples);
            let out = OutPiece {
                type_name,
                bytes: b"final artifact",
            };
            let mut controls = default_controls();
            let mut panel = Panel::detached_ok();

            let (_, exit) = LuckyFoxCarrier::run_product_carousel(
                &mut panel,
                &mut keys,
                &out,
                Playback {
                    dwell_ms: 120,
                    cycles: 0,
                },
                screen,
                &mut controls,
            )
            .expect("the product carousel renders");

            assert!(
                keys.scripted_contains(k1),
                "{type_name} K2Hold must leave the sentinel K1 tap untouched"
            );
            assert_eq!(
                exit,
                CarouselExit::Cancel,
                "{type_name} K2Hold must return Home"
            );
            assert_eq!(
                controls.density(),
                DensityLevel::L3,
                "a hold must not tap first"
            );
            assert_eq!(controls.speed(), SpeedLevel::L2);
            assert_eq!(controls.mode(), AdjustMode::Density);
            assert_eq!(keys.state(), k2, "K2Hold exits before release");
            assert!(keys.pending().is_none());
            assert!(
                keys.scripted_contains(k1),
                "{type_name} K2Hold must leave the sentinel K1 tap untouched"
            );
            while keys.state() != idle {
                keys.sample().expect("the held/release sample");
            }
            assert!(
                keys.pending().is_none(),
                "the K2 release must not leak as a tap"
            );
            assert!(keys.scripted_contains(k1), "the sentinel K1 tap remains");
            assert_eq!(keys.scripted_remaining(), 2);
        }
    }

    #[test]
    fn product_carousel_hold_exit_does_not_wait_for_release() {
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        for (type_name, screen, expected_exit) in [
            ("xmr-txsigned", QrScreenKind::SignedTx, CarouselExit::Cancel),
            ("xmr-keyimage", QrScreenKind::KeyImages, CarouselExit::Next),
        ] {
            let mut samples = vec![idle];
            samples.extend(vec![k2; 80]);
            samples.extend(vec![k2; 100]);
            samples.extend([k1, idle]);
            let mut keys = Keys::detached_scripted(samples);
            let out = OutPiece {
                type_name,
                bytes: b"hold exit",
            };
            let mut controls = default_controls();
            let mut panel = Panel::detached_ok();

            let (_, exit) = LuckyFoxCarrier::run_product_carousel(
                &mut panel,
                &mut keys,
                &out,
                Playback {
                    dwell_ms: 120,
                    cycles: 0,
                },
                screen,
                &mut controls,
            )
            .expect("the product carousel renders");

            assert_eq!(exit, expected_exit);
            assert!(
                keys.scripted_contains(k1),
                "{type_name} exit must not consume the post-hold sentinel"
            );
            assert!(
                keys.scripted_remaining() >= 102,
                "{type_name} exit must leave the held-key tail untouched"
            );
            assert_eq!(
                keys.state(),
                k2,
                "{type_name} exit must not wait for release"
            );
            assert_eq!(controls.density(), DensityLevel::L3);
            assert_eq!(controls.speed(), SpeedLevel::L2);
            assert_eq!(controls.mode(), AdjustMode::Density);
        }
    }

    #[test]
    fn detached_static_text_draw_uses_the_requested_scaled_density() {
        let text = "bitcoin:?xpub=test&label=shlosilo";
        let spec = density_spec(DensityLevel::L2);
        let mut expected = Panel::detached();
        QrFrame::encode_scaled(text, spec.version, spec.module_px)
            .expect("the static export fits D2")
            .blit(&mut expected);

        let mut panel = Panel::detached();
        let drawn =
            draw_static_text(&mut panel, text, DensityLevel::L2).expect("the static export draws");

        assert_eq!(drawn.effective_density, DensityLevel::L2);
        assert_eq!(drawn.version, spec.version);
        assert_eq!(drawn.modules, 4 * spec.version as usize + 17);
        assert_eq!(drawn.module_px, spec.module_px);
        assert_eq!(drawn.drawn_px, drawn.modules * spec.module_px);
        assert!(panel.frame().iter().any(|byte| *byte != 0));
        assert_eq!(panel.frame(), expected.frame());
    }

    #[test]
    fn legacy_static_text_draw_keeps_the_diagnostic_encoding() {
        let text = "bitcoin:?xpub=test&label=shlosilo";
        let frame = QrFrame::encode(text).expect("the legacy static export fits the glass");
        let mut expected = Panel::detached();
        frame.blit(&mut expected);

        let mut panel = Panel::detached();
        let (version, modules) =
            draw_legacy_static_text(&mut panel, text).expect("the legacy static export draws");

        assert_eq!(version, frame.version());
        assert_eq!(modules, frame.modules());
        assert_eq!(panel.frame(), expected.frame());
    }

    #[test]
    fn static_text_fallback_matrix_uses_the_first_fitting_higher_density() {
        for (len, expected) in [
            (1, DensityLevel::L2),
            (200, DensityLevel::L2),
            (400, DensityLevel::L3),
        ] {
            let text = "a".repeat(len);
            let encoding =
                encode_static_text(&text, DensityLevel::L2).expect("the text fits a product tier");
            assert_eq!(encoding.effective_density, expected, "{len} bytes");
            let spec = density_spec(expected);
            assert_eq!(encoding.frame.version(), spec.version);
            assert_eq!(encoding.frame.module_px(), spec.module_px);
        }
        assert!(encode_static_text(&"a".repeat(3000), DensityLevel::L2).is_err());
    }

    #[test]
    fn static_text_l2_request_falls_forward_to_l3() {
        let text = "a".repeat(400);
        let encoding = encode_static_text(&text, DensityLevel::L2).expect("the text fits D3");
        assert_eq!(encoding.effective_density, DensityLevel::L3);
        let spec = density_spec(DensityLevel::L3);
        assert_eq!(encoding.frame.version(), spec.version);
        assert_eq!(encoding.frame.module_px(), spec.module_px);
    }

    #[test]
    fn static_text_dwell_chord_is_noop_before_a_fresh_k1_tap() {
        let both = KeyState {
            k1_down: true,
            k2_down: true,
        };
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(vec![both, idle, k1, idle]);
        let mut controls = default_controls();

        let result = LuckyFoxCarrier::static_text_dwell(4000, Some(&mut keys), &mut controls);

        assert_eq!(result, StaticTextDwell::DensityChanged);
        assert_eq!(controls.density(), DensityLevel::L2);
        assert_eq!(controls.mode(), AdjustMode::Density);
        assert_eq!(controls.speed(), SpeedLevel::L2);
        assert_eq!(
            keys.scripted_remaining(),
            0,
            "the fresh K1 tap was consumed"
        );
    }

    #[test]
    fn static_text_dwell_k2_hold_exits_before_the_sentinel_k1_tap() {
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut samples = vec![k2; 210];
        samples.extend([idle, k1, idle]);
        let mut keys = Keys::detached_scripted(samples);
        let mut controls = default_controls();

        let result = LuckyFoxCarrier::static_text_dwell(4000, Some(&mut keys), &mut controls);

        assert!(
            keys.scripted_contains(k1),
            "K2Hold must leave the sentinel K1 tap untouched"
        );
        assert_eq!(result, StaticTextDwell::Exit(CarouselExit::Cancel));
        assert_eq!(controls.density(), DensityLevel::L3);
        assert_eq!(controls.mode(), AdjustMode::Density);
        assert_eq!(controls.speed(), SpeedLevel::L2);
    }

    #[test]
    fn static_text_dwell_k1_hold_exits_before_the_sentinel_k2_tap() {
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut samples = vec![k1; 210];
        samples.extend([idle, k2, idle]);
        let mut keys = Keys::detached_scripted(samples);
        let mut controls = default_controls();

        let result = LuckyFoxCarrier::static_text_dwell(4000, Some(&mut keys), &mut controls);

        assert_eq!(result, StaticTextDwell::Exit(CarouselExit::Cancel));
        assert_eq!(keys.state(), k1, "Home fires while K1 is still held");
        assert!(
            keys.scripted_contains(k2),
            "Home must leave the sentinel K2 sample untouched"
        );
        assert_eq!(controls.density(), DensityLevel::L3);
        assert_eq!(controls.mode(), AdjustMode::Density);
        assert_eq!(controls.speed(), SpeedLevel::L2);
    }

    #[test]
    fn static_text_real_export_bytes_and_stdout_are_unchanged() {
        use shlosilo::business::export_format::ExportFormat;

        let session = KeySession::from_entropy(&[0x11u8; 16], b"").expect("fixture session");
        for (format, expected_density) in [
            (ExportFormat::BitcoinXpubUri, DensityLevel::L2),
            (ExportFormat::MoneroViewOnlyJsonUnlabelled, DensityLevel::L2),
            (ExportFormat::MoneroViewOnlyJsonLabelled, DensityLevel::L2),
        ] {
            let payload = crate::export::build_export(&session, format).expect("build export");
            let text = payload.text().expect("text export");
            let d2 = density_spec(DensityLevel::L2);
            QrFrame::encode_scaled(text, d2.version, d2.module_px)
                .expect("the real export independently fits the D2 capacity");
            let (encoding, event) = encode_static_text_with_feedback(text, DensityLevel::L2)
                .expect("the real export fits");
            assert_eq!(
                encoding.effective_density, expected_density,
                "{format:?} must remain at its independently measured D2 capacity"
            );
            let mut feedback_panel = Panel::detached_ok();
            let mut feedback_sleeps = Vec::new();
            show_qr_feedback_with_sleep(&mut feedback_panel, event, |duration| {
                feedback_sleeps.push(duration)
            })
            .expect("feedback renders before the stdout assertion");
            assert_eq!(feedback_sleeps, vec![Duration::from_millis(400)]);
            assert_eq!(feedback_panel.show_history().len(), 1);
            let spec = density_spec(expected_density);
            let mut actual = Panel::detached();
            encoding.frame.blit(&mut actual);
            let mut expected = Panel::detached();
            QrFrame::encode_scaled(text, spec.version, spec.module_px)
                .expect("direct scaled encoding")
                .blit(&mut expected);
            assert_eq!(actual.frame(), expected.frame(), "{format:?} bytes changed");

            let mut stdout = Vec::new();
            write_static_text_output(&mut stdout, text).expect("write static output");
            assert_eq!(
                stdout.as_slice(),
                format!("{text}\nframes: 1\n").as_bytes(),
                "{format:?} stdout changed"
            );
        }
    }

    fn expected_scaled_static_panel(text: &str, density: DensityLevel) -> Vec<u8> {
        let spec = density_spec(density);
        let mut panel = Panel::detached();
        QrFrame::encode_scaled(text, spec.version, spec.module_px)
            .expect("the expected static frame fits")
            .blit(&mut panel);
        panel.frame().to_vec()
    }

    fn static_text_board_with_keys(samples: Vec<KeyState>) -> LuckyFoxCarrier {
        let mut carrier = LuckyFoxCarrier::new(
            Panel::detached_ok(),
            Keys::detached_scripted(samples),
            RequestSource::none(),
        );
        carrier.product_mode = true;
        carrier
    }

    #[test]
    fn static_text_board_unsettled_start_fails_without_drawing() {
        let mut carrier = static_text_board_with_keys(Vec::new());
        let before = {
            let Platform::Board { panel, .. } = &carrier.platform else {
                unreachable!("this test constructed a board carrier")
            };
            panel.frame().to_vec()
        };

        assert!(!carrier.present_static_text("bitcoin:?xpub=test&label=shlosilo"));
        assert_eq!(carrier.frames(), None);
        assert_eq!(carrier.last_carousel_exit(), None);
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        assert_eq!(panel.frame(), before.as_slice());
    }

    #[test]
    fn static_text_board_selected_l2_falls_back_to_l3() {
        let text = "a".repeat(400);
        let mut carrier = static_text_board_with_keys(vec![KeyState::default()]);
        carrier
            .qr_controls
            .apply(QrScreenKind::ExportText, QrControlInput::Decrease);
        assert_eq!(carrier.qr_controls.density(), DensityLevel::L2);

        assert!(carrier.present_static_text(&text));
        assert_eq!(carrier.frames(), Some(1));
        assert_eq!(carrier.last_carousel_exit(), Some(CarouselExit::Cancel));
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        assert_eq!(
            panel.frame(),
            expected_scaled_static_panel(&text, DensityLevel::L3).as_slice()
        );
    }

    #[test]
    fn static_text_board_fallback_feedback_uses_effective_l3_and_restores_qr() {
        let text = "a".repeat(400);
        let (encoding, event) =
            encode_static_text_with_feedback(&text, DensityLevel::L2).expect("D3 fits");
        assert_eq!(encoding.effective_density, DensityLevel::L3);
        assert_eq!(feedback_lines(event), Some(&["D3", "RESCAN"][..]));

        let idle = KeyState::default();
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let mut carrier = static_text_board_with_keys(vec![idle, idle, k1, idle]);
        assert_eq!(carrier.qr_controls.density(), DensityLevel::L3);
        let started = Instant::now();

        assert!(carrier.present_static_text(&text));
        assert!(started.elapsed() >= Duration::from_millis(QR_FEEDBACK_MS));
        assert_eq!(carrier.qr_controls.density(), DensityLevel::L2);
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        assert_eq!(
            panel.frame(),
            expected_scaled_static_panel(&text, DensityLevel::L3).as_slice()
        );
        let history = panel.show_history();
        assert_eq!(
            history.len(),
            3,
            "initial static QR, effective feedback, redrawn QR"
        );
        let initial_l3 = expected_scaled_static_panel(&text, DensityLevel::L3);
        assert_eq!(history[0].as_slice(), initial_l3.as_slice());
        assert_eq!(
            history[1].as_slice(),
            expected_feedback_frame(&["D3", "RESCAN"]).as_slice()
        );
        assert_eq!(history[2].as_slice(), initial_l3.as_slice());
    }

    #[test]
    fn static_text_board_default_d3_uses_generated_geometry() {
        let text = "bitcoin:?xpub=test&label=shlosilo";
        let mut carrier = static_text_board_with_keys(vec![KeyState::default()]);
        let spec = density_spec(DensityLevel::L3);
        let encoding = encode_static_text(text, DensityLevel::L3).expect("D3 fits");
        assert_eq!(encoding.frame.version(), spec.version);
        assert_eq!(encoding.frame.module_px(), spec.module_px);

        assert!(carrier.present_static_text(text));
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        assert_eq!(
            panel.frame(),
            expected_scaled_static_panel(text, DensityLevel::L3).as_slice()
        );
    }

    #[test]
    fn static_text_board_density_change_redraws_the_static_frame() {
        let text = "bitcoin:?xpub=test&label=shlosilo";
        let idle = KeyState::default();
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let mut carrier = static_text_board_with_keys(vec![idle, idle, k1, idle]);
        carrier
            .qr_controls
            .apply(QrScreenKind::ExportText, QrControlInput::Decrease);
        assert_eq!(carrier.qr_controls.density(), DensityLevel::L2);

        assert!(carrier.present_static_text(text));
        assert_eq!(carrier.qr_controls.density(), DensityLevel::L2);
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        assert_eq!(
            panel.frame(),
            expected_scaled_static_panel(text, DensityLevel::L2).as_slice()
        );
    }

    #[test]
    fn static_text_board_k2_increase_redraws_at_d3() {
        let text = "bitcoin:?xpub=test&label=shlosilo";
        let idle = KeyState::default();
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let mut carrier = static_text_board_with_keys(vec![idle, idle, k2, idle]);
        carrier
            .qr_controls
            .apply(QrScreenKind::ExportText, QrControlInput::Decrease);
        assert_eq!(carrier.qr_controls.density(), DensityLevel::L2);

        assert!(carrier.present_static_text(text));
        assert_eq!(carrier.qr_controls.density(), DensityLevel::L3);
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this test constructed a board carrier")
        };
        assert_eq!(
            panel.frame(),
            expected_scaled_static_panel(text, DensityLevel::L3).as_slice()
        );
    }

    #[test]
    fn dump_frames_static_text_reports_one_frame_and_refuses_an_undrawable_one() {
        let mut carrier = LuckyFoxCarrier::dump_frames(RequestSource::none());
        carrier
            .qr_controls
            .apply(QrScreenKind::ExportText, QrControlInput::Decrease);
        assert_eq!(carrier.qr_controls.density(), DensityLevel::L2);
        assert!(carrier.present_static_text(&"a".repeat(200)));
        assert_eq!(carrier.frames(), Some(1));
        assert_eq!(carrier.last_carousel_exit(), None);

        assert!(!carrier.present_static_text(&"a".repeat(3000)));
        assert_eq!(carrier.frames(), None);
        assert_eq!(carrier.last_carousel_exit(), None);
    }

    #[test]
    fn dump_static_text_refuses_because_it_has_no_panel() {
        let mut carrier = LuckyFoxCarrier::dump(6, RequestSource::none());
        assert!(!carrier.present_static_text("bitcoin:?xpub=test&label=shlosilo"));
        assert_eq!(carrier.frames(), None);
        assert_eq!(carrier.last_carousel_exit(), None);
    }

    #[test]
    fn sign_finished_defers_emit_until_flush_and_then_presents_once() {
        let mut carrier = one_cycle();
        carrier.product_mode = true;
        let payload = b"signed artifact";
        let out = OutPiece {
            type_name: "xmr-txsigned",
            bytes: payload,
        };

        Carrier::sign_finished(&mut carrier);
        assert!(carrier.defer_next_emit);
        carrier.emit(&out);

        assert_eq!(
            carrier.emits(),
            1,
            "the receipt is still recorded immediately"
        );
        assert_eq!(
            carrier.frames(),
            None,
            "the signed artifact is not shown yet"
        );
        assert_eq!(carrier.last_carousel_exit(), None);
        let (type_name, bytes) = carrier.deferred.as_ref().expect("the artifact is retained");
        assert_eq!(type_name, "xmr-txsigned");
        assert_eq!(&**bytes, payload);

        assert_eq!(
            carrier.flush_deferred_emit().as_deref(),
            None,
            "the detached panel draws the frame but show() fails, so no presentation is reported"
        );
        assert!(!carrier.defer_next_emit);
        assert!(carrier.deferred.is_none());
        assert_eq!(carrier.frames(), None);
        assert_eq!(carrier.last_carousel_exit(), None);
        let shown = {
            let Platform::Board { panel, .. } = &carrier.platform else {
                unreachable!("one_cycle() is a board carrier")
            };
            // `Panel::detached` has no DC/RST pins, so `show` refuses the transfer. The draw
            // itself still reaches the frame buffer, which is the host-visible proof that the
            // deferred artifact was presented exactly once.
            assert!(panel.frame().iter().any(|byte| *byte != 0));
            let shown = panel.frame().to_vec();
            assert!(
                shown == expected_carousel_frame("xmr-txsigned", payload, true),
                "the deferred product artifact uses the multipart UR shape"
            );
            shown
        };

        assert_eq!(carrier.flush_deferred_emit(), None);
        assert_eq!(
            carrier.emits(),
            1,
            "flushing does not emit a second artifact"
        );
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("one_cycle() is a board carrier")
        };
        assert_eq!(
            &panel.frame()[..],
            shown.as_slice(),
            "a second flush presents nothing"
        );
    }

    #[test]
    fn product_dump_frames_flush_reports_a_successful_presentation() {
        let mut carrier = LuckyFoxCarrier::dump_frames(RequestSource::none());
        carrier.product_mode = true;
        Carrier::sign_finished(&mut carrier);
        assert!(carrier.defer_next_emit);

        carrier.emit(&OutPiece {
            type_name: "xmr-txsigned",
            bytes: b"signed artifact",
        });
        assert!(carrier.deferred.is_some());
        assert_eq!(carrier.frames(), None);

        assert_eq!(
            carrier.flush_deferred_emit().as_deref(),
            Some("xmr-txsigned")
        );
        assert!(carrier.frames().is_some());
        assert_eq!(carrier.last_carousel_exit(), None);
        assert_eq!(carrier.flush_deferred_emit(), None);
    }

    #[test]
    fn non_product_sign_finished_never_defers_a_one_shot_emit() {
        let mut carrier = LuckyFoxCarrier::dump_frames(RequestSource::none());
        Carrier::sign_finished(&mut carrier);
        assert!(!carrier.defer_next_emit);

        carrier.emit(&OutPiece {
            type_name: "xmr-txsigned",
            bytes: b"signed artifact",
        });
        assert!(carrier.deferred.is_none());
        assert!(
            carrier.frames().is_some(),
            "the one-shot mode presents immediately"
        );
        assert_eq!(carrier.flush_deferred_emit(), None);
    }

    #[test]
    fn discard_clears_deferred_without_presenting() {
        let mut carrier = one_cycle();
        carrier.product_mode = true;
        let before = {
            let Platform::Board { panel, .. } = &mut carrier.platform else {
                unreachable!("one_cycle() is a board carrier")
            };
            panel.clear();
            panel.frame().to_vec()
        };

        Carrier::sign_finished(&mut carrier);
        carrier.emit(&OutPiece {
            type_name: "xmr-txsigned",
            bytes: b"signed artifact",
        });
        assert!(carrier.deferred.is_some());
        assert_eq!(carrier.frames(), None);
        assert_eq!(carrier.last_carousel_exit(), None);

        carrier.discard_deferred_emit();
        assert!(!carrier.defer_next_emit);
        assert!(carrier.deferred.is_none());
        assert_eq!(carrier.frames(), None);
        assert_eq!(carrier.last_carousel_exit(), None);
        assert_eq!(carrier.flush_deferred_emit(), None);
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("one_cycle() is a board carrier")
        };
        assert_eq!(
            &panel.frame()[..],
            before.as_slice(),
            "discard must not draw the artifact"
        );
    }

    #[test]
    fn a_failed_sign_discard_does_not_defer_the_next_pairing_emit() {
        let mut carrier = one_cycle();
        carrier.product_mode = true;

        // The shell calls sign_finished for a refused sign too. The product loop discards
        // that attempt before it goes back to scanning.
        Carrier::sign_finished(&mut carrier);
        carrier.discard_deferred_emit();
        carrier.emit(&OutPiece {
            type_name: "xmr-keyimage",
            bytes: b"pairing reply",
        });

        assert!(!carrier.defer_next_emit);
        assert!(carrier.deferred.is_none());
        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("one_cycle() is a board carrier")
        };
        assert!(
            panel.frame().iter().any(|byte| *byte != 0),
            "the pairing reply was drawn immediately rather than deferred"
        );
    }

    #[test]
    fn carousel_policy_uses_pairing_only_for_keyimages() {
        assert_eq!(carousel_policy("xmr-keyimage"), CarouselPolicy::Pairing);
        for type_name in ["xmr-txsigned", "crypto-psbt", "eth-signature"] {
            assert_eq!(
                carousel_policy(type_name),
                CarouselPolicy::AnyKey,
                "{type_name}"
            );
        }
    }

    #[test]
    fn account_exports_use_the_deliberate_chord_policy() {
        assert_eq!(EXPORT_CAROUSEL_POLICY, CarouselPolicy::Chord);
        for (k1_pressed, k2_pressed) in [(true, false), (false, true)] {
            assert_eq!(
                carousel_exit(EXPORT_CAROUSEL_POLICY, k1_pressed, k2_pressed, false, false,),
                None,
                "a single key cannot dismiss an account export"
            );
        }
        assert_eq!(
            carousel_exit(EXPORT_CAROUSEL_POLICY, false, false, true, false),
            Some(CarouselExit::Chord)
        );
        assert_eq!(
            carousel_exit(EXPORT_CAROUSEL_POLICY, true, false, false, true),
            Some(CarouselExit::Cancel),
            "long K1 remains Cancel"
        );
    }

    #[test]
    fn carousel_exit_pins_single_key_behavior_for_each_policy() {
        for policy in [
            CarouselPolicy::AnyKey,
            CarouselPolicy::Chord,
            CarouselPolicy::Pairing,
        ] {
            assert_eq!(carousel_exit(policy, false, false, false, false), None);
        }
        for (k1_pressed, k2_pressed) in [(true, false), (false, true), (true, true)] {
            assert_eq!(
                carousel_exit(CarouselPolicy::AnyKey, k1_pressed, k2_pressed, false, false,),
                Some(CarouselExit::AnyKey)
            );
            assert_eq!(
                carousel_exit(CarouselPolicy::Chord, k1_pressed, k2_pressed, false, false,),
                None
            );
        }
        assert_eq!(
            carousel_exit(CarouselPolicy::Pairing, false, false, false, false),
            None
        );
        assert_eq!(
            carousel_exit(CarouselPolicy::Pairing, true, false, false, false),
            None
        );
        for (k1_pressed, k2_pressed) in [(false, true), (true, true)] {
            assert_eq!(
                carousel_exit(
                    CarouselPolicy::Pairing,
                    k1_pressed,
                    k2_pressed,
                    false,
                    false,
                ),
                Some(CarouselExit::Next)
            );
        }
    }

    #[test]
    fn carousel_exit_pins_chord_and_cancel_for_each_policy() {
        for policy in [
            CarouselPolicy::AnyKey,
            CarouselPolicy::Chord,
            CarouselPolicy::Pairing,
        ] {
            for (k1_pressed, k2_pressed) in [(false, true), (true, true)] {
                assert_eq!(
                    carousel_exit(policy, k1_pressed, k2_pressed, true, false),
                    Some(CarouselExit::Chord),
                    "a reachable chord wins over {policy:?}'s single-key result"
                );
            }
            assert_eq!(
                carousel_exit(policy, false, false, true, false),
                Some(CarouselExit::Chord)
            );
            assert_eq!(
                carousel_exit(policy, true, false, false, true),
                Some(CarouselExit::Cancel)
            );
            assert_eq!(
                carousel_exit(policy, false, false, true, true),
                Some(CarouselExit::Cancel),
                "a cancel hold wins over every other observation"
            );
        }
    }

    #[test]
    fn a_selected_body_row_is_filled_without_touching_the_outer_ring() {
        let lines = ["EXPORT", "UR:CRYPTO-ACCOUNT"];
        let page = Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 1,
            status: Some("K1/K2 MOVE  BOTH OK"),
        };
        let composed = layout::compose_with_selection(&page, Some(1));
        let mut carrier = detached();
        let Platform::Board { panel, .. } = &mut carrier.platform else {
            unreachable!("detached() is a board carrier")
        };
        LuckyFoxCarrier::compose_into(panel, &composed).expect("the selected page fits");

        let right = crate::panel::WIDTH as i32 - TEXT_MARGIN - 1;
        assert!(
            panel.pixel(right, layout::BODY_TOP),
            "the selected row's background reaches the right text margin"
        );
        assert!(!panel.pixel(TEXT_MARGIN - 1, layout::BODY_TOP));
        assert!(!panel.pixel(crate::panel::WIDTH as i32 - TEXT_MARGIN, layout::BODY_TOP));
        assert_eq!(panel.edge_touch(), None);
    }

    #[test]
    fn a_full_page_keeps_the_outer_ring_dark() {
        let mut carrier = detached();
        let widest = "x".repeat(layout::BODY_COLS);
        let owned = vec![widest; layout::ROWS_MAX];
        let lines: Vec<&str> = owned.iter().map(String::as_str).collect();
        let page = Page {
            title: None,
            lines: &lines,
            page: 12,
            pages: 34,
            status: Some("status as wide as the slot allows, really"),
        };

        // Compose and paint the way `draw` does, without the stdout side effects.
        let composed = layout::compose(&page);
        assert!(composed.overflow.is_none());
        let Platform::Board { panel, .. } = &mut carrier.platform else {
            unreachable!("detached() is a board carrier")
        };
        LuckyFoxCarrier::compose_into(panel, &composed).expect("a full page fits the glass");
        assert_eq!(panel.edge_touch(), None);
    }

    #[test]
    fn one_long_line_cannot_deny_the_whole_page() {
        // The M1 rule was "clip the row"; M2's is "wrap it". A 200-character line is ten
        // rows, all of them drawn, and the page still keeps the ring dark.
        let long = "y".repeat(200);
        let lines = [long.as_str(), "amount 0.5 BTC"];
        let page = Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 2,
            status: None,
        };
        let composed = layout::compose(&page);
        assert_eq!(composed.rows.len(), 11);
        let joined: String = composed.rows[..10].iter().map(|row| row.text).collect();
        assert_eq!(joined, long);

        let mut carrier = detached();
        let Platform::Board { panel, .. } = &mut carrier.platform else {
            unreachable!("detached() is a board carrier")
        };
        LuckyFoxCarrier::compose_into(panel, &composed).expect("a wrapped page fits");
        assert_eq!(panel.edge_touch(), None);
    }

    #[test]
    fn the_frame_dump_confirms_where_the_page_dump_cancels() {
        let lines = ["a", "b"];
        let page = Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 3,
            status: None,
        };
        let last = Page {
            title: None,
            lines: &lines,
            page: 3,
            pages: 3,
            status: None,
        };
        let mut frames = LuckyFoxCarrier::dump_frames(RequestSource::none());
        assert!(frames.next_request().is_none());
        // The review is walked first (its pages go nowhere: stdout is the frame stream) ...
        frames.draw(&page);
        assert_eq!(frames.action(), Action::Next);
        // ... and the last page confirms, because `--dump-frames` exists to reach the artifact.
        frames.draw(&last);
        assert_eq!(frames.action(), Action::Confirm);
        // The page dump, on the same pages, stops one step earlier.
        let mut pages = LuckyFoxCarrier::dump(6, RequestSource::none());
        pages.draw(&last);
        assert_eq!(pages.action(), Action::Cancel);
    }

    #[test]
    fn a_dump_carrier_pages_forward_and_never_signs() {
        let mut carrier = LuckyFoxCarrier::dump(6, RequestSource::none());
        assert!(carrier.next_request().is_none());
        let lines = ["a", "b"];
        let page = Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 3,
            status: None,
        };
        carrier.draw(&page);
        assert_eq!(carrier.action(), Action::Next);
        // On the last page there is nowhere to go, and the seam requires progress: the dump
        // is complete, so it cancels (which is also why it never reaches `emit`).
        let last = Page {
            title: None,
            lines: &lines,
            page: 3,
            pages: 3,
            status: None,
        };
        carrier.draw(&last);
        assert_eq!(carrier.action(), Action::Cancel);
    }

    #[test]
    fn an_overflowing_board_page_shows_only_the_fixed_failure_screen() {
        let long = "y".repeat(200);
        let lines = [long.as_str(), long.as_str()];
        let page = Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 1,
            status: None,
        };
        let mut carrier = LuckyFoxCarrier::new(
            Panel::detached_ok(),
            Keys::detached(),
            RequestSource::none(),
        );

        carrier.draw(&page);

        let Platform::Board { panel, .. } = &carrier.platform else {
            unreachable!("this carrier is a board");
        };
        let mut expected = Panel::detached_ok();
        expected.draw_block_centred(&["PAGE TOO LONG", "CANCELLED"], BODY_SCALE);
        assert_eq!(
            panel.frame(),
            expected.frame(),
            "an overflowing review must be replaced by the fixed failure page"
        );
    }

    #[test]
    fn an_overflowing_board_page_cancels_every_semantic_action() {
        let long = "y".repeat(200);
        let lines = [long.as_str(), long.as_str()];
        let page = Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 2,
            status: None,
        };
        let both = KeyState {
            k1_down: true,
            k2_down: true,
        };
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();

        for (gesture, samples) in [
            ("confirm chord", vec![both, both, idle, idle]),
            ("previous page", vec![k1, idle]),
            ("next page", vec![k2, idle]),
        ] {
            let mut carrier = LuckyFoxCarrier::new(
                Panel::detached_ok(),
                Keys::detached_scripted(samples),
                RequestSource::none(),
            );

            carrier.draw(&page);

            assert_eq!(
                carrier.action(),
                Action::Cancel,
                "{gesture} on an overflowing page must cancel, never advance or sign"
            );
        }
    }

    #[test]
    fn headless_overflow_cancels_before_paging_or_confirming() {
        let long = "y".repeat(200);
        let lines = [long.as_str(), long.as_str()];
        let mut carriers: [(&str, LuckyFoxCarrier); 3] = [
            (
                "dump-frames",
                LuckyFoxCarrier::dump_frames(RequestSource::none()),
            ),
            (
                "dry-run",
                LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), VecDeque::new()),
            ),
            ("dump", LuckyFoxCarrier::dump(6, RequestSource::none())),
        ];

        for (name, carrier) in &mut carriers {
            for (page, pages) in [(1, 2), (2, 2)] {
                carrier.draw(&Page {
                    title: None,
                    lines: &lines,
                    page,
                    pages,
                    status: None,
                });
                assert_eq!(
                    carrier.action(),
                    Action::Cancel,
                    "{name} must cancel an overflowing page instead of advancing or confirming"
                );
            }
        }
    }

    #[test]
    fn a_fitting_page_after_overflow_keeps_normal_headless_confirmation() {
        let long = "y".repeat(200);
        let overflow_lines = [long.as_str(), long.as_str()];
        let fitting_lines = ["a", "b"];
        let mut carriers: [(&str, LuckyFoxCarrier); 2] = [
            (
                "dump-frames",
                LuckyFoxCarrier::dump_frames(RequestSource::none()),
            ),
            (
                "dry-run",
                LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), VecDeque::new()),
            ),
        ];

        for (name, carrier) in &mut carriers {
            carrier.draw(&Page {
                title: None,
                lines: &overflow_lines,
                page: 1,
                pages: 1,
                status: None,
            });
            assert_eq!(carrier.action(), Action::Cancel, "{name} overflow");
            carrier.draw(&Page {
                title: None,
                lines: &fitting_lines,
                page: 1,
                pages: 1,
                status: None,
            });
            assert_eq!(
                carrier.action(),
                Action::Confirm,
                "{name} must confirm a fitting last page after the overflow gate clears"
            );
        }
    }

    #[test]
    fn product_mode_counts_every_artifact_but_retains_only_the_latest() {
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), VecDeque::new());
        carrier.emit(&OutPiece {
            type_name: "xmr-keyimage",
            bytes: &[1, 2, 3],
        });
        carrier.emit(&OutPiece {
            type_name: "xmr-txsigned",
            bytes: &[4, 5, 6],
        });
        assert_eq!(carrier.emits(), 2);
        assert_eq!(carrier.emitted_all().len(), 1);
        assert_eq!(
            carrier.emitted().expect("latest artifact").type_name,
            "xmr-txsigned"
        );
    }

    #[test]
    fn dry_run_product_inputs_are_fifo_and_exhaustion_finishes() {
        let inputs = VecDeque::from([
            ProductInput::Camera,
            ProductInput::Export,
            ProductInput::Select,
        ]);
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, inputs, VecDeque::new());
        assert!(!carrier.dry_run_finished());
        for expected in [
            ProductInput::Camera,
            ProductInput::Export,
            ProductInput::Select,
        ] {
            assert_eq!(
                carrier.next_product_input(ProductPage::Main).unwrap(),
                expected
            );
        }
        assert_eq!(
            carrier.next_product_input(ProductPage::Main).unwrap(),
            ProductInput::None
        );
        assert!(carrier.dry_run_finished());
        assert_eq!(
            carrier.next_product_input(ProductPage::Main).unwrap(),
            ProductInput::None
        );
    }

    #[test]
    fn dry_run_scan_exhaustion_finishes_without_failure_or_notice() {
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), VecDeque::new());
        let mut session = None;
        let mut state = ProductUiState::new();
        state.camera();

        assert!(!carrier.scan_product(&mut session, &mut state));
        assert!(carrier.dry_run_finished());
        assert!(!carrier.scan_failed());
        assert_eq!(state.notice, None);
        assert!(!carrier.staged_ready);
        assert!(!carrier.scan_stopped());
        assert!(!carrier.scan_product(&mut session, &mut state));
        assert!(!carrier.scan_stopped());
    }

    #[test]
    fn dry_run_review_actions_advance_then_confirm_only_the_last_page() {
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), VecDeque::new());
        let lines = ["a", "b"];
        carrier.draw(&Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 2,
            status: None,
        });
        assert_eq!(carrier.action(), Action::Next);
        carrier.draw(&Page {
            title: None,
            lines: &lines,
            page: 2,
            pages: 2,
            status: None,
        });
        assert_eq!(carrier.action(), Action::Confirm);
    }

    #[test]
    fn dry_run_plate_scan_replaces_session_without_latching_a_request() {
        let scans = VecDeque::from([crate::dry_run::ScriptedScan::Plate(Zeroizing::new(
            "0123456789abcdef".to_owned(),
        ))]);
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), scans);
        carrier.staged = Some((String::from("old"), vec![1, 2, 3]));
        carrier.staged_ready = true;
        carrier.scan_failed = true;
        let mut session = None;
        let mut state = ProductUiState::new();
        state.camera();

        assert!(!carrier.scan_product(&mut session, &mut state));
        assert!(session.is_some());
        assert_eq!(carrier.staged, None);
        assert!(!carrier.staged_ready);
        assert!(!carrier.scan_failed());
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some("KEY LOADED"));
        assert!(carrier.scan_stopped());
    }

    #[test]
    fn dry_run_invalid_plate_keeps_the_session_and_does_not_signal_a_stop() {
        let scans = VecDeque::from([crate::dry_run::ScriptedScan::Plate(Zeroizing::new(
            "9999".repeat(12),
        ))]);
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), scans);
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let expected = session.as_ref().unwrap().seed().expose().to_vec();
        let mut state = ProductUiState::new();
        state.camera();

        assert!(!carrier.scan_product(&mut session, &mut state));
        assert_eq!(
            session.as_ref().unwrap().seed().expose(),
            expected.as_slice(),
            "an invalid plate keeps the old session"
        );
        assert_eq!(state.notice, Some("SEED PLATE UNREADABLE"));
        assert!(!carrier.scan_stopped());
        assert!(!carrier.scan_failed());
    }

    #[test]
    fn dry_run_request_scan_stages_one_message_and_cancel_has_no_notice() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sparrow_frames.txt"
        );
        let scans = VecDeque::from([
            crate::dry_run::ScriptedScan::Request(PathBuf::from(path)),
            crate::dry_run::ScriptedScan::Cancel,
        ]);
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), scans);
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let mut state = ProductUiState::new();
        state.camera();

        assert!(carrier.scan_product(&mut session, &mut state));
        assert!(carrier.staged_ready);
        assert!(!carrier.scan_failed());
        assert!(!carrier.scan_stopped());
        let (type_name, payload) = carrier.staged.as_ref().expect("the request is staged");
        assert_eq!(type_name, "crypto-psbt");
        assert!(payload.starts_with(b"psbt\xff"));
        assert!(carrier.next_request().is_some());
        assert!(!carrier.staged_ready);

        assert!(!carrier.scan_product(&mut session, &mut state));
        assert_eq!(state.notice, None);
        assert_eq!(carrier.staged, None);
        assert!(!carrier.staged_ready);
        assert!(!carrier.scan_failed());
        assert!(!carrier.scan_stopped());
    }

    #[test]
    fn dry_run_request_without_session_uses_wrong_plate() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sparrow_frames.txt"
        );
        let scans = VecDeque::from([crate::dry_run::ScriptedScan::Request(PathBuf::from(path))]);
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), scans);
        let mut session = None;
        let mut state = ProductUiState::new();
        state.camera();

        assert!(!carrier.scan_product(&mut session, &mut state));
        assert!(session.is_none());
        assert_eq!(state.notice, Some("WRONG QR: SEED PLATE"));
        assert_eq!(carrier.staged, None);
        assert!(!carrier.staged_ready);
        assert!(!carrier.scan_failed());
        assert!(!carrier.scan_stopped());
        assert!(carrier.dry_run_finished());
    }

    #[test]
    fn dry_run_request_after_pairing_rejects_output_without_staging() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/ki1020_req_frames.txt"
        );
        let scans = VecDeque::from([crate::dry_run::ScriptedScan::Request(PathBuf::from(path))]);
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), scans);
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let expected = session.as_ref().unwrap().seed().expose().to_vec();
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();

        assert!(!carrier.scan_product(&mut session, &mut state));
        assert_eq!(
            session.as_ref().unwrap().seed().expose(),
            expected.as_slice(),
            "a wrong-stage request keeps the session alive"
        );
        assert_eq!(state.notice, Some("WRONG QR: UNSIGNED TX"));
        assert_eq!(carrier.staged, None);
        assert!(!carrier.staged_ready);
        assert!(!carrier.scan_failed());
        assert!(!carrier.scan_stopped());
        assert!(carrier.dry_run_finished());
    }

    #[test]
    fn dry_run_request_failure_sets_scan_failed_without_staging() {
        let scans = VecDeque::from([crate::dry_run::ScriptedScan::Request(PathBuf::from(
            "/definitely/missing/shlosilo-request.ur",
        ))]);
        let mut carrier = LuckyFoxCarrier::product_dry_run(6, VecDeque::new(), scans);
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let mut state = ProductUiState::new();
        state.camera();

        assert!(!carrier.scan_product(&mut session, &mut state));
        assert!(carrier.scan_failed());
        assert!(!carrier.staged_ready);
        assert_eq!(carrier.staged, None);
        assert!(!carrier.scan_stopped());
    }

    #[test]
    fn product_scan_cancel_requires_a_hold_but_diagnostic_scan_accepts_a_tap() {
        let tap = Input::Edge(crate::keys::KeyEvent {
            key: KeyId::K1,
            edge: KeyEdge::Pressed,
            hold_ms: None,
        });
        assert!(
            !scan_cancel(true, true, []),
            "a held K1 level is not a product cancel"
        );
        assert!(
            !scan_cancel(true, true, [tap]),
            "a queued K1 tap is not a product cancel"
        );
        assert!(
            scan_cancel(true, false, [Input::K1Hold { ms: 2000 }]),
            "a product K1 hold cancels"
        );
        assert!(
            scan_cancel(false, true, []),
            "diagnostic K1 level still cancels"
        );
        assert!(
            scan_cancel(false, false, [tap]),
            "diagnostic K1 tap still cancels"
        );
    }

    #[test]
    fn the_product_scan_footer_changes_after_failure() {
        assert_eq!(scan_product_footer(false), "HOLD K1=HOME");
        assert_eq!(scan_product_footer(true), "ANY KEY=HOME");
    }

    #[test]
    fn product_scan_page_keeps_the_live_view_and_changes_only_product_text() {
        let mut page = ScanPage::product();
        page.accepted = 99;
        assert!(page.product);
        assert!(page.idle);
        assert_eq!(page.notice, None);
        page.notice = Some(
            shlosilo::failure_text::seed_scan_need_session()
                .to_str()
                .unwrap(),
        );
        assert_eq!(
            scan_status_lines_for_page(&page, 99),
            vec![
                String::from("SCAN SEED PLATE FIRST"),
                String::from("FRAMES 99"),
                String::from("DECODED 99 DUP 0"),
                String::new(),
            ]
        );
        assert_eq!(scan_prompt(&page), "SCAN QR");
        assert_eq!(scan_footer(&page), "HOLD K1=HOME");
        page.notice = None;
        page.session_live = true;
        assert_eq!(
            scan_status_lines_for_page(&page, 99),
            vec![
                String::from("POINT CAMERA AT QR"),
                String::from("FRAMES 99"),
                String::from("DECODED 99 DUP 0"),
                String::from("KEY SESSION ALIVE"),
            ]
        );
        page.idle = false;
        assert_eq!(page.notice, None);
        assert_eq!(
            scan_status_lines_for_page(&page, 99),
            vec![
                String::from("SCANNING"),
                String::from("FRAMES 99"),
                String::from("DECODED 99 DUP 0"),
                String::from("KEY SESSION ALIVE"),
            ]
        );
        page.notice = Some(
            shlosilo::failure_text::seed_scan_computing()
                .to_str()
                .unwrap(),
        );
        assert_eq!(
            scan_status_lines_for_page(&page, 99),
            vec![
                String::from("COMPUTING"),
                String::from("FRAMES 99"),
                String::from("DECODED 99 DUP 0"),
                String::from("KEY SESSION ALIVE"),
            ]
        );
        page.notice = None;
        page.session_live = false;
        page.accepted = 0;
        page.duplicates = 0;
        page.notice = Some(
            shlosilo::failure_text::seed_scan_need_session()
                .to_str()
                .unwrap(),
        );
        assert_eq!(
            scan_status_lines_for_page(&page, 0),
            vec![
                String::from("SCAN SEED PLATE FIRST"),
                String::from("FRAMES 0"),
                String::from("DECODED 0 DUP 0"),
                String::new(),
            ]
        );
        let failed = ScanPage {
            failure: Some("request failed"),
            duplicates: 9,
            ..ScanPage::product()
        };
        assert_eq!(
            scan_status_lines_for_page(&failed, 3),
            vec![String::from("request failed")]
        );
        let mut product_preview = Preview::new(640, 360, 1000, 60000).unwrap();
        let mut dev_preview = Preview::new(640, 360, 1000, 60000).unwrap();
        let mut product = Panel::detached();
        draw_scan_product(&mut product, Some(&mut product_preview), &page, 99);
        let dev_page = ScanPage {
            notice: page.notice,
            ..ScanPage::default()
        };
        let mut dev = Panel::detached();
        draw_scan_product(&mut dev, Some(&mut dev_preview), &dev_page, 99);
        // One frame is 64 packed columns per row on the 128-pixel glass.
        let view_bytes = SCAN_VIEW_HEIGHT * 64;
        assert!(product.frame()[..view_bytes].iter().any(|byte| *byte != 0));
        assert_eq!(product.frame()[..view_bytes], dev.frame()[..view_bytes]);
        assert_ne!(product.frame(), dev.frame(), "prompt and footer differ");
    }

    #[test]
    fn product_scan_wrong_notice_overrides_scanning_until_a_valid_frame() {
        let mut page = ScanPage::product();
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let mut state = ProductUiState::new();
        state.camera();

        assert_eq!(
            product_before_ur(
                b"https://example.com/not-a-seed",
                Some(&mut session),
                &mut state,
                &mut page
            ),
            TextAction::ConsumedWith("WRONG QR")
        );
        assert_eq!(scan_status_lines_for_page(&page, 0)[0], "WRONG QR");

        let fixture = fixture_text("../../tests/fixtures/sparrow_frames.txt");
        let frame = fixture.lines().next().unwrap();
        assert_eq!(
            product_before_ur(frame.as_bytes(), Some(&mut session), &mut state, &mut page),
            TextAction::Pass
        );
        assert_eq!(page.notice, None);
        assert_eq!(scan_status_lines_for_page(&page, 0)[0], "SCANNING");
    }

    #[test]
    fn product_pre_ur_repaint_keeps_the_assemblers_solved_count() {
        let mut page = ScanPage::product();
        page.total = Some(6);
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let mut state = ProductUiState::new();
        state.camera();
        let mut repainted = None;

        let action = product_before_ur_repainting(
            b"https://example.com/not-a-seed",
            Some(&mut session),
            &mut state,
            &mut page,
            5,
            |_page, solved| repainted = Some(solved),
        );

        assert_eq!(action, TextAction::ConsumedWith("WRONG QR"));
        assert_eq!(repainted, Some(5));
        assert_eq!(scan_status_lines_for_page(&page, 5)[1], "FRAMES 5/6");
    }

    #[test]
    fn product_camera_rejects_a_different_type_after_the_first_accepted_frame() {
        let fixture = fixture_text("../../tests/fixtures/sparrow_frames.txt");
        let frame = fixture.lines().next().unwrap();
        let output = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::XmrOutput,
            b"output export",
        )
        .unwrap();
        let mut page = ScanPage::product();
        page.session_live = true;
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let expected = session.as_ref().unwrap().seed().expose().to_vec();
        let mut state = ProductUiState::new();
        state.camera();

        assert_eq!(
            product_before_ur(frame.as_bytes(), Some(&mut session), &mut state, &mut page),
            TextAction::Pass
        );
        assert!(!page.idle, "every decoded symbol ends idle aiming");
        state.accept_type("crypto-psbt");

        assert_eq!(
            product_before_ur(
                output.as_str().as_bytes(),
                Some(&mut session),
                &mut state,
                &mut page
            ),
            TextAction::ConsumedWith("WRONG QR")
        );
        assert_eq!(page.notice, Some("WRONG QR"));
        assert!(page.session_live);
        assert!(state.type_matches_active("crypto-psbt"));
        assert!(!state.type_matches_active("xmr-output"));
        assert_eq!(
            session.as_ref().unwrap().seed().expose(),
            expected.as_slice(),
            "a wrong-type frame must preserve the active session"
        );
    }

    #[test]
    fn product_scan_notice_overrides_the_default_hint_without_a_session() {
        let page = ScanPage {
            notice: Some("SEED PLATE UNREADABLE"),
            ..ScanPage::product()
        };
        assert_eq!(
            scan_status_lines_for_page(&page, 0),
            vec![
                String::from("SEED PLATE UNREADABLE"),
                String::from("FRAMES 0"),
                String::from("DECODED 0 DUP 0"),
                String::new(),
            ]
        );
    }

    #[test]
    fn product_scan_notice_and_computing_only_change_the_status_pixel_band() {
        fn band(frame: &[u8], top: i32) -> &[u8] {
            let start = top as usize * crate::panel::ROW_BYTES;
            &frame[start..start + CELL_H as usize * crate::panel::ROW_BYTES]
        }

        let mut page = ScanPage::product();
        page.session_live = true;
        page.total = Some(23);
        page.duplicates = 4;
        let mut plain = Panel::detached();
        draw_scan_product(&mut plain, None, &page, 11);

        page.notice = Some("SEED PLATE UNREADABLE");
        let mut noticed = Panel::detached();
        draw_scan_product(&mut noticed, None, &page, 11);

        page.notice = Some("COMPUTING");
        let mut computing = Panel::detached();
        draw_scan_product(&mut computing, None, &page, 11);

        for (index, top) in (0..5).map(|row| SCAN_STATUS_TOP + row * CELL_H).enumerate() {
            let plain_band = band(plain.frame(), top);
            let noticed_band = band(noticed.frame(), top);
            let computing_band = band(computing.frame(), top);
            if index == 1 {
                assert_ne!(
                    plain_band, noticed_band,
                    "the notice changes the status row"
                );
                assert_ne!(
                    plain_band, computing_band,
                    "computing changes the status row"
                );
                assert_ne!(
                    noticed_band, computing_band,
                    "the notice and computing are distinct status rows"
                );
            } else {
                assert_eq!(
                    plain_band, noticed_band,
                    "the notice moved pixel row band {index}"
                );
                assert_eq!(
                    plain_band, computing_band,
                    "computing moved pixel row band {index}"
                );
            }
        }
    }

    /// The pre-UR product step stays host-testable without a camera or panel.
    #[test]
    fn product_text_action_imports_a_plate_and_reports_loaded() {
        let mut page = ScanPage::product();
        let mut session = None;
        let mut state = ProductUiState::new();
        state.camera();

        assert_eq!(
            product_before_ur(
                b"0123456789abcdef",
                Some(&mut session),
                &mut state,
                &mut page
            ),
            TextAction::Stop
        );
        assert!(session.is_some());
        assert!(page.session_live);
        assert_eq!(page.notice, Some("KEY LOADED"));
        assert_eq!(state.notice, Some("KEY LOADED"));
        assert!(state.plate_latched);
    }

    #[test]
    fn invalid_plate_preserves_the_old_session_and_sets_unreadable() {
        let mut page = ScanPage::product();
        page.session_live = true;
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let expected = session.as_ref().unwrap().seed().expose().to_vec();
        let mut state = ProductUiState::new();
        state.camera();

        assert_eq!(
            product_before_ur(
                "9999".repeat(12).as_bytes(),
                Some(&mut session),
                &mut state,
                &mut page
            ),
            TextAction::ConsumedWith("SEED PLATE UNREADABLE")
        );
        assert_eq!(
            session.as_ref().unwrap().seed().expose(),
            expected.as_slice()
        );
        assert_eq!(page.notice, state.notice);
        assert_eq!(page.notice, Some("SEED PLATE UNREADABLE"));
        assert!(page.session_live);
    }

    #[test]
    fn ur_without_session_uses_wrong_plate() {
        let mut page = ScanPage::product();
        let mut session = None;
        let mut state = ProductUiState::new();
        state.camera();

        assert_eq!(
            product_before_ur(
                b"ur:crypto-psbt/not-a-frame",
                Some(&mut session),
                &mut state,
                &mut page
            ),
            TextAction::ConsumedWith("WRONG QR: SEED PLATE")
        );
        assert!(session.is_none());
        assert!(!page.session_live);
        assert_eq!(page.notice, state.notice);
        assert_eq!(page.notice, Some("WRONG QR: SEED PLATE"));
    }

    #[test]
    fn ur_with_session_passes_and_clears_notice() {
        let mut page = ScanPage::product();
        page.session_live = true;
        page.notice = Some("old notice");
        let mut session = Some(KeySession::from_entropy(b"0123456789abcdef", b"").unwrap());
        let mut state = ProductUiState::new();
        state.camera();
        state.wrong_qr();

        assert_eq!(
            product_before_ur(
                b"ur:crypto-psbt/not-a-frame",
                Some(&mut session),
                &mut state,
                &mut page
            ),
            TextAction::Pass
        );
        assert!(session.is_some());
        assert!(page.session_live);
        assert_eq!(state.notice, None);
        assert_eq!(page.notice, None);
    }

    #[test]
    fn product_review_footer_is_contextual_and_explicit_statuses_are_preserved() {
        assert_eq!(contextual_status(false, 1, 3, None), None);
        assert_eq!(
            contextual_status(false, 1, 1, Some("shell status")),
            Some("shell status")
        );
        assert_eq!(
            contextual_status(true, 1, 1, Some("shell status")),
            Some("shell status")
        );
        assert_eq!(contextual_status(true, 1, 3, None), Some("K1 BACK K2 NEXT"));
        for status in ["shell status", "K1 PREV K2 NEXT", "export status"] {
            assert_eq!(
                contextual_status(true, 2, 3, Some(status)),
                Some(status),
                "an explicit product/export footer must survive"
            );
        }
        assert_eq!(
            contextual_status(true, 3, 3, None),
            Some("K1 BACK BOTH SIGN")
        );
        for status in ["shell status", "K1 BACK BOTH SIGN", "export status"] {
            assert_eq!(contextual_status(true, 3, 3, Some(status)), Some(status));
        }
    }

    #[test]
    fn multi_page_review_footer_keeps_action_and_moves_page_number_to_home_row() {
        let lines = ["body"];
        for (page, pages, action) in [(1, 3, "K1 BACK K2 NEXT"), (3, 3, "K1 BACK BOTH SIGN")] {
            let page_value = Page {
                title: Some("BITCOIN"),
                lines: &lines,
                page,
                pages,
                status: None,
            };
            let mut composed = layout::compose(&page_value);
            apply_contextual_footer(&mut composed, &page_value, true);
            assert_eq!(composed.footer[0], action);
            assert_eq!(
                composed.footer[1],
                format!("HOLD K1 HOME      {page}/{pages}")
            );
            assert_eq!(composed.footer[1].chars().count(), layout::BODY_COLS);
        }
    }

    #[test]
    fn calldata_confirmation_footer_shows_confirm_and_home_with_page_indicator() {
        use shlosilo_flux_shell::{CALLDATA_CONFIRM_LABEL, CALLDATA_CONFIRM_TITLE};

        let digest =
            "CALLDATA KECCAK256 ee8733d8516271d7bf174ba28d71ac84174472979cb7731a1e900d76397af602";
        let page_value = Page {
            title: Some(CALLDATA_CONFIRM_TITLE),
            lines: &[CALLDATA_CONFIRM_LABEL, digest],
            page: 1,
            pages: 1,
            status: None,
        };
        let mut composed = layout::compose(&page_value);
        apply_contextual_footer(&mut composed, &page_value, false);
        assert_eq!(composed.footer[0], "                  1/1");
        assert_eq!(composed.footer[1], "HOLD K1 HOME");

        let mut composed = layout::compose(&page_value);
        apply_contextual_footer(&mut composed, &page_value, true);
        assert_eq!(composed.footer[0], "BOTH SIGN");
        assert_eq!(composed.footer[1], "HOLD K1 HOME      1/1");
        assert_eq!(composed.footer[1].chars().count(), layout::BODY_COLS);

        let explicit = Page {
            status: Some("shell status"),
            ..page_value
        };
        let mut composed = layout::compose(&explicit);
        apply_contextual_footer(&mut composed, &explicit, true);
        assert_eq!(composed.footer[0], "shell status");
        assert_eq!(composed.footer[1], "HOLD K1 HOME");
    }

    #[test]
    fn single_page_non_review_and_explicit_status_footers_are_unchanged() {
        let lines = ["body"];
        for (page, pages, product_review, status, expected_foot1, expected_foot2) in [
            (1, 1, true, None, "                  1/1", "HOLD K1 HOME"),
            (1, 3, false, None, "                  1/3", "HOLD K1 HOME"),
            (
                1,
                2,
                true,
                Some("K1/K2 MOVE  BOTH OK"),
                "K1/K2 MOVE  BOTH OK",
                "HOLD K1 HOME",
            ),
        ] {
            let page_value = Page {
                title: None,
                lines: &lines,
                page,
                pages,
                status,
            };
            let mut composed = layout::compose(&page_value);
            apply_contextual_footer(&mut composed, &page_value, product_review);
            assert_eq!(composed.footer[0], expected_foot1);
            assert_eq!(composed.footer[1], expected_foot2);
        }
    }

    #[test]
    fn product_export_footer_survives_the_multi_page_review_context() {
        assert_eq!(
            contextual_status(true, 1, 5, Some("K1 PREV K2 NEXT")),
            Some("K1 PREV K2 NEXT"),
            "the export footer must not become the review footer"
        );
        assert_eq!(
            contextual_status(true, 1, 5, Some("export status")),
            Some("export status"),
            "an explicit export status is not an empty slot"
        );
    }

    #[test]
    fn scan_failed_is_false_in_host_constructors_and_resets_at_scan_start() {
        let mut carriers = [
            detached(),
            LuckyFoxCarrier::dump(6, RequestSource::none()),
            LuckyFoxCarrier::dump_frames(RequestSource::none()),
        ];
        for carrier in &mut carriers {
            assert!(!carrier.scan_failed());
            carrier.scan_failed = true;
            assert!(carrier.scan_failed());
        }

        let mut carrier = detached();
        carrier.scan_failed = true;
        let mut session = None;
        let mut state = ProductUiState::new();
        state.wrong_qr();

        assert!(!carrier.scan_product(&mut session, &mut state));
        assert!(
            !carrier.scan_failed(),
            "a new product scan must not inherit the previous scan's failure"
        );
        assert_eq!(state.notice, None, "a new scan clears the prior notice");
    }

    #[test]
    fn product_input_requires_a_board() {
        let mut carrier = LuckyFoxCarrier::dump(6, RequestSource::none());
        let error = carrier.next_product_input(ProductPage::Main).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn dev_staging_does_not_mark_staged_ready() {
        let mut carrier = detached();
        carrier.stage_request("crypto-psbt".to_owned(), b"psbt\xff".to_vec());

        assert!(carrier.staged.is_some());
        assert!(
            !carrier.staged_ready,
            "development scans lend their stage directly instead of marking it ready"
        );
    }

    #[test]
    fn staged_ready_is_consumed_exactly_once_without_rescanning() {
        let mut carrier = detached();
        carrier.transport = Transport::File(RequestSource::none());
        carrier.staged = Some(("crypto-psbt".to_owned(), b"psbt\xff".to_vec()));
        carrier.staged_ready = true;

        let first = carrier.next_request().expect("the staged request");
        assert_eq!(first.type_name, "crypto-psbt");
        assert_eq!(first.payload, b"psbt\xff");
        assert!(!carrier.staged_ready);
        assert!(
            carrier.next_request().is_none(),
            "a consumed stage must not be lent twice"
        );
    }

    /// The scan page's status block, as the operator reads it: one count, or the failure's own
    /// words, and nothing else on the glass — ever.
    #[test]
    fn the_scan_page_says_only_counts_and_forms_words() {
        // Counting: one word and one integer. The number is the *accepted* count, not `seen`:
        // a `seen` that ticked on every empty capture would tell the operator their aim was
        // working when it was not.
        assert_eq!(
            scan_status_lines(None, 0, SCAN_STATUS_ROWS),
            vec![String::from("FRAMES 0")]
        );
        assert_eq!(
            scan_status_lines(None, 3, SCAN_STATUS_ROWS),
            vec![String::from("FRAMES 3")]
        );
        assert_eq!(
            scan_status_lines(None, 1234, SCAN_STATUS_ROWS),
            vec![String::from("FRAMES 1234")]
        );
        for accepted in [0usize, 7, 999] {
            let lines = scan_status_lines(None, accepted, SCAN_STATUS_ROWS);
            let text = lines.join(" ");
            // Exactly one integer, and it is the count.
            assert_eq!(
                text.split(|c: char| !c.is_ascii_digit())
                    .filter(|d| !d.is_empty())
                    .count(),
                1,
                "{text:?}"
            );
            assert_eq!(
                text.chars()
                    .filter(char::is_ascii_digit)
                    .collect::<String>(),
                accepted.to_string()
            );
            assert!(text.is_ascii(), "the count row is ASCII: {text:?}");
            assert!(lines
                .iter()
                .all(|row| row.chars().count() <= layout::BODY_COLS));
        }

        // Failing: forms' words, verbatim — every character of them, in order, nothing added.
        // These are the two classes this path can reach (a torn container, and a pool too small
        // for the message), and they are the only vocabulary allowed on the page.
        for kind in [
            shlosilo::error::ShlosiloErrorKind::UrPayloadInvalidCbor,
            shlosilo::error::ShlosiloErrorKind::BufferTooSmall,
        ] {
            let words = scan::words(kind);
            let lines = scan_status_lines(Some(words), 0, SCAN_WORDS_ROWS);
            assert!(
                lines.len() <= SCAN_WORDS_ROWS,
                "{} rows of {words:?}",
                lines.len()
            );
            for row in &lines {
                assert!(row.is_ascii(), "{row:?}");
                assert!(row.chars().count() <= layout::BODY_COLS, "{row:?}");
            }
            // The rows carry the words and nothing this carrier invented: rejoined with single
            // spaces they are exactly the vocabulary entry, spaces collapsed.
            let shown: Vec<&str> = lines.iter().map(String::as_str).collect();
            assert_eq!(
                shown.join(" ").split_whitespace().collect::<Vec<_>>(),
                words.split_whitespace().collect::<Vec<_>>(),
                "{shown:?}"
            );
            // A failure page carries **no** count: the words are the whole status block.
            assert!(!shown.join(" ").contains("FRAMES"), "{shown:?}");
        }

        // The first line of a failure is the class ("SIGN FAILED"), so the operator reads what
        // happened before how to fix it — forms' own order, not one this carrier sorted.
        assert_eq!(
            scan_status_lines(
                Some(scan::words(
                    shlosilo::error::ShlosiloErrorKind::UrPayloadInvalidCbor
                )),
                0,
                SCAN_WORDS_ROWS
            )[0],
            String::from("SIGN FAILED")
        );
        // The two layouts, and the row budget each one gets: with the picture up the count gets
        // whatever is left under it (the prompt row and the count row must both fit), without it
        // (a failure) the whole body — because the five-row vocabulary entry must be readable,
        // not clipped to fit around a viewfinder.
        // Whatever a failure's words are, the failure page shows all of them.
        for kind in [
            shlosilo::error::ShlosiloErrorKind::UrPayloadInvalidCbor,
            shlosilo::error::ShlosiloErrorKind::BufferTooSmall,
        ] {
            let words = scan::words(kind);
            let unclipped: usize = words
                .lines()
                .map(|line| layout::wrap_line(line, layout::BODY_COLS).len())
                .sum();
            assert!(
                unclipped <= SCAN_WORDS_ROWS,
                "{words:?} needs {unclipped} rows"
            );
            assert_eq!(
                scan_status_lines(Some(words), 0, SCAN_WORDS_ROWS).len(),
                unclipped,
                "the failure page loses none of {words:?}"
            );
        }
    }

    /// The scan page has to show where the camera is pointing: aiming a camera at a symbol is not
    /// something an operator can do blind, and a scan that cannot be aimed reads as a scan that
    /// does not work.
    #[test]
    fn the_scan_page_has_a_view_and_the_failure_page_does_not() {
        // The picture is the top of the glass and the text starts under it, so the two can never
        // overlap however long the words get.
        assert_eq!(SCAN_VIEW_TOP, 0);
        assert_eq!(SCAN_VIEW_HEIGHT, preview::VIEW_HEIGHT);
        assert!(SCAN_STATUS_TOP as usize >= SCAN_VIEW_TOP + SCAN_VIEW_HEIGHT);
        // A failed set drops the picture: its words are the whole point of that page, so they
        // get the body and never a count.
        let words = scan::words(shlosilo::error::ShlosiloErrorKind::BufferTooSmall);
        let rows = scan_status_lines(Some(words), 0, SCAN_WORDS_ROWS);
        assert!(!rows.iter().any(|row| row.contains("FRAMES")));
        assert!(layout::BODY_TOP + rows.len() as i32 * CELL_H <= layout::FOOTER2_TOP);
    }

    /// The scan page shows the same picture and measured aim frame as `--preview`.
    #[test]
    fn the_scan_page_shows_the_same_aim_frame_as_preview() {
        let mut preview = Preview::new(640, 360, 1000, 60000).expect("a preview over 360p");
        // A uniform plane: binarizing it has nothing to threshold, so every view pixel comes out
        // the same and any polarity change in the middle is impossible to miss.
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
        assert_eq!(
            scan.frame()[..SCAN_VIEW_HEIGHT * row_bytes],
            aim.frame()[preview::VIEW_TOP * row_bytes
                ..(preview::VIEW_TOP + preview::VIEW_HEIGHT) * row_bytes]
        );

        // The aim frame is an outline, so probe along its top arm and then a few rows below it.
        // The two pages put the view at different rows, so each is read through its own offset.
        let (x0, y0, _, _) = preview::target_corners(
            preview::VIEW_WIDTH,
            preview::VIEW_HEIGHT,
            preview::TARGET_PCT,
        )[0];
        let column = (x0 + 8) as i32;
        let on_arm = y0 as i32;
        assert_ne!(
            scan.pixel(column, SCAN_VIEW_TOP as i32 + on_arm),
            scan.pixel(column, SCAN_VIEW_TOP as i32 + on_arm + 5),
            "the scan page paints the preview's aim frame"
        );
    }

    /// The two chains that already work keep their artifacts byte for byte.
    ///
    /// This is the anchor the session refactor is measured against: `flux/shell` gains an
    /// exchange leg and cross-request state for XMR, and the way to know that did not quietly
    /// move BTC or ETH is that these two digests are the same before and after. They were taken
    /// from the tree as it stood (host runs, the seed below): BTC 551 B `ec4f4329…` — the same
    /// artifact the board signed from a camera scan — and ETH 89 B `46d78438…`.
    ///
    /// The seed is `tests/p63_btc_sign.rs`'s test entropy as its BIP-39 seed: test material for a
    /// signet/regtest fixture, no funds behind it.
    #[test]
    fn btc_and_eth_artifacts_are_pinned_before_the_session_refactor() {
        const SEED: &str = "d25e113e8f7be9936d67de81eb4d4bb94788b48b39f815f48f79dc029feddc918d07f5ac8ffbfb86514c4a0824ad187c5f6fc8b7c43b29356380aaeabc0267dc";
        let seed: [u8; 64] = {
            let mut bytes = [0u8; 64];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte =
                    u8::from_str_radix(&SEED[index * 2..index * 2 + 2], 16).expect("a hex seed");
            }
            bytes
        };
        let cases = [
            (
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../tests/fixtures/sparrow_frames.txt"
                ),
                "crypto-psbt",
                551usize,
                "ec4f4329b2369b9138d28959cce065e97693954a8aaee7dd4ee8a9aea38aa50c",
            ),
            (
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../host-sim/fixture_eth_sign_request.txt"
                ),
                "eth-signature",
                89usize,
                "46d78438c035bc62",
            ),
        ];
        for (fixture, want_type, want_bytes, want_digest) in cases {
            let mut carrier = LuckyFoxCarrier::dump_frames(RequestSource::file(fixture));
            let mut memory = crate::memory::ShellMemory::new();
            let config = shlosilo_flux_shell::ShellConfig {
                keys: shlosilo_flux_shell::ShellKeys::Seed(&seed),
                network: shlosilo::network::Network::BitcoinTestnet,
                review_style: shlosilo::business::review::ReviewStyle::Unified,
                master_fingerprint: None,
                rows_per_page: 6,
                review_layout: Some(ReviewLayout {
                    body_rows: REVIEW_BODY_ROWS,
                    row_cost: review_row_cost,
                }),
                // BTC/ETH sign deterministically (RFC-6979) and never read entropy.
                session_id: shlosilo::rng::identity::SessionIdentity([0x15; 32]),
                // One recorded file, read once: no camera re-reads to guard against.
                dedupe_exchange: false,
                wire_view: shlosilo_flux_shell::WireView::Indexed,
            };
            let result = shlosilo_flux_shell::run_once(&mut carrier, &config, &mut memory.borrow());
            assert!(result.is_ok(), "{fixture}: {result:?}");
            let emitted = carrier.emitted().expect("an artifact");
            assert_eq!(emitted.type_name, want_type, "{fixture}");
            assert_eq!(emitted.bytes, want_bytes, "{fixture}");
            let digest = emitted.digest.expect("a digest");
            let mut hex = String::with_capacity(64);
            for byte in digest {
                hex.push_str(&format!("{byte:02x}"));
            }
            assert!(
                hex.starts_with(want_digest),
                "{fixture}: digest {hex} does not start with {want_digest}"
            );
        }
    }

    /// The viewfinder has to reach the glass, and the failure page has to clear it: an operator
    /// aiming a camera can only aim at what they can see, and a dead scan's words are worth more
    /// than a stale picture.
    #[test]
    fn the_scan_page_paints_the_camera_picture() {
        let mut preview = Preview::new(1920, 1080, 1000, 60000).expect("a preview over 1080p");
        // A plane with a hard vertical edge, so the downsample carries contrast into the view: a
        // blank buffer would satisfy "something was drawn" for the wrong reason.
        for (index, pixel) in preview.frame_mut().iter_mut().enumerate() {
            *pixel = if index % 1920 < 960 { 20 } else { 235 };
        }
        preview
            .analyze(preview::Sampling::Strided)
            .expect("a frame analyses");

        let mut panel = Panel::detached();
        draw_scan(&mut panel, Some(&mut preview), None, 2);
        let lit = (SCAN_VIEW_TOP..SCAN_VIEW_TOP + SCAN_VIEW_HEIGHT)
            .flat_map(|y| (0..preview::VIEW_WIDTH).map(move |x| (x as i32, y as i32)))
            .filter(|&(x, y)| panel.pixel(x, y))
            .count();
        assert!(lit > 0, "the picture reached the glass");

        // The failure page drops the picture: its frame is byte-identical to one drawn with no
        // view at all, which is exact rather than "mostly empty".
        let words = scan::words(shlosilo::error::ShlosiloErrorKind::UrPayloadInvalidCbor);
        let mut with_view = Panel::detached();
        draw_scan(&mut with_view, Some(&mut preview), Some(words), 0);
        let mut without_view = Panel::detached();
        draw_scan(&mut without_view, None, Some(words), 0);
        assert_eq!(
            with_view.frame(),
            without_view.frame(),
            "a failure page shows words, never a picture"
        );
    }

    /// The three rows the scan page is: prompt, status, footer — each on the glass, each inside
    /// the ring, and the failure's words never reaching the footer's row.
    #[test]
    fn product_scan_status_fits_above_bottom_footer() {
        let page = ScanPage {
            product: true,
            session_live: true,
            ..ScanPage::default()
        };
        let status = scan_status_lines_for_page(&page, 0);
        assert_eq!(status.len(), 4);
        assert_eq!(SCAN_STATUS_ROWS, 4);
        assert!(
            SCAN_STATUS_TOP + CELL_H + (status.len() as i32 - 1) * CELL_H + CELL_H
                <= layout::FOOTER2_TOP,
            "product scan status reaches the bottom footer: {status:?}"
        );
        let five_status_rows = status.len() + 1;
        assert!(
            SCAN_STATUS_TOP + (1 + five_status_rows as i32) * CELL_H > layout::FOOTER2_TOP,
            "five status rows plus the prompt must not fit above the bottom footer"
        );
    }

    #[test]
    fn the_scan_page_keeps_the_outer_ring_dark_and_the_footer_clear() {
        let mut panel = Panel::detached();
        // The drawing half, not the paint: a detached panel has no DC pin to drive, which is
        // exactly how the review pages' geometry is tested (`compose_into`, not `paint`).
        draw_scan(&mut panel, None, None, 0);
        assert_eq!(
            panel.edge_touch(),
            None,
            "the prompt/footer rows are inside the margin"
        );

        // The longest entry this path can show, wrapped into the status block: still inside the
        // ring, and its last row is above the footer's row.
        let words = scan::words(shlosilo::error::ShlosiloErrorKind::BufferTooSmall);
        let rows = scan_status_lines(Some(words), 0, SCAN_WORDS_ROWS);
        assert!(rows.len() > 1, "these words wrap: {rows:?}");
        let last_top = layout::BODY_TOP + (rows.len() as i32 - 1) * CELL_H;
        assert!(
            last_top + CELL_H <= layout::FOOTER2_TOP,
            "status block reaches the footer"
        );
        draw_scan(&mut panel, None, Some(words), 0);
        assert_eq!(panel.edge_touch(), None);

        // The page is drawn at 1x inside the margin, so 21 characters is the widest row that
        // can appear: a longer vocabulary entry would wrap rather than run off the glass.
        assert!(SCAN_PROMPT.chars().count() <= layout::BODY_COLS);
        assert!(SCAN_FOOTER.chars().count() <= layout::BODY_COLS);
    }

    #[test]
    fn the_scan_status_shows_solved_and_declared_total() {
        assert_eq!(
            scan_status_lines_with_total(None, None, 7, Some(23), 11, Some(4), SCAN_STATUS_ROWS),
            vec![
                String::from("FRAMES 7/23"),
                String::from("DECODED 15 DUP 4")
            ]
        );
        assert_eq!(
            scan_status_lines_with_total(None, None, 0, None, 0, Some(0), SCAN_STATUS_ROWS),
            vec![String::from("FRAMES 0"), String::from("DECODED 0 DUP 0")]
        );
        assert_eq!(
            scan_status_lines_with_total(
                None,
                Some("COMPUTING"),
                3,
                Some(23),
                3,
                Some(2),
                SCAN_STATUS_ROWS,
            ),
            vec![
                String::from("COMPUTING"),
                String::from("FRAMES 3/23"),
                String::from("DECODED 5 DUP 2"),
            ]
        );
    }

    #[test]
    fn the_scan_status_uses_solved_not_accepted_for_progress() {
        let mut page = ScanPage::product();
        page.total = Some(6);
        page.accepted = 7;
        let lines = scan_status_lines_for_page(&page, 5);
        assert_eq!(lines[1], "FRAMES 5/6");
        assert_eq!(lines[2], "DECODED 7 DUP 0");
    }

    /// The per-frame log line, pinned field by field: it is the only record of a scan that
    /// survives the run (the board has no console, so stderr goes to a file under `/root`).
    #[test]
    fn the_scan_log_line_carries_the_fields_a_scan_is_read_by() {
        let progress = Progress {
            seen: 4,
            accepted: 3,
            solved: 2,
            duplicates: 1,
            ignored: 0,
            total: Some(23),
        };
        assert_eq!(
            scan_log_line(12, 345, Some(7), Qr::None, Some(12), &progress),
            "scan 12: t=345 7 ms qr=none src=12 accepted=3 solved=2 duplicate=1 ignored=0 seen=4 total=23"
        );
        // A frame that decoded: `qr=ok`, and the counts are the assembler's, not this carrier's.
        assert_eq!(
            scan_log_line(
                1,
                5,
                Some(0),
                Qr::Ok,
                Some(1),
                &Progress {
                    seen: 1,
                    accepted: 1,
                    solved: 1,
                    duplicates: 0,
                    ignored: 0,
                    total: None,
                }
            ),
            "scan 1: t=5 0 ms qr=ok src=1 accepted=1 solved=1 duplicate=0 ignored=0 seen=1 total=-"
        );
        // A capture that held nothing still has a line: that is what tells "the camera is
        // delivering and the decoder is not seeing" from "the camera stopped".
        assert_eq!(
            scan_log_line(5, 150, Some(132), Qr::None, Some(5), &Progress::default()),
            "scan 5: t=150 132 ms qr=none src=5 accepted=0 solved=0 duplicate=0 ignored=0 seen=0 total=-"
        );
        // A turn with no completed decode: the ms and src fields are `-`, never the previous
        // turn's values (that would report a measurement and source this turn did not observe),
        // and the state has its own word so a log reader can distinguish "nothing there" from
        // "no completion this turn".
        assert_eq!(
            scan_log_line(6, 180, None, Qr::Skip, None, &Progress::default()),
            "scan 6: t=180 - ms qr=skip src=- accepted=0 solved=0 duplicate=0 ignored=0 seen=0 total=-"
        );
        // An async decode can complete on a later capture than the one that produced it.
        assert_eq!(
            scan_log_line(9, 300, Some(112), Qr::Ok, Some(7), &Progress::default()),
            "scan 9: t=300 112 ms qr=ok src=7 accepted=0 solved=0 duplicate=0 ignored=0 seen=0 total=-"
        );
    }

    /// The cadence itself: frame 1 is submitted, and one frame in `decode_every` after that.
    /// Pinned as arithmetic rather than by driving a camera — the rule is what the log and the
    /// picture smoothness both depend on.
    #[test]
    fn the_view_cadence_decodes_one_capture_in_n() {
        // Poll-then-submit ordering: a payload-ready completion suppresses that due frame's
        // submission, then the next due frame is eligible again.
        let mut payload_ready = false;
        let mut submitted = Vec::new();
        for frame_no in 1..=12usize {
            if frame_no == 3 || frame_no == 7 {
                payload_ready = true;
            }
            if decode_submission_due(frame_no, 2, payload_ready) {
                submitted.push(frame_no);
            }
            payload_ready = false;
        }
        assert_eq!(submitted, vec![1, 5, 9, 11]);
        assert!(decode_submission_due(1, 4, false));
        assert!(!decode_submission_due(1, 4, true));
        assert!(!decode_submission_due(0, 4, false));
        assert!(!decode_submission_due(1, 0, false));
        for every in 1..=8usize {
            let decoded: Vec<usize> = (1..=24usize)
                .filter(|&frame_no| decode_submission_due(frame_no, every, false))
                .collect();
            assert_eq!(decoded.len(), 24usize.div_ceil(every), "every={every}");
            assert_eq!(decoded[0], 1, "the first frame is always submitted");
            for pair in decoded.windows(2) {
                assert_eq!(pair[1] - pair[0], every, "the gap is exactly `every`");
            }
        }
        // The default submits every capture. The worker's single-buffer backpressure, not a
        // fixed capture cadence, sets the actual decode rate.
        assert_eq!(DEFAULT_DECODE_EVERY, 1);
    }

    #[test]
    fn default_decode_cadence_visits_every_feather_frame() {
        let capture_ms = 1000 / 25;
        let sender_ms = 80;
        let total = 60u64;
        let mut sampled = Vec::new();
        for frame_no in 1..=120usize {
            if decode_submission_due(frame_no, DEFAULT_DECODE_EVERY, false) {
                sampled.push(((frame_no - 1) as u64 * capture_ms / sender_ms) % total);
            }
        }
        assert_eq!(
            sampled.len(),
            120,
            "the default must not subsample captures"
        );
        let unique: std::collections::BTreeSet<_> = sampled.iter().copied().collect();
        assert_eq!(unique.len() as u64, total, "sampled only {unique:?}");
    }

    /// A failure is sticky: `ScanPage` has no way back, so a later count cannot paint over the
    /// reason the scan stopped.
    #[test]
    fn a_scan_failure_is_sticky() {
        let mut page = ScanPage::default();
        assert!(page.failure.is_none());
        let words = scan::words(shlosilo::error::ShlosiloErrorKind::UrPayloadInvalidCbor);
        page.failure = Some(words);
        assert_eq!(page.failure, Some(words));
        // What the page shows afterwards is still the failure, whatever count arrives next.
        let after = scan_status_lines(page.failure, 9, SCAN_WORDS_ROWS);
        assert!(!after.join(" ").contains("FRAMES 9"), "{after:?}");
        assert_eq!(after[0], String::from("SIGN FAILED"));
    }

    // ── one session: the exchange leg, the state it carries, one artifact per session ─────
    //
    // Design 2026-11-30 §3.1/§4. These five pins are the acceptance the session refactor was
    // written against: entropy reaches forms (I4), the pairing leg's records survive a request
    // boundary and are not accumulated (I2), one session signs once (I5), and a recording that
    // holds both legs of an XMR flow runs both (the S-session shape).

    /// The stagenet-lab wallet the recorded Cake fixtures were built for
    /// (`tests/fixtures/README.md`): mnemonic entropy `[0x22; 32]`, no passphrase.
    ///
    /// Returned as the 64-byte BIP-39 **seed**, because that is what `flow::run_once` is lent
    /// and what forms derives the Monero keys from — the pairing leg and a signing leg in one
    /// session then provably belong to one wallet.
    fn cake_lab_seed() -> [u8; 64] {
        let session = shlosilo::types::key_session::KeySession::from_entropy(&[0x22u8; 32], b"")
            .expect("the fixture wallet's session");
        *session.seed().expose()
    }

    /// The BIP-39 seed the BTC anchor uses (`btc_and_eth_artifacts_are_pinned_before_the_session_refactor`,
    /// the published test vector from `tests/p63_btc_sign.rs`). Named again here rather than
    /// reached into: the anchor's assertions are the reference and do not move.
    fn sparrow_seed() -> [u8; 64] {
        const HEX: &str = "d25e113e8f7be9936d67de81eb4d4bb94788b48b39f815f48f79dc029feddc918d07f5ac8ffbfb86514c4a0824ad187c5f6fc8b7c43b29356380aaeabc0267dc";
        let mut seed = [0u8; 64];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&HEX[index * 2..index * 2 + 2], 16).expect("a hex seed");
        }
        seed
    }

    /// One run's config: this seed and the board's row count.
    fn session_config<'a>(seed: &'a [u8; 64]) -> shlosilo_flux_shell::ShellConfig<'a> {
        shlosilo_flux_shell::ShellConfig {
            keys: shlosilo_flux_shell::ShellKeys::Seed(seed),
            network: shlosilo::network::Network::BitcoinTestnet,
            review_style: shlosilo::business::review::ReviewStyle::Unified,
            master_fingerprint: None,
            rows_per_page: 6,
            review_layout: Some(ReviewLayout {
                body_rows: REVIEW_BODY_ROWS,
                row_cost: review_row_cost,
            }),
            session_id: shlosilo::rng::identity::SessionIdentity([0x15; 32]),
            // These sessions are recorded files (the file transport), so a message that appears
            // twice is two messages the recorder captured — the pre-camera semantics, kept here
            // so the pairing tests pin what a file means rather than what a camera needs.
            dedupe_exchange: false,
            wire_view: shlosilo_flux_shell::WireView::Indexed,
        }
    }

    /// Test-only carrier adapter: production LuckyFox entropy remains unavailable,
    /// while these recorded-fixture tests script the exact root they lend to forms.
    struct ScriptedEntropyCarrier<'a> {
        inner: LuckyFoxCarrier,
        entropy: &'a [u8],
    }

    impl Carrier for ScriptedEntropyCarrier<'_> {
        fn next_request(&mut self) -> Option<shlosilo_flux_shell::Request<'_>> {
            self.inner.next_request()
        }

        fn draw(&mut self, page: &shlosilo_flux_shell::Page<'_>) {
            self.inner.draw(page);
        }

        fn action(&mut self) -> shlosilo_flux_shell::Action {
            self.inner.action()
        }

        fn fill_entropy(&mut self) -> Option<[u8; 32]> {
            self.entropy.first_chunk::<32>().copied()
        }

        fn emit(&mut self, out: &shlosilo_flux_shell::OutPiece<'_>) {
            self.inner.emit(out);
        }

        fn sign_finished(&mut self) {
            self.inner.sign_finished();
        }
    }

    /// Run one `--dump-frames` session over `file`, keeping the memory it borrowed (so what it
    /// retained across requests can be inspected) and the carrier (so what it emitted can).
    fn run_session(
        file: &std::path::Path,
        seed: &[u8; 64],
        entropy: &[u8],
    ) -> (
        Result<(), shlosilo_flux_shell::ShellError>,
        crate::memory::ShellMemory,
        LuckyFoxCarrier,
    ) {
        run_session_with_network(
            file,
            seed,
            entropy,
            shlosilo::network::Network::BitcoinTestnet,
        )
    }

    /// The same session with an explicitly selected wallet network.
    fn run_session_with_network(
        file: &std::path::Path,
        seed: &[u8; 64],
        entropy: &[u8],
        network: shlosilo::network::Network,
    ) -> (
        Result<(), shlosilo_flux_shell::ShellError>,
        crate::memory::ShellMemory,
        LuckyFoxCarrier,
    ) {
        let carrier = LuckyFoxCarrier::dump_frames(RequestSource::file(file));
        let mut memory = crate::memory::ShellMemory::new();
        let mut scripted = ScriptedEntropyCarrier {
            inner: carrier,
            entropy,
        };
        let result = {
            let mut workspaces = memory.borrow();
            let mut config = session_config(seed);
            config.network = network;
            shlosilo_flux_shell::run_once(&mut scripted, &config, &mut workspaces)
        };
        (result, memory, scripted.inner)
    }

    /// One recorded fixture, as text.
    fn fixture_text(relative: &str) -> String {
        let path = format!("{}/{}", env!("CARGO_MANIFEST_DIR"), relative);
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    /// The absolute path of one recorded fixture.
    fn fixture_path(relative: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!("{}/{}", env!("CARGO_MANIFEST_DIR"), relative))
    }

    /// A file holding several recorded messages back to back — the shape a real session has
    /// (one operator's symbols, in scan order), which is what the file transport now reads one
    /// message at a time.
    fn multi_message_file(name: &str, texts: &[&str]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "shlosilo-luckyfox-session-{}-{name}.txt",
            std::process::id()
        ));
        let mut joined = String::new();
        for text in texts {
            for line in text.lines() {
                let line = line.trim();
                if !line.is_empty() {
                    joined.push_str(line);
                    joined.push('\n');
                }
            }
        }
        std::fs::write(&path, joined).expect("write the recorded session");
        path
    }

    /// I4 — the entropy the caller lends is the entropy forms uses.
    ///
    /// The real Cake `xmr-output` replay is answered three times: same entropy → byte-identical
    /// key-image container (forms' deterministic retry property), different entropy → different
    /// bytes. The second half is the pin: the container carries a fresh ChaCha nonce and a
    /// Schnorr signature, so a slice that never reached forms (or was replaced by a random
    /// source inside the shell) cannot reproduce it.
    #[test]
    fn the_pairing_reply_is_derived_from_the_callers_entropy() {
        let cake = fixture_path("../../tests/fixtures/cake_real_frames.txt");
        let seed = cake_lab_seed();

        let (result, _, carrier) = run_session(&cake, &seed, &[0x11u8; 32]);
        result.expect("the recorded export is this wallet's, so it pairs");
        let first = carrier.emitted().expect("a key-image reply").clone();
        assert_eq!(first.type_name, "xmr-keyimage");

        let (result, _, carrier) = run_session(&cake, &seed, &[0x11u8; 32]);
        result.expect("a second run of the same recording");
        assert_eq!(
            carrier.emitted().expect("a reply"),
            &first,
            "same entropy, same request: the reply must be byte-identical"
        );

        let (result, _, carrier) = run_session(&cake, &seed, &[0x22u8; 32]);
        result.expect("a third run");
        let other = carrier.emitted().expect("a reply");
        assert_ne!(
            other.digest, first.digest,
            "a different entropy slice must change the reply: the slice is threaded to forms, \
             not dropped"
        );
        assert_ne!(
            other.bytes, 0,
            "and the reply is still a container, not an empty buffer"
        );
    }

    /// I2 — the pairing leg's records are the session's one piece of cross-request state.
    ///
    /// Derived, not assumed: the reply's own length says how many key-image records forms
    /// answered, and the retention pool must hold exactly that many — no more (a pool larger
    /// than the answer would mean a stale record survives) and no fewer (that would mean the
    /// sign leg has nothing to fill from). The records are also bound to this wallet
    /// (fix37), which is what the sign leg checks before using them.
    ///
    /// Then the same export is recorded twice in one file (a wallet re-scanning its pairing):
    /// both legs run, and the count **starts over** rather than doubling. That is deliberate —
    /// a record is positional (`transfer_idx` = the wallet's transfer index), and merging two
    /// exports is a store policy that lives in forms (`business::ki_store`, the C side's
    /// `shlosilo_ki_store_merge_ffi`), not a rule this layer may invent.
    #[test]
    fn a_pairing_retains_one_record_per_key_image_and_a_second_pairing_starts_over() {
        // `xmr_pairing::process_output_export_with_entropy_keys` container shape: magic ‖ nonce(8)
        // ‖ ChaCha(u32le tag ‖ pk1 ‖ pk2 ‖ count×96B records) ‖ sig(64).
        let overhead =
            shlosilo::chain::xmr::key_image_export::KEY_IMAGE_EXPORT_MAGIC.len() + 8 + 4 + 64 + 64;
        let record_len = shlosilo::chain::xmr::output_export::KEY_IMAGE_RECORD_LEN;

        let cake = fixture_path("../../tests/fixtures/cake_real_frames.txt");
        let seed = cake_lab_seed();
        // fix37: every retained record is bound to the wallet it was computed for, which is
        // what the sign leg checks before it puts a record into the wallet's wire array.
        let expected_fp = shlosilo::business::sign::wallet_fingerprint_from_seed(&seed);

        let (result, _, carrier) = run_session(&cake, &seed, &[0x33u8; 32]);
        result.expect("the export pairs");
        let reply = carrier.emitted().expect("a key-image reply");
        assert!(
            reply.bytes >= overhead,
            "a reply is a container, got {} B",
            reply.bytes
        );
        assert_eq!(
            (reply.bytes - overhead) % record_len,
            0,
            "the container is a whole number of records"
        );
        let answered = (reply.bytes - overhead) / record_len;
        assert!(answered > 0, "this wallet has transfers to answer");

        // The same export recorded twice in one session: the session runs both pairings (a
        // re-scan is allowed, I5) and the pool holds ONE export's worth of records.
        let cake_text = fixture_text("../../tests/fixtures/cake_real_frames.txt");
        let twice = multi_message_file("pairing_twice", &[cake_text.as_str(); 2]);
        let (result, memory, carrier) = run_session(&twice, &seed, &[0x33u8; 32]);
        result.expect("both pairings run");
        assert_eq!(
            carrier.emits(),
            2,
            "the file holds two pairing messages and both are answered"
        );
        for emitted in carrier.emitted_all() {
            assert_eq!(emitted.type_name, "xmr-keyimage");
            assert_eq!(emitted.bytes, reply.bytes);
        }

        // What the session retained: exactly the last export's records, at their transfer
        // indices, bound to this wallet — and nothing beyond them.
        let mut memory = memory;
        let workspaces = memory.borrow();
        let retained = workspaces.pairing_ki;
        let mut used = 0usize;
        while used < retained.len() && retained[used].key_image != [0u8; 32] {
            used += 1;
        }
        assert_eq!(
            used, answered,
            "the pool holds exactly the records forms answered (reset, not accumulated)"
        );
        for (index, record) in retained[..used].iter().enumerate() {
            assert_eq!(
                record.transfer_idx, index as u32,
                "record {index} is wallet transfer {index}"
            );
            assert_eq!(
                record.wallet_fp, expected_fp,
                "record {index} is bound to this wallet (fix37)"
            );
        }
        assert!(
            retained[used..].iter().all(|r| r.key_image == [0u8; 32]),
            "nothing was retained past the answered records"
        );
    }

    /// I5 — one session, one signature.
    ///
    /// Two signing requests in one recording (the Sparrow PSBT set, then the ETH request): the
    /// session signs the first and returns, so the second is never even read. This is the pin
    /// against a loop that would turn one operator confirmation into two artifacts.
    #[test]
    fn one_session_signs_one_request_even_when_the_file_holds_two() {
        let two = multi_message_file(
            "two_sign_requests",
            &[
                &fixture_text("../../tests/fixtures/sparrow_frames.txt"),
                &fixture_text("../host-sim/fixture_eth_sign_request.txt"),
            ],
        );
        let (result, _, carrier) = run_session(&two, &sparrow_seed(), &[]);
        result.expect("the first request signs");
        assert_eq!(carrier.emits(), 1, "one session, one artifact");
        let emitted = carrier.emitted().expect("an artifact");
        assert_eq!(emitted.type_name, "crypto-psbt");
        assert_eq!(
            emitted.bytes, 551,
            "the pinned BTC artifact: the session refactor moved no byte of it"
        );
    }

    /// The session shape an XMR operator produces: the wallet's exchange leg first, then a
    /// signing leg, in one recording.
    ///
    /// Before this refactor the second request never happened — `run_once` handled one request
    /// per run, so the pairing reply was the run's whole story and the next message was a
    /// "REQUEST TYPE NOT SUPPORTED" refusal. Here the exchange leg emits `xmr-keyimage` and the
    /// session **continues** into a real signature.
    ///
    /// The signing leg is the recorded ETH request rather than an XMR one: XMR signing needs a
    /// fixture our own sign path accepts, and `tx2_cake_real_unsigned.bin` blocks on the
    /// add-keys selection defect (see the `#[ignore]`ed pin below). The point under test is the
    /// session, not the chain.
    #[test]
    fn a_session_answers_the_exchange_leg_and_then_signs_the_next_request() {
        let session = multi_message_file(
            "pairing_then_signing",
            &[
                &fixture_text("../../tests/fixtures/cake_real_frames.txt"),
                &fixture_text("../host-sim/fixture_eth_sign_request.txt"),
            ],
        );
        let (result, _, carrier) = run_session(&session, &cake_lab_seed(), &[0x44u8; 32]);
        result.expect("both legs of the session complete");
        let emitted = carrier.emitted_all();
        assert_eq!(
            emitted.len(),
            2,
            "an exchange reply and then the signed artifact"
        );
        assert_eq!(
            emitted[0].type_name, "xmr-keyimage",
            "the pairing leg answers under forms' reply name"
        );
        assert_eq!(
            emitted[1].type_name, "eth-signature",
            "and the session goes on to sign the next request"
        );
    }

    /// The XMR review page changed nothing about what gets signed.
    ///
    /// Design §9's requirement in its strongest form: the pages are a *gate*, not an input.
    /// Fixed seed and fixed entropy, two paths that must agree byte for byte:
    ///
    /// * the full session — the lab container is served to `run_once`, which now builds the
    ///   review page (the gate is on for `xmr-txunsigned`), pages through it, confirms, and signs;
    /// * `capability_sign::sign_with_workspace` called directly on the same container with the
    ///   same key material, identity, review digest and entropy, no page built at all.
    ///
    /// Equality is the statement that building the page touches nothing the signer reads. The
    /// host session injects the fixed `[0x55; 32]` root through `ScriptedEntropyCarrier`, so the
    /// absolute artifact is deterministic here. What is pinned is that the *review* does not
    /// contribute to those signed bytes.
    #[test]
    fn the_xmr_review_page_does_not_change_the_signed_artifact() {
        use shlosilo::business::review::{self, ReviewKeys, ReviewWorkspace};
        use shlosilo::business::sign::{carve_sign_ws, SignInput};
        use shlosilo::canonical::TailView;
        use shlosilo::network::Network;
        use shlosilo::rng::identity::registry;
        use shlosilo::ur::ur_encode::UrTypeTag;

        let unsigned = include_bytes!("../../../tests/fixtures/xmr_stagenet_lab_unsigned.bin");
        // The recording the session is fed: the container's own UR fountain frames.
        let mut encoder = shlosilo::ur::ur_multipart::UrMultipartEncoder::<
            { shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX },
        >::new_with_cap("xmr-txunsigned", unsigned, 200)
        .expect("encoder");
        let fragments = encoder.fragment_count();
        let mut recorded = String::new();
        for _ in 0..(2 * fragments + 2) {
            recorded.push_str(&encoder.next_frame().expect("frame"));
            recorded.push('\n');
        }
        let session = multi_message_file("xmr_review_then_sign", &[recorded.as_str()]);

        let seed = cake_lab_seed();
        let entropy = [0x55u8; 32];
        let (result, _, carrier) = run_session_with_network(
            &session,
            &seed,
            &entropy,
            shlosilo::network::Network::MoneroStagenet,
        );
        result.expect("the lab container reviews and signs");
        let reviewed = carrier.emitted().expect("a signed artifact").clone();
        assert_eq!(reviewed.type_name, "xmr-txsigned");
        assert_eq!(
            reviewed.bytes, 4046,
            "the signed container's size is part of the acceptance receipt"
        );

        println!(
            "reviewed receipt: bytes={} digest={:?}",
            reviewed.bytes, reviewed.digest
        );

        // Rebuild the exact canonical review view committed by the shell, then
        // sign directly through the shared capability helper with the same identity.
        let config = session_config(&seed);
        let mut review_ws_bytes =
            vec![0u8; shlosilo::business::sign::SignWsLayout::compute().total];
        let review_view = review::build_request_with_style(
            ReviewKeys::Seed(&seed),
            UrTypeTag::XmrTxUnsigned,
            unsigned,
            Network::MoneroStagenet,
            config.review_style,
            config.master_fingerprint,
            ReviewWorkspace {
                arena: &mut [],
                recs: &mut [],
                typed_data: &mut [],
                sign_ws: &mut review_ws_bytes,
            },
        )
        .expect("the direct capability review view builds");
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            tail: TailView::CAKE,
            ki_records: &[],
            key_source_id: registry::KEY_SOURCE_SEED,
            session_id: config.session_id,
            attempt_nonce: 0,
            review_digest: review::review_digest(&review_view),
            account_id: None,
        };

        // The same signature, straight through the public capability path, with no
        // review page presented by this direct arm.
        let mut sign_ws_bytes = vec![0u8; shlosilo::business::sign::SignWsLayout::compute().total];
        let mut out = vec![0u8; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
        let written = {
            let mut sign_ws = carve_sign_ws(&mut sign_ws_bytes).expect("sign workspace");
            capability_sign::sign_with_workspace(
                SignInput::Seed { seed: &seed },
                UrTypeTag::XmrTxUnsigned,
                unsigned,
                &entropy,
                options,
                &mut sign_ws,
                None,
                &mut out,
            )
            .expect("the direct capability sign entry")
        };
        assert_eq!(
            written, reviewed.bytes,
            "the review must not add or drop a byte of the artifact"
        );
        let direct = shlosilo::encoding::sha256::hash(&out[..written]).expect("sha256");
        println!("direct receipt: bytes={written} digest={direct:?}");
        assert_eq!(
            Some(direct),
            reviewed.digest,
            "building the review page must not change a byte of the signature"
        );
        let _ = std::fs::remove_file(&session);
    }

    /// **Red pin (blocked).** An XMR pairing leg followed by an XMR signing leg in one session.
    ///
    /// This is the end-to-end shape the design exists for (§4 acceptance 3), and it does not
    /// pass yet. What changed with the XMR review page (design 2026-11-30 §9) and what is left:
    ///
    /// * The review gap is **closed**: forms has `review::build_xmr_request` /
    ///   `review::build_xmr`, `type_table` gates `xmr-txunsigned`, and the shell derives the
    ///   wallet's view key for exactly that page. `tests/xmr_review_page.rs` and
    ///   `tests/xmr_review_pages.rs` (this crate, `--dump-pages` on the lab container) are the
    ///   pins, so the pages the design's §3.2 requires are no longer missing.
    /// * What remains is the *session* material: this test pairs one recording with a container
    ///   from a different wallet state — `cake_real_frames.txt` (the Cake wallet's output export,
    ///   which is what the pairing leg derives key-image records from) and
    ///   `tx2_cake_real_unsigned.bin` (the tx2 case's unsigned container). Measured: the pairing
    ///   leg answers `xmr-keyimage` and the sign leg is then **refused** (`ShellError::Refused`),
    ///   which is forms' key-image retention contract doing its job — a record is positional
    ///   (`transfer_idx` = the wallet's own transfer index) and the retained set does not cover
    ///   this container's input.
    ///
    /// Un-ignore it when a pairing export and an unsigned container from the SAME wallet state
    /// exist as one recording. (The old note here blamed an add-keys defect in the sign path;
    /// design §8 disproved that on 2026-11-30 and the strip is gone.)
    #[test]
    #[ignore = "needs a pairing export and an unsigned container from the same wallet state"]
    fn xmr_pairing_then_xmr_signing_in_one_session() {
        let unsigned = include_bytes!("../../../tests/fixtures/tx2_cake_real_unsigned.bin");
        let frame = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::XmrTxUnsigned,
            unsigned,
        )
        .expect("the real container fits one UR frame");
        let session = multi_message_file(
            "pairing_then_xmr_signing",
            &[
                &fixture_text("../../tests/fixtures/cake_real_frames.txt"),
                frame.as_str(),
            ],
        );
        let (result, _, carrier) = run_session(&session, &cake_lab_seed(), &[0x55u8; 32]);
        result.expect("the whole XMR flow");
        let emitted = carrier.emitted_all();
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0].type_name, "xmr-keyimage");
        assert_eq!(emitted[1].type_name, "xmr-txsigned");
    }

    #[test]
    fn product_scan_active_collection_keeps_scanning_through_idle_gap() {
        let page = ScanPage {
            session_live: true,
            idle: true,
            total: Some(59),
            accepted: 48,
            duplicates: 82,
            ..ScanPage::product()
        };
        let lines = product_scan_lines(&page, 48);
        assert_eq!(
            lines[1],
            shlosilo::failure_text::seed_scan_scanning()
                .to_str()
                .expect("forms scan notice is UTF-8")
        );
        assert_eq!(lines[2], "FRAMES 48/59");
        assert_eq!(lines[3], "DECODED 130 DUP 82");
    }

    #[test]
    fn fixed_scan_and_review_vocabulary_is_exact_uppercase() {
        assert_eq!(SCAN_PROMPT, "SCAN REQUEST");
        assert_eq!(SCAN_FOOTER, "HOME: CANCEL");
        assert_eq!(SCAN_PRODUCT_FOOTER, "HOLD K1=HOME");
        assert_eq!(SCAN_PRODUCT_FAILURE_FOOTER, "ANY KEY=HOME");
        assert_eq!(contextual_status(true, 1, 3, None), Some("K1 BACK K2 NEXT"));
        assert_eq!(
            contextual_status(true, 3, 3, None),
            Some("K1 BACK BOTH SIGN")
        );

        let page = ScanPage {
            session_live: true,
            total: None,
            accepted: 11,
            duplicates: 4,
            ..ScanPage::product()
        };
        assert_eq!(
            product_scan_lines(&page, 11),
            [
                "SCAN QR",
                "POINT CAMERA AT QR",
                "FRAMES 11",
                "DECODED 15 DUP 4",
                "KEY SESSION ALIVE",
            ]
            .map(String::from)
        );
    }

    #[test]
    fn scan_diagnostic_content_is_not_uppercased() {
        let words = "MiXeD Diagnostic";
        assert_eq!(
            scan_status_lines_with_total(Some(words), None, 0, None, 0, None, 8),
            vec![String::from(words)]
        );
        assert_eq!(
            contextual_status(true, 1, 3, Some("MiXeD Status")),
            Some("MiXeD Status")
        );
    }
}
