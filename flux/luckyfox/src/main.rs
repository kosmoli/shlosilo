//! LuckyFox carrier — the default product loop plus diagnostic bring-up modes.
//!
//! The first real-hardware carrier of `flux/shell`: Luckfox Pico Mini B (RV1103, Linux,
//! armv7l), a 128x128 SSD1327 panel on SPI0 and two keys. See `Cargo.toml` for the design
//! notes and `README.md` (this directory) for the carrier contract, the wiring, the review
//! layout and the current limitations.
//!
//! The review layout provides `ROWS_MAX = 11` total wrapped row slots above the two footer
//! rows. The optional 2x title consumes one slot, so a page with a title has room for at most
//! 10 further 1x rows.
//!
//! # Modes
//!
//! ```text
//! shlosilo-flux-luckyfox                    # product MAIN page (same as --product)
//! shlosilo-flux-luckyfox --product         # K1 export, K2 camera; seed plate when no session
//! shlosilo-flux-luckyfox --product-dry-run SCRIPT  # host run of the same product loop
//! shlosilo-flux-luckyfox --identity         # diagnostic identity page
//! shlosilo-flux-luckyfox --panel-test       # white / black / checkerboard / border, 1 s each
//! shlosilo-flux-luckyfox --keys                # live K1/K2 page + every key event with hold time
//! shlosilo-flux-luckyfox --qr-ladder            # legacy 1 px/module version ladder
//! shlosilo-flux-luckyfox --qr-controls-demo     # D2/D3 product-density geometry ladder
//!                       [--wait-key] [--hold-ms MS] [--gap-ms MS] [--cycles N]
//! shlosilo-flux-luckyfox --carrier-demo        # one synthetic Page through the Carrier seam
//! shlosilo-flux-luckyfox --capture-frame PATH  # N frames of raw NV12 luma from the camera
//!                        [--frames N] [--device P] [--width W] [--height H]
//! shlosilo-flux-luckyfox --preview             # live binarized camera view + exposure status
//!                        [--device P] [--sensor S] [--width W] [--height H]
//!
//! shlosilo-flux-luckyfox --review --in F --seed-hex H [--rows N] [--network X] [--mfp M]
//!                        [--dwell-ms MS] [--cycles N]
//! shlosilo-flux-luckyfox --review --scan --seed-hex H [--device P] [--sensor S] [--rows N]
//!                        [--network X] [--mfp M] [--dwell-ms MS] [--cycles N]
//! shlosilo-flux-luckyfox --dump-pages --in F [--rows N] [--seed-hex H] [--network X] [--mfp M]
//! shlosilo-flux-luckyfox --dump-frames --in F --seed-hex H [--rows N] [--network X] [--mfp M]
//! ```
//!
//! * No arguments, or `--product`, runs the product loop. MAIN offers `K1 EXPORT K2 CAMERA`;
//!   K1 opens export (scanning a seed plate first only when no session is live) and K2 scans a
//!   request for signing. `--seed-hex` and `--in` are rejected in this mode. Panel, keys, camera
//!   and sensor open once; the workspace is allocated per session and request entropy is
//!   acquired only for a randomized leg; exchange legs retain their key session, key images
//!   and deduplication history. A signed
//!   artifact is held until the session is dropped, then shown on an operator-paced carousel
//!   (`cycles = 0`). `--identity` remains the diagnostic identity page.
//! * `--product-dry-run SCRIPT` runs the same product loop, review/sign path, teardown and UR
//!   rendering on a host with no panel, keys, camera, sensor or `/dev/hwrng`. Randomized legs read
//!   `/dev/urandom` once per request and print one host-source receipt per successful read;
//!   deterministic legs perform zero entropy reads. Its line-oriented ASCII script supplies independent FIFO
//!   queues of `input camera|export|wire|prev|next|select|home` and `scan plate TEXT`,
//!   `scan request PATH`, `scan cancel` events. `TEXT` is a standard SeedQR digit stream in
//!   dry-run scripts; production camera input also accepts CompactSeedQR. Blank lines and lines
//!   whose first non-space character is `#` are ignored. `--seed-hex`, `--in` and `--scan` are
//!   rejected.
//! * `--review` runs the whole flow on the board: get the request — from `--in`, a recorded
//!   frame set, or off the camera with `--scan` — show its review pages (K2 = next, K1 =
//!   previous, both = confirm, K1 held = cancel), sign on confirm, then hand the artifact to the
//!   QR carousel ([`carrier::LuckyFoxCarrier::emit`]): forms frames it into UR frames, each
//!   frame is drawn at 1 px/module for `--dwell-ms` (default 120), the set is repeated `--cycles`
//!   times (default 0, until a key is pressed), and every frame prints one line naming the
//!   version and module count it landed on. `--review` takes **exactly one** transport: `--in F`
//!   or `--scan`, never both and never neither (that is a usage error, by name).
//! * `--scan` is the camera transport, and it is only a transport: on its own it names no mode.
//!   With `--review` the board becomes a scanner. The camera ([`camera::DEFAULT_DEVICE`]) and the
//!   sensor node ([`camera::DEFAULT_SENSOR`]) are opened **before the first capture**, so a board
//!   whose nodes are not up says so at start-up instead of through a page that never fills, and
//!   the scan page goes on the glass first:
//!
//!   ```text
//!   scan request          the prompt row
//!   frames 3              frames the assembler has accepted — one number, nothing else
//!   home: cancel          K1 (home) is the page's only key, and it cancels
//!   ```
//!
//!   Nothing decoded ever reaches the glass (no QR text, no UR type name, no payload byte, no
//!   error code): a QR carries whatever its author chose, and the screen is not a place to draw
//!   another party's characters. A session that fails replaces the count row with forms' fixed
//!   failure words and keeps them there. Decode runs on an asynchronous worker and never blocks
//!   painting or key polling. Every capture leaves one line on stderr; this placeholder schema
//!   is not device output:
//!
//!   ```text
//!   scan <n>: t=<t_ms> <decode_ms|-> ms qr=<ok|none|skip> src=<frame|-> accepted=<n> duplicate=<n> ignored=<n> seen=<n> total=<n|->
//!   ```
//!
//!   `decode_ms` is the last completed full decode-path time (downsample when used plus rxing)
//!   observed by this turn, and `src` is the source capture ordinal for that completion. Both are
//!   `-` when no decode completed this turn; an asynchronous completion may belong to an earlier
//!   capture. The board has no console, so redirect the log to a file under `/root` to read the
//!   run afterwards. Captures are at `--width`/`--height` (default the sensor's native
//!   [`camera::DEFAULT_WIDTH`]x[`camera::DEFAULT_HEIGHT`]) — pixels per module decide whether a
//!   symbol reads at all, so the geometry stays a flag here exactly as it is for `--preview`.
//! * `--dump-pages` builds *the same pages* and prints them instead of drawing them, with no
//!   panel, no keys and no `/dev/spidev0.0` — how the review text this carrier would show is
//!   compared against `flux/desktop` on one fixture. It pages through every page and then
//!   stops before signing, so it needs no seed (a zero seed is lent to the flow, which never
//!   confirms).
//! * `--dump-frames` runs the same request -> review -> sign path headlessly (auto-confirm, no
//!   panel, no keys) and prints the artifact's frame texts, one per line, then `frames: N`.
//!   Nothing else reaches stdout, so the stream can be diffed character for character against
//!   another carrier's frames on the same request and the same seed. It signs, so it needs
//!   `--seed-hex`.
//! * `--capture-frame PATH` is the inbound leg: it opens the camera
//!   ([`camera::DEFAULT_DEVICE`], driver `rkisp_v7` / card `rkisp_mainpath`), negotiates NV12
//!   at [`camera::DEFAULT_WIDTH`]x[`camera::DEFAULT_HEIGHT`] through the multiplanar V4L2 API
//!   (`pix_mp`, one plane), and appends the **bare Y plane**
//!   of each of `--frames` frames (default 1) to `PATH` — `width * height` bytes per frame,
//!   no chroma — printing one line per frame on stdout (`frame 0: 1679616 bytes y_mean=114`).
//!   `y_mean` is the integer mean luma of that frame: one number that says whether the sensor
//!   is seeing a lit scene or a lens cap, which a byte count cannot. It needs no seed and no
//!   request file; `--device` / `--width` / `--height` override the board's defaults.
//! * `--preview` is the aiming aid: capture a frame, measure it, let the auto-exposure
//!   controller move the sensor's `exposure`/`analogue_gain` (on `--sensor`, default
//!   [`camera::DEFAULT_SENSOR`]), box-average the whole 1920x1080 frame down to 128x72 — the same
//!   16:9 as the capture, so the picture is the field, neither cropped nor stretched — threshold
//!   it with the block-adaptive binarizer and put it on the glass **centred**, with a 70 % corner
//!   frame to aim by and `F{focus} Y{mean} c{clip}%` written in its own rows under the
//!   picture — the focus score first and never dropped, because the 128x72 view cannot say whether
//!   the lens is in focus and the operator has no other way to find the distance that is. One line
//!   per frame goes to stderr
//!   (`preview 0: mean=112 clip=3% aim=106 exposure=1600 gain=60000 settle=0 focus=37`), so a
//!   board run leaves a log that says what the loop was doing even though the picture is gone;
//!   `focus` there is the same number the glass shows, and the exposure/gain/settle fields the
//!   glass gave up stay on the log, where a distance sweep is read off it.
//!   It needs no seed and no request file. The `preview` module says what the numbers mean and
//!   why the picture is the whole field with an aim frame drawn over it.
//!
//!   **The keys are the shutter.** A short press of K1 *or* K2 writes the current frame's bare Y
//!   plane into a ring of eight files under `--shots` (default
//!   [`preview::DEFAULT_SHOTS_DIR`]: `shutter_0000.raw` .. `shutter_0007.raw`, `width * height`
//!   bytes each, no header and no chroma, so a host can `dd` or `ffmpeg` one directly). The
//!   status line shows `shot N ok` (or `shot N err`) for two seconds and stderr gets
//!   `shutter: N -> <path> (<bytes> B)` — full path and real byte count, because that line is
//!   what a host reads to find the file. **A failed shutter changes nothing else**: the slot
//!   number does not advance and the file the slot held is left alone, because the one behaviour
//!   an operator must never get is a receipt for a frame that was not saved
//!   ([`preview::Shutter`] says how). Exiting takes a deliberate gesture instead — K1 held
//!   past `keys::CANCEL_HOLD_MS` (700 ms, unified with product and review pages; measured taps
//!   are 433-587 ms) or both keys inside the 80 ms chord window. The earlier measured
//!   1288-1717 ms deliberate holds now cross this threshold and trigger hold. This shutter
//!   mapping belongs only to diagnostic `--preview`: Product's scan view has no short-press
//!   action, only `HOLD K1=HOME`. K2Hold is currently ignored by diagnostic preview
//!   ([`preview_action`] is the whole mapping). The panel, the camera and the sensor node are
//!   opened **once**, not per frame.
//!
//! `--rows` is `rows_per_page` for the shell's paginator: review *lines* per page, default 6,
//! at most 11 (the 128 px glass holds 11 wrapped body rows above two footer rows). LuckyFox
//! Unified review requires exactly 6; other accepted values are rejected before review.
//! `--network` and `--mfp` are what the shell hands forms' review renderer.
//!
//! Every mode leaves its result on the glass after it exits, because the screen is the
//! evidence: a run that scrolled away in an `adb shell` session proves nothing about the
//! panel.
//!
//! # Exit codes
//!
//! | code | meaning |
//! |------|---------|
//! | 0 | the mode did what it says (`--dump-pages`: the pages were printed; `--dump-frames`: the artifact was signed and its frames printed; `--preview`: a K1 hold or the key chord ended the loop) |
//! | 1 | bad arguments, or a device was unavailable (no `/dev/spidev0.0`, an unexportable GPIO, a refused ioctl) |
//! | 2 | unknown argument, a second mode, or a `--review` without exactly one of `--in`/`--scan` |
//! | 3 | cancelled (K1 held, a dead key device) |
//! | 4 | forms refused the request (the fixed failure words were drawn as the page) |
//! | 5 | the flow finished but nothing was signed |
//! | 6 | entropy was unavailable for a randomized signing or pairing leg |
//! | 7 | a review or confirmation page could not be rendered in full |
//!
//! Failures print a fixed ASCII diagnostic on stderr and never panic; a carrier may
//! emit a preceding diagnostic before the final flow status. The ways a board bites
//! here (SPI0 disabled in the device tree, a pin the kernel will not export, a request file
//! that does not assemble) are messages, not crashes.

mod camera;
mod carousel;
mod carrier;
mod decode_worker;
mod dry_run;
mod entropy;
mod export;
mod font;
mod gpio;
mod keys;
mod ladder;
mod layout;
mod memory;
mod panel;
mod preview;
mod product;
mod qr;
mod qr_controls;
mod request;
mod rkaiq;
mod scan;

// Profile identity constants are asserted by tests; policy constants are production-used.
#[allow(dead_code)]
mod qr_generated {
    // A `path` attribute requires a literal, so include! keeps OUT_DIR dynamic.
    include!(concat!(env!("OUT_DIR"), "/qr_generated.rs"));
}

#[cfg(test)]
#[path = "../build/qr_profile.rs"]
mod qr_profile;

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use shlosilo::business::export_format;
use shlosilo::business::review::ReviewStyle;
use shlosilo::derivation::bip32_secp256k1::master_fingerprint_from_seed;
use shlosilo::encoding::keccak256::KeccakSink;
use shlosilo::network::Network;
use shlosilo::rng::identity::SessionIdentity;
use shlosilo::types::key_session::KeySession;
use shlosilo_flux_shell::flow::ReviewLayout;
use shlosilo_flux_shell::{
    run_once, run_once_single_with_history, Carrier, ExchangeHistory, Page, ShellConfig,
    ShellError, ShellKeys, SingleOutcome, WireView, WorkspaceSizes,
};

use crate::camera::{Camera, SensorControls};
use crate::carrier::{CarouselExit, LuckyFoxCarrier, ScanOptions};
use crate::keys::{Input, KeyEdge, KeyId, KeyState, Keys};
use crate::layout::{review_row_cost, REVIEW_BODY_ROWS, ROWS_MAX};
use crate::memory::ShellMemory;
use crate::panel::{chars_fit, clip_chars, text_width, Panel, CELL_H, HEIGHT, TEXT_MARGIN, WIDTH};
use crate::preview::{ExposureControl, Preview, Sampling, Shutter};
use crate::product::{ProductInput, ProductPage, ProductUiState};
use crate::qr_controls::density_label;
use crate::request::RequestSource;

// The benchmark build times `draw` and `show` separately, so `paint` has no caller there.
// Keep the default path's entry point referenced without changing `preview.rs` or adding a
// runtime call to the measured loop.
#[cfg(feature = "render-bench")]
const _: fn(&mut Preview, &mut Panel, &preview::FrameReport) -> std::io::Result<()> =
    Preview::paint;

/// One line, printed for `--help` and for anything unrecognised.
const USAGE: &str =
    "usage: shlosilo-flux-luckyfox [--product] [--device /dev/video11] [--sensor /dev/v4l-subdev2]
                              [--width W] [--height H] [--decode-every N] [--rows N]
                              [--ae self|rkaiq] [--network X] [--mfp M] [--wire-view indexed|keyed]
                              [--dwell-ms MS]
       shlosilo-flux-luckyfox --product-dry-run SCRIPT [--rows N] [--network X] [--mfp M]
                              [--wire-view indexed|keyed]
       shlosilo-flux-luckyfox [--identity|--panel-test|--keys|--carrier-demo]
       shlosilo-flux-luckyfox --qr-ladder [--rungs LIST] [--wait-key] [--hold-ms MS]
                              [--gap-ms MS] [--cycles N]
       shlosilo-flux-luckyfox --qr-controls-demo [--wait-key] [--hold-ms MS]
                              [--gap-ms MS] [--cycles N]
       shlosilo-flux-luckyfox --capture-frame PATH [--frames N] [--device /dev/video11]
                              [--width W] [--height H]
       shlosilo-flux-luckyfox --preview [--device /dev/video11] [--sensor /dev/v4l-subdev2]
                              [--width W] [--height H] [--shots DIR]
       shlosilo-flux-luckyfox --review --in F --seed-hex H [--rows N] [--network X] [--mfp M]
                              [--wire-view indexed|keyed] [--dwell-ms MS] [--cycles N]
       shlosilo-flux-luckyfox --review --scan --seed-hex H [--device /dev/video11]
                              [--sensor /dev/v4l-subdev2] [--rows N] [--network X] [--mfp M]
                              [--wire-view indexed|keyed] [--dwell-ms MS] [--cycles N]
       shlosilo-flux-luckyfox --dump-pages --in F [--rows N] [--seed-hex H] [--network X] [--mfp M]
                              [--wire-view indexed|keyed]
       shlosilo-flux-luckyfox --dump-frames --in F --seed-hex H [--rows N] [--network X] [--mfp M]
                              [--wire-view indexed|keyed]

cycles: diagnostic ladders use 0 = two-pass default; product/review carousels use
        0 = until an exit gesture.

networks: mainnet|testnet|regtest|monero-mainnet|monero-stagenet|monero-testnet

product-dry-run SCRIPT grammar (blank lines and lines whose first non-space char is # are ignored):
  input camera|export|wire|prev|next|select|home
  scan plate TEXT
  scan request PATH
  scan cancel
TEXT and PATH are the remainder of their line. Inputs and scans are independent FIFO queues.
Plate TEXT is a standard SeedQR digit stream (48/96 ASCII digits) in dry-run scripts.";

/// Largest `--dwell-ms` this carrier accepts.
///
/// Not a protocol number: 60 s per frame is already far past "let the camera lock on", and a
/// carousel held longer than that is a hang the operator did not ask for. Refused by name.
const DWELL_MS_MAX: u64 = 60_000;

/// Frames `--capture-frame` takes when `--frames` is not given.
const DEFAULT_FRAMES: usize = 1;

/// Largest `--frames` this carrier accepts.
///
/// Same reasoning as [`DWELL_MS_MAX`]: one frame of 1920x1080 is 2073600 B, so 600 of them is
/// ~1.2 GB appended to one file — past that the operator wants a smaller `--width` or their own
/// loop, and a run that quietly filled the board's flash would be the wrong default.
const FRAMES_MAX: usize = 600;

/// Controls-demo video defaults: two passes, four seconds per rung, 600 ms blank cuts.
const QR_CONTROLS_DEMO_HOLD_MS: u64 = 4_000;
const QR_CONTROLS_DEMO_GAP_MS: u64 = 600;
const QR_CONTROLS_DEMO_CYCLES: usize = 2;

/// LuckyFox's Unified review pagination is part of its presentation contract.
const UNIFIED_REVIEW_ROWS: usize = 6;
const UNIFIED_REVIEW_ROWS_ERROR: &str = "misconfigured: Unified review requires --rows 6";

/// What the operator asked for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// The default product loop: MAIN, camera scanning, retained pairing and deferred signing.
    Product,
    /// The same product loop on the host, driven by a script instead of hardware.
    ProductDryRun,
    /// Diagnostic identity page: what this build is, on the glass.
    Identity,
    /// Four full-screen images, one second each.
    PanelTest,
    /// Live key page plus a printed event log, until Ctrl-C.
    Keys,
    /// One synthetic page through the shell's `Carrier` seam.
    CarrierDemo,
    /// The whole review flow on the board, from a fixture request.
    Review,
    /// The QR density ladder: one symbol version per rung, held for `--hold-ms`, so an operator
    /// video can measure which densities this glass actually delivers to a phone camera.
    QrLadder,
    /// The production D2/D3 geometry ladder, held for `--hold-ms`, for video attribution.
    QrControlsDemo,
    /// The same pages, printed instead of drawn; no hardware, no signing.
    DumpPages,
    /// The signed artifact's UR frames, printed instead of shown; no hardware, no keys.
    DumpFrames,
    /// N frames straight off the camera, Y plane appended to a file; panel and keys unused.
    CaptureFrame,
    /// Live binarized camera view with the exposure status under it: a short key press saves the
    /// current frame, a K1 hold or the key chord ends the loop.
    Preview,
}

impl Mode {
    /// The argument that selects this mode, and its description for the usage line.
    fn from_flag(flag: &str) -> Option<Mode> {
        Some(match flag {
            "--product" => Mode::Product,
            "--identity" => Mode::Identity,
            "--panel-test" => Mode::PanelTest,
            "--keys" => Mode::Keys,
            "--carrier-demo" => Mode::CarrierDemo,
            "--review" => Mode::Review,
            "--qr-ladder" => Mode::QrLadder,
            "--qr-controls-demo" => Mode::QrControlsDemo,
            "--dump-pages" => Mode::DumpPages,
            "--dump-frames" => Mode::DumpFrames,
            "--preview" => Mode::Preview,
            _ => return None,
        })
    }
}

/// Record `parsed` as the run's mode, refusing a second, different one.
///
/// A mode flag that takes a value (`--capture-frame PATH`) has to be matched by hand in
/// `parse`, so the rule lives here and both callers share it — a duplicated refusal is a
/// refusal that drifts.
fn select_mode(mode: &mut Option<Mode>, parsed: Mode, argument: &str) -> Result<(), ParseError> {
    if mode.is_some_and(|already| already != parsed) {
        return Err(ParseError::Usage(format!(
            "only one mode per run, but {argument:?} came second"
        )));
    }
    *mode = Some(parsed);
    Ok(())
}

/// A parsed command line: one mode plus the review-flow inputs.
///
/// No derived `Debug`: this struct holds the seed. The hand-written implementation below
/// redacts it, so a stray `{:?}` in a future diagnostic cannot print key material (the same
/// rule `forms::entropy::mnemonic` follows).
struct Options {
    mode: Mode,
    /// `--wire-view`: the initial XMR wire-tail shape; indexed is the default.
    wire_view: WireView,
    /// `--in`: the request file (one `ur:` frame per line).
    input: Option<PathBuf>,
    /// `--product-dry-run`: the script that supplies product inputs and scans.
    product_script: Option<PathBuf>,
    /// `--scan`: read the request off the camera instead of out of `--in`.
    ///
    /// A transport and not a mode: `--review` is the only mode with two of them, and the parser
    /// is what keeps it to exactly one ([`parse`]).
    scan: bool,
    /// `--decode-every`: captures per decoder submission on the scan page.
    ///
    /// This is a submission throttle, not a completion throttle: cadence 1 makes every capture
    /// due, but a turn that polls a payload-ready completion or finds the worker busy submits
    /// nothing. A no-symbol completion leaves the payload empty and does not suppress a due
    /// submission. The asynchronous worker permits at most one in-flight decode, and actual decode
    /// rate is worker-limited. See `carrier::DEFAULT_DECODE_EVERY`.
    decode_every: usize,
    /// `--seed-hex`: the BIP-39 seed to sign with, 64 bytes as hex.
    seed: Option<[u8; 64]>,
    /// `--rows`: review lines per page.
    rows: usize,
    /// `--network`: wallet network for the review renderer.
    network: Network,
    /// `--mfp`: wallet master fingerprint, for change-output marking.
    master_fingerprint: Option<[u8; 4]>,
    /// `--dwell-ms`: how long one carousel frame stays on the glass.
    dwell_ms: u64,
    /// `--cycles`: passes over the frame set. Diagnostic ladders map 0 to their two-pass
    /// default; product/review carousels keep 0 = until an exit gesture.
    cycles: usize,
    /// `--rungs`: the symbol versions `--qr-ladder` shows (comma separated).
    rungs: Vec<u8>,
    /// `--wait-key`: hold a diagnostic ladder until a key is pressed.
    ///
    /// The operator has to be recording before the first rung appears, and a run that starts the
    /// moment the command returns is a race the operator loses (measured: the first run finished
    /// while the phone was still being pointed). With this, the protocol is "start recording,
    /// then press".
    wait_key: bool,
    /// `--gap-ms`: blank glass between diagnostic-ladder rungs.
    ///
    /// A dark frame between rungs is what makes the recording segmentable: with no gap, the only
    /// signal for "the screen changed" is the symbol itself changing, and panel refresh noise
    /// splits the video into fragments that cannot be attributed (measured: a scene-cut pass
    /// produced 1-3 frame slivers and mislabelled whole rungs).
    gap_ms: Option<u64>,
    /// `--hold-ms`: how long a diagnostic ladder holds one rung. The measurement protocol wants
    /// the frame up long enough for a phone's autofocus hunting not to eat it, so the default is
    /// seconds rather than the carousel's 120 ms.
    hold_ms: Option<u64>,
    /// `--capture-frame`: the file the raw Y planes are appended to.
    capture_path: Option<PathBuf>,
    /// `--frames`: how many frames that file gets.
    frames: usize,
    /// `--device`: the V4L2 node the camera is on.
    device: String,
    /// `--sensor`: the V4L2 sub-device node the sensor's exposure/gain controls live on.
    sensor: String,
    /// `--ae`: who owns exposure. `rkaiq` is the product default and never writes
    /// the sensor controls from this process; `self` is the diagnostic/emergency fallback.
    ae: ExposureControl,
    /// `--shots`: the directory `--preview`'s shutter writes its eight slots to.
    shots: PathBuf,
    /// `--width` / `--height`: the capture geometry to negotiate with the driver.
    width: u32,
    height: u32,
}

impl core::fmt::Debug for Options {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Options")
            .field("mode", &self.mode)
            .field("wire_view", &self.wire_view)
            .field("input", &self.input)
            .field("product_script", &self.product_script)
            .field("scan", &self.scan)
            .field("seed", &self.seed.map(|_| "<64 bytes redacted>"))
            .field("rows", &self.rows)
            .field("network", &self.network)
            .field("master_fingerprint", &self.master_fingerprint)
            .field("dwell_ms", &self.dwell_ms)
            .field("cycles", &self.cycles)
            .field("capture_path", &self.capture_path)
            .field("frames", &self.frames)
            .field("device", &self.device)
            .field("sensor", &self.sensor)
            .field("ae", &self.ae)
            .field("shots", &self.shots)
            .field("width", &self.width)
            .field("height", &self.height)
            .finish()
    }
}

/// Why the command line could not be turned into a run.
#[derive(Debug)]
enum ParseError {
    /// `-h` / `--help`.
    Help,
    /// The command line does not name a run this carrier has: an unknown argument, a second
    /// mode.
    Usage(String),
    /// A named flag whose value is wrong, or a flow mode missing its input.
    Message(String),
}

fn main() -> ExitCode {
    let options = match parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(ParseError::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(ParseError::Usage(message)) => {
            eprintln!("{message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
        Err(ParseError::Message(message)) => {
            eprintln!("{message}\n\n{USAGE}");
            return ExitCode::from(1);
        }
    };

    // Every LuckyFox review path uses Unified pagination. Refuse a different row budget
    // before rkaiq setup, request parsing, review rendering, or signing can begin.
    if matches!(
        options.mode,
        Mode::Product | Mode::ProductDryRun | Mode::Review | Mode::DumpPages | Mode::DumpFrames
    ) && options.rows != UNIFIED_REVIEW_ROWS
    {
        eprintln!("{UNIFIED_REVIEW_ROWS_ERROR}");
        return ExitCode::from(1);
    }

    if options.ae == ExposureControl::External
        && (matches!(options.mode, Mode::Product | Mode::Preview)
            || (options.mode == Mode::Review && options.scan))
    {
        if let Err(error) =
            rkaiq::daemon_ready(Path::new(rkaiq::RKAIQ_PIDFILE), Path::new(rkaiq::RKAIQ_EXE))
        {
            eprintln!("rkaiq: {error}");
            return ExitCode::from(1);
        }
    }

    let result = match options.mode {
        Mode::Product => product_loop(&options),
        Mode::ProductDryRun => dry_run::run(&options),
        Mode::Identity => identity(),
        Mode::PanelTest => panel_test(),
        Mode::Keys => keys_mode(),
        Mode::CarrierDemo => carrier_demo(),
        Mode::Review => review(&options),
        Mode::QrLadder => qr_ladder(&options),
        Mode::QrControlsDemo => qr_controls_demo(&options),
        Mode::DumpPages => dump_pages(&options),
        Mode::DumpFrames => dump_frames(&options),
        Mode::CaptureFrame => capture_frame(&options),
        Mode::Preview => preview_mode(&options),
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}

/// Hand-rolled argument parsing: one mode, no clusters, no `--flag=value`.
///
/// No crate for five flags. A second mode argument is refused instead of ignored, so a typo
/// cannot silently run a different mode than the one intended.
fn parse<I: Iterator<Item = String>>(argv: I) -> Result<Options, ParseError> {
    let mut mode: Option<Mode> = None;
    let mut input: Option<PathBuf> = None;
    let mut product_script: Option<PathBuf> = None;
    let mut scan = false;
    let mut seed: Option<[u8; 64]> = None;
    let mut rows = layout::DEFAULT_ROWS;
    let mut network = Network::BitcoinTestnet;
    let mut wire_view = WireView::Indexed;
    let mut master_fingerprint: Option<[u8; 4]> = None;
    let mut dwell_ms = carrier::DEFAULT_DWELL_MS;
    let mut cycles = carrier::DEFAULT_CYCLES;
    let mut rungs: Vec<u8> = Vec::new();
    let mut hold_ms: Option<u64> = None;
    let mut gap_ms: Option<u64> = None;
    let mut wait_key = false;
    let mut capture_path: Option<PathBuf> = None;
    let mut frames = DEFAULT_FRAMES;
    let mut device = String::from(camera::DEFAULT_DEVICE);
    let mut sensor = String::from(camera::DEFAULT_SENSOR);
    let mut ae = ExposureControl::External;
    let mut shots = PathBuf::from(preview::DEFAULT_SHOTS_DIR);
    let mut width = camera::DEFAULT_WIDTH;
    let mut height = camera::DEFAULT_HEIGHT;
    let mut decode_every = carrier::DEFAULT_DECODE_EVERY;

    let mut arguments = argv.peekable();
    while let Some(argument) = arguments.next() {
        // Printing the usage never destroys anything, so a help request wins even after a
        // mode argument.
        if argument == "-h" || argument == "--help" {
            return Err(ParseError::Help);
        }
        if let Some(parsed) = Mode::from_flag(&argument) {
            select_mode(&mut mode, parsed, &argument)?;
            continue;
        }
        match argument.as_str() {
            // Mode flags that carry a value are matched by hand.
            "--capture-frame" => {
                select_mode(&mut mode, Mode::CaptureFrame, &argument)?;
                capture_path = Some(PathBuf::from(value(&mut arguments, "--capture-frame")?));
            }
            "--product-dry-run" => {
                select_mode(&mut mode, Mode::ProductDryRun, &argument)?;
                let path = value(&mut arguments, "--product-dry-run")?;
                if path.is_empty() {
                    return Err(ParseError::Message(String::from(
                        "--product-dry-run: the script path cannot be empty",
                    )));
                }
                product_script = Some(PathBuf::from(path));
            }
            "--frames" => {
                let raw = value(&mut arguments, "--frames")?;
                let count = raw.parse::<usize>().map_err(|_| {
                    ParseError::Message(format!("--frames: {raw:?} is not a count"))
                })?;
                if count == 0 || count > FRAMES_MAX {
                    return Err(ParseError::Message(format!(
                        "--frames: {count} is outside 1..={FRAMES_MAX}; every frame appends \
                         width*height bytes to the file"
                    )));
                }
                frames = count;
            }
            "--device" => device = value(&mut arguments, "--device")?,
            "--sensor" => sensor = value(&mut arguments, "--sensor")?,
            "--ae" => {
                let raw = value(&mut arguments, "--ae")?;
                ae = match raw.as_str() {
                    "self" => ExposureControl::SelfControlled,
                    "rkaiq" => ExposureControl::External,
                    other => {
                        return Err(ParseError::Message(format!("--ae: {other:?} (self|rkaiq)")))
                    }
                };
            }
            "--shots" => {
                let raw = value(&mut arguments, "--shots")?;
                // An empty value is a typo that would otherwise surface as `create_dir_all`
                // failing on "" at start-up, one layer away from the flag that caused it.
                if raw.is_empty() {
                    return Err(ParseError::Message(String::from(
                        "--shots: the directory cannot be empty",
                    )));
                }
                shots = PathBuf::from(raw);
            }
            "--width" => width = parse_dimension(&mut arguments, "--width")?,
            "--height" => height = parse_dimension(&mut arguments, "--height")?,
            "--rungs" => {
                let raw = value(&mut arguments, "--rungs")?;
                let mut parsed = Vec::new();
                for part in raw.split(',') {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    match part.parse::<u8>() {
                        Ok(v) if (1..=40).contains(&v) => parsed.push(v),
                        _ => {
                            return Err(ParseError::Message(format!(
                                "--rungs: {part:?} is not a QR version (1..=40)"
                            )))
                        }
                    }
                }
                rungs = parsed;
            }
            "--wait-key" => wait_key = true,
            "--gap-ms" => {
                let raw = value(&mut arguments, "--gap-ms")?;
                gap_ms = Some(raw.parse::<u64>().map_err(|_| {
                    ParseError::Message(format!("--gap-ms: {raw:?} is not milliseconds"))
                })?);
            }
            "--hold-ms" => {
                let raw = value(&mut arguments, "--hold-ms")?;
                hold_ms = Some(raw.parse::<u64>().map_err(|_| {
                    ParseError::Message(format!("--hold-ms: {raw:?} is not milliseconds"))
                })?);
            }
            "--in" => input = Some(PathBuf::from(value(&mut arguments, "--in")?)),
            // Not a mode: the camera is the other transport `--review` can read a request from,
            // and which one a run uses is decided below, once, by name.
            "--scan" => scan = true,
            "--decode-every" => {
                let text = value(&mut arguments, "--decode-every")?;
                let parsed = text.parse::<usize>().map_err(|_| {
                    ParseError::Message(format!(
                        "--decode-every wants a positive integer, not {text:?}"
                    ))
                })?;
                if parsed == 0 {
                    return Err(ParseError::Message(String::from(
                        "--decode-every 0 would never decode; the smallest value is 1",
                    )));
                }
                decode_every = parsed;
            }
            "--seed-hex" => {
                seed = Some(parse_fixed_hex::<64>(&value(
                    &mut arguments,
                    "--seed-hex",
                )?)?)
            }
            "--rows" => {
                let raw = value(&mut arguments, "--rows")?;
                let count = raw
                    .parse::<usize>()
                    .map_err(|_| ParseError::Message(format!("--rows: {raw:?} is not a count")))?;
                if count == 0 || count > ROWS_MAX {
                    return Err(ParseError::Message(format!(
                        "--rows: {count} is outside 1..={ROWS_MAX}; the 128 px glass holds \
                         {ROWS_MAX} total wrapped row slots, including an optional 2x title, \
                         above the two footer rows"
                    )));
                }
                rows = count;
            }
            "--network" => {
                let raw = value(&mut arguments, "--network")?;
                network = match raw.as_str() {
                    "mainnet" => Network::BitcoinMainnet,
                    "testnet" => Network::BitcoinTestnet,
                    "regtest" => Network::BitcoinRegtest,
                    "monero-mainnet" => Network::MoneroMainnet,
                    "monero-stagenet" => Network::MoneroStagenet,
                    "monero-testnet" => Network::MoneroTestnet,
                    other => {
                        return Err(ParseError::Message(format!(
                            "--network: {other:?} (testnet|mainnet|regtest|monero-mainnet|monero-stagenet|monero-testnet)"
                        )))
                    }
                };
            }
            "--wire-view" => {
                let raw = value(&mut arguments, "--wire-view")?;
                wire_view = match raw.as_str() {
                    "indexed" => WireView::Indexed,
                    "keyed" => WireView::Keyed,
                    other => {
                        return Err(ParseError::Message(format!(
                            "--wire-view: {other:?} (indexed|keyed)"
                        )))
                    }
                };
            }
            "--mfp" => {
                master_fingerprint = Some(parse_fixed_hex::<4>(&value(&mut arguments, "--mfp")?)?)
            }
            "--dwell-ms" => {
                let raw = value(&mut arguments, "--dwell-ms")?;
                let millis = raw.parse::<u64>().map_err(|_| {
                    ParseError::Message(format!("--dwell-ms: {raw:?} is not a duration in ms"))
                })?;
                // 0 would flash a frame nobody can photograph; a minute is already absurd.
                if millis == 0 || millis > DWELL_MS_MAX {
                    return Err(ParseError::Message(format!(
                        "--dwell-ms: {millis} is outside 1..={DWELL_MS_MAX}; a frame has to stay \
                         on the glass long enough for a camera to see it"
                    )));
                }
                dwell_ms = millis;
            }
            "--cycles" => {
                let raw = value(&mut arguments, "--cycles")?;
                cycles = raw.parse::<usize>().map_err(|_| {
                    ParseError::Message(format!(
                        "--cycles: {raw:?} is not a count (0 is mode-dependent)"
                    ))
                })?;
            }
            other => return Err(ParseError::Usage(format!("unknown argument {other:?}"))),
        }
    }

    let mode = mode.unwrap_or(Mode::Product);
    if mode == Mode::Product {
        if seed.is_some() {
            return Err(ParseError::Usage(String::from(
                "--product takes its seed only from a scanned plate; --seed-hex is not supported",
            )));
        }
        if input.is_some() {
            return Err(ParseError::Usage(String::from(
                "--product scans the camera; --in is not supported",
            )));
        }
    }
    if mode == Mode::ProductDryRun {
        if seed.is_some() {
            return Err(ParseError::Usage(String::from(
                "--product-dry-run takes its seed only from a scanned plate; --seed-hex is not \
                 supported",
            )));
        }
        if input.is_some() {
            return Err(ParseError::Usage(String::from(
                "--product-dry-run loads requests from its script; --in is not supported",
            )));
        }
        if scan {
            return Err(ParseError::Usage(String::from(
                "--product-dry-run loads scans from its script; --scan is not supported",
            )));
        }
    }
    // `--scan` names a transport, and `--review` is the only mode that has two of them: a run
    // that asked for the camera while doing something else asked for nothing.
    if scan && mode != Mode::Review {
        return Err(ParseError::Usage(String::from(
            "--scan is the camera transport of --review; it names no mode on its own",
        )));
    }
    // Exactly one transport, decided here rather than at the first capture: opening the camera
    // is the expensive half of a scan, and "which request is this run about" must not be a
    // question the flow discovers halfway through.
    if mode == Mode::Review {
        match (input.is_some(), scan) {
            (true, true) => {
                return Err(ParseError::Usage(String::from(
                    "--review takes one transport: --in FILE (a recorded frame set) or --scan \
                     (the camera), not both",
                )))
            }
            (false, false) => {
                return Err(ParseError::Usage(String::from(
                    "--review needs a request: --in FILE (a recorded frame set) or --scan (the \
                     camera)",
                )))
            }
            _ => {}
        }
    }
    // The flow modes are the only ones that read a request, and `--dump-pages` / `--dump-frames`
    // have exactly one transport, so their requirement is per mode rather than global: the
    // bring-up pages must keep working with no arguments at all.
    if matches!(mode, Mode::DumpPages | Mode::DumpFrames) && input.is_none() {
        return Err(ParseError::Message(format!(
            "--in is required with {}",
            match mode {
                Mode::DumpFrames => "--dump-frames",
                _ => "--dump-pages",
            }
        )));
    }
    // The two modes that sign need a seed, and neither has a default: a carrier that ships a
    // built-in seed is a carrier that signs with it.
    if matches!(mode, Mode::Review | Mode::DumpFrames) && seed.is_none() {
        return Err(ParseError::Message(format!(
            "--seed-hex is required with {}",
            match mode {
                Mode::Review => "--review",
                _ => "--dump-frames",
            }
        )));
    }

    Ok(Options {
        mode,
        wire_view,
        input,
        product_script,
        scan,
        decode_every,
        seed,
        rows,
        network,
        master_fingerprint,
        dwell_ms,
        cycles,
        rungs,
        hold_ms,
        gap_ms,
        wait_key,
        capture_path,
        frames,
        device,
        sensor,
        ae,
        shots,
        width,
        height,
    })
}

/// Take the value that follows a flag.
fn value<I: Iterator<Item = String>>(argv: &mut I, name: &str) -> Result<String, ParseError> {
    argv.next()
        .ok_or_else(|| ParseError::Message(format!("{name} needs a value")))
}

/// `--width` / `--height`: a pixel count the driver can be asked for.
///
/// Only zero is refused here. Whether the sensor can do the size is the driver's answer to
/// `VIDIOC_S_FMT`, and [`camera::Camera::open`] reports that as one line — a second, invented
/// ceiling in the parser would only hide the driver's own.
fn parse_dimension<I: Iterator<Item = String>>(
    argv: &mut I,
    name: &str,
) -> Result<u32, ParseError> {
    let raw = value(argv, name)?;
    let pixels = raw
        .parse::<u32>()
        .map_err(|_| ParseError::Message(format!("{name}: {raw:?} is not a pixel count")))?;
    if pixels == 0 {
        return Err(ParseError::Message(format!("{name}: 0 has no pixels")));
    }
    Ok(pixels)
}

/// Fixed-width hex (the only hex shapes this carrier takes: a 64-byte seed, a 4-byte
/// fingerprint). Rejects a wrong length instead of padding or truncating a secret.
fn parse_fixed_hex<const N: usize>(text: &str) -> Result<[u8; N], ParseError> {
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return Err(ParseError::Message(format!(
            "expected {} hex digits, got {}",
            N * 2,
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let pair = text
            .get(index * 2..index * 2 + 2)
            .ok_or_else(|| ParseError::Message(String::from("short hex")))?;
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| ParseError::Message(format!("{pair:?} is not hex")))?;
    }
    Ok(out)
}

/// The identity page: a 2x name over the version string and the three facts worth knowing.
fn identity() -> Result<ExitCode, String> {
    let mut panel = Panel::open().map_err(|e| format!("panel: {e}"))?;

    let version = shlosilo::ffi::version::SHLOSILO_VERSION_STRING.trim_end_matches('\0');
    let body = [version, "luckyfox", "128x128 ssd1327", "panel ok"];

    // Clip every line the way the carrier does: the version string carries a git hash, and
    // a longer build identity must not be allowed to reach the glass edge.
    let mut clipped: [&str; 4] = [""; 4];
    for (slot, line) in clipped.iter_mut().zip(body.iter()) {
        *slot = clip_chars(line, chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1));
    }

    const TITLE: &str = "SHLOSILO";
    const TITLE_SCALE: usize = 2;
    let title_height = CELL_H * TITLE_SCALE as i32;
    let gap = 6;
    let block = title_height + gap + CELL_H * clipped.len() as i32;
    let top = (HEIGHT as i32 - block) / 2;

    panel.clear();
    panel.draw_text(
        (WIDTH as i32 - text_width(TITLE, TITLE_SCALE)) / 2,
        top,
        TITLE,
        TITLE_SCALE,
    );
    let body_top = top + title_height + gap;
    for (index, line) in clipped.iter().enumerate() {
        let x = (WIDTH as i32 - text_width(line, 1)) / 2;
        panel.draw_text(x, body_top + index as i32 * CELL_H, line, 1);
    }
    // A text page that lights the outer ring is a layout bug, not a page: report it.
    if let Some(edge) = panel.edge_touch() {
        return Err(format!(
            "panel: identity page lit the panel's {edge} (outer ring must stay dark)"
        ));
    }
    panel.show().map_err(|e| format!("panel: {e}"))?;
    println!("identity: {version} luckyfox 128x128 ssd1327 panel ok");
    Ok(ExitCode::SUCCESS)
}

/// What one step of the panel test does to the frame buffer.
type Paint = fn(&mut Panel);

/// Four images, one second each, one pass.
///
/// The order is the diagnostic: white proves every pixel can be lit, black proves the frame
/// clears, the checkerboard proves single pixels (not rows) are addressed, and the border
/// lights the outer ring — the one screen where column 0/127 and row 0/127 being reachable
/// is the point rather than a bug.
fn panel_test() -> Result<ExitCode, String> {
    let mut panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    let steps: [(&str, Paint); 4] = [
        ("white", |panel: &mut Panel| panel.fill(true)),
        ("black", |panel: &mut Panel| panel.fill(false)),
        ("checkerboard 8x8", |panel: &mut Panel| {
            panel.checkerboard(8)
        }),
        ("border 2px", |panel: &mut Panel| panel.border(2)),
    ];
    for (name, paint) in steps {
        paint(&mut panel);
        panel.show().map_err(|e| format!("panel: {e}"))?;
        println!("panel-test: {name}");
        thread::sleep(Duration::from_secs(1));
    }
    println!("panel-test: done (one pass)");
    Ok(ExitCode::SUCCESS)
}

/// Wait for a fresh diagnostic key after both keys have returned to idle.
///
/// `Keys::open` starts from an assumed idle state, so a key already held at launch would
/// otherwise make `next()` return immediately and start playback before the operator is ready.
fn wait_for_demo_key(keys: &mut Keys) -> io::Result<Input> {
    loop {
        let state = keys.sample()?;
        while keys.pending().is_some() {}
        if state == KeyState::default() {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    keys.next()
}

/// The QR density ladder: one symbol version per rung, held long enough to be measured.
///
/// The report attributes decodes by the version tag inside each payload, so what this prints is
/// the rung table a reader needs in order to map `V26P1` back to "121 modules, 1367 characters".
/// Cycles default to 2 (the protocol wants >= 2 passes: phone autofocus hunts in bursts and can
/// eat a whole pass), and `--cycles 0` selects that same two-pass diagnostic default.
fn qr_ladder(options: &Options) -> Result<ExitCode, String> {
    let requested: Vec<u8> = if options.rungs.is_empty() {
        // The versions this panel's decision actually turns on: what the pairing reply lands on
        // today (v12), the measured rungs either side of the known dead spot (v20/v22/v24/v25),
        // and the largest the glass can hold (v26).
        vec![12, 20, 22, 24, 25, 26]
    } else {
        options.rungs.clone()
    };
    let rungs = ladder::plan(&requested);
    if rungs.is_empty() {
        return Err(String::from(
            "--qr-ladder: no requested version fits this glass (see --rungs)",
        ));
    }
    let hold = options.hold_ms.unwrap_or(4000);
    let gap = options.gap_ms.unwrap_or(600);
    let cycles = if options.cycles == 0 {
        2
    } else {
        options.cycles
    };
    // Preflight before Panel::open or --wait-key: a bad count must not touch hardware.
    let last_rung = cycles.checked_mul(rungs.len()).ok_or_else(|| {
        format!(
            "--qr-ladder: cycles {cycles} * {} rungs overflows usize",
            rungs.len()
        )
    })?;
    println!(
        "qr-ladder: {} rung(s), hold {hold} ms, {cycles} cycle(s)",
        rungs.len()
    );
    for (index, rung) in rungs.iter().enumerate() {
        println!(
            "rung {}/{}: V{:02}P1 modules={} chars={} px={}",
            index + 1,
            rungs.len(),
            rung.version,
            rung.modules,
            rung.chars,
            rung.modules * qr::MODULE_PX
        );
    }
    let mut panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    if options.wait_key {
        let mut keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
        println!("waiting: start recording, then press a key");
        // Wait for both keys to return to idle, then for one fresh press.
        wait_for_demo_key(&mut keys).map_err(|e| format!("keys: {e}"))?;
    }
    let started = Instant::now();
    let mut shown = 0usize;
    for cycle in 0..cycles {
        for rung in &rungs {
            let frame = ladder::frame(rung);
            frame.blit(&mut panel);
            panel.show().map_err(|e| format!("panel: {e}"))?;
            println!(
                "shown: V{:02}P1 modules={} cycle={}/{} t_ms={}",
                rung.version,
                rung.modules,
                cycle + 1,
                cycles,
                started.elapsed().as_millis()
            );
            thread::sleep(Duration::from_millis(hold));
            shown += 1;
            // Blank between rungs: the cut in the recording is then unambiguous. Without it the
            // only "the screen changed" signal is the symbol itself, and a measurement cannot
            // tell a rung boundary from panel refresh noise. The **last** rung is left on the
            // glass instead: clearing it is how a finished run came to look like a dead panel.
            if shown < last_rung {
                panel.clear();
                panel.show().map_err(|e| format!("panel: {e}"))?;
                thread::sleep(Duration::from_millis(gap));
            }
        }
    }
    println!("qr-ladder: done ({cycles} cycle(s), nothing was signed)");
    Ok(ExitCode::SUCCESS)
}

/// Resolve the controls demo's video timing, including its two-pass zero sentinel.
fn qr_controls_demo_timing(options: &Options) -> (u64, u64, usize) {
    (
        options.hold_ms.unwrap_or(QR_CONTROLS_DEMO_HOLD_MS),
        options.gap_ms.unwrap_or(QR_CONTROLS_DEMO_GAP_MS),
        if options.cycles == 0 {
            QR_CONTROLS_DEMO_CYCLES
        } else {
            options.cycles
        },
    )
}

/// Check the frame count before opening hardware or waiting for a key.
fn qr_controls_demo_last_rung(cycles: usize, rung_count: usize) -> io::Result<usize> {
    cycles.checked_mul(rung_count).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("--qr-controls-demo: cycles {cycles} * {rung_count} rungs overflows usize"),
        )
    })
}

/// Play the density ladder with injectable sleep and logging for exact host tests.
fn run_qr_controls_demo(
    panel: &mut Panel,
    rungs: &[ladder::DensityRung],
    hold: Duration,
    gap: Duration,
    cycles: usize,
    mut sleep: impl FnMut(Duration),
    mut log: impl FnMut(String),
) -> io::Result<()> {
    let last_rung = qr_controls_demo_last_rung(cycles, rungs.len())?;
    let started = Instant::now();
    let mut shown = 0usize;
    for cycle in 0..cycles {
        for rung in rungs {
            let frame = rung.frame();
            frame.blit(panel);
            panel.show()?;
            log(format!(
                "shown: {}V{:02} modules={} module_px={} drawn_px={} chars={} cycle={}/{} t_ms={}",
                density_label(rung.level),
                rung.version,
                rung.modules,
                rung.module_px,
                rung.modules * rung.module_px,
                rung.chars,
                cycle + 1,
                cycles,
                started.elapsed().as_millis()
            ));
            sleep(hold);
            shown += 1;
            // Blank cuts make rung boundaries unambiguous in the recording. The final frame
            // stays on the glass so a completed run does not look like a dead panel.
            if shown < last_rung {
                panel.clear();
                panel.show()?;
                sleep(gap);
            }
        }
    }
    log(format!(
        "qr-controls-demo: done ({cycles} cycle(s), nothing was signed)"
    ));
    Ok(())
}

/// The production D2/D3 geometry ladder, held long enough for a phone video.
///
/// Each payload names its own density and exact version. The run only exercises density
/// geometry: product speed remains a key-gesture and dwell-log check on the real QR pages.
fn qr_controls_demo(options: &Options) -> Result<ExitCode, String> {
    let rungs = ladder::density_rungs();
    if rungs.is_empty() {
        return Err(String::from(
            "--qr-controls-demo: no product density fits this glass",
        ));
    }
    let (hold, gap, cycles) = qr_controls_demo_timing(options);
    // Preflight before Panel::open or --wait-key: a bad count must not touch hardware.
    qr_controls_demo_last_rung(cycles, rungs.len()).map_err(|error| error.to_string())?;
    println!(
        "qr-controls-demo: {} rung(s), hold {hold} ms, gap {gap} ms, {cycles} cycle(s)",
        rungs.len()
    );
    for (index, rung) in rungs.iter().enumerate() {
        println!(
            "rung {}/{}: {}V{:02} modules={} module_px={} drawn_px={} chars={}",
            index + 1,
            rungs.len(),
            density_label(rung.level),
            rung.version,
            rung.modules,
            rung.module_px,
            rung.modules * rung.module_px,
            rung.chars
        );
    }

    let mut panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    if options.wait_key {
        let mut keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
        println!("waiting: start recording, then press a key");
        wait_for_demo_key(&mut keys).map_err(|e| format!("keys: {e}"))?;
    }

    run_qr_controls_demo(
        &mut panel,
        &rungs,
        Duration::from_millis(hold),
        Duration::from_millis(gap),
        cycles,
        thread::sleep,
        |line| println!("{line}"),
    )
    .map_err(|error| error.to_string())?;
    Ok(ExitCode::SUCCESS)
}

/// Live key page plus a printed event log, until Ctrl-C kills the process.
///
/// No signal handler on purpose: the default SIGINT action ends the process, which is
/// exactly what "stop reading keys" means here. The screen keeps the last state it drew.
///
/// The screen is optional: a board whose panel is not up yet still has working keys, and
/// separating those two failures is half the reason this mode exists.
fn keys_mode() -> Result<ExitCode, String> {
    let mut keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
    let mut panel = match Panel::open() {
        Ok(panel) => Some(panel),
        Err(error) => {
            eprintln!("panel: {error} (keys only)");
            None
        }
    };
    println!(
        "keys: sampling {}={} {}={} every ~1 ms (active low, idle reads 1); ctrl-c stops",
        KeyId::K1.label(),
        KeyId::K1.pin(),
        KeyId::K2.label(),
        KeyId::K2.pin()
    );

    let mut drawn: Option<KeyState> = None;
    loop {
        keys.sample().map_err(|e| format!("keys: {e}"))?;
        // Print every gesture the sampler recognised, with its measured timing.
        while let Some(input) = keys.pending() {
            println!("keys: {}", input.describe());
        }
        let state = keys.state();
        if drawn != Some(state) {
            if let Some(panel) = panel.as_mut() {
                draw_key_page(panel, state);
                panel.show().map_err(|e| format!("panel: {e}"))?;
            }
            drawn = Some(state);
        }
        // 5 ms is a display refresh, not the sampler's period: the gesture rules are
        // timestamp-based, so a coarse outer loop cannot change what they decide.
        thread::sleep(Duration::from_millis(5));
    }
}

/// The live key page: the two states on the glass, the gesture legend underneath.
fn draw_key_page(panel: &mut Panel, state: KeyState) {
    panel.clear();
    panel.draw_lines(&["KEYS"], 2);
    let word = |down: bool| if down { "down" } else { "up" };
    let rows = [
        format!("{} {}", KeyId::K1.label(), word(state.k1_down)),
        format!("{} {}", KeyId::K2.label(), word(state.k2_down)),
        String::from("both=confirm"),
        String::from("K1 hold=cancel"),
        format!("pins {}/{}", KeyId::K1.pin(), KeyId::K2.pin()),
    ];
    for (index, row) in rows.iter().enumerate() {
        let text = clip_chars(row, chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1));
        panel.draw_text(
            TEXT_MARGIN,
            TEXT_MARGIN + CELL_H * 2 + 6 + index as i32 * CELL_H,
            text,
            1,
        );
    }
    // The bottom line repeats both states in one string: the summary is what a photograph
    // of the screen shows without the operator having to read two rows in the right order.
    let summary = state.describe();
    let text = clip_chars(&summary, chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1));
    panel.draw_text(TEXT_MARGIN, HEIGHT as i32 - CELL_H - TEXT_MARGIN, text, 1);
}

/// One synthetic page through the shell's `Carrier` seam, then one action poll.
///
/// The page is fabricated on purpose — no request is decoded, no transport is open — so this
/// mode proves exactly one thing: the seam compiles against this carrier and the operator's
/// key press reaches the shell as a semantic `Action`. The real flow is `--review`.
fn carrier_demo() -> Result<ExitCode, String> {
    let panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    let keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
    let mut carrier = LuckyFoxCarrier::new(panel, keys, RequestSource::none());

    let lines = [
        "demo page",
        "amount 0.00100000 BTC",
        "fee    0.00001000 BTC",
    ];
    let page = shlosilo_flux_shell::Page {
        title: None,
        lines: &lines,
        page: 1,
        pages: 1,
        status: Some("K2=next"),
    };
    carrier.draw(&page);
    println!(
        "carrier-demo: drew a synthetic page ({}/{}) on a {ROWS_MAX}-row screen; polling one action",
        page.page, page.pages
    );

    let action = Carrier::action(&mut carrier);
    println!("carrier-demo: operator did {action:?}");
    Ok(ExitCode::SUCCESS)
}

/// Non-secret product-session identity derived only from process/time facts.
///
/// This is not request entropy and is never used as an RNG root. A new key session
/// receives a new value so attempt identities cannot cross a teardown boundary.
fn fresh_session_id() -> SessionIdentity {
    let mut sink = KeccakSink::new();
    sink.absorb(b"shlosilo/luckyfox/session/v1");
    sink.absorb(&std::process::id().to_le_bytes());
    sink.absorb(
        &SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_le_bytes(),
    );
    SessionIdentity(sink.finalize())
}

/// The flow on the board: get one request (`--in`, or off the camera with `--scan`), review it,
/// sign on confirm, say what left.
///
/// The two transports meet again in [`run_once`]: everything after the request — the review
/// pages, the key vocabulary, the signature, the carousel — is the same code, which is the
/// reason `--scan` is a flag on this mode rather than a mode of its own.
fn review(options: &Options) -> Result<ExitCode, String> {
    let seed = options
        .seed
        .ok_or_else(|| String::from("--seed-hex is required with --review"))?;

    // The spans the flow borrows, allocated once: the carrier's memory, not the shell's.
    let mut memory = ShellMemory::new();
    let carrier = if options.scan {
        // `--scan`: the camera and the sensor node open with the carrier, so a board whose
        // `/dev/video11` or `/dev/v4l-subdev2` is not up says so at start-up (one ASCII line)
        // instead of through a scan page that never fills. The run line therefore comes after
        // them — the pool byte count is the carrier's, and there is no carrier before them.
        let panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
        let keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
        let carrier = LuckyFoxCarrier::scanning(
            panel,
            keys,
            &options.device,
            &options.sensor,
            options.width,
            options.height,
            ScanOptions {
                decode_every: options.decode_every,
                exposure_control: options.ae,
            },
        )
        .map_err(|e| e.to_string())?;
        eprintln!(
            "review: camera {} sensor {} ({}x{}, {} rows/page; ur pools {} B, shell workspace {} B \
             incl. sign ws {} B)",
            options.device,
            options.sensor,
            options.width,
            options.height,
            options.rows,
            carrier.request_pool_bytes(),
            memory.total_bytes(),
            memory.sign_ws_len(),
        );
        carrier
    } else {
        let input = options
            .input
            .clone()
            .ok_or_else(|| String::from("--in is required with --review"))?;
        let source = RequestSource::file(input.clone());
        // The run line comes before the panel is opened, so a host without
        // /dev/spidev0.0 still sees what this run would have cost.
        eprintln!(
            "review: {} ({} rows/page; ur pools {} B, shell workspace {} B incl. sign ws {} B)",
            input.display(),
            options.rows,
            source.pool_bytes(),
            memory.total_bytes(),
            memory.sign_ws_len(),
        );
        let panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
        let keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
        LuckyFoxCarrier::new(panel, keys, source)
    };
    let mut carrier = carrier.with_playback(carrier::Playback {
        dwell_ms: options.dwell_ms,
        cycles: options.cycles,
    });
    // The session's one cross-request pool, on the run line with the rest of the memory
    // story: this is the span a pairing leg's records survive in until the signing leg asks
    // for them (design 2026-11-30 §2 I2).
    eprintln!(
        "review: pairing retention pool {} records",
        memory.pairing_ki_len()
    );
    let config = ShellConfig {
        keys: ShellKeys::Seed(&seed),
        network: options.network,
        review_style: ReviewStyle::Unified,
        master_fingerprint: review_fingerprint(options, Some(&seed))
            .map_err(|error| error.to_string())?,
        rows_per_page: options.rows,
        review_layout: Some(ReviewLayout {
            body_rows: REVIEW_BODY_ROWS,
            row_cost: review_row_cost,
        }),
        session_id: fresh_session_id(),
        // A camera re-shows whatever it is pointed at; a recorded file does not. See the field's
        // own doc for why the same request twice means two different things per transport.
        dedupe_exchange: options.input.is_none(),
        wire_view: options.wire_view,
    };
    let result = run_once(&mut carrier, &config, &mut memory.borrow());
    Ok(flow_exit_code(&result, carrier.emitted(), carrier.emits()))
}

/// The default product loop: one camera, per-session workspaces, and per-attempt entropy.
///
/// A key session survives exchange legs, but never survives a return to MAIN or an error. The
/// shell's signed artifact is deferred until that session has been dropped, so key material and
/// the artifact are never alive in the carrier at the same time.
fn product_loop(options: &Options) -> Result<ExitCode, String> {
    let panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    let keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
    let carrier = LuckyFoxCarrier::product_scanning(
        panel,
        keys,
        &options.device,
        &options.sensor,
        options.width,
        options.height,
        ScanOptions {
            decode_every: options.decode_every,
            exposure_control: options.ae,
        },
    )
    .map_err(|e| e.to_string())?
    .with_playback(carrier::Playback {
        dwell_ms: options.dwell_ms,
        // Product carousels are operator-paced: a signed transaction or pairing reply stays on
        // the glass until the deliberate exit gesture for its policy.
        cycles: 0,
    });
    run_product_loop(options, carrier)
}

/// Run the product state machine over an already constructed carrier.
///
/// Board Product and `--product-dry-run` share this loop, including session teardown, result
/// classification, deferred signed-artifact presentation, export selection and page transitions.
/// Every return and error funnels through the same teardown so retained key images and deferred
/// artifacts cannot survive an early exit. Randomized legs use the carrier's per-request platform
/// source; deterministic legs never read entropy, and source failures fail closed without latching.
fn run_product_loop(options: &Options, mut carrier: LuckyFoxCarrier) -> Result<ExitCode, String> {
    let mut memory: Option<ShellMemory> = None;
    let mut session: Option<KeySession> = None;
    let mut session_id = fresh_session_id();
    let mut ki_count = 0usize;
    let mut history = ExchangeHistory::default();
    let mut state = ProductUiState::new();
    state.wire_view = options.wire_view;
    let mut rendered_page: Option<ProductPage> = None;
    let workspace = WorkspaceSizes::compute();

    if carrier.is_dry_run() {
        eprintln!(
            "product-dry-run: {} rows/page; ur pools {} B, shell workspace {} B incl. sign ws {} B, \
             pairing retention {} records; no hardware opened",
            options.rows,
            carrier.request_pool_bytes(),
            workspace.total_bytes(),
            workspace.sign_ws,
            workspace.pairing_ki,
        );
    } else {
        eprintln!(
            "product: camera {} sensor {} ({}x{}, {} rows/page; ur pools {} B, shell workspace {} B \
             incl. sign ws {} B, pairing retention {} records; carousels until operator exit)",
            options.device,
            options.sensor,
            options.width,
            options.height,
            options.rows,
            carrier.request_pool_bytes(),
            workspace.total_bytes(),
            workspace.sign_ws,
            workspace.pairing_ki,
        );
    }

    let result = (|| {
        loop {
            if carrier.dry_run_finished() {
                return Ok(ExitCode::SUCCESS);
            }
            let page = state.page;
            if rendered_page != Some(page) {
                match page {
                    ProductPage::Main | ProductPage::ExportList => {
                        draw_product_page(&mut carrier, page, state.export_index, state.wire_view);
                    }
                    // Error is painted by enter_product_error so fixed refusal and scan-failure
                    // words keep ownership of the glass.
                    _ => {}
                }
                rendered_page = Some(page);
            }

            match page {
                ProductPage::Main => {
                    let input = carrier
                        .next_product_input(page)
                        .map_err(|error| format!("keys: {error}"))?;
                    match input {
                        ProductInput::Export => {
                            if session.is_some() {
                                state.export_with_session();
                            } else {
                                teardown_product(
                                    &mut session,
                                    &mut memory,
                                    &mut ki_count,
                                    &mut history,
                                    &mut carrier,
                                );
                                state.export_without_session();
                            }
                        }
                        ProductInput::Camera => {
                            teardown_product(
                                &mut session,
                                &mut memory,
                                &mut ki_count,
                                &mut history,
                                &mut carrier,
                            );
                            state.camera();
                        }
                        ProductInput::Home => {
                            teardown_product(
                                &mut session,
                                &mut memory,
                                &mut ki_count,
                                &mut history,
                                &mut carrier,
                            );
                            state.main();
                        }
                        ProductInput::ToggleWireView => {
                            state.toggle_wire_view();
                            draw_product_page(
                                &mut carrier,
                                page,
                                state.export_index,
                                state.wire_view,
                            );
                        }
                        ProductInput::None => {}
                        ProductInput::Prev | ProductInput::Next | ProductInput::Select => {}
                    }
                }
                ProductPage::ExportList => {
                    let input = carrier
                        .next_product_input(page)
                        .map_err(|error| format!("keys: {error}"))?;
                    match input {
                        ProductInput::Select => {
                            let Some(format) = export_format::format_at(state.export_index) else {
                                teardown_product(
                                    &mut session,
                                    &mut memory,
                                    &mut ki_count,
                                    &mut history,
                                    &mut carrier,
                                );
                                enter_product_error(&mut carrier, &mut state, true);
                                continue;
                            };
                            let Some(key_session) = session.as_ref() else {
                                teardown_product(
                                    &mut session,
                                    &mut memory,
                                    &mut ki_count,
                                    &mut history,
                                    &mut carrier,
                                );
                                enter_product_error(&mut carrier, &mut state, true);
                                continue;
                            };
                            let payload = match export::build_export(key_session, format) {
                                Ok(payload) => payload,
                                Err(error) => {
                                    eprintln!("export: {:?}", error.kind);
                                    teardown_product(
                                        &mut session,
                                        &mut memory,
                                        &mut ki_count,
                                        &mut history,
                                        &mut carrier,
                                    );
                                    enter_product_error(&mut carrier, &mut state, true);
                                    continue;
                                }
                            };

                            // The payload is now self-contained. Drop the seed and all retained
                            // pairing state before any export bytes reach the carrier.
                            clear_product_session(
                                &mut session,
                                &mut memory,
                                &mut ki_count,
                                &mut history,
                            );
                            state.export_emit();
                            let presented = match payload.ur_type_name() {
                                Some(type_name) => {
                                    carrier.present_export_ur(type_name, payload.bytes())
                                }
                                None => match payload.text() {
                                    Some(text) => carrier.present_static_text(text),
                                    None => {
                                        eprintln!("export: text payload is not valid UTF-8");
                                        false
                                    }
                                },
                            };
                            drop(payload);
                            if presented {
                                state.export_finished();
                            } else {
                                teardown_product(
                                    &mut session,
                                    &mut memory,
                                    &mut ki_count,
                                    &mut history,
                                    &mut carrier,
                                );
                                enter_product_error(&mut carrier, &mut state, true);
                            }
                        }
                        ProductInput::Home => {
                            teardown_product(
                                &mut session,
                                &mut memory,
                                &mut ki_count,
                                &mut history,
                                &mut carrier,
                            );
                            state.main();
                        }
                        ProductInput::Prev | ProductInput::Next => {
                            if move_export_selection(&mut state, input) {
                                draw_product_page(
                                    &mut carrier,
                                    page,
                                    state.export_index,
                                    state.wire_view,
                                );
                            }
                        }
                        ProductInput::None | ProductInput::ToggleWireView => {}
                        ProductInput::Export | ProductInput::Camera => {}
                    }
                }
                ProductPage::Scan => {
                    let staged = carrier.scan_product(&mut session, &mut state);
                    if !staged {
                        if carrier.dry_run_finished() {
                            continue;
                        }
                        if carrier.scan_failed() {
                            teardown_product(
                                &mut session,
                                &mut memory,
                                &mut ki_count,
                                &mut history,
                                &mut carrier,
                            );
                            // The scan page already carries forms' fixed failure words.
                            enter_product_error(&mut carrier, &mut state, false);
                        } else if carrier.scan_stopped() {
                            // Handling the plate replaced the session inside the scanner. Wipe
                            // and drop the old workspace, then reset its retention state before
                            // the new session can allocate or reuse anything.
                            if let Some(old_memory) = memory.as_mut() {
                                old_memory.clear_pairing_ki();
                            }
                            drop(memory.take());
                            ki_count = 0;
                            history.clear();
                            session_id = fresh_session_id();
                            carrier.discard_deferred_emit();
                            // `plate_imported` selected Scan for a sign plate and ExportList for
                            // an export plate; keep that choice and let the next loop present it.
                        } else {
                            teardown_product(
                                &mut session,
                                &mut memory,
                                &mut ki_count,
                                &mut history,
                                &mut carrier,
                            );
                            state.main();
                        }
                        continue;
                    }

                    state.review();
                    let emits_before = carrier.emits();
                    let result = match session.as_ref() {
                        Some(key_session) => {
                            let memory = memory.get_or_insert_with(ShellMemory::new);
                            let config = ShellConfig {
                                keys: ShellKeys::Session(key_session),
                                network: options.network,
                                review_style: ReviewStyle::Unified,
                                master_fingerprint: review_fingerprint(
                                    options,
                                    Some(key_session.seed().expose()),
                                )
                                .map_err(|error| error.to_string())?,
                                rows_per_page: options.rows,
                                review_layout: Some(ReviewLayout {
                                    body_rows: REVIEW_BODY_ROWS,
                                    row_cost: review_row_cost,
                                }),
                                session_id,
                                dedupe_exchange: true,
                                wire_view: state.wire_view,
                            };
                            run_once_single_with_history(
                                &mut carrier,
                                &config,
                                &mut memory.borrow(),
                                &mut ki_count,
                                Some(&mut history),
                            )
                        }
                        None => {
                            eprintln!("product: a request arrived without a scanned key session");
                            Err(ShellError::Misconfigured)
                        }
                    };
                    if matches!(result, Err(ShellError::EntropyUnavailable)) {
                        eprintln!("product: entropy unavailable; randomized leg refused");
                    }
                    let decision = classify_product_result(
                        &result,
                        true,
                        carrier.emits() != emits_before,
                        carrier.last_carousel_exit(),
                        carrier.has_deferred_emit(),
                    );
                    match decision {
                        ProductDecision::FlushSigned => {
                            state.sign_finished();
                            clear_product_session(
                                &mut session,
                                &mut memory,
                                &mut ki_count,
                                &mut history,
                            );
                            state.signed_tx();
                            if carrier.flush_deferred_emit().is_some() {
                                state.signed_tx_finished();
                            } else {
                                enter_product_error(&mut carrier, &mut state, true);
                            }
                        }
                        ProductDecision::ContinueScan => state.pairing_finished(),
                        ProductDecision::Main => {
                            teardown_product(
                                &mut session,
                                &mut memory,
                                &mut ki_count,
                                &mut history,
                                &mut carrier,
                            );
                            state.main();
                        }
                        ProductDecision::Error => {
                            let preserve_refusal = matches!(result, Err(ShellError::Refused));
                            teardown_product(
                                &mut session,
                                &mut memory,
                                &mut ki_count,
                                &mut history,
                                &mut carrier,
                            );
                            enter_product_error(&mut carrier, &mut state, !preserve_refusal);
                        }
                    }
                }
                ProductPage::Error => {
                    let input = carrier
                        .next_product_input(page)
                        .map_err(|error| format!("keys: {error}"))?;
                    if input == ProductInput::Home {
                        state.main();
                    }
                }
                ProductPage::Review
                | ProductPage::SignDone
                | ProductPage::SignedTx
                | ProductPage::ExportEmit => {
                    teardown_product(
                        &mut session,
                        &mut memory,
                        &mut ki_count,
                        &mut history,
                        &mut carrier,
                    );
                    enter_product_error(&mut carrier, &mut state, true);
                }
            }
        }
    })();
    // Every early return and key-read error leaves through here. KeySession's drop zeroizes
    // its seed, and taking the workspace releases every session-owned span immediately.
    teardown_product(
        &mut session,
        &mut memory,
        &mut ki_count,
        &mut history,
        &mut carrier,
    );
    result
}

/// What the product controller does after one shell request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProductDecision {
    /// Drop the session, then present the retained signed artifact.
    FlushSigned,
    /// Keep the session, key images, count and exchange history; scan the next leg.
    ContinueScan,
    /// Tear down everything and return to MAIN.
    Main,
    /// Tear down everything and wait on the error page.
    Error,
}

/// Classify a shell result without touching the carrier or any retained secret.
fn classify_product_result(
    result: &Result<SingleOutcome, ShellError>,
    staged_request: bool,
    new_emit: bool,
    carousel_exit: Option<CarouselExit>,
    artifact_ready: bool,
) -> ProductDecision {
    match result {
        Ok(SingleOutcome::Signed) => {
            if artifact_ready {
                ProductDecision::FlushSigned
            } else {
                ProductDecision::Error
            }
        }
        Ok(SingleOutcome::Exchange) => match (new_emit, carousel_exit) {
            (true, Some(CarouselExit::Chord)) => ProductDecision::ContinueScan,
            (true, Some(CarouselExit::Next)) => ProductDecision::ContinueScan,
            (true, Some(CarouselExit::Cancel)) => ProductDecision::Main,
            _ => ProductDecision::Error,
        },
        Ok(SingleOutcome::NoRequest) if staged_request => {
            // `run_once_single_with_history` reports a duplicate exchange this way: the request
            // was staged, but the session already answered it. Keep the session and scan on.
            ProductDecision::ContinueScan
        }
        Ok(SingleOutcome::NoRequest) | Err(ShellError::NoRequest | ShellError::Cancelled) => {
            ProductDecision::Main
        }
        Err(
            ShellError::Refused
            | ShellError::Misconfigured
            | ShellError::EntropyUnavailable
            | ShellError::RenderFailed,
        ) => ProductDecision::Error,
    }
}

/// All five formats on one page, with the selected row kept as carrier state.
struct ExportListPage {
    lines: [&'static str; 6],
    index: usize,
}

impl ExportListPage {
    /// Borrow the shared list as the shell page the panel composes.
    fn page(&self) -> Page<'_> {
        debug_assert!(self.index < export_format::format_count());
        Page {
            title: None,
            lines: &self.lines,
            page: 1,
            pages: 1,
            status: Some("K1/K2 MOVE  BOTH OK"),
        }
    }
}

/// Resolve the selected export row from the shared forms catalogue.
fn export_list_page(index: usize) -> Option<ExportListPage> {
    export_format::format_label(index)?;
    Some(ExportListPage {
        lines: [
            "EXPORT",
            export_format::format_label(0)?,
            export_format::format_label(1)?,
            export_format::format_label(2)?,
            export_format::format_label(3)?,
            export_format::format_label(4)?,
        ],
        index,
    })
}

/// Move the clamped export cursor and report whether the visible selection changed.
fn move_export_selection(state: &mut ProductUiState, input: ProductInput) -> bool {
    let previous = state.export_index;
    match input {
        ProductInput::Prev => state.export_prev(),
        ProductInput::Next => state.export_next(),
        ProductInput::Select | ProductInput::Home => return false,
        _ => return false,
    }
    state.export_index != previous
}

/// The static text on the product pages, kept separate from drawing so the exact vocabulary
/// can be pinned without opening the panel.
fn product_page_text(
    page: ProductPage,
    wire_view: WireView,
) -> Option<(&'static [&'static str], &'static str)> {
    match page {
        ProductPage::Main => Some(match wire_view {
            WireView::Indexed => (
                &["SHLOSILI", "READY", "WIRE INDEXED", "BOTH=WIRE"],
                "K1 EXPORT K2 CAMERA",
            ),
            WireView::Keyed => (
                &["SHLOSILI", "READY", "WIRE KEYED", "BOTH=WIRE"],
                "K1 EXPORT K2 CAMERA",
            ),
        }),
        ProductPage::Error => Some((&["ERROR", "ANY KEY HOME"], "ANY=HOME")),
        ProductPage::ExportList => None,
        _ => None,
    }
}

/// Draw the static product pages; the shell and scanner own every other page.
fn draw_product_page(
    carrier: &mut LuckyFoxCarrier,
    page: ProductPage,
    export_index: usize,
    wire_view: WireView,
) {
    if page == ProductPage::ExportList {
        if let Some(selection) = export_list_page(export_index) {
            carrier.draw_with_selection(&selection.page(), Some(export_index + 1));
        }
        return;
    }
    let Some((lines, status)) = product_page_text(page, wire_view) else {
        return;
    };
    carrier.draw(&Page {
        title: None,
        lines,
        page: 1,
        pages: 1,
        status: Some(status),
    });
}

/// Enter Error without painting over a refusal or scan-failure page already on the glass.
fn enter_product_error(carrier: &mut LuckyFoxCarrier, state: &mut ProductUiState, paint: bool) {
    state.error();
    if paint {
        draw_product_page(
            carrier,
            ProductPage::Error,
            state.export_index,
            state.wire_view,
        );
    }
}

/// Drop the key session before releasing its workspace and resetting retention state.
fn clear_product_session(
    session: &mut Option<KeySession>,
    memory: &mut Option<ShellMemory>,
    ki_count: &mut usize,
    history: &mut ExchangeHistory,
) {
    drop(session.take());
    if let Some(session_memory) = memory.as_mut() {
        session_memory.clear_pairing_ki();
    }
    drop(memory.take());
    *ki_count = 0;
    history.clear();
}

/// The one teardown path for every non-signing exit from a retained session.
fn teardown_product(
    session: &mut Option<KeySession>,
    memory: &mut Option<ShellMemory>,
    ki_count: &mut usize,
    history: &mut ExchangeHistory,
    carrier: &mut LuckyFoxCarrier,
) {
    clear_product_session(session, memory, ki_count, history);
    carrier.discard_deferred_emit();
}

/// The same pages, printed instead of drawn: the review text of this carrier, on a host.
///
/// Every page goes through [`layout::compose`], which is what the panel paints, so the rows
/// printed here are the rows that would be drawn. The mode pages forward and stops before
/// signing — the seam's `Confirm` is never reached — which is why `--seed-hex` is optional for
/// the chains that need no key to be described (BTC, ETH): forms is never asked to sign, and a
/// zero seed is lent only because [`ShellConfig`] has no absent-seed shape.
///
/// An **XMR** request is the exception and always was in substance: its container is encrypted
/// with `ChaCha20(CN(view_sk))`, so the page itself cannot be built without the wallet's view
/// key (design 2026-11-30 §9). With no `--seed-hex` the derived key is the wrong one and the run
/// refuses in forms' fixed words — which is the honest outcome, and the reason a dump of an XMR
/// request passes the seed.
fn dump_pages(options: &Options) -> Result<ExitCode, String> {
    let input = options
        .input
        .clone()
        .ok_or_else(|| String::from("--in is required with --dump-pages"))?;
    let seed = options.seed.unwrap_or([0u8; 64]);

    let mut carrier = LuckyFoxCarrier::dump(options.rows, RequestSource::file(input.clone()));
    let mut memory = ShellMemory::new();
    eprintln!(
        "dump-pages: {} ({} rows/page, {} ur-pool bytes, no panel opened)",
        input.display(),
        options.rows,
        carrier.request_pool_bytes()
    );
    let config = ShellConfig {
        keys: ShellKeys::Seed(&seed),
        network: options.network,
        review_style: ReviewStyle::Unified,
        master_fingerprint: review_fingerprint(
            options,
            options.seed.as_ref().map(|seed| &seed[..]),
        )
        .map_err(|error| error.to_string())?,
        rows_per_page: options.rows,
        review_layout: Some(ReviewLayout {
            body_rows: REVIEW_BODY_ROWS,
            row_cost: review_row_cost,
        }),
        session_id: fresh_session_id(),
        // A camera re-shows whatever it is pointed at; a recorded file does not. See the field's
        // own doc for why the same request twice means two different things per transport.
        dedupe_exchange: options.input.is_none(),
        wire_view: options.wire_view,
    };
    match run_once(&mut carrier, &config, &mut memory.borrow()) {
        // By construction: the dump turns every page and then cancels, so this is how a
        // successful dump ends. Nothing was signed, and that is the point.
        Err(ShellError::Cancelled) => {
            eprintln!("dump-pages: done (stopped after the last page; nothing was signed)");
            Ok(ExitCode::SUCCESS)
        }
        other => Ok(flow_exit_code(&other, carrier.emitted(), carrier.emits())),
    }
}

/// The same request -> review -> sign path headless, printing the artifact's UR frames.
///
/// This is the outbound mirror image of `--dump-pages`: no panel is opened, no key device is
/// read, the review pages are walked and auto-confirmed, and stdout carries only the frame
/// texts (one per line) and the final `frames: N`. That is what makes the stream diffable
/// against another carrier's frames on the same request and the same seed — the receipt line
/// goes to stderr here for exactly that reason.
fn dump_frames(options: &Options) -> Result<ExitCode, String> {
    let input = options
        .input
        .clone()
        .ok_or_else(|| String::from("--in is required with --dump-frames"))?;
    let seed = options
        .seed
        .ok_or_else(|| String::from("--seed-hex is required with --dump-frames"))?;

    let mut carrier = LuckyFoxCarrier::dump_frames(RequestSource::file(input.clone()));
    let mut memory = ShellMemory::new();
    // The framing numbers on stderr, before any frame is printed: the platform profile's
    // outbound cap and the reader needs that number to make sense of the stream. Legacy
    // carousels may clamp this cap further; product tiers publish their actual fragment size
    // in the per-carousel line.
    eprintln!(
        "dump-frames: {} ({} rows/page, ur profile outbound cap {} B, no panel \
         opened, pairing retention pool {} records)",
        input.display(),
        options.rows,
        shlosilo::limits::UR_ENCODE_FRAGMENT_LEN,
        memory.pairing_ki_len()
    );
    let config = ShellConfig {
        keys: ShellKeys::Seed(&seed),
        network: options.network,
        review_style: ReviewStyle::Unified,
        master_fingerprint: review_fingerprint(options, Some(&seed))
            .map_err(|error| error.to_string())?,
        rows_per_page: options.rows,
        review_layout: Some(ReviewLayout {
            body_rows: REVIEW_BODY_ROWS,
            row_cost: review_row_cost,
        }),
        session_id: fresh_session_id(),
        // A camera re-shows whatever it is pointed at; a recorded file does not. See the field's
        // own doc for why the same request twice means two different things per transport.
        dedupe_exchange: options.input.is_none(),
        wire_view: options.wire_view,
    };
    let result = run_once(&mut carrier, &config, &mut memory.borrow());
    let code = flow_exit_code(&result, carrier.emitted(), carrier.emits());
    // Every artifact the session produced, in order. A session that answers an exchange leg
    // before it signs puts that frame set on stdout too, so the log has to say which block is
    // which: the last one is the artifact to scan.
    for (index, emitted) in carrier.emitted_all().iter().enumerate() {
        eprintln!(
            "artifact {}/{}: ur:{} {} bytes",
            index + 1,
            carrier.emits(),
            emitted.type_name,
            emitted.bytes
        );
    }
    if result.is_err() || carrier.emitted().is_none() {
        return Ok(code);
    }
    // A signature that never became a frame is not a dump: the operator would diff an empty
    // stream against a full one and learn nothing.
    match carrier.frames() {
        Some(_) => Ok(code),
        None => Err(String::from(
            "the artifact was signed but no UR frame was produced (see the lines above)",
        )),
    }
}

/// The inbound leg: `--frames` frames off the camera, each one's Y plane appended to `PATH`.
///
/// This is the M3b floor — it proves the capture path in Rust against the same link the
/// `v4l2-ctl` bring-up measured, and it leaves the frames on disk so a decoder can be
/// developed against real bytes without the camera in the loop. One buffer is allocated for
/// the whole run (the plane is caller-owned, the way the panel's frame buffer is), and the
/// only per-frame output is one line naming the byte count and the mean luma: a count alone
/// would not distinguish a lit scene from a lens cap.
fn capture_frame(options: &Options) -> Result<ExitCode, String> {
    let path = options
        .capture_path
        .clone()
        .ok_or_else(|| String::from("--capture-frame needs a path"))?;
    let mut camera = Camera::open(&options.device, options.width, options.height)
        .map_err(|e| format!("camera: {e}"))?;
    // The negotiated geometry, which `Camera::open` has already refused to let the driver
    // substitute: this is the same `width * height` the operator sized the run with.
    let y_bytes = camera.y_bytes();
    let mut frame = vec![0u8; y_bytes];
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("{}: cannot open: {e}", path.display()))?;

    eprintln!(
        "capture-frame: {} driver {:?} card {:?} ({}x{} NV12, {y_bytes} B of Y per frame, \
         {} frame(s)) -> {}",
        options.device,
        camera.driver(),
        camera.card(),
        options.width,
        options.height,
        options.frames,
        path.display()
    );

    for index in 0..options.frames {
        let copied = camera
            .capture_y(&mut frame)
            .map_err(|e| format!("camera: {e}"))?;
        let plane = &frame[..copied];
        file.write_all(plane)
            .map_err(|e| format!("{}: cannot append {copied} B: {e}", path.display()))?;
        // Integer mean, no floating point: luma is 0..=255 and the number only has to say
        // "light" or "dark", so a truncated integer mean is the honest precision.
        let sum: u64 = plane.iter().map(|byte| u64::from(*byte)).sum();
        let mean = sum / copied as u64;
        println!("frame {index}: {copied} bytes y_mean={mean}");
    }

    // The file is the evidence: push it out of the page cache before reporting success, so a
    // pull straight after this process exits cannot race a writeback.
    file.sync_all()
        .map_err(|e| format!("{}: cannot sync: {e}", path.display()))?;
    eprintln!(
        "capture-frame: done ({} frame(s) appended to {})",
        options.frames,
        path.display()
    );
    Ok(ExitCode::SUCCESS)
}

/// What one key input means in `--preview`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PreviewAction {
    /// Write the current frame into the shutter's next slot.
    Shot,
    /// End the run, carrying the gesture's name for the closing line.
    Exit(&'static str),
}

/// How long a press may last and still count as a shutter press in diagnostic `--preview`.
///
/// This is the same unified 700 ms hold threshold as [`crate::keys::CANCEL_HOLD_MS`]. It leaves
/// about 110 ms above the slowest measured tap (587 ms); the earlier 1288-1717 ms deliberate
/// holds now trigger hold instead. The constant stays separate so the diagnostic shutter boundary
/// is explicit, with a test pinning both constants to 700 ms. Product's scan preview has no
/// short-press action, so this shutter window does not apply there.
const PREVIEW_SHOT_LIMIT_MS: u32 = 700;

/// The diagnostic `--preview` key mapping, as a pure function so the 700 ms and 80 ms rules can
/// be checked on a host.
///
/// It runs the **opposite way** to the review flow's mapping (`carrier::action`), and that is the
/// design. While aiming, the operator's hands are on the board and their eyes are on the subject,
/// so the press they make without looking has to be the one they want most often: a short press of
/// either key is the **shutter**, saving the frame on the glass. What ends the run is therefore:
///
/// * **K1Hold**: `keys` reports it before release when K1 crosses
///   [`crate::keys::CANCEL_HOLD_MS`] (700 ms), the same threshold used by product and review
///   pages. The earlier 1288-1717 ms deliberate holds now cross it too;
/// * **both keys inside the 80 ms chord window**: a two-finger press is what it takes to reach it
///   (a measured human chord landed 31 ms apart).
///
/// Both keys have hold events. K1Hold ends diagnostic preview at the threshold; K2Hold is
/// intentionally ignored here. Product QR pages use K2Hold for `KeyImages` Continue or
/// final-page Home. The hold event owns the release, so an over-threshold `Released` is not
/// produced by the production state machine and maps to no action here. A press whose release a
/// chord already owns never arrives as a tap either, which keeps one deliberate gesture from
/// doing two things. Product's scan preview is a different page: it has no short-press action
/// and only `HOLD K1=HOME`.
fn preview_action(input: &Input) -> Option<PreviewAction> {
    match *input {
        Input::Edge(event) => match (event.edge, event.hold_ms) {
            // A release carries its duration, i.e. it is a completed press. Short is a shot.
            // Diagnostic `--preview` uses the same unified 700 ms boundary as `keys`; the
            // separate constant makes the shutter rule explicit and the test pins equality.
            (KeyEdge::Released, Some(ms)) if ms < PREVIEW_SHOT_LIMIT_MS => {
                Some(PreviewAction::Shot)
            }
            // An over-threshold release is not a production input: `keys` reports the hold
            // before release and swallows the release it owns.
            _ => None,
        },
        Input::K1Hold { .. } => Some(PreviewAction::Exit("K1 held")),
        Input::K2Hold { .. } => None,
        Input::Chord { .. } => Some(PreviewAction::Exit("both keys")),
    }
}

/// The aiming aid: a live binarized view of the **whole** field — the native 16:9 frame shrunk to
/// 128x72 and centred on the glass — with the exposure loop running over the sensor's own
/// controls, a short key press saving the current frame, and a K1 hold or the key chord ending the
/// run.
///
/// The three devices are opened once and reused for every frame — a loop that re-opened the
/// camera would restart the ISP stream 20 times a second, and one that re-opened the sub-device
/// would pay the same ioctl cost twice per frame. The order is camera, sensor, panel: the ISP
/// starts streaming on its own (it fills its own buffers), so the panel's 150 ms reset happens
/// while frames are already arriving, and the first thing the operator sees is a picture rather
/// than an empty screen.
///
/// The shutter's directory is created before the panel opens, so a `--shots` path that cannot be
/// made is one line at start-up instead of a screen full of `shot N err` with no explanation.
///
/// Both key pads are optional in the sense that matters: a key device that will not open is one
/// warning line and the loop keeps running (Ctrl-C still ends it), because a preview nobody can
/// stop is worse than one that needs a signal to stop and says so. That is also why the shutter
/// lives on the keys and not on a timer: no key device means no shutter, and the log says so.
fn preview_mode(options: &Options) -> Result<ExitCode, String> {
    let mut camera = Camera::open(&options.device, options.width, options.height)
        .map_err(|e| format!("camera: {e}"))?;
    let mut sensor = SensorControls::open(&options.sensor).map_err(|e| format!("sensor: {e}"))?;
    // The controller starts from what the sensor is set to now, so the first adjustment is
    // relative to the real thing — not to a guess that would be a jump on the first frame.
    let exposure = sensor.exposure().map_err(|e| format!("sensor: {e}"))?;
    let gain = sensor.gain().map_err(|e| format!("sensor: {e}"))?;
    let mut preview = Preview::new_with_control(
        camera.width() as usize,
        camera.height() as usize,
        exposure,
        gain,
        options.ae,
    )
    .map_err(|e| format!("preview: {e}"))?;
    // Sized to the capture, allocated once: the shutter copies each frame before writing it, so
    // no disk I/O ever happens against a buffer the capture loop owns.
    let mut shutter =
        Shutter::new(options.shots.clone(), camera.y_bytes()).map_err(|e| format!("shots: {e}"))?;
    let mut panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    #[cfg(feature = "render-bench")]
    panel
        .bench_show_chunks(&[1024, 2048, 4096, 8192], 30)
        .map_err(|e| format!("panel: {e}"))?;
    let mut keys = match Keys::open() {
        Ok(keys) => Some(keys),
        Err(error) => {
            eprintln!("keys: {error} (ctrl-c stops the preview, which leaves no shutter)");
            None
        }
    };

    eprintln!(
        "preview: {} driver {:?} card {:?} ({}x{} full field -> {vw}x{vh} 1bpp) \
         sensor {} exposure {exposure} gain {gain} ae {:?} shots {} ({slots} slots, {bytes} B each; \
         short press = shot, K1 hold or both keys = stop; K2Hold ignored)",
        options.device,
        camera.driver(),
        camera.card(),
        camera.width(),
        camera.height(),
        options.sensor,
        options.ae,
        shutter.dir().display(),
        slots = preview::SHOT_SLOTS,
        bytes = camera.y_bytes(),
        vw = preview::VIEW_WIDTH,
        vh = preview::VIEW_HEIGHT,
    );

    let mut index = 0usize;
    let mut taken = 0usize;
    // Labelled so a gesture can end the run from inside the drain of the keys' queue.
    let stop = 'frames: loop {
        #[cfg(feature = "render-bench")]
        let frame_started = Instant::now();
        camera
            .capture_y(preview.frame_mut())
            .map_err(|e| format!("camera: {e}"))?;
        #[cfg(feature = "render-bench")]
        let cap_us = frame_started.elapsed().as_micros();
        #[cfg(feature = "render-bench")]
        let analyze_started = Instant::now();
        let report = preview
            .analyze(Sampling::Full)
            .map_err(|e| format!("preview: {e}"))?;
        #[cfg(feature = "render-bench")]
        let analyze_us = analyze_started.elapsed().as_micros();
        #[cfg(feature = "render-bench")]
        if index == 0 {
            const REPETITIONS: usize = 200;
            let mut total = Duration::ZERO;
            let mut min = Duration::MAX;
            let mut max = Duration::ZERO;
            for _ in 0..REPETITIONS {
                let started = Instant::now();
                preview.draw_view_at(&mut panel, preview::VIEW_TOP);
                let elapsed = started.elapsed();
                total += elapsed;
                min = min.min(elapsed);
                max = max.max(elapsed);
            }
            println!(
                "bench blit_current avg_us={} min_us={} max_us={}",
                total.as_micros() / REPETITIONS as u128,
                min.as_micros(),
                max.as_micros()
            );
        }
        // Apply before the next capture: the sensor must be settled when the frame that judges
        // it arrives, otherwise every frame is measured against the previous setting.
        #[cfg(feature = "render-bench")]
        let sensor_started = Instant::now();
        if let Some(change) = report.change {
            sensor
                .set_exposure(change.exposure)
                .map_err(|e| format!("sensor: {e}"))?;
            sensor
                .set_gain(change.gain)
                .map_err(|e| format!("sensor: {e}"))?;
        }
        #[cfg(feature = "render-bench")]
        let sensor_us = sensor_started.elapsed().as_micros();
        #[cfg(feature = "render-bench")]
        {
            let draw_started = Instant::now();
            preview.draw(&mut panel, &report);
            let draw_us = draw_started.elapsed().as_micros();
            let show_started = Instant::now();
            panel.show().map_err(|e| format!("panel: {e}"))?;
            let show_us = show_started.elapsed().as_micros();
            println!(
                "bench frame={index} cap_us={cap_us} analyze_us={analyze_us} sensor_us={sensor_us} \
                 draw_us={draw_us} show_us={show_us} elapsed_us={}",
                frame_started.elapsed().as_micros()
            );
        }
        #[cfg(not(feature = "render-bench"))]
        preview
            .paint(&mut panel, &report)
            .map_err(|e| format!("panel: {e}"))?;
        // One line per frame on stderr: the picture is gone when the run is over, this is not.
        // Every field the glass used to carry is still here and `focus` joins them — this line is
        // what a host measures a distance sweep by, so it must not lose a number the aimed line
        // gave up. `aim` is what the mean was compared against (the clipping soft constraint
        // lowers it) and `settle` is how many frames the controller is still skipping, so a reader
        // can tell "the loop is happy" from "the loop is waiting for the sensor to catch up".
        eprintln!(
            "preview {index}: mean={} clip={}% aim={} exposure={} gain={} settle={} focus={}",
            report.stats.mean,
            report.stats.clip_pct,
            report.aim,
            report.setting.exposure,
            report.setting.gain,
            report.settle,
            report.focus
        );
        index += 1;

        // The same non-blocking sample the carousel's dwell uses: one read of both pins per
        // frame (every ~43 ms at the measured 23.4 fps), which is well inside the chord window
        // and costs two sysfs reads, so it cannot slow the loop down.
        let Some(keys) = keys.as_mut() else {
            continue;
        };
        keys.sample().map_err(|e| format!("keys: {e}"))?;
        while let Some(input) = keys.pending() {
            match preview_action(&input) {
                Some(PreviewAction::Shot) => {
                    // The frame that is on the glass, not the next one: `analyze` and `paint`
                    // above ran on exactly these bytes, and `shoot` copies them itself before the
                    // disk is touched. This stall risk belongs only to diagnostic `--preview`'s
                    // shutter: the 2.07 MB write plus flush has stalled the loop by about 300 ms,
                    // so a measured 433-587 ms tap can appear as 733-887 ms at the next sample.
                    // That crosses the unified 700 ms hold threshold: K1 can exit and K2's shot
                    // can be swallowed by K2Hold. The boundary regression records this risk; it
                    // is not eliminated and still needs real-device A/B verification. Product's
                    // scan preview has no short-press shutter action.
                    let receipt = shutter.shoot(preview.frame());
                    // Both feedbacks: the glass one is for the operator in front of the board,
                    // and this line is for the host that has to find the file afterwards. `landed`
                    // is what the notice shows, so the two can never disagree.
                    preview.notice_shot(receipt.slot, receipt.landed());
                    eprintln!("{}", receipt.describe());
                    if receipt.landed() {
                        taken += 1;
                    }
                }
                Some(PreviewAction::Exit(gesture)) => break 'frames gesture,
                None => {}
            }
        }
    };

    eprintln!("preview: stopped after {index} frame(s) ({stop}), {taken} shutter(s) taken");
    Ok(ExitCode::SUCCESS)
}

/// Resolve the master fingerprint used to label Bitcoin change outputs.
///
/// An explicit `--mfp` remains a diagnostic override. Otherwise the fingerprint comes from the
/// same seed or live key session that will sign the request; without a seed there is no key
/// identity, so `None` is the only honest answer.
fn review_fingerprint(
    options: &Options,
    seed: Option<&[u8]>,
) -> Result<Option<[u8; 4]>, ShellError> {
    if let Some(fingerprint) = options.master_fingerprint {
        return Ok(Some(fingerprint));
    }
    match seed {
        Some(seed) => master_fingerprint_from_seed(seed)
            .map(Some)
            .map_err(|_| ShellError::Misconfigured),
        None => Ok(None),
    }
}

/// Map the flow's ending onto this carrier's documented exit codes.
fn flow_exit_code(
    result: &Result<(), ShellError>,
    emitted: Option<&carrier::Emitted>,
    emits: usize,
) -> ExitCode {
    match result {
        Ok(()) => match emitted {
            Some(_) => {
                // A session may answer an exchange leg before it signs (design 2026-11-30
                // §2 I5), so how many artifacts left is a number worth one line: a run that
                // emitted two and a run that emitted one both exit 0, and only the log can
                // tell the operator which happened.
                if emits > 1 {
                    eprintln!(
                        "session: {emits} artifacts emitted (the last one is the one to scan)"
                    );
                }
                ExitCode::SUCCESS
            }
            None => {
                eprintln!("the flow finished without handing an artifact over");
                ExitCode::from(5)
            }
        },
        Err(ShellError::NoRequest) => {
            eprintln!("no request");
            ExitCode::from(1)
        }
        Err(ShellError::Cancelled) => {
            eprintln!("cancelled");
            ExitCode::from(3)
        }
        Err(ShellError::Refused) => {
            // The page above already carries forms' fixed words; printing a code here would
            // be the split-code leak the word table exists to prevent.
            eprintln!("refused");
            ExitCode::from(4)
        }
        Err(ShellError::Misconfigured) => {
            eprintln!("{UNIFIED_REVIEW_ROWS_ERROR}");
            ExitCode::from(1)
        }
        Err(ShellError::EntropyUnavailable) => {
            eprintln!("entropy unavailable");
            ExitCode::from(6)
        }
        Err(ShellError::RenderFailed) => {
            eprintln!("render failed");
            ExitCode::from(7)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // The hold threshold is pinned by a test below, not used by any mode: the bin decides holds
    // through `keys`, so importing it at the top would be an import the code never reads.
    use crate::keys::CANCEL_HOLD_MS;

    /// Parse a command line the way `main` does.
    fn parse_args(args: &[&str]) -> Result<Options, ParseError> {
        parse(args.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn ae_flag_defaults_to_rkaiq_and_accepts_only_the_two_named_owners() {
        assert_eq!(
            parse_args(&["--preview"]).unwrap().ae,
            ExposureControl::External
        );
        assert_eq!(
            parse_args(&["--preview", "--ae", "self"]).unwrap().ae,
            ExposureControl::SelfControlled
        );
        assert_eq!(
            parse_args(&["--preview", "--ae", "rkaiq"]).unwrap().ae,
            ExposureControl::External
        );
        assert!(parse_args(&["--preview", "--ae", "auto"]).is_err());
    }

    #[test]
    fn wire_view_flag_defaults_to_indexed_and_accepts_only_named_views() {
        assert_eq!(parse_args(&[]).unwrap().wire_view, WireView::Indexed);

        let seed = "11".repeat(64);
        let keyed = parse_args(&[
            "--wire-view",
            "keyed",
            "--dump-frames",
            "--in",
            "x",
            "--seed-hex",
            seed.as_str(),
        ])
        .expect("keyed is a named wire view");
        assert_eq!(keyed.mode, Mode::DumpFrames);
        assert_eq!(keyed.wire_view, WireView::Keyed);

        let indexed = parse_args(&[
            "--wire-view",
            "indexed",
            "--dump-frames",
            "--in",
            "x",
            "--seed-hex",
            seed.as_str(),
        ])
        .expect("indexed is a named wire view");
        assert_eq!(indexed.wire_view, WireView::Indexed);

        for bad in ["cake", "KEYED", ""] {
            let error = parse_args(&["--wire-view", bad]).expect_err("invalid wire view");
            let ParseError::Message(message) = error else {
                panic!("an invalid --wire-view is a message: {error:?}")
            };
            assert!(message.contains("--wire-view"), "{message}");
            assert!(message.contains("indexed|keyed"), "{message}");
        }

        let error = parse_args(&["--wire-view"]).expect_err("missing wire view");
        let ParseError::Message(message) = error else {
            panic!("a missing --wire-view value is a message: {error:?}")
        };
        assert_eq!(message, "--wire-view needs a value");

        let debug = format!("{keyed:?}");
        assert!(debug.contains("wire_view: Keyed"), "{debug}");
        assert!(!debug.contains(&seed), "the seed stays redacted: {debug}");
        assert!(USAGE.contains("--wire-view indexed|keyed"));
    }

    #[test]
    fn product_teardown_drops_the_session_and_clears_retention() {
        let mut carrier = LuckyFoxCarrier::product_dry_run(
            6,
            std::collections::VecDeque::new(),
            std::collections::VecDeque::new(),
        );
        let mut memory = Some(ShellMemory::new());
        let mut session =
            Some(KeySession::from_entropy(&[0x11; 16], &[]).expect("valid test entropy"));
        let mut ki_count = 3;
        let mut history = ExchangeHistory::default();
        carrier.sign_finished();
        carrier.emit(&shlosilo_flux_shell::OutPiece {
            type_name: "xmr-txsigned",
            bytes: &[1, 2, 3],
        });
        assert!(
            carrier.has_deferred_emit(),
            "the test starts with an artifact"
        );

        teardown_product(
            &mut session,
            &mut memory,
            &mut ki_count,
            &mut history,
            &mut carrier,
        );

        assert!(session.is_none(), "teardown drops the key session");
        assert!(memory.is_none(), "teardown releases the session workspace");
        assert_eq!(ki_count, 0, "teardown clears retained key images");
        assert!(history.is_empty(), "teardown clears exchange history");
        assert!(
            !carrier.has_deferred_emit(),
            "teardown discards any deferred artifact"
        );
    }

    #[test]
    fn clear_product_session_releases_shell_memory_and_resets_retention() {
        let mut memory = Some(ShellMemory::new());
        let expected_bytes = memory.as_ref().expect("allocated session").total_bytes();
        let mut session =
            Some(KeySession::from_entropy(&[0x11; 16], &[]).expect("valid test entropy"));
        let mut ki_count = 3;
        let mut history = ExchangeHistory::default();

        clear_product_session(&mut session, &mut memory, &mut ki_count, &mut history);

        assert!(session.is_none(), "clear drops the key session");
        assert!(memory.is_none(), "clear releases the session workspace");
        assert_eq!(ki_count, 0, "clear resets retained key images");
        assert!(history.is_empty(), "clear resets exchange history");
        let reallocated = memory.get_or_insert_with(ShellMemory::new);
        assert_eq!(reallocated.total_bytes(), expected_bytes);
    }

    #[test]
    fn rows_above_the_glass_is_rejected_by_name() {
        let error = parse_args(&["--dump-pages", "--in", "x.ur", "--rows", "12"])
            .expect_err("12 rows do not fit");
        let ParseError::Message(message) = error else {
            panic!("a bad --rows is a message, not a help request")
        };
        assert!(message.contains("--rows"), "{message}");
        assert!(message.contains("12"), "{message}");
        assert!(message.contains("1..=11"), "{message}");
        // The default still parses, and zero is refused too (the shell refuses it as well;
        // this carrier refuses it earlier and by name).
        assert_eq!(
            parse_args(&["--dump-pages", "--in", "x.ur"]).unwrap().rows,
            6
        );
        assert!(parse_args(&["--dump-pages", "--in", "x.ur", "--rows", "0"]).is_err());
        assert_eq!(
            parse_args(&["--dump-pages", "--in", "x.ur", "--rows", "11"])
                .unwrap()
                .rows,
            11
        );
    }

    #[test]
    fn the_flow_modes_require_their_inputs() {
        let seed = "11".repeat(64);
        assert!(parse_args(&["--review", "--seed-hex", seed.as_str()]).is_err());
        assert!(parse_args(&["--review", "--in", "x.ur"]).is_err());
        assert!(parse_args(&["--dump-pages"]).is_err());
        // `--dump-pages` needs no seed: it never signs.
        let dump = parse_args(&["--dump-pages", "--in", "x.ur"]).expect("dump needs only --in");
        assert_eq!(dump.mode, Mode::DumpPages);
        assert!(dump.seed.is_none());
        let review = parse_args(&["--review", "--in", "x.ur", "--seed-hex", seed.as_str()])
            .expect("review needs --in and --seed-hex");
        assert_eq!(review.mode, Mode::Review);
        assert_eq!(review.rows, layout::DEFAULT_ROWS);
        assert_eq!(review.network, Network::BitcoinTestnet);
        // 128 hex digits exactly: a seed is not padded, not truncated.
        assert!(parse_args(&["--review", "--in", "x.ur", "--seed-hex", "0011"]).is_err());
    }

    /// `--scan` is `--review`'s other transport, and the pair is a *choice*: exactly one of
    /// `--in` / `--scan`, refused by name both ways. Nothing here opens a camera.
    #[test]
    fn review_takes_exactly_one_of_the_file_and_the_camera() {
        let seed = "11".repeat(64);
        let scan = parse_args(&["--review", "--scan", "--seed-hex", seed.as_str()])
            .expect("a scan run needs --scan and --seed-hex");
        assert_eq!(scan.mode, Mode::Review);
        assert!(scan.scan);
        assert!(scan.input.is_none(), "--scan reads no file");
        // The two device nodes the camera side opens, and the geometry it starts from: the
        // default is the sensor's native size, and `--width`/`--height` move it (see below).
        assert_eq!(scan.device, camera::DEFAULT_DEVICE);
        assert_eq!(scan.sensor, camera::DEFAULT_SENSOR);
        assert_eq!((scan.width, scan.height), (1920, 1080));

        // Both transports, and neither: a usage error each, naming what `--review` accepts.
        for (arguments, expected) in [
            (
                vec![
                    "--review",
                    "--in",
                    "x.ur",
                    "--scan",
                    "--seed-hex",
                    seed.as_str(),
                ],
                "not both",
            ),
            (
                vec!["--review", "--seed-hex", seed.as_str()],
                "needs a request",
            ),
        ] {
            let error = parse_args(&arguments).expect_err("not a run");
            let ParseError::Usage(message) = error else {
                panic!("{arguments:?} is a usage error, not a message: {error:?}")
            };
            assert!(message.contains(expected), "{message}");
        }

        // `--scan` alone names no mode, and it is refused for every other mode too.
        for arguments in [
            vec!["--scan"],
            vec!["--keys", "--scan"],
            vec!["--dump-pages", "--in", "x.ur", "--scan"],
            vec![
                "--dump-frames",
                "--in",
                "x.ur",
                "--seed-hex",
                seed.as_str(),
                "--scan",
            ],
        ] {
            assert!(
                parse_args(&arguments).is_err(),
                "{arguments:?} must be refused"
            );
        }

        // Geometry is the scan's flag too, not a constant. Pixels per module decide whether a
        // symbol is readable at all, so the sensor's full 2304x1296 has to be reachable from the
        // command line; refusing the other camera modes' geometry flags here would have made the
        // one number that matters for reading a symbol untunable on the board.
        let tuned = parse_args(&[
            "--review",
            "--scan",
            "--seed-hex",
            seed.as_str(),
            "--width",
            "2304",
            "--height",
            "1296",
        ])
        .expect("--width/--height reach the scan");
        assert_eq!((tuned.width, tuned.height), (2304, 1296));

        // The view cadence is a flag too: the picture has to stay smooth, so how often a capture
        // is decoded must be tunable on the board without a rebuild.
        let cadence = parse_args(&[
            "--review",
            "--scan",
            "--seed-hex",
            seed.as_str(),
            "--decode-every",
            "6",
        ])
        .expect("--decode-every reaches the scan");
        assert_eq!(cadence.decode_every, 6);
        let plain = parse_args(&["--review", "--scan", "--seed-hex", seed.as_str()])
            .expect("the default cadence needs no flag");
        assert_eq!(plain.decode_every, carrier::DEFAULT_DECODE_EVERY);
        // Zero would never decode: refused by name rather than spinning on skip forever.
        assert!(parse_args(&[
            "--review",
            "--scan",
            "--seed-hex",
            seed.as_str(),
            "--decode-every",
            "0",
        ])
        .is_err());
    }

    #[test]
    fn the_bring_up_modes_still_work_with_no_arguments() {
        assert_eq!(parse_args(&[]).unwrap().mode, Mode::Product);
        for flag in ["--identity", "--panel-test", "--keys", "--carrier-demo"] {
            assert_eq!(parse_args(&[flag]).unwrap().mode, flag_mode(flag));
        }
        // Two different modes in one run is refused; the same one twice is harmless.
        assert!(parse_args(&["--keys", "--panel-test"]).is_err());
        assert_eq!(parse_args(&["--keys", "--keys"]).unwrap().mode, Mode::Keys);
        // An argument that names nothing is refused rather than ignored.
        assert!(parse_args(&["--kys"]).is_err());
    }

    /// The mode a flag selects, for the table above.
    fn flag_mode(flag: &str) -> Mode {
        Mode::from_flag(flag).expect("a mode flag")
    }

    #[test]
    fn qr_controls_demo_reuses_ladder_timing_flags_with_video_defaults() {
        let plain = parse_args(&["--qr-controls-demo"]).expect("a density geometry demo");
        assert_eq!(plain.mode, Mode::QrControlsDemo);
        assert!(!plain.wait_key);
        assert_eq!(qr_controls_demo_timing(&plain), (4000, 600, 2));

        let tuned = parse_args(&[
            "--qr-controls-demo",
            "--wait-key",
            "--hold-ms",
            "4500",
            "--gap-ms",
            "750",
            "--cycles",
            "3",
        ])
        .expect("a tuned density geometry demo");
        assert!(tuned.wait_key);
        assert_eq!(qr_controls_demo_timing(&tuned), (4500, 750, 3));

        // The diagnostic ladder has always treated an explicit zero as its two-pass
        // measurement default; the controls demo keeps that contract.
        let zero = parse_args(&["--qr-controls-demo", "--cycles", "0"])
            .expect("zero is the ladder's default sentinel");
        assert_eq!(qr_controls_demo_timing(&zero), (4000, 600, 2));
        assert!(USAGE.contains("--qr-controls-demo"));
        assert!(USAGE.contains("diagnostic ladders use 0 = two-pass default"));
        assert!(USAGE.contains("product/review carousels"));
    }

    #[test]
    fn qr_ladder_rejects_cycles_overflow_before_opening_panel() {
        let options = parse_args(&["--qr-ladder", "--cycles", &usize::MAX.to_string()])
            .expect("usize::MAX is a valid parsed cycle count");
        let error = qr_ladder(&options).expect_err("the legacy ladder must overflow");
        assert!(error.contains("overflows usize"), "{error}");
        assert!(
            !error.contains("panel:"),
            "preflight must precede Panel::open: {error}"
        );
    }

    #[test]
    fn qr_controls_demo_wait_key_ignores_startup_press_until_idle() {
        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let k2 = KeyState {
            k2_down: true,
            ..KeyState::default()
        };
        let idle = KeyState::default();
        let mut keys = Keys::detached_scripted(vec![k1, idle, k2, idle]);

        let input = wait_for_demo_key(&mut keys).expect("wait for a fresh demo key");

        assert!(
            matches!(
                input,
                Input::Edge(event)
                    if event.key == KeyId::K2 && event.edge == KeyEdge::Pressed
            ),
            "the startup K1 press must be drained, not used to start playback: {input:?}"
        );
        assert_eq!(keys.state(), k2);
    }

    #[test]
    fn qr_controls_demo_rejects_cycles_overflow_before_opening_panel() {
        let options = parse_args(&["--qr-controls-demo", "--cycles", &usize::MAX.to_string()])
            .expect("usize::MAX is a valid parsed cycle count");
        let error = qr_controls_demo(&options).expect_err("two rungs must overflow");
        assert!(error.contains("overflows usize"), "{error}");
        assert!(
            !error.contains("panel:"),
            "preflight must precede Panel::open: {error}"
        );
    }

    #[test]
    fn qr_controls_demo_plays_density_rungs_with_blank_cuts_and_keeps_last_frame() {
        let rungs = ladder::density_rungs();
        let frame_for = |rung: &ladder::DensityRung| {
            let mut panel = Panel::detached_ok();
            rung.frame().blit(&mut panel);
            panel.show().expect("detached expected frame");
            panel.show_history().pop().expect("one expected frame")
        };
        assert_eq!(rungs.len(), 2, "the demo has exactly two density rungs");
        let d2 = frame_for(&rungs[0]);
        let d3 = frame_for(&rungs[1]);
        let blank = [0u8; panel::FRAME_BYTES];

        let hold = Duration::from_millis(4000);
        let gap = Duration::from_millis(600);
        let mut sleeps = Vec::new();
        let mut logs = Vec::new();
        let mut panel = Panel::detached_ok();
        run_qr_controls_demo(
            &mut panel,
            &rungs,
            hold,
            gap,
            1,
            |duration| sleeps.push(duration),
            |line| logs.push(line),
        )
        .expect("one detached controls-demo pass");

        assert_eq!(panel.show_history(), vec![d2, blank, d3]);
        assert_eq!(sleeps, vec![hold, gap, hold]);
        assert_eq!(
            logs.iter()
                .filter(|line| line.starts_with("shown:"))
                .count(),
            2
        );
        assert!(logs.last().is_some_and(|line| line.contains("done")));
        for rung in &rungs {
            let geometry = format!(
                "modules={} module_px={} drawn_px={}",
                rung.modules,
                rung.module_px,
                rung.modules * rung.module_px
            );
            assert!(logs.iter().any(|line| line.contains(&geometry)), "{logs:?}");
        }
        assert!(logs.iter().all(|line| !line.contains(" px=")));
    }

    #[test]
    fn qr_controls_demo_show_failure_does_not_log_done() {
        let rungs = ladder::density_rungs();
        let mut logs = Vec::new();
        let mut panel = Panel::detached_with_show_fail_at(2);
        let error = run_qr_controls_demo(
            &mut panel,
            &rungs,
            Duration::from_millis(1),
            Duration::from_millis(1),
            1,
            |_| {},
            |line| logs.push(line),
        )
        .expect_err("the blank cut is the second show");

        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(error.to_string().contains("injected show failure at 2"));
        assert_eq!(panel.show_history().len(), 1);
        assert_eq!(
            logs.iter()
                .filter(|line| line.starts_with("shown:"))
                .count(),
            1
        );
        assert!(!logs.iter().any(|line| line.contains("done")), "{logs:?}");
    }

    #[test]
    fn the_frame_dump_needs_an_input_and_a_seed() {
        let seed = "11".repeat(64);
        // It signs, so it needs both -- unlike --dump-pages, which stops before signing.
        assert!(parse_args(&["--dump-frames", "--in", "x.ur"]).is_err());
        assert!(parse_args(&["--dump-frames", "--seed-hex", seed.as_str()]).is_err());
        let dump = parse_args(&["--dump-frames", "--in", "x.ur", "--seed-hex", seed.as_str()])
            .expect("--dump-frames needs --in and --seed-hex");
        assert_eq!(dump.mode, Mode::DumpFrames);
        assert!(dump.seed.is_some());
        assert_eq!(dump.rows, layout::DEFAULT_ROWS);
    }

    #[test]
    fn the_playback_flags_carry_the_defaults_and_refuse_a_zero_dwell() {
        let seed = "11".repeat(64);
        let plain = parse_args(&["--dump-pages", "--in", "x.ur"]).expect("a plain dump");
        assert_eq!(plain.dwell_ms, carrier::DEFAULT_DWELL_MS);
        assert_eq!(plain.dwell_ms, 120);
        assert_eq!(plain.cycles, carrier::DEFAULT_CYCLES);
        // Until a key, not a fixed count: the artifact on the glass is what the *other party*
        // scans, so it has to stay up. A fixed number of passes is a measurement setting.
        assert_eq!(plain.cycles, 0);

        let tuned = parse_args(&[
            "--review",
            "--in",
            "x.ur",
            "--seed-hex",
            seed.as_str(),
            "--dwell-ms",
            "250",
            "--cycles",
            "0",
        ])
        .expect("a tuned review");
        assert_eq!(tuned.dwell_ms, 250);
        // 0 is a legal cycle count: it means "until a key is pressed".
        assert_eq!(tuned.cycles, 0);

        // A dwell of 0 would flash a frame no camera can catch, and one over a minute is a
        // hang: both are refused by name, as is a value that is not a number.
        for bad in ["0", "60001", "soon", "-1"] {
            assert!(
                parse_args(&[
                    "--review",
                    "--in",
                    "x.ur",
                    "--seed-hex",
                    seed.as_str(),
                    "--dwell-ms",
                    bad,
                ])
                .is_err(),
                "--dwell-ms {bad} must be refused"
            );
        }
        assert!(parse_args(&[
            "--review",
            "--in",
            "x.ur",
            "--seed-hex",
            seed.as_str(),
            "--cycles",
            "-1",
        ])
        .is_err());
    }

    #[test]
    fn the_network_and_fingerprint_flags_reach_the_shell_config() {
        let options = parse_args(&[
            "--dump-pages",
            "--in",
            "x.ur",
            "--network",
            "regtest",
            "--mfp",
            "0b1e2d3c",
            "--rows",
            "9",
        ])
        .expect("a full command line");
        assert_eq!(options.network, Network::BitcoinRegtest);
        assert_eq!(options.master_fingerprint, Some([0x0b, 0x1e, 0x2d, 0x3c]));
        assert_eq!(options.rows, 9);
        assert!(parse_args(&["--dump-pages", "--in", "x.ur", "--network", "signet"]).is_err());
        assert!(parse_args(&["--dump-pages", "--in", "x.ur", "--mfp", "0b1e2d"]).is_err());
    }

    #[test]
    fn the_capture_mode_takes_a_path_and_defaults_to_the_board_camera() {
        let plain = parse_args(&["--capture-frame", "/tmp/frames.y"]).expect("a capture run");
        assert_eq!(plain.mode, Mode::CaptureFrame);
        assert_eq!(plain.capture_path, Some(PathBuf::from("/tmp/frames.y")));
        // The board's measured link, not a guess: `rkisp_mainpath`. 1920x1080 is the sensor's
        // **native** 16:9 (see `camera::DEFAULT_WIDTH`) — an aspect ratio the ISP does not have to
        // rescale, which is what makes the frame's geometry the truth.
        assert_eq!(plain.device, camera::DEFAULT_DEVICE);
        assert_eq!(plain.device, "/dev/video11");
        assert_eq!((plain.width, plain.height), (1920, 1080));
        // One frame, and no seed or request file anywhere: this mode reads the sensor.
        assert_eq!(plain.frames, DEFAULT_FRAMES);
        assert_eq!(plain.frames, 1);
        assert!(plain.seed.is_none());
        assert!(plain.input.is_none());

        let tuned = parse_args(&[
            "--capture-frame",
            "f.y",
            "--frames",
            "3",
            "--device",
            "/dev/video10",
            "--width",
            "640",
            "--height",
            "480",
        ])
        .expect("a tuned capture");
        assert_eq!(tuned.frames, 3);
        assert_eq!(tuned.device, "/dev/video10");
        assert_eq!((tuned.width, tuned.height), (640, 480));
        // No file was created and no device was opened by any of the above.

        // The path is this mode flag's own value, so the flag without one is not a run.
        assert!(parse_args(&["--capture-frame"]).is_err());
        // A second mode is refused here exactly as it is for every other mode.
        assert!(parse_args(&["--keys", "--capture-frame", "f.y"]).is_err());
        assert!(parse_args(&["--capture-frame", "f.y", "--panel-test"]).is_err());

        // 0 frames would append nothing and report success; a 0-pixel side is not a frame;
        // and the frame ceiling is this carrier's own, like `--dwell-ms`'s.
        for bad in [
            ["--frames", "0"],
            ["--frames", "601"],
            ["--width", "0"],
            ["--height", "0"],
            ["--width", "wide"],
        ] {
            assert!(
                parse_args(&["--capture-frame", "f.y", bad[0], bad[1]]).is_err(),
                "{} {} must be refused",
                bad[0],
                bad[1]
            );
        }
        // The ceiling itself is legal.
        assert_eq!(
            parse_args(&["--capture-frame", "f.y", "--frames", "600"])
                .unwrap()
                .frames,
            FRAMES_MAX
        );
    }

    /// `--preview` is a mode with no value of its own, so it parses like `--keys` — but it takes
    /// the two device paths, and its default sensor node is the sub-device the controls live on,
    /// not the capture node.
    #[test]
    fn the_preview_mode_takes_the_camera_and_the_sensor_node() {
        let plain = parse_args(&["--preview"]).expect("a preview run");
        assert_eq!(plain.mode, Mode::Preview);
        assert_eq!(plain.device, camera::DEFAULT_DEVICE);
        assert_eq!(plain.device, "/dev/video11");
        assert_eq!(plain.sensor, camera::DEFAULT_SENSOR);
        assert_eq!(plain.sensor, "/dev/v4l-subdev2");
        // The preview and the frame dump share the geometry, and it is the sensor's own 16:9.
        assert_eq!((plain.width, plain.height), (1920, 1080));
        // No seed, no request file: this mode reads the sensor and writes the glass.
        assert!(plain.seed.is_none());
        assert!(plain.input.is_none());
        assert!(plain.capture_path.is_none());

        let tuned = parse_args(&[
            "--preview",
            "--device",
            "/dev/video12",
            "--sensor",
            "/dev/v4l-subdev0",
            "--width",
            "640",
            "--height",
            "480",
        ])
        .expect("a tuned preview");
        assert_eq!(tuned.device, "/dev/video12");
        assert_eq!(tuned.sensor, "/dev/v4l-subdev0");
        assert_eq!((tuned.width, tuned.height), (640, 480));

        // A flag that needs a value does not get one from the next flag name.
        assert!(parse_args(&["--preview", "--sensor"]).is_err());
        // And the second mode is refused exactly as for every other mode.
        assert!(parse_args(&["--keys", "--preview"]).is_err());
        assert!(parse_args(&["--preview", "--capture-frame", "f.y"]).is_err());
        // The preview's own geometry still refuses a zero side.
        assert!(parse_args(&["--preview", "--width", "0"]).is_err());
    }

    /// `--shots` is the preview's directory, and it is the only flag whose value the run
    /// *creates*: the default is the bring-up tree on the rootfs, and an override is taken
    /// verbatim (a relative one included, since it is created under the working directory).
    #[test]
    fn the_shutter_directory_defaults_to_the_bring_up_tree_and_can_be_overridden() {
        let plain = parse_args(&["--preview"]).expect("a preview run");
        assert_eq!(plain.shots, PathBuf::from(preview::DEFAULT_SHOTS_DIR));
        assert_eq!(plain.shots.to_string_lossy(), "/root/lfx-bringup/shots");

        let tuned = parse_args(&["--preview", "--shots", "/root/shots"]).expect("a tuned preview");
        assert_eq!(tuned.shots, PathBuf::from("/root/shots"));
        assert_eq!(
            parse_args(&["--preview", "--shots", "shots"])
                .unwrap()
                .shots,
            PathBuf::from("shots")
        );

        // A flag that needs a value does not get one from the next flag name, and an empty
        // directory is refused by name rather than handed to `create_dir_all("")`.
        assert!(parse_args(&["--preview", "--shots"]).is_err());
        let error = parse_args(&["--preview", "--shots", ""]).expect_err("an empty directory");
        let ParseError::Message(message) = error else {
            panic!("an empty --shots is a message, not a usage line");
        };
        assert!(message.contains("--shots"), "{message}");
    }

    /// The diagnostic `--preview` key mapping, as the table it is documented as: a short tap of
    /// either key is the shutter, a K1 hold at the 700 ms threshold or the two-key chord ends the
    /// run, and a press on its own decides nothing. Diagnostic preview deliberately keeps K2Hold
    /// as a no-op; product QR pages use it for Continue/Home.
    #[test]
    fn a_tap_is_the_shutter_and_k1_hold_or_the_chord_stops_the_preview() {
        let released = |key: KeyId, ms: u32| {
            Input::Edge(keys::KeyEvent {
                key,
                edge: KeyEdge::Released,
                hold_ms: Some(ms),
            })
        };
        let pressed = |key: KeyId| {
            Input::Edge(keys::KeyEvent {
                key,
                edge: KeyEdge::Pressed,
                hold_ms: None,
            })
        };

        // The measured taps: 433-447 ms on K1, 434-587 ms on K2. Both keys, both ends of the
        // range, are shots — this is the gesture an operator makes without looking.
        for (key, ms) in [
            (KeyId::K1, 433u32),
            (KeyId::K1, 447),
            (KeyId::K2, 434),
            (KeyId::K2, 587),
        ] {
            assert_eq!(
                preview_action(&released(key, ms)),
                Some(PreviewAction::Shot),
                "{} released after {ms} ms",
                key.label()
            );
        }
        // 699 ms is still a shot; 700 ms is the hold boundary. Over-threshold releases are not
        // production inputs: the hold event is reported first and owns the release.
        for key in [KeyId::K1, KeyId::K2] {
            assert_eq!(
                preview_action(&released(key, 699)),
                Some(PreviewAction::Shot),
                "{} released after 699 ms",
                key.label()
            );
            assert_eq!(
                preview_action(&released(key, 700)),
                None,
                "{} released at the hold boundary",
                key.label()
            );
        }
        // The former 1288-1717 ms "deliberate hold" range is now over the unified threshold:
        // production reports a hold before release, not a shutter press.
        for ms in [700, 1288, 1717] {
            assert_eq!(
                preview_action(&Input::K1Hold { ms }),
                Some(PreviewAction::Exit("K1 held"))
            );
            assert_eq!(preview_action(&Input::K2Hold { ms }), None);
            for key in [KeyId::K1, KeyId::K2] {
                assert_eq!(preview_action(&released(key, ms)), None);
            }
        }
        // Both keys: exit whatever their hold durations turn out to be, including a chord whose
        // presses landed in the same sample.
        for spread_ms in [0u32, 31] {
            assert_eq!(
                preview_action(&Input::Chord { spread_ms }),
                Some(PreviewAction::Exit("both keys"))
            );
        }
        // A press edge alone decides nothing: shot or exit is settled by how the press ends.
        for key in [KeyId::K1, KeyId::K2] {
            assert_eq!(
                preview_action(&pressed(key)),
                None,
                "{} pressed",
                key.label()
            );
        }
        // Preview and every product/review page share the same 700 ms hold threshold.
        assert_eq!(CANCEL_HOLD_MS, 700);
        assert_eq!(PREVIEW_SHOT_LIMIT_MS, 700);
        assert_eq!(PREVIEW_SHOT_LIMIT_MS, CANCEL_HOLD_MS);
    }
}

#[cfg(test)]
mod qr_profile_identity_tests {
    use super::qr_generated;
    use crate::qr_profile;

    #[test]
    fn qr_profile_generated_identity_matches_environment() {
        assert_eq!(qr_generated::QR_PROFILE, env!("SHLOSILO_QR_PROFILE"));
        assert_eq!(
            qr_generated::QR_PROFILE_SHA256,
            env!("SHLOSILO_QR_PROFILE_SHA256")
        );
    }

    #[test]
    fn qr_profile_root_identity_matches_generated_identity() {
        // A bare LuckyFox build defaults to cake-d2d3, while the root library
        // deliberately records an undeclared QR axis as none/absent. Declared
        // builds must match byte-for-byte; the bare default is checked separately.
        if shlosilo::limits::BUILD_QR_PROFILE == "none" {
            assert_eq!(qr_generated::QR_PROFILE, qr_profile::DEFAULT_PROFILE);
            assert_eq!(shlosilo::limits::BUILD_QR_PROFILE_SHA256, "absent");
        } else {
            assert_eq!(qr_generated::QR_PROFILE, shlosilo::limits::BUILD_QR_PROFILE);
            assert_eq!(
                qr_generated::QR_PROFILE_SHA256,
                shlosilo::limits::BUILD_QR_PROFILE_SHA256
            );
        }
    }
}

#[cfg(test)]
mod main {
    mod tests {
        use super::super::*;

        fn parse_args(args: &[&str]) -> Result<Options, ParseError> {
            crate::parse(args.iter().map(|arg| (*arg).to_owned()))
        }

        #[test]
        fn product_is_the_default_and_keeps_camera_and_flow_flags() {
            let plain = parse_args(&[]).expect("no arguments select the product loop");
            assert_eq!(plain.mode, Mode::Product);
            assert!(plain.seed.is_none());
            assert!(plain.input.is_none());
            assert_eq!(parse_args(&["--product"]).unwrap().mode, Mode::Product);

            let tuned = parse_args(&[
                "--product",
                "--device",
                "/dev/video12",
                "--sensor",
                "/dev/v4l-subdev0",
                "--width",
                "2304",
                "--height",
                "1296",
                "--decode-every",
                "6",
                "--rows",
                "9",
                "--network",
                "regtest",
                "--mfp",
                "0b1e2d3c",
                "--dwell-ms",
                "250",
            ])
            .expect("product keeps the camera and flow knobs");
            assert_eq!(tuned.device, "/dev/video12");
            assert_eq!(tuned.sensor, "/dev/v4l-subdev0");
            assert_eq!((tuned.width, tuned.height), (2304, 1296));
            assert_eq!(tuned.decode_every, 6);
            assert_eq!(tuned.rows, 9);
            assert_eq!(tuned.network, Network::BitcoinRegtest);
            assert_eq!(tuned.master_fingerprint, Some([0x0b, 0x1e, 0x2d, 0x3c]));
            assert_eq!(tuned.dwell_ms, 250);
        }

        #[test]
        fn product_dry_run_selects_its_script_and_rejects_hardware_inputs() {
            let parsed = parse_args(&["--product-dry-run", "flow.txt", "--network", "testnet"])
                .expect("a dry-run script");
            assert_eq!(parsed.mode, Mode::ProductDryRun);
            assert_eq!(parsed.product_script, Some(PathBuf::from("flow.txt")));
            assert_eq!(parsed.network, Network::BitcoinTestnet);
            assert!(parsed.seed.is_none());
            assert!(parsed.input.is_none());
            assert!(!parsed.scan);

            let seed = "11".repeat(64);
            for (arguments, rejected) in [
                (
                    vec!["--product-dry-run", "flow.txt", "--seed-hex", seed.as_str()],
                    "--seed-hex",
                ),
                (
                    vec!["--product-dry-run", "flow.txt", "--in", "request.ur"],
                    "--in",
                ),
                (vec!["--product-dry-run", "flow.txt", "--scan"], "--scan"),
            ] {
                let error = parse_args(&arguments).expect_err("dry-run input must be rejected");
                let ParseError::Usage(message) = error else {
                    panic!("{arguments:?} is a usage error: {error:?}")
                };
                assert!(message.contains("--product-dry-run"), "{message}");
                assert!(message.contains(rejected), "{message}");
            }
            assert!(parse_args(&["--product-dry-run"]).is_err());
            assert!(parse_args(&["--product", "--product-dry-run", "flow.txt"]).is_err());
            assert!(USAGE.contains("--product-dry-run SCRIPT"));
            assert!(USAGE.contains("input camera|export|wire|prev|next|select|home"));
            assert!(USAGE.contains("scan plate TEXT"));
        }

        #[test]
        fn product_rejects_a_seed_or_file_input() {
            let seed = "11".repeat(64);
            for (arguments, rejected) in [
                (vec!["--product", "--seed-hex", seed.as_str()], "--seed-hex"),
                (vec!["--product", "--in", "x.ur"], "--in"),
            ] {
                let error = parse_args(&arguments).expect_err("product input must be rejected");
                let ParseError::Usage(message) = error else {
                    panic!("{arguments:?} is a usage error: {error:?}")
                };
                assert!(message.contains("--product"), "{message}");
                assert!(message.contains(rejected), "{message}");
            }
        }

        #[test]
        fn product_result_classification_covers_every_teardown_boundary() {
            use shlosilo_flux_shell::SingleOutcome;

            let cases = [
                (
                    Ok(SingleOutcome::Signed),
                    true,
                    None,
                    true,
                    ProductDecision::FlushSigned,
                ),
                (
                    Ok(SingleOutcome::Signed),
                    true,
                    None,
                    false,
                    ProductDecision::Error,
                ),
                (
                    Ok(SingleOutcome::Exchange),
                    true,
                    Some(crate::carrier::CarouselExit::Chord),
                    false,
                    ProductDecision::ContinueScan,
                ),
                (
                    Ok(SingleOutcome::Exchange),
                    true,
                    Some(crate::carrier::CarouselExit::Next),
                    false,
                    ProductDecision::ContinueScan,
                ),
                (
                    Ok(SingleOutcome::Exchange),
                    true,
                    Some(crate::carrier::CarouselExit::Cancel),
                    false,
                    ProductDecision::Main,
                ),
                (
                    Ok(SingleOutcome::Exchange),
                    true,
                    Some(crate::carrier::CarouselExit::AnyKey),
                    false,
                    ProductDecision::Error,
                ),
                (
                    Ok(SingleOutcome::Exchange),
                    false,
                    Some(crate::carrier::CarouselExit::Chord),
                    false,
                    ProductDecision::Error,
                ),
                (
                    Ok(SingleOutcome::NoRequest),
                    false,
                    None,
                    false,
                    ProductDecision::Main,
                ),
                (
                    Err(ShellError::NoRequest),
                    false,
                    None,
                    false,
                    ProductDecision::Main,
                ),
                (
                    Err(ShellError::Cancelled),
                    false,
                    None,
                    false,
                    ProductDecision::Main,
                ),
                (
                    Err(ShellError::Refused),
                    false,
                    None,
                    false,
                    ProductDecision::Error,
                ),
                (
                    Err(ShellError::Misconfigured),
                    false,
                    None,
                    false,
                    ProductDecision::Error,
                ),
            ];
            for (result, new_emit, exit, artifact_ready, expected) in cases {
                assert_eq!(
                    classify_product_result(&result, false, new_emit, exit, artifact_ready),
                    expected,
                    "result={result:?} new_emit={new_emit} exit={exit:?}"
                );
            }
        }

        #[test]
        fn a_duplicate_staged_exchange_keeps_the_session() {
            assert_eq!(
                classify_product_result(
                    &Ok(shlosilo_flux_shell::SingleOutcome::NoRequest),
                    true,
                    false,
                    None,
                    false,
                ),
                ProductDecision::ContinueScan,
                "a duplicate exchange is not an empty transport"
            );
        }

        #[test]
        fn static_product_pages_use_exact_uppercase_labels() {
            for (wire_view, wire_line) in [
                (WireView::Indexed, "WIRE INDEXED"),
                (WireView::Keyed, "WIRE KEYED"),
            ] {
                let (lines, status) = product_page_text(ProductPage::Main, wire_view)
                    .expect("the main page is static");
                assert_eq!(lines, &["SHLOSILI", "READY", wire_line, "BOTH=WIRE"]);
                assert_eq!(status, "K1 EXPORT K2 CAMERA");
            }

            let (lines, status) = product_page_text(ProductPage::Error, WireView::Indexed)
                .expect("the error page is static");
            assert_eq!(lines, &["ERROR", "ANY KEY HOME"]);
            assert_eq!(status, "ANY=HOME");
            for wire_view in [WireView::Indexed, WireView::Keyed] {
                assert!(product_page_text(ProductPage::ExportList, wire_view).is_none());
            }
        }

        #[test]
        fn export_list_shows_all_five_formats_on_one_page() {
            let expected = [
                "EXPORT",
                "UR:CRYPTO-ACCOUNT",
                "BITCOIN XPUB (CAKE)",
                "UR:CRYPTO-HDKEY",
                "JSON: MONERO (FEATHER)",
                "JSON: MONERO (CAKE)",
            ];
            for index in 0..5 {
                let selection = export_list_page(index).expect("a listed export format");
                assert_eq!(selection.index, index);
                let page = selection.page();
                assert_eq!(page.lines, expected);
                assert_eq!(page.page, 1);
                assert_eq!(page.pages, 1);
                assert_eq!(page.status, Some("K1/K2 MOVE  BOTH OK"));
            }
        }

        #[test]
        fn export_list_page_composes_the_shared_list_for_every_selection() {
            let expected = [
                "EXPORT",
                "UR:CRYPTO-ACCOUNT",
                "BITCOIN XPUB (CAKE)",
                "UR:CRYPTO-HDKEY",
                "JSON: MONERO (FEATHER)",
                "JSON: MONERO (CAKE)",
            ];
            for index in 0..5 {
                let selection = export_list_page(index).expect("a listed export format");
                assert_eq!(selection.lines, expected);
                assert_eq!(selection.index, index);
                let composed = layout::compose(&selection.page());
                assert!(composed.overflow.is_none(), "{composed:?}");
                let rendered = composed
                    .rows
                    .iter()
                    .map(|row| row.text)
                    .collect::<Vec<_>>()
                    .join(" ");
                assert_eq!(rendered, expected.join(" "));
                assert!(composed.footer[0].starts_with("K1/K2 MOVE  BOTH"));
                assert!(composed.footer[0].ends_with("1/1"));
                assert_eq!(composed.footer[1], "HOLD K1 HOME");
            }
            assert!(export_list_page(5).is_none());
        }

        #[test]
        fn export_selection_reports_a_redraw_only_when_the_clamped_index_changes() {
            let mut state = ProductUiState::new();
            state.export_with_session();
            let last = shlosilo::business::export_format::format_count() - 1;

            assert!(!move_export_selection(&mut state, ProductInput::Prev));
            assert_eq!(state.export_index, 0);
            assert!(move_export_selection(&mut state, ProductInput::Next));
            assert_eq!(state.export_index, 1);
            assert!(move_export_selection(&mut state, ProductInput::Prev));
            assert_eq!(state.export_index, 0);

            state.export_index = last;
            assert!(!move_export_selection(&mut state, ProductInput::Next));
            assert_eq!(state.export_index, last);
            assert!(move_export_selection(&mut state, ProductInput::Prev));
            assert_eq!(state.export_index, last - 1);

            assert!(!move_export_selection(&mut state, ProductInput::Select));
            assert!(!move_export_selection(&mut state, ProductInput::Home));
        }
    }
}
