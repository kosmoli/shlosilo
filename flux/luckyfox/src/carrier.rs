//! [`LuckyFoxCarrier`]: this board's own I/O behind the shell's four-call seam.
//!
//! `shlosilo_flux_shell::Carrier` is the whole contract — pixels out, keys in, transport in,
//! artifact out — and this file is the only place the two meet. What is *not* here is the
//! point of the seam: no review text is chosen, no page is broken, no request is parsed, no
//! artifact is framed. Those are forms' and the shell's (`flux/shell/src/surface.rs`).
//!
//! # What this carrier owns
//!
//! * **Pixels.** The rows of a page are produced by [`crate::layout`] and painted here; the
//!   geometry (a 2x title row, 1x body rows, `n/m` on the footer row) is this carrier's
//!   because the glass is.
//! * **Keys.** K1 = Prev, K2 = Next, both within 80 ms = Confirm, K1 held 800 ms = Cancel
//!   (see [`Carrier::action`]).
//! * **Transport.** [`crate::request::RequestSource`]: a file of `ur:` frames until the
//!   camera lands in M3, decoded with forms' zero-heap fountain decoder over pools this
//!   carrier allocates once.
//! * **Its own memory.** The six spans the shell borrows are [`crate::memory::ShellMemory`],
//!   owned next to the carrier (the borrow rule of `run_once` is why it cannot be *inside*
//!   it).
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
//! frame set, each frame becomes a QR at 1 px/module (positive polarity, lit quiet zone) and
//! goes on the glass for `dwell_ms`, the set repeated `cycles` times (0 = until a key is
//! pressed). One line per frame says exactly what went to the glass, **including the QR
//! version and module count the frame landed on**: legibility on this panel is not monotonic
//! in version (measured: v20 reads, v22 does not, v24/v25 read again), so that number must be
//! in the log rather than hidden behind "a QR was drawn".

use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};

use shlosilo_flux_shell::{Action, Carrier, OutPiece, Page, Request};

use crate::carousel::Carousel;
use crate::keys::{Input, KeyEdge, Keys};
use crate::layout::{self, Composed, BODY_SCALE};
use crate::panel::{Panel, TEXT_MARGIN};
use crate::request::RequestSource;

/// How the panel carousel runs.
///
/// The two numbers are the operator's, not the protocol's: `--dwell-ms` is how long one frame
/// stays on the glass (a phone camera needs a moment to lock on, and a frame that changes
/// faster than the camera's frame time is a frame nobody scans), and `--cycles` is how many
/// times the set is repeated (0 = until a key is pressed, for an operator who wants to scan at
/// their own pace).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Playback {
    /// Milliseconds each frame stays on the glass.
    pub dwell_ms: u64,
    /// Repeats of the whole frame set; 0 = until a key is pressed.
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

/// Default dwell per frame: 120 ms.
pub const DEFAULT_DWELL_MS: u64 = 120;
/// Default number of passes over the frame set.
pub const DEFAULT_CYCLES: usize = 3;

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
}

/// Why a page could not be shown.
#[derive(Debug)]
enum RenderError {
    /// The composed page lit the outer pixel ring; the payload is the edge's name.
    Edge(&'static str),
    /// The panel or its bus refused something.
    Io(io::Error),
}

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
}

/// This board (or its headless stand-in) as a shell carrier.
pub struct LuckyFoxCarrier {
    platform: Platform,
    source: RequestSource,
    /// The page last drawn, for [`Platform::Dump`]'s scripted paging.
    last_page: Option<(usize, usize)>,
    emitted: Option<Emitted>,
    /// Frames the carousel put on the glass (or printed), `None` when it did not run.
    frames: Option<usize>,
    /// How the panel carousel runs (`--dwell-ms` / `--cycles`).
    playback: Playback,
}

impl LuckyFoxCarrier {
    /// Wire the board's panel, its keys and a request transport together.
    pub fn new(panel: Panel, keys: Keys, source: RequestSource) -> LuckyFoxCarrier {
        LuckyFoxCarrier {
            platform: Platform::Board {
                panel: Box::new(panel),
                keys,
            },
            source,
            last_page: None,
            emitted: None,
            frames: None,
            playback: Playback::default(),
        }
    }

    /// A carrier with no hardware behind it: pages are printed, actions page forward.
    ///
    /// Used by `--dump-pages`, which must run on a host with no `/dev/spidev0.0` and no
    /// exportable pin, and which never confirms (so nothing is ever signed).
    pub fn dump(rows_per_page: usize, source: RequestSource) -> LuckyFoxCarrier {
        LuckyFoxCarrier {
            platform: Platform::Dump { rows_per_page },
            source,
            last_page: None,
            emitted: None,
            frames: None,
            playback: Playback::default(),
        }
    }

    /// A carrier with no hardware and no pages: it signs and prints the artifact's UR frames.
    ///
    /// Used by `--dump-frames`. No panel is opened and no key device is read, which is what
    /// lets a host run this and diff the frame stream against `flux/desktop`'s `--out`.
    pub fn dump_frames(source: RequestSource) -> LuckyFoxCarrier {
        LuckyFoxCarrier {
            platform: Platform::DumpFrames,
            source,
            last_page: None,
            emitted: None,
            frames: None,
            playback: Playback::default(),
        }
    }

    /// Set how the panel carousel runs (`--dwell-ms`, `--cycles`).
    pub fn with_playback(mut self, playback: Playback) -> LuckyFoxCarrier {
        self.playback = playback;
        self
    }

    /// What was emitted, if anything (`None` = the flow ended without signing).
    pub fn emitted(&self) -> Option<&Emitted> {
        self.emitted.as_ref()
    }

    /// Frames that reached the glass (or the dump), if the carousel ran.
    pub fn frames(&self) -> Option<usize> {
        self.frames
    }

    /// Bytes the UR decode pools hold (the memory a device build would put in statics).
    ///
    /// On the run line next to the shell's workspace total, because a carrier has to be able
    /// to say what its run costs — the two numbers together are the M2 memory story.
    pub fn request_pool_bytes(&self) -> usize {
        self.source.pool_bytes()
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
            panel.draw_text(TEXT_MARGIN, y, row.text, row.scale);
        }
        panel.draw_text(
            TEXT_MARGIN,
            layout::FOOTER_TOP,
            &composed.footer,
            BODY_SCALE,
        );
        panel
            .edge_touch()
            .map_or(Ok(()), |edge| Err(RenderError::Edge(edge)))
    }

    /// Print a composed page exactly as the glass would show it.
    ///
    /// The format is the one `--dump-pages` documents: a header naming the page and the
    /// pagination that produced it, then one `NNN|`-prefixed line per wrapped row in draw
    /// order, then the footer row as `FOOT|`. Nothing here reformats text — the strings are
    /// the strings [`crate::layout`] handed the panel.
    fn print(rows_per_page: usize, composed: &Composed<'_>, page: &Page<'_>) -> io::Result<()> {
        let stdout = io::stdout();
        let mut out = stdout.lock();
        writeln!(
            out,
            "PAGE {}/{} (rows={rows_per_page})",
            page.page, page.pages
        )?;
        for (index, row) in composed.rows.iter().enumerate() {
            writeln!(out, "{index:03}|{}", row.text)?;
        }
        writeln!(out, "FOOT|{}", composed.footer)?;
        writeln!(out)?;
        out.flush()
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
    fn print_frames(out: &OutPiece<'_>) -> Option<usize> {
        let mut carousel = match Carousel::new(out.type_name, out.bytes) {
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

    /// Run the frame set on the glass: each frame drawn for `playback.dwell_ms`, the set
    /// repeated `playback.cycles` times (0 = until a key is pressed), one log line per frame.
    ///
    /// Every line names the frame and the numbers of the symbol that was actually drawn
    /// (`version=`, `modules=`, `px=`) -- a version that reads badly through a phone camera is
    /// then visible in the log instead of being a mystery on the glass. Returns the frame
    /// count once the whole set has been shown, `None` if any frame failed.
    fn run_carousel(
        panel: &mut Panel,
        keys: &mut Keys,
        out: &OutPiece<'_>,
        playback: Playback,
    ) -> Option<usize> {
        let mut carousel = match Carousel::new(out.type_name, out.bytes) {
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
                // `--cycles 0` ends on a key press, so only that run watches the keys while
                // the frame is up; a fixed run spends the dwell in one sleep.
                let watch = match playback.cycles {
                    0 => Some(&mut *keys),
                    _ => None,
                };
                if Self::dwell(playback.dwell_ms, watch) {
                    return Some(frames);
                }
            }
            passes += 1;
            if playback.cycles != 0 && passes >= playback.cycles {
                return Some(frames);
            }
        }
    }

    /// Spend one frame's dwell on the glass.
    ///
    /// With `watch` the wait is sampled every 10 ms and `true` means the operator pressed a
    /// key (the `--cycles 0` stop condition); a key device that fails also stops the run,
    /// because a carousel nobody can stop is worse than a carousel that stopped early.
    fn dwell(dwell_ms: u64, watch: Option<&mut Keys>) -> bool {
        let Some(keys) = watch else {
            thread::sleep(Duration::from_millis(dwell_ms));
            return false;
        };
        let deadline = Instant::now() + Duration::from_millis(dwell_ms);
        while Instant::now() < deadline {
            if let Err(error) = keys.sample() {
                eprintln!("keys: {error}");
                return true;
            }
            let state = keys.state();
            if state.k1_down || state.k2_down {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
        false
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
}

/// One ASCII line on stderr when a page needed more rows than the glass holds.
///
/// The only permitted degradation: the rows that do not fit are not drawn, and this says so
/// by page name and by number instead of letting the page look complete.
fn report_overflow(composed: &Composed<'_>) {
    if let Some(overflow) = &composed.overflow {
        eprintln!("{}", layout::overflow_message(overflow));
    }
}

impl Carrier for LuckyFoxCarrier {
    /// Hand the shell the request this carrier's transport staged.
    ///
    /// # One request per run
    ///
    /// The first call reads `--in`, decodes it with forms' fountain decoder over this
    /// carrier's pools, and lends the shell the two fields. The second call answers `None`: a
    /// run of this shell signs exactly one request, and a transport that kept handing the same
    /// bytes back would let a future loop review and sign one request twice. `None` is also
    /// what a mode with no transport (and a file that does not decode) answers — the shell
    /// reads it as "nothing to review", which is the honest outcome.
    fn next_request(&mut self) -> Option<Request<'_>> {
        let (type_name, payload) = self.source.take()?;
        Some(Request { type_name, payload })
    }

    fn draw(&mut self, page: &Page<'_>) {
        // Wrapping first: the guard below must see the rows this page actually needs, not the
        // lines the shell paginated.
        let composed = layout::compose(page);
        report_overflow(&composed);
        self.last_page = Some((page.page, page.pages));

        match &mut self.platform {
            Platform::Dump { rows_per_page } => {
                if let Err(error) = Self::print(*rows_per_page, &composed, page) {
                    eprintln!("dump: {error}");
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
                    let (report, screen) = match &error {
                        RenderError::Edge(edge) => (
                            format!(
                                "panel: text page lit the panel's {edge} (outer ring must stay dark)"
                            ),
                            "page too wide",
                        ),
                        RenderError::Io(error) => (format!("panel: {error}"), "panel error"),
                    };
                    eprintln!("{report}");
                    panel.clear();
                    panel.draw_block_centred(&[screen], BODY_SCALE);
                    if let Err(error) = panel.show() {
                        eprintln!("panel: {error}");
                    }
                }
            }
        }
    }

    /// Read the next semantic action.
    ///
    /// | operator gesture | action |
    /// |---|---|
    /// | K1 down and up (tap) | [`Action::Prev`] |
    /// | K2 down and up (tap) | [`Action::Next`] |
    /// | both keys down within 80 ms | [`Action::Confirm`] |
    /// | K1 held for 800 ms | [`Action::Cancel`] |
    ///
    /// K1 is the back/abort key and K2 the forward/confirm key; the chord exists because
    /// confirming is the one action that must not be reachable by a single stray press, and
    /// a deliberate two-finger press was measured to land within 31 ms.
    ///
    /// A press edge carries no action on its own (it is reported so a diagnostic page can
    /// see it), and a press already owned by a chord or a cancel hold reports no release —
    /// one gesture must never produce two actions.
    ///
    /// This blocks while it waits: an operator may look at a page for a minute. A key device
    /// that *fails* is the case the seam's "make progress" rule is about, so a read error
    /// answers [`Action::Cancel`] rather than waiting forever.
    ///
    /// [`Platform::Dump`] has no operator: it turns the page until the last one and then
    /// answers [`Action::Cancel`], so `--dump-pages` prints every page and signs nothing.
    /// [`Platform::DumpFrames`] turns the pages the same way and then answers
    /// [`Action::Confirm`]: its subject is the artifact, so it must reach the signature.
    fn action(&mut self) -> Action {
        let last_page = self.last_page;
        let keys = match &mut self.platform {
            Platform::Board { keys, .. } => keys,
            Platform::Dump { .. } => return Self::scripted(last_page, Action::Cancel),
            Platform::DumpFrames => return Self::scripted(last_page, Action::Confirm),
        };
        loop {
            match keys.next() {
                Ok(Input::Chord { .. }) => return Action::Confirm,
                Ok(Input::K1Hold { .. }) => return Action::Cancel,
                Ok(Input::Edge(event)) => match (event.key, event.edge) {
                    (crate::keys::KeyId::K1, KeyEdge::Released) => return Action::Prev,
                    (crate::keys::KeyId::K2, KeyEdge::Released) => return Action::Next,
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

    /// Take the artifact: say what arrived, then put it on the glass as a QR carousel.
    ///
    /// The first line is the checkable receipt (`type`, byte count, first 16 hex of the
    /// payload digest). It goes to stdout, except in [`Platform::DumpFrames`] where stdout is
    /// the frame stream that gets diffed and the receipt therefore goes to stderr.
    ///
    /// Then the artifact leaves as what a wallet can actually scan:
    ///
    /// * [`Platform::Board`] runs [`crate::carousel::Carousel`] on the panel -- every frame
    ///   drawn for `dwell_ms`, the set repeated `cycles` times (0 = until a key is pressed),
    ///   one log line per frame. The last frame stays on the glass, so what the operator is
    ///   left looking at is the artifact itself.
    /// * [`Platform::DumpFrames`] prints the frame texts, one per line, then `frames: N`.
    /// * [`Platform::Dump`] has no panel to run anything on, and `--dump-pages` stops before
    ///   signing, so this cannot be reached by construction; it says so instead of inventing
    ///   a carousel.
    fn emit(&mut self, out: &OutPiece<'_>) {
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
        self.emitted = Some(Emitted {
            type_name: out.type_name.to_owned(),
            bytes: out.bytes.len(),
        });

        let playback = self.playback;
        let frames = match &mut self.platform {
            Platform::Dump { .. } => {
                eprintln!("emit: no panel here (--dump-pages never signs, so this is a bug)");
                None
            }
            Platform::DumpFrames => Self::print_frames(out),
            Platform::Board { panel, keys } => Self::run_carousel(panel, keys, out, playback),
        };
        self.frames = frames;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keys;

    /// A carrier whose screen is a frame buffer and whose transport is empty: the page
    /// geometry — the one thing that could silently overflow the glass — is testable here
    /// without a bus, a camera or a request.
    fn detached() -> LuckyFoxCarrier {
        LuckyFoxCarrier::new(Panel::detached(), Keys::detached(), RequestSource::none())
    }

    #[test]
    fn a_full_page_keeps_the_outer_ring_dark() {
        let mut carrier = detached();
        let widest = "x".repeat(layout::BODY_COLS);
        let owned = vec![widest; layout::ROWS_MAX];
        let lines: Vec<&str> = owned.iter().map(String::as_str).collect();
        let page = Page {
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
            lines: &lines,
            page: 1,
            pages: 3,
            status: None,
        };
        let last = Page {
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
            lines: &lines,
            page: 3,
            pages: 3,
            status: None,
        };
        carrier.draw(&last);
        assert_eq!(carrier.action(), Action::Cancel);
    }
}
