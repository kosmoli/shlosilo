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
//! # Two platforms, one flow
//!
//! [`Platform::Board`] paints the glass and reads the two keys. [`Platform::Dump`] prints the
//! rows the glass would get — same [`crate::layout::compose`], no panel, no keys — and pages
//! forward until the last page, so a review can be compared against another carrier on the
//! same fixture with no hardware in the loop. The dump is not a second renderer: it is the
//! same rows, written to stdout instead of painted.
//!
//! # What is deliberately absent (M2)
//!
//! QR framing: [`Carrier::emit`] says what arrived (type, length, digest) and paints a
//! two-line "signed" page. The camera transport, UR text output, fountain frames and module
//! blitting are M3's, and persistence / entropy / settings are still deferred seams.

use std::io::{self, Write};

use shlosilo_flux_shell::{Action, Carrier, OutPiece, Page, Request};

use crate::keys::{Input, KeyEdge, Keys};
use crate::layout::{self, Composed, BODY_COLS, BODY_SCALE};
use crate::panel::{clip_chars, Panel, TEXT_MARGIN};
use crate::request::RequestSource;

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
        }
    }

    /// What was emitted, if anything (`None` = the flow ended without signing).
    pub fn emitted(&self) -> Option<&Emitted> {
        self.emitted.as_ref()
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

    /// The 2x "signed" page: the artifact type and length, two ASCII lines.
    fn signed_page(out: &OutPiece<'_>) -> (String, String) {
        let title = String::from("SIGNED");
        let detail = format!("{} {}B", out.type_name, out.bytes.len());
        (title, detail)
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
    fn action(&mut self) -> Action {
        let last_page = self.last_page;
        let Platform::Board { keys, .. } = &mut self.platform else {
            return match last_page {
                Some((page, pages)) if page < pages => Action::Next,
                _ => Action::Cancel,
            };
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

    /// Take the artifact: say what arrived, and put a signed page on the glass.
    ///
    /// The line on stdout is the checkable receipt (`type`, byte count, first 16 hex of the
    /// payload digest) and the page is the operator's half. Framing the artifact — UR text,
    /// fountain frames, modules at one pixel each — is M3's: nothing here produces a QR.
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
        println!(
            "emit: {} {} bytes sha256={hex}",
            out.type_name,
            out.bytes.len()
        );
        self.emitted = Some(Emitted {
            type_name: out.type_name.to_owned(),
            bytes: out.bytes.len(),
        });

        if let Platform::Board { panel, .. } = &mut self.platform {
            let (title, detail) = Self::signed_page(out);
            let detail = clip_chars(&detail, BODY_COLS);
            let rows = [title.as_str(), detail];
            panel.clear();
            panel.draw_block_centred(&rows, BODY_SCALE);
            if let Some(edge) = panel.edge_touch() {
                eprintln!("panel: signed page lit the panel's {edge}");
            } else if let Err(error) = panel.show() {
                eprintln!("panel: {error}");
            }
        }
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
        let widest = "x".repeat(BODY_COLS);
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
    fn the_signed_page_is_two_short_ascii_lines() {
        let carrier = detached();
        let bytes = [0u8; 33];
        let out = OutPiece {
            type_name: "crypto-psbt",
            bytes: &bytes,
        };
        let (title, detail) = LuckyFoxCarrier::signed_page(&out);
        assert_eq!(title, "SIGNED");
        assert_eq!(detail, "crypto-psbt 33B");
        // Both rows fit one 1x row with the type name forms actually replies with.
        assert!(title.chars().count() <= BODY_COLS);
        assert!(detail.chars().count() <= BODY_COLS);
        assert!(title.is_ascii() && detail.is_ascii());
        // Nothing was painted by composing them, and the carrier has emitted nothing yet.
        assert!(carrier.emitted().is_none());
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
