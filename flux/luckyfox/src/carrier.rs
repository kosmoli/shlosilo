//! [`LuckyFoxCarrier`]: this board's own I/O behind the shell's four-call seam.
//!
//! `shlosilo_flux_shell::Carrier` is the whole contract — pixels out, keys in, transport in,
//! artifact out — and this file is the only place the two meet. What is *not* here is the
//! point of the seam: no review text is chosen, no page is broken, no request is parsed, no
//! artifact is framed. Those are forms' and the shell's (`flux/shell/src/surface.rs`).
//!
//! # What this carrier owns
//!
//! * **Pixels.** Title row at 2x, body rows at 1x, `n/m` in the bottom row, the status slot
//!   on the bottom row's left. The geometry is this carrier's because the glass is: 128x128
//!   at a 6x8 cell holds one 12-px-tall title row and twelve 8-px body rows
//!   ([`ROWS_PER_PAGE`]).
//! * **Keys.** K1 = Prev, K2 = Next, both within 80 ms = Confirm, K1 held 800 ms = Cancel
//!   (see [`Carrier::action`]).
//! * **Its own memory**, once the flow is wired (M2/M3): this carrier will hand forms the
//!   workspace spans, not the shell.
//!
//! # What is deliberately absent (M1)
//!
//! [`Carrier::next_request`] answers `None` — the camera and the UR transport are M2's, and
//! a carrier that invented a request would be signing a payload nobody scanned.
//! [`Carrier::emit`] prints what it was given — QR framing (UR text, fountain frames, one
//! bit per module at 1:1, no scaling) is M3's.

use std::io;

use shlosilo_flux_shell::{Action, Carrier, OutPiece, Page, Request};

use crate::keys::{Input, KeyEdge, Keys};
use crate::panel::{
    chars_fit, clip_chars, text_width, Panel, CELL_H, CELL_W, HEIGHT, TEXT_MARGIN, WIDTH,
};

/// Scale of the title row (the page's first line).
const TITLE_SCALE: usize = 2;
/// Scale of every other row.
const BODY_SCALE: usize = 1;
/// Blank pixels between the title row and the body rows.
const TITLE_GAP: i32 = 4;
/// Pixel row the body may not reach past: the bottom line's top edge.
const BODY_BOTTOM: i32 = HEIGHT as i32 - CELL_H - TEXT_MARGIN;
/// Body rows that fit between the title and the bottom line.
const BODY_ROWS: usize = (BODY_BOTTOM - (TEXT_MARGIN + CELL_H * TITLE_SCALE as i32 + TITLE_GAP))
    as usize
    / CELL_H as usize;
/// The pixel row the status slot and the page indicator share.
const BOTTOM_LINE: i32 = BODY_BOTTOM;

/// Rows one review page may hold on this screen: the title row plus [`BODY_ROWS`] body rows.
///
/// The platform's layout number for `ShellConfig::rows_per_page`: forms decides where a
/// *semantic* break may fall, this constant decides how many rows fit, and the shell joins
/// the two. Reporting 1 would waste the panel; reporting more would push rows off the glass.
pub const ROWS_PER_PAGE: usize = 1 + BODY_ROWS;

/// Pixels a page may use, i.e. the width between the two margins.
const fn usable_width() -> i32 {
    WIDTH as i32 - 2 * TEXT_MARGIN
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

/// This board as a shell carrier.
pub struct LuckyFoxCarrier {
    panel: Panel,
    keys: Keys,
}

impl LuckyFoxCarrier {
    /// Wrap an already-open panel and key reader.
    ///
    /// Taking them as arguments instead of opening them here keeps bring-up separable: the
    /// `--panel-test` path can fail on the panel while `--keys` still works on the keys, and
    /// each failure names its own device.
    pub fn new(panel: Panel, keys: Keys) -> LuckyFoxCarrier {
        LuckyFoxCarrier { panel, keys }
    }

    /// Draw one review page.
    ///
    /// Layout, top to bottom: the first line at 2x (the review's heading), the remaining
    /// lines at 1x in order, then one bottom row carrying `n/m` on the right and
    /// [`Page::status`] on the left. Nothing is wrapped: a line too wide for the glass is
    /// clipped by character (wrapping is a second paginator, and pagination is the shell's),
    /// and the clip is verified against the outer ring rather than trusted.
    ///
    /// Composition and transport are split so the geometry is testable on a host
    /// ([`LuckyFoxCarrier::compose`] needs no bus).
    fn render(&mut self, page: &Page<'_>) -> Result<(), RenderError> {
        self.compose(page)?;
        self.panel.show()?;
        Ok(())
    }

    /// Draw the page into the frame buffer and verify the outer ring stayed dark.
    fn compose(&mut self, page: &Page<'_>) -> Result<(), RenderError> {
        self.panel.clear();

        let (title, body) = match page.lines.split_first() {
            Some((title, body)) => (Some(*title), body),
            None => (None, &[][..]),
        };

        let mut y = TEXT_MARGIN;
        if let Some(title) = title {
            let text = clip_chars(title, chars_fit(usable_width(), TITLE_SCALE));
            self.panel.draw_text(TEXT_MARGIN, y, text, TITLE_SCALE);
            y += CELL_H * TITLE_SCALE as i32 + TITLE_GAP;
        }

        // Body rows, clipped in place (no allocation: a page is at most BODY_ROWS long).
        let mut clipped: [&str; BODY_ROWS] = [""; BODY_ROWS];
        let mut rows = 0usize;
        for line in body {
            if rows == BODY_ROWS {
                // The shell paginated for ROWS_PER_PAGE; anything beyond it is not this
                // page's to draw, and drawing it would run into the bottom line.
                break;
            }
            clipped[rows] = clip_chars(line, chars_fit(usable_width(), BODY_SCALE));
            rows += 1;
        }
        // The body is the block that can overflow horizontally, so it goes through the
        // panel's own checked entry point.
        self.panel
            .draw_text_page(TEXT_MARGIN, y, &clipped[..rows], BODY_SCALE)
            .map_err(RenderError::Edge)?;

        // Bottom row: page indicator right-aligned, status left-aligned (never overlapping).
        let indicator = format!("{}/{}", page.page, page.pages);
        let indicator_width = text_width(&indicator, BODY_SCALE);
        self.panel.draw_text(
            WIDTH as i32 - TEXT_MARGIN - indicator_width,
            BOTTOM_LINE,
            &indicator,
            BODY_SCALE,
        );
        if let Some(status) = page.status {
            let room = usable_width() - indicator_width - CELL_W;
            let text = clip_chars(status, chars_fit(room, BODY_SCALE));
            self.panel
                .draw_text(TEXT_MARGIN, BOTTOM_LINE, text, BODY_SCALE);
        }

        // Whatever is still on the ring came from the title, the indicator or the status:
        // one check for the composed page, not four.
        if let Some(edge) = self.panel.edge_touch() {
            return Err(RenderError::Edge(edge));
        }
        Ok(())
    }
}

impl Carrier for LuckyFoxCarrier {
    /// `None`: there is no transport on this board yet.
    ///
    /// Reading a request off the SC3336 camera (`/dev/video11`, MIPI) and feeding the UR
    /// fountain decoder is M2's job, together with the workspace spans that decode borrows.
    /// Until that exists this answers `None`, which the shell reads as "nothing to review"
    /// — the honest answer. Faking a [`Request`] here would mean the flow reviews and signs
    /// bytes that never came from a QR code.
    fn next_request(&mut self) -> Option<Request<'_>> {
        None
    }

    fn draw(&mut self, page: &Page<'_>) {
        if let Err(error) = self.render(page) {
            // One ASCII line on stderr: what failed, and (for a layout overflow) which edge
            // proved it. The screen is then given a plain failure line — a page that
            // overflowed the glass or a bus that refused the frame is not something the
            // operator may mistake for a review.
            let (report, screen) = match &error {
                RenderError::Edge(edge) => (
                    format!("panel: text page lit the panel's {edge} (outer ring must stay dark)"),
                    "page too wide",
                ),
                RenderError::Io(error) => (format!("panel: {error}"), "panel error"),
            };
            eprintln!("{report}");
            self.panel.clear();
            self.panel.draw_block_centred(&[screen], BODY_SCALE);
            if let Err(error) = self.panel.show() {
                eprintln!("panel: {error}");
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
    /// This blocks while it waits: an operator may look at a page for a minute. A key
    /// device that *fails* is the case the seam's "make progress" rule is about, so a read
    /// error answers [`Action::Cancel`] rather than waiting forever.
    fn action(&mut self) -> Action {
        loop {
            match self.keys.next() {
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

    /// Take the artifact and say what arrived.
    ///
    /// M1 stops here on purpose: the bytes are counted and named on stdout, and *framing*
    /// them (UR text, fountain frames, modules at 1 pixel each with no scaling, a carousel)
    /// is M3's job. Printing the count is what makes the seam checkable on the board: a
    /// carrier that reaches this call has run the whole flow.
    fn emit(&mut self, out: &OutPiece<'_>) {
        println!(
            "emit ur:{} {} bytes (QR framing is M3)",
            out.type_name,
            out.bytes.len()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::Keys;

    /// A carrier whose screen is a frame buffer: `compose` needs no bus, so the page
    /// geometry — the one thing that could silently overflow the glass — is testable here.
    fn detached() -> LuckyFoxCarrier {
        LuckyFoxCarrier {
            panel: Panel::detached(),
            keys: Keys::detached(),
        }
    }

    #[test]
    fn the_layout_numbers_add_up_to_the_glass() {
        // Title: 1 row at 2x. Body: BODY_ROWS rows at 1x. Bottom: one row at 1x. All of it
        // inside the two margins, so row 127 stays dark.
        let title_bottom = TEXT_MARGIN + CELL_H * TITLE_SCALE as i32;
        let body_top = title_bottom + TITLE_GAP;
        assert_eq!(body_top, 22);
        assert_eq!(BODY_BOTTOM, 118);
        assert_eq!(BODY_ROWS, 12);
        assert_eq!(ROWS_PER_PAGE, 13);
        assert!(body_top + BODY_ROWS as i32 * CELL_H <= BODY_BOTTOM);
        assert!(BOTTOM_LINE + CELL_H < HEIGHT as i32);
        // A one-digit page count must fit beside an indicator, or the status slot is empty.
        assert!(usable_width() > CELL_W * 3);
    }

    #[test]
    fn a_full_page_keeps_the_outer_ring_dark() {
        let mut carrier = detached();
        // A whole page: one 2x title plus twelve 1x rows, each at the longest width that
        // fits, plus a status as wide as the slot allows. Declared before `lines` so every
        // borrowed row shares one lifetime.
        let widest = "x".repeat(chars_fit(usable_width(), BODY_SCALE));
        let overlong = "y".repeat(200);
        let status = "s".repeat(40);
        let owned = vec![widest; ROWS_PER_PAGE];
        let mut lines: Vec<&str> = owned.iter().map(String::as_str).collect();

        let page = Page {
            lines: &lines,
            page: 12,
            pages: 34,
            status: Some(&status),
        };
        carrier.compose(&page).expect("a full page fits");

        // A row longer than the glass is clipped, not refused: the shell breaks rows, not
        // characters, so one long value must not deny the whole page.
        lines[3] = &overlong;
        let page = Page {
            lines: &lines,
            page: 12,
            pages: 34,
            status: Some(&status),
        };
        carrier.compose(&page).expect("a clipped row still fits");

        // The status slot never collides with the indicator, even when both are at their
        // widest, and a page with a single line is legal.
        let page = Page {
            lines: &lines[..1],
            page: 9,
            pages: 10,
            status: Some("status text that is far too long for one row"),
        };
        carrier.compose(&page).expect("a clipped status fits");
    }
}
