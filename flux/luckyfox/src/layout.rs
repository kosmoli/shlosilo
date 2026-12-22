//! Where the rows go on a 128x128 glass, and how one long review line becomes rows.
//!
//! Pure text geometry: no bus, no keys, no pixels — [`compose`] turns a shell [`Page`] into
//! the exact sequence of rows this carrier paints, which is why `--dump-pages` and the
//! panel can never disagree: both call this module, one draws the rows and the other prints
//! them.
//!
//! # The vertical budget
//!
//! ```text
//! row   2      optional title slot, 2x (16 px)               TITLE_TOP
//! row  22      1x row slots begin                            BODY_TOP
//! ...          11 total wrapped row slots; 10 after a title  ROWS_MAX
//! row 110      footer row 1: status and `n/m`                FOOTER_TOP
//! row 118      footer row 2: home hint                       FOOTER2_TOP
//! row 126      last lit pixel row; row 127 stays dark (the ring invariant)
//! ```
//!
//! `ROWS_MAX` counts the optional 2x title as one of the 11 total wrapped row slots. Without
//! a title all 11 slots are 1x rows; with a title at most 10 further 1x rows fit.
//!
//! `--rows` is the shell's `rows_per_page`, i.e. how many *review lines* one page holds.
//! Wrapping multiplies rows, so a page can need more rows than the 11 slots above; [`compose`]
//! reports that as [`Composed::overflow`] instead of silently clipping, and the caller
//! prints one stderr line naming the page.
//!
//! # The wrapping rule
//!
//! A review line may be up to a few hundred characters; one 1x row holds [`BODY_COLS`] = 21.
//! Lines break **between words**: a word that does not fit moves whole to the next row, and
//! the separator space at the break point is consumed. Only a word wider than a whole row (a
//! 42-character `bc1q…` address) is hard-split. No truncation, no filtering: the rows, with
//! their break-point spaces removed, are the line's characters in order. Continuation rows are
//! left-aligned with no indent, because an indent would spend characters the operator needs.

use shlosilo_flux_shell::Page;

use crate::panel::{clip_chars, row_cols, CELL_H, HEIGHT, TEXT_MARGIN};

/// Scale of a page's first row: the title, 16 px tall.
pub const TITLE_SCALE: usize = 2;
/// Scale of every other row: 8 px tall.
pub const BODY_SCALE: usize = 1;
/// Blank pixels between the title row and the first body row.
pub const TITLE_GAP: i32 = 4;
/// Pixel row the title starts at.
pub const TITLE_TOP: i32 = TEXT_MARGIN;
/// Pixel row the first body row starts at.
pub const BODY_TOP: i32 = TITLE_TOP + CELL_H * TITLE_SCALE as i32 + TITLE_GAP;
/// Pixel row of the lower footer row.
pub const FOOTER2_TOP: i32 = HEIGHT as i32 - CELL_H - TEXT_MARGIN;
/// Pixel row of the upper footer row (the contextual status and `n/m` row).
pub const FOOTER_TOP: i32 = FOOTER2_TOP - CELL_H;
/// Total wrapped row slots the glass holds above the two footer rows.
///
/// The optional 2x title consumes one slot, leaving at most ten 1x rows after it. This is
/// the number a page-overflow report is measured against, and the ceiling `--rows` is
/// checked against (a page asks for at most one row per review line, and a line wraps to at
/// least one row, so more lines than this could not be shown at all).
pub const ROWS_MAX: usize = ((FOOTER_TOP - BODY_TOP) / CELL_H) as usize;
/// Wrapped 1x body rows available after one repeated 2x Unified title.
pub const REVIEW_BODY_ROWS: usize = ROWS_MAX - 1;
/// Review lines one page holds when `--rows` says nothing.
pub const DEFAULT_ROWS: usize = 6;
/// Characters one 1x row holds: 21.
pub const BODY_COLS: usize = row_cols(BODY_SCALE);
/// Characters the 2x title row holds: 10.
pub const TITLE_COLS: usize = row_cols(TITLE_SCALE);

/// One row as it will be painted: its text and the scale it is drawn at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row<'a> {
    /// Exactly the characters that row shows — never a truncated line.
    pub text: &'a str,
    /// [`TITLE_SCALE`] for the title row, [`BODY_SCALE`] for everything else.
    pub scale: usize,
    /// Whether the carrier should paint this wrapped row as the current selection.
    pub selected: bool,
}

/// A page that needed more rows than the glass holds.
///
/// Reported, never silently clipped: the caller prints one line naming the page and this
/// struct's numbers, and draws the rows that fit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overflow {
    /// 1-based page index.
    pub page: usize,
    /// Total pages the shell paginated.
    pub pages: usize,
    /// Wrapped rows this page actually needs.
    pub wrapped: usize,
    /// Wrapped rows the glass holds ([`ROWS_MAX`]).
    pub capacity: usize,
}

/// A page as the glass will show it.
///
/// Field order is draw order: `rows` top to bottom, then `footer[0]` and `footer[1]` on
/// their own rows.
#[derive(Debug)]
pub struct Composed<'a> {
    /// Wrapped rows in draw order; empty when the page overflows.
    pub rows: Vec<Row<'a>>,
    /// The contextual footer row and the home-hint footer row, in draw order.
    pub footer: [String; 2],
    /// `Some` when the page needs more rows than the glass holds and is rejected.
    pub overflow: Option<Overflow>,
}

/// Wrap one review line onto rows of at most `cols` characters, breaking between words.
///
/// A word that fits moves whole to the next row instead of being cut (the first board run
/// showed `device` split into `d` / `evice`, which reads as a typo rather than as a wrap).
/// The invariant is therefore stated over the non-space characters: the rows, concatenated
/// with their break-point spaces removed, are the line's characters in order — nothing is
/// lost, duplicated or invented. The one space per break point that disappears is the
/// separator the wrap consumed.
///
/// An empty line is one empty row (dropping it would shift every later row up and change what
/// the operator appears to be reviewing). A single word longer than a whole row has nowhere to
/// go, so it is hard-split at the column boundary — a 42-character `bc1q…` address is the
/// common case, and cutting it is still better than hiding it.
pub fn wrap_line(line: &str, cols: usize) -> Vec<&str> {
    if line.is_empty() {
        return vec![""];
    }
    let cols = cols.max(1);
    let mut rows = Vec::with_capacity(line.len().div_ceil(cols).max(1));
    let mut rest = line;
    loop {
        if rest.chars().count() <= cols {
            rows.push(rest);
            break;
        }
        // Last space that sits inside the row, i.e. the latest place to break at.
        let mut break_at = None;
        for (count, (index, ch)) in rest.char_indices().enumerate() {
            if count == cols {
                break;
            }
            if ch == ' ' {
                break_at = Some(index);
            }
        }
        match break_at {
            // Break at the space **only when the next token would fit on a line of its own**.
            // A token longer than the row (a Monero address is 95 characters on a 21-column
            // glass) can never fit, so breaking before it wastes the rest of this row and
            // presents the token as a separate item — measured on the board as `to:` alone on
            // its own row followed by the address, which reads like two entries. Such a token
            // is split at the column edge instead, in place.
            Some(index) if index > 0 && !first_token_exceeds(&rest[index + 1..], cols) => {
                rows.push(&rest[..index]);
                // Drop the separating space (and any run of them) so a row never starts blank.
                rest = rest[index + 1..].trim_start_matches(' ');
            }
            // Either no space at all, the row would start with one, or the next token is longer
            // than the row: hard-split at `cols`.
            _ => {
                let cut = rest
                    .char_indices()
                    .nth(cols)
                    .map(|(index, _)| index)
                    .unwrap_or(rest.len());
                rows.push(&rest[..cut]);
                rest = &rest[cut..];
            }
        }
        if rest.is_empty() {
            break;
        }
    }
    rows
}

/// Physical rows one Unified review line consumes on this glass.
///
/// This is the no-allocation counterpart of [`wrap_line`]: it follows the same
/// word-break and hard-split rules without building a `Vec`, so shell pagination
/// can call it for every candidate line.
pub fn review_row_cost(line: &str) -> usize {
    wrapped_row_count(line, BODY_COLS)
}

fn wrapped_row_count(line: &str, cols: usize) -> usize {
    if line.is_empty() {
        return 1;
    }
    let cols = cols.max(1);
    let mut rest = line;
    let mut rows = 0usize;
    loop {
        if rest.chars().count() <= cols {
            return rows + 1;
        }
        let mut break_at = None;
        for (count, (index, ch)) in rest.char_indices().enumerate() {
            if count == cols {
                break;
            }
            if ch == ' ' {
                break_at = Some(index);
            }
        }
        match break_at {
            Some(index) if index > 0 && !first_token_exceeds(&rest[index + 1..], cols) => {
                rest = rest[index + 1..].trim_start_matches(' ');
            }
            _ => {
                let cut = rest
                    .char_indices()
                    .nth(cols)
                    .map(|(index, _)| index)
                    .unwrap_or(rest.len());
                rest = &rest[cut..];
            }
        }
        rows += 1;
        if rest.is_empty() {
            return rows;
        }
    }
}

/// Is the first token of `text` too long for one row?
///
/// The question `wrap_line` asks before it breaks at a space: breaking *before* a token that
/// cannot fit on a row of its own buys nothing (it still has to be split) and costs the rest of
/// the current row. A token with no space in it at all is judged by its whole length.
fn first_token_exceeds(text: &str, cols: usize) -> bool {
    let token = match text.find(' ') {
        Some(end) => &text[..end],
        None => text,
    };
    token.chars().count() > cols
}

/// The footer row's text: the status slot on the left, `n/m` right-aligned.
///
/// The row is padded to exactly [`BODY_COLS`] characters so that drawing it at the left
/// margin *is* right-aligning `n/m` on the last cell the ring allows — one representation,
/// so a dump of this row is the row. A status that does not fit beside the indicator is cut
/// at the cell boundary rather than allowed to overwrite the page number: the page number is
/// what tells the operator there is more to read.
pub fn footer_text_with_status(status: &str, page: usize, pages: usize) -> String {
    let indicator = format!("{page}/{pages}");
    let mut text = String::with_capacity(BODY_COLS);
    let room = BODY_COLS.saturating_sub(indicator.chars().count() + 1);
    text.push_str(clip_chars(status, room));
    let used = text.chars().count() + indicator.chars().count();
    text.extend(core::iter::repeat_n(' ', BODY_COLS.saturating_sub(used)));
    text.push_str(&indicator);
    text
}

/// The footer row's text for a shell page, preserving its optional status slot.
pub fn footer_text(page: &Page<'_>) -> String {
    footer_text_with_status(page.status.unwrap_or(""), page.page, page.pages)
}

/// The home-hint footer row: long-press K1 returns home unless the page already says how.
pub fn home_footer_text(page: &Page<'_>) -> &'static str {
    match page.status {
        Some("ANY=HOME" | "K1 EXPORT K2 CAMERA") => "",
        _ => "HOLD K1 HOME",
    }
}

/// Turn one shell page into rows, wrapping each line and rejecting the page if it does not fit.
///
/// An explicit [`Page::title`] is drawn first at 2x on every page. Without one,
/// the first row of page 1 keeps the legacy 2x title treatment **when it fits
/// there** (at most [`TITLE_COLS`] = 10 characters). A longer first line is drawn
/// at 1x like the rest: at 2x it would run past the glass, and truncating it is not
/// an option, so the scale gives way instead of the text. Later pages without an
/// explicit title always start at 1x: their first line is review content, not a
/// title, even when it is a short label such as `TO:` or `DATA: NONE`.
///
/// Overflow is fail-closed: [`Composed::rows`] is empty whenever [`Composed::overflow`] is
/// present, so no caller can accidentally paint or print a truncated review.
pub fn compose<'a>(page: &Page<'a>) -> Composed<'a> {
    compose_with_selection(page, None)
}

/// Turn one shell page into rows, optionally marking one input line as selected.
///
/// `selected_line` indexes `page.lines`; every wrapped row produced by that line is selected.
pub fn compose_with_selection<'a>(page: &Page<'a>, selected_line: Option<usize>) -> Composed<'a> {
    let mut rows: Vec<Row<'_>> = Vec::new();
    if let Some(title) = page.title {
        for wrapped in wrap_line(title, TITLE_COLS) {
            rows.push(Row {
                text: wrapped,
                scale: TITLE_SCALE,
                selected: false,
            });
        }
    }
    for (index, line) in page.lines.iter().enumerate() {
        let title = page.title.is_none()
            && page.page == 1
            && index == 0
            && line.chars().count() <= TITLE_COLS;
        for wrapped in wrap_line(line, BODY_COLS) {
            rows.push(Row {
                text: wrapped,
                scale: if title { TITLE_SCALE } else { BODY_SCALE },
                selected: selected_line == Some(index),
            });
        }
    }

    let wrapped = rows.len();
    let overflow = (wrapped > ROWS_MAX).then_some(Overflow {
        page: page.page,
        pages: page.pages,
        wrapped,
        capacity: ROWS_MAX,
    });
    if overflow.is_some() {
        rows.clear();
    }

    Composed {
        rows,
        footer: [footer_text(page), home_footer_text(page).to_owned()],
        overflow,
    }
}

/// The one ASCII line a page-overflow is reported with.
///
/// Pure on purpose: the wording is a contract (it is what an operator or a log reader sees
/// when a review was not shown in full), so it is pinned by a test rather than assembled
/// inline where nothing can check it. The report is deliberately fixed: payload-derived
/// geometry is not needed to say that the page cannot be confirmed.
pub fn overflow_message(_overflow: &Overflow) -> &'static str {
    "page overflow: cancelled"
}

/// The pixel row each composed row starts at, in the same order as `rows`.
///
/// The title slot is reserved only when the first row is drawn at 2x; otherwise every row
/// walks down from [`BODY_TOP`] one cell at a time.
pub fn origins(rows: &[Row<'_>]) -> Vec<i32> {
    let mut out = Vec::with_capacity(rows.len());
    let mut body = 0usize;
    for (index, row) in rows.iter().enumerate() {
        if index == 0 && row.scale == TITLE_SCALE {
            out.push(TITLE_TOP);
        } else {
            out.push(BODY_TOP + body as i32 * CELL_H);
            body += 1;
        }
    }
    out
}

#[cfg(test)]
#[path = "../../../tests/common/eth_lab.rs"]
#[allow(dead_code)]
mod eth_lab_fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use shlosilo_flux_shell::{CALLDATA_CONFIRM_LABEL, CALLDATA_CONFIRM_TITLE};

    /// A page holding `lines`, for the geometry tests.
    fn page<'a>(lines: &'a [&'a str], index: usize, pages: usize) -> Page<'a> {
        Page {
            lines,
            page: index,
            pages,
            status: None,
            title: None,
        }
    }

    fn titled_page<'a>(
        title: &'a str,
        lines: &'a [&'a str],
        index: usize,
        pages: usize,
    ) -> Page<'a> {
        Page {
            lines,
            page: index,
            pages,
            status: None,
            title: Some(title),
        }
    }

    #[test]
    fn calldata_confirmation_page_uses_one_2x_title_row() {
        let digest =
            "CALLDATA KECCAK256 ee8733d8516271d7bf174ba28d71ac84174472979cb7731a1e900d76397af602";
        let page = Page {
            title: Some(CALLDATA_CONFIRM_TITLE),
            lines: &[CALLDATA_CONFIRM_LABEL, digest],
            page: 1,
            pages: 1,
            status: None,
        };
        let composed = compose(&page);
        assert!(composed.overflow.is_none(), "{composed:?}");
        assert_eq!(
            composed
                .rows
                .iter()
                .filter(|row| row.scale == TITLE_SCALE)
                .count(),
            1
        );
        assert_eq!(composed.rows[0].scale, TITLE_SCALE);
        assert_eq!(composed.rows[1].text, CALLDATA_CONFIRM_LABEL);
        assert!(composed.rows[1..].iter().all(|row| row.scale == BODY_SCALE));

        let origins = origins(&composed.rows);
        assert_eq!(origins[0], TITLE_TOP);
        assert_eq!(origins[1], BODY_TOP);
        assert!(origins.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn compose_can_mark_one_body_row_as_selected() {
        let page = Page {
            title: None,
            lines: &["EXPORT", "UR:CRYPTO-ACCOUNT", "JSON: MONERO (CAKE)"],
            page: 1,
            pages: 1,
            status: Some("K1/K2 MOVE  BOTH OK"),
        };
        let composed = compose_with_selection(&page, Some(1));
        assert_eq!(composed.rows.len(), 3);
        assert!(!composed.rows[0].selected);
        assert!(composed.rows[1].selected);
        assert!(!composed.rows[2].selected);
    }

    #[test]
    fn compose_marks_every_wrapped_row_of_the_selected_line() {
        let page = Page {
            title: None,
            lines: &["EXPORT", "JSON: MONERO (FEATHER)", "JSON: MONERO (CAKE)"],
            page: 1,
            pages: 1,
            status: Some("K1/K2 MOVE  BOTH OK"),
        };
        let composed = compose_with_selection(&page, Some(1));
        assert_eq!(composed.rows.len(), 4);
        assert_eq!(composed.rows[1].text, "JSON: MONERO");
        assert_eq!(composed.rows[2].text, "(FEATHER)");
        assert_eq!(composed.rows[3].text, "JSON: MONERO (CAKE)");
        assert!(!composed.rows[0].selected);
        assert!(composed.rows[1].selected);
        assert!(composed.rows[2].selected);
        assert!(!composed.rows[3].selected);
    }

    #[test]
    fn a_two_hundred_character_line_wraps_to_ten_rows_and_loses_nothing() {
        let line = "0123456789abcdefghij".repeat(10);
        assert_eq!(line.len(), 200);
        assert_eq!(BODY_COLS, 21);

        let rows = wrap_line(&line, BODY_COLS);
        assert_eq!(rows.len(), 200usize.div_ceil(BODY_COLS));
        assert_eq!(rows.len(), 10);
        // The property that matters: the rows are the line, character for character.
        assert_eq!(rows.concat(), line);
        assert_eq!(rows.concat().chars().count(), line.chars().count());
        // The first nine rows are full, the last holds the remainder.
        for row in &rows[..9] {
            assert_eq!(row.chars().count(), BODY_COLS);
        }
        assert_eq!(rows[9].chars().count(), 200 - 9 * BODY_COLS);
    }

    #[test]
    fn wrapping_keeps_a_multibyte_line_intact() {
        // Review text is ASCII, but a wrap that split a character would panic on a `&str`
        // slice, so the boundary rule is pinned: rows are cut on character boundaries.
        let line = "\u{4e2d}".repeat(25);
        let rows = wrap_line(&line, BODY_COLS);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows.concat(), line);
        assert_eq!(rows[0].chars().count(), BODY_COLS);
    }

    #[test]
    fn twenty_one_characters_is_one_row_and_twenty_two_is_two() {
        let exactly = "x".repeat(BODY_COLS);
        assert_eq!(wrap_line(&exactly, BODY_COLS).len(), 1);
        assert_eq!(wrap_line(&exactly, BODY_COLS)[0], exactly);

        let over = "x".repeat(BODY_COLS + 1);
        let rows = wrap_line(&over, BODY_COLS);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].chars().count(), BODY_COLS);
        assert_eq!(rows[1].chars().count(), 1);
        assert_eq!(rows.concat(), over);

        // A blank line is one blank row, not zero.
        assert_eq!(wrap_line("", BODY_COLS), vec![""]);
    }

    #[test]
    fn a_wrap_never_cuts_a_word_that_would_fit_on_the_next_row() {
        // The board run that motivated this: a long hint arrived as
        // "…this d" / "evice has set up for", which reads as a typo.
        let line = "scan the matching seed plate";
        let rows = wrap_line(line, BODY_COLS);
        for row in &rows {
            assert!(row.chars().count() <= BODY_COLS, "row too long: {row:?}");
        }
        // Rejoining with a single space reproduces the line: the only spaces lost are the
        // separators the wraps consumed.
        assert_eq!(rows.join(" "), line);
        // No row may start or end with the separator the wrap consumed.
        for row in &rows {
            assert!(
                !row.ends_with(' ') && !row.starts_with(' '),
                "row keeps a separator: {row:?}"
            );
        }
        assert!(
            rows.iter().any(|r| r.contains("seed")),
            "seed must stay whole: {rows:?}"
        );
    }

    /// A token that cannot fit on a row of its own is split at the edge **in place**.
    ///
    /// Measured on the board: the XMR review page showed `to:` alone on its first row and the
    /// 95-character address broken into pieces below it, because the wrap broke at the space
    /// before a token that was never going to fit anywhere. The first row's remaining 17 columns
    /// were wasted and the address read like a second item. The row is packed instead.
    #[test]
    fn an_unsplittable_token_is_packed_into_the_row_not_pushed_to_the_next_one() {
        const ADDRESS: &str = "59XTb28LSyCW8V1vMQZcfLFNuVUTTm8rp23NRiULyUbdQ8eWa4kNygGdCMjuTF8yHW7kySrSq7qbQLfkaPAycvEBDdVAWtX";
        let line = format!("to: {ADDRESS}");
        let rows = wrap_line(&line, BODY_COLS);

        // The label shares the first row: `to:` plus as much address as fits.
        assert_eq!(rows[0], "to: 59XTb28LSyCW8V1vM");
        // Every row is filled to the glass width except the last, which is the leftover.
        for row in &rows[..rows.len() - 1] {
            assert_eq!(row.chars().count(), BODY_COLS, "unfilled row: {row:?}");
        }
        // Nothing is lost and nothing is added: reading the rows in order reproduces the line
        // (the one space consumed was the label's separator).
        assert_eq!(rows.concat(), line);
        // `to: ` + 95 characters is 99 cells: five rows at 21 columns, not the eight the
        // 48-character pre-split produced (`to:` alone, then 21/21/2, then 21/21/6, then 3).
        assert_eq!(rows.len(), 5);
    }

    #[test]
    fn a_word_wider_than_a_row_is_the_only_thing_that_gets_cut() {
        let address = format!("bc1q{}", "0".repeat(38));
        assert!(address.chars().count() > BODY_COLS);
        let rows = wrap_line(&address, BODY_COLS);
        assert_eq!(rows.len(), address.chars().count().div_ceil(BODY_COLS));
        assert_eq!(rows.concat(), address, "nothing lost, nothing invented");
        for row in &rows {
            assert!(row.chars().count() <= BODY_COLS);
        }
    }

    #[test]
    fn review_row_cost_matches_wrapping_for_edges_and_real_fixture_lines() {
        let exact = "x".repeat(BODY_COLS);
        let over = "x".repeat(BODY_COLS + 1);
        let multibyte = "\u{4e2d}".repeat(25);
        for line in [
            "",
            "TO:",
            "DATA: NONE",
            exact.as_str(),
            over.as_str(),
            "scan the matching seed plate",
            "to: 59XTb28LSyCW8V1vMQZcfLFNuVUTTm8rp23NRiULyUbdQ8eWa4kNygGdCMjuTF8yHW7kySrSq7qbQLfkaPAycvEBDdVAWtX",
            multibyte.as_str(),
        ] {
            assert_eq!(
                review_row_cost(line),
                wrap_line(line, BODY_COLS).len(),
                "row cost drifted from wrapping for {line:?}"
            );
        }

        let btc_payload =
            include_bytes!("../../../tests/fixtures/core_regtest_p2sh_p2wpkh_331b.psbt");
        let mut arena = vec![0u8; shlosilo::limits::PSBT_ARENA_BYTES];
        let mut recs =
            vec![shlosilo::chain::btc::psbt::KvRec::EMPTY; shlosilo::limits::PSBT_RECS_MAX];
        let btc = shlosilo::business::review::build_btc_with_style(
            btc_payload,
            shlosilo::network::Network::BitcoinTestnet,
            None,
            &mut arena,
            &mut recs,
            shlosilo::business::review::ReviewStyle::Unified,
        )
        .expect("the real BTC fixture renders");
        let eth_payload = include_bytes!("../../../tests/fixtures/eip712_standard_permit.cbor");
        let mut eth_ws = vec![0u8; shlosilo::ffi::c_abi::review_ws_len()];
        let eth = shlosilo::business::review::build_eth_with_style(
            eth_payload,
            &mut eth_ws,
            shlosilo::business::review::ReviewStyle::Unified,
        )
        .expect("the real ETH fixture renders");
        for line in btc.lines().iter().chain(eth.lines().iter()) {
            let line = line.as_str();
            assert_eq!(
                review_row_cost(line),
                wrap_line(line, BODY_COLS).len(),
                "row cost drifted from wrapping for fixture line {line:?}"
            );
        }
    }

    #[test]
    fn a_page_of_long_lines_reports_its_overflow_instead_of_clipping_silently() {
        // Six lines of 200 characters: 60 wrapped rows against an 11-row glass.
        let long = "y".repeat(200);
        let lines = vec![long.as_str(); DEFAULT_ROWS];
        let composed = compose(&page(&lines, 2, 3));

        let overflow = composed.overflow.expect("60 rows cannot fit 11");
        assert_eq!(overflow.page, 2);
        assert_eq!(overflow.pages, 3);
        assert_eq!(overflow.wrapped, 60);
        assert_eq!(overflow.capacity, ROWS_MAX);
        assert!(
            composed.rows.is_empty(),
            "an overflowing page must not expose a truncated review"
        );
        // The report is one fixed line: no page geometry or payload-derived detail is needed
        // to say that the page cannot be confirmed.
        let message = overflow_message(&overflow);
        eprintln!("overflow report: {message}");
        assert_eq!(message, "page overflow: cancelled");
        assert_eq!(composed.footer[0], footer_text(&page(&lines, 2, 3)));
    }

    #[test]
    fn a_default_six_line_eth_page_with_long_calldata_fails_closed() {
        let destination = format!("TO: 0x{}", "22".repeat(20));
        let calldata = format!("DATA 0x{}", "ab".repeat(128));
        let lines = [
            "ETH SEND REQUEST",
            "CHAIN 1 ethereum",
            destination.as_str(),
            "VALUE 999 WEI",
            "GAS LIMIT 21000",
            calldata.as_str(),
        ];
        assert_eq!(lines.len(), DEFAULT_ROWS);

        let composed = compose(&page(&lines, 1, 1));
        let overflow = composed.overflow.expect("long calldata exceeds the glass");
        assert_eq!(overflow.page, 1);
        assert_eq!(overflow.pages, 1);
        assert_eq!(overflow.wrapped, 20);
        assert_eq!(overflow.capacity, ROWS_MAX);
        assert!(
            composed.rows.is_empty(),
            "the default six-line page must not leak a truncated calldata row"
        );
        assert_eq!(overflow_message(&overflow), "page overflow: cancelled");
    }

    #[test]
    fn twelve_body_rows_overflow_with_eleven_row_capacity() {
        let owned = vec!["z".repeat(BODY_COLS); 12];
        let lines: Vec<&str> = owned.iter().map(String::as_str).collect();
        let composed = compose(&page(&lines, 1, 1));

        let overflow = composed
            .overflow
            .expect("twelve body rows cannot fit eleven");
        assert_eq!(overflow.wrapped, 12);
        assert_eq!(overflow.capacity, 11);
        assert!(composed.rows.is_empty());
    }

    #[test]
    fn a_page_that_fits_reports_no_overflow() {
        // ROWS_MAX rows exactly: the glass is full, and full is not overflowing.
        let owned = vec!["z".repeat(BODY_COLS); ROWS_MAX];
        let lines: Vec<&str> = owned.iter().map(String::as_str).collect();
        let composed = compose(&page(&lines, 1, 1));
        assert!(composed.overflow.is_none());
        assert_eq!(composed.rows.len(), ROWS_MAX);
        // Every row fits one cell of the glass, so nothing was wrapped or dropped.
        for (row, line) in composed.rows.iter().zip(lines.iter()) {
            assert_eq!(&row.text, line);
        }
    }

    #[test]
    fn footer_has_context_and_home_rows() {
        let page = Page {
            title: None,
            lines: &["BITCOIN"],
            page: 1,
            pages: 2,
            status: Some("K1 BACK K2 NEXT"),
        };
        let composed = compose(&page);
        assert_eq!(composed.footer[0], footer_text(&page));
        assert_eq!(composed.footer[1], "HOLD K1 HOME");
        assert_eq!(ROWS_MAX, 11);
    }

    #[test]
    fn footer_status_helper_combines_home_hint_with_right_aligned_page_number() {
        for (page, pages, expected) in [
            (1, 2, "HOLD K1 HOME      1/2"),
            (3, 3, "HOLD K1 HOME      3/3"),
        ] {
            let footer = footer_text_with_status("HOLD K1 HOME", page, pages);
            assert_eq!(footer, expected);
            assert_eq!(footer.chars().count(), BODY_COLS);
        }
    }

    #[test]
    fn footer_text_reuses_the_status_helper_and_keeps_empty_status_layout() {
        let lines = ["a"];
        let with_status = Page {
            title: None,
            lines: &lines,
            page: 1,
            pages: 2,
            status: Some("K1 BACK K2 NEXT"),
        };
        assert_eq!(
            footer_text(&with_status),
            footer_text_with_status("K1 BACK K2 NEXT", 1, 2)
        );
        assert_eq!(footer_text(&with_status), "K1 BACK K2 NEXT   1/2");

        let without_status = page(&lines, 1, 1);
        assert_eq!(
            footer_text(&without_status),
            footer_text_with_status("", 1, 1)
        );
        assert_eq!(footer_text(&without_status), "                  1/1");
    }

    #[test]
    fn home_footer_text_maps_status_to_home_hint() {
        let lines = ["a"];
        for (status, expected) in [
            (None, "HOLD K1 HOME"),
            (Some("ANY=HOME"), ""),
            (Some("K1 EXPORT K2 CAMERA"), ""),
            (Some("K1 BACK K2 NEXT"), "HOLD K1 HOME"),
            (Some(""), "HOLD K1 HOME"),
        ] {
            let page = Page {
                title: None,
                lines: &lines,
                page: 1,
                pages: 1,
                status,
            };
            assert_eq!(home_footer_text(&page), expected, "status={status:?}");
        }
    }

    #[test]
    fn the_footer_is_right_aligned_n_of_m() {
        let lines = ["a"];
        let first = compose(&page(&lines, 1, 3));
        assert_eq!(first.footer[0].chars().count(), BODY_COLS);
        assert!(first.footer[0].ends_with("1/3"), "{:?}", first.footer[0]);

        let last = compose(&page(&lines, 3, 3));
        assert_eq!(last.footer[0].chars().count(), BODY_COLS);
        assert!(last.footer[0].ends_with("3/3"), "{:?}", last.footer[0]);
        // Right-aligned on the cell grid: exactly the characters the indicator does not
        // use are spaces, so the whole row is the padded string.
        assert_eq!(first.footer[0], format!("{}1/3", " ".repeat(BODY_COLS - 3)));
        assert_eq!(last.footer[0], format!("{}3/3", " ".repeat(BODY_COLS - 3)));
    }

    #[test]
    fn a_status_shares_the_footer_row_without_hiding_the_page_number() {
        let lines = ["a"];
        let page_with_status = Page {
            title: None,
            lines: &lines,
            page: 2,
            pages: 4,
            status: Some("K2=next"),
        };
        let composed = compose(&page_with_status);
        assert_eq!(composed.footer[0].chars().count(), BODY_COLS);
        assert!(
            composed.footer[0].starts_with("K2=next"),
            "{:?}",
            composed.footer[0]
        );
        assert!(
            composed.footer[0].ends_with("2/4"),
            "{:?}",
            composed.footer[0]
        );

        // A status that would collide with the indicator is cut, and the indicator stays.
        let long = Page {
            title: None,
            lines: &lines,
            page: 12,
            pages: 34,
            status: Some("status text that is far too long for one row"),
        };
        let composed = compose(&long);
        assert_eq!(composed.footer[0].chars().count(), BODY_COLS);
        assert!(
            composed.footer[0].ends_with("12/34"),
            "{:?}",
            composed.footer[0]
        );
    }

    #[test]
    fn explicit_title_is_the_only_2x_row_on_every_page() {
        let lines = ["TO:", "DATA: NONE"];
        for index in [1, 2] {
            let composed = compose(&titled_page("BITCOIN", &lines, index, 2));
            assert!(composed.overflow.is_none());
            assert_eq!(composed.rows[0].text, "BITCOIN");
            assert_eq!(composed.rows[0].scale, TITLE_SCALE);
            assert_eq!(
                composed.rows[1..]
                    .iter()
                    .map(|row| (row.text, row.scale))
                    .collect::<Vec<_>>(),
                vec![("TO:", BODY_SCALE), ("DATA: NONE", BODY_SCALE)]
            );
            assert_eq!(
                origins(&composed.rows),
                vec![TITLE_TOP, BODY_TOP, BODY_TOP + CELL_H]
            );
        }
    }

    #[test]
    fn explicit_title_plus_ten_body_rows_fits_but_eleven_overflows() {
        let owned = vec!["z".repeat(BODY_COLS); REVIEW_BODY_ROWS + 1];
        let lines: Vec<&str> = owned.iter().map(String::as_str).collect();
        let fitting = compose(&titled_page("BITCOIN", &lines[..REVIEW_BODY_ROWS], 1, 2));
        assert!(fitting.overflow.is_none());
        assert_eq!(fitting.rows.len(), ROWS_MAX);

        let overflowing = compose(&titled_page("BITCOIN", &lines, 1, 2));
        let overflow = overflowing
            .overflow
            .expect("a title plus eleven body rows exceeds the glass");
        assert_eq!(overflow.wrapped, ROWS_MAX + 1);
        assert_eq!(overflow.capacity, ROWS_MAX);
        assert!(overflowing.rows.is_empty());
    }

    #[test]
    fn the_title_keeps_the_2x_row_only_when_it_fits_there() {
        // "SHLOSILO" is 8 characters: one 2x row in the title slot.
        let short = ["SHLOSILO", "amount 0.5 BTC"];
        let composed = compose(&page(&short, 1, 1));
        assert_eq!(composed.rows[0].scale, TITLE_SCALE);
        assert_eq!(composed.rows[0].text, "SHLOSILO");
        assert_eq!(composed.rows[1].scale, BODY_SCALE);
        assert_eq!(origins(&composed.rows), vec![TITLE_TOP, BODY_TOP]);

        // A first line of 12 characters does not fit at 2x (10), so it is drawn at 1x from
        // the body top — nothing is cut to make it fit the title slot.
        let long = ["in 1 / out 2", "fee >= 70 sats"];
        let composed = compose(&page(&long, 1, 1));
        assert_eq!(composed.rows[0].scale, BODY_SCALE);
        assert_eq!(composed.rows[0].text, "in 1 / out 2");
        assert_eq!(origins(&composed.rows), vec![BODY_TOP, BODY_TOP + CELL_H]);
    }

    #[test]
    fn later_review_pages_never_promote_a_short_body_line_to_title() {
        for (index, first) in [(2, "TO:"), (3, "DATA: NONE")] {
            let lines = [first, "body"];
            let composed = compose(&page(&lines, index, 3));
            assert_eq!(composed.rows[0].text, first);
            assert_eq!(
                composed.rows[0].scale, BODY_SCALE,
                "page {index} body line must not become a title: {composed:#?}"
            );
            assert_eq!(origins(&composed.rows)[0], BODY_TOP);
        }

        let first = compose(&page(&["ETHEREUM", "CHAIN 1 ETHEREUM"], 1, 3));
        assert_eq!(first.rows[0].scale, TITLE_SCALE);
    }

    #[test]
    fn the_layout_numbers_add_up_to_the_glass() {
        assert_eq!(TITLE_TOP, 2);
        assert_eq!(BODY_TOP, 22);
        assert_eq!(FOOTER_TOP, 110);
        assert_eq!(FOOTER2_TOP, 118);
        assert_eq!(ROWS_MAX, 11);
        assert_eq!(BODY_COLS, 21);
        assert_eq!(TITLE_COLS, 10);
        assert!(BODY_TOP + ROWS_MAX as i32 * CELL_H <= FOOTER_TOP);
        assert!(FOOTER2_TOP + CELL_H < HEIGHT as i32);
    }

    #[test]
    fn standard_and_compact_permits_use_unified_physical_body_rows() {
        use eth_lab_fixture as eth_lab;
        use shlosilo::business::review::{self, ReviewStyle, ReviewView};

        fn unified_body_rows(view: &ReviewView) -> Vec<usize> {
            let lines = view.lines();
            assert_eq!(
                lines.first().map(|line| line.as_str()),
                Some("ETHEREUM"),
                "Unified extracts the chain title from the first review line"
            );
            let body: Vec<&str> = lines[1..].iter().map(|line| line.as_str()).collect();
            let mask = view.break_mask() >> 1;
            let pages =
                review::page_count_with_cost(&body, mask, REVIEW_BODY_ROWS, review_row_cost);
            (0..pages)
                .map(|page| {
                    let (start, len) = review::page_span_with_cost(
                        &body,
                        mask,
                        REVIEW_BODY_ROWS,
                        review_row_cost,
                        page,
                    );
                    body[start..start + len]
                        .iter()
                        .map(|line| review_row_cost(line))
                        .sum()
                })
                .collect()
        }

        let payload = include_bytes!("../../../tests/fixtures/eip712_standard_permit.cbor");
        let mut ws = vec![0u8; shlosilo::ffi::c_abi::review_ws_len()];
        let standard = review::build_eth_with_style(payload, &mut ws, ReviewStyle::Unified)
            .expect("Unified standard permit renders");
        assert_eq!(unified_body_rows(&standard), vec![9, 9]);

        let compact_payload = eth_lab::typed_data_request(&eth_lab::typed_data_permit_doc());
        let compact = review::build_eth_with_style(&compact_payload, &mut ws, ReviewStyle::Unified)
            .expect("Unified compact permit renders");
        assert_eq!(unified_body_rows(&compact), vec![10, 6]);
    }
}
