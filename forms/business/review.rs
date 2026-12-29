//! Sign-request review view — what the operator sees *before* signing.
//!
//! ## Why this exists (and why it is a gate, not a nicety)
//!
//! Until now the product flow went scan → sign: the device signed whatever it
//! decoded, and the only thing on screen was the UR type and a byte count. For
//! XMR that was survivable (the KI legs are exchange legs, and the shipped Cake
//! flow was validated end to end). For BTC/EVM it is not: a PSBT or an EVM
//! transaction is *arbitrary spend authority*, and an air-gapped signer that
//! cannot show the amount and the destination is a blind-signature oracle.
//!
//! This module is the data half of the gate: a **pure, zero-heap** conversion
//! from a request payload into a bounded list of ASCII lines plus risk flags.
//! The platform layer renders the lines and must not call `sign_prepared` until
//! the operator has confirmed them.
//!
//! ## Display safety (UI red line, read this before adding text)
//!
//! Every line here is either a **fixed vocabulary** word ("FEE", "FEE >=", "IN",
//! "OUT", "TO:", "WARN: HIGH FEE") or a string **re-encoded from decoded structure**
//! (an address rendered from a scriptPubKey, a decimal amount). We never echo
//! raw payload bytes, the UR type name, internal error codes or paths — an
//! attacker controls the request, so anything echoed verbatim becomes a way to
//! draw text on our screen. Addresses are the one place payload-derived data is
//! shown on purpose: the destination is exactly what the operator must verify,
//! and it is safe to show *because* it is canonically re-encoded (charset and
//! length constrained by base58check / bech32 / hex rules), not because the
//! payload said so. Anything that cannot be canonically rendered is refused by
//! the shared BTC request gate before a review view is built.
//!
//! ## Scope
//!
//! v0 covers BTC (PSBT: fee, input/output counts, per-output address + amount,
//! seed-proved output ownership with a legacy unkeyed fingerprint fallback, risk
//! flags) and EVM (chain id, destination, value, calldata size, decoded ERC-20
//! selector).
//! XMR was the third gap: its container is encrypted with `CN(view_sk)`, so a page cannot be
//! built from the payload alone and [`build`] (which takes no key material, by design) keeps
//! answering `ChainKindUnsupported` for it. [`build_request`] is the generic key-dispatching
//! entry: for XMR it borrows the session's stored view key or derives a view key from a seed
//! into a zeroizing owner, then calls its XMR arm [`build_xmr_request`]. That arm decrypts the
//! container through the **signing path's own parser** (`business::review` never parses XMR
//! itself — see `chain::xmr::review_facts`), and [`build_xmr`] performs key-free rendering of
//! the resulting facts. Carriers call [`build_request_with_style`]; the older
//! [`build_request`] entry remains a Legacy wrapper for existing callers. A keyless
//! caller cannot review XMR and gets the same refusal it got before.
//!
//! ## Chain axis (design note §9.3-2, batch 1)
//!
//! The page renders BTC (PSBT) and ETH (EVM) requests, so each renderer is gated by
//! its own `chain-*` feature and the module survives on either one alone. With
//! both switches off the module has nothing left to render: `build` keeps its
//! ABI-shaped signature and answers `ChainKindUnsupported`, and the shared page
//! scaffolding (`ReviewView`, paging) is dead by construction — hence the targeted
//! `dead_code` allowance below. It is scoped to exactly that combination, so a
//! build that carries either chain still gets the lint.
#![cfg_attr(
    not(any(feature = "chain-btc", feature = "chain-eth", feature = "chain-xmr")),
    allow(dead_code)
)]

#[cfg(feature = "chain-btc")]
use crate::address::btc_script;
#[cfg(feature = "chain-eth")]
use crate::address::eth;
#[cfg(feature = "chain-btc")]
use crate::chain::btc::psbt::{self, KvRec, Psbt};
#[cfg(feature = "chain-eth")]
use crate::chain::eth::eip712_pool::{self, Eip712Node, Eip712Pool, KIND_ARRAY, KIND_STRUCT};
#[cfg(feature = "chain-xmr")]
use crate::chain::xmr::review_facts::{
    XmrReviewFacts, XmrTxReviewFacts, XMR_REVIEW_DESTS_MAX, XMR_REVIEW_TXES_MAX,
};
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::network::Network;
use crate::rng::identity::ReviewDigest;
use crate::types::key_session::KeySession;
use crate::ur::ur_encode::UrTypeTag;

/// Maximum lines in one review view (paging budget, not a display budget).
pub const REVIEW_LINES_MAX: usize = crate::limits::REVIEW_LINES_MAX;
/// Maximum ASCII characters per line — one **semantic** line, not one glass row.
///
/// The platform wraps a line to its own width (LuckyFox's glass is 21 columns), so this buffer
/// only has to hold the longest thing the builders emit as *one* line. That is an XMR address:
/// 95 characters, plus the `TO: ` label, because the address and its label are deliberately one
/// item (see `push_prefixed_wrapped`). It used to be 48, which quietly split every address into
/// 48-character pieces that the glass then re-wrapped at 21 — so the row boundaries came from
/// this number instead of from the screen, and the operator saw ragged fragments (`bd`, `EBDdVA`)
/// that read like separate entries. A buffer smaller than one semantic line cannot keep a
/// semantic line one line.
pub const REVIEW_LINE_MAX: usize = 104;
/// Maximum BTC outputs accepted and itemized by every review style. Both
/// Legacy and Unified render all accepted outputs. Requests above this cap are
/// refused with `BufferTooSmall` before rendering; P0 has no pagination and
/// totals never silently omit outputs.
pub const REVIEW_OUTPUTS_MAX: usize = 2;

/// Risk flags — every one of them must be rendered as a fixed word by the
/// platform layer; none of them may be silently dropped.
pub mod flag {
    /// Legacy reserved risk bit. It is not emitted: missing UTXO evidence now
    /// hard-fails with `PrevoutMissing`.
    pub const FEE_UNKNOWN: u16 = 1 << 0;
    /// Fee above the "clearly too much" threshold (see `HIGH_FEE_SATS`).
    pub const HIGH_FEE: u16 = 1 << 1;
    /// Fee larger than every single output amount.
    pub const FEE_GT_AMOUNT: u16 = 1 << 2;
    /// RBF-signalling input (nSequence < 0xfffffffe).
    pub const RBF: u16 = 1 << 3;
    /// Legacy reserved risk bit. It is not emitted: unsupported output scripts
    /// now hard-fail with `EncodingInvalidFormat`.
    pub const UNKNOWN_SCRIPT: u16 = 1 << 5;
    /// Legacy reserved risk bit. It is not emitted: unsupported input sighash
    /// declarations now hard-fail with `EncodingInvalidFormat`.
    pub const SIGHASH_UNSAFE: u16 = 1 << 6;
    /// Legacy reserved risk bit. It is not emitted: more than
    /// `REVIEW_OUTPUTS_MAX` outputs now hard-fail with `BufferTooSmall`.
    pub const MANY_OUTPUTS: u16 = 1 << 7;
    /// EVM: the destination is a contract (calldata present) we cannot decode.
    pub const UNKNOWN_CALLDATA: u16 = 1 << 8;
    /// At least one input amount came from a `WITNESS_UTXO` declaration, so nothing binds it to the
    /// outpoint (BIP-174) and the fee shown is a LOWER BOUND, not an exact figure.
    pub const FEE_UNVERIFIED: u16 = 1 << 9;
    /// EVM: blind/unfinished calldata was fully rendered and needs independent confirmation.
    pub const CALLDATA_CONFIRM: u16 = 1 << 10;
    /// BTC: an external input has only an unbound witness UTXO declaration.
    pub const UNVERIFIED_EXTERNAL_INPUT: u16 = 1 << 11;
    /// BTC: proved internal inputs do not share one account path.
    pub const MULTIPLE_ACCOUNTS: u16 = 1 << 12;
    /// BTC: more than the approved two change outputs were classified.
    pub const EXCESS_CHANGE: u16 = 1 << 13;
}

/// Fee (in sats) above which we always warn: 0.01 BTC.
pub const HIGH_FEE_SATS: u64 = 1_000_000;

/// Presentation style selected by a carrier for the sign-request review.
///
/// The existing entry points remain Legacy wrappers. Unified selects the
/// summary-first chain presentation without changing parsed values. Continuation
/// is owned by the carrier's paginator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewStyle {
    Legacy,
    Unified,
}

/// One rendered line.
#[derive(Clone)]
pub struct Line {
    text: heapless::String<REVIEW_LINE_MAX>,
    /// This line must not open a page: it belongs with the one above it (a label and
    /// its value). The platform paginator asks [`page_span`] where a page ends, so the
    /// semantic half of "keep these together" lives here and the layout half (how many
    /// rows fit) stays with the carrier.
    no_break_before: bool,
}

impl Line {
    pub fn as_str(&self) -> &str {
        self.text.as_str()
    }
}

/// A bounded, reviewable view of a sign request.
pub struct ReviewView {
    lines: heapless::Vec<Line, REVIEW_LINES_MAX>,
    /// Set by [`glue_next_line`](ReviewView::glue_next_line): the next pushed line rides
    /// with the one just pushed instead of opening a page.
    glue_next: bool,
    pub flags: u16,
    pub input_count: u8,
    pub output_count: u8,
}

impl ReviewView {
    fn new() -> Self {
        ReviewView {
            lines: heapless::Vec::new(),
            glue_next: false,
            flags: 0,
            input_count: 0,
            output_count: 0,
        }
    }

    /// Rendered lines, in display order.
    pub fn lines(&self) -> &[Line] {
        &self.lines
    }

    /// Final digest line for an independent blind-calldata confirmation.
    ///
    /// Returns the last rendered line only when [`flag::CALLDATA_CONFIRM`] is set.
    pub fn calldata_confirmation_line(&self) -> Option<&str> {
        if self.flags & flag::CALLDATA_CONFIRM != 0 {
            self.lines.last().map(Line::as_str)
        } else {
            None
        }
    }

    /// The next pushed line belongs with the one above it (label → value).
    ///
    /// BTC uses this for `TO:` plus the first destination; XMR uses it for
    /// prefixed address rows. Called right after a label so the paginator
    /// cannot open a page between them.
    #[cfg(any(feature = "chain-btc", feature = "chain-eth", feature = "chain-xmr"))]
    fn glue_next_line(&mut self) {
        self.glue_next = true;
    }

    fn push_text(&mut self, text: heapless::String<REVIEW_LINE_MAX>) -> Result<()> {
        let no_break_before = core::mem::replace(&mut self.glue_next, false);
        self.lines
            .push(Line {
                text,
                no_break_before,
            })
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))
    }

    fn push_str(&mut self, s: &str) -> Result<()> {
        let mut text = heapless::String::<REVIEW_LINE_MAX>::new();
        text.push_str(s)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        text.make_ascii_uppercase();
        self.push_text(text)
    }

    fn push_str_preserve_case(&mut self, s: &str) -> Result<()> {
        let mut text = heapless::String::<REVIEW_LINE_MAX>::new();
        text.push_str(s)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        self.push_text(text)
    }

    fn push_fmt(&mut self, args: core::fmt::Arguments<'_>) -> Result<()> {
        use core::fmt::Write;
        let mut text = heapless::String::<REVIEW_LINE_MAX>::new();
        text.write_fmt(args)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        text.make_ascii_uppercase();
        self.push_text(text)
    }

    fn push_fmt_preserve_case(&mut self, args: core::fmt::Arguments<'_>) -> Result<()> {
        use core::fmt::Write;
        let mut text = heapless::String::<REVIEW_LINE_MAX>::new();
        text.write_fmt(args)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        self.push_text(text)
    }

    /// Push a string, splitting it across lines rather than truncating it.
    ///
    /// Addresses are the reason this exists: a P2TR address is 62 characters and
    /// a truncated address is worse than no address (nobody can verify a prefix).
    fn push_wrapped(&mut self, s: &str) -> Result<()> {
        if s.len() <= REVIEW_LINE_MAX {
            return self.push_str_preserve_case(s);
        }
        // Only the FIRST chunk carries the glue flag (push_str_preserve_case consumes it); the
        // continuation chunks may break, or one long address could own a whole page.
        for chunk in s.as_bytes().chunks(REVIEW_LINE_MAX) {
            let part = core::str::from_utf8(chunk)
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
            self.push_str_preserve_case(part)?;
        }
        Ok(())
    }

    /// Push `prefix` + `text` as ONE logical line, wrapped at the frame width.
    ///
    /// A Monero address is 95 characters, so `TO: <address>` cannot fit one 48-column row and
    /// must not be truncated (the operator verifies the whole string). Splitting it into a
    /// separate `TO:` row and a bare address row would break the label-value pairing the
    /// glue flag exists for; this keeps them one item that wraps, with the prefix on the first
    /// row only. **Every** row of the item carries the glue flag, so the paginator can never
    /// put the first half of an address on one page and the rest on the next — an address read
    /// across a page turn cannot be compared with the wallet's. (If an item is longer than a
    /// page, `next_page_end` falls back to one line per page rather than making a page empty.)
    /// Continuation rows are unindented, exactly like [`Self::push_wrapped`].
    ///
    /// Gated to its XMR caller: BTC's `TO:`/address pairing calls
    /// [`Self::glue_next_line`] directly, while only XMR needs prefixed wrapping.
    #[cfg(feature = "chain-xmr")]
    fn push_prefixed_wrapped(&mut self, prefix: &str, text: &str) -> Result<()> {
        if prefix.len() >= REVIEW_LINE_MAX {
            // A label that alone fills a row: push it, then wrap the value under it.
            self.push_str_preserve_case(prefix)?;
            return self.push_wrapped(text);
        }
        let bytes = text.as_bytes();
        let mut offset = 0usize;
        let mut budget = REVIEW_LINE_MAX - prefix.len();
        let mut first = true;
        while offset < bytes.len() {
            let take = core::cmp::min(budget, bytes.len() - offset);
            let chunk = core::str::from_utf8(&bytes[offset..offset + take])
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
            let mut line = heapless::String::<REVIEW_LINE_MAX>::new();
            if first {
                line.push_str(prefix)
                    .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
            }
            line.push_str(chunk)
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
            if !first {
                // A continuation row belongs with the rows above it (see above).
                self.glue_next_line();
            }
            self.push_str_preserve_case(line.as_str())?;
            offset += take;
            budget = REVIEW_LINE_MAX;
            first = false;
        }
        if text.is_empty() {
            // An empty value must still draw the label: a bare `TO:` row reads as a truncated
            // address, while the caller's own degradation ("address unavailable") is not this
            // helper's decision.
            self.push_str_preserve_case(prefix)?;
        }
        Ok(())
    }

    /// Bit `i` set = line `i` must not open a page. See [`Line::no_break_before`].
    pub fn break_mask(&self) -> u64 {
        let mut mask = 0u64;
        for (i, line) in self.lines.iter().enumerate() {
            if line.no_break_before && i < 64 {
                mask |= 1u64 << i;
            }
        }
        mask
    }
}

/// Digest the exact semantic lines the operator was shown.
///
/// Unified's explicit title is an ordinary first line in [`ReviewView::lines`],
/// so it is committed here even when a carrier renders it in a separate title
/// slot. Legacy and keyed XMR views use the same function.
pub fn review_digest(view: &ReviewView) -> ReviewDigest {
    ReviewDigest::from_canonical_segments(view.lines().iter().map(|line| line.as_str().as_bytes()))
}

/// Whether a page may end at line index `at` (i.e. line `at` may open a page).
///
/// `break_mask` bit `i` set means line `i` must stay with the line above it — the
/// semantic half of pagination, produced by the renderer. Bit 0 is meaningless (the
/// first line always opens page one) and lines past bit 63 are treated as breakable,
/// which is safe because `REVIEW_LINES_MAX` caps the view well under 64.
fn break_allowed(break_mask: u64, at: usize) -> bool {
    at == 0 || at >= 64 || (break_mask >> at) & 1 == 0
}

/// Where the page starting at `start` ends (exclusive), honouring the glue mask.
///
/// The natural end is `start + page_lines`; if the line there must stay with its
/// label, the break walks back to the last allowed boundary. A group longer than a
/// page cannot be kept together — the break then falls at `start + 1` so a page is
/// never empty and the operator can always page forward.
fn next_page_end(start: usize, count: usize, page_lines: usize, break_mask: u64) -> usize {
    if page_lines == 0 {
        return count;
    }
    let mut end = core::cmp::min(start + page_lines, count);
    if end >= count {
        return count;
    }
    while end > start + 1 && !break_allowed(break_mask, end) {
        end -= 1;
    }
    end
}

/// Where the page starting at `start` ends when lines consume actual display rows.
///
/// A zero row budget always advances exactly one line, regardless of `row_cost`. A line
/// that alone exceeds a non-zero `row_budget` still advances exactly one line, leaving the
/// over-budget page visible so the carrier can fail closed instead of looping forever.
fn next_page_end_with_cost(
    lines: &[&str],
    break_mask: u64,
    row_budget: usize,
    row_cost: fn(&str) -> usize,
    start: usize,
) -> usize {
    if row_budget == 0 && start < lines.len() {
        return start + 1;
    }
    let mut end = start;
    let mut rows = 0usize;
    while end < lines.len() {
        let cost = row_cost(lines[end]);
        if cost > row_budget - rows {
            break;
        }
        rows += cost;
        end += 1;
    }
    if end == start && end < lines.len() {
        end += 1;
    }
    if end >= lines.len() {
        return lines.len();
    }
    while end > start + 1 && !break_allowed(break_mask, end) {
        end -= 1;
    }
    end
}

/// Number of pages the operator will page through.
pub fn page_count(count: usize, break_mask: u64, page_lines: usize) -> usize {
    if count == 0 || page_lines == 0 {
        return 1;
    }
    let mut pages = 0usize;
    let mut start = 0usize;
    while start < count {
        start = next_page_end(start, count, page_lines, break_mask);
        pages += 1;
    }
    if pages == 0 {
        1
    } else {
        pages
    }
}

/// `(first, len)` of `page`, honouring the glue mask. Out-of-range pages are empty.
pub fn page_span(count: usize, break_mask: u64, page_lines: usize, page: usize) -> (usize, usize) {
    if count == 0 || page_lines == 0 {
        return (0, 0);
    }
    let mut start = 0usize;
    let mut p = 0usize;
    while start < count && p < page {
        start = next_page_end(start, count, page_lines, break_mask);
        p += 1;
    }
    if start >= count {
        return (start, 0);
    }
    let end = next_page_end(start, count, page_lines, break_mask);
    (start, end - start)
}

/// Number of pages when each line consumes its actual display-row cost.
///
/// Empty input reports one page, matching [`page_count`]. With non-empty input, a zero
/// row budget advances one line per page regardless of `row_cost`, so the carrier can fail
/// closed on each over-budget page. This path performs no allocation; `row_cost` is supplied
/// by the carrier.
pub fn page_count_with_cost(
    lines: &[&str],
    break_mask: u64,
    row_budget: usize,
    row_cost: fn(&str) -> usize,
) -> usize {
    if lines.is_empty() {
        return 1;
    }
    let mut pages = 0usize;
    let mut start = 0usize;
    while start < lines.len() {
        start = next_page_end_with_cost(lines, break_mask, row_budget, row_cost, start);
        pages += 1;
    }
    if pages == 0 {
        1
    } else {
        pages
    }
}

/// `(first, len)` of a zero-based page using actual display-row costs.
///
/// Empty input returns `(0, 0)`. With non-empty input, a zero row budget returns one-line
/// spans regardless of `row_cost`, so the carrier can fail closed on each over-budget page.
/// Out-of-range pages are empty, matching [`page_span`]. This path performs no allocation.
pub fn page_span_with_cost(
    lines: &[&str],
    break_mask: u64,
    row_budget: usize,
    row_cost: fn(&str) -> usize,
    page: usize,
) -> (usize, usize) {
    if lines.is_empty() {
        return (0, 0);
    }
    let mut start = 0usize;
    let mut p = 0usize;
    while start < lines.len() && p < page {
        start = next_page_end_with_cost(lines, break_mask, row_budget, row_cost, start);
        p += 1;
    }
    if start >= lines.len() {
        return (start, 0);
    }
    let end = next_page_end_with_cost(lines, break_mask, row_budget, row_cost, start);
    (start, end - start)
}

/// One amount line: `"<label> <amount> wei"`, in the units the wire carries.
///
/// Fails closed when the line cannot fit one semantic line ([`REVIEW_LINE_MAX`]): a truncated number is a
/// *wrong* number on a screen whose only job is to let someone authorize an exact
/// value, so the review refuses instead of printing a partial figure. (u128 wei
/// values that are absurd for a transfer are the only way to reach that branch.)
#[cfg(feature = "chain-eth")]
fn push_wei(view: &mut ReviewView, label: &str, amount: u128) -> Result<()> {
    view.push_fmt(format_args!("{} {} wei", label, amount))
}

/// Longest prefix of a signed message the review screen shows. Six full lines is
/// enough for the login/attestation messages EIP-191 is used for, and it bounds the
/// stack buffer in [`push_sanitized_message`].
#[cfg(feature = "chain-eth")]
const PERSONAL_MESSAGE_SHOWN_MAX: usize = REVIEW_LINE_MAX * 6;

/// Render arbitrary message bytes as displayable text.
///
/// Printable ASCII is kept as-is and every other byte becomes `.`: a raw newline,
/// escape sequence or Unicode bidi control drawn literally would let a message display
/// as something other than what is signed, and that difference is exactly what this
/// screen exists to expose. The caller always prints the true byte length, and a
/// truncated tail is marked at the end rather than silently cut.
#[cfg(feature = "chain-eth")]
fn push_sanitized_message(view: &mut ReviewView, msg: &[u8]) -> Result<()> {
    let shown = msg.len().min(PERSONAL_MESSAGE_SHOWN_MAX);
    let mut text = heapless::String::<{ PERSONAL_MESSAGE_SHOWN_MAX + 16 }>::new();
    for &b in &msg[..shown] {
        let ch = if (0x20..0x7f).contains(&b) {
            b as char
        } else {
            '.'
        };
        text.push(ch)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    }
    if shown < msg.len() {
        text.push_str(" ..TRUNCATED")
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    }
    view.push_wrapped(&text)
}

/// The PSBT map pool the review parse writes into (an alias so `build` keeps ONE
/// signature on every chain combination).
///
/// `chain-btc` off: there is no record type to carve and every PSBT arm is gone, so
/// the pool degrades to an unused byte span — the ABI shape survives without
/// pretending a BTC type exists.
#[cfg(feature = "chain-btc")]
pub type PsbtRecs<'a> = &'a mut [KvRec];
#[cfg(not(feature = "chain-btc"))]
pub type PsbtRecs<'a> = &'a mut [u8];

/// Key material available to the generic review entry.
///
/// BTC uses `Seed`/`Session` to prove output ownership by deriving the recorded
/// public key and reconstructing the output script. `None` keeps the legacy
/// fingerprint-only compatibility path. ETH pages remain public-data-only; XMR
/// unsigned containers need the Monero view key and therefore accept only
/// [`ReviewKeys::Seed`] or [`ReviewKeys::Session`].
pub enum ReviewKeys<'a> {
    None,
    Seed(&'a [u8; 64]),
    Session(&'a KeySession),
}

/// Caller-owned scratch space for the generic review entry.
///
/// The same layout serves every chain: BTC consumes `arena` / `recs`, ETH
/// consumes `typed_data`, and XMR consumes `sign_ws`.
pub struct ReviewWorkspace<'a> {
    pub arena: &'a mut [u8],
    pub recs: PsbtRecs<'a>,
    pub typed_data: &'a mut [u8],
    pub sign_ws: &'a mut [u8],
}

/// Build a review view with an optional seed or live session.
///
/// This is the Legacy wrapper around [`build_request_with_style`].
pub fn build_request(
    keys: ReviewKeys<'_>,
    type_tag: UrTypeTag,
    payload: &[u8],
    network: Network,
    master_fingerprint: Option<[u8; 4]>,
    ws: ReviewWorkspace<'_>,
) -> Result<ReviewView> {
    build_request_with_style(
        keys,
        type_tag,
        payload,
        network,
        ReviewStyle::Legacy,
        master_fingerprint,
        ws,
    )
}

/// Build a review view with an optional seed or live session and an explicit style.
///
/// This is the chain-dispatching forms boundary shared by carriers. BTC with a
/// seed/session proves every ownership claim against the reconstructed output
/// script; BTC without a key keeps the legacy fingerprint-only compatibility
/// path. XMR borrows the session's stored view key, or derives it from a seed
/// into a zeroizing owner, then forwards `style` to
/// [`build_xmr_request_with_style`]. With no key, XMR keeps [`build`]'s existing
/// `ChainKindUnsupported` refusal.
pub fn build_request_with_style(
    keys: ReviewKeys<'_>,
    type_tag: UrTypeTag,
    payload: &[u8],
    network: Network,
    style: ReviewStyle,
    master_fingerprint: Option<[u8; 4]>,
    ws: ReviewWorkspace<'_>,
) -> Result<ReviewView> {
    #[cfg(feature = "chain-btc")]
    if matches!(type_tag, UrTypeTag::CryptoPsbt | UrTypeTag::Psbt) {
        let policy = btc_utxo_policy(type_tag);
        let seed: Option<&[u8; 64]> = match &keys {
            ReviewKeys::Seed(seed) => Some(seed),
            ReviewKeys::Session(session) => Some(session.seed().expose()),
            ReviewKeys::None => None,
        };
        return match seed {
            Some(seed) => build_btc_keyed_with_style(
                payload,
                network,
                seed,
                master_fingerprint,
                style,
                policy,
                ws.arena,
                ws.recs,
            ),
            None => build_btc_with_policy(
                payload,
                network,
                master_fingerprint.as_ref(),
                style,
                policy,
                ws.arena,
                ws.recs,
            ),
        };
    }

    #[cfg(feature = "chain-xmr")]
    if needs_view_key(type_tag) {
        match keys {
            ReviewKeys::Session(session) => {
                return build_xmr_request_with_style(
                    session.monero().view_sk.expose(),
                    payload,
                    network,
                    ws.sign_ws,
                    style,
                );
            }
            ReviewKeys::Seed(seed) => {
                let key_pair = crate::derivation::monero_reduce_scalar::derive(
                    seed,
                    &crate::derivation::monero_reduce_scalar::MoneroPath::mainnet(0),
                )?;
                let view_sk =
                    crate::curve_primitive::ed25519::scalar_to_secret_bytes(key_pair.view_priv());
                return build_xmr_request_with_style(
                    view_sk.expose(),
                    payload,
                    network,
                    ws.sign_ws,
                    style,
                );
            }
            ReviewKeys::None => {}
        }
    }
    #[cfg(not(feature = "chain-xmr"))]
    let _ = keys;

    build_with_style(
        type_tag,
        payload,
        network,
        style,
        master_fingerprint.as_ref(),
        ws.arena,
        ws.recs,
        ws.typed_data,
    )
}

/// Build the review view for a decoded sign request.
///
/// This is the Legacy wrapper around [`build_with_style`]. BTC follows the
/// dialect policy selected by `type_tag`; use [`build_btc`] for the tagless
/// compatible default.
///
/// `master_fingerprint` (optional) is used to mark outputs that come back to
/// this wallet (change). Without it every output renders as a payment.
///
/// `arena` / `recs` are the PSBT map pools; `typed_data` is the EIP-712 workspace (the
/// pool region followed by the formatter scratch). Every face parses the request into
/// caller memory, so the page adds no allocation of its own — the C-ABI carves all four
/// spans out of one review workspace (`review_ws_len`).
///
/// Chain axis: the arms for chains this build does not carry do not exist, so the
/// request answers the pre-existing `ChainKindUnsupported` instead of being rendered.
pub fn build(
    type_tag: UrTypeTag,
    payload: &[u8],
    network: Network,
    master_fingerprint: Option<&[u8; 4]>,
    arena: &mut [u8],
    recs: PsbtRecs<'_>,
    typed_data: &mut [u8],
) -> Result<ReviewView> {
    build_with_style(
        type_tag,
        payload,
        network,
        ReviewStyle::Legacy,
        master_fingerprint,
        arena,
        recs,
        typed_data,
    )
}

/// Build the review view for a decoded sign request with an explicit style.
///
/// BTC selects the UTXO policy from the type tag: `crypto-psbt` is compatible,
/// while legacy `psbt` requires non-witness evidence. Use [`build_btc`] or
/// [`build_btc_with_style`] when the historical compatible default is required.
/// `style` selects the BTC and ETH presentations here. XMR needs key material
/// and is styled by [`build_request_with_style`] instead.
///
/// `master_fingerprint` (optional) is used to mark outputs that come back to
/// this wallet (change). Without it every output renders as a payment.
///
/// `arena` / `recs` are the PSBT map pools; `typed_data` is the EIP-712 workspace (the
/// pool region followed by the formatter scratch). Every face parses the request into
/// caller memory, so the page adds no allocation of its own — the C-ABI carves all four
/// spans out of one review workspace (`review_ws_len`).
///
/// Chain axis: the arms for chains this build does not carry do not exist, so the
/// request answers the pre-existing `ChainKindUnsupported` instead of being rendered.
#[allow(clippy::too_many_arguments)] // style extends the existing seven-argument review face
pub fn build_with_style(
    type_tag: UrTypeTag,
    payload: &[u8],
    network: Network,
    style: ReviewStyle,
    master_fingerprint: Option<&[u8; 4]>,
    arena: &mut [u8],
    recs: PsbtRecs<'_>,
    typed_data: &mut [u8],
) -> Result<ReviewView> {
    // BTC and ETH consume style here; keyed XMR consumes it in
    // `build_request_with_style`.
    #[cfg(not(any(feature = "chain-btc", feature = "chain-eth")))]
    let _ = style;
    match type_tag {
        #[cfg(feature = "chain-btc")]
        UrTypeTag::CryptoPsbt | UrTypeTag::Psbt => build_btc_with_policy(
            payload,
            network,
            master_fingerprint,
            style,
            btc_utxo_policy(type_tag),
            arena,
            recs,
        ),
        // EIP-712 re-parses the request into the same zero-heap container the sign path
        // uses, so what the page can show and what the signer can sign are decided by one
        // container.
        #[cfg(feature = "chain-eth")]
        UrTypeTag::EthSignRequest => build_eth_with_style(payload, typed_data, style),
        _ => {
            // A chain-less build still has to name what it was handed.
            let _ = (
                arena.len(),
                recs.len(),
                typed_data.len(),
                &payload,
                network,
                master_fingerprint,
            );
            Err(ShlosiloError::new(ShlosiloErrorKind::ChainKindUnsupported))
        }
    }
}

/// PSBT review. `payload` is either the CBOR byte-string shell or the bare PSBT
/// (the UR exits strip the shell; both shapes are legal — same rule as the sign
/// path).
///
/// This is the Legacy wrapper around [`build_btc_with_style`].
#[cfg(feature = "chain-btc")]
pub fn build_btc(
    payload: &[u8],
    network: Network,
    master_fingerprint: Option<&[u8; 4]>,
    arena: &mut [u8],
    recs: &mut [KvRec],
) -> Result<ReviewView> {
    build_btc_with_style(
        payload,
        network,
        master_fingerprint,
        arena,
        recs,
        ReviewStyle::Legacy,
    )
}

/// Build a PSBT review with an explicit presentation style.
///
/// This tagless low-level wrapper keeps the historical compatible UTXO default;
/// tagged review entries select the dialect policy.
#[cfg(feature = "chain-btc")]
#[allow(clippy::too_many_arguments)] // style extends the existing five-argument BTC face
pub fn build_btc_with_style(
    payload: &[u8],
    network: Network,
    master_fingerprint: Option<&[u8; 4]>,
    arena: &mut [u8],
    recs: &mut [KvRec],
    style: ReviewStyle,
) -> Result<ReviewView> {
    build_btc_with_policy(
        payload,
        network,
        master_fingerprint,
        style,
        UtxoPolicy::Compatible,
        arena,
        recs,
    )
}

#[cfg(feature = "chain-btc")]
#[allow(clippy::too_many_arguments)]
fn build_btc_with_policy(
    payload: &[u8],
    network: Network,
    master_fingerprint: Option<&[u8; 4]>,
    style: ReviewStyle,
    policy: UtxoPolicy,
    arena: &mut [u8],
    recs: &mut [KvRec],
) -> Result<ReviewView> {
    use crate::encoding::cbor;
    let psbt_bytes: &[u8] = match cbor::decode(payload) {
        Ok(cbor::Cbor::Bytes(b)) => b,
        _ => payload,
    };
    let psbt = psbt::parse_psbt_any(psbt_bytes, Some(arena), Some(recs))?;
    validate_btc_request(&psbt, policy)?;
    // The PSBT is authoritative about its own network: the derivation coin type
    // (BIP-44 second component, 1 = testnet/signet) decides the address prefix,
    // so a signet wallet's recipients never render as `bc1…`. With no derivation,
    // only a BTC fallback is meaningful; a foreign-chain fallback defaults to
    // Bitcoin mainnet, matching request classification.
    let network = infer_network(&psbt).unwrap_or_else(|| {
        if network.chain_kind() == crate::types::chain_kind::ChainKind::Btc {
            network
        } else {
            Network::BitcoinMainnet
        }
    });
    let facts = collect_btc_facts_impl(&psbt, network, master_fingerprint, None, policy)?;
    match style {
        ReviewStyle::Legacy => render_btc_legacy(&facts),
        ReviewStyle::Unified => render_btc_unified(&facts),
    }
}

/// Keyed PSBT review: fingerprint is only a hint; ownership is proved by
/// seed-derived public key plus exact scriptPubKey reconstruction.
#[cfg(feature = "chain-btc")]
#[allow(clippy::too_many_arguments)] // keyed proof extends the existing BTC review face
fn build_btc_keyed_with_style(
    payload: &[u8],
    network: Network,
    seed: &[u8; 64],
    supplied_fingerprint: Option<[u8; 4]>,
    style: ReviewStyle,
    policy: UtxoPolicy,
    arena: &mut [u8],
    recs: &mut [KvRec],
) -> Result<ReviewView> {
    use crate::encoding::cbor;
    let psbt_bytes: &[u8] = match cbor::decode(payload) {
        Ok(cbor::Cbor::Bytes(b)) => b,
        _ => payload,
    };
    let psbt = psbt::parse_psbt_any(psbt_bytes, Some(arena), Some(recs))?;
    validate_btc_request(&psbt, policy)?;
    let network = infer_network(&psbt).unwrap_or_else(|| {
        if network.chain_kind() == crate::types::chain_kind::ChainKind::Btc {
            network
        } else {
            Network::BitcoinMainnet
        }
    });
    let master_fingerprint =
        crate::derivation::bip32_secp256k1::master_fingerprint_from_seed(seed)?;
    if let Some(supplied) = supplied_fingerprint {
        if supplied != master_fingerprint {
            return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
        }
    }
    let facts = collect_btc_facts_keyed(&psbt, network, seed, master_fingerprint, policy)?;
    match style {
        ReviewStyle::Legacy => render_btc_legacy(&facts),
        ReviewStyle::Unified => render_btc_unified(&facts),
    }
}

#[cfg(feature = "chain-btc")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UtxoPolicy {
    Compatible,
    RequireNonWitness,
}

#[cfg(feature = "chain-btc")]
pub(crate) fn btc_utxo_policy(type_tag: UrTypeTag) -> UtxoPolicy {
    match type_tag {
        UrTypeTag::Psbt => UtxoPolicy::RequireNonWitness,
        _ => UtxoPolicy::Compatible,
    }
}

#[cfg(feature = "chain-btc")]
#[derive(Clone, Copy)]
struct BtcOwnershipProof<'a> {
    seed: &'a [u8; 64],
    master_fingerprint: [u8; 4],
}

#[cfg(feature = "chain-btc")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BtcFee {
    Verified(u64),
    LowerBound(u64),
    OutputsExceedInputs,
}

#[cfg(feature = "chain-btc")]
#[derive(Clone, Copy, Debug)]
struct BtcLocktime {
    value: u32,
    domain: LocktimeDomain,
    ignored: bool,
}

#[cfg(feature = "chain-btc")]
#[derive(Clone, Debug)]
struct BtcOutputFact {
    value: u64,
    owner: Ownership,
    address: heapless::String<REVIEW_LINE_MAX>,
}

/// Limit per-output detail rows to the same global cap enforced before fact
/// collection, so every accepted output is itemized by both Legacy and Unified.
#[cfg(feature = "chain-btc")]
const BTC_DETAIL_OUTPUTS_MAX: usize = REVIEW_OUTPUTS_MAX;

/// One semantic fact set for both BTC presentations. Parsing, ownership,
/// address rendering, fee/risk calculation and metadata live here exactly once;
/// Legacy and Unified only choose line order and labels.
#[cfg(feature = "chain-btc")]
struct BtcReviewFacts {
    in_count: usize,
    out_count: usize,
    internal_count: usize,
    external_count: usize,
    unverified_external_count: usize,
    presigned_external_count: usize,
    account_path: crate::derivation::path::DerivationPath,
    multiple_accounts: bool,
    flags: u16,
    rbf: bool,
    fee: BtcFee,
    fee_rate_hundredths: Option<u64>,
    locktime: Option<BtcLocktime>,
    outputs: heapless::Vec<BtcOutputFact, REVIEW_OUTPUTS_MAX>,
    first_foreign: heapless::String<REVIEW_LINE_MAX>,
    foreign: u128,
    foreign_count: usize,
    change: u128,
    change_count: usize,
    own_receive: u128,
    own_receive_count: usize,
    unclassified_count: usize,
    totals_overflow: bool,
}

#[cfg(feature = "chain-btc")]
fn resolve_review_utxo<'a>(
    input_map: psbt::KvMap<'a>,
    prev_out: &crate::chain::btc::p2wpkh::OutPoint,
    policy: UtxoPolicy,
) -> Result<(
    u64,
    psbt::UtxoEvidence,
    crate::types::wire_bytes::WireBytes<'a>,
)> {
    let (evidence, utxo) = psbt::resolve_utxo(input_map, prev_out);
    match evidence {
        psbt::UtxoEvidence::Conflict => {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))
        }
        psbt::UtxoEvidence::Missing => {
            return Err(ShlosiloError::new(ShlosiloErrorKind::PrevoutMissing))
        }
        psbt::UtxoEvidence::DeclaredWitness if policy == UtxoPolicy::RequireNonWitness => {
            return Err(ShlosiloError::new(ShlosiloErrorKind::PrevoutMissing))
        }
        psbt::UtxoEvidence::VerifiedNonWitness | psbt::UtxoEvidence::DeclaredWitness => {}
    }
    let (amount, script) =
        utxo.ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::PrevoutMissing))?;
    if amount > psbt::MAX_MONEY_SATS {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    Ok((amount, evidence, script))
}

/// Shared fail-closed BTC request gate.
///
/// Every review, classification/preflight, and direct-signing entry calls this
/// immediately after PSBT parsing, before network/account/key derivation and
/// before any output write. UTXO evidence and amount policy remain exactly as
/// Task 1B.2 defined them; the structural checks added here make unsupported
/// requests impossible to render or sign.
#[cfg(feature = "chain-btc")]
pub(crate) fn validate_btc_request(psbt: &Psbt<'_>, policy: UtxoPolicy) -> Result<()> {
    if psbt.unsigned_tx.inputs.is_empty() || psbt.unsigned_tx.outputs.is_empty() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    if psbt.unsigned_tx.outputs.len() > REVIEW_OUTPUTS_MAX {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }

    // Duplicate outpoints are ambiguous spend authority. Compare both txid and
    // vout against every prior input without allocating a second collection.
    for (index, input) in psbt.unsigned_tx.inputs.iter().enumerate() {
        for prior in psbt.unsigned_tx.inputs[..index].iter() {
            if prior.prev_out.txid == input.prev_out.txid
                && prior.prev_out.vout == input.prev_out.vout
            {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
        }
    }

    for out in psbt.unsigned_tx.outputs.iter() {
        let script = crate::types::wire_bytes::wire_slice(&out.script_pubkey);
        btc_script::parse_shape(script)?;
        if out.value > psbt::MAX_MONEY_SATS {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
    }

    for index in 0..psbt.unsigned_tx.inputs.len() {
        let map = psbt
            .input_map_checked(index)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        let prev_out = psbt.unsigned_tx.inputs[index].prev_out.clone();
        let (_amount, _evidence, spent_script) = resolve_review_utxo(map, &prev_out, policy)?;
        let sighash = psbt::input_sighash_type(map)?;
        let taproot =
            crate::chain::btc::spent::is_p2tr(crate::types::wire_bytes::wire_slice(&spent_script));
        match (taproot, sighash) {
            (true, None | Some(0x00 | 0x01)) | (false, None | Some(0x01)) => {}
            _ => return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
        }
    }
    Ok(())
}

#[cfg(feature = "chain-btc")]
#[cfg(test)]
fn collect_btc_facts(
    psbt: &Psbt<'_>,
    network: Network,
    master_fingerprint: Option<&[u8; 4]>,
) -> Result<BtcReviewFacts> {
    collect_btc_facts_impl(
        psbt,
        network,
        master_fingerprint,
        None,
        UtxoPolicy::Compatible,
    )
}

#[cfg(feature = "chain-btc")]
fn collect_btc_facts_keyed(
    psbt: &Psbt<'_>,
    network: Network,
    seed: &[u8; 64],
    master_fingerprint: [u8; 4],
    policy: UtxoPolicy,
) -> Result<BtcReviewFacts> {
    collect_btc_facts_impl(
        psbt,
        network,
        None,
        Some(BtcOwnershipProof {
            seed,
            master_fingerprint,
        }),
        policy,
    )
}

#[cfg(feature = "chain-btc")]
#[derive(Clone, Copy)]
enum BtcInputDerivationKey {
    Compressed([u8; 33]),
    XOnly([u8; 32]),
}

#[cfg(feature = "chain-btc")]
fn parse_standard_input_derivation(
    key: &[u8],
    value: &[u8],
) -> Option<(
    [u8; 4],
    crate::derivation::path::DerivationPath,
    BtcInputDerivationKey,
)> {
    use crate::derivation::path::DerivationPath;

    if key.len() != 34 || value.len() < 4 || !(value.len() - 4).is_multiple_of(4) {
        return None;
    }
    let mut compressed = [0u8; 33];
    compressed.copy_from_slice(&key[1..34]);
    crate::curve_primitive::secp256k1::point_from_compressed(&compressed).ok()?;
    let mut fingerprint = [0u8; 4];
    fingerprint.copy_from_slice(&value[..4]);
    let path = DerivationPath::from_flat(
        value[4..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_le_bytes(*chunk)),
    )
    .ok()?;
    Some((
        fingerprint,
        path,
        BtcInputDerivationKey::Compressed(compressed),
    ))
}

#[cfg(feature = "chain-btc")]
fn btc_input_is_presigned(map: psbt::KvMap<'_>) -> bool {
    use crate::chain::btc::psbt::input_type;

    map.iter().any(|kv| {
        matches!(
            kv.key.first(),
            Some(
                &input_type::PARTIAL_SIG
                    | &input_type::FINAL_SCRIPT_SIG
                    | &input_type::FINAL_SCRIPTWITNESS
                    | &input_type::TAP_KEY_SIG
                    | &input_type::TAP_SCRIPT_SIG
            )
        )
    })
}

#[cfg(feature = "chain-btc")]
fn btc_input_path_is_internal(path: &crate::derivation::path::DerivationPath) -> bool {
    let elements = path.as_slice();
    elements.len() >= 2 && matches!(elements[elements.len() - 2].value(), 0 | 1)
}

#[cfg(feature = "chain-btc")]
fn btc_input_account_path(
    path: &crate::derivation::path::DerivationPath,
) -> crate::derivation::path::DerivationPath {
    use crate::derivation::path::DerivationPath;

    let account_len = path.len().saturating_sub(2);
    DerivationPath::from_indices(&path.as_slice()[..account_len]).unwrap_or(DerivationPath::empty())
}

#[cfg(feature = "chain-btc")]
fn note_internal_input_account(
    path: &crate::derivation::path::DerivationPath,
    common_account: &mut Option<crate::derivation::path::DerivationPath>,
    multiple_accounts: &mut bool,
) {
    let account = btc_input_account_path(path);
    match *common_account {
        None => *common_account = Some(account),
        Some(previous) if previous != account => *multiple_accounts = true,
        Some(_) => {}
    }
}

/// Prove one possibly-owned input record from seed to recorded public key and
/// then to the complete spent script. Fingerprint-only classification is kept
/// only on the explicit legacy unkeyed path.
#[cfg(feature = "chain-btc")]
fn prove_btc_input_derivation(
    key: BtcInputDerivationKey,
    path: &crate::derivation::path::DerivationPath,
    spent_script: &[u8],
    proof: &BtcOwnershipProof<'_>,
) -> Result<()> {
    let secret = zeroize::Zeroizing::new(crate::derivation::bip32_secp256k1::derive_from_seed(
        proof.seed, path,
    )?);
    let derived = crate::curve_primitive::secp256k1::point_to_compressed(
        &crate::curve_primitive::secp256k1::base_mul(&secret),
    );
    match key {
        BtcInputDerivationKey::Compressed(record_key) => {
            if derived != record_key {
                return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
            }
            prove_compressed_output_script(spent_script, &derived)
        }
        BtcInputDerivationKey::XOnly(record_key) => {
            if derived[1..] != record_key {
                return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
            }
            prove_xonly_output_script(spent_script, &record_key)
        }
    }
}

/// Classify one input and fold every proved internal record into the common
/// account summary. `false` means external; the caller applies the approved
/// presigned / verified / unverified precedence.
#[cfg(feature = "chain-btc")]
fn classify_btc_input(
    map: psbt::KvMap<'_>,
    spent_script: &[u8],
    master_fingerprint: Option<&[u8; 4]>,
    ownership_proof: Option<BtcOwnershipProof<'_>>,
    common_account: &mut Option<crate::derivation::path::DerivationPath>,
    multiple_accounts: &mut bool,
) -> Result<bool> {
    use crate::chain::btc::psbt::input_type;
    use crate::derivation::path::DerivationPath;

    if ownership_proof.is_none() && master_fingerprint.is_none() {
        return Ok(false);
    }
    let possibly_owned = |fingerprint: [u8; 4]| match ownership_proof {
        Some(proof) => fingerprint == [0u8; 4] || fingerprint == proof.master_fingerprint,
        None => {
            master_fingerprint.is_some_and(|ours| fingerprint == [0u8; 4] || fingerprint == *ours)
        }
    };
    let mut internal = false;
    let mut note = |path: &DerivationPath| {
        internal = true;
        note_internal_input_account(path, common_account, multiple_accounts);
    };

    if crate::chain::btc::spent::is_p2tr(spent_script) {
        // The shared Taproot parser intentionally selects the keypath record.
        // Validate every 0x16 key shape first so a bare/oversized record cannot
        // disappear through that parser's selection filter.
        for kv in map
            .iter()
            .filter(|kv| kv.key.first() == Some(&input_type::TAP_BIP32_DERIVATION))
        {
            if kv.key.len() != 33 {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            let mut compressed = [0u8; 33];
            compressed[0] = 0x02;
            compressed[1..].copy_from_slice(&kv.key[1..33]);
            crate::curve_primitive::secp256k1::point_from_compressed(&compressed)
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        }
        let Some((fingerprint, tap)) = psbt::get_tap_bip32_derivation(map)? else {
            return Ok(false);
        };
        if !possibly_owned(fingerprint) {
            return Ok(false);
        }
        let path = DerivationPath::from_flat(tap.elements[..tap.depth as usize].iter().copied())
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if let Some(proof) = ownership_proof {
            prove_btc_input_derivation(
                BtcInputDerivationKey::XOnly(tap.key_x),
                &path,
                spent_script,
                &proof,
            )?;
        }
        if btc_input_path_is_internal(&path) {
            note(&path);
        }
        return Ok(internal);
    }

    for kv in map
        .iter()
        .filter(|kv| kv.key.first() == Some(&input_type::BIP32_DERIVATION))
    {
        let (fingerprint, path, key) = parse_standard_input_derivation(kv.key, kv.value)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if !possibly_owned(fingerprint) {
            continue;
        }
        if let Some(proof) = ownership_proof {
            prove_btc_input_derivation(key, &path, spent_script, &proof)?;
        }
        if btc_input_path_is_internal(&path) {
            note(&path);
        }
    }
    Ok(internal)
}

#[cfg(feature = "chain-btc")]
fn collect_btc_facts_impl(
    psbt: &Psbt<'_>,
    network: Network,
    master_fingerprint: Option<&[u8; 4]>,
    ownership_proof: Option<BtcOwnershipProof<'_>>,
    policy: UtxoPolicy,
) -> Result<BtcReviewFacts> {
    let in_count = psbt.unsigned_tx.inputs.len();
    let out_count = psbt.unsigned_tx.outputs.len();
    let mut flags = 0u16;

    // Inputs: total value, declared-amount tracking, and RBF signalling.
    // Each input is bounded by MAX_MONEY_SATS and the vector by BT_TX_INPUTS_MAX,
    // so the maximum possible sum fits u64 under every current profile. Keep the
    // runtime checked refusal as defense in depth for future cap changes.
    const _: () = assert!(
        psbt::MAX_MONEY_SATS <= u64::MAX / crate::chain::btc::p2wpkh::BT_TX_INPUTS_MAX as u64
    );
    let mut total_in = 0u64;
    let mut any_amount_declared = false;
    let mut rbf = false;
    let mut internal_count = 0usize;
    let mut external_count = 0usize;
    let mut unverified_external_count = 0usize;
    let mut presigned_external_count = 0usize;
    let mut common_account = None;
    let mut multiple_accounts = false;
    for i in 0..in_count {
        let map = psbt
            .input_map_checked(i)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        let prev_out = psbt.unsigned_tx.inputs[i].prev_out.clone();
        // One resolver decides both provenance and dual-field consistency.
        let (amount, evidence, spent_script) = resolve_review_utxo(map, &prev_out, policy)?;
        if evidence == psbt::UtxoEvidence::DeclaredWitness {
            // Declared amounts can only understate the input total, so the fee is a lower bound.
            any_amount_declared = true;
        }
        total_in = total_in
            .checked_add(amount)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if psbt.unsigned_tx.inputs[i].sequence < 0xffff_fffe {
            rbf = true;
        }

        let internal = classify_btc_input(
            map,
            crate::types::wire_bytes::wire_slice(&spent_script),
            master_fingerprint,
            ownership_proof,
            &mut common_account,
            &mut multiple_accounts,
        )?;
        if internal {
            internal_count += 1;
        } else if btc_input_is_presigned(map) {
            presigned_external_count += 1;
        } else if evidence == psbt::UtxoEvidence::VerifiedNonWitness {
            external_count += 1;
        } else {
            unverified_external_count += 1;
        }
    }
    if unverified_external_count > 0 {
        flags |= flag::UNVERIFIED_EXTERNAL_INPUT;
    }
    if multiple_accounts {
        flags |= flag::MULTIPLE_ACCOUNTS;
    }

    // Outputs: aggregate every accepted output, retain all of them for both
    // review styles, and keep the first foreign address for the summary.
    let mut total_out = 0u64;
    let mut outputs: heapless::Vec<BtcOutputFact, REVIEW_OUTPUTS_MAX> = heapless::Vec::new();
    let mut first_foreign = heapless::String::<REVIEW_LINE_MAX>::new();
    let mut foreign = 0u128;
    let mut foreign_count = 0usize;
    let mut change = 0u128;
    let mut change_count = 0usize;
    let mut own_receive = 0u128;
    let mut own_receive_count = 0usize;
    let mut unclassified_count = 0usize;
    let mut totals_overflow = false;
    for (i, out) in psbt.unsigned_tx.outputs.iter().enumerate() {
        if out.value > psbt::MAX_MONEY_SATS {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        total_out = total_out
            .checked_add(out.value)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        let spk = crate::types::wire_bytes::wire_slice(&out.script_pubkey);
        let owner = match ownership_proof {
            Some(proof) => {
                let map = psbt
                    .output_map_checked(i)
                    .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
                keyed_output_ownership(map, spk, &proof)?
            }
            None => match (master_fingerprint, psbt.output_map_checked(i)) {
                (Some(ours), Some(map)) => legacy_output_ownership(map, ours),
                _ => Ownership::Foreign,
            },
        };
        match owner {
            Ownership::Foreign => {
                if let Some(total) = foreign.checked_add(u128::from(out.value)) {
                    foreign = total;
                } else {
                    totals_overflow = true;
                }
                foreign_count += 1;
            }
            Ownership::OwnChange => {
                if let Some(total) = change.checked_add(u128::from(out.value)) {
                    change = total;
                } else {
                    totals_overflow = true;
                }
                change_count += 1;
            }
            Ownership::OwnReceive => {
                if let Some(total) = own_receive.checked_add(u128::from(out.value)) {
                    own_receive = total;
                } else {
                    totals_overflow = true;
                }
                own_receive_count += 1;
            }
            Ownership::Unreadable => unclassified_count += 1,
        }

        let first_foreign_row = owner == Ownership::Foreign && foreign_count == 1;
        let detail_row = outputs.len() < REVIEW_OUTPUTS_MAX;
        if detail_row || first_foreign_row {
            let address = btc_script::render(spk, network)?;
            let mut text = heapless::String::<REVIEW_LINE_MAX>::new();
            text.push_str(<_ as AsRef<str>>::as_ref(&address))
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
            if first_foreign_row {
                first_foreign = text.clone();
            }
            if detail_row {
                outputs
                    .push(BtcOutputFact {
                        value: out.value,
                        owner,
                        address: text,
                    })
                    .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
            }
        }
    }
    let fee = if total_in >= total_out {
        let fee = total_in - total_out;
        if any_amount_declared {
            flags |= flag::FEE_UNVERIFIED;
            BtcFee::LowerBound(fee)
        } else {
            BtcFee::Verified(fee)
        }
    } else if any_amount_declared {
        // A witness declaration may understate the real input value. Zero is
        // the only sound lower bound when the declared total is below outputs;
        // do not claim that the transaction itself is overspent.
        flags |= flag::FEE_UNVERIFIED;
        BtcFee::LowerBound(0)
    } else {
        flags |= flag::FEE_GT_AMOUNT;
        BtcFee::OutputsExceedInputs
    };
    if let BtcFee::Verified(fee) | BtcFee::LowerBound(fee) = fee {
        if fee > HIGH_FEE_SATS {
            flags |= flag::HIGH_FEE;
        }
        if psbt.unsigned_tx.outputs.iter().all(|out| out.value < fee) {
            flags |= flag::FEE_GT_AMOUNT;
        }
    }
    // An unsigned transaction has no witness yet, so the fee rate is an estimate.
    let fee_rate_hundredths = match fee {
        BtcFee::Verified(fee) | BtcFee::LowerBound(fee) => estimated_weight(psbt).and_then(|wu| {
            let vb = wu.div_ceil(4);
            (vb > 0).then(|| fee_rate_hundredths(fee, wu))
        }),
        BtcFee::OutputsExceedInputs => None,
    };
    // RBF is operational, not a security warning.
    if rbf {
        flags |= flag::RBF;
    }
    // Report locktime; consensus ignores it when every input is final.
    let locktime = (psbt.unsigned_tx.lock_time != 0).then(|| BtcLocktime {
        value: psbt.unsigned_tx.lock_time,
        domain: locktime_domain(psbt.unsigned_tx.lock_time),
        ignored: all_inputs_final(psbt),
    });

    Ok(BtcReviewFacts {
        in_count,
        out_count,
        internal_count,
        external_count,
        unverified_external_count,
        presigned_external_count,
        account_path: common_account.unwrap_or(crate::derivation::path::DerivationPath::empty()),
        multiple_accounts,
        flags,
        rbf,
        fee,
        fee_rate_hundredths,
        locktime,
        outputs,
        first_foreign,
        foreign,
        foreign_count,
        change,
        change_count,
        own_receive,
        own_receive_count,
        unclassified_count,
        totals_overflow,
    })
}

#[cfg(feature = "chain-btc")]
fn btc_facts_flags(facts: &BtcReviewFacts) -> u16 {
    facts.flags
        | if facts.change_count > 2 {
            flag::EXCESS_CHANGE
        } else {
            0
        }
}

#[cfg(feature = "chain-btc")]
fn push_btc_input_facts(view: &mut ReviewView, facts: &BtcReviewFacts) -> Result<()> {
    view.push_fmt(format_args!(
        "inputs internal {} external {} unverified {} presigned {}",
        facts.internal_count,
        facts.external_count,
        facts.unverified_external_count,
        facts.presigned_external_count
    ))?;
    if facts.multiple_accounts || facts.internal_count == 0 {
        view.push_str("account unknown")
    } else {
        view.push_fmt(format_args!("account {:?}", facts.account_path))
    }
}

#[cfg(feature = "chain-btc")]
fn push_btc_warnings(view: &mut ReviewView, flags: u16) -> Result<()> {
    push_warnings(view, flags)
}

#[cfg(feature = "chain-btc")]
fn push_btc_fee_line(view: &mut ReviewView, fee: BtcFee) -> Result<()> {
    match fee {
        BtcFee::Verified(amount) => view.push_fmt(format_args!("fee {} sats", amount)),
        BtcFee::LowerBound(amount) => view.push_fmt(format_args!("fee >= {} sats", amount)),
        BtcFee::OutputsExceedInputs => view.push_str("fee: outputs exceed inputs"),
    }
}

#[cfg(feature = "chain-btc")]
fn push_btc_fee_rate(view: &mut ReviewView, hundredths: Option<u64>) -> Result<()> {
    if let Some(hundredths) = hundredths {
        view.push_fmt(format_args!(
            "fee rate ~{}.{:02} sat/vB",
            hundredths / 100,
            hundredths % 100
        ))?;
    }
    Ok(())
}

#[cfg(feature = "chain-btc")]
fn push_btc_locktime(view: &mut ReviewView, locktime: Option<BtcLocktime>) -> Result<()> {
    if let Some(locktime) = locktime {
        let domain = match locktime.domain {
            LocktimeDomain::Height => "height",
            LocktimeDomain::Time => "time",
        };
        if locktime.ignored {
            view.push_fmt(format_args!(
                "locktime {} {} ignored",
                locktime.value, domain
            ))?;
        } else {
            view.push_fmt(format_args!("locktime {} {}", locktime.value, domain))?;
        }
    }
    Ok(())
}

#[cfg(feature = "chain-btc")]
fn push_btc_replaceable(view: &mut ReviewView, rbf: bool) -> Result<()> {
    view.push_fmt(format_args!(
        "replaceable {}",
        if rbf { "yes" } else { "no" }
    ))
}

#[cfg(feature = "chain-btc")]
fn push_btc_output_details(
    view: &mut ReviewView,
    facts: &BtcReviewFacts,
    limit: usize,
) -> Result<()> {
    for output in facts.outputs.iter().take(limit) {
        view.push_fmt(format_args!(
            "{} {} sats",
            match output.owner {
                Ownership::OwnChange => "change",
                Ownership::OwnReceive => "to you",
                Ownership::Foreign => "send",
                Ownership::Unreadable => "unclassified",
            },
            output.value
        ))?;
        view.push_wrapped(output.address.as_str())?;
    }
    Ok(())
}

#[cfg(feature = "chain-btc")]
fn render_btc_legacy(facts: &BtcReviewFacts) -> Result<ReviewView> {
    let mut view = ReviewView::new();
    let flags = btc_facts_flags(facts);
    view.push_fmt(format_args!(
        "in {} / out {}",
        facts.in_count, facts.out_count
    ))?;
    push_btc_input_facts(&mut view, facts)?;
    push_btc_fee_line(&mut view, facts.fee)?;
    push_btc_fee_rate(&mut view, facts.fee_rate_hundredths)?;
    push_btc_locktime(&mut view, facts.locktime)?;
    push_btc_replaceable(&mut view, facts.rbf)?;
    push_btc_warnings(&mut view, flags)?;
    push_btc_output_details(&mut view, facts, BTC_DETAIL_OUTPUTS_MAX)?;
    view.flags = flags;
    view.input_count = facts.in_count as u8;
    view.output_count = facts.out_count as u8;
    Ok(view)
}

#[cfg(feature = "chain-btc")]
fn render_btc_summary(facts: &BtcReviewFacts, unified_flags: u16) -> Result<ReviewView> {
    let mut summary = ReviewView::new();
    summary.push_str("BITCOIN")?;
    push_btc_warnings(&mut summary, unified_flags)?;
    summary.push_fmt(format_args!(
        "in {} / out {}",
        facts.in_count, facts.out_count
    ))?;
    push_btc_input_facts(&mut summary, facts)?;
    if facts.foreign_count > 0 {
        summary.push_fmt(format_args!("SEND {} SATS", facts.foreign))?;
    }
    push_btc_fee_line(&mut summary, facts.fee)?;
    if facts.foreign_count > 0 {
        summary.push_str("TO:")?;
        summary.glue_next_line();
        summary.push_str_preserve_case(facts.first_foreign.as_str())?;
    }
    if facts.change_count > 0 {
        summary.push_fmt(format_args!("CHANGE {} SATS", facts.change))?;
    }
    if facts.own_receive_count > 0 {
        summary.push_fmt(format_args!("TO YOU {} SATS", facts.own_receive))?;
    }
    if facts.unclassified_count > 0 {
        summary.push_fmt(format_args!(
            "UNCLASSIFIED {} OUTPUTS",
            facts.unclassified_count
        ))?;
    }
    Ok(summary)
}

/// Unified BTC: a summary followed by the shared detail facts. Risk rows
/// appear once, at the top of the summary.
#[cfg(feature = "chain-btc")]
fn render_btc_unified(facts: &BtcReviewFacts) -> Result<ReviewView> {
    if facts.totals_overflow {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let summary = render_btc_summary(facts, btc_facts_flags(facts))?;

    let mut view = ReviewView::new();
    for line in summary.lines() {
        view.lines
            .push(line.clone())
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    }
    push_btc_fee_rate(&mut view, facts.fee_rate_hundredths)?;
    push_btc_locktime(&mut view, facts.locktime)?;
    push_btc_replaceable(&mut view, facts.rbf)?;
    push_btc_output_details(&mut view, facts, REVIEW_OUTPUTS_MAX)?;
    view.flags = btc_facts_flags(facts);
    view.input_count = facts.in_count as u8;
    view.output_count = facts.out_count as u8;
    Ok(view)
}

/// Fee rate in **hundredths** of a sat/vB, rounded.
///
/// Two decimals because that is the resolution wallets show (Sparrow prints 1.45)
/// and the operator compares our line against theirs: `1.4` next to their `1.45`
/// reads as a disagreement when it is only rounding.
///
/// Integer arithmetic on purpose (no_std, no floats, deterministic): `fee * 400` is
/// carried in `u128` so the division rounds exactly once and the final conversion
/// saturates at `u64::MAX`. Calibrated against
/// real transactions on chain: (105 sat, 860 WU) -> 12 = 0.12? no: 100ths,
/// (55 sat, 446 WU) -> 49 = 0.49 (chain 0.495), (218 sat, 664 WU) -> 131 = 1.31
/// (chain 1.317), (225 sat, ~155 vB) -> 145 = 1.45 (operator's mainnet run).
pub fn fee_rate_hundredths(fee: u64, wu: u32) -> u64 {
    let wu = u128::from(wu);
    if wu == 0 {
        return 0;
    }
    // fee / (wu/4) * 100 = fee * 400 / wu
    let hundredths = (u128::from(fee) * 400 + wu / 2) / wu;
    u64::try_from(hundredths).unwrap_or(u64::MAX)
}

/// Estimated transaction weight from the script types the PSBT discloses.
///
/// The model is the same one Sparrow uses (`drongo Transaction.getWeightUnits()`:
/// version 16 WU + marker/flag 2 + count varints × 4 + serialized inputs × 4 +
/// serialized outputs × 4 + witness bytes + locktime 16), applied to *estimated*
/// element sizes because an unsigned transaction has no witness yet.
///
/// ECDSA signatures are taken as **71 bytes** (low-S DER + sighash byte): our device
/// normalises S, so its own signature is 70-71 bytes rather than the 72 a naive model
/// assumes. That single byte is worth ~4 WU on a 1-in/2-out transaction, and it is the
/// whole difference the operator saw between our 1.74 and Sparrow's 1.75 (which the
/// wallet measured on the signed bytes).
///
/// Per-input weights: P2WPKH 271, P2TR key-path 230 (schnorr is fixed 64 + sighash,
/// no DER slack), P2SH-P2WPKH 363, P2PKH 588. Per-output: P2WPKH 124, P2SH 128,
/// P2TR 172, P2PKH 136. Base overhead 42 (10.5 vB).
///
/// `None` when any input or output has a script type we cannot price: a fee rate
/// computed from a partial picture is worse than no fee rate.
#[cfg(feature = "chain-btc")]
fn estimated_weight(psbt: &Psbt<'_>) -> Option<u32> {
    // Base overhead = 10 bytes × 4 = 40 WU (version 4 + locktime 4 + the two count
    // varints 1+1), plus the 2 WU marker/flag pair **only when the transaction has a
    // witness section at all**. A spend whose inputs are all legacy P2PKH serializes
    // without marker/flag, so charging 42 was 2 WU of pure fiction — measured on a
    // real mainnet legacy spend (2026-11-14): 1 P2PKH in / 1 P2WPKH out weighs 756 WU
    // (vs 756 with 40 + 592 + 124, 758 with 42 + 588 + 124).
    //
    // 44 was an over-estimate that cost a full sat/vB step on small transactions:
    // 192 sat over a 1-in/2-out nested-segwit tx read `~1.16` while Sparrow showed
    // 1.17 (operator report, 2026-11-11). With 42 those agree.
    let mut wu: u32 = 40;
    let mut any_witness_input = false;
    for i in 0..psbt.unsigned_tx.inputs.len() {
        let map = psbt.input_map_checked(i)?;
        // 0x00 (NON_WITNESS_UTXO) accepts legacy inputs as well; without it the
        // fee-rate line would vanish for every P2PKH request.
        let prev_out = psbt.unsigned_tx.inputs[i].prev_out.clone();
        let (_, spk) = psbt::get_utxo_any(map, &prev_out)?;
        let spk = crate::types::wire_bytes::wire_slice(&spk);
        if !matches!(spk, [0x76, 0xa9, 0x14, _h @ .., 0x88, 0xac] if _h.len() == 20) {
            any_witness_input = true;
        }
        wu = wu.checked_add(script_weight(spk, true)?)?;
    }
    if any_witness_input {
        wu = wu.checked_add(2)?;
    }
    for out in psbt.unsigned_tx.outputs.iter() {
        let spk = crate::types::wire_bytes::wire_slice(&out.script_pubkey);
        wu = wu.checked_add(script_weight(spk, false)?)?;
    }
    Some(wu)
}

/// Weight unit cost of spending (input) or creating (output) one script type.
#[cfg(feature = "chain-btc")]
fn script_weight(spk: &[u8], input: bool) -> Option<u32> {
    let kind = match spk {
        [0x00, 0x14, h @ ..] if h.len() == 20 => {
            if input {
                271
            } else {
                124
            }
        } // P2WPKH
        [0x51, 0x20, x @ ..] if x.len() == 32 => {
            if input {
                230
            } else {
                172
            }
        } // P2TR key path
        [0xa9, 0x14, h @ .., 0x87] if h.len() == 20 => {
            if input {
                363
            } else {
                128
            }
        } // P2SH(-P2WPKH)
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => {
            if input {
                // 148 serialized bytes: outpoint 36 + scriptSig len 1 + scriptSig 107
                // + sequence 4. The scriptSig is `<push 72-byte sig><push 33-byte key>`,
                // i.e. the sig element is modelled at its low-S maximum (DER 71 +
                // hash type) rather than the 71 a witness element gets away with:
                // a legacy signature byte costs 4 WU (base serialization), not 1.
                592
            } else {
                136
            }
        } // P2PKH
        _ => return None,
    };
    Some(kind)
}

/// Network implied by the inputs' BIP-44 coin type (1 → testnet/signet).
///
/// Reviewed as "the PSBT tells us where it lives": wallets put the coin type in
/// the derivation path they hand the signer, and a mismatched address prefix is
/// exactly the kind of error the operator would mis-read.
#[cfg(feature = "chain-btc")]
pub(crate) fn infer_network(psbt: &Psbt<'_>) -> Option<Network> {
    for i in 0..psbt.unsigned_tx.inputs.len() {
        let map = psbt.input_map_checked(i)?;
        let mut coin: Option<u32> = None;
        // A taproot-only PSBT carries its paths under 0x16; reading just 0x02 would
        // fall back to the caller's network and render a signet address as `bc1…`.
        if coin.is_none() {
            if let Ok(Some((_, tap))) = psbt::get_tap_bip32_derivation(map) {
                let d = tap.depth as usize;
                if d >= 2 {
                    coin = Some(tap.elements[1] & 0x7fff_ffff);
                }
            }
        }
        for kv in map.iter() {
            if kv.key.first() != Some(&psbt::input_type::BIP32_DERIVATION) || kv.value.len() < 12 {
                continue;
            }
            // value = fingerprint(4) || path elements (u32 LE each)
            let elems = &kv.value[4..];
            if elems.len() >= 8 {
                coin = Some(
                    u32::from_le_bytes([elems[4], elems[5], elems[6], elems[7]]) & 0x7fff_ffff,
                );
                break;
            }
        }
        if let Some(c) = coin {
            return Some(if c == 1 {
                Network::BitcoinTestnet
            } else {
                Network::BitcoinMainnet
            });
        }
    }
    None
}

/// `nLockTime` >= this value is a unix timestamp, below it a block height
/// (Bitcoin consensus; same constant as `chain::btc::summary`).
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// Every input final? Then `nLockTime` is ignored by consensus entirely.
#[cfg(feature = "chain-btc")]
fn all_inputs_final(psbt: &Psbt<'_>) -> bool {
    psbt.unsigned_tx
        .inputs
        .iter()
        .all(|i| i.sequence == 0xffff_ffff)
}

/// Which consensus domain a non-zero `nLockTime` belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LocktimeDomain {
    /// Block height: final once the chain passes it.
    Height,
    /// Unix timestamp: final once wall-clock time passes it.
    Time,
}

/// Classify `nLockTime` (>= 500M is a timestamp, below is a height).
pub fn locktime_domain(lock_time: u32) -> LocktimeDomain {
    if lock_time >= LOCKTIME_THRESHOLD {
        LocktimeDomain::Time
    } else {
        LocktimeDomain::Height
    }
}

/// Fixed-vocabulary warning rows for the risk flags.
///
/// One flag = one row, and the row is emitted only when the flag is set. Text is
/// a closed vocabulary (ASCII, no payload content): the operator reads "what
/// kind of risk", not a rendered payload field. Ordering is fixed so the eye
/// finds the same warning in the same place on every transaction.
#[cfg(any(feature = "chain-btc", feature = "chain-eth"))]
fn warn_lines(flags: u16) -> [Option<&'static str>; 8] {
    [
        if flags & flag::SIGHASH_UNSAFE != 0 {
            Some("WARN: SIGHASH NOT ALL")
        } else {
            None
        },
        if flags & flag::FEE_GT_AMOUNT != 0 {
            Some("WARN: FEE OVER AMOUNT")
        } else {
            None
        },
        if flags & flag::HIGH_FEE != 0 {
            Some("WARN: HIGH FEE")
        } else {
            None
        },
        if flags & flag::UNKNOWN_CALLDATA != 0 {
            Some("WARN: UNKNOWN CALL")
        } else {
            None
        },
        if flags & flag::MANY_OUTPUTS != 0 {
            Some("WARN: OUTPUTS NOT LISTED")
        } else {
            None
        },
        if flags & flag::UNVERIFIED_EXTERNAL_INPUT != 0 {
            Some("WARN: UNVERIFIED EXTERNAL INPUT")
        } else {
            None
        },
        if flags & flag::MULTIPLE_ACCOUNTS != 0 {
            Some("WARN: MULTIPLE ACCOUNTS")
        } else {
            None
        },
        if flags & flag::EXCESS_CHANGE != 0 {
            Some("WARN: EXCESS CHANGE OUTPUTS")
        } else {
            None
        },
    ]
}

#[cfg(any(feature = "chain-btc", feature = "chain-eth"))]
fn push_warnings(view: &mut ReviewView, flags: u16) -> Result<()> {
    for warning in warn_lines(flags).into_iter().flatten() {
        view.push_str(warning)?;
    }
    Ok(())
}

/// An output belongs to us when its output-map BIP32_DERIVATION carries our
/// master fingerprint. Absent fingerprint or absent record → treated as foreign
/// (a payment), which is the conservative reading for a review screen.
/// Who owns an output, as far as the PSBT itself can tell us.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(feature = "chain-btc")]
enum Ownership {
    /// No derivation record for us: money leaving to someone else.
    Foreign,
    /// Our own key on the **external** chain (`…/0/i`): a payment to one of our
    /// own receive addresses.
    OwnReceive,
    /// Our own key on the **internal** chain (`…/1/i`): change coming back.
    OwnChange,
    /// The map has a derivation record for us, but its path cannot be read exactly
    /// (a length that is not a whole number of `u32`s, or more elements than we can hold).
    ///
    /// A2-05 (external audit 2026-11-19): both cases used to fall through to a verdict —
    /// the remainder bytes were dropped and the truncated path still classified, and a
    /// too-deep path returned `OwnReceive` without reading anything. A review screen must
    /// not present a guess as evidence, so the row now says it could not classify.
    Unreadable,
}

/// Legacy unkeyed compatibility classification by the canonical output
/// derivation record.
///
/// This path intentionally preserves fingerprint/path-only classification for
/// callers that have no seed or session, but it uses the same canonical record
/// parser as keyed review. Malformed, ambiguous, or unsupported possibly-owned
/// records are unreadable; foreign or absent records remain foreign. Production
/// keyed review must use [`keyed_output_ownership`], which proves the record key
/// and the exact output script before assigning [`Ownership::OwnChange`] or
/// [`Ownership::OwnReceive`].
#[cfg(feature = "chain-btc")]
fn legacy_output_ownership(map: psbt::KvMap<'_>, ours: &[u8; 4]) -> Ownership {
    let record = match psbt::get_output_derivation(map) {
        Ok(Some(record)) => record,
        Ok(None) => return Ownership::Foreign,
        Err(_) => return Ownership::Unreadable,
    };
    if record.fingerprint != [0u8; 4] && record.fingerprint != *ours {
        return Ownership::Foreign;
    }
    if record.has_taproot_leaf_hashes() || record.has_taproot_script_tree() {
        return Ownership::Unreadable;
    }
    ownership_from_path(&record.path)
}

/// Prove one output belongs to the seed before classifying its chain.
///
/// The fingerprint is only a hint: zero means unspecified and a foreign value
/// means "not ours". For a possibly-owned record, the public key is derived from
/// the seed at the exact recorded path, compared with the record key, and the
/// supported scriptPubKey template is reconstructed and compared byte-for-byte.
#[cfg(feature = "chain-btc")]
fn keyed_output_ownership(
    map: psbt::KvMap<'_>,
    script_pubkey: &[u8],
    proof: &BtcOwnershipProof<'_>,
) -> Result<Ownership> {
    let Some(record) = psbt::get_output_derivation(map)? else {
        return Ok(Ownership::Foreign);
    };
    if record.fingerprint != [0u8; 4] && record.fingerprint != proof.master_fingerprint {
        return Ok(Ownership::Foreign);
    }
    if record.has_taproot_leaf_hashes() || record.has_taproot_script_tree() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    let secret = zeroize::Zeroizing::new(crate::derivation::bip32_secp256k1::derive_from_seed(
        proof.seed,
        &record.path,
    )?);
    let derived = crate::curve_primitive::secp256k1::point_to_compressed(
        &crate::curve_primitive::secp256k1::base_mul(&secret),
    );
    match record.key {
        psbt::OutputDerivationKeyKind::Compressed(record_key) => {
            if derived != record_key {
                return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
            }
            prove_compressed_output_script(script_pubkey, &derived)?;
        }
        psbt::OutputDerivationKeyKind::XOnly(record_key) => {
            if derived[1..] != record_key {
                return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
            }
            prove_xonly_output_script(script_pubkey, &record_key)?;
        }
    }
    Ok(ownership_from_path(&record.path))
}

/// Reconstruct the keypath-only P2TR script named by an x-only record.
#[cfg(feature = "chain-btc")]
fn prove_xonly_output_script(script_pubkey: &[u8], record_key: &[u8; 32]) -> Result<()> {
    let output_key = crate::chain::btc::taproot::compute_output_key(record_key)?;
    let output_compressed = crate::curve_primitive::secp256k1::point_to_compressed(&output_key);
    let mut expected = [0u8; 34];
    expected[0] = 0x51;
    expected[1] = 0x20;
    expected[2..].copy_from_slice(&output_compressed[1..]);
    if script_pubkey != expected {
        return Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch));
    }
    Ok(())
}

/// Reconstruct the single-key script forms supported by keyed BTC review.
#[cfg(feature = "chain-btc")]
fn prove_compressed_output_script(script_pubkey: &[u8], pubkey: &[u8; 33]) -> Result<()> {
    let sha = crate::encoding::sha256::hash(pubkey)?;
    let ripemd = crate::encoding::ripemd160::hash(&sha)?;
    let mut pubkey_hash = [0u8; 20];
    pubkey_hash.copy_from_slice(&ripemd);

    let p2pkh = crate::chain::btc::p2pkh::p2pkh_script_code(&pubkey_hash);
    if script_pubkey == p2pkh {
        return Ok(());
    }

    let mut p2wpkh = [0u8; 22];
    p2wpkh[0] = 0x00;
    p2wpkh[1] = 0x14;
    p2wpkh[2..].copy_from_slice(&pubkey_hash);
    if script_pubkey == p2wpkh {
        return Ok(());
    }

    let redeem = crate::chain::btc::p2sh::p2wpkh_redeem_script(&pubkey_hash);
    let redeem_sha = crate::encoding::sha256::hash(&redeem)?;
    let redeem_ripemd = crate::encoding::ripemd160::hash(&redeem_sha)?;
    let mut p2sh = [0u8; 23];
    p2sh[0] = 0xa9;
    p2sh[1] = 0x14;
    p2sh[2..22].copy_from_slice(&redeem_ripemd);
    p2sh[22] = 0x87;
    if script_pubkey == p2sh {
        return Ok(());
    }

    Err(ShlosiloError::new(ShlosiloErrorKind::PsbtOwnershipMismatch))
}

/// Classify only a proved key, and only on the two standard BIP-44 chains.
#[cfg(feature = "chain-btc")]
fn ownership_from_path(path: &crate::derivation::path::DerivationPath) -> Ownership {
    let elements = path.as_slice();
    if elements.len() < 2 {
        return Ownership::Foreign;
    }
    match elements[elements.len() - 2].value() {
        1 => Ownership::OwnChange,
        0 => Ownership::OwnReceive,
        _ => Ownership::Foreign,
    }
}

/// EVM review: chain id, destination, value, calldata size.
/// Render a decoded EVM call so the operator sees WHO and HOW MUCH, not just a method
/// name.
///
/// ETH-10 (external audit 2026-11-19): the review page printed `CALL ERC20 TRANSFER` and
/// nothing else. Two different recipients — or an `approve` of 1 unit versus an unlimited
/// allowance — produced byte-identical screens, so the confirmation gate could not tell a
/// payment from a different payment. Amounts are printed as RAW integers (hex, or the
/// words "UNLIMITED" for 2^256-1); token decimals are not guessed, because a wrong decimal
/// point is worse than no decimal point.
#[cfg(test)]
#[cfg(feature = "chain-eth")]
fn push_decoded_calldata(
    view: &mut ReviewView,
    decoded: &crate::chain::eth::calldata::DecodedCalldata,
) -> Result<()> {
    push_decoded_calldata_style(view, decoded, ReviewStyle::Legacy)
}

/// Render decoded calldata with the style's fixed-name and selector casing.
/// Legacy keeps the historical lowercase hex digits and registry name case;
/// Unified uses the fixed uppercase vocabulary.
#[cfg(feature = "chain-eth")]
fn push_decoded_calldata_style(
    view: &mut ReviewView,
    decoded: &crate::chain::eth::calldata::DecodedCalldata,
    style: ReviewStyle,
) -> Result<()> {
    use crate::chain::eth::calldata::DecodedCalldata as D;
    let uppercase_selector = matches!(style, ReviewStyle::Unified);

    /// 20-byte address → the same EIP-55 checksummed form the destination line uses.
    fn push_addr(view: &mut ReviewView, label: &str, addr: &[u8; 20]) -> Result<()> {
        let rendered = crate::address::eth::encode_bytes(addr)?;
        view.push_str(label)?;
        view.glue_next_line(); // the address is the label's value, not a new item
        view.push_wrapped(<_ as AsRef<str>>::as_ref(&rendered))
    }

    /// The raw 4-byte selector as `SELECTOR 0X????????`.
    ///
    /// Printed whenever the name alone does not settle what the call is — unknown
    /// selector, known name with an unexpected shape, or a name whose arguments were
    /// not split. It is the one fact that lets an operator diff our screen against the
    /// dApp's confirmation page without trusting either side.
    fn push_selector(
        view: &mut ReviewView,
        selector: &[u8; 4],
        uppercase_selector: bool,
    ) -> Result<()> {
        let mut text = heapless::String::<REVIEW_LINE_MAX>::new();
        use core::fmt::Write as _;
        text.push_str("SELECTOR 0X")
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        for b in selector {
            write!(&mut text, "{b:02x}")
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        }
        if uppercase_selector {
            text.make_ascii_uppercase();
        }
        view.push_str_preserve_case(text.as_str())
    }

    /// 256-bit big-endian → **decimal** raw units, or "UNLIMITED" for 2^256-1.
    ///
    /// Decimal, not hex: this is the number the token contract will move, and the
    /// operator compares it against "1.0 USDC" by eye. Hex (`0x0f4240`) is exact but
    /// forces mental arithmetic on the one screen that must be readable at a glance —
    /// measured on the real acceptance run (2026-11-24), where a 1.0 USDC transfer
    /// rendered as `0x0f4240`. Token decimals are still not guessed (a wrong decimal
    /// point is a wrong amount), so the figure stays in raw units; a `MAX COST`-style
    /// fail-closed applies when 78 digits cannot fit the line.
    fn push_amount(view: &mut ReviewView, label: &str, amount: &[u8; 32]) -> Result<()> {
        view.push_str(label)?;
        view.glue_next_line(); // the figure belongs to the label above it
        if amount.iter().all(|&b| b == 0xff) {
            return view.push_str("unlimited");
        }
        let mut digits = [0u8; 78];
        let n = u256_decimal(amount, &mut digits);
        // ASCII digits by construction; the conversion is here only because `push_str`
        // takes a `&str`.
        let text = core::str::from_utf8(&digits[..n])
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        view.push_str(text)
    }

    /// Big-endian 256-bit → ASCII decimal digits; returns the digit count.
    ///
    /// Repeated division by ten over a scratch copy: 78 digits is the u256 worst case,
    /// which is why the buffer is sized 78 and nothing here allocates.
    fn u256_decimal(amount: &[u8; 32], out: &mut [u8; 78]) -> usize {
        let mut v = *amount;
        if v.iter().all(|&b| b == 0) {
            out[0] = b'0';
            return 1;
        }
        let mut reversed = [0u8; 78];
        let mut n = 0usize;
        while v.iter().any(|&b| b != 0) {
            let mut rem: u32 = 0;
            for byte in v.iter_mut() {
                let cur = (rem << 8) | u32::from(*byte);
                *byte = (cur / 10) as u8;
                rem = cur % 10;
            }
            reversed[n] = b'0' + rem as u8;
            n += 1;
        }
        for i in 0..n {
            out[i] = reversed[n - 1 - i];
        }
        n
    }

    match decoded {
        D::Empty => view.push_str("call: no calldata"),
        D::Transfer { to, amount } => {
            view.push_str("erc20 transfer")?;
            push_addr(view, "recipient", to)?;
            push_amount(view, "amount", amount)
        }
        // `approve(address,uint256)` is the SAME selector for ERC-20 (allowance, in
        // token units) and ERC-721 (a token id), so the label must not claim a family
        // and the value must not be called an allowance: an operator who reads
        // "erc20 approve / allowance 1" on an NFT approval is being told the wrong
        // thing about what they are signing. Measured on Sepolia 2026-11-25.
        D::Approve { spender, amount } => {
            view.push_str("approve")?;
            push_addr(view, "spender", spender)?;
            push_amount(view, "amount or token id", amount)
        }
        D::IncreaseAllowance { spender, added } => {
            view.push_str("erc20 increase allowance")?;
            push_addr(view, "spender", spender)?;
            push_amount(view, "added", added)
        }
        // `transferFrom(address,address,uint256)` is shared the same way (ERC-20
        // amount, ERC-721 token id).
        D::TransferFrom { from, to, amount } => {
            view.push_str("transfer from")?;
            push_addr(view, "from", from)?;
            push_addr(view, "recipient", to)?;
            push_amount(view, "amount or token id", amount)
        }
        D::SetApprovalForAll { operator, approved } => {
            view.push_str("set approval for all")?;
            push_addr(view, "operator", operator)?;
            view.push_str(if *approved {
                "approved: yes"
            } else {
                "approved: no"
            })
        }
        // Selector recognised, arguments NOT split: say so instead of implying a full
        // decode (an NFT transfer and an NFT approval must not look the same).
        D::KnownSelector { name, selector } => {
            match style {
                ReviewStyle::Legacy => view.push_str_preserve_case(name)?,
                ReviewStyle::Unified => view.push_str(name)?,
            }
            view.push_str("args not decoded")?;
            push_selector(view, selector, uppercase_selector)
        }
        // A3c-F12 (2026-11-20): the calldata has a known selector but NOT that call's canonical
        // length. The extra bytes are signed too, so this must not read like a clean transfer.
        D::ShapeMismatch { selector, name } => {
            match style {
                ReviewStyle::Legacy => view.push_str_preserve_case(name)?,
                ReviewStyle::Unified => view.push_str(name)?,
            }
            view.push_str("shape does not match")?;
            push_selector(view, selector, uppercase_selector)
        }
        // Unknown selector: the operator's only cross-check is comparing the four bytes
        // with what the dApp showed them, so print them instead of a bare verdict.
        D::Unknown { selector } => {
            view.push_str("call: unknown contract")?;
            push_selector(view, selector, uppercase_selector)
        }
    }
}

/// One chain line: `CHAIN <id> <name>`, or just the id when this firmware does not
/// know the chain.
///
/// `CHAIN 1` alone does not tell the operator which network they are spending on,
/// and a wrong-network send is not recoverable; an unknown id is printed raw because
/// we do not guess names. Shared by the typed and the legacy send pages so the two
/// cannot name the same chain differently.
#[cfg(feature = "chain-eth")]
fn push_chain(view: &mut ReviewView, chain_id: u64) -> Result<()> {
    match crate::chain::eth::chain_names::chain_name(chain_id) {
        Some(name) => view.push_fmt_preserve_case(format_args!("CHAIN {} {}", chain_id, name)),
        None => view.push_fmt(format_args!("CHAIN {}", chain_id)),
    }
}

/// Unified's fixed vocabulary is uppercase; an unknown chain id remains the
/// exact decimal value because no name is guessed.
#[cfg(feature = "chain-eth")]
fn push_chain_unified(view: &mut ReviewView, chain_id: u64) -> Result<()> {
    match crate::chain::eth::chain_names::chain_name(chain_id) {
        Some(name) => view.push_fmt(format_args!("CHAIN {} {}", chain_id, name)),
        None => view.push_fmt(format_args!("CHAIN {}", chain_id)),
    }
}

/// Destination line: `TO:` + EIP-55 address (glued, so the label never opens a page
/// alone), or `TO: CONTRACT CREATION` when there is no callee.
///
/// Shared by both send pages: the destination is the single thing the operator must
/// verify, so it is rendered identically no matter which transaction type carried it.
#[cfg(feature = "chain-eth")]
fn push_destination(view: &mut ReviewView, destination: Option<[u8; 20]>) -> Result<()> {
    match destination {
        Some(dest) => {
            let rendered = eth::encode_bytes(&dest)?;
            view.push_str("to:")?;
            view.glue_next_line();
            view.push_wrapped(<_ as AsRef<str>>::as_ref(&rendered))
        }
        None => view.push_str("to: contract creation"),
    }
}

/// Calldata lines: byte count, then either the deploy verdict or the decoded call.
///
/// Shared by both send pages — the same bytes must not be described one way for an
/// EIP-1559 send and another way for a legacy one (an ERC-20 transfer looks the same
/// to a wallet either way). `destination` is needed because with none of it the
/// calldata IS the deploy bytecode: there is no callee to name and no ABI to decode,
/// and calling that "unknown contract" reads like a failed lookup against a contract
/// that exists (measured on Sepolia 2026-11-25).
#[cfg(feature = "chain-eth")]
fn push_calldata(
    view: &mut ReviewView,
    calldata: &[u8],
    destination: Option<[u8; 20]>,
) -> Result<()> {
    push_calldata_style(view, calldata, destination, ReviewStyle::Legacy)
}

/// Render every blind calldata byte plus its length-prefixed Keccak commitment.
#[cfg(feature = "chain-eth")]
fn push_blind_calldata(view: &mut ReviewView, calldata: &[u8]) -> Result<()> {
    use core::fmt::Write as _;

    for chunk in calldata.chunks(crate::chain::eth::calldata::CALLDATA_REVIEW_HEX_BYTES_PER_LINE) {
        let mut line = heapless::String::<REVIEW_LINE_MAX>::new();
        line.push_str("HEX ").map_err(|_| overflow())?;
        for byte in chunk {
            write!(&mut line, "{byte:02x}").map_err(|_| overflow())?;
        }
        view.push_str_preserve_case(line.as_str())?;
    }

    let commitment = crate::chain::eth::calldata::calldata_commitment(calldata);
    let mut line = heapless::String::<REVIEW_LINE_MAX>::new();
    line.push_str("CALLDATA KECCAK256 ")
        .map_err(|_| overflow())?;
    for byte in commitment {
        write!(&mut line, "{byte:02x}").map_err(|_| overflow())?;
    }
    view.push_str_preserve_case(line.as_str())
}

/// Shared calldata decode with style-only wording/casing differences. Legacy
/// sets the unknown-call flag on the main view; Unified sets it on the details
/// view so the summary can render the risk warning exactly once.
#[cfg(feature = "chain-eth")]
fn push_calldata_style(
    view: &mut ReviewView,
    calldata: &[u8],
    destination: Option<[u8; 20]>,
    style: ReviewStyle,
) -> Result<()> {
    let deploy_label = match style {
        ReviewStyle::Legacy => "call: contract deploy",
        ReviewStyle::Unified => "contract deploy",
    };
    if calldata.is_empty() {
        return view.push_str("data: none");
    }
    view.push_fmt(format_args!("data {} bytes", calldata.len()))?;
    if destination.is_none() {
        return view.push_str(deploy_label);
    }
    match crate::chain::eth::calldata::review_plan(calldata)? {
        crate::chain::eth::calldata::CalldataReviewPlan::Empty => view.push_str("data: none"),
        crate::chain::eth::calldata::CalldataReviewPlan::Decoded(decoded) => {
            push_decoded_calldata_style(view, &decoded, style)
        }
        crate::chain::eth::calldata::CalldataReviewPlan::Blind(decoded) => {
            view.flags |= flag::CALLDATA_CONFIRM;
            if matches!(
                decoded,
                crate::chain::eth::calldata::DecodedCalldata::Unknown { .. }
                    | crate::chain::eth::calldata::DecodedCalldata::ShapeMismatch { .. }
            ) {
                view.flags |= flag::UNKNOWN_CALLDATA;
            }
            push_decoded_calldata_style(view, &decoded, style)?;
            push_blind_calldata(view, calldata)
        }
        crate::chain::eth::calldata::CalldataReviewPlan::DecodeError => {
            view.flags |= flag::CALLDATA_CONFIRM | flag::UNKNOWN_CALLDATA;
            view.push_str("call: unknown contract")?;
            push_blind_calldata(view, calldata)
        }
    }
}

// ─── EIP-712 typed data (E-3 P3) ─────────────────────────────────────────────
//
// The page is built from the same zero-heap container the signer uses, and it applies
// the same refusal gate (`typed_data_fold_gate`), so "the operator saw the whole
// document" and "the device signed it" are one decision, not two.
//
// What decide the layout: the operator has to be able to check the four things an
// EIP-712 signature actually authorizes — which primary type, which domain (chain,
// contract, name), which top-level fields and their values — plus the SIZE of anything
// the page does not itemize. Nothing on this page is chosen by the payload: labels are
// a fixed vocabulary (`SIGN`, `DOMAIN`, `CHAIN`, `VERIFYING CONTRACT`, `<field name>`,
// `ITEMS`, `AND N MORE`), and values are re-encoded (EIP-55 addresses, decimal
// integers) or sanitized ASCII, never echoed raw.

/// Array elements the page itemizes before it folds the rest into `AND N MORE`.
#[cfg(feature = "chain-eth")]
const TD_SHOWN_MAX: usize = 3;
/// Struct nesting the page expands below the message root. A struct met at this depth is
/// printed as `STRUCT <Type>` plus its field count instead of being expanded.
#[cfg(feature = "chain-eth")]
const TD_EXPAND_MAX: usize = 2;
/// Bytes of one value the page renders (three lines) before it marks the tail.
#[cfg(feature = "chain-eth")]
const TD_VALUE_MAX: usize = REVIEW_LINE_MAX * 3;

/// The typed-data refusal gate: one rule, two faces.
///
/// **A struct-element array longer than [`TD_SHOWN_MAX`] is refused** — the whole request
/// with `FeatureNotImplemented`. **An atom array of the same length is folded and stays
/// signable**, with `AND N MORE (3 OF 8)` printed. **A struct deeper than
/// [`TD_EXPAND_MAX`] is truncated, not refused**, and the page still names its type and
/// field count.
///
/// The line between the refusal and the two truncations is *how many things the screen
/// cannot show*, not how much data it omits:
///
/// - A folded struct array hides N **distinct authorizations**. Every element is a value
///   the operator would have to accept one by one (a permit, a transfer, an order), and
///   an attacker only has to make element 4 hostile. A count is not a summary of a list
///   like that, so this device declines to sign it.
/// - A truncated struct hides exactly **one** value, and the page prints its type name and
///   its field count — the same facts a one-element fold would give. The operator is asked
///   to trust the contents of a single named, counted position, which is the trust every
///   wallet already asks for at the point where its own screen runs out of room.
/// - A folded atom array hides repeated instances of **one scalar** whose type and length
///   are printed; there is no per-element meaning to judge (`uint256[] ids` of a claim).
///
/// Changing that balance one way or the other breaks a pin
/// (`tests/eip712_review_page.rs`), and it is the sign face's rule too: `sign_eth` calls
/// this same function, so a direct sign call cannot sign a document the page would have
/// refused.
#[cfg(feature = "chain-eth")]
pub(crate) fn typed_data_fold_gate(pool: &Eip712Pool<'_>) -> Result<()> {
    let mut view: Option<&mut ReviewView> = None;
    let mut display = [0u8; 0];
    walk_typed_data(pool, ReviewStyle::Legacy, &mut view, &mut display)
}

/// Refuse a typed-data request whose own `chain_id` (key 4) disagrees with the chain its
/// document names.
///
/// This is a **payload-internal** consistency check. Capability classification
/// derives the effective network from the request and uses the same domain
/// scan; this gate does not compare against a caller-declared network. Key 4
/// is metadata the wallet fills in; the digest is built from `domain.chainId`. Letting the
/// two disagree means a request can claim one chain in the envelope and sign another, and
/// the operator's only evidence for the mismatch would be reading both screens.
///
/// Only a *readable* domain chain is compared: a domain that omits `chainId` has nothing to
/// compare (EIP-712 allows it), and the digest layer already refuses a declared-but-absent
/// value.
#[cfg(feature = "chain-eth")]
pub(crate) fn typed_data_request_chain_gate(req_chain_id: Option<i128>, json: &[u8]) -> Result<()> {
    use crate::chain::eth::chain_id;

    chain_id::validate_envelope_chain_id(req_chain_id)?;
    let domain_chain = crate::chain::eth::eip712_pool::domain_chain_id(json)?;
    match (req_chain_id, domain_chain) {
        (Some(envelope_chain), Some(domain_chain)) => {
            chain_id::check_envelope_payload(Some(envelope_chain), domain_chain)
        }
        (None, Some(domain_chain)) => chain_id::validate_nonzero(domain_chain),
        _ => Ok(()),
    }
}

/// Push through the optional view: `None` is the gate's face, where the walk runs for its
/// refusal rules and writes nothing.
#[cfg(feature = "chain-eth")]
fn td_fmt(view: &mut Option<&mut ReviewView>, args: core::fmt::Arguments<'_>) -> Result<()> {
    match view.as_deref_mut() {
        Some(view) => view.push_fmt_preserve_case(args),
        None => Ok(()),
    }
}

#[cfg(feature = "chain-eth")]
fn td_str(view: &mut Option<&mut ReviewView>, s: &str) -> Result<()> {
    match view.as_deref_mut() {
        Some(view) => view.push_str_preserve_case(s),
        None => Ok(()),
    }
}

#[cfg(feature = "chain-eth")]
fn td_wrapped(view: &mut Option<&mut ReviewView>, s: &str) -> Result<()> {
    match view.as_deref_mut() {
        Some(view) => view.push_wrapped(s),
        None => Ok(()),
    }
}

#[cfg(feature = "chain-eth")]
fn td_chain(view: &mut Option<&mut ReviewView>, style: ReviewStyle, chain_id: u64) -> Result<()> {
    match view.as_deref_mut() {
        Some(view) => match style {
            ReviewStyle::Legacy => push_chain(view, chain_id),
            ReviewStyle::Unified => push_chain_unified(view, chain_id),
        },
        None => Ok(()),
    }
}

/// `<label> <value>` on one line when it fits, else the label alone with the value glued
/// under it. A label never opens a page without its value.
#[cfg(feature = "chain-eth")]
fn td_labeled(view: &mut Option<&mut ReviewView>, label: &str, value: &str) -> Result<()> {
    if label.len() + 1 + value.len() <= REVIEW_LINE_MAX {
        return td_fmt(view, format_args!("{} {}", label, value));
    }
    td_str(view, label)?;
    if let Some(view) = view.as_deref_mut() {
        view.glue_next_line();
    }
    td_wrapped(view, value)
}

/// Render an atom's value into the display scratch and answer the byte count.
///
/// Canonical where the declared type has a canonical form — an `address` is re-written as
/// EIP-55 (so a document sending lowercase or a checksum-broken mix prints as the one form
/// every wallet shows), everything else keeps the decimal/hex text the wire carried — and
/// sanitized everywhere: printable ASCII is kept, every other byte becomes `.`, exactly
/// like the personal-message page. A raw newline or a bidi control drawn literally would
/// let the value describe something other than what is signed.
///
/// The scratch bounds the rendering ([`TD_VALUE_MAX`], three lines); a longer value is
/// marked at the cut (`..`) instead of being silently shortened. A scratch too small for
/// the render is `BufferTooSmall` with the length needed — capacity, never truncation.
#[cfg(feature = "chain-eth")]
fn td_atom_text(pool: &Eip712Pool<'_>, node: &Eip712Node, display: &mut [u8]) -> Result<usize> {
    use crate::chain::eth::eip712_pool::KIND_ADDRESS;
    let payload = pool.payload(node)?;
    if node.kind == KIND_ADDRESS {
        // `0x` is required on a value and optional on a domain path (`HexForm`), so the
        // prefix is stripped when present rather than demanded.
        let hex = payload.strip_prefix(b"0x".as_slice()).unwrap_or(payload);
        let mut raw = [0u8; 20];
        if hex.len() != 40 {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        for (i, slot) in raw.iter_mut().enumerate() {
            let pair = hex.get(i * 2..i * 2 + 2).unwrap_or(&[]);
            let hi = hex_nibble(pair.first().copied()).unwrap_or(0xff);
            let lo = hex_nibble(pair.get(1).copied()).unwrap_or(0xff);
            if hi == 0xff || lo == 0xff {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            *slot = (hi << 4) | lo;
        }
        let rendered = eth::encode_bytes(&raw)?;
        let text = <_ as AsRef<str>>::as_ref(&rendered).as_bytes();
        let dst = display.get_mut(..text.len()).ok_or_else(|| {
            ShlosiloError::with_context(
                ShlosiloErrorKind::BufferTooSmall,
                crate::error::ErrorContext::RequiredLength(text.len()),
            )
        })?;
        dst.copy_from_slice(text);
        return Ok(text.len());
    }
    if matches!(node.kind, KIND_STRUCT | KIND_ARRAY) {
        // Not a value this renderer itemizes; the walk routes those.
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let cap = display.len().min(TD_VALUE_MAX);
    if cap < payload.len() {
        // Room for the cut marker (` ..`) plus at least one byte of value.
        if cap < 4 {
            return Err(ShlosiloError::with_context(
                ShlosiloErrorKind::BufferTooSmall,
                crate::error::ErrorContext::RequiredLength(payload.len().min(TD_VALUE_MAX)),
            ));
        }
        let shown = cap - 3;
        for (i, &byte) in payload.iter().take(shown).enumerate() {
            display[i] = sanitize_byte(byte);
        }
        for (i, &byte) in b" ..".iter().enumerate() {
            display[shown + i] = byte;
        }
        return Ok(cap);
    }
    for (i, &byte) in payload.iter().enumerate() {
        display[i] = sanitize_byte(byte);
    }
    Ok(payload.len())
}

/// Push one atom value line, or nothing at all when the walk is running for the gate.
///
/// The gate's face renders no values, so it must not touch the scratch either: an empty
/// scratch is not a capacity failure there, it is "nobody asked for this line".
#[cfg(feature = "chain-eth")]
fn td_atom_labeled(
    pool: &Eip712Pool<'_>,
    view: &mut Option<&mut ReviewView>,
    display: &mut [u8],
    label: &str,
    node: &Eip712Node,
) -> Result<()> {
    if view.is_none() {
        return Ok(());
    }
    let n = td_atom_text(pool, node, display)?;
    let text = core::str::from_utf8(&display[..n]).map_err(|_| invalid_doc())?;
    td_labeled(view, label, text)
}

/// Displayable form of one payload byte (same rule as the personal-message page).
#[cfg(feature = "chain-eth")]
fn sanitize_byte(byte: u8) -> u8 {
    if (0x20..0x7f).contains(&byte) {
        byte
    } else {
        b'.'
    }
}

#[cfg(feature = "chain-eth")]
fn hex_nibble(byte: Option<u8>) -> Option<u8> {
    match byte? {
        b @ b'0'..=b'9' => Some(b - b'0'),
        b @ b'a'..=b'f' => Some(b - b'a' + 10),
        b @ b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// The message tree: `primaryType`, one typed-data identity line, the domain in
/// canonical slot order, then every top-level field. Legacy and Unified share
/// this walk so their semantic line sequence and pagination stay identical.
#[cfg(feature = "chain-eth")]
fn walk_typed_data(
    pool: &Eip712Pool<'_>,
    style: ReviewStyle,
    view: &mut Option<&mut ReviewView>,
    display: &mut [u8],
) -> Result<()> {
    let primary = pool.primary_type()?;
    let (title, primary_label) = match style {
        ReviewStyle::Legacy => ("ETH TYPED DATA", "SIGN"),
        ReviewStyle::Unified => ("ETHEREUM", "TYPE"),
    };
    td_str(view, title)?;
    td_labeled(view, primary_label, primary)?;
    walk_domain(pool, style, view, display)?;
    let root_idx = typed_data_message_root(pool)?;
    walk_struct_fields(pool, primary, root_idx, "", 1, view, display)
}

/// Validate and return the message root shared by both presentations.
#[cfg(feature = "chain-eth")]
fn typed_data_message_root(pool: &Eip712Pool<'_>) -> Result<usize> {
    let root = pool.message()?;
    let root_idx = pool.message_root().ok_or_else(invalid_doc)? as usize;
    if root.kind != KIND_STRUCT {
        return Err(invalid_doc());
    }
    Ok(root_idx)
}

/// One filled domain slot, already paired with its value node. Both styles use
/// this single mask/children walk; only the fixed-label case diverges.
#[cfg(feature = "chain-eth")]
#[derive(Clone, Copy)]
struct DomainNodeFact {
    name: &'static str,
    node: Eip712Node,
}

#[cfg(feature = "chain-eth")]
struct DomainFacts {
    present: bool,
    nodes: heapless::Vec<DomainNodeFact, 5>,
}

#[cfg(feature = "chain-eth")]
fn collect_domain_facts(pool: &Eip712Pool<'_>) -> Result<DomainFacts> {
    use crate::chain::eth::eip712_pool::{domain_slot_field, DOMAIN_SLOTS};

    let mut facts = DomainFacts {
        present: false,
        nodes: heapless::Vec::new(),
    };
    let Some(root_idx) = pool.domain_root() else {
        return Ok(facts);
    };
    facts.present = true;
    let root = *pool.node(root_idx as usize).ok_or_else(invalid_doc)?;
    if root.kind != KIND_STRUCT {
        return Err(invalid_doc());
    }
    let mask = pool.domain_mask();
    let children = pool.children_of(root_idx as usize)?;
    // The children hold only the filled slots, in canonical order, so the nth set bit
    // owns the nth child.
    let mut child = 0usize;
    for slot in 0..DOMAIN_SLOTS {
        let present = u32::try_from(slot)
            .ok()
            .and_then(|shift| 1u8.checked_shl(shift))
            .is_some_and(|bit| mask & bit != 0);
        if !present {
            continue;
        }
        let node = *children.get(child).ok_or_else(invalid_doc)?;
        child += 1;
        let Some((name, _declared)) = domain_slot_field(slot) else {
            continue;
        };
        facts
            .nodes
            .push(DomainNodeFact { name, node })
            .map_err(|_| overflow())?;
    }
    Ok(facts)
}

/// The domain block: name, version, chain, verifying contract, salt — whichever the
/// document filled, always in the canonical slot order so the same domain always reads
/// the same way.
#[cfg(feature = "chain-eth")]
fn walk_domain(
    pool: &Eip712Pool<'_>,
    style: ReviewStyle,
    view: &mut Option<&mut ReviewView>,
    display: &mut [u8],
) -> Result<()> {
    if view.is_none() {
        // The gate reads the message tree only: the domain has no rule of its own (the
        // digest layer already refuses a domain whose declared fields have no values).
        return Ok(());
    }
    let facts = collect_domain_facts(pool)?;
    if !facts.present {
        return Ok(());
    }
    td_str(view, "DOMAIN")?;
    let mut contract_shown = false;
    for fact in &facts.nodes {
        let n = td_atom_text(pool, &fact.node, display)?;
        let text = core::str::from_utf8(&display[..n]).map_err(|_| invalid_doc())?;
        match fact.name {
            "chainId" => match parse_decimal(text) {
                // The shared chain renderer, so an id reads the same on every page.
                Some(id) => td_chain(view, style, id)?,
                // A chain id outside u64 cannot be named; it is still shown, raw.
                None => td_labeled(view, "CHAIN", text)?,
            },
            "verifyingContract" => {
                contract_shown = true;
                td_labeled(view, "VERIFYING CONTRACT", text)?;
            }
            other => {
                let label = match (style, other) {
                    (ReviewStyle::Unified, "name") => "NAME",
                    (ReviewStyle::Unified, "version") => "VERSION",
                    (ReviewStyle::Unified, "salt") => "SALT",
                    _ => other,
                };
                td_labeled(view, label, text)?;
            }
        }
    }
    if !contract_shown {
        // A domain without a `verifyingContract` binds the signature to no contract at
        // all. Saying so is not decoration: a line that is simply absent reads like a
        // page that ran out of room, and this is the one domain field that decides which
        // contract will accept the signature.
        td_str(view, "VERIFYING CONTRACT NONE")?;
    }
    Ok(())
}

/// The page labels a value with the pool's own domain slot names, so the two lists cannot
/// drift; this constant is what makes a sixth domain slot fail the build here.
#[cfg(feature = "chain-eth")]
const _: () = assert!(crate::chain::eth::eip712_pool::DOMAIN_SLOTS == 5);

/// Longest label the page builds: `parent.field` (two capped names) or `label[N]`.
///
/// Spelled `heapless::String<TD_LABEL_MAX>` at each use rather than behind a type alias:
/// cbindgen walks item-level aliases into its opaque-type graph and refuses a const-generic
/// `heapless::String` there (it panics, which would turn the C-header gate red).
#[cfg(feature = "chain-eth")]
const TD_LABEL_MAX: usize = 2 * crate::chain::eth::eip712_pool::NAME_BYTES + 2 + 8;

#[cfg(feature = "chain-eth")]
fn overflow() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow)
}

#[cfg(feature = "chain-eth")]
fn invalid_doc() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
}

/// The message's fields, in declaration order.
///
/// `prefix` is empty for the message root and `parent` (or `parent[2]`) for a nested
/// struct, so a value buried one level down still shows which field it belongs to.
#[allow(clippy::too_many_arguments)] // pool + node + label parts + two sinks
#[cfg(feature = "chain-eth")]
fn walk_struct_fields(
    pool: &Eip712Pool<'_>,
    ty_name: &str,
    node_idx: usize,
    prefix: &str,
    depth: usize,
    view: &mut Option<&mut ReviewView>,
    display: &mut [u8],
) -> Result<()> {
    let type_idx = pool.type_index(ty_name).ok_or_else(invalid_doc)?;
    let declared = *pool.type_at(type_idx as usize).ok_or_else(invalid_doc)?;
    let fields = pool.fields_of(&declared)?;
    let children = pool.children_of(node_idx)?;
    if fields.len() != children.len() {
        // `encode_data` refuses the same mismatch: a value list that does not match the
        // declaration is not a document this device can hash, so the page cannot render
        // it either.
        return Err(invalid_doc());
    }
    for (i, field) in fields.iter().enumerate() {
        let child_idx = (pool.node(node_idx).ok_or_else(invalid_doc)?.first_child as usize)
            .checked_add(i)
            .ok_or_else(invalid_doc)?;
        walk_field(
            pool,
            pool.field_name(field)?,
            pool.field_type(field)?,
            child_idx,
            prefix,
            depth,
            view,
            display,
        )?;
    }
    Ok(())
}

/// One declared field: an atom, an array or a struct.
#[allow(clippy::too_many_arguments)] // the walk's parameter shape, one call site per arm
#[cfg(feature = "chain-eth")]
fn walk_field(
    pool: &Eip712Pool<'_>,
    name: &str,
    declared: &str,
    node_idx: usize,
    prefix: &str,
    depth: usize,
    view: &mut Option<&mut ReviewView>,
    display: &mut [u8],
) -> Result<()> {
    let node = *pool.node(node_idx).ok_or_else(invalid_doc)?;
    let label = join_label(prefix, name)?;
    if let Some(open) = declared.find('[') {
        // Same array test the hash layer uses (`encode_value_pool`).
        let elem = declared.get(..open).ok_or_else(invalid_doc)?;
        return walk_array(pool, &label, elem, &node, depth, view, display);
    }
    match node.kind {
        KIND_STRUCT => walk_struct_value(pool, &label, declared, node_idx, depth, view, display),
        // An array value under a type that declares no array suffix: the hash layer
        // refuses it, so it never reaches a screen.
        KIND_ARRAY => Err(invalid_doc()),
        _ => td_atom_labeled(pool, view, display, &label, &node),
    }
}

/// One array value: its length always, its elements itemized up to [`TD_SHOWN_MAX`].
///
/// A struct-element array longer than that is refused by
/// [`typed_data_fold_gate`] before this runs, so the only fold that can happen here is
/// the atom one.
#[allow(clippy::too_many_arguments)] // pool + label parts + node + two sinks
#[cfg(feature = "chain-eth")]
fn walk_array(
    pool: &Eip712Pool<'_>,
    label: &str,
    elem: &str,
    node: &Eip712Node,
    depth: usize,
    view: &mut Option<&mut ReviewView>,
    display: &mut [u8],
) -> Result<()> {
    if node.kind != KIND_ARRAY {
        return Err(invalid_doc());
    }
    let len = node.n_children as usize;
    let first = node.first_child as usize;
    // A declared type in the table means a struct element: a list of values the operator
    // would have to accept one by one.
    let elem_is_struct = pool.type_index(elem).is_some();
    if elem_is_struct && len > TD_SHOWN_MAX {
        return Err(ShlosiloError::new(ShlosiloErrorKind::FeatureNotImplemented));
    }
    td_fmt(view, format_args!("{} {} ITEMS", label, len))?;
    let shown = len.min(TD_SHOWN_MAX);
    for i in 0..shown {
        let child_idx = first.checked_add(i).ok_or_else(invalid_doc)?;
        let child = *pool.node(child_idx).ok_or_else(invalid_doc)?;
        let mut item = heapless::String::<TD_LABEL_MAX>::new();
        use core::fmt::Write;
        write!(item, "{}[{}]", label, i).map_err(|_| overflow())?;
        if elem_is_struct {
            walk_struct_value(pool, &item, elem, child_idx, depth, view, display)?;
            continue;
        }
        if matches!(child.kind, KIND_ARRAY | KIND_STRUCT) {
            // Nested arrays and unexpected structs under an atom element type are shapes
            // the digest layer refuses (the pool reads `uint256[2][3]` as one dimension;
            // that request is not signable).
            return Err(invalid_doc());
        }
        td_atom_labeled(pool, view, display, &item, &child)?;
    }
    if len > TD_SHOWN_MAX {
        td_fmt(
            view,
            format_args!("AND {} MORE ({} OF {})", len - shown, shown, len),
        )?;
    }
    Ok(())
}

/// One struct value: its type name, then either its fields or — past [`TD_EXPAND_MAX`] —
/// its field count.
#[allow(clippy::too_many_arguments)] // pool + label parts + node + two sinks
#[cfg(feature = "chain-eth")]
fn walk_struct_value(
    pool: &Eip712Pool<'_>,
    label: &str,
    ty_name: &str,
    node_idx: usize,
    depth: usize,
    view: &mut Option<&mut ReviewView>,
    display: &mut [u8],
) -> Result<()> {
    let node = *pool.node(node_idx).ok_or_else(invalid_doc)?;
    if node.kind != KIND_STRUCT {
        return Err(invalid_doc());
    }
    td_fmt(view, format_args!("{} STRUCT {}", label, ty_name))?;
    if depth >= TD_EXPAND_MAX {
        // Depth truncation, NOT a refusal: the type is named and the number of values
        // hidden behind it is printed (see `typed_data_fold_gate` for why this is
        // allowed where a folded struct array is not).
        let n_fields = typed_data_field_count(pool, ty_name)?;
        return td_fmt(
            view,
            format_args!("{} {} FIELDS NOT SHOWN", label, n_fields),
        );
    }
    walk_struct_fields(pool, ty_name, node_idx, label, depth + 1, view, display)
}

#[cfg(feature = "chain-eth")]
fn typed_data_field_count(pool: &Eip712Pool<'_>, ty_name: &str) -> Result<usize> {
    let type_idx = pool.type_index(ty_name).ok_or_else(invalid_doc)?;
    let declared = *pool.type_at(type_idx as usize).ok_or_else(invalid_doc)?;
    Ok(pool.fields_of(&declared)?.len())
}

/// `prefix` + `.` + `name`, or just `name` at the message root.
#[cfg(feature = "chain-eth")]
fn join_label(prefix: &str, name: &str) -> Result<heapless::String<TD_LABEL_MAX>> {
    let mut out = heapless::String::<TD_LABEL_MAX>::new();
    if !prefix.is_empty() {
        out.push_str(prefix).map_err(|_| overflow())?;
        out.push('.').map_err(|_| overflow())?;
    }
    out.push_str(name).map_err(|_| overflow())?;
    Ok(out)
}

/// Decimal text → `u64`, or `None` when it is not a decimal integer in range.
#[cfg(feature = "chain-eth")]
fn parse_decimal(text: &str) -> Option<u64> {
    let mut value: u64 = 0;
    if text.is_empty() {
        return None;
    }
    for byte in text.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

/// Bytes the typed-data page needs: the container's region plus the formatter scratch
/// (`limits::EIP712_DISPLAY_BYTES`, which is exactly the span the review workspace
/// reserves for it).
#[cfg(feature = "chain-eth")]
pub(crate) const TYPED_DATA_WS_BYTES: usize =
    crate::chain::eth::eip712_pool::WS_BYTES + crate::limits::EIP712_DISPLAY_BYTES;

/// `(container region, formatter scratch)` out of one typed-data workspace.
///
/// The whole workspace is either big enough for both spans or the page refuses: a
/// half-sized region would fail deep inside the walk, and the caller must see "request too
/// large" with the size that would have worked (the B-7 rule the pool applies too).
#[cfg(feature = "chain-eth")]
fn split_typed_data_ws(ws: &mut [u8]) -> Result<(&mut [u8], &mut [u8])> {
    let region_bytes = crate::chain::eth::eip712_pool::WS_BYTES;
    if ws.len() < TYPED_DATA_WS_BYTES {
        return Err(ShlosiloError::with_context(
            ShlosiloErrorKind::BufferTooSmall,
            crate::error::ErrorContext::RequiredLength(TYPED_DATA_WS_BYTES),
        ));
    }
    let (region, display) = ws.split_at_mut(region_bytes);
    Ok((region, display))
}

/// `build_eth` over a fresh typed-data workspace — what the C-ABI carve hands over, so the
/// unit pins drive the same path the device does instead of a widened test-only one.
#[cfg(test)]
#[cfg(feature = "chain-eth")]
fn build_eth_ws(payload: &[u8]) -> Result<ReviewView> {
    let mut ws = alloc::vec![0u8; TYPED_DATA_WS_BYTES];
    build_eth(payload, &mut ws)
}

/// ETH request review — the Legacy wrapper around [`build_eth_with_style`].
///
/// Typed data (`data_type` 2) renders the EIP-712 page out of `ws`: the first
/// [`TYPED_DATA_WS_BYTES`] minus the display scratch is the container region, the rest is
/// the scratch the page formats values into. One slice because the caller carves one
/// tail, and because a face that hands over a region too small must be refused here —
/// `BufferTooSmall` with the size needed, not a page drawn from leftover bytes.
#[cfg(feature = "chain-eth")]
pub fn build_eth(payload: &[u8], ws: &mut [u8]) -> Result<ReviewView> {
    build_eth_with_style(payload, ws, ReviewStyle::Legacy)
}

/// One parsed transaction fact set for both ETH presentations. Parsing,
/// envelope/transaction chain validation, and the fee ceiling live here once.
#[cfg(feature = "chain-eth")]
struct EthTxFacts<'a> {
    scheme: crate::chain::eth::scheme::EthScheme,
    chain_id: u64,
    nonce: u64,
    destination: Option<[u8; 20]>,
    amount: u128,
    gas_limit: u64,
    fee: EthTxFee,
    max_cost: u128,
    calldata: crate::types::wire_bytes::WireBytes<'a>,
}

#[cfg(feature = "chain-eth")]
enum EthTxFee {
    Legacy(u128),
    FeeMarket { max_fee: u128, priority_fee: u128 },
}

/// Keep the calldata handle borrowed on both the alloc and no-alloc faces.
#[cfg(feature = "chain-eth")]
#[cfg(any(feature = "alloc-fallback", test))]
fn eth_calldata_handle<'a>(
    bytes: &crate::types::wire_bytes::WireBytes<'a>,
) -> crate::types::wire_bytes::WireBytes<'a> {
    bytes.clone()
}

/// Keep the calldata handle borrowed on both the alloc and no-alloc faces.
#[cfg(feature = "chain-eth")]
#[cfg(not(any(feature = "alloc-fallback", test)))]
fn eth_calldata_handle<'a>(
    bytes: &crate::types::wire_bytes::WireBytes<'a>,
) -> crate::types::wire_bytes::WireBytes<'a> {
    bytes
}

/// The signer refuses a request whose envelope chain disagrees with the
/// transaction it carries; review must use the same rule and error code so it
/// never confirms a network the device will not sign for.
#[cfg(feature = "chain-eth")]
fn check_eth_request_chain(req_chain: Option<i128>, tx_chain: u64) -> Result<()> {
    crate::chain::eth::chain_id::check_envelope_payload(req_chain, tx_chain)
}

/// The worst case is gas limit times fee per gas plus value. An overflowing
/// u128 cannot be shown exactly, so the request is refused rather than confirming
/// an amount the operator cannot read.
#[cfg(feature = "chain-eth")]
fn eth_fee_ceiling(fee_per_gas: u128, gas_limit: u64, amount: u128) -> Result<u128> {
    fee_per_gas
        .checked_mul(u128::from(gas_limit))
        .and_then(|ceiling| ceiling.checked_add(amount))
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))
}

/// Parse and validate a send exactly once before either renderer sees it. Keep
/// each scheme's historical refusal order: Legacy parses, checks the chain, then
/// computes the fee ceiling; FeeMarket rejects unsupported type bytes, parses,
/// computes the fee ceiling, then checks the chain. A style choice must not
/// change which malformed request error the operator receives.
#[cfg(feature = "chain-eth")]
fn collect_eth_tx_facts<'a>(
    req: &crate::ur::codec::eth_sign_request::EthSignRequest<'a>,
    scheme: crate::chain::eth::scheme::EthScheme,
) -> Result<EthTxFacts<'a>> {
    use crate::chain::eth::from_rlp;
    use crate::chain::eth::scheme::EthScheme;

    match scheme {
        EthScheme::Legacy => {
            let tx = from_rlp::parse_eip155_signing_request(req.sign_data)?;
            check_eth_request_chain(req.chain_id, tx.chain_id)?;
            let max_cost = eth_fee_ceiling(tx.gas_price, tx.gas_limit, tx.amount)?;
            // Legacy has no base fee or priority tip; GAS PRICE is the only fee
            // the operator is authorizing, so it must not be relabeled MAX FEE.
            Ok(EthTxFacts {
                scheme,
                chain_id: tx.chain_id,
                nonce: tx.nonce,
                destination: tx.destination,
                amount: tx.amount,
                gas_limit: tx.gas_limit,
                fee: EthTxFee::Legacy(tx.gas_price),
                max_cost,
                calldata: eth_calldata_handle(&tx.data),
            })
        }
        EthScheme::FeeMarket => {
            // data_type 4: only EIP-1559 (first byte 0x02) is rendered or signed;
            // EIP-2930 / 4844 / 7702 and unknown/empty payloads stay refused.
            match req.sign_data.first() {
                Some(0x02) => {}
                Some(0x01) | Some(0x03) | Some(0x04) => {
                    return Err(ShlosiloError::new(ShlosiloErrorKind::FeatureNotImplemented));
                }
                _ => return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
            }
            // Review mirrors the sign path's policy: a pre-signed payload is not a request.
            let tx = from_rlp::parse_eip1559_signing_request(req.sign_data)?;
            let max_cost = eth_fee_ceiling(tx.max_fee_per_gas, tx.gas_limit, tx.amount)?;
            check_eth_request_chain(req.chain_id, tx.chain_id)?;
            Ok(EthTxFacts {
                scheme,
                chain_id: tx.chain_id,
                nonce: tx.nonce,
                destination: tx.destination,
                amount: tx.amount,
                gas_limit: tx.gas_limit,
                fee: EthTxFee::FeeMarket {
                    max_fee: tx.max_fee_per_gas,
                    priority_fee: tx.max_priority_fee_per_gas,
                },
                max_cost,
                calldata: eth_calldata_handle(&tx.data),
            })
        }
        EthScheme::TypedData | EthScheme::Personal => {
            Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))
        }
    }
}

#[cfg(feature = "chain-eth")]
fn push_eth_fee_details(view: &mut ReviewView, fee: &EthTxFee) -> Result<()> {
    match fee {
        EthTxFee::Legacy(gas_price) => push_wei(view, "GAS PRICE", *gas_price),
        EthTxFee::FeeMarket {
            max_fee,
            priority_fee,
        } => {
            push_wei(view, "MAX FEE", *max_fee)?;
            push_wei(view, "PRIORITY FEE", *priority_fee)
        }
    }
}

/// Historical ETH send layout, unchanged for existing carriers.
#[cfg(feature = "chain-eth")]
fn render_eth_tx_legacy(facts: &EthTxFacts<'_>) -> Result<ReviewView> {
    let mut view = ReviewView::new();
    view.push_str("ETH SEND REQUEST")?;
    push_chain(&mut view, facts.chain_id)?;
    view.push_fmt(format_args!("NONCE {}", facts.nonce))?;
    push_destination(&mut view, facts.destination)?;
    push_wei(&mut view, "VALUE", facts.amount)?;
    view.push_fmt(format_args!("GAS LIMIT {}", facts.gas_limit))?;
    push_eth_fee_details(&mut view, &facts.fee)?;
    push_wei(&mut view, "MAX COST", facts.max_cost)?;
    push_calldata(
        &mut view,
        crate::types::wire_bytes::wire_slice(&facts.calldata),
        facts.destination,
    )?;
    Ok(view)
}

#[cfg(feature = "chain-eth")]
fn render_eth_tx_summary(facts: &EthTxFacts<'_>, flags: u16) -> Result<ReviewView> {
    let mut summary = ReviewView::new();
    summary.push_str("ETHEREUM")?;
    push_chain_unified(&mut summary, facts.chain_id)?;
    summary.push_fmt(format_args!("NONCE {}", facts.nonce))?;
    summary.push_str(match facts.scheme {
        crate::chain::eth::scheme::EthScheme::Legacy
        | crate::chain::eth::scheme::EthScheme::FeeMarket => {
            if facts.destination.is_some() {
                "CALL 1"
            } else {
                "DEPLOY 1"
            }
        }
        crate::chain::eth::scheme::EthScheme::TypedData
        | crate::chain::eth::scheme::EthScheme::Personal => {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
    })?;
    push_warnings(&mut summary, flags)?;
    push_wei(&mut summary, "VALUE", facts.amount)?;
    push_wei(&mut summary, "MAX COST", facts.max_cost)?;
    push_destination(&mut summary, facts.destination)?;
    Ok(summary)
}

/// Unified ETH send: identity/risk/value/destination first, then the same gas,
/// fee, and calldata facts Legacy renders. The details view owns the final flags.
#[cfg(feature = "chain-eth")]
fn render_eth_tx_unified(facts: &EthTxFacts<'_>) -> Result<ReviewView> {
    let mut details = ReviewView::new();
    details.push_fmt(format_args!("GAS LIMIT {}", facts.gas_limit))?;
    push_eth_fee_details(&mut details, &facts.fee)?;
    push_calldata_style(
        &mut details,
        crate::types::wire_bytes::wire_slice(&facts.calldata),
        facts.destination,
        ReviewStyle::Unified,
    )?;
    if facts.destination.is_none() && facts.calldata.is_empty() {
        // Empty calldata still carries the contract-creation verdict in Unified;
        // Legacy intentionally keeps its historical `DATA: NONE`-only output.
        details.push_str("contract deploy")?;
    }

    let summary = render_eth_tx_summary(facts, details.flags)?;

    let mut view = ReviewView::new();
    for line in summary.lines().iter().chain(details.lines()) {
        view.lines.push(line.clone()).map_err(|_| overflow())?;
    }
    view.flags = details.flags;
    Ok(view)
}

/// Build an ETH review with an explicit presentation style. The Legacy wrapper
/// above and the style-dispatching generic entry both land here. Style is applied
/// only after the shared parse and validation gates, so it cannot change which
/// requests are refused or which transaction facts are signed.
#[cfg(feature = "chain-eth")]
pub fn build_eth_with_style(
    payload: &[u8],
    ws: &mut [u8],
    style: ReviewStyle,
) -> Result<ReviewView> {
    use crate::chain::eth::scheme::EthScheme;
    use crate::ur::codec::eth_sign_request::parse_eth_sign_request;

    let req = parse_eth_sign_request(payload)?;
    // `data_type` selects the scheme before the payload is read (same dispatch as
    // `sign_eth`). The scheme decides which preimage gets signed, so both faces
    // must use the same exhaustive mapping or the operator could see one shape
    // while the device signs another. `ok_or` and not a default arm: an unmapped
    // `data_type` must be refused exactly as the signer refuses it, never rendered
    // as some other scheme.
    let eth_scheme = EthScheme::for_data_type(req.data_type)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    match eth_scheme {
        EthScheme::Legacy | EthScheme::FeeMarket => {
            let facts = collect_eth_tx_facts(&req, eth_scheme)?;
            match style {
                ReviewStyle::Legacy => render_eth_tx_legacy(&facts),
                ReviewStyle::Unified => render_eth_tx_unified(&facts),
            }
        }
        EthScheme::TypedData => {
            // E-3 P3: the real typed-data page. The request is re-parsed into the same
            // zero-heap container the signer uses, and the digest is recomputed before a
            // single line is rendered: a document this device cannot hash is a document
            // it will not sign, so it must not render as a confirmable request either.
            typed_data_request_chain_gate(req.chain_id, req.sign_data)?;
            let (region, display) = split_typed_data_ws(ws)?;
            let pool = eip712_pool::parse_in(req.sign_data, region)?;
            typed_data_fold_gate(&pool)?;
            let _digest = eip712_pool::signing_hash_pool(&pool)?;
            let mut view = ReviewView::new();
            let mut sink = Some(&mut view);
            walk_typed_data(&pool, style, &mut sink, display)?;
            Ok(view)
        }
        EthScheme::Personal => {
            // This scheme IS signed (EIP-191), so the operator has to see the message.
            crate::chain::eth::chain_id::validate_envelope_chain_id(req.chain_id)?;
            let mut view = ReviewView::new();
            match style {
                ReviewStyle::Legacy => view.push_str("ETH MESSAGE SIGN")?,
                ReviewStyle::Unified => {
                    view.push_str("ETHEREUM")?;
                    view.push_str("SIGN MESSAGE")?;
                }
            }
            view.push_fmt(format_args!("MESSAGE {} BYTES", req.sign_data.len()))?;
            push_sanitized_message(&mut view, req.sign_data)?;
            Ok(view)
        }
    }
}

// ─── XMR unsigned txset (design 2026-11-30 §9) ──────────────────────────────
//
// The page is a projection of `chain::xmr::review_facts`, which runs the SIGNING path's
// parser over the container. [`build_request_with_style`] is the generic key-dispatching
// entry: it passes a borrowed session view key or a zeroizing seed-derived view-key owner to
// [`build_xmr_request_with_style`]. Only the `build_xmr*` rendering functions are key-free.

/// Does the review of this request need the wallet's Monero view key?
///
/// Only the XMR unsigned-txset container is encrypted with a key-derived stream
/// (`ChaCha20(CN(view_sk))`); every other page is built from public bytes. The carrier asks
/// this before it derives anything, so a BTC/ETH run never touches the wallet's Monero keys.
#[cfg(feature = "chain-xmr")]
pub fn needs_view_key(type_tag: UrTypeTag) -> bool {
    matches!(
        type_tag,
        UrTypeTag::XmrTxUnsigned | UrTypeTag::CryptoMoneroTx
    )
}

/// A build without the XMR chain can never render an XMR page, so nothing needs a key.
#[cfg(not(feature = "chain-xmr"))]
pub fn needs_view_key(type_tag: UrTypeTag) -> bool {
    let _ = type_tag;
    false
}

/// Build the Legacy XMR review page from the request container itself.
///
/// This is the Legacy wrapper around [`build_xmr_request_with_style`]. An XMR page cannot be
/// built from ciphertext, which is why [`build`] (no key material, by design) cannot render
/// one: `view_sk` decrypts the container through the signing path's own parser, and the page
/// is a projection of the model that parser produced. The key is borrowed, used, and wiped
/// inside that call — it is never stored, never a field of the facts and never a character on
/// the page.
///
/// `ws` is the span the review carves its pools, CryptoNight scratchpad and decrypted
/// transient from. The session lends the **sign workspace**: it already holds exactly these
/// pools for the signing leg (same `caps` constants, same parser) and is re-carved and
/// zeroed right after the review. The PSBT `review_arena` cannot hold them — measured, see
/// `chain::xmr::review_facts` (`pools_bytes()` alone is 100,864 B against a 77,824 B arena,
/// before the 2 MiB CN scratchpad).
#[cfg(feature = "chain-xmr")]
pub fn build_xmr_request(
    view_sk: &[u8; 32],
    payload: &[u8],
    network: Network,
    ws: &mut [u8],
) -> Result<ReviewView> {
    build_xmr_request_with_style(view_sk, payload, network, ws, ReviewStyle::Legacy)
}

/// Build an XMR review page from the request container with an explicit presentation style.
///
/// Parsing and validation happen exactly once; `style` only selects how the resulting
/// [`XmrReviewFacts`] are rendered. Legacy preserves the historical table, while Unified
/// puts the chain, totals, fee and first destination in a bounded summary before details.
#[cfg(feature = "chain-xmr")]
pub fn build_xmr_request_with_style(
    view_sk: &[u8; 32],
    payload: &[u8],
    network: Network,
    ws: &mut [u8],
    style: ReviewStyle,
) -> Result<ReviewView> {
    let workspace = crate::chain::xmr::review_facts::carve(ws, payload.len()).ok_or_else(|| {
        ShlosiloError::with_context(
            ShlosiloErrorKind::BufferTooSmall,
            crate::error::ErrorContext::RequiredLength(crate::chain::xmr::review_facts::ws_bytes(
                payload.len(),
            )),
        )
    })?;
    let (facts, addr_used) = crate::chain::xmr::review_facts::facts_from_unsigned(
        view_sk,
        payload,
        network,
        workspace.scratch,
        workspace.pools,
        &mut workspace.addr[..],
    )?;
    build_xmr_with_style(&facts, &workspace.addr[..addr_used], style)
}

/// Render the Legacy XMR page — design §9's table, in that order.
///
/// Pure: no key, no parse, no allocation, and every line is either a fixed word or a value
/// re-rendered from the parsed model:
///
/// | line | content |
/// |---|---|
/// | 1 | `XMR SEND` (fixed title; the glass draws row 1 at 2x) |
/// | 2 | `IN <N> / OUT <M>` |
/// | 3 | `SEND <amount> XMR` — the money leaving, change excluded |
/// | 4 | `CHANGE <amount> XMR` — absent exactly when there is no change |
/// | 5 | `FEE <amount> XMR` — absent when it cannot be computed |
/// | 6 | `PID <HEX>` — absent exactly when no transaction carries a payment id |
/// | 7.. | `TO: <address>` then `amount <n> xmr` (a subaddress adds `sub`) |
///
/// Amounts always carry the `xmr` unit (a bare number was the topic of the 2026-11-05 review
/// page review round), and addresses are shown in full, wrapped rather than abbreviated: the
/// operator's job is to compare the whole string with what their wallet displayed. Requests
/// above [`XMR_REVIEW_DESTS_MAX`] recipient groups are refused before rendering. A
/// multi-transaction request keeps the aggregate counts and optional payment id, then repeats
/// the per-transaction amounts and destinations in ordinal order.
///
/// [`build_xmr_with_style`] additionally provides the Unified summary/detail presentation;
/// this wrapper remains the byte-for-byte Legacy entry.
#[cfg(feature = "chain-xmr")]
pub fn build_xmr(facts: &XmrReviewFacts, addr_text: &[u8]) -> Result<ReviewView> {
    build_xmr_with_style(facts, addr_text, ReviewStyle::Legacy)
}

/// Render XMR facts with an explicit presentation style.
///
/// Both styles share the same destination walk, exact amount formatter and refusal for
/// inconsistent or over-capacity facts. Single-transaction Legacy keeps the table documented
/// on [`build_xmr`]; single-transaction Unified emits `MONERO`, counts, send total, optional
/// fee, the first destination, then change, optional payment id and every listed destination.
/// Multi-transaction views keep aggregate counts/payment id and render each transaction's
/// section in ordinal order. A line-budget overflow is a capacity refusal (`BufferTooSmall`),
/// including when integrated addresses wrap onto extra rows.
#[cfg(feature = "chain-xmr")]
pub fn build_xmr_with_style(
    facts: &XmrReviewFacts,
    addr_text: &[u8],
    style: ReviewStyle,
) -> Result<ReviewView> {
    if facts.tx_count > XMR_REVIEW_TXES_MAX as u16 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    if usize::from(facts.dests_listed) > XMR_REVIEW_DESTS_MAX {
        return Err(ShlosiloError::new(ShlosiloErrorKind::InvariantViolation));
    }
    if usize::from(facts.out_count) > XMR_REVIEW_DESTS_MAX {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    if facts.out_count != facts.dests_listed {
        return Err(ShlosiloError::new(ShlosiloErrorKind::InvariantViolation));
    }
    if facts.tx_count > 1 {
        validate_xmr_multi_tx(facts)?;
    }
    let rendered = match style {
        ReviewStyle::Legacy => render_xmr_legacy(facts, addr_text),
        ReviewStyle::Unified => render_xmr_unified(facts, addr_text),
    };
    rendered.map_err(|error| match error.kind {
        // The line budget is a capacity limit. Integrated addresses can wrap a destination
        // onto more rows than the standard-address cap formula budgets, so fail closed with
        // the same capacity error instead of leaking a generic encoding overflow.
        ShlosiloErrorKind::EncodingBufferOverflow => {
            ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall)
        }
        _ => error,
    })
}

/// Validate the redundant per-transaction representation before it reaches the screen.
#[cfg(feature = "chain-xmr")]
fn validate_xmr_multi_tx(facts: &XmrReviewFacts) -> Result<()> {
    let invalid = || ShlosiloError::new(ShlosiloErrorKind::InvariantViolation);
    if !(2..=XMR_REVIEW_TXES_MAX as u16).contains(&facts.tx_count) {
        return Err(invalid());
    }
    let mut first_dest = 0u16;
    let mut in_count = 0u16;
    let mut out_count = 0u16;
    let mut send_total = 0u64;
    let mut change = 0u64;
    let mut fee_sum = 0u64;
    for tx in &facts.txs[..usize::from(facts.tx_count)] {
        if tx.first_dest != first_dest {
            return Err(invalid());
        }
        let next_dest = first_dest.checked_add(tx.out_count).ok_or_else(invalid)?;
        if next_dest > facts.dests_listed {
            return Err(invalid());
        }
        first_dest = next_dest;
        in_count = in_count.checked_add(tx.in_count).ok_or_else(invalid)?;
        out_count = out_count.checked_add(tx.out_count).ok_or_else(invalid)?;
        send_total = send_total.checked_add(tx.send_total).ok_or_else(invalid)?;
        change = change.checked_add(tx.change).ok_or_else(invalid)?;
        fee_sum = fee_sum.checked_add(tx.fee).ok_or_else(invalid)?;
    }
    if first_dest != facts.dests_listed
        || in_count != facts.in_count
        || out_count != facts.out_count
        || send_total != facts.send_total
        || change != facts.change
    {
        return Err(invalid());
    }
    let fee = facts.fee.ok_or_else(invalid)?;
    if fee_sum != fee {
        return Err(invalid());
    }
    let total = facts
        .send_total
        .checked_add(facts.change)
        .and_then(|total| total.checked_add(fee))
        .ok_or_else(invalid)?;
    if total != facts.in_total {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(feature = "chain-xmr")]
fn render_xmr_legacy(facts: &XmrReviewFacts, addr_text: &[u8]) -> Result<ReviewView> {
    let mut view = ReviewView::new();
    view.input_count = u8::try_from(facts.in_count).unwrap_or(u8::MAX);
    view.output_count = u8::try_from(facts.out_count).unwrap_or(u8::MAX);

    view.push_str("XMR SEND")?;
    view.push_fmt(format_args!(
        "in {} / out {}",
        facts.in_count, facts.out_count
    ))?;
    if facts.tx_count > 1 {
        push_xmr_payment_id(&mut view, facts)?;
        for (index, tx) in facts.txs[..usize::from(facts.tx_count)].iter().enumerate() {
            push_xmr_tx_header(&mut view, tx, index + 1, facts.tx_count)?;
            push_xmr_amount(&mut view, "SEND", tx.send_total, "")?;
            if tx.change != 0 {
                push_xmr_amount(&mut view, "CHANGE", tx.change, "")?;
            }
            push_xmr_amount(&mut view, "FEE", tx.fee, "")?;
            push_xmr_destination_range(
                &mut view,
                facts,
                addr_text,
                usize::from(tx.first_dest),
                usize::from(tx.out_count),
            )?;
        }
        return Ok(view);
    }
    push_xmr_amount(&mut view, "SEND", facts.send_total, "")?;
    if facts.change != 0 {
        push_xmr_amount(&mut view, "CHANGE", facts.change, "")?;
    }
    if let Some(fee) = facts.fee {
        push_xmr_amount(&mut view, "FEE", fee, "")?;
    }
    push_xmr_payment_id(&mut view, facts)?;
    push_xmr_destination_details(&mut view, facts, addr_text)?;
    Ok(view)
}

#[cfg(feature = "chain-xmr")]
fn push_xmr_payment_id(view: &mut ReviewView, facts: &XmrReviewFacts) -> Result<()> {
    let Some(payment_id) = facts.payment_id else {
        return Ok(());
    };
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut text = heapless::String::<REVIEW_LINE_MAX>::new();
    text.push_str("PID ")
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    for &byte in &payment_id.bytes {
        text.push(HEX[usize::from(byte >> 4)] as char)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        text.push(HEX[usize::from(byte & 0x0f)] as char)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    }
    view.push_str(text.as_str())
}

#[cfg(feature = "chain-xmr")]
fn push_xmr_tx_header(
    view: &mut ReviewView,
    tx: &XmrTxReviewFacts,
    ordinal: usize,
    tx_count: u16,
) -> Result<()> {
    view.push_fmt(format_args!("tx {}/{}", ordinal, tx_count))?;
    view.push_fmt(format_args!("in {} / out {}", tx.in_count, tx.out_count))
}

/// Destinations in wire order, shared by Legacy and Unified details. The address texts sit
/// back to back in `addr_text` in the same order (each destination owns `text_len` bytes).
#[cfg(feature = "chain-xmr")]
fn push_xmr_destination_details(
    view: &mut ReviewView,
    facts: &XmrReviewFacts,
    addr_text: &[u8],
) -> Result<()> {
    push_xmr_destination_range(view, facts, addr_text, 0, usize::from(facts.dests_listed))
}

#[cfg(feature = "chain-xmr")]
fn push_xmr_destination_range(
    view: &mut ReviewView,
    facts: &XmrReviewFacts,
    addr_text: &[u8],
    start: usize,
    count: usize,
) -> Result<()> {
    let end = start
        .checked_add(count)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::InvariantViolation))?;
    let dests = facts
        .dests
        .get(start..end)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::InvariantViolation))?;
    let mut at = facts.dests[..start].iter().fold(0usize, |used, dest| {
        used.saturating_add(usize::from(dest.text_len))
    });
    for dest in dests {
        let end = at.saturating_add(usize::from(dest.text_len));
        let text = addr_text.get(at..end).unwrap_or(&[]);
        at = end;
        let address = core::str::from_utf8(text)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if address.is_empty() {
            // No displayable text (the wallet's `original` was empty or not printable ASCII):
            // fixed words, never payload bytes. The amount row still rides with it.
            view.push_str("TO: ADDRESS UNAVAILABLE")?;
        } else {
            view.push_prefixed_wrapped("TO: ", address)?;
        }
        // The amount belongs to the destination above it: no page break may separate them.
        view.glue_next_line();
        push_xmr_amount(
            view,
            "AMOUNT",
            dest.amount,
            if dest.is_subaddress { " sub" } else { "" },
        )?;
    }
    Ok(())
}

#[cfg(feature = "chain-xmr")]
fn render_xmr_summary(facts: &XmrReviewFacts, addr_text: &[u8]) -> Result<ReviewView> {
    let mut summary = ReviewView::new();
    summary.push_str("MONERO")?;
    summary.push_fmt(format_args!(
        "in {} / out {}",
        facts.in_count, facts.out_count
    ))?;
    push_xmr_amount(&mut summary, "SEND", facts.send_total, "")?;
    if let Some(fee) = facts.fee {
        push_xmr_amount(&mut summary, "FEE", fee, "")?;
    }
    if let Some(dest) = facts.dests.first().filter(|_| facts.dests_listed > 0) {
        let end = usize::from(dest.text_len);
        let text = addr_text.get(..end).unwrap_or(&[]);
        let address = core::str::from_utf8(text)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if address.is_empty() {
            summary.push_str("TO: ADDRESS UNAVAILABLE")?;
        } else {
            summary.push_prefixed_wrapped("TO: ", address)?;
        }
    }
    Ok(summary)
}

#[cfg(feature = "chain-xmr")]
fn push_xmr_destination_summary(
    view: &mut ReviewView,
    facts: &XmrReviewFacts,
    addr_text: &[u8],
    index: usize,
) -> Result<()> {
    let dest = facts
        .dests
        .get(index)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::InvariantViolation))?;
    let start = facts.dests[..index].iter().fold(0usize, |used, dest| {
        used.saturating_add(usize::from(dest.text_len))
    });
    let end = start.saturating_add(usize::from(dest.text_len));
    let text = addr_text.get(start..end).unwrap_or(&[]);
    let address = core::str::from_utf8(text)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    if address.is_empty() {
        view.push_str("TO: ADDRESS UNAVAILABLE")?;
    } else {
        view.push_prefixed_wrapped("TO: ", address)?;
    }
    Ok(())
}

/// Unified XMR: a summary followed by the same complete destination facts Legacy
/// renders. The first destination intentionally appears in both the summary and details;
/// every additional listed destination is itemized in details. Multi-transaction requests
/// use the same summary-first order inside each transaction section.
#[cfg(feature = "chain-xmr")]
fn render_xmr_unified(facts: &XmrReviewFacts, addr_text: &[u8]) -> Result<ReviewView> {
    if facts.tx_count > 1 {
        let mut view = ReviewView::new();
        view.push_str("MONERO")?;
        view.push_fmt(format_args!(
            "in {} / out {}",
            facts.in_count, facts.out_count
        ))?;
        push_xmr_payment_id(&mut view, facts)?;
        for (index, tx) in facts.txs[..usize::from(facts.tx_count)].iter().enumerate() {
            push_xmr_tx_header(&mut view, tx, index + 1, facts.tx_count)?;
            push_xmr_amount(&mut view, "SEND", tx.send_total, "")?;
            push_xmr_amount(&mut view, "FEE", tx.fee, "")?;
            if tx.out_count > 0 {
                push_xmr_destination_summary(
                    &mut view,
                    facts,
                    addr_text,
                    usize::from(tx.first_dest),
                )?;
            }
            if tx.change != 0 {
                push_xmr_amount(&mut view, "CHANGE", tx.change, "")?;
            }
            push_xmr_destination_range(
                &mut view,
                facts,
                addr_text,
                usize::from(tx.first_dest),
                usize::from(tx.out_count),
            )?;
        }
        view.input_count = u8::try_from(facts.in_count).unwrap_or(u8::MAX);
        view.output_count = u8::try_from(facts.out_count).unwrap_or(u8::MAX);
        return Ok(view);
    }
    let summary = render_xmr_summary(facts, addr_text)?;

    let mut view = ReviewView::new();
    for line in summary.lines() {
        view.lines
            .push(line.clone())
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    }
    if facts.change != 0 {
        push_xmr_amount(&mut view, "CHANGE", facts.change, "")?;
    }
    push_xmr_payment_id(&mut view, facts)?;
    push_xmr_destination_details(&mut view, facts, addr_text)?;
    view.input_count = u8::try_from(facts.in_count).unwrap_or(u8::MAX);
    view.output_count = u8::try_from(facts.out_count).unwrap_or(u8::MAX);
    Ok(view)
}

/// `"<label> <amount> xmr<suffix>"` on one line, exact and unit-bearing.
///
/// Integer arithmetic only: piconero is the wire unit and 10^12 of them make one XMR, so the
/// text is the exact value with trailing zeros trimmed (`0.001`, `0.09896958`,
/// `0.00003042`) — no float, no rounding, and a value that cannot fit the frame fails closed
/// (`EncodingBufferOverflow`) instead of printing a truncated number on a screen whose only
/// job is to let someone authorise an exact amount.
#[cfg(feature = "chain-xmr")]
fn push_xmr_amount(view: &mut ReviewView, label: &str, piconero: u64, suffix: &str) -> Result<()> {
    use core::fmt::Write as _;
    /// Piconero per XMR (Monero's atomic unit; protocol constant).
    const PICONERO_PER_XMR: u64 = 1_000_000_000_000;
    let whole = piconero / PICONERO_PER_XMR;
    let frac = piconero % PICONERO_PER_XMR;
    let mut text = heapless::String::<REVIEW_LINE_MAX>::new();
    write!(&mut text, "{} {}", label, whole)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    if frac != 0 {
        // 12 fractional digits, most significant first, trailing zeros trimmed.
        let mut digits = [b'0'; 12];
        let mut rest = frac;
        for slot in digits.iter_mut().rev() {
            *slot = b'0' + (rest % 10) as u8;
            rest /= 10;
        }
        let mut end = digits.len();
        while end > 0 && digits[end - 1] == b'0' {
            end -= 1;
        }
        text.push('.')
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        for digit in &digits[..end] {
            text.push(*digit as char)
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        }
    }
    text.push_str(" xmr")
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    text.push_str(suffix)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    view.push_str(text.as_str())
}

#[cfg(test)]
#[cfg(feature = "chain-btc")]
mod output_ownership_pins {
    use super::*;
    use crate::chain::btc::psbt::{output_type, KeyValue};

    const OURS: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

    /// Control: a well-formed change record still classifies as change.
    #[test]
    fn well_formed_change_path_classifies() {
        // fingerprint(4) || 84' / 0' / 0' / 1 / 5 — the second-to-last element is the
        // chain index, and 1 is the change chain.
        let mut value = alloc::vec![0u8; 4 + 5 * 4];
        value[..4].copy_from_slice(&OURS);
        for (i, elem) in [0x8000_0054u32, 0x8000_0000, 0x8000_0000, 1, 5]
            .iter()
            .enumerate()
        {
            value[4 + i * 4..8 + i * 4].copy_from_slice(&elem.to_le_bytes());
        }
        let kv = [KeyValue {
            key: canonical_key().into(),
            value: value.clone().into(),
        }];
        assert_eq!(
            legacy_output_ownership(psbt::KvMap::from_slice(&kv), &OURS),
            Ownership::OwnChange
        );
    }

    /// A2-05 (external audit 2026-11-19): a path tail that is not a whole `u32` must not be
    /// chopped off and classified anyway — that invents a chain index out of a short read.
    /// The row says `UNCLASSIFIED` instead of claiming `CHANGE` or `SEND`.
    #[test]
    fn truncated_path_is_not_classified() {
        // fingerprint(4) || one full element || 3 stray bytes
        let mut value = value_with(&[0x8000_0000u32]);
        value.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        let kv = [KeyValue {
            key: canonical_key().into(),
            value: value.into(),
        }];
        assert_eq!(
            legacy_output_ownership(psbt::KvMap::from_slice(&kv), &OURS),
            Ownership::Unreadable
        );
    }

    /// Same item, second shape: more path elements than the fixed array holds used to return
    /// `OwnReceive` without reading a single element — "ours" as a guess. It now refuses to
    /// classify.
    #[test]
    fn over_deep_path_is_not_classified() {
        let too_deep = alloc::vec![0u32; crate::derivation::path::MAX_DEPTH + 1];
        let value = value_with(&too_deep);
        let kv = [KeyValue {
            key: canonical_key().into(),
            value: value.into(),
        }];
        assert_eq!(
            legacy_output_ownership(psbt::KvMap::from_slice(&kv), &OURS),
            Ownership::Unreadable
        );
    }

    fn canonical_key() -> alloc::vec::Vec<u8> {
        let pubkey = crate::curve_primitive::secp256k1::point_to_compressed(
            &crate::curve_primitive::secp256k1::generator(),
        );
        let mut key = alloc::vec![output_type::BIP32_DERIVATION];
        key.extend_from_slice(&pubkey);
        key
    }

    fn value_with(path: &[u32]) -> alloc::vec::Vec<u8> {
        let mut v = alloc::vec![0u8; 4];
        v[..4].copy_from_slice(&OURS);
        for e in path {
            v.extend_from_slice(&e.to_le_bytes());
        }
        v
    }
}

#[cfg(test)]
#[cfg(feature = "chain-btc")]
mod btc_total_overflow_pins {
    use super::*;

    const SPARROW_PSBT: &[u8] = include_bytes!("../../tests/fixtures/sparrow_signet_12k.psbt");

    #[test]
    fn unified_prints_an_exact_u128_foreign_total_above_u64() {
        let mut arena = [0u8; 16 * 1024];
        let mut recs = [psbt::KvRec::EMPTY; 128];
        let psbt = psbt::parse_psbt_any(SPARROW_PSBT, Some(&mut arena), Some(&mut recs))
            .expect("the real Sparrow PSBT parses");
        let mut facts = collect_btc_facts(&psbt, Network::BitcoinTestnet, None)
            .expect("the real Sparrow facts collect");
        facts.foreign = u128::from(u64::MAX) + 1;
        facts.foreign_count = 2;

        let view = render_btc_unified(&facts)
            .expect("an exact u128 aggregate above u64 must remain renderable");
        assert!(view
            .lines()
            .iter()
            .any(|line| { line.as_str() == "SEND 18446744073709551616 SATS" }));
    }

    #[test]
    fn unified_refuses_an_overflowed_foreign_total() {
        let mut arena = [0u8; 16 * 1024];
        let mut recs = [psbt::KvRec::EMPTY; 128];
        let psbt = psbt::parse_psbt_any(SPARROW_PSBT, Some(&mut arena), Some(&mut recs))
            .expect("the real Sparrow PSBT parses");
        let mut facts = collect_btc_facts(&psbt, Network::BitcoinTestnet, None)
            .expect("the real Sparrow facts collect");
        facts.foreign = u128::MAX;
        facts.foreign_count = 2;
        facts.totals_overflow = true;

        let error = render_btc_unified(&facts)
            .err()
            .expect("Unified must refuse an overflowed aggregate");
        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    }
}

#[cfg(test)]
#[cfg(feature = "chain-btc")]
mod btc_excess_change_pins {
    use super::*;

    const SPARROW_PSBT: &[u8] = include_bytes!("../../tests/fixtures/sparrow_signet_12k.psbt");

    #[test]
    fn synthetic_excess_change_warns_only_above_approved_threshold() {
        let mut arena = [0u8; 16 * 1024];
        let mut recs = [psbt::KvRec::EMPTY; 128];
        let psbt = psbt::parse_psbt_any(SPARROW_PSBT, Some(&mut arena), Some(&mut recs))
            .expect("the real Sparrow PSBT parses");
        let mut facts = collect_btc_facts(&psbt, Network::BitcoinTestnet, None)
            .expect("the real Sparrow facts collect");

        facts.change_count = 2;
        for view in [
            render_btc_legacy(&facts).expect("at-threshold Legacy facts render"),
            render_btc_unified(&facts).expect("at-threshold Unified facts render"),
        ] {
            assert!(!view
                .lines()
                .iter()
                .any(|line| line.as_str() == "WARN: EXCESS CHANGE OUTPUTS"));
            assert_eq!(view.flags & flag::EXCESS_CHANGE, 0);
        }

        facts.change_count = 3;
        for view in [
            render_btc_legacy(&facts).expect("synthetic excess-change Legacy facts render"),
            render_btc_unified(&facts).expect("synthetic excess-change Unified facts render"),
        ] {
            assert!(
                view.lines()
                    .iter()
                    .any(|line| line.as_str() == "WARN: EXCESS CHANGE OUTPUTS"),
                "approved >2 threshold must render the fixed warning: {:?}",
                view.lines()
                    .iter()
                    .map(|line| line.as_str())
                    .collect::<alloc::vec::Vec<_>>()
            );
            assert_ne!(view.flags & flag::EXCESS_CHANGE, 0);
        }
    }
}

#[cfg(test)]
#[cfg(feature = "chain-btc")]
mod btc_fact_refusal_pins {
    use super::*;

    const SPARROW_PSBT: &[u8] = include_bytes!("../../tests/fixtures/sparrow_signet_12k.psbt");

    #[test]
    fn fact_collection_refuses_unsupported_output_script() {
        let mut arena = [0u8; 16 * 1024];
        let mut recs = [psbt::KvRec::EMPTY; 128];
        let mut parsed = psbt::parse_psbt_any(SPARROW_PSBT, Some(&mut arena), Some(&mut recs))
            .expect("the real Sparrow PSBT parses");
        parsed.unsigned_tx.outputs[0].script_pubkey = alloc::vec![0x6a, 0x01, 0x00].into();
        assert_eq!(
            crate::types::wire_bytes::wire_slice(&parsed.unsigned_tx.outputs[0].script_pubkey),
            &[0x6a, 0x01, 0x00]
        );

        let error = collect_btc_facts(&parsed, Network::BitcoinTestnet, None)
            .err()
            .expect("fact collection must refuse an unsupported output script");
        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod calldata_render_pins {
    use super::*;

    /// ETH-10 (external audit 2026-11-19): the confirmation page must distinguish
    /// payments. Before this pin it printed only `call ERC20 TRANSFER`, so two different
    /// recipients — or an approve of 1 vs. an UNLIMITED allowance — were the same screen.
    #[test]
    fn eth_calldata_rendering_distinguishes_who_and_how_much() {
        use crate::chain::eth::calldata::DecodedCalldata as D;

        fn render(d: &D) -> alloc::string::String {
            let mut v = ReviewView::new();
            push_decoded_calldata(&mut v, d).expect("fits");
            let mut out = alloc::string::String::new();
            for line in v.lines() {
                out.push_str(line.as_str());
                out.push('|');
            }
            out
        }

        let mut a = [0u8; 20];
        a[19] = 0x11;
        let mut b = [0u8; 20];
        b[19] = 0x22;
        let mut one = [0u8; 32];
        one[31] = 1;
        let unlimited = [0xffu8; 32];

        let ta = render(&D::Transfer { to: a, amount: one });
        let tb = render(&D::Transfer { to: b, amount: one });
        assert_ne!(ta, tb, "two recipients rendered identically");

        let ap = render(&D::Approve {
            spender: a,
            amount: one,
        });
        assert_ne!(ta, ap);
        assert!(ta.contains("ERC20 TRANSFER"), "{ta}");
        // `approve(address,uint256)` is shared by ERC-20 and ERC-721, so the label names
        // no family and the value is not called an allowance. (Before 2026-11-25 this
        // asserted "erc20 approve" — the Sepolia run showed an ERC-721 approve wearing
        // that label, which tells the operator the wrong thing.)
        assert!(ap.contains("APPROVE"), "{ap}");
        assert!(!ap.contains("ERC20"), "{ap}");
        assert!(ap.contains("AMOUNT OR TOKEN ID"), "{ap}");

        let un = render(&D::Approve {
            spender: a,
            amount: unlimited,
        });
        assert!(
            un.contains("UNLIMITED"),
            "UNLIMITED allowance not called out: {un}"
        );
        assert_ne!(un, ap, "1 unit and 2^256-1 rendered identically");

        let ks = render(&D::KnownSelector {
            name: "nft transfer",
            selector: [1, 2, 3, 4],
        });
        assert!(ks.contains("ARGS NOT DECODED"), "{ks}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_lines_page_by_actual_row_cost() {
        let lines = ["aa", "bbb", "c"];
        let row_cost: fn(&str) -> usize = str::len;
        assert_eq!(page_count_with_cost(&lines, 0, 5, row_cost), 2);
        assert_eq!(page_span_with_cost(&lines, 0, 5, row_cost, 0), (0, 2));
        assert_eq!(page_span_with_cost(&lines, 0, 5, row_cost, 1), (2, 1));
        assert_eq!(page_span_with_cost(&lines, 0, 5, row_cost, 2), (3, 0));
    }

    #[test]
    fn glue_moves_the_cost_based_break_backward() {
        let lines = ["aa", "bbb", "c"];
        let row_cost: fn(&str) -> usize = str::len;
        let mask = 1u64 << 2;
        assert_eq!(page_count_with_cost(&lines, mask, 5, row_cost), 2);
        assert_eq!(page_span_with_cost(&lines, mask, 5, row_cost, 0), (0, 1));
        assert_eq!(page_span_with_cost(&lines, mask, 5, row_cost, 1), (1, 2));
    }

    #[test]
    fn an_over_budget_line_advances_exactly_one_line() {
        let lines = ["aaaaaa", "b"];
        let row_cost: fn(&str) -> usize = str::len;
        assert_eq!(page_count_with_cost(&lines, 0, 5, row_cost), 2);
        assert_eq!(page_span_with_cost(&lines, 0, 5, row_cost, 0), (0, 1));
        assert_eq!(page_span_with_cost(&lines, 0, 5, row_cost, 1), (1, 1));
        assert_eq!(page_span_with_cost(&["aaaaaa"], 0, 5, row_cost, 0), (0, 1));
    }

    #[test]
    fn row_cost_page_count_and_spans_agree_for_every_page() {
        let lines = ["aa", "bbb", "c"];
        let row_cost: fn(&str) -> usize = str::len;
        for mask in [0, 1u64 << 2] {
            let pages = page_count_with_cost(&lines, mask, 5, row_cost);
            let mut next = 0usize;
            for page in 0..pages {
                let (first, len) = page_span_with_cost(&lines, mask, 5, row_cost, page);
                assert_eq!(first, next, "mask {mask:#x} page {page}");
                assert!(len > 0, "mask {mask:#x} page {page} is empty");
                next += len;
            }
            assert_eq!(next, lines.len(), "mask {mask:#x}");
            assert_eq!(
                page_span_with_cost(&lines, mask, 5, row_cost, pages),
                (next, 0)
            );
        }
    }

    #[test]
    fn row_cost_empty_input_keeps_legacy_conventions() {
        let row_cost: fn(&str) -> usize = str::len;
        for row_budget in [0, 5] {
            assert_eq!(page_count_with_cost(&[], 0, row_budget, row_cost), 1);
            assert_eq!(page_span_with_cost(&[], 0, row_budget, row_cost, 0), (0, 0));
        }
    }

    #[test]
    fn row_cost_zero_budget_advances_one_line_per_page() {
        fn zero_cost(_: &str) -> usize {
            0
        }

        let lines = ["aa", "bbb", "c"];
        let row_costs: [fn(&str) -> usize; 2] = [str::len, zero_cost];
        for row_cost in row_costs {
            for mask in [0, !1u64] {
                let pages = page_count_with_cost(&lines, mask, 0, row_cost);
                assert_eq!(pages, lines.len(), "mask {mask:#x}");
                let mut next = 0usize;
                for page in 0..pages {
                    let (first, len) = page_span_with_cost(&lines, mask, 0, row_cost, page);
                    assert_eq!((first, len), (page, 1), "mask {mask:#x} page {page}");
                    assert!(len > 0, "mask {mask:#x} page {page} is empty");
                    next += len;
                }
                assert_eq!(next, lines.len(), "mask {mask:#x}");
                assert_eq!(
                    page_span_with_cost(&lines, mask, 0, row_cost, pages),
                    (lines.len(), 0)
                );
            }
        }
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod review_pagination_pins {
    use super::*;

    /// Every line on its own page boundary: the geometry must be exactly the old
    /// `ceil(count / page_lines)`, so a request whose content has no glued pairs pages
    /// identically to before this feature.
    #[test]
    fn without_glue_the_geometry_is_the_plain_ceil() {
        for count in [1usize, 5, 12, 13, 24, 25, 37] {
            assert_eq!(
                page_count(count, 0, 12),
                count.div_ceil(12),
                "count {count}"
            );
            for page in 0..page_count(count, 0, 12) {
                let (first, len) = page_span(count, 0, 12, page);
                assert_eq!(first, page * 12, "count {count} page {page}");
                assert_eq!(len, core::cmp::min(12, count - first));
            }
        }
    }

    /// The defect this exists for: a label on the last row of a page with its value on
    /// the next. The page now ends one row earlier so both travel together.
    #[test]
    fn a_glued_value_never_opens_a_page() {
        let count = 30usize;
        // line 12 is the value of line 11 → it must not start page 2
        let mask = 1u64 << 12;
        let (first0, len0) = page_span(count, mask, 12, 0);
        assert_eq!((first0, len0), (0, 11), "page 1 must stop before the label");
        let (first1, len1) = page_span(count, mask, 12, 1);
        assert_eq!(first1, 11, "page 2 starts at the label");
        assert_eq!(len1, 12, "and carries label + value");
        // the whole view is still covered exactly once, in order
        let mut covered = alloc::vec::Vec::new();
        for p in 0..page_count(count, mask, 12) {
            let (f, l) = page_span(count, mask, 12, p);
            covered.extend(f..f + l);
        }
        assert_eq!(covered, (0..count).collect::<alloc::vec::Vec<_>>());
    }

    /// Consecutive glued lines walk the break back as far as needed.
    #[test]
    fn a_chain_of_glued_lines_moves_the_break_further() {
        let count = 30usize;
        let mask = (1u64 << 11) | (1u64 << 12) | (1u64 << 13); // 10 is the label
        let (first, len) = page_span(count, mask, 12, 0);
        assert_eq!(
            (first, len),
            (0, 10),
            "page 1 stops before the 3-line group"
        );
        let (next_first, _) = page_span(count, mask, 12, 1);
        assert_eq!(next_first, 10);
    }

    /// A group longer than a page cannot be kept together; the paginator must still
    /// make progress and never render an empty page (a dead `wire` key on a device is
    /// worse than a split group).
    #[test]
    fn an_unglueable_run_still_pages_forward() {
        let count = 40usize;
        // every line glues to the previous one: no allowed break anywhere past 0
        let mask = !1u64;
        let pages = page_count(count, mask, 12);
        assert!(pages >= 4, "must page forward, got {pages}");
        let mut covered = alloc::vec::Vec::new();
        for p in 0..pages {
            let (f, l) = page_span(count, mask, 12, p);
            assert!(l > 0, "page {p} is empty");
            covered.extend(f..f + l);
        }
        assert_eq!(covered, (0..count).collect::<alloc::vec::Vec<_>>());
    }

    /// The real views: a label and its value are glued, and the mask reaches the
    /// platform. Checked on the ETH send shape (to: + address, and the calldata
    /// detail lines the Sepolia run showed split across pages).
    #[test]
    fn the_send_view_glues_labels_to_their_values() {
        use crate::chain::eth::calldata::DecodedCalldata;
        use crate::encoding::cbor;

        // ETH send with an approve calldata: `TO:` + address and `SPENDER` + `VALUE` are
        // the two pairs that were split on the real device.
        let mut data = alloc::vec![0x09, 0x5e, 0xa7, 0xb3];
        data.extend_from_slice(&[0u8; 12]);
        data.extend_from_slice(&[0x9bu8; 20]);
        data.extend_from_slice(&{
            let mut w = [0u8; 32];
            w[31] = 1;
            w
        });
        use crate::chain::eth::rlp;
        let fields = alloc::vec![
            rlp::encode_uint(1),
            rlp::encode_uint(0),
            rlp::encode_uint(1_000_000_000),
            rlp::encode_uint(2_000_000_000),
            rlp::encode_uint(60_000),
            rlp::encode_bytes(&[0x11u8; 20]),
            rlp::encode_uint(0),
            rlp::encode_bytes(&data),
            rlp::encode_list(&[]),
        ];
        let mut raw = alloc::vec![0x02u8];
        raw.extend_from_slice(&rlp::encode_list(&fields));
        let payload = cbor::encode_map(&[
            (
                cbor::encode_uint(1),
                cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
            ),
            (cbor::encode_uint(2), cbor::encode_bytes(&raw)),
            (cbor::encode_uint(3), cbor::encode_uint(4)),
            (cbor::encode_uint(4), cbor::encode_uint(1)),
        ]);
        let view = build_eth_ws(&payload).expect("review");
        let mask = view.break_mask();
        let texts: alloc::vec::Vec<&str> = view.lines().iter().map(|l| l.as_str()).collect();

        // every "label then value" pair: the value line must carry the glue bit
        for (i, t) in texts.iter().enumerate() {
            if *t == "TO:" || *t == "SPENDER" || *t == "AMOUNT OR TOKEN ID" {
                assert!(
                    i + 1 < texts.len(),
                    "{t} is the last line — nothing to glue"
                );
                assert!(
                    (mask >> (i + 1)) & 1 == 1,
                    "line {} ({:?}) must not open a page",
                    i + 1,
                    texts[i + 1]
                );
            }
        }
        // …and a wrapped address keeps only its first chunk glued
        let _ = DecodedCalldata::Empty; // keep the import used if the shape changes
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod erc20_transfer_layout_pins {
    //! The page layout the operator actually saw on the mainnet acceptance run
    //! (2026-11-25, tx 0xb29c50b4…2ff0, firmware `e303033`): page 1 ends at the
    //! calldata label because the next line is a label whose value is glued to it, so
    //! the whole `RECIPIENT` pair travels to page 2. Pinned as a layout, not as an
    //! implementation detail: if a line is added or the glue rules change, this test
    //! makes someone look at the screen again.
    use super::*;
    use crate::encoding::cbor;

    const RECIPIENT: [u8; 20] = [
        0xd0, 0x03, 0x87, 0xde, 0x9f, 0x68, 0xc9, 0x64, 0x2e, 0x25, 0xd4, 0xc1, 0x94, 0xd6, 0xe1,
        0xce, 0x23, 0x36, 0x33, 0xc0,
    ];
    const USDC: [u8; 20] = [
        0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e, 0xb0,
        0xce, 0x36, 0x06, 0xeb, 0x48,
    ];

    fn transfer_request() -> alloc::vec::Vec<u8> {
        use crate::chain::eth::rlp;
        let mut data = alloc::vec![0xa9, 0x05, 0x9c, 0xbb];
        data.extend_from_slice(&[0u8; 12]);
        data.extend_from_slice(&RECIPIENT);
        data.extend_from_slice(&[0u8; 29]);
        data.extend_from_slice(&[0x0f, 0x42, 0x40]); // 1_000_000
        let fields = alloc::vec![
            rlp::encode_uint(1),
            rlp::encode_uint(2),
            rlp::encode_uint(100_000),
            rlp::encode_uint(204_205_660),
            rlp::encode_uint(94_548),
            rlp::encode_bytes(&USDC),
            rlp::encode_uint(0),
            rlp::encode_bytes(&data),
            rlp::encode_list(&[]),
        ];
        let mut raw = alloc::vec![0x02u8];
        raw.extend_from_slice(&rlp::encode_list(&fields));
        cbor::encode_map(&[
            (
                cbor::encode_uint(1),
                cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
            ),
            (cbor::encode_uint(2), cbor::encode_bytes(&raw)),
            (cbor::encode_uint(3), cbor::encode_uint(4)),
            (cbor::encode_uint(4), cbor::encode_uint(1)),
        ])
    }

    #[test]
    fn the_verified_mainnet_layout_pages_as_the_device_showed_it() {
        let payload = transfer_request();
        let view = build_eth_ws(&payload).expect("review");
        let texts: alloc::vec::Vec<&str> = view.lines().iter().map(|l| l.as_str()).collect();
        assert_eq!(texts.len(), 16, "the send view is 16 lines: {texts:?}");

        let mask = view.break_mask();
        assert_eq!(page_count(16, mask, 12), 2, "two pages");
        assert_eq!(page_span(16, mask, 12, 0), (0, 12), "page 1: {texts:?}");
        assert_eq!(page_span(16, mask, 12, 1), (12, 4), "page 2: {texts:?}");

        // page 1 ends on the calldata label; its value pair opens page 2
        assert_eq!(texts[11], "ERC20 TRANSFER");
        assert_eq!(texts[12], "RECIPIENT");
        assert_eq!(texts[13], "0xd00387de9f68C9642e25d4c194d6e1cE233633C0");
        assert_eq!(texts[14], "AMOUNT");
        assert_eq!(texts[15], "1000000");
        // …and the destination pair sits together on page 1
        assert_eq!(texts[2], "NONCE 2");
        assert_eq!(texts[3], "TO:");
        assert_eq!(texts[4], "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod sepolia_acceptance_pins {
    //! Calldata taken from the six device-signed Sepolia transactions of 2026-11-25
    //! (MetaMask official test-dApp; txids in the acceptance record). These are what a
    //! real dApp put on the wire — not hand-written fixtures — so a rendering change
    //! that would mislabel one of them turns this module red.
    use super::*;
    use crate::chain::eth::calldata::DecodedCalldata;

    fn word(v: u128) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&v.to_be_bytes());
        w
    }

    fn addr(hex: &str) -> [u8; 20] {
        let mut a = [0u8; 20];
        for i in 0..20 {
            a[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        a
    }

    fn render(decoded: &DecodedCalldata) -> alloc::string::String {
        let mut view = ReviewView::new();
        push_decoded_calldata(&mut view, decoded).expect("render");
        let mut s = alloc::string::String::new();
        for l in view.lines() {
            s.push_str(l.as_str());
            s.push('\n');
        }
        s
    }

    /// `0x095ea7b3` is ERC-20 `approve(address,uint256)` **and** ERC-721
    /// `approve(address,uint256)`. The same four bytes carry an allowance in the first
    /// case and a token id in the second, so both must render with the same neutral
    /// labels — the device cannot tell them apart and must not pretend to.
    #[test]
    fn the_shared_approve_selector_never_names_a_token_standard() {
        let spender = addr("9bc5baf874d2da8d216ae9f137804184ee5afef4");
        // ERC-20 approve: 70000 units (Sepolia tx 0xbfa80281…)
        let erc20 = render(&DecodedCalldata::Approve {
            spender,
            amount: word(70_000),
        });
        // ERC-721 approve: token id 1 (Sepolia tx 0x47a148a0…)
        let erc721 = render(&DecodedCalldata::Approve {
            spender,
            amount: word(1),
        });
        for t in [&erc20, &erc721] {
            assert!(!t.contains("ERC20"), "no token-standard claim: {t}");
            assert!(t.contains("APPROVE"), "{t}");
            assert!(t.contains("AMOUNT OR TOKEN ID"), "{t}");
            assert!(
                t.contains("0x9bc5baF874d2DA8D216aE9f137804184EE5AfEF4"),
                "spender must be the EIP-55 form: {t}"
            );
        }
        assert!(erc20.contains("\n70000\n"), "{erc20}");
        assert!(erc721.contains("\n1\n"), "{erc721}");
    }

    /// `setApprovalForAll` (Sepolia tx 0xabfd5b23…): operator + the boolean verdict must
    /// both be on the screen — "APPROVED: NO" is a revoke and reads differently.
    #[test]
    fn set_approval_for_all_shows_the_verdict() {
        let operator = addr("9bc5baf874d2da8d216ae9f137804184ee5afef4");
        let yes = render(&DecodedCalldata::SetApprovalForAll {
            operator,
            approved: true,
        });
        assert!(yes.contains("SET APPROVAL FOR ALL"), "{yes}");
        assert!(yes.contains("OPERATOR"), "{yes}");
        assert!(yes.contains("APPROVED: YES"), "{yes}");
        let no = render(&DecodedCalldata::SetApprovalForAll {
            operator,
            approved: false,
        });
        assert!(no.contains("APPROVED: NO"), "{no}");
    }

    /// `increaseAllowance` (Sepolia tx 0x6da06d0d…) is ERC-20 only, so it keeps the
    /// family label — the contrast with the shared `approve` is deliberate.
    #[test]
    fn increase_allowance_is_erc20_and_labelled_as_such() {
        let t = render(&DecodedCalldata::IncreaseAllowance {
            spender: addr("9bc5baf874d2da8d216ae9f137804184ee5afef4"),
            added: word(10_000),
        });
        assert!(t.contains("ERC20 INCREASE ALLOWANCE"), "{t}");
        assert!(t.contains("\n10000\n"), "{t}");
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod eth_unknown_call_pins {
    use super::*;
    use crate::encoding::cbor;

    /// A 1559 request whose calldata is `data`, optionally with no destination
    /// (contract creation).
    fn request_with(calldata: &[u8], destination: Option<[u8; 20]>) -> alloc::vec::Vec<u8> {
        use crate::chain::eth::rlp;
        let fields = alloc::vec![
            rlp::encode_uint(1),
            rlp::encode_uint(0),
            rlp::encode_uint(1_000_000_000),
            rlp::encode_uint(2_000_000_000),
            rlp::encode_uint(100_000),
            match destination {
                Some(d) => rlp::encode_bytes(&d),
                None => rlp::encode_bytes(&[]),
            },
            rlp::encode_uint(0),
            rlp::encode_bytes(calldata),
            rlp::encode_list(&[]),
        ];
        let mut raw = alloc::vec![0x02u8];
        raw.extend_from_slice(&rlp::encode_list(&fields));
        cbor::encode_map(&[
            (
                cbor::encode_uint(1),
                cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
            ),
            (cbor::encode_uint(2), cbor::encode_bytes(&raw)),
            (cbor::encode_uint(3), cbor::encode_uint(4)),
            (cbor::encode_uint(4), cbor::encode_uint(1)),
        ])
    }

    fn text(payload: &[u8]) -> alloc::string::String {
        let view = build_eth_ws(payload).expect("review renders");
        let mut s = alloc::string::String::new();
        for l in view.lines() {
            s.push_str(l.as_str());
            s.push('\n');
        }
        s
    }

    /// Sepolia 2026-11-25: a deploy was labelled `CALL: UNKNOWN CONTRACT`, which reads
    /// like a failed lookup against a contract that exists. There is no callee at all.
    #[test]
    fn contract_creation_says_deploy_not_unknown_contract() {
        let t = text(&request_with(&[0x61, 0x01, 0x40, 0x60, 0x80], None));
        assert!(t.contains("TO: CONTRACT CREATION"), "{t}");
        assert!(t.contains("CALL: CONTRACT DEPLOY"), "{t}");
        assert!(!t.contains("UNKNOWN CONTRACT"), "{t}");
    }

    /// Same run: a non-standard selector (the dApp's `mint`) printed only
    /// `unknown contract`, leaving the operator nothing to compare against. The four
    /// bytes are now on the screen.
    #[test]
    fn unknown_selector_is_printed() {
        let mut cd = alloc::vec![0x3b, 0xb1, 0x38, 0x1bu8]; // mint-ish, not in our table
        cd.extend_from_slice(&[0u8; 32]);
        let t = text(&request_with(&cd, Some([0x86u8; 20])));
        assert!(t.contains("CALL: UNKNOWN CONTRACT"), "{t}");
        assert!(t.contains("SELECTOR 0X3bb1381b"), "{t}");
    }

    /// A known selector with the wrong argument count keeps its "SHAPE DOES NOT MATCH"
    /// verdict and now also shows the selector, so a photo of the screen identifies the
    /// call without a debug channel.
    #[test]
    fn shape_mismatch_shows_the_selector() {
        // approve selector with a single word instead of two
        let mut cd = alloc::vec![0x09, 0x5e, 0xa7, 0xb3];
        cd.extend_from_slice(&[0u8; 32]);
        let t = text(&request_with(&cd, Some([0x11u8; 20])));
        assert!(t.contains("SHAPE DOES NOT MATCH"), "{t}");
        assert!(t.contains("SELECTOR 0X095ea7b3"), "{t}");
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod eth_data_type_dispatch_pins {
    use super::*;

    /// eth-sign-request CBOR map, ur-registry shape:
    /// {1: request_id (tag 37 UUID), 2: sign_data, 3: data_type, 4: chain_id}
    fn request_map(sign_data: &[u8], data_type: u64, chain_id: u64) -> alloc::vec::Vec<u8> {
        use crate::encoding::cbor;
        cbor::encode_map(&[
            (
                cbor::encode_uint(1),
                cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
            ),
            (cbor::encode_uint(2), cbor::encode_bytes(sign_data)),
            (cbor::encode_uint(3), cbor::encode_uint(data_type)),
            (cbor::encode_uint(4), cbor::encode_uint(chain_id)),
        ])
    }

    /// A bare RLP list with the 1559 field body but no type byte — a shape that is
    /// neither a legacy request nor a typed transaction.
    fn bare_rlp_body() -> alloc::vec::Vec<u8> {
        use crate::chain::eth::rlp;
        rlp::encode_list(&[
            rlp::encode_uint(1),
            rlp::encode_uint(0),
            rlp::encode_uint(1_000_000_000),
            rlp::encode_uint(2_000_000_000),
            rlp::encode_uint(21_000),
            rlp::encode_bytes(&[0x11u8; 20]),
            rlp::encode_uint(12345),
            rlp::encode_bytes(b""),
            rlp::encode_list(&[]),
            rlp::encode_bytes(b""),
            rlp::encode_bytes(b""),
            rlp::encode_bytes(b""),
        ])
    }

    /// The legacy (EIP-155) preimage `rlp([nonce, gas_price, gas_limit, to, value,
    /// data, chain_id, [], []])` — the shape a `data_type` 1 request carries.
    fn legacy_preimage(chain_id: u64) -> alloc::vec::Vec<u8> {
        use crate::chain::eth::eip155::{self, Eip155Transaction};
        eip155::signing_preimage(&Eip155Transaction {
            chain_id,
            nonce: 7,
            gas_price: 30_000_000_000,
            gas_limit: 21_000,
            destination: Some([0x11u8; 20]),
            amount: 1_000_000_000_000_000,
            data: alloc::vec::Vec::new().into(),
        })
    }

    fn joined(view: &ReviewView) -> alloc::string::String {
        let mut s = alloc::string::String::new();
        for l in view.lines() {
            s.push_str(l.as_str());
            s.push('\n');
        }
        s
    }

    /// E-1 (2026-11-25): `data_type` 1 = legacy EIP-155 is reviewable now, and the
    /// page names the ONE fee this scheme pays.
    ///
    /// A legacy transaction has a `GAS PRICE`, not a base fee and not a priority tip:
    /// printing "MAX FEE" here would describe a 1559 send the operator is not
    /// approving. The worst case (gas_limit × GAS PRICE + value) is still shown,
    /// because that is the ceiling they are authorizing either way.
    #[test]
    fn eth_review_renders_a_legacy_send_with_gas_price() {
        let payload = request_map(&legacy_preimage(1), 1, 1);
        let view = build_eth_ws(&payload).expect("legacy sends render");
        let text = joined(&view);
        assert!(text.contains("ETH SEND REQUEST"), "{text}");
        assert!(text.contains("CHAIN 1 ethereum mainnet"), "{text}");
        assert!(text.contains("TO:"), "{text}");
        assert!(text.contains("VALUE 1000000000000000 WEI"), "{text}");
        assert!(text.contains("GAS LIMIT 21000"), "{text}");
        assert!(
            text.contains("GAS PRICE 30000000000 WEI"),
            "legacy pays GAS PRICE, in wei: {text}"
        );
        // 21000 * 30 gwei + 0.001 ETH
        assert!(
            text.contains("MAX COST 1630000000000000 WEI"),
            "worst case = gas_limit × GAS PRICE + value: {text}"
        );
        assert!(text.contains("DATA: NONE"), "{text}");
        // the two 1559-only fee words must not appear on a legacy page
        assert!(
            !text.contains("MAX FEE") && !text.contains("PRIORITY FEE"),
            "legacy has no MAX FEE / PRIORITY FEE: {text}"
        );
    }

    /// An unprotected legacy request has no chain id at all: it is a shape we refuse
    /// on purpose, and the operator must see it refused — not rendered as a send with
    /// a guessed network.
    #[test]
    fn eth_review_refuses_unprotected_legacy() {
        use crate::chain::eth::rlp;
        let six = rlp::encode_list(&[
            rlp::encode_uint(7),
            rlp::encode_uint(30_000_000_000),
            rlp::encode_uint(21_000),
            rlp::encode_bytes(&[0x11u8; 20]),
            rlp::encode_uint(0),
            rlp::encode_bytes(b""),
        ]);
        let result = build_eth_ws(&request_map(&six, 1, 1));
        assert!(result.is_err(), "6-item legacy must not render");
        if let Err(e) = result {
            assert_eq!(e.kind, ShlosiloErrorKind::FeatureNotImplemented, "{e:?}");
        }
    }

    /// A typed transaction body with its `0x02` type byte stripped is not a legacy
    /// request (12 items, item 6 is a fee, its signature slots are full of access-list
    /// shape): it must be refused as malformed rather than rendered as a send.
    #[test]
    fn eth_review_refuses_a_typed_body_without_its_type_byte() {
        let payload = request_map(&bare_rlp_body(), 1, 1);
        // ReviewView has no Debug, so assert on the error rather than unwrap_err().
        let result = build_eth_ws(&payload);
        assert!(
            result.is_err(),
            "a 12-item body under data_type 1 must be refused, not rendered as a send"
        );
        if let Err(e) = result {
            assert_eq!(
                e.kind,
                ShlosiloErrorKind::EncodingInvalidFormat,
                "12 items is not a legacy request shape"
            );
        }
    }

    /// The legacy page refuses a request whose own `chain_id` disagrees with the
    /// transaction, exactly like the 1559 page: the operator must never confirm a
    /// network this device will not sign for.
    #[test]
    fn eth_review_legacy_refuses_a_chain_id_mismatch() {
        // request says chain 5, the preimage says chain 1
        let result = build_eth_ws(&request_map(&legacy_preimage(1), 1, 5));
        assert!(result.is_err(), "a chain mismatch must not render");
        if let Err(e) = result {
            assert_eq!(e.kind, ShlosiloErrorKind::NetworkUnrecognized);
        }
        // control: the matching pairing renders
        let view =
            build_eth_ws(&request_map(&legacy_preimage(1), 1, 1)).expect("matching chain renders");
        assert!(joined(&view).contains("CHAIN 1 ethereum mainnet"));
    }

    /// `data_type` 4 dispatches on the first payload byte, mirroring the sign path: the
    /// real-but-unsupported types read as unimplemented, anything else as a format error.
    /// Only 0x02 may reach the renderer.
    #[test]
    fn eth_review_refuses_unsupported_typed_transactions() {
        let cases: [(alloc::vec::Vec<u8>, ShlosiloErrorKind, &str); 5] = [
            (
                alloc::vec![0x01u8],
                ShlosiloErrorKind::FeatureNotImplemented,
                "0x01 (EIP-2930) is a real transaction type we do not sign",
            ),
            (
                alloc::vec![0x03u8],
                ShlosiloErrorKind::FeatureNotImplemented,
                "0x03 (EIP-4844) is a real transaction type we do not sign",
            ),
            (
                alloc::vec![0x04u8],
                ShlosiloErrorKind::FeatureNotImplemented,
                "0x04 (EIP-7702) is a real transaction type we do not sign",
            ),
            (
                alloc::vec![0x99u8],
                ShlosiloErrorKind::EncodingInvalidFormat,
                "0x99 is not a transaction type",
            ),
            (
                alloc::vec::Vec::new(),
                ShlosiloErrorKind::EncodingInvalidFormat,
                "an empty payload has no type byte",
            ),
        ];
        for (sign_data, expected, why) in cases {
            let payload = request_map(&sign_data, 4, 1);
            let result = build_eth_ws(&payload);
            assert!(result.is_err(), "{why}");
            if let Err(e) = result {
                assert_eq!(e.kind, expected, "{why}");
            }
        }
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod eth_personal_message_review_pins {
    use super::*;
    use crate::encoding::cbor;

    /// `eth-sign-request` map for a personal message: `{1: tag(37) uuid, 2: message,
    /// 3: data_type = 3}`.
    fn personal_request(message: &[u8]) -> alloc::vec::Vec<u8> {
        cbor::encode_map(&[
            (
                cbor::encode_uint(1),
                cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
            ),
            (cbor::encode_uint(2), cbor::encode_bytes(message)),
            (cbor::encode_uint(3), cbor::encode_uint(3)), // PersonalMessage
        ])
    }

    fn lines(view: &ReviewView) -> alloc::vec::Vec<alloc::string::String> {
        view.lines()
            .iter()
            .map(|l| alloc::string::String::from(l.as_str()))
            .collect()
    }

    /// The device signs this scheme (EIP-191), so the message it is signing has to be
    /// on the screen. `cannot display on this screen` was the pre-wiring placeholder;
    /// keeping it after wiring would make every personal_sign a blind signature.
    #[test]
    fn personal_message_review_shows_the_text() {
        let msg = b"Example `personal_sign` message";
        let view = build_eth_ws(&personal_request(msg)).expect("review");
        let joined = lines(&view).join("\n");
        assert!(joined.contains("ETH MESSAGE SIGN"), "{joined}");
        assert!(
            joined.contains(&alloc::format!("MESSAGE {} BYTES", msg.len())),
            "{joined}"
        );
        assert!(
            joined.contains("Example `personal_sign` message"),
            "the message text must be on the screen: {joined}"
        );
        assert!(
            !joined.contains("CANNOT DISPLAY"),
            "personal_sign is signed now; the screen must show what is signed: {joined}"
        );
    }

    /// Non-printable bytes are escaped, so a message cannot render as something other
    /// than the bytes that get signed (a raw newline would move text between lines; an
    /// escape sequence could repaint a terminal).
    #[test]
    fn personal_message_review_escapes_non_printable_bytes() {
        let msg = b"line1\nline2\x1b[31m";
        let view = build_eth_ws(&personal_request(msg)).expect("review");
        let joined = lines(&view).join("\n");
        assert!(
            !joined.contains("line1\nline2"),
            "the embedded newline must not split the message: {joined}"
        );
        assert!(
            joined.contains("line1.line2.[31m") || joined.contains("line1.line2."),
            "control bytes render as dots: {joined}"
        );
        assert!(!joined.contains('\u{1b}'), "no raw ESC on the screen");
    }

    /// A long message is shown truncated but marked, and the true length is printed, so
    /// the operator can tell the screen is showing a prefix.
    #[test]
    fn personal_message_review_marks_truncation() {
        // The shown budget is six semantic lines (`PERSONAL_MESSAGE_SHOWN_MAX`), so the fixture
        // has to be one byte longer than that — a fixed 400 stopped truncating when the line
        // buffer grew to hold an XMR address.
        let len = PERSONAL_MESSAGE_SHOWN_MAX + 1;
        let msg = alloc::vec![b'A'; len];
        let view = build_eth_ws(&personal_request(&msg)).expect("review");
        let joined = lines(&view).join("\n");
        assert!(
            joined.contains(&alloc::format!("MESSAGE {len} BYTES")),
            "{joined}"
        );
        assert!(joined.contains("..TRUNCATED"), "{joined}");
        assert!(
            view.lines().len() <= REVIEW_LINES_MAX,
            "the view stays bounded"
        );
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod eth_amount_rendering_pins {
    use super::*;
    use crate::chain::eth::calldata::DecodedCalldata;

    fn view_for(decoded: &DecodedCalldata) -> alloc::string::String {
        let mut view = ReviewView::new();
        push_decoded_calldata(&mut view, decoded).expect("render");
        let mut s = alloc::string::String::new();
        for l in view.lines() {
            s.push_str(l.as_str());
            s.push('\n');
        }
        s
    }

    fn word(v: u128) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[16..].copy_from_slice(&v.to_be_bytes());
        w
    }

    /// The acceptance case: a 1.0 USDC transfer (raw 1_000_000, 6 decimals) rendered
    /// as `0x0f4240` on the real device run. Decimal raw units is the readable form —
    /// and the token's decimals are still not guessed, so no decimal point appears.
    #[test]
    fn erc20_amounts_render_in_decimal_raw_units() {
        let text = view_for(&DecodedCalldata::Transfer {
            to: [0x11u8; 20],
            amount: word(1_000_000),
        });
        assert!(text.contains("ERC20 TRANSFER"), "{text}");
        assert!(
            text.contains("\n1000000\n"),
            "amount must be decimal: {text}"
        );
        assert!(!text.contains("0x0f4240"), "hex is unreadable here: {text}");
    }

    /// Zero and the "UNLIMITED" sentinel keep their dedicated renderings.
    #[test]
    fn erc20_amount_edge_values() {
        assert!(view_for(&DecodedCalldata::Transfer {
            to: [0x11u8; 20],
            amount: word(0),
        })
        .contains("\n0\n"));
        assert!(view_for(&DecodedCalldata::Approve {
            spender: [0x22u8; 20],
            amount: [0xffu8; 32],
        })
        .contains("UNLIMITED"));
    }

    /// A u256 amount is at most 78 digits, which fits one semantic line, so the review prints
    /// it **in full**. (Before the line buffer could hold an XMR address it was 48 characters,
    /// and a 77-digit amount did not fit — the refusal that test pinned is now unreachable for
    /// an ERC-20 amount, and the guard itself is pinned by
    /// `a_line_wider_than_the_semantic_line_is_refused_not_truncated`.)
    #[test]
    fn erc20_amount_too_wide_is_refused() {
        let mut view = ReviewView::new();
        let mut big = [0xffu8; 32];
        big[0] = 0x7f; // not the UNLIMITED sentinel, but a 77-digit number
        let result = push_decoded_calldata(
            &mut view,
            &DecodedCalldata::Transfer {
                to: [0x11u8; 20],
                amount: big,
            },
        );
        assert!(
            result.is_ok(),
            "a 77-digit amount fits one semantic line, so the review must print it"
        );
        let joined = view
            .lines()
            .iter()
            .map(|line| line.as_str())
            .collect::<alloc::vec::Vec<_>>()
            .join("\n");
        // `0x7f` then 31 bytes of `0xff` is 2^255 - 1: 77 decimal digits. The pin is the digit
        // count rather than the literal, so it states "the whole number" without hard-coding a
        // value this test would then have to keep in sync with the encoding.
        let digits = |line: &str| line.chars().filter(char::is_ascii_digit).count();
        assert!(
            view.lines().iter().any(|line| digits(line.as_str()) == 77),
            "the whole 77-digit number must be on one line: {:?}",
            view.lines()
                .iter()
                .map(|l| l.as_str())
                .collect::<alloc::vec::Vec<_>>()
        );
        assert!(!joined.contains("..TRUNCATED"), "{joined}");
    }

    /// The refusal branch still exists for any builder whose line is wider than one semantic
    /// line: a partial number on an authorize-this-value screen is a wrong number.
    #[test]
    fn a_line_wider_than_the_semantic_line_is_refused_not_truncated() {
        let mut view = ReviewView::new();
        let long = alloc::vec![b'7'; REVIEW_LINE_MAX + 1];
        let text = core::str::from_utf8(&long).expect("ascii");
        assert!(
            view.push_str(text).is_err(),
            "a line over REVIEW_LINE_MAX must be refused"
        );
    }

    /// Guard the reproduction: the fixture used above must be the shape the device
    /// actually saw (selector + two words), so the pin keeps matching a real request.
    #[test]
    fn the_acceptance_calldata_shape_is_transfer_selector_plus_two_words() {
        let mut data = alloc::vec::Vec::new();
        data.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
        data.extend_from_slice(&[0u8; 12]);
        data.extend_from_slice(&[
            0xd0u8, 0x03, 0x87, 0xde, 0x9f, 0x68, 0xc9, 0x64, 0x2e, 0x25, 0xd4, 0xc1, 0x94, 0xd6,
            0xe1, 0xce, 0x23, 0x36, 0x33, 0xc0,
        ]);
        data.extend_from_slice(&word(1_000_000));
        assert_eq!(data.len(), 68, "a real ERC20 TRANSFER request is 68 bytes");
        let decoded = crate::chain::eth::calldata::decode_calldata(&data).expect("decodes");
        match decoded {
            DecodedCalldata::Transfer { to, amount } => {
                assert_eq!(amount, word(1_000_000));
                let rendered = crate::address::eth::encode_bytes(&to).expect("eip55");
                assert_eq!(
                    rendered.as_ref(),
                    "0xd00387de9f68C9642e25d4c194d6e1cE233633C0",
                    "the screen showed this casing"
                );
            }
            _ => panic!("must decode as ERC20 TRANSFER"),
        }
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod eth_typed_data_review_pins {
    use super::*;
    use crate::encoding::cbor;

    fn typed_data_request(blob: &[u8]) -> alloc::vec::Vec<u8> {
        cbor::encode_map(&[
            (
                cbor::encode_uint(1),
                cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
            ),
            (cbor::encode_uint(2), cbor::encode_bytes(blob)),
            (cbor::encode_uint(3), cbor::encode_uint(2)), // TypedData
        ])
    }

    /// E-3 P3: typed data now has a container and a page, so a payload that is not
    /// typed-data JSON is refused as a format error instead of being described by its
    /// byte count. The old page said how many bytes it could not show; the new one either
    /// shows the document or says it is not one.
    #[test]
    fn typed_data_review_refuses_a_payload_that_is_not_json() {
        let blob = alloc::vec![b'x'; 512];
        let err = match build_eth_ws(&typed_data_request(&blob)) {
            Ok(_) => panic!("512 x's is not typed-data JSON"),
            Err(e) => e,
        };
        assert_eq!(
            err.kind,
            ShlosiloErrorKind::EncodingInvalidFormat,
            "a non-JSON typed-data payload is a format error"
        );
    }

    /// A real ERC-2612 permit renders the values the operator has to check: the primary
    /// type, the domain it is bound to (name, chain, VERIFYING CONTRACT) and every
    /// top-level field.
    #[test]
    fn typed_data_review_renders_a_permit() {
        let permit = br#"{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],"Permit":[{"name":"owner","type":"address"},{"name":"spender","type":"address"},{"name":"value","type":"uint256"},{"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"}]},"primaryType":"Permit","domain":{"name":"USD Coin","version":"2","chainId":1,"verifyingContract":"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"},"message":{"owner":"0x1111111111111111111111111111111111111111","spender":"0x2222222222222222222222222222222222222222","value":"1000000","nonce":0,"deadline":1700000000}}"#;
        let view = build_eth_ws(&typed_data_request(permit)).expect("permit renders");
        let lines = view
            .lines()
            .iter()
            .map(|line| line.as_str())
            .collect::<alloc::vec::Vec<_>>();
        assert_eq!(
            lines,
            [
                "ETH TYPED DATA",
                "SIGN Permit",
                "DOMAIN",
                "name USD Coin",
                "version 2",
                "CHAIN 1 ethereum mainnet",
                "VERIFYING CONTRACT 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
                "owner 0x1111111111111111111111111111111111111111",
                "spender 0x2222222222222222222222222222222222222222",
                "value 1000000",
                "nonce 0",
                "deadline 1700000000",
            ],
            "Legacy typed-data line order must remain byte-identical"
        );
    }

    /// A workspace one byte short of what the page needs is `BufferTooSmall` with the size
    /// that would have worked — never a page drawn from leftover bytes.
    #[test]
    fn typed_data_workspace_capacity_is_explicit() {
        let permit = br#"{"types":{"EIP712Domain":[],"Permit":[]},"primaryType":"Permit","domain":{},"message":{}}"#;
        let req = typed_data_request(permit);
        let mut short = alloc::vec![0u8; TYPED_DATA_WS_BYTES - 1];
        let err = match build_eth(&req, &mut short) {
            Ok(_) => panic!("a short workspace must be refused"),
            Err(e) => e,
        };
        assert_eq!(err.kind, ShlosiloErrorKind::BufferTooSmall);
        assert_eq!(
            err.context,
            crate::error::ErrorContext::RequiredLength(TYPED_DATA_WS_BYTES),
            "the refusal must name the size that fits"
        );
    }
}

#[cfg(test)]
#[cfg(feature = "chain-eth")]
mod eth_send_fee_review_pins {
    use super::*;
    use crate::chain::eth::rlp;
    use crate::encoding::cbor;

    /// Unsigned EIP-1559 payload: `0x02 || rlp([...12 fields...])`.
    fn unsigned_1559() -> alloc::vec::Vec<u8> {
        let mut raw = alloc::vec![0x02u8];
        raw.extend_from_slice(&rlp::encode_list(&[
            rlp::encode_uint(1),              // chain_id
            rlp::encode_uint(0),              // nonce
            rlp::encode_uint(1_000_000_000),  // max_priority_fee_per_gas
            rlp::encode_uint(2_000_000_000),  // max_fee_per_gas
            rlp::encode_uint(21_000),         // gas_limit
            rlp::encode_bytes(&[0x11u8; 20]), // destination
            rlp::encode_uint(12345),          // amount
            rlp::encode_bytes(b""),           // data
            rlp::encode_list(&[]),            // access_list
            rlp::encode_bytes(b""),
            rlp::encode_bytes(b""),
            rlp::encode_bytes(b""),
        ]));
        raw
    }

    /// `{1: tag(37) uuid, 2: sign_data, 3: data_type = 4, 4: chain_id}`
    fn typed_request(sign_data: &[u8], chain_id: u64) -> alloc::vec::Vec<u8> {
        cbor::encode_map(&[
            (
                cbor::encode_uint(1),
                cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
            ),
            (cbor::encode_uint(2), cbor::encode_bytes(sign_data)),
            (cbor::encode_uint(3), cbor::encode_uint(4)),
            (cbor::encode_uint(4), cbor::encode_uint(chain_id)),
        ])
    }

    fn joined(view: &ReviewView) -> alloc::string::String {
        let mut s = alloc::string::String::new();
        for l in view.lines() {
            s.push_str(l.as_str());
            s.push('\n');
        }
        s
    }

    /// EIP-1559 pays two fees; the operator authorizes a maximum, so the maximum has to
    /// be on the screen in the units the wire uses (wei). A rounded gwei figure would be
    /// a guess where the exact number matters.
    #[test]
    fn eth_send_review_shows_both_fees() {
        let view = build_eth_ws(&typed_request(&unsigned_1559(), 1)).expect("review");
        let text = joined(&view);
        assert!(text.contains("MAX FEE 2000000000 WEI"), "{text}");
        assert!(text.contains("PRIORITY FEE 1000000000 WEI"), "{text}");
        // the fee lines sit next to the GAS LIMIT, not somewhere else on the page
        let idx_gas = text.find("GAS LIMIT 21000").expect("gas line");
        let idx_max = text.find("MAX FEE").expect("MAX FEE line");
        assert!(idx_gas < idx_max, "fee lines follow the GAS LIMIT: {text}");
    }

    /// The signer refuses a request whose chain_id disagrees with its transaction, so the
    /// review must refuse it too — otherwise an operator confirms a network this device
    /// will not sign for.
    #[test]
    fn eth_send_review_refuses_chain_id_mismatch() {
        let result = build_eth_ws(&typed_request(&unsigned_1559(), 5));
        assert!(
            result.is_err(),
            "a chain_id that disagrees with the transaction must not render"
        );
        if let Err(e) = result {
            assert_eq!(e.kind, ShlosiloErrorKind::NetworkUnrecognized);
        }
    }

    /// The operator authorizes a ceiling, so the review must name it: gas_limit ×
    /// max_fee + value, in wei, and every amount line carries its unit (a bare number
    /// next to a `wei` line is the kind of mixed-unit screen that gets misread).
    #[test]
    fn eth_send_review_shows_the_worst_case_cost() {
        let view = build_eth_ws(&typed_request(&unsigned_1559(), 1)).expect("review");
        let text = joined(&view);
        // 21_000 * 2_000_000_000 + 12_345
        let want = 21_000u128 * 2_000_000_000u128 + 12_345u128;
        assert!(
            text.contains(&alloc::format!("MAX COST {} WEI", want)),
            "worst-case cost missing: {text}"
        );
        assert!(
            text.contains("VALUE 12345 WEI"),
            "value needs its unit: {text}"
        );
        // every amount line states its unit
        for line in text.lines() {
            let has_number = line.chars().any(|c| c.is_ascii_digit());
            if has_number
                && (line.starts_with("VALUE")
                    || line.starts_with("MAX FEE")
                    || line.starts_with("PRIORITY FEE")
                    || line.starts_with("MAX COST")
                    || line.starts_with("GAS LIMIT"))
            {
                assert!(
                    line.ends_with(" WEI") || line.starts_with("GAS LIMIT"),
                    "amount line without its unit: {line}"
                );
            }
        }
    }

    /// Control: the matching chain_id still renders, so the pin above is not passing for
    /// an unrelated reason.
    #[test]
    fn eth_send_review_accepts_matching_chain_id() {
        let view = build_eth_ws(&typed_request(&unsigned_1559(), 1)).expect("review");
        assert!(joined(&view).contains("CHAIN 1"));
    }
}

#[cfg(test)]
mod case_policy_pins {
    use super::*;
    use alloc::format;

    fn joined(view: &ReviewView) -> alloc::string::String {
        let mut text = alloc::string::String::new();
        for line in view.lines() {
            text.push_str(line.as_str());
            text.push('\n');
        }
        text
    }

    #[test]
    fn fixed_push_str_and_push_fmt_lines_are_uppercase() {
        let mut view = ReviewView::new();
        view.push_str("send").expect("fixed line");
        view.push_fmt(format_args!("value {} wei", 42))
            .expect("fixed line");
        view.push_fmt(format_args!("GAS LIMIT {}", 21_000))
            .expect("fixed line");
        view.push_str("ERC20 TRANSFER").expect("fixed line");
        assert_eq!(
            joined(&view),
            "SEND\nVALUE 42 WEI\nGAS LIMIT 21000\nERC20 TRANSFER\n"
        );
    }

    #[test]
    fn preserve_case_helpers_keep_mixed_case_bytes() {
        let mut view = ReviewView::new();
        view.push_str_preserve_case("MiXeD")
            .expect("preserved string");
        view.push_fmt_preserve_case(format_args!("MiXeD {}", "AbC"))
            .expect("preserved formatted string");
        assert_eq!(joined(&view), "MiXeD\nMiXeD AbC\n");
    }

    #[cfg(feature = "chain-eth")]
    #[test]
    fn selector_prefix_is_uppercase_but_hex_digits_stay_lowercase() {
        use crate::chain::eth::calldata::DecodedCalldata as D;

        let mut view = ReviewView::new();
        push_decoded_calldata(
            &mut view,
            &D::KnownSelector {
                name: "nFtTransfer",
                selector: [0xde, 0xad, 0xbe, 0xef],
            },
        )
        .expect("selector renders");
        assert_eq!(
            joined(&view),
            "nFtTransfer\nARGS NOT DECODED\nSELECTOR 0Xdeadbeef\n"
        );
    }

    #[test]
    fn push_wrapped_preserves_mixed_case_short_and_long_values() {
        let long = "MiXeD AbC ".repeat(20);
        let values = [
            "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
            "59XTb28LSyCW8V1vMQZcfLFNuVUTTm8rp23NRiULyUbdQ8eWa4kNygGdCMjuTF8yHW7kySrSq7qbQLfkaPAycvEBDdVAWtX",
            "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "Example `personal_sign` message",
            long.as_str(),
        ];
        for value in values {
            let mut view = ReviewView::new();
            view.push_wrapped(value).expect("mixed-case value");
            let mut shown = alloc::string::String::new();
            for line in view.lines() {
                shown.push_str(line.as_str());
            }
            assert_eq!(shown, value, "wrapped value changed bytes");
        }
    }

    #[cfg(feature = "chain-btc")]
    #[test]
    fn btc_warning_rows_are_uppercase() {
        let flags = flag::SIGHASH_UNSAFE
            | flag::FEE_GT_AMOUNT
            | flag::HIGH_FEE
            | flag::UNKNOWN_CALLDATA
            | flag::MANY_OUTPUTS;
        let warnings = warn_lines(flags)
            .into_iter()
            .flatten()
            .collect::<alloc::vec::Vec<_>>();
        assert_eq!(warnings.len(), 5);
        for warning in warnings {
            assert!(
                warning.bytes().all(|byte| !byte.is_ascii_lowercase()),
                "{warning}"
            );
        }
    }

    #[cfg(feature = "chain-eth")]
    #[test]
    fn typed_data_dynamic_names_types_and_values_preserve_case() {
        use crate::encoding::cbor;

        let long_value = "MiXeD AbC ".repeat(20);
        let json = format!(
            r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}},{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}}],"MiXeDPrimary":[{{"name":"custodianName","type":"string"}},{{"name":"child","type":"MiXeDChild"}},{{"name":"longNote","type":"string"}}],"MiXeDChild":[{{"name":"tokenName","type":"string"}}]}},"primaryType":"MiXeDPrimary","domain":{{"name":"AcMe Domain","chainId":1,"verifyingContract":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"}},"message":{{"custodianName":"Alice Smith","child":{{"tokenName":"USDCoin"}},"longNote":"{long_value}"}}}}"#
        );
        let payload = cbor::encode_map(&[
            (
                cbor::encode_uint(1),
                cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
            ),
            (cbor::encode_uint(2), cbor::encode_bytes(json.as_bytes())),
            (cbor::encode_uint(3), cbor::encode_uint(2)),
        ]);
        let view = build_eth_ws(&payload).expect("mixed-case typed data renders");
        let lines = view
            .lines()
            .iter()
            .map(|line| line.as_str())
            .collect::<alloc::vec::Vec<_>>();
        assert!(lines.contains(&"ETH TYPED DATA"), "{lines:?}");
        assert!(lines.contains(&"SIGN MiXeDPrimary"), "{lines:?}");
        assert!(lines.contains(&"name AcMe Domain"), "{lines:?}");
        assert!(lines.contains(&"CHAIN 1 ethereum mainnet"), "{lines:?}");
        assert!(
            lines.contains(&"VERIFYING CONTRACT 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"),
            "{lines:?}"
        );
        assert!(lines.contains(&"custodianName Alice Smith"), "{lines:?}");
        assert!(lines.contains(&"child STRUCT MiXeDChild"), "{lines:?}");
        assert!(lines.contains(&"child.tokenName USDCoin"), "{lines:?}");

        let start = lines
            .iter()
            .position(|line| *line == "longNote")
            .expect("long field label");
        let shown = lines[start + 1..]
            .iter()
            .copied()
            .collect::<alloc::string::String>();
        assert_eq!(shown, long_value, "long typed-data value changed bytes");
    }

    #[cfg(feature = "chain-eth")]
    #[test]
    fn known_selector_and_shape_mismatch_preserve_function_names() {
        use crate::chain::eth::calldata::DecodedCalldata as D;

        let mut known = ReviewView::new();
        push_decoded_calldata(
            &mut known,
            &D::KnownSelector {
                name: "nFtTransfer",
                selector: [0xde, 0xad, 0xbe, 0xef],
            },
        )
        .expect("known selector renders");
        let known = joined(&known);
        assert!(known.starts_with("nFtTransfer\n"), "{known}");
        assert!(known.contains("ARGS NOT DECODED"), "{known}");
        assert!(known.contains("SELECTOR 0Xdeadbeef"), "{known}");

        let mut mismatch = ReviewView::new();
        push_decoded_calldata(
            &mut mismatch,
            &D::ShapeMismatch {
                name: "transferFrom",
                selector: [0x01, 0x02, 0x03, 0x04],
            },
        )
        .expect("shape mismatch renders");
        let mismatch = joined(&mismatch);
        assert!(mismatch.starts_with("transferFrom\n"), "{mismatch}");
        assert!(mismatch.contains("SHAPE DOES NOT MATCH"), "{mismatch}");
    }

    #[cfg(feature = "chain-xmr")]
    #[test]
    fn xmr_prefix_is_uppercase_but_the_address_is_byte_exact() {
        const ADDRESS: &str = "59XTb28LSyCW8V1vMQZcfLFNuVUTTm8rp23NRiULyUbdQ8eWa4kNygGdCMjuTF8yHW7kySrSq7qbQLfkaPAycvEBDdVAWtX";
        let facts = XmrReviewFacts {
            tx_count: 1,
            txs: [XmrTxReviewFacts::default(); XMR_REVIEW_TXES_MAX],
            in_count: 1,
            in_total: 1_000_000,
            out_count: 1,
            send_total: 1_000_000,
            change: 0,
            fee: Some(0),
            payment_id: None,
            dests: [crate::chain::xmr::review_facts::XmrDestFact {
                amount: 1_000_000,
                text_len: ADDRESS.len() as u16,
                is_subaddress: false,
            }; crate::chain::xmr::review_facts::XMR_REVIEW_DESTS_MAX],
            dests_listed: 1,
        };
        let view = build_xmr(&facts, ADDRESS.as_bytes()).expect("XMR page renders");
        let expected = format!("TO: {ADDRESS}");
        assert!(
            view.lines().iter().any(|line| line.as_str() == expected),
            "{}",
            joined(&view)
        );
    }

    #[cfg(feature = "chain-xmr")]
    #[test]
    fn xmr_payment_id_fact_renders_exact_encrypted8_without_panic() {
        let bytes = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let facts = XmrReviewFacts {
            payment_id: Some(crate::chain::xmr::review_facts::XmrPaymentIdFact { bytes }),
            ..XmrReviewFacts::default()
        };
        for style in [ReviewStyle::Legacy, ReviewStyle::Unified] {
            let view = build_xmr_with_style(&facts, &[], style)
                .expect("an encrypted 8-byte payment-id fact renders without panic");
            let rows = view
                .lines()
                .iter()
                .filter(|line| line.as_str().starts_with("PID "))
                .map(|line| line.as_str())
                .collect::<alloc::vec::Vec<_>>();
            assert_eq!(rows, ["PID 0123456789ABCDEF"]);
        }
    }
}
