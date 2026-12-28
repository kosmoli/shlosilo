//! The flow: one session, request by request (design 2026-11-30 §3.1).
//!
//! ```text
//! loop {
//!     carrier.next_request()            -> (type name, payload)
//!       type name -> heapless::String<64>, payload -> ws.request[..n]   (borrow ends)
//!     forms type_table                  -> Exchange | Sign | Unsupported
//!       Exchange: carve pairing ws from ws.sign_ws, profile/workspace validate, dedupe
//!                 -> carrier.fill_entropy -> forms pairing leg over
//!                 (payload, ws.pairing_ki)   -> carrier.emit(reply)  -> continue
//!       Sign:     forms review::build_request_with_style (review_arena / recs / typed / sign_ws)
//!                 -> lines + break mask
//!                 forms review::page_count/span                        -> this page's rows
//!                 carrier.draw(page) / carrier.action()
//!                   Confirm on last page -> forms review_and_classify
//!                              -> carrier.fill_entropy (if Once)
//!                              -> PreparedAttempt::prepare -> sign_prepared
//!                              -> carrier.sign_finished -> carrier.emit(out piece) -> return
//!                   refusal -> forms failure_text words          -> carrier.draw(fixed page)
//!       Unsupported: forms' fixed words                                -> return Err
//! }
//! ```
//!
//! Nothing in this file decides *what* a request is, *what* the operator must be shown,
//! *when* a page ends, or *which* key images a wallet keeps. Those are forms' answers
//! (`business::review`, `review::page_count`/`page_span`, `failure_text`, `type_table`,
//! `business::xmr_pairing`). The only thing this layer owns is the order — and the one
//! piece of state that order needs to carry between requests, the pairing leg's key-image
//! records (design 2026-11-30 §2 I2).
//!
//! Nothing in this file allocates either: the request is staged into the caller's
//! [`Workspaces`], and every buffer forms needs is one of those spans. That is what makes
//! a bare-metal carrier able to run this flow (design §10 gap 5).
//!
//! Red line 1 reminder (design §3): this flow *initiates* review; it does not *guarantee*
//! that a review happened, because nothing in a replaceable shell can. See the crate
//! docs and the slice report for where that guarantee actually lives today.

use core::ffi::CStr;

use shlosilo::business::review::{self, ReviewStyle};
use shlosilo::business::sign::{
    carve_sign_ws, review_and_classify, sign_prepared, SignInput, SigningRequestContext,
    WalletKiRecord,
};
use shlosilo::business::xmr_pairing::{
    carve_pairing_ws, pairing_ws_len, process_output_export_with_entropy_keys, PairingEntropyError,
};
use shlosilo::canonical::TailView;
use shlosilo::curve_primitive::ed25519::scalar_to_bytes;
use shlosilo::derivation::monero_reduce_scalar::{derive as derive_monero, MoneroPath};
use shlosilo::encoding::sha256;
use shlosilo::error::{ErrorContext, ShlosiloError, ShlosiloErrorCode, ShlosiloErrorKind};
use shlosilo::failure_text;
use shlosilo::network::Network;
use shlosilo::profile::{self, profile_current};
use shlosilo::rng::identity::{registry, AttemptId, ReviewDigest, SessionIdentity};
use shlosilo::rng::request::{EntropyRequirement, PreparedAttempt, RequestEntropy};
use shlosilo::types::key_session::KeySession;
use shlosilo::types::SecretBytes;
use shlosilo::ur::type_table;
use shlosilo::ur::ur_encode::UrTypeTag;

use crate::error::ShellError;
use crate::surface::{Action, Carrier, OutPiece, Page, Request};
use crate::workspace::Workspaces;

/// Title for the independent blind-calldata confirmation page.
///
/// LuckyFox's explicit title slot is ten columns; the longer explanation belongs
/// in the body where it wraps at the normal 1x geometry.
pub const CALLDATA_CONFIRM_TITLE: &str = "CONFIRM";
/// Body label that names the authorization being confirmed.
pub const CALLDATA_CONFIRM_LABEL: &str = "CONFIRM CALLDATA";

/// How many exchange requests one session remembers having answered.
///
/// A wallet sends one exchange leg per pairing, and a session signs at most once, so this is a
/// guard against the camera re-reading the same QR rather than a history: eight distinct
/// exchange requests in one session is already more than any wallet flow produces.
const ANSWERED_MAX: usize = 8;

/// Fixed capacity of the staged UR type name.
///
/// forms' own frame parser caps a type name at `heapless::String<32>`
/// (`ur_multipart::UrMultipartDecoder::type_name`), so 64 is headroom for any name a
/// carrier can legitimately hand over — not a protocol number. A longer name is refused
/// with a capacity failure rather than truncated: a truncated type name would be a
/// *different* name, and the type table would answer for the wrong request.
pub const TYPE_NAME_MAX: usize = 64;

/// The XMR wire-tail shape selected for one shell run.
///
/// This is a neutral shell selector: carriers choose a view, while forms owns the
/// profile-to-canonical translation. BTC and ETH ignore it, and pairing legs remain
/// Cake-shaped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WireView {
    /// wallet2's full positional key-image array and wallet-owned tx key images.
    #[default]
    Indexed,
    /// Keystone's empty positional array plus all new-output and retained key images.
    Keyed,
}

impl WireView {
    /// Resolve the selected view through forms' protocol-profile table.
    ///
    /// `Keyed` returns [`ShlosiloErrorKind::FeatureNotImplemented`] when forms was built
    /// without the `profile-keystone` feature.
    pub fn tail_view(self) -> Result<TailView, ShlosiloError> {
        profile::tail_view(match self {
            Self::Indexed => profile::ProfileId::CakeCupcake,
            Self::Keyed => profile::ProfileId::Keystone,
        })
    }
}

/// Borrowed key material for one shell run.
pub enum ShellKeys<'a> {
    /// A caller-lent BIP-39 seed.
    Seed(&'a [u8; 64]),
    /// A live key session owned by the caller.
    Session(&'a KeySession),
}

impl<'a> ShellKeys<'a> {
    /// Borrow the seed bytes from the selected source without copying them.
    pub fn seed(&self) -> &'a [u8; 64] {
        match self {
            Self::Seed(seed) => seed,
            Self::Session(session) => session.seed().expose(),
        }
    }

    /// Refuse a bound session whose protocol profile contradicts the selected
    /// XMR wire shape. Seed keys and unbound sessions accept either view.
    ///
    /// Mirrors the forms C-ABI invariant: a profile declared at pairing time
    /// must not be contradicted by a later pairing or signing leg.
    pub fn validate_tail_view(&self, tail: TailView) -> Result<(), ShlosiloError> {
        let Self::Session(session) = self else {
            return Ok(());
        };
        if let Some(bound) = profile_current(session) {
            if profile::tail_view(bound)? != tail {
                return Err(ShlosiloError::new(ShlosiloErrorKind::BufferKindMismatch));
            }
        }
        Ok(())
    }

    /// Pairing remains Cake-shaped regardless of the selected signing view.
    pub fn validate_cake_profile(&self) -> Result<(), ShlosiloError> {
        self.validate_tail_view(TailView::CAKE)
    }
}

/// Carrier-owned physical layout for Unified review pagination.
///
/// `body_rows` is the number of wrapped 1x rows available after the repeated 2x
/// title. `row_cost` must return the same row count as the carrier's renderer and
/// must not allocate; forms uses it to keep semantic glue while packing pages.
#[derive(Clone, Copy, Debug)]
pub struct ReviewLayout {
    /// Wrapped body rows that fit on one page after the title.
    pub body_rows: usize,
    /// No-allocation physical row cost for one semantic review line.
    pub row_cost: fn(&str) -> usize,
}

/// What the flow needs that no carrier seam provides yet.
///
/// Key material, the wallet's network and the screen's row count are not carrier
/// calls. Until dedicated seams exist, the caller of [`run_once`] lends them here.
/// Entropy is deliberately absent: [`Carrier::fill_entropy`] supplies it only
/// after a randomized leg has been reviewed and classified.
pub struct ShellConfig<'a> {
    /// Key source for this run, borrowed. The seed-backed flow reads it through
    /// [`ShellKeys::seed`]; a live session is passed to forms as
    /// `SignInput::Session` so key borrowing and entropy lifetime stay on the same path.
    ///
    /// The pairing leg derives the wallet's Monero spend/view keys from these same bytes
    /// (forms' own derivation, `business::sign`'s path), so a pairing reply and a signature
    /// in one session always belong to one wallet.
    pub keys: ShellKeys<'a>,
    /// XMR wire-tail shape for this run. The default preserves wallet2's indexed view;
    /// BTC and ETH ignore the selector, and pairing legs always remain Cake-shaped.
    pub wire_view: WireView,
    /// Wallet network, used by the review renderer when the request cannot tell its own
    /// network (forms prefers the request's derivation when present).
    pub network: Network,
    /// Review presentation selected by the carrier. Legacy preserves the existing rows;
    /// Unified selects the summary-first presentation where implemented; other chains keep Legacy rendering until their tasks land.
    pub review_style: ReviewStyle,
    /// Wallet master fingerprint, for change-output marking in the review lines.
    pub master_fingerprint: Option<[u8; 4]>,
    /// Does the transport re-show whatever it is pointed at?
    ///
    /// A camera does: the wallet's exchange QR stays in view while its reply is on the glass, so
    /// the same request arrives again the moment the scan resumes — and answering it again puts
    /// the same reply up a second time, each copy needing its own key press (measured on the
    /// board: one pairing QR, three identical `xmr-keyimage` emits). A recorded file does not:
    /// the same message twice in the file is two messages the recorder captured, and both run.
    /// So the flag is the transport's answer, and the shell keeps the rule it is told.
    pub dedupe_exchange: bool,
    /// How many review rows the carrier's screen holds on one page.
    ///
    /// The layout half of pagination: forms decides where a *semantic* break may fall
    /// (`Line::no_break_before` / `break_mask`), the platform reports how many rows fit.
    /// This is the platform's number, so it enters here; it is not the shell's to guess
    /// and it is not a forms constant (a device screen and a terminal differ).
    pub rows_per_page: usize,
    /// Physical Unified-review layout supplied by the carrier.
    ///
    /// Legacy review ignores this and keeps `rows_per_page` semantic-line spans.
    /// Unified requires it so wrapped rows, rather than semantic line count, decide
    /// page boundaries; a missing layout is rejected before request staging.
    pub review_layout: Option<ReviewLayout>,
    /// Per-product-session identity bound into every reviewed attempt.
    ///
    /// It is non-secret and must not be reused for a new product session. The shell
    /// never derives it from request entropy; carriers may use process/time facts.
    pub session_id: SessionIdentity,
}

/// What the type table says a request is (design 2026-11-30 §3.1, I3/I8).
///
/// Derived from forms' existing answers, never from a string this crate compares:
///
/// * [`type_table::is_sign`] — a sign request: review gate, sign, one artifact.
/// * a **reply name forms knows as a wallet-consumable artifact** on a request that is not
///   a sign request — an exchange leg (today: `xmr-output` → `xmr-keyimage`). This is the
///   pairing leg: forms' `business::xmr_pairing` turns the wallet's output export into the
///   key-image export the wallet imports, and the session continues.
/// * everything else — the existing unsupported path (forms' fixed word).
///
/// A future `type_table::kind()` would answer this in one lookup; until then it is derived
/// here from the two answers that exist, so there is still exactly one table
/// (`ur::type_table`) and this crate adds no second one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// Pairing leg: the reply name forms answers for this request.
    Exchange(&'static str),
    /// Signing leg.
    Sign,
    /// Neither: forms' own "this is not something I sign" refusal.
    Unsupported,
}

/// Classify one inbound type name through forms' table.
fn kind_of(type_name: &str) -> Kind {
    if type_table::is_sign(type_name) {
        return Kind::Sign;
    }
    let reply = type_table::reply_type(type_name);
    if type_table::reply_goes_to_qr(reply) {
        // A request this table does not sign, whose answer is a wallet-scannable artifact:
        // an exchange leg by construction (a non-artifact answer is not one).
        Kind::Exchange(reply)
    } else {
        Kind::Unsupported
    }
}

/// Extract the explicit Unified title, refusing a view with nothing to review.
fn unified_title<'a>(lines: impl IntoIterator<Item = &'a str>) -> Result<&'a str, ShellError> {
    let mut lines = lines.into_iter();
    lines.next().ok_or(ShellError::Misconfigured)
}

/// Run one **session**: requests until the carrier runs out, a signature, or a refusal.
///
/// # What a session is
///
/// A LuckyFox operator scans a wallet's exchange leg and then, in the same power-on run,
/// its signing leg; the key-image records the first leg derived are what the second leg
/// needs (design 2026-11-30 §1). So this is a loop, not one request:
///
/// * an **exchange leg** (forms' [`Kind::Exchange`]) is answered, emitted, and the session
///   **continues** — the wallet may re-scan a pairing, so it may repeat;
/// * a **signing leg** signs and **ends** the session: one session, one signature
///   (`I5`), which is also why a second sign request in the same transport is never read;
/// * **anything else** is forms' fixed refusal, which ends the run (nothing is signed,
///   nothing reached the wire).
///
/// Errors keep their old meaning: [`ShellError::NoRequest`] when the carrier had nothing to
/// hand over at all, [`ShellError::Cancelled`] when the operator cancelled a review,
/// [`ShellError::Refused`] when forms refused. `Ok(())` means the session handed at least
/// one artifact to [`Carrier::emit`] — a signed one, or an exchange reply (a pairing-only
/// session is a success at what it does, and its caller reads `Carrier::emit`'s own record
/// of what left).
///
/// # Why the request is staged
///
/// [`Carrier::next_request`] returns a value that borrows the carrier, so the carrier
/// stays mutably borrowed while it lives. The flow needs the payload again after the
/// operator confirms (page turns and the sign call happen in between), so it copies the
/// two fields into `ws` — the caller's memory, not the heap — and lets the carrier borrow
/// end before the first `draw`. The copy is bounded by [`WorkspaceSizes::request`], and a
/// payload or type name that does not fit is refused with forms' capacity words (the
/// `RequiredLength` context carries the number internally; nothing of it reaches a
/// screen).
///
/// # Where the pairing leg's workspace comes from
///
/// `ws.sign_ws` — the same span, because the two legs are strictly sequential inside a
/// session and both are dominated by the same 2 MiB CryptoNight scratchpad: the exchange
/// leg finishes (and emits) before any signing leg starts, and `carve_sign_ws` zeroes the
/// region it hands out, so nothing of the pairing workspace survives into a later carve.
/// The bytes that *must* survive — the key-image records — are written to
/// `ws.pairing_ki`, which is a span of its own for exactly that reason. If a limits profile
/// ever made the pairing workspace bigger than the sign workspace, the carve answers `None`
/// and the leg refuses with forms' capacity words (never a partial carve).
/// What one call to [`run_once_single`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SingleOutcome {
    /// A signing request was reviewed, signed and emitted.
    Signed,
    /// An exchange request was answered and emitted.
    Exchange,
    /// The transport had no request; nothing was drawn or signed.
    NoRequest,
}

/// Cross-call digest history for the one-request entry point.
///
/// Kept by the caller beside the workspaces and pairing count, never inside the carrier.
#[derive(Default)]
pub struct ExchangeHistory {
    digests: [[u8; 32]; ANSWERED_MAX],
    len: usize,
}

impl ExchangeHistory {
    fn contains(&self, digest: &[u8; 32]) -> bool {
        self.digests[..self.len].contains(digest)
    }

    fn record(&mut self, digest: [u8; 32]) {
        if self.len < ANSWERED_MAX && !self.contains(&digest) {
            self.digests[self.len] = digest;
            self.len += 1;
        }
    }

    /// Whether any exchange request has been recorded.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Erase every digest and forget all recorded requests.
    pub fn clear(&mut self) {
        self.digests.fill([0; 32]);
        self.len = 0;
    }
}

#[cfg(all(test, feature = "std"))]
std::thread_local! {
    /// Test-only observation of the exact digest handed to forms by `run_loop`.
    static OBSERVED_REVIEW_DIGEST: core::cell::RefCell<Option<ReviewDigest>> =
        const { core::cell::RefCell::new(None) };
}

#[cfg(all(test, feature = "std"))]
fn observe_review_digest(digest: ReviewDigest) {
    OBSERVED_REVIEW_DIGEST.with(|slot| *slot.borrow_mut() = Some(digest));
}

#[cfg(all(test, feature = "std"))]
fn observed_review_digest() -> Option<ReviewDigest> {
    OBSERVED_REVIEW_DIGEST.with(|slot| *slot.borrow())
}

/// Run one request, retaining pairing key images through the caller's count.
///
/// Unlike [`run_once`], this never asks for a second request. The caller owns the session;
/// the carrier's [`Carrier::sign_finished`] hook lets that caller defer dropping it until
/// after signing, then drop its [`KeySession`] before [`Carrier::emit`] shows the signed
/// transaction. An exchange returns [`SingleOutcome::Exchange`] so the caller can scan again
/// with the same `ki_count` and `Workspaces`.
///
/// This entry point performs no cross-call exchange deduplication; use
/// [`run_once_single_with_history`] when the transport repeats symbols.
pub fn run_once_single<C: Carrier>(
    carrier: &mut C,
    config: &ShellConfig<'_>,
    ws: &mut Workspaces<'_>,
    ki_count: &mut usize,
) -> Result<SingleOutcome, ShellError> {
    run_once_single_with_history(carrier, config, ws, ki_count, None)
}

/// [`run_once_single`] with caller-owned exchange deduplication across calls.
pub fn run_once_single_with_history<C: Carrier>(
    carrier: &mut C,
    config: &ShellConfig<'_>,
    ws: &mut Workspaces<'_>,
    ki_count: &mut usize,
    mut history: Option<&mut ExchangeHistory>,
) -> Result<SingleOutcome, ShellError> {
    let history = history.take();
    run_loop(carrier, config, ws, ki_count, history, true)
}

pub fn run_once<C: Carrier>(
    carrier: &mut C,
    config: &ShellConfig<'_>,
    ws: &mut Workspaces<'_>,
) -> Result<(), ShellError> {
    let mut ki_count = 0usize;
    let mut history = ExchangeHistory::default();
    match run_loop(
        carrier,
        config,
        ws,
        &mut ki_count,
        Some(&mut history),
        false,
    ) {
        Ok(SingleOutcome::NoRequest) => Err(ShellError::NoRequest),
        Ok(_) => Ok(()),
        Err(error) => Err(error),
    }
}

fn run_loop<C: Carrier>(
    carrier: &mut C,
    config: &ShellConfig<'_>,
    ws: &mut Workspaces<'_>,
    ki_count: &mut usize,
    mut history: Option<&mut ExchangeHistory>,
    stop_after_request: bool,
) -> Result<SingleOutcome, ShellError> {
    // A page with zero rows would let `Confirm` authorise a request the operator never
    // saw, so this is refused rather than clamped.
    if config.rows_per_page == 0 {
        return Err(ShellError::Misconfigured);
    }
    // Unified's repeated-title layout is valid only for LuckyFox's six-row product
    // pagination and an explicit carrier row-cost layout; reject other carriers before
    // staging, review, draw or sign.
    if config.review_style == ReviewStyle::Unified
        && (config.rows_per_page != 6 || config.review_layout.is_none())
    {
        return Err(ShellError::Misconfigured);
    }

    // Field-precise borrows: the payload only needs `ws.request`, so the review pools, the
    // sign workspace, the artifact buffer and the retention pool stay free for the
    // mutating calls below.
    let Workspaces {
        request,
        review_arena,
        review_recs,
        review_typed,
        sign_ws,
        out,
        pairing_ki,
    } = ws;

    let mut emitted = false;

    loop {
        // ── 1. one request, staged into caller memory ────────────────────────────
        let mut type_name: heapless::String<TYPE_NAME_MAX> = heapless::String::new();
        let mut payload_len = 0usize;
        // The `Some(...)` arm ends the carrier borrow before the next statement: `staged`
        // holds a `Result<(), ShlosiloError>`, no reference into the carrier.
        let staged = match carrier.next_request() {
            // `None` is the operator cancelling at the scan page, or a transport with
            // nothing left: the session is over, and what it did is what it emitted.
            None => {
                if emitted {
                    return Ok(SingleOutcome::Exchange);
                }
                return Ok(SingleOutcome::NoRequest);
            }
            Some(req) => stage_request(req, &mut type_name, &mut request[..], &mut payload_len),
        };
        if let Err(e) = staged {
            return Err(refuse(carrier, e));
        }
        let payload: &[u8] = &request[..payload_len];

        // ── 2. what it is: forms decides (I3/I8) ─────────────────────────────────
        match kind_of(type_name.as_str()) {
            // ── 2a. exchange leg: forms' pairing, then the session continues ─────
            Kind::Exchange(reply) => {
                // Already answered in this session? Then this is the camera looking at the same
                // QR again, not a new request: go back to scanning without putting the reply (and
                // the key press it needs) on the glass a second time.
                // SHA-256 over the staged payload; the hash cannot fail on a byte slice, and a
                // session that could not tell two requests apart would answer twice rather than
                // not at all — so an error here means "no dedupe", not "refuse".
                let digest = sha256::hash(payload).ok();
                if config.dedupe_exchange {
                    if let Some(digest) = digest {
                        if history.as_deref().is_some_and(|h| h.contains(&digest)) {
                            if stop_after_request {
                                return Ok(SingleOutcome::NoRequest);
                            }
                            continue;
                        }
                    }
                }
                let written = pairing_leg(
                    carrier,
                    config,
                    payload,
                    sign_ws,
                    out,
                    pairing_ki,
                    &mut *ki_count,
                )?;
                carrier.emit(&OutPiece {
                    type_name: reply,
                    bytes: &out[..written],
                });
                emitted = true;
                if let Some(digest) = digest {
                    if let Some(history) = history.as_deref_mut() {
                        history.record(digest);
                    }
                }
                if stop_after_request {
                    return Ok(SingleOutcome::Exchange);
                }
                continue;
            }
            Kind::Sign => {}
            // Not something this table signs, and not an artifact-bearing exchange leg
            // either: forms' own word for "this is not something I sign", which ends the
            // run (the shell invents no policy about it, and nothing reached the wire).
            Kind::Unsupported => {
                return Err(refuse(
                    carrier,
                    ShlosiloError::new(ShlosiloErrorKind::ChainKindUnsupported),
                ))
            }
        }

        // ── 3. what the operator must see: forms decides ─────────────────────────
        //
        // Whether the operator sees a page at all is forms' answer, not this layer's: a
        // type the table does not gate goes straight to signing — the same thing the device
        // that ships today does. Inventing a page here, or inventing a refusal, would both
        // be a policy this layer has no business making.
        let tag = UrTypeTag::from_name(type_name.as_str());
        let mut tail = TailView::CAKE;
        let mut review_digest = None;
        // Two gates, one question: does this request get a page? A keyless page (PSBT, ETH)
        // is the table's `review_gated`; an XMR page needs the wallet's view key, which forms
        // obtains from the live session or seed, so it is reviewed here — while a carrier
        // without a key is not asked to render something it cannot (`review_needs_key` is that
        // distinction).
        if type_table::review_gated(type_name.as_str())
            || type_table::review_needs_key(type_name.as_str())
        {
            // Only XMR uses the selected wire view. Resolve and validate it before forms
            // parses the txset or draws review; BTC/ETH keep TailView::CAKE.
            if review::needs_view_key(tag) {
                tail = match config.wire_view.tail_view() {
                    Ok(tail) => tail,
                    Err(e) => return Err(refuse(carrier, e)),
                };
                if let Err(e) = config.keys.validate_tail_view(tail) {
                    return Err(refuse(carrier, e));
                }
            }
            let keys = match &config.keys {
                ShellKeys::Seed(seed) => review::ReviewKeys::Seed(seed),
                ShellKeys::Session(session) => review::ReviewKeys::Session(session),
            };
            // Forms owns key selection and all four scratch spans. The sign workspace is
            // reused for XMR review exactly as before; `carve_sign_ws` zeroes it before signing.
            let view = match review::build_request_with_style(
                keys,
                tag,
                payload,
                config.network,
                config.review_style,
                config.master_fingerprint,
                review::ReviewWorkspace {
                    arena: review_arena,
                    recs: review_recs,
                    typed_data: review_typed,
                    sign_ws,
                },
            ) {
                Ok(view) => view,
                Err(e) => return Err(refuse(carrier, e)),
            };

            review_digest = Some(review::review_digest(&view));

            // ── 3a. page through the review (forms owns both halves of the geometry) ──
            let break_mask = view.break_mask();
            let mut rows: [&str; review::REVIEW_LINES_MAX] = [""; review::REVIEW_LINES_MAX];
            let (title, count, page_mask, pages, layout) =
                if config.review_style == ReviewStyle::Unified {
                    let layout = config
                        .review_layout
                        .expect("Unified layout validated before request staging");
                    let title = unified_title(view.lines().iter().map(|line| line.as_str()))?;
                    let body = view.lines().get(1..).unwrap_or(&[]);
                    let mut count = 0usize;
                    for (slot, line) in rows.iter_mut().zip(body.iter()) {
                        *slot = line.as_str();
                        count += 1;
                    }
                    let body = &rows[..count];
                    let page_mask = break_mask >> 1;
                    let pages = review::page_count_with_cost(
                        body,
                        page_mask,
                        layout.body_rows,
                        layout.row_cost,
                    );
                    (Some(title), count, page_mask, pages, Some(layout))
                } else {
                    let count = view.lines().len();
                    for (slot, line) in rows.iter_mut().zip(view.lines().iter()) {
                        *slot = line.as_str();
                    }
                    let pages = review::page_count(count, break_mask, config.rows_per_page);
                    (None, count, break_mask, pages, None)
                };
            let mut page = 0usize;
            loop {
                let (start, len) = if let Some(layout) = layout {
                    review::page_span_with_cost(
                        &rows[..count],
                        page_mask,
                        layout.body_rows,
                        layout.row_cost,
                        page,
                    )
                } else {
                    review::page_span(count, page_mask, config.rows_per_page, page)
                };
                let mut shown = 0usize;
                if let Some(span) = rows.get(start..start + len) {
                    shown = span.len();
                }
                carrier.draw_checked(&Page {
                    title,
                    lines: &rows[start..start + shown],
                    page: page + 1,
                    pages,
                    status: None,
                })?;
                match carrier.action() {
                    Action::Next => {
                        if page + 1 < pages {
                            page += 1;
                        }
                    }
                    Action::Prev => {
                        page = page.saturating_sub(1);
                    }
                    Action::Cancel => return Err(ShellError::Cancelled),
                    Action::Confirm => {
                        if page + 1 == pages {
                            break;
                        }
                    }
                }
            }

            if let Some(digest_line) = view.calldata_confirmation_line() {
                let lines = [CALLDATA_CONFIRM_LABEL, digest_line];
                loop {
                    carrier.draw_checked(&Page {
                        title: Some(CALLDATA_CONFIRM_TITLE),
                        lines: &lines,
                        page: 1,
                        pages: 1,
                        status: None,
                    })?;
                    match carrier.action() {
                        Action::Confirm => break,
                        Action::Cancel => return Err(ShellError::Cancelled),
                        Action::Next | Action::Prev => {}
                    }
                }
            }
        }

        // ── 4. sign, out of caller memory ────────────────────────────────────────
        //
        // The workspace covers exactly `SignWsLayout::compute().total`, so a failed carve
        // means the layout and the caller's span disagree — report it as the capacity failure
        // forms' word table already has for "REQUEST TOO LARGE" rather than panicking.
        let Some(mut sign_ws) = carve_sign_ws(sign_ws) else {
            return Err(refuse(
                carrier,
                ShlosiloError::with_context(
                    ShlosiloErrorKind::BufferTooSmall,
                    ErrorContext::RequiredLength(
                        shlosilo::business::sign::SignWsLayout::compute().total,
                    ),
                ),
            ));
        };
        // Forms owns identity construction and algorithm classification. The digest is
        // the exact view built above; a non-review-gated request commits to no lines.
        let review_digest = review_digest
            .unwrap_or_else(|| ReviewDigest::from_canonical_segments(core::iter::empty()));
        #[cfg(all(test, feature = "std"))]
        observe_review_digest(review_digest);
        let key_source_id = match config.keys {
            ShellKeys::Seed(_) => registry::KEY_SOURCE_SEED,
            ShellKeys::Session(_) => registry::KEY_SOURCE_SESSION,
        };
        let sign_input = match config.keys {
            ShellKeys::Seed(seed) => SignInput::Seed { seed },
            ShellKeys::Session(session) => SignInput::Session(session),
        };
        let (reviewed, requirement) = match review_and_classify(
            payload,
            SigningRequestContext {
                type_tag: tag,
                type_tag_bytes: type_name.as_bytes(),
                network: config.network,
                tail,
                key_source_id,
                account_id: None,
            },
            sign_input,
            review_digest,
            config.session_id,
            0,
            out.len(),
            Some(&mut *review_arena),
            Some(&mut *review_recs),
        ) {
            Ok(classified) => classified,
            Err(e) => return Err(refuse(carrier, e)),
        };

        // Acquire only after final confirmation and forms' classification. The raw
        // bytes immediately enter a zeroizing owner, then a one-shot capability bound
        // to this exact reviewed attempt. Failure drops the review without signing.
        let entropy = match requirement {
            EntropyRequirement::None => None,
            EntropyRequirement::Once => {
                let mut root = carrier
                    .fill_entropy()
                    .ok_or(ShellError::EntropyUnavailable)?;
                let root = SecretBytes::take(&mut root);
                Some(RequestEntropy::from_platform(
                    *root.expose(),
                    reviewed.attempt_id(),
                ))
            }
        };
        let attempt = match PreparedAttempt::prepare(reviewed, requirement, entropy) {
            Ok(attempt) => attempt,
            Err(_) => {
                return Err(refuse(
                    carrier,
                    ShlosiloError::new(ShlosiloErrorKind::InvariantViolation),
                ))
            }
        };
        let signed = sign_prepared(
            attempt,
            &pairing_ki[..*ki_count],
            Some(&mut sign_ws),
            None,
            out,
        );
        // Teardown is unconditional once signing was attempted, including a refusal. The
        // caller may drop its key session before either an error page or the artifact appears.
        carrier.sign_finished();
        let signed_len = match signed {
            Ok(n) => n,
            Err(e) => return Err(refuse(carrier, e)),
        };

        // ── 5. hand it over (framing belongs to the carrier) ─────────────────────
        let reply = type_table::reply_type(type_name.as_str());
        carrier.emit(&OutPiece {
            type_name: reply,
            bytes: &out[..signed_len],
        });
        // One session, one signature (I5): a second signing request in the same transport
        // is never read.
        return Ok(SingleOutcome::Signed);
    }
}

/// Answer one exchange leg: forms' pairing chain over this run's key material.
///
/// Returns the number of bytes written to `out` (the reply container, encoded by the
/// carrier under the reply name forms gave). The key-image records land in `pairing_ki`,
/// and `ki_count` is **reset** to exactly what this export produced.
///
/// # Why the count is reset and not merged
///
/// A retained record is positional (`transfer_idx` = the wallet's transfer index) and is
/// answered from one wallet export at a time: record `i` is the true key image of transfer
/// `offset + i`. Merging two exports would be a store policy — forms has one
/// (`business::ki_store`, the C side's `shlosilo_ki_store_merge_ffi`), and what a merged
/// pool means when two exports overlap or a wallet rescans after sending is a product
/// decision (pool #55), not something this layer may invent. So the session keeps the
/// **last** pairing reply's records, which is exactly the export the wallet is holding.
fn pairing_leg<C: Carrier>(
    carrier: &mut C,
    config: &ShellConfig<'_>,
    payload: &[u8],
    sign_ws: &mut [u8],
    out: &mut [u8],
    pairing_ki: &mut [WalletKiRecord],
    ki_count: &mut usize,
) -> Result<usize, ShellError> {
    // Pairing produces Cake's key-image shape too; reject a contradictory
    // session-declared dialect before carving, deriving keys or parsing.
    if let Err(e) = config.keys.validate_cake_profile() {
        return Err(refuse_pairing(carrier, e));
    }
    // Workspace first (the same order forms' FFI entry uses): a span too small is a
    // capacity answer with forms' words, never a partial carve.
    let Some(mut pairing_ws) = carve_pairing_ws(sign_ws) else {
        return Err(refuse_pairing(
            carrier,
            ShlosiloError::with_context(
                ShlosiloErrorKind::BufferTooSmall,
                ErrorContext::RequiredLength(pairing_ws_len()),
            ),
        ));
    };
    // The wallet's Monero keys for this reply: forms' own derivation from the run's seed
    // (`business::sign` derives the signing legs' keys from the same bytes and the same
    // path). Secret bytes are owned by forms' `SecretBytes` so every return path — including
    // the refusals below — zeroizes them.
    let keys = match monero_keys(config.keys.seed()) {
        Ok(keys) => keys,
        Err(e) => return Err(refuse_pairing(carrier, e)),
    };
    // The pairing convention fixes nonce zero for this product session. Bind the
    // one-shot capability to the canonical payload/session attempt before forms
    // validates it; duplicate exchanges returned before this function.
    let attempt_id = AttemptId::derive_pairing(payload, config.session_id, 0);
    let mut root = carrier
        .fill_entropy()
        .ok_or(ShellError::EntropyUnavailable)?;
    let root = SecretBytes::take(&mut root);
    let entropy = RequestEntropy::from_platform(*root.expose(), attempt_id);
    // Only the request-bound capability crosses into forms; the platform root
    // owner has no later consumer. Forms parses the payload after acquisition.
    drop(root);
    let outcome = match process_output_export_with_entropy_keys(
        keys.view.expose(),
        keys.spend.expose(),
        payload,
        config.session_id,
        0,
        attempt_id,
        entropy,
        &mut pairing_ws,
        out,
        pairing_ki,
        ki_count,
        None,
    ) {
        Ok(outcome) => outcome,
        Err(PairingEntropyError::Business(e)) => return Err(refuse_pairing(carrier, e)),
        Err(PairingEntropyError::AttemptMismatch { .. }) => {
            return Err(refuse_pairing(
                carrier,
                ShlosiloError::new(ShlosiloErrorKind::InvariantViolation),
            ))
        }
    };
    Ok(outcome.written)
}

/// The wallet's Monero spend/view secret keys, derived from the run's seed.
///
/// Same derivation as forms' signing leg (`business::sign`: `MoneroPath::mainnet(0)` over
/// the 64-byte BIP-39 seed), so a pairing reply and a signature in one session belong to
/// one wallet. forms exposes the pairing chain with the keys as arguments (its
/// session-bound face takes a `KeySession`, which can only be built from 12/24-word
/// mnemonic *entropy* — not from the seed a carrier lends this crate), so the derivation
/// happens here, in forms' public API, and never in a carrier.
///
/// [`ShellKeys`] selects where this seed comes from; the derivation remains shared by
/// both variants.
fn monero_keys(seed: &[u8; 64]) -> Result<MoneroKeys, ShlosiloError> {
    let keypair = derive_monero(seed, &MoneroPath::mainnet(0))?;
    let mut spend = scalar_to_bytes(keypair.spend_priv());
    let mut view = scalar_to_bytes(keypair.view_priv());
    Ok(MoneroKeys {
        spend: SecretBytes::take(&mut spend),
        view: SecretBytes::take(&mut view),
    })
}

/// The pairing leg's two secret keys, owned by forms' zeroizing wrapper.
struct MoneroKeys {
    /// Monero spend key.
    spend: SecretBytes<32>,
    /// Monero view key.
    view: SecretBytes<32>,
}

/// Copy the carrier's request into caller memory.
///
/// Both fields are bounded and both failures are capacity failures (forms' `BufferTooSmall`
/// class, with the required length carried in the context): the type name goes into a
/// `heapless::String` and the payload into `dest`. Splitting this out keeps the borrow of
/// the carrier confined to one expression — see [`run_once`].
fn stage_request(
    request: Request<'_>,
    type_name: &mut heapless::String<TYPE_NAME_MAX>,
    dest: &mut [u8],
    payload_len: &mut usize,
) -> Result<(), ShlosiloError> {
    if type_name.push_str(request.type_name).is_err() {
        return Err(capacity_failure(request.type_name.len()));
    }
    let n = request.payload.len();
    if n > dest.len() {
        return Err(capacity_failure(n));
    }
    dest[..n].copy_from_slice(request.payload);
    *payload_len = n;
    Ok(())
}

/// "This does not fit, and here is how much it needed."
///
/// The number stays in the error's context; the operator only ever sees forms' fixed
/// words for the capacity class (split-code red line).
fn capacity_failure(required: usize) -> ShlosiloError {
    ShlosiloError::with_context(
        ShlosiloErrorKind::BufferTooSmall,
        ErrorContext::RequiredLength(required),
    )
}

const SIGN_FAILURE_FALLBACK: &str = "SIGN FAILED";

/// Show forms' fixed words for a refusal, then report it.
///
/// This is the whole failure path on purpose: one class phrase from forms' table, never
/// the code, never the request text, never a payload byte (split-code red line, see
/// `shlosilo::failure_text`). Returning [`ShellError::Refused`] afterwards keeps the
/// "nothing was signed" fact explicit without re-introducing a code.
fn refuse<C: Carrier>(carrier: &mut C, error: ShlosiloError) -> ShellError {
    let code = ShlosiloErrorCode::from_shlosilo_error(error);
    refuse_with_text(carrier, error, failure_text::sign_failure_text(code))
}

/// Pairing has its own failure page: a seed mismatch is an input mismatch, not
/// a device signing fault. Other pairing failures keep the existing sign-page
/// vocabulary until they receive an equally specific class.
fn refuse_pairing<C: Carrier>(carrier: &mut C, error: ShlosiloError) -> ShellError {
    let code = ShlosiloErrorCode::from_shlosilo_error(error);
    if code == ShlosiloErrorCode::SeedMismatch as i32 {
        refuse_with_text(carrier, error, failure_text::pairing_seed_mismatch_text())
    } else {
        refuse(carrier, error)
    }
}

/// Report the exact refusal kind on the operator/dev channel, never on the glass.
///
/// The screen deliberately carries only forms' fixed class words (split-code red line); the
/// kind and context stay here so a real-device refusal is actionable without putting a code
/// or request-derived text on screen.
///
/// Device face: a bare-metal carrier has no stderr to write to, and `eprintln!` is a `std`
/// macro that does not even resolve in a `no_std` crate — an ungated call here broke the
/// device build (201869a) with every host gate green. The dev channel is a host convenience;
/// a carrier that wants one supplies its own through its own seam.
#[cfg(feature = "std")]
fn report_refusal(error: ShlosiloError) {
    let code = ShlosiloErrorCode::from_shlosilo_error(error);
    eprintln!("sign: refused error={error} code={code}");
}

/// Device face: nothing to report to, by construction — there is no channel in this layer.
#[cfg(not(feature = "std"))]
fn report_refusal(_error: ShlosiloError) {}

fn refuse_with_text<C: Carrier>(
    carrier: &mut C,
    error: ShlosiloError,
    text: &'static CStr,
) -> ShellError {
    report_refusal(error);
    let text = text
        .to_str()
        // A fixed CStr from forms is always UTF-8; the fallback keeps the fail-closed
        // property if that ever stops being true (never show raw bytes on a screen).
        .unwrap_or(SIGN_FAILURE_FALLBACK);
    let mut rows: [&str; 3] = ["", "", ""];
    let used = text.lines().count().min(rows.len());
    for (slot, line) in rows.iter_mut().zip(text.lines()) {
        *slot = line;
    }
    carrier.draw(&Page {
        title: None,
        lines: &rows[..used],
        page: 1,
        pages: 1,
        status: None,
    });
    ShellError::Refused
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_failure_fallback_is_exact_uppercase() {
        assert_eq!(SIGN_FAILURE_FALLBACK, "SIGN FAILED");
    }

    #[test]
    fn unified_title_rejects_an_empty_view() {
        assert_eq!(
            unified_title(core::iter::empty::<&str>()),
            Err(ShellError::Misconfigured)
        );
    }

    #[test]
    fn unified_title_extracts_the_first_line_without_changing_it() {
        assert_eq!(
            unified_title(["ETHEREUM", "CHAIN 1 ETHEREUM"]),
            Ok("ETHEREUM")
        );
    }

    #[test]
    fn clearing_exchange_history_erases_every_digest_slot() {
        let mut history = ExchangeHistory::default();
        history.record([0x11; 32]);
        history.record([0x22; 32]);
        history.clear();
        assert!(history.is_empty());
        assert_eq!(history.len, 0);
        assert_eq!(history.digests, [[0; 32]; ANSWERED_MAX]);
        history.record([0x11; 32]);
        assert_eq!(history.digests[0], [0x11; 32]);
        assert_eq!(history.len, 1);
    }

    #[cfg(all(test, feature = "std"))]
    #[test]
    fn production_flow_binds_the_exact_review_view_digest() {
        const PAYLOAD: &[u8] =
            include_bytes!("../../../tests/fixtures/core_regtest_p2sh_p2wpkh_331b.psbt");

        struct OneRequest {
            taken: bool,
            page: usize,
            pages: usize,
        }
        impl Carrier for OneRequest {
            fn next_request(&mut self) -> Option<Request<'_>> {
                if self.taken {
                    return None;
                }
                self.taken = true;
                Some(Request {
                    type_name: "crypto-psbt",
                    payload: PAYLOAD,
                })
            }
            fn draw(&mut self, page: &Page<'_>) {
                self.page = page.page;
                self.pages = page.pages;
            }
            fn action(&mut self) -> Action {
                if self.page == self.pages {
                    Action::Confirm
                } else {
                    Action::Next
                }
            }
            fn emit(&mut self, _out: &OutPiece<'_>) {}
        }

        let session = KeySession::from_entropy(
            &[
                0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2,
                0x29, 0x16,
            ],
            b"",
        )
        .expect("published fixture session");
        let config = ShellConfig {
            keys: ShellKeys::Session(&session),
            network: Network::BitcoinTestnet,
            review_style: ReviewStyle::Legacy,
            master_fingerprint: None,
            rows_per_page: 6,
            review_layout: None,
            session_id: SessionIdentity([0x15; 32]),
            dedupe_exchange: false,
            wire_view: WireView::Indexed,
        };
        let mut carrier = OneRequest {
            taken: false,
            page: 0,
            pages: 0,
        };
        let mut workspaces = Workspaces::owned();
        let mut ki_count = 0;
        OBSERVED_REVIEW_DIGEST.with(|slot| *slot.borrow_mut() = None);
        assert_eq!(
            run_once_single(
                &mut carrier,
                &config,
                &mut workspaces.borrow(),
                &mut ki_count,
            ),
            Ok(SingleOutcome::Signed)
        );

        let mut arena = vec![0u8; shlosilo::limits::PSBT_ARENA_BYTES];
        let mut recs =
            vec![shlosilo::chain::btc::psbt::KvRec::EMPTY; shlosilo::limits::PSBT_RECS_MAX];
        let mut typed = vec![0u8; shlosilo::ffi::c_abi::review_ws_len()];
        let expected_view = review::build_request_with_style(
            review::ReviewKeys::Session(&session),
            UrTypeTag::CryptoPsbt,
            PAYLOAD,
            Network::BitcoinTestnet,
            ReviewStyle::Legacy,
            None,
            review::ReviewWorkspace {
                arena: &mut arena,
                recs: &mut recs,
                typed_data: &mut typed,
                sign_ws: &mut [],
            },
        )
        .expect("independent production review view");
        let observed = observed_review_digest().expect("flow observed its review digest");
        assert_eq!(observed, review::review_digest(&expected_view));
        assert_ne!(
            observed,
            ReviewDigest::from_canonical_segments(core::iter::empty()),
            "a review-gated request must not fall back to the empty non-review digest"
        );
    }
}
