//! Inbound scanning: a stream of decoded QR payloads becomes one assembled request.
//!
//! Both transports run through [`assemble`]. The file transport ([`crate::request`]) already
//! reads one `ur:` frame per line; the camera transport hands over the raw bytes rxing decoded.
//! Bytes stay opaque through product plate classification; only the UR path converts them to
//! UTF-8 text. Keeping one assembler means the two can never disagree about which frames form a
//! message, what a duplicate is, when a set is complete, or which words a failure gets — and
//! the parity is structural rather than something a test has to keep noticing.
//!
//! # What a camera changes, and what it does not
//!
//! A camera delivers the same frame many times, in any order, interleaved with captures that
//! hold no symbol at all, and it never says "that was the last frame". So the session cannot
//! pre-validate a whole set the way a file can; it has to accumulate, and it has to survive
//! garbage:
//!
//! * a payload that is not UTF-8 UR text, or whose body does not decode, is [`Step::Ignored`] —
//!   a single bad symbol is not a broken session (the sender repeats frames; resetting a
//!   whole set because one capture was blurry is the expensive mistake);
//! * a frame the fountain decoder has already seen is [`Step::Duplicate`] and changes nothing;
//! * a valid complete single-frame request supersedes an incomplete multipart set;
//! * only a structural contradiction inside the multipart decoder rejects the set
//!   ([`Step::Rejected`]), or a session forms itself poisons (retained-byte budget).
//!
//! # Nothing here knows about a camera, a panel or a key
//!
//! [`Frames`] is the whole hardware seam: hand me the next text, tell me whether the operator
//! cancelled, and take the progress so it can be shown. The loop, the decoder and the pools
//! are this module's; the pixels and the buttons are the carrier's.
//!
//! # No payload text leaves this module for the screen
//!
//! [`Progress`] carries counts and [`Outcome`] carries either bytes or forms' fixed failure
//! words. Nothing decoded is ever formatted into a user-facing string here — the UR type name
//! in an [`Outcome::Assembled`] is the one string that travels, and it is looked up in forms'
//! table by the shell, never printed raw.

use zeroize::Zeroizing;

use shlosilo::encoding::fountain::{source_fragments_max, FountainWs, IdxKey, IdxSet};
use shlosilo::error::{ShlosiloError, ShlosiloErrorCode, ShlosiloErrorKind};
use shlosilo::failure_text;
use shlosilo::types::caps;
use shlosilo::ur::ur_decode;
use shlosilo::ur::ur_multipart::{UrDecodeWsLayout, UrMultipartDecoder};

/// The decoder's pools, owned by whichever transport is running.
///
/// Field order and element types are [`FountainWs`]'s, because that is what
/// [`UrMultipartDecoder::with_ws`] borrows. The decoder itself cannot live here: it holds
/// `&mut` slices of these pools, i.e. it borrows the struct that would contain it. It is a
/// local of [`assemble`] instead, and that is also why the session state (counts, shape) is
/// tracked beside the decoder rather than in it: the pools carry no session, `with_ws` clears
/// them on construction, so a dropped decoder drops the session with it.
pub struct Pools {
    decoded: Vec<Option<usize>>,
    buffer: Vec<Option<(IdxSet, usize)>>,
    queue: Vec<Option<usize>>,
    received: Vec<Option<IdxKey>>,
    message: Vec<u8>,
    equations: Vec<u8>,
    index_scratch: Vec<u16>,
    scratch: Vec<u8>,
}

impl Pools {
    /// Size every pool from forms' own layout and caps.
    ///
    /// The pool *counts* are forms' published caps. The three byte-arena lengths are the
    /// gaps between the offsets [`UrDecodeWsLayout`] publishes: `message` and `equations` are
    /// contiguous align-1 spans in that layout, so the gaps are exactly
    /// `fountain::message_arena_len()` and `equation_arena_len(buffer_slots)`; the `handle`
    /// and `index_scratch` offsets are aligned, so the last two gaps are the same lengths
    /// padded up, never down. Oversizing is safe — the decoder bounds-checks every arena
    /// against its own computed needs and answers `BufferTooSmall` rather than overrunning —
    /// while undersizing would silently refuse sessions.
    pub fn new() -> Pools {
        let layout = UrDecodeWsLayout::compute();
        Pools {
            decoded: vec![None; caps::UR_WS_DECODED_SLOTS],
            buffer: vec![None; caps::UR_WS_BUFFER_SLOTS],
            queue: vec![None; caps::UR_WS_QUEUE_SLOTS],
            received: vec![None; caps::UR_WS_RECEIVED_SLOTS],
            message: vec![0u8; layout.equations - layout.message],
            equations: vec![0u8; layout.index_scratch - layout.equations],
            index_scratch: vec![0u16; source_fragments_max()],
            scratch: vec![0u8; layout.handle - layout.scratch],
        }
    }

    /// Bytes a freshly allocated pool holds, computed without allocating it.
    ///
    /// The camera transport uses this for its startup memory report while the pools themselves
    /// live only for one scan. Keep the lengths aligned with [`Pools::new`].
    pub fn layout_bytes() -> usize {
        let layout = UrDecodeWsLayout::compute();
        core::mem::size_of::<Option<usize>>() * caps::UR_WS_DECODED_SLOTS
            + core::mem::size_of::<Option<(IdxSet, usize)>>() * caps::UR_WS_BUFFER_SLOTS
            + core::mem::size_of::<Option<usize>>() * caps::UR_WS_QUEUE_SLOTS
            + core::mem::size_of::<Option<IdxKey>>() * caps::UR_WS_RECEIVED_SLOTS
            + (layout.equations - layout.message)
            + (layout.index_scratch - layout.equations)
            + core::mem::size_of::<u16>() * source_fragments_max()
            + (layout.handle - layout.scratch)
    }

    /// Bytes these pools hold (the memory a device carrier would put in statics).
    pub fn total_bytes(&self) -> usize {
        let kv = core::mem::size_of::<Option<(IdxSet, usize)>>();
        self.decoded.len() * core::mem::size_of::<Option<usize>>()
            + self.buffer.len() * kv
            + self.queue.len() * core::mem::size_of::<Option<usize>>()
            + self.received.len() * core::mem::size_of::<Option<IdxKey>>()
            + self.message.len()
            + self.equations.len()
            + self.index_scratch.len() * core::mem::size_of::<u16>()
            + self.scratch.len()
    }

    /// Split into the decoder's seven pools and the caller scratch the decoder needs beside
    /// them. Disjoint fields, so one `&mut self` yields both.
    fn ws(&mut self) -> (FountainWs<'_>, &mut [u8]) {
        let Pools {
            decoded,
            buffer,
            queue,
            received,
            message,
            equations,
            index_scratch,
            scratch,
        } = self;
        (
            FountainWs {
                decoded,
                buffer,
                queue,
                received,
                message,
                equations,
                index_scratch,
            },
            scratch.as_mut_slice(),
        )
    }
}

impl Default for Pools {
    fn default() -> Self {
        Pools::new()
    }
}

/// How one decoded QR payload moved the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Not a UR string, or a body that does not decode: not this message, keep scanning.
    Ignored,
    /// A frame the decoder had not seen before.
    Accepted,
    /// A frame already in the set. Fountain senders repeat on purpose.
    Duplicate,
    /// The message is complete.
    Complete,
    /// The set cannot be finished: a contradiction, or a session forms itself poisoned.
    Rejected,
}

/// Counts for the scan page and the log line — numbers and a step, never payload text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    /// Every text handed over (including the ones that were not UR at all).
    pub seen: usize,
    /// Source fragments already reconstructed (the progress-bar numerator).
    /// A unique fountain equation can still be linearly dependent, so this is
    /// deliberately separate from `accepted`.
    pub solved: usize,
    /// Distinct fountain equations received (scan activity, not progress).
    pub accepted: usize,
    /// Frames the set already had.
    pub duplicates: usize,
    /// Texts that did not decode, or decoded to something this session cannot use.
    pub ignored: usize,
    /// Total frames declared by the first usable UR header, `1` for a single-frame message.
    pub total: Option<usize>,
}

impl Progress {
    /// Count to show on the progress line: solved source fragments, capped at the
    /// declared total so the numerator can never imply more than 100% progress.
    pub fn display_solved(&self) -> usize {
        self.solved.min(self.total.unwrap_or(self.solved))
    }
}

/// What the carrier's camera side has to answer, and nothing more.
///
/// The pacing is the implementation's: a camera blocks on a frame, a test hands over a list.
/// [`Frames::next_bytes`] answering `None` means "this capture held no symbol" — the loop keeps
/// asking, because only the operator (or a completed message) ends a scan.
pub trait Frames {
    /// The next decoded QR payload, or `None` when this capture held no symbol.
    fn next_bytes(&mut self) -> Option<Zeroizing<Vec<u8>>>;

    /// Has the operator asked to stop? Polled once per capture.
    fn cancelled(&mut self) -> bool;

    /// Report progress after every capture. `step` is `None` for a capture with no symbol.
    fn progress(&mut self, progress: &Progress, step: Option<Step>);

    /// Inspect decoded bytes before UR classification.
    ///
    /// The borrow lasts only for this call; the payload remains in its zeroizing owner for the
    /// rest of this capture. `solved` is the assembler's current reconstructed-fragment count,
    /// supplied so a carrier repainting a notice cannot reset the visible progress to zero.
    fn before_ur(&mut self, _bytes: &[u8], _solved: usize) -> TextAction {
        TextAction::Pass
    }

    /// Observe the exact UR type the assembler accepted for the active message.
    fn accepted_type(&mut self, _type_name: &str) {}
}

/// How the carrier handled a decoded QR payload before UR classification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextAction {
    /// Continue normal UR assembly.
    Pass,
    /// Ignore this text and display forms' fixed notice words.
    ConsumedWith(&'static str),
    /// End the scan without assembling a request.
    Stop,
}

/// What one scan session ended as.
pub enum Outcome {
    /// One assembled request: the type name forms' decoder settled on (lowercase), the
    /// payload bytes (the UR message with any CBOR byte-string shell stripped), and whether it
    /// completed through the multipart assembler. A single-frame message that superseded a
    /// partial set is still `false`: the following frames are not that set's redundancy.
    Assembled {
        type_name: String,
        payload: Vec<u8>,
        from_multipart: bool,
    },
    /// The operator cancelled. Nothing was assembled; the pools carry no session afterwards.
    Cancelled,
    /// The pre-UR hook stopped the scan.
    Stopped,
    /// Sticky failure whose words are already user-facing (forms' fixed vocabulary).
    Failed { words: &'static str },
}

/// Drive one request out of a stream of decoded QR payloads.
///
/// Ends on the first of: the message completing, the operator cancelling, or a rejection.
/// The caller decides what its capture loop costs; this function only asks for payloads.
pub fn assemble(pools: &mut Pools, frames: &mut impl Frames) -> Outcome {
    let (ws, scratch) = pools.ws();
    let mut decoder = UrMultipartDecoder::with_ws(ws);
    let mut progress = Progress::default();
    // Recoverable ignored-UR diagnostics are session-local: the first and every 64th only.
    let mut ignored_ur_count = 0usize;

    loop {
        if frames.cancelled() {
            return Outcome::Cancelled;
        }
        let Some(bytes) = frames.next_bytes() else {
            frames.progress(&progress, None);
            continue;
        };
        progress.seen += 1;
        match frames.before_ur(bytes.as_slice(), progress.display_solved()) {
            TextAction::Pass => {}
            TextAction::ConsumedWith(_) => {
                progress.ignored += 1;
                frames.progress(&progress, Some(Step::Ignored));
                continue;
            }
            TextAction::Stop => return Outcome::Stopped,
        }

        // Plate classification has finished. Only the UR path requires text, and conversion is
        // fallible rather than lossy: arbitrary CompactSeedQR bytes never become a String.
        let text = match std::str::from_utf8(bytes.as_slice()) {
            Ok(text) => text,
            Err(_) => {
                progress.ignored += 1;
                frames.progress(&progress, Some(Step::Ignored));
                continue;
            }
        };
        let step = if is_multipart(text) {
            match decoder.receive_frame_with(text, scratch) {
                Ok(is_new) => {
                    progress.solved = decoder.decoded_count();
                    if let Some((_, _, total)) = set_header(text) {
                        if let Ok(total) = total.parse::<usize>() {
                            if total > 0 {
                                progress.total.get_or_insert(total);
                            }
                        }
                    }
                    if is_new {
                        progress.accepted += 1;
                        if let Some(type_name) = type_name_of(text) {
                            frames.accepted_type(type_name);
                        }
                        if decoder.complete() {
                            Step::Complete
                        } else {
                            Step::Accepted
                        }
                    } else {
                        Step::Duplicate
                    }
                }
                // `EncodingInvalidFormat` covers both "not a frame" and "contradicts the set";
                // `UrPayloadInvalidCbor` covers bytewords that decoded but whose part CBOR is
                // damaged. These are recoverable input errors: a sender may legally repeat and
                // a camera may legally deliver a blurry read of a *different* symbol. Ignoring
                // keeps one bad capture from costing a whole scan; the set simply does not
                // complete while the operator keeps pointing at garbage.
                Err(e)
                    if matches!(
                        e.kind,
                        ShlosiloErrorKind::EncodingInvalidFormat
                            | ShlosiloErrorKind::UrPayloadInvalidCbor
                    ) =>
                {
                    if ignored_ur_trace_due(&mut ignored_ur_count) {
                        eprintln!("scan: ignored ur {}", ur_ignore_trace(text));
                    }
                    Step::Ignored
                }
                // Everything else is the session itself going away (retained-byte budget) or a
                // pool too small to hold the message: neither can be rescued by scanning on.
                Err(e) => {
                    frames.progress(&progress, Some(Step::Rejected));
                    return Outcome::Failed {
                        words: words(e.kind),
                    };
                }
            }
        } else if is_ur(text) {
            match single_frame(text) {
                Ok(Some((type_name, payload))) => {
                    // A complete single-frame message supersedes any incomplete multipart set.
                    // Keep `seen` as the capture count, but make the visible accepted/duplicate
                    // counts describe only the message that actually won.
                    if progress.accepted > 0 {
                        progress.accepted = 0;
                        progress.duplicates = 0;
                    }
                    progress.accepted += 1;
                    progress.solved = 1;
                    progress.total = Some(1);
                    frames.accepted_type(&type_name);
                    frames.progress(&progress, Some(Step::Complete));
                    // One frame is the whole message: take it and stop asking for more.
                    return Outcome::Assembled {
                        type_name: type_name.to_ascii_lowercase(),
                        payload,
                        from_multipart: false,
                    };
                }
                Ok(None) => {
                    if ignored_ur_trace_due(&mut ignored_ur_count) {
                        eprintln!("scan: ignored ur {}", ur_ignore_trace(text));
                    }
                    Step::Ignored
                }
                Err(kind) => {
                    frames.progress(&progress, Some(Step::Rejected));
                    return Outcome::Failed { words: words(kind) };
                }
            }
        } else {
            Step::Ignored
        };

        match step {
            Step::Ignored => progress.ignored += 1,
            Step::Duplicate => progress.duplicates += 1,
            Step::Complete => {
                frames.progress(&progress, Some(step));
                return match take_message(&mut decoder) {
                    Ok(staged) => staged,
                    Err(kind) => Outcome::Failed { words: words(kind) },
                };
            }
            Step::Accepted | Step::Rejected => {}
        }
        frames.progress(&progress, Some(step));
    }
}

/// Does this text even claim to be a UR string?
fn is_ur(uri: &str) -> bool {
    uri.get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ur:"))
}

/// `ur:<type>/<body>` — the shape `ur_decode::decode` takes.
///
/// The single-frame shape has no second `/`; that is forms' own rule (`ur_decode::decode`
/// refuses a body containing `/` and the fountain parser refuses a missing sequence segment),
/// restated here only to route a text to the right decoder.
pub fn is_multipart(uri: &str) -> bool {
    let rest = match uri.get(..3) {
        Some(prefix) if prefix.eq_ignore_ascii_case("ur:") => &uri[3..],
        _ => return false,
    };
    rest.split_once('/')
        .is_some_and(|(_, body)| body.contains('/'))
}

/// The header of a multi-frame URI: `(type name, fragment index, fragment total)`.
///
/// A recorded capture is a **contiguous run of frames of one set**, and a fountain sender
/// emits far more frames than a decoder needs (the Sparrow fixture carries 60 frames for a
/// two-fragment message). So once a message completes, the rest of the run is the same
/// message's redundancy — replaying it through a fresh decoder would reconstruct the same
/// request a second time, which is exactly the "one request signed twice" hazard the file
/// transport has to rule out. A repeated fragment index is the exception: a sender that
/// restarts its set (a second copy in the same recording) repeats an index it already sent,
/// and that is a new message. The file transport uses both facts; a camera never needs them.
///
/// `None` for a single-frame message (no set to belong to) and for anything that is not a
/// UR string.
pub fn set_header(uri: &str) -> Option<(&str, &str, &str)> {
    if !is_multipart(uri) {
        return None;
    }
    let rest = uri.get(3..)?;
    let (type_name, body) = rest.split_once('/')?;
    let (seq_total, _) = body.split_once('/')?;
    let (seq, total) = seq_total.split_once('-')?;
    if type_name.is_empty() || total.is_empty() || seq.is_empty() {
        return None;
    }
    Some((type_name, seq, total))
}

/// Maximum attacker-controlled type characters copied into one diagnostic line.
const UR_TRACE_TYPE_MAX_CHARS: usize = 64;
/// Enough for any 64-bit unsigned decimal, short enough to bound a diagnostic field.
const UR_TRACE_DECIMAL_MAX_CHARS: usize = 20;

/// Describe an ignored UR without copying its body into diagnostics.
fn ur_ignore_trace(uri: &str) -> String {
    let header = set_header(uri);
    let type_name = header
        .map(|(type_name, _, _)| type_name)
        .or_else(|| type_name_of(uri))
        .unwrap_or("-");
    let type_name = sanitize_trace_type(type_name);
    let seq = header.map_or("-", |(_, seq, _)| sanitize_trace_decimal(seq));
    let total = header.map_or(
        if is_multipart(uri) { "-" } else { "1" },
        |(_, _, total)| sanitize_trace_decimal(total),
    );
    let body = uri.split_once('/').map_or("", |(_, body)| body);
    let body_len = body
        .split_once('/')
        .map_or(body.len(), |(_, payload)| payload.len());
    format!("type={type_name} seq={seq} total={total} body={body_len}")
}

/// Keep a type name to one bounded line of ASCII whitelist characters.
fn sanitize_trace_type(type_name: &str) -> String {
    type_name
        .chars()
        .take(UR_TRACE_TYPE_MAX_CHARS)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                ch
            } else {
                '?'
            }
        })
        .collect()
}

/// Log a sequence or total only when it is a bounded ASCII decimal.
fn sanitize_trace_decimal(value: &str) -> &str {
    if !value.is_empty()
        && value.len() <= UR_TRACE_DECIMAL_MAX_CHARS
        && value.bytes().all(|byte| byte.is_ascii_digit())
    {
        value
    } else {
        "-"
    }
}

/// How often a recoverable ignored UR is traced after the first one.
const UR_IGNORE_TRACE_EVERY: usize = 64;

/// Whether this recoverable ignored UR should emit a diagnostic.
fn ignored_ur_trace_due(count: &mut usize) -> bool {
    *count = count.saturating_add(1);
    *count == 1 || (*count).is_multiple_of(UR_IGNORE_TRACE_EVERY)
}

/// The type name of a `ur:<type>/…` string, exactly as it arrived.
fn type_name_of(uri: &str) -> Option<&str> {
    let rest = uri.get(3..)?;
    let (type_name, _) = rest.split_once('/')?;
    if type_name.is_empty() {
        None
    } else {
        Some(type_name)
    }
}

/// Decode one single-frame UR string into its `(type name, payload)`.
///
/// The type name is not needed by this half (the caller lowercases the one it keeps); it is
/// returned so the two halves of a single frame stay together.
fn single_frame(uri: &str) -> Result<Option<(String, Vec<u8>)>, ShlosiloErrorKind> {
    let Some(type_name) = type_name_of(uri) else {
        return Ok(None);
    };
    match ur_decode::decode(uri) {
        Ok(decoded) => Ok(Some((type_name.to_owned(), decoded.as_ref().to_vec()))),
        Err(e) if e.kind == ShlosiloErrorKind::EncodingInvalidFormat => Ok(None),
        Err(e) => Err(e.kind),
    }
}

/// Hand out the assembled message: type name plus the payload with its CBOR shell stripped.
fn take_message(decoder: &mut UrMultipartDecoder<'_>) -> Result<Outcome, ShlosiloErrorKind> {
    let type_name = decoder
        .ur_type()
        .ok_or(ShlosiloErrorKind::UrPayloadUnknownType)?
        .to_owned();
    // `payload_len` is the assembled *message* length (content plus a CBOR byte-string shell,
    // if the sender shelled it); `payload_into` strips the shell and reports the content
    // length. Both come from forms, so no size is guessed here.
    let needed = decoder
        .payload_len()
        .map_err(|e| e.kind)?
        .ok_or(ShlosiloErrorKind::UrPayloadInvalidCbor)?;
    let mut payload = vec![0u8; needed];
    let written = decoder
        .payload_into(&mut payload)
        .map_err(|e| e.kind)?
        .ok_or(ShlosiloErrorKind::UrPayloadInvalidCbor)?;
    payload.truncate(written);
    Ok(Outcome::Assembled {
        type_name,
        payload,
        from_multipart: true,
    })
}

const SIGN_FAILURE_FALLBACK: &str = "SIGN FAILED";

/// forms' fixed words for a failure class — the only vocabulary a transport may print.
///
/// A UR type name is attacker-controlled text (a forged QR carries whatever it likes), so a
/// failure sentence that quoted one would be a way to draw arbitrary characters on the glass.
/// These words are compile-time constants from forms' table instead.
pub fn words(kind: ShlosiloErrorKind) -> &'static str {
    let code = ShlosiloErrorCode::from_shlosilo_error(ShlosiloError::new(kind));
    failure_text::sign_failure_text(code)
        .to_str()
        // Fallback keeps fail-closed if forms' CStr ever stops being UTF-8.
        .unwrap_or(SIGN_FAILURE_FALLBACK)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_failure_fallback_is_exact_uppercase() {
        assert_eq!(SIGN_FAILURE_FALLBACK, "SIGN FAILED");
    }

    /// The recorded request the whole carrier is tested against: a Sparrow signet PSBT sent
    /// as a multi-frame UR set (`UR:CRYPTO-PSBT/…`, upper-cased because QR alphanumeric mode
    /// has no lowercase — which is also why the type name gets folded on the way in).
    const FRAMES: &str = include_str!("../../../tests/fixtures/sparrow_frames.txt");

    fn fixture_frames() -> Vec<String> {
        FRAMES
            .lines()
            .map(str::trim)
            .filter(|line| line.len() > 3 && line[..3].eq_ignore_ascii_case("ur:"))
            .map(str::to_owned)
            .collect()
    }

    /// A camera stand-in: hands over texts in the given order, optionally with captures that
    /// hold no symbol and with the operator pressing cancel after a while.
    struct Scripted {
        texts: Vec<Option<String>>,
        next: usize,
        cancel_after: usize,
        calls: usize,
        progress: Vec<(Progress, Option<Step>)>,
        before_ur: Vec<Vec<u8>>,
        before_ur_solved: Vec<usize>,
        accepted_types: Vec<String>,
        actions: std::collections::VecDeque<TextAction>,
    }

    impl Scripted {
        fn new(texts: Vec<Option<String>>) -> Scripted {
            let cancel_after = texts.len() + 1;
            Scripted {
                texts,
                next: 0,
                cancel_after,
                calls: 0,
                progress: Vec::new(),
                before_ur: Vec::new(),
                before_ur_solved: Vec::new(),
                accepted_types: Vec::new(),
                actions: std::collections::VecDeque::new(),
            }
        }

        fn cancelling_after(mut self, calls: usize) -> Scripted {
            self.cancel_after = calls;
            self
        }

        fn last_progress(&self) -> Option<(Progress, Option<Step>)> {
            self.progress.last().copied()
        }
    }

    impl Frames for Scripted {
        fn next_bytes(&mut self) -> Option<Zeroizing<Vec<u8>>> {
            self.calls += 1;
            let answer = self.texts.get(self.next).cloned().flatten();
            if answer.is_some() {
                self.next += 1;
            } else if self.next < self.texts.len() {
                // A capture with nothing in it: consume it so the script can end.
                self.next += 1;
            }
            answer.map(|text| Zeroizing::new(text.into_bytes()))
        }

        fn cancelled(&mut self) -> bool {
            self.calls >= self.cancel_after
        }

        fn before_ur(&mut self, bytes: &[u8], solved: usize) -> TextAction {
            self.before_ur.push(bytes.to_vec());
            self.before_ur_solved.push(solved);
            self.actions.pop_front().unwrap_or(TextAction::Pass)
        }

        fn accepted_type(&mut self, type_name: &str) {
            self.accepted_types.push(type_name.to_owned());
        }

        fn progress(&mut self, progress: &Progress, step: Option<Step>) {
            assert!(
                self.progress.len() < 1024,
                "None is not EOF: Scripted progress exceeded 1024 captures"
            );
            self.progress.push((*progress, step));
        }
    }

    /// Drive the real product plate hook through the assembler with one binary capture.
    struct ProductPlateFrames {
        payload: Zeroizing<Vec<u8>>,
        session: Option<shlosilo::types::key_session::KeySession>,
        state: crate::product::ProductUiState,
        observed: Zeroizing<Vec<u8>>,
        calls: usize,
    }

    impl Frames for ProductPlateFrames {
        fn next_bytes(&mut self) -> Option<Zeroizing<Vec<u8>>> {
            self.calls += 1;
            if self.calls == 1 {
                Some(self.payload.clone())
            } else {
                None
            }
        }

        fn cancelled(&mut self) -> bool {
            self.calls >= 2
        }

        fn before_ur(&mut self, bytes: &[u8], _accepted: usize) -> TextAction {
            self.observed = Zeroizing::new(bytes.to_vec());
            crate::product::handle_text(bytes, &mut self.session, &mut self.state)
        }

        fn progress(&mut self, _progress: &Progress, _step: Option<Step>) {}
    }

    #[test]
    fn assemble_preserves_binary_compact_plate_bytes_through_the_product_hook() {
        let entropy = [
            0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2,
            0x29, 0x16,
        ];
        let mut source = ProductPlateFrames {
            payload: Zeroizing::new(entropy.to_vec()),
            session: None,
            state: crate::product::ProductUiState::new(),
            observed: Zeroizing::new(Vec::new()),
            calls: 0,
        };
        source.state.camera();

        let outcome = assemble(&mut Pools::new(), &mut source);
        assert_eq!(
            &*source.observed,
            &entropy[..],
            "the pre-UR hook must see raw QR bytes"
        );
        assert!(
            matches!(outcome, Outcome::Stopped),
            "a valid compact plate must stop UR assembly"
        );
        let expected =
            shlosilo::types::key_session::KeySession::from_entropy(&entropy, b"").expect("session");
        assert_eq!(
            source
                .session
                .as_ref()
                .expect("imported session")
                .seed()
                .expose(),
            expected.seed().expose()
        );
        if shlosilo::limits::CHAIN_XMR {
            assert!(
                source
                    .session
                    .expect("imported session")
                    .has_subaddress_cache(),
                "LuckyFox plate import must build the signing cache before publishing"
            );
        }
    }

    #[test]
    fn every_text_reaches_the_pre_ur_hook_in_order() {
        let texts = ["not a ur", "ur:crypto-psbt/not-a-frame"];
        let mut source = Scripted::new(texts.iter().map(|t| Some((*t).to_owned())).collect())
            .cancelling_after(3);
        let mut pools = Pools::new();
        match assemble(&mut pools, &mut source) {
            Outcome::Cancelled | Outcome::Stopped => {}
            Outcome::Assembled { .. } | Outcome::Failed { .. } => {
                panic!("nothing should assemble or fail")
            }
        }
        assert_eq!(
            source.before_ur,
            texts
                .iter()
                .map(|text| text.as_bytes().to_vec())
                .collect::<Vec<_>>()
        );
        let (progress, _) = source.last_progress().unwrap();
        assert_eq!(progress.seen, 2);
        assert_eq!(progress.ignored, 2);
    }

    #[test]
    fn display_solved_ignores_accepted_and_clamps_to_total() {
        let progress = Progress {
            accepted: 7,
            solved: 5,
            total: Some(6),
            ..Progress::default()
        };
        assert_eq!(progress.display_solved(), 5);

        let complete = Progress {
            accepted: 9,
            solved: 6,
            total: Some(6),
            ..Progress::default()
        };
        assert_eq!(complete.display_solved(), 6);
    }

    #[test]
    fn pre_ur_hook_receives_the_current_solved_count() {
        let mut encoder = shlosilo::ur::ur_multipart::UrMultipartEncoder::<
            { shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX },
        >::new_with_cap("crypto-account", b"Ten chars!", 4)
        .expect("encoder");
        let p1 = encoder.next_frame().expect("p1");
        let p2 = encoder.next_frame().expect("p2");
        let _p3 = encoder.next_frame().expect("p3");
        let _p4 = encoder.next_frame().expect("p4");
        let mixed = encoder.next_frame().expect("mixed");
        let mut source = Scripted::new(vec![
            Some(mixed),
            Some("not a ur".to_owned()),
            Some(p1),
            Some(p2),
        ]);
        assert!(matches!(
            assemble(&mut Pools::new(), &mut source),
            Outcome::Assembled { .. }
        ));
        assert_eq!(source.before_ur_solved, [0, 0, 0, 1]);
        let (progress, _) = source.last_progress().unwrap();
        assert_eq!(progress.accepted, 3);
        assert_eq!(progress.solved, 3);
        assert_eq!(progress.total, Some(3));
    }

    #[test]
    fn ur_ignore_trace_reports_header_without_payload() {
        let trace = ur_ignore_trace("ur:xmr-output/12-59/PAYLOAD_SENTINEL");
        assert!(trace.contains("type=xmr-output"));
        assert!(trace.contains("seq=12"));
        assert!(trace.contains("total=59"));
        assert!(trace.contains("body=16"));
        assert!(!trace.contains("PAYLOAD_SENTINEL"));
    }

    #[test]
    fn ur_ignore_trace_redacts_non_decimal_header_fields() {
        let trace = ur_ignore_trace("ur:bytes/SECRET-42/x");
        assert!(!trace.contains("SECRET"), "{trace}");
        assert!(trace.contains("seq=- total=42 body=1"), "{trace}");

        let trace = ur_ignore_trace("ur:bytes/1\n2-3\t4/x");
        assert!(!trace.contains('\n'), "{trace:?}");
        assert!(!trace.contains('\t'), "{trace:?}");
        assert!(trace.contains("seq=- total=- body=1"), "{trace}");
    }

    #[test]
    fn ur_ignore_trace_sanitizes_control_characters_in_type() {
        let trace = ur_ignore_trace("ur:xmr\noutput/1-2/body");
        assert!(!trace.contains('\n'), "{trace:?}");
        assert!(trace.contains("type=xmr?output"), "{trace}");
    }

    #[test]
    fn ur_ignore_trace_bounds_type_and_decimal_fields() {
        let type_name = "a".repeat(65);
        let seq = "1".repeat(21);
        let total = "2".repeat(21);
        let trace = ur_ignore_trace(&format!("ur:{type_name}/{seq}-{total}/x"));
        let type_field = trace.split_whitespace().next().unwrap();
        assert_eq!(type_field, format!("type={}", "a".repeat(64)));
        assert!(trace.contains("seq=- total=- body=1"), "{trace}");
    }

    #[test]
    fn ignored_ur_diagnostics_trace_first_and_every_64th() {
        let mut count = 0;
        let traced = (1..=192)
            .filter(|_| ignored_ur_trace_due(&mut count))
            .collect::<Vec<_>>();
        assert_eq!(traced, [1, 64, 128, 192]);
        assert_eq!(count, 192);
    }

    #[test]
    fn consumed_text_never_reaches_ur_parsing() {
        let frames = fixture_frames();
        let mut single = shlosilo::ur::ur_multipart::UrMultipartEncoder::<
            { shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX },
        >::new_with_cap("bytes", b"x", 4)
        .unwrap();
        let single = single.next_frame().unwrap();
        let mut texts = vec![Some(frames[0].clone()), Some(single)];
        texts.extend(frames[1..].iter().cloned().map(Some));
        let mut source = Scripted::new(texts);
        source.actions = [
            TextAction::Pass,
            TextAction::ConsumedWith("ignored capture"),
        ]
        .into();
        let (_, payload) = assembled(assemble(&mut Pools::new(), &mut source));
        assert!(payload.starts_with(b"psbt\xff"));
        let (progress, _) = source.last_progress().unwrap();
        assert_eq!(
            progress.accepted, 2,
            "the fountain completes after two frames"
        );
        assert_eq!(progress.ignored, 1);
    }

    #[test]
    fn consumed_with_text_reports_progress_and_continues() {
        let mut source = Scripted::new(vec![
            Some("not a request".to_owned()),
            Some("ur:crypto-psbt/not-a-frame".to_owned()),
        ]);
        source.actions = [TextAction::ConsumedWith("fixed notice")].into();
        source.cancel_after = 2;
        assert!(matches!(
            assemble(&mut Pools::new(), &mut source),
            Outcome::Cancelled
        ));
        let (progress, step) = source.last_progress().unwrap();
        assert_eq!(progress.seen, 2);
        assert_eq!(progress.ignored, 2);
        assert_eq!(step, Some(Step::Ignored));
        assert_eq!(
            source.progress[0],
            (
                Progress {
                    seen: 1,
                    ignored: 1,
                    ..Progress::default()
                },
                Some(Step::Ignored),
            )
        );
        assert!(source
            .progress
            .iter()
            .any(|(_, step)| *step == Some(Step::Ignored)));
    }

    #[test]
    fn a_stop_action_returns_stopped_without_parsing_text() {
        let mut source = Scripted::new(vec![Some("ur:crypto-psbt/not-a-frame".to_owned())]);
        source.actions = [TextAction::Stop].into();
        assert!(matches!(
            assemble(&mut Pools::new(), &mut source),
            Outcome::Stopped
        ));
        assert!(source.progress.is_empty());
    }

    fn assembled(outcome: Outcome) -> (String, Vec<u8>) {
        match outcome {
            Outcome::Assembled {
                type_name, payload, ..
            } => (type_name, payload),
            Outcome::Cancelled => panic!("cancelled, expected an assembled request"),
            Outcome::Stopped => panic!("stopped, expected an assembled request"),
            Outcome::Failed { words } => panic!("failed ({words}), expected an assembled request"),
        }
    }

    #[test]
    fn one_recorded_set_assembles_to_the_same_bytes_in_any_order() {
        let frames = fixture_frames();
        assert!(frames.len() > 1, "the fixture is a multi-frame set");

        // In order first: the answer everything else is compared against.
        let mut pools = Pools::new();
        let (type_name, in_order) = assembled(assemble(
            &mut pools,
            &mut Scripted::new(frames.iter().cloned().map(Some).collect()),
        ));
        assert_eq!(type_name, "crypto-psbt");
        assert!(
            in_order.starts_with(b"psbt\xff"),
            "a PSBT magic leads the payload"
        );

        // Then out of order, with duplicates and with captures that saw nothing. A fountain
        // decoder is order-free and tolerates repeats; a camera delivers both.
        let mut noisy: Vec<Option<String>> = Vec::new();
        for (index, frame) in frames.iter().rev().enumerate() {
            if index % 3 == 0 {
                noisy.push(None);
            }
            noisy.push(Some(frame.clone()));
            if index % 4 == 0 {
                noisy.push(Some(frame.clone()));
            }
            noisy.push(None);
        }
        let mut pools = Pools::new();
        let (_, shuffled) = assembled(assemble(&mut pools, &mut Scripted::new(noisy)));

        assert_eq!(
            shuffled, in_order,
            "the camera order must not change the assembled request"
        );
    }

    #[test]
    fn a_single_frame_message_completes_on_the_frame_that_carries_it() {
        let encoded = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::CryptoPsbt,
            b"psbt\xffsingle frame payload",
        )
        .expect("forms encodes it");
        let text = encoded.as_str().to_owned();
        assert!(
            !is_multipart(&text),
            "a single frame has no sequence segment"
        );

        let mut frames = Scripted::new(vec![None, Some(text)]);
        let mut pools = Pools::new();
        let (type_name, payload) = assembled(assemble(&mut pools, &mut frames));
        assert_eq!(type_name, "crypto-psbt");
        assert_eq!(payload, b"psbt\xffsingle frame payload");
        assert_eq!(
            frames.last_progress().map(|p| p.1),
            Some(Some(Step::Complete))
        );
        assert_eq!(frames.accepted_types, ["crypto-psbt"]);
    }

    #[test]
    fn an_upper_cased_type_name_arrives_lowercase() {
        // QR alphanumeric mode has no lowercase, so a real camera sees UR:CRYPTO-PSBT/…
        // forms' multi-frame decoder folds the name; the single-frame path has to agree, or
        // the shell looks the name up in forms' table and misses.
        let encoded = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::CryptoPsbt,
            b"psbt\xffcase matters",
        )
        .expect("forms encodes it");
        let upper = encoded.as_str().to_ascii_uppercase();
        let mut pools = Pools::new();
        let (type_name, _) = assembled(assemble(&mut pools, &mut Scripted::new(vec![Some(upper)])));
        assert_eq!(type_name, "crypto-psbt");
    }

    #[test]
    fn a_camera_that_sees_no_symbol_keeps_scanning_and_never_completes_by_accident() {
        let mut frames = Scripted::new(vec![None; 5]).cancelling_after(5);
        let mut pools = Pools::new();
        match assemble(&mut pools, &mut frames) {
            Outcome::Cancelled | Outcome::Stopped => {}
            Outcome::Assembled { .. } => panic!("nothing was scanned, nothing can assemble"),
            Outcome::Failed { words } => {
                panic!("a capture with nothing in it is not a failure: {words}")
            }
        }
        let (progress, step) = frames.last_progress().expect("progress was reported");
        assert_eq!(progress.seen, 0);
        assert_eq!(step, None);
    }

    #[test]
    fn garbage_between_frames_does_not_cost_the_session() {
        // A camera reads whatever is in front of it: a QR on the wall, a blurry read of
        // something else, and — in the middle of a legitimate set — a frame whose sequence
        // metadata contradicts the set. None of those may end a session.
        let frames = fixture_frames();
        let mut noisy: Vec<Option<String>> = vec![
            Some("https://example.com/nota-qr".to_owned()),
            Some("ur:crypto-psbt/not-a-frame".to_owned()),
            None,
        ];
        noisy.push(Some(frames[0].clone()));
        noisy.push(Some("UR:CRYPTO-PSBT/2-99/AAAA".to_owned()));
        noisy.push(None);
        noisy.push(Some(frames[1].clone()));

        let mut pools = Pools::new();
        let (_, payload) = assembled(assemble(&mut pools, &mut Scripted::new(noisy)));

        let mut clean = Pools::new();
        let (_, expected) = assembled(assemble(
            &mut clean,
            &mut Scripted::new(vec![Some(frames[0].clone()), Some(frames[1].clone())]),
        ));
        assert_eq!(payload, expected);
    }

    #[test]
    fn single_frame_capacity_error_stops_before_a_following_set() {
        let payload = vec![0x5au8; 3000];
        let mut body_buf = vec![0u8; payload.len() * 2 + 16];
        let mut body_len = 0;
        shlosilo::encoding::bytewords::encode_minimal_into(&payload, &mut body_buf, &mut body_len)
            .unwrap();
        let body = std::str::from_utf8(&body_buf[..body_len]).unwrap();
        let frames = fixture_frames();
        let mut source = Scripted::new(vec![
            Some(format!("ur:bytes/{body}")),
            Some(frames[0].clone()),
            Some(frames[1].clone()),
        ]);
        let mut pools = Pools::new();

        match assemble(&mut pools, &mut source) {
            Outcome::Failed {
                words: failure_words,
            } => {
                assert_eq!(
                    failure_words,
                    words(ShlosiloErrorKind::EncodingBufferOverflow)
                );
            }
            Outcome::Assembled { .. } => {
                panic!("an oversized single frame must not be ignored in favor of the next set")
            }
            Outcome::Cancelled | Outcome::Stopped => {
                panic!("an oversized single frame must fail closed")
            }
        }
    }

    #[test]
    fn a_single_frame_message_supersedes_an_incomplete_multipart_set() {
        let frames = fixture_frames();
        let encoded = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::CryptoPsbt,
            b"psbt\xffother message",
        )
        .expect("forms encodes it");
        // One frame into the set (it takes two to complete), a repeated capture of that
        // frame, then a whole single-frame message: the complete message wins and the
        // incomplete set, including its duplicate count, is discarded.
        let texts: Vec<Option<String>> = vec![
            Some(frames[0].clone()),
            Some(frames[0].clone()),
            Some(encoded.as_str().to_owned()),
        ];

        let mut source = Scripted::new(texts);
        let mut pools = Pools::new();
        let (type_name, payload) = assembled(assemble(&mut pools, &mut source));
        assert_eq!(type_name, "crypto-psbt");
        assert_eq!(payload, b"psbt\xffother message");
        let (progress, step) = source.last_progress().expect("progress was reported");
        assert_eq!(
            progress.accepted, 1,
            "the superseding single frame replaces the partial set's accepted count"
        );
        assert_eq!(
            progress.duplicates, 0,
            "the superseding single frame resets the partial set's duplicate count"
        );
        assert_eq!(progress.total, Some(1));
        assert_eq!(progress.seen, 3, "seen still counts every decoded capture");
        assert_eq!(step, Some(Step::Complete));
    }

    #[test]
    fn invalid_part_cbor_between_valid_frames_is_ignored() {
        let frames = fixture_frames();
        let mut clean_pools = Pools::new();
        let (_, clean_payload) = assembled(assemble(
            &mut clean_pools,
            &mut Scripted::new(vec![Some(frames[0].clone()), Some(frames[1].clone())]),
        ));
        let mut body_buf = vec![0u8; 64];
        let mut body_len = 0;
        shlosilo::encoding::bytewords::encode_minimal_into(
            b"not cbor",
            &mut body_buf,
            &mut body_len,
        )
        .unwrap();
        let body = std::str::from_utf8(&body_buf[..body_len]).unwrap();
        let mut source = Scripted::new(vec![
            Some(frames[0].clone()),
            Some(format!("ur:crypto-psbt/1-2/{body}")),
            Some(frames[1].clone()),
        ]);
        let mut pools = Pools::new();

        let (type_name, payload) = assembled(assemble(&mut pools, &mut source));

        assert_eq!(type_name, "crypto-psbt");
        assert_eq!(payload, clean_payload);
        let (progress, step) = source.last_progress().expect("progress was reported");
        assert_eq!(progress.seen, 3);
        assert_eq!(progress.accepted, 2);
        assert_eq!(progress.ignored, 1);
        assert_eq!(progress.duplicates, 0);
        assert_eq!(progress.total, Some(2));
        assert_eq!(step, Some(Step::Complete));
    }

    #[test]
    fn cancelling_mid_set_leaves_no_session_behind() {
        let frames = fixture_frames();
        // One frame of the set, then the operator gives up.
        let first: Vec<Option<String>> = vec![Some(frames[0].clone()), None];
        let mut frames_source = Scripted::new(first).cancelling_after(1);
        let mut pools = Pools::new();
        match assemble(&mut pools, &mut frames_source) {
            Outcome::Cancelled | Outcome::Stopped => {}
            _ => panic!("cancel is the operator's answer, not a failure"),
        }

        // The same pools, a new session: a partial set from the cancel must not survive.
        // (`with_ws` clears the pools, and the decoder that carried the counts is gone.)
        let (_, payload) = assembled(assemble(
            &mut pools,
            &mut Scripted::new(vec![Some(frames[0].clone()), Some(frames[1].clone())]),
        ));
        assert!(payload.starts_with(b"psbt\xff"));
    }

    #[test]
    fn progress_counts_what_the_scan_page_shows() {
        let frames = fixture_frames();
        let texts: Vec<Option<String>> = vec![
            Some("nothing to see".to_owned()),
            Some(frames[0].clone()),
            Some(frames[0].clone()), // the sender repeating a frame it already sent
            Some(frames[1].clone()),
        ];
        let mut source = Scripted::new(texts);
        let mut pools = Pools::new();
        let _ = assembled(assemble(&mut pools, &mut source));

        let (progress, _) = source.last_progress().expect("progress was reported");
        assert_eq!(progress.seen, 4);
        assert_eq!(progress.accepted, 2, "two distinct frames made the message");
        assert_eq!(
            progress.duplicates, 1,
            "the repeat is a duplicate, not progress"
        );
        assert_eq!(progress.ignored, 1, "the non-UR text is counted, not fatal");
        assert_eq!(
            progress.total,
            Some(2),
            "the first frame declares the set size"
        );
        assert_eq!(
            source.accepted_types,
            ["CRYPTO-PSBT", "CRYPTO-PSBT"],
            "each new frame reports its exact type; the duplicate and non-UR text do not"
        );
    }

    #[test]
    fn a_single_frame_message_reports_one_total_frame() {
        let encoded = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::CryptoPsbt,
            b"psbt\xffsingle frame payload",
        )
        .expect("forms encodes it");
        let mut source = Scripted::new(vec![Some(encoded.as_str().to_owned())]);
        let _ = assembled(assemble(&mut Pools::new(), &mut source));
        assert_eq!(source.last_progress().unwrap().0.total, Some(1));
    }

    /// Product classification in front of the real assembler, with no camera or panel.
    struct ProductCameraFrames {
        texts: Vec<String>,
        next: usize,
        session: Option<shlosilo::types::key_session::KeySession>,
        state: crate::product::ProductUiState,
        accepted_types: Vec<String>,
        actions: Vec<TextAction>,
        notices: Vec<Option<&'static str>>,
    }

    impl ProductCameraFrames {
        fn new(texts: Vec<String>) -> Self {
            Self {
                texts,
                next: 0,
                session: Some(
                    shlosilo::types::key_session::KeySession::from_entropy(
                        b"0123456789abcdef",
                        b"",
                    )
                    .unwrap(),
                ),
                state: crate::product::ProductUiState::new(),
                accepted_types: Vec::new(),
                actions: Vec::new(),
                notices: Vec::new(),
            }
        }
    }

    impl Frames for ProductCameraFrames {
        fn cancelled(&mut self) -> bool {
            self.next >= self.texts.len()
        }

        fn next_bytes(&mut self) -> Option<Zeroizing<Vec<u8>>> {
            let text = self.texts.get(self.next)?.clone();
            self.next += 1;
            Some(Zeroizing::new(text.into_bytes()))
        }

        fn before_ur(&mut self, bytes: &[u8], _accepted: usize) -> TextAction {
            let action = crate::product::handle_text(bytes, &mut self.session, &mut self.state);
            self.actions.push(action);
            self.notices.push(self.state.notice);
            action
        }

        fn accepted_type(&mut self, type_name: &str) {
            self.accepted_types.push(type_name.to_owned());
            self.state.accept_type(type_name);
        }

        fn progress(&mut self, _progress: &Progress, _step: Option<Step>) {}
    }

    #[test]
    fn product_accepted_type_callback_rejects_a_different_type_without_changing_the_session() {
        let frames = fixture_frames();
        let output = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::XmrOutput,
            b"valid single-frame xmr output",
        )
        .expect("forms encodes it");
        let mut source = ProductCameraFrames::new(vec![
            frames[0].clone(),
            output.as_str().to_owned(),
            frames[1].clone(),
        ]);
        let expected_seed = source.session.as_ref().unwrap().seed().expose().to_vec();
        let mut pools = Pools::new();

        let (type_name, payload) = assembled(assemble(&mut pools, &mut source));

        assert_eq!(type_name, "crypto-psbt");
        assert!(payload.starts_with(b"psbt\xff"));
        assert_eq!(
            source.actions,
            [
                TextAction::Pass,
                TextAction::ConsumedWith("WRONG QR"),
                TextAction::Pass,
            ]
        );
        assert_eq!(
            source.notices,
            [None, Some("WRONG QR"), None],
            "the second matching frame clears the intervening wrong-qr notice"
        );
        assert_eq!(
            source.accepted_types,
            ["CRYPTO-PSBT", "CRYPTO-PSBT"],
            "the rejected single-frame output never reaches the assembler"
        );
        assert!(source.state.type_matches_active("crypto-psbt"));
        assert!(!source.state.type_matches_active("xmr-output"));
        assert_eq!(
            source.session.as_ref().unwrap().seed().expose(),
            expected_seed.as_slice()
        );
    }

    #[test]
    fn product_rejected_first_frame_does_not_latch_the_active_type() {
        let output = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::XmrOutput,
            b"valid single-frame xmr output",
        )
        .expect("forms encodes it");
        let mut source = ProductCameraFrames::new(vec![
            "ur:crypto-psbt/not-a-frame".to_owned(),
            output.as_str().to_owned(),
        ]);
        let expected_seed = source.session.as_ref().unwrap().seed().expose().to_vec();
        let mut pools = Pools::new();

        let (type_name, payload) = assembled(assemble(&mut pools, &mut source));

        assert_eq!(type_name, "xmr-output");
        assert_eq!(payload, b"valid single-frame xmr output");
        assert_eq!(source.actions, [TextAction::Pass, TextAction::Pass]);
        assert_eq!(
            source.accepted_types,
            ["xmr-output"],
            "only the assembler-accepted single frame reports its type"
        );
        assert!(source.state.type_matches_active("xmr-output"));
        assert!(!source.state.type_matches_active("crypto-psbt"));
        assert_eq!(
            source.session.as_ref().unwrap().seed().expose(),
            expected_seed.as_slice()
        );
    }

    #[test]
    fn the_two_shapes_are_told_apart_by_the_second_slash() {
        assert!(!is_multipart("ur:psbt/flow-ur-cat"));
        assert!(is_multipart("ur:crypto-psbt/1-2/lpadaocsoncydktam"));
        assert!(is_multipart("UR:CRYPTO-PSBT/109-2/LPCSJ"));
        assert!(!is_multipart("ur:scrypt"));
        assert!(!is_multipart("http://example.com/x"));
    }

    #[test]
    fn pool_layout_bytes_match_an_allocated_pool() {
        assert_eq!(Pools::layout_bytes(), Pools::new().total_bytes());
    }

    #[test]
    fn the_pools_are_big_enough_for_forms_layout() {
        let pools = Pools::new();
        let layout = UrDecodeWsLayout::compute();
        // The decoder bounds-checks these against its own needs; what is pinned here is that
        // the derived lengths are at least the layout's own spans (never rounded down).
        assert!(pools.message.len() >= layout.equations - layout.message);
        assert!(pools.equations.len() >= layout.index_scratch - layout.equations);
        assert!(pools.scratch.len() >= layout.handle - layout.scratch);
        assert_eq!(pools.index_scratch.len(), source_fragments_max());
        assert!(pools.total_bytes() > 0);
    }
}
