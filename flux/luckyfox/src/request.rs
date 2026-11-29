//! This carrier's inbound transport: a file of `ur:` frames, decoded with forms' zero-heap
//! fountain decoder over pools the carrier owns.
//!
//! M3 wires the SC3336 camera (`/dev/video11`, MIPI) and a QR reader; until then `--in
//! <path>` stands in for it, in exactly the format `flux/desktop` reads: one frame per line,
//! a comment or a blank line ignored, either one single-frame URI (`ur:<type>/<body>`) or a
//! whole multi-frame set (`ur:<type>/<seq>-<total>/<body>`, any order — a fountain decoder
//! is order-free and tolerates duplicates, and peer wallets do emit both shapes).
//!
//! # Why `with_ws` and not `ur_decode_ws_place`
//!
//! Both are forms' device paths: no allocation inside the decoder, pools provided by the
//! caller. `ur_decode_ws_place` carves the handle *and* its pools out of one `&mut [u8]` and
//! hands back a raw pointer, which every caller today dereferences in an `unsafe` block
//! (`flux/desktop`, `flux/pico2`'s console). `UrMultipartDecoder::with_ws` is the same
//! construction over *typed, caller-owned* pools — the shape the fuzz target calls "the
//! production shape" — and it is safe. This crate carries no `unsafe` of its own (`panel.rs`'s
//! spidev ioctls are the only ones in the tree) and M2 does not add any: the pools live in
//! [`Pools`], which is allocated once at start-up and reused.
//!
//! The one thing that comes from forms' layout rather than from a constant here: the pool
//! *sizes*. [`Pools::new`] reads them out of [`UrDecodeWsLayout`], the layout forms publishes
//! for its own placement, so a profile change moves both carves together — a second home for
//! a size is how a capacity check and a carve drift apart.
//!
//! # One request per run
//!
//! [`RequestSource::take`] answers the staged request once and `None` after that. The shell
//! calls `next_request` once per run (one run signs one request), so the second answer is
//! never reached by the flow; it exists because `None` is what the seam means by "there is
//! nothing to hand over", and a transport that kept returning the same bytes would let a
//! future loop sign one request twice.

use std::fs;
use std::path::PathBuf;

use shlosilo::encoding::fountain::{source_fragments_max, FountainWs, IdxKey, IdxSet};
use shlosilo::error::{ShlosiloError, ShlosiloErrorCode, ShlosiloErrorKind};
use shlosilo::failure_text;
use shlosilo::types::caps;
use shlosilo::ur::ur_decode;
use shlosilo::ur::ur_multipart::{UrDecodeWsLayout, UrMultipartDecoder};

/// The decoder's pools, owned by this carrier and allocated once.
///
/// Field order and element types are [`FountainWs`]'s, because that is what
/// [`UrMultipartDecoder::with_ws`] borrows. The decoder itself cannot live here: it holds
/// `&mut` slices of these pools, i.e. it borrows the struct that would contain it.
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
}

impl Default for Pools {
    fn default() -> Self {
        Pools::new()
    }
}

/// Where a request comes from.
pub struct RequestSource {
    /// `None` in modes that hand the shell no request (the bring-up pages).
    path: Option<PathBuf>,
    pools: Pools,
    staged: Option<(String, Vec<u8>)>,
    taken: bool,
}

impl RequestSource {
    /// A transport with nothing behind it: `take` answers `None`.
    pub fn none() -> RequestSource {
        RequestSource {
            path: None,
            pools: Pools::new(),
            staged: None,
            taken: false,
        }
    }

    /// A transport reading `path` (one `ur:` frame per line).
    pub fn file(path: impl Into<PathBuf>) -> RequestSource {
        RequestSource {
            path: Some(path.into()),
            pools: Pools::new(),
            staged: None,
            taken: false,
        }
    }

    /// Bytes the decode pools hold.
    pub fn pool_bytes(&self) -> usize {
        self.pools.total_bytes()
    }

    /// Hand out the request once; `None` afterwards (and when the file does not decode).
    ///
    /// A transport failure prints one ASCII line on stderr naming the file and forms' fixed
    /// words for the class, and answers `None` — the shell reads that as "nothing to review",
    /// which is the honest outcome of a request that never assembled. No payload byte and no
    /// error code reaches the message (`failure_text`'s split-code red line).
    pub fn take(&mut self) -> Option<(&str, &[u8])> {
        if self.taken || self.path.is_none() {
            self.taken = true;
            return None;
        }
        self.taken = true;
        match self.decode() {
            Ok(staged) => self.staged = Some(staged),
            Err(message) => {
                eprintln!("{message}");
                return None;
            }
        }
        self.staged
            .as_ref()
            .map(|(type_name, payload)| (type_name.as_str(), payload.as_slice()))
    }

    /// Read the file and decode it into (type name, payload).
    fn decode(&mut self) -> Result<(String, Vec<u8>), String> {
        let path = self
            .path
            .clone()
            .ok_or_else(|| String::from("no request path (--in)"))?;
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        // Every `ur:` line is a frame. Trimming and case-insensitivity are the carrier's
        // job: QR alphanumeric mode carries no lowercase, so a photographed dump may be
        // upper-cased (the fixture from Sparrow is).
        let frames: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.len() > 3 && line[..3].eq_ignore_ascii_case("ur:"))
            .collect();
        if frames.is_empty() {
            return Err(format!("{}: no ur: line", path.display()));
        }

        if frames.iter().any(|frame| is_multipart(frame)) {
            if let Some(odd) = frames.iter().find(|frame| !is_multipart(frame)) {
                return Err(format!(
                    "{}: mixed shapes -- single-frame {odd:?} next to multi-frame frames",
                    path.display()
                ));
            }
            return self.assemble(&frames);
        }

        if frames.len() > 1 {
            return Err(format!(
                "{}: {} single-frame ur: lines; one request is one line (or a multi-frame set)",
                path.display(),
                frames.len()
            ));
        }
        let line = frames[0];
        let (type_name, body) = line[3..]
            .split_once('/')
            .ok_or_else(|| format!("{}: not a ur:<type>/<body> string", path.display()))?;
        if body.contains('/') {
            // Unreachable: that is the multi-frame shape handled above. Kept as a refusal so
            // a future shape change fails loudly instead of decoding as one frame.
            return Err(format!("ur:{type_name}: not a single-frame request"));
        }
        let decoded = ur_decode::decode(line).map_err(|e| words(e.kind))?;
        Ok((type_name.to_owned(), decoded.as_ref().to_vec()))
    }

    /// Assemble one request from a multi-frame set.
    ///
    /// Any order and duplicates are legal (that is what a fountain codec is for); a set that
    /// never completes, a frame whose body does not decode and frames whose sequence
    /// metadata contradict their own part are all forms' errors, and each becomes fixed
    /// words here.
    fn assemble(&mut self, frames: &[&str]) -> Result<(String, Vec<u8>), String> {
        // Field-level borrows: the decoder borrows the pools, `scratch` is a disjoint pool,
        // and the payload is copied out into a Vec that is not borrowed from either.
        let Pools {
            decoded,
            buffer,
            queue,
            received,
            message,
            equations,
            index_scratch,
            scratch,
        } = &mut self.pools;
        let mut decoder = UrMultipartDecoder::with_ws(FountainWs {
            decoded,
            buffer,
            queue,
            received,
            message,
            equations,
            index_scratch,
        });
        for frame in frames {
            // `receive_frame_with` and not `receive_frame`: the caller-scratch entry point is
            // the one that allocates nothing, which is the whole point of these pools.
            decoder
                .receive_frame_with(frame, scratch)
                .map_err(|e| words(e.kind))?;
        }
        if !decoder.complete() {
            // Frames missing (or too few distinct ones): the session never assembled. forms'
            // word for a torn container is the "re-scan the request" one, which is the
            // operator's actual next move.
            return Err(words(ShlosiloErrorKind::UrPayloadInvalidCbor));
        }
        let type_name = decoder
            .ur_type()
            .ok_or_else(|| words(ShlosiloErrorKind::UrPayloadUnknownType))?
            .to_owned();
        // `payload_len` is the assembled *message* length (content plus a CBOR byte-string
        // shell, if the sender shelled it); `payload_into` strips the shell and reports the
        // content length. Both come from forms, so no size is guessed here.
        let needed = decoder
            .payload_len()
            .map_err(|e| words(e.kind))?
            .ok_or_else(|| words(ShlosiloErrorKind::UrPayloadInvalidCbor))?;
        let mut payload = vec![0u8; needed];
        let written = decoder
            .payload_into(&mut payload)
            .map_err(|e| words(e.kind))?
            .ok_or_else(|| words(ShlosiloErrorKind::UrPayloadInvalidCbor))?;
        payload.truncate(written);
        Ok((type_name, payload))
    }
}

/// `ur:<type>/<seq>-<total>/<body>` — the shape the fountain decoder takes.
///
/// The single-frame shape (`ur:<type>/<body>`) has no second `/`; that is forms' own rule
/// (`ur_decode::decode` refuses a body containing `/` and the fountain parser refuses a
/// missing sequence segment), restated here only to route a line to the right decoder.
fn is_multipart(uri: &str) -> bool {
    let rest = match uri.get(..3) {
        Some(prefix) if prefix.eq_ignore_ascii_case("ur:") => &uri[3..],
        _ => return false,
    };
    rest.split_once('/')
        .is_some_and(|(_, body)| body.contains('/'))
}

/// forms' fixed words for a failure class — the only vocabulary this transport may print.
fn words(kind: ShlosiloErrorKind) -> String {
    let code = ShlosiloErrorCode::from_shlosilo_error(ShlosiloError::new(kind));
    failure_text::sign_failure_text(code)
        .to_str()
        // Fallback keeps fail-closed if forms' CStr ever stops being UTF-8.
        .unwrap_or("sign failed")
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn a_transport_with_no_file_hands_over_nothing() {
        let mut source = RequestSource::none();
        assert!(source.take().is_none());
        // Still nothing on the second call: "one request per run" is not a latch that
        // invents a request.
        assert!(source.take().is_none());
    }

    #[test]
    fn shapes_are_routed_by_the_second_slash() {
        assert!(!is_multipart("ur:psbt/flow-ur-cat"));
        assert!(is_multipart("ur:crypto-psbt/1-2/lpadaocsoncydktam"));
        assert!(!is_multipart("ur:scrypt"));
        assert!(!is_multipart("http://example.com/x"));
    }
}
