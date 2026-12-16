//! UR multipart state machine (R3 route A revised, 2026-08-31) — L2 boundary adapter layer
//!
//! L1 `encoding::fountain` provides pure-function fragmentation/reassembly; this module adds:
//! - UR string frame wrapping (`ur:<type>/<seq>-<count>/<bytewords-minimal>`, aligned with BCR-2020-06)
//! - Stateful `&mut self` Encoder/Decoder (alloc allowed, **never crosses FFI** — the FFI side uses typed handles)
//! - Budget guards: payload limit / frame string limit / total frame limit on the decode side
//!
//! The single-frame channel (small transactions emitted directly as one large QR) keeps using `ur_encode::encode` — this module only handles multipart.

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;
#[cfg(test)]
extern crate std;

use crate::encoding::bytewords;
use crate::encoding::fountain::{
    FountainDecoder, FountainEncoder, FountainError, FountainWs, IdxKey, IdxSet, Part,
    MAX_INBOUND_SEQUENCE_COUNT,
};
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::limits::UR_OUTBOUND_FRAGMENTS_MAX;
use crate::ur::ur_encode::UrTypeTag;

fn err(kind: ShlosiloErrorKind) -> ShlosiloError {
    ShlosiloError::new(kind)
}

/// Map a fountain failure to the wrapper's error class and whether the session must be reset.
///
/// Input contradictions are rejected before mutation and keep the active set. Capacity and
/// internal failures may leave partial state, so they reset; internal failures are fatal rather
/// than ignorable because product filtering may still retain the old active type.
fn fountain_error_policy(error: FountainError) -> (ShlosiloErrorKind, bool) {
    match error {
        FountainError::OutputTooSmall => (ShlosiloErrorKind::BufferTooSmall, true),
        FountainError::BudgetExceeded => (ShlosiloErrorKind::UrPayloadTooLarge, true),
        FountainError::InconsistentPart
        | FountainError::EmptyPart
        | FountainError::InvalidFragmentLen => (ShlosiloErrorKind::EncodingInvalidFormat, false),
        FountainError::EmptyMessage
        | FountainError::InvalidPadding
        | FountainError::ExpectedItem => (ShlosiloErrorKind::InvariantViolation, true),
    }
}

/// P1-02 (audit #4): wire u64 → usize fallible conversion — anything above usize::MAX is rejected outright,
/// forbidding silent `as usize` truncation (dangerous semantics on 32-bit Thumb targets).
fn wire_len(n: u64) -> Result<usize> {
    usize::try_from(n)
        .ok()
        .filter(|&v| v <= MULTIPART_FRAME_MAX_LEN * 4)
        .ok_or_else(|| err(ShlosiloErrorKind::UrPayloadTooLarge))
}

/// Multipart **inbound** payload limit — the decoder's reassembly budget.
/// The platform profile's `ur_payload_max`; `build.rs` keeps the payload and its
/// maximum wire message inside the inbound fragment cap and real decoder pools.
/// Outbound encoding deliberately uses the larger signed-artifact budget instead.
pub const MULTIPART_PAYLOAD_MAX_LEN: usize = crate::limits::UR_PAYLOAD_MAX;
// The platform profile (`limits/<profile>.toml`) is the source of truth:
// any drift between this constant and the generated ceiling is a build error.

/// Fountain **part number** budget (the URI's `seq` field), independent of the
/// fragment **count**. BC-UR lets a fountain encoder keep emitting mixed parts
/// forever, so real wallets climb past any small bound: Sparrow's animation was
/// measured at seq 259 with count 2 (2026-11-04). Only a sanity bound belongs
/// here — the actual DoS guards are MAX_INBOUND_SEQUENCE_COUNT (fragment count, u16
/// index domain), MAX_TOTAL_FRAMES and the retained-bytes budget.
pub(crate) const MAX_SEQUENCE_NUMBER: usize = 1 << 20;
/// Message budget on the wire: content + the longest definite CBOR byte-string
/// shell head (0x5b + 8B length). Bytes-type UR messages are the CBOR
/// serialization (shell ++ content), so the MESSAGE can exceed the content cap
/// by the shell head (2026-10-12 multipart shell parity).
pub const MULTIPART_MESSAGE_MAX_LEN: usize = MULTIPART_PAYLOAD_MAX_LEN + 9;
const _: () = assert!(
    MULTIPART_MESSAGE_MAX_LEN == MULTIPART_PAYLOAD_MAX_LEN + crate::limits::MESSAGE_SHELL_MAX_LEN
);
/// Single-frame string limit: fixed 40 KiB wire ceiling for bytewords plus wrapper.
pub const MULTIPART_FRAME_MAX_LEN: usize = 40960;
/// Single-frame payload limit (the single-frame large-QR channel goes through ur_encode::encode; only fragmentation here)
pub const DEFAULT_FRAGMENT_LEN: usize = crate::limits::UR_ENCODE_FRAGMENT_LEN;

/// Z2.4c-4: part-CBOR decode scratch (fragment payload + CBOR wrapper headroom)
pub(crate) const PART_CBOR_SCRATCH_MAX: usize = crate::encoding::fountain::PART_DATA_MAX + 64;

// ─── Encoder ───────────────────────────────────────────────────────

/// Stateful multipart encoder. `next_frame_into()` produces URI frame text into a
/// caller buffer; XMR re-scan scenarios use `next_cyclic_frame_into()`.
pub struct UrMultipartEncoder<'a, const N: usize = UR_OUTBOUND_FRAGMENTS_MAX> {
    inner: FountainEncoder<'a, N>,
    /// Z2.4c: fixed-cap (registry type tokens are short ascii-alnum/hyphen strings)
    type_name: heapless::String<32>,
}

impl<'a> UrMultipartEncoder<'a> {
    /// Production outbound encoder. Content is bounded by the signed-artifact
    /// budget and fragment count by `UR_OUTBOUND_FRAGMENTS_MAX`.
    pub fn new(type_name: &str, payload: &'a [u8], max_fragment_len: usize) -> Result<Self> {
        Self::new_with_cap(type_name, payload, max_fragment_len)
    }
}

impl<'a, const N: usize> UrMultipartEncoder<'a, N> {
    /// Construct an encoder with an explicit fragment-count capacity. Production
    /// callers use [`UrMultipartEncoder::new`]; inbound test fixtures pass
    /// `UR_INBOUND_FRAGMENTS_MAX` so frame generation cannot borrow outbound room.
    pub fn new_with_cap(
        type_name: &str,
        payload: &'a [u8],
        max_fragment_len: usize,
    ) -> Result<Self> {
        if payload.len() > crate::types::caps::SIGN_OUTPUT_BUF_MAX_LEN {
            return Err(err(ShlosiloErrorKind::UrPayloadTooLarge));
        }
        let type_ok = !type_name.is_empty()
            && type_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !type_ok {
            return Err(err(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let mut type_name_buf = heapless::String::new();
        type_name_buf
            .push_str(type_name)
            .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))?;
        // Bytes-type UR semantics (2026-10-12): the fountain MESSAGE is the
        // CBOR serialization = byte-string shell ++ content. Cake's real
        // multipart xmr-output message carries the shell and monero_c's import
        // side runs `decodeBytes` on the reassembled message -- multipart
        // outbound must therefore be shelled exactly like single-frame
        // outbound (the earlier "fountain vectors use bare messages" reading
        // was the fountain-layer test corpus, not a type convention).
        //
        // The key/path registries are the exception, and the rule is the SAME
        // one `ur_encode::message_is_cbor_item` applies to single frames: the
        // message IS the CBOR map, so shelling it puts a byte string where the
        // peer expects a map. This wrapper used to shell unconditionally, which
        // is why Sparrow rejected our animated `crypto-account` export with
        // "invalid CBOR in UR" while the identical payload as a single QR was
        // accepted (2026-11-12, reproduced against hummingbird's own decoder:
        // "class ByteString cannot be cast to class Map").
        let mut head = [0u8; 5];
        let hn = match UrTypeTag::from_name(type_name) {
            // Unknown names keep the bytes-type shell: that is the only reading
            // with a track record on this path (xmr-* and crypto-psbt).
            UrTypeTag::Unknown => crate::ur::ur_shell::shell_head(payload.len(), &mut head)
                .map_err(|_| err(ShlosiloErrorKind::UrPayloadTooLarge))?,
            tag if crate::ur::ur_encode::message_is_cbor_item(tag) => 0,
            _ => crate::ur::ur_shell::shell_head(payload.len(), &mut head)
                .map_err(|_| err(ShlosiloErrorKind::UrPayloadTooLarge))?,
        };
        Ok(Self {
            inner: FountainEncoder::new_with_prefix(&head[..hn], payload, max_fragment_len)
                .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))?,
            type_name: type_name_buf,
        })
    }

    pub fn fragment_count(&self) -> usize {
        self.inner.fragment_count()
    }

    /// Next frame URI (`ur:<type>/<seq>-<count>/<bytewords>`) into a caller buffer (Z2.4c
    /// C-class policy); returns the length written. `scratch` holds the intermediate part
    /// CBOR (caller-sized ≥ part wire size); overflow anywhere raises an explicit error.
    pub fn next_frame_into(&mut self, scratch: &mut [u8], out: &mut [u8]) -> Result<usize> {
        let part = self
            .inner
            .next_part()
            .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))?;
        self.frame_of_into(&part, scratch, out)
    }

    /// XMR cyclic re-scan frame (seq wraps back to 1 at the top)
    pub fn next_cyclic_frame_into(&mut self, scratch: &mut [u8], out: &mut [u8]) -> Result<usize> {
        let part = self
            .inner
            .next_cyclic_part()
            .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))?;
        self.frame_of_into(&part, scratch, out)
    }

    fn frame_of_into(&self, part: &Part, scratch: &mut [u8], out: &mut [u8]) -> Result<usize> {
        let mut cn = 0usize;
        part.to_cbor_into(scratch, &mut cn)?;
        let mut n = 0usize;
        {
            use crate::types::push::{push_byte, push_dec, push_slice};
            push_slice(out, &mut n, b"ur:")?;
            push_slice(out, &mut n, self.type_name.as_bytes())?;
            push_byte(out, &mut n, b'/')?;
            push_dec(out, &mut n, part.sequence as u64)?;
            push_byte(out, &mut n, b'-')?;
            push_dec(out, &mut n, part.sequence_count as u64)?;
            push_byte(out, &mut n, b'/')?;
        }
        bytewords::encode_minimal_into(&scratch[..cn], out, &mut n)?;
        if n > MULTIPART_FRAME_MAX_LEN {
            return Err(err(ShlosiloErrorKind::EncodingBufferOverflow));
        }
        Ok(n)
    }

    /// Test/legacy convenience (allocates). Production paths use `next_frame_into`.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn next_frame(&mut self) -> Result<alloc::string::String> {
        let mut scratch = alloc::vec![0u8; PART_CBOR_SCRATCH_MAX];
        let mut out = alloc::vec![0u8; MULTIPART_FRAME_MAX_LEN];
        let n = self.next_frame_into(&mut scratch, &mut out)?;
        alloc::string::String::from_utf8(out[..n].to_vec())
            .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))
    }

    /// Test/legacy convenience (allocates). Production paths use `next_cyclic_frame_into`.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn next_cyclic_frame(&mut self) -> Result<alloc::string::String> {
        let mut scratch = alloc::vec![0u8; PART_CBOR_SCRATCH_MAX];
        let mut out = alloc::vec![0u8; MULTIPART_FRAME_MAX_LEN];
        let n = self.next_cyclic_frame_into(&mut scratch, &mut out)?;
        alloc::string::String::from_utf8(out[..n].to_vec())
            .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))
    }
}

// ─── Frame parsing (pure functions, for Decoder and tests) ──────────────────────────

/// Parse one frame URI → (type, seq, seq_count, part CBOR bytes)
/// Shape: `ur:<type>/<seq>-<count>/<body>`; single frame (no seq segment) returns Err(NotMultipart)
pub(crate) fn parse_frame<'a>(uri: &'a str, scratch: &'a mut [u8]) -> Result<Frame<'a>> {
    // Case-insensitive on purpose: QR alphanumeric mode has no lowercase, so
    // encoders (Sparrow among them) upper-case the whole UR; the decoder owns
    // the case folding.
    let rest = match uri.get(..3) {
        Some(p) if p.eq_ignore_ascii_case("ur:") => &uri[3..],
        _ => return Err(err(ShlosiloErrorKind::UrPayloadInvalidCbor)),
    };
    let (type_name, rest) = rest
        .split_once('/')
        .ok_or_else(|| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?;
    if type_name.is_empty()
        || !type_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        return Err(err(ShlosiloErrorKind::UrPayloadUnknownType));
    }
    // seq-count segment optional: absent → single frame
    match rest.split_once('/') {
        None => Err(err(ShlosiloErrorKind::EncodingInvalidFormat)), // single frames go through ur_decode::decode
        Some((seq_str, body)) => {
            let (seq, count) = seq_str
                .split_once('-')
                .ok_or_else(|| err(ShlosiloErrorKind::EncodingInvalidFormat))?;
            let seq: usize = seq
                .parse()
                .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))?;
            let count: usize = count
                .parse()
                .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))?;
            // P0-B (2026-09-01): seq > count is a standard fountain mixed redundancy frame
            // (BC-UR semantics: sequence_count = original fragment count, seq starting at count+1 is redundancy),
            // no longer rejected — otherwise the decoder would reject its own encoder\'s redundancy frames.
            // The seq limit is only a resource budget (guards unbounded growth during long scans), not protocol semantics.
            // Audit #5 P1-01: two layers of budget unified — seq ≤ MAX_SEQUENCE_NUMBER
            // while count ≤ MAX_INBOUND_SEQUENCE_COUNT; fountain redundancy frames may
            // legally climb past count.
            if seq == 0
                || count == 0
                || count > MAX_INBOUND_SEQUENCE_COUNT
                || seq > MAX_SEQUENCE_NUMBER
            {
                return Err(err(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            let n = bytewords::decode_minimal_into(body, scratch)?;
            Ok(Frame {
                type_name,
                sequence: seq,
                sequence_count: count,
                part_cbor: &scratch[..n],
            })
        }
    }
}

/// A parsed frame
pub(crate) struct Frame<'a> {
    pub type_name: &'a str,
    pub sequence: usize,
    pub sequence_count: usize,
    pub part_cbor: &'a [u8],
}

/// Part CBOR decoding (aligned with the to_cbor shape; reuses the X1-hardened cbor decoder)
pub(crate) fn part_from_cbor(bytes: &[u8]) -> Result<Part> {
    let item = crate::encoding::cbor::decode(bytes)
        .map_err(|_| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?;
    let arr = item
        .as_array()
        .map_err(|_| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?;
    if arr.len() != 5 {
        return Err(err(ShlosiloErrorKind::UrPayloadInvalidCbor));
    }
    // P1-02 (audit #4): wire u64 → usize/u32 all fallible, silent narrowing forbidden
    // (dangerous truncation semantics on 32-bit Thumb); message_length is bounded by the payload budget
    let sequence = wire_len(
        arr.get(0)
            .ok_or_else(|| err(ShlosiloErrorKind::UrPayloadInvalidCbor))??
            .as_uint()
            .map_err(|_| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?,
    )?;
    let sequence_count = wire_len(
        arr.get(1)
            .ok_or_else(|| err(ShlosiloErrorKind::UrPayloadInvalidCbor))??
            .as_uint()
            .map_err(|_| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?,
    )?;
    let message_length = wire_len(
        arr.get(2)
            .ok_or_else(|| err(ShlosiloErrorKind::UrPayloadInvalidCbor))??
            .as_uint()
            .map_err(|_| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?,
    )?;
    let checksum = u32::try_from(
        arr.get(3)
            .ok_or_else(|| err(ShlosiloErrorKind::UrPayloadInvalidCbor))??
            .as_uint()
            .map_err(|_| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?,
    )
    .map_err(|_| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?;
    let data = arr
        .get(4)
        .ok_or_else(|| err(ShlosiloErrorKind::UrPayloadInvalidCbor))??
        .as_bytes()
        .map_err(|_| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?;
    // P0-B: allow sequence > sequence_count (fountain mixed redundancy frames); limit same as parse_frame
    if sequence == 0
        || sequence_count == 0
        || sequence_count > MAX_INBOUND_SEQUENCE_COUNT
        || sequence > MAX_SEQUENCE_NUMBER
    {
        return Err(err(ShlosiloErrorKind::UrPayloadInvalidCbor));
    }
    // P1-02: message_length budget — enforced on the decoder side (before the fix only the encoder side checked)
    if message_length == 0 || message_length > MULTIPART_MESSAGE_MAX_LEN {
        return Err(err(ShlosiloErrorKind::UrPayloadTooLarge));
    }
    // P1-02: fragment/count/message mutually validated —
    // fragment data must not exceed the budget; when seq>=1, message >= (count-1)*data + 1 (the last piece may be shorter),
    // and message <= count*data (padding allowed, but too small means the wire lied)
    let dlen = data.len();
    if dlen == 0 || dlen > MULTIPART_PAYLOAD_MAX_LEN {
        return Err(err(ShlosiloErrorKind::UrPayloadTooLarge));
    }
    // Single piece completes: data.len() must be >= message_length (holds when the last piece is shorter than a fragment)
    // Multiple pieces: message_length must fit between the shortest legal final fragment and
    // count full fragments. Saturating arithmetic keeps forged wire values from overflowing.
    if sequence_count > 1 {
        let minimum = sequence_count
            .saturating_sub(1)
            .saturating_mul(dlen)
            .saturating_add(1);
        let maximum = sequence_count.saturating_mul(dlen);
        if message_length < minimum || message_length > maximum {
            return Err(err(ShlosiloErrorKind::UrPayloadInvalidCbor));
        }
    }
    if sequence_count == 1 && dlen < message_length {
        return Err(err(ShlosiloErrorKind::UrPayloadInvalidCbor));
    }
    Ok(Part {
        sequence,
        sequence_count,
        message_length,
        checksum,
        data: heapless::Vec::from_slice(data)
            .map_err(|_| err(ShlosiloErrorKind::UrPayloadTooLarge))?,
    })
}

// ─── Decoder ───────────────────────────────────────────────────────

/// Stateful multipart decoder. Feed frames one by one with `receive_frame()`, drive the UI with `progress()`,
/// after `complete()` take the result via `payload()` (read-only borrow — clone/copy within budget when the caller needs ownership).
/// Audit #5 P1-01: cumulative retained memory budget for the session — when the total bytes of Part.data across
/// decoded/buffer/queue exceed this value = abnormal session, reset to clear (an attacker cannot hold memory long-term).
/// The retained-byte budget scales with the profile-derived inbound payload; the
/// 2× margin covers fountain elimination intermediate states and shell bytes.
pub const MULTIPART_SESSION_RETAINED_MAX: usize = MULTIPART_PAYLOAD_MAX_LEN * 2;

/// Z3.3c: UR handle workspace layouts — the single source of truth behind the
/// `shlosilo_ur_*_ws_len()` queries and the in-place placement (the C-ABI
/// workspace contract-3 pattern from Z3.3b). A workspace must stay at a stable
/// address from placement until `*_free`, which only drops the value in place —
/// the memory itself belongs to the caller (Z6: no allocator involved).
pub struct UrDecodeWsLayout {
    pub align: usize,
    /// Pool segment offsets — part of the contract surface (invariants 1/5).
    pub decoded: usize,
    pub buffer: usize,
    pub queue: usize,
    pub received: usize,
    /// Fragment arenas (5b).
    pub message: usize,
    pub equations: usize,
    /// Index/sampler scratch (6b).
    pub index_scratch: usize,
    /// Frame CBOR scratch (v1: per-call allocations out of the UR receive path).
    pub scratch: usize,
    pub handle: usize,
    pub total: usize,
    /// T1-02 (2026-11-19 audit, closed 2026-11-20): the five spans that the free path must wipe, as
    /// (offset, len) pairs. Exposing the LENGTHS - not just the offsets - is what makes a full-length
    /// wipe assertion possible; deriving them from neighbouring offsets would be wrong, because three
    /// non-sensitive arenas (message, equations, index_scratch) sit between `received` and `scratch`.
    pub sensitive_spans: [(usize, usize); 5],
}

fn ur_next(off: &mut usize, align: usize, size: usize) -> usize {
    let start = (*off + align - 1) & !(align - 1);
    *off = start + size;
    start
}

impl UrDecodeWsLayout {
    pub fn compute() -> Self {
        use crate::types::caps as c;
        // Phase 5b: pools carry metadata only; fragment bytes live in two arenas.
        type DP = Option<usize>;
        type BP = Option<(IdxSet, usize)>;
        type RS = Option<IdxKey>;
        let align =
            core::mem::align_of::<UrMultipartDecoder<'static>>().max(core::mem::align_of::<BP>());
        let mut off = 0usize;
        let decoded_len = core::mem::size_of::<DP>() * c::UR_WS_DECODED_SLOTS;
        let decoded = ur_next(&mut off, core::mem::align_of::<DP>(), decoded_len);
        let buffer_len = core::mem::size_of::<BP>() * c::UR_WS_BUFFER_SLOTS;
        let buffer = ur_next(&mut off, core::mem::align_of::<BP>(), buffer_len);
        let queue_len = core::mem::size_of::<DP>() * c::UR_WS_QUEUE_SLOTS;
        let queue = ur_next(&mut off, core::mem::align_of::<DP>(), queue_len);
        let received_len = core::mem::size_of::<RS>() * c::UR_WS_RECEIVED_SLOTS;
        let received = ur_next(&mut off, core::mem::align_of::<RS>(), received_len);
        // Fragment arenas (phase 5b): `message` holds the reassembled originals,
        // `equations` the unsolved XOR accumulations.
        let message = ur_next(&mut off, 1, crate::encoding::fountain::message_arena_len());
        let equations = ur_next(
            &mut off,
            1,
            crate::encoding::fountain::equation_arena_len(c::UR_WS_BUFFER_SLOTS),
        );
        // Sampler/index scratch (phase 6b): u16 per possible source fragment.
        let index_scratch = ur_next(
            &mut off,
            core::mem::align_of::<u16>(),
            core::mem::size_of::<u16>() * crate::limits::UR_INBOUND_FRAGMENTS_MAX,
        );
        let scratch_len = crate::ur::ur_multipart::PART_CBOR_SCRATCH_MAX;
        let scratch = ur_next(&mut off, 1, scratch_len);
        let handle = ur_next(
            &mut off,
            core::mem::align_of::<UrMultipartDecoder<'static>>(),
            core::mem::size_of::<UrMultipartDecoder<'static>>(),
        );
        let content = ur_next(&mut off, align, 0);
        // slop so ANY base address satisfies the alignment (contract 3: the
        // query's number covers the real carve for any pointer the caller has)
        let total = content + align - 1;
        UrDecodeWsLayout {
            align,
            decoded,
            buffer,
            queue,
            received,
            message,
            equations,
            index_scratch,
            scratch,
            handle,
            total,
            sensitive_spans: [
                (decoded, decoded_len),
                (buffer, buffer_len),
                (queue, queue_len),
                (received, received_len),
                (scratch, scratch_len),
            ],
        }
    }
}

/// v1 contract 5: zero every sensitive span (decoded parts, buffers, queue,
/// received bitsets, frame scratch). The handle is dropped separately.
/// # Safety
/// `base` must be the workspace base from `ur_decode_ws_place` (or the
/// shell's leaked workspace) and exclusive to the caller.
pub unsafe fn ur_decode_ws_zeroize(base: *mut u8) {
    if base.is_null() {
        return;
    }
    let l = UrDecodeWsLayout::compute();
    unsafe {
        for (off, len) in [
            (l.decoded, l.buffer - l.decoded),
            (l.buffer, l.queue - l.buffer),
            (l.queue, l.received - l.queue),
            (l.received, l.scratch - l.received),
            (l.scratch, PART_CBOR_SCRATCH_MAX),
        ] {
            let span = core::slice::from_raw_parts_mut(base.add(off), len);
            for b in span.iter_mut() {
                // Volatile write (DSE-proof wipe): a plain `*b = 0` here is a
                // dead store the optimizer may drop (pool #22) - same walk as
                // `flux/keysource` se.rs::wipe_bytes.
                core::ptr::write_volatile(b, 0);
            }
        }
    }
    // Keep the volatile wipes ordered against later non-volatile code.
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Z3.3c: encode-handle workspace length (aligned encoder state).
pub fn ur_encode_ws_len() -> usize {
    let a = core::mem::align_of::<UrMultipartEncoder<'static>>();
    core::mem::size_of::<UrMultipartEncoder<'static>>() + a - 1
}

/// Z3.3c: decode-handle workspace length (pools + handle, alignment slop
/// included) — single source with `ur_decode_ws_place` (contract 3).
pub fn ur_decode_ws_len() -> usize {
    UrDecodeWsLayout::compute().total
}

/// Place an encoder into caller workspace (Z3.3c). `None` when `buf` is too
/// small. Contract: the workspace must stay at a stable address until
/// `shlosilo_ur_encode_free` (drops the value in place; no deallocation).
pub fn ur_encode_place<'a>(
    buf: &'a mut [u8],
    enc: UrMultipartEncoder<'a>,
) -> Option<*mut UrMultipartEncoder<'a>> {
    if buf.len() < ur_encode_ws_len() {
        return None;
    }
    let a = core::mem::align_of::<UrMultipartEncoder<'a>>();
    let addr = (buf.as_mut_ptr() as usize + a - 1) & !(a - 1);
    let slot = addr as *mut UrMultipartEncoder<'a>;
    // SAFETY: slot lies inside buf (checked above + slop), properly aligned;
    // the value moves into caller-owned memory per the Z3.3c contract.
    unsafe { core::ptr::write(slot, enc) };
    Some(slot)
}

/// Place a decoder (with its pools carved from the same workspace) into caller
/// workspace (Z3.3c). `None` when `buf` is too small. Contract: the workspace
/// must stay at a stable address until `shlosilo_ur_decode_free` — the handle
/// borrows its own pools (self-referential; the stability is the caller's
/// side of the contract).
pub fn ur_decode_ws_place(buf: &mut [u8]) -> Option<*mut UrMultipartDecoder<'static>> {
    use crate::types::caps as c;
    let l = UrDecodeWsLayout::compute();
    if buf.len() < l.total {
        return None;
    }
    let base = ((buf.as_mut_ptr() as usize + l.align - 1) & !(l.align - 1)) as *mut u8;
    // SAFETY: offsets come from UrDecodeWsLayout::compute (the same computation
    // the ws_len query reports — contract 3); spans are disjoint by layout.
    // Every Option slot is initialized to None through RAW writes BEFORE any
    // typed reference exists (no reference to uninit memory is ever created).
    // The 'static lifetimes are fabricated under the caller-stability
    // contract documented above.
    unsafe {
        macro_rules! init_slots {
            ($ptr:expr, $n:expr, $ty:ty) => {{
                let p = $ptr as *mut $ty;
                for i in 0..$n {
                    core::ptr::write(p.add(i), None);
                }
                core::slice::from_raw_parts_mut(p, $n)
            }};
        }
        let decoded = init_slots!(base.add(l.decoded), c::UR_WS_DECODED_SLOTS, Option<usize>);
        let buffer = init_slots!(
            base.add(l.buffer),
            c::UR_WS_BUFFER_SLOTS,
            Option<(IdxSet, usize)>
        );
        let queue = init_slots!(base.add(l.queue), c::UR_WS_QUEUE_SLOTS, Option<usize>);
        let received = init_slots!(
            base.add(l.received),
            c::UR_WS_RECEIVED_SLOTS,
            Option<IdxKey>
        );
        let message = core::slice::from_raw_parts_mut(
            base.add(l.message),
            crate::encoding::fountain::message_arena_len(),
        );
        let equations = core::slice::from_raw_parts_mut(
            base.add(l.equations),
            crate::encoding::fountain::equation_arena_len(c::UR_WS_BUFFER_SLOTS),
        );
        let index_scratch = core::slice::from_raw_parts_mut(
            base.add(l.index_scratch) as *mut u16,
            crate::limits::UR_INBOUND_FRAGMENTS_MAX,
        );
        let ws = FountainWs {
            decoded,
            buffer,
            queue,
            received,
            message,
            equations,
            index_scratch,
        };
        let mut dec = UrMultipartDecoder::with_ws(ws);
        dec.ws_base = base as usize;
        let hp = base.add(l.handle) as *mut UrMultipartDecoder<'static>;
        core::ptr::write(hp, dec);
        Some(hp)
    }
}

pub struct UrMultipartDecoder<'a> {
    inner: FountainDecoder<'a>,
    type_name: Option<heapless::String<32>>,
    /// Audit #5: cumulative retained bytes (accumulated data length per frame)
    retained_bytes: usize,
    /// Workspace base (v1) as an address integer (keeps the decoder `Send`
    /// for the flux task model; the workspace-stability contract makes the
    /// address valid until free). 0 = none. The frame CBOR scratch and the
    /// zeroize spans on free live at layout offsets from here.
    pub(crate) ws_base: usize,
}

impl<'a> UrMultipartDecoder<'a> {
    /// Staging convenience: pools allocated + leaked on purpose (ffi staging / tests only).
    /// v1: the shell hosts its own leaked workspace (same carve shape as
    /// `ur_decode_ws_place`), so `receive_frame` is allocation-free per call
    /// on every construction path.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn new() -> Self {
        let ws: &'static mut [u8] =
            alloc::boxed::Box::leak(alloc::vec![0u8; ur_decode_ws_len()].into_boxed_slice());
        let base = ws.as_mut_ptr();
        let mut dec = Self::with_ws_of(FountainDecoder::new());
        dec.ws_base = base as usize;
        dec
    }

    /// Zero-heap construction over caller-provided pools (Z2.4c-3 flux surface).
    pub fn with_ws(ws: FountainWs<'a>) -> Self {
        Self::with_ws_of(FountainDecoder::with_ws(ws))
    }

    fn with_ws_of(inner: FountainDecoder<'a>) -> Self {
        Self {
            inner,
            type_name: None,
            retained_bytes: 0,
            ws_base: 0,
        }
    }

    /// Audit #5 P1-01: over-budget reset — clears all session state (type memory discarded as well),
    /// an attack session cannot occupy memory long-term. The caller must re-scan from the start.
    fn reset(&mut self) {
        self.inner.clear();
        self.type_name = None;
        self.retained_bytes = 0;
    }

    /// Receive one frame URI. Ok(true) = new information, Ok(false) = duplicate/no new information.
    /// Type consistency check: mixed frames across types are rejected.
    /// Receive one frame URI into caller scratch (Z2.4c-4 C-class: `scratch` holds the
    /// intermediate part CBOR, ≥ PART_CBOR_SCRATCH_MAX).
    pub fn receive_frame_with(&mut self, uri: &str, scratch: &mut [u8]) -> Result<bool> {
        let frame = parse_frame(uri, scratch)?;
        // Type consistency is cheaper and stricter than part validation: a frame from another
        // type is the wrong input regardless of whether its part metadata is also malformed.
        if let Some(active) = &self.type_name {
            if !active.eq_ignore_ascii_case(frame.type_name) {
                return Err(err(ShlosiloErrorKind::EncodingInvalidFormat));
            }
        }
        let part = part_from_cbor(frame.part_cbor)?;
        // seq metadata consistency (fountain also validates internally; blocking here earlier gives more precise error semantics)
        if part.sequence_count != frame.sequence_count || part.sequence != frame.sequence {
            return Err(err(ShlosiloErrorKind::EncodingInvalidFormat));
        }

        // Normalize once, but do not latch until the fountain accepts this as new information.
        let mut normalized_type = heapless::String::new();
        for ch in frame.type_name.chars() {
            normalized_type
                .push(ch.to_ascii_lowercase())
                .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))?;
        }

        let last_part_data_len = part.data.len();
        // Audit #6 P1-02: feed the fountain first to decide new/duplicate — only bookkeeping for unique equations that actually enter
        // the retained collections (duplicate frames do not count,
        // fixing the availability DoS of "repeated scanning exhausting the 32 KiB counter triggering reset").
        // BudgetExceeded (XOR work) uniformly resets/poisons the session.
        match self.inner.receive(part) {
            Ok(true) => {
                self.type_name = Some(normalized_type);
                self.retained_bytes += last_part_data_len;
                if self.retained_bytes > MULTIPART_SESSION_RETAINED_MAX {
                    self.reset();
                    return Err(err(ShlosiloErrorKind::UrPayloadTooLarge));
                }
                Ok(true)
            }
            Ok(false) => Ok(false), // duplicate frame: no type or byte-bookkeeping changes
            Err(error) => {
                let (kind, reset) = fountain_error_policy(error);
                if reset {
                    self.reset();
                }
                Err(err(kind))
            }
        }
    }

    /// Receive one frame URI.
    ///
    /// Test/legacy convenience (allocates). Production paths use `receive_frame_with`.
    pub fn receive_frame(&mut self, uri: &str) -> Result<bool> {
        // v1: frame CBOR scratch lives in the workspace (layout `scratch`
        // segment) — per-call allocation is out of the receive path. A
        // decoder built over raw pools (`with_ws`) has no workspace: the
        // convenience path falls back to a local scratch there; production
        // paths call `receive_frame_with` with caller storage.
        if self.ws_base == 0 {
            #[cfg(feature = "alloc-fallback")]
            {
                let mut scratch = alloc::vec![0u8; PART_CBOR_SCRATCH_MAX];
                return self.receive_frame_with(uri, &mut scratch);
            }
            #[cfg(not(feature = "alloc-fallback"))]
            {
                return Err(err(ShlosiloErrorKind::BufferTooSmall));
            }
        }
        let l = UrDecodeWsLayout::compute();
        let scratch = unsafe {
            core::slice::from_raw_parts_mut(
                (self.ws_base as *mut u8).add(l.scratch),
                PART_CBOR_SCRATCH_MAX,
            )
        };
        self.receive_frame_with(uri, scratch)
    }

    /// Payload length without materializing it (v1 contract 4: the
    /// BufferTooSmall retry path must not allocate to learn the size).
    pub fn payload_len(&self) -> Result<Option<usize>> {
        Ok(self.inner.message_len())
    }

    pub fn progress(&self) -> u8 {
        self.inner.progress()
    }

    /// Number of original source fragments reconstructed so far.
    pub fn decoded_count(&self) -> usize {
        self.inner.decoded_count()
    }

    pub fn complete(&self) -> bool {
        self.inner.complete()
    }

    /// Fragment length this session fixed on its first accepted part (0 before that).
    ///
    /// Field measurement hook (pool #71): the inbound fragment length is what a peer
    /// chooses, and the profile's arena slot must cover it. Reading it back on the device
    /// is how we learn the real value instead of guessing.
    pub fn fragment_length(&self) -> usize {
        self.inner.fragment_length()
    }

    /// P0-C (2026-09-01): UR type of the completed frame sequence (recorded from the first frame; mixed frames across types already rejected).
    /// L3 routes typed sign based on this; None = no frames received yet.
    pub fn ur_type(&self) -> Option<&str> {
        self.type_name.as_deref()
    }

    /// Payload after completion into a caller buffer (Z2.4c-3 C-class); `out` must hold
    /// fragment_length × sequence_count bytes; returns Some(payload length) when
    /// complete. Payload semantics (2026-10-12): any complete CBOR byte-string
    /// shell is stripped in place (bare messages pass through), and the returned
    /// length is the delivered content length.
    pub fn payload_into(&self, out: &mut [u8]) -> Result<Option<usize>> {
        let n = match self.inner.message_into(out).map_err(|e| match e {
            // v1 contract 4: an undersized out buffer is a capacity signal,
            // not corruption — the C side retries with the reported length.
            crate::encoding::fountain::FountainError::OutputTooSmall => {
                err(ShlosiloErrorKind::BufferTooSmall)
            }
            _ => err(ShlosiloErrorKind::UrPayloadInvalidCbor),
        })? {
            Some(n) => n,
            None => return Ok(None), // incomplete
        };
        // Strip one complete CBOR byte-string shell in place (zero-copy shift
        // of the content to the front); bare messages pass through untouched.
        let content_len = crate::ur::ur_shell::ur_message_content(&out[..n]).len();
        let head = n - content_len;
        if head > 0 {
            out.copy_within(head..n, 0);
        }
        Ok(Some(content_len))
    }

    /// Payload after completion (None = incomplete) — same shell-stripping
    /// semantics as `payload_into`.
    ///
    /// Test/legacy convenience (allocates). Production paths use `payload_into`.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn payload(&self) -> Result<Option<alloc::vec::Vec<u8>>> {
        let mut msg = self
            .inner
            .message()
            .map_err(|_| err(ShlosiloErrorKind::UrPayloadInvalidCbor))?;
        if let Some(m) = msg.as_mut() {
            let content_len = crate::ur::ur_shell::ur_message_content(m).len();
            let head = m.len() - content_len;
            if head > 0 {
                m.copy_within(head.., 0);
                m.truncate(content_len);
            }
        }
        Ok(msg)
    }
}

#[cfg(any(feature = "alloc-fallback", test))]
impl Default for UrMultipartDecoder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

// ─── Tests: BCR-2020-06 oracle + roundtrip + budget ─────────────────

#[cfg(test)]
mod tests {
    /// Test helper: parse into a leaked scratch (tests may retain the Frame).
    fn parse_frame_t<'a>(uri: &'a str) -> Result<Frame<'a>> {
        let scratch: &'static mut [u8] =
            alloc::boxed::Box::leak(alloc::vec![0u8; PART_CBOR_SCRATCH_MAX].into_boxed_slice());
        parse_frame(uri, scratch)
    }

    use super::*;
    // Alloc surface: consumers behind alloc-fallback / cfg(test).
    #[cfg(any(feature = "alloc-fallback", test))]
    use alloc::vec::Vec;

    /// P0-B regression (2026-09-01 re-review): upstream keystone-ur 0.1.1 mixed redundancy frames (seq > count)
    /// must be accepted by this decoder — the golden vector was generated by the keystone-ur Encoder (see the pitfall notes).
    #[test]
    fn p0b_keystone_upstream_mixed_frames_accepted() {
        // keystone-ur: payload "12345678", max_fragment_len=4 → 2 fragments; seq 3/4/5 = mixed frames
        let mut dec = UrMultipartDecoder::new();
        for uri in [
            "ur:bytes/3-2/lpaxaoaycynyvttnpefyeheyeoeeclmudtrd",
            "ur:bytes/4-2/lpaaaoaycynyvttnpefyecenemetrhgynlfg",
            "ur:bytes/5-2/lpahaoaycynyvttnpefyecenemetiestfzsr",
        ] {
            dec.receive_frame(uri).unwrap();
        }
        assert!(dec.complete());
        assert_eq!(dec.payload().unwrap().as_deref(), Some(&b"12345678"[..]));
    }

    /// P0-B acceptance: recovering the complete payload from seq>count mixed frames alone after losing the systematic frames
    #[test]
    fn p0b_loss_recovery_via_mixed_frames_only() {
        // keystone-ur: 64B payload, max_fragment_len=8 → 8 fragments; BIG9..12 = mixed frames
        // Lost the two systematic frames BIG3/BIG6, recovered by feeding only the BIG9-12 mixed frames
        let all: [(&str, &str); 18] = [
            (
                "1-8",
                "ur:bytes/1-8/lpadaycsfzcyvaiowkkkfdaeatbabzcecndrehttzckeme",
            ),
            (
                "2-8",
                "ur:bytes/2-8/lpaoaycsfzcyvaiowkkkfdetfhfggtghhpidinfyvwhpwk",
            ),
            (
                "3-8",
                "ur:bytes/3-8/lpaxaycsfzcyvaiowkkkfdjoktkblplkmunyoycpvyhydy",
            ),
            (
                "4-8",
                "ur:bytes/4-8/lpaaaycsfzcyvaiowkkkfdpdperprysssbtdtarolademk",
            ),
            (
                "5-8",
                "ur:bytes/5-8/lpahaycsfzcyvaiowkkkfdvtvdwyykadaybscmrsdirljk",
            ),
            (
                "6-8",
                "ur:bytes/6-8/lpamaycsfzcyvaiowkkkfdcadkdneyesfzflglrtdwfepm",
            ),
            (
                "7-8",
                "ur:bytes/7-8/lpataycsfzcyvaiowkkkfdgohhiaimjskslblnchbyleti",
            ),
            (
                "8-8",
                "ur:bytes/8-8/lpayaycsfzcyvaiowkkkfdlgmwndoeptpfrlrnrfrycfsk",
            ),
            (
                "9-8",
                "ur:bytes/9-8/lpasaycsfzcyvaiowkkkfdskztvlbkjscsbsengtcentas",
            ),
            (
                "10-8",
                "ur:bytes/10-8/lpbkaycsfzcyvaiowkkkfdmhrlueahmetpzmswdeecuyeh",
            ),
            (
                "11-8",
                "ur:bytes/11-8/lpbdaycsfzcyvaiowkkkfdaeatbabzcecndrehsrksrhck",
            ),
            (
                "12-8",
                "ur:bytes/12-8/lpbnaycsfzcyvaiowkkkfdskwmryjlvtnblafzosahrpwt",
            ),
            (
                "13-8",
                "ur:bytes/13-8/lpbtaycsfzcyvaiowkkkfdgohhiaimjskslblnahmwgwhe",
            ),
            (
                "14-8",
                "ur:bytes/14-8/lpbaaycsfzcyvaiowkkkfdetfhfggtghhpidinhdcecpze",
            ),
            (
                "15-8",
                "ur:bytes/15-8/lpbsaycsfzcyvaiowkkkfdskztlslejzbwdrehcpsrrkot",
            ),
            (
                "16-8",
                "ur:bytes/16-8/lpbeaycsfzcyvaiowkkkfdpdpdropdtpvsyavstyhgetam",
            ),
            (
                "17-8",
                "ur:bytes/17-8/lpbyaycsfzcyvaiowkkkfdetbsenutsspyoeinehytbeem",
            ),
            (
                "18-8",
                "ur:bytes/18-8/lpbgaycsfzcyvaiowkkkfdgohpjnlbjnhpgorlmwmwdwpe",
            ),
        ];
        let mut dec = UrMultipartDecoder::new();
        // Systematic frames: 1,2,4,5,7,8 (losing 3 and 6)
        for (_, uri) in all
            .iter()
            .take(8)
            .filter(|(s, _)| !(*s == "3-8" || *s == "6-8"))
        {
            dec.receive_frame(uri).unwrap();
        }
        assert!(!dec.complete());
        // Only mixed frames 9-18 (Gaussian elimination reduces unknowns by X² per step; a few extra frames must all be collected)
        for (_, uri) in all.iter().skip(8) {
            dec.receive_frame(uri).unwrap();
        }
        assert!(dec.complete());
        let msg = dec.payload().unwrap().unwrap();
        assert_eq!(msg.len(), 64);
        // Upstream payload = (0..64).map(|i| (i*7 % 251) as u8)
        for (i, b) in msg.iter().enumerate() {
            assert_eq!(*b, (i as u32 * 7 % 251) as u8, "byte {i}");
        }
    }

    /// P0-B: the first fountain redundancy frame (seq=count+1) of our own encoder must be accepted by our own decoder
    #[test]
    fn p0b_own_encoder_mixed_frame_roundtrip() {
        let payload: Vec<u8> = (0..2048).map(|i| (i * 13 % 251) as u8).collect();
        let mut enc =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "xmr-txunsigned",
                &payload,
                DEFAULT_FRAGMENT_LEN,
            )
            .unwrap();
        let n = enc.fragment_count();
        let mut dec = UrMultipartDecoder::new();
        // Feed count+1 frames first (including the count+1-th redundancy frame)
        for _ in 0..n + 1 {
            dec.receive_frame(&enc.next_frame().unwrap()).unwrap();
        }
        assert!(dec.complete());
        assert_eq!(dec.payload().unwrap().as_deref(), Some(payload.as_slice()));
    }

    /// keystone-ur ur.rs doctest vector (single-frame semantics cross-check — consistency of our fragmentation layer\'s frame shape)
    #[test]
    fn frame_format_matches_bcr() {
        // 6-byte payload + 2-byte CBOR shell = 8-byte message, 2 fragments ->
        // the first frame should be ur:bytes/1-2/<bytewords> (the encoder owns
        // the shell: message = shell ++ content)
        let mut enc = UrMultipartEncoder::new("bytes", b"123456", 4).unwrap();
        assert_eq!(enc.fragment_count(), 2);
        let f1 = enc.next_frame().unwrap();
        assert!(f1.starts_with("ur:bytes/1-2/"), "frame={f1}");
        let f2 = enc.next_frame().unwrap();
        assert!(f2.starts_with("ur:bytes/2-2/"), "frame={f2}");
    }

    /// End-to-end: 2 KiB payload → 200B fragments → frame by frame (out of order + lost frames + duplicate frames) → reassembly
    #[test]
    fn end_to_end_out_of_order_lossy() {
        let payload: Vec<u8> = (0..2048).map(|i| (i * 13 % 251) as u8).collect();
        let mut enc =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "xmr-txunsigned",
                &payload,
                DEFAULT_FRAGMENT_LEN,
            )
            .unwrap();
        let mut frames = Vec::new();
        for _ in 0..enc.fragment_count() {
            frames.push(enc.next_frame().unwrap());
        }
        assert!(frames.len() >= 10, "2KiB/200B should be ~11 fragments");

        // Out of order + lose 1 frame + duplicate frames + fountain redundancy backfill
        let mut dec = UrMultipartDecoder::new();
        let mut feed: Vec<&str> = frames.iter().map(|s| s.as_str()).collect();
        feed.reverse(); // out of order
                        // Drop one frame (the tail), backfilled later with cyclic redundancy
        let dropped = feed.pop().unwrap();

        // Feed frames out of order (losing 1 frame) — fountain redundancy may complete midway, do not assume it must be incomplete
        let mut cyclic =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "xmr-txunsigned",
                &payload,
                DEFAULT_FRAGMENT_LEN,
            )
            .unwrap();
        for f in &feed {
            let _ = dec.receive_frame(f).unwrap();
        }
        // When frames are missing, backfill with cyclic redundancy until complete
        let mut guard = 0;
        while !dec.complete() {
            let f = cyclic.next_cyclic_frame().unwrap();
            let _ = dec.receive_frame(&f).unwrap_or(false);
            guard += 1;
            assert!(guard < 100, "fountain should recover quickly");
        }
        assert!(guard > 0 || feed.len() >= enc.fragment_count() - 1);
        assert_eq!(dec.payload().unwrap().as_deref(), Some(&payload[..]));
        assert_ne!(dropped, ""); // silence unused
    }

    #[test]
    fn fountain_error_policy_is_fatal_only_for_stateful_or_internal_failures() {
        use FountainError::*;

        assert_eq!(
            fountain_error_policy(OutputTooSmall),
            (ShlosiloErrorKind::BufferTooSmall, true)
        );
        assert_eq!(
            fountain_error_policy(BudgetExceeded),
            (ShlosiloErrorKind::UrPayloadTooLarge, true)
        );
        for error in [InconsistentPart, EmptyPart, InvalidFragmentLen] {
            assert_eq!(
                fountain_error_policy(error),
                (ShlosiloErrorKind::EncodingInvalidFormat, false)
            );
        }
        for error in [EmptyMessage, InvalidPadding, ExpectedItem] {
            assert_eq!(
                fountain_error_policy(error),
                (ShlosiloErrorKind::InvariantViolation, true)
            );
        }
    }

    #[test]
    fn output_too_small_resets_the_session_and_maps_to_buffer_too_small() {
        use crate::encoding::fountain::{equation_arena_len, FountainWs};
        use crate::types::caps;

        let mut decoded = alloc::vec![None; caps::UR_WS_DECODED_SLOTS];
        let mut buffer = alloc::vec![None; caps::UR_WS_BUFFER_SLOTS];
        let mut queue = alloc::vec![None; caps::UR_WS_QUEUE_SLOTS];
        let mut received = alloc::vec![None; caps::UR_WS_RECEIVED_SLOTS];
        let mut message = alloc::vec![0u8; 1];
        let mut equations = alloc::vec![0u8; equation_arena_len(caps::UR_WS_BUFFER_SLOTS)];
        let mut index_scratch = alloc::vec![0u16; MAX_INBOUND_SEQUENCE_COUNT];
        let mut dec = UrMultipartDecoder::with_ws(FountainWs {
            decoded: &mut decoded,
            buffer: &mut buffer,
            queue: &mut queue,
            received: &mut received,
            message: &mut message,
            equations: &mut equations,
            index_scratch: &mut index_scratch,
        });
        let mut enc =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "bytes", b"1234", 4,
            )
            .unwrap();
        let first = enc.next_frame().unwrap();
        let mut scratch = alloc::vec![0u8; PART_CBOR_SCRATCH_MAX];

        let error = dec
            .receive_frame_with(&first, &mut scratch)
            .expect_err("the one-byte message arena cannot hold the first fragment");

        assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
        assert_eq!(dec.ur_type(), None);
        assert!(!dec.complete());

        // The failed receive mutated fountain bookkeeping before reporting OutputTooSmall.
        // A reset session must accept this independent one-byte, one-fragment message.
        let mut tiny =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "crypto-account",
                b"\x00",
                1,
            )
            .unwrap();
        let tiny_frame = tiny.next_frame().unwrap();
        assert!(dec.receive_frame_with(&tiny_frame, &mut scratch).unwrap());
        assert!(dec.complete());
        assert_eq!(dec.ur_type(), Some("crypto-account"));
    }

    #[test]
    fn impossible_message_length_is_rejected_before_fountain_mutation() {
        let count = MAX_INBOUND_SEQUENCE_COUNT;
        let dlen = crate::encoding::fountain::FRAGMENT_MAX;
        let message_length =
            MULTIPART_MESSAGE_MAX_LEN.min(count.saturating_mul(dlen).saturating_sub(1));
        assert!(message_length < count.saturating_sub(1).saturating_mul(dlen) + 1);
        let data = alloc::vec![0x41u8; dlen];
        let part_cbor = crate::encoding::cbor::encode_array(&[
            crate::encoding::cbor::encode_uint(1),
            crate::encoding::cbor::encode_uint(count as u64),
            crate::encoding::cbor::encode_uint(message_length as u64),
            crate::encoding::cbor::encode_uint(0),
            crate::encoding::cbor::encode_bytes(&data),
        ]);
        let body = crate::encoding::bytewords::encode_minimal(&part_cbor);
        let mut dec = UrMultipartDecoder::new();

        let error = dec
            .receive_frame(&alloc::format!("ur:bytes/1-{count}/{body}"))
            .expect_err("an impossible message length must be rejected before fountain receive");

        assert_eq!(error.kind, ShlosiloErrorKind::UrPayloadInvalidCbor);
        assert_eq!(dec.ur_type(), None);
        let mut enc =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "bytes",
                b"12345678",
                4,
            )
            .unwrap();
        let first = enc.next_frame().unwrap();
        assert!(dec.receive_frame(&first).unwrap());
        assert_eq!(dec.ur_type(), Some("bytes"));
    }

    /// A frame whose bytewords decode but whose part CBOR is invalid must not latch the type.
    #[test]
    fn invalid_part_cbor_does_not_latch_type() {
        let body = crate::encoding::bytewords::encode_minimal(b"not cbor");
        let mut dec = UrMultipartDecoder::new();
        assert!(dec
            .receive_frame(&alloc::format!("ur:crypto-psbt/1-2/{body}"))
            .is_err());
        assert_eq!(dec.ur_type(), None);

        let mut enc =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "bytes",
                b"12345678",
                4,
            )
            .unwrap();
        let first = enc.next_frame().unwrap();
        assert!(dec.receive_frame(&first).unwrap());
        assert_eq!(dec.ur_type(), Some("bytes"));
    }

    /// URI seq/count metadata that contradicts valid part CBOR must not latch the type.
    #[test]
    fn metadata_mismatch_does_not_latch_type() {
        let part_cbor = crate::encoding::cbor::encode_array(&[
            crate::encoding::cbor::encode_uint(1),
            crate::encoding::cbor::encode_uint(2),
            crate::encoding::cbor::encode_uint(8),
            crate::encoding::cbor::encode_uint(0),
            crate::encoding::cbor::encode_bytes(b"abcd"),
        ]);
        let body = crate::encoding::bytewords::encode_minimal(&part_cbor);
        let mut dec = UrMultipartDecoder::new();
        assert!(dec
            .receive_frame(&alloc::format!("ur:crypto-psbt/2-2/{body}"))
            .is_err());
        assert_eq!(dec.ur_type(), None);

        let mut enc =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "bytes",
                b"12345678",
                4,
            )
            .unwrap();
        let first = enc.next_frame().unwrap();
        assert!(dec.receive_frame(&first).unwrap());
        assert_eq!(dec.ur_type(), Some("bytes"));
    }

    #[test]
    fn mixed_type_is_rejected_before_part_budget_validation() {
        let mut enc =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "crypto-psbt",
                b"1111",
                4,
            )
            .unwrap();
        let first = enc.next_frame().unwrap();
        let second = enc.next_frame().unwrap();
        let part_cbor = crate::encoding::cbor::encode_array(&[
            crate::encoding::cbor::encode_uint(1),
            crate::encoding::cbor::encode_uint(2),
            crate::encoding::cbor::encode_uint(MULTIPART_MESSAGE_MAX_LEN as u64 + 1),
            crate::encoding::cbor::encode_uint(0),
            crate::encoding::cbor::encode_bytes(b"abcd"),
        ]);
        let body = crate::encoding::bytewords::encode_minimal(&part_cbor);
        let mut dec = UrMultipartDecoder::new();
        assert!(dec.receive_frame(&first).unwrap());

        let error = dec
            .receive_frame(&alloc::format!("ur:bytes/1-2/{body}"))
            .expect_err("the wrong type must be rejected before its part budget");

        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
        assert!(dec.receive_frame(&second).unwrap());
        assert!(dec.complete());
        assert_eq!(dec.payload().unwrap().as_deref(), Some(&b"1111"[..]));
    }

    /// Mixed frames across types rejected
    #[test]
    fn mixed_type_rejected() {
        let mut enc_a =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "bytes",
                b"11112222",
                4,
            )
            .unwrap();
        let _ = enc_a.next_frame().unwrap();
        let f2 = enc_a.next_frame().unwrap();

        let mut enc_b =
            UrMultipartEncoder::<{ crate::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                "crypto-psbt",
                b"11112222",
                4,
            )
            .unwrap();
        let g1 = enc_b.next_frame().unwrap();

        let mut dec = UrMultipartDecoder::new();
        dec.receive_frame(g1.as_str()).unwrap();
        assert!(dec.receive_frame(&f2).is_err());
    }

    /// seq/count domain validation: 0 / over-limit count / seq>count legal (P0-B semantics)
    ///
    /// False-positive test rewritten (audit #4 engineering item 4): the original test asserted with `ur:bytes/3-2/aaaa`
    /// that seq>count was rejected — but `aaaa` is invalid bytewords (4 chars < the 5-byte minimum),
    /// so the Err actually came from body decoding, never proving the sequence policy, and the assertion direction was
    /// the opposite of the fixed P0-B semantics (seq>count = fountain redundancy frame, legal).
    /// Now valid bytewords bodies pin each case separately: seq>count → Ok, genuinely illegal domain → Err.
    #[test]
    fn invalid_seq_domain_rejected() {
        // Alloc surface: consumers behind alloc-fallback / cfg(test).
        #[cfg(any(feature = "alloc-fallback", test))]
        use alloc::format;
        // Valid body: Part CBOR [seq, count, msg_len, checksum, data]
        // (bytewords-minimal encoded, shape aligned with part_from_cbor\'s expectation)
        use crate::encoding::bytewords;
        let part_cbor = crate::encoding::cbor::encode_array(&[
            crate::encoding::cbor::encode_uint(1),
            crate::encoding::cbor::encode_uint(2),
            crate::encoding::cbor::encode_uint(4),
            crate::encoding::cbor::encode_uint(0xdeadbeef),
            crate::encoding::cbor::encode_bytes(b"abcd"),
        ]);
        let body = bytewords::encode_minimal(&part_cbor);

        // seq > count: standard fountain redundancy frame → Ok (P0-B semantics; the pre-fix false-positive test asserted the opposite)
        let uri_redundant = format!("ur:bytes/3-2/{}", body);
        let frame = parse_frame_t(&uri_redundant)
            .expect("seq>count with valid body must parse (fountain redundant frame)");
        assert_eq!(frame.sequence, 3);
        assert_eq!(frame.sequence_count, 2);

        // seq=0 → Err (genuinely illegal domain)
        assert!(parse_frame_t(&format!("ur:bytes/0-2/{}", body)).is_err());
        // count over the configured inbound ceiling (`ur_inbound_fragments_max`) → Err
        let over = MAX_INBOUND_SEQUENCE_COUNT + 1;
        assert!(parse_frame_t(&format!("ur:bytes/1-{over}/{}", body)).is_err());
        // Invalid bytewords body (the real failure cause of the original test) → Err, but a body error, not a seq error
        assert!(parse_frame_t("ur:bytes/3-2/aaaa").is_err());
        // Single-frame shape (no seq segment) → Err (single frames should go through ur_decode::decode)
        assert!(parse_frame_t("ur:bytes/aaaa").is_err());
        assert!(parse_frame_t("not-a-ur").is_err());
    }

    /// Payloads above the inbound cap may still be framed, but anything above the
    /// signed-artifact budget is rejected.
    #[test]
    fn payload_over_outbound_budget_rejected() {
        let above_inbound: Vec<u8> = (0..MULTIPART_PAYLOAD_MAX_LEN + 1).map(|_| 0u8).collect();
        assert!(UrMultipartEncoder::new("bytes", &above_inbound, DEFAULT_FRAGMENT_LEN).is_ok());

        let big: Vec<u8> = (0..crate::types::caps::SIGN_OUTPUT_BUF_MAX_LEN + 1)
            .map(|_| 0u8)
            .collect();
        assert!(UrMultipartEncoder::new("bytes", &big, DEFAULT_FRAGMENT_LEN).is_err());
    }

    #[test]
    fn encoder_rejects_invalid_index_capacity() {
        std::thread::Builder::new()
            .name("multipart-encoder-capacity".into())
            .stack_size(16 * 1024 * 1024)
            .spawn(|| {
                assert!(UrMultipartEncoder::<0>::new_with_cap("bytes", b"abc", 1).is_err());
                assert!(UrMultipartEncoder::<65_537>::new_with_cap("bytes", b"abc", 1).is_err());
            })
            .expect("spawn capacity test")
            .join()
            .expect("capacity test thread");
    }

    /// Type character domain validation
    #[test]
    fn invalid_type_rejected() {
        assert!(UrMultipartEncoder::new("bad type!", b"data", 4).is_err());
        assert!(UrMultipartEncoder::new("", b"data", 4).is_err());
    }

    /// The multipart message must be shelled for container types and BARE for the
    /// key/path registries - the same split `ur_encode` makes for single frames.
    ///
    /// Shelling a map type is invisible to us (our decoder strips a complete shell)
    /// but a strict peer rejects it: Sparrow refused our animated crypto-account
    /// export with "invalid CBOR in UR", and hummingbird's own decoder said why -
    /// "class co.nstant.in.cbor.model.ByteString cannot be cast to class
    /// co.nstant.in.cbor.model.Map" (2026-11-12). The same payload as a single QR
    /// was accepted, because only the fragmenting path wrapped it.
    #[test]
    fn fragmenting_shells_container_types_only() {
        let payload = [0xa2u8, 0x01, 0x1a, 0xf3, 0xb9, 0x96, 0x0b, 0x02, 0x80];
        for bare in [
            "crypto-account",
            "crypto-hdkey",
            "eth-sign-request",
            "CRYPTO-ACCOUNT",
        ] {
            let enc = UrMultipartEncoder::new(bare, &payload, 100).unwrap();
            assert_eq!(
                enc.inner.message_prefix(),
                &[] as &[u8],
                "{bare}: the message is the CBOR item, nothing may be prepended"
            );
        }
        for container in ["crypto-psbt", "xmr-output", "crypto-monero-tx", "bytes"] {
            let enc = UrMultipartEncoder::new(container, &payload, 100).unwrap();
            let prefix = enc.inner.message_prefix();
            assert_eq!(
                prefix.len(),
                1,
                "{container}: a 9-byte payload shells as 0x49"
            );
            assert_eq!(prefix[0], 0x40 | payload.len() as u8, "{container}");
        }
    }

    /// A longer payload needs the 3-byte (0x59) shell head, so the container types
    /// keep the same shape the Monero multipart path was validated against.
    #[test]
    fn fragmenting_shell_head_matches_payload_length() {
        let payload = alloc::vec![0x55u8; 300];
        let enc = UrMultipartEncoder::new("crypto-psbt", &payload, 200).unwrap();
        assert_eq!(enc.inner.message_prefix(), &[0x59, 0x01, 0x2c]);
        let enc = UrMultipartEncoder::new("crypto-account", &payload, 200).unwrap();
        assert_eq!(enc.inner.message_prefix(), &[] as &[u8]);
    }

    #[test]
    fn encoder_workspace_uses_outbound_sized_inner() {
        let payload = [0u8; 8];
        let encoder = UrMultipartEncoder::new("bytes", &payload, 4).unwrap();
        assert_eq!(
            core::mem::size_of_val(&encoder.inner),
            core::mem::size_of::<
                FountainEncoder<'static, { crate::limits::UR_OUTBOUND_FRAGMENTS_MAX }>,
            >()
        );
        let align = core::mem::align_of::<UrMultipartEncoder<'static>>();
        assert_eq!(
            ur_encode_ws_len(),
            core::mem::size_of::<UrMultipartEncoder<'static>>() + align - 1
        );
    }
}
