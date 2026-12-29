#![no_main]
// Multipart UR decoder fuzz: arbitrary newline-delimited UTF-8 frames must not
// panic. The target exercises the production caller-workspace shape with small
// fixed pools so overload, reset, duplicate, and malformed-frame paths stay live.
use libfuzzer_sys::fuzz_target;
use shlosilo::encoding::fountain::{FountainWs, IdxKey, IdxSet};
use shlosilo::ur::ur_multipart::{UrDecodeWsLayout, UrMultipartDecoder};

fuzz_target!(|data: &[u8]| {
    let Ok(input) = core::str::from_utf8(data) else {
        return;
    };

    // Small pools on purpose: over-pool demands must surface as errors and
    // exercise reset/reuse rather than panicking.
    let mut decoded = core::array::from_fn::<Option<usize>, 8, _>(|_| None);
    let mut buffer = core::array::from_fn::<Option<(IdxSet, usize)>, 8, _>(|_| None);
    let mut queue = core::array::from_fn::<Option<usize>, 8, _>(|_| None);
    let mut received = core::array::from_fn::<Option<IdxKey>, 8, _>(|_| None);
    let mut message = [0u8; 512];
    let mut equations = [0u8; 8 * 64];
    let mut index_scratch = [0u16; 16];
    let mut frame_scratch = [0u8; 4096];
    let mut payload = [0u8; 512];

    // The production layout owns the frame-CBOR scratch span. Clamp that span
    // to this target's fixed stack array so both sizing facts remain visible.
    let layout = UrDecodeWsLayout::compute();
    let scratch_len = layout
        .sensitive_spans
        .last()
        .map(|(_, len)| (*len).min(frame_scratch.len()))
        .unwrap_or(0);

    let mut dec = UrMultipartDecoder::with_ws(FountainWs {
        decoded: &mut decoded,
        buffer: &mut buffer,
        queue: &mut queue,
        received: &mut received,
        message: &mut message,
        equations: &mut equations,
        index_scratch: &mut index_scratch,
    });

    for line in input.split('\n') {
        if line.is_empty() {
            continue;
        }
        // Errors are expected fuzz outcomes; later lines must still be fed.
        let _ = dec.receive_frame_with(line, &mut frame_scratch[..scratch_len]);
        if dec.complete() {
            let _ = dec.payload_into(&mut payload);
        }
    }

    if dec.complete() {
        let _ = dec.payload_into(&mut payload);
    }
});
