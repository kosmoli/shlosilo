//! Host tool: a recorded UR frame file → the payload bytes it carries.
//!
//! A device capture is recorded as one `ur:…` string per line (`--dump-frames`), but what an
//! external oracle needs — a wallet's own deserializer, a daemon's `send_raw_transaction` — is
//! the **artifact**, byte for byte. Re-encoding a parsed model would answer a different question
//! (whether *we* can round-trip), so this decodes the recording with the same decoder the
//! carriers use and writes what came out of it.
//!
//! Pools are sized the way `flux/luckyfox/src/scan.rs` sizes them: from [`UrDecodeWsLayout`]'s
//! published segment offsets and forms' own caps. `UrMultipartDecoder::new()` is deliberately not
//! used — that convenience constructor answers `EncodingInvalidFormat` on a multi-fragment message
//! of this size while the pool-built decoder reads it (pinned in `tests/ur_multipart_ws_parity.rs`).
//!
//! Run:
//!   UR_FRAMES_IN=<capture.txt> UR_BYTES_OUT=<artifact.bin> \
//!   [UR_EXPECT_TYPE=xmr-txsigned] [UR_EXPECT_BYTES=4046] \
//!   cargo test --release --test ur_frames_to_bytes -- --ignored --nocapture
//
// A host tool, not a gate item: its pools are `Vec`s and the type table is XMR's, so the no-alloc
// test face (`TESTNOALLOC`) must not compile it — the same two gates every sibling fixture tool
// carries.
#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

#[test]
#[ignore = "host tool: recorded UR frames -> the payload bytes an external oracle needs"]
fn decode_frames_file_to_payload_bytes() {
    use sha2::{Digest, Sha256};
    use shlosilo::encoding::fountain::{source_fragments_max, FountainWs};
    use shlosilo::types::caps;
    use shlosilo::ur::ur_multipart::{UrDecodeWsLayout, UrMultipartDecoder};

    let Ok(input) = std::env::var("UR_FRAMES_IN") else {
        eprintln!("SKIP: UR_FRAMES_IN not set");
        return;
    };
    let out = std::env::var("UR_BYTES_OUT").expect("UR_BYTES_OUT");
    let text = std::fs::read_to_string(&input).expect("read frames file");

    let layout = UrDecodeWsLayout::compute();
    let mut decoded = vec![None; caps::UR_WS_DECODED_SLOTS];
    let mut buffer = vec![None; caps::UR_WS_BUFFER_SLOTS];
    let mut queue = vec![None; caps::UR_WS_QUEUE_SLOTS];
    let mut received = vec![None; caps::UR_WS_RECEIVED_SLOTS];
    let mut message = vec![0u8; layout.equations - layout.message];
    let mut equations = vec![0u8; layout.index_scratch - layout.equations];
    let mut index_scratch = vec![0u16; source_fragments_max()];
    let mut scratch = vec![0u8; layout.handle - layout.scratch];
    let ws = FountainWs {
        decoded: &mut decoded,
        buffer: &mut buffer,
        queue: &mut queue,
        received: &mut received,
        message: &mut message,
        equations: &mut equations,
        index_scratch: &mut index_scratch,
    };
    let mut decoder = UrMultipartDecoder::with_ws(ws);

    let mut fed = 0usize;
    for line in text.lines() {
        let frame = line.trim();
        if frame.len() < 4 || !frame[..3].eq_ignore_ascii_case("ur:") {
            continue;
        }
        // A recording of a cyclic sender repeats frames; the decoder ignores what it already has.
        decoder
            .receive_frame_with(frame, &mut scratch)
            .unwrap_or_else(|e| panic!("receive frame {fed} failed: {:?}", e.kind));
        fed += 1;
        if decoder.complete() {
            break;
        }
    }
    assert!(
        decoder.complete(),
        "the recording does not complete a message"
    );
    let type_name = decoder.ur_type().expect("type name").to_owned();
    let payload = decoder
        .payload()
        .expect("payload")
        .expect("a complete message has a payload");

    if let Ok(expect_type) = std::env::var("UR_EXPECT_TYPE") {
        assert_eq!(type_name, expect_type, "type name");
    }
    if let Ok(expect_len) = std::env::var("UR_EXPECT_BYTES") {
        assert_eq!(
            payload.len(),
            expect_len.parse::<usize>().expect("UR_EXPECT_BYTES"),
            "payload length"
        );
    }
    let digest = Sha256::digest(&payload);
    std::fs::write(&out, &payload).expect("write artifact");
    println!(
        "decoded {fed} frame(s): ur:{type_name} {} bytes sha256={} -> {out}",
        payload.len(),
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
}
