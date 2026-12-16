//! Runtime pins for directional UR caps. The gate runs this target under a
//! disposable 512-inbound / 1024-outbound profile, where borrowing the other
//! direction's cap is observable instead of hidden by equal production values.
#![cfg(feature = "alloc-fallback")]

use shlosilo::encoding::bytewords;
use shlosilo::encoding::cbor;
use shlosilo::encoding::fountain::FountainWs;
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::ur::ur_multipart::{
    UrMultipartDecoder, UrMultipartEncoder, MULTIPART_MESSAGE_MAX_LEN,
};

fn frame_for_part(sequence: usize, count: usize, message_length: usize, data: &[u8]) -> String {
    let part_cbor = cbor::encode_array(&[
        cbor::encode_uint(sequence as u64),
        cbor::encode_uint(count as u64),
        cbor::encode_uint(message_length as u64),
        cbor::encode_uint(0),
        cbor::encode_bytes(data),
    ]);
    let mut encoded = vec![0u8; (part_cbor.len() + 4) * 2];
    let mut written = 0;
    bytewords::encode_minimal_into(&part_cbor, &mut encoded, &mut written)
        .expect("bytewords fixture fits its allocated buffer");
    String::from_utf8(encoded[..written].to_vec()).expect("bytewords are ASCII")
}

#[test]
fn encoder_accepts_its_outbound_cap_and_refuses_one_more_fragment() {
    let cap = shlosilo::limits::UR_OUTBOUND_FRAGMENTS_MAX;
    // crypto-account is a bare CBOR item, so there is no byte-string shell to
    // perturb the exact fragment count.
    let payload = vec![0u8; cap];
    let encoder = UrMultipartEncoder::new("crypto-account", &payload, 1)
        .expect("the outbound cap must be encodable");
    assert_eq!(encoder.fragment_count(), cap);

    let too_many = vec![0u8; cap + 1];
    let error = UrMultipartEncoder::new("crypto-account", &too_many, 1)
        .err()
        .expect("one fragment above the outbound cap must be refused");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn decoder_refuses_a_count_above_inbound_even_when_outbound_is_larger() {
    let count = shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX + 1;
    let frame = frame_for_part(1, count, count, &[0u8]);
    let mut decoder = UrMultipartDecoder::new();
    let error = decoder
        .receive_frame(&format!("ur:bytes/1-{count}/{frame}"))
        .expect_err("the decoder must enforce the inbound cap");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    assert_eq!(decoder.ur_type(), None);
}

#[test]
fn maximum_signed_artifact_with_shell_fits_outbound_cap() {
    let payload = vec![0u8; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let fragment_len = shlosilo::limits::UR_ENCODE_FRAGMENT_LEN;
    let encoder = UrMultipartEncoder::new("crypto-psbt", &payload, fragment_len)
        .expect("the maximum signed artifact, including its CBOR shell, must fit outbound");
    let shell_len = shlosilo::ur::ur_shell::ur_message_shell_len(payload.len())
        .expect("production shell length")
        - payload.len();
    let expected = (payload.len() + shell_len).div_ceil(fragment_len);
    assert_eq!(encoder.fragment_count(), expected);
    assert!(expected <= shlosilo::limits::UR_OUTBOUND_FRAGMENTS_MAX);

    for len in [0usize, 1, 23, 24, 255, 256, 65_535, 65_536, 1_000_000] {
        let shell_len = shlosilo::ur::ur_shell::ur_message_shell_len(len)
            .expect("representative production shell length")
            - len;
        assert!(shell_len <= shlosilo::limits::MESSAGE_SHELL_MAX_LEN);
    }
}

#[test]
fn maximum_inbound_wire_message_is_accepted() {
    let message_length = MULTIPART_MESSAGE_MAX_LEN;
    let fragment_len = shlosilo::limits::UR_INBOUND_FRAGMENT_MAX;
    let count = message_length.div_ceil(fragment_len);
    let data = vec![0u8; fragment_len];
    let frame = frame_for_part(1, count, message_length, &data);
    let mut decoder = UrMultipartDecoder::new();
    assert!(decoder
        .receive_frame(&format!("ur:bytes/1-{count}/{frame}"))
        .expect("the inner decoder must accept payload plus the maximum CBOR shell"));
}

#[test]
fn maximum_inbound_payload_reassembles_with_inbound_sized_fixture() {
    let payload: Vec<u8> = (0..shlosilo::limits::UR_PAYLOAD_MAX)
        .map(|i| (i % 251) as u8)
        .collect();
    let fragment_len = shlosilo::limits::UR_INBOUND_FRAGMENT_MAX;
    let mut encoder =
        UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
            "crypto-psbt",
            &payload,
            fragment_len,
        )
        .expect("the inbound-sized fixture must encode the maximum payload");
    let mut decoder = UrMultipartDecoder::new();
    for _ in 0..encoder.fragment_count() {
        let frame = encoder.next_frame().expect("inbound fixture frame");
        assert!(decoder
            .receive_frame(&frame)
            .expect("inbound frame accepted"));
    }
    assert!(decoder.complete());
    assert_eq!(
        decoder.payload().expect("payload").expect("complete"),
        payload
    );
}

#[test]
fn systematic_reassembly_at_peer_widths_checks_real_pools() {
    let payload: Vec<u8> = (0..shlosilo::limits::UR_PAYLOAD_MAX)
        .map(|i| (i % 251) as u8)
        .collect();
    let pool_cap = [
        shlosilo::types::caps::UR_WS_DECODED_SLOTS,
        shlosilo::types::caps::UR_WS_BUFFER_SLOTS,
        shlosilo::types::caps::UR_WS_QUEUE_SLOTS,
        shlosilo::types::caps::UR_WS_RECEIVED_SLOTS,
        shlosilo::encoding::fountain::source_fragments_max(),
    ]
    .into_iter()
    .min()
    .expect("pool capacity list is non-empty");

    for width in [shlosilo::limits::UR_INBOUND_FRAGMENT_MAX, 200, 65] {
        let message_length = shlosilo::ur::ur_shell::ur_message_shell_len(payload.len())
            .expect("production shell length");
        let count = message_length.div_ceil(width);
        let mut decoder = UrMultipartDecoder::new();
        if width > shlosilo::limits::UR_INBOUND_FRAGMENT_MAX {
            // A wider peer fragment is outside this profile's arena. Build the
            // legal first frame directly so the inner width guard is exercised.
            let frame = frame_for_part(1, count, message_length, &vec![0u8; width]);
            let error = decoder
                .receive_frame(&format!("ur:crypto-psbt/1-{count}/{frame}"))
                .expect_err("a fragment wider than the inbound arena must fail on frame one");
            assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
            assert_eq!(decoder.ur_type(), None);
            assert!(!decoder.complete());
            assert_eq!(decoder.payload().expect("payload query"), None);
            eprintln!(
                "peer width {width}: count={count}, fragment_max={}, first-frame width reject",
                shlosilo::limits::UR_INBOUND_FRAGMENT_MAX
            );
        } else if count > pool_cap {
            // The inbound-sized encoder correctly refuses this count itself.
            // Build only the legal first frame directly so the decoder guard,
            // not the fixture encoder, is the behavior under test.
            let frame = frame_for_part(1, count, message_length, &vec![0u8; width]);
            let error = decoder
                .receive_frame(&format!("ur:crypto-psbt/1-{count}/{frame}"))
                .expect_err("a width whose count exceeds a real pool must fail on frame one");
            let expected_kind = if count > shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX {
                // The outer frame parser owns the profile count domain; the
                // inner pool guard only sees counts inside that domain.
                ShlosiloErrorKind::EncodingInvalidFormat
            } else {
                ShlosiloErrorKind::UrPayloadTooLarge
            };
            assert_eq!(error.kind, expected_kind);
            assert_eq!(decoder.ur_type(), None);
            assert!(!decoder.complete());
            assert_eq!(decoder.payload().expect("payload query"), None);
            eprintln!("peer width {width}: count={count}, pool_cap={pool_cap}, first-frame reject");
        } else {
            let mut encoder =
                UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
                    "crypto-psbt",
                    &payload,
                    width,
                )
                .expect("inbound-sized fixture encodes the maximum payload at every peer width");
            assert_eq!(encoder.fragment_count(), count);
            for _ in 0..count {
                let frame = encoder.next_frame().expect("inbound fixture frame");
                assert!(decoder
                    .receive_frame(&frame)
                    .expect("every frame fits the real pools"));
            }
            assert!(decoder.complete());
            assert_eq!(
                decoder.payload().expect("payload").expect("complete"),
                payload
            );
            eprintln!("peer width {width}: count={count}, pool_cap={pool_cap}, reassembled");
        }
    }
}

#[test]
fn custom_workspace_rejects_first_frame_above_its_real_pools() {
    let mut decoded = [None; 1];
    let mut buffer = [None; 1];
    let mut queue = [None; 1];
    let mut received = [None; 1];
    let mut message = [0u8; 8];
    let mut equations = [0u8; 8];
    let mut index_scratch = [0u16; 1];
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
    let frame = frame_for_part(1, 2, 2, &[0u8]);
    let error = decoder
        .receive_frame(&format!("ur:bytes/1-2/{frame}"))
        .expect_err("a two-fragment session cannot fit one-slot pools");
    assert_eq!(error.kind, ShlosiloErrorKind::UrPayloadTooLarge);
    assert_eq!(decoder.ur_type(), None);
    assert!(!decoder.complete());
    assert_eq!(decoder.payload().expect("payload query"), None);
}

#[test]
fn compatibility_query_reports_inbound_not_outbound() {
    assert_eq!(
        shlosilo::encoding::fountain::source_fragments_max(),
        shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX
    );
}
