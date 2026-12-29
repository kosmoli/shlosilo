//! The over-budget corpus must reset a non-empty decoder session and then reuse
//! the same fixed pools for a fresh valid frame.

use shlosilo::encoding::fountain::{FountainWs, IdxKey, IdxSet};
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::ur::ur_multipart::{UrDecodeWsLayout, UrMultipartDecoder};

const CORPUS: &str = include_str!("../fuzz/seedcorpus/multipart_decoder/over_budget_reset");
const SINGLE_VALID: &str = include_str!("../fuzz/seedcorpus/multipart_decoder/single_valid");

#[test]
fn over_budget_reset_clears_nonempty_incomplete_session_and_reuses_pools() {
    let lines: Vec<&str> = CORPUS.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "over_budget_reset must contain exactly three frames"
    );
    assert_ne!(
        lines[0], lines[2],
        "the first count=2 frame must differ from single_valid"
    );
    assert_eq!(
        lines[2],
        SINGLE_VALID.trim_end_matches('\n'),
        "the final frame must be single_valid"
    );

    let mut decoded = core::array::from_fn::<Option<usize>, 8, _>(|_| None);
    let mut buffer = core::array::from_fn::<Option<(IdxSet, usize)>, 8, _>(|_| None);
    let mut queue = core::array::from_fn::<Option<usize>, 8, _>(|_| None);
    let mut received = core::array::from_fn::<Option<IdxKey>, 8, _>(|_| None);
    let mut message = [0u8; 512];
    let mut equations = [0u8; 8 * 64];
    let mut index_scratch = [0u16; 16];
    let mut frame_scratch = [0u8; 4096];
    let mut payload = [0u8; 512];
    let scratch_len = UrDecodeWsLayout::compute()
        .sensitive_spans
        .last()
        .map(|(_, len)| (*len).min(frame_scratch.len()))
        .unwrap_or(0);

    let mut decoder = UrMultipartDecoder::with_ws(FountainWs {
        decoded: &mut decoded,
        buffer: &mut buffer,
        queue: &mut queue,
        received: &mut received,
        message: &mut message,
        equations: &mut equations,
        index_scratch: &mut index_scratch,
    });

    assert!(
        decoder
            .receive_frame_with(lines[0], &mut frame_scratch[..scratch_len])
            .expect("the count=2 frame must establish a session"),
        "the count=2 frame must be new information"
    );
    assert_eq!(decoder.ur_type(), Some("bytes"));
    assert!(
        !decoder.complete(),
        "the count=2 first frame must leave an incomplete non-empty session"
    );

    let error = decoder
        .receive_frame_with(lines[1], &mut frame_scratch[..scratch_len])
        .expect_err("the count>8 frame must exceed the fixed pools");
    assert_eq!(error.kind, ShlosiloErrorKind::UrPayloadTooLarge);
    assert_eq!(decoder.ur_type(), None, "reset must clear the active type");
    assert!(!decoder.complete(), "reset must clear completion state");

    assert!(
        decoder
            .receive_frame_with(lines[2], &mut frame_scratch[..scratch_len])
            .expect("single_valid must be accepted after reset"),
        "the post-reset frame must be new information"
    );
    assert!(
        decoder.complete(),
        "the reused pools must complete a fresh session"
    );
    let payload_len = decoder
        .payload_into(&mut payload)
        .expect("post-reset payload query")
        .expect("post-reset payload must be complete");
    let expected: [u8; 32] = core::array::from_fn(|index| (index * 7 + 3) as u8);
    assert_eq!(payload_len, expected.len());
    assert_eq!(&payload[..payload_len], &expected);
}
