//! QR transport limits (S2 / B-7): the two directions are not one number.
//!
//! ## What this pins
//!
//! 1. **Inbound** (wallet → device) is bounded by the profile-derived fountain
//!    pools (`decoded`/`buffer`/`queue`/`received`), inbound fragment width and
//!    inbound fragment-count cap. It completes at `decoded_count >= sequence_count`;
//!    the runtime guard refuses a first frame whose count cannot fit the actual
//!    workspace instead of collecting a session that can never assemble.
//! 2. **Outbound** (device → wallet) is bounded by the signed-artifact budget,
//!    `SIGN_OUTPUT_BYTES = UR_PAYLOAD_MAX + 16 KiB`; the encoder may frame anything
//!    the sign FFI can emit, while the decoder keeps the smaller inbound cap.
//! 3. The Rust cap and firmware query must agree - the carrier allocates through
//!    `shlosilo_sign_output_cap_ffi()`, so a profile change cannot leave a stale
//!    literal in the C source.
//! 4. The outbound output-policy gate enforces a minimum signed-artifact
//!    capacity; larger caller buffers are accepted and clamped to that budget.

#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
mod common;

#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
use common::rng_ffi::*;

use shlosilo::error::ShlosiloErrorKind;
use shlosilo::ur::ur_multipart::{UrMultipartDecoder, UrMultipartEncoder};

const PRODUCT_TASK_C: &str = include_str!("../flux/forgebox/src/tasks/product_task.c");

const INBOUND: usize = 256 * 240;
const OUTBOUND: usize = shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;

/// 1. The inbound cap is the slot-derived one, and the firmware agrees with it.
#[test]
fn inbound_cap_is_the_slot_derived_value_on_both_sides() {
    // Rust side: the constant the FFI and XMR plaintext budgets derive from.
    let rust_inbound = shlosilo::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN;
    assert_eq!(
        rust_inbound, INBOUND,
        "inbound reassembly cap: 1024 decode slots x ~65 B sender fragments"
    );
    // Firmware side.
    assert!(
        PRODUCT_TASK_C.contains("#define UR_PAYLOAD_MAX            SHLOSILO_LIMITS_UR_PAYLOAD_MAX"),
        "the firmware's inbound buffer must come from the generated profile projection \
         (otherwise a payload is collected that the signer then refuses)"
    );
}

/// 2. The outbound cap is 64 KiB + slack on both sides.
#[test]
fn outbound_cap_is_64k_on_both_sides() {
    // The carrier must query the FFI's profile-derived capacity rather than
    // repeat the arithmetic or pin a generated-header literal.
    assert!(
        PRODUCT_TASK_C.contains("shlosilo_sign_output_cap_ffi()"),
        "the firmware's signed-artifact buffer must use the FFI capacity query"
    );
    assert_eq!(
        PRODUCT_TASK_C
            .matches("g_sign_out = (uint8_t *)ExtMalloc(out_cap);")
            .count(),
        2,
        "both sign and pairing must allocate their output from the queried capacity"
    );
    assert!(
        !PRODUCT_TASK_C.contains("SIGN_OUT_MAX")
            && !PRODUCT_TASK_C.contains("SHLOSILO_LIMITS_SIGN_OUTPUT_BYTES"),
        "legacy signed-output capacity literals must not remain in the product flow"
    );
    // ...and the projected constant is the outbound cap the FFI budget gate accepts.
    assert_eq!(OUTBOUND, shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN);
    // Derived: the request plus the fields signing appends (16 KiB of headroom).
    assert_eq!(OUTBOUND, shlosilo::limits::UR_PAYLOAD_MAX + 16 * 1024);
}

/// Build one real deterministic ETH attempt for a minimum-cap policy case.
#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
fn with_prepared_attempt(
    f: impl FnOnce(&mut AttemptHandle<'_>, &mut AlignedWorkspace, &mut AlignedWorkspace),
) {
    let session =
        shlosilo::types::key_session::KeySession::from_entropy(&[0x11; 16], b"").expect("session");
    let payload = common::eth_lab::real_request_payload();
    let context = ReviewContext::new("eth-sign-request", 1, 255, 1, None);
    let mut review = ReviewHandle::open(
        &session,
        &payload,
        &context,
        shlosilo::rng::identity::SessionIdentity([0x39; 32]),
        15,
    )
    .expect("ETH review opens");
    assert_eq!(review.requirement(), 0);
    let mut attempt =
        AttemptHandle::prepare(&mut review, None).expect("deterministic attempt prepares");
    let mut ws = AlignedWorkspace::new(shlosilo::ffi::c_abi::shlosilo_sign_ws_len() as usize);
    let mut scratch =
        AlignedWorkspace::new(shlosilo::ffi::c_abi::shlosilo_sign_scratch_len() as usize);
    f(&mut attempt, &mut ws, &mut scratch);
}

/// 3. The frozen output policy rejects one byte below the signed-artifact
///    budget, while the exact budget and larger caller buffers reach signing.
#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
#[test]
fn outbound_budget_enforces_minimum_cap_and_accepts_larger_buffers() {
    with_prepared_attempt(|attempt, ws, scratch| {
        let mut out_under = vec![0xA5; OUTBOUND - 1];
        let mut actual_under = 0xDEAD_BEEF;
        let rc_under = sign_prepared_with_buffers(
            attempt,
            &[],
            &mut out_under,
            &mut actual_under,
            Some(ws.as_mut_slice()),
            Some(scratch.as_mut_slice()),
        );
        assert_eq!(
            rc_under, ERR_OUTPUT_POLICY,
            "one byte below the signed-artifact budget must be refused"
        );
        assert_eq!(
            actual_under, 0,
            "a refused buffer must not report a length (zero-partial-state rule)"
        );
        assert!(
            out_under.iter().all(|byte| *byte == 0),
            "a refused output must be fully sanitized"
        );
        assert!(
            !attempt.as_ptr().is_null(),
            "the pre-sign policy refusal must leave the attempt retryable"
        );

        // The exact minimum clears the policy gate and performs the real sign.
        let mut out_at = vec![0xA5; OUTBOUND];
        let mut actual_at = 0;
        let rc_at = sign_prepared_with_buffers(
            attempt,
            &[],
            &mut out_at,
            &mut actual_at,
            Some(ws.as_mut_slice()),
            Some(scratch.as_mut_slice()),
        );
        assert_eq!(
            rc_at, 0,
            "the exact signed-artifact budget must sign the real ETH fixture"
        );
        assert!(
            actual_at > 0,
            "the exact signed-artifact budget must publish an artifact"
        );
        assert!(
            out_at[..actual_at as usize]
                .iter()
                .any(|byte| *byte != 0xA5),
            "the exact signed-artifact budget must write the signed artifact"
        );
        assert!(
            attempt.as_ptr().is_null(),
            "a successful sign must consume the attempt"
        );
    });

    // A larger caller buffer is valid under the frozen minimum-cap policy. It
    // reaches the same real signing path and is clamped to the artifact budget.
    with_prepared_attempt(|attempt, ws, scratch| {
        let mut out_above = vec![0xA5; OUTBOUND + 1];
        let mut actual_above = 0;
        let rc_above = sign_prepared_with_buffers(
            attempt,
            &[],
            &mut out_above,
            &mut actual_above,
            Some(ws.as_mut_slice()),
            Some(scratch.as_mut_slice()),
        );
        assert_eq!(
            rc_above, 0,
            "a buffer above the signed-artifact budget must sign the real ETH fixture"
        );
        assert!(
            actual_above > 0,
            "a larger caller buffer must publish an artifact"
        );
        assert!(
            out_above[..actual_above as usize]
                .iter()
                .any(|byte| *byte != 0xA5),
            "a larger caller buffer must write the signed artifact"
        );
        assert_eq!(
            out_above[OUTBOUND], 0xA5,
            "signing must not write beyond the signed-artifact budget"
        );
        assert!(
            attempt.as_ptr().is_null(),
            "a successful sign must consume the attempt"
        );
    });
}

/// 4. The decoder's own limit is what makes the inbound cap structural: a
///    message needing more fragments than there are slots can never complete.
///    (Guards the reasoning in the caps module note, so a future slot-count
///    change has to revisit the cap deliberately.)
#[test]
fn inbound_cap_stays_within_what_the_slots_can_assemble() {
    // The ceiling is the part domain times the largest fragment we support: 240 B
    // is what a Sparrow-class sender emits. (A Cake-family sender uses 130-char
    // frames = ~65 B of data per part, which reaches only ~16.6 KiB - that is a
    // sender limitation, not a buffer one.)
    const SENDER_FRAGMENT: usize = 240;
    let slots = shlosilo::types::caps::UR_WS_DECODED_SLOTS;
    let reachable = slots * SENDER_FRAGMENT;
    assert!(
        INBOUND <= reachable,
        "the inbound cap ({INBOUND}) must stay under what {slots} slots can assemble \
         with {SENDER_FRAGMENT}-byte fragments ({reachable})"
    );
}

/// The encoder's content cap is the signed-artifact budget, not the inbound transport cap.
#[test]
fn outbound_encoder_uses_the_signed_artifact_budget() {
    let payload = vec![0u8; OUTBOUND];
    let encoder = UrMultipartEncoder::new("crypto-psbt", &payload, 200)
        .expect("a signed artifact at the FFI cap must be frameable");
    assert!(
        encoder.fragment_count() <= shlosilo::limits::UR_OUTBOUND_FRAGMENTS_MAX,
        "the outbound artifact must fit the profile's outbound source-fragment domain"
    );

    let too_large = vec![0u8; OUTBOUND + 1];
    let error = UrMultipartEncoder::new("crypto-psbt", &too_large, 200)
        .err()
        .expect("one byte over the signed-artifact budget must be refused");
    assert_eq!(error.kind, ShlosiloErrorKind::UrPayloadTooLarge);
}

/// Raising the encoder cap must not raise the decoder's inbound reassembly cap.
#[cfg(feature = "alloc-fallback")]
#[test]
fn inbound_decoder_keeps_the_transport_budget() {
    // payload + 9 is a legal wire message once the maximum CBOR shell is included.
    // Start one byte beyond that so this fixture cannot be accepted by the new contract.
    let payload = vec![0u8; shlosilo::limits::UR_PAYLOAD_MAX + 10];
    let mut encoder =
        UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
            "crypto-psbt",
            &payload,
            200,
        )
        .expect("the inbound-sized fixture encodes the over-budget request");
    let frame = encoder.next_frame().expect("one outbound frame");

    let mut decoder = UrMultipartDecoder::new();
    let error = decoder
        .receive_frame(&frame)
        .expect_err("the inbound decoder must refuse a message above its own cap");
    assert_eq!(error.kind, ShlosiloErrorKind::UrPayloadTooLarge);
}
