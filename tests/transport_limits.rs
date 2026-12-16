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
//! 3. The Rust caps and the firmware constants must agree - a mismatch shows up
//!    either as "collected but cannot buffer" or as a sign that succeeds into a
//!    buffer the carousel cannot carry.
//! 4. The outbound budget gate accepts the signed-artifact buffer and refuses one
//!    byte more without writing partial output.

use core::ffi::c_uint;
use std::ffi::CString;

use shlosilo::error::ShlosiloErrorKind;
use shlosilo::ur::ur_multipart::{UrMultipartDecoder, UrMultipartEncoder};

const PRODUCT_TASK_C: &str = include_str!("../flux/forgebox/src/tasks/product_task.c");

const INBOUND: usize = 256 * 240;
const OUTBOUND: usize = shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;

fn hex_decode(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    clean
        .chunks(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16).unwrap();
            let lo = (p[1] as char).to_digit(16).unwrap();
            ((hi << 4) | lo) as u8
        })
        .collect()
}

/// Call the typed sign entry with a caller buffer of `out_len` bytes.
/// The mnemonic is deliberately invalid, so the call stops right after the
/// buffer-budget gate - which is the thing under test.
fn typed_sign_with_buffer(out_len: usize) -> (i32, c_uint) {
    // A minimal, well-formed request: the fixture only has to be large enough to
    // exist, since the budget check precedes parsing.
    let payload = hex_decode(
        "70736274ff01005e02000000013aee4d6b51da574900e56d173041115bd1e1d01d4697a845784cf716a10c9806\
         0000000000ffffffff0100190000000000002251202258f2d4637b2ca3fd27614868b33dee1a242b42582d5474\
         f51730005fa99ce800000000",
    );
    let tname = CString::new("crypto-psbt").unwrap();
    let idx: Vec<u16> = vec![0u16; 12];
    let passphrase: [u8; 0] = [];
    let mut out = vec![0u8; out_len];
    let mut actual: c_uint = 0;
    let mut ws = vec![0u8; shlosilo::ffi::c_abi::shlosilo_sign_ws_len() as usize];
    let rc = unsafe {
        shlosilo::ffi::c_abi::r3::shlosilo_sign_typed_ffi(
            tname.as_ptr(),
            payload.as_ptr(),
            payload.len() as c_uint,
            idx.as_ptr(),
            12,
            passphrase.as_ptr(),
            0,
            0,
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len() as c_uint,
            &mut actual,
            ws.as_mut_ptr(),
            ws.len() as c_uint,
            core::ptr::null_mut(),
            0,
        )
    };
    (rc, actual)
}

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
    // The carrier must take the number from the header projection, not repeat the
    // arithmetic: one expression, one home.
    assert!(
        PRODUCT_TASK_C
            .contains("#define SIGN_OUT_MAX              SHLOSILO_LIMITS_SIGN_OUTPUT_BYTES"),
        "the firmware's signed-artifact buffer must come from the generated limits header"
    );
    // ...and the projected constant is the outbound cap the FFI budget gate accepts.
    assert_eq!(OUTBOUND, shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN);
    // Derived: the request plus the fields signing appends (16 KiB of headroom).
    assert_eq!(OUTBOUND, shlosilo::limits::UR_PAYLOAD_MAX + 16 * 1024);
}

/// 3. The budget gate: a 64 KiB buffer reaches the mnemonic check (i.e. the
///    budget accepted it), one byte more is refused as a buffer problem.
#[test]
fn outbound_budget_accepts_64k_and_refuses_more() {
    let (rc_at, actual_at) = typed_sign_with_buffer(OUTBOUND);
    let (rc_over, actual_over) = typed_sign_with_buffer(OUTBOUND + 1);

    // Exact codes, not just "they differ": 64 KiB stops at the (deliberately
    // invalid) mnemonic, i.e. it passed the budget gate, while one byte more is
    // refused as a buffer problem.
    assert_eq!(
        rc_at,
        shlosilo::error::ShlosiloErrorCode::InvalidMnemonic as i32,
        "64 KiB must clear the buffer gate and fail on the placeholder mnemonic"
    );
    assert_eq!(
        rc_over,
        shlosilo::error::ShlosiloErrorCode::BufferTooSmall as i32,
        "64 KiB + 1 must be refused by the budget gate"
    );
    assert_eq!(
        actual_over, 0,
        "a refused buffer must not report a length (zero-partial-state rule)"
    );
    assert_eq!(
        actual_at, 0,
        "nothing is written when the mnemonic is invalid: no partial output"
    );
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
