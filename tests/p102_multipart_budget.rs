//! P1-02 remediation landing tests (2026-09-01 Audit #4) — multipart resource budgets
//!
//! Audit findings:
//! - wire message_length cast directly as usize; the decoder side had no MULTIPART_PAYLOAD_MAX_LEN check
//! - silent u64 → usize/u32 narrowing (dangerous on 32-bit Thumb)
//! - missing fragment/count/message consistency validation
//!
//! Covers: decoder-side inbound budget locking + a legal-path smoke test + the FFI
//! exit budget. The outbound encoder uses the separate signed-artifact budget.
//! part_from_cbor's item-by-item validation (wire_len fallible / message_length budget /
//! fragment-count-message consistency) is covered at the ur_multipart::tests unit level.
#![cfg(feature = "alloc-fallback")]

mod common;

#[cfg(feature = "prim-scalar-reduce")]
use common::rng_ffi::*;
use shlosilo::ur::ur_multipart::{UrMultipartDecoder, MULTIPART_PAYLOAD_MAX_LEN};

/// Legal multipart roundtrip smoke (budget tightening must not break legal paths)
#[test]
fn p102_valid_multipart_roundtrip() {
    let payload: std::vec::Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    let mut enc = shlosilo::ur::ur_multipart::UrMultipartEncoder::<
        { shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX },
    >::new_with_cap("bytes", &payload, 200)
    .unwrap();
    let mut dec = UrMultipartDecoder::new();
    let n = enc.fragment_count();
    for _ in 0..n {
        let frame = enc.next_frame().unwrap();
        assert!(dec.receive_frame(frame.as_str()).unwrap());
    }
    assert!(dec.complete());
    let out = dec.payload().unwrap().unwrap();
    assert_eq!(out, payload);
}

/// Budget constant declarations unchanged (inbound payload / frame wire ceiling)
#[test]
fn p102_budget_constants() {
    assert_eq!(MULTIPART_PAYLOAD_MAX_LEN, 256 * 240);
    assert_eq!(shlosilo::ur::ur_multipart::MULTIPART_FRAME_MAX_LEN, 40960);
}

/// The encoder rejects payloads above the signed-artifact budget while accepting
/// payloads above the smaller inbound decoder cap.
#[test]
fn p102_encoder_over_budget_rejected() {
    let above_inbound = std::vec![0u8; MULTIPART_PAYLOAD_MAX_LEN + 1];
    assert!(
        shlosilo::ur::ur_multipart::UrMultipartEncoder::new("bytes", &above_inbound, 200).is_ok(),
        "the outbound encoder must accept payloads above the inbound decoder cap"
    );

    let big = std::vec![0u8; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN + 1];
    let r = shlosilo::ur::ur_multipart::UrMultipartEncoder::new("bytes", &big, 200);
    assert!(
        r.is_err(),
        "encoder payload above the signed-artifact budget must be rejected"
    );
}

/// FFI review-open payload budget (the FFI exit of the same decoder-side budget)
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn p102_typed_sign_over_budget_rejected() {
    use shlosilo::ffi::c_abi::REVIEW_LINES_BUF;
    use shlosilo::ffi::rng_source::{
        shlosilo_review_close_ffi, shlosilo_review_handle_ws_len, shlosilo_review_open_ffi,
        ShlosiloSigningRequestContext,
    };
    use shlosilo::network::Network;
    use shlosilo::rng::identity::SessionIdentity;
    use shlosilo::types::key_session::KeySession;

    let session = KeySession::from_entropy(&[0x11; 16], b"").expect("real KeySession");
    let context = ReviewContext::new("crypto-psbt", Network::BitcoinMainnet as u8, 255, 1, None);
    let ffi_context = ShlosiloSigningRequestContext {
        type_tag: context.type_name().as_ptr().cast::<u8>(),
        type_tag_len: context.type_name().to_bytes().len() as u32,
        network_fallback: context.network_fallback,
        tail_view: context.tail_view,
        key_source_id: context.key_source_id,
        account_id: core::ptr::null(),
    };
    let session_id = SessionIdentity([0x51; 32]);
    // Call review_open directly so the historical out_used == 0 assertions stay
    // observable; ReviewHandle::open intentionally owns that out-param.
    let review = |payload: &[u8]| -> (i32, u32) {
        let need = unsafe { shlosilo_review_handle_ws_len(context.type_name().as_ptr()) } as usize;
        let mut workspace = AlignedWorkspace::new(need);
        let mut lines = vec![0u8; REVIEW_LINES_BUF];
        let mut used = 0u32;
        let mut count = 0u32;
        let mut flags = 0u32;
        let mut in_out = 0u32;
        let mut break_mask = 0u64;
        let mut review = core::ptr::null_mut();
        let rc = unsafe {
            shlosilo_review_open_ffi(
                &session,
                payload.as_ptr(),
                payload.len() as u32,
                &ffi_context,
                session_id.0.as_ptr(),
                0,
                workspace.as_mut_slice().as_mut_ptr(),
                workspace.len() as u32,
                lines.as_mut_ptr(),
                lines.len() as u32,
                &mut used,
                &mut count,
                &mut flags,
                &mut in_out,
                &mut break_mask,
                &mut review,
            )
        };
        if rc == 0 {
            assert_eq!(unsafe { shlosilo_review_close_ffi(&mut review) }, 0);
        }
        (rc, used)
    };

    let big = std::vec![0u8; MULTIPART_PAYLOAD_MAX_LEN + 1];
    let (rc, actual) = review(&big);
    // T1-14 (2026-11-19 audit, closed 2026-11-20): "rc != 0" cannot tell a budget rejection from a
    // content rejection - the payload here is zero-filled garbage, so several later checks would also
    // fail. The two shapes are now told apart by their codes: the oversized payload must be refused
    // with the capacity code *before* any content check, while the same call with a small payload
    // fails later (content), i.e. with a different code.
    let budget_code = shlosilo::error::ShlosiloErrorCode::BufferTooSmall as i32;
    assert_eq!(
        rc, budget_code,
        "payload > MULTIPART_PAYLOAD_MAX_LEN must be refused with the capacity code"
    );
    assert_eq!(actual, 0, "a refused call must not report a written length");

    let small = std::vec![0u8; 16];
    let (rc_small, actual_small) = review(&small);
    assert_ne!(
        rc_small, budget_code,
        "the in-budget control must fail for content reasons, not with the capacity code"
    );
    assert_eq!(
        actual_small, 0,
        "a content refusal must not report a written length"
    );
}

//-- Audit #6 P1-02: duplicate frames consume no budget + reset when work is exceeded --

/// Duplicate frames consume no retained budget — mass repeated scanning must not trigger a reset (usability DoS fix)
#[test]
fn p102_duplicate_frames_do_not_consume_budget() {
    let payload: std::vec::Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
    let mut enc = shlosilo::ur::ur_multipart::UrMultipartEncoder::<
        { shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX },
    >::new_with_cap("bytes", &payload, 200)
    .unwrap();
    let mut dec = UrMultipartDecoder::new();
    let n = enc.fragment_count();
    // First pass: all frames
    let mut frames = Vec::new();
    for _ in 0..n {
        frames.push(enc.next_frame().unwrap());
    }
    for f in &frames {
        assert!(dec.receive_frame(f.as_str()).unwrap());
    }
    // Re-scan the same frame 10000 times: each Ok(false); must not reset the session (the session stays complete)
    for _ in 0..10_000 {
        let accepted = dec.receive_frame(frames[0].as_str()).unwrap();
        assert!(!accepted, "duplicate frame must not be accepted");
        assert!(dec.complete(), "duplicate scan must not reset the session");
    }
}

/// Legal sessions are not collateral damage when the retained budget nears its cap.
///
/// The payload here is large enough to exercise the retained-byte budget. The
/// profile-derived inbound cap and real decoder pools, not a historical 256-part
/// literal, determine how many systematic frames can be retained.
#[test]
fn p102_max_payload_session_within_budget() {
    // 250 parts x 200 B: stay below the profile-derived inbound domain while
    // exercising the retained-byte budget.
    let payload: std::vec::Vec<u8> = vec![0u8; 250 * 200];
    assert!(payload.len() <= MULTIPART_PAYLOAD_MAX_LEN);
    let mut enc = shlosilo::ur::ur_multipart::UrMultipartEncoder::<
        { shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX },
    >::new_with_cap("bytes", &payload, 200)
    .unwrap();
    let mut dec = UrMultipartDecoder::new();
    let n = enc.fragment_count();
    for _ in 0..n {
        let f = enc.next_frame().unwrap();
        assert!(
            dec.receive_frame(f.as_str()).is_ok(),
            "profile-derived payload must fit within the retained-byte budget"
        );
    }
    assert!(dec.complete());
    assert_eq!(dec.payload().unwrap().unwrap(), payload);
}
