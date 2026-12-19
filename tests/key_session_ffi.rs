//! Prepared-sign FFI coverage for ETH plus the shared KeySession lifecycle.
//!
//! Deterministic ETH requests run through review-open -> prepare ->
//! sign_prepared and match the direct business oracle byte for byte, including
//! the signature's r/s/v and echoed request id. Session-free and handle-negative
//! tests pin lifecycle, null/under-capacity probes, and failure atomicity.
//!
//! Handle construction contract (Z6 / R3 Z3.3c caller-workspace): the caller
//! OWNS the handle storage and the session is constructed IN PLACE — Rust glue
//! `ptr::write`s it into a static slot / caller workspace; here that is
//! `MaybeUninit` + `ptr::write` over a workspace buffer. `Box::into_raw` is
//! deliberately absent: the handle lifecycle must not touch the allocator
//! (see `scripts/z6_langitem_check.sh` / `probes/noalloc`).
//!
//! The ETH request fixture is reused (tests/pico2_smoke_parity.rs's UR, shared
//! with flux/host-sim/sim_l3.c) — nothing here hand-rolls an ETH sign request.
// Chain axis: this file exercises the feature = "chain-xmr" surface; without that switch
// compiled in, the API it drives does not exist.
#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

mod common;

#[allow(dead_code)]
#[path = "common/capability_sign.rs"]
mod capability_sign;

use common::rng_ffi::*;
use core::mem::MaybeUninit;

// Chain axis (`chain-eth`): this file's fixture is the shared ETH sign request, so
// the items below are the ones that actually *sign* it. On a face without that switch
// the sign face answers `ChainKindUnsupported` (-10) before it looks at buffers or
// lengths, which is the designed behaviour - so the deterministic parity test (and
// the helpers only it uses) is gated on `chain-eth`. The lifecycle / NULL-argument /
// workspace-probe tests stay ungated on purpose: they are rejected before dispatch
// and are exactly the surface a non-ETH carrier also runs.
#[cfg(feature = "chain-eth")]
use shlosilo::business::review::{self, ReviewKeys, ReviewWorkspace};
#[cfg(feature = "chain-eth")]
use shlosilo::business::sign::SignInput;
#[cfg(feature = "chain-eth")]
use shlosilo::canonical::TailView;
#[cfg(feature = "chain-eth")]
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::error::ShlosiloErrorCode;
use shlosilo::ffi::c_abi::r3::shlosilo_session_free_ffi;
use shlosilo::ffi::c_abi::shlosilo_sign_ws_len;
use shlosilo::ffi::rng_source::{
    shlosilo_review_open_ffi, shlosilo_sign_prepared_ffi, ShlosiloSigningRequestContext,
};
#[cfg(feature = "chain-eth")]
use shlosilo::network::Network;
#[cfg(feature = "chain-eth")]
use shlosilo::rng::identity::{registry, SessionIdentity};
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_decode;

const OK: i32 = 0;
const ERR_NULL_POINTER: i32 = ShlosiloErrorCode::InvalidArgument as i32;
const ERR_BUFFER_TOO_SMALL: i32 = ShlosiloErrorCode::BufferTooSmall as i32;

/// ETH sign-request fixture UR — the same string as tests/pico2_smoke_parity.rs
/// and flux/host-sim/sim_l3.c (the shared C-oracle fixture). Reused verbatim.
const ETH_SIGN_REQUEST_URI: &str = "ur:eth-sign-request/oxadtpdagdndcawmgtfrkigrpmndutdnbtkgfssbjnaohddmaowpadlalrfrnysgaelrktecmwaelfgmaymwcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcplfaxvdlartlalalaaxaaaaadylgymome";

/// Fixture wallet entropy (same fixture entropy as tests/xmr_sign_zero_alloc.rs).
const FIXTURE_ENTROPY: [u8; 16] = [
    0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29, 0x16,
];

/// 24-word fixture entropy (KeySession's other supported shape).
#[cfg(feature = "chain-eth")]
const FIXTURE_ENTROPY_24: [u8; 32] = [0x11u8; 32];

/// Z6/R3 caller-workspace handle contract: construct the session IN PLACE in
/// caller-owned storage (Rust glue: `ptr::write` into a static slot / workspace;
/// here `MaybeUninit` + `ptr::write` — the r3_tests `dec_ws.as_mut_ptr()`
/// discipline). `Box::into_raw` is deliberately NOT used: the handle lifecycle
/// must stay off the allocator (zero-heap face).
fn place_session(slot: &mut MaybeUninit<KeySession>, entropy: &[u8]) -> *mut KeySession {
    let session = KeySession::from_entropy(entropy, b"").expect("session");
    let handle = slot.as_mut_ptr();
    unsafe { core::ptr::write(handle, session) };
    handle
}

fn eth_fixture_payload() -> std::vec::Vec<u8> {
    let decoded = ur_decode::decode(ETH_SIGN_REQUEST_URI).expect("fixture UR decodes");
    decoded.as_ref().to_vec()
}

fn eth_context_ffi() -> ShlosiloSigningRequestContext {
    ShlosiloSigningRequestContext {
        type_tag: c"eth-sign-request".as_ptr().cast::<u8>(),
        type_tag_len: b"eth-sign-request".len() as u32,
        network_fallback: 10, // EthereumMainnet; null-session rejection precedes dispatch.
        tail_view: 255,
        key_source_id: 1,
        account_id: core::ptr::null(),
    }
}

#[cfg(feature = "chain-eth")]
fn open_eth_review<'a>(session: &'a KeySession, payload: &'a [u8]) -> ReviewHandle<'a> {
    let context = ReviewContext::new("eth-sign-request", 10, 255, 1, None);
    ReviewHandle::open(session, payload, &context, SessionIdentity([0x37; 32]), 13)
        .expect("ETH review opens")
}

/// Run one review-open null-argument probe and close any unexpectedly issued
/// handle before dropping the caller-owned workspace.
///
/// # Safety
///
/// Every non-NULL session/request/context pointer must satisfy the frozen
/// review-open contract for its stated range.
unsafe fn review_open_null_arg_probe(
    session: *const KeySession,
    request: *const u8,
    request_len: u32,
    context: *const ShlosiloSigningRequestContext,
) -> (i32, u32) {
    let need = unsafe {
        shlosilo::ffi::rng_source::shlosilo_review_handle_ws_len(c"eth-sign-request".as_ptr())
    } as usize;
    let mut ws = AlignedWorkspace::new(need.max(1));
    let mut lines = vec![0u8; shlosilo::ffi::c_abi::REVIEW_LINES_BUF];
    let mut used = 0xDEAD_BEEF;
    let mut count = 0xDEAD_BEEF;
    let mut flags = 0xDEAD_BEEF;
    let mut in_out = 0xDEAD_BEEF;
    let mut break_mask = 0xDEAD_BEEF_DEAD_BEEF;
    let mut review = core::ptr::null_mut();
    let rc = unsafe {
        shlosilo_review_open_ffi(
            session,
            request,
            request_len,
            context,
            [0x37u8; 32].as_ptr(),
            13,
            ws.as_mut_slice().as_mut_ptr(),
            ws.len() as u32,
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
    if !review.is_null() {
        // SAFETY: the handle was issued into this function's live workspace.
        unsafe { shlosilo::ffi::rng_source::shlosilo_review_close_ffi(&mut review) };
    }
    (rc, used)
}

/// Run the deterministic ETH handle chain with freshly allocated signing buffers.
#[cfg(feature = "chain-eth")]
fn sign_via_prepared_eth(session: &KeySession, payload: &[u8]) -> SignOutput {
    let mut review = open_eth_review(session, payload);
    assert_eq!(review.requirement(), 0, "the ETH fixture is deterministic");
    let mut attempt = AttemptHandle::prepare(&mut review, None).expect("ETH attempt prepares");
    sign_prepared(&mut attempt, &[])
}

//-- 1. Deterministic ETH parity: prepared handle chain == direct business oracle --

#[cfg(feature = "chain-eth")]
#[test]
fn ffi_sign_prepared_eth_end_to_end_matches_direct_oracle() {
    let decoded = ur_decode::decode(ETH_SIGN_REQUEST_URI).expect("fixture UR decodes");
    let payload = decoded.as_ref();
    let request_id = shlosilo::ur::codec::eth_sign_request::parse_eth_sign_request(payload)
        .expect("fixture request parses")
        .request_id
        .expect("fixture request carries an id");

    let mut review_ws = vec![0u8; shlosilo::ffi::c_abi::review_ws_len()];
    let review_view = review::build_request(
        ReviewKeys::None,
        decoded.type_tag(),
        payload,
        Network::EthereumMainnet,
        None,
        ReviewWorkspace {
            arena: &mut [],
            recs: &mut [],
            typed_data: &mut review_ws,
            sign_ws: &mut [],
        },
    )
    .expect("direct capability review view builds");
    let options = capability_sign::SignOptions {
        network: Network::EthereumMainnet,
        tail: TailView::CAKE,
        ki_records: &[],
        key_source_id: registry::KEY_SOURCE_SESSION,
        session_id: SessionIdentity([0x37; 32]),
        attempt_nonce: 13,
        review_digest: review::review_digest(&review_view),
        account_id: None,
    };

    // Preserve both supported mnemonic shapes in the migrated parity coverage.
    for entropy in [&FIXTURE_ENTROPY[..], &FIXTURE_ENTROPY_24[..]] {
        let input = SignInput::Mnemonic {
            mnemonic: Mnemonic::from_entropy(entropy).expect("mnemonic"),
            passphrase: b"",
        };
        let mut expected = [0u8; 512];
        let expected_len = capability_sign::sign_with_options(
            input,
            decoded.type_tag(),
            payload,
            &[],
            options,
            &mut expected,
        )
        .expect("direct capability sign");
        let expected_digest =
            shlosilo::encoding::sha256::hash(&expected[..expected_len]).expect("sha256");
        println!(
            "key_session_ffi golden: entropy_bytes={} artifact_bytes={} sha256={expected_digest:?}",
            entropy.len(),
            expected_len
        );

        let session = KeySession::from_entropy(entropy, b"").expect("session");
        let actual = sign_via_prepared_eth(&session, payload);
        assert_eq!(actual.rc, OK, "prepared sign must sign the fixture");
        assert_eq!(
            actual.len as usize, expected_len,
            "signature lengths must match"
        );
        assert_eq!(
            actual.bytes.as_slice(),
            &expected[..expected_len],
            "prepared handle chain must match the direct business oracle byte for byte"
        );

        let expected_sig =
            shlosilo::ur::codec::eth_signature::parse_eth_signature(&expected[..expected_len])
                .expect("direct oracle emits an eth-signature container");
        let actual_sig = shlosilo::ur::codec::eth_signature::parse_eth_signature(&actual.bytes)
            .expect("prepared sign emits an eth-signature container");
        assert_eq!(actual_sig.signature_len, expected_sig.signature_len);
        assert_eq!(
            actual_sig.request_id, request_id,
            "request id must be echoed"
        );
        assert_eq!(expected_sig.request_id, request_id, "oracle request id");
        assert_eq!(
            &actual_sig.signature[..32],
            &expected_sig.signature[..32],
            "r bytes must match the direct oracle"
        );
        assert_eq!(
            &actual_sig.signature[32..64],
            &expected_sig.signature[32..64],
            "s bytes must match the direct oracle"
        );
        assert_eq!(
            &actual_sig.signature[64..actual_sig.signature_len],
            &expected_sig.signature[64..expected_sig.signature_len],
            "v bytes must match the direct oracle"
        );
    }
}

//-- 2. Handle lifecycle: double free / null free return error codes, never UB --

#[test]
fn session_free_lifecycle_contract() {
    let mut slot_mem = MaybeUninit::<KeySession>::uninit();
    let handle = place_session(&mut slot_mem, &FIXTURE_ENTROPY);
    let mut slot = handle;

    assert_eq!(unsafe { shlosilo_session_free_ffi(&mut slot) }, OK);
    assert!(slot.is_null(), "free must NULL the caller's handle slot");
    // same variable freed twice: the second call sees the NULLed slot
    assert_eq!(
        unsafe { shlosilo_session_free_ffi(&mut slot) },
        ERR_NULL_POINTER,
        "second free must be an error code, not UB"
    );
    assert!(slot.is_null());

    // NULL slot pointer
    assert_eq!(
        unsafe { shlosilo_session_free_ffi(core::ptr::null_mut()) },
        ERR_NULL_POINTER,
        "NULL slot pointer must be an error"
    );
    // NULL handle inside a valid slot
    let mut null_handle: *mut KeySession = core::ptr::null_mut();
    assert_eq!(
        unsafe { shlosilo_session_free_ffi(&mut null_handle) },
        ERR_NULL_POINTER,
        "NULL handle must be an error"
    );
}

//-- 3. Gate4 discipline on the handle entry: null session / ws probe --
#[test]
fn session_sign_null_session_rejected() {
    let payload = eth_fixture_payload();
    let context = eth_context_ffi();
    let need = unsafe {
        shlosilo::ffi::rng_source::shlosilo_review_handle_ws_len(
            context.type_tag.cast::<core::ffi::c_char>(),
        )
    } as usize;
    let mut ws = AlignedWorkspace::new(need.max(1));
    let mut lines = vec![0u8; shlosilo::ffi::c_abi::REVIEW_LINES_BUF];
    let mut actual: u32 = 0xDEAD_BEEF;
    let mut count = 0xDEAD_BEEF;
    let mut flags = 0xDEAD_BEEF;
    let mut in_out = 0xDEAD_BEEF;
    let mut break_mask = 0xDEAD_BEEF_DEAD_BEEF;
    let mut review = core::ptr::null_mut();
    let rc = unsafe {
        shlosilo_review_open_ffi(
            core::ptr::null(),
            payload.as_ptr(),
            payload.len() as u32,
            &context,
            [0x37u8; 32].as_ptr(),
            13,
            ws.as_mut_slice().as_mut_ptr(),
            ws.len() as u32,
            lines.as_mut_ptr(),
            lines.len() as u32,
            &mut actual,
            &mut count,
            &mut flags,
            &mut in_out,
            &mut break_mask,
            &mut review,
        )
    };
    assert_eq!(rc, ERR_NULL_POINTER, "NULL session must be rejected");
    assert_eq!(actual, 0, "failure path must zero actual_len");
    assert!(
        review.is_null(),
        "a rejected review must not publish a handle"
    );
}

#[test]
fn session_sign_ws_probe_reports_requirement() {
    let mut out = [0u8; 512];
    let mut actual: u32 = 0;
    let rc = unsafe {
        shlosilo_sign_prepared_ffi(
            core::ptr::null_mut(),
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut actual,
            core::ptr::null_mut(), // ws == NULL: pure probe
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(rc, OK, "ws == NULL is the pure probe (family contract)");
    assert_eq!(
        actual,
        shlosilo_sign_ws_len(),
        "probe must report the workspace requirement"
    );
}

//-- 4. Negative probes (M2): buffers / pointers — error codes, never UB --

/// Undersized output buffer → OutputPolicy, `actual_len` zeroed (Gate4 #2:
/// zero on every failure path — a partial write is never reported as success).
///
/// `chain-eth`-gated: the fixture and prepared attempt use the ETH review face.
#[cfg(feature = "chain-eth")]
#[test]
fn session_sign_output_buf_too_small_reports_buffer_too_small() {
    let payload = eth_fixture_payload();
    let session = KeySession::from_entropy(&FIXTURE_ENTROPY, b"").expect("session");
    let mut review = open_eth_review(&session, &payload);
    assert_eq!(review.requirement(), 0);
    let mut attempt = AttemptHandle::prepare(&mut review, None).expect("attempt prepares");
    let mut out = [0u8; 8]; // ≪ the frozen signed-artifact budget
    let mut actual: u32 = 0;
    let need = shlosilo_sign_ws_len() as usize;
    let mut ws = AlignedWorkspace::new(need);
    let mut scratch =
        AlignedWorkspace::new(shlosilo::ffi::c_abi::shlosilo_sign_scratch_len() as usize);
    let rc = sign_prepared_with_buffers(
        &mut attempt,
        &[],
        &mut out,
        &mut actual,
        Some(ws.as_mut_slice()),
        Some(scratch.as_mut_slice()),
    );
    assert_eq!(
        rc, ERR_OUTPUT_POLICY,
        "undersized output buffer must report OutputPolicy"
    );
    assert_eq!(actual, 0, "failure path must zero actual_len");
    assert!(
        !attempt.as_ptr().is_null(),
        "preflight refusal keeps the attempt"
    );
    assert_eq!(attempt.close(), 0);
}

/// NULL required args (context / payload / output_buf) → ERR_NULL_POINTER,
/// `actual_len` zeroed. The session handle may be NULL first (excluded in the
/// entry prologue), so each case is probed with a live session.
#[test]
fn session_sign_null_required_args_rejected() {
    let payload = eth_fixture_payload();
    let session = KeySession::from_entropy(&FIXTURE_ENTROPY, b"").expect("session");
    let context = eth_context_ffi();

    let (rc, actual) = unsafe {
        review_open_null_arg_probe(
            &session,
            payload.as_ptr(),
            payload.len() as u32,
            core::ptr::null(),
        )
    };
    assert_eq!(
        rc, ERR_NULL_POINTER,
        "case 0: NULL context must be rejected"
    );
    assert_eq!(actual, 0, "case 0: failure path must zero actual_len");

    let (rc, actual) =
        unsafe { review_open_null_arg_probe(&session, core::ptr::null(), 0, &context) };
    assert_eq!(
        rc, ERR_NULL_POINTER,
        "case 1: NULL payload must be rejected"
    );
    assert_eq!(actual, 0, "case 1: failure path must zero actual_len");

    let out = [0u8; 512];
    let mut actual: u32 = 0;
    let need = shlosilo_sign_ws_len() as usize;
    let mut ws = AlignedWorkspace::new(need);
    let rc = unsafe {
        shlosilo_sign_prepared_ffi(
            core::ptr::null_mut(),
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            out.len() as u32,
            &mut actual,
            ws.as_mut_slice().as_mut_ptr(),
            need as u32,
            core::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(
        rc, ERR_NULL_POINTER,
        "case 2: NULL output buffer must be rejected"
    );
    assert_eq!(actual, 0, "case 2: failure path must zero actual_len");
}

/// ws under-capacity → BufferTooSmall AND `actual_len` reports the required
/// workspace length (the documented exception to the zero-on-failure rule —
/// the caller needs the number to resize).
#[test]
fn session_sign_ws_under_capacity_reports_requirement() {
    let mut out = [0u8; 512];
    let mut actual: u32 = 0;
    let need = shlosilo_sign_ws_len() as usize;
    let mut ws = AlignedWorkspace::new(need - 1); // one byte short
    let rc = unsafe {
        shlosilo_sign_prepared_ffi(
            core::ptr::null_mut(),
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut actual,
            ws.as_mut_slice().as_mut_ptr(),
            (need - 1) as u32,
            core::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(rc, ERR_BUFFER_TOO_SMALL, "under-capacity ws must error");
    assert_eq!(
        actual,
        shlosilo_sign_ws_len(),
        "under-capacity ws must report the required length (documented exception)"
    );
}
