//! Task 3 — session-based sign FFI: `shlosilo_sign_session_ffi` round-trip
//! against the deprecated `shlosilo_sign_typed_ffi`, the handle lifecycle
//! contract of `shlosilo_session_free_ffi`, and old-entry behavior preservation.
//!
//! Audit requirements:
//! 1. Session FFI round-trip: a `KeySession` handed over as a raw handle signs
//!    the fixture ETH request and reproduces the typed entry's output **byte
//!    for byte** (the old entry delegates to the same sign core).
//! 2. Handle lifecycle: `shlosilo_session_free_ffi` takes the handle slot by
//!    pointer; a second free of the same slot returns an error code (the slot
//!    was NULLed), never UB. A NULL slot or NULL handle is likewise an error.
//! 3. Old entry behavior: the deprecated typed entry's output is byte-identical
//!    to the session path's (same sign core) — asserted separately from the
//!    round-trip, on the 24-word fixture.
//! 4. Negative probes (M2): undersized output buffer (OutputPolicy +
//!    zeroed `actual_len`), NULL required args, ws under-capacity (reports the
//!    required length), and the §B.5 XMR entropy misuse guard via the session
//!    path.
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
//!
//! Task 2.3d legacy-only: the typed/session byte-parity tests and the XMR
//! short-raw-entropy misuse test intentionally keep the deprecated exports. Their
//! assertions characterize mnemonic/raw-entropy behavior that the handle chain
//! does not accept.
// Chain axis: this file exercises the feature = "chain-xmr" surface; without that switch
// compiled in, the API it drives does not exist.
#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

mod common;

use common::rng_ffi::*;
use core::mem::MaybeUninit;

// Chain axis (`chain-eth`): this file's fixture is the shared ETH sign request, so
// the items below are the ones that actually *sign* it. On a face without that switch
// the sign face answers `ChainKindUnsupported` (-10) before it looks at buffers or
// lengths, which is the designed behaviour - so the four signing tests (and the
// helpers only they use) are gated on `chain-eth`. The lifecycle / NULL-argument /
// workspace-probe tests stay ungated on purpose: they are rejected before dispatch and
// are exactly the surface a non-ETH carrier also runs.
#[cfg(feature = "chain-eth")]
use shlosilo::business;
#[cfg(feature = "chain-eth")]
use shlosilo::business::sign::SignInput;
#[cfg(feature = "chain-eth")]
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::error::ShlosiloErrorCode;
#[cfg(feature = "chain-eth")]
use shlosilo::ffi::c_abi::r3::shlosilo_sign_typed_ffi;
use shlosilo::ffi::c_abi::r3::{shlosilo_session_free_ffi, shlosilo_sign_session_ffi};
use shlosilo::ffi::c_abi::shlosilo_sign_ws_len;
use shlosilo::ffi::rng_source::{
    shlosilo_review_open_ffi, shlosilo_sign_prepared_ffi, ShlosiloSigningRequestContext,
};
#[cfg(feature = "chain-eth")]
use shlosilo::rng::identity::SessionIdentity;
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
const FIXTURE_ENTROPY_24: [u8; 32] = [0x11u8; 32];

/// Network value for the ETH fixture: EthereumMainnet maps to EIP-155 chain
/// id 1, which matches the fixture tx (see forms/network.rs + check_network).
#[cfg(feature = "chain-eth")]
const ETHEREUM_MAINNET: u32 = 10;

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

/// Deprecated typed entry wrapper: allocates the sign workspace per contract
/// (ws == NULL is the pure probe), returns (rc, output bytes, actual_len).
#[cfg(feature = "chain-eth")]
fn sign_via_typed(indices: &[u16], network: u32, payload: &[u8]) -> (i32, std::vec::Vec<u8>, u32) {
    let mut out = std::vec![0u8; 512];
    let mut actual: u32 = 0;
    let need = shlosilo_sign_ws_len();
    let mut ws = std::vec![0u8; need as usize];
    let rc = unsafe {
        shlosilo_sign_typed_ffi(
            c"eth-sign-request".as_ptr(),
            payload.as_ptr(),
            payload.len() as u32,
            indices.as_ptr(),
            indices.len() as i32,
            core::ptr::null(),
            0,
            network,
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut actual,
            ws.as_mut_ptr(),
            need,
            core::ptr::null_mut(),
            0,
        )
    };
    (rc, out, actual)
}

/// Session entry wrapper (same buffer discipline as the typed wrapper).
#[cfg(feature = "chain-eth")]
fn sign_via_session(session: *const KeySession, payload: &[u8]) -> (i32, std::vec::Vec<u8>, u32) {
    let mut out = std::vec![0u8; 512];
    let mut actual: u32 = 0;
    let need = shlosilo_sign_ws_len();
    let mut ws = std::vec![0u8; need as usize];
    let rc = unsafe {
        shlosilo_sign_session_ffi(
            session,
            c"eth-sign-request".as_ptr(),
            payload.as_ptr(),
            payload.len() as u32,
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut actual,
            ws.as_mut_ptr(),
            need,
            core::ptr::null(),
            0,
        )
    };
    (rc, out, actual)
}

#[cfg(feature = "chain-eth")]
fn indices_for(entropy: &[u8]) -> std::vec::Vec<u16> {
    Mnemonic::from_entropy(entropy)
        .expect("mnemonic")
        .indices()
        .to_vec()
}

//-- 1. Session FFI round-trip: session output == typed entry output, byte for byte --

#[cfg(feature = "chain-eth")]
#[test]
fn session_sign_matches_typed_entry_byte_for_byte() {
    let payload = eth_fixture_payload();
    let indices = indices_for(&FIXTURE_ENTROPY);
    // caller-storage handle: flux owns the construction, the FFI only holds the pointer
    let mut slot_mem = MaybeUninit::<KeySession>::uninit();
    let handle = place_session(&mut slot_mem, &FIXTURE_ENTROPY);

    let (rc_old, out_old, n_old) = sign_via_typed(&indices, ETHEREUM_MAINNET, &payload);
    assert_eq!(rc_old, OK, "typed entry must sign the fixture");
    let (rc_new, out_new, n_new) = sign_via_session(handle, &payload);
    assert_eq!(rc_new, OK, "session entry must sign the fixture");

    assert_eq!(n_old, n_new, "signature lengths must match");
    assert!(
        n_old > 0 && (n_old as usize) <= out_old.len(),
        "sane signature length"
    );
    assert_eq!(
        &out_old[..n_old as usize],
        &out_new[..n_new as usize],
        "session path must reproduce the typed entry output byte for byte"
    );

    // reclaim through the FFI lifecycle contract
    let mut slot = handle;
    assert_eq!(unsafe { shlosilo_session_free_ffi(&mut slot) }, OK);
    assert!(slot.is_null(), "free must NULL the caller's handle slot");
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

//-- 3. Old entry behavior: old entry output == session path, byte-identical
//       (separate assertion, 24-word fixture) --

#[cfg(feature = "chain-eth")]
#[test]
fn typed_entry_output_matches_session_byte_for_byte_24_word() {
    let payload = eth_fixture_payload();
    let indices = indices_for(&FIXTURE_ENTROPY_24);
    let mut slot_mem = MaybeUninit::<KeySession>::uninit();
    let handle = place_session(&mut slot_mem, &FIXTURE_ENTROPY_24);

    let (rc_old, out_old, n_old) = sign_via_typed(&indices, ETHEREUM_MAINNET, &payload);
    assert_eq!(rc_old, OK);
    let (rc_new, out_new, n_new) = sign_via_session(handle, &payload);
    assert_eq!(rc_new, OK);

    assert_eq!(n_old, n_new);
    assert_eq!(
        &out_old[..n_old as usize],
        &out_new[..n_new as usize],
        "deprecated typed entry must be byte-identical to the session path"
    );

    let mut slot = handle;
    assert_eq!(unsafe { shlosilo_session_free_ffi(&mut slot) }, OK);
}

//-- 3b. Behavior preservation: the typed entry is byte-for-byte unchanged vs the
//       pre-session business path (SignInput::Mnemonic → sign_with_entropy). --

#[cfg(feature = "chain-eth")]
#[test]
fn typed_entry_output_unchanged_vs_business_path() {
    let payload = eth_fixture_payload();
    let decoded = ur_decode::decode(ETH_SIGN_REQUEST_URI).expect("fixture UR decodes");
    let indices = indices_for(&FIXTURE_ENTROPY);

    // pre-session reference: the direct business path the FFI used to reach
    let input = SignInput::Mnemonic {
        mnemonic: Mnemonic::from_entropy(&FIXTURE_ENTROPY).expect("mnemonic"),
        passphrase: b"",
    };
    let mut expected = [0u8; 512];
    let n = business::sign::sign_with_entropy(
        input,
        decoded.type_tag(),
        decoded.as_ref(),
        &[],
        &mut expected,
    )
    .expect("business sign");

    let (rc, out, actual) = sign_via_typed(&indices, ETHEREUM_MAINNET, &payload);
    assert_eq!(rc, OK);
    assert_eq!(actual as usize, n);
    assert_eq!(
        &out[..actual as usize],
        &expected[..n],
        "deprecated typed entry must stay byte-for-byte unchanged"
    );
}

//-- 4. Gate4 discipline on the new entry: null session / ws probe --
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

//-- 5. Negative probes (M2): buffers / pointers / entropy misuse — error codes, never UB --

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

    let mut out = [0u8; 512];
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

/// §B.5 XMR entropy misuse guard through the SESSION path: an XMR sign request
/// with < 16 B of signing entropy must fail with EntropyInjectionInvalid
/// (mapped to `InvalidDiceRolls` = -33 at the FFI, error.rs L2b), never sign.
///
/// The guard fires on the first `purpose_rng` call — i.e. AFTER decrypt+parse —
/// so the payload is the p1_06 fixture plaintext re-encrypted for the
/// session's OWN derived view key (helper duplicated from
/// tests/p1_06_xmr_business.rs). The round-trip is asserted first: if
/// decryption broke, the guard would never be reached and the test would fail
/// loudly instead of passing vacuously.
#[test]
fn session_sign_xmr_short_entropy_hits_misuse_guard() {
    let mut slot_mem = MaybeUninit::<KeySession>::uninit();
    let handle = place_session(&mut slot_mem, &FIXTURE_ENTROPY_24);
    let view_sk = *unsafe { &*handle }.monero().view_sk.expose();

    let plain: &[u8] = include_bytes!("fixtures/txset_plain.bin");
    use rand_chacha::rand_core::SeedableRng;
    let mut enc_rng = rand_chacha::ChaCha20Rng::from_seed([0xABu8; 32]);
    let encrypted = encrypt_unsigned_with_self_view(plain, &view_sk, &mut enc_rng);
    // the session's own view key must open the request (guard reachability)
    let dec = shlosilo::chain::xmr::unsigned_txset::decrypt_unsigned_txset(&encrypted, &view_sk)
        .expect("self-encrypted request decrypts");
    assert_eq!(&*dec, plain);

    let mut out = [0u8; 512];
    let mut actual: u32 = 0;
    let need = shlosilo_sign_ws_len();
    let mut ws = std::vec![0u8; need as usize];
    let short_entropy = [0x77u8; 8]; // < ENTROPY_MIN_LEN (16)
    let rc = unsafe {
        shlosilo_sign_session_ffi(
            handle,
            c"xmr-txunsigned".as_ptr(),
            encrypted.as_ptr(),
            encrypted.len() as u32,
            short_entropy.as_ptr(),
            short_entropy.len() as u32,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut actual,
            ws.as_mut_ptr(),
            need,
            core::ptr::null(),
            0,
        )
    };
    assert_eq!(
        rc,
        ShlosiloErrorCode::InvalidDiceRolls as i32,
        "XMR + short entropy must hit the §B.5 misuse guard (EntropyInjectionInvalid)"
    );
    assert_eq!(actual, 0, "failure path must zero actual_len");

    let mut slot = handle;
    assert_eq!(unsafe { shlosilo_session_free_ffi(&mut slot) }, OK);
}

/// Encrypt with the unsigned-side isomorphic format (duplicated from
/// tests/p1_06_xmr_business.rs — lets a test hand the wallet an XMR request
/// its own derived view key can decrypt):
/// magic(23) ‖ nonce(8 BE) ‖ chacha20-legacy(cn_v0(view_sk)) ‖ sig(64).
fn encrypt_unsigned_with_self_view(
    plain: &[u8],
    view_sk: &[u8; 32],
    rng: &mut rand_chacha::ChaCha20Rng,
) -> std::vec::Vec<u8> {
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    use chacha20::ChaCha20Legacy;
    use rand_chacha::rand_core::RngCore;

    const PREFIX: &[u8] = b"Monero unsigned tx set\x05";
    let key = cuprate_cryptonight::cryptonight_hash_v0(view_sk);
    let nonce = rng.next_u64().to_be_bytes();
    let mut buf = plain.to_vec();
    #[allow(deprecated)]
    let mut cipher =
        ChaCha20Legacy::new_from_slices(&key, chacha20::LegacyNonce::from_slice(&nonce)).unwrap();
    cipher.apply_keystream(&mut buf);

    let mut unsigned = std::vec::Vec::with_capacity(8 + buf.len());
    unsigned.extend_from_slice(&nonce);
    unsigned.extend_from_slice(&buf);
    let hash = shlosilo::encoding::keccak256::hash(&unsigned).unwrap();
    let [c, r] = shlosilo::chain::xmr::signed_txset::monero_sign(&hash, view_sk, rng).unwrap();

    let mut out = std::vec::Vec::with_capacity(PREFIX.len() + 8 + buf.len() + 64);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&buf);
    out.extend_from_slice(&c);
    out.extend_from_slice(&r);
    out
}
