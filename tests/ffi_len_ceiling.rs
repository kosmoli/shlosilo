//! FFI graded audit (2026-11-19) — F-1/F-2 pins.
//!
//! **F-1**: a `c_uint` length is a claim, and `u32::MAX` exceeds `isize::MAX` on a
//! 32-bit target, which makes `slice::from_raw_parts(_mut)` a violated precondition
//! (UB) rather than an error. Every entry therefore bounds the claim **before** the
//! slice exists:
//!
//! - **capacity claims** (output buffers) are clamped to the entry's budget — the
//!   caller cannot get a wider write than the budget allows, and does not get an
//!   error for owning a bigger buffer than we need;
//! - **count claims** (input/output arrays the entry walks) are refused with the
//!   entry's capacity/kind code, because a count also decides how many elements are
//!   read or written.
//!
//! The host is 64-bit and cannot see the overflow itself; the structural guard for
//! the clamp is `scripts/check_ffi_raw_len.sh` (a red/green source gate), and these
//! tests pin the *behaviour* each entry promises around a bogus claim.
//!
//! **F-2**: handle review workspaces are caller memory and must satisfy the
//! frozen 8-byte alignment contract. `review_open` rejects a misaligned base
//! before publishing a handle or writing review lines.
#![cfg(feature = "alloc-fallback")]

#[cfg(feature = "chain-xmr")]
mod common;

#[cfg(feature = "chain-xmr")]
use common::rng_ffi::*;

// Chain axis: the items marked `chain-xmr` below (`MaybeUninit`, `KeySession`,
// and `FIXTURE_ENTROPY`) are used only by the `chain-xmr`-gated `place_session`
// helper and the live-session export test, so they follow that switch (otherwise
// a BTC/ETH-only face carries them as dead code).
#[cfg(feature = "chain-xmr")]
use core::mem::MaybeUninit;

use shlosilo::error::ShlosiloErrorCode;
use shlosilo::ffi::c_abi;
use shlosilo::ffi::c_abi::r3::shlosilo_ur_decode_new;
use shlosilo::ffi::error_code::ERR_UNKNOWN;
#[cfg(feature = "chain-xmr")]
use shlosilo::ffi::rng_source::{shlosilo_review_attempt_id_ffi, shlosilo_sign_prepared_ffi};
#[cfg(feature = "chain-xmr")]
use shlosilo::network::Network;
#[cfg(feature = "chain-xmr")]
use shlosilo::rng::identity::SessionIdentity;
#[cfg(feature = "chain-xmr")]
use shlosilo::types::key_session::KeySession;

const OK: i32 = 0;
const ERR_BUFFER_TOO_SMALL: i32 = ShlosiloErrorCode::BufferTooSmall as i32;
const ERR_INVALID_FORMAT: i32 = ShlosiloErrorCode::EncodingError as i32;

/// Wallet entropy (same fixture family as tests/key_session_ffi.rs).
#[cfg(feature = "chain-xmr")]
const FIXTURE_ENTROPY: [u8; 16] = [
    0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29, 0x16,
];

/// Payload carried through the encoder fixture (any bytes: the encoder only frames them).
const PAYLOAD: [u8; 64] = [0x42u8; 64];

fn empty_record() -> shlosilo::business::sign::WalletKiRecord {
    shlosilo::business::sign::WalletKiRecord {
        transfer_idx: 0,
        wallet_fp: [0u8; 8],
        key_image: [0u8; 32],
        out_pub: [0u8; 32],
        subaddress_major: 0,
        subaddress_minor: 0,
    }
}

// A live session needs the derivation path, which exists only where `prim-scalar-reduce` does
// (today: `chain-xmr`). The length-ceiling contract is about the FFI's argument checks, not about
// which chains are compiled, so on a subset face these two cases are simply not representable -
// the rest of this file keeps running.
#[cfg(feature = "chain-xmr")]
fn place_session(slot: &mut MaybeUninit<KeySession>, entropy: &[u8]) -> *mut KeySession {
    let session = KeySession::from_entropy(entropy, b"").expect("session");
    let handle = slot.as_mut_ptr();
    unsafe { core::ptr::write(handle, session) };
    handle
}

/// Put a live encoder into a caller workspace (the caller-placement contract).
fn with_encoder<R>(
    f: impl FnOnce(*mut shlosilo::ur::ur_multipart::UrMultipartEncoder<'static>, &mut [u8]) -> R,
) -> R {
    let need = c_abi::shlosilo_ur_encode_ws_len() as usize;
    let mut ws = std::vec![0u8; need];
    let handle = unsafe {
        c_abi::r3::shlosilo_ur_encode_begin(
            c"bytes".as_ptr(),
            PAYLOAD.as_ptr(),
            PAYLOAD.len() as u32,
            200,
            ws.as_mut_ptr(),
            need as u32,
        )
    };
    assert!(!handle.is_null(), "encoder handle");
    let mut frame = std::vec![0u8; 1024];
    let out = f(handle, &mut frame);
    unsafe { c_abi::r3::shlosilo_ur_encode_free(handle) };
    out
}

#[test]
fn ur_encode_next_clamps_absurd_frame_capacity() {
    with_encoder(|handle, frame| {
        let mut actual: u32 = 0;
        let rc = unsafe {
            c_abi::r3::shlosilo_ur_encode_next(handle, frame.as_mut_ptr(), u32::MAX, &mut actual)
        };
        assert_eq!(
            rc, OK,
            "an oversized capacity claim is clamped, not refused"
        );
        let n = actual as usize;
        assert!(
            n > 0 && n < frame.len(),
            "frame length {n} outside the buffer"
        );
        assert_eq!(frame[n], 0, "the frame is NUL-terminated inside the buffer");
    });
}

#[test]
fn ur_encode_next_cyclic_clamps_absurd_frame_capacity() {
    with_encoder(|handle, frame| {
        let mut actual: u32 = 0;
        let rc = unsafe {
            c_abi::r3::shlosilo_ur_encode_next_cyclic(
                handle,
                frame.as_mut_ptr(),
                u32::MAX,
                &mut actual,
            )
        };
        assert_eq!(rc, OK);
        let n = actual as usize;
        assert!(n > 0 && n < frame.len());
        assert_eq!(frame[n], 0);
    });
}

#[test]
fn ur_decode_payload_absurd_capacity_keeps_the_normal_error_path() {
    let need = c_abi::shlosilo_ur_decode_ws_len() as usize;
    let mut ws = std::vec![0u8; need];
    let handle = unsafe { shlosilo_ur_decode_new(ws.as_mut_ptr(), need as u32) };
    assert!(!handle.is_null(), "decoder handle");
    let mut buf = std::vec![0u8; 64];
    let mut actual: u32 = 7;
    let rc = unsafe {
        c_abi::r3::shlosilo_ur_decode_payload(handle, buf.as_mut_ptr(), u32::MAX, &mut actual)
    };
    unsafe { c_abi::r3::shlosilo_ur_decode_free(handle) };
    // capacity is clamped, so the answer is the session's own state, not a slice-length error.
    // A2-15 (2026-11-20): that state is the documented ERR_UNKNOWN (-1); it used to be reported as
    // EncodingInvalidFormat, which made "no frames yet" indistinguishable from malformed input.
    assert_eq!(rc, ERR_UNKNOWN);
    assert_ne!(rc, ERR_INVALID_FORMAT);
    assert_eq!(actual, 0);
}

#[cfg(feature = "chain-xmr")]
#[test]
fn export_payload_rejects_absurd_capacity() {
    let mut slot = MaybeUninit::<KeySession>::uninit();
    let session = place_session(&mut slot, &FIXTURE_ENTROPY);

    // T1-11 (2026-11-19 audit, closed 2026-11-20): OK plus a positive length does not prove that
    // anything was written or that the reported length is the real one. The buffer is poisoned, and the
    // absurd capacity claim is compared against a normal one: same bytes, same length, poison only
    // beyond the reported end.
    let run = |cap: u32| -> (i32, u32, std::vec::Vec<u8>) {
        let mut out = std::vec![0xAAu8; 4096];
        let mut actual: u32 = 0xDEAD_BEEF;
        let rc = unsafe {
            shlosilo::ffi::export_abi::shlosilo_export_format_payload_ffi(
                session,
                0,
                0,
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
                core::ptr::null(),
                0,
                out.as_mut_ptr(),
                cap,
                &mut actual,
            )
        };
        (rc, actual, out)
    };

    let (rc_normal, n_normal, buf_normal) = run(4096);
    let (rc_absurd, n_absurd, buf_absurd) = run(u32::MAX);

    assert_eq!(rc_normal, OK, "the normal-capacity call must succeed");
    assert_eq!(
        rc_absurd, OK,
        "the capacity claim must be clamped to the export budget, not refused"
    );
    assert_eq!(
        n_absurd, n_normal,
        "the absurd claim must report the same length as the honest one"
    );
    assert!(n_normal > 0, "nothing was written");
    assert!(
        buf_normal[..n_normal as usize].iter().any(|&b| b != 0xAA),
        "the reported range is still poison, so no bytes were written"
    );
    assert_eq!(
        &buf_absurd[..n_absurd as usize],
        &buf_normal[..n_normal as usize],
        "the clamped call must produce the same bytes"
    );
    assert!(
        buf_normal[n_normal as usize..].iter().all(|&b| b == 0xAA),
        "the call wrote past its own reported length"
    );

    // the session storage is caller-owned: drop the value in place
    unsafe { core::ptr::drop_in_place(session) };
}

#[cfg(feature = "chain-xmr")]
#[test]
fn sign_prepared_rejects_absurd_ki_records_count() {
    // T1-15 (2026-11-19 audit, closed 2026-11-20): the old version asserted only "not OK", and its
    // payload is not a valid eth-sign-request anyway - so a payload/content rejection would have
    // satisfied it without the record-count check ever running. Keep the discriminating pin on a
    // real deterministic XMR attempt: the absurd count is refused with the count/kind code (-2),
    // while a valid empty count gets past count validation. This lab fixture's selected key-image
    // span is self-contained, so empty retention alone would sign; corrupt the attempt workspace's
    // bound session-id after prepare to make the documented request-identity guard (-46) the
    // post-count control. That semantic failure consumes the attempt and reports no written length.
    const RECORDS_KIND_CODE: i32 = shlosilo::error::ShlosiloErrorCode::InvalidArgument as i32;

    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("deterministic lab session");
    let request = common::xmr_lab::LAB_UNSIGNED;
    let context = ReviewContext::new("xmr-txunsigned", Network::MoneroStagenet as u8, 0, 1, None);
    let session_id = SessionIdentity([0x22; 32]);
    let mut review = ReviewHandle::open(&session, request, &context, session_id, 1)
        .expect("the real lab fixture reviews as Indexed XMR");
    assert_eq!(review.requirement(), 1, "XMR review must require entropy");

    let mut attempt_id = [0u8; 32];
    let rc = unsafe { shlosilo_review_attempt_id_ffi(review.as_ptr(), attempt_id.as_mut_ptr()) };
    assert_eq!(rc, OK, "review attempt-id query must succeed: {rc}");
    let mut source = SourceHandle::open(EntropyScript::from_roots([[0x5c; 32]]))
        .expect("scripted entropy source opens");
    let mut entropy = source
        .acquire(&attempt_id)
        .expect("request entropy acquires for the reviewed attempt");
    assert_eq!(source.script().calls(), 1, "acquire calls the source once");
    assert_eq!(source.close(), 0, "entropy source closes after acquire");
    let mut attempt = AttemptHandle::prepare(&mut review, Some(&mut entropy))
        .expect("reviewed XMR attempt prepares");
    assert!(review.as_ptr().is_null(), "prepare consumes the review");
    assert!(
        entropy.as_ptr().is_null(),
        "prepare consumes request entropy"
    );

    let need = c_abi::shlosilo_sign_ws_len() as usize;
    let mut ws = AlignedWorkspace::new(need);
    let mut scratch = AlignedWorkspace::new(c_abi::shlosilo_sign_scratch_len() as usize);
    let mut out = vec![0xA5u8; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let records = [empty_record()];

    let mut actual_absurd: u32 = 0xDEAD_BEEF;
    let rc_absurd = unsafe {
        shlosilo_sign_prepared_ffi(
            attempt.as_ptr(),
            records.as_ptr(),
            u32::MAX,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut actual_absurd,
            ws.as_mut_slice().as_mut_ptr(),
            need as u32,
            core::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(
        rc_absurd, RECORDS_KIND_CODE,
        "a 4 Gi-record array claim must be refused by the count validation"
    );
    assert_eq!(
        actual_absurd, 0,
        "a refused call must report no written length"
    );
    assert!(
        !attempt.as_ptr().is_null(),
        "the pre-sign count refusal must leave the attempt live"
    );

    // Mirror the production attempt payload only to locate its bound session-id.
    // The opaque attempt pointer refers to the inline handle at payload offset
    // zero, so no shared request storage is mutated and no shared-to-mutable
    // pointer upgrade is involved.
    #[repr(C)]
    #[derive(Debug, Clone, Copy)]
    struct HandleHeaderMirror {
        magic: u32,
        state: u8,
        kind: u8,
        reserved: u16,
        generation: u64,
        payload_len: u32,
        reserved2: u32,
    }

    #[repr(C)]
    struct AttemptPayloadMirror<'a> {
        handle: shlosilo::ffi::rng_handle::ShlosiloHandle,
        attempt: shlosilo::rng::request::PreparedAttempt<'a>,
        session_id: SessionIdentity,
        attempt_nonce: u64,
        type_tag_len: u32,
    }

    let payload_align = core::mem::align_of::<AttemptPayloadMirror<'_>>();
    let payload_offset =
        (core::mem::size_of::<HandleHeaderMirror>() + payload_align - 1) & !(payload_align - 1);
    assert_eq!(
        payload_offset + core::mem::size_of::<AttemptPayloadMirror<'_>>() + 64,
        shlosilo::ffi::rng_source::shlosilo_attempt_ws_len() as usize,
        "test mirror must match the production attempt workspace length"
    );

    let session_id_offset = core::mem::offset_of!(AttemptPayloadMirror<'_>, session_id);
    // SAFETY: the opaque attempt pointer is the live inline handle at the start
    // of its caller-owned workspace; the mirrored offset is within that workspace.
    let session_id_ptr = unsafe { attempt.as_ptr().cast::<u8>().add(session_id_offset) };
    // SAFETY: the mirrored field is in bounds and no Rust reference to that
    // workspace field is alive between FFI calls.
    unsafe {
        assert_eq!(session_id_ptr.cast::<SessionIdentity>().read(), session_id);
    }
    let corrupted_session_id = [0xeeu8; 32];
    // SAFETY: source and destination are live, non-overlapping, and the
    // destination is the validated attempt workspace field located above.
    unsafe {
        core::ptr::copy_nonoverlapping(
            corrupted_session_id.as_ptr(),
            session_id_ptr,
            corrupted_session_id.len(),
        );
        assert_eq!(
            session_id_ptr.cast::<SessionIdentity>().read(),
            SessionIdentity(corrupted_session_id)
        );
    }

    let mut actual_empty: u32 = 0xDEAD_BEEF;
    let rc_empty = sign_prepared_with_buffers(
        &mut attempt,
        &[],
        &mut out,
        &mut actual_empty,
        Some(ws.as_mut_slice()),
        Some(scratch.as_mut_slice()),
    );
    assert_eq!(
        rc_empty, ERR_REQUEST_IDENTITY,
        "the valid empty-count control must reach the post-count request-identity guard"
    );
    assert_eq!(actual_empty, 0, "the control must report no written length");
    assert!(
        attempt.as_ptr().is_null(),
        "the post-count semantic failure must consume the attempt"
    );
}

#[test]
fn ki_store_merge_rejects_absurd_counts() {
    let mut store = [empty_record(); 4];
    let incoming = [empty_record(); 1];
    let mut len: u32 = 0;

    let rc = unsafe {
        c_abi::r3::shlosilo_ki_store_merge_ffi(
            store.as_mut_ptr(),
            u32::MAX,
            &mut len,
            incoming.as_ptr(),
            incoming.len() as u32,
        )
    };
    assert_eq!(rc, ERR_BUFFER_TOO_SMALL, "store capacity claim is clamped");

    let rc = unsafe {
        c_abi::r3::shlosilo_ki_store_merge_ffi(
            store.as_mut_ptr(),
            store.len() as u32,
            &mut len,
            incoming.as_ptr(),
            u32::MAX,
        )
    };
    assert_eq!(rc, ERR_BUFFER_TOO_SMALL, "incoming count claim is clamped");
}

/// F-2: the handle review workspace is caller memory, so the frozen 8-byte
/// alignment requirement is enforced before a handle is published. A valid
/// aligned control proves the fixture reaches review; the shifted call must
/// fail without touching the caller's poisoned line buffer.
#[cfg(feature = "chain-xmr")]
#[test]
fn review_open_rejects_misaligned_workspace_without_publishing_handle() {
    use shlosilo::ffi::rng_source::{
        shlosilo_review_handle_ws_len, shlosilo_review_open_ffi, ShlosiloReviewedRequest,
        ShlosiloSigningRequestContext,
    };

    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("real review session");
    let request = common::xmr_lab::LAB_UNSIGNED;
    let context = ReviewContext::new("xmr-txunsigned", Network::MoneroStagenet as u8, 0, 1, None);
    let session_id = SessionIdentity([0x24; 32]);

    // Control: the same session/request/context succeeds from aligned storage.
    let mut control = ReviewHandle::open(&session, request, &context, session_id, 0)
        .expect("aligned review open must build");
    assert!(
        control.count() > 0,
        "the aligned control must produce review lines"
    );
    assert_eq!(control.close(), 0, "the aligned review handle closes");

    let need = unsafe { shlosilo_review_handle_ws_len(context.type_name().as_ptr()) } as usize;
    assert!(need > 0, "XMR review must have a handle workspace");
    // The shared helper gives the test a 16-byte-aligned base. One byte of
    // offset violates the handle workspace's required 8-byte alignment while
    // keeping the full declared range inside this allocation.
    let mut storage = AlignedWorkspace::new(need + 1);
    let base = storage.as_mut_slice().as_mut_ptr();
    assert_eq!((base as usize) % 16, 0, "test base must be 16-byte aligned");
    // SAFETY: the extra byte leaves room for the one-byte offset and `need` bytes.
    let ws = unsafe { base.add(1) };
    assert_ne!(
        (ws as usize) % 8,
        0,
        "test workspace must violate the 8-byte alignment contract"
    );

    let ffi_context = ShlosiloSigningRequestContext {
        type_tag: context.type_name().as_ptr().cast::<u8>(),
        type_tag_len: context.type_name().to_bytes().len() as u32,
        network_fallback: context.network_fallback,
        tail_view: context.tail_view,
        key_source_id: context.key_source_id,
        account_id: core::ptr::null(),
    };
    let mut lines = vec![0xA5; c_abi::REVIEW_LINES_BUF];
    let mut used = 0xDEAD_BEEF;
    let mut count = 0xDEAD_BEEF;
    let mut flags = 0xDEAD_BEEF;
    let mut in_out = 0xDEAD_BEEF;
    let mut break_mask = 0xDEAD_BEEF_DEAD_BEEF;
    let mut review = core::ptr::dangling_mut::<ShlosiloReviewedRequest>();

    // SAFETY: session/request/context/session-id and every output range are live
    // and disjoint. The zeroed workspace range is in bounds and deliberately
    // misaligned; the entry's Safety contract guarantees rejection before access.
    let rc = unsafe {
        shlosilo_review_open_ffi(
            &session,
            request.as_ptr(),
            request.len() as u32,
            &ffi_context,
            session_id.0.as_ptr(),
            0,
            ws,
            need as u32,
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

    assert_eq!(rc, ShlosiloErrorCode::InvalidArgument as i32);
    assert!(
        review.is_null(),
        "refused open must clear the out-slot and publish no handle"
    );
    assert_eq!(used, 0, "used must be cleared before rejection");
    assert_eq!(count, 0, "count must be cleared before rejection");
    assert_eq!(flags, 0, "flags must be cleared before rejection");
    assert_eq!(in_out, 0, "in_out must be cleared before rejection");
    assert_eq!(break_mask, 0, "break_mask must be cleared before rejection");
    assert!(
        lines.iter().all(|&byte| byte == 0xA5),
        "misalignment rejection must leave the line buffer untouched"
    );
}
