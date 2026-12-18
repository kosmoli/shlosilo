//! Memory-contract pins: the caller-provided scratch region.
//!
//! Discipline: `v2-安全` §6 (scratch 与工作区的内存契约). Frozen invariants:
//! `shlosilo-接口冻结-内存契约-2026-11-23` (I1/I2/I3/I10).
//!
//! The region is optional: NULL keeps the old behaviour (the signer carves the
//! same capacity out of its own workspace — slower tier, identical output).
//! What is pinned here is the *contract* around it: the reported requirement,
//! and that a malformed region is rejected before any input work happens.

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
use shlosilo::error::ShlosiloErrorCode;
use shlosilo::ffi::c_abi::{
    shlosilo_sign_scratch_len, shlosilo_sign_ws_len, SHLOSILO_SIGN_SCRATCH_ALIGN,
};
use shlosilo::ffi::rng_source::shlosilo_sign_prepared_ffi;
use shlosilo::types::caps;

/// I10: the requirement is a build-time fact derived from the profile chunk.
#[test]
fn scratch_len_matches_profile() {
    let reported = shlosilo_sign_scratch_len();
    assert_eq!(reported as usize, caps::SIGN_SCRATCH_BYTES);
    assert_eq!(
        reported as usize,
        curve25519_dalek::scratch::StrausScratch::storage_bytes(caps::SIGN_BP_CHUNK_TERMS)
    );
    // The CT path itself only touches the tables + digits for `chunk` terms;
    // the wider reservation is the vartime NAF5 worst case (documented in caps).
    let ct_only = caps::SIGN_BP_CHUNK_TERMS * (8 * 160) + caps::SIGN_BP_CHUNK_TERMS * 64;
    assert!(
        ct_only <= reported as usize,
        "the reported requirement must cover the CT working set ({ct_only} B)"
    );
}

/// Run one scratch rejection against a live deterministic attempt, then retry
/// with valid scratch to prove the pre-sign rejection did not consume it.
#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
fn with_prepared_attempt(
    f: impl FnOnce(&mut AttemptHandle<'_>, &mut [u8], &mut AlignedWorkspace) -> (i32, u32),
) -> (i32, u32) {
    let session =
        shlosilo::types::key_session::KeySession::from_entropy(&[0x11; 16], b"").expect("session");
    let payload = common::eth_lab::real_request_payload();
    let context = ReviewContext::new("eth-sign-request", 1, 255, 1, None);
    let mut review = ReviewHandle::open(
        &session,
        &payload,
        &context,
        shlosilo::rng::identity::SessionIdentity([0x38; 32]),
        14,
    )
    .expect("ETH review opens");
    assert_eq!(review.requirement(), 0);
    let mut attempt =
        AttemptHandle::prepare(&mut review, None).expect("deterministic attempt prepares");
    let mut out = vec![0u8; caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let mut ws = AlignedWorkspace::new(shlosilo_sign_ws_len() as usize);
    let (rc, actual) = f(&mut attempt, &mut out, &mut ws);

    let mut scratch = AlignedWorkspace::new(shlosilo_sign_scratch_len() as usize);
    let mut retry_len = 0;
    let retry_rc = sign_prepared_with_buffers(
        &mut attempt,
        &[],
        &mut out,
        &mut retry_len,
        Some(ws.as_mut_slice()),
        Some(scratch.as_mut_slice()),
    );
    assert_eq!(
        retry_rc, 0,
        "scratch rejection must leave the attempt retryable"
    );
    assert!(
        attempt.as_ptr().is_null(),
        "a successful retry must consume the attempt"
    );
    (rc, actual)
}

/// A signing call that never gets past the scratch prologue: enough workspace,
/// a live prepared attempt, and junk scratch arguments.
#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
fn call_with_scratch(
    attempt: &mut AttemptHandle<'_>,
    out: &mut [u8],
    ws: &mut AlignedWorkspace,
    scratch: *mut u8,
    scratch_len: u32,
) -> (i32, u32) {
    let mut actual: u32 = 0xDEAD_BEEF;
    let ws_len = ws.len() as u32;
    // SAFETY: the attempt, output, and workspace are live and non-overlapping;
    // the scratch pointer/length pair is intentionally malformed for this pin.
    let rc = unsafe {
        shlosilo_sign_prepared_ffi(
            attempt.as_ptr(),
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut actual,
            ws.as_mut_slice().as_mut_ptr(),
            ws_len,
            scratch,
            scratch_len,
        )
    };
    (rc, actual)
}

/// I2: a region smaller than the reported requirement is refused.
#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
#[test]
fn scratch_too_small_rejected() {
    let need = shlosilo_sign_scratch_len() as usize;
    let mut buf = std::vec![0u8; need + SHLOSILO_SIGN_SCRATCH_ALIGN];
    let aligned = buf.as_mut_ptr();
    assert_eq!(aligned as usize % SHLOSILO_SIGN_SCRATCH_ALIGN, 0);
    let (code, actual) = with_prepared_attempt(|attempt, out, ws| {
        call_with_scratch(attempt, out, ws, aligned, (need - 1) as u32)
    });
    assert_eq!(
        code,
        ShlosiloErrorCode::BufferTooSmall as i32,
        "undersized scratch must be a capacity error, got {code}"
    );
    assert_eq!(
        actual, need as u32,
        "the refusal must report the requirement"
    );
}

/// I3: a misaligned region is refused (the alignment requirement is public).
#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
#[test]
fn scratch_misaligned_rejected() {
    let need = shlosilo_sign_scratch_len() as usize;
    let mut buf = std::vec![0u8; need + 8];
    // SAFETY: one byte into a live buffer is still inside the allocation.
    let misaligned = unsafe { buf.as_mut_ptr().add(1) };
    assert_ne!(misaligned as usize % SHLOSILO_SIGN_SCRATCH_ALIGN, 0);
    let (code, actual) = with_prepared_attempt(|attempt, out, ws| {
        call_with_scratch(attempt, out, ws, misaligned, need as u32)
    });
    assert_eq!(
        code,
        ShlosiloErrorCode::InvalidArgument as i32,
        "misaligned scratch must be an argument error, got {code}"
    );
    assert_eq!(actual, 0, "an argument refusal must report no length");
}

/// A NULL pointer with a non-zero length is a caller bug, not "no scratch".
#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
#[test]
fn null_scratch_with_length_rejected() {
    let (code, actual) = with_prepared_attempt(|attempt, out, ws| {
        call_with_scratch(attempt, out, ws, core::ptr::null_mut(), 64)
    });
    assert_eq!(
        code,
        ShlosiloErrorCode::InvalidArgument as i32,
        "NULL with a length must be an argument error, got {code}"
    );
    assert_eq!(actual, 0, "an argument refusal must report no length");
}

/// I1 (workspace half, unchanged): `ws == NULL` stays a pure probe — it reports
/// the workspace requirement and returns before any input work, regardless of
/// what the scratch arguments say.
#[test]
fn workspace_probe_still_pure() {
    let mut actual: u32 = 0;
    let out = [0u8; 8];
    // SAFETY: the probe branch returns before dereferencing the absent attempt
    // or any of the other inputs.
    let code = unsafe {
        shlosilo_sign_prepared_ffi(
            core::ptr::null_mut(),
            core::ptr::null(),
            0,
            out.as_ptr() as *mut u8,
            out.len() as u32,
            &mut actual,
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    assert_eq!(code, ShlosiloErrorCode::Ok as i32);
    assert_eq!(actual, shlosilo_sign_ws_len());
}
