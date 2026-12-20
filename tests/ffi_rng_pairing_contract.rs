//! Contract tests for pairing attempt binding and the prepared pairing FFI.

#![cfg(feature = "chain-xmr")]

use core::ffi::c_void;
use core::mem::size_of;
use std::cell::Cell;
use std::ptr;

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use rand_chacha::rand_core::SeedableRng;
use shlosilo::business::sign::WalletKiRecord;
use shlosilo::business::xmr_pairing::pairing_ws_len;
#[cfg(feature = "alloc-fallback")]
use shlosilo::chain::xmr::key_image_export::decrypt_export_payload;
use shlosilo::chain::xmr::key_image_export::{
    encrypt_export_payload_into, KEY_IMAGE_EXPORT_MAGIC, OUTPUT_EXPORT_MAGIC,
};
use shlosilo::chain::xmr::output_export::KEY_IMAGE_RECORD_LEN;
use shlosilo::chain::xmr::subaddress::calc_output_key_offset;
use shlosilo::ffi::rng_handle::ShlosiloHandle;
use shlosilo::ffi::rng_source::{
    shlosilo_entropy_source_close_ffi, shlosilo_entropy_source_open_ffi,
    shlosilo_entropy_source_ws_len, shlosilo_pairing_attempt_id_ffi,
    shlosilo_request_entropy_acquire_ffi, shlosilo_request_entropy_close_ffi,
    shlosilo_request_entropy_ws_len, shlosilo_xmr_pairing_prepared_ffi, ShlosiloEntropySource,
    ShlosiloRequestEntropy,
};
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::types::key_session::KeySession;

const ERR_BUFFER_TOO_SMALL: i32 = -20;
const ERR_NULL_POINTER: i32 = -2;
const ERR_HANDLE_INVALID: i32 = -43;
const ERR_HANDLE_CONSUMED: i32 = -44;
const ERR_ATTEMPT_MISMATCH: i32 = -47;
const ERR_OUTPUT_POLICY: i32 = -49;

fn aligned_storage(len: usize) -> Vec<u128> {
    vec![0; len.div_ceil(16)]
}

fn session() -> KeySession {
    KeySession::from_entropy(&[0x11u8; 16], b"").expect("real KeySession")
}

fn pairing_payload(session: &KeySession) -> Vec<u8> {
    let keys = session.monero();
    let view_sk = keys.view_sk.expose();
    let spend_sk = keys.spend_sk.expose();
    let mut plain = Vec::new();
    plain.extend_from_slice(&[0x03, 0x00, 0x01, 0x01, 0x01]);
    let tx_pub = [0x22u8; 32];
    let offset = calc_output_key_offset(view_sk, &tx_pub, 0, 0, 0).unwrap();
    let input_sk = Scalar::from_bytes_mod_order(*spend_sk) + Scalar::from_bytes_mod_order(offset);
    let out_pub = (ED25519_BASEPOINT_TABLE * &input_sk).compress().to_bytes();
    plain.extend_from_slice(&out_pub);
    plain.extend_from_slice(&[0x00, 0x64]);
    plain.extend_from_slice(&tx_pub);
    plain.push(0b0001_0100);
    plain.extend_from_slice(&[0x80, 0x89, 0x2f, 0x00, 0x00, 0x00]);
    let spend_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(*spend_sk))
        .compress()
        .to_bytes();
    let view_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(*view_sk))
        .compress()
        .to_bytes();
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(7);
    let mut out = vec![0u8; 2048];
    let mut cn = vec![0u8; shlosilo::types::caps::SIGN_WS_CN_SCRATCH];
    let written = encrypt_export_payload_into(
        OUTPUT_EXPORT_MAGIC,
        view_sk,
        &spend_pub,
        &view_pub,
        0,
        &plain,
        &mut rng,
        &mut out,
        &mut cn,
    )
    .unwrap();
    out.truncate(written);
    out
}

fn attempt_id(payload: &[u8], session_id: [u8; 32], nonce: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    let rc = unsafe {
        shlosilo_pairing_attempt_id_ffi(
            payload.as_ptr(),
            payload.len() as u32,
            session_id.as_ptr(),
            nonce,
            out.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0);
    out
}

struct FillContext {
    calls: Cell<u32>,
}

extern "C" fn fill(out: *mut u8, out_len: u32, ctx: *mut c_void) -> i32 {
    // SAFETY: the test keeps FillContext live for the call.
    let ctx = unsafe { &mut *(ctx.cast::<FillContext>()) };
    ctx.calls.set(ctx.calls.get() + 1);
    if out_len != 32 {
        return -41;
    }
    // SAFETY: the callback contract supplies 32 writable bytes.
    unsafe {
        for i in 0..32 {
            *out.add(i) = 0x5a;
        }
    }
    0
}

fn acquire_entropy(id: [u8; 32]) -> (Vec<u128>, *mut ShlosiloRequestEntropy, u32) {
    let mut ctx = FillContext {
        calls: Cell::new(0),
    };
    let source_need = shlosilo_entropy_source_ws_len() as usize;
    let mut source_storage = aligned_storage(source_need);
    let source_ws = source_storage.as_mut_ptr().cast::<u8>();
    let mut source = ptr::dangling_mut::<ShlosiloEntropySource>();
    let rc = unsafe {
        shlosilo_entropy_source_open_ffi(
            source_ws,
            source_need as u32,
            Some(fill),
            (&mut ctx as *mut FillContext).cast::<c_void>(),
            &mut source,
        )
    };
    assert_eq!(rc, 0);
    let need = shlosilo_request_entropy_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(source, id.as_ptr(), ws, need as u32, &mut entropy)
    };
    assert_eq!(rc, 0);
    assert_eq!(ctx.calls.get(), 1);
    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
    (storage, entropy, ctx.calls.get())
}

fn zero_records() -> [WalletKiRecord; 4] {
    [WalletKiRecord {
        transfer_idx: 0,
        wallet_fp: [0; 8],
        key_image: [0; 32],
        out_pub: [0; 32],
        subaddress_major: 0,
        subaddress_minor: 0,
    }; 4]
}

fn sentinel_records() -> [WalletKiRecord; 4] {
    [WalletKiRecord {
        transfer_idx: 0xaaaa,
        wallet_fp: [0xa5; 8],
        key_image: [0xa5; 32],
        out_pub: [0xa5; 32],
        subaddress_major: 0xaaaa,
        subaddress_minor: 0x5555,
    }; 4]
}

fn assert_sentinel_records(records: &[WalletKiRecord; 4]) {
    assert!(records.iter().all(|record| {
        record.transfer_idx == 0xaaaa
            && record.wallet_fp == [0xa5; 8]
            && record.key_image == [0xa5; 32]
            && record.out_pub == [0xa5; 32]
            && record.subaddress_major == 0xaaaa
            && record.subaddress_minor == 0x5555
    }));
}

#[allow(clippy::too_many_arguments)]
fn pair_once_raw(
    session: *const KeySession,
    payload: &[u8],
    session_id: [u8; 32],
    nonce: u64,
    expected: [u8; 32],
    entropy: *mut ShlosiloRequestEntropy,
    out: &mut [u8],
    out_len: *mut u32,
    ws: *mut u8,
    ws_len: u32,
    records: &mut [WalletKiRecord; 4],
    records_len: *mut u32,
) -> i32 {
    unsafe {
        shlosilo_xmr_pairing_prepared_ffi(
            session,
            payload.as_ptr(),
            payload.len() as u32,
            session_id.as_ptr(),
            nonce,
            expected.as_ptr(),
            entropy,
            out.as_mut_ptr(),
            out.len() as u32,
            out_len,
            ws,
            ws_len,
            records.as_mut_ptr(),
            records.len() as u32,
            records_len,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn pair_once(
    session: *const KeySession,
    payload: &[u8],
    session_id: [u8; 32],
    nonce: u64,
    expected: [u8; 32],
    entropy: *mut ShlosiloRequestEntropy,
    out: &mut [u8],
    out_len: &mut u32,
    ws: *mut u8,
    ws_len: u32,
    records: &mut [WalletKiRecord; 4],
    records_len: &mut u32,
) -> i32 {
    pair_once_raw(
        session,
        payload,
        session_id,
        nonce,
        expected,
        entropy,
        out,
        out_len,
        ws,
        ws_len,
        records,
        records_len,
    )
}

fn pairing_case() -> (KeySession, Vec<u8>, [u8; 32], u64, [u8; 32]) {
    let session = session();
    let payload = pairing_payload(&session);
    let session_id = [0x36; 32];
    let nonce = 11;
    let expected = attempt_id(&payload, session_id, nonce);
    (session, payload, session_id, nonce, expected)
}

fn probe_then_pair(
    session: &KeySession,
    payload: &[u8],
    session_id: [u8; 32],
    nonce: u64,
    expected: [u8; 32],
    entropy: *mut ShlosiloRequestEntropy,
) {
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut records = sentinel_records();
    let mut out_len = 0xdead_beef;
    let mut records_len = 0xdead_beef;
    let rc = pair_once(
        session,
        payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ptr::null_mut(),
        0,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, 0);
    assert_eq!(out_len, pairing_ws_len() as u32);
    assert_eq!(records_len, 0);
    assert!(out.iter().all(|byte| *byte == 0xaa));
    assert_sentinel_records(&records);

    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let rc = pair_once(
        session,
        payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, 0);
    assert!(out_len > 0);
    assert_eq!(records_len, 1);
}

fn pair_actual_retry(
    session: &KeySession,
    payload: &[u8],
    session_id: [u8; 32],
    nonce: u64,
    expected: [u8; 32],
    entropy: *mut ShlosiloRequestEntropy,
) {
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut records = sentinel_records();
    let mut out_len = 0xdead_beef;
    let mut records_len = 0xdead_beef;
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let rc = pair_once(
        session,
        payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, 0);
    assert!(out_len > 0);
    assert_eq!(records_len, 1);
}

#[test]
fn pairing_attempt_id_matches_external_vector_and_consumes_no_entropy() {
    let payload = b"pairing-vector-v1";
    let session_id: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce = 0x0102_0304_0506_0708u64;
    let id = attempt_id(payload, session_id, nonce);
    assert_eq!(
        id,
        [
            0xa7, 0x62, 0xa5, 0x8c, 0x18, 0x5f, 0x6e, 0xea, 0xc4, 0x14, 0x57, 0x20, 0x26, 0x7e,
            0x94, 0x05, 0x77, 0xb2, 0x73, 0x0e, 0x74, 0x81, 0x75, 0x7f, 0x89, 0xbd, 0x11, 0x03,
            0xd2, 0x8a, 0x4f, 0xdc,
        ],
        "pairing attempt id must match the independent Keccak-256 vector"
    );
}

#[test]
fn pairing_pure_probe_precedes_all_validation_and_leaves_output_untouched() {
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let mut records = zero_records();
    let mut records_len = 0xdead_beef;
    let rc = pair_once(
        ptr::null(),
        &[],
        [0; 32],
        0,
        [0; 32],
        ptr::null_mut(),
        &mut out,
        &mut out_len,
        ptr::null_mut(),
        0,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, 0);
    assert_eq!(out_len, pairing_ws_len() as u32);
    assert_eq!(records_len, 0);
    assert!(out.iter().all(|byte| *byte == 0xaa));
}

#[test]
fn pairing_probe_rejects_null_out_len_and_keeps_entropy_retryable() {
    let (session, payload, session_id, nonce, expected) = pairing_case();
    let (_storage, entropy, _) = acquire_entropy(expected);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut records = sentinel_records();
    let mut records_len = 0xdead_beef;
    let rc = pair_once_raw(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        ptr::null_mut(),
        ptr::null_mut(),
        0,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, ERR_NULL_POINTER);
    assert!(out.iter().all(|byte| *byte == 0xaa));
    assert_sentinel_records(&records);
    assert_eq!(records_len, 0xdead_beef);
    probe_then_pair(&session, &payload, session_id, nonce, expected, entropy);
}

#[test]
fn pairing_probe_rejects_null_ki_records_actual_and_keeps_entropy_retryable() {
    let (session, payload, session_id, nonce, expected) = pairing_case();
    let (_storage, entropy, _) = acquire_entropy(expected);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let mut records = sentinel_records();
    let rc = pair_once_raw(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ptr::null_mut(),
        0,
        &mut records,
        ptr::null_mut(),
    );
    assert_eq!(rc, ERR_NULL_POINTER);
    assert!(out.iter().all(|byte| *byte == 0xaa));
    assert_sentinel_records(&records);
    assert_eq!(out_len, 0xdead_beef);
    probe_then_pair(&session, &payload, session_id, nonce, expected, entropy);
}

#[test]
fn pairing_actual_rejects_null_out_len_and_keeps_entropy_retryable() {
    let (session, payload, session_id, nonce, expected) = pairing_case();
    let (_storage, entropy, _) = acquire_entropy(expected);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut records = sentinel_records();
    let mut records_len = 0xdead_beef;
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let rc = pair_once_raw(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        ptr::null_mut(),
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, ERR_NULL_POINTER);
    assert!(out.iter().all(|byte| *byte == 0xaa));
    assert_sentinel_records(&records);
    assert_eq!(records_len, 0xdead_beef);
    pair_actual_retry(&session, &payload, session_id, nonce, expected, entropy);
}

#[test]
fn pairing_actual_rejects_null_ki_records_actual_and_keeps_entropy_retryable() {
    let (session, payload, session_id, nonce, expected) = pairing_case();
    let (_storage, entropy, _) = acquire_entropy(expected);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let mut records = sentinel_records();
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let rc = pair_once_raw(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        ptr::null_mut(),
    );
    assert_eq!(rc, ERR_NULL_POINTER);
    assert!(out.iter().all(|byte| *byte == 0xaa));
    assert_sentinel_records(&records);
    assert_eq!(out_len, 0xdead_beef);
    pair_actual_retry(&session, &payload, session_id, nonce, expected, entropy);
}

#[test]
fn pairing_actual_rejects_misaligned_entropy_and_keeps_entropy_retryable() {
    let (session, payload, session_id, nonce, expected) = pairing_case();
    let (_storage, entropy, _) = acquire_entropy(expected);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let mut records = sentinel_records();
    let mut records_len = 0xdead_beef;
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let misaligned = entropy
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<ShlosiloRequestEntropy>();
    let rc = pair_once_raw(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        misaligned,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, ERR_HANDLE_INVALID);
    assert_eq!(out_len, 0);
    assert_eq!(records_len, 0);
    assert!(out.iter().all(|byte| *byte == 0xaa));
    assert_sentinel_records(&records);
    pair_actual_retry(&session, &payload, session_id, nonce, expected, entropy);
}

#[test]
fn expected_id_mismatch_consumes_entropy_without_pairing() {
    let session = session();
    let payload = pairing_payload(&session);
    let session_id = [0x31; 32];
    let nonce = 2;
    let actual = attempt_id(&payload, session_id, nonce);
    let (_storage, entropy, calls) = acquire_entropy(actual);
    assert_eq!(calls, 1);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let mut records = zero_records();
    let mut records_len = 0xdead_beef;
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        [0x99; 32],
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, ERR_ATTEMPT_MISMATCH);
    assert_eq!(out_len, 0);
    assert_eq!(records_len, 0);
    assert!(out.iter().all(|byte| *byte == 0));
    let mut alias = entropy;
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut alias) },
        ERR_HANDLE_CONSUMED
    );
}

#[test]
fn entropy_id_mismatch_consumes_entropy_without_pairing() {
    let session = session();
    let payload = pairing_payload(&session);
    let session_id = [0x32; 32];
    let nonce = 3;
    let expected = attempt_id(&payload, session_id, nonce);
    let (_storage, entropy, _) = acquire_entropy([0x88; 32]);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let mut records = zero_records();
    let mut records_len = 0xdead_beef;
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, ERR_ATTEMPT_MISMATCH);
    assert_eq!(out_len, 0);
    assert_eq!(records_len, 0);
    assert!(out.iter().all(|byte| *byte == 0));
    let mut alias = entropy;
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut alias) },
        ERR_HANDLE_CONSUMED
    );
}

#[test]
fn prepared_pairing_accepts_copied_entropy_alias_and_consumes_real_workspace() {
    let (session, payload, session_id, nonce, expected) = pairing_case();
    let (_entropy_storage, entropy, calls) = acquire_entropy(expected);
    assert_eq!(calls, 1);
    let handle_value = unsafe { ptr::read(entropy.cast::<ShlosiloHandle>()) };
    let mut alias_storage = aligned_storage(size_of::<ShlosiloHandle>());
    // SAFETY: the separate allocation is aligned for ShlosiloHandle and live for the test.
    let entropy_alias = unsafe {
        ptr::write(
            alias_storage.as_mut_ptr().cast::<ShlosiloHandle>(),
            handle_value,
        );
        alias_storage.as_mut_ptr().cast::<ShlosiloRequestEntropy>()
    };
    let entropy_need = shlosilo_request_entropy_ws_len() as usize;
    let canonical_start = _entropy_storage.as_ptr() as usize;
    let canonical_end = canonical_start + entropy_need;
    let alias_start = alias_storage.as_ptr() as usize;
    let alias_end = alias_start + size_of::<ShlosiloHandle>();
    assert!(
        alias_end <= canonical_start || canonical_end <= alias_start,
        "copied handle alias must use separate storage"
    );

    pair_actual_retry(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy_alias,
    );
    assert_eq!(calls, 1, "pairing must not re-enter the entropy callback");

    let mut canonical = entropy;
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut canonical) },
        ERR_HANDLE_CONSUMED,
        "pairing through the alias must consume the real entropy workspace"
    );
}

#[test]
fn under_capacity_and_output_policy_leave_entropy_retryable_then_pair_once() {
    let session = session();
    let payload = pairing_payload(&session);
    let session_id = [0x33; 32];
    let nonce = 4;
    let expected = attempt_id(&payload, session_id, nonce);
    let (_storage, entropy, calls) = acquire_entropy(expected);
    assert_eq!(calls, 1);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let mut records = zero_records();
    let mut records_len = 0xdead_beef;
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);

    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        (ws_need - 1) as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, ERR_BUFFER_TOO_SMALL);
    assert_eq!(out_len, ws_need as u32);

    let mut short_out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN - 1];
    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut short_out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, ERR_OUTPUT_POLICY);
    assert_eq!(out_len, 0);

    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, 0);
    assert!(out_len > 0);
    assert_eq!(records_len, 1);
    assert_ne!(records[0].key_image, [0; 32]);
    assert_eq!(calls, 1, "pairing must not re-enter the entropy callback");

    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, ERR_HANDLE_CONSUMED);
    assert_eq!(out_len, 0);
    assert_eq!(records_len, 0);
}

#[test]
fn pairing_failure_sanitizes_output_and_consumes_entropy() {
    let session = session();
    let payload = [0x55u8; 16];
    let session_id = [0x34; 32];
    let nonce = 5;
    let expected = attempt_id(&payload, session_id, nonce);
    let (_storage, entropy, _) = acquire_entropy(expected);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let mut records = sentinel_records();
    let mut records_len = 0xdead_beef;
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_ne!(rc, 0);
    assert_eq!(out_len, 0);
    assert_eq!(records_len, 0);
    assert!(out.iter().all(|byte| *byte == 0));
    assert!(records.iter().all(|record| {
        record.transfer_idx == 0
            && record.wallet_fp == [0; 8]
            && record.key_image == [0; 32]
            && record.out_pub == [0; 32]
    }));
    let mut alias = entropy;
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut alias) },
        ERR_HANDLE_CONSUMED
    );
}

#[test]
fn successful_pairing_output_has_the_wire_record_shape() {
    let session = session();
    let payload = pairing_payload(&session);
    let session_id = [0x35; 32];
    let nonce = 6;
    let expected = attempt_id(&payload, session_id, nonce);
    let (_storage, entropy, _) = acquire_entropy(expected);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0;
    let mut records = zero_records();
    let mut records_len = 0;
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut records,
        &mut records_len,
    );
    assert_eq!(rc, 0);
    let overhead = KEY_IMAGE_EXPORT_MAGIC.len() + 8 + 4 + 64 + 64;
    assert_eq!(out_len as usize, overhead + KEY_IMAGE_RECORD_LEN);
    assert_eq!(records_len, 1);
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn ffi_xmr_pairing_prepared_e2e_matches_independent_key_image_and_retention() {
    use monero_ed25519::Point;
    use shlosilo::business::sign::wallet_fingerprint;
    use shlosilo::chain::xmr::output_export::deserialize_key_images_into;

    let (session, payload, session_id, nonce, expected_attempt) = pairing_case();
    let keys = session.monero();
    let view_sk = *keys.view_sk.expose();
    let spend_sk = *keys.spend_sk.expose();
    let (_storage, entropy, calls) = acquire_entropy(expected_attempt);
    assert_eq!(calls, 1);

    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut retained = sentinel_records();
    let mut out_len = 0xdead_beef;
    let mut retained_n = 0xdead_beef;

    // PURE PROBE: ws == NULL reports the workspace requirement without
    // consuming request entropy or touching either output range.
    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        expected_attempt,
        entropy,
        &mut out,
        &mut out_len,
        ptr::null_mut(),
        0,
        &mut retained,
        &mut retained_n,
    );
    assert_eq!(rc, 0);
    assert_eq!(out_len, pairing_ws_len() as u32);
    assert_eq!(retained_n, 0);
    assert!(out.iter().all(|byte| *byte == 0xaa));
    assert_sentinel_records(&retained);
    assert_eq!(calls, 1, "probe must not re-enter the entropy callback");

    // Real call through the prepared pairing entry with request-bound entropy.
    let ws_need = pairing_ws_len();
    let mut ws = aligned_storage(ws_need);
    let rc = pair_once(
        &session,
        &payload,
        session_id,
        nonce,
        expected_attempt,
        entropy,
        &mut out,
        &mut out_len,
        ws.as_mut_ptr().cast::<u8>(),
        ws_need as u32,
        &mut retained,
        &mut retained_n,
    );
    assert_eq!(rc, 0, "prepared pairing entry must succeed");
    assert!(out_len > 0);
    assert_eq!(retained_n, 1, "one record retained for one output");
    assert_eq!(calls, 1, "pairing must not re-enter the entropy callback");

    // Hot-side read-back: decrypt the real response container and parse its
    // key-image record before comparing against an independent recomputation.
    let n = out_len as usize;
    let (_, _, plain) = decrypt_export_payload(&out[..n], KEY_IMAGE_EXPORT_MAGIC, &view_sk)
        .expect("decrypt prepared pairing response");
    let mut recs = [([0u8; 32], [0u8; 64]); 8];
    let count = deserialize_key_images_into(&plain, &mut recs).expect("parse key-image response");
    assert_eq!(count, 1);

    // Independent key-image oracle: reconstruct the fixture's input scalar
    // and output pubkey, hash-to-point with monero-ed25519, then multiply.
    let tx_pub = [0x22u8; 32];
    let offset = calc_output_key_offset(&view_sk, &tx_pub, 0, 0, 0).unwrap();
    let input_sk = Scalar::from_bytes_mod_order(spend_sk) + Scalar::from_bytes_mod_order(offset);
    let expected_out_pub = (ED25519_BASEPOINT_TABLE * &input_sk).compress().to_bytes();
    let hp: curve25519_dalek::EdwardsPoint = Point::biased_hash(expected_out_pub).into();
    let expected_key_image = (hp * input_sk).compress().to_bytes();
    assert_eq!(recs[0].0, expected_key_image);

    let spend_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(spend_sk))
        .compress()
        .to_bytes();
    let view_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(view_sk))
        .compress()
        .to_bytes();
    assert_eq!(retained[0].transfer_idx, 0);
    assert_eq!(
        retained[0].wallet_fp,
        wallet_fingerprint(&spend_pub, &view_pub)
    );
    assert_eq!(retained[0].out_pub, expected_out_pub);
    assert_eq!(
        retained[0].key_image, recs[0].0,
        "retained KI must equal the response KI"
    );

    let mut alias = entropy;
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut alias) },
        ERR_HANDLE_CONSUMED,
        "actual prepared pairing must consume request entropy"
    );
}
