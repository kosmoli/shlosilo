//! Contract tests for handle-backed review, prepare, and prepared signing.

#[cfg(feature = "prim-scalar-reduce")]
use core::mem::{align_of, offset_of, size_of};
#[cfg(all(feature = "chain-btc", feature = "prim-scalar-reduce"))]
use shlosilo::business::review as review_mod;
#[cfg(all(feature = "chain-btc", feature = "prim-scalar-reduce"))]
use shlosilo::business::sign::{review_and_classify, SignInput, SigningRequestContext};
#[cfg(feature = "prim-scalar-reduce")]
use shlosilo::ffi::c_abi;
#[cfg(feature = "prim-scalar-reduce")]
use shlosilo::ffi::rng_handle::ShlosiloHandle;
#[cfg(feature = "prim-scalar-reduce")]
use shlosilo::ffi::rng_source::{
    shlosilo_attempt_close_ffi, shlosilo_attempt_prepare_ffi, shlosilo_attempt_ws_len,
    shlosilo_entropy_source_close_ffi, shlosilo_entropy_source_open_ffi,
    shlosilo_entropy_source_ws_len, shlosilo_request_entropy_acquire_ffi,
    shlosilo_request_entropy_close_ffi, shlosilo_request_entropy_ws_len, shlosilo_review_close_ffi,
    shlosilo_review_entropy_requirement_ffi, shlosilo_sign_prepared_ffi, ShlosiloEntropySource,
    ShlosiloPreparedAttempt, ShlosiloRequestEntropy,
};
use shlosilo::ffi::rng_source::{
    shlosilo_review_attempt_id_ffi, shlosilo_review_handle_ws_len, shlosilo_review_open_ffi,
    ShlosiloReviewedRequest, ShlosiloSigningRequestContext,
};
#[cfg(feature = "prim-scalar-reduce")]
use shlosilo::rng::identity::SessionIdentity;
#[cfg(feature = "prim-scalar-reduce")]
use shlosilo::rng::request::{PreparedAttempt, ReviewedRequest};
#[cfg(feature = "prim-scalar-reduce")]
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
#[cfg(feature = "prim-scalar-reduce")]
use shlosilo::types::key_session::KeySession;
#[cfg(feature = "prim-scalar-reduce")]
use std::cell::Cell;
use std::ffi::CString;
use std::ptr;

mod common;

#[cfg(all(
    feature = "chain-xmr",
    feature = "prim-scalar-reduce",
    feature = "alloc-fallback"
))]
use common::xmr_lab::{lab_view_sk, LAB_UNSIGNED};
#[cfg(all(
    feature = "chain-xmr",
    feature = "prim-scalar-reduce",
    feature = "alloc-fallback"
))]
use shlosilo::chain::xmr::review_facts;
#[cfg(all(
    feature = "chain-xmr",
    feature = "prim-scalar-reduce",
    feature = "alloc-fallback"
))]
use shlosilo::chain::xmr::signed_txset::encrypt_unsigned_txset;
#[cfg(all(
    feature = "chain-xmr",
    feature = "prim-scalar-reduce",
    feature = "alloc-fallback"
))]
use shlosilo::chain::xmr::unsigned_txset::{
    decrypt_unsigned_txset, deserialize_unsigned_tx, serialize_unsigned_tx,
};
#[cfg(all(
    feature = "chain-xmr",
    feature = "prim-scalar-reduce",
    feature = "alloc-fallback"
))]
use shlosilo::network::Network;

#[cfg(feature = "prim-scalar-reduce")]
const ERR_BUFFER_TOO_SMALL: i32 = -20;
const ERR_NULL_POINTER: i32 = -2;
const ERR_HANDLE_INVALID: i32 = -43;
#[cfg(feature = "prim-scalar-reduce")]
const ERR_HANDLE_CONSUMED: i32 = -44;
#[cfg(feature = "prim-scalar-reduce")]
const ERR_REQUEST_IDENTITY: i32 = -46;
#[cfg(feature = "prim-scalar-reduce")]
const ERR_ATTEMPT_MISMATCH: i32 = -47;
#[cfg(feature = "prim-scalar-reduce")]
const ERR_ENTROPY_REQUIREMENT: i32 = -48;
#[cfg(feature = "prim-scalar-reduce")]
const ERR_OUTPUT_POLICY: i32 = -49;

#[cfg(feature = "prim-scalar-reduce")]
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

#[cfg(feature = "prim-scalar-reduce")]
unsafe fn read_handle_header(ws: *const u8) -> HandleHeaderMirror {
    // SAFETY: callers keep the aligned workspace live for this read.
    unsafe { ptr::read_unaligned(ws.cast::<HandleHeaderMirror>()) }
}

#[cfg(feature = "prim-scalar-reduce")]
fn aligned_payload_offset<T>() -> usize {
    let align = align_of::<T>();
    (size_of::<HandleHeaderMirror>() + align - 1) & !(align - 1)
}

#[cfg(all(feature = "chain-btc", feature = "prim-scalar-reduce"))]
const P2TR_PSBT: &[u8] = include_bytes!("fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");

#[cfg(feature = "prim-scalar-reduce")]
fn aligned_storage(len: usize) -> Vec<u128> {
    vec![0; len.div_ceil(16)]
}

#[cfg(feature = "prim-scalar-reduce")]
fn fill_tail(storage: &mut [u128], total: usize, len: usize, value: u8) {
    assert!(len <= total);
    let start = storage.as_mut_ptr().cast::<u8>();
    // SAFETY: the test keeps storage live and the tail lies inside its allocation.
    unsafe {
        for index in total - len..total {
            start.add(index).write_volatile(value);
        }
    }
}

#[cfg(feature = "prim-scalar-reduce")]
fn assert_zero_tail(storage: &[u128], total: usize, len: usize) {
    assert!(len <= total);
    let start = storage.as_ptr().cast::<u8>();
    // SAFETY: the test keeps storage live and the tail lies inside its allocation.
    unsafe {
        for index in total - len..total {
            assert_eq!(*start.add(index), 0, "tail byte {index} must be wiped");
        }
    }
}

#[cfg(feature = "prim-scalar-reduce")]
fn session() -> KeySession {
    KeySession::from_entropy(&[0x11u8; 16], b"").expect("real KeySession")
}

fn context(
    type_name: &CString,
    network: u8,
    tail_view: u8,
    key_source_id: u8,
    account_id: Option<[u8; 32]>,
) -> ShlosiloSigningRequestContext {
    ShlosiloSigningRequestContext {
        type_tag: type_name.as_ptr().cast::<u8>(),
        type_tag_len: type_name.as_bytes().len() as u32,
        network_fallback: network,
        tail_view,
        key_source_id,
        account_id: account_id
            .map(|id| Box::into_raw(Box::new(id)) as *const u8)
            .unwrap_or(ptr::null()),
    }
}

#[cfg(feature = "prim-scalar-reduce")]
struct ReviewHandle {
    _storage: Vec<u128>,
    lines: Vec<u8>,
    review: *mut ShlosiloReviewedRequest,
    used: u32,
    count: u32,
    flags: u32,
    in_out: u32,
    break_mask: u64,
}

#[cfg(feature = "prim-scalar-reduce")]
#[allow(clippy::too_many_arguments)] // test fixture mirrors the frozen review call
fn open_review(
    session: &KeySession,
    request: &[u8],
    type_name: &CString,
    network: u8,
    tail_view: u8,
    key_source_id: u8,
    account_id: Option<[u8; 32]>,
    session_id: [u8; 32],
    attempt_nonce: u64,
) -> ReviewHandle {
    let need = unsafe { shlosilo_review_handle_ws_len(type_name.as_ptr()) } as usize;
    assert!(need > 0, "known type must have a handle workspace");
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let mut lines = vec![0u8; c_abi::REVIEW_LINES_BUF];
    let mut review = ptr::dangling_mut::<ShlosiloReviewedRequest>();
    let mut used = 0xdead_beefu32;
    let mut count = 0xdead_beefu32;
    let mut flags = 0xdead_beefu32;
    let mut in_out = 0xdead_beefu32;
    let mut break_mask = 0xdead_beef_dead_beefu64;
    let ctx = context(type_name, network, tail_view, key_source_id, account_id);
    let rc = unsafe {
        shlosilo_review_open_ffi(
            session,
            request.as_ptr(),
            request.len() as u32,
            &ctx,
            session_id.as_ptr(),
            attempt_nonce,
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
    assert_eq!(rc, 0, "review open must succeed for {type_name:?}");
    assert!(!review.is_null());
    let start = ws as usize;
    assert!(
        (start..start + need).contains(&(review as usize)),
        "review handle must live inside its workspace"
    );
    ReviewHandle {
        _storage: storage,
        lines,
        review,
        used,
        count,
        flags,
        in_out,
        break_mask,
    }
}

#[cfg(all(
    feature = "chain-xmr",
    feature = "prim-scalar-reduce",
    feature = "alloc-fallback"
))]
fn xmr_lab_with_raw_extra(extra: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    let view_sk = lab_view_sk();
    let plain = decrypt_unsigned_txset(LAB_UNSIGNED, &view_sk).expect("decrypt the lab fixture");
    let mut ws = vec![0u8; review_facts::ws_bytes(plain.len())];
    let review_facts::XmrReviewWs { pools, .. } =
        review_facts::carve(&mut ws, plain.len()).expect("carve XMR review pools");
    let mut unsigned = deserialize_unsigned_tx(&plain, pools).expect("parse the lab fixture");
    let tx = unsigned.txes[0].as_mut().expect("one lab transaction");
    tx.extra.clear();
    for byte in extra {
        tx.extra.push(*byte).expect("fixed-cap extra");
    }
    let mutated_plain = serialize_unsigned_tx(&unsigned);
    drop(ws);
    encrypt_unsigned_txset(mutated_plain, &view_sk, &mut rand_core::OsRng)
        .expect("re-encrypt the mutated fixture")
}

#[cfg(all(
    feature = "chain-xmr",
    feature = "prim-scalar-reduce",
    feature = "alloc-fallback"
))]
#[test]
fn xmr_standalone_plaintext_pid_review_open_returns_encoding_error() {
    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("matching lab session");
    assert_eq!(
        session.monero().view_sk.expose(),
        &lab_view_sk(),
        "the session must carry the fixture's matching view key"
    );
    let type_name = CString::new("xmr-txunsigned").unwrap();
    let session_id = [0x52; 32];
    let ctx = context(&type_name, Network::MoneroStagenet as u8, 0, 1, None);
    let need = unsafe { shlosilo_review_handle_ws_len(type_name.as_ptr()) } as usize;
    assert!(need > 0);

    let open_raw = |request: &[u8]| {
        let mut storage = aligned_storage(need);
        let ws = storage.as_mut_ptr().cast::<u8>();
        let mut lines = vec![0xa5; c_abi::REVIEW_LINES_BUF];
        let mut review = ptr::dangling_mut::<ShlosiloReviewedRequest>();
        let mut used = 0xdead_beefu32;
        let mut count = 0xdead_beefu32;
        let mut flags = 0xdead_beefu32;
        let mut in_out = 0xdead_beefu32;
        let mut break_mask = 0xdead_beef_dead_beefu64;
        let rc = unsafe {
            shlosilo_review_open_ffi(
                &session,
                request.as_ptr(),
                request.len() as u32,
                &ctx,
                session_id.as_ptr(),
                19,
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
        (rc, review, used, count, flags, in_out, break_mask, lines)
    };

    let mut plain8 = vec![0x02u8, 8];
    plain8.extend_from_slice(&[0x11; 8]);
    let mut plain32 = vec![0x02u8, 33, 0x00];
    plain32.extend_from_slice(&[0x22; 32]);
    for (case, extra) in [("plain8", plain8), ("plain32", plain32)] {
        let request = xmr_lab_with_raw_extra(&extra);
        let (rc, review, used, count, flags, in_out, break_mask, lines) = open_raw(&request);
        assert_eq!(
            rc, -21,
            "{case}: standalone plaintext PID must map to EncodingInvalidFormat"
        );
        assert!(
            review.is_null(),
            "{case}: refusal must return a null handle"
        );
        assert_eq!((used, count, flags, in_out, break_mask), (0, 0, 0, 0, 0));
        assert!(
            lines.iter().all(|byte| *byte == 0xa5),
            "{case}: refusal must not publish review lines"
        );
    }

    let mut encrypted8 = vec![0x02u8, 9, 0x01];
    encrypted8.extend_from_slice(&[0x33; 8]);
    let control = xmr_lab_with_raw_extra(&encrypted8);
    let handle = open_review(
        &session,
        &control,
        &type_name,
        Network::MoneroStagenet as u8,
        0,
        1,
        None,
        session_id,
        19,
    );
    assert!(line_strings(&handle)
        .iter()
        .any(|line| line == "PID 3333333333333333"));
    drop(handle);
}

#[cfg(feature = "prim-scalar-reduce")]
fn line_strings(handle: &ReviewHandle) -> Vec<String> {
    let bytes = &handle.lines[..handle.used as usize];
    bytes
        .split(|byte| *byte == 0)
        .filter(|line| !line.is_empty())
        .map(|line| String::from_utf8(line.to_vec()).unwrap())
        .collect()
}

#[cfg(feature = "prim-scalar-reduce")]
struct FillContext {
    calls: Cell<u32>,
    root: [u8; 32],
}

#[cfg(feature = "prim-scalar-reduce")]
extern "C" fn fill(out: *mut u8, out_len: u32, ctx: *mut core::ffi::c_void) -> i32 {
    // SAFETY: the test keeps FillContext live for the call.
    let ctx = unsafe { &mut *(ctx.cast::<FillContext>()) };
    ctx.calls.set(ctx.calls.get() + 1);
    if out_len != 32 {
        return -41;
    }
    // SAFETY: the callback contract supplies 32 writable bytes.
    unsafe {
        for (i, byte) in ctx.root.iter().enumerate() {
            *out.add(i) = *byte;
        }
    }
    0
}

#[cfg(feature = "prim-scalar-reduce")]
fn acquire_entropy(attempt_id: [u8; 32]) -> (Vec<u128>, *mut ShlosiloRequestEntropy, u32) {
    let mut ctx = FillContext {
        calls: Cell::new(0),
        root: [0x5a; 32],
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
            (&mut ctx as *mut FillContext).cast::<core::ffi::c_void>(),
            &mut source,
        )
    };
    assert_eq!(rc, 0);
    let need = shlosilo_request_entropy_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            source,
            attempt_id.as_ptr(),
            ws,
            need as u32,
            &mut entropy,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(ctx.calls.get(), 1);
    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
    (storage, entropy, ctx.calls.get())
}

#[cfg(feature = "prim-scalar-reduce")]
fn prepare(
    review: *mut ShlosiloReviewedRequest,
    entropy: *mut ShlosiloRequestEntropy,
) -> (Vec<u128>, *mut ShlosiloPreparedAttempt, i32) {
    let need = shlosilo_attempt_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let mut attempt = ptr::dangling_mut::<ShlosiloPreparedAttempt>();
    let rc =
        unsafe { shlosilo_attempt_prepare_ffi(review, entropy, ws, need as u32, &mut attempt) };
    (storage, attempt, rc)
}

#[cfg(feature = "prim-scalar-reduce")]
fn sign_once_raw(
    attempt: *mut ShlosiloPreparedAttempt,
    out: &mut [u8],
    out_len: *mut u32,
    ws: *mut u8,
    ws_len: u32,
) -> i32 {
    unsafe {
        shlosilo_sign_prepared_ffi(
            attempt,
            ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len() as u32,
            out_len,
            ws,
            ws_len,
            ptr::null_mut(),
            0,
        )
    }
}

#[cfg(feature = "prim-scalar-reduce")]
fn sign_once(
    attempt: *mut ShlosiloPreparedAttempt,
    out: &mut [u8],
    out_len: &mut u32,
    ws: *mut u8,
    ws_len: u32,
) -> i32 {
    sign_once_raw(attempt, out, out_len, ws, ws_len)
}

#[cfg(all(feature = "chain-eth", feature = "prim-scalar-reduce"))]
fn eth_payload() -> Vec<u8> {
    shlosilo::ur::ur_decode::decode(common::ETH_SIGN_REQUEST_URI)
        .expect("shared Ethereum UR decodes")
        .as_ref()
        .to_vec()
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
fn prepared_eth_attempt() -> (KeySession, Vec<u8>, Vec<u128>, *mut ShlosiloPreparedAttempt) {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x28; 32], 9,
    );
    let (attempt_storage, attempt, rc) = prepare(handle.review, ptr::null_mut());
    assert_eq!(rc, 0);
    assert!(!attempt.is_null());
    drop(handle);
    (session, request, attempt_storage, attempt)
}

#[test]
fn review_handle_workspace_queries_and_unknown_returns_zero() {
    #[cfg(feature = "chain-eth")]
    assert!(unsafe { shlosilo_review_handle_ws_len(c"eth-sign-request".as_ptr()) } > 0);
    #[cfg(not(feature = "chain-eth"))]
    assert_eq!(
        unsafe { shlosilo_review_handle_ws_len(c"eth-sign-request".as_ptr()) },
        0
    );
    #[cfg(feature = "chain-btc")]
    assert!(unsafe { shlosilo_review_handle_ws_len(c"crypto-psbt".as_ptr()) } > 0);
    #[cfg(not(feature = "chain-btc"))]
    assert_eq!(
        unsafe { shlosilo_review_handle_ws_len(c"crypto-psbt".as_ptr()) },
        0
    );
    #[cfg(feature = "chain-xmr")]
    assert!(unsafe { shlosilo_review_handle_ws_len(c"xmr-txunsigned".as_ptr()) } > 0);
    #[cfg(not(feature = "chain-xmr"))]
    assert_eq!(
        unsafe { shlosilo_review_handle_ws_len(c"xmr-txunsigned".as_ptr()) },
        0
    );
    assert_eq!(
        unsafe { shlosilo_review_handle_ws_len(c"xmr-txsigned".as_ptr()) },
        0
    );
    assert_eq!(
        unsafe { shlosilo_review_handle_ws_len(c"definitely-unknown".as_ptr()) },
        0
    );
}

#[cfg(feature = "chain-btc")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn review_open_ffi_attempt_id_binds_canonical_review_and_request() {
    let type_name = CString::new("crypto-psbt").unwrap();
    let session_id = [0x31; 32];
    let attempt_nonce = 17;

    let open_and_query = |request: &[u8], session_id: [u8; 32], attempt_nonce: u64| {
        let session = session();
        let mut handle = open_review(
            &session,
            request,
            &type_name,
            1,
            255,
            1,
            None,
            session_id,
            attempt_nonce,
        );
        let lines = line_strings(&handle);
        let mut attempt_id = [0xA5; 32];
        let rc = unsafe { shlosilo_review_attempt_id_ffi(handle.review, attempt_id.as_mut_ptr()) };
        let close_rc = unsafe { shlosilo_review_close_ffi(&mut handle.review) };
        assert_eq!(rc, 0, "attempt-id query must succeed");
        assert_eq!(close_rc, 0, "review handle must close after the pure query");
        (attempt_id, lines)
    };

    let (base_id, base_lines) = open_and_query(P2TR_PSBT, session_id, attempt_nonce);
    let (repeat_id, repeat_lines) = open_and_query(P2TR_PSBT, session_id, attempt_nonce);
    assert_eq!(
        base_id, repeat_id,
        "identical inputs must keep the attempt id stable"
    );
    assert_eq!(
        base_lines, repeat_lines,
        "identical inputs must keep the review stable"
    );

    // Change the 500-sat output amount in a copy of the real fixture. This
    // alters both the canonical review and the request bytes while keeping a
    // valid PSBT, so an attempt id bound only to a caller-supplied nonce would
    // survive incorrectly.
    let mut changed_request = P2TR_PSBT.to_vec();
    let amount = 500u64.to_le_bytes();
    let positions: Vec<usize> = changed_request
        .windows(amount.len())
        .enumerate()
        .filter_map(|(index, window)| (window == amount.as_slice()).then_some(index))
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "fixture must contain one 500-sat output amount"
    );
    changed_request[positions[0]] = 501u64.to_le_bytes()[0];
    let (changed_id, changed_lines) = open_and_query(&changed_request, session_id, attempt_nonce);
    assert_ne!(
        base_lines, changed_lines,
        "the canonical review must change"
    );
    assert_ne!(
        base_id, changed_id,
        "a changed canonical review/request must change the attempt id"
    );

    let (nonce_id, _) = open_and_query(P2TR_PSBT, session_id, attempt_nonce + 1);
    assert_ne!(
        base_id, nonce_id,
        "the attempt nonce is part of attempt identity"
    );
    let (identity_id, _) = open_and_query(P2TR_PSBT, [0x32; 32], attempt_nonce);
    assert_ne!(
        base_id, identity_id,
        "the session identity is part of attempt identity"
    );
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn failed_review_open_releases_workspace_for_retry() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let session_id = [0x27; 32];
    let ctx = context(&type_name, 1, 255, 1, None);
    let need = unsafe { shlosilo_review_handle_ws_len(type_name.as_ptr()) } as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let mut lines = vec![0u8; c_abi::REVIEW_LINES_BUF];
    let mut review = ptr::dangling_mut::<ShlosiloReviewedRequest>();
    let mut used = 0xdead_beef;
    let mut count = 0xdead_beef;
    let mut flags = 0xdead_beef;
    let mut in_out = 0xdead_beef;
    let mut break_mask = 0xdead_beef_dead_beef;

    let rc = unsafe {
        shlosilo_review_open_ffi(
            &session,
            request.as_ptr(),
            request.len() as u32,
            &ctx,
            session_id.as_ptr(),
            8,
            ws,
            need as u32,
            lines.as_mut_ptr(),
            0,
            &mut used,
            &mut count,
            &mut flags,
            &mut in_out,
            &mut break_mask,
            &mut review,
        )
    };
    assert_eq!(rc, ERR_BUFFER_TOO_SMALL);
    assert!(review.is_null());

    let rc = unsafe {
        shlosilo_review_open_ffi(
            &session,
            request.as_ptr(),
            request.len() as u32,
            &ctx,
            session_id.as_ptr(),
            8,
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
    assert_eq!(rc, 0, "failed review open must leave a reusable workspace");
    assert!(!review.is_null());
    assert_eq!(unsafe { shlosilo_review_close_ffi(&mut review) }, 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn review_close_wipes_type_tag_and_scratch_tail() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let mut handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x2c; 32], 13,
    );
    let need = unsafe { shlosilo_review_handle_ws_len(type_name.as_ptr()) } as usize;
    fill_tail(&mut handle._storage, need, 256, 0xa5);
    assert_eq!(unsafe { shlosilo_review_close_ffi(&mut handle.review) }, 0);
    assert_zero_tail(&handle._storage, need, 256);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn review_consume_wipes_type_tag_and_scratch_tail() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let mut handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x2d; 32], 14,
    );
    let need = unsafe { shlosilo_review_handle_ws_len(type_name.as_ptr()) } as usize;
    fill_tail(&mut handle._storage, need, 256, 0xa5);
    let (_attempt_storage, attempt, rc) = prepare(handle.review, ptr::null_mut());
    assert_eq!(rc, 0);
    assert_zero_tail(&handle._storage, need, 256);
    let mut alias = attempt;
    assert_eq!(unsafe { shlosilo_attempt_close_ffi(&mut alias) }, 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn attempt_close_wipes_tag_tail() {
    let (_session, _request, mut attempt_storage, attempt) = prepared_eth_attempt();
    let need = shlosilo_attempt_ws_len() as usize;
    fill_tail(&mut attempt_storage, need, 48, 0xa5);
    let mut alias = attempt;
    assert_eq!(unsafe { shlosilo_attempt_close_ffi(&mut alias) }, 0);
    assert_zero_tail(&attempt_storage, need, 48);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn attempt_sign_wipes_tag_tail() {
    let (_session, _request, mut attempt_storage, attempt) = prepared_eth_attempt();
    let need = shlosilo_attempt_ws_len() as usize;
    fill_tail(&mut attempt_storage, need, 48, 0xa5);
    let sign_need = c_abi::shlosilo_sign_ws_len() as usize;
    let mut sign_storage = aligned_storage(sign_need);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0;
    let rc = sign_once(
        attempt,
        &mut out,
        &mut out_len,
        sign_storage.as_mut_ptr().cast::<u8>(),
        sign_need as u32,
    );
    assert_eq!(rc, 0);
    assert_zero_tail(&attempt_storage, need, 48);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn review_pack_failure_zeroes_lines_and_allows_retry() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let session_id = [0x2e; 32];
    let ctx = context(&type_name, 1, 255, 1, None);
    let need = unsafe { shlosilo_review_handle_ws_len(type_name.as_ptr()) } as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let mut lines = vec![0xaa; c_abi::REVIEW_LINES_BUF];
    let mut review = ptr::dangling_mut::<ShlosiloReviewedRequest>();
    let mut used = 0xdead_beef;
    let mut count = 0xdead_beef;
    let mut flags = 0xdead_beef;
    let mut in_out = 0xdead_beef;
    let mut break_mask = 0xdead_beef_dead_beef;
    let rc = unsafe {
        shlosilo_review_open_ffi(
            &session,
            request.as_ptr(),
            request.len() as u32,
            &ctx,
            session_id.as_ptr(),
            15,
            ws,
            need as u32,
            lines.as_mut_ptr(),
            8,
            &mut used,
            &mut count,
            &mut flags,
            &mut in_out,
            &mut break_mask,
            &mut review,
        )
    };
    assert_eq!(rc, ERR_BUFFER_TOO_SMALL);
    assert!(review.is_null());
    assert_eq!((used, count, flags, in_out, break_mask), (0, 0, 0, 0, 0));
    assert!(lines[..8].iter().all(|byte| *byte == 0));
    assert!(lines[8..].iter().all(|byte| *byte == 0xaa));

    #[repr(C)]
    struct ReviewPayloadMirror<'a> {
        handle: ShlosiloHandle,
        reviewed: ReviewedRequest<'a>,
        requirement: u8,
        session_id: SessionIdentity,
        attempt_nonce: u64,
        workspace_len: u32,
        type_tag_len: u32,
    }
    let payload_offset = aligned_payload_offset::<ReviewPayloadMirror<'_>>();
    assert!(payload_offset + size_of::<ReviewPayloadMirror<'_>>() + 64 <= need);
    let header = unsafe { read_handle_header(ws) };
    assert_eq!(
        header.state, 4,
        "failed review workspace header must be Failed"
    );
    let preserved = unsafe { ptr::read(ws.add(payload_offset).cast::<ShlosiloHandle>()) };
    assert_eq!(preserved.workspace_ptr(), ws);
    assert_eq!(preserved.generation(), header.generation);
    let tail_start = payload_offset + size_of::<ShlosiloHandle>();
    // SAFETY: the validated review tail lies inside the live workspace.
    let tail = unsafe { core::slice::from_raw_parts(ws.add(tail_start), need - tail_start) };
    assert!(
        tail.iter().all(|byte| *byte == 0),
        "failed review tag/scratch tail must be wiped"
    );

    let rc = unsafe {
        shlosilo_review_open_ffi(
            &session,
            request.as_ptr(),
            request.len() as u32,
            &ctx,
            session_id.as_ptr(),
            15,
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
    assert_eq!(rc, 0);
    assert!(!review.is_null());
    let reopened = unsafe { ptr::read(review.cast::<ShlosiloHandle>()) };
    assert_eq!(
        reopened.generation(),
        2,
        "failed review workspace must be reusable"
    );
    assert_eq!(unsafe { shlosilo_review_close_ffi(&mut review) }, 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn requirement_query_rejects_misaligned_review_and_keeps_handle_usable() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let mut handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x29; 32], 10,
    );
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) },
        0
    );
    let misaligned = handle
        .review
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<ShlosiloReviewedRequest>();
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(misaligned) },
        ERR_HANDLE_INVALID
    );
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) },
        0
    );
    assert_eq!(unsafe { shlosilo_review_close_ffi(&mut handle.review) }, 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn review_queries_accept_copied_handle_alias_and_preserve_canonical_review() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x36; 32], 23,
    );
    let expected_requirement = unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) };
    assert_eq!(expected_requirement, 0);
    let mut expected_id = [0u8; 32];
    assert_eq!(
        unsafe { shlosilo_review_attempt_id_ffi(handle.review, expected_id.as_mut_ptr()) },
        0
    );

    let handle_value = unsafe { ptr::read(handle.review.cast::<ShlosiloHandle>()) };
    let mut alias_storage = aligned_storage(size_of::<ShlosiloHandle>());
    // SAFETY: the separate allocation is aligned for ShlosiloHandle and live for the test.
    let alias = unsafe {
        ptr::write(
            alias_storage.as_mut_ptr().cast::<ShlosiloHandle>(),
            handle_value,
        );
        alias_storage.as_mut_ptr().cast::<ShlosiloReviewedRequest>()
    };
    let need = unsafe { shlosilo_review_handle_ws_len(type_name.as_ptr()) } as usize;
    let canonical_start = handle._storage.as_ptr() as usize;
    let canonical_end = canonical_start + need;
    let alias_start = alias_storage.as_ptr() as usize;
    let alias_end = alias_start + size_of::<ShlosiloHandle>();
    assert!(
        alias_end <= canonical_start || canonical_end <= alias_start,
        "copied handle alias must use separate storage"
    );

    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(alias) },
        expected_requirement
    );
    let mut alias_id = [0xa5; 32];
    assert_eq!(
        unsafe { shlosilo_review_attempt_id_ffi(alias, alias_id.as_mut_ptr()) },
        0
    );
    assert_eq!(alias_id, expected_id);

    let (_attempt_storage, attempt, rc) = prepare(handle.review, ptr::null_mut());
    assert_eq!(
        rc, 0,
        "canonical review must remain preparable after alias queries"
    );
    assert!(!attempt.is_null());
    let mut attempt_alias = attempt;
    assert_eq!(unsafe { shlosilo_attempt_close_ffi(&mut attempt_alias) }, 0);
}

#[cfg(feature = "chain-btc")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn attempt_id_query_returns_expected_btc_id_repeatedly_without_consuming_review() {
    let session = session();
    let type_name = CString::new("crypto-psbt").unwrap();
    let session_id = [0x31; 32];
    let attempt_nonce = 18;
    let handle = open_review(
        &session,
        P2TR_PSBT,
        &type_name,
        1,
        255,
        1,
        None,
        session_id,
        attempt_nonce,
    );
    let expected = expected_btc_attempt_id(&session, P2TR_PSBT, session_id, attempt_nonce);
    let mut out = [0xa5; 32];
    for _ in 0..2 {
        assert_eq!(
            unsafe { shlosilo_review_attempt_id_ffi(handle.review, out.as_mut_ptr()) },
            0
        );
        assert_eq!(out, expected);
    }
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) },
        1
    );

    let (_entropy_storage, entropy, calls) = acquire_entropy(expected);
    assert_eq!(calls, 1);
    let (_attempt_storage, attempt, rc) = prepare(handle.review, entropy);
    assert_eq!(
        rc, 0,
        "querying the attempt id must leave review preparable"
    );
    assert!(!attempt.is_null());
    let mut alias = attempt;
    assert_eq!(unsafe { shlosilo_attempt_close_ffi(&mut alias) }, 0);
}

#[test]
fn attempt_id_query_null_output_returns_null_pointer() {
    assert_eq!(
        unsafe { shlosilo_review_attempt_id_ffi(ptr::null(), ptr::null_mut()) },
        ERR_NULL_POINTER
    );
}

#[test]
fn attempt_id_query_null_review_returns_handle_invalid_and_zeroes_output() {
    let mut out = [0xa5; 32];
    assert_eq!(
        unsafe { shlosilo_review_attempt_id_ffi(ptr::null(), out.as_mut_ptr()) },
        ERR_HANDLE_INVALID
    );
    assert_eq!(out, [0; 32]);
}

#[cfg(feature = "chain-btc")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn attempt_id_query_rejects_misaligned_review_zeroes_output_and_keeps_handle_usable() {
    let session = session();
    let type_name = CString::new("crypto-psbt").unwrap();
    let session_id = [0x32; 32];
    let attempt_nonce = 19;
    let mut handle = open_review(
        &session,
        P2TR_PSBT,
        &type_name,
        1,
        255,
        1,
        None,
        session_id,
        attempt_nonce,
    );
    let expected = expected_btc_attempt_id(&session, P2TR_PSBT, session_id, attempt_nonce);
    let misaligned = handle
        .review
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<ShlosiloReviewedRequest>();
    let mut out = [0xa5; 32];
    assert_eq!(
        unsafe { shlosilo_review_attempt_id_ffi(misaligned, out.as_mut_ptr()) },
        ERR_HANDLE_INVALID
    );
    assert_eq!(out, [0; 32]);
    assert_eq!(
        unsafe { shlosilo_review_attempt_id_ffi(handle.review, out.as_mut_ptr()) },
        0
    );
    assert_eq!(out, expected);
    assert_eq!(unsafe { shlosilo_review_close_ffi(&mut handle.review) }, 0);
}

#[cfg(feature = "chain-btc")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn attempt_id_query_consumed_review_alias_returns_consumed_and_zeroes_output() {
    let session = session();
    let type_name = CString::new("crypto-psbt").unwrap();
    let session_id = [0x33; 32];
    let attempt_nonce = 20;
    let handle = open_review(
        &session,
        P2TR_PSBT,
        &type_name,
        1,
        255,
        1,
        None,
        session_id,
        attempt_nonce,
    );
    let expected = expected_btc_attempt_id(&session, P2TR_PSBT, session_id, attempt_nonce);
    let (_entropy_storage, entropy, calls) = acquire_entropy(expected);
    assert_eq!(calls, 1);
    let (_attempt_storage, attempt, rc) = prepare(handle.review, entropy);
    assert_eq!(rc, 0);
    assert!(!attempt.is_null());

    let mut out = [0xa5; 32];
    assert_eq!(
        unsafe { shlosilo_review_attempt_id_ffi(handle.review, out.as_mut_ptr()) },
        ERR_HANDLE_CONSUMED
    );
    assert_eq!(out, [0; 32]);
    let mut alias = attempt;
    assert_eq!(unsafe { shlosilo_attempt_close_ffi(&mut alias) }, 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn attempt_id_query_closed_review_alias_returns_consumed_and_zeroes_output() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let mut handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x34; 32], 21,
    );
    let alias = handle.review;
    assert_eq!(unsafe { shlosilo_review_close_ffi(&mut handle.review) }, 0);
    assert!(handle.review.is_null());

    let mut out = [0xa5; 32];
    assert_eq!(
        unsafe { shlosilo_review_attempt_id_ffi(alias, out.as_mut_ptr()) },
        ERR_HANDLE_CONSUMED
    );
    assert_eq!(out, [0; 32]);
}

#[cfg(feature = "chain-btc")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn attempt_id_query_does_not_call_entropy_or_consume_review() {
    let mut fill_ctx = FillContext {
        calls: Cell::new(0),
        root: [0x5a; 32],
    };
    let source_need = shlosilo_entropy_source_ws_len() as usize;
    let mut source_storage = aligned_storage(source_need);
    let mut source = ptr::dangling_mut::<ShlosiloEntropySource>();
    assert_eq!(
        unsafe {
            shlosilo_entropy_source_open_ffi(
                source_storage.as_mut_ptr().cast::<u8>(),
                source_need as u32,
                Some(fill),
                (&mut fill_ctx as *mut FillContext).cast::<core::ffi::c_void>(),
                &mut source,
            )
        },
        0
    );

    let session = session();
    let type_name = CString::new("crypto-psbt").unwrap();
    let session_id = [0x35; 32];
    let attempt_nonce = 22;
    let mut handle = open_review(
        &session,
        P2TR_PSBT,
        &type_name,
        1,
        255,
        1,
        None,
        session_id,
        attempt_nonce,
    );
    let expected = expected_btc_attempt_id(&session, P2TR_PSBT, session_id, attempt_nonce);
    let mut out = [0xa5; 32];
    for _ in 0..2 {
        assert_eq!(
            unsafe { shlosilo_review_attempt_id_ffi(handle.review, out.as_mut_ptr()) },
            0
        );
        assert_eq!(out, expected);
    }
    assert_eq!(fill_ctx.calls.get(), 0);
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) },
        1
    );
    assert_eq!(
        unsafe { shlosilo_review_attempt_id_ffi(handle.review, out.as_mut_ptr()) },
        0
    );
    assert_eq!(out, expected);
    assert_eq!(fill_ctx.calls.get(), 0);
    assert_eq!(unsafe { shlosilo_review_close_ffi(&mut handle.review) }, 0);
    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
}

#[test]
fn review_open_clears_all_out_params_before_validation() {
    let type_name = CString::new("eth-sign-request").unwrap();
    let request = [0u8; 8];
    let session_id = [0u8; 32];
    let ctx = context(&type_name, 1, 255, 1, None);
    let mut lines = [0xaa; 16];
    let mut used = 0xdead_beef;
    let mut count = 0xdead_beef;
    let mut flags = 0xdead_beef;
    let mut in_out = 0xdead_beef;
    let mut break_mask = 0xdead_beef_dead_beef;
    let mut review = ptr::dangling_mut::<ShlosiloReviewedRequest>();
    let rc = unsafe {
        shlosilo_review_open_ffi(
            ptr::null(),
            request.as_ptr(),
            request.len() as u32,
            &ctx,
            session_id.as_ptr(),
            0,
            ptr::null_mut(),
            0,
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
    assert_eq!(rc, -2);
    assert!(review.is_null());
    assert_eq!((used, count, flags, in_out), (0, 0, 0, 0));
    assert_eq!(break_mask, 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn review_open_returns_exact_eth_lines_flags_and_handle() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x15; 32], 9,
    );
    assert_eq!(
        line_strings(&handle),
        vec![
            "ETH SEND REQUEST",
            "CHAIN 1 ethereum mainnet",
            "TO:",
            "0x2222222222222222222222222222222222222222",
            "VALUE 999 WEI",
            "GAS LIMIT 21000",
            "MAX FEE 2000000000 WEI",
            "PRIORITY FEE 1000000000 WEI",
            "MAX COST 42000000000999 WEI",
            "DATA: NONE",
        ]
    );
    assert_eq!(handle.count, 10);
    assert_eq!(handle.flags, 0);
    assert_eq!(handle.in_out, 0);
    assert_ne!(handle.break_mask, 0, "label/value rows must be glued");
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) },
        0,
        "ETH is deterministic"
    );
    let mut review = handle.review;
    assert_eq!(unsafe { shlosilo_review_close_ffi(&mut review) }, 0);
    assert!(review.is_null());
}

#[cfg(feature = "chain-btc")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn btc_taproot_classification_requires_once_and_rejects_missing_entropy() {
    let session = session();
    let type_name = CString::new("crypto-psbt").unwrap();
    let handle = open_review(
        &session, P2TR_PSBT, &type_name, 1, 255, 1, None, [0x22; 32], 3,
    );
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) },
        1
    );
    let (_attempt_storage, attempt, rc) = prepare(handle.review, ptr::null_mut());
    assert_eq!(rc, ERR_ENTROPY_REQUIREMENT);
    assert!(attempt.is_null());
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) },
        ERR_HANDLE_CONSUMED
    );
}

#[cfg(feature = "chain-btc")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn attempt_mismatch_consumes_review_and_entropy() {
    let session = session();
    let type_name = CString::new("crypto-psbt").unwrap();
    let handle = open_review(
        &session, P2TR_PSBT, &type_name, 1, 255, 1, None, [0x23; 32], 4,
    );
    let (_entropy_storage, entropy, calls) = acquire_entropy([0x99; 32]);
    assert_eq!(calls, 1);
    let (_attempt_storage, attempt, rc) = prepare(handle.review, entropy);
    assert_eq!(rc, ERR_ATTEMPT_MISMATCH);
    assert!(attempt.is_null());
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) },
        ERR_HANDLE_CONSUMED
    );
    let mut entropy_alias = entropy;
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut entropy_alias) },
        ERR_HANDLE_CONSUMED
    );
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn deterministic_review_rejects_unexpected_entropy_and_consumes_both() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x24; 32], 5,
    );
    let (_entropy_storage, entropy, _) = acquire_entropy([0x98; 32]);
    let (_attempt_storage, attempt, rc) = prepare(handle.review, entropy);
    assert_eq!(rc, ERR_ENTROPY_REQUIREMENT);
    assert!(attempt.is_null());
    assert_eq!(
        unsafe { shlosilo_review_entropy_requirement_ffi(handle.review) },
        ERR_HANDLE_CONSUMED
    );
    let mut entropy_alias = entropy;
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut entropy_alias) },
        ERR_HANDLE_CONSUMED
    );
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn prepare_failure_wipes_attempt_tag_tail_and_workspace_is_reusable() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x2f; 32], 16,
    );
    let (_entropy_storage, entropy, _) = acquire_entropy([0x97; 32]);
    let need = shlosilo_attempt_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let mut attempt = ptr::dangling_mut::<ShlosiloPreparedAttempt>();
    let rc = unsafe {
        shlosilo_attempt_prepare_ffi(handle.review, entropy, ws, need as u32, &mut attempt)
    };
    assert_eq!(rc, ERR_ENTROPY_REQUIREMENT);
    assert!(attempt.is_null());

    #[repr(C)]
    struct AttemptPayloadMirror<'a> {
        handle: ShlosiloHandle,
        attempt: PreparedAttempt<'a>,
        session_id: SessionIdentity,
        attempt_nonce: u64,
        type_tag_len: u32,
    }
    let payload_offset = aligned_payload_offset::<AttemptPayloadMirror<'_>>();
    assert_eq!(
        payload_offset + size_of::<AttemptPayloadMirror<'_>>() + 64,
        need,
        "test mirror must match the production attempt workspace length"
    );
    let header = unsafe { read_handle_header(ws) };
    assert_eq!(
        header.state, 4,
        "failed attempt workspace header must be Failed"
    );
    let tail_start = payload_offset + size_of::<ShlosiloHandle>();
    // SAFETY: the validated attempt tail lies inside the live workspace.
    let tail = unsafe { core::slice::from_raw_parts(ws.add(tail_start), need - tail_start) };
    assert!(
        tail.iter().all(|byte| *byte == 0),
        "failed attempt tag tail must be wiped"
    );

    let retry = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x30; 32], 17,
    );
    let rc = unsafe {
        shlosilo_attempt_prepare_ffi(retry.review, ptr::null_mut(), ws, need as u32, &mut attempt)
    };
    assert_eq!(rc, 0, "failed attempt workspace must be reusable");
    assert!(!attempt.is_null());
    let reopened = unsafe { ptr::read(attempt.cast::<ShlosiloHandle>()) };
    assert_eq!(reopened.generation(), 2);
    let mut alias = attempt;
    assert_eq!(unsafe { shlosilo_attempt_close_ffi(&mut alias) }, 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn prepared_deterministic_sign_succeeds_once_and_probe_is_pure() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x25; 32], 6,
    );
    let (_attempt_storage, attempt, rc) = prepare(handle.review, ptr::null_mut());
    assert_eq!(rc, 0);
    assert!(!attempt.is_null());

    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let rc = sign_once(attempt, &mut out, &mut out_len, ptr::null_mut(), 0);
    assert_eq!(rc, 0, "ws == NULL is a pure probe");
    assert_eq!(out_len, c_abi::shlosilo_sign_ws_len());
    assert!(out.iter().all(|byte| *byte == 0xaa));

    let sign_need = c_abi::shlosilo_sign_ws_len() as usize;
    let mut small_storage = aligned_storage(sign_need - 1);
    let rc = sign_once(
        attempt,
        &mut out,
        &mut out_len,
        small_storage.as_mut_ptr().cast::<u8>(),
        (sign_need - 1) as u32,
    );
    assert_eq!(rc, ERR_BUFFER_TOO_SMALL);
    assert_eq!(out_len, sign_need as u32);

    let mut short_out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN - 1];
    let mut sign_storage = aligned_storage(sign_need);
    let rc = sign_once(
        attempt,
        &mut short_out,
        &mut out_len,
        sign_storage.as_mut_ptr().cast::<u8>(),
        sign_need as u32,
    );
    assert_eq!(rc, ERR_OUTPUT_POLICY);
    assert_eq!(out_len, 0);

    let rc = sign_once(
        attempt,
        &mut out,
        &mut out_len,
        sign_storage.as_mut_ptr().cast::<u8>(),
        sign_need as u32,
    );
    assert_eq!(rc, 0, "preflight failures must leave the attempt retryable");
    assert!(out_len > 0);
    let mut alias = attempt;
    assert_eq!(
        unsafe { shlosilo_attempt_close_ffi(&mut alias) },
        ERR_HANDLE_CONSUMED
    );
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn sign_probe_rejects_null_out_len_and_keeps_attempt_retryable() {
    let (_session, _request, _attempt_storage, attempt) = prepared_eth_attempt();
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let rc = sign_once_raw(attempt, &mut out, ptr::null_mut(), ptr::null_mut(), 0);
    assert_eq!(rc, ERR_NULL_POINTER);
    assert!(out.iter().all(|byte| *byte == 0xaa));

    let mut out_len = 0xdead_beef;
    let rc = sign_once(attempt, &mut out, &mut out_len, ptr::null_mut(), 0);
    assert_eq!(rc, 0);
    assert_eq!(out_len, c_abi::shlosilo_sign_ws_len());
    assert!(out.iter().all(|byte| *byte == 0xaa));

    let sign_need = c_abi::shlosilo_sign_ws_len() as usize;
    let mut sign_storage = aligned_storage(sign_need);
    let rc = sign_once(
        attempt,
        &mut out,
        &mut out_len,
        sign_storage.as_mut_ptr().cast::<u8>(),
        sign_need as u32,
    );
    assert_eq!(rc, 0, "null probe out_len must leave the attempt usable");
    assert!(out_len > 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn sign_actual_rejects_null_out_len_and_keeps_attempt_retryable() {
    let (_session, _request, _attempt_storage, attempt) = prepared_eth_attempt();
    let sign_need = c_abi::shlosilo_sign_ws_len() as usize;
    let mut sign_storage = aligned_storage(sign_need);
    let ws = sign_storage.as_mut_ptr().cast::<u8>();
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let rc = sign_once_raw(attempt, &mut out, ptr::null_mut(), ws, sign_need as u32);
    assert_eq!(rc, ERR_NULL_POINTER);
    assert!(out.iter().all(|byte| *byte == 0xaa));

    let mut out_len = 0xdead_beef;
    let rc = sign_once(attempt, &mut out, &mut out_len, ws, sign_need as u32);
    assert_eq!(rc, 0, "null actual out_len must leave the attempt usable");
    assert!(out_len > 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn prepare_rejects_misaligned_review_and_keeps_inputs_retryable() {
    let session = session();
    let request = eth_payload();
    let type_name = CString::new("eth-sign-request").unwrap();
    let handle = open_review(
        &session, &request, &type_name, 1, 255, 1, None, [0x2a; 32], 11,
    );
    let need = shlosilo_attempt_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let mut attempt = ptr::dangling_mut::<ShlosiloPreparedAttempt>();
    let misaligned = handle
        .review
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<ShlosiloReviewedRequest>();
    let rc = unsafe {
        shlosilo_attempt_prepare_ffi(misaligned, ptr::null_mut(), ws, need as u32, &mut attempt)
    };
    assert_eq!(rc, ERR_HANDLE_INVALID);
    assert!(attempt.is_null());

    let (_attempt_storage, attempt, rc) = prepare(handle.review, ptr::null_mut());
    assert_eq!(
        rc, 0,
        "misaligned review rejection must not consume the valid handle"
    );
    assert!(!attempt.is_null());
    let mut alias = attempt;
    assert_eq!(unsafe { shlosilo_attempt_close_ffi(&mut alias) }, 0);
}

#[cfg(feature = "chain-btc")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn prepare_rejects_misaligned_entropy_and_keeps_inputs_retryable() {
    let session = session();
    let type_name = CString::new("crypto-psbt").unwrap();
    let session_id = [0x2b; 32];
    let attempt_nonce = 12;
    let handle = open_review(
        &session,
        P2TR_PSBT,
        &type_name,
        1,
        255,
        1,
        None,
        session_id,
        attempt_nonce,
    );
    let attempt_id = expected_btc_attempt_id(&session, P2TR_PSBT, session_id, attempt_nonce);
    let (_entropy_storage, entropy, calls) = acquire_entropy(attempt_id);
    assert_eq!(calls, 1);
    let need = shlosilo_attempt_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let mut attempt = ptr::dangling_mut::<ShlosiloPreparedAttempt>();
    let misaligned = entropy
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<ShlosiloRequestEntropy>();
    let rc = unsafe {
        shlosilo_attempt_prepare_ffi(handle.review, misaligned, ws, need as u32, &mut attempt)
    };
    assert_eq!(rc, ERR_HANDLE_INVALID);
    assert!(attempt.is_null());

    let (_attempt_storage, attempt, rc) = prepare(handle.review, entropy);
    assert_eq!(
        rc, 0,
        "misaligned entropy rejection must not consume the valid handle"
    );
    assert!(!attempt.is_null());
    let mut alias = attempt;
    assert_eq!(unsafe { shlosilo_attempt_close_ffi(&mut alias) }, 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn sign_rejects_misaligned_attempt_and_keeps_attempt_retryable() {
    let (_session, _request, _attempt_storage, attempt) = prepared_eth_attempt();
    let sign_need = c_abi::shlosilo_sign_ws_len() as usize;
    let mut sign_storage = aligned_storage(sign_need);
    let ws = sign_storage.as_mut_ptr().cast::<u8>();
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let misaligned = attempt
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<ShlosiloPreparedAttempt>();
    let rc = sign_once_raw(misaligned, &mut out, &mut out_len, ws, sign_need as u32);
    assert_eq!(rc, ERR_HANDLE_INVALID);
    assert_eq!(out_len, 0);
    assert!(out.iter().all(|byte| *byte == 0xaa));

    let rc = sign_once(attempt, &mut out, &mut out_len, ws, sign_need as u32);
    assert_eq!(rc, 0);
    assert!(out_len > 0);
}

#[cfg(feature = "chain-eth")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn rebind_failure_consumes_attempt_and_publishes_no_artifact() {
    let (_session, _request, mut attempt_storage, attempt) = prepared_eth_attempt();

    #[repr(C)]
    struct AttemptPayloadMirror<'a> {
        handle: ShlosiloHandle,
        attempt: PreparedAttempt<'a>,
        session_id: SessionIdentity,
        attempt_nonce: u64,
        type_tag_len: u32,
    }

    let base = attempt_storage.as_mut_ptr().cast::<u8>();
    // SAFETY: the opaque handle points at the inline first field in the same
    // caller-owned allocation as `base`.
    let payload_offset = unsafe { attempt.cast::<u8>().offset_from(base) } as usize;
    assert_eq!(
        payload_offset + size_of::<AttemptPayloadMirror<'_>>() + 64,
        shlosilo_attempt_ws_len() as usize,
        "test mirror must match the production attempt payload layout"
    );
    assert!(align_of::<AttemptPayloadMirror<'_>>() <= 16);
    let session_id_offset = payload_offset + offset_of!(AttemptPayloadMirror<'_>, session_id);
    let corrupted_session_id = [0xeeu8; 32];
    // SAFETY: the mirrored session-id field lies inside the live attempt
    // workspace and is deliberately corrupted to force rebind rejection.
    unsafe {
        ptr::copy_nonoverlapping(
            corrupted_session_id.as_ptr(),
            base.add(session_id_offset),
            corrupted_session_id.len(),
        );
    }

    let sign_need = c_abi::shlosilo_sign_ws_len() as usize;
    let mut sign_storage = aligned_storage(sign_need);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let rc = sign_once(
        attempt,
        &mut out,
        &mut out_len,
        sign_storage.as_mut_ptr().cast::<u8>(),
        sign_need as u32,
    );
    assert_eq!(rc, ERR_REQUEST_IDENTITY);
    assert_eq!(out_len, 0);
    assert!(out.iter().all(|byte| *byte == 0));

    let rc = sign_once(
        attempt,
        &mut out,
        &mut out_len,
        sign_storage.as_mut_ptr().cast::<u8>(),
        sign_need as u32,
    );
    assert_eq!(rc, ERR_HANDLE_CONSUMED);
}

#[cfg(all(feature = "chain-btc", feature = "prim-scalar-reduce"))]
fn expected_btc_attempt_id(
    session: &KeySession,
    request: &[u8],
    session_id: [u8; 32],
    attempt_nonce: u64,
) -> [u8; 32] {
    use shlosilo::canonical::TailView;
    use shlosilo::network::Network;
    use shlosilo::ur::ur_encode::UrTypeTag;

    let mut arena = vec![0u8; c_abi::REVIEW_WS_ARENA];
    let mut recs = vec![shlosilo::chain::btc::psbt::KvRec::EMPTY; c_abi::REVIEW_WS_RECS];
    let mut typed_data = vec![0u8; c_abi::review_ws_len()];
    let view = review_mod::build(
        UrTypeTag::CryptoPsbt,
        request,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data,
    )
    .expect("reference review view");
    let digest = review_mod::review_digest(&view);
    let type_name = b"crypto-psbt";
    let ctx = SigningRequestContext {
        type_tag: UrTypeTag::CryptoPsbt,
        type_tag_bytes: type_name,
        network: Network::BitcoinTestnet,
        tail: TailView::CAKE,
        key_source_id: 1,
        account_id: None,
    };
    let (reviewed, _) = review_and_classify(
        request,
        ctx,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        digest,
        SessionIdentity(session_id),
        attempt_nonce,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
    .expect("reference classification");
    reviewed.attempt_id().0
}

#[cfg(feature = "chain-btc")]
#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn request_mutation_after_callback_consumes_attempt_and_publishes_no_artifact() {
    let session = session();
    let mut request = P2TR_PSBT.to_vec();
    let type_name = CString::new("crypto-psbt").unwrap();
    let session_id = [0x26; 32];
    let attempt_nonce = 7;
    let handle = open_review(
        &session,
        &request,
        &type_name,
        1,
        255,
        1,
        None,
        session_id,
        attempt_nonce,
    );
    let attempt_id = expected_btc_attempt_id(&session, &request, session_id, attempt_nonce);
    let (_entropy_storage, entropy, calls) = acquire_entropy(attempt_id);
    assert_eq!(calls, 1);
    let (_attempt_storage, attempt, rc) = prepare(handle.review, entropy);
    assert_eq!(rc, 0, "matching entropy must prepare");
    assert!(!attempt.is_null());

    // The review and entropy workspaces may be dropped after prepare. Keep only
    // the attempt workspace and the caller-owned request/session alive.
    drop(handle);
    drop(_entropy_storage);

    // Mutate the unsigned transaction's locktime, not an arbitrary PSBT map
    // byte. This changes RequestDigest while keeping the request structurally
    // signable, so removing every digest guard lets the signer consume the
    // mutated request instead of rejecting it at the identity boundary.
    const LOCKTIME_LSB: usize = 182;
    assert_eq!(&request[..5], b"psbt\xff");
    assert_eq!(
        &request[5..7],
        &[0x01, 0x00],
        "global unsigned-transaction key"
    );
    assert_eq!(
        &request[LOCKTIME_LSB..LOCKTIME_LSB + 4],
        &[0x17, 0x0a, 0x05, 0x00],
        "fixture locktime"
    );
    let mutated = request.as_mut_ptr().wrapping_add(LOCKTIME_LSB);
    unsafe { mutated.write_volatile(request[LOCKTIME_LSB] ^ 0x01) };

    let sign_need = c_abi::shlosilo_sign_ws_len() as usize;
    let mut sign_storage = aligned_storage(sign_need);
    let mut out = vec![0xaa; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0xdead_beef;
    let rc = sign_once(
        attempt,
        &mut out,
        &mut out_len,
        sign_storage.as_mut_ptr().cast::<u8>(),
        sign_need as u32,
    );
    assert_eq!(rc, ERR_REQUEST_IDENTITY);
    assert_eq!(out_len, 0);
    let nonzero = out.iter().position(|byte| *byte != 0);
    assert!(
        nonzero.is_none(),
        "failure must sanitize output; first nonzero index {nonzero:?}, out_len {out_len}"
    );
    let rc = sign_once(
        attempt,
        &mut out,
        &mut out_len,
        sign_storage.as_mut_ptr().cast::<u8>(),
        sign_need as u32,
    );
    assert_eq!(rc, ERR_HANDLE_CONSUMED);
}
