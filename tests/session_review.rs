//! Generic forms review API: key-source dispatch and line parity.
//!
//! Shared fixture constants live in `tests/common`; this target consumes them
//! directly instead of duplicating golden UR/address values.
//!
//! The handle-backed `review_open` context has no master-fingerprint input or
//! digest out-param. Forms derives the BTC fingerprint from the live session;
//! the legacy digest output remains pinned by the Task 2.3d regression below.

#![cfg(all(
    feature = "alloc-fallback",
    feature = "chain-btc",
    feature = "chain-eth",
    feature = "chain-xmr"
))]

mod common;

use common::rng_ffi::{AlignedWorkspace, ReviewContext};
use common::{ETH_SIGN_REQUEST_URI, SPARROW_MFP, USDC};
use shlosilo::business::review::{self, ReviewKeys, ReviewView, ReviewWorkspace};
use shlosilo::business::sign::SignWsLayout;
use shlosilo::chain::btc::psbt::KvRec;
use shlosilo::curve_primitive::ed25519::scalar_to_bytes;
use shlosilo::derivation::bip32_secp256k1::master_fingerprint_from_seed;
use shlosilo::derivation::monero_reduce_scalar::{derive, MoneroPath};
use shlosilo::encoding::cbor;
use shlosilo::error::{ShlosiloErrorCode, ShlosiloErrorKind};
use shlosilo::ffi::error_code::{ERR_BUFFER_TOO_SMALL, ERR_HANDLE_INVALID, ERR_NULL_POINTER};
use shlosilo::ffi::rng_source::{
    shlosilo_review_close_ffi, shlosilo_review_handle_ws_len, shlosilo_review_open_ffi,
    ShlosiloReviewedRequest, ShlosiloSigningRequestContext,
};
use shlosilo::ffi::{c_abi, type_table_abi};
use shlosilo::network::Network;
use shlosilo::rng::identity::SessionIdentity;
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_encode::UrTypeTag;

const XMR_LAB_UNSIGNED: &[u8] = include_bytes!("fixtures/xmr_stagenet_lab_unsigned.bin");
const BTC_SPARROW_P2TR: &[u8] = include_bytes!("fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");

struct Workspace {
    arena: Vec<u8>,
    recs: Vec<KvRec>,
    typed_data: Vec<u8>,
    sign_ws: Vec<u8>,
}

impl Workspace {
    fn new() -> Self {
        Self {
            arena: vec![0u8; shlosilo::limits::PSBT_ARENA_BYTES],
            recs: vec![KvRec::EMPTY; shlosilo::limits::PSBT_RECS_MAX],
            typed_data: vec![0u8; shlosilo::ffi::c_abi::review_ws_len()],
            sign_ws: vec![0u8; SignWsLayout::compute().total],
        }
    }

    fn as_review(&mut self) -> ReviewWorkspace<'_> {
        ReviewWorkspace {
            arena: &mut self.arena,
            recs: &mut self.recs,
            typed_data: &mut self.typed_data,
            sign_ws: &mut self.sign_ws,
        }
    }
}

fn lab_session() -> KeySession {
    KeySession::from_entropy(&[0x22; 32], b"").expect("lab session")
}

fn lines(view: &ReviewView) -> Vec<&str> {
    view.lines().iter().map(|line| line.as_str()).collect()
}

fn assert_same_view(actual: &ReviewView, expected: &ReviewView) {
    assert_eq!(lines(actual), lines(expected));
    assert_eq!(actual.break_mask(), expected.break_mask());
    assert_eq!(
        (actual.flags, actual.input_count, actual.output_count,),
        (expected.flags, expected.input_count, expected.output_count,)
    );
}

fn eth_transaction_payload() -> Vec<u8> {
    let decoded =
        shlosilo::ur::ur_decode::decode(ETH_SIGN_REQUEST_URI).expect("the shared ETH UR decodes");
    decoded.as_ref().to_vec()
}

fn eth_typed_data_payload() -> Vec<u8> {
    let json = format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}},{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}}],"T":[{{"name":"x","type":"uint256"}}]}},"primaryType":"T","domain":{{"name":"USD Coin","chainId":1,"verifyingContract":"{USDC}"}},"message":{{"x":1}}}}"#
    );
    cbor::encode_map(&[
        (
            cbor::encode_uint(1),
            cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
        ),
        (cbor::encode_uint(2), cbor::encode_bytes(json.as_bytes())),
        (cbor::encode_uint(3), cbor::encode_uint(2)),
    ])
}

#[test]
fn xmr_session_matches_build_xmr_request() {
    let session = lab_session();
    for tag in [UrTypeTag::XmrTxUnsigned, UrTypeTag::CryptoMoneroTx] {
        let mut ws = Workspace::new();
        let expected = review::build_xmr_request(
            session.monero().view_sk.expose(),
            XMR_LAB_UNSIGNED,
            Network::MoneroStagenet,
            &mut ws.sign_ws,
        )
        .expect("the direct XMR review builds");
        let actual = review::build_request(
            ReviewKeys::Session(&session),
            tag,
            XMR_LAB_UNSIGNED,
            Network::MoneroStagenet,
            None,
            ws.as_review(),
        )
        .expect("the session XMR review builds");
        assert_same_view(&actual, &expected);
    }
}

#[test]
fn xmr_seed_matches_build_xmr_request() {
    let session = lab_session();
    let key_pair = derive(session.seed().expose(), &MoneroPath::mainnet(0))
        .expect("the lab seed derives Monero keys");
    let view_sk = scalar_to_bytes(key_pair.view_priv());
    for tag in [UrTypeTag::XmrTxUnsigned, UrTypeTag::CryptoMoneroTx] {
        let mut ws = Workspace::new();
        let expected = review::build_xmr_request(
            &view_sk,
            XMR_LAB_UNSIGNED,
            Network::MoneroStagenet,
            &mut ws.sign_ws,
        )
        .expect("the direct XMR review builds");
        let actual = review::build_request(
            ReviewKeys::Seed(session.seed().expose()),
            tag,
            XMR_LAB_UNSIGNED,
            Network::MoneroStagenet,
            None,
            ws.as_review(),
        )
        .expect("the seed XMR review builds");
        assert_same_view(&actual, &expected);
    }
}

#[test]
fn xmr_without_a_key_preserves_the_keyless_refusal() {
    for tag in [UrTypeTag::XmrTxUnsigned, UrTypeTag::CryptoMoneroTx] {
        let mut ws = Workspace::new();
        let error = review::build_request(
            ReviewKeys::None,
            tag,
            XMR_LAB_UNSIGNED,
            Network::MoneroStagenet,
            None,
            ws.as_review(),
        )
        .err()
        .expect("XMR review without a key must refuse");
        assert_eq!(error.kind, ShlosiloErrorKind::ChainKindUnsupported);
    }
}

#[test]
fn xmr_with_the_wrong_session_seed_is_a_seed_mismatch() {
    let wrong_session =
        KeySession::from_entropy(&[0x23; 32], b"").expect("a different valid session");
    let mut ws = Workspace::new();
    let error = review::build_request(
        ReviewKeys::Session(&wrong_session),
        UrTypeTag::XmrTxUnsigned,
        XMR_LAB_UNSIGNED,
        Network::MoneroStagenet,
        None,
        ws.as_review(),
    )
    .err()
    .expect("a container encrypted for another wallet must refuse");
    assert_eq!(error.kind, ShlosiloErrorKind::SeedMismatch);
}

#[test]
fn xmr_with_the_wrong_seed_is_a_seed_mismatch() {
    let wrong_session =
        KeySession::from_entropy(&[0x23; 32], b"").expect("a different valid session");
    for tag in [UrTypeTag::XmrTxUnsigned, UrTypeTag::CryptoMoneroTx] {
        let mut ws = Workspace::new();
        let error = review::build_request(
            ReviewKeys::Seed(wrong_session.seed().expose()),
            tag,
            XMR_LAB_UNSIGNED,
            Network::MoneroStagenet,
            None,
            ws.as_review(),
        )
        .err()
        .expect("a container encrypted for another wallet must refuse");
        assert_eq!(error.kind, ShlosiloErrorKind::SeedMismatch);
    }
}

#[test]
fn btc_session_matches_keyless_build_and_forwards_the_mfp() {
    let session = lab_session();
    for tag in [UrTypeTag::CryptoPsbt, UrTypeTag::Psbt] {
        let mut ws = Workspace::new();
        let expected = review::build(
            tag,
            BTC_SPARROW_P2TR,
            Network::BitcoinTestnet,
            Some(&SPARROW_MFP),
            &mut ws.arena,
            &mut ws.recs,
            &mut ws.typed_data,
        )
        .expect("the keyless BTC review builds");
        assert!(
            lines(&expected)
                .iter()
                .any(|line| line.starts_with("CHANGE ")),
            "the fixture fingerprint must label the change output"
        );
        let actual = review::build_request(
            ReviewKeys::Session(&session),
            tag,
            BTC_SPARROW_P2TR,
            Network::BitcoinTestnet,
            Some(SPARROW_MFP),
            ws.as_review(),
        )
        .expect("the session BTC review builds");
        assert_same_view(&actual, &expected);
    }
}

#[test]
fn eth_session_matches_keyless_build() {
    let session = lab_session();
    for payload in [eth_transaction_payload(), eth_typed_data_payload()] {
        let mut ws = Workspace::new();
        let expected = review::build(
            UrTypeTag::EthSignRequest,
            &payload,
            Network::EthereumMainnet,
            None,
            &mut ws.arena,
            &mut ws.recs,
            &mut ws.typed_data,
        )
        .expect("the keyless ETH review builds");
        let actual = review::build_request(
            ReviewKeys::Session(&session),
            UrTypeTag::EthSignRequest,
            &payload,
            Network::EthereumMainnet,
            None,
            ws.as_review(),
        )
        .expect("the session ETH review builds");
        assert_same_view(&actual, &expected);
    }
}

// --------------------- C-ABI session review surface ---------------------

// `review_open` publishes a handle instead of the legacy digest out-param; the
// handle owns the canonical review/request digests for the attempt chain.
#[derive(Debug)]
struct FfiReviewOutput {
    lines: Vec<u8>,
    used: u32,
    count: u32,
    flags: u32,
    in_out: u32,
    break_mask: u64,
    review: *mut ShlosiloReviewedRequest,
}

struct FfiReviewCall<'a> {
    _workspace: AlignedWorkspace,
    _session: Option<&'a KeySession>,
    _request: &'a [u8],
    out: FfiReviewOutput,
}

impl FfiReviewCall<'_> {
    fn close(&mut self) -> i32 {
        if self.out.review.is_null() {
            return ERR_HANDLE_INVALID;
        }
        // SAFETY: this wrapper owns the live handle slot and aligned workspace.
        let rc = unsafe { shlosilo_review_close_ffi(&mut self.out.review) };
        self.out.review = core::ptr::null_mut();
        rc
    }
}

impl Drop for FfiReviewCall<'_> {
    fn drop(&mut self) {
        if !self.out.review.is_null() {
            let _ = self.close();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn call_review_open_ffi<'a>(
    session: Option<&'a KeySession>,
    request: &'a [u8],
    context: ReviewContext,
    ws_len: Option<u32>,
    out_lines_len: usize,
) -> (i32, FfiReviewCall<'a>) {
    use core::ffi::c_uint;

    // SAFETY: ReviewContext owns the NUL-terminated type name for this query.
    let need = unsafe { shlosilo_review_handle_ws_len(context.type_name().as_ptr()) } as usize;
    assert!(need > 0, "known type must have a review-handle workspace");
    let ws_len = ws_len.map_or(need, |len| len as usize);
    assert!(
        ws_len <= need,
        "test workspace exceeds the queried requirement"
    );
    let mut workspace = AlignedWorkspace::new(need);
    let mut lines = vec![0xA5; out_lines_len];
    let mut used = 0xDEAD_BEEF;
    let mut count = 0xDEAD_BEEF;
    let mut flags = 0xDEAD_BEEF;
    let mut in_out = 0xDEAD_BEEF;
    let mut break_mask = 0xDEAD_BEEF_DEAD_BEEF;
    let mut review = core::ptr::null_mut();
    let ffi_context = ShlosiloSigningRequestContext {
        type_tag: context.type_name().as_ptr().cast::<u8>(),
        type_tag_len: context.type_name().to_bytes().len() as c_uint,
        network_fallback: context.network_fallback,
        tail_view: context.tail_view,
        key_source_id: context.key_source_id,
        account_id: context
            .account_id
            .as_ref()
            .map_or(core::ptr::null(), |id| id.as_ptr()),
    };
    let session_ptr = session.map_or(core::ptr::null(), |session| session as *const KeySession);
    let session_id = SessionIdentity([0x4Au8; 32]);
    // SAFETY: the session/request/context/session-id and all output ranges are
    // live and non-overlapping; the zeroed workspace is aligned and owned by
    // the returned wrapper until its review handle is closed. The review slot
    // starts NULL so a failed call cannot leave a dangling sentinel for Drop.
    let rc = unsafe {
        shlosilo_review_open_ffi(
            session_ptr,
            request.as_ptr(),
            request.len() as c_uint,
            &ffi_context,
            session_id.0.as_ptr(),
            0,
            workspace.as_mut_slice().as_mut_ptr(),
            ws_len as c_uint,
            lines.as_mut_ptr(),
            lines.len() as c_uint,
            &mut used,
            &mut count,
            &mut flags,
            &mut in_out,
            &mut break_mask,
            &mut review,
        )
    };
    (
        rc,
        FfiReviewCall {
            _workspace: workspace,
            _session: session,
            _request: request,
            out: FfiReviewOutput {
                lines,
                used,
                count,
                flags,
                in_out,
                break_mask,
                review,
            },
        },
    )
}

#[test]
fn review_open_helper_never_uses_a_dangling_out_slot() {
    let source = include_str!("session_review.rs");
    let signature = concat!("fn call_review_open_ffi", "<'a>(");
    let start = source
        .find(signature)
        .expect("review_open helper signature");
    let end = source[start..]
        .find("\nfn ")
        .map_or(source.len(), |offset| start + offset);
    let helper = &source[start..end];
    assert!(
        helper.contains("let mut review = core::ptr::null_mut();"),
        "the review out-slot must start NULL so Drop cannot close an unpublished sentinel"
    );
    assert!(
        !helper.contains("dangling_mut"),
        "the review out-slot must never hold a dangling sentinel"
    );
}

fn packed_lines(out: &FfiReviewOutput) -> Vec<&str> {
    let blob = &out.lines[..out.used as usize];
    blob.split(|byte| *byte == 0)
        .filter(|line| !line.is_empty())
        .map(|line| core::str::from_utf8(line).expect("FFI lines are UTF-8"))
        .collect()
}

fn assert_ffi_matches(out: &FfiReviewOutput, expected: &ReviewView) {
    assert!(
        !out.review.is_null(),
        "successful review open must publish a handle"
    );
    assert_eq!(packed_lines(out), lines(expected));
    let expected_used: usize = expected
        .lines()
        .iter()
        .map(|line| line.as_str().len() + 1)
        .sum();
    assert_eq!(
        out.used as usize, expected_used,
        "used must equal the exact NUL-separated line length"
    );
    assert_eq!(out.count as usize, expected.lines().len());
    assert_eq!(out.flags as u16, expected.flags);
    assert_eq!(
        out.in_out,
        ((u32::from(expected.input_count) << 16) | u32::from(expected.output_count))
    );
    assert_eq!(out.break_mask, expected.break_mask());
}

fn assert_failed_closed(out: &FfiReviewOutput) {
    assert!(
        out.review.is_null(),
        "refused review open must not publish a handle"
    );
    assert_eq!(out.count, 0);
    assert_eq!(out.flags, 0);
    assert_eq!(out.in_out, 0);
    assert_eq!(out.break_mask, 0);
    assert!(out.lines.iter().all(|byte| *byte == 0xA5));
}

#[test]
fn review_needs_key_ffi_classifies_xmr_and_keyless_types() {
    for name in ["xmr-txunsigned", "crypto-monero-tx", "XMR-TXUNSIGNED"] {
        let rc = unsafe {
            type_table_abi::shlosilo_ur_type_review_needs_key_ffi(name.as_ptr(), name.len() as u32)
        };
        assert_ne!(rc, 0, "{name} must require the session view key");
    }
    for name in ["crypto-psbt", "psbt", "eth-sign-request", "unknown-type"] {
        let rc = unsafe {
            type_table_abi::shlosilo_ur_type_review_needs_key_ffi(name.as_ptr(), name.len() as u32)
        };
        assert_eq!(rc, 0, "{name} must remain keyless");
    }
    let rc = unsafe { type_table_abi::shlosilo_ur_type_review_needs_key_ffi(core::ptr::null(), 0) };
    assert_eq!(rc, 0, "NULL/empty means no type recorded yet");
}

#[test]
fn review_session_ws_len_matches_the_selected_chain_workspace() {
    let sign_need = c_abi::shlosilo_sign_ws_len();
    let review_need = c_abi::shlosilo_review_ws_len();
    for name in ["xmr-txunsigned", "crypto-monero-tx"] {
        let need =
            unsafe { c_abi::shlosilo_review_session_ws_len(name.as_ptr(), name.len() as u32) };
        assert_eq!(need, sign_need, "{name} uses the sign workspace");
    }
    for name in ["crypto-psbt", "psbt", "eth-sign-request", "unknown-type"] {
        let need =
            unsafe { c_abi::shlosilo_review_session_ws_len(name.as_ptr(), name.len() as u32) };
        assert_eq!(need, review_need, "{name} uses the review workspace");
    }
    let need = unsafe { c_abi::shlosilo_review_session_ws_len(core::ptr::null(), 0) };
    assert_eq!(need, review_need, "unknown types use the keyless budget");
}

#[test]
fn review_session_ffi_matches_the_rust_xmr_view() {
    let session = lab_session();
    for (name, tag) in [
        ("xmr-txunsigned", UrTypeTag::XmrTxUnsigned),
        ("crypto-monero-tx", UrTypeTag::CryptoMoneroTx),
    ] {
        let mut ws = Workspace::new();
        let expected = review::build_request(
            ReviewKeys::Session(&session),
            tag,
            XMR_LAB_UNSIGNED,
            Network::MoneroStagenet,
            None,
            ws.as_review(),
        )
        .expect("the Rust XMR session review builds");
        let context = ReviewContext::new(name, Network::MoneroStagenet as u8, 0, 1, None);
        let (rc, mut call) = call_review_open_ffi(
            Some(&session),
            XMR_LAB_UNSIGNED,
            context,
            None,
            c_abi::REVIEW_LINES_BUF,
        );
        assert_eq!(rc, 0, "{name} FFI review builds");
        assert_ffi_matches(&call.out, &expected);
        assert_eq!(call.close(), 0, "{name} review handle closes");
    }
}

#[test]
fn review_open_ffi_derives_btc_mfp_and_matches_legacy_change_labels() {
    let session = lab_session();
    let session_mfp =
        master_fingerprint_from_seed(&session.seed().expose()[..]).expect("session MFP derives");
    let mut btc_payload = BTC_SPARROW_P2TR.to_vec();
    let mut patched = 0usize;
    for offset in 0..=btc_payload.len().saturating_sub(SPARROW_MFP.len()) {
        let window = &mut btc_payload[offset..offset + SPARROW_MFP.len()];
        if *window == SPARROW_MFP {
            window.copy_from_slice(&session_mfp);
            patched += 1;
        }
    }
    assert_eq!(
        patched, 5,
        "fixture must contain exactly five Sparrow fingerprint metadata fields"
    );
    let cases = vec![
        (
            "crypto-psbt",
            btc_payload.clone(),
            Network::BitcoinTestnet,
            UrTypeTag::CryptoPsbt,
            Some(session_mfp),
        ),
        (
            "psbt",
            btc_payload,
            Network::BitcoinTestnet,
            UrTypeTag::Psbt,
            Some(session_mfp),
        ),
        (
            "eth-sign-request",
            eth_transaction_payload(),
            Network::EthereumMainnet,
            UrTypeTag::EthSignRequest,
            None,
        ),
        (
            "eth-sign-request",
            eth_typed_data_payload(),
            Network::EthereumMainnet,
            UrTypeTag::EthSignRequest,
            None,
        ),
    ];
    for (name, payload, network, tag, mfp) in cases {
        let mut ws = Workspace::new();
        let expected = review::build_request(
            ReviewKeys::Session(&session),
            tag,
            &payload,
            network,
            mfp,
            ws.as_review(),
        )
        .expect("the Rust session review builds");
        if mfp.is_some() {
            assert!(
                lines(&expected)
                    .iter()
                    .any(|line| line.starts_with("CHANGE ")),
                "the session fingerprint must label the BTC change output"
            );
        }
        let context = ReviewContext::new(name, network as u8, 255, 1, None);
        let (rc, mut call) = call_review_open_ffi(
            Some(&session),
            &payload,
            context,
            None,
            c_abi::REVIEW_LINES_BUF,
        );
        assert_eq!(rc, 0, "{name} FFI review builds");
        assert_ffi_matches(&call.out, &expected);
        assert_eq!(call.close(), 0, "{name} review handle closes");
    }
}

#[test]
fn review_session_ffi_rejects_the_wrong_session_seed() {
    let wrong_session =
        KeySession::from_entropy(&[0x23; 32], b"").expect("a different valid session");
    let context = ReviewContext::new("xmr-txunsigned", Network::MoneroStagenet as u8, 0, 1, None);
    let (rc, call) = call_review_open_ffi(
        Some(&wrong_session),
        XMR_LAB_UNSIGNED,
        context,
        None,
        c_abi::REVIEW_LINES_BUF,
    );
    assert_eq!(rc, ShlosiloErrorCode::SeedMismatch as i32);
    assert_eq!(call.out.used, 0);
    assert_failed_closed(&call.out);
}

#[test]
fn review_session_ffi_probes_before_validating_the_session() {
    let name = "crypto-psbt";
    let context = ReviewContext::new(name, Network::BitcoinTestnet as u8, 255, 1, None);
    // The handle-backed surface exposes capacity as a pure type query. It must
    // answer before any session/payload validation; review_open itself then
    // rejects the null session without touching the other outputs.
    let need = unsafe { shlosilo_review_handle_ws_len(context.type_name().as_ptr()) };
    assert!(need > 0, "known type must have a review-handle workspace");

    let (rc, probe) =
        call_review_open_ffi(None, &[0xFF; 3], context, None, c_abi::REVIEW_LINES_BUF);
    assert_eq!(rc, ERR_NULL_POINTER);
    assert_eq!(probe.out.used, 0);
    assert_failed_closed(&probe.out);

    let context = ReviewContext::new(name, Network::BitcoinTestnet as u8, 255, 1, None);
    let (rc, out) = call_review_open_ffi(
        None,
        BTC_SPARROW_P2TR,
        context,
        None,
        c_abi::REVIEW_LINES_BUF,
    );
    assert_eq!(rc, ERR_NULL_POINTER);
    assert_eq!(out.out.used, 0);
    assert_failed_closed(&out.out);
}

#[test]
fn review_session_ffi_rejects_a_short_workspace_before_execution() {
    let session = lab_session();
    for (name, payload, network, tail_view) in [
        (
            "crypto-psbt",
            BTC_SPARROW_P2TR,
            Network::BitcoinTestnet,
            255,
        ),
        (
            "xmr-txunsigned",
            XMR_LAB_UNSIGNED,
            Network::MoneroStagenet,
            0,
        ),
    ] {
        let context = ReviewContext::new(name, network as u8, tail_view, 1, None);
        let need = unsafe { shlosilo_review_handle_ws_len(context.type_name().as_ptr()) };
        assert!(need > 0, "{name} must have a review-handle workspace");
        let (rc, call) = call_review_open_ffi(
            Some(&session),
            payload,
            context,
            Some(need - 1),
            c_abi::REVIEW_LINES_BUF,
        );
        assert_eq!(rc, ERR_BUFFER_TOO_SMALL, "{name} must fail closed");
        assert_eq!(
            call.out.used, need,
            "the refusal reports the required length"
        );
        assert_failed_closed(&call.out);
    }
}

// ── Legacy-only review semantics deferred to Task 2.3d ───────────────────────
//
// Preservation-only regression: the legacy API still accepts an explicit MFP
// and publishes a digest out-param. Handle-backed review now derives MFP from
// the session; this module keeps the legacy surface and digest contract pinned
// until Task 2.3d removes it.
mod legacy_task_2_3d {
    use super::*;
    use shlosilo::business::review_binding::ReviewedDigest;

    #[derive(Debug)]
    struct FfiReviewOutput {
        lines: Vec<u8>,
        used: u32,
        count: u32,
        flags: u32,
        in_out: u32,
        break_mask: u64,
        digest: [u8; 32],
    }

    #[allow(clippy::too_many_arguments)]
    fn call_review_session_ffi(
        session: *const KeySession,
        type_name: &str,
        payload: &[u8],
        network: Network,
        master_fingerprint: Option<[u8; 4]>,
        ws: *mut u8,
        ws_len: u32,
        out_lines_len: usize,
    ) -> (i32, FfiReviewOutput) {
        use core::ffi::c_uint;
        use std::ffi::CString;

        let type_name = CString::new(type_name).expect("type name has no NUL");
        let mut lines = vec![0xA5; out_lines_len];
        let mut used = 0xDEAD_BEEF;
        let mut count = 0xDEAD_BEEF;
        let mut flags = 0xDEAD_BEEF;
        let mut in_out = 0xDEAD_BEEF;
        let mut break_mask = 0xDEAD_BEEF_DEAD_BEEF;
        let mut digest = [0xA5; 32];
        let mfp_storage = master_fingerprint;
        let mfp_ptr = mfp_storage
            .as_ref()
            .map_or(core::ptr::null(), |fp| fp.as_ptr());
        let rc = unsafe {
            c_abi::shlosilo_review_session_ffi(
                session,
                type_name.as_ptr(),
                payload.as_ptr(),
                payload.len() as c_uint,
                network as u32,
                mfp_ptr,
                ws,
                ws_len,
                lines.as_mut_ptr(),
                lines.len() as c_uint,
                &mut used,
                &mut count,
                &mut flags,
                &mut in_out,
                &mut break_mask,
                digest.as_mut_ptr(),
            )
        };
        (
            rc,
            FfiReviewOutput {
                lines,
                used,
                count,
                flags,
                in_out,
                break_mask,
                digest,
            },
        )
    }

    fn packed_lines(out: &FfiReviewOutput) -> Vec<&str> {
        let blob = &out.lines[..out.used as usize];
        blob.split(|byte| *byte == 0)
            .filter(|line| !line.is_empty())
            .map(|line| core::str::from_utf8(line).expect("FFI lines are UTF-8"))
            .collect()
    }

    fn assert_ffi_matches(out: &FfiReviewOutput, expected: &ReviewView, payload: &[u8]) {
        assert_eq!(packed_lines(out), lines(expected));
        let expected_used: usize = expected
            .lines()
            .iter()
            .map(|line| line.as_str().len() + 1)
            .sum();
        assert_eq!(
            out.used as usize, expected_used,
            "used must equal the exact NUL-separated line length"
        );
        assert_eq!(out.count as usize, expected.lines().len());
        assert_eq!(out.flags as u16, expected.flags);
        assert_eq!(
            out.in_out,
            ((u32::from(expected.input_count) << 16) | u32::from(expected.output_count))
        );
        assert_eq!(out.break_mask, expected.break_mask());
        assert_eq!(out.digest, ReviewedDigest::of(payload).unwrap().to_bytes());
    }

    #[test]
    fn legacy_review_session_ffi_preserves_mfp_change_label_and_digest_task_2_3d() {
        let session = lab_session();
        let cases = vec![
            (
                "crypto-psbt",
                BTC_SPARROW_P2TR.to_vec(),
                Network::BitcoinTestnet,
                Some(SPARROW_MFP),
                UrTypeTag::CryptoPsbt,
            ),
            (
                "eth-sign-request",
                eth_transaction_payload(),
                Network::EthereumMainnet,
                None,
                UrTypeTag::EthSignRequest,
            ),
            (
                "eth-sign-request",
                eth_typed_data_payload(),
                Network::EthereumMainnet,
                None,
                UrTypeTag::EthSignRequest,
            ),
        ];
        for (name, payload, network, mfp, tag) in cases {
            let mut ws = Workspace::new();
            let expected = review::build_request(
                ReviewKeys::Session(&session),
                tag,
                &payload,
                network,
                mfp,
                ws.as_review(),
            )
            .expect("the Rust keyless-chain session review builds");
            if mfp.is_some() {
                assert!(
                    lines(&expected)
                        .iter()
                        .any(|line| line.starts_with("CHANGE ")),
                    "the legacy fixture fingerprint must label the change output"
                );
            }
            let need =
                unsafe { c_abi::shlosilo_review_session_ws_len(name.as_ptr(), name.len() as u32) };
            assert_eq!(need, c_abi::shlosilo_review_ws_len());
            let mut ffi_ws = vec![0u8; need as usize];
            let (rc, out) = call_review_session_ffi(
                &session,
                name,
                &payload,
                network,
                mfp,
                ffi_ws.as_mut_ptr(),
                need,
                c_abi::REVIEW_LINES_BUF,
            );
            assert_eq!(rc, 0, "{name} FFI review builds");
            assert_ffi_matches(&out, &expected, &payload);
        }
    }
}
