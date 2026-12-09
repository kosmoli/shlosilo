//! Generic forms review API: key-source dispatch and line parity.
//!
//! Shared fixture constants live in `tests/common`; this target consumes them
//! directly instead of duplicating golden UR/address values.

#![cfg(all(
    feature = "alloc-fallback",
    feature = "chain-btc",
    feature = "chain-eth",
    feature = "chain-xmr"
))]

mod common;

use common::{ETH_SIGN_REQUEST_URI, SPARROW_MFP, USDC};
use shlosilo::business::review::{self, ReviewKeys, ReviewView, ReviewWorkspace};
use shlosilo::business::review_binding::ReviewedDigest;
use shlosilo::business::sign::SignWsLayout;
use shlosilo::chain::btc::psbt::KvRec;
use shlosilo::curve_primitive::ed25519::scalar_to_bytes;
use shlosilo::derivation::monero_reduce_scalar::{derive, MoneroPath};
use shlosilo::encoding::cbor;
use shlosilo::error::{ShlosiloErrorCode, ShlosiloErrorKind};
use shlosilo::ffi::error_code::{ERR_BUFFER_TOO_SMALL, ERR_NULL_POINTER};
use shlosilo::ffi::{c_abi, type_table_abi};
use shlosilo::network::Network;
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

fn assert_failed_closed(out: &FfiReviewOutput) {
    assert_eq!(out.count, 0);
    assert_eq!(out.flags, 0);
    assert_eq!(out.in_out, 0);
    assert_eq!(out.break_mask, 0);
    assert!(out.lines.iter().all(|byte| *byte == 0xA5));
    assert!(out.digest.iter().all(|byte| *byte == 0xA5));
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
        let need =
            unsafe { c_abi::shlosilo_review_session_ws_len(name.as_ptr(), name.len() as u32) };
        let mut ffi_ws = vec![0u8; need as usize];
        let (rc, out) = call_review_session_ffi(
            &session,
            name,
            XMR_LAB_UNSIGNED,
            Network::MoneroStagenet,
            None,
            ffi_ws.as_mut_ptr(),
            need,
            c_abi::REVIEW_LINES_BUF,
        );
        assert_eq!(rc, 0, "{name} FFI review builds");
        assert_ffi_matches(&out, &expected, XMR_LAB_UNSIGNED);
    }
}

#[test]
fn review_session_ffi_matches_the_rust_btc_and_eth_views() {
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

#[test]
fn review_session_ffi_rejects_the_wrong_session_seed() {
    let wrong_session =
        KeySession::from_entropy(&[0x23; 32], b"").expect("a different valid session");
    let name = "xmr-txunsigned";
    let need = unsafe { c_abi::shlosilo_review_session_ws_len(name.as_ptr(), name.len() as u32) };
    let mut ws = vec![0u8; need as usize];
    let (rc, out) = call_review_session_ffi(
        &wrong_session,
        name,
        XMR_LAB_UNSIGNED,
        Network::MoneroStagenet,
        None,
        ws.as_mut_ptr(),
        need,
        c_abi::REVIEW_LINES_BUF,
    );
    assert_eq!(rc, ShlosiloErrorCode::SeedMismatch as i32);
    assert_eq!(out.used, 0);
    assert_failed_closed(&out);
}

#[test]
fn review_session_ffi_probes_before_validating_the_session() {
    let name = "crypto-psbt";
    let need = unsafe { c_abi::shlosilo_review_session_ws_len(name.as_ptr(), name.len() as u32) };
    let mut ws = vec![0u8; need as usize];

    // Invalid payload + null session: the pure workspace probe must still answer
    // with the requirement and leave every other output untouched.
    let (rc, probe) = call_review_session_ffi(
        core::ptr::null(),
        name,
        &[0xFF; 3],
        Network::BitcoinTestnet,
        None,
        core::ptr::null_mut(),
        0,
        c_abi::REVIEW_LINES_BUF,
    );
    assert_eq!(rc, 0);
    assert_eq!(probe.used, need);
    assert_eq!(probe.count, 0);
    assert_eq!(probe.flags, 0);
    assert_eq!(probe.in_out, 0);
    assert_eq!(probe.break_mask, 0);
    assert!(probe.lines.iter().all(|byte| *byte == 0xA5));
    assert!(probe.digest.iter().all(|byte| *byte == 0xA5));

    let (rc, out) = call_review_session_ffi(
        core::ptr::null(),
        name,
        BTC_SPARROW_P2TR,
        Network::BitcoinTestnet,
        Some(SPARROW_MFP),
        ws.as_mut_ptr(),
        need,
        c_abi::REVIEW_LINES_BUF,
    );
    assert_eq!(rc, ERR_NULL_POINTER);
    assert_eq!(out.used, 0);
    assert_failed_closed(&out);
}

#[test]
fn review_session_ffi_rejects_a_short_workspace_before_execution() {
    let session = lab_session();
    for (name, payload, network) in [
        ("crypto-psbt", BTC_SPARROW_P2TR, Network::BitcoinTestnet),
        ("xmr-txunsigned", XMR_LAB_UNSIGNED, Network::MoneroStagenet),
    ] {
        let need =
            unsafe { c_abi::shlosilo_review_session_ws_len(name.as_ptr(), name.len() as u32) };
        let mut ws = vec![0u8; need as usize];
        let (rc, out) = call_review_session_ffi(
            &session,
            name,
            payload,
            network,
            None,
            ws.as_mut_ptr(),
            need - 1,
            c_abi::REVIEW_LINES_BUF,
        );
        assert_eq!(rc, ERR_BUFFER_TOO_SMALL, "{name} must fail closed");
        assert_eq!(out.used, need, "the refusal reports the required length");
        assert_failed_closed(&out);
    }
}
