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
use shlosilo::business::sign::SignWsLayout;
use shlosilo::chain::btc::psbt::KvRec;
use shlosilo::curve_primitive::ed25519::scalar_to_bytes;
use shlosilo::derivation::monero_reduce_scalar::{derive, MoneroPath};
use shlosilo::encoding::cbor;
use shlosilo::error::ShlosiloErrorKind;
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
