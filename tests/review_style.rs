//! Review-style API parity: the legacy wrappers and explicit Legacy output agree.

#![cfg(feature = "chain-btc")]

mod common;

use common::SPARROW_MFP;
use shlosilo::business::review::{self, ReviewKeys, ReviewStyle, ReviewWorkspace};
use shlosilo::business::sign::SignWsLayout;
use shlosilo::chain::btc::psbt::KvRec;
use shlosilo::network::Network;
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_encode::UrTypeTag;

const SPARROW_PSBT: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
const ARENA: usize = 16 * 1024;
const RECS: usize = 128;

fn typed_data_ws() -> Vec<u8> {
    vec![0u8; shlosilo::ffi::c_abi::review_ws_len()]
}

fn lines(view: &review::ReviewView) -> Vec<&str> {
    view.lines().iter().map(|line| line.as_str()).collect()
}

#[test]
fn legacy_build_with_style_matches_the_wrapper() {
    let mut expected_arena = [0u8; ARENA];
    let mut expected_recs = [KvRec::EMPTY; RECS];
    let expected = review::build(
        UrTypeTag::CryptoPsbt,
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut expected_arena,
        &mut expected_recs,
        &mut typed_data_ws(),
    )
    .expect("the legacy BTC review builds");

    let mut actual_arena = [0u8; ARENA];
    let mut actual_recs = [KvRec::EMPTY; RECS];
    let actual = review::build_with_style(
        UrTypeTag::CryptoPsbt,
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        ReviewStyle::Legacy,
        Some(&SPARROW_MFP),
        &mut actual_arena,
        &mut actual_recs,
        &mut typed_data_ws(),
    )
    .expect("the explicit Legacy BTC review builds");

    assert_eq!(lines(&actual), lines(&expected));
    assert_eq!(actual.break_mask(), expected.break_mask());
}

#[test]
fn legacy_build_request_with_style_matches_the_wrapper() {
    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("the existing lab session");
    let mut expected_arena = [0u8; ARENA];
    let mut expected_recs = [KvRec::EMPTY; RECS];
    let mut expected_typed_data = typed_data_ws();
    let mut expected_sign_ws = vec![0u8; SignWsLayout::compute().total];
    let expected = review::build_request(
        ReviewKeys::Session(&session),
        UrTypeTag::CryptoPsbt,
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        Some(SPARROW_MFP),
        ReviewWorkspace {
            arena: &mut expected_arena,
            recs: &mut expected_recs,
            typed_data: &mut expected_typed_data,
            sign_ws: &mut expected_sign_ws,
        },
    )
    .expect("the legacy key-dispatching BTC review builds");

    let mut actual_arena = [0u8; ARENA];
    let mut actual_recs = [KvRec::EMPTY; RECS];
    let mut actual_typed_data = typed_data_ws();
    let mut actual_sign_ws = vec![0u8; SignWsLayout::compute().total];
    let actual = review::build_request_with_style(
        ReviewKeys::Session(&session),
        UrTypeTag::CryptoPsbt,
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        ReviewStyle::Legacy,
        Some(SPARROW_MFP),
        ReviewWorkspace {
            arena: &mut actual_arena,
            recs: &mut actual_recs,
            typed_data: &mut actual_typed_data,
            sign_ws: &mut actual_sign_ws,
        },
    )
    .expect("the explicit Legacy key-dispatching BTC review builds");

    assert_eq!(lines(&actual), lines(&expected));
    assert_eq!(actual.break_mask(), expected.break_mask());
}
