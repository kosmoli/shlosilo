#![cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
#![allow(dead_code)]

//! EVM chain-ID identity acceptance/rejection through the public review and
//! capability signing faces.

#[path = "common/capability_sign.rs"]
mod capability_sign;
#[path = "common/eth_lab.rs"]
mod eth_lab;

use shlosilo::business::review::{self, ReviewStyle, ReviewView};
use shlosilo::business::sign::{carve_sign_ws, sign_prepared, SignInput, SignWsLayout};
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::rng::request::PreparedAttempt;
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::ur::ur_encode::UrTypeTag;

const SEED: [u8; 64] = [0x5a; 64];

fn options() -> capability_sign::SignOptions<'static> {
    capability_sign::SignOptions::for_tag(UrTypeTag::EthSignRequest)
}

fn review(payload: &[u8]) -> Result<ReviewView, ShlosiloError> {
    let mut ws = eth_lab::review_ws();
    review::build_eth_with_style(payload, &mut ws, ReviewStyle::Legacy)
}

fn prepare(payload: &[u8]) -> Result<PreparedAttempt<'_>, ShlosiloError> {
    prepare_with_options(payload, options())
}

fn prepare_with_options<'a>(
    payload: &'a [u8],
    options: capability_sign::SignOptions<'a>,
) -> Result<PreparedAttempt<'a>, ShlosiloError> {
    capability_sign::review_and_prepare(
        SignInput::Seed { seed: &SEED },
        UrTypeTag::EthSignRequest,
        payload,
        &[],
        options,
    )
}

fn sign_attempt(attempt: PreparedAttempt<'_>) -> usize {
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("sign workspace");
    let mut out = [0xa5; SIGN_OUTPUT_BUF_MAX_LEN];
    let written = sign_prepared(attempt, &[], Some(&mut ws), None, &mut out)
        .expect("a reviewed nonzero EVM chain must sign");
    assert!(written > 0, "signature output must be nonempty");
    assert!(
        out[..written].iter().any(|byte| *byte != 0xa5),
        "signature output must replace the sentinel"
    );
    written
}

fn assert_review_refused(payload: &[u8]) {
    let error = review(payload)
        .err()
        .expect("review must refuse the invalid chain");
    assert_eq!(error.kind, ShlosiloErrorKind::NetworkUnrecognized);
}

fn assert_prepare_refused(payload: &[u8]) {
    let error =
        prepare(payload).expect_err("capability classification must refuse the invalid chain");
    assert_eq!(error.kind, ShlosiloErrorKind::NetworkUnrecognized);
}

fn assert_sign_refused(payload: &[u8]) {
    let mut out = [0xa5; SIGN_OUTPUT_BUF_MAX_LEN];
    let error = capability_sign::sign_with_options(
        SignInput::Seed { seed: &SEED },
        UrTypeTag::EthSignRequest,
        payload,
        &[],
        options(),
        &mut out,
    )
    .expect_err("capability signing must refuse the invalid chain");
    assert_eq!(error.kind, ShlosiloErrorKind::NetworkUnrecognized);
    assert!(out.iter().all(|byte| *byte == 0xa5));
}

fn fee_market(chain_id: u64) -> Vec<u8> {
    eth_lab::fee_market_request(chain_id, Some([0x11; 20]), 1, 21_000, 100, 1, &[])
}

#[test]
fn unknown_nonzero_evm_chains_review_prepare_and_sign() {
    for (chain_id, expected) in [
        (137, "CHAIN 137 polygon mainnet"),
        (8_453, "CHAIN 8453 base"),
        (42_161, "CHAIN 42161 arbitrum one"),
        (999_999, "CHAIN 999999"),
    ] {
        let payload = fee_market(chain_id);
        let view = review(&payload)
            .unwrap_or_else(|error| panic!("chain {chain_id} review failed: {error:?}"));
        assert!(
            view.lines().iter().any(|line| line.as_str() == expected),
            "chain {chain_id} review must contain {expected:?}: {:?}",
            view.lines()
                .iter()
                .map(|line| line.as_str())
                .collect::<Vec<_>>()
        );
        let attempt = prepare(&payload)
            .unwrap_or_else(|error| panic!("chain {chain_id} classification failed: {error:?}"));
        assert_eq!(attempt_evm_chain_id(&attempt), chain_id);
        sign_attempt(attempt);
    }
}

#[test]
fn unknown_nonzero_typed_data_domain_reviews_and_signs() {
    let doc = eth_lab::typed_data_physical_boundary_doc(1, 999_999);
    let payload = eth_lab::typed_data_request(&doc);
    let view = review(&payload).expect("unknown typed-data chain review");
    assert!(view
        .lines()
        .iter()
        .any(|line| line.as_str() == "CHAIN 999999"));
    let attempt = prepare(&payload).expect("unknown typed-data chain classification");
    assert_eq!(attempt_evm_chain_id(&attempt), 999_999);
    sign_attempt(attempt);
}

#[test]
fn zero_eip1559_chain_is_refused_by_review_and_capability() {
    let payload = fee_market(0);
    assert_review_refused(&payload);
    assert_prepare_refused(&payload);
    assert_sign_refused(&payload);
}

#[test]
fn zero_typed_data_domain_chain_is_refused_by_review_and_capability() {
    let doc = eth_lab::typed_data_physical_boundary_doc(1, 0);
    let payload = eth_lab::typed_data_request(&doc);
    assert_review_refused(&payload);
    assert_prepare_refused(&payload);
    assert_sign_refused(&payload);
}

#[test]
fn zero_personal_envelope_chain_is_refused_by_review_and_capability() {
    let payload = eth_lab::request_map(b"personal message", 3, Some(0));
    assert_review_refused(&payload);
    assert_prepare_refused(&payload);
    assert_sign_refused(&payload);
}

#[test]
fn eip1559_envelope_mismatch_is_network_unrecognized() {
    let payload = fee_market(137);
    let req = shlosilo::ur::codec::eth_sign_request::parse_eth_sign_request(&payload)
        .expect("valid source request");
    let mismatched = eth_lab::request_map(req.sign_data, 4, Some(138));
    assert_review_refused(&mismatched);
    assert_prepare_refused(&mismatched);
    assert_sign_refused(&mismatched);
}

#[test]
fn typed_data_envelope_mismatch_is_network_unrecognized() {
    let doc = eth_lab::typed_data_physical_boundary_doc(1, 137);
    let payload = eth_lab::typed_data_request_with_chain(&doc, Some(138));
    assert_review_refused(&payload);
    assert_prepare_refused(&payload);
    assert_sign_refused(&payload);
}

#[test]
fn unknown_chain_envelope_mismatch_is_network_unrecognized() {
    let doc = eth_lab::typed_data_physical_boundary_doc(1, 999_999);
    let payload = eth_lab::typed_data_request_with_chain(&doc, Some(999_998));
    assert_review_refused(&payload);
    assert_prepare_refused(&payload);
    assert_sign_refused(&payload);
}

#[test]
fn known_chain_ids_keep_their_network_mapping() {
    for (chain_id, network) in [
        (1, Network::EthereumMainnet),
        (11_155_111, Network::EthereumSepolia),
        (5, Network::EthereumGoerli),
    ] {
        let payload = fee_market(chain_id);
        review(&payload).expect("known chain review");
        let attempt = prepare(&payload).expect("known chain classification");
        assert_eq!(attempt_identity_network(&attempt), network as u8);
        assert_eq!(attempt_evm_chain_id(&attempt), chain_id);
    }
}

fn attempt_identity_network(attempt: &PreparedAttempt<'_>) -> u8 {
    match attempt {
        PreparedAttempt::Deterministic(reviewed) => reviewed.identity().network_id,
        PreparedAttempt::Randomized { reviewed, .. } => reviewed.identity().network_id,
    }
}

fn attempt_evm_chain_id(attempt: &PreparedAttempt<'_>) -> u64 {
    match attempt {
        PreparedAttempt::Deterministic(reviewed) => reviewed.identity().evm_chain_id,
        PreparedAttempt::Randomized { reviewed, .. } => reviewed.identity().evm_chain_id,
    }
}

#[test]
fn chainless_personal_and_typed_data_keep_the_eth_fallback() {
    let mut sepolia = options();
    sepolia.network = Network::EthereumSepolia;

    let personal = eth_lab::request_map(b"personal message", 3, None);
    review(&personal).expect("chainless personal review");
    let personal_attempt =
        prepare_with_options(&personal, sepolia).expect("chainless personal classification");
    assert_eq!(
        attempt_identity_network(&personal_attempt),
        Network::EthereumSepolia as u8
    );
    assert_eq!(attempt_evm_chain_id(&personal_attempt), 0);

    let doc = eth_lab::typed_data_no_chain_or_contract_doc(1, 1);
    let typed = eth_lab::typed_data_request(&doc);
    review(&typed).expect("chainless typed-data review");
    let typed_attempt =
        prepare_with_options(&typed, sepolia).expect("chainless typed-data classification");
    assert_eq!(
        attempt_identity_network(&typed_attempt),
        Network::EthereumSepolia as u8
    );
    assert_eq!(attempt_evm_chain_id(&typed_attempt), 0);
}

#[test]
fn zero_typed_data_envelope_precedes_malformed_json() {
    let payload = eth_lab::typed_data_request_with_chain("{", Some(0));
    assert_review_refused(&payload);
    assert_prepare_refused(&payload);
    assert_sign_refused(&payload);
}

#[test]
fn chainless_typed_data_nonzero_envelope_keeps_fallback_and_chainless_identity() {
    let doc = eth_lab::typed_data_no_chain_or_contract_doc(1, 1);
    let payload = eth_lab::typed_data_request_with_chain(&doc, Some(137));
    review(&payload).expect("chainless typed-data review with nonzero envelope");

    let mut sepolia = options();
    sepolia.network = Network::EthereumSepolia;
    let attempt =
        prepare_with_options(&payload, sepolia).expect("chainless typed-data classification");
    assert_eq!(
        attempt_identity_network(&attempt),
        Network::EthereumSepolia as u8
    );
    assert_eq!(attempt_evm_chain_id(&attempt), 0);
    sign_attempt(attempt);
}

#[test]
fn nonzero_personal_envelope_remains_chainless() {
    let payload = eth_lab::request_map(b"personal message", 3, Some(137));
    review(&payload).expect("nonzero personal envelope review");
    let attempt = prepare(&payload).expect("nonzero personal envelope classification");
    assert_eq!(
        attempt_identity_network(&attempt),
        Network::EthereumMainnet as u8
    );
    assert_eq!(attempt_evm_chain_id(&attempt), 0);
    sign_attempt(attempt);
}
