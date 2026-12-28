//! BTC fail-closed review boundaries for real Sparrow PSBT fixtures.
//!
//! Invalid variants are derived in memory from the checked-in fixtures. Each
//! variant is re-parsed and inspected through the production PSBT accessors
//! before the review, classification, and preflight assertions run.

#![cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]

use shlosilo::business::review::{self, ReviewKeys, ReviewStyle, ReviewView, ReviewWorkspace};
use shlosilo::business::sign::{preflight, review_and_classify, SignInput, SigningRequestContext};
use shlosilo::canonical::TailView;
use shlosilo::chain::btc::psbt::{self, KvRec, Psbt};
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::rng::identity::{registry, RequestIdentity, ReviewDigest, SessionIdentity};
use shlosilo::rng::request::{EntropyRequirement, ReviewedRequest};
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::types::wire_bytes::wire_slice;
use shlosilo::ur::ur_encode::UrTypeTag;

const SPARROW_SIGNET: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
const SPARROW_SIGNET_P2TR: &[u8] = include_bytes!("fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");
const SPARROW_SEED: [u8; 64] = [
    0xd2, 0x5e, 0x11, 0x3e, 0x8f, 0x7b, 0xe9, 0x93, 0x6d, 0x67, 0xde, 0x81, 0xeb, 0x4d, 0x4b, 0xb9,
    0x47, 0x88, 0xb4, 0x8b, 0x39, 0xf8, 0x15, 0xf4, 0x8f, 0x79, 0xdc, 0x02, 0x9f, 0xed, 0xdc, 0x91,
    0x8d, 0x07, 0xf5, 0xac, 0x8f, 0xfb, 0xfb, 0x86, 0x51, 0x4c, 0x4a, 0x08, 0x24, 0xad, 0x18, 0x7c,
    0x5f, 0x6f, 0xc8, 0xb7, 0xc4, 0x3b, 0x29, 0x35, 0x63, 0x80, 0xaa, 0xea, 0xbc, 0x02, 0x67, 0xdc,
];
const ARENA: usize = 64 * 1024;
const RECS: usize = 256;
const SESSION: SessionIdentity = SessionIdentity([0x31; 32]);
const ZERO_SEED: [u8; 64] = [0; 64];

#[derive(Clone, Copy, Debug)]
enum InvalidCase {
    EmptyVin,
    EmptyVout,
    DuplicateOutpoint,
    OpReturn,
    UnknownScript,
    TooManyOutputs,
    TaprootSighash(u8),
    EcdsaSighash(u8),
}

const INVALID_CASES: &[InvalidCase] = &[
    InvalidCase::EmptyVin,
    InvalidCase::EmptyVout,
    InvalidCase::DuplicateOutpoint,
    InvalidCase::OpReturn,
    InvalidCase::UnknownScript,
    InvalidCase::TooManyOutputs,
    InvalidCase::TaprootSighash(0x02),
    InvalidCase::TaprootSighash(0x03),
    InvalidCase::TaprootSighash(0x81),
    InvalidCase::TaprootSighash(0x82),
    InvalidCase::TaprootSighash(0x83),
    InvalidCase::EcdsaSighash(0x02),
];

impl InvalidCase {
    fn fixture(self) -> &'static [u8] {
        match self {
            Self::TaprootSighash(_) => SPARROW_SIGNET_P2TR,
            _ => SPARROW_SIGNET,
        }
    }

    fn expected(self) -> ShlosiloErrorKind {
        match self {
            Self::TooManyOutputs => ShlosiloErrorKind::BufferTooSmall,
            _ => ShlosiloErrorKind::EncodingInvalidFormat,
        }
    }

    fn taproot(self) -> bool {
        matches!(self, Self::TaprootSighash(_))
    }
}

fn owned_map(map: psbt::KvMap<'_>) -> Vec<psbt::KeyValue<'static>> {
    map.iter()
        .map(|kv| psbt::KeyValue {
            key: kv.key.to_vec().into(),
            value: kv.value.to_vec().into(),
        })
        .collect()
}

fn serialize_maps(
    unsigned_tx: shlosilo::chain::btc::p2wpkh::Transaction<'_>,
    inputs: &[Vec<psbt::KeyValue<'_>>],
    outputs: &[Vec<psbt::KeyValue<'_>>],
) -> Vec<u8> {
    let expanded = psbt::psbt_from_maps_leaky(unsigned_tx, inputs, outputs);
    psbt::serialize_psbt(&expanded).expect("derived invalid PSBT serializes")
}

fn rewrite_psbt(
    bytes: &[u8],
    mutate: impl FnOnce(&mut Psbt<'_>) -> Result<(), ShlosiloError>,
) -> Vec<u8> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut parsed =
        psbt::parse_psbt_any(bytes, Some(&mut arena), Some(&mut recs)).expect("fixture parses");
    mutate(&mut parsed).expect("fixture mutation applies");
    psbt::serialize_psbt(&parsed).expect("mutated fixture serializes")
}

fn invalid_psbt(case: InvalidCase) -> Vec<u8> {
    match case {
        InvalidCase::EmptyVin => {
            let mut arena = [0u8; ARENA];
            let mut recs = [KvRec::EMPTY; RECS];
            let parsed = psbt::parse_psbt_any(case.fixture(), Some(&mut arena), Some(&mut recs))
                .expect("fixture parses");
            let mut tx = parsed.unsigned_tx.clone();
            let inputs = Vec::new();
            let outputs = (0..tx.outputs.len())
                .map(|i| owned_map(parsed.output_map(i)))
                .collect::<Vec<_>>();
            tx.inputs.clear();
            serialize_maps(tx, &inputs, &outputs)
        }
        InvalidCase::EmptyVout => {
            let mut arena = [0u8; ARENA];
            let mut recs = [KvRec::EMPTY; RECS];
            let parsed = psbt::parse_psbt_any(case.fixture(), Some(&mut arena), Some(&mut recs))
                .expect("fixture parses");
            let mut tx = parsed.unsigned_tx.clone();
            let inputs = (0..tx.inputs.len())
                .map(|i| owned_map(parsed.input_map(i)))
                .collect::<Vec<_>>();
            let outputs = Vec::new();
            tx.outputs.clear();
            serialize_maps(tx, &inputs, &outputs)
        }
        InvalidCase::DuplicateOutpoint => {
            let mut arena = [0u8; ARENA];
            let mut recs = [KvRec::EMPTY; RECS];
            let parsed = psbt::parse_psbt_any(case.fixture(), Some(&mut arena), Some(&mut recs))
                .expect("fixture parses");
            let mut tx = parsed.unsigned_tx.clone();
            let mut inputs = (0..tx.inputs.len())
                .map(|i| owned_map(parsed.input_map(i)))
                .collect::<Vec<_>>();
            let outputs = (0..tx.outputs.len())
                .map(|i| owned_map(parsed.output_map(i)))
                .collect::<Vec<_>>();
            tx.inputs
                .push(tx.inputs[0].clone())
                .expect("input capacity");
            inputs.push(inputs[0].clone());
            serialize_maps(tx, &inputs, &outputs)
        }
        InvalidCase::OpReturn => rewrite_psbt(case.fixture(), |parsed| {
            parsed.unsigned_tx.outputs[0].script_pubkey = vec![0x6a, 0x01, 0x00].into();
            Ok(())
        }),
        InvalidCase::UnknownScript => rewrite_psbt(case.fixture(), |parsed| {
            parsed.unsigned_tx.outputs[0].script_pubkey = vec![0x51, 0x51].into();
            Ok(())
        }),
        InvalidCase::TooManyOutputs => {
            let mut arena = [0u8; ARENA];
            let mut recs = [KvRec::EMPTY; RECS];
            let parsed = psbt::parse_psbt_any(case.fixture(), Some(&mut arena), Some(&mut recs))
                .expect("fixture parses");
            let mut tx = parsed.unsigned_tx.clone();
            let inputs = (0..tx.inputs.len())
                .map(|i| owned_map(parsed.input_map(i)))
                .collect::<Vec<_>>();
            let mut outputs = (0..tx.outputs.len())
                .map(|i| owned_map(parsed.output_map(i)))
                .collect::<Vec<_>>();
            while tx.outputs.len() <= review::REVIEW_OUTPUTS_MAX {
                tx.outputs
                    .push(tx.outputs[0].clone())
                    .expect("output capacity");
                outputs.push(outputs[0].clone());
            }
            serialize_maps(tx, &inputs, &outputs)
        }
        InvalidCase::TaprootSighash(value) | InvalidCase::EcdsaSighash(value) => {
            rewrite_psbt(case.fixture(), |parsed| {
                parsed.set_input_kv(0, &[0x03], &(value as u32).to_le_bytes())
            })
        }
    }
}

fn assert_observed(case: InvalidCase, bytes: &[u8]) {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let parsed =
        psbt::parse_psbt_any(bytes, Some(&mut arena), Some(&mut recs)).expect("variant parses");
    match case {
        InvalidCase::EmptyVin => assert!(parsed.unsigned_tx.inputs.is_empty()),
        InvalidCase::EmptyVout => assert!(parsed.unsigned_tx.outputs.is_empty()),
        InvalidCase::DuplicateOutpoint => {
            assert_eq!(parsed.unsigned_tx.inputs.len(), 2);
            assert_eq!(
                parsed.unsigned_tx.inputs[0].prev_out,
                parsed.unsigned_tx.inputs[1].prev_out
            );
        }
        InvalidCase::OpReturn => assert_eq!(
            wire_slice(&parsed.unsigned_tx.outputs[0].script_pubkey),
            &[0x6a, 0x01, 0x00]
        ),
        InvalidCase::UnknownScript => assert_eq!(
            wire_slice(&parsed.unsigned_tx.outputs[0].script_pubkey),
            &[0x51, 0x51]
        ),
        InvalidCase::TooManyOutputs => {
            assert_eq!(
                parsed.unsigned_tx.outputs.len(),
                review::REVIEW_OUTPUTS_MAX + 1
            );
        }
        InvalidCase::TaprootSighash(value) | InvalidCase::EcdsaSighash(value) => {
            assert_eq!(
                psbt::input_sighash_type(parsed.input_map(0)).expect("sighash accessor"),
                Some(value)
            );
        }
    }
}

fn review_unkeyed(bytes: &[u8]) -> Result<ReviewView, ShlosiloError> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    review::build(
        UrTypeTag::CryptoPsbt,
        bytes,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        &mut [0u8; 4096],
    )
}

fn review_keyed(bytes: &[u8]) -> Result<ReviewView, ShlosiloError> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    review::build_request_with_style(
        ReviewKeys::Seed(&SPARROW_SEED),
        UrTypeTag::CryptoPsbt,
        bytes,
        Network::BitcoinTestnet,
        ReviewStyle::Legacy,
        None,
        ReviewWorkspace {
            arena: &mut arena,
            recs: &mut recs,
            typed_data: &mut [0u8; 4096],
            sign_ws: &mut [],
        },
    )
}

fn assert_review_refusal(case: InvalidCase) {
    let bytes = invalid_psbt(case);
    assert_observed(case, &bytes);
    for (path, error) in [
        ("unkeyed", review_unkeyed(&bytes)),
        ("keyed", review_keyed(&bytes)),
    ] {
        let error = match error {
            Err(error) => error,
            Ok(_) => panic!("{path} review must refuse {case:?}"),
        };
        assert_eq!(
            error.kind,
            case.expected(),
            "{path} review error for {case:?}"
        );
    }
}

#[test]
fn review_refuses_empty_vin() {
    assert_review_refusal(InvalidCase::EmptyVin);
}

#[test]
fn review_refuses_empty_vout() {
    assert_review_refusal(InvalidCase::EmptyVout);
}

#[test]
fn review_refuses_duplicate_outpoint() {
    assert_review_refusal(InvalidCase::DuplicateOutpoint);
}

#[test]
fn review_refuses_op_return_output() {
    assert_review_refusal(InvalidCase::OpReturn);
}

#[test]
fn review_refuses_unknown_output_script() {
    assert_review_refusal(InvalidCase::UnknownScript);
}

#[test]
fn review_refuses_more_than_two_outputs() {
    assert_review_refusal(InvalidCase::TooManyOutputs);
}

#[test]
fn legacy_review_refuses_three_outputs() {
    assert_eq!(review::REVIEW_OUTPUTS_MAX, 2);
    let bytes = invalid_psbt(InvalidCase::TooManyOutputs);
    assert_observed(InvalidCase::TooManyOutputs, &bytes);
    let error = review_unkeyed(&bytes)
        .err()
        .expect("Legacy review must refuse a three-output PSBT");
    assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
}

#[test]
fn review_refuses_taproot_unsafe_sighash() {
    for value in [0x02, 0x03, 0x81, 0x82, 0x83] {
        assert_review_refusal(InvalidCase::TaprootSighash(value));
    }
}

#[test]
fn review_refuses_ecdsa_unsafe_sighash() {
    assert_review_refusal(InvalidCase::EcdsaSighash(0x02));
}

fn classify(bytes: &[u8], _taproot: bool) -> Result<EntropyRequirement, ShlosiloError> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    review_and_classify(
        bytes,
        SigningRequestContext {
            type_tag: UrTypeTag::CryptoPsbt,
            type_tag_bytes: b"crypto-psbt",
            network: Network::BitcoinTestnet,
            tail: TailView::CAKE,
            key_source_id: registry::KEY_SOURCE_SEED,
            account_id: Some([0x11; 32]),
        },
        SignInput::Seed { seed: &ZERO_SEED },
        ReviewDigest::from_canonical_segments(core::iter::empty()),
        SESSION,
        0,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
    .map(|(_, requirement)| requirement)
}

fn preflight_psbt(bytes: &[u8], taproot: bool) -> Result<EntropyRequirement, ShlosiloError> {
    let identity = RequestIdentity {
        chain_id: registry::CHAIN_ID_BTC,
        network_id: Network::BitcoinTestnet as u8,
        evm_chain_id: 0,
        algorithm_id: if taproot {
            registry::ALGORITHM_ID_BIP340
        } else {
            registry::ALGORITHM_ID_ECDSA
        },
        tail_view: registry::TAIL_VIEW_NOT_APPLICABLE,
        key_source_id: registry::KEY_SOURCE_SEED,
        account_id: Some([0x11; 32]),
        derivation_path: &[],
        type_tag: b"crypto-psbt",
        payload: bytes,
    };
    let reviewed = ReviewedRequest::review(
        bytes,
        identity,
        SignInput::Seed { seed: &ZERO_SEED },
        TailView::CAKE,
        &[],
        SESSION,
        0,
    )
    .expect("request identity review");
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    preflight(
        &reviewed,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
}

#[test]
fn classification_refuses_invalid_requests() {
    for case in INVALID_CASES {
        let bytes = invalid_psbt(*case);
        assert_observed(*case, &bytes);
        let error = classify(&bytes, case.taproot())
            .expect_err(&format!("classification must refuse {case:?}"));
        assert_eq!(
            error.kind,
            case.expected(),
            "classification error for {case:?}"
        );
    }
}

#[test]
fn preflight_refuses_invalid_requests() {
    for case in INVALID_CASES {
        let bytes = invalid_psbt(*case);
        assert_observed(*case, &bytes);
        let error = preflight_psbt(&bytes, case.taproot())
            .expect_err(&format!("preflight must refuse {case:?}"));
        assert_eq!(error.kind, case.expected(), "preflight error for {case:?}");
    }
}

fn with_input_sighash(bytes: &[u8], value: u8) -> Vec<u8> {
    rewrite_psbt(bytes, |parsed| {
        parsed.set_input_kv(0, &[0x03], &u32::from(value).to_le_bytes())
    })
}

#[test]
fn positive_real_fixtures_review_classify_and_preflight() {
    for (fixture, taproot) in [(SPARROW_SIGNET, false), (SPARROW_SIGNET_P2TR, true)] {
        assert!(
            review_unkeyed(fixture).is_ok(),
            "unkeyed real fixture review"
        );
        assert!(review_keyed(fixture).is_ok(), "keyed real fixture review");
        let expected = if taproot {
            EntropyRequirement::Once
        } else {
            EntropyRequirement::None
        };
        assert_eq!(classify(fixture, taproot).expect("classify"), expected);
        assert_eq!(
            preflight_psbt(fixture, taproot).expect("preflight"),
            expected
        );
    }
}

#[test]
fn positive_taproot_default_and_all_sighash_are_accepted() {
    for value in [0x00, 0x01] {
        let fixture = with_input_sighash(SPARROW_SIGNET_P2TR, value);
        let mut arena = [0u8; ARENA];
        let mut recs = [KvRec::EMPTY; RECS];
        let parsed = psbt::parse_psbt_any(&fixture, Some(&mut arena), Some(&mut recs))
            .expect("Taproot sighash variant parses");
        assert_eq!(
            psbt::input_sighash_type(parsed.input_map(0)).expect("sighash accessor"),
            Some(value)
        );
        assert!(
            review_unkeyed(&fixture).is_ok(),
            "review sighash {value:#x}"
        );
        assert!(
            review_keyed(&fixture).is_ok(),
            "keyed review sighash {value:#x}"
        );
        assert_eq!(
            classify(&fixture, true).expect("classify"),
            EntropyRequirement::Once
        );
        assert_eq!(
            preflight_psbt(&fixture, true).expect("preflight"),
            EntropyRequirement::Once
        );
    }
}

#[test]
fn supported_output_script_shapes_remain_renderable() {
    let p2pkh = [0x76, 0xa9, 0x14]
        .into_iter()
        .chain(core::iter::repeat_n(0x11, 20))
        .chain([0x88, 0xac])
        .collect::<Vec<_>>();
    let p2sh = [0xa9, 0x14]
        .into_iter()
        .chain(core::iter::repeat_n(0x22, 20))
        .chain([0x87])
        .collect::<Vec<_>>();
    let p2wpkh = [0x00, 0x14]
        .into_iter()
        .chain(core::iter::repeat_n(0x33, 20))
        .collect::<Vec<_>>();
    let p2wsh = [0x00, 0x20]
        .into_iter()
        .chain(core::iter::repeat_n(0x44, 32))
        .collect::<Vec<_>>();
    let p2tr = [0x51, 0x20]
        .into_iter()
        .chain(core::iter::repeat_n(0x55, 32))
        .collect::<Vec<_>>();
    for script in [p2pkh, p2sh, p2wpkh, p2wsh, p2tr] {
        let address = shlosilo::address::btc_script::render(&script, Network::BitcoinTestnet)
            .expect("supported script shape renders");
        assert!(!address.to_string().is_empty());
    }
}
