//! Production RNG preflight and prepared-signing contract tests.
//!
//! Real BTC/XMR fixtures exercise the production parsers and signers. Preflight
//! itself has no entropy or output parameter; rejection tests also keep a
//! sentinel output untouched to make the no-signer/no-write boundary explicit.

mod common;

use shlosilo::business::sign::{preflight, sign_prepared, SignInput};
use shlosilo::canonical::{KeyImagesPositionalView, TailView, TxKeyImagesView};
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::network::Network;
use shlosilo::rng::identity::{registry, RequestIdentity, SessionIdentity};
use shlosilo::rng::request::{
    EntropyRequirement, PreparedAttempt, RequestEntropy, ReviewError, ReviewedRequest,
};
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::types::SecretBytes;

const REVIEW_MODEL: &[u8] = b"rng-preflight-contract-review";
const SESSION: SessionIdentity = SessionIdentity([0x31; 32]);
const ATTEMPT_NONCE: u64 = 9;
static ZERO_SEED: [u8; 64] = [0u8; 64];

fn sha256_hex(bytes: &[u8]) -> String {
    shlosilo::encoding::sha256::hash(bytes)
        .expect("sha256")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(feature = "chain-btc")]
use shlosilo::business::sign::{carve_sign_ws, SignWsLayout};
#[cfg(feature = "chain-btc")]
use shlosilo::chain::btc::psbt::KvRec;

#[cfg(feature = "chain-btc")]
const BTC_ECDSA_SIGNED_LEN: usize = 12_544;
#[cfg(feature = "chain-btc")]
const BTC_ECDSA_SIGNED_SHA256: &str =
    "c38a970073dc6c26bc4f1d6eafe9f8a2c45e28cd04fa42b89dc73ac3238bc3cc";
#[cfg(feature = "chain-btc")]
const BTC_TAPROOT_SIGNED_LEN: usize = 355;
#[cfg(feature = "chain-btc")]
const BTC_TAPROOT_SIGNED_SHA256: &str =
    "ba591a53968f3a52c38f5ce08bed6914fc844b7a0c7f778ca37ee15d7b9635dd";

#[cfg(feature = "chain-btc")]
const BTC_ECDSA: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
#[cfg(feature = "chain-btc")]
const BTC_TAPROOT: &[u8] = include_bytes!("fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");
#[cfg(feature = "chain-btc")]
const BTC_TAPROOT_KEYSTONE: &[u8] = include_bytes!("fixtures/keystone_p2tr_keypath_288b.psbt");

#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
const XMR_UNSIGNED: &[u8] = include_bytes!("fixtures/xmr_leg3_never_paired.bin");
#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
const XMR_SIGNED_LEN: usize = 6_993;
#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
const XMR_SIGNED_SHA256: &str = "2e528d65df891df6c1da9fb96098bacf971306998e02d15dc16dd0e2399aca56";

fn identity<'a>(
    payload: &'a [u8],
    type_tag: &'a [u8],
    chain_id: u8,
    network_id: u8,
    algorithm_id: u16,
    tail_view: u8,
) -> RequestIdentity<'a> {
    RequestIdentity {
        chain_id,
        network_id,
        evm_chain_id: if chain_id == registry::CHAIN_ID_ETH {
            1
        } else {
            0
        },
        algorithm_id,
        tail_view,
        key_source_id: registry::KEY_SOURCE_SEED,
        account_id: Some([0x11; 32]),
        derivation_path: &[],
        type_tag,
        payload,
    }
}

fn review<'a>(
    identity: RequestIdentity<'a>,
    tail: TailView,
    sign_input: SignInput<'a>,
) -> Result<ReviewedRequest<'a>, ReviewError> {
    let payload = identity.payload;
    ReviewedRequest::review(
        payload,
        identity,
        sign_input,
        tail,
        REVIEW_MODEL,
        SESSION,
        ATTEMPT_NONCE,
    )
}

#[cfg(feature = "chain-btc")]
fn review_btc<'a>(
    payload: &'a [u8],
    type_tag: &'a [u8],
    identity_tail: u8,
    tail: TailView,
    sign_input: SignInput<'a>,
) -> Result<ReviewedRequest<'a>, ReviewError> {
    review_btc_with_algorithm(
        payload,
        type_tag,
        registry::ALGORITHM_ID_ECDSA,
        identity_tail,
        tail,
        sign_input,
    )
}

#[cfg(feature = "chain-btc")]
fn review_btc_with_algorithm<'a>(
    payload: &'a [u8],
    type_tag: &'a [u8],
    algorithm_id: u16,
    identity_tail: u8,
    tail: TailView,
    sign_input: SignInput<'a>,
) -> Result<ReviewedRequest<'a>, ReviewError> {
    review(
        identity(
            payload,
            type_tag,
            registry::CHAIN_ID_BTC,
            shlosilo::network::Network::BitcoinTestnet as u8,
            algorithm_id,
            identity_tail,
        ),
        tail,
        sign_input,
    )
}

#[cfg(feature = "chain-eth")]
fn review_eth<'a>(
    payload: &'a [u8],
    identity_tail: u8,
    tail: TailView,
    sign_input: SignInput<'a>,
) -> Result<ReviewedRequest<'a>, ReviewError> {
    review(
        identity(
            payload,
            b"eth-sign-request",
            registry::CHAIN_ID_ETH,
            shlosilo::network::Network::EthereumMainnet as u8,
            registry::ALGORITHM_ID_ECDSA,
            identity_tail,
        ),
        tail,
        sign_input,
    )
}

#[cfg(feature = "chain-xmr")]
fn review_xmr<'a>(
    payload: &'a [u8],
    identity_tail: u8,
    tail: TailView,
    sign_input: SignInput<'a>,
) -> Result<ReviewedRequest<'a>, ReviewError> {
    review(
        identity(
            payload,
            b"xmr-txunsigned",
            registry::CHAIN_ID_XMR,
            shlosilo::network::Network::MoneroStagenet as u8,
            registry::ALGORITHM_ID_CLSAG,
            identity_tail,
        ),
        tail,
        sign_input,
    )
}

#[cfg(feature = "chain-btc")]
fn sparrow_mnemonic() -> Mnemonic {
    // Public project fixture entropy documented in tests/fixtures/README.md.
    const ENTROPY: [u8; 16] = [
        0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29,
        0x16,
    ];
    Mnemonic::from_entropy(&ENTROPY).expect("fixture mnemonic")
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
fn synthetic_psbt(spent_scripts: &[Option<Vec<u8>>]) -> Vec<u8> {
    synthetic_psbt_with_amounts(spent_scripts, 100_000, 90_000)
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
fn synthetic_psbt_with_amounts(
    spent_scripts: &[Option<Vec<u8>>],
    input_amount: u64,
    output_amount: u64,
) -> Vec<u8> {
    use shlosilo::bt_vec;
    use shlosilo::chain::btc::p2wpkh::{OutPoint, Transaction, TxIn, TxOut};
    use shlosilo::chain::btc::psbt::{self, KeyValue};

    // BIP-174 PSBT_IN_WITNESS_UTXO; the crate's input_type module is crate-private.
    const WITNESS_UTXO: u8 = 0x01;

    let mut inputs = heapless::Vec::new();
    let mut input_maps = Vec::new();
    for (idx, script) in spent_scripts.iter().enumerate() {
        inputs
            .push(TxIn {
                prev_out: OutPoint {
                    txid: [idx as u8 + 1; 32],
                    vout: 0,
                },
                script_sig: Vec::new().into(),
                sequence: 0xffff_ffff,
                witness: Vec::new(),
            })
            .expect("synthetic input capacity");
        let mut map = Vec::new();
        if let Some(script) = script {
            let mut witness_utxo = Vec::new();
            witness_utxo.extend_from_slice(&input_amount.to_le_bytes());
            witness_utxo.push(script.len() as u8);
            witness_utxo.extend_from_slice(script);
            map.push(KeyValue {
                key: vec![WITNESS_UTXO].into(),
                value: witness_utxo.into(),
            });
        }
        input_maps.push(map);
    }
    let mut output_script = vec![0x00, 0x14];
    output_script.extend_from_slice(&[0x22; 20]);
    let tx = Transaction {
        version: 2,
        inputs,
        outputs: bt_vec![TxOut {
            value: output_amount,
            script_pubkey: output_script.into(),
        }],
        lock_time: 0,
    };
    let psbt = psbt::psbt_from_maps_leaky(tx, &input_maps, &[Vec::new()]);
    psbt::serialize_psbt(&psbt).expect("serialize synthetic PSBT")
}

#[cfg(feature = "chain-btc")]
fn keystone_seed() -> [u8; 64] {
    const SEED_HEX: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
    let mut seed = [0u8; 64];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&SEED_HEX[index * 2..index * 2 + 2], 16).expect("keystone seed hex");
    }
    seed
}

#[cfg(feature = "chain-btc")]
#[test]
fn btc_ecdsa_fixture_requires_no_entropy() {
    let payload = BTC_ECDSA;
    let reviewed = review_btc(
        payload,
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid BTC review");
    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];

    let requirement = preflight(
        &reviewed,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
    .expect("ECDSA PSBT preflight");
    assert_eq!(requirement, EntropyRequirement::None);
}

#[cfg(feature = "chain-btc")]
#[test]
fn btc_taproot_fixture_requires_entropy_once() {
    let reviewed = review_btc_with_algorithm(
        BTC_TAPROOT,
        b"crypto-psbt",
        registry::ALGORITHM_ID_BIP340,
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid BTC review");
    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];

    let requirement = preflight(
        &reviewed,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
    .expect("Taproot PSBT preflight");
    assert_eq!(requirement, EntropyRequirement::Once);
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
fn p2wpkh_script() -> Vec<u8> {
    let mut script = vec![0x00, 0x14];
    script.extend_from_slice(&[0x11; 20]);
    script
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
fn p2tr_script() -> Vec<u8> {
    let mut script = vec![0x51, 0x20];
    script.extend_from_slice(&[0x22; 32]);
    script
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
fn preflight_synthetic(
    spent_scripts: &[Option<Vec<u8>>],
    algorithm_id: u16,
) -> Result<EntropyRequirement, shlosilo::error::ShlosiloError> {
    preflight_psbt(&synthetic_psbt(spent_scripts), b"crypto-psbt", algorithm_id)
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
fn preflight_psbt(
    payload: &[u8],
    type_tag: &[u8],
    algorithm_id: u16,
) -> Result<EntropyRequirement, shlosilo::error::ShlosiloError> {
    let reviewed = review_btc_with_algorithm(
        payload,
        type_tag,
        algorithm_id,
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid synthetic BTC review");
    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];
    preflight(
        &reviewed,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn mixed_ecdsa_and_taproot_inputs_require_entropy_once() {
    let requirement = preflight_synthetic(
        &[Some(p2wpkh_script()), Some(p2tr_script())],
        registry::ALGORITHM_ID_BIP340,
    )
    .expect("mixed PSBT preflight");
    assert_eq!(requirement, EntropyRequirement::Once);
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn btc_missing_prevout_is_rejected_even_for_ecdsa_only_input() {
    let error = preflight_synthetic(&[Some(p2wpkh_script()), None], registry::ALGORITHM_ID_ECDSA)
        .expect_err("missing prevout must fail closed");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn btc_p2tr_first_missing_prevout_second_is_rejected() {
    let error = preflight_synthetic(&[Some(p2tr_script()), None], registry::ALGORITHM_ID_BIP340)
        .expect_err("full scan must reach the missing second prevout");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn btc_strict_legacy_witness_only_is_rejected_by_preflight() {
    let payload = synthetic_psbt(&[Some(p2wpkh_script())]);
    let error = preflight_psbt(&payload, b"psbt", registry::ALGORITHM_ID_ECDSA)
        .expect_err("strict legacy preflight must refuse witness-only evidence");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn btc_output_above_max_money_is_rejected_by_preflight() {
    let payload = synthetic_psbt_with_amounts(
        &[Some(p2wpkh_script())],
        100_000,
        shlosilo::chain::btc::summary::MAX_MONEY_SATS + 1,
    );
    let error = preflight_psbt(&payload, b"crypto-psbt", registry::ALGORITHM_ID_ECDSA)
        .expect_err("preflight must refuse an output above MAX_MONEY_SATS");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn btc_input_above_max_money_is_rejected_by_preflight() {
    let payload = synthetic_psbt_with_amounts(
        &[Some(p2wpkh_script())],
        shlosilo::chain::btc::summary::MAX_MONEY_SATS + 1,
        90_000,
    );
    let error = preflight_psbt(&payload, b"crypto-psbt", registry::ALGORITHM_ID_ECDSA)
        .expect_err("preflight must refuse an input above MAX_MONEY_SATS");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[cfg(feature = "chain-eth")]
#[test]
fn eth_nonempty_payload_requires_no_entropy() {
    let decoded = shlosilo::ur::ur_decode::decode(common::ETH_SIGN_REQUEST_URI)
        .expect("decode real ETH fixture");
    let reviewed = review_eth(
        decoded.as_ref(),
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid ETH review");

    let requirement =
        preflight(&reviewed, SIGN_OUTPUT_BUF_MAX_LEN, None, None).expect("ETH preflight");
    assert_eq!(requirement, EntropyRequirement::None);
}

#[cfg(feature = "chain-xmr")]
#[test]
fn xmr_nonempty_payload_requires_entropy_once_without_parsing() {
    let reviewed = review_xmr(
        b"nonempty-xmr-preflight-payload",
        registry::TAIL_VIEW_INDEXED,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid XMR review");

    let requirement =
        preflight(&reviewed, SIGN_OUTPUT_BUF_MAX_LEN, None, None).expect("XMR preflight");
    assert_eq!(requirement, EntropyRequirement::Once);
}

#[cfg(feature = "chain-btc")]
#[test]
fn empty_normalized_payload_is_rejected_before_signer_work() {
    let reviewed = review_btc(
        b"",
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid empty review");

    let error =
        preflight(&reviewed, SIGN_OUTPUT_BUF_MAX_LEN, None, None).expect_err("empty payload");
    assert_eq!(error.kind, ShlosiloErrorKind::UrPayloadInvalidCbor);
}

#[cfg(feature = "chain-btc")]
#[test]
fn malformed_btc_payload_is_rejected_by_preflight() {
    let reviewed = review_btc(
        b"not-a-psbt",
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid malformed review");
    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];

    let error = preflight(
        &reviewed,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
    .expect_err("malformed PSBT");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[cfg(feature = "chain-btc")]
#[test]
fn too_small_output_cap_is_rejected_before_psbt_parsing() {
    let reviewed = review_btc(
        BTC_ECDSA,
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid BTC review");
    let cap = SIGN_OUTPUT_BUF_MAX_LEN - 1;

    let error = preflight(&reviewed, cap, None, None).expect_err("small output cap");
    assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
}

#[cfg(feature = "chain-btc")]
#[test]
fn mixed_tail_view_is_rejected_before_psbt_parsing() {
    let mixed = TailView {
        key_images: KeyImagesPositionalView::WalletIndexedFull,
        tx_key_images: TxKeyImagesView::AllPlusRetained,
    };
    let reviewed = review_btc(
        BTC_ECDSA,
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        mixed,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid mixed-tail review");

    let error =
        preflight(&reviewed, SIGN_OUTPUT_BUF_MAX_LEN, None, None).expect_err("mixed tail view");
    assert_eq!(error.kind, ShlosiloErrorKind::BufferKindMismatch);
}

#[cfg(feature = "chain-btc")]
#[test]
fn btc_identity_tail_must_be_not_applicable() {
    let reviewed = review_btc(
        BTC_ECDSA,
        b"crypto-psbt",
        registry::TAIL_VIEW_INDEXED,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid mismatched-tail review");

    let error = preflight(&reviewed, SIGN_OUTPUT_BUF_MAX_LEN, None, None)
        .expect_err("tail/identity mismatch");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
}

#[cfg(feature = "chain-btc")]
#[test]
fn preflight_rejects_a_valid_but_wrong_network_identity() {
    let reviewed = review(
        identity(
            BTC_ECDSA,
            b"crypto-psbt",
            registry::CHAIN_ID_BTC,
            Network::BitcoinMainnet as u8,
            registry::ALGORITHM_ID_ECDSA,
            registry::TAIL_VIEW_NOT_APPLICABLE,
        ),
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid registry network, wrong for the inferred signet request");

    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];
    let error = preflight(
        &reviewed,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
    .expect_err("classified network must match the reviewed identity");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
}

#[cfg(feature = "chain-btc")]
#[test]
fn preflight_rejects_ecdsa_identity_for_a_taproot_payload() {
    let reviewed = review_btc_with_algorithm(
        BTC_TAPROOT,
        b"crypto-psbt",
        registry::ALGORITHM_ID_ECDSA,
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid registry algorithm, wrong for the Taproot payload");

    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];
    let error = preflight(
        &reviewed,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
    .expect_err("classified algorithm must match the reviewed identity");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
}

#[cfg(feature = "chain-btc")]
#[test]
fn preflight_rejects_eth_identity_for_a_btc_payload() {
    let reviewed = review(
        identity(
            BTC_ECDSA,
            b"crypto-psbt",
            registry::CHAIN_ID_ETH,
            Network::BitcoinTestnet as u8,
            registry::ALGORITHM_ID_ECDSA,
            registry::TAIL_VIEW_NOT_APPLICABLE,
        ),
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("chain and type tag are independently constructible at the low-level API");

    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];
    let error = preflight(
        &reviewed,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
    .expect_err("classified chain must match the reviewed identity");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
}

#[cfg(feature = "chain-btc")]
#[test]
fn preflight_accepts_the_correct_classified_identity() {
    let reviewed = review_btc(
        BTC_ECDSA,
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid BTC review");
    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];
    assert_eq!(
        preflight(
            &reviewed,
            SIGN_OUTPUT_BUF_MAX_LEN,
            Some(&mut arena),
            Some(&mut recs),
        ),
        Ok(EntropyRequirement::None)
    );
}

#[cfg(feature = "chain-btc")]
#[test]
fn sign_prepared_malformed_btc_leaves_output_unchanged() {
    let reviewed = review_btc(
        b"not-a-psbt",
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid malformed review");
    let attempt = PreparedAttempt::Deterministic(reviewed);
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("workspace");
    let mut output = vec![0xa5; SIGN_OUTPUT_BUF_MAX_LEN];

    let error = sign_prepared(attempt, &[], Some(&mut ws), None, &mut output)
        .expect_err("malformed PSBT must fail before signing");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    assert!(output.iter().all(|byte| *byte == 0xa5));
}

#[cfg(feature = "chain-btc")]
#[test]
fn sign_prepared_too_small_output_leaves_output_unchanged() {
    let reviewed = review_btc(
        BTC_ECDSA,
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid BTC review");
    let attempt = PreparedAttempt::Deterministic(reviewed);
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("workspace");
    let mut output = vec![0xa5; SIGN_OUTPUT_BUF_MAX_LEN - 1];

    let error = sign_prepared(attempt, &[], Some(&mut ws), None, &mut output)
        .expect_err("undersized output must fail before signing");
    assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
    assert!(output.iter().all(|byte| *byte == 0xa5));
}

#[cfg(feature = "chain-btc")]
#[test]
fn sign_prepared_tail_identity_mismatch_leaves_output_unchanged() {
    let reviewed = review_btc(
        BTC_ECDSA,
        b"crypto-psbt",
        registry::TAIL_VIEW_INDEXED,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid mismatched-tail review");
    let attempt = PreparedAttempt::Deterministic(reviewed);
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("workspace");
    let mut output = vec![0xa5; SIGN_OUTPUT_BUF_MAX_LEN];

    let error = sign_prepared(attempt, &[], Some(&mut ws), None, &mut output)
        .expect_err("tail/identity mismatch must fail before signing");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
    assert!(output.iter().all(|byte| *byte == 0xa5));
}

#[cfg(feature = "chain-btc")]
#[test]
fn sign_prepared_btc_without_workspace_leaves_output_unchanged() {
    let reviewed = review_btc(
        BTC_ECDSA,
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid BTC review");
    let attempt = PreparedAttempt::Deterministic(reviewed);
    let mut output = vec![0xa5; SIGN_OUTPUT_BUF_MAX_LEN];

    let error = sign_prepared(attempt, &[], None, None, &mut output)
        .expect_err("prepared BTC signing requires a caller workspace");
    assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
    assert!(output.iter().all(|byte| *byte == 0xa5));
}

#[cfg(feature = "chain-eth")]
#[test]
fn eth_identity_tail_must_be_not_applicable() {
    let decoded = shlosilo::ur::ur_decode::decode(common::ETH_SIGN_REQUEST_URI)
        .expect("decode real ETH fixture");
    let reviewed = review_eth(
        decoded.as_ref(),
        registry::TAIL_VIEW_INDEXED,
        TailView::CAKE,
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("valid mismatched-tail review");

    let error = preflight(&reviewed, SIGN_OUTPUT_BUF_MAX_LEN, None, None)
        .expect_err("tail/identity mismatch");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
}

#[cfg(feature = "chain-xmr")]
#[test]
fn xmr_tail_and_identity_must_match_exactly() {
    for (tail, identity_tail) in [
        (TailView::CAKE, registry::TAIL_VIEW_KEYED),
        (TailView::KEYED, registry::TAIL_VIEW_INDEXED),
    ] {
        let reviewed = review_xmr(
            b"nonempty-xmr-preflight-payload",
            identity_tail,
            tail,
            SignInput::Seed { seed: &ZERO_SEED },
        )
        .expect("valid mismatched-tail review");

        let error = preflight(&reviewed, SIGN_OUTPUT_BUF_MAX_LEN, None, None)
            .expect_err("tail/identity mismatch");
        assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
    }
}

#[cfg(feature = "chain-btc")]
#[test]
fn deterministic_sign_prepared_matches_frozen_ecdsa_bytes() {
    let reviewed = review_btc(
        BTC_ECDSA,
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Mnemonic {
            mnemonic: sparrow_mnemonic(),
            passphrase: b"",
        },
    )
    .expect("valid BTC review");
    let attempt = PreparedAttempt::Deterministic(reviewed);

    let mut prepared_backing = vec![0u8; SignWsLayout::compute().total];
    let mut prepared_ws = carve_sign_ws(&mut prepared_backing).expect("prepared workspace");
    let mut prepared_output = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let prepared_len = sign_prepared(
        attempt,
        &[],
        Some(&mut prepared_ws),
        None,
        &mut prepared_output,
    )
    .expect("prepared deterministic BTC sign");

    assert_eq!(prepared_len, BTC_ECDSA_SIGNED_LEN);
    assert_eq!(
        sha256_hex(&prepared_output[..prepared_len]),
        BTC_ECDSA_SIGNED_SHA256,
        "prepared deterministic BTC output must match the frozen pre-migration golden"
    );
}

#[cfg(feature = "chain-btc")]
#[test]
fn randomized_taproot_sign_prepared_matches_frozen_bytes() {
    let seed = keystone_seed();
    let reviewed = review_btc_with_algorithm(
        BTC_TAPROOT_KEYSTONE,
        b"crypto-psbt",
        registry::ALGORITHM_ID_BIP340,
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Seed { seed: &seed },
    )
    .expect("valid Taproot review");
    let entropy =
        RequestEntropy::from_platform(SecretBytes::new([0x42; 32]), reviewed.attempt_id());
    let attempt = PreparedAttempt::prepare(reviewed, EntropyRequirement::Once, Some(entropy))
        .expect("randomized Taproot preparation");

    let mut prepared_backing = vec![0u8; SignWsLayout::compute().total];
    let mut prepared_ws = carve_sign_ws(&mut prepared_backing).expect("prepared workspace");
    let mut prepared_output = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let prepared_len = sign_prepared(
        attempt,
        &[],
        Some(&mut prepared_ws),
        None,
        &mut prepared_output,
    )
    .expect("prepared randomized Taproot sign");

    assert_eq!(prepared_len, BTC_TAPROOT_SIGNED_LEN);
    assert_eq!(
        sha256_hex(&prepared_output[..prepared_len]),
        BTC_TAPROOT_SIGNED_SHA256,
        "prepared Taproot output must match the frozen RNG-contract-v2 golden"
    );
}

// Frozen capability golden for the stagenet fixture. This assertion is not a
// legacy/raw parity comparison; the expected bytes were recaptured from the
// actual capability-prepared path with the corrected stagenet identity.
#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
#[test]
fn randomized_sign_prepared_matches_frozen_stagenet_xmr_golden_and_decrypts() {
    use shlosilo::business::sign::{carve_sign_ws, SignWsLayout};
    use shlosilo::chain::xmr::signed_txset::{
        decrypt_signed_txset, deserialize_signed_plain, PendingTx, SignedTxSetPools,
        TxKeyImageEntry,
    };
    use shlosilo::chain::xmr::unsigned_txset::{TxDestinationEntry, TxSourceEntry};
    use shlosilo::types::key_session::KeySession;

    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab session");
    let reviewed = review_xmr(
        XMR_UNSIGNED,
        registry::TAIL_VIEW_KEYED,
        TailView::KEYED,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
    )
    .expect("valid XMR review");
    let entropy =
        RequestEntropy::from_platform(SecretBytes::new([0x22; 32]), reviewed.attempt_id());
    let attempt = PreparedAttempt::prepare(reviewed, EntropyRequirement::Once, Some(entropy))
        .expect("randomized preparation");

    let mut prepared_backing = vec![0u8; SignWsLayout::compute().total];
    let mut prepared_ws = carve_sign_ws(&mut prepared_backing).expect("prepared workspace");
    let mut prepared_output = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let prepared_len = sign_prepared(
        attempt,
        &[],
        Some(&mut prepared_ws),
        None,
        &mut prepared_output,
    )
    .expect("prepared randomized XMR sign");

    assert_eq!(prepared_len, XMR_SIGNED_LEN);
    assert_eq!(
        sha256_hex(&prepared_output[..prepared_len]),
        XMR_SIGNED_SHA256,
        "prepared randomized XMR output must match the frozen RNG-contract-v2 capability golden for the stagenet fixture"
    );

    let plain = decrypt_signed_txset(
        &prepared_output[..prepared_len],
        session.monero().view_sk.expose(),
    )
    .expect("signed artifact signature and decryption");
    let mut ptx: Vec<Option<PendingTx<'_>>> = (0..8).map(|_| None).collect();
    let mut sel = vec![0u8; 256];
    let mut ki_str = vec![0u8; 4096];
    let mut dests = vec![TxDestinationEntry::default(); 64];
    let mut sources: Vec<Option<TxSourceEntry>> = (0..32).map(|_| None).collect();
    let mut splitted = vec![TxDestinationEntry::default(); 64];
    let mut cons_sel = vec![0usize; 256];
    let mut extra = vec![0u8; 16384];
    let mut cons_dests = vec![TxDestinationEntry::default(); 64];
    let mut subidx = vec![0u32; 256];
    let mut key_images = vec![[0u8; 32]; 128];
    let mut tx_key_images = vec![TxKeyImageEntry::default(); 320];
    let signed = deserialize_signed_plain(
        &plain,
        &mut SignedTxSetPools {
            ptx: &mut ptx,
            sel: &mut sel,
            ki_str: &mut ki_str,
            dests: &mut dests,
            sources: &mut sources,
            splitted: &mut splitted,
            cons_sel: &mut cons_sel,
            extra: &mut extra,
            cons_dests: &mut cons_dests,
            subidx: &mut subidx,
            key_images: &mut key_images,
            tx_key_images: &mut tx_key_images,
        },
    )
    .expect("parse signed plaintext");
    assert!(signed
        .ptx
        .iter()
        .flatten()
        .all(|tx| !tx.tx_bytes.is_empty()));
    assert!(signed.ptx.iter().flatten().count() > 0);
}

#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
#[test]
fn randomized_algorithm_rejects_deterministic_variant() {
    use shlosilo::business::sign::{carve_sign_ws, SignWsLayout};
    use shlosilo::types::key_session::KeySession;

    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab session");
    let reviewed = review_xmr(
        XMR_UNSIGNED,
        registry::TAIL_VIEW_INDEXED,
        TailView::CAKE,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
    )
    .expect("valid XMR review");
    let attempt = PreparedAttempt::Deterministic(reviewed);
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("workspace");
    let mut output = vec![0xa5; SIGN_OUTPUT_BUF_MAX_LEN];

    let error = sign_prepared(attempt, &[], Some(&mut ws), None, &mut output)
        .expect_err("randomized algorithm requires randomized variant");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
    assert!(output.iter().all(|byte| *byte == 0xa5));
}

#[cfg(feature = "chain-btc")]
#[test]
fn deterministic_algorithm_rejects_randomized_variant() {
    let reviewed = review_btc(
        BTC_ECDSA,
        b"crypto-psbt",
        registry::TAIL_VIEW_NOT_APPLICABLE,
        TailView::CAKE,
        SignInput::Mnemonic {
            mnemonic: sparrow_mnemonic(),
            passphrase: b"",
        },
    )
    .expect("valid BTC review");
    let entropy =
        RequestEntropy::from_platform(SecretBytes::new([0x42; 32]), reviewed.attempt_id());
    let attempt = PreparedAttempt::Randomized { reviewed, entropy };
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("workspace");
    let mut output = vec![0xa5; SIGN_OUTPUT_BUF_MAX_LEN];

    let error = sign_prepared(attempt, &[], Some(&mut ws), None, &mut output)
        .expect_err("deterministic algorithm forbids randomized variant");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
    assert!(output.iter().all(|byte| *byte == 0xa5));
}

#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
#[test]
fn direct_randomized_attempt_with_mismatched_id_is_rejected_before_signer() {
    use shlosilo::business::sign::{carve_sign_ws, SignWsLayout};
    use shlosilo::rng::identity::AttemptId;
    use shlosilo::types::key_session::KeySession;

    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab session");
    let reviewed = review_xmr(
        XMR_UNSIGNED,
        registry::TAIL_VIEW_KEYED,
        TailView::KEYED,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
    )
    .expect("valid XMR review");
    let mismatched = AttemptId::derive(reviewed.request_digest(), SESSION, ATTEMPT_NONCE + 1);
    assert_ne!(mismatched, reviewed.attempt_id());
    let entropy = RequestEntropy::from_platform(SecretBytes::new([0x22; 32]), mismatched);
    let attempt = PreparedAttempt::Randomized { reviewed, entropy };
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("workspace");
    let mut output = vec![0xa5; SIGN_OUTPUT_BUF_MAX_LEN];

    let error = sign_prepared(attempt, &[], Some(&mut ws), None, &mut output)
        .expect_err("direct construction must not bypass attempt-id revalidation");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
    assert!(output.iter().all(|byte| *byte == 0xa5));
}
