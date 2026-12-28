//! High-level forms review/classification contract tests.
//!
//! Real BTC/ETH/XMR fixtures exercise the same parsers and classification logic
//! as preflight. The synthetic PSBT cases are explicitly labelled and only add
//! mixed-input/missing-prevout shapes that the real fixtures do not carry.

mod common;

#[cfg(feature = "chain-btc")]
use shlosilo::business::review::{self, ReviewStyle};
use shlosilo::business::sign::{review_and_classify, SignInput, SigningRequestContext};
use shlosilo::canonical::TailView;
use shlosilo::encoding::keccak256::KeccakSink;
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::network::Network;
use shlosilo::rng::identity::{registry, ReviewDigest, SessionIdentity};
use shlosilo::rng::request::EntropyRequirement;
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::ur::ur_encode::UrTypeTag;

#[cfg(feature = "chain-btc")]
use shlosilo::chain::btc::psbt::KvRec;

const SESSION: SessionIdentity = SessionIdentity([0x15; 32]);
const REVIEW_SEGMENTS: &[&[u8]] = &[b"ETHEREUM", b"CHAIN 1 ETHEREUM", b""];
static ZERO_SEED: [u8; 64] = [0u8; 64];

#[cfg(feature = "chain-btc")]
const BTC_ECDSA: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
#[cfg(feature = "chain-btc")]
const BTC_TAPROOT: &[u8] = include_bytes!("fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");
#[cfg(feature = "chain-xmr")]
const XMR_UNSIGNED: &[u8] = include_bytes!("fixtures/xmr_leg3_never_paired.bin");

fn context<'a>(
    type_tag: UrTypeTag,
    type_tag_bytes: &'a [u8],
    network: Network,
    tail: TailView,
    key_source_id: u8,
    account_id: Option<[u8; 32]>,
) -> SigningRequestContext<'a> {
    SigningRequestContext {
        type_tag,
        type_tag_bytes,
        network,
        tail,
        key_source_id,
        account_id,
    }
}

fn classify<'a>(
    request: &'a [u8],
    context: SigningRequestContext<'a>,
    sign_input: SignInput<'a>,
) -> Result<
    (
        shlosilo::rng::request::ReviewedRequest<'a>,
        EntropyRequirement,
    ),
    shlosilo::error::ShlosiloError,
> {
    let mut arena = vec![0u8; 64 * 1024];
    #[cfg(feature = "chain-btc")]
    let mut recs = vec![KvRec::EMPTY; 2048];
    #[cfg(not(feature = "chain-btc"))]
    let mut recs = vec![0u8; 2048];
    review_and_classify(
        request,
        context,
        sign_input,
        ReviewDigest::from_canonical_segments(core::iter::empty()),
        SESSION,
        0,
        SIGN_OUTPUT_BUF_MAX_LEN,
        Some(&mut arena),
        Some(&mut recs),
    )
}

fn expected_account(seed: &[u8; 64], key_source_id: u8) -> [u8; 32] {
    let mut sink = KeccakSink::new();
    sink.absorb(b"shlosilo/account/v1");
    sink.absorb(&[key_source_id]);
    sink.absorb(seed);
    sink.finalize()
}

/// One real payload from whichever chain subset is compiled, so account and
/// output-policy pins run in all seven chain-axis combinations.
#[cfg(any(feature = "chain-btc", feature = "chain-eth", feature = "chain-xmr"))]
fn account_probe() -> (UrTypeTag, &'static [u8], &'static [u8], Network) {
    #[cfg(feature = "chain-btc")]
    {
        (
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            BTC_ECDSA,
            Network::BitcoinTestnet,
        )
    }
    #[cfg(all(not(feature = "chain-btc"), feature = "chain-eth"))]
    {
        (
            UrTypeTag::EthSignRequest,
            b"eth-sign-request",
            Box::leak(
                shlosilo::ur::ur_decode::decode(common::ETH_SIGN_REQUEST_URI)
                    .expect("the shared Ethereum UR decodes")
                    .as_ref()
                    .to_vec()
                    .into_boxed_slice(),
            ),
            Network::EthereumMainnet,
        )
    }
    #[cfg(all(
        not(feature = "chain-btc"),
        not(feature = "chain-eth"),
        feature = "chain-xmr"
    ))]
    {
        (
            UrTypeTag::XmrTxUnsigned,
            b"xmr-txunsigned",
            XMR_UNSIGNED,
            Network::MoneroMainnet,
        )
    }
}

#[cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).expect("fixture hex"))
        .collect()
}

#[test]
fn canonical_segment_digest_matches_independent_sha256_vector() {
    // Independently computed with Python hashlib over:
    // b"shlosilo/review/v2" || u64_le(len) || segment for each segment.
    let expected = ReviewDigest([
        0x00, 0x40, 0x82, 0xa5, 0x1c, 0x9b, 0x9a, 0x10, 0xf5, 0x08, 0xcc, 0xd8, 0xbf, 0xaf, 0x8e,
        0x3b, 0x97, 0xfe, 0x7e, 0xf9, 0x78, 0x6a, 0x6f, 0x19, 0x43, 0x98, 0xe4, 0x71, 0xff, 0xaf,
        0xfd, 0x74,
    ]);
    assert_eq!(
        ReviewDigest::from_canonical_segments(REVIEW_SEGMENTS.iter().copied()),
        expected
    );
    assert_ne!(
        ReviewDigest::from_canonical_segments([b"ETHEREUM".as_slice()]),
        expected,
        "segment count and order are committed"
    );
    assert_ne!(
        ReviewDigest::from_canonical_segments(
            [b"CHAIN 1 ETHEREUM".as_slice(), b"ETHEREUM", b""].into_iter()
        ),
        expected,
        "reordering canonical segments changes the digest"
    );
}

#[test]
fn empty_segment_list_uses_only_the_review_domain() {
    assert_eq!(
        ReviewDigest::from_canonical_segments(core::iter::empty()),
        ReviewDigest::from_canonical_model(b"")
    );
    assert_ne!(
        ReviewDigest::from_canonical_segments([b"".as_slice()]),
        ReviewDigest::from_canonical_model(b""),
        "one empty segment still contributes its eight-byte length prefix"
    );
    assert_ne!(
        ReviewDigest::from_canonical_segments([b"x".as_slice()]),
        ReviewDigest::from_canonical_model(b"x"),
        "segments are length-prefixed rather than concatenated"
    );
}

#[cfg(feature = "chain-btc")]
#[test]
fn review_digest_commits_to_every_displayed_line_including_unified_title() {
    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];
    let view = review::build_btc_with_style(
        BTC_ECDSA,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        ReviewStyle::Unified,
    )
    .expect("real Unified BTC review");
    assert_eq!(view.lines()[0].as_str(), "BITCOIN");
    let digest = review::review_digest(&view);
    assert_eq!(
        digest,
        ReviewDigest::from_canonical_segments(
            view.lines().iter().map(|line| line.as_str().as_bytes())
        )
    );
    let without_title = ReviewDigest::from_canonical_segments(
        view.lines()[1..]
            .iter()
            .map(|line| line.as_str().as_bytes()),
    );
    assert_ne!(
        digest, without_title,
        "the displayed title is part of authorization"
    );
}

#[cfg(feature = "chain-btc")]
#[test]
fn btc_ecdsa_fixture_classifies_deterministic_ecdsa() {
    let (reviewed, requirement) = classify(
        BTC_ECDSA,
        context(
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            Network::BitcoinTestnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("real ECDSA PSBT classification");
    assert_eq!(requirement, EntropyRequirement::None);
    assert_eq!(
        reviewed.identity().algorithm_id,
        registry::ALGORITHM_ID_ECDSA
    );
    assert_eq!(reviewed.identity().chain_id, registry::CHAIN_ID_BTC);
    assert_eq!(reviewed.identity().evm_chain_id, 0);
    assert_eq!(
        reviewed.identity().network_id,
        Network::BitcoinTestnet as u8
    );
    assert_eq!(
        reviewed.identity().tail_view,
        registry::TAIL_VIEW_NOT_APPLICABLE
    );
    assert!(reviewed.identity().derivation_path.is_empty());
    assert_eq!(
        reviewed.identity().account_id,
        Some(expected_account(&ZERO_SEED, 0))
    );
}

#[cfg(feature = "chain-btc")]
#[test]
fn btc_signet_inference_beats_a_mainnet_fallback() {
    let (reviewed, _) = classify(
        BTC_ECDSA,
        context(
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            Network::BitcoinMainnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("real signet PSBT classification");
    assert_eq!(
        reviewed.identity().network_id,
        Network::BitcoinTestnet as u8
    );
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn btc_without_derivation_ignores_a_wrong_chain_fallback() {
    let payload = synthetic_psbt(&[Some(p2wpkh_script())]);
    let (reviewed, _) = classify(
        &payload,
        context(
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            Network::EthereumMainnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("synthetic PSBT without derivation");
    assert_eq!(
        reviewed.identity().network_id,
        Network::BitcoinMainnet as u8
    );
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn btc_without_derivation_preserves_a_btc_testnet_fallback() {
    let payload = synthetic_psbt(&[Some(p2wpkh_script())]);
    let (reviewed, _) = classify(
        &payload,
        context(
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            Network::BitcoinTestnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("synthetic PSBT without derivation");
    assert_eq!(
        reviewed.identity().network_id,
        Network::BitcoinTestnet as u8
    );
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn btc_review_without_derivation_uses_the_safe_mainnet_default() {
    let payload = synthetic_psbt(&[Some(p2wpkh_script())]);
    let (reviewed, _) = classify(
        &payload,
        context(
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            Network::EthereumMainnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("classification uses Bitcoin mainnet for a non-BTC fallback");
    assert_eq!(
        reviewed.identity().network_id,
        Network::BitcoinMainnet as u8
    );

    let mut arena = vec![0u8; 64 * 1024];
    let mut recs = vec![KvRec::EMPTY; 2048];
    let view = review::build_btc_with_style(
        &payload,
        Network::EthereumMainnet,
        None,
        &mut arena,
        &mut recs,
        ReviewStyle::Legacy,
    )
    .expect("review uses the same safe Bitcoin mainnet default");
    assert!(
        view.lines()
            .iter()
            .any(|line| line.as_str().starts_with("bc1q")),
        "the no-derivation review must render a mainnet address: {:?}",
        view.lines()
            .iter()
            .map(|line| line.as_str())
            .collect::<Vec<_>>()
    );
    assert!(
        view.lines()
            .iter()
            .all(|line| !line.as_str().starts_with("tb1q")),
        "a non-BTC fallback must not leak into Bitcoin address encoding"
    );
}

#[cfg(feature = "chain-btc")]
#[test]
fn btc_taproot_fixture_classifies_randomized_bip340() {
    let (reviewed, requirement) = classify(
        BTC_TAPROOT,
        context(
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            Network::BitcoinTestnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("real Taproot PSBT classification");
    assert_eq!(requirement, EntropyRequirement::Once);
    assert_eq!(
        reviewed.identity().algorithm_id,
        registry::ALGORITHM_ID_BIP340
    );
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

/// Synthetic BIP-174 PSBT builder reused from `rng_preflight_contract` for the
/// two shapes absent from the real fixture set: mixed ECDSA/Taproot and a
/// missing prevout after an otherwise classifiable input.
#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
fn synthetic_psbt(spent_scripts: &[Option<Vec<u8>>]) -> Vec<u8> {
    use shlosilo::bt_vec;
    use shlosilo::chain::btc::p2wpkh::{OutPoint, Transaction, TxIn, TxOut};
    use shlosilo::chain::btc::psbt::{self, KeyValue};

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
            witness_utxo.extend_from_slice(&100_000u64.to_le_bytes());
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
            value: 90_000,
            script_pubkey: output_script.into(),
        }],
        lock_time: 0,
    };
    let psbt = psbt::psbt_from_maps_leaky(tx, &input_maps, &[Vec::new()]);
    psbt::serialize_psbt(&psbt).expect("serialize synthetic PSBT")
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn mixed_ecdsa_and_taproot_inputs_classify_as_bip340_once() {
    let payload = synthetic_psbt(&[Some(p2wpkh_script()), Some(p2tr_script())]);
    let (reviewed, requirement) = classify(
        &payload,
        context(
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            Network::BitcoinTestnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("synthetic mixed PSBT classification");
    assert_eq!(requirement, EntropyRequirement::Once);
    assert_eq!(
        reviewed.identity().algorithm_id,
        registry::ALGORITHM_ID_BIP340
    );
}

#[cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]
#[test]
fn missing_prevout_is_rejected_before_classification_returns() {
    let payload = synthetic_psbt(&[Some(p2wpkh_script()), None]);
    let error = classify(
        &payload,
        context(
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            Network::BitcoinTestnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect_err("the full input scan must reach the missing second prevout");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[cfg(feature = "chain-eth")]
#[test]
fn eth_real_fixture_classifies_deterministic_ecdsa() {
    let decoded = shlosilo::ur::ur_decode::decode(common::ETH_SIGN_REQUEST_URI)
        .expect("decode real ETH fixture");
    let (reviewed, requirement) = classify(
        decoded.as_ref(),
        context(
            UrTypeTag::EthSignRequest,
            b"eth-sign-request",
            Network::BitcoinMainnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("real ETH classification");
    assert_eq!(requirement, EntropyRequirement::None);
    assert_eq!(
        reviewed.identity().algorithm_id,
        registry::ALGORITHM_ID_ECDSA
    );
    assert_eq!(
        reviewed.identity().network_id,
        Network::EthereumMainnet as u8
    );
    assert_eq!(
        reviewed.identity().tail_view,
        registry::TAIL_VIEW_NOT_APPLICABLE
    );
}

#[cfg(feature = "chain-xmr")]
#[test]
fn xmr_real_fixture_classifies_randomized_clsag_and_selected_tail() {
    for (tail, identity_tail) in [
        (TailView::CAKE, registry::TAIL_VIEW_INDEXED),
        (TailView::KEYED, registry::TAIL_VIEW_KEYED),
    ] {
        let (reviewed, requirement) = classify(
            XMR_UNSIGNED,
            context(
                UrTypeTag::XmrTxUnsigned,
                b"xmr-txunsigned",
                Network::BitcoinMainnet,
                tail,
                registry::KEY_SOURCE_SESSION,
                None,
            ),
            SignInput::Seed { seed: &ZERO_SEED },
        )
        .expect("real XMR classification");
        assert_eq!(requirement, EntropyRequirement::Once);
        assert_eq!(reviewed.identity().network_id, Network::MoneroMainnet as u8);
        assert_eq!(reviewed.identity().evm_chain_id, 0);
        assert_eq!(
            reviewed.identity().algorithm_id,
            registry::ALGORITHM_ID_CLSAG
        );
        assert_eq!(reviewed.identity().tail_view, identity_tail);
        assert_eq!(
            reviewed.identity().account_id,
            Some(expected_account(&ZERO_SEED, registry::KEY_SOURCE_SESSION))
        );
    }
}

#[cfg(feature = "chain-xmr")]
#[test]
fn xmr_preserves_an_xmr_stagenet_fallback() {
    let (reviewed, requirement) = classify(
        XMR_UNSIGNED,
        context(
            UrTypeTag::XmrTxUnsigned,
            b"xmr-txunsigned",
            Network::MoneroStagenet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("real XMR classification with stagenet fallback");
    assert_eq!(requirement, EntropyRequirement::Once);
    assert_eq!(
        reviewed.identity().network_id,
        Network::MoneroStagenet as u8
    );
}

#[cfg(feature = "chain-btc")]
#[test]
fn raw_type_tag_case_is_preserved_in_identity_and_request_digest() {
    let (upper, _) = classify(
        BTC_ECDSA,
        context(
            UrTypeTag::CryptoPsbt,
            b"CRYPTO-PSBT",
            Network::BitcoinTestnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("case-insensitive tag lookup");
    let (lower, _) = classify(
        BTC_ECDSA,
        context(
            UrTypeTag::CryptoPsbt,
            b"crypto-psbt",
            Network::BitcoinTestnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("lowercase tag lookup");
    assert_eq!(upper.identity().type_tag, b"CRYPTO-PSBT");
    assert_eq!(lower.identity().type_tag, b"crypto-psbt");
    assert_ne!(upper.request_digest(), lower.request_digest());
}

#[cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
#[test]
fn eth_sepolia_payload_beats_a_btc_fallback() {
    // Real Sepolia legacy preimage from the from_rlp chain-id fixture, wrapped by
    // the repository's shared eth_sign_request map builder (no invented tx bytes).
    let raw = hex_bytes(
        "e7078506fc23ac00825208941111111111111111111111111111111111111111808083aa36a78080",
    );
    let payload = common::eth_lab::request_map(&raw, 1, Some(11_155_111));
    let (reviewed, _) = classify(
        &payload,
        context(
            UrTypeTag::EthSignRequest,
            b"eth-sign-request",
            Network::BitcoinMainnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("real Sepolia legacy classification");
    assert_eq!(
        reviewed.identity().network_id,
        Network::EthereumSepolia as u8
    );
}

#[cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
#[test]
fn eth_no_chain_id_preserves_an_eth_sepolia_fallback() {
    let payload = common::eth_lab::request_map(b"personal message", 3, None);
    let (reviewed, _) = classify(
        &payload,
        context(
            UrTypeTag::EthSignRequest,
            b"eth-sign-request",
            Network::EthereumSepolia,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("personal message has no payload chain ID");
    assert_eq!(
        reviewed.identity().network_id,
        Network::EthereumSepolia as u8
    );
}

#[cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
#[test]
fn eth_typed_data_domain_network_beats_a_btc_fallback() {
    let permit = common::eth_lab::permit();
    let sepolia = permit.replace("\"chainId\":1,", "\"chainId\":11155111,");
    assert_ne!(
        permit, sepolia,
        "the real permit fixture's domain chain must move"
    );
    let payload = common::eth_lab::typed_data_request(&sepolia);
    let (reviewed, _) = classify(
        &payload,
        context(
            UrTypeTag::EthSignRequest,
            b"eth-sign-request",
            Network::BitcoinMainnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("typed-data domain chain classification");
    assert_eq!(
        reviewed.identity().network_id,
        Network::EthereumSepolia as u8
    );
}

#[cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
#[test]
fn unknown_eth_chain_id_is_accepted_with_neutral_network() {
    // Polygon has no dedicated Network variant; the real chain ID remains in
    // the identity while EthereumMainnet is only the family fallback.
    let raw =
        hex_bytes("e5078506fc23ac00825208941111111111111111111111111111111111111111808081898080");
    let payload = common::eth_lab::request_map(&raw, 1, Some(137));
    let (reviewed, requirement) = classify(
        &payload,
        context(
            UrTypeTag::EthSignRequest,
            b"eth-sign-request",
            Network::EthereumMainnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("unknown nonzero Ethereum chain IDs remain valid");
    assert_eq!(requirement, EntropyRequirement::None);
    assert_eq!(
        reviewed.identity().network_id,
        Network::EthereumMainnet as u8
    );
    assert_eq!(reviewed.identity().evm_chain_id, 137);
}

#[cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]
#[test]
fn eth_personal_message_with_wrong_chain_fallback_defaults_mainnet() {
    let payload = common::eth_lab::request_map(b"personal message", 3, None);
    let (reviewed, _) = classify(
        &payload,
        context(
            UrTypeTag::EthSignRequest,
            b"eth-sign-request",
            Network::BitcoinTestnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("personal message has no payload chain ID");
    assert_eq!(
        reviewed.identity().network_id,
        Network::EthereumMainnet as u8
    );
}

#[cfg(feature = "chain-btc")]
#[test]
fn type_tag_mismatch_is_rejected_before_payload_parsing() {
    let error = classify(
        b"not-a-psbt",
        context(
            UrTypeTag::EthSignRequest,
            b"crypto-psbt",
            Network::EthereumMainnet,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect_err("the parsed tag must match the reviewed tag");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
}

#[test]
#[cfg(any(feature = "chain-btc", feature = "chain-eth", feature = "chain-xmr"))]
fn derived_account_commitment_is_stable_for_the_same_seed_and_source() {
    let (tag, type_bytes, payload, network) = account_probe();
    let first = classify(
        payload,
        context(
            tag,
            type_bytes,
            network,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("first classification");
    let second = classify(
        payload,
        context(
            tag,
            type_bytes,
            network,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("second classification");
    assert_eq!(
        first.0.identity().account_id,
        second.0.identity().account_id
    );
    assert_eq!(
        first.0.identity().account_id,
        Some(expected_account(&ZERO_SEED, registry::KEY_SOURCE_SEED))
    );
}

#[test]
#[cfg(any(feature = "chain-btc", feature = "chain-eth", feature = "chain-xmr"))]
fn derived_account_commitment_changes_with_seed_or_key_source() {
    let (tag, type_bytes, payload, network) = account_probe();
    let other_seed = [0x5a; 64];
    let base = classify(
        payload,
        context(
            tag,
            type_bytes,
            network,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("base classification");
    let changed_seed = classify(
        payload,
        context(
            tag,
            type_bytes,
            network,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &other_seed },
    )
    .expect("changed seed classification");
    let changed_source = classify(
        payload,
        context(
            tag,
            type_bytes,
            network,
            TailView::CAKE,
            registry::KEY_SOURCE_SESSION,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("changed source classification");
    assert_ne!(
        base.0.identity().account_id,
        changed_seed.0.identity().account_id
    );
    assert_ne!(
        base.0.identity().account_id,
        changed_source.0.identity().account_id
    );
}

#[test]
#[cfg(any(feature = "chain-btc", feature = "chain-eth", feature = "chain-xmr"))]
fn explicit_account_commitment_passes_through_unchanged() {
    let (tag, type_bytes, payload, network) = account_probe();
    let account = [0xa7; 32];
    let (reviewed, _) = classify(
        payload,
        context(
            tag,
            type_bytes,
            network,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            Some(account),
        ),
        SignInput::Seed { seed: &ZERO_SEED },
    )
    .expect("explicit account classification");
    assert_eq!(reviewed.identity().account_id, Some(account));
}

#[test]
#[cfg(any(feature = "chain-btc", feature = "chain-eth", feature = "chain-xmr"))]
fn undersized_output_cap_is_rejected_like_preflight() {
    let (tag, type_bytes, payload, network) = account_probe();
    let mut arena = [0u8; 0];
    let mut recs = vec![];
    let error = review_and_classify(
        payload,
        context(
            tag,
            type_bytes,
            network,
            TailView::CAKE,
            registry::KEY_SOURCE_SEED,
            None,
        ),
        SignInput::Seed { seed: &ZERO_SEED },
        ReviewDigest::from_canonical_segments(core::iter::empty()),
        SESSION,
        0,
        SIGN_OUTPUT_BUF_MAX_LEN - 1,
        Some(&mut arena),
        Some(&mut recs),
    )
    .expect_err("output policy is checked before entropy acquisition");
    assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
}
