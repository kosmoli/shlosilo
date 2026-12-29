//! Host-only Trezor KAT borrowings for Bitcoin.
//!
//! Pinned upstream: trezor-firmware@349bcae8571a2a92fd59d90b62ac912eb25049a5.
//! Native P2WPKH: core/tests/test_apps.bitcoin.segwit.bip143.native_p2wpkh.py
//!   ::TestSegwitBip143NativeP2WPKH::test_preimage_testdata (verified below).
//! P2SH-P2WPKH: core/tests/test_apps.bitcoin.segwit.bip143.p2wpkh_in_p2sh.py
//!   ::TestSegwitBip143::test_bip143_preimage_testdata (verified below).
//! Taproot: core/tests/test_apps.bitcoin.segwit.bip341.p2tr.py
//!   ::TestSegwitBip341P2TR::test_bip341, first 9-input mixed vector (verified below).
//!
//! The attack regressions use the checked-in real Sparrow PSBT and the public
//! review/preflight boundaries. Request-binding tests cover constructor payload
//! equality and request-digest commitment only; they do not claim coverage of
//! sign_prepared's runtime digest recheck. No production code is changed.

#![cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]

use shlosilo::bt_vec;
use shlosilo::business::review::{self, ReviewKeys, ReviewStyle, ReviewWorkspace};
use shlosilo::business::sign::{preflight, SignInput};
use shlosilo::canonical::TailView;
use shlosilo::chain::btc::p2wpkh::{segwit_sighash_p2wpkh, OutPoint, Transaction, TxIn, TxOut};
use shlosilo::chain::btc::psbt::{self, KvRec};
use shlosilo::chain::btc::taproot::{bip341_keypath_sighash, SpentOutput, TaprootSighashInput};
use shlosilo::curve_primitive::secp256k1::{base_mul, point_to_compressed};
use shlosilo::derivation::bip32_secp256k1::derive_from_seed;
use shlosilo::derivation::path::DerivationPath;
use shlosilo::encoding::{base58, ripemd160, sha256};
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::rng::identity::{registry, RequestIdentity, ReviewDigest, SessionIdentity};
use shlosilo::rng::request::{EntropyRequirement, ReviewError, ReviewedRequest};
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::types::wire_bytes::wire_slice;
use shlosilo::ur::ur_encode::UrTypeTag;

const ALCOHOL_SEED_HEX: &str = "1ebf38d0b1fc10ac12059141276c1b8b7a410ba43d04bbe9f3a371d884a304400b6a39fda34e5b282a3717663fb337954df3dadf802a4cba3d008d5e2988f70a";
const SPARROW_SIGNET: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
const OUR_FP: [u8; 4] = [0xf3, 0xb9, 0x96, 0x0b];
/// Published Sparrow BIP-39 seed used by the existing real-fixture tests.
const SPARROW_SEED: [u8; 64] = [
    0xd2, 0x5e, 0x11, 0x3e, 0x8f, 0x7b, 0xe9, 0x93, 0x6d, 0x67, 0xde, 0x81, 0xeb, 0x4d, 0x4b, 0xb9,
    0x47, 0x88, 0xb4, 0x8b, 0x39, 0xf8, 0x15, 0xf4, 0x8f, 0x79, 0xdc, 0x02, 0x9f, 0xed, 0xdc, 0x91,
    0x8d, 0x07, 0xf5, 0xac, 0x8f, 0xfb, 0xfb, 0x86, 0x51, 0x4c, 0x4a, 0x08, 0x24, 0xad, 0x18, 0x7c,
    0x5f, 0x6f, 0xc8, 0xb7, 0xc4, 0x3b, 0x29, 0x35, 0x63, 0x80, 0xaa, 0xea, 0xbc, 0x02, 0x67, 0xdc,
];
const ARENA: usize = 64 * 1024;
const RECS: usize = 256;
const NON_WITNESS_UTXO: u8 = 0x00;
const WITNESS_UTXO: u8 = 0x01;
const SIGHASH_ALL: u32 = 1;
const SIGHASH_ALL_TAPROOT: u8 = 0x00;

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd fixture hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("fixture hex"))
        .collect()
}

fn fixed<const N: usize>(s: &str) -> [u8; N] {
    let bytes = hex_decode(s);
    assert_eq!(bytes.len(), N, "fixed fixture hex length");
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

fn seed(hex: &str) -> [u8; 64] {
    fixed::<64>(hex)
}

/// Trezor's Python vectors store txids in display/reversed order; the Rust
/// transaction model hashes the internal byte order directly.
fn trezor_txid(display_hex: &str) -> [u8; 32] {
    let mut out = fixed::<32>(display_hex);
    out.reverse();
    out
}

fn txin(display_txid: &str, vout: u32, sequence: u32) -> TxIn<'static> {
    TxIn {
        prev_out: OutPoint {
            txid: trezor_txid(display_txid),
            vout,
        },
        script_sig: Vec::new().into(),
        sequence,
        witness: Vec::new(),
    }
}

/// Decode the upstream Base58Check address and construct only the P2PKH script.
/// This deliberately does not call a production address-to-script helper.
fn p2pkh_script_from_address(address: &str) -> Vec<u8> {
    let mut decoded = [0u8; 128];
    let len = base58::decode_check_into(address, &mut decoded).expect("Base58Check address");
    assert_eq!(len, 21, "mainnet P2PKH payload length");
    assert_eq!(decoded[0], 0x00, "mainnet P2PKH version");
    let mut script = Vec::with_capacity(25);
    script.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script.extend_from_slice(&decoded[1..21]);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

fn txout(address: &str, value: u64) -> TxOut<'static> {
    TxOut {
        value,
        script_pubkey: p2pkh_script_from_address(address).into(),
    }
}

fn compressed_pubkey(seed: &[u8; 64], path: &str) -> [u8; 33] {
    let path = DerivationPath::parse(path).expect("fixture derivation path");
    let sk = derive_from_seed(seed, &path).expect("derive fixture key");
    point_to_compressed(&base_mul(&sk))
}

fn hash160(pubkey: &[u8; 33]) -> [u8; 20] {
    let sha = sha256::hash(pubkey).expect("SHA-256 fixture pubkey");
    ripemd160::hash(&sha).expect("HASH160 fixture pubkey")
}

fn p2pkh_script_code(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut script = Vec::with_capacity(25);
    script.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script.extend_from_slice(pubkey_hash);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

#[test]
fn trezor_native_p2wpkh_bip143_sighash_matches() {
    // verified: upstream test_preimage_testdata, input index 1. The upstream
    // derives inp2.address_n = [1], so this KAT uses m/1.
    let seed = seed(ALCOHOL_SEED_HEX);
    let tx = Transaction {
        version: 1,
        inputs: bt_vec![
            txin(
                "9f96ade4b41d5433f4eda31e1738ec2b36f6e7d1420d94a6af99801a88f7f7ff",
                0,
                4294967278
            ),
            txin(
                "8ac60eb9575db5b2d987e29f301b5b819ea83a5c6579d282d189cc04b8e151ef",
                1,
                4294967295
            ),
        ],
        outputs: bt_vec![
            txout("1Cu32FVupVCgHkMMRJdYJugxwo2Aprgk7H", 112340000),
            txout("16TZ8J6Q5iZKBWizWzFAYnrsaox5Z5aBRV", 223450000),
        ],
        lock_time: 17,
    };
    let script_code = p2pkh_script_code(&hash160(&compressed_pubkey(&seed, "m/1")));
    let got = segwit_sighash_p2wpkh(&tx, 1, &script_code, 600_000_000, SIGHASH_ALL)
        .expect("native P2WPKH BIP-143 sighash");
    assert_eq!(
        got,
        fixed::<32>("2fa3f1351618b2532228d7182d3221d95c21fd3d496e7e22e9ded873cf022a8b")
    );
}

#[test]
fn trezor_p2sh_p2wpkh_bip143_sighash_matches() {
    // verified: upstream test_bip143_preimage_testdata.
    // The pinned upstream scripts.py::write_bip143_script_code_prefixed uses the
    // classic P2PKH scriptCode for P2SH-P2WPKH too.
    let seed = seed(ALCOHOL_SEED_HEX);
    let tx = Transaction {
        version: 1,
        inputs: bt_vec![txin(
            "77541aeb3c4dac9260b68f74f44c973081a9d4cb2ebe8038b2d70faa201b6bdb",
            1,
            4294967294
        )],
        outputs: bt_vec![
            txout("1Fyxts6r24DpEieygQiNnWxUdb18ANa5p7", 199996600),
            txout("1Q5YjKVj5yQWHBBsyEBamkfph3cA6G9KK8", 800000000),
        ],
        lock_time: 1170,
    };
    let script_code = p2pkh_script_code(&hash160(&compressed_pubkey(&seed, "m/0")));
    let got = segwit_sighash_p2wpkh(&tx, 0, &script_code, 1000000000, SIGHASH_ALL)
        .expect("P2SH-P2WPKH BIP-143 sighash");
    assert_eq!(
        got,
        fixed::<32>("6e28aca7041720995d4acf59bbda64eef5d6f23723d23f2e994757546674bbd9")
    );
}

struct TapInputSpec {
    txid: &'static str,
    vout: u32,
    amount: u64,
    script: &'static str,
    sequence: u32,
}

struct TapOutputSpec {
    amount: u64,
    script: &'static str,
}

// verified: first VECTORS entry in the pinned bip341.p2tr.py test.
const TAP_INPUTS: [TapInputSpec; 9] = [
    TapInputSpec {
        txid: "9c4e333b5f116359b5f5578fe4a74c6f58b3bab9d28149a583da86f6bf0ce27d",
        vout: 1,
        amount: 420000000,
        script: "512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343",
        sequence: 0,
    },
    TapInputSpec {
        txid: "99ddaf6d9b75447d5127e17312f6def68acba2d4f464d0e2ac93137bb5cab7d7",
        vout: 0,
        amount: 462000000,
        script: "5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3",
        sequence: 4294967295,
    },
    TapInputSpec {
        txid: "4218a419542757d960174457dc82e06b3613ac8ed2c528926833433883f5e1f8",
        vout: 0,
        amount: 294000000,
        script: "76a914751e76e8199196d454941c45d1b3a323f1433bd688ac",
        sequence: 4294967295,
    },
    TapInputSpec {
        txid: "3b8504d63a84a0fd1043e7ec832adaeeb7382a6d3ca762b10cb363aa809168f0",
        vout: 1,
        amount: 504000000,
        script: "5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e",
        sequence: 4294967294,
    },
    TapInputSpec {
        txid: "7a488f58881cecb2523690afcf22eb8892372bae018a125e1f006283a38c630c",
        vout: 0,
        amount: 630000000,
        script: "512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605",
        sequence: 4294967294,
    },
    TapInputSpec {
        txid: "50d0ac326d44a3a29358214139fecb8a7129aa2f2dbeb28e96aa6fc6bd496195",
        vout: 0,
        amount: 378000000,
        script: "00147dd65592d0ab2fe0d0257d571abf032cd9db93dc",
        sequence: 0,
    },
    TapInputSpec {
        txid: "3a013eb5a6a664585ddbc210e02147847cde7317c0ce4e056ee4f0f167a2ef81",
        vout: 1,
        amount: 672000000,
        script: "512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831",
        sequence: 0,
    },
    TapInputSpec {
        txid: "eebd075c693d6823dd39fe11e3a6d1993fdec6109860937d50624a3c9c6690a6",
        vout: 0,
        amount: 546000000,
        script: "51200f63ca2c7639b9bb4be0465cc0aa3ee78a0761ba5f5f7d6ff8eab340f09da561",
        sequence: 4294967295,
    },
    TapInputSpec {
        txid: "9e667967d1eb839b9b0a1fd17b2f29e838ff0240a83c61f896844377f8b57a72",
        vout: 1,
        amount: 588000000,
        script: "5120053690babeabbb7850c32eead0acf8df990ced79f7a31e358fabf2658b4bc587",
        sequence: 4294967295,
    },
];
const TAP_OUTPUTS: [TapOutputSpec; 2] = [
    TapOutputSpec {
        amount: 1000000000,
        script: "76a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac",
    },
    TapOutputSpec {
        amount: 3410000000,
        script: "ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f78bab962b",
    },
];

#[test]
fn trezor_bip341_first_mixed_vector_matches_both_sighashes() {
    // verified: upstream hash341 results for input 3 SIGHASH_ALL and input 4
    // SIGHASH_ALL_TAPROOT in the first 9-input mixed vector.
    let scripts: Vec<Vec<u8>> = TAP_INPUTS.iter().map(|i| hex_decode(i.script)).collect();
    let prevouts: Vec<([u8; 32], u32)> = TAP_INPUTS
        .iter()
        .map(|i| (trezor_txid(i.txid), i.vout))
        .collect();
    let sequences: Vec<u32> = TAP_INPUTS.iter().map(|i| i.sequence).collect();
    let spent_outputs: Vec<SpentOutput<'_>> = TAP_INPUTS
        .iter()
        .zip(&scripts)
        .map(|(i, script)| SpentOutput {
            value: i.amount,
            script_pubkey: script,
        })
        .collect();
    let output_scripts: Vec<Vec<u8>> = TAP_OUTPUTS.iter().map(|o| hex_decode(o.script)).collect();
    let tx_outputs: Vec<SpentOutput<'_>> = TAP_OUTPUTS
        .iter()
        .zip(&output_scripts)
        .map(|(o, script)| SpentOutput {
            value: o.amount,
            script_pubkey: script,
        })
        .collect();

    for (index, hash_type, expected) in [
        (
            3,
            SIGHASH_ALL as u8,
            "6ffd256e108685b41831385f57eebf2fca041bc6b5e607ea11b3e03d4cf9d9ba",
        ),
        (
            4,
            SIGHASH_ALL_TAPROOT,
            "9f90136737540ccc18707e1fd398ad222a1a7e4dd65cbfd22dbe4660191efa58",
        ),
    ] {
        let got = bip341_keypath_sighash(&TaprootSighashInput {
            tx_version: 2,
            locktime: 500000000,
            prevouts: &prevouts,
            sequences: &sequences,
            spent_outputs: &spent_outputs,
            tx_outputs: &tx_outputs,
            input_index: index,
            hash_type,
            annex_present: false,
            tapleaf_hash: None,
        })
        .unwrap_or_else(|error| panic!("input {index} hash_type {hash_type:#x}: {error:?}"));
        assert_eq!(got, fixed::<32>(expected), "input index {index}");
    }
}

fn review_psbt(bytes: &[u8]) -> Result<review::ReviewView, ShlosiloError> {
    let mut arena = vec![0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut typed_data = vec![0u8; 4096];
    review::build_request_with_style(
        ReviewKeys::Seed(&SPARROW_SEED),
        UrTypeTag::CryptoPsbt,
        bytes,
        Network::BitcoinTestnet,
        ReviewStyle::Legacy,
        Some(OUR_FP),
        ReviewWorkspace {
            arena: &mut arena,
            recs: &mut recs,
            typed_data: &mut typed_data,
            sign_ws: &mut [],
        },
    )
}

fn rewrite_with<R>(
    bytes: &[u8],
    mutate: impl FnOnce(&mut psbt::Psbt<'_>) -> Result<R, ShlosiloError>,
) -> Vec<u8> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut parsed = psbt::parse_psbt_any(bytes, Some(&mut arena), Some(&mut recs))
        .expect("real PSBT fixture parses");
    mutate(&mut parsed).expect("test mutation applies");
    psbt::serialize_psbt(&parsed).expect("mutated PSBT serializes")
}

fn btc_identity(payload: &[u8]) -> RequestIdentity<'_> {
    RequestIdentity {
        chain_id: registry::CHAIN_ID_BTC,
        network_id: Network::BitcoinTestnet as u8,
        evm_chain_id: 0,
        algorithm_id: registry::ALGORITHM_ID_ECDSA,
        tail_view: registry::TAIL_VIEW_NOT_APPLICABLE,
        key_source_id: registry::KEY_SOURCE_SEED,
        account_id: Some([0x41; 32]),
        derivation_path: &[],
        type_tag: b"crypto-psbt",
        payload,
    }
}

fn single_byte_mutated_fixture() -> Vec<u8> {
    let mut mutated = SPARROW_SIGNET.to_vec();
    let last = mutated.len() - 1;
    mutated[last] ^= 0x01;
    mutated
}

#[test]
fn review_constructor_rejects_request_identity_payload_mismatch() {
    // Constructor binding only: the request and identity payload must match
    // before a ReviewedRequest capability can be created.
    let original = SPARROW_SIGNET;
    let mutated = single_byte_mutated_fixture();
    let identity = btc_identity(original);
    let error = ReviewedRequest::review_with_digest(
        &mutated,
        identity,
        SignInput::Seed {
            seed: &SPARROW_SEED,
        },
        TailView::CAKE,
        ReviewDigest::from_canonical_segments(core::iter::empty()),
        SessionIdentity([0x53; 32]),
        9,
    )
    .expect_err("request and identity payload mismatch must be rejected");
    assert_eq!(error, ReviewError::RequestPayloadMismatch);
}

#[test]
fn request_digest_changes_after_single_field_mutation() {
    // Digest commitment only: identical identity fields with one payload byte
    // changed must produce different canonical request digests.
    let original = SPARROW_SIGNET;
    let mutated = single_byte_mutated_fixture();
    assert_eq!(original.len(), mutated.len());
    assert_eq!(
        original
            .iter()
            .zip(&mutated)
            .filter(|(before, after)| before != after)
            .count(),
        1,
        "the fixture mutation must change exactly one byte",
    );
    let original_digest = btc_identity(original)
        .request_digest()
        .expect("original request digest");
    let mutated_digest = btc_identity(&mutated)
        .request_digest()
        .expect("mutated request digest");
    assert_ne!(original_digest, mutated_digest);
}

#[test]
fn change_script_mutation_with_intact_derivation_record_is_rejected() {
    let original_record = {
        let mut arena = [0u8; ARENA];
        let mut recs = [KvRec::EMPTY; RECS];
        let parsed = psbt::parse_psbt_any(SPARROW_SIGNET, Some(&mut arena), Some(&mut recs))
            .expect("original Sparrow PSBT parses");
        psbt::get_output_derivation(parsed.output_map(1))
            .expect("derivation lookup")
            .expect("change output has a derivation record")
    };
    let mutated = rewrite_with(SPARROW_SIGNET, |parsed| {
        let mut script = wire_slice(&parsed.unsigned_tx.outputs[1].script_pubkey).to_vec();
        *script.last_mut().expect("non-empty change script") ^= 0x01;
        parsed.unsigned_tx.outputs[1].script_pubkey = script.into();
        Ok(())
    });
    {
        let mut arena = [0u8; ARENA];
        let mut recs = [KvRec::EMPTY; RECS];
        let parsed = psbt::parse_psbt_any(&mutated, Some(&mut arena), Some(&mut recs))
            .expect("mutated PSBT parses");
        assert_eq!(
            psbt::get_output_derivation(parsed.output_map(1)).expect("derivation lookup"),
            Some(original_record),
            "the canonical derivation record must remain intact",
        );
    }
    review_psbt(SPARROW_SIGNET).expect("original change fixture must review successfully");
    let error = review_psbt(&mutated)
        .err()
        .expect("change script mismatch must not review");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

fn reviewed_btc<'a>(payload: &'a [u8]) -> Result<ReviewedRequest<'a>, ReviewError> {
    let identity = btc_identity(payload);
    ReviewedRequest::review(
        payload,
        identity,
        SignInput::Seed {
            seed: &SPARROW_SEED,
        },
        TailView::CAKE,
        b"trezor-btc-kat-dual-utxo-amount-mutation",
        SessionIdentity([0x53; 32]),
        8,
    )
}

fn preflight_psbt(bytes: &[u8]) -> Result<EntropyRequirement, ShlosiloError> {
    let reviewed = reviewed_btc(bytes).expect("valid fixture request identity");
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
fn dual_utxo_witness_amount_mutation_is_rejected_by_review_and_preflight() {
    let (dual_index, old_amount) = {
        let mut arena = [0u8; ARENA];
        let mut recs = [KvRec::EMPTY; RECS];
        let parsed = psbt::parse_psbt_any(SPARROW_SIGNET, Some(&mut arena), Some(&mut recs))
            .expect("Sparrow fixture parses");
        let index = (0..parsed.unsigned_tx.inputs.len())
            .find(|index| {
                let map = parsed.input_map(*index);
                map.get(&[NON_WITNESS_UTXO]).is_some() && map.get(&[WITNESS_UTXO]).is_some()
            })
            .expect("a real input carries both UTXO fields");
        let witness = parsed
            .input_map(index)
            .get(&[WITNESS_UTXO])
            .expect("dual input has WITNESS_UTXO");
        assert!(witness.len() >= 8);
        let amount = u64::from_le_bytes(witness[..8].try_into().expect("8-byte amount"));
        (index, amount)
    };
    let mutated = rewrite_with(SPARROW_SIGNET, |parsed| {
        let current = parsed
            .input_map(dual_index)
            .get(&[WITNESS_UTXO])
            .expect("dual input has WITNESS_UTXO")
            .to_vec();
        assert!(current.len() >= 8);
        let new = old_amount
            .checked_add(1)
            .expect("fixture amount increment fits");
        let mut value = current;
        value[..8].copy_from_slice(&new.to_le_bytes());
        parsed.set_input_kv(dual_index, &[WITNESS_UTXO], &value)
    });
    {
        let mut arena = [0u8; ARENA];
        let mut recs = [KvRec::EMPTY; RECS];
        let parsed = psbt::parse_psbt_any(&mutated, Some(&mut arena), Some(&mut recs))
            .expect("amount-mutated PSBT parses");
        let map = parsed.input_map(dual_index);
        assert!(map.get(&[NON_WITNESS_UTXO]).is_some());
        let witness = map.get(&[WITNESS_UTXO]).expect("witness UTXO remains");
        assert!(witness.len() >= 8);
        let amount = u64::from_le_bytes(witness[..8].try_into().expect("8-byte amount"));
        assert_eq!(
            amount,
            old_amount + 1,
            "only the witness amount must change",
        );
        assert_eq!(
            psbt::utxo_evidence(map, &parsed.unsigned_tx.inputs[dual_index].prev_out),
            psbt::UtxoEvidence::Conflict,
        );
    }

    review_psbt(SPARROW_SIGNET).expect("original dual-UTXO fixture must review successfully");
    preflight_psbt(SPARROW_SIGNET).expect("original dual-UTXO fixture must preflight successfully");
    let review_error = review_psbt(&mutated)
        .err()
        .expect("review must reject the amount conflict");
    let preflight_error =
        preflight_psbt(&mutated).expect_err("preflight must reject the amount conflict");
    assert_eq!(
        (review_error.kind, preflight_error.kind),
        (
            ShlosiloErrorKind::EncodingInvalidFormat,
            ShlosiloErrorKind::EncodingInvalidFormat
        ),
        "dual-UTXO amount conflict must map to EncodingInvalidFormat at both boundaries",
    );
}
