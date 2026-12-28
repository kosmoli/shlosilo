//! BTC review input provenance, source-account facts, and approved warnings.
//!
//! Real Sparrow fixtures are mutated through the production PSBT parser/writer.
//! Expected rows come from the frozen Task 2.3 contract, not from renderer output.

#![cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]

use shlosilo::business::review::{
    self, flag, ReviewKeys, ReviewStyle, ReviewView, ReviewWorkspace,
};
use shlosilo::chain::btc::psbt::{self, KvRec};
use shlosilo::derivation::path::DerivationPath;
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::types::wire_bytes::wire_slice;
use shlosilo::ur::ur_encode::UrTypeTag;

const SPARROW_SIGNET: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
const SPARROW_SIGNET_P2TR: &[u8] = include_bytes!("fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");
const OUR_FP: [u8; 4] = [0xf3, 0xb9, 0x96, 0x0b];
/// Published Sparrow BIP-39 seed (entropy f284fb6c…b22916, empty passphrase).
const SPARROW_SEED: [u8; 64] = [
    0xd2, 0x5e, 0x11, 0x3e, 0x8f, 0x7b, 0xe9, 0x93, 0x6d, 0x67, 0xde, 0x81, 0xeb, 0x4d, 0x4b, 0xb9,
    0x47, 0x88, 0xb4, 0x8b, 0x39, 0xf8, 0x15, 0xf4, 0x8f, 0x79, 0xdc, 0x02, 0x9f, 0xed, 0xdc, 0x91,
    0x8d, 0x07, 0xf5, 0xac, 0x8f, 0xfb, 0xfb, 0x86, 0x51, 0x4c, 0x4a, 0x08, 0x24, 0xad, 0x18, 0x7c,
    0x5f, 0x6f, 0xc8, 0xb7, 0xc4, 0x3b, 0x29, 0x35, 0x63, 0x80, 0xaa, 0xea, 0xbc, 0x02, 0x67, 0xdc,
];
const ARENA: usize = 64 * 1024;
const RECS: usize = 256;

fn review_with(
    keys: ReviewKeys<'_>,
    style: ReviewStyle,
    bytes: &[u8],
    supplied_fp: Option<[u8; 4]>,
) -> Result<ReviewView, ShlosiloError> {
    let mut arena = vec![0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut typed_data = vec![0u8; 4096];
    review::build_request_with_style(
        keys,
        UrTypeTag::CryptoPsbt,
        bytes,
        Network::BitcoinTestnet,
        style,
        supplied_fp,
        ReviewWorkspace {
            arena: &mut arena,
            recs: &mut recs,
            typed_data: &mut typed_data,
            sign_ws: &mut [],
        },
    )
}

fn review_keyed_legacy(bytes: &[u8]) -> Result<ReviewView, ShlosiloError> {
    review_with(
        ReviewKeys::Seed(&SPARROW_SEED),
        ReviewStyle::Legacy,
        bytes,
        Some(OUR_FP),
    )
}

fn review_keyed_unified(bytes: &[u8]) -> Result<ReviewView, ShlosiloError> {
    review_with(
        ReviewKeys::Seed(&SPARROW_SEED),
        ReviewStyle::Unified,
        bytes,
        Some(OUR_FP),
    )
}

fn review_unkeyed_legacy(
    bytes: &[u8],
    supplied_fp: Option<[u8; 4]>,
) -> Result<ReviewView, ShlosiloError> {
    review_with(ReviewKeys::None, ReviewStyle::Legacy, bytes, supplied_fp)
}

fn lines(view: &ReviewView) -> Vec<&str> {
    view.lines().iter().map(|line| line.as_str()).collect()
}

fn rewrite_with<R>(
    bytes: &[u8],
    mutate: impl FnOnce(&mut psbt::Psbt<'_>) -> Result<R, ShlosiloError>,
) -> Vec<u8> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut parsed = psbt::parse_psbt_any(bytes, Some(&mut arena), Some(&mut recs))
        .expect("fixture parses before mutation");
    mutate(&mut parsed).expect("test mutation applies");
    psbt::serialize_psbt(&parsed).expect("mutated PSBT serializes")
}

fn input_derivation_keys(parsed: &psbt::Psbt<'_>, input: usize) -> Vec<Vec<u8>> {
    parsed
        .input_map(input)
        .iter()
        .filter(|kv| matches!(kv.key.first(), Some(0x06) | Some(0x16)))
        .map(|kv| kv.key.to_vec())
        .collect()
}

fn without_input_derivations(bytes: &[u8]) -> Vec<u8> {
    rewrite_with(bytes, |parsed| {
        for input in 0..parsed.unsigned_tx.inputs.len() {
            for key in input_derivation_keys(parsed, input) {
                parsed.remove_input_kv(input, &key)?;
            }
        }
        Ok(())
    })
}

fn witness_only_sparrow() -> Vec<u8> {
    rewrite_with(SPARROW_SIGNET, |parsed| parsed.remove_input_kv(0, &[0x00]))
}

fn with_partial_sig(bytes: &[u8]) -> Vec<u8> {
    rewrite_with(bytes, |parsed| {
        let record_key = parsed
            .input_map(0)
            .iter()
            .find(|kv| kv.key.first() == Some(&0x06))
            .map(|kv| kv.key.to_vec());
        let key = match record_key {
            Some(record_key) => {
                let mut key = vec![0x02];
                key.extend_from_slice(&record_key[1..]);
                key
            }
            None => vec![0x02; 34],
        };
        parsed.set_input_kv(0, &key, &[0x30, 0x01, 0x01])
    })
}

fn foreign_fingerprint_with_key_mismatch() -> Vec<u8> {
    rewrite_with(SPARROW_SIGNET, |parsed| {
        let (mut key, mut value) = parsed
            .input_map(0)
            .iter()
            .find(|kv| kv.key.first() == Some(&0x06))
            .map(|kv| (kv.key.to_vec(), kv.value.to_vec()))
            .expect("Sparrow input has a standard derivation record");
        parsed.remove_input_kv(0, &key)?;
        key[1] ^= 0x01;
        value[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        parsed.set_input_kv(0, &key, &value)
    })
}

fn keyed_input_pubkey_mismatch() -> Vec<u8> {
    rewrite_with(SPARROW_SIGNET, |parsed| {
        let (key, value) = parsed
            .input_map(0)
            .iter()
            .find(|kv| kv.key.first() == Some(&0x06))
            .map(|kv| (kv.key.to_vec(), kv.value.to_vec()))
            .expect("Sparrow input has a standard derivation record");
        parsed.remove_input_kv(0, &key)?;
        let mut mismatched = key;
        mismatched[1] ^= 0x01;
        parsed.set_input_kv(0, &mismatched, &value)
    })
}

fn keyed_input_script_mismatch() -> Vec<u8> {
    rewrite_with(&witness_only_sparrow(), |parsed| {
        let mut witness = parsed
            .input_map(0)
            .get(&[0x01])
            .expect("witness-only fixture has WITNESS_UTXO")
            .to_vec();
        *witness
            .last_mut()
            .expect("P2WPKH witness UTXO carries a script") ^= 0x01;
        parsed.set_input_kv(0, &[0x01], &witness)
    })
}

fn taproot_with_second_account() -> Vec<u8> {
    rewrite_with(SPARROW_SIGNET_P2TR, |parsed| {
        let path = DerivationPath::parse("m/86'/1'/1'/0/1").expect("valid second account path");
        let secret = shlosilo::derivation::bip32_secp256k1::derive_from_seed(&SPARROW_SEED, &path)
            .expect("derive second account input key");
        let compressed = shlosilo::curve_primitive::secp256k1::point_to_compressed(
            &shlosilo::curve_primitive::secp256k1::base_mul(&secret),
        );
        let mut x_only = [0u8; 32];
        x_only.copy_from_slice(&compressed[1..]);

        let old_key = parsed
            .input_map(1)
            .iter()
            .find(|kv| kv.key.first() == Some(&0x16))
            .map(|kv| kv.key.to_vec())
            .expect("second Taproot input has a derivation record");
        parsed.remove_input_kv(1, &old_key)?;

        let mut key = vec![0x16];
        key.extend_from_slice(&x_only);
        let mut value = vec![0x00];
        value.extend_from_slice(&OUR_FP);
        for element in path.as_slice() {
            value.extend_from_slice(&element.0.to_le_bytes());
        }
        parsed.set_input_kv(1, &key, &value)?;
        parsed.set_input_kv(1, &[0x17], &x_only)?;

        let output_key = shlosilo::chain::btc::taproot::compute_output_key(&x_only)
            .expect("derive keypath output key");
        let output_compressed =
            shlosilo::curve_primitive::secp256k1::point_to_compressed(&output_key);
        let old_witness = parsed
            .input_map(1)
            .get(&[0x01])
            .expect("second Taproot input has WITNESS_UTXO")
            .to_vec();
        assert_eq!(old_witness.len(), 8 + 1 + 34);
        let mut witness = old_witness[..8].to_vec();
        witness.push(34);
        witness.push(0x51);
        witness.push(0x20);
        witness.extend_from_slice(&output_compressed[1..]);
        parsed.set_input_kv(1, &[0x01], &witness)
    })
}

fn taproot_record_key_mismatch_with_aligned_script() -> Vec<u8> {
    rewrite_with(SPARROW_SIGNET_P2TR, |parsed| {
        let (old_key, old_value) = parsed
            .input_map(0)
            .iter()
            .find(|kv| kv.key.first() == Some(&0x16))
            .map(|kv| (kv.key.to_vec(), kv.value.to_vec()))
            .expect("first Taproot input has a derivation record");
        let mismatched_path =
            DerivationPath::parse("m/86'/1'/0'/0/1").expect("valid mismatched-key path");
        let mismatched_secret = shlosilo::derivation::bip32_secp256k1::derive_from_seed(
            &SPARROW_SEED,
            &mismatched_path,
        )
        .expect("derive mismatched record key");
        let mismatched_compressed = shlosilo::curve_primitive::secp256k1::point_to_compressed(
            &shlosilo::curve_primitive::secp256k1::base_mul(&mismatched_secret),
        );
        let mut mismatched_x = [0u8; 32];
        mismatched_x.copy_from_slice(&mismatched_compressed[1..]);

        parsed.remove_input_kv(0, &old_key)?;
        let mut new_key = vec![0x16];
        new_key.extend_from_slice(&mismatched_x);
        parsed.set_input_kv(0, &new_key, &old_value)?;
        parsed.set_input_kv(0, &[0x17], &mismatched_x)?;

        let output_key = shlosilo::chain::btc::taproot::compute_output_key(&mismatched_x)
            .expect("derive aligned keypath output key");
        let output_compressed =
            shlosilo::curve_primitive::secp256k1::point_to_compressed(&output_key);
        let old_witness = parsed
            .input_map(0)
            .get(&[0x01])
            .expect("first Taproot input has WITNESS_UTXO")
            .to_vec();
        assert_eq!(old_witness.len(), 8 + 1 + 34);
        let mut witness = old_witness[..8].to_vec();
        witness.push(34);
        witness.push(0x51);
        witness.push(0x20);
        witness.extend_from_slice(&output_compressed[1..]);
        parsed.set_input_kv(0, &[0x01], &witness)
    })
}

#[test]
fn keyed_legacy_real_sparrow_reports_internal_source_account() {
    let view = review_keyed_legacy(SPARROW_SIGNET).expect("keyed Legacy review builds");
    assert_eq!(
        &lines(&view)[..3],
        [
            "IN 1 / OUT 2",
            "INPUTS INTERNAL 1 EXTERNAL 0 UNVERIFIED 0 PRESIGNED 0",
            "ACCOUNT M/84'/1'/0'",
        ],
        "lines = {:?}",
        lines(&view)
    );
    assert!(!lines(&view).contains(&"ACCOUNT UNKNOWN"));
}

#[test]
fn keyed_unified_real_sparrow_reports_internal_source_account() {
    let view = review_keyed_unified(SPARROW_SIGNET).expect("keyed Unified review builds");
    assert_eq!(
        &lines(&view)[..3],
        [
            "BITCOIN",
            "IN 1 / OUT 2",
            "INPUTS INTERNAL 1 EXTERNAL 0 UNVERIFIED 0 PRESIGNED 0",
        ],
        "lines = {:?}",
        lines(&view)
    );
    assert_eq!(lines(&view)[3], "ACCOUNT M/84'/1'/0'");
}

#[test]
fn keyed_taproot_real_fixture_reports_common_account() {
    let view = review_keyed_unified(SPARROW_SIGNET_P2TR).expect("keyed Taproot review builds");
    assert_eq!(
        &lines(&view)[..4],
        [
            "BITCOIN",
            "IN 2 / OUT 2",
            "INPUTS INTERNAL 2 EXTERNAL 0 UNVERIFIED 0 PRESIGNED 0",
            "ACCOUNT M/86'/1'/0'",
        ],
        "lines = {:?}",
        lines(&view)
    );
    assert!(!lines(&view).contains(&"WARN: MULTIPLE ACCOUNTS"));
}

#[test]
fn keyed_missing_record_is_verified_external() {
    let external = without_input_derivations(SPARROW_SIGNET);
    let view = review_keyed_legacy(&external).expect("external verified review builds");
    assert_eq!(
        &lines(&view)[..3],
        [
            "IN 1 / OUT 2",
            "INPUTS INTERNAL 0 EXTERNAL 1 UNVERIFIED 0 PRESIGNED 0",
            "ACCOUNT UNKNOWN",
        ],
        "lines = {:?}",
        lines(&view)
    );
    assert!(!lines(&view).contains(&"WARN: UNVERIFIED EXTERNAL INPUT"));
    assert_eq!(view.flags & flag::MULTIPLE_ACCOUNTS, 0);
}

#[test]
fn keyed_witness_only_missing_record_is_unverified_external() {
    let external = without_input_derivations(&witness_only_sparrow());
    let view = review_keyed_legacy(&external).expect("external declared review builds");
    assert_eq!(
        &lines(&view)[..3],
        [
            "IN 1 / OUT 2",
            "INPUTS INTERNAL 0 EXTERNAL 0 UNVERIFIED 1 PRESIGNED 0",
            "ACCOUNT UNKNOWN",
        ],
        "lines = {:?}",
        lines(&view)
    );
    assert!(lines(&view).contains(&"WARN: UNVERIFIED EXTERNAL INPUT"));
    assert!(lines(&view).contains(&"FEE >= 70 SATS"));
    assert_ne!(view.flags & flag::UNVERIFIED_EXTERNAL_INPUT, 0);
}

#[test]
fn keyed_presigned_external_takes_precedence_over_evidence_kind() {
    let verified = with_partial_sig(&without_input_derivations(SPARROW_SIGNET));
    let declared = with_partial_sig(&without_input_derivations(&witness_only_sparrow()));
    for bytes in [&verified, &declared] {
        let view = review_keyed_legacy(bytes).expect("presigned external review builds");
        assert_eq!(
            &lines(&view)[..3],
            [
                "IN 1 / OUT 2",
                "INPUTS INTERNAL 0 EXTERNAL 0 UNVERIFIED 0 PRESIGNED 1",
                "ACCOUNT UNKNOWN",
            ],
            "lines = {:?}",
            lines(&view)
        );
        assert!(!lines(&view).contains(&"WARN: UNVERIFIED EXTERNAL INPUT"));
        assert_eq!(view.flags & flag::UNVERIFIED_EXTERNAL_INPUT, 0);
    }
}

#[test]
fn every_approved_signature_field_marks_external_input_presigned() {
    let external = without_input_derivations(SPARROW_SIGNET);
    for key in [
        vec![0x02; 34],
        vec![0x07],
        vec![0x08],
        vec![0x13],
        vec![0x14; 65],
    ] {
        let bytes = rewrite_with(&external, |parsed| parsed.set_input_kv(0, &key, &[0x01]));
        let view = review_keyed_legacy(&bytes).expect("signature-bearing external review builds");
        assert_eq!(
            lines(&view)[1],
            "INPUTS INTERNAL 0 EXTERNAL 0 UNVERIFIED 0 PRESIGNED 1",
            "field {:?}: {:?}",
            key[0],
            lines(&view)
        );
    }
}

#[test]
fn keyed_presigned_internal_remains_internal() {
    let view = review_keyed_legacy(&with_partial_sig(SPARROW_SIGNET))
        .expect("presigned internal review builds");
    assert_eq!(
        lines(&view)[1],
        "INPUTS INTERNAL 1 EXTERNAL 0 UNVERIFIED 0 PRESIGNED 0"
    );
    assert_eq!(lines(&view)[2], "ACCOUNT M/84'/1'/0'");
}

#[test]
fn unkeyed_review_preserves_fingerprint_path_compatibility() {
    let internal = review_unkeyed_legacy(SPARROW_SIGNET, Some(OUR_FP))
        .expect("unkeyed fingerprint/path review builds");
    assert_eq!(
        lines(&internal)[1],
        "INPUTS INTERNAL 1 EXTERNAL 0 UNVERIFIED 0 PRESIGNED 0"
    );
    assert_eq!(lines(&internal)[2], "ACCOUNT M/84'/1'/0'");

    let external = review_unkeyed_legacy(SPARROW_SIGNET, None)
        .expect("unkeyed review without a fingerprint builds");
    assert_eq!(
        lines(&external)[1],
        "INPUTS INTERNAL 0 EXTERNAL 1 UNVERIFIED 0 PRESIGNED 0"
    );
    assert_eq!(lines(&external)[2], "ACCOUNT UNKNOWN");
}

#[test]
fn keyed_input_pubkey_mismatch_is_ownership_mismatch() {
    let error = review_keyed_legacy(&keyed_input_pubkey_mismatch())
        .err()
        .expect("a possibly-owned input key mismatch must fail closed");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn keyed_input_script_mismatch_is_ownership_mismatch() {
    let error = review_keyed_legacy(&keyed_input_script_mismatch())
        .err()
        .expect("a possibly-owned input script mismatch must fail closed");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn keyed_taproot_input_script_mismatch_is_ownership_mismatch() {
    let mismatched = rewrite_with(SPARROW_SIGNET_P2TR, |parsed| {
        let mut witness = parsed
            .input_map(0)
            .get(&[0x01])
            .expect("Taproot fixture has WITNESS_UTXO")
            .to_vec();
        *witness
            .last_mut()
            .expect("P2TR witness UTXO carries a script") ^= 0x01;
        parsed.set_input_kv(0, &[0x01], &witness)
    });
    let error = review_keyed_unified(&mismatched)
        .err()
        .expect("a possibly-owned Taproot input script mismatch must fail closed");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn keyed_taproot_record_key_mismatch_with_aligned_script_is_ownership_mismatch() {
    let bytes = taproot_record_key_mismatch_with_aligned_script();
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let parsed = psbt::parse_psbt_any(&bytes, Some(&mut arena), Some(&mut recs))
        .expect("aligned-script fixture parses");
    let original_path =
        DerivationPath::parse("m/86'/1'/0'/0/0").expect("valid original input path");
    let mismatched_path =
        DerivationPath::parse("m/86'/1'/0'/0/1").expect("valid mismatched-key path");
    let mismatched_secret =
        shlosilo::derivation::bip32_secp256k1::derive_from_seed(&SPARROW_SEED, &mismatched_path)
            .expect("derive expected mismatched key");
    let mismatched_compressed = shlosilo::curve_primitive::secp256k1::point_to_compressed(
        &shlosilo::curve_primitive::secp256k1::base_mul(&mismatched_secret),
    );
    let mut mismatched_x = [0u8; 32];
    mismatched_x.copy_from_slice(&mismatched_compressed[1..]);

    let (fingerprint, record) = psbt::get_tap_bip32_derivation(parsed.input_map(0))
        .expect("canonical Taproot lookup")
        .expect("mutated record is observed");
    assert_eq!(
        fingerprint, OUR_FP,
        "original fingerprint must be preserved"
    );
    assert_eq!(
        record.key_x, mismatched_x,
        "record key must be the mismatched key"
    );
    assert_eq!(record.depth as usize, original_path.len());
    for (actual, expected) in record.elements[..record.depth as usize]
        .iter()
        .zip(original_path.as_slice())
    {
        assert_eq!(*actual, expected.0, "original path must be preserved");
    }

    let original_secret =
        shlosilo::derivation::bip32_secp256k1::derive_from_seed(&SPARROW_SEED, &original_path)
            .expect("derive original path key");
    let original_compressed = shlosilo::curve_primitive::secp256k1::point_to_compressed(
        &shlosilo::curve_primitive::secp256k1::base_mul(&original_secret),
    );
    let mut original_x = [0u8; 32];
    original_x.copy_from_slice(&original_compressed[1..]);
    assert_ne!(
        mismatched_x, original_x,
        "record key must differ from the key derived at the preserved path"
    );
    assert_eq!(
        parsed.input_map(0).get(&[0x17]),
        Some(mismatched_x.as_slice()),
        "TAP_INTERNAL_KEY must select the mismatched record key"
    );

    let (_amount, spent_script) = psbt::decode_witness_utxo(
        parsed
            .input_map(0)
            .get(&[0x01])
            .expect("aligned-script fixture has WITNESS_UTXO"),
    )
    .expect("production parser reads the witness UTXO");
    let output_key = shlosilo::chain::btc::taproot::compute_output_key(&mismatched_x)
        .expect("derive expected aligned output key");
    let output_compressed = shlosilo::curve_primitive::secp256k1::point_to_compressed(&output_key);
    let mut expected_script = [0u8; 34];
    expected_script[0] = 0x51;
    expected_script[1] = 0x20;
    expected_script[2..].copy_from_slice(&output_compressed[1..]);
    assert_eq!(
        wire_slice(&spent_script),
        expected_script,
        "spent script must align with the mismatched record key"
    );

    let error = review_keyed_legacy(&bytes)
        .err()
        .expect("record key/path mismatch must fail closed even when the script aligns");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn malformed_standard_input_derivation_is_refused() {
    let malformed = rewrite_with(SPARROW_SIGNET, |parsed| {
        let (key, mut value) = parsed
            .input_map(0)
            .iter()
            .find(|kv| kv.key.first() == Some(&0x06))
            .map(|kv| (kv.key.to_vec(), kv.value.to_vec()))
            .expect("Sparrow input has a standard derivation record");
        value.push(0xaa);
        parsed.set_input_kv(0, &key, &value)
    });
    let error = review_keyed_legacy(&malformed)
        .err()
        .expect("a partial path element must not be classified");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn foreign_fingerprint_is_external_without_seed_proof() {
    let view = review_keyed_legacy(&foreign_fingerprint_with_key_mismatch())
        .expect("foreign input records stay external");
    assert_eq!(
        lines(&view)[1],
        "INPUTS INTERNAL 0 EXTERNAL 1 UNVERIFIED 0 PRESIGNED 0"
    );
    assert_eq!(lines(&view)[2], "ACCOUNT UNKNOWN");
}

#[test]
fn conflicting_internal_accounts_warn_and_hide_account() {
    let bytes = taproot_with_second_account();
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let parsed = psbt::parse_psbt_any(&bytes, Some(&mut arena), Some(&mut recs))
        .expect("conflicting-account fixture parses");
    let (_fp, second) = psbt::get_tap_bip32_derivation(parsed.input_map(1))
        .expect("canonical Taproot lookup")
        .expect("second input record is observed");
    assert_eq!(second.elements[2], 0x8000_0001);
    assert_ne!(
        parsed.unsigned_tx.inputs[1].prev_out.txid, parsed.unsigned_tx.inputs[0].prev_out.txid,
        "fixture keeps distinct prevouts"
    );

    let view = review_keyed_unified(&bytes).expect("conflicting-account review builds");
    let rendered = lines(&view);
    let in_out = rendered
        .iter()
        .position(|line| *line == "IN 2 / OUT 2")
        .expect("input/output row is present");
    assert_eq!(
        &rendered[in_out + 1..in_out + 3],
        [
            "INPUTS INTERNAL 2 EXTERNAL 0 UNVERIFIED 0 PRESIGNED 0",
            "ACCOUNT UNKNOWN",
        ],
        "lines = {rendered:?}"
    );
    assert!(rendered.contains(&"WARN: MULTIPLE ACCOUNTS"));
    assert_ne!(view.flags & flag::MULTIPLE_ACCOUNTS, 0);
}
