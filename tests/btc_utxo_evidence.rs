//! UTXO evidence, dialect policy, and checked BTC fee regressions.
//!
//! The two fixtures are real wallet artifacts: Bitcoin Core's regtest P2PKH
//! PSBT carries a full NON_WITNESS_UTXO, while the checked-in Sparrow signet
//! PSBT carries both UTXO fields. Tests derive witness-only and dual-UTXO
//! shapes from these real artifacts without modifying the fixture files.

#![cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]

use shlosilo::business::review::{self, ReviewKeys, ReviewStyle, ReviewView, ReviewWorkspace};
use shlosilo::business::sign::SignInput;
use shlosilo::chain::btc::psbt::{self, KvRec};
use shlosilo::chain::btc::summary::MAX_MONEY_SATS;
use shlosilo::encoding::cbor;
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::types::wire_bytes::wire_slice;
use shlosilo::ur::ur_encode::UrTypeTag;

#[allow(dead_code)]
#[path = "common/capability_sign.rs"]
mod capability_sign;

const CORE_P2PKH: &[u8] = include_bytes!("fixtures/core_regtest_p2pkh_1in1out.psbt");
const SPARROW_SIGNET: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
const ENTROPY: [u8; 16] = [
    0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29, 0x16,
];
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

fn full_tx_utxo(bytes: &[u8]) -> (shlosilo::chain::btc::p2wpkh::OutPoint, u64, Vec<u8>) {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let parsed = psbt::parse_psbt_any(bytes, Some(&mut arena), Some(&mut recs))
        .expect("full-tx fixture parses");
    let prev_out = parsed.unsigned_tx.inputs[0].prev_out.clone();
    let (amount, script) = psbt::get_utxo_non_witness(parsed.input_map(0), &prev_out)
        .expect("fixture carries a bound full transaction");
    (prev_out, amount, wire_slice(&script).to_vec())
}

fn evidence_of(bytes: &[u8]) -> psbt::UtxoEvidence {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let parsed = psbt::parse_psbt_any(bytes, Some(&mut arena), Some(&mut recs))
        .expect("fixture parses before evidence classification");
    let prev_out = parsed.unsigned_tx.inputs[0].prev_out.clone();
    psbt::utxo_evidence(parsed.input_map(0), &prev_out)
}

fn witness_value(amount: u64, script: &[u8]) -> Vec<u8> {
    let mut value = Vec::with_capacity(8 + 1 + script.len());
    value.extend_from_slice(&amount.to_le_bytes());
    assert!(
        script.len() < 0xfd,
        "test scripts use one-byte compact sizes"
    );
    value.push(script.len() as u8);
    value.extend_from_slice(script);
    value
}

fn with_dual_utxo(amount_delta: i64, corrupt_script: bool) -> Vec<u8> {
    rewrite_with(CORE_P2PKH, |parsed| {
        let prev_out = parsed.unsigned_tx.inputs[0].prev_out.clone();
        let (full_amount, full_script) = psbt::get_utxo_non_witness(parsed.input_map(0), &prev_out)
            .expect("Core fixture carries NON_WITNESS_UTXO");
        let full_script = wire_slice(&full_script).to_vec();
        let mut witness_script = full_script.clone();
        if corrupt_script {
            *witness_script
                .last_mut()
                .expect("P2PKH script is non-empty") ^= 1;
        }
        let witness_amount = if amount_delta >= 0 {
            full_amount
                .checked_add(amount_delta as u64)
                .expect("test amount delta fits")
        } else {
            full_amount
                .checked_sub(amount_delta.unsigned_abs())
                .expect("test amount delta fits")
        };
        parsed.set_input_kv(
            0,
            &[WITNESS_UTXO],
            &witness_value(witness_amount, &witness_script),
        )
    })
}

fn without_utxos(bytes: &[u8]) -> Vec<u8> {
    rewrite_with(bytes, |parsed| {
        parsed.remove_input_kv(0, &[NON_WITNESS_UTXO])?;
        parsed.remove_input_kv(0, &[WITNESS_UTXO])
    })
}

/// The checked-in Sparrow artifact carries both UTXO fields on this branch.
/// Remove only the full transaction to exercise the witness-only shape while
/// keeping every other byte derived from the real fixture.
fn witness_only_sparrow() -> Vec<u8> {
    rewrite_with(SPARROW_SIGNET, |parsed| {
        parsed.remove_input_kv(0, &[NON_WITNESS_UTXO])
    })
}

fn with_output_value(bytes: &[u8], value: u64) -> Vec<u8> {
    rewrite_with(bytes, |parsed| {
        parsed.unsigned_tx.outputs[0].value = value;
        Ok(())
    })
}

fn with_witness_amount(bytes: &[u8], amount: u64) -> Vec<u8> {
    rewrite_with(bytes, |parsed| {
        let current = parsed
            .input_map(0)
            .get(&[WITNESS_UTXO])
            .expect("Sparrow fixture carries WITNESS_UTXO")
            .to_vec();
        assert!(current.len() >= 8);
        let mut value = current;
        value[..8].copy_from_slice(&amount.to_le_bytes());
        parsed.set_input_kv(0, &[WITNESS_UTXO], &value)
    })
}

fn output_total(bytes: &[u8]) -> u64 {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let parsed = psbt::parse_psbt_any(bytes, Some(&mut arena), Some(&mut recs))
        .expect("fixture parses before output summation");
    parsed
        .unsigned_tx
        .outputs
        .iter()
        .try_fold(0u64, |total, output| total.checked_add(output.value))
        .expect("fixture output total fits u64")
}

fn review_with(
    keys: ReviewKeys<'_>,
    type_tag: UrTypeTag,
    bytes: &[u8],
) -> Result<ReviewView, ShlosiloError> {
    let mut arena = vec![0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut typed_data = vec![0u8; 4096];
    review::build_request_with_style(
        keys,
        type_tag,
        bytes,
        Network::BitcoinTestnet,
        ReviewStyle::Legacy,
        None,
        ReviewWorkspace {
            arena: &mut arena,
            recs: &mut recs,
            typed_data: &mut typed_data,
            sign_ws: &mut [],
        },
    )
}

fn review_unkeyed(type_tag: UrTypeTag, bytes: &[u8]) -> Result<ReviewView, ShlosiloError> {
    review_with(ReviewKeys::None, type_tag, bytes)
}

fn review_keyed(type_tag: UrTypeTag, bytes: &[u8]) -> Result<ReviewView, ShlosiloError> {
    review_with(ReviewKeys::Seed(&SPARROW_SEED), type_tag, bytes)
}

fn lines(view: &ReviewView) -> Vec<&str> {
    view.lines().iter().map(|line| line.as_str()).collect()
}

fn sign_with_tag(
    type_tag: UrTypeTag,
    bytes: &[u8],
    out: &mut [u8],
) -> Result<usize, ShlosiloError> {
    let mnemonic = Mnemonic::from_entropy(&ENTROPY).expect("valid fixture mnemonic");
    let payload = cbor::encode_bytes(bytes);
    capability_sign::sign(
        SignInput::Mnemonic {
            mnemonic,
            passphrase: b"",
        },
        type_tag,
        &payload,
        &[],
        out,
    )
}

fn assert_sign_refuses(type_tag: UrTypeTag, bytes: &[u8], expected: ShlosiloErrorKind) {
    let mut out = vec![0xa5; bytes.len() + 4096];
    let before = out.clone();
    let error = sign_with_tag(type_tag, bytes, &mut out)
        .expect_err("capability signing must refuse before publishing an artifact");
    assert_eq!(error.kind, expected);
    assert_eq!(
        out, before,
        "refusal must leave the caller output untouched"
    );
}

#[test]
fn capability_signing_positive_controls_accept_real_fixtures() {
    let mut out = vec![0u8; CORE_P2PKH.len() + 4096];
    let core = sign_with_tag(UrTypeTag::CryptoPsbt, CORE_P2PKH, &mut out);
    assert!(core.is_ok(), "core fixture signing failed: {core:?}");
    let mut out = vec![0u8; SPARROW_SIGNET.len() + 4096];
    let sparrow = sign_with_tag(UrTypeTag::CryptoPsbt, SPARROW_SIGNET, &mut out);
    assert!(
        sparrow.is_ok(),
        "Sparrow fixture signing failed: {sparrow:?}"
    );
    let mut out = vec![0u8; CORE_P2PKH.len() + 4096];
    let legacy = sign_with_tag(UrTypeTag::Psbt, CORE_P2PKH, &mut out);
    assert!(legacy.is_ok(), "legacy fixture signing failed: {legacy:?}");
}

#[test]
fn full_tx_only_is_verified_non_witness_evidence() {
    let (_, amount, script) = full_tx_utxo(CORE_P2PKH);
    assert_eq!(amount, 50_000_000);
    assert_eq!(script.len(), 25, "the real Core prevout is P2PKH");
    assert_eq!(
        evidence_of(CORE_P2PKH),
        psbt::UtxoEvidence::VerifiedNonWitness
    );
}

#[test]
fn witness_only_is_declared_witness_evidence() {
    assert_eq!(
        evidence_of(&witness_only_sparrow()),
        psbt::UtxoEvidence::DeclaredWitness
    );
}

#[test]
fn malformed_dual_utxo_is_conflict_evidence() {
    let malformed = rewrite_with(CORE_P2PKH, |parsed| {
        parsed.set_input_kv(0, &[WITNESS_UTXO], &[0x01])
    });
    assert_eq!(evidence_of(&malformed), psbt::UtxoEvidence::Conflict);
    let error = review_unkeyed(UrTypeTag::CryptoPsbt, &malformed)
        .err()
        .expect("malformed dual UTXO evidence must not review");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn malformed_witness_only_is_missing_evidence() {
    let malformed = rewrite_with(&witness_only_sparrow(), |parsed| {
        parsed.set_input_kv(0, &[WITNESS_UTXO], &[0x01])
    });
    assert_eq!(evidence_of(&malformed), psbt::UtxoEvidence::Missing);
    let error = review_unkeyed(UrTypeTag::CryptoPsbt, &malformed)
        .err()
        .expect("malformed witness-only evidence must not review");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[test]
fn matching_dual_utxo_review_uses_verified_exact_fee() {
    let dual = with_dual_utxo(0, false);
    assert_eq!(evidence_of(&dual), psbt::UtxoEvidence::VerifiedNonWitness);
    let view = review_unkeyed(UrTypeTag::CryptoPsbt, &dual).expect("matching dual UTXO reviews");
    assert!(
        lines(&view).contains(&"FEE 10000 SATS"),
        "matching full and witness evidence must produce an exact fee: {:?}",
        lines(&view)
    );
    assert_eq!(view.flags & review::flag::FEE_UNVERIFIED, 0);
}

#[test]
fn dual_utxo_amount_conflict_refuses_review() {
    let dual = with_dual_utxo(1, false);
    assert_eq!(evidence_of(&dual), psbt::UtxoEvidence::Conflict);
    let error = review_unkeyed(UrTypeTag::CryptoPsbt, &dual)
        .err()
        .expect("conflicting UTXO amounts must not be reviewed");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn dual_utxo_script_conflict_refuses_review() {
    let dual = with_dual_utxo(0, true);
    assert_eq!(evidence_of(&dual), psbt::UtxoEvidence::Conflict);
    let error = review_unkeyed(UrTypeTag::CryptoPsbt, &dual)
        .err()
        .expect("conflicting UTXO scripts must not be reviewed");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn missing_utxo_refuses_review_with_prevout_missing() {
    let missing = without_utxos(CORE_P2PKH);
    assert_eq!(evidence_of(&missing), psbt::UtxoEvidence::Missing);
    let error = review_unkeyed(UrTypeTag::CryptoPsbt, &missing)
        .err()
        .expect("a request without UTXO evidence must not review");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[test]
fn compatible_crypto_psbt_witness_only_review_marks_fee_unverified() {
    let view = review_unkeyed(UrTypeTag::CryptoPsbt, &witness_only_sparrow())
        .expect("compatible crypto-psbt accepts witness-only evidence");
    assert_ne!(view.flags & review::flag::FEE_UNVERIFIED, 0);
    assert!(lines(&view).contains(&"FEE >= 70 SATS"));
}

#[test]
fn compatible_witness_only_understatement_is_a_zero_lower_bound() {
    let witness_only = witness_only_sparrow();
    let understated = with_witness_amount(&witness_only, output_total(&witness_only) - 1);
    let view = review_unkeyed(UrTypeTag::CryptoPsbt, &understated)
        .expect("declared input understatement must remain reviewable");
    assert!(
        lines(&view).contains(&"FEE >= 0 SATS"),
        "lines = {:?}",
        lines(&view)
    );
    assert_ne!(view.flags & review::flag::FEE_UNVERIFIED, 0);
    assert_eq!(view.flags & review::flag::FEE_GT_AMOUNT, 0);
}

#[test]
fn strict_legacy_psbt_witness_only_review_refuses() {
    let error = review_unkeyed(UrTypeTag::Psbt, &witness_only_sparrow())
        .err()
        .expect("legacy psbt requires non-witness evidence");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[test]
fn output_amount_above_max_money_is_refused_by_review_and_signing() {
    let bytes = with_output_value(CORE_P2PKH, MAX_MONEY_SATS + 1);
    let error = review_unkeyed(UrTypeTag::CryptoPsbt, &bytes)
        .err()
        .expect("an output above MAX_MONEY_SATS must not review");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    assert_sign_refuses(
        UrTypeTag::CryptoPsbt,
        &bytes,
        ShlosiloErrorKind::EncodingInvalidFormat,
    );
}

#[test]
fn input_amount_above_max_money_is_refused_by_review_and_signing() {
    let bytes = with_witness_amount(&witness_only_sparrow(), MAX_MONEY_SATS + 1);
    let error = review_unkeyed(UrTypeTag::CryptoPsbt, &bytes)
        .err()
        .expect("an input above MAX_MONEY_SATS must not review");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    assert_sign_refuses(
        UrTypeTag::CryptoPsbt,
        &bytes,
        ShlosiloErrorKind::EncodingInvalidFormat,
    );
}

#[test]
fn fee_rate_saturates_without_overflow() {
    assert_eq!(review::fee_rate_hundredths(u64::MAX, 1), u64::MAX);
    assert_eq!(review::fee_rate_hundredths(u64::MAX, 0), 0);
}

#[test]
fn capability_signing_refuses_strict_legacy_witness_only() {
    assert_sign_refuses(
        UrTypeTag::Psbt,
        &witness_only_sparrow(),
        ShlosiloErrorKind::PrevoutMissing,
    );
}

#[test]
fn capability_signing_refuses_dual_utxo_amount_conflict() {
    assert_sign_refuses(
        UrTypeTag::CryptoPsbt,
        &with_dual_utxo(1, false),
        ShlosiloErrorKind::EncodingInvalidFormat,
    );
}

#[test]
fn capability_signing_refuses_dual_utxo_script_conflict() {
    assert_sign_refuses(
        UrTypeTag::CryptoPsbt,
        &with_dual_utxo(0, true),
        ShlosiloErrorKind::EncodingInvalidFormat,
    );
}

#[test]
fn keyed_compatible_review_marks_witness_only_fee_unverified() {
    let view = review_keyed(UrTypeTag::CryptoPsbt, &witness_only_sparrow())
        .expect("keyed compatible review accepts witness-only evidence");
    assert_ne!(view.flags & review::flag::FEE_UNVERIFIED, 0);
}

#[test]
fn keyed_strict_legacy_review_refuses_witness_only() {
    let error = review_keyed(UrTypeTag::Psbt, &witness_only_sparrow())
        .err()
        .expect("keyed legacy review requires non-witness evidence");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[test]
fn keyed_strict_policy_precedes_fingerprint_checks() {
    let mut arena = vec![0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut typed_data = vec![0u8; 4096];
    let error = review::build_request_with_style(
        ReviewKeys::Seed(&SPARROW_SEED),
        UrTypeTag::Psbt,
        &witness_only_sparrow(),
        Network::BitcoinTestnet,
        ReviewStyle::Legacy,
        Some([0xde; 4]),
        ReviewWorkspace {
            arena: &mut arena,
            recs: &mut recs,
            typed_data: &mut typed_data,
            sign_ws: &mut [],
        },
    )
    .err()
    .expect("strict UTXO policy must run before fingerprint mismatch handling");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[test]
fn public_build_honors_dialect_and_tagless_wrappers_stay_compatible() {
    let sparrow = witness_only_sparrow();
    let mut arena = vec![0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut typed_data = vec![0u8; 4096];
    let error = review::build(
        UrTypeTag::Psbt,
        &sparrow,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data,
    )
    .err()
    .expect("public build must honor the legacy dialect policy");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);

    let mut arena = vec![0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build_btc(
        &sparrow,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
    )
    .expect("public build_btc keeps its compatible default");
    assert_ne!(view.flags & review::flag::FEE_UNVERIFIED, 0);

    let mut arena = vec![0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut typed_data = vec![0u8; 4096];
    let error = review::build_with_style(
        UrTypeTag::Psbt,
        &sparrow,
        Network::BitcoinTestnet,
        ReviewStyle::Legacy,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data,
    )
    .err()
    .expect("the style dispatcher must honor the legacy dialect policy");
    assert_eq!(error.kind, ShlosiloErrorKind::PrevoutMissing);
}
