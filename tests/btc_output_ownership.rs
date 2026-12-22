//! BTC output ownership is proven from the seed, not trusted from PSBT metadata.
//!
//! The real Sparrow fixtures below use the same 12-word entropy as
//! `cake_unspecified_fingerprint.rs`. Keyed review must derive the record public
//! key at the recorded path and reconstruct the exact output scriptPubKey before
//! labelling an output as ours.

#![cfg(all(feature = "chain-btc", feature = "alloc-fallback"))]

use shlosilo::business::review::{self, ReviewKeys, ReviewView, ReviewWorkspace};
use shlosilo::chain::btc::psbt::{self, KvRec};
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
#[cfg(feature = "prim-scalar-reduce")]
use shlosilo::types::key_session::KeySession;
use shlosilo::types::wire_bytes::wire_slice;
use shlosilo::ur::ur_encode::UrTypeTag;

const SPARROW_SIGNET: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
const SPARROW_SIGNET_P2TR: &[u8] = include_bytes!("fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");
const OUR_FP: [u8; 4] = [0xf3, 0xb9, 0x96, 0x0b];
/// Published Sparrow BIP-39 seed (entropy f284fb6c…b22916, empty passphrase;
/// master fingerprint f3b9960b).
const SPARROW_SEED: [u8; 64] = [
    0xd2, 0x5e, 0x11, 0x3e, 0x8f, 0x7b, 0xe9, 0x93, 0x6d, 0x67, 0xde, 0x81, 0xeb, 0x4d, 0x4b, 0xb9,
    0x47, 0x88, 0xb4, 0x8b, 0x39, 0xf8, 0x15, 0xf4, 0x8f, 0x79, 0xdc, 0x02, 0x9f, 0xed, 0xdc, 0x91,
    0x8d, 0x07, 0xf5, 0xac, 0x8f, 0xfb, 0xfb, 0x86, 0x51, 0x4c, 0x4a, 0x08, 0x24, 0xad, 0x18, 0x7c,
    0x5f, 0x6f, 0xc8, 0xb7, 0xc4, 0x3b, 0x29, 0x35, 0x63, 0x80, 0xaa, 0xea, 0xbc, 0x02, 0x67, 0xdc,
];
#[cfg(feature = "prim-scalar-reduce")]
const ENTROPY: [u8; 16] = [
    0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29, 0x16,
];
const ARENA: usize = 64 * 1024;
const RECS: usize = 128;

#[cfg(feature = "prim-scalar-reduce")]
fn session() -> KeySession {
    KeySession::from_entropy(&ENTROPY, b"").expect("valid Sparrow session")
}

fn review_psbt_with(
    keys: ReviewKeys<'_>,
    type_tag: UrTypeTag,
    style: review::ReviewStyle,
    bytes: &[u8],
    supplied_fp: Option<[u8; 4]>,
) -> Result<ReviewView, ShlosiloError> {
    let mut arena = vec![0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let mut typed_data = vec![0u8; 4096];
    review::build_request_with_style(
        keys,
        type_tag,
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

fn review_psbt(bytes: &[u8], supplied_fp: Option<[u8; 4]>) -> Result<ReviewView, ShlosiloError> {
    review_psbt_with(
        ReviewKeys::Seed(&SPARROW_SEED),
        UrTypeTag::CryptoPsbt,
        review::ReviewStyle::Legacy,
        bytes,
        supplied_fp,
    )
}

fn review_psbt_unkeyed(
    bytes: &[u8],
    supplied_fp: Option<[u8; 4]>,
) -> Result<ReviewView, ShlosiloError> {
    let mut arena = vec![0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    review::build(
        UrTypeTag::CryptoPsbt,
        bytes,
        Network::BitcoinTestnet,
        supplied_fp.as_ref(),
        &mut arena,
        &mut recs,
        &mut vec![0u8; 4096],
    )
}

fn lines(view: &ReviewView) -> Vec<&str> {
    view.lines().iter().map(|line| line.as_str()).collect()
}

fn assert_change(view: &ReviewView) {
    assert!(
        lines(view).iter().any(|line| line.starts_with("CHANGE ")),
        "expected a proved change output, got: {:?}",
        lines(view)
    );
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

fn zero_all_fingerprints(bytes: &[u8]) -> Vec<u8> {
    rewrite_with(bytes, |parsed| {
        for i in 0..parsed.unsigned_tx.inputs.len() {
            let records: Vec<(Vec<u8>, Vec<u8>)> = parsed
                .input_map(i)
                .iter()
                .filter(|kv| matches!(kv.key.first(), Some(0x06) | Some(0x16)))
                .map(|kv| (kv.key.to_vec(), kv.value.to_vec()))
                .collect();
            for (key, mut value) in records {
                let fp_at = if key[0] == 0x16 { 1 } else { 0 };
                value[fp_at..fp_at + 4].copy_from_slice(&[0; 4]);
                parsed.set_input_kv(i, &key, &value)?;
            }
        }
        for i in 0..parsed.unsigned_tx.outputs.len() {
            let records: Vec<(Vec<u8>, Vec<u8>)> = parsed
                .output_map(i)
                .iter()
                .filter(|kv| matches!(kv.key.first(), Some(0x02) | Some(0x07)))
                .map(|kv| (kv.key.to_vec(), kv.value.to_vec()))
                .collect();
            for (key, mut value) in records {
                let fp_at = if key[0] == 0x07 { 1 } else { 0 };
                value[fp_at..fp_at + 4].copy_from_slice(&[0; 4]);
                parsed.set_output_kv(i, &key, &value)?;
            }
        }
        Ok(())
    })
}

fn mutate_normal_record(
    bytes: &[u8],
    zero_fingerprint: bool,
    path_element: usize,
    new_value: u32,
) -> Vec<u8> {
    rewrite_with(bytes, |parsed| {
        let (key, mut value) = find_output_derivation_in(parsed, 1);
        assert_eq!(key[0], 0x02);
        if zero_fingerprint {
            value[..4].copy_from_slice(&[0; 4]);
        }
        let at = 4 + path_element * 4;
        value[at..at + 4].copy_from_slice(&new_value.to_le_bytes());
        parsed.set_output_kv(1, &key, &value)
    })
}

fn find_output_derivation_in(parsed: &psbt::Psbt<'_>, output: usize) -> (Vec<u8>, Vec<u8>) {
    let record = parsed
        .output_map(output)
        .iter()
        .find(|kv| matches!(kv.key.first(), Some(0x02) | Some(0x07)))
        .expect("fixture output has a derivation record");
    (record.key.to_vec(), record.value.to_vec())
}

fn output_derivation_record(bytes: &[u8], output: usize) -> Option<psbt::OutputDerivationRecord> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let parsed = psbt::parse_psbt_any(bytes, Some(&mut arena), Some(&mut recs))
        .expect("mutated fixture parses");
    psbt::get_output_derivation(parsed.output_map(output)).expect("canonical record lookup")
}

#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn keyed_review_marks_the_real_sparrow_change_output() {
    let session = session();
    let view = review_psbt_with(
        ReviewKeys::Session(&session),
        UrTypeTag::CryptoPsbt,
        review::ReviewStyle::Legacy,
        SPARROW_SIGNET,
        Some(OUR_FP),
    )
    .expect("keyed Legacy review builds");
    assert_change(&view);
}

#[test]
fn seed_keyed_review_marks_the_real_sparrow_change_output() {
    let view = review_psbt_with(
        ReviewKeys::Seed(&SPARROW_SEED),
        UrTypeTag::CryptoPsbt,
        review::ReviewStyle::Legacy,
        SPARROW_SIGNET,
        Some(OUR_FP),
    )
    .expect("seed-keyed review builds");
    assert_change(&view);
}

#[cfg(feature = "prim-scalar-reduce")]
#[test]
fn keyed_unified_review_marks_the_real_sparrow_change_output() {
    let session = session();
    let view = review_psbt_with(
        ReviewKeys::Session(&session),
        UrTypeTag::CryptoPsbt,
        review::ReviewStyle::Unified,
        SPARROW_SIGNET,
        Some(OUR_FP),
    )
    .expect("keyed Unified review builds");
    assert_change(&view);
}

#[test]
fn zeroed_derivation_fingerprints_still_prove_change() {
    let cake = zero_all_fingerprints(SPARROW_SIGNET);
    assert_change(&review_psbt(&cake, Some(OUR_FP)).expect("Cake-dialect review builds"));
}

#[test]
fn bare_output_derivation_key_is_refused() {
    let bare = rewrite_with(SPARROW_SIGNET, |parsed| {
        let (_key, value) = find_output_derivation_in(parsed, 1);
        parsed.set_output_kv(1, &[0x02], &value)
    });
    let error = review_psbt(&bare, Some(OUR_FP))
        .err()
        .expect("a bare derivation key must not claim ownership");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn zero_fingerprint_with_external_path_is_refused() {
    let external = mutate_normal_record(SPARROW_SIGNET, true, 3, 0);
    let error = review_psbt(&external, Some(OUR_FP))
        .err()
        .expect("an external path cannot prove ownership of the recorded key");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn record_pubkey_path_mismatch_is_refused() {
    let mismatched = mutate_normal_record(SPARROW_SIGNET, false, 4, 1);
    let error = review_psbt(&mismatched, Some(OUR_FP))
        .err()
        .expect("the record key must match the seed-derived key at its path");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn record_pubkey_mismatch_with_valid_path_is_refused() {
    let record_key = {
        let mut arena = [0u8; ARENA];
        let mut recs = [KvRec::EMPTY; RECS];
        let parsed = psbt::parse_psbt_any(SPARROW_SIGNET, Some(&mut arena), Some(&mut recs))
            .expect("fixture parses before record-key corruption");
        find_output_derivation_in(&parsed, 1).0
    };
    let hits: Vec<usize> = SPARROW_SIGNET
        .windows(record_key.len())
        .enumerate()
        .filter_map(|(i, window)| (window == record_key).then_some(i))
        .collect();
    assert_eq!(hits.len(), 1, "the exact record key must have one raw hit");
    let mut corrupted = SPARROW_SIGNET.to_vec();
    corrupted[hits[0] + 1] ^= 0x01;
    let error = review_psbt(&corrupted, Some(OUR_FP))
        .err()
        .expect("the record key must match the seed-derived key at its valid path");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn output_script_pubkey_mismatch_is_refused() {
    let script = {
        let mut arena = [0u8; ARENA];
        let mut recs = [KvRec::EMPTY; RECS];
        let parsed = psbt::parse_psbt_any(SPARROW_SIGNET, Some(&mut arena), Some(&mut recs))
            .expect("fixture parses before script corruption");
        wire_slice(&parsed.unsigned_tx.outputs[1].script_pubkey).to_vec()
    };
    let hits: Vec<usize> = SPARROW_SIGNET
        .windows(script.len())
        .enumerate()
        .filter_map(|(i, window)| (window == script).then_some(i))
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "the exact output script must have one raw hit"
    );
    let mut corrupted = SPARROW_SIGNET.to_vec();
    corrupted[hits[0] + script.len() - 1] ^= 0x01;
    let error = review_psbt(&corrupted, Some(OUR_FP))
        .err()
        .expect("the reconstructed script must match the unsigned output byte-for-byte");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn p2tr_output_script_pubkey_mismatch_is_refused() {
    let script = {
        let mut arena = [0u8; ARENA];
        let mut recs = [KvRec::EMPTY; RECS];
        let parsed = psbt::parse_psbt_any(SPARROW_SIGNET_P2TR, Some(&mut arena), Some(&mut recs))
            .expect("P2TR fixture parses before script corruption");
        wire_slice(&parsed.unsigned_tx.outputs[1].script_pubkey).to_vec()
    };
    let hits: Vec<usize> = SPARROW_SIGNET_P2TR
        .windows(script.len())
        .enumerate()
        .filter_map(|(i, window)| (window == script).then_some(i))
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "the exact P2TR output script must have one raw hit"
    );
    let mut corrupted = SPARROW_SIGNET_P2TR.to_vec();
    corrupted[hits[0] + script.len() - 1] ^= 0x01;
    let error = review_psbt(&corrupted, Some(OUR_FP))
        .err()
        .expect("the reconstructed P2TR script must match the unsigned output byte-for-byte");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn keyed_review_marks_the_real_p2tr_change_output() {
    assert_change(
        &review_psbt(SPARROW_SIGNET_P2TR, Some(OUR_FP)).expect("keyed P2TR review builds"),
    );
}

#[test]
fn taproot_internal_key_mismatch_is_refused() {
    let mismatched = rewrite_with(SPARROW_SIGNET_P2TR, |parsed| {
        let (record_key, _value) = find_output_derivation_in(parsed, 1);
        assert_eq!(record_key[0], 0x07);
        let mut internal = [0u8; 32];
        internal.copy_from_slice(&record_key[1..]);
        internal[0] ^= 0x01;
        parsed.set_output_kv(1, &[0x05], &internal)
    });
    let error = review_psbt(&mismatched, Some(OUR_FP))
        .err()
        .expect("TAP_INTERNAL_KEY must match the keypath derivation record");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn conflicting_supplied_fingerprint_is_refused() {
    let error = review_psbt(SPARROW_SIGNET, Some([0xde, 0xad, 0xbe, 0xef]))
        .err()
        .expect("the supplied fingerprint must agree with the seed-derived master");
    assert_eq!(error.kind, ShlosiloErrorKind::PsbtOwnershipMismatch);
}

#[test]
fn malformed_derivation_value_is_refused() {
    let malformed = rewrite_with(SPARROW_SIGNET, |parsed| {
        let (key, mut value) = find_output_derivation_in(parsed, 1);
        value.push(0xaa);
        parsed.set_output_kv(1, &key, &value)
    });
    let error = review_psbt(&malformed, Some(OUR_FP))
        .err()
        .expect("a trailing partial path element must be refused");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn ambiguous_output_derivation_records_are_refused() {
    let ambiguous = rewrite_with(SPARROW_SIGNET, |parsed| {
        let (_key, value) = find_output_derivation_in(parsed, 1);
        let input = parsed
            .input_map(0)
            .iter()
            .find(|kv| kv.key.first() == Some(&0x06))
            .expect("fixture input has a BIP32 derivation");
        let mut second_key = input.key.to_vec();
        second_key[0] = 0x02;
        parsed.set_output_kv(1, &second_key, &value)
    });
    let error = review_psbt(&ambiguous, Some(OUR_FP))
        .err()
        .expect("two canonical output records must not be resolved by map order");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn bare_taproot_output_derivation_key_is_refused() {
    let bare = rewrite_with(SPARROW_SIGNET_P2TR, |parsed| {
        let (_key, value) = find_output_derivation_in(parsed, 1);
        parsed.set_output_kv(1, &[0x07], &value)
    });
    let error = review_psbt(&bare, Some(OUR_FP))
        .err()
        .expect("a bare Taproot derivation key must not claim ownership");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn taproot_script_tree_form_is_refused() {
    let with_tree = rewrite_with(SPARROW_SIGNET_P2TR, |parsed| {
        parsed.set_output_kv(1, &[0x06], &[0x00, 0xc0, 0x01, 0x51])
    });
    let error = review_psbt(&with_tree, Some(OUR_FP))
        .err()
        .expect("script-tree-dependent Taproot ownership must fail closed");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn malformed_taproot_tree_is_refused_for_possibly_owned_record() {
    let with_tree = rewrite_with(SPARROW_SIGNET_P2TR, |parsed| {
        parsed.set_output_kv(1, &[0x06], &[0x00])
    });
    let error = review_psbt(&with_tree, Some(OUR_FP))
        .err()
        .expect("a malformed Taproot tree must not be treated as keypath-only");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn foreign_taproot_record_with_tree_remains_foreign() {
    let foreign = rewrite_with(SPARROW_SIGNET_P2TR, |parsed| {
        let (key, mut value) = find_output_derivation_in(parsed, 1);
        value[1..5].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        parsed.set_output_kv(1, &key, &value)?;
        parsed.set_output_kv(1, &[0x06], &[0x00, 0xc0, 0x01, 0x51])
    });
    let view = review_psbt(&foreign, Some(OUR_FP))
        .expect("foreign Taproot metadata must not reject the whole review");
    let record = output_derivation_record(&foreign, 1).expect("foreign canonical record");
    assert!(record.has_taproot_script_tree());
    assert!(record.has_valid_taproot_script_tree());
    assert!(!lines(&view).iter().any(|line| line.starts_with("CHANGE ")));
    assert!(
        lines(&view).contains(&"SEND 398 SATS"),
        "foreign tree-bearing output must render as a payment: {:?}",
        lines(&view)
    );
}

#[test]
fn foreign_taproot_record_with_malformed_tree_still_remains_foreign() {
    let foreign = rewrite_with(SPARROW_SIGNET_P2TR, |parsed| {
        let (key, mut value) = find_output_derivation_in(parsed, 1);
        value[1..5].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        parsed.set_output_kv(1, &key, &value)?;
        parsed.set_output_kv(1, &[0x06], &[0x00])
    });
    let view = review_psbt(&foreign, Some(OUR_FP))
        .expect("malformed tree metadata on a foreign record must stay unrelated");
    let record = output_derivation_record(&foreign, 1).expect("foreign canonical record");
    assert!(record.has_taproot_script_tree());
    assert!(!record.has_valid_taproot_script_tree());
    assert!(
        lines(&view).contains(&"SEND 398 SATS"),
        "foreign malformed-tree output must render as a payment: {:?}",
        lines(&view)
    );
}

#[test]
fn taproot_tree_without_derivation_record_remains_foreign() {
    let with_tree = rewrite_with(SPARROW_SIGNET, |parsed| {
        parsed.set_output_kv(0, &[0x06], &[0x00])
    });
    let view = review_psbt(&with_tree, Some(OUR_FP))
        .expect("tree metadata without an ownership record must not refuse review");
    assert!(output_derivation_record(&with_tree, 0).is_none());
    assert!(
        lines(&view).contains(&"SEND 1000 SATS"),
        "recordless tree-bearing output must remain foreign: {:?}",
        lines(&view)
    );
}

#[test]
fn legacy_bare_output_derivation_key_is_unreadable_not_change() {
    let bare = rewrite_with(SPARROW_SIGNET, |parsed| {
        let (_key, value) = find_output_derivation_in(parsed, 1);
        parsed.set_output_kv(1, &[0x02], &value)
    });
    let view = review_psbt_unkeyed(&bare, Some(OUR_FP))
        .expect("legacy review builds but must not trust a bare derivation key");
    assert!(!lines(&view).iter().any(|line| line.starts_with("CHANGE ")));
    assert!(
        lines(&view).contains(&"UNCLASSIFIED 650087 SATS"),
        "malformed possibly-owned legacy record must be unreadable: {:?}",
        lines(&view)
    );
}
