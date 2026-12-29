//! XMR review page pins (design 2026-11-30 §9).
//!
//! The page is what an operator approves before an `xmr-txunsigned` container is signed, so
//! every number on it is pinned against a real wallet's own figures: the lab fixture
//! (`tests/fixtures/xmr_stagenet_lab_unsigned.bin`, stagenet, entropy `0x22×32`) is a
//! watch-only `transfer 0.001 XMR` back to the same wallet, and the wallet's own
//! `describe_transfer` reported `in 0.1 / pay self 0.001 / change 0.09896958 / fee 0.00003042`
//! (`~/works/xmr-stagenet-lab/README.md`). If our page disagrees with that record, the parse or
//! the field choice is wrong — the numbers below are NOT adjusted to make a test pass.
//!
//! Copy discipline (the module's UI red line, restated for this page): every row is either a
//! fixed word with a number re-rendered from the parsed model, or a piece of the destination
//! address the operator must verify. No payload byte, no container type name, no internal code.

// The page is the XMR chain's; without that switch neither the parser nor the renderer exists.
// The fixture helpers allocate, so the no-default-features test face must not compile this file.
#![cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]

mod common;

#[allow(dead_code)]
#[path = "common/capability_sign.rs"]
mod capability_sign;

use common::xmr_lab::{
    lab_seed, lab_unsigned_for_style, lab_view_sk, review_span, LAB_ADDRESS, LAB_UNSIGNED,
};
use shlosilo::address::xmr::XmrAddressKind;
use shlosilo::business::review;
use shlosilo::business::sign::{SignInput, SignWsLayout};
use shlosilo::chain::xmr::review_facts::{
    self, XmrDestFact, XmrPaymentIdFact, XmrReviewFacts, XmrTxReviewFacts,
};
use shlosilo::chain::xmr::signed_txset::{
    decrypt_signed_txset, deserialize_signed_plain, encrypt_unsigned_txset, PendingTx,
    SignedTxSetPools, TxKeyImageEntry,
};
use shlosilo::chain::xmr::transaction::{TransactionPrefix, TxExtra};
use shlosilo::chain::xmr::unsigned_txset::{
    decrypt_unsigned_txset, deserialize_unsigned_tx, serialize_unsigned_tx, validate_and_sum_tx,
    TxConstructionData, TxDestinationEntry, UnsignedTx, XMR_OUTPUTS_MAX,
};
use shlosilo::curve_primitive::ed25519::{
    base_mul, base_mul_raw, point_to_compressed, scalar_from_bytes,
};
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::network::Network;
use shlosilo::ur::ur_encode::UrTypeTag;

fn lab_page() -> review::ReviewView {
    let view_sk = lab_view_sk();
    let mut ws = review_span();
    review::build_xmr_request(&view_sk, LAB_UNSIGNED, Network::MoneroStagenet, &mut ws)
        .expect("the lab container reviews")
}

fn lines(view: &review::ReviewView) -> Vec<String> {
    view.lines()
        .iter()
        .map(|line| line.as_str().to_string())
        .collect()
}

const MULTI_TX_UNSIGNED: &[u8] = include_bytes!("fixtures/xmr_multi_tx_unsigned.bin");
const MULTI_TX_SEED_HEX: &str = include_str!("fixtures/xmr_multi_tx_test2_seed.hex");
const MULTI_TX_ADDRESS: &str =
    "42mEVMNnQKqSeoBePfdrnaj6aPY55H6YSPJ4ZDuFraQzN31X7a2ysoLWY2h3y3rSdCWmes3YccRXzXBtcoTwrryyJcmEscr";

fn multi_tx_seed() -> [u8; 64] {
    let seed_hex = MULTI_TX_SEED_HEX.trim();
    assert_eq!(seed_hex.len(), 128, "published TEST2 seed fixture length");
    let mut seed = [0u8; 64];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&seed_hex[index * 2..index * 2 + 2], 16)
            .expect("published TEST2 seed hex");
    }
    seed
}

fn multi_tx_view_sk() -> [u8; 32] {
    let key_pair = shlosilo::derivation::monero_reduce_scalar::derive(
        &multi_tx_seed(),
        &shlosilo::derivation::monero_reduce_scalar::MoneroPath::mainnet(0),
    )
    .expect("derive the published TEST2 view key");
    *shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes(key_pair.view_priv()).expose()
}

fn multi_tx_result(
    style: review::ReviewStyle,
    payload: &[u8],
) -> Result<review::ReviewView, shlosilo::error::ShlosiloError> {
    let mut ws = review_span();
    review::build_xmr_request_with_style(
        &multi_tx_view_sk(),
        payload,
        Network::MoneroMainnet,
        &mut ws,
        style,
    )
}

fn multi_tx_page(style: review::ReviewStyle) -> review::ReviewView {
    multi_tx_result(style, MULTI_TX_UNSIGNED).expect("the real two-transaction fixture reviews")
}

fn multi_tx_direct_facts(
    payload: &[u8],
) -> Result<(XmrReviewFacts, usize), shlosilo::error::ShlosiloError> {
    let mut ws = review_span();
    let review_facts::XmrReviewWs {
        scratch,
        pools,
        addr,
    } = review_facts::carve(&mut ws, payload.len()).expect("carve multi-tx facts workspace");
    review_facts::facts_from_unsigned(
        &multi_tx_view_sk(),
        payload,
        Network::MoneroMainnet,
        scratch,
        pools,
        addr,
    )
}

fn assert_exact_lines(actual: &[String], expected: &[&str]) {
    assert_eq!(actual.len(), expected.len(), "exact review line count");
    for (index, (actual, expected)) in actual.iter().zip(expected).enumerate() {
        assert_eq!(actual, expected, "review line {}", index + 1);
    }
}

fn assert_no_multi_tx_aggregate_only_rows(shown: &[String]) {
    for stale in [
        "SEND 0.0006 XMR",
        "CHANGE 0.00648442 XMR",
        "FEE 0.0002089 XMR",
    ] {
        assert!(
            !shown.iter().any(|line| line == stale),
            "multi-tx review must not retain the aggregate-only row {stale}: {shown:#?}"
        );
    }
}

/// The real wallet2 fixture must attribute every amount and destination to its transaction.
#[test]
fn multi_tx_fixture_legacy_has_exact_transaction_sections() {
    println!(
        "XmrReviewFacts size={} ws_bytes(payload={})={}",
        core::mem::size_of::<XmrReviewFacts>(),
        MULTI_TX_UNSIGNED.len(),
        review_facts::ws_bytes(MULTI_TX_UNSIGNED.len())
    );
    let view = multi_tx_page(review::ReviewStyle::Legacy);
    let shown = lines(&view);
    let to = format!("TO: {MULTI_TX_ADDRESS}");
    assert_exact_lines(
        &shown,
        &[
            "XMR SEND",
            "IN 3 / OUT 2",
            "TX 1/2",
            "IN 1 / OUT 1",
            "SEND 0.0001 XMR",
            "CHANGE 0.00086926 XMR",
            "FEE 0.00003074 XMR",
            &to,
            "AMOUNT 0.0001 XMR",
            "TX 2/2",
            "IN 2 / OUT 1",
            "SEND 0.0005 XMR",
            "CHANGE 0.00561516 XMR",
            "FEE 0.00017816 XMR",
            &to,
            "AMOUNT 0.0005 XMR",
        ],
    );
    assert_eq!(view.input_count, 3);
    assert_eq!(view.output_count, 2);
    assert_no_multi_tx_aggregate_only_rows(&shown);
}

/// Unified keeps the same transaction facts while using its summary-first per-tx order.
#[test]
fn multi_tx_fixture_unified_has_exact_transaction_sections() {
    let view = multi_tx_page(review::ReviewStyle::Unified);
    let shown = lines(&view);
    let to = format!("TO: {MULTI_TX_ADDRESS}");
    assert_exact_lines(
        &shown,
        &[
            "MONERO",
            "IN 3 / OUT 2",
            "TX 1/2",
            "IN 1 / OUT 1",
            "SEND 0.0001 XMR",
            "FEE 0.00003074 XMR",
            &to,
            "CHANGE 0.00086926 XMR",
            &to,
            "AMOUNT 0.0001 XMR",
            "TX 2/2",
            "IN 2 / OUT 1",
            "SEND 0.0005 XMR",
            "FEE 0.00017816 XMR",
            &to,
            "CHANGE 0.00561516 XMR",
            &to,
            "AMOUNT 0.0005 XMR",
        ],
    );
    assert_eq!(view.input_count, 3);
    assert_eq!(view.output_count, 2);
    assert_no_multi_tx_aggregate_only_rows(&shown);
}

#[test]
fn multi_tx_fixture_collector_records_each_transaction_and_aggregate_sums() {
    if review_facts::XMR_REVIEW_DESTS_MAX == 0 {
        let error = multi_tx_direct_facts(MULTI_TX_UNSIGNED)
            .expect_err("a zero-capacity profile must refuse the real multi-tx recipients");
        assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
        return;
    }
    let (facts, addr_used) =
        multi_tx_direct_facts(MULTI_TX_UNSIGNED).expect("collect the real multi-tx facts");
    assert_eq!(facts.tx_count, 2);
    assert_eq!(
        facts.txs[0],
        XmrTxReviewFacts {
            in_count: 1,
            out_count: 1,
            send_total: 100_000_000,
            change: 869_260_000,
            fee: 30_740_000,
            first_dest: 0,
        }
    );
    assert_eq!(
        facts.txs[1],
        XmrTxReviewFacts {
            in_count: 2,
            out_count: 1,
            send_total: 500_000_000,
            change: 5_615_160_000,
            fee: 178_160_000,
            first_dest: 1,
        }
    );
    assert_eq!(facts.in_count, 3);
    assert_eq!(facts.in_total, 7_293_320_000);
    assert_eq!(facts.out_count, 2);
    assert_eq!(facts.dests_listed, 2);
    assert_eq!(facts.send_total, 600_000_000);
    assert_eq!(facts.change, 6_484_420_000);
    assert_eq!(facts.fee, Some(208_900_000));
    assert_eq!(facts.dests[0].amount, 100_000_000);
    assert_eq!(facts.dests[1].amount, 500_000_000);
    assert_eq!(
        addr_used,
        facts.dests[..2]
            .iter()
            .map(|dest| usize::from(dest.text_len))
            .sum::<usize>()
    );
}

fn multi_tx_with_distinct_destination() -> (zeroize::Zeroizing<Vec<u8>>, TxDestinationEntry) {
    let view_sk = multi_tx_view_sk();
    let plain = decrypt_unsigned_txset(MULTI_TX_UNSIGNED, &view_sk)
        .expect("decrypt the real same-address multi-tx fixture");
    let replacement_spend = point(51);
    let replacement_view = point(52);
    let replacement_address = shlosilo::address::xmr::encode_compressed(
        &replacement_spend,
        &replacement_view,
        Network::MoneroMainnet,
        XmrAddressKind::Standard,
        None,
    )
    .expect("encode a valid distinct mainnet standard address");
    let replacement = TxDestinationEntry {
        original: heapless::Vec::from_slice(replacement_address.as_ref().as_bytes())
            .expect("fixed-cap distinct address text"),
        amount: 500_000_000,
        spend_public_key: replacement_spend,
        view_public_key: replacement_view,
        is_subaddress: false,
        is_integrated: false,
    };
    let mutated_plain = {
        let mut ws = review_span();
        let review_facts::XmrReviewWs { pools, .. } =
            review_facts::carve(&mut ws, plain.len()).expect("carve distinct-destination pools");
        let mut unsigned =
            deserialize_unsigned_tx(&plain, pools).expect("parse the real multi-tx fixture");
        let first_recipient = unsigned.txes[0]
            .as_ref()
            .expect("first real transaction")
            .splitted_dsts
            .iter()
            .find(|dest| dest.amount == 100_000_000)
            .expect("first transaction recipient");
        assert_eq!(
            first_recipient.original.as_slice(),
            MULTI_TX_ADDRESS.as_bytes(),
            "the source fixture's first recipient is the published address"
        );

        let second = unsigned.txes[1].as_mut().expect("second real transaction");
        let before = validate_and_sum_tx(second).expect("source second-transaction economics");
        let before_amounts = (
            before.input_total,
            before.send_total,
            before.change,
            before.fee,
        );
        let change = second.change_dts.clone();
        let recipient = second
            .splitted_dsts
            .iter_mut()
            .find(|dest| dest.amount == 500_000_000)
            .expect("second transaction recipient");
        assert_eq!(
            recipient.original.as_slice(),
            MULTI_TX_ADDRESS.as_bytes(),
            "the source fixture's second recipient starts at the same address"
        );
        assert_ne!(
            recipient.amount, change.amount,
            "the selected 500000000-piconero output must not be the change output"
        );
        *recipient = replacement.clone();
        let after = validate_and_sum_tx(second).expect("mutated second-transaction economics");
        assert_eq!(
            (after.input_total, after.send_total, after.change, after.fee),
            before_amounts,
            "changing only the recipient identity must preserve the economic shape"
        );
        assert_eq!(second.change_dts.amount, change.amount);
        assert_eq!(second.change_dts.spend_public_key, change.spend_public_key);
        assert_eq!(second.change_dts.view_public_key, change.view_public_key);
        assert_eq!(
            second.change_dts.original.as_slice(),
            change.original.as_slice()
        );
        assert_eq!(second.change_dts.is_subaddress, change.is_subaddress);
        assert_eq!(second.change_dts.is_integrated, change.is_integrated);
        serialize_unsigned_tx(&unsigned)
    };
    (
        encrypt_unsigned_txset(mutated_plain, &view_sk, &mut rand_core::OsRng)
            .expect("re-encrypt the distinct-destination multi-tx fixture"),
        replacement,
    )
}

fn assert_distinct_second_destination_observed(payload: &[u8], expected: &TxDestinationEntry) {
    let view_sk = multi_tx_view_sk();
    let plain =
        decrypt_unsigned_txset(payload, &view_sk).expect("decrypt the mutated multi-tx fixture");
    let mut ws = review_span();
    let review_facts::XmrReviewWs { pools, .. } =
        review_facts::carve(&mut ws, plain.len()).expect("carve parser-observation pools");
    let unsigned =
        deserialize_unsigned_tx(&plain, pools).expect("production parser observes mutation");
    let first_recipient = unsigned.txes[0]
        .as_ref()
        .expect("first parsed transaction")
        .splitted_dsts
        .iter()
        .find(|dest| dest.amount == 100_000_000)
        .expect("first parsed recipient");
    assert_eq!(
        first_recipient.original.as_slice(),
        MULTI_TX_ADDRESS.as_bytes(),
        "the first transaction must keep the original address"
    );
    let second = unsigned.txes[1]
        .as_ref()
        .expect("second parsed transaction");
    let second_recipient = second
        .splitted_dsts
        .iter()
        .find(|dest| dest.amount == 500_000_000)
        .expect("second parsed recipient");
    assert_eq!(
        second_recipient.original.as_slice(),
        expected.original.as_slice(),
        "the production parser must observe the replacement address text"
    );
    assert_eq!(
        second_recipient.spend_public_key, expected.spend_public_key,
        "the production parser must observe the replacement spend key"
    );
    assert_eq!(
        second_recipient.view_public_key, expected.view_public_key,
        "the production parser must observe the replacement view key"
    );
    assert_eq!(second_recipient.amount, expected.amount);
    assert_eq!(second_recipient.is_subaddress, expected.is_subaddress);
    assert_eq!(second_recipient.is_integrated, expected.is_integrated);
    assert_eq!(second.change_dts.amount, 5_615_160_000);
    let amounts = validate_and_sum_tx(second).expect("parsed second-transaction economics");
    assert_eq!(amounts.send_total, 500_000_000);
    assert_eq!(amounts.change, 5_615_160_000);
    assert_eq!(amounts.fee, 178_160_000);
}

fn multi_tx_sections(shown: &[String]) -> (&[String], &[String]) {
    let first = shown
        .iter()
        .position(|line| line == "TX 1/2")
        .expect("first transaction section");
    let second = shown
        .iter()
        .position(|line| line == "TX 2/2")
        .expect("second transaction section");
    assert!(first < second, "transaction sections keep ordinal order");
    (&shown[first..second], &shown[second..])
}

fn assert_distinct_destination_sections(payload: &[u8], replacement: &TxDestinationEntry) {
    let new_address = core::str::from_utf8(&replacement.original)
        .expect("the replacement address is printable UTF-8");
    let old_to = format!("TO: {MULTI_TX_ADDRESS}");
    let new_to = format!("TO: {new_address}");
    assert_ne!(
        old_to, new_to,
        "the real-container destinations must differ"
    );
    for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
        let view = multi_tx_result(style, payload).expect("distinct-destination fixture reviews");
        let shown = lines(&view);
        let (first_section, second_section) = multi_tx_sections(&shown);
        let per_section = match style {
            review::ReviewStyle::Legacy => 1,
            review::ReviewStyle::Unified => 2,
        };
        assert_eq!(
            first_section
                .iter()
                .filter(|line| line.as_str() == old_to)
                .count(),
            per_section,
            "{style:?}: TX 1/2 must contain only the original destination"
        );
        assert_eq!(
            first_section
                .iter()
                .filter(|line| line.as_str() == new_to)
                .count(),
            0,
            "{style:?}: TX 1/2 must not contain the replacement destination"
        );
        assert_eq!(
            second_section
                .iter()
                .filter(|line| line.as_str() == new_to)
                .count(),
            per_section,
            "{style:?}: TX 2/2 must contain only the replacement destination"
        );
        assert_eq!(
            second_section
                .iter()
                .filter(|line| line.as_str() == old_to)
                .count(),
            0,
            "{style:?}: TX 2/2 must not contain the original destination"
        );
        assert_eq!(
            shown.iter().filter(|line| line.as_str() == old_to).count(),
            per_section,
            "{style:?}: original destination total"
        );
        assert_eq!(
            shown.iter().filter(|line| line.as_str() == new_to).count(),
            per_section,
            "{style:?}: replacement destination total"
        );
    }
}

#[test]
fn multi_tx_fixture_distinct_destinations_are_attributed_to_their_transaction() {
    if review_facts::XMR_REVIEW_DESTS_MAX < 2 {
        return;
    }
    let (mutated, replacement) = multi_tx_with_distinct_destination();
    assert_distinct_second_destination_observed(&mutated, &replacement);
    let new_address = core::str::from_utf8(&replacement.original)
        .expect("the replacement address is printable UTF-8");

    let mut ws = review_span();
    let review_facts::XmrReviewWs {
        scratch,
        pools,
        addr,
    } = review_facts::carve(&mut ws, mutated.len()).expect("carve distinct-destination facts");
    let (facts, addr_used) = review_facts::facts_from_unsigned(
        &multi_tx_view_sk(),
        &mutated,
        Network::MoneroMainnet,
        scratch,
        pools,
        addr,
    )
    .expect("collect distinct-destination facts");
    assert_eq!(facts.dests_listed, 2);
    let first_len = usize::from(facts.dests[0].text_len);
    let second_len = usize::from(facts.dests[1].text_len);
    assert_eq!(addr_used, first_len + second_len);
    let first_text = core::str::from_utf8(&addr[..first_len]).expect("first destination text");
    let second_text =
        core::str::from_utf8(&addr[first_len..addr_used]).expect("second destination text");
    assert_eq!(first_text, MULTI_TX_ADDRESS);
    assert_eq!(second_text, new_address);
    assert_ne!(
        first_text, second_text,
        "collector address texts must differ"
    );
    assert_distinct_destination_sections(&mutated, &replacement);
}

#[test]
fn multi_tx_real_fixture_profile_matrix() {
    let transport_cap = shlosilo::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN;
    if MULTI_TX_UNSIGNED.len() > transport_cap {
        let facts = synthetic_multi_tx_facts();
        for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
            let error = review::build_xmr_with_style(&facts, b"AB", style)
                .err()
                .unwrap_or_else(|| {
                    panic!("{style:?}: tiny profile rendered synthetic multi-tx facts")
                });
            assert_eq!(
                error.kind,
                ShlosiloErrorKind::BufferTooSmall,
                "{style:?}: tiny profile must refuse the complete synthetic multi-tx view"
            );
        }
        println!(
            "multi_tx_real_fixture_profile_matrix profile={} branch=tiny-synthetic-refusal payload={} transport_cap={}",
            shlosilo::limits::PROFILE,
            MULTI_TX_UNSIGNED.len(),
            transport_cap
        );
        return;
    }

    for (style, expected_lines) in [
        (review::ReviewStyle::Legacy, 16),
        (review::ReviewStyle::Unified, 18),
    ] {
        let view = multi_tx_page(style);
        let shown = lines(&view);
        assert_eq!(view.lines().len(), expected_lines, "{style:?}");
        assert_eq!(
            shown
                .iter()
                .filter(|line| line.as_str() == "TX 1/2")
                .count(),
            1,
            "{style:?}: first real transaction section"
        );
        assert_eq!(
            shown
                .iter()
                .filter(|line| line.as_str() == "TX 2/2")
                .count(),
            1,
            "{style:?}: second real transaction section"
        );
        for fee in ["FEE 0.00003074 XMR", "FEE 0.00017816 XMR"] {
            assert_eq!(
                shown.iter().filter(|line| line.as_str() == fee).count(),
                1,
                "{style:?}: missing or duplicate per-tx fee {fee}"
            );
        }
        assert!(!shown
            .iter()
            .any(|line| line.as_str() == "FEE 0.0002089 XMR"));
    }

    let (mutated, replacement) = multi_tx_with_distinct_destination();
    assert_distinct_second_destination_observed(&mutated, &replacement);
    assert_distinct_destination_sections(&mutated, &replacement);
    println!(
        "multi_tx_real_fixture_profile_matrix profile={} branch=real-fixture payload={} transport_cap={}",
        shlosilo::limits::PROFILE,
        MULTI_TX_UNSIGNED.len(),
        transport_cap
    );
}

fn multi_tx_with_unlock_time(ordinal: usize, unlock_time: u64) -> zeroize::Zeroizing<Vec<u8>> {
    let view_sk = multi_tx_view_sk();
    let plain = decrypt_unsigned_txset(MULTI_TX_UNSIGNED, &view_sk)
        .expect("decrypt the real multi-tx fixture");
    let mutated_plain = {
        let mut ws = review_span();
        let review_facts::XmrReviewWs { pools, .. } =
            review_facts::carve(&mut ws, plain.len()).expect("carve multi-tx mutation pools");
        let mut unsigned =
            deserialize_unsigned_tx(&plain, pools).expect("parse the real multi-tx fixture");
        let tx = unsigned.txes[ordinal]
            .as_mut()
            .expect("selected real multi-tx transaction");
        assert_eq!(
            tx.unlock_time, 0,
            "the source fixture transaction is unlocked"
        );
        tx.unlock_time = unlock_time;
        assert_eq!(
            tx.unlock_time, unlock_time,
            "the mutation must reach the selected transaction before serialization"
        );
        serialize_unsigned_tx(&unsigned)
    };
    encrypt_unsigned_txset(mutated_plain, &view_sk, &mut rand_core::OsRng)
        .expect("re-encrypt the mutated real multi-tx fixture")
}

#[test]
fn multi_tx_nonzero_unlock_time_is_refused_in_either_transaction() {
    for ordinal in 0..2 {
        let unlock_time = 12_345 + ordinal as u64;
        let mutated = multi_tx_with_unlock_time(ordinal, unlock_time);
        let view_sk = multi_tx_view_sk();
        let plain = decrypt_unsigned_txset(&mutated, &view_sk)
            .expect("decrypt the re-encrypted unlock-time fixture");
        let mut ws = review_span();
        let review_facts::XmrReviewWs { pools, .. } =
            review_facts::carve(&mut ws, plain.len()).expect("carve unlock-time parser readback");
        let unsigned = deserialize_unsigned_tx(&plain, pools)
            .expect("production parser reads the re-encrypted unlock-time fixture");
        assert_eq!(
            unsigned.txes[ordinal]
                .as_ref()
                .expect("selected parsed transaction")
                .unlock_time,
            unlock_time,
            "the production parser must observe the mutated unlock_time after re-encryption"
        );
        let direct_error = multi_tx_direct_facts(&mutated)
            .expect_err("the collector must refuse a non-zero unlock time");
        assert_eq!(direct_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
        for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
            let error = multi_tx_result(style, &mutated)
                .err()
                .unwrap_or_else(|| panic!("{style:?}: transaction {ordinal} must be refused"));
            assert_eq!(
                error.kind,
                ShlosiloErrorKind::EncodingInvalidFormat,
                "{style:?}: transaction {ordinal} with unlock_time={unlock_time}"
            );
        }
    }
}

/// §9 pin 2 — the page's numbers are the wallet's numbers, to the piconero.
///
/// `send 0.001 xmr` (the one destination), `change 0.09896958 xmr`, `fee 0.00003042 xmr`, from
/// `in 1 / out 1`. Everything carries its unit; nothing is a bare number.
#[test]
fn the_lab_fixture_page_carries_the_wallets_own_figures() {
    let view = lab_page();
    let shown = lines(&view);
    let summary = &shown[..5];
    assert_eq!(
        summary,
        [
            "XMR SEND",
            "IN 1 / OUT 1",
            "SEND 0.001 XMR",
            "CHANGE 0.09896958 XMR",
            "FEE 0.00003042 XMR",
        ],
        "the summary rows must be the wallet's own figures (page was {shown:#?})"
    );
    assert_eq!(view.input_count, 1);
    assert_eq!(view.output_count, 1);
    // The amount row closes the destination block, glued to the address above it.
    assert_eq!(shown.last().map(String::as_str), Some("AMOUNT 0.001 XMR"));
    // The address now fits one semantic line, so the destination block is two rows: the
    // `to: <address>` row and the amount row glued under it. Only the amount row is barred from
    // opening a page — the `to:` row is the block's first row and may start one.
    assert_eq!(
        shown.len(),
        7,
        "five summary rows, the whole address on one row, and the amount"
    );
    assert_eq!(
        view.break_mask(),
        0b100_0000,
        "the amount row must not open a page away from the address it belongs to"
    );
}

/// §9: the address is shown in full — never abbreviated to a "first 6 / last 4" stub.
///
/// It is **one** semantic line now (`REVIEW_LINE_MAX` holds an address), and the glass wraps it
/// to its own 21 columns at draw time (`flux/luckyfox`'s `wrap_line`, pinned there). So the pin
/// here is the page's half: the whole string, in order, with the label on the same row.
#[test]
fn the_destination_address_is_shown_whole() {
    let view = lab_page();
    let shown = lines(&view);
    let to_row = shown
        .iter()
        .find(|line| line.starts_with("TO: "))
        .expect("a `to: ` row");
    assert_eq!(
        to_row,
        &format!("TO: {LAB_ADDRESS}"),
        "the row must carry the whole address, not a prefix"
    );
    assert!(
        !shown.iter().any(|line| line.contains("..")),
        "nothing on the page may be abbreviated: {shown:#?}"
    );
}

/// §9 pin 1 — no payload-derived type name or container byte reaches a row.
///
/// Two directions, because either one alone would be weak: every row is either a fixed word
/// with a re-rendered number, or a piece of the address; and no row mentions the container at
/// all. A future renderer that echoed a decoded field (a `bp_version`, a hex blob) fails
/// here unless it is added to the fixed vocabulary on purpose.
#[test]
fn no_row_carries_payload_bytes_or_a_container_name() {
    let view = lab_page();
    for line in lines(&view) {
        assert!(
            line.is_ascii() && line.bytes().all(|b| (0x20..0x7f).contains(&b)),
            "row {line:?} is not printable ASCII"
        );
        let fixed = line == "XMR SEND"
            || line.starts_with("IN ")
            || line.starts_with("SEND ")
            || line.starts_with("CHANGE ")
            || line.starts_with("FEE ")
            || line.starts_with("PID ")
            || line.starts_with("AMOUNT ")
            || line == "TO: ADDRESS UNAVAILABLE";
        let address_piece = line
            .strip_prefix("TO: ")
            .map(|rest| LAB_ADDRESS.contains(rest))
            .unwrap_or(false)
            || (line.bytes().all(|b| LAB_ADDRESS.as_bytes().contains(&b)));
        assert!(
            fixed || address_piece,
            "row {line:?} is neither a fixed word nor a piece of the reviewed address"
        );
        let lowered = line.to_ascii_lowercase();
        for banned in [
            "monero",
            "unsigned",
            "tx set",
            "xmr-txunsigned",
            "xmr-txsigned",
            "crypto-monero-tx",
            "4046",
            "rct",
            "bp_version",
        ] {
            assert!(
                !lowered.contains(banned),
                "row {line:?} leaks {banned:?} (the page must never describe the container)"
            );
        }
    }
}

/// §9 pin 4 — a wrong view key refuses, in forms' own words, and no page exists to confirm.
#[test]
fn a_wrong_view_key_refuses_and_draws_no_page() {
    let wrong = [0x11u8; 32];
    let mut ws = review_span();
    let refused = review::build_xmr_request(&wrong, LAB_UNSIGNED, Network::MoneroStagenet, &mut ws);
    match refused {
        Err(error) => assert_eq!(
            error.kind,
            ShlosiloErrorKind::SeedMismatch,
            "a container that cannot authenticate under this seed is a seed mismatch, not a capacity problem"
        ),
        Ok(view) => panic!(
            "a wrong view key produced a {} row page: {:?}",
            view.lines().len(),
            lines(&view)
        ),
    }
    // The control: the right key still builds a page in a span of the same size.
    let mut ws = review_span();
    review::build_xmr_request(
        &lab_view_sk(),
        LAB_UNSIGNED,
        Network::MoneroStagenet,
        &mut ws,
    )
    .expect("control page");
}

/// §9 pin 4b — a single flipped ciphertext byte is refused by the same parser the signer uses.
#[test]
fn a_tampered_container_is_refused() {
    let mut tampered = LAB_UNSIGNED.to_vec();
    let last = tampered.len() - 100; // inside the ciphertext, outside the trailing signature
    tampered[last] ^= 0x01;
    let mut ws = review_span();
    assert!(
        review::build_xmr_request(&lab_view_sk(), &tampered, Network::MoneroStagenet, &mut ws)
            .is_err(),
        "the Schnorr check the signing path runs must also gate the page"
    );
}

/// §9 pin 3 — the `change` row appears exactly when there is change, and the `fee` row exactly
/// when the fee can be computed. Facts-only: this is a rendering rule, and a real no-change
/// container is not something this wallet can fabricate on demand.
#[test]
fn change_and_fee_rows_are_absent_when_they_cannot_be_shown() {
    let mut facts = XmrReviewFacts {
        tx_count: 1,
        txs: [XmrTxReviewFacts::default(); review_facts::XMR_REVIEW_TXES_MAX],
        in_count: 1,
        in_total: 1_000_000,
        out_count: 1,
        send_total: 1_000_000,
        change: 0,
        fee: Some(0),
        payment_id: None,
        dests: [XmrDestFact {
            amount: 1_000_000,
            text_len: 0,
            is_subaddress: false,
        }; review_facts::XMR_REVIEW_DESTS_MAX],
        dests_listed: 1,
    };
    let no_change = lines(&review::build_xmr(&facts, &[]).expect("page"));
    assert!(
        !no_change.iter().any(|line| line.starts_with("CHANGE ")),
        "a zero change must not draw a change row ({no_change:#?})"
    );
    assert!(
        no_change.iter().any(|line| line == "FEE 0 XMR"),
        "a fee that really is zero is a number, and is shown ({no_change:#?})"
    );
    // No address text: fixed words, never a payload byte and never a truncated stub.
    assert!(
        no_change
            .iter()
            .any(|line| line == "TO: ADDRESS UNAVAILABLE"),
        "a destination without displayable text says so ({no_change:#?})"
    );

    // Change present, fee not computable (Σ out + change exceeds Σ in): the change row appears
    // and the fee row must NOT — a wrong fee is worse than no fee.
    facts.change = 500_000;
    facts.fee = None;
    let with_change = lines(&review::build_xmr(&facts, &[]).expect("page"));
    assert!(
        with_change
            .iter()
            .any(|line| line == "CHANGE 0.0000005 XMR"),
        "a non-zero change is drawn, exact and unit-bearing ({with_change:#?})"
    );
    assert!(
        !with_change.iter().any(|line| line.starts_with("FEE ")),
        "an incomputable fee must not be guessed ({with_change:#?})"
    );
}

/// At capacity every destination is itemized, including the subaddress marker; there is no
/// folded tail row to stand in for an output the operator did not see.
#[test]
fn subaddresses_are_marked_at_capacity_without_a_fold() {
    const MAX: usize = review_facts::XMR_REVIEW_DESTS_MAX;
    let mut facts = XmrReviewFacts {
        tx_count: 1,
        txs: [XmrTxReviewFacts::default(); review_facts::XMR_REVIEW_TXES_MAX],
        in_count: 1,
        in_total: 3_000_000_000,
        out_count: MAX as u16,
        send_total: 10_000,
        change: 0,
        fee: Some(3_000_000_000 - 10_000),
        payment_id: None,
        dests: [XmrDestFact {
            amount: 1_000,
            text_len: 4,
            is_subaddress: false,
        }; MAX],
        dests_listed: MAX as u16,
    };
    let addr = b"addr".repeat(MAX);
    if MAX > 0 {
        facts.dests[0].is_subaddress = true;
    }
    let shown = lines(&review::build_xmr(&facts, &addr).expect("page"));
    assert!(
        !shown.iter().any(|line| line.starts_with("AND ")),
        "an at-capacity page must not fold a tail: {shown:#?}"
    );
    if MAX == 0 {
        assert_eq!(
            shown.iter().filter(|line| line.starts_with("TO: ")).count(),
            0
        );
        return;
    }
    assert!(shown
        .iter()
        .any(|line| line == "AMOUNT 0.000000001 XMR SUB"));
    assert_eq!(
        shown.iter().filter(|line| line.starts_with("TO: ")).count(),
        MAX
    );
}

/// The profile's itemization capacity must fit both review styles it is compiled into.
///
/// This is the STANDARD-address row-cost formula: a 95 B address keeps `TO: <address>` on one
/// semantic line, so each destination costs two rows. Legacy's PID-plus-change worst case is six
/// fixed/detail rows plus two rows per listed destination. Unified is pointer-free: `MONERO`,
/// counts, send total, fee, an optional summary destination, change, optional payment id, then
/// destination pairs. Its PID-plus-change fixed overhead is six rows with zero listed
/// destinations and seven otherwise; each listed destination still costs two rows. Integrated
/// addresses can wrap onto extra rows; that overflow is covered by the separate fail-closed test.
/// `tiny-test` deliberately has only eight review rows, so its destination capacity derives to 0.
#[test]
fn configured_destination_capacity_fits_the_profile_review_budget() {
    const LEGACY_FIXED_LINES: usize = 6;
    const DEST_LINES: usize = 2;
    const MAX: usize = review_facts::XMR_REVIEW_DESTS_MAX;

    let facts = XmrReviewFacts {
        tx_count: 1,
        txs: [XmrTxReviewFacts::default(); review_facts::XMR_REVIEW_TXES_MAX],
        in_count: 1,
        in_total: 3_000_000,
        out_count: MAX as u16,
        send_total: 3_000_000,
        change: 1_000_000,
        fee: Some(1_000_000),
        payment_id: Some(XmrPaymentIdFact { bytes: [0; 8] }),
        dests: [XmrDestFact {
            amount: 1_000,
            text_len: 4,
            is_subaddress: false,
        }; MAX],
        dests_listed: MAX as u16,
    };
    let addr = b"addr".repeat(MAX);

    let expected_cap = match shlosilo::limits::REVIEW_LINES_MAX {
        8 => 0,
        32 => 11,
        48 | 64 => 16,
        other => panic!(
            "REVIEW_LINES_MAX={other} is a new XMR review profile; deliberately update the capacity pin"
        ),
    };
    println!(
        "XMR_REVIEW_PROFILE profile={} review_lines_max={} cap={} addr_bytes={} ws_bytes={}",
        shlosilo::limits::PROFILE,
        shlosilo::limits::REVIEW_LINES_MAX,
        MAX,
        review_facts::XMR_REVIEW_ADDR_BYTES * MAX,
        review_facts::ws_bytes(shlosilo::limits::UR_PAYLOAD_MAX),
    );
    assert_eq!(
        facts.dests.len(),
        expected_cap,
        "the profile's itemization capacity must not drift without a deliberate pin update",
    );

    let legacy = review::build_xmr(&facts, &addr).expect("the configured Legacy page fits");
    assert_eq!(
        legacy.lines().len(),
        LEGACY_FIXED_LINES + MAX * DEST_LINES,
        "the Legacy worst-case page must use exactly the budget the profile derives",
    );
    assert!(
        !legacy
            .lines()
            .iter()
            .any(|line| line.as_str().starts_with("AND ")),
        "Legacy must itemize the complete at-capacity set: {:?}",
        lines(&legacy)
    );

    let unified = review::build_xmr_with_style(&facts, &addr, review::ReviewStyle::Unified)
        .expect("the configured Unified page fits");
    let unified_expected = if MAX == 0 { 6 } else { 7 + MAX * DEST_LINES };
    assert_eq!(
        unified.lines().len(),
        unified_expected,
        "the Unified worst-case page must use exactly the budget the profile derives",
    );
    assert!(
        !unified
            .lines()
            .iter()
            .any(|line| line.as_str().starts_with("AND ")),
        "Unified must itemize the complete at-capacity set: {:?}",
        lines(&unified)
    );
}

/// A renderer given more outputs than the profile can itemize refuses instead of drawing a
/// hidden tail. The collector has its own direct regression; this pins the key-free boundary too.
#[test]
fn outputs_beyond_the_profile_capacity_are_refused_by_the_renderer() {
    let max = review_facts::XMR_REVIEW_DESTS_MAX;
    let facts = XmrReviewFacts {
        out_count: (max + 1) as u16,
        dests_listed: max as u16,
        ..XmrReviewFacts::default()
    };
    let addr = vec![b'a'; max];
    for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
        let result = review::build_xmr_with_style(&facts, &addr, style);
        match result {
            Err(error) => assert_eq!(
                error.kind,
                ShlosiloErrorKind::BufferTooSmall,
                "{style:?}: over-capacity outputs are a capacity refusal, not a folded page"
            ),
            Ok(view) => panic!(
                "{style:?}: over-capacity outputs rendered a hidden tail: {:?}",
                lines(&view)
            ),
        }
    }
}

/// The renderer rejects internally inconsistent facts instead of silently itemizing a prefix.
#[test]
fn mismatched_out_count_and_listed_are_refused() {
    let cap = review_facts::XMR_REVIEW_DESTS_MAX;
    if cap < 2 {
        // This destination-specific invariant needs two slots; tiny-test is covered by the
        // zero-capacity and one-destination refusals elsewhere.
        return;
    }
    for (out_count, dests_listed) in [(2, 1), (1, 2)] {
        let facts = XmrReviewFacts {
            out_count,
            dests_listed,
            ..XmrReviewFacts::default()
        };
        for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
            let error = review::build_xmr_with_style(&facts, &[], style)
                .err()
                .expect("mismatched output/listed counts must be refused");
            assert_eq!(
                error.kind,
                ShlosiloErrorKind::InvariantViolation,
                "{style:?}: out_count={out_count}, dests_listed={dests_listed}"
            );
        }
    }
}

fn synthetic_multi_tx_facts() -> XmrReviewFacts {
    let mut facts = XmrReviewFacts {
        tx_count: 2,
        txs: [XmrTxReviewFacts::default(); review_facts::XMR_REVIEW_TXES_MAX],
        in_count: 3,
        in_total: 362,
        out_count: 2,
        send_total: 300,
        change: 50,
        fee: Some(12),
        payment_id: None,
        dests: [XmrDestFact::default(); review_facts::XMR_REVIEW_DESTS_MAX],
        dests_listed: 0,
    };
    facts.txs[0] = XmrTxReviewFacts {
        in_count: 1,
        out_count: 1,
        send_total: 100,
        change: 20,
        fee: 5,
        first_dest: 0,
    };
    facts.txs[1] = XmrTxReviewFacts {
        in_count: 2,
        out_count: 1,
        send_total: 200,
        change: 30,
        fee: 7,
        first_dest: 1,
    };
    if review_facts::XMR_REVIEW_DESTS_MAX >= 2 {
        facts.dests[0] = XmrDestFact {
            amount: 100,
            text_len: 1,
            is_subaddress: false,
        };
        facts.dests[1] = XmrDestFact {
            amount: 200,
            text_len: 1,
            is_subaddress: false,
        };
        facts.dests_listed = 2;
    }
    facts
}

#[test]
fn eight_tx_short_destinations_enforce_the_line_budget() {
    const TXES: usize = 8;
    if review_facts::XMR_REVIEW_DESTS_MAX < TXES {
        return;
    }
    let mut facts = XmrReviewFacts {
        tx_count: TXES as u16,
        txs: [XmrTxReviewFacts::default(); review_facts::XMR_REVIEW_TXES_MAX],
        in_count: TXES as u16,
        in_total: (TXES as u64) * 105,
        out_count: TXES as u16,
        send_total: (TXES as u64) * 100,
        change: 0,
        fee: Some((TXES as u64) * 5),
        payment_id: None,
        dests: [XmrDestFact {
            amount: 100,
            text_len: 1,
            is_subaddress: false,
        }; review_facts::XMR_REVIEW_DESTS_MAX],
        dests_listed: TXES as u16,
    };
    for (index, tx) in facts.txs.iter_mut().enumerate().take(TXES) {
        *tx = XmrTxReviewFacts {
            in_count: 1,
            out_count: 1,
            send_total: 100,
            change: 0,
            fee: 5,
            first_dest: index as u16,
        };
    }

    for (style, expected_lines) in [
        (review::ReviewStyle::Legacy, 50),
        (review::ReviewStyle::Unified, 58),
    ] {
        let fits = expected_lines <= shlosilo::limits::REVIEW_LINES_MAX;
        println!(
            "eight_tx_short_destinations_enforce_the_line_budget profile={} style={style:?} expected_lines={expected_lines} review_lines_max={} branch={}",
            shlosilo::limits::PROFILE,
            shlosilo::limits::REVIEW_LINES_MAX,
            if fits { "exact-fit" } else { "buffer-too-small" }
        );
        let result = review::build_xmr_with_style(&facts, b"ABCDEFGH", style);
        if !fits {
            let error = result.err().unwrap_or_else(|| {
                panic!("{style:?}: over-budget eight-tx view rendered instead of refusing")
            });
            assert_eq!(
                error.kind,
                ShlosiloErrorKind::BufferTooSmall,
                "{style:?}: cumulative line overflow must be a capacity refusal"
            );
        } else {
            let view = result.expect("the profile line budget fits the exact eight-tx view");
            assert_eq!(view.lines().len(), expected_lines, "{style:?}");
        }
    }
}

fn assert_multi_tx_invariant(facts: &XmrReviewFacts, case: &str) {
    for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
        let error = review::build_xmr_with_style(facts, b"AB", style)
            .err()
            .unwrap_or_else(|| panic!("{case}: {style:?} accepted inconsistent multi-tx facts"));
        assert_eq!(
            error.kind,
            ShlosiloErrorKind::InvariantViolation,
            "{case}: {style:?}"
        );
    }
}

#[test]
fn multi_tx_invariants_reject_gaps_overlaps_and_range_mismatches() {
    if review_facts::XMR_REVIEW_DESTS_MAX < 2 {
        return;
    }
    let mut gap = synthetic_multi_tx_facts();
    gap.txs[1].first_dest = 2;
    assert_multi_tx_invariant(&gap, "destination gap");

    let mut overlap = synthetic_multi_tx_facts();
    overlap.txs[1].first_dest = 0;
    assert_multi_tx_invariant(&overlap, "destination overlap");

    let mut range = synthetic_multi_tx_facts();
    range.txs[1].out_count = 2;
    assert_multi_tx_invariant(&range, "range exceeds listed destinations");

    let mut uncovered = synthetic_multi_tx_facts();
    uncovered.txs[1].out_count = 0;
    assert_multi_tx_invariant(&uncovered, "ranges do not cover listed destinations");
}

#[test]
fn multi_tx_invariants_reject_aggregate_and_fee_mismatches() {
    if review_facts::XMR_REVIEW_DESTS_MAX < 2 {
        return;
    }
    let mut inputs = synthetic_multi_tx_facts();
    inputs.in_count = 4;
    assert_multi_tx_invariant(&inputs, "aggregate input count");

    let mut outputs = synthetic_multi_tx_facts();
    outputs.out_count = 3;
    assert_multi_tx_invariant(&outputs, "aggregate output count");

    let mut send = synthetic_multi_tx_facts();
    send.send_total = 301;
    assert_multi_tx_invariant(&send, "aggregate send total");

    let mut change = synthetic_multi_tx_facts();
    change.change = 51;
    assert_multi_tx_invariant(&change, "aggregate change");

    let mut fee_sum = synthetic_multi_tx_facts();
    fee_sum.fee = Some(13);
    assert_multi_tx_invariant(&fee_sum, "aggregate fee sum");

    let mut no_fee = synthetic_multi_tx_facts();
    no_fee.fee = None;
    assert_multi_tx_invariant(&no_fee, "missing fee");

    let mut economics = synthetic_multi_tx_facts();
    economics.in_total = 363;
    assert_multi_tx_invariant(
        &economics,
        "send plus change plus fee differs from input total",
    );

    let mut send_overflow = synthetic_multi_tx_facts();
    send_overflow.txs[0].send_total = u64::MAX;
    send_overflow.txs[1].send_total = 1;
    send_overflow.send_total = 0;
    assert_multi_tx_invariant(&send_overflow, "per-tx send sum overflow");

    let mut total_overflow = synthetic_multi_tx_facts();
    total_overflow.txs[0].send_total = u64::MAX;
    total_overflow.txs[0].change = 1;
    total_overflow.txs[0].fee = 0;
    total_overflow.txs[1] = XmrTxReviewFacts {
        in_count: 2,
        out_count: 1,
        send_total: 0,
        change: 0,
        fee: 0,
        first_dest: 1,
    };
    total_overflow.send_total = u64::MAX;
    total_overflow.change = 1;
    total_overflow.fee = Some(0);
    total_overflow.in_total = 0;
    assert_multi_tx_invariant(&total_overflow, "send plus change overflow");

    let mut fee_overflow = synthetic_multi_tx_facts();
    fee_overflow.txs[0].fee = u64::MAX;
    fee_overflow.txs[1].fee = 1;
    fee_overflow.fee = Some(0);
    assert_multi_tx_invariant(&fee_overflow, "per-tx fee sum overflow");
}

#[test]
fn multi_tx_count_above_eight_is_buffer_too_small() {
    let mut facts = synthetic_multi_tx_facts();
    facts.tx_count = review_facts::XMR_REVIEW_TXES_MAX as u16 + 1;
    for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
        let error = review::build_xmr_with_style(&facts, b"AB", style)
            .err()
            .expect("more than eight transactions must be a capacity refusal");
        assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall, "{style:?}");
    }
}

/// The multi-tx fixed rows must fit exactly where the profile budget permits them.
#[test]
fn multi_tx_capacity_matches_the_profile_review_budget() {
    let facts = synthetic_multi_tx_facts();
    for (style, expected_lines) in [
        (review::ReviewStyle::Legacy, 16),
        (review::ReviewStyle::Unified, 18),
    ] {
        let result = review::build_xmr_with_style(&facts, b"AB", style);
        if review_facts::XMR_REVIEW_DESTS_MAX < 2
            || expected_lines > shlosilo::limits::REVIEW_LINES_MAX
        {
            let error = result
                .err()
                .unwrap_or_else(|| panic!("{style:?}: over-budget multi-tx facts rendered"));
            assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall, "{style:?}");
        } else {
            let view = result.expect("the profile budget fits the exact multi-tx view");
            assert_eq!(view.lines().len(), expected_lines, "{style:?}");
            assert!(view.lines().iter().any(|line| line.as_str() == "TX 1/2"));
            assert!(view.lines().iter().any(|line| line.as_str() == "TX 2/2"));
        }
    }
}

/// Integrated addresses can be 106 B, so `TO: <address>` wraps to two rows and each destination
/// costs three rows. The profile cap is a standard-address budget; overflow must fail closed.
#[test]
fn integrated_address_wrap_overflow_is_buffer_too_small() {
    let cap = review_facts::XMR_REVIEW_DESTS_MAX;
    if cap == 0 {
        return;
    }
    let mut facts = XmrReviewFacts {
        out_count: cap as u16,
        dests_listed: cap as u16,
        ..XmrReviewFacts::default()
    };
    for dest in &mut facts.dests {
        dest.amount = 1;
        dest.text_len = review_facts::XMR_REVIEW_ADDR_BYTES as u16;
    }
    let addr = vec![b'A'; review_facts::XMR_REVIEW_ADDR_BYTES * cap];
    for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
        let expected_lines = match style {
            review::ReviewStyle::Legacy => 4 + 3 * cap,
            review::ReviewStyle::Unified => 6 + 3 * cap,
        };
        let result = review::build_xmr_with_style(&facts, &addr, style);
        if expected_lines > shlosilo::limits::REVIEW_LINES_MAX {
            match result {
                Err(error) => assert_eq!(
                    error.kind,
                    ShlosiloErrorKind::BufferTooSmall,
                    "{style:?}: integrated-address row overflow must be a capacity refusal"
                ),
                Ok(view) => panic!(
                    "{style:?}: integrated-address overflow rendered instead of failing closed: {:?}",
                    lines(&view)
                ),
            }
        } else {
            // stress-test has enough headroom for this maximum integrated shape. Verify the
            // exact three-rows-per-destination result instead of inventing an overflow.
            let view = result.expect("the profile line budget fits this integrated shape");
            assert_eq!(view.lines().len(), expected_lines, "{style:?}");
        }
    }
}

/// A facts object that claims more listed destinations than the profile can hold is an
/// internal invariant violation, not a slice panic and not a silently shortened page.
#[test]
fn listed_destinations_beyond_the_profile_capacity_are_refused() {
    let facts = XmrReviewFacts {
        dests_listed: (review_facts::XMR_REVIEW_DESTS_MAX as u16).saturating_add(1),
        ..XmrReviewFacts::default()
    };
    let error = review::build_xmr(&facts, &[])
        .err()
        .expect("over-capacity facts must be refused");
    assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
}

/// Design §9's memory question, answered by measurement rather than by the note.
///
/// The note assumed the review pools fit the PSBT review arena. They do not: the model pools
/// alone are larger than `limits::PSBT_ARENA_BYTES`, and the decryption additionally needs the
/// algorithm-defined 2 MiB CryptoNight scratchpad. So the review is carved from the span that
/// already holds these pools on the signing leg (`SignWsLayout`), which this test also proves
/// must be big enough for the largest container the UR layer can deliver.
#[test]
fn the_review_does_not_fit_the_psbt_review_arena() {
    let pools = review_facts::pools_bytes();
    let arena = shlosilo::limits::PSBT_ARENA_BYTES;
    println!("pools_bytes() = {pools}, PSBT_ARENA_BYTES = {arena}");
    assert!(
        pools > arena,
        "measurement changed: pools {pools} vs arena {arena} — re-read design §9's memory \
         attribution before resurrecting the arena carve"
    );
    // Behavioural form of the same fact: a span of exactly the arena size cannot be carved.
    let mut arena_sized = vec![0u8; arena];
    assert!(
        review_facts::carve(&mut arena_sized, LAB_UNSIGNED.len()).is_none(),
        "the review must not silently fit an undersized span"
    );
    // The largest container the UR layer accepts still fits the span the session lends.
    let biggest = shlosilo::limits::UR_PAYLOAD_MAX;
    let need = review_facts::ws_bytes(biggest);
    let sign_ws = SignWsLayout::compute().total;
    println!("ws_bytes(UR_PAYLOAD_MAX = {biggest}) = {need}, SignWsLayout::total = {sign_ws}");
    assert!(
        need <= sign_ws,
        "the review needs {need} B but the sign workspace is {sign_ws} B"
    );
}

/// The keyless entry stays keyless: `review::build` cannot render XMR, and says so with the
/// refusal it always gave. This is what keeps the view key out of `review::build`'s signature.
///
/// Pinned only where the keyless entry exists: its rec span is BTC's (`KvRec`), because the
/// only pages that entry can build are PSBT ones. In a build without `chain-btc` the type is
/// not there to name, and the refusals it asserts are already covered by the eth/xmr arms.
#[cfg(feature = "chain-btc")]
#[test]
fn the_keyless_build_entry_still_refuses_xmr() {
    let mut arena = vec![0u8; shlosilo::limits::PSBT_ARENA_BYTES];
    let mut recs: Vec<shlosilo::chain::btc::psbt::KvRec> = Vec::new();
    let mut typed = vec![0u8; shlosilo::ffi::c_abi::review_ws_len()];
    for tag in [UrTypeTag::XmrTxUnsigned, UrTypeTag::CryptoMoneroTx] {
        assert!(review::needs_view_key(tag), "{tag:?} needs the view key");
        let built = review::build(
            tag,
            LAB_UNSIGNED,
            shlosilo::network::Network::BitcoinMainnet,
            None,
            &mut arena,
            &mut recs[..],
            &mut typed,
        );
        let error = match built {
            Err(error) => error,
            Ok(view) => panic!(
                "no key, no page: {tag:?} produced {} rows",
                view.lines().len()
            ),
        };
        assert_eq!(error.kind, ShlosiloErrorKind::ChainKindUnsupported);
    }
    // ...and the chains that never needed a key still do not ask for one.
    for tag in [
        UrTypeTag::CryptoPsbt,
        UrTypeTag::Psbt,
        UrTypeTag::EthSignRequest,
    ] {
        assert!(
            !review::needs_view_key(tag),
            "{tag:?} must not need a view key"
        );
    }
}

/// Re-encrypt the real lab fixture after one structural mutation. The container
/// stays signature-valid for the same wallet, so the review parser — not the
/// envelope check — is what the assertions below exercise.
fn encrypted_lab_with(
    mutate: impl FnOnce(&mut TxConstructionData<'_>),
) -> zeroize::Zeroizing<Vec<u8>> {
    let view_sk = lab_view_sk();
    let source = lab_unsigned_for_style();
    let plain = decrypt_unsigned_txset(&source, &view_sk).expect("decrypt the lab fixture");
    let mut ws = vec![0u8; review_facts::ws_bytes(plain.len())];
    let review_facts::XmrReviewWs { pools, .. } =
        review_facts::carve(&mut ws, plain.len()).expect("carve review pools");
    // The parser gives each list only its decoded length as backing capacity.
    // Tests that exercise the output ceiling need room to build a larger model;
    // keep that expansion outside the borrowed workspace so it outlives serialization.
    let mut expanded_splits = vec![TxDestinationEntry::default(); 64];
    let mut unsigned = deserialize_unsigned_tx(&plain, pools).expect("parse the lab fixture");
    {
        let tx = unsigned.txes[0].as_mut().expect("one lab transaction");
        let old_entries: Vec<_> = tx.splitted_dsts.iter().cloned().collect();
        let _old_splits = core::mem::replace(
            &mut tx.splitted_dsts,
            shlosilo::types::SliceVec::new(&mut []),
        );
        tx.splitted_dsts = shlosilo::types::SliceVec::new(&mut expanded_splits);
        for entry in old_entries {
            tx.splitted_dsts
                .push(entry)
                .expect("expanded split capacity");
        }
        mutate(tx);
    }
    let mutated_plain = serialize_unsigned_tx(&unsigned);
    drop(ws);
    encrypt_unsigned_txset(mutated_plain, &view_sk, &mut rand_core::OsRng)
        .expect("re-encrypt the mutated fixture")
}

fn styled_page(
    payload: &[u8],
    style: review::ReviewStyle,
) -> Result<review::ReviewView, shlosilo::error::ShlosiloError> {
    let mut ws = review_span();
    review::build_xmr_request_with_style(
        &lab_view_sk(),
        payload,
        Network::MoneroStagenet,
        &mut ws,
        style,
    )
}

/// Rebuild the real lab transaction as a no-change transfer to `recipient_count` distinct
/// standard recipients. Empty address text forces review to derive each canonical address from
/// the output keys, exactly as wallet2 does for a destination entry without display text.
fn encrypted_lab_with_recipients(recipient_count: usize) -> zeroize::Zeroizing<Vec<u8>> {
    assert!(recipient_count > 0 && recipient_count <= XMR_OUTPUTS_MAX);
    encrypted_lab_with(move |tx| {
        let input_total = tx
            .sources
            .iter()
            .flatten()
            .try_fold(0u64, |total, source| total.checked_add(source.amount))
            .expect("small lab input total");
        tx.change_dts.amount = 0;

        // The one/two-output lab export carries wallet2's zero encrypted-PID dummy. Above two
        // outputs that same value is a real PID, so remove only the nonce and preserve the rest.
        let mut extra_pos = 0;
        let mut extra = TxExtra::deserialize(&tx.extra, &mut extra_pos)
            .expect("parse the lab transaction extra");
        assert_eq!(extra_pos, tx.extra.len(), "the lab extra is fully parsed");
        extra.encrypted_payment_id = None;
        replace_extra(tx, extra);

        let send_total = (1..=recipient_count as u64)
            .try_fold(0u64, |total, index| total.checked_add(index * 1_000_000))
            .expect("small recipient total");
        tx.splitted_dsts.clear();
        for index in 0..recipient_count {
            let spend_scalar = [index as u8 + 1; 32];
            let view_scalar = [index as u8 + 0x41; 32];
            let dest = TxDestinationEntry {
                original: heapless::Vec::new(),
                amount: (index as u64 + 1) * 1_000_000,
                spend_public_key: point_to_compressed(
                    &base_mul_raw(&spend_scalar).expect("valid recipient spend scalar"),
                ),
                view_public_key: point_to_compressed(
                    &base_mul_raw(&view_scalar).expect("valid recipient view scalar"),
                ),
                is_subaddress: false,
                is_integrated: false,
            };
            tx.splitted_dsts
                .push(dest)
                .expect("expanded split capacity");
        }
        let amounts = validate_and_sum_tx(tx).expect("valid no-change recipient economics");
        assert_eq!(amounts.input_total, input_total);
        assert_eq!(amounts.send_total, send_total);
        assert_eq!(amounts.change, 0);
        assert_eq!(amounts.fee, input_total - send_total);
    })
}

/// Two independently parsed copies of the same real transaction form one unsigned txset. Each
/// transaction stays within the signer's 16-output ceiling while their cumulative recipient
/// groups exceed the host review cap, reaching the collector's cross-transaction guard.
fn encrypted_lab_with_two_recipient_txes(recipient_count: usize) -> zeroize::Zeroizing<Vec<u8>> {
    let payload = encrypted_lab_with_recipients(recipient_count);
    let view_sk = lab_view_sk();
    let plain = decrypt_unsigned_txset(&payload, &view_sk).expect("decrypt recipient fixture");
    let combined_plain = {
        let mut ws_a = vec![0u8; review_facts::ws_bytes(plain.len())];
        let mut ws_b = vec![0u8; review_facts::ws_bytes(plain.len())];
        let review_facts::XmrReviewWs { pools: pools_a, .. } =
            review_facts::carve(&mut ws_a, plain.len()).expect("carve first recipient tx pools");
        let review_facts::XmrReviewWs { pools: pools_b, .. } =
            review_facts::carve(&mut ws_b, plain.len()).expect("carve second recipient tx pools");
        let mut unsigned_a =
            deserialize_unsigned_tx(&plain, pools_a).expect("parse first recipient tx");
        let mut unsigned_b =
            deserialize_unsigned_tx(&plain, pools_b).expect("parse second recipient tx");
        let mut slots: [Option<TxConstructionData>; 2] = core::array::from_fn(|_| None);
        let mut txes = shlosilo::types::SliceVec::new(&mut slots);
        txes.push(Some(unsigned_a.txes[0].take().expect("first tx slot")))
            .expect("first combined tx");
        txes.push(Some(unsigned_b.txes[0].take().expect("second tx slot")))
            .expect("second combined tx");
        let combined = UnsignedTx {
            txes,
            transfers: None,
        };
        serialize_unsigned_tx(&combined)
    };
    encrypt_unsigned_txset(combined_plain, &view_sk, &mut rand_core::OsRng)
        .expect("re-encrypt the two-transaction recipient fixture")
}

fn direct_facts(payload: &[u8]) -> Result<(XmrReviewFacts, usize), shlosilo::error::ShlosiloError> {
    let mut ws = review_span();
    let review_facts::XmrReviewWs {
        scratch,
        pools,
        addr,
    } = review_facts::carve(&mut ws, payload.len()).expect("carve direct facts workspace");
    review_facts::facts_from_unsigned(
        &lab_view_sk(),
        payload,
        Network::MoneroStagenet,
        scratch,
        pools,
        addr,
    )
}

fn assert_recipients_itemized(payload: &[u8], recipient_count: usize) {
    for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
        let view = styled_page(payload, style).expect("in-capacity recipient fixture reviews");
        let shown = lines(&view);
        assert!(
            !shown.iter().any(|line| line.starts_with("AND ")),
            "{style:?}: no recipient may be folded: {shown:#?}"
        );
        assert_eq!(
            shown
                .iter()
                .filter(|line| line.starts_with("AMOUNT "))
                .count(),
            recipient_count,
            "{style:?}: every recipient amount must be itemized: {shown:#?}"
        );
        let to_rows = shown
            .iter()
            .filter_map(|line| line.strip_prefix("TO: "))
            .collect::<Vec<_>>();
        match style {
            review::ReviewStyle::Legacy => assert_eq!(
                to_rows.len(),
                recipient_count,
                "Legacy must show every recipient address: {shown:#?}"
            ),
            review::ReviewStyle::Unified => {
                assert_eq!(
                    to_rows.len(),
                    recipient_count + 1,
                    "Unified repeats the first recipient in its summary: {shown:#?}"
                );
                let distinct = to_rows
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(distinct.len(), recipient_count);
            }
        }
        for index in 1..=recipient_count {
            let amount = format!("AMOUNT {} XMR", format_xmr_micros(index));
            assert!(
                shown.contains(&amount),
                "{style:?}: missing recipient {index} amount {amount}: {shown:#?}"
            );
        }
    }
}

fn format_xmr_micros(micros: usize) -> String {
    format!("0.{:06}", micros).trim_end_matches('0').to_string()
}

fn assert_recipient_count_refused_by_renderer(recipient_count: usize) {
    let cap = review_facts::XMR_REVIEW_DESTS_MAX;
    let facts = XmrReviewFacts {
        out_count: recipient_count as u16,
        dests_listed: cap as u16,
        ..XmrReviewFacts::default()
    };
    let addr = vec![b'a'; cap];
    for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
        let error = review::build_xmr_with_style(&facts, &addr, style)
            .err()
            .expect("the renderer must refuse outputs above the profile cap");
        assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall, "{style:?}");
    }
}

#[test]
fn nine_recipients_are_itemized_or_refused_by_profile_capacity() {
    let payload = encrypted_lab_with_recipients(9);
    let cap = review_facts::XMR_REVIEW_DESTS_MAX;
    if payload.len() > shlosilo::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN {
        // tiny-test cannot transport this real container; its zero-cap renderer contract is
        // exercised with the same output count instead of misclassifying a transport refusal.
        assert_recipient_count_refused_by_renderer(9);
        return;
    }
    if shlosilo::limits::REVIEW_LINES_MAX >= 48 {
        assert!(
            cap >= 9,
            "48/64-row profiles must keep nine-recipient visibility, got cap {cap}"
        );
        assert_recipients_itemized(&payload, 9);
    } else if cap < 9 {
        for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
            let error = styled_page(&payload, style)
                .err()
                .expect("nine recipients exceed this profile's review cap");
            assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall, "{style:?}");
        }
    } else {
        assert_recipients_itemized(&payload, 9);
    }
}

#[test]
fn sixteen_recipients_are_itemized_only_at_full_capacity() {
    let payload = encrypted_lab_with_recipients(16);
    let cap = review_facts::XMR_REVIEW_DESTS_MAX;
    if payload.len() > shlosilo::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN {
        // tiny-test cannot transport this real container; its zero-cap renderer contract is
        // exercised with the same output count instead of misclassifying a transport refusal.
        assert_recipient_count_refused_by_renderer(16);
        return;
    }
    if shlosilo::limits::REVIEW_LINES_MAX >= 48 {
        assert!(
            cap >= 16,
            "48/64-row profiles must keep sixteen-recipient visibility, got cap {cap}"
        );
        assert_recipients_itemized(&payload, 16);
    } else if cap < 16 {
        for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
            let error = styled_page(&payload, style)
                .err()
                .expect("sixteen recipients exceed this profile's review cap");
            assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall, "{style:?}");
        }
    } else {
        assert_recipients_itemized(&payload, 16);
    }
}

#[test]
fn facts_from_unsigned_refuses_cumulative_recipients_over_capacity() {
    if review_facts::XMR_REVIEW_DESTS_MAX == 0 {
        let payload = lab_unsigned_for_style();
        let error = direct_facts(&payload)
            .expect_err("a zero-capacity profile must refuse even one recipient");
        assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
        return;
    }
    let payload = encrypted_lab_with_two_recipient_txes(9);
    if payload.len() > shlosilo::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN {
        // The direct collector regression is a host/full-payload probe; tiny-test cannot
        // transport this two-transaction fixture and rejects it at the parser budget first.
        return;
    }
    let error = direct_facts(&payload)
        .expect_err("the collector must refuse cumulative recipient groups above its cap");
    assert_eq!(
        error.kind,
        ShlosiloErrorKind::BufferTooSmall,
        "the direct collector guard must reject the second transaction before copying a hidden tail"
    );
}

fn signed_prefix(signed_artifact: &[u8]) -> TransactionPrefix {
    let plain =
        decrypt_signed_txset(signed_artifact, &lab_view_sk()).expect("decrypt signed fixture");
    let mut ptx = core::array::from_fn::<Option<PendingTx<'_>>, 2, _>(|_| None);
    let mut sel = [0u8; 256];
    let mut ki_str = [0u8; 4096];
    let mut dests = core::array::from_fn::<_, 16, _>(|_| TxDestinationEntry::default());
    let mut sources = core::array::from_fn::<_, 32, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 64, _>(|_| TxDestinationEntry::default());
    let mut cons_sel = [0usize; 256];
    let mut extra = [0u8; 8192];
    let mut cons_dests = core::array::from_fn::<_, 64, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 256];
    let mut key_images = [[0u8; 32]; 128];
    let mut tx_key_images =
        core::array::from_fn::<TxKeyImageEntry, 320, _>(|_| TxKeyImageEntry::default());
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
    .expect("parse signed fixture");
    assert_eq!(signed.ptx.len(), 1, "the lab fixture signs one transaction");
    let pending = signed.ptx.iter().flatten().next().expect("signed tx");
    let mut position = 0;
    TransactionPrefix::deserialize(pending.tx_bytes, &mut position)
        .expect("parse signed transaction prefix")
}

fn sign_reviewed_lab(payload: &[u8], view: &review::ReviewView) -> Vec<u8> {
    let seed = lab_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        ki_records: &[],
        review_digest: review::review_digest(view),
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0u8; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let written = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        payload,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect("the reviewed fixture signs");
    output.truncate(written);
    output
}

fn assert_rct_config_refused(payload: &[u8], case: &str) {
    let mut ws = review_span();
    let review_error =
        review::build_xmr_request(&lab_view_sk(), payload, Network::MoneroStagenet, &mut ws)
            .err()
            .unwrap_or_else(|| panic!("{case}: review must refuse the unsupported RCT config"));
    assert_eq!(
        review_error.kind,
        ShlosiloErrorKind::EncodingInvalidFormat,
        "{case}: review must fail with EncodingInvalidFormat"
    );

    let seed = lab_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let before = output.clone();
    let sign_error = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        payload,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect_err("{case}: capability signing must refuse the unsupported RCT config");
    assert_eq!(
        sign_error.kind,
        ShlosiloErrorKind::EncodingInvalidFormat,
        "{case}: signing must fail with EncodingInvalidFormat"
    );
    assert_eq!(
        output, before,
        "{case}: refusal must leave the output sentinel unchanged"
    );
}

fn assert_source_index_refused(payload: &[u8], case: &str) {
    let mut ws = review_span();
    let review_error =
        review::build_xmr_request(&lab_view_sk(), payload, Network::MoneroStagenet, &mut ws)
            .err()
            .unwrap_or_else(|| panic!("{case}: review must refuse the invalid source index"));
    assert_eq!(
        review_error.kind,
        ShlosiloErrorKind::EncodingInvalidFormat,
        "{case}: review must fail with EncodingInvalidFormat"
    );

    let seed = lab_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let before = output.clone();
    let sign_error = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        payload,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect_err(&format!(
        "{case}: capability signing must refuse the invalid source index"
    ));
    assert_eq!(
        sign_error.kind,
        ShlosiloErrorKind::EncodingInvalidFormat,
        "{case}: signing must fail with EncodingInvalidFormat"
    );
    assert_eq!(
        output, before,
        "{case}: refusal must leave the output sentinel unchanged"
    );
}

#[test]
fn source_index_real_output_equal_outputs_len_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| {
        let source = tx.sources[0].as_mut().expect("one lab source");
        source.real_output = source.outputs.len() as u64;
    });
    assert_source_index_refused(&mutated, "real_output == outputs.len()");
}

#[test]
fn source_index_real_output_256_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| {
        tx.sources[0].as_mut().expect("one lab source").real_output = 256;
    });
    assert_source_index_refused(&mutated, "real_output == 256");
}

#[test]
fn source_index_real_output_u64_max_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| {
        tx.sources[0].as_mut().expect("one lab source").real_output = u64::MAX;
    });
    assert_source_index_refused(&mutated, "real_output == u64::MAX");
}

#[test]
fn source_index_additional_key_index_equal_len_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| {
        let source = tx.sources[0].as_mut().expect("one lab source");
        source
            .real_out_additional_tx_keys
            .push(zeroize::Zeroizing::new([0x11; 32]))
            .expect("first additional key");
        source
            .real_out_additional_tx_keys
            .push(zeroize::Zeroizing::new([0x22; 32]))
            .expect("second additional key");
        source.real_output_in_tx_index = source.real_out_additional_tx_keys.len() as u64;
    });
    assert_source_index_refused(
        &mutated,
        "real_output_in_tx_index == additional_keys.len() with two keys",
    );
}

#[test]
fn source_index_single_additional_key_with_nonzero_tx_index_remains_accepted() {
    let mutated = encrypted_lab_with(|tx| {
        let source = tx.sources[0].as_mut().expect("one lab source");
        source
            .real_out_additional_tx_keys
            .push(zeroize::Zeroizing::new([0x33; 32]))
            .expect("one compressed additional key");
        source.real_output_in_tx_index = 7;
    });
    let mut ws = review_span();
    review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
        .expect("one additional key keeps the intentional compression shortcut");
}

#[test]
fn rct_config_missing_rct_bit_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| tx.use_rct = 2);
    assert_rct_config_refused(&mutated, "use_rct=2");
}

#[test]
fn rct_config_borromean_range_proof_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| tx.rct_config.range_proof_type = 0);
    assert_rct_config_refused(&mutated, "range_proof_type=0");
}

#[test]
fn rct_config_unknown_range_proof_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| tx.rct_config.range_proof_type = 4);
    assert_rct_config_refused(&mutated, "range_proof_type=4");
}

#[test]
fn rct_config_bp_version_3_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| tx.rct_config.bp_version = 3);
    assert_rct_config_refused(&mutated, "bp_version=3");
}

#[test]
fn rct_config_bp_version_0_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| tx.rct_config.bp_version = 0);
    assert_rct_config_refused(&mutated, "bp_version=0");
}

#[test]
fn rct_config_nonzero_version_is_refused_by_review_and_signing() {
    let mutated = encrypted_lab_with(|tx| tx.rct_config.version = 1);
    assert_rct_config_refused(&mutated, "version=1");
}

#[test]
fn review_accepts_supported_range_proof_types_and_rct_flag_bits() {
    for use_rct in [1, 3] {
        for range_proof_type in [1, 2, 3] {
            let mutated = encrypted_lab_with(|tx| {
                tx.use_rct = use_rct;
                tx.rct_config.range_proof_type = range_proof_type;
            });
            let mut ws = review_span();
            review::build_xmr_request(
                &lab_view_sk(),
                &mutated,
                Network::MoneroStagenet,
                &mut ws,
            )
            .unwrap_or_else(|error| {
                panic!(
                    "use_rct={use_rct}, range_proof_type={range_proof_type}: supported RCT config must review, got {error:?}"
                )
            });
        }
    }
}

fn assert_nonzero_unlock_time_refused(payload: &[u8], expected_unlock_time: u64) {
    let view_sk = lab_view_sk();
    let plain = decrypt_unsigned_txset(payload, &view_sk).expect("decrypt the mutated lab fixture");
    let mut ws = vec![0u8; review_facts::ws_bytes(plain.len())];
    let review_facts::XmrReviewWs { pools, .. } =
        review_facts::carve(&mut ws, plain.len()).expect("carve unlock-time review pools");
    let unsigned = deserialize_unsigned_tx(&plain, pools).expect("parse the mutated lab fixture");
    assert_eq!(
        unsigned.txes[0]
            .as_ref()
            .expect("one lab transaction")
            .unlock_time,
        expected_unlock_time,
        "the production parser must observe the non-zero wire field"
    );

    let mut ws = review_span();
    let review_result =
        review::build_xmr_request(&view_sk, payload, Network::MoneroStagenet, &mut ws);
    let direct_result = direct_sign_lab_payload(payload);

    let seed = lab_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let before = output.clone();
    let capability_result = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        payload,
        &[0x77; 32],
        options,
        &mut output,
    );

    assert!(
        review_result.is_err() && direct_result.is_err() && capability_result.is_err(),
        "non-zero unlock_time must be refused before review/sign; review_accepted={}, direct_accepted={}, capability_accepted={}",
        review_result.is_ok(),
        direct_result.is_ok(),
        capability_result.is_ok(),
    );
    assert_eq!(
        review_result.err().expect("review refusal").kind,
        ShlosiloErrorKind::EncodingInvalidFormat,
        "review must reject non-zero unlock_time as EncodingInvalidFormat"
    );
    assert_eq!(
        direct_result.expect_err("direct signer refusal").kind,
        ShlosiloErrorKind::EncodingInvalidFormat,
        "direct signer must reject non-zero unlock_time as EncodingInvalidFormat"
    );
    assert_eq!(
        capability_result
            .expect_err("capability signer refusal")
            .kind,
        ShlosiloErrorKind::EncodingInvalidFormat,
        "capability signer must reject non-zero unlock_time as EncodingInvalidFormat"
    );
    assert_eq!(
        output, before,
        "refusal must not emit or overwrite a partial artifact"
    );
}

/// Monero deprecates non-zero unlock times for new transactions; every product
/// entry point must refuse the mutated real fixture before review or signing.
#[test]
fn nonzero_unlock_time_is_refused_by_review_direct_signer_and_capability() {
    let mutated = encrypted_lab_with(|tx| tx.unlock_time = 12_345);
    assert_nonzero_unlock_time_refused(&mutated, 12_345);
}

/// The stock zero/unset path keeps its existing review shape and signed prefix value.
#[test]
fn zero_unlock_time_is_reviewed_and_signed_identically() {
    let mut ws = review_span();
    let view = review::build_xmr_request(
        &lab_view_sk(),
        LAB_UNSIGNED,
        Network::MoneroStagenet,
        &mut ws,
    )
    .expect("the zero-unlock fixture reviews");
    assert!(
        !lines(&view).iter().any(|line| line.starts_with("UNLOCK ")),
        "zero unlock_time must not add a review row: {:?}",
        lines(&view)
    );
    let signed = sign_reviewed_lab(LAB_UNSIGNED, &view);
    assert_eq!(
        signed_prefix(&signed).unlock_time,
        0,
        "the zero unlock_time must remain zero in the signed transaction prefix"
    );
}

fn replace_extra(tx: &mut TxConstructionData<'_>, extra: TxExtra) {
    replace_extra_bytes(tx, &extra.serialize());
}

fn replace_extra_bytes(tx: &mut TxConstructionData<'_>, bytes: &[u8]) {
    tx.extra.clear();
    for byte in bytes {
        tx.extra.push(*byte).expect("fixed-cap extra");
    }
}

fn set_source_amount(tx: &mut TxConstructionData<'_>, amount: u64) {
    let source = tx.sources[0].as_mut().expect("one lab source");
    source.amount = amount;
    let real_output = usize::try_from(source.real_output).expect("lab real-output index");
    let commitment = monero_ed25519::Commitment::new(
        shlosilo::chain::xmr::transaction::bytes_to_monerod_scalar(source.mask.expose()),
        amount,
    )
    .commit()
    .compress()
    .to_bytes();
    source
        .outputs
        .get_mut(real_output)
        .expect("lab real-output ring member")
        .mask = commitment;
}

fn uppercase_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(HEX[usize::from(byte >> 4)] as char);
        text.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    text
}

fn assert_pid_review_row(payload: &[u8], payment_id: &[u8]) {
    let expected = format!("PID {}", uppercase_hex(payment_id));
    let mut ws = review_span();
    let review_facts::XmrReviewWs {
        scratch,
        pools,
        addr,
    } = review_facts::carve(&mut ws, payload.len()).expect("carve payment-id review pools");
    let (facts, _) = review_facts::facts_from_unsigned(
        &lab_view_sk(),
        payload,
        Network::MoneroStagenet,
        scratch,
        pools,
        addr,
    )
    .expect("derive payment-id facts");
    let fact = facts.payment_id.expect("the payment-id fact is present");
    assert_eq!(&fact.bytes[..], payment_id);

    for style in [review::ReviewStyle::Legacy, review::ReviewStyle::Unified] {
        let mut ws = review_span();
        let view = review::build_xmr_request_with_style(
            &lab_view_sk(),
            payload,
            Network::MoneroStagenet,
            &mut ws,
            style,
        )
        .expect("the payment-id fixture reviews");
        let shown = lines(&view);
        let pid_rows = shown
            .iter()
            .filter(|line| line.starts_with("PID "))
            .collect::<Vec<_>>();
        assert_eq!(
            pid_rows,
            [expected.as_str()],
            "{style:?} must show exactly one exact payment-id row: {shown:#?}"
        );
    }
}

#[test]
fn payment_id_review_row_is_exact_in_both_styles() {
    let payment_id = [0xa5u8; 8];
    let mutated = encrypted_lab_with(|tx| {
        replace_extra(tx, TxExtra::new().with_encrypted_payment_id(payment_id));
    });
    assert_pid_review_row(&mutated, &payment_id);
}

#[test]
fn no_payment_id_adds_no_review_row() {
    let mutated = encrypted_lab_with(|tx| tx.extra.clear());
    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("the no-pid fixture reviews");
    assert!(!lines(&view).iter().any(|line| line.starts_with("PID ")));
}

fn assert_plaintext_pid_refused(payload: &[u8], case: &str) {
    let mut ws = review_span();
    let review_result =
        review::build_xmr_request(&lab_view_sk(), payload, Network::MoneroStagenet, &mut ws);
    let direct_result = direct_sign_lab_payload(payload);

    let seed = lab_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let before = output.clone();
    let capability_result = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        payload,
        &[0x77; 32],
        options,
        &mut output,
    );

    let direct_status = if direct_result.is_ok() {
        "accepted"
    } else {
        "refused"
    };
    let capability_status = if capability_result.is_ok() {
        "accepted"
    } else {
        "refused"
    };
    assert!(
        review_result.is_err(),
        "{case}: review accepted standalone plaintext PID; direct={direct_status}, capability={capability_status}"
    );
    let review_error = review_result.err().unwrap();
    assert_eq!(review_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);

    let direct_error = direct_result.expect_err(&format!(
        "{case}: direct signer must refuse standalone plaintext PID"
    ));
    assert_eq!(direct_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);

    let capability_error = capability_result.expect_err(&format!(
        "{case}: capability signer must refuse standalone plaintext PID"
    ));
    assert_eq!(
        capability_error.kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
    assert_eq!(
        output, before,
        "{case}: refusal must not emit or overwrite a partial artifact"
    );
}

fn direct_sign_lab_payload(payload: &[u8]) -> Result<Vec<u8>, shlosilo::error::ShlosiloError> {
    let view_sk = lab_view_sk();
    let plain = decrypt_unsigned_txset(payload, &view_sk)?;
    let mut ws = vec![0u8; review_facts::ws_bytes(plain.len())];
    let review_facts::XmrReviewWs { pools, .. } =
        review_facts::carve(&mut ws, plain.len()).expect("carve direct-signer pools");
    let unsigned = deserialize_unsigned_tx(&plain, pools)?;
    let tx = unsigned.txes[0].as_ref().ok_or_else(|| {
        shlosilo::error::ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
    })?;
    let kp = shlosilo::derivation::monero_reduce_scalar::derive(
        &lab_seed(),
        &shlosilo::derivation::monero_reduce_scalar::MoneroPath::mainnet(0),
    )
    .expect("lab Monero derivation");
    let spend_sk = shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes(kp.spend_priv());
    shlosilo::chain::xmr::tx_signer::sign_tx_from_construction(
        tx,
        spend_sk.expose(),
        &view_sk,
        &mut rand_core::OsRng,
    )
}

#[test]
fn plain8_payment_id_is_refused_by_review_direct_signer_and_capability() {
    let mut extra = Vec::from([0x02u8, 8]);
    extra.extend_from_slice(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    let mutated = encrypted_lab_with(|tx| {
        replace_extra_bytes(tx, &extra);
    });
    assert_plaintext_pid_refused(&mutated, "plain8");
}

#[test]
fn plain32_payment_id_is_refused_by_review_direct_signer_and_capability() {
    let mut extra = Vec::from([0x02u8, 33, 0x00]);
    extra.extend_from_slice(&core::array::from_fn::<u8, 32, _>(|index| index as u8));
    let mutated = encrypted_lab_with(|tx| {
        replace_extra_bytes(tx, &extra);
    });
    assert_plaintext_pid_refused(&mutated, "plain32");
}

fn receiver_eight_ra(tx_pub: [u8; 32], view_sk: &[u8; 32]) -> [u8; 32] {
    let tx_pub_point: curve25519_dalek::EdwardsPoint =
        monero_ed25519::CompressedPoint::from(tx_pub)
            .decompress()
            .expect("signed tx public key is a valid point")
            .into();
    let view_scalar = curve25519_dalek::Scalar::from_bytes_mod_order(*view_sk);
    (tx_pub_point * view_scalar)
        .mul_by_cofactor()
        .compress()
        .to_bytes()
}

fn receiver_payment_id_xor(tx_pub: [u8; 32], view_sk: &[u8; 32]) -> [u8; 8] {
    let eight_ra = receiver_eight_ra(tx_pub, view_sk);
    let mut preimage = Vec::with_capacity(33);
    preimage.extend_from_slice(&eight_ra);
    preimage.push(0x8d);
    let hash = shlosilo::encoding::keccak256::hash(&preimage).expect("payment-id xor hash");
    let mut xor = [0u8; 8];
    xor.copy_from_slice(&hash[..8]);
    xor
}

#[test]
fn encrypted8_payment_id_is_reviewed_signed_and_receiver_decryptable() {
    const EXTERNAL_RECIPIENT_SPEND_SEED: u8 = 0x61;
    const EXTERNAL_RECIPIENT_VIEW_SEED: u8 = 0x62;
    let external_spend_sk = [EXTERNAL_RECIPIENT_SPEND_SEED; 32];
    let external_view_sk = [EXTERNAL_RECIPIENT_VIEW_SEED; 32];
    let external_spend_pub = point_to_compressed(
        &base_mul_raw(&external_spend_sk).expect("valid external recipient spend scalar"),
    );
    let external_view_pub = point_to_compressed(
        &base_mul_raw(&external_view_sk).expect("valid external recipient view scalar"),
    );
    let derived_external_view_pub = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &curve25519_dalek::Scalar::from_bytes_mod_order(external_view_sk))
        .compress()
        .to_bytes();
    assert_eq!(
        derived_external_view_pub, external_view_pub,
        "the receiver secret must derive the external recipient view public key"
    );
    let external_recipient = TxDestinationEntry {
        original: heapless::Vec::new(),
        amount: 0,
        spend_public_key: external_spend_pub,
        view_public_key: external_view_pub,
        is_subaddress: false,
        is_integrated: false,
    };

    let payment_id = [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe];
    let mutated = encrypted_lab_with(|tx| {
        let change = tx.change_dts.clone();
        let recipient = recipient_mut(tx);
        recipient.original.clear();
        recipient.spend_public_key = external_recipient.spend_public_key;
        recipient.view_public_key = external_recipient.view_public_key;
        recipient.is_subaddress = false;
        recipient.is_integrated = false;
        assert_ne!(
            recipient.spend_public_key, change.spend_public_key,
            "the external recipient spend key must differ from change"
        );
        assert_ne!(
            recipient.view_public_key, change.view_public_key,
            "the external recipient view key must differ from change"
        );
        replace_extra(tx, TxExtra::new().with_encrypted_payment_id(payment_id));
    });
    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("the encrypted8 fixture reviews");
    let signed = sign_reviewed_lab(&mutated, &view);
    let prefix = signed_prefix(&signed);
    let encrypted = prefix
        .extra
        .encrypted_payment_id
        .expect("the signed prefix carries an encrypted payment id");
    let tx_pub = prefix.extra.tx_pub_key.expect("signed tx public key");
    let recipient_eight_ra = receiver_eight_ra(tx_pub, &external_view_sk);
    let change_eight_ra = receiver_eight_ra(tx_pub, &lab_view_sk());
    assert_ne!(
        recipient_eight_ra, change_eight_ra,
        "external recipient ECDH and change ECDH must be distinct"
    );
    let xor = receiver_payment_id_xor(tx_pub, &external_view_sk);
    let decrypted: [u8; 8] = core::array::from_fn(|index| encrypted[index] ^ xor[index]);
    assert_eq!(
        decrypted, payment_id,
        "the unique external recipient must decrypt the exact reviewed plaintext pid"
    );
    assert_pid_review_row(&mutated, &payment_id);
}

#[test]
fn encrypted8_single_subaddress_without_additional_keys_is_receiver_decryptable() {
    const SUBADDRESS_SPEND_SEED: u8 = 0x91;
    const SUBADDRESS_VIEW_SEED: u8 = 0x92;
    let subaddress_spend_sk = [SUBADDRESS_SPEND_SEED; 32];
    let subaddress_view_sk = [SUBADDRESS_VIEW_SEED; 32];
    let subaddress_spend_pub = point_to_compressed(
        &base_mul_raw(&subaddress_spend_sk).expect("valid subaddress spend scalar"),
    );
    let subaddress_spend_point: curve25519_dalek::EdwardsPoint =
        monero_ed25519::CompressedPoint::from(subaddress_spend_pub)
            .decompress()
            .expect("valid subaddress spend point")
            .into();
    let subaddress_view_pub = (subaddress_spend_point
        * curve25519_dalek::Scalar::from_bytes_mod_order(subaddress_view_sk))
    .compress()
    .to_bytes();
    let subaddress_recipient = TxDestinationEntry {
        original: heapless::Vec::new(),
        amount: 60,
        spend_public_key: subaddress_spend_pub,
        view_public_key: subaddress_view_pub,
        is_subaddress: true,
        is_integrated: false,
    };

    let payment_id = [0x41, 0x62, 0x83, 0xa4, 0xc5, 0xe6, 0x07, 0x28];
    let mutated = encrypted_lab_with(|tx| {
        tx.change_dts.amount = 40;
        let mut recipient = recipient_mut(tx).clone();
        recipient.original.clear();
        recipient.amount = subaddress_recipient.amount;
        recipient.spend_public_key = subaddress_recipient.spend_public_key;
        recipient.view_public_key = subaddress_recipient.view_public_key;
        recipient.is_subaddress = true;
        recipient.is_integrated = false;
        tx.splitted_dsts.clear();
        tx.splitted_dsts.push(recipient).unwrap();
        tx.splitted_dsts.push(tx.change_dts.clone()).unwrap();
        replace_extra(tx, TxExtra::new().with_encrypted_payment_id(payment_id));
    });

    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("single-subaddress encrypted PID must review");
    assert_pid_review_row(&mutated, &payment_id);
    let signed = sign_reviewed_lab(&mutated, &view);
    let prefix = signed_prefix(&signed);
    assert!(
        prefix.extra.additional_pub_keys.is_empty(),
        "single-subaddress/no-additional-key shape must not carry additional pub keys"
    );
    let encrypted = prefix
        .extra
        .encrypted_payment_id
        .expect("signed encrypted payment id");
    let tx_pub = prefix.extra.tx_pub_key.expect("signed tx public key");
    let xor = receiver_payment_id_xor(tx_pub, &subaddress_view_sk);
    let decrypted: [u8; 8] = core::array::from_fn(|index| encrypted[index] ^ xor[index]);
    assert_eq!(
        decrypted, payment_id,
        "single-subaddress receiver must decrypt PID from main TxPub and subaddress view secret"
    );
}

#[test]
fn encrypted8_zero_change_same_address_subaddress_is_receiver_decryptable() {
    const SUBADDRESS_SPEND_SEED: u8 = 0xd1;
    const SUBADDRESS_VIEW_SEED: u8 = 0xd2;
    let subaddress_spend_sk = [SUBADDRESS_SPEND_SEED; 32];
    let subaddress_view_sk = [SUBADDRESS_VIEW_SEED; 32];
    let subaddress_spend_pub = point_to_compressed(
        &base_mul_raw(&subaddress_spend_sk).expect("valid zero-change subaddress spend scalar"),
    );
    let subaddress_spend_point: curve25519_dalek::EdwardsPoint =
        monero_ed25519::CompressedPoint::from(subaddress_spend_pub)
            .decompress()
            .expect("valid zero-change subaddress spend point")
            .into();
    let subaddress_view_pub = (subaddress_spend_point
        * curve25519_dalek::Scalar::from_bytes_mod_order(subaddress_view_sk))
    .compress()
    .to_bytes();
    let payment_id = [0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8];

    let mutated = encrypted_lab_with(|tx| {
        tx.change_dts.original.clear();
        tx.change_dts.amount = 0;
        tx.change_dts.spend_public_key = subaddress_spend_pub;
        tx.change_dts.view_public_key = subaddress_view_pub;
        tx.change_dts.is_subaddress = true;
        tx.change_dts.is_integrated = false;
        set_source_amount(tx, 60);
        tx.splitted_dsts.clear();
        tx.splitted_dsts
            .push(TxDestinationEntry {
                original: heapless::Vec::new(),
                amount: 60,
                spend_public_key: subaddress_spend_pub,
                view_public_key: subaddress_view_pub,
                is_subaddress: true,
                is_integrated: false,
            })
            .expect("sole zero-change subaddress recipient");
        replace_extra(tx, TxExtra::new().with_encrypted_payment_id(payment_id));
    });

    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("zero-change same-address subaddress encrypted PID must review");
    assert_pid_review_row(&mutated, &payment_id);

    let signed = sign_reviewed_lab(&mutated, &view);
    let prefix = signed_prefix(&signed);
    assert!(
        prefix.extra.additional_pub_keys.is_empty(),
        "a sole subaddress recipient must not enable additional pub keys"
    );
    let encrypted = prefix
        .extra
        .encrypted_payment_id
        .expect("signed encrypted payment id");
    let tx_pub = prefix.extra.tx_pub_key.expect("signed tx public key");
    let xor = receiver_payment_id_xor(tx_pub, &subaddress_view_sk);
    let decrypted: [u8; 8] = core::array::from_fn(|index| encrypted[index] ^ xor[index]);
    assert_eq!(
        decrypted, payment_id,
        "zero-change subaddress receiver must decrypt PID from main TxPub and its view secret"
    );
}

#[test]
fn encrypted8_zero_change_alias_zero_standard_dummy_is_receiver_decryptable() {
    const SUBADDRESS_SPEND_SEED: u8 = 0xe1;
    const SUBADDRESS_VIEW_SEED: u8 = 0xe2;
    const ZERO_STANDARD_SPEND_SEED: u8 = 0xe3;
    const ZERO_STANDARD_VIEW_SEED: u8 = 0xe4;
    let subaddress_spend_sk = [SUBADDRESS_SPEND_SEED; 32];
    let subaddress_view_sk = [SUBADDRESS_VIEW_SEED; 32];
    let subaddress_spend_pub = point_to_compressed(
        &base_mul_raw(&subaddress_spend_sk).expect("valid zero-change alias spend scalar"),
    );
    let subaddress_spend_point: curve25519_dalek::EdwardsPoint =
        monero_ed25519::CompressedPoint::from(subaddress_spend_pub)
            .decompress()
            .expect("valid zero-change alias spend point")
            .into();
    let subaddress_view_pub = (subaddress_spend_point
        * curve25519_dalek::Scalar::from_bytes_mod_order(subaddress_view_sk))
    .compress()
    .to_bytes();
    let zero_standard_spend_pub = point_to_compressed(
        &base_mul_raw(&[ZERO_STANDARD_SPEND_SEED; 32])
            .expect("valid zero-change standard spend scalar"),
    );
    let zero_standard_view_pub = point_to_compressed(
        &base_mul_raw(&[ZERO_STANDARD_VIEW_SEED; 32])
            .expect("valid zero-change standard view scalar"),
    );
    let payment_id = [0x91, 0xa2, 0xb3, 0xc4, 0xd5, 0xe6, 0xf7, 0x08];

    let mutated = encrypted_lab_with(|tx| {
        tx.change_dts.original.clear();
        tx.change_dts.amount = 0;
        tx.change_dts.spend_public_key = zero_standard_spend_pub;
        tx.change_dts.view_public_key = zero_standard_view_pub;
        tx.change_dts.is_subaddress = false;
        tx.change_dts.is_integrated = false;
        set_source_amount(tx, 60);
        tx.splitted_dsts.clear();
        tx.splitted_dsts
            .push(TxDestinationEntry {
                original: heapless::Vec::new(),
                amount: 60,
                spend_public_key: subaddress_spend_pub,
                view_public_key: subaddress_view_pub,
                is_subaddress: true,
                is_integrated: false,
            })
            .expect("positive subaddress recipient");
        tx.splitted_dsts
            .push(TxDestinationEntry {
                original: heapless::Vec::new(),
                amount: 0,
                spend_public_key: zero_standard_spend_pub,
                view_public_key: zero_standard_view_pub,
                is_subaddress: false,
                is_integrated: false,
            })
            .expect("zero standard output aliasing zero change");
        replace_extra(tx, TxExtra::new().with_encrypted_payment_id(payment_id));
    });

    let mut ws = review_span();
    review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
        .expect("review must skip the zero standard dummy aliasing zero change");

    let seed = lab_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let written = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        &mutated,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect("signing must skip the zero standard dummy aliasing zero change");
    let prefix = signed_prefix(&output[..written]);
    assert_eq!(prefix.outputs_len, 2, "recipient plus zero change dummy");
    assert!(prefix.extra.additional_pub_keys.is_empty());
    let encrypted = prefix
        .extra
        .encrypted_payment_id
        .expect("signed encrypted payment id");
    let tx_pub = prefix.extra.tx_pub_key.expect("signed tx public key");
    let xor = receiver_payment_id_xor(tx_pub, &subaddress_view_sk);
    let decrypted: [u8; 8] = core::array::from_fn(|index| encrypted[index] ^ xor[index]);
    assert_eq!(
        decrypted, payment_id,
        "subaddress receiver must decrypt the PID"
    );
}

#[test]
fn encrypted8_subaddress_with_additional_keys_is_refused_by_review_and_signing() {
    const SUBADDRESS_SPEND_SEED: u8 = 0x71;
    const SUBADDRESS_VIEW_SEED: u8 = 0x72;
    const ZERO_STANDARD_SPEND_SEED: u8 = 0x73;
    const ZERO_STANDARD_VIEW_SEED: u8 = 0x74;
    let subaddress_spend_sk = [SUBADDRESS_SPEND_SEED; 32];
    let subaddress_view_sk = [SUBADDRESS_VIEW_SEED; 32];
    let subaddress_spend_pub = point_to_compressed(
        &base_mul_raw(&subaddress_spend_sk).expect("valid subaddress spend scalar"),
    );
    let subaddress_spend_point: curve25519_dalek::EdwardsPoint =
        monero_ed25519::CompressedPoint::from(subaddress_spend_pub)
            .decompress()
            .expect("valid subaddress spend point")
            .into();
    let subaddress_view_pub = (subaddress_spend_point
        * curve25519_dalek::Scalar::from_bytes_mod_order(subaddress_view_sk))
    .compress()
    .to_bytes();
    let subaddress_recipient = TxDestinationEntry {
        original: heapless::Vec::new(),
        amount: 60,
        spend_public_key: subaddress_spend_pub,
        view_public_key: subaddress_view_pub,
        is_subaddress: true,
        is_integrated: false,
    };
    let zero_standard_output = TxDestinationEntry {
        original: heapless::Vec::new(),
        amount: 0,
        spend_public_key: point_to_compressed(
            &base_mul_raw(&[ZERO_STANDARD_SPEND_SEED; 32]).expect("valid zero-output spend scalar"),
        ),
        view_public_key: point_to_compressed(
            &base_mul_raw(&[ZERO_STANDARD_VIEW_SEED; 32]).expect("valid zero-output view scalar"),
        ),
        is_subaddress: false,
        is_integrated: false,
    };

    let payment_id = [0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0xed, 0x0f];
    let mutated = encrypted_lab_with(|tx| {
        let change = tx.change_dts.clone();
        let mut recipient = recipient_mut(tx).clone();
        recipient.original.clear();
        recipient.amount = subaddress_recipient.amount;
        recipient.spend_public_key = subaddress_recipient.spend_public_key;
        recipient.view_public_key = subaddress_recipient.view_public_key;
        recipient.is_subaddress = true;
        recipient.is_integrated = false;
        tx.splitted_dsts.clear();
        tx.splitted_dsts.push(recipient).unwrap();
        tx.splitted_dsts.push(zero_standard_output).unwrap();
        tx.splitted_dsts.push(change).unwrap();
        replace_extra(tx, TxExtra::new().with_encrypted_payment_id(payment_id));
    });

    let mut ws = review_span();
    let review_error =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .err()
            .expect("review must refuse encrypted PID to a subaddress recipient");
    assert_eq!(review_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);

    let seed = lab_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let before = output.clone();
    let sign_error = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        &mutated,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect_err("signing must refuse encrypted PID to a subaddress recipient");
    assert_eq!(sign_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    assert_eq!(output, before, "refusal must not emit a partial artifact");
}

#[test]
fn encrypted8_duplicate_key_mixed_address_kinds_is_refused_in_both_orders() {
    const DUPLICATE_SPEND_SEED: u8 = 0x81;
    const DUPLICATE_VIEW_SEED: u8 = 0x82;
    let spend_pub = point_to_compressed(
        &base_mul_raw(&[DUPLICATE_SPEND_SEED; 32]).expect("valid duplicate-key spend scalar"),
    );
    let view_pub = point_to_compressed(
        &base_mul_raw(&[DUPLICATE_VIEW_SEED; 32]).expect("valid duplicate-key view scalar"),
    );
    let standard = TxDestinationEntry {
        original: heapless::Vec::new(),
        amount: 30,
        spend_public_key: spend_pub,
        view_public_key: view_pub,
        is_subaddress: false,
        is_integrated: false,
    };
    let mut subaddress = standard.clone();
    subaddress.is_subaddress = true;
    let payment_id = [0x31, 0x52, 0x73, 0x94, 0xb5, 0xd6, 0xf7, 0x18];

    for subaddress_first in [false, true] {
        let mutated = encrypted_lab_with(|tx| {
            tx.change_dts.amount = 40;
            let change = tx.change_dts.clone();
            tx.sources[0].as_mut().expect("lab source").amount = 100;
            tx.splitted_dsts.clear();
            if subaddress_first {
                tx.splitted_dsts.push(subaddress.clone()).unwrap();
                tx.splitted_dsts.push(standard.clone()).unwrap();
            } else {
                tx.splitted_dsts.push(standard.clone()).unwrap();
                tx.splitted_dsts.push(subaddress.clone()).unwrap();
            }
            tx.splitted_dsts.push(change).unwrap();
            replace_extra(tx, TxExtra::new().with_encrypted_payment_id(payment_id));
        });

        let mut ws = review_span();
        let review_error =
            review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
                .err()
                .unwrap_or_else(|| {
                    panic!(
                "review must refuse mixed-kind duplicate keys (subaddress_first={subaddress_first})"
            )
                });
        assert_eq!(review_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);

        let seed = lab_seed();
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
        };
        let mut output = vec![0xa5; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
        let before = output.clone();
        let sign_error = capability_sign::sign_with_options(
            SignInput::Seed { seed: &seed },
            UrTypeTag::XmrTxUnsigned,
            &mutated,
            &[0x77; 32],
            options,
            &mut output,
        )
        .unwrap_err();
        assert_eq!(sign_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
        assert_eq!(
            output, before,
            "mixed-kind refusal must not emit a partial artifact (subaddress_first={subaddress_first})"
        );
    }
}

#[test]
fn encrypted8_subaddress_self_payment_residual_at_change_is_refused() {
    const SUBADDRESS_SPEND_SEED: u8 = 0xa1;
    const SUBADDRESS_VIEW_SEED: u8 = 0xa2;
    let subaddress_spend_sk = [SUBADDRESS_SPEND_SEED; 32];
    let subaddress_view_sk = [SUBADDRESS_VIEW_SEED; 32];
    let subaddress_spend_pub = point_to_compressed(
        &base_mul_raw(&subaddress_spend_sk).expect("valid subaddress spend scalar"),
    );
    let subaddress_spend_point: curve25519_dalek::EdwardsPoint =
        monero_ed25519::CompressedPoint::from(subaddress_spend_pub)
            .decompress()
            .expect("valid subaddress spend point")
            .into();
    let subaddress_view_pub = (subaddress_spend_point
        * curve25519_dalek::Scalar::from_bytes_mod_order(subaddress_view_sk))
    .compress()
    .to_bytes();
    let payment_id = [0x51, 0x72, 0x93, 0xb4, 0xd5, 0xf6, 0x17, 0x38];
    for amounts in [vec![100u64], vec![40u64, 60u64]] {
        let mutated = encrypted_lab_with(|tx| {
            tx.change_dts.original.clear();
            tx.change_dts.amount = 40;
            tx.change_dts.spend_public_key = subaddress_spend_pub;
            tx.change_dts.view_public_key = subaddress_view_pub;
            tx.change_dts.is_subaddress = true;
            tx.change_dts.is_integrated = false;
            tx.splitted_dsts.clear();
            for &amount in &amounts {
                tx.splitted_dsts
                    .push(TxDestinationEntry {
                        original: heapless::Vec::new(),
                        amount,
                        spend_public_key: subaddress_spend_pub,
                        view_public_key: subaddress_view_pub,
                        is_subaddress: true,
                        is_integrated: false,
                    })
                    .unwrap();
            }
            replace_extra(tx, TxExtra::new().with_encrypted_payment_id(payment_id));
        });

        let mut ws = review_span();
        let review_error = review::build_xmr_request(
            &lab_view_sk(),
            &mutated,
            Network::MoneroStagenet,
            &mut ws,
        )
        .err()
        .unwrap_or_else(|| {
            panic!(
                "review must refuse a positive subaddress residual at the change address: {amounts:?}"
            )
        });
        assert_eq!(review_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);

        let seed = lab_seed();
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
        };
        let mut output = vec![0xa5; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
        let before = output.clone();
        let sign_error = capability_sign::sign_with_options(
            SignInput::Seed { seed: &seed },
            UrTypeTag::XmrTxUnsigned,
            &mutated,
            &[0x77; 32],
            options,
            &mut output,
        )
        .unwrap_err();
        assert_eq!(sign_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
        assert_eq!(
            output, before,
            "refusal must not emit a partial artifact: {amounts:?}"
        );
    }
}

#[test]
fn encrypted8_zero_amount_subaddress_output_is_refused() {
    const ZERO_SUBADDRESS_SPEND_SEED: u8 = 0xb1;
    const ZERO_SUBADDRESS_VIEW_SEED: u8 = 0xb2;
    let zero_subaddress_spend_pub = point_to_compressed(
        &base_mul_raw(&[ZERO_SUBADDRESS_SPEND_SEED; 32])
            .expect("valid zero-output subaddress spend scalar"),
    );
    let zero_subaddress_spend_point: curve25519_dalek::EdwardsPoint =
        monero_ed25519::CompressedPoint::from(zero_subaddress_spend_pub)
            .decompress()
            .expect("valid zero-output subaddress spend point")
            .into();
    let zero_subaddress_view_pub = (zero_subaddress_spend_point
        * curve25519_dalek::Scalar::from_bytes_mod_order([ZERO_SUBADDRESS_VIEW_SEED; 32]))
    .compress()
    .to_bytes();
    let payment_id = [0x61, 0x82, 0xa3, 0xc4, 0xe5, 0x06, 0x27, 0x48];
    let mutated = encrypted_lab_with(|tx| {
        tx.change_dts.amount = 40;
        tx.change_dts.original.clear();
        tx.change_dts.is_subaddress = false;
        tx.change_dts.is_integrated = false;
        tx.sources[0].as_mut().expect("lab source").amount = 100;
        let mut change_output = tx.change_dts.clone();
        change_output.amount = 100;
        tx.splitted_dsts.clear();
        tx.splitted_dsts.push(change_output).unwrap();
        tx.splitted_dsts
            .push(TxDestinationEntry {
                original: heapless::Vec::new(),
                amount: 0,
                spend_public_key: zero_subaddress_spend_pub,
                view_public_key: zero_subaddress_view_pub,
                is_subaddress: true,
                is_integrated: false,
            })
            .unwrap();
        replace_extra(tx, TxExtra::new().with_encrypted_payment_id(payment_id));
    });

    let mut ws = review_span();
    let review_error =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .err()
            .expect("review must refuse a zero-amount subaddress output for encrypted PID");
    assert_eq!(review_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);

    let seed = lab_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let before = output.clone();
    let sign_error = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        &mutated,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect_err("signing must refuse a zero-amount subaddress output for encrypted PID");
    assert_eq!(sign_error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    assert_eq!(output, before, "refusal must not emit a partial artifact");
}

fn sign_lab_payload(payload: &[u8]) -> Result<Vec<u8>, shlosilo::error::ShlosiloError> {
    let seed = lab_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0u8; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let written = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        payload,
        &[0x77; 32],
        options,
        &mut output,
    )?;
    output.truncate(written);
    Ok(output)
}

fn encrypted_lab_change_only_with_encrypted_payment_id() -> zeroize::Zeroizing<Vec<u8>> {
    encrypted_lab_with(|tx| {
        let change = tx.change_dts.clone();
        tx.splitted_dsts.clear();
        tx.splitted_dsts.push(change).expect("one change output");
        tx.sources[0].as_mut().expect("lab source").amount = tx.change_dts.amount;
        replace_extra(tx, TxExtra::new().with_encrypted_payment_id([0xa5; 8]));
    })
}

#[test]
fn encrypted_payment_id_with_zero_recipients_is_refused_by_review() {
    let mutated = encrypted_lab_change_only_with_encrypted_payment_id();
    let mut ws = review_span();
    assert!(
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .is_err(),
        "change alone is not a recipient for encrypted payment-id encryption"
    );
}

#[test]
fn encrypted_payment_id_with_zero_recipients_is_refused_by_signing() {
    let mutated = encrypted_lab_change_only_with_encrypted_payment_id();
    let error = sign_lab_payload(&mutated)
        .expect_err("signing must reject encrypted payment id without a unique recipient");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

fn encrypted_lab_two_tx_with(
    mutate: impl FnOnce(&mut TxConstructionData<'_>, &mut TxConstructionData<'_>),
) -> zeroize::Zeroizing<Vec<u8>> {
    let view_sk = lab_view_sk();
    let plain = decrypt_unsigned_txset(LAB_UNSIGNED, &view_sk).expect("decrypt the lab fixture");
    let mut ws = vec![0u8; review_facts::ws_bytes(plain.len())];
    let single_plain = {
        let review_facts::XmrReviewWs { pools, .. } =
            review_facts::carve(&mut ws, plain.len()).expect("carve review pools");
        let unsigned = deserialize_unsigned_tx(&plain, pools).expect("parse the lab fixture");
        assert_eq!(unsigned.txes.len(), 1);
        serialize_unsigned_tx(&unsigned)
    };
    assert_eq!(&single_plain[..2], &[0x02, 0x01]);
    let mut two_tx_plain = Vec::from([0x02u8, 0x02]);
    two_tx_plain.extend_from_slice(&single_plain[2..]);
    two_tx_plain.extend_from_slice(&single_plain[2..]);

    let mutated_plain = {
        let mut ws = vec![0u8; review_facts::ws_bytes(two_tx_plain.len())];
        let review_facts::XmrReviewWs { pools, .. } =
            review_facts::carve(&mut ws, two_tx_plain.len()).expect("carve two-tx review pools");
        let mut unsigned =
            deserialize_unsigned_tx(&two_tx_plain, pools).expect("parse the two-tx fixture");
        let mut txes = unsigned.txes.iter_mut().flatten();
        let first = txes.next().expect("first transaction");
        let second = txes.next().expect("second transaction");
        assert!(txes.next().is_none());
        mutate(first, second);
        serialize_unsigned_tx(&unsigned)
    };
    encrypt_unsigned_txset(mutated_plain, &view_sk, &mut rand_core::OsRng)
        .expect("re-encrypt the mutated two-tx fixture")
}

fn encrypted_lab_two_tx_payment_id_mismatch() -> zeroize::Zeroizing<Vec<u8>> {
    encrypted_lab_two_tx_with(|first, second| {
        replace_extra(first, TxExtra::new().with_encrypted_payment_id([0x11; 8]));
        replace_extra(second, TxExtra::new().with_encrypted_payment_id([0x22; 8]));
    })
}

#[test]
fn multi_tx_payment_id_mismatch_is_refused_by_review() {
    let mutated = encrypted_lab_two_tx_payment_id_mismatch();
    let mut ws = review_span();
    assert!(
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .is_err(),
        "one review cannot approve a txset whose transactions carry different payment ids"
    );
}

#[test]
fn multi_tx_payment_id_mismatch_is_refused_by_signing() {
    let mutated = encrypted_lab_two_tx_payment_id_mismatch();
    let error = sign_lab_payload(&mutated).expect_err(
        "signing must enforce the same cross-transaction payment-id consistency as review",
    );
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

fn point(seed: u8) -> [u8; 32] {
    point_to_compressed(&base_mul(
        &scalar_from_bytes(&[seed; 32]).expect("valid scalar"),
    ))
}

fn raw_address(
    prefix: u8,
    spend: [u8; 32],
    view: [u8; 32],
    payment_id: Option<[u8; 8]>,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.push(prefix);
    payload.extend_from_slice(&spend);
    payload.extend_from_slice(&view);
    if let Some(payment_id) = payment_id {
        payload.extend_from_slice(&payment_id);
    }
    let checksum = shlosilo::encoding::keccak256::hash(&payload).expect("keccak");
    payload.extend_from_slice(&checksum[..4]);
    base58_monero::base58::encode(&payload)
        .expect("base58")
        .into_bytes()
}

fn addressed_dest(
    amount: u64,
    spend_seed: u8,
    view_seed: u8,
    kind: XmrAddressKind,
    payment_id: Option<[u8; 8]>,
) -> TxDestinationEntry {
    let spend = point(spend_seed);
    let view = point(view_seed);
    let (prefix, is_subaddress, is_integrated) = match kind {
        XmrAddressKind::Standard => (0x18, false, false),
        XmrAddressKind::Integrated => (0x19, false, true),
        XmrAddressKind::Subaddress => (0x24, true, false),
    };
    TxDestinationEntry {
        original: heapless::Vec::from_slice(&raw_address(prefix, spend, view, payment_id))
            .expect("fixed-cap address text"),
        amount,
        spend_public_key: spend,
        view_public_key: view,
        is_subaddress,
        is_integrated,
    }
}

fn recipient_mut<'a, 'b>(tx: &'a mut TxConstructionData<'b>) -> &'a mut TxDestinationEntry
where
    'b: 'a,
{
    tx.splitted_dsts
        .iter_mut()
        .find(|dest| !dest.original.is_empty())
        .expect("the lab fixture has one addressed recipient")
}

/// The page must describe `splitted_dsts`, the list the signer turns into
/// outputs. `dests` is wallet-side construction metadata and may disagree.
#[test]
fn review_uses_the_outputs_the_signer_will_sign() {
    let expected = lines(&lab_page());
    let mutated = encrypted_lab_with(|tx| {
        for dest in tx.dests.iter_mut() {
            dest.amount = 1;
        }
    });
    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("a valid output list must still review");
    assert_eq!(
        lines(&view),
        expected,
        "mutating the unused dests list changed the reviewed transaction"
    );
}

/// A claimed change amount that no output pays is not a reviewable transaction:
/// the signer would either produce a different fee or fail after confirmation.
#[test]
fn review_refuses_change_that_is_not_paid_by_the_outputs() {
    let mutated = encrypted_lab_with(|tx| tx.change_dts.amount = 99_969_580_001);
    let mut ws = review_span();
    assert!(
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .is_err(),
        "a change claim larger than every output must not reach confirmation"
    );
}

/// `original` is display text controlled by the wallet. It must not be allowed
/// to name an address different from the keys the signer will use. The replacement
/// is a checksum-valid stagenet address with valid curve points, so the test reaches
/// the key comparison rather than stopping at the decoder.
#[test]
fn review_refuses_an_address_string_that_does_not_match_the_output_keys() {
    let wrong = addressed_dest(0, 0x31, 0x32, XmrAddressKind::Standard, None);
    let mutated = encrypted_lab_with(|tx| {
        let dest = recipient_mut(tx);
        dest.original.clear();
        dest.original
            .extend_from_slice(&wrong.original)
            .expect("fixed-cap address text");
    });
    let mut ws = review_span();
    assert!(
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .is_err(),
        "a printable but false address must not be shown as the signed destination"
    );
}

#[test]
fn review_derives_missing_recipient_text_from_output_keys() {
    let mutated = encrypted_lab_with(|tx| recipient_mut(tx).original.clear());
    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("wallet2 treats empty original as the canonical address of the output keys");
    assert!(lines(&view)
        .iter()
        .any(|line| line == &format!("TO: {LAB_ADDRESS}")));
}

#[test]
fn review_derives_missing_subaddress_text_from_output_keys() {
    let mut expected = Vec::new();
    let mutated = encrypted_lab_with(|tx| {
        let dest = recipient_mut(tx);
        expected = raw_address(0x24, dest.spend_public_key, dest.view_public_key, None);
        dest.original.clear();
        dest.is_subaddress = true;
        dest.is_integrated = false;
    });
    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("a subaddress is fully determined by its output keys and network");
    let shown = lines(&view);
    let expected_text = String::from_utf8(expected).unwrap();
    assert!(shown.join("\n").contains(&format!("TO: {expected_text}")));
    assert!(shown.iter().any(|line| line.ends_with(" SUB")));
}

#[test]
fn review_derives_missing_integrated_text_from_output_keys_and_payment_id() {
    let payment_id = [0xa5u8; 8];
    let mut expected = Vec::new();
    let mutated = encrypted_lab_with(|tx| {
        let dest = recipient_mut(tx);
        expected = raw_address(
            0x19,
            dest.spend_public_key,
            dest.view_public_key,
            Some(payment_id),
        );
        dest.original.clear();
        dest.is_subaddress = false;
        dest.is_integrated = true;
        let extra = TxExtra::new()
            .with_encrypted_payment_id(payment_id)
            .serialize();
        tx.extra.clear();
        for &byte in &extra {
            tx.extra.push(byte).expect("fixed-cap extra");
        }
    });
    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("an integrated address is fully determined by keys, network and payment id");
    let shown = lines(&view);
    let expected_text = String::from_utf8(expected).unwrap();
    assert!(
        shown.join("").contains(&format!("TO: {expected_text}")),
        "shown={shown:#?}, expected={expected_text}"
    );
}

#[test]
fn review_refuses_missing_recipient_text_with_invalid_output_keys() {
    let mutated = encrypted_lab_with(|tx| {
        let dest = recipient_mut(tx);
        dest.original.clear();
        dest.spend_public_key = [0xffu8; 32];
    });
    let mut ws = review_span();
    assert!(
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .is_err(),
        "deriving text must not turn an invalid output point into a reviewable destination"
    );
}

#[test]
fn review_refuses_a_different_selected_network() {
    let mut ws = review_span();
    let error = review::build_xmr_request(
        &lab_view_sk(),
        LAB_UNSIGNED,
        Network::MoneroMainnet,
        &mut ws,
    )
    .err()
    .expect("the stagenet fixture must not review as mainnet");
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn review_accepts_a_valid_subaddress_destination() {
    let mut expected = Vec::new();
    let mutated = encrypted_lab_with(|tx| {
        let dest = recipient_mut(tx);
        expected = raw_address(0x24, dest.spend_public_key, dest.view_public_key, None);
        dest.original.clear();
        dest.original
            .extend_from_slice(&expected)
            .expect("fixed-cap address text");
        dest.is_subaddress = true;
        dest.is_integrated = false;
    });
    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("a valid subaddress must review");
    let shown = lines(&view);
    let expected_text = String::from_utf8(expected).unwrap();
    assert!(shown.join("").contains(&format!("TO: {expected_text}")));
    assert!(shown.iter().any(|line| line.ends_with(" SUB")));
}

#[test]
fn review_accepts_a_valid_integrated_destination_with_matching_pid() {
    let payment_id = [0xa5u8; 8];
    let mut expected = Vec::new();
    let mutated = encrypted_lab_with(|tx| {
        let dest = recipient_mut(tx);
        expected = raw_address(
            0x19,
            dest.spend_public_key,
            dest.view_public_key,
            Some(payment_id),
        );
        dest.original.clear();
        dest.original
            .extend_from_slice(&expected)
            .expect("fixed-cap address text");
        dest.is_subaddress = false;
        dest.is_integrated = true;
        let extra = TxExtra::new()
            .with_encrypted_payment_id(payment_id)
            .serialize();
        tx.extra.clear();
        for &byte in &extra {
            tx.extra.push(byte).expect("fixed-cap extra");
        }
    });
    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("a valid integrated address with its payment id must review");
    let shown = lines(&view);
    let expected_text = String::from_utf8(expected).unwrap();
    assert!(shown.join("").contains(&format!("TO: {expected_text}")));
    assert!(!shown.iter().any(|line| line.ends_with(" SUB")));
}

#[test]
fn review_aggregates_split_outputs_to_the_same_recipient() {
    let mutated = encrypted_lab_with(|tx| {
        let recipient = recipient_mut(tx).clone();
        tx.splitted_dsts.clear();
        let mut first = recipient.clone();
        first.amount = 400;
        tx.splitted_dsts.push(first).unwrap();
        let mut second = recipient;
        second.amount = 600;
        tx.splitted_dsts.push(second).unwrap();
        tx.change_dts.amount = 0;
        tx.change_dts.original.clear();
        tx.sources[0].as_mut().unwrap().amount = 1000;
        tx.extra.clear();
    });
    let mut ws = review_span();
    let view =
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .expect("split outputs to one recipient must review");
    assert_eq!(view.output_count, 1);
    let shown = lines(&view);
    assert_eq!(
        shown.iter().filter(|line| line.starts_with("TO: ")).count(),
        1
    );
    assert!(shown.iter().any(|line| line == "AMOUNT 0.000000001 XMR"));
}

#[test]
fn review_validates_recipients_within_the_profile_capacity() {
    let mutated = encrypted_lab_with(|tx| {
        tx.splitted_dsts.clear();
        for index in 0..9u8 {
            let mut dest =
                addressed_dest(1, 10 + index, 30 + index, XmrAddressKind::Standard, None);
            if index == 8 {
                dest.original =
                    addressed_dest(0, 100, 200, XmrAddressKind::Standard, None).original;
            }
            tx.splitted_dsts.push(dest).unwrap();
        }
        tx.change_dts.amount = 0;
        tx.change_dts.original.clear();
        tx.sources[0].as_mut().unwrap().amount = 9;
        tx.extra.clear();
    });
    let mut ws = review_span();
    assert!(
        review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws)
            .is_err(),
        "the ninth recipient is still within the profile capacity and must be validated"
    );
}

#[test]
fn review_enforces_the_signer_output_ceiling() {
    for count in [16usize, 17usize] {
        let mutated = encrypted_lab_with(|tx| {
            tx.splitted_dsts.clear();
            for index in 0..count {
                let dest = addressed_dest(
                    1,
                    (10 + index) as u8,
                    (40 + index) as u8,
                    XmrAddressKind::Standard,
                    None,
                );
                tx.splitted_dsts.push(dest).unwrap();
            }
            tx.change_dts.amount = 0;
            tx.change_dts.original.clear();
            tx.sources[0].as_mut().unwrap().amount = count as u64;
            tx.extra.clear();
        });
        let mut ws = review_span();
        let result =
            review::build_xmr_request(&lab_view_sk(), &mutated, Network::MoneroStagenet, &mut ws);
        if count == 16 {
            let view = result.expect("sixteen outputs are the signer's legal ceiling");
            assert_eq!(view.output_count, 16);
        } else {
            assert_eq!(
                result
                    .err()
                    .expect("seventeen outputs must be refused")
                    .kind,
                ShlosiloErrorKind::BufferTooSmall,
                "seventeen outputs must fail before a page can be confirmed"
            );
        }
    }
}
