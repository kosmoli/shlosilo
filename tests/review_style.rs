//! Review-style coverage: Legacy parity plus the Unified Bitcoin summary.

#![cfg(feature = "chain-btc")]

mod common;

use common::{SPARROW_FOREIGN_ADDRESS, SPARROW_MFP};
use shlosilo::business::review::{self, ReviewStyle};
#[cfg(feature = "chain-xmr")]
use shlosilo::business::review::{ReviewKeys, ReviewWorkspace};
#[cfg(feature = "chain-xmr")]
use shlosilo::business::sign::SignWsLayout;
#[cfg(feature = "alloc-fallback")]
use shlosilo::chain::btc::psbt;
use shlosilo::chain::btc::psbt::KvRec;
use shlosilo::network::Network;
#[cfg(feature = "chain-xmr")]
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_encode::UrTypeTag;

const SPARROW_PSBT: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
const ARENA: usize = 16 * 1024;
const RECS: usize = 128;
const BASELINE_LEGACY_FLAGS: u16 = 520;
const BASELINE_CHANGE_ADDRESS: &str = "tb1q3sumufg45npqhjzs5mjlrknzx8fcw7xhysd52m";

fn typed_data_ws() -> Vec<u8> {
    vec![0u8; shlosilo::ffi::c_abi::review_ws_len()]
}

fn lines(view: &review::ReviewView) -> Vec<&str> {
    view.lines().iter().map(|line| line.as_str()).collect()
}

fn assert_no_details_pointers(rendered: &[&str]) {
    assert!(
        !rendered.contains(&"DETAILS ON PAGE 2"),
        "Unified must rely on pagination, not a page-two pointer: {rendered:?}"
    );
    assert!(
        !rendered.contains(&"DETAILS FOLLOW"),
        "Unified must rely on pagination, not a follow pointer: {rendered:?}"
    );
    assert!(
        !rendered.iter().any(|line| line.contains("MORE IN DETAILS")),
        "Unified must not point additional destinations to details: {rendered:?}"
    );
}

fn legacy_btc(master_fingerprint: Option<&[u8; 4]>) -> review::ReviewView {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    review::build_btc(
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        master_fingerprint,
        &mut arena,
        &mut recs,
    )
    .expect("the legacy BTC review builds")
}

fn address_after(view: &review::ReviewView, prefix: &str) -> String {
    let rendered = lines(view);
    let row = rendered
        .iter()
        .position(|line| line.starts_with(prefix))
        .unwrap_or_else(|| panic!("missing {prefix:?} row in {rendered:?}"));
    rendered[row + 1].to_string()
}

fn first_foreign_address(view: &review::ReviewView) -> String {
    address_after(view, "SEND ")
}

#[test]
fn bitcoin_unified_summary_and_details() {
    let legacy = legacy_btc(Some(&SPARROW_MFP));
    let address = first_foreign_address(&legacy);
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let unified = review::build_btc_with_style(
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        ReviewStyle::Unified,
    )
    .expect("the unified BTC review builds");

    let mut dispatched_arena = [0u8; ARENA];
    let mut dispatched_recs = [KvRec::EMPTY; RECS];
    let dispatched = review::build_with_style(
        UrTypeTag::CryptoPsbt,
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        ReviewStyle::Unified,
        Some(&SPARROW_MFP),
        &mut dispatched_arena,
        &mut dispatched_recs,
        &mut typed_data_ws(),
    )
    .expect("the style-dispatching BTC review builds");
    assert_eq!(lines(&unified), lines(&dispatched));
    assert_eq!(unified.break_mask(), dispatched.break_mask());

    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    let details_start = rendered
        .iter()
        .position(|line| line.starts_with("FEE RATE "))
        .unwrap_or_else(|| panic!("missing semantic details anchor: {rendered:?}"));
    assert_eq!(
        &rendered[..details_start],
        [
            "BITCOIN",
            "IN 1 / OUT 2",
            "SEND 1000 SATS",
            "FEE >= 70 SATS",
            "TO:",
            address.as_str(),
            "CHANGE 650087 SATS",
        ],
        "unified summary order: {rendered:?}"
    );
    assert_eq!(
        unified.flags, legacy.flags,
        "style must not change risk flags"
    );
    let destination_label = rendered
        .iter()
        .position(|line| *line == "TO:")
        .unwrap_or_else(|| panic!("missing destination label: {rendered:?}"));
    let destination_bit = 1u64 << (destination_label + 1);
    assert_eq!(
        unified.break_mask() & destination_bit,
        destination_bit,
        "the first destination stays glued to its TO: label"
    );

    let details = &rendered[details_start..];
    for expected in [
        "FEE RATE ~0.50 SAT/VB",
        "REPLACEABLE YES",
        "SEND 1000 SATS",
        "CHANGE 650087 SATS",
    ] {
        assert!(
            details.contains(&expected),
            "details lost {expected:?}: {details:?}"
        );
    }
    assert!(
        details.iter().any(|line| line.starts_with("LOCKTIME ")),
        "details lost locktime: {details:?}"
    );
    assert!(
        details.contains(&address.as_str()),
        "details lost the full destination: {details:?}"
    );
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn bitcoin_unified_overflow_preserves_detail_window_without_pointers() {
    let payload = expanded_sparrow(true);
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let unified = review::build_with_style(
        UrTypeTag::CryptoPsbt,
        &payload,
        Network::BitcoinTestnet,
        ReviewStyle::Unified,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("the expanded unified BTC review builds");

    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    for expected in [
        "WARN: SIGHASH NOT ALL",
        "WARN: FEE OVER AMOUNT",
        "WARN: HIGH FEE",
        "WARN: OUTPUTS NOT LISTED",
    ] {
        assert_eq!(
            rendered.iter().filter(|line| **line == expected).count(),
            1,
            "risk line {expected:?} must appear exactly once: {rendered:?}"
        );
    }
    let first_warn = rendered
        .iter()
        .position(|line| line.starts_with("WARN:"))
        .unwrap();
    let first_send = rendered
        .iter()
        .position(|line| line.starts_with("SEND "))
        .unwrap();
    assert!(
        first_warn < first_send,
        "risk lines precede amounts: {rendered:?}"
    );
    let details_start = rendered
        .iter()
        .position(|line| line.starts_with("FEE RATE "))
        .unwrap_or_else(|| panic!("missing semantic details anchor: {rendered:?}"));
    let details = &rendered[details_start..];
    assert_eq!(
        details
            .iter()
            .filter(|line| line.starts_with("SEND "))
            .count(),
        3,
        "the Unified detail window must contain exactly three foreign outputs: {details:?}"
    );
    assert_eq!(
        details
            .iter()
            .filter(|line| line.starts_with("CHANGE "))
            .count(),
        1,
        "the Unified detail window must contain exactly one change output: {details:?}"
    );
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn bitcoin_unified_wrapped_summary_preserves_details_without_pointers() {
    // Keep a long summary in the regression: continuation must come from pagination,
    // never from pointer text, even when the summary wraps past one legacy page.
    let payload = expanded_sparrow(false);
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let unified = review::build_with_style(
        UrTypeTag::CryptoPsbt,
        &payload,
        Network::BitcoinTestnet,
        ReviewStyle::Unified,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("the wrapped-row overflow review builds");

    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    let details_start = rendered
        .iter()
        .position(|line| line.starts_with("FEE RATE "))
        .unwrap_or_else(|| panic!("missing semantic details anchor: {rendered:?}"));
    assert!(
        rendered[..details_start].iter().any(|line| line.len() > 21),
        "the regression summary must include a line that wraps at 21 columns: {rendered:?}"
    );
    assert!(
        rendered[details_start..]
            .iter()
            .any(|line| line.starts_with("LOCKTIME ")),
        "details must follow the wrapped summary without a pointer: {rendered:?}"
    );
}

#[cfg(feature = "alloc-fallback")]
fn patch_unique(bytes: &mut [u8], needle: &[u8], replacement: &[u8]) {
    assert_eq!(
        needle.len(),
        replacement.len(),
        "in-place patch keeps length"
    );
    let pos = bytes
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("fixture anchor exists");
    assert_eq!(
        bytes
            .windows(needle.len())
            .filter(|window| *window == needle)
            .count(),
        1,
        "fixture anchor must be unique"
    );
    bytes[pos..pos + needle.len()].copy_from_slice(replacement);
}

#[cfg(feature = "alloc-fallback")]
fn owned_map(map: psbt::KvMap<'_>) -> Vec<psbt::KeyValue<'static>> {
    map.iter()
        .map(|kv| psbt::KeyValue {
            key: kv.key.to_vec().into(),
            value: kv.value.to_vec().into(),
        })
        .collect()
}

/// Expand the real Sparrow fixture to five outputs and raise the declared input
/// amount so the fee warnings fire. `unsafe_sighash` adds the sighash warning.
#[cfg(feature = "alloc-fallback")]
fn expanded_sparrow(unsafe_sighash: bool) -> Vec<u8> {
    let mut patched = SPARROW_PSBT.to_vec();
    let mut amount_needle = vec![0x01, 0x01, 0x1f];
    amount_needle.extend_from_slice(&651_157u64.to_le_bytes());
    let mut amount_replacement = vec![0x01, 0x01, 0x1f];
    amount_replacement.extend_from_slice(&2_000_000u64.to_le_bytes());
    patch_unique(&mut patched, &amount_needle, &amount_replacement);
    if unsafe_sighash {
        patch_unique(
            &mut patched,
            &[0x01, 0x03, 0x04, 0x01, 0x00, 0x00, 0x00],
            &[0x01, 0x03, 0x04, 0x01, 0x02, 0x00, 0x00],
        );
    }

    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let psbt = psbt::parse_psbt_any(&patched, Some(&mut arena), Some(&mut recs))
        .expect("the patched Sparrow fixture parses");
    let mut unsigned_tx = psbt.unsigned_tx.clone();
    for _ in 0..3 {
        unsigned_tx
            .outputs
            .push(unsigned_tx.outputs[0].clone())
            .unwrap();
    }
    let inputs = (0..unsigned_tx.inputs.len())
        .map(|i| owned_map(psbt.input_map(i)))
        .collect::<Vec<_>>();
    let mut outputs = (0..psbt.unsigned_tx.outputs.len())
        .map(|i| owned_map(psbt.output_map(i)))
        .collect::<Vec<_>>();
    outputs.resize_with(unsigned_tx.outputs.len(), Vec::new);
    let expanded = psbt::psbt_from_maps_leaky(unsigned_tx, &inputs, &outputs);
    let mut bytes = vec![0u8; psbt::serialize_psbt_len(&expanded)];
    psbt::serialize_psbt_into(&expanded, &mut bytes).expect("serialize expanded PSBT");
    bytes
}

#[cfg(feature = "alloc-fallback")]
fn foreign_outputs_sparrow(values: &[u64]) -> Vec<u8> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let psbt = psbt::parse_psbt_any(SPARROW_PSBT, Some(&mut arena), Some(&mut recs))
        .expect("the canonical Sparrow fixture parses");
    let mut unsigned_tx = psbt.unsigned_tx.clone();
    let foreign = unsigned_tx.outputs[0].clone();
    unsigned_tx.outputs.clear();
    for value in values {
        let mut output = foreign.clone();
        output.value = *value;
        unsigned_tx.outputs.push(output).unwrap();
    }
    let inputs = (0..unsigned_tx.inputs.len())
        .map(|i| owned_map(psbt.input_map(i)))
        .collect::<Vec<_>>();
    let outputs = vec![owned_map(psbt.output_map(0)); values.len()];
    let expanded = psbt::psbt_from_maps_leaky(unsigned_tx, &inputs, &outputs);
    let mut bytes = vec![0u8; psbt::serialize_psbt_len(&expanded)];
    psbt::serialize_psbt_into(&expanded, &mut bytes).expect("serialize foreign-output PSBT");
    bytes
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn bitcoin_unified_foreign_total_exceeds_u64_exactly() {
    let payload = foreign_outputs_sparrow(&[u64::MAX, 1]);
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let unified = review::build_btc_with_style(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        ReviewStyle::Unified,
    )
    .expect("the exact-total Unified BTC review builds");
    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    assert_eq!(
        rendered
            .iter()
            .find(|line| line.starts_with("SEND "))
            .copied(),
        Some("SEND 18446744073709551616 SATS"),
        "Unified must print the exact u128 sum, not the saturated u64: {rendered:?}"
    );

    let mut legacy_arena = [0u8; ARENA];
    let mut legacy_recs = [KvRec::EMPTY; RECS];
    let legacy = review::build_btc(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut legacy_arena,
        &mut legacy_recs,
    )
    .expect("Legacy still renders the same real PSBT");
    assert_eq!(
        lines(&legacy)
            .iter()
            .filter(|line| line.starts_with("SEND "))
            .copied()
            .collect::<Vec<_>>(),
        ["SEND 18446744073709551615 SATS", "SEND 1 SATS"],
        "Legacy must keep its per-output detail bytes unchanged"
    );
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn bitcoin_unified_two_max_foreign_outputs_keep_exact_total() {
    let payload = foreign_outputs_sparrow(&[u64::MAX, u64::MAX]);
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let unified = review::build_btc_with_style(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        ReviewStyle::Unified,
    )
    .expect("the two-max Unified BTC review builds");
    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    assert_eq!(
        rendered
            .iter()
            .find(|line| line.starts_with("SEND "))
            .copied(),
        Some("SEND 36893488147419103230 SATS"),
        "two u64::MAX outputs fit in u128 and must not be treated as overflow"
    );

    let mut legacy_arena = [0u8; ARENA];
    let mut legacy_recs = [KvRec::EMPTY; RECS];
    review::build_btc(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut legacy_arena,
        &mut legacy_recs,
    )
    .expect("Legacy still renders two u64::MAX foreign outputs");
}

#[cfg(feature = "alloc-fallback")]
fn change_only_sparrow() -> Vec<u8> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let psbt = psbt::parse_psbt_any(SPARROW_PSBT, Some(&mut arena), Some(&mut recs))
        .expect("the canonical Sparrow fixture parses");
    let mut unsigned_tx = psbt.unsigned_tx.clone();
    let change = unsigned_tx.outputs[1].clone();
    unsigned_tx.outputs.clear();
    unsigned_tx.outputs.push(change).unwrap();
    let inputs = (0..unsigned_tx.inputs.len())
        .map(|i| owned_map(psbt.input_map(i)))
        .collect::<Vec<_>>();
    let outputs = vec![owned_map(psbt.output_map(1))];
    let expanded = psbt::psbt_from_maps_leaky(unsigned_tx, &inputs, &outputs);
    let mut bytes = vec![0u8; psbt::serialize_psbt_len(&expanded)];
    psbt::serialize_psbt_into(&expanded, &mut bytes).expect("serialize change-only PSBT");
    bytes
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn bitcoin_unified_change_only_summary_has_no_details_pointer() {
    let payload = change_only_sparrow();
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let unified = review::build_btc_with_style(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        ReviewStyle::Unified,
    )
    .expect("the change-only Unified BTC review builds");
    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    assert_eq!(
        &rendered[..4],
        [
            "BITCOIN",
            "IN 1 / OUT 1",
            "FEE >= 1070 SATS",
            "CHANGE 650087 SATS",
        ],
        "the change-only summary must retain its header and facts: {rendered:?}"
    );
    assert!(!rendered.iter().any(|line| line.starts_with("SEND ")));
    assert!(
        rendered.iter().any(|line| line.starts_with("FEE RATE ")),
        "details must still follow the change-only summary: {rendered:?}"
    );
}

/// Put two change outputs before the first foreign output, and make that
/// foreign script unrenderable. It is outside Legacy's two-output detail window.
#[cfg(feature = "alloc-fallback")]
fn first_foreign_unknown_after_legacy_details() -> Vec<u8> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let psbt = psbt::parse_psbt_any(SPARROW_PSBT, Some(&mut arena), Some(&mut recs))
        .expect("the canonical Sparrow fixture parses");
    let mut unsigned_tx = psbt.unsigned_tx.clone();
    let change = unsigned_tx.outputs[1].clone();
    let mut foreign = unsigned_tx.outputs[0].clone();
    let mut unknown_script = foreign.script_pubkey.to_vec();
    unknown_script[0] = 0x6a;
    foreign.script_pubkey = unknown_script.into();
    unsigned_tx.outputs.clear();
    unsigned_tx.outputs.push(change.clone()).unwrap();
    unsigned_tx.outputs.push(change).unwrap();
    unsigned_tx.outputs.push(foreign).unwrap();

    let inputs = (0..unsigned_tx.inputs.len())
        .map(|i| owned_map(psbt.input_map(i)))
        .collect::<Vec<_>>();
    let outputs = vec![
        owned_map(psbt.output_map(1)),
        owned_map(psbt.output_map(1)),
        owned_map(psbt.output_map(0)),
    ];
    let expanded = psbt::psbt_from_maps_leaky(unsigned_tx, &inputs, &outputs);
    let mut bytes = vec![0u8; psbt::serialize_psbt_len(&expanded)];
    psbt::serialize_psbt_into(&expanded, &mut bytes).expect("serialize unknown-script PSBT");
    bytes
}

/// Put two change outputs before two foreign outputs; only the second foreign
/// script is unrenderable, inside Unified's four-output detail window.
#[cfg(feature = "alloc-fallback")]
fn non_first_foreign_unknown_inside_unified_details() -> Vec<u8> {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let psbt = psbt::parse_psbt_any(SPARROW_PSBT, Some(&mut arena), Some(&mut recs))
        .expect("the canonical Sparrow fixture parses");
    let mut unsigned_tx = psbt.unsigned_tx.clone();
    let change = unsigned_tx.outputs[1].clone();
    let foreign = unsigned_tx.outputs[0].clone();
    let mut unknown_foreign = foreign.clone();
    let mut unknown_script = unknown_foreign.script_pubkey.to_vec();
    unknown_script[0] = 0x6a;
    unknown_foreign.script_pubkey = unknown_script.into();
    unsigned_tx.outputs.clear();
    unsigned_tx.outputs.push(change.clone()).unwrap();
    unsigned_tx.outputs.push(change).unwrap();
    unsigned_tx.outputs.push(foreign).unwrap();
    unsigned_tx.outputs.push(unknown_foreign).unwrap();

    let inputs = (0..unsigned_tx.inputs.len())
        .map(|i| owned_map(psbt.input_map(i)))
        .collect::<Vec<_>>();
    let outputs = vec![
        owned_map(psbt.output_map(1)),
        owned_map(psbt.output_map(1)),
        owned_map(psbt.output_map(0)),
        owned_map(psbt.output_map(0)),
    ];
    let expanded = psbt::psbt_from_maps_leaky(unsigned_tx, &inputs, &outputs);
    let mut bytes = vec![0u8; psbt::serialize_psbt_len(&expanded)];
    psbt::serialize_psbt_into(&expanded, &mut bytes).expect("serialize unknown-script PSBT");
    bytes
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn bitcoin_unified_flags_non_first_foreign_unknown_inside_details() {
    let payload = non_first_foreign_unknown_inside_unified_details();
    let mut legacy_arena = [0u8; ARENA];
    let mut legacy_recs = [KvRec::EMPTY; RECS];
    let legacy = review::build_btc(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut legacy_arena,
        &mut legacy_recs,
    )
    .expect("the Legacy unknown-script review builds");
    assert_eq!(
        legacy.flags & review::flag::UNKNOWN_SCRIPT,
        0,
        "Legacy flags must not inspect outputs outside its two-output window"
    );
    assert!(!lines(&legacy).contains(&"ADDRESS UNKNOWN"));

    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let unified = review::build_btc_with_style(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        ReviewStyle::Unified,
    )
    .expect("the Unified unknown-script review builds");
    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    assert_ne!(
        unified.flags & review::flag::UNKNOWN_SCRIPT,
        0,
        "Unified must flag an unknown script inside its four-output detail window"
    );
    assert_eq!(
        rendered
            .iter()
            .filter(|line| **line == "WARN: UNKNOWN SCRIPT")
            .count(),
        1,
        "the summary must carry exactly one unknown-script warning: {rendered:?}"
    );
    let details_start = rendered
        .iter()
        .position(|line| line.starts_with("LOCKTIME "))
        .unwrap_or_else(|| panic!("missing semantic details anchor: {rendered:?}"));
    assert_eq!(
        rendered[details_start..]
            .iter()
            .filter(|line| **line == "ADDRESS UNKNOWN")
            .count(),
        1,
        "the unknown fourth output must appear in Unified details: {rendered:?}"
    );
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn bitcoin_unified_flags_first_foreign_unknown_outside_legacy_details() {
    let payload = first_foreign_unknown_after_legacy_details();
    let mut legacy_arena = [0u8; ARENA];
    let mut legacy_recs = [KvRec::EMPTY; RECS];
    let legacy = review::build_btc(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut legacy_arena,
        &mut legacy_recs,
    )
    .expect("the Legacy unknown-script review builds");
    assert_eq!(
        legacy.flags & review::flag::UNKNOWN_SCRIPT,
        0,
        "Legacy flags must not inspect outputs outside its detail window"
    );

    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let unified = review::build_btc_with_style(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        ReviewStyle::Unified,
    )
    .expect("the Unified unknown-script review builds");
    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    assert!(
        rendered.contains(&"ADDRESS UNKNOWN"),
        "the summary must show the neutral unknown-script words: {rendered:?}"
    );
    assert_eq!(
        rendered
            .iter()
            .filter(|line| **line == "WARN: UNKNOWN SCRIPT")
            .count(),
        1,
        "the summary must carry exactly one unknown-script warning: {rendered:?}"
    );
    let warning = rendered
        .iter()
        .position(|line| *line == "WARN: UNKNOWN SCRIPT")
        .unwrap();
    let send = rendered
        .iter()
        .position(|line| line.starts_with("SEND "))
        .unwrap();
    assert!(
        warning < send,
        "the unknown-script warning must precede amounts: {rendered:?}"
    );
    assert_ne!(
        unified.flags & review::flag::UNKNOWN_SCRIPT,
        0,
        "Unified must flag the unknown script it shows in the summary"
    );
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn legacy_btc_details_window_stays_two_outputs() {
    let payload = expanded_sparrow(true);
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let legacy = review::build_btc(
        &payload,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
    )
    .expect("the expanded Legacy BTC review builds");

    let rendered = lines(&legacy);
    let foreign_address = first_foreign_address(&legacy);
    let change_address = address_after(&legacy, "CHANGE ");
    assert_eq!(
        &rendered[rendered.len() - 4..],
        [
            "SEND 1000 SATS",
            foreign_address.as_str(),
            "CHANGE 650087 SATS",
            change_address.as_str(),
        ],
        "Legacy must retain its historical two-output/four-line detail window: {rendered:?}"
    );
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

    assert_eq!(
        lines(&expected),
        [
            "IN 1 / OUT 2",
            "FEE >= 70 SATS",
            "FEE RATE ~0.50 SAT/VB",
            "LOCKTIME 319336 HEIGHT",
            "REPLACEABLE YES",
            "SEND 1000 SATS",
            SPARROW_FOREIGN_ADDRESS,
            "CHANGE 650087 SATS",
            BASELINE_CHANGE_ADDRESS,
        ],
        "Legacy BTC output must stay byte-for-byte stable"
    );
    assert_eq!(
        expected.flags, BASELINE_LEGACY_FLAGS,
        "Legacy BTC flags must match the independent clean-worktree baseline"
    );
    assert_eq!(expected.break_mask(), 0, "Legacy BTC glue mask changed");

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
    assert_eq!(actual.flags, BASELINE_LEGACY_FLAGS);
}

#[cfg(feature = "chain-xmr")]
#[test]
fn legacy_build_request_with_style_matches_the_wrapper() {
    const ENTROPY: [u8; 16] = [
        0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29,
        0x16,
    ];
    let session = KeySession::from_entropy(&ENTROPY, b"").expect("the Sparrow fixture session");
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
