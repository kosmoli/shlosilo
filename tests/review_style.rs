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
    assert_eq!(
        &rendered[..8],
        [
            "BITCOIN",
            "IN 1 / OUT 2",
            "SEND 1000 SATS",
            "FEE >= 70 SATS",
            "TO:",
            address.as_str(),
            "CHANGE 650087 SATS",
            "DETAILS FOLLOW",
        ],
        "unified summary order: {rendered:?}"
    );
    assert_eq!(
        unified.flags, legacy.flags,
        "style must not change risk flags"
    );
    assert_eq!(
        unified.break_mask() & (1 << 5),
        1 << 5,
        "the first destination stays glued to its TO: label"
    );

    let details = &rendered[8..];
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
fn bitcoin_unified_overflow_points_additional_destinations_to_details() {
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
    let pointer = rendered
        .iter()
        .position(|line| *line == "DETAILS FOLLOW")
        .unwrap_or_else(|| panic!("an over-capacity summary must not claim page 2: {rendered:?}"));
    assert!(
        !rendered.contains(&"DETAILS ON PAGE 2"),
        "the summary overflowed, so page 2 would be a false pointer: {rendered:?}"
    );
    assert_eq!(
        rendered[..pointer]
            .iter()
            .filter(|line| **line == "+2 MORE IN DETAILS")
            .count(),
        1,
        "only foreign outputs inside the four-output detail window may be counted: {rendered:?}"
    );
    assert!(
        !rendered.iter().any(|line| line.contains("MORE ON PAGE 2")),
        "no additional-destination pointer may invent page 2: {rendered:?}"
    );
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
    let details = &rendered[pointer + 1..];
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
    assert!(
        !details.iter().any(|line| line.contains("MORE IN DETAILS")),
        "the pointer text must not leak into the details: {details:?}"
    );
}

/// Test-local mirror of LuckyFox's 21-column word wrap, used to prove the
/// regression crosses the physical row budget rather than merely having a long
/// semantic line.
#[cfg(feature = "alloc-fallback")]
fn test_wrapped_rows(line: &str, cols: usize) -> usize {
    if line.is_empty() {
        return 1;
    }
    let mut rest = line;
    let mut rows = 0usize;
    loop {
        if rest.chars().count() <= cols {
            return rows + 1;
        }
        let mut break_at = None;
        for (count, (index, ch)) in rest.char_indices().enumerate() {
            if count == cols {
                break;
            }
            if ch == ' ' {
                break_at = Some(index);
            }
        }
        if let Some(index) = break_at {
            if index > 0 {
                let next = rest[index + 1..].trim_start_matches(' ');
                let token = next.split(' ').next().unwrap_or("");
                if token.chars().count() <= cols {
                    rows += 1;
                    rest = next;
                    continue;
                }
            }
        }
        let cut = rest
            .char_indices()
            .nth(cols)
            .map(|(index, _)| index)
            .unwrap_or(rest.len());
        rows += 1;
        rest = &rest[cut..];
        if rest.is_empty() {
            return rows;
        }
    }
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn bitcoin_unified_wrapped_summary_overflow_uses_follow() {
    // This fixture exceeds the six-line semantic budget and wraps past the
    // eleven physical rows on LuckyFox's 21-column glass.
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
    let pointer = rendered
        .iter()
        .position(|line| *line == "DETAILS FOLLOW")
        .unwrap_or_else(|| panic!("wrapped summary must use DETAILS FOLLOW: {rendered:?}"));
    assert!(
        pointer < 11,
        "the regression must have at most eleven semantic summary lines: {rendered:?}"
    );
    assert!(
        rendered[..=pointer].iter().any(|line| line.len() > 21),
        "the regression must include a line that wraps at 21 columns: {rendered:?}"
    );
    let wrapped_rows = rendered[..=pointer]
        .iter()
        .map(|line| test_wrapped_rows(line, 21))
        .sum::<usize>();
    assert!(
        wrapped_rows > 11,
        "the summary must exceed LuckyFox's eleven physical rows: rows={wrapped_rows}, {rendered:?}"
    );
    assert!(
        !rendered.contains(&"DETAILS ON PAGE 2"),
        "a wrapped summary must not claim page 2: {rendered:?}"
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
    assert_eq!(
        lines(&unified)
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
fn bitcoin_unified_change_only_summary_uses_follow() {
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
    assert_eq!(
        &rendered[..2],
        ["BITCOIN", "IN 1 / OUT 1"],
        "the change-only summary must retain its header: {rendered:?}"
    );
    assert_eq!(
        rendered[2], "FEE >= 1070 SATS",
        "fee line missing or changed: {rendered:?}"
    );
    assert_eq!(rendered[3], "CHANGE 650087 SATS");
    assert_eq!(
        rendered[4], "DETAILS FOLLOW",
        "a five-line summary must not claim page 2: {rendered:?}"
    );
    assert!(!rendered.iter().any(|line| line.starts_with("SEND ")));
    assert!(!rendered.contains(&"DETAILS ON PAGE 2"));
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
    let pointer = rendered
        .iter()
        .position(|line| *line == "DETAILS FOLLOW")
        .unwrap();
    assert_eq!(
        rendered[pointer + 1..]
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
    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("the existing lab session");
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
