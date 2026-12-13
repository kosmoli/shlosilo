//! Unified Ethereum review style: real URI, valid typed-data documents, and
//! programmatic transaction fixtures, with Legacy parity pins.

#![cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]

extern crate alloc;

mod common;

use alloc::vec::Vec;
use common::eth_lab::{
    fee_market_request, four_line_summary_typed_data, legacy_request, long_name_unfolded_array_doc,
    long_scalar_nested_doc, long_scalar_nested_doc_with_domain_name, one_field_typed_data, permit,
    personal_request, real_request_payload, review_ws, six_line_summary_typed_data,
    typed_data_capacity_doc, typed_data_request, typed_data_request_with_chain,
};
use shlosilo::business::review::{self, ReviewKeys, ReviewStyle, ReviewWorkspace};
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::ur::ur_encode::UrTypeTag;

fn lines(view: &review::ReviewView) -> Vec<&str> {
    view.lines().iter().map(|line| line.as_str()).collect()
}

fn direct(style: ReviewStyle, payload: &[u8]) -> review::ReviewView {
    let mut ws = review_ws();
    review::build_with_style(
        UrTypeTag::EthSignRequest,
        payload,
        Network::EthereumMainnet,
        style,
        None,
        &mut [],
        &mut [],
        &mut ws,
    )
    .expect("the Ethereum request reviews through the style dispatcher")
}

fn direct_eth(style: ReviewStyle, payload: &[u8]) -> review::ReviewView {
    let mut ws = review_ws();
    review::build_eth_with_style(payload, &mut ws, style)
        .expect("the Ethereum request reviews through the direct style API")
}

fn legacy(payload: &[u8]) -> review::ReviewView {
    let mut ws = review_ws();
    review::build_eth(payload, &mut ws).expect("the Legacy Ethereum request reviews")
}

fn dispatch(style: ReviewStyle, payload: &[u8]) -> review::ReviewView {
    let mut ws = review_ws();
    review::build_request_with_style(
        ReviewKeys::None,
        UrTypeTag::EthSignRequest,
        payload,
        Network::EthereumMainnet,
        style,
        None,
        ReviewWorkspace {
            arena: &mut [],
            recs: &mut [],
            typed_data: &mut ws,
            sign_ws: &mut [],
        },
    )
    .expect("the Ethereum request reviews through the keyed dispatcher")
}

fn assert_same_view(actual: &review::ReviewView, expected: &review::ReviewView) {
    assert_eq!(lines(actual), lines(expected));
    assert_eq!(actual.break_mask(), expected.break_mask());
    assert_eq!(actual.flags, expected.flags);
    assert_eq!(actual.input_count, expected.input_count);
    assert_eq!(actual.output_count, expected.output_count);
}

fn error_kind<T>(result: Result<T, ShlosiloError>) -> ShlosiloErrorKind {
    match result {
        Ok(_) => panic!("refused request rendered successfully"),
        Err(error) => error.kind,
    }
}

fn assert_legacy_baseline(name: &str, payload: &[u8], expected: &[&str], mask: u64, flags: u16) {
    let view = legacy(payload);
    assert_eq!(lines(&view), expected, "{name}: Legacy lines changed");
    assert_eq!(view.break_mask(), mask, "{name}: Legacy break mask changed");
    assert_eq!(view.flags, flags, "{name}: Legacy flags changed");
}

fn assert_no_details_pointer(rendered: &[&str]) {
    assert!(
        !rendered.contains(&"DETAILS FOLLOW") && !rendered.contains(&"DETAILS ON PAGE 2"),
        "multi-page typed-data summaries must rely on pagination, not a pointer: {rendered:?}"
    );
}

#[test]
fn eth_legacy_outputs_match_clean_baseline() {
    assert_legacy_baseline(
        "real",
        &real_request_payload(),
        &[
            "ETH SEND REQUEST",
            "CHAIN 1 ethereum mainnet",
            "TO:",
            "0x2222222222222222222222222222222222222222",
            "VALUE 999 WEI",
            "GAS LIMIT 21000",
            "MAX FEE 2000000000 WEI",
            "PRIORITY FEE 1000000000 WEI",
            "MAX COST 42000000000999 WEI",
            "DATA: NONE",
        ],
        0x8,
        0,
    );
    assert_legacy_baseline(
        "deploy",
        &fee_market_request(
            1,
            None,
            0,
            100_000,
            2_000_000_000,
            1_000_000_000,
            &[0x60, 0x00, 0x60, 0x00, 0xf3],
        ),
        &[
            "ETH SEND REQUEST",
            "CHAIN 1 ethereum mainnet",
            "TO: CONTRACT CREATION",
            "VALUE 0 WEI",
            "GAS LIMIT 100000",
            "MAX FEE 2000000000 WEI",
            "PRIORITY FEE 1000000000 WEI",
            "MAX COST 200000000000000 WEI",
            "DATA 5 BYTES",
            "CALL: CONTRACT DEPLOY",
        ],
        0,
        0,
    );
    assert_legacy_baseline(
        "unknown",
        &fee_market_request(
            99_999,
            Some([0x86; 20]),
            7,
            21_000,
            2_000_000_000,
            1_000_000_000,
            &[0xde, 0xad, 0xbe, 0xef],
        ),
        &[
            "ETH SEND REQUEST",
            "CHAIN 99999",
            "TO:",
            "0x8686868686868686868686868686868686868686",
            "VALUE 7 WEI",
            "GAS LIMIT 21000",
            "MAX FEE 2000000000 WEI",
            "PRIORITY FEE 1000000000 WEI",
            "MAX COST 42000000000007 WEI",
            "DATA 4 BYTES",
            "CALL: UNKNOWN CONTRACT",
            "SELECTOR 0Xdeadbeef",
        ],
        0x8,
        review::flag::UNKNOWN_CALLDATA,
    );
    assert_legacy_baseline(
        "legacy",
        &legacy_request(1, Some([0x22; 20]), 999, 21_000, 2_000_000_000, &[]),
        &[
            "ETH SEND REQUEST",
            "CHAIN 1 ethereum mainnet",
            "TO:",
            "0x2222222222222222222222222222222222222222",
            "VALUE 999 WEI",
            "GAS LIMIT 21000",
            "GAS PRICE 2000000000 WEI",
            "MAX COST 42000000000999 WEI",
            "DATA: NONE",
        ],
        0x8,
        0,
    );
    assert_legacy_baseline(
        "personal",
        &personal_request(b"line1\nline2\x1b[31m"),
        &["ETH MESSAGE SIGN", "MESSAGE 16 BYTES", "line1.line2.[31m"],
        0,
        0,
    );
    assert_legacy_baseline(
        "permit",
        &typed_data_request(&permit()),
        &[
            "ETH TYPED DATA",
            "SIGN Permit",
            "DOMAIN",
            "name USD Coin",
            "version 2",
            "CHAIN 1 ethereum mainnet",
            "VERIFYING CONTRACT 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "owner 0x1111111111111111111111111111111111111111",
            "spender 0x2222222222222222222222222222222222222222",
            "value 1000000",
            "nonce 0",
            "deadline 1700000000",
        ],
        0,
        0,
    );
    assert_legacy_baseline(
        "one_field",
        &typed_data_request(&one_field_typed_data()),
        &[
            "ETH TYPED DATA",
            "SIGN MiXeD",
            "DOMAIN",
            "name USD Coin",
            "version 2",
            "VERIFYING CONTRACT 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "salt 0x1111111111111111111111111111111111111111111111111111111111111111",
            "MiXeDField HeLLoWorLD",
        ],
        0,
        0,
    );
}

#[test]
fn eth_unified_real_uri_summary_and_details() {
    let payload = real_request_payload();
    let unified = direct(ReviewStyle::Unified, &payload);
    let dispatched = dispatch(ReviewStyle::Unified, &payload);
    assert_same_view(&unified, &dispatched);

    let rendered = lines(&unified);
    assert_eq!(
        &rendered[..8],
        [
            "ETHEREUM",
            "CHAIN 1 ETHEREUM MAINNET",
            "CALL 1",
            "VALUE 999 WEI",
            "MAX COST 42000000000999 WEI",
            "TO:",
            "0x2222222222222222222222222222222222222222",
            "DETAILS FOLLOW",
        ],
        "the real EIP-1559 URI must have the exact Unified summary: {rendered:?}"
    );
    assert_eq!(
        &rendered[8..],
        [
            "GAS LIMIT 21000",
            "MAX FEE 2000000000 WEI",
            "PRIORITY FEE 1000000000 WEI",
            "DATA: NONE",
        ],
        "gas, fees, and calldata belong to Unified details: {rendered:?}"
    );
    assert_eq!(unified.flags, 0);
    assert_ne!(
        unified.break_mask() & (1 << 6),
        0,
        "the destination stays glued to TO:"
    );
    assert!(!rendered.contains(&"DETAILS ON PAGE 2"));
}

#[test]
fn eth_unified_contract_creation_is_deploy() {
    let payload = fee_market_request(
        1,
        None,
        0,
        100_000,
        2_000_000_000,
        1_000_000_000,
        &[0x60, 0x00, 0x60, 0x00, 0xf3],
    );
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(rendered[0], "ETHEREUM");
    assert_eq!(rendered[2], "DEPLOY 1", "{rendered:?}");
    assert!(rendered.contains(&"TO: CONTRACT CREATION"), "{rendered:?}");
    let pointer = rendered
        .iter()
        .position(|line| *line == "DETAILS FOLLOW")
        .unwrap_or_else(|| panic!("missing details pointer: {rendered:?}"));
    let details = &rendered[pointer + 1..];
    assert!(details.contains(&"DATA 5 BYTES"), "{details:?}");
    assert!(details.contains(&"CONTRACT DEPLOY"), "{details:?}");
    assert!(!details.contains(&"CALL: CONTRACT DEPLOY"), "{details:?}");

    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert!(legacy_rendered.contains(&"CALL: CONTRACT DEPLOY"));
}

#[test]
fn eth_unified_empty_calldata_contract_creation_keeps_deploy_verdict() {
    let payload = fee_market_request(1, None, 0, 100_000, 2_000_000_000, 1_000_000_000, &[]);
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(rendered[2], "DEPLOY 1", "{rendered:?}");
    let pointer = rendered
        .iter()
        .position(|line| *line == "DETAILS FOLLOW")
        .unwrap_or_else(|| panic!("missing details pointer: {rendered:?}"));
    let details = &rendered[pointer + 1..];
    assert!(details.contains(&"DATA: NONE"), "{details:?}");
    assert!(details.contains(&"CONTRACT DEPLOY"), "{details:?}");

    assert_legacy_baseline(
        "empty deploy",
        &payload,
        &[
            "ETH SEND REQUEST",
            "CHAIN 1 ethereum mainnet",
            "TO: CONTRACT CREATION",
            "VALUE 0 WEI",
            "GAS LIMIT 100000",
            "MAX FEE 2000000000 WEI",
            "PRIORITY FEE 1000000000 WEI",
            "MAX COST 200000000000000 WEI",
            "DATA: NONE",
        ],
        0,
        0,
    );
}

#[test]
fn eth_unified_unknown_chain_stays_numeric() {
    let payload = fee_market_request(
        99_999,
        Some([0x86; 20]),
        7,
        21_000,
        2_000_000_000,
        1_000_000_000,
        &[],
    );
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(rendered[1], "CHAIN 99999", "{rendered:?}");
    assert!(
        !rendered.iter().any(|line| line.contains("UNKNOWN")),
        "{rendered:?}"
    );
}

#[test]
fn eth_unified_unknown_calldata_warns_once_before_value() {
    let payload = fee_market_request(
        1,
        Some([0x86; 20]),
        7,
        21_000,
        2_000_000_000,
        1_000_000_000,
        &[0xde, 0xad, 0xbe, 0xef],
    );
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        rendered
            .iter()
            .filter(|line| **line == "WARN: UNKNOWN CALL")
            .count(),
        1,
        "unknown calldata must warn exactly once: {rendered:?}"
    );
    let warning = rendered
        .iter()
        .position(|line| *line == "WARN: UNKNOWN CALL")
        .unwrap();
    let value = rendered
        .iter()
        .position(|line| *line == "VALUE 7 WEI")
        .unwrap();
    assert!(warning < value, "risk precedes amount: {rendered:?}");
    assert!(rendered.contains(&"DATA 4 BYTES"), "{rendered:?}");
    assert!(rendered.contains(&"SELECTOR 0XDEADBEEF"), "{rendered:?}");
    assert_ne!(unified.flags & review::flag::UNKNOWN_CALLDATA, 0);

    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert!(!legacy_rendered.contains(&"WARN: UNKNOWN CALL"));
    assert_eq!(
        legacy_view.flags & review::flag::UNKNOWN_CALLDATA,
        review::flag::UNKNOWN_CALLDATA
    );
}

#[test]
fn eth_unified_known_selector_uppercases_fixed_name() {
    let payload = fee_market_request(
        1,
        Some([0x86; 20]),
        7,
        21_000,
        2_000_000_000,
        1_000_000_000,
        &[0x42, 0x84, 0x2e, 0x0e],
    );
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert!(rendered.contains(&"SAFETRANSFERFROM"), "{rendered:?}");
    assert!(rendered.contains(&"ARGS NOT DECODED"), "{rendered:?}");
    assert!(rendered.contains(&"SELECTOR 0X42842E0E"), "{rendered:?}");
    assert!(!rendered.contains(&"safeTransferFrom"), "{rendered:?}");

    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert!(
        legacy_rendered.contains(&"safeTransferFrom"),
        "{legacy_rendered:?}"
    );
    assert!(
        legacy_rendered.contains(&"SELECTOR 0X42842e0e"),
        "{legacy_rendered:?}"
    );
}

#[test]
fn eth_unified_shape_mismatch_uppercases_fixed_name() {
    let payload = fee_market_request(
        1,
        Some([0x86; 20]),
        7,
        21_000,
        2_000_000_000,
        1_000_000_000,
        &[0xa9, 0x05, 0x9c, 0xbb],
    );
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert!(rendered.contains(&"ERC20 TRANSFER"), "{rendered:?}");
    assert!(rendered.contains(&"SHAPE DOES NOT MATCH"), "{rendered:?}");
    assert!(rendered.contains(&"SELECTOR 0XA9059CBB"), "{rendered:?}");
    assert!(!rendered.contains(&"erc20 transfer"), "{rendered:?}");

    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert!(
        legacy_rendered.contains(&"erc20 transfer"),
        "{legacy_rendered:?}"
    );
    assert!(
        legacy_rendered.contains(&"SELECTOR 0Xa9059cbb"),
        "{legacy_rendered:?}"
    );
}

#[test]
fn eth_unified_personal_message_keeps_sanitized_bytes() {
    let message = b"line1\nline2\x1b[31m";
    let payload = personal_request(message);
    let unified = direct(ReviewStyle::Unified, &payload);
    assert_eq!(
        lines(&unified),
        [
            "ETHEREUM",
            "SIGN MESSAGE",
            "MESSAGE 16 BYTES",
            "line1.line2.[31m",
        ],
        "Unified personal review must retain the true length and sanitized message"
    );
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(
        legacy_rendered,
        ["ETH MESSAGE SIGN", "MESSAGE 16 BYTES", "line1.line2.[31m",]
    );
}

#[test]
fn eth_unified_typed_data_permit_uses_domain_details() {
    let payload = typed_data_request(&permit());
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        &rendered[..5],
        [
            "ETHEREUM",
            "SIGN TYPED DATA",
            "CHAIN 1 ETHEREUM MAINNET",
            "VERIFYING CONTRACT 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "PRIMARY TYPE Permit",
        ],
        "Unified typed-data summary order: {rendered:?}"
    );
    for expected in [
        "owner 0x1111111111111111111111111111111111111111",
        "spender 0x2222222222222222222222222222222222222222",
        "value 1000000",
        "nonce 0",
        "deadline 1700000000",
        "NAME USD Coin",
        "VERSION 2",
    ] {
        assert!(
            rendered.contains(&expected),
            "missing {expected:?}: {rendered:?}"
        );
    }
    assert!(
        !rendered.contains(&"DOMAIN"),
        "the redundant Unified DOMAIN details header must be omitted: {rendered:?}"
    );
    assert!(!rendered.contains(&"DETAILS ON PAGE 2"), "{rendered:?}");
    assert_no_details_pointer(&rendered);
    let legacy_view = legacy(&payload);
    assert_eq!(rendered.len(), lines(&legacy_view).len(), "{rendered:?}");
    assert_eq!(unified.flags, 0);
}

#[test]
fn eth_unified_one_field_typed_data_claims_page_two() {
    let payload = typed_data_request(&one_field_typed_data());
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        &rendered[..6],
        [
            "ETHEREUM",
            "SIGN TYPED DATA",
            "VERIFYING CONTRACT 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "PRIMARY TYPE MiXeD",
            "MiXeDField HeLLoWorLD",
            "DETAILS ON PAGE 2",
        ],
        "one-field summary must precede the pointer: {rendered:?}"
    );
    assert!(rendered.contains(&"NAME USD Coin"), "{rendered:?}");
    assert!(rendered.contains(&"VERSION 2"), "{rendered:?}");
    assert!(
        rendered
            .contains(&"SALT 0x1111111111111111111111111111111111111111111111111111111111111111"),
        "{rendered:?}"
    );
}

#[test]
fn eth_unified_six_line_summary_omits_pointer() {
    let payload = typed_data_request(&six_line_summary_typed_data());
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        &rendered[..6],
        [
            "ETHEREUM",
            "SIGN TYPED DATA",
            "CHAIN 1 ETHEREUM MAINNET",
            "VERIFYING CONTRACT 0x2222222222222222222222222222222222222222",
            "PRIMARY TYPE T",
            "x 1",
        ],
        "the pointer-free summary must already fill six lines: {rendered:?}"
    );
    assert_no_details_pointer(&rendered);
    assert_eq!(rendered[6], "NAME D", "{rendered:?}");
    assert_eq!(rendered[7], "VERSION 1", "{rendered:?}");
}

#[test]
fn eth_unified_four_line_summary_uses_follow() {
    let payload = typed_data_request(&four_line_summary_typed_data());
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        &rendered[..5],
        [
            "ETHEREUM",
            "SIGN TYPED DATA",
            "VERIFYING CONTRACT NONE",
            "PRIMARY TYPE T",
            "DETAILS FOLLOW",
        ],
        "a shorter single-page summary must still use FOLLOW: {rendered:?}"
    );
    assert_eq!(rendered[5], "NAME D", "{rendered:?}");
}

#[test]
fn eth_unified_small_typed_data_array_stays_itemized() {
    let payload = typed_data_request(&typed_data_capacity_doc(1, 0));
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert!(rendered.contains(&"a0 8 ITEMS"), "{rendered:?}");
    assert!(rendered.contains(&"AND 5 MORE (3 OF 8)"), "{rendered:?}");
}

#[test]
fn eth_unified_eight_array_typed_data_matches_legacy_line_count() {
    let payload = typed_data_request(&typed_data_capacity_doc(8, 0));
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(legacy_rendered.len(), 47, "{legacy_rendered:?}");

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        rendered.len(),
        legacy_rendered.len(),
        "Unified must match Legacy's line count with itemized fields: {rendered:?}"
    );
    assert_no_details_pointer(&rendered);
    for i in 0..8 {
        let expected = alloc::format!("a{i} 8 ITEMS");
        assert!(
            rendered.contains(&expected.as_str()),
            "itemized folded arrays must retain their count headers: {rendered:?}"
        );
    }
    assert_eq!(
        rendered.join(" ").matches("AND 5 MORE (3 OF 8)").count(),
        8,
        "itemized folded arrays must retain every fold marker: {rendered:?}"
    );
}

#[test]
fn eth_unified_typed_data_at_legacy_line_cap_matches_legacy_line_count() {
    let payload = typed_data_request(&typed_data_capacity_doc(7, 6));
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(
        legacy_rendered.len(),
        review::REVIEW_LINES_MAX,
        "the boundary fixture must exactly fill Legacy's review-line budget: {legacy_rendered:?}"
    );

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        rendered.len(),
        legacy_rendered.len(),
        "Unified must match Legacy's line count with itemized fields: {rendered:?}"
    );
    assert_no_details_pointer(&rendered);
    assert!(
        rendered.contains(&"a0 8 ITEMS"),
        "folded arrays must retain their itemized count rows: {rendered:?}"
    );
}

#[test]
fn eth_unified_scalar_heavy_nested_struct_matches_legacy_line_count() {
    let payload = typed_data_request_with_chain(&long_scalar_nested_doc(), Some(1));
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(
        legacy_rendered.len(),
        review::REVIEW_LINES_MAX,
        "{legacy_rendered:?}"
    );

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        rendered.len(),
        legacy_rendered.len(),
        "Unified must match Legacy's line count with itemized fields: {rendered:?}"
    );
    assert_no_details_pointer(&rendered);
    assert!(rendered.contains(&"inner1 STRUCT Inner"), "{rendered:?}");
    assert!(rendered.contains(&"inner2 STRUCT Inner"), "{rendered:?}");
    assert!(
        rendered.contains(&"inner1.f0 vvvvvvvvvvvvvvv"),
        "{rendered:?}"
    );
    assert!(
        rendered.contains(&"inner2.f0 vvvvvvvvvvvvvvv"),
        "{rendered:?}"
    );
}

#[test]
fn eth_unified_long_domain_name_matches_legacy_line_count() {
    let domain_name = "n".repeat(93);
    let payload = typed_data_request_with_chain(
        &long_scalar_nested_doc_with_domain_name(&domain_name),
        Some(1),
    );
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(
        legacy_rendered.len(),
        review::REVIEW_LINES_MAX,
        "{legacy_rendered:?}"
    );

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(rendered.len(), legacy_rendered.len(), "{rendered:?}");
    let expected = alloc::format!("NAME {domain_name}");
    assert!(
        rendered.contains(&expected.as_str()),
        "the 93-byte domain name must stay on one NAME value line: {rendered:?}"
    );
    assert!(!rendered.contains(&"DOMAIN NAME"), "{rendered:?}");
}

#[test]
fn eth_unified_long_name_unfolded_arrays_match_legacy_line_count() {
    let payload = typed_data_request(&long_name_unfolded_array_doc());
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(
        legacy_rendered.len(),
        review::REVIEW_LINES_MAX,
        "{legacy_rendered:?}"
    );

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        rendered.len(),
        legacy_rendered.len(),
        "Unified must match Legacy's line count with itemized fields: {rendered:?}"
    );
    assert_no_details_pointer(&rendered);
    let first_name = alloc::format!("00{}", "a".repeat(30));
    let count = alloc::format!("{first_name} 3 ITEMS");
    let first = alloc::format!("{first_name}[0] {}", "v".repeat(29));
    assert!(rendered.contains(&count.as_str()), "{rendered:?}");
    assert!(rendered.contains(&first.as_str()), "{rendered:?}");
}

#[test]
fn eth_unified_missing_verifying_contract_is_explicit() {
    let json = r#"{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"chainId","type":"uint256"}],"T":[{"name":"x","type":"uint256"}]},"primaryType":"T","domain":{"name":"No Contract","chainId":1},"message":{"x":1}}"#;
    let payload = typed_data_request(json);
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert!(
        rendered.contains(&"VERIFYING CONTRACT NONE"),
        "{rendered:?}"
    );
}

#[test]
fn eth_unified_refusals_match_legacy() {
    let mismatched = typed_data_request_with_chain(&permit(), Some(11_155_111));
    assert_eq!(
        error_kind(review::build_with_style(
            UrTypeTag::EthSignRequest,
            &mismatched,
            Network::EthereumMainnet,
            ReviewStyle::Unified,
            None,
            &mut [],
            &mut [],
            &mut review_ws(),
        )),
        error_kind(review::build_eth(&mismatched, &mut review_ws())),
    );

    let malformed = typed_data_request("{\"types\":");
    assert_eq!(
        error_kind(review::build_with_style(
            UrTypeTag::EthSignRequest,
            &malformed,
            Network::EthereumMainnet,
            ReviewStyle::Unified,
            None,
            &mut [],
            &mut [],
            &mut review_ws(),
        )),
        ShlosiloErrorKind::EncodingInvalidFormat
    );
}

#[test]
fn eth_direct_style_api_matches_dispatcher_for_both_styles() {
    for payload in [
        real_request_payload(),
        legacy_request(1, Some([0x22; 20]), 999, 21_000, 2_000_000_000, &[]),
        personal_request(b"Example `personal_sign` message"),
        typed_data_request(&permit()),
    ] {
        for style in [ReviewStyle::Legacy, ReviewStyle::Unified] {
            assert_same_view(&direct_eth(style, &payload), &direct(style, &payload));
        }
    }
}

#[test]
fn eth_legacy_explicit_style_matches_wrapper_for_every_scheme() {
    for payload in [
        real_request_payload(),
        legacy_request(1, Some([0x22; 20]), 999, 21_000, 2_000_000_000, &[]),
        personal_request(b"Example `personal_sign` message"),
        typed_data_request(&permit()),
    ] {
        assert_same_view(&direct(ReviewStyle::Legacy, &payload), &legacy(&payload));
    }
}
