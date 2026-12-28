//! Unified Ethereum review style: real URI, valid typed-data documents, and
//! programmatic transaction fixtures, with Legacy parity pins.

#![cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]

extern crate alloc;

mod common;

use alloc::vec::Vec;
use common::eth_lab::{
    eight_line_summary_typed_data, fee_market_request, fee_market_request_with_nonce,
    five_line_summary_typed_data, legacy_request, legacy_request_with_nonce,
    long_name_unfolded_array_doc, long_scalar_nested_doc, long_scalar_nested_doc_with_domain_name,
    one_field_typed_data, permit, personal_request, real_request_payload, review_ws,
    typed_data_capacity_doc, typed_data_domain_name_doc, typed_data_full_domain_doc,
    typed_data_no_chain_or_contract_doc, typed_data_physical_boundary_doc_with_value_len,
    typed_data_request, typed_data_request_with_chain, typed_data_two_field_doc,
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

fn assert_nonce_row_after_chain(view: &review::ReviewView, chain_line: &str, nonce: u64) {
    let rendered = lines(view);
    assert_eq!(rendered[1], chain_line, "chain row changed: {rendered:?}");
    let expected = alloc::format!("NONCE {nonce}");
    assert_eq!(
        rendered.get(2),
        Some(&expected.as_str()),
        "NONCE row must immediately follow CHAIN: {rendered:?}"
    );
    assert_eq!(
        rendered
            .iter()
            .filter(|line| line.starts_with("NONCE "))
            .count(),
        1,
        "transaction nonce must appear exactly once: {rendered:?}"
    );
}

#[test]
fn eth_legacy_eip1559_nonce_renders_after_chain_and_keeps_fee_facts() {
    for nonce in [1, 4_294_967_296, u64::MAX] {
        let payload = fee_market_request_with_nonce(
            99_999,
            nonce,
            Some([0x86; 20]),
            7,
            21_000,
            2_000_000_000,
            1_000_000_000,
            &[],
        );
        let view = legacy(&payload);
        assert_nonce_row_after_chain(&view, "CHAIN 99999", nonce);
        let expected_nonce = alloc::format!("NONCE {nonce}");
        assert_eq!(
            lines(&view),
            [
                "ETH SEND REQUEST",
                "CHAIN 99999",
                expected_nonce.as_str(),
                "TO:",
                "0x8686868686868686868686868686868686868686",
                "VALUE 7 WEI",
                "GAS LIMIT 21000",
                "MAX FEE 2000000000 WEI",
                "PRIORITY FEE 1000000000 WEI",
                "MAX COST 42000000000007 WEI",
                "DATA: NONE",
            ],
            "Legacy EIP-1559 nonce must not disturb value/fee separation"
        );
    }
}

#[test]
fn eth_unified_eip1559_nonce_renders_after_chain_and_keeps_fee_facts() {
    for nonce in [1, 4_294_967_296, u64::MAX] {
        let payload = fee_market_request_with_nonce(
            99_999,
            nonce,
            Some([0x86; 20]),
            7,
            21_000,
            2_000_000_000,
            1_000_000_000,
            &[],
        );
        let view = direct(ReviewStyle::Unified, &payload);
        assert_nonce_row_after_chain(&view, "CHAIN 99999", nonce);
        let expected_nonce = alloc::format!("NONCE {nonce}");
        assert_eq!(
            lines(&view),
            [
                "ETHEREUM",
                "CHAIN 99999",
                expected_nonce.as_str(),
                "CALL 1",
                "VALUE 7 WEI",
                "MAX COST 42000000000007 WEI",
                "TO:",
                "0x8686868686868686868686868686868686868686",
                "GAS LIMIT 21000",
                "MAX FEE 2000000000 WEI",
                "PRIORITY FEE 1000000000 WEI",
                "DATA: NONE",
            ],
            "Unified EIP-1559 nonce must not disturb value/fee separation"
        );
    }
}

#[test]
fn eth_legacy_eip155_nonce_renders_after_chain_and_keeps_fee_facts() {
    for nonce in [1, 4_294_967_296, u64::MAX] {
        let payload = legacy_request_with_nonce(
            99_999,
            nonce,
            Some([0x86; 20]),
            7,
            21_000,
            2_000_000_000,
            &[],
        );
        let view = legacy(&payload);
        assert_nonce_row_after_chain(&view, "CHAIN 99999", nonce);
        let expected_nonce = alloc::format!("NONCE {nonce}");
        assert_eq!(
            lines(&view),
            [
                "ETH SEND REQUEST",
                "CHAIN 99999",
                expected_nonce.as_str(),
                "TO:",
                "0x8686868686868686868686868686868686868686",
                "VALUE 7 WEI",
                "GAS LIMIT 21000",
                "GAS PRICE 2000000000 WEI",
                "MAX COST 42000000000007 WEI",
                "DATA: NONE",
            ],
            "Legacy EIP-155 nonce must not disturb value/fee separation"
        );
    }
}

#[test]
fn eth_unified_eip155_nonce_renders_after_chain_and_keeps_fee_facts() {
    for nonce in [1, 4_294_967_296, u64::MAX] {
        let payload = legacy_request_with_nonce(
            99_999,
            nonce,
            Some([0x86; 20]),
            7,
            21_000,
            2_000_000_000,
            &[],
        );
        let view = direct(ReviewStyle::Unified, &payload);
        assert_nonce_row_after_chain(&view, "CHAIN 99999", nonce);
        let expected_nonce = alloc::format!("NONCE {nonce}");
        assert_eq!(
            lines(&view),
            [
                "ETHEREUM",
                "CHAIN 99999",
                expected_nonce.as_str(),
                "CALL 1",
                "VALUE 7 WEI",
                "MAX COST 42000000000007 WEI",
                "TO:",
                "0x8686868686868686868686868686868686868686",
                "GAS LIMIT 21000",
                "GAS PRICE 2000000000 WEI",
                "DATA: NONE",
            ],
            "Unified EIP-155 nonce must not disturb value/fee separation"
        );
    }
}

/// Normalize only the fixed vocabulary that Unified is allowed to change. The
/// caller supplies the fixture's canonical domain slots so message fields named
/// `name`, `version`, `salt`, or `CHAIN` cannot be mistaken for domain labels.
fn normalized_legacy_typed_data(rendered: &[&str], domain_slots: &[&str]) -> Vec<String> {
    let mut normalized = Vec::with_capacity(rendered.len());
    for (index, line) in rendered.iter().enumerate() {
        let mut output = (*line).to_owned();
        match index {
            0 => {
                assert_eq!(*line, "ETH TYPED DATA", "Legacy title: {rendered:?}");
                output = "ETHEREUM".to_owned();
            }
            1 => {
                let primary = line
                    .strip_prefix("SIGN ")
                    .unwrap_or_else(|| panic!("missing Legacy SIGN line: {rendered:?}"));
                output = alloc::format!("TYPE {primary}");
            }
            2 => assert_eq!(*line, "DOMAIN", "Legacy domain header: {rendered:?}"),
            _ if index >= 3 && index < 3 + domain_slots.len() => {
                let slot = domain_slots[index - 3];
                let (legacy_label, unified_label) = match slot {
                    "name" => ("name ", "NAME "),
                    "version" => ("version ", "VERSION "),
                    "chainId" => ("CHAIN ", "CHAIN "),
                    "verifyingContract" => ("VERIFYING CONTRACT ", "VERIFYING CONTRACT "),
                    "salt" => ("salt ", "SALT "),
                    other => panic!("unknown domain slot {other:?}"),
                };
                let value = line.strip_prefix(legacy_label).unwrap_or_else(|| {
                    panic!("domain slot {slot:?} lost its Legacy label: {rendered:?}")
                });
                output = if slot == "chainId" {
                    line.to_ascii_uppercase()
                } else {
                    alloc::format!("{unified_label}{value}")
                };
            }
            _ => {}
        }
        normalized.push(output);
    }
    normalized
}

fn assert_typed_data_legacy_parity(payload: &[u8], domain_slots: &[&str], context: &str) {
    let legacy_view = legacy(payload);
    let unified = direct(ReviewStyle::Unified, payload);
    let legacy_rendered = lines(&legacy_view);
    let unified_rendered = lines(&unified);
    let expected = normalized_legacy_typed_data(&legacy_rendered, domain_slots);
    let actual = unified_rendered
        .iter()
        .map(|line| (*line).to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        actual, expected,
        "Unified must preserve Legacy's normalized line sequence: {context}, \
         unified={unified_rendered:?}, legacy={legacy_rendered:?}"
    );
    assert_eq!(
        unified.break_mask(),
        legacy_view.break_mask(),
        "Unified must preserve Legacy's label/value glue: {context}"
    );
    assert_no_details_pointers(&unified_rendered);
    assert!(
        !unified_rendered.contains(&"SIGN TYPED DATA"),
        "Unified EIP-712 must not add SIGN TYPED DATA: {context}, {unified_rendered:?}"
    );
}

#[test]
fn eth_standard_permit_fixture_matches_shared_builder() {
    let fixture = include_bytes!("fixtures/eip712_standard_permit.cbor");
    assert_eq!(
        fixture.len(),
        703,
        "the standard permit fixture must not drift"
    );
    assert_eq!(
        fixture,
        typed_data_request(&permit()).as_slice(),
        "the carrier fixture must be the shared builder's exact CBOR bytes"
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
            "NONCE 0",
            "TO:",
            "0x2222222222222222222222222222222222222222",
            "VALUE 999 WEI",
            "GAS LIMIT 21000",
            "MAX FEE 2000000000 WEI",
            "PRIORITY FEE 1000000000 WEI",
            "MAX COST 42000000000999 WEI",
            "DATA: NONE",
        ],
        0x10,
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
            "NONCE 0",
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
            "NONCE 0",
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
            "HEX deadbeef",
            "CALLDATA KECCAK256 faccd9c7455d40bd9de32519eedd561eb2116057d95382e67eb376c4021f96ca",
        ],
        0x10,
        review::flag::UNKNOWN_CALLDATA | review::flag::CALLDATA_CONFIRM,
    );
    assert_legacy_baseline(
        "legacy",
        &legacy_request(1, Some([0x22; 20]), 999, 21_000, 2_000_000_000, &[]),
        &[
            "ETH SEND REQUEST",
            "CHAIN 1 ethereum mainnet",
            "NONCE 0",
            "TO:",
            "0x2222222222222222222222222222222222222222",
            "VALUE 999 WEI",
            "GAS LIMIT 21000",
            "GAS PRICE 2000000000 WEI",
            "MAX COST 42000000000999 WEI",
            "DATA: NONE",
        ],
        0x10,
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
    assert_no_details_pointers(&rendered);
    let details_start = rendered
        .iter()
        .position(|line| line.starts_with("GAS LIMIT "))
        .unwrap_or_else(|| panic!("missing semantic details anchor: {rendered:?}"));
    assert_eq!(
        &rendered[..details_start],
        [
            "ETHEREUM",
            "CHAIN 1 ETHEREUM MAINNET",
            "NONCE 0",
            "CALL 1",
            "VALUE 999 WEI",
            "MAX COST 42000000000999 WEI",
            "TO:",
            "0x2222222222222222222222222222222222222222",
        ],
        "the real EIP-1559 URI must have the exact Unified summary: {rendered:?}"
    );
    assert_eq!(
        &rendered[details_start..],
        [
            "GAS LIMIT 21000",
            "MAX FEE 2000000000 WEI",
            "PRIORITY FEE 1000000000 WEI",
            "DATA: NONE",
        ],
        "gas, fees, and calldata belong to Unified details: {rendered:?}"
    );
    assert_eq!(unified.flags, 0);
    let destination_label = rendered
        .iter()
        .position(|line| *line == "TO:")
        .unwrap_or_else(|| panic!("missing destination label: {rendered:?}"));
    let destination_bit = 1u64 << (destination_label + 1);
    assert_ne!(
        unified.break_mask() & destination_bit,
        0,
        "the destination stays glued to TO:"
    );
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
    assert_no_details_pointers(&rendered);
    assert_eq!(rendered[0], "ETHEREUM");
    assert_eq!(rendered[3], "DEPLOY 1", "{rendered:?}");
    assert!(rendered.contains(&"TO: CONTRACT CREATION"), "{rendered:?}");
    let details_start = rendered
        .iter()
        .position(|line| line.starts_with("GAS LIMIT "))
        .unwrap_or_else(|| panic!("missing semantic details anchor: {rendered:?}"));
    let details = &rendered[details_start..];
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
    assert_no_details_pointers(&rendered);
    assert_eq!(rendered[3], "DEPLOY 1", "{rendered:?}");
    let details_start = rendered
        .iter()
        .position(|line| line.starts_with("GAS LIMIT "))
        .unwrap_or_else(|| panic!("missing semantic details anchor: {rendered:?}"));
    let details = &rendered[details_start..];
    assert!(details.contains(&"DATA: NONE"), "{details:?}");
    assert!(details.contains(&"CONTRACT DEPLOY"), "{details:?}");

    assert_legacy_baseline(
        "empty deploy",
        &payload,
        &[
            "ETH SEND REQUEST",
            "CHAIN 1 ethereum mainnet",
            "NONCE 0",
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
    assert_no_details_pointers(&rendered);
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
    assert_no_details_pointers(&rendered);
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
    assert_no_details_pointers(&rendered);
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
    assert_no_details_pointers(&rendered);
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
    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    assert_eq!(
        rendered,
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
fn eth_unified_typed_data_permit_preserves_legacy_order_without_pointer() {
    let payload = typed_data_request(&permit());
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        rendered,
        [
            "ETHEREUM",
            "TYPE Permit",
            "DOMAIN",
            "NAME USD Coin",
            "VERSION 2",
            "CHAIN 1 ETHEREUM MAINNET",
            "VERIFYING CONTRACT 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "owner 0x1111111111111111111111111111111111111111",
            "spender 0x2222222222222222222222222222222222222222",
            "value 1000000",
            "nonce 0",
            "deadline 1700000000",
        ],
        "Unified typed-data lines must retain Legacy order: {rendered:?}"
    );
    assert_no_details_pointers(&rendered);
    assert!(!rendered.contains(&"SIGN TYPED DATA"), "{rendered:?}");
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "version", "chainId", "verifyingContract"],
        "permit",
    );
    assert_eq!(unified.flags, 0);
}

#[test]
fn eth_unified_typed_data_normalized_lines_match_legacy_across_boundary_matrix() {
    for chain_id in [1, 999_999] {
        for primary_len in 1..=32 {
            for value_len in [1, 20, 40, 60, 80, 90] {
                for domain_shape in 0..5 {
                    let (json, domain_slots): (String, &[&str]) = match domain_shape {
                        0 => (
                            typed_data_no_chain_or_contract_doc(primary_len, value_len),
                            &[],
                        ),
                        1 => (
                            typed_data_domain_name_doc(primary_len, value_len),
                            &["name"],
                        ),
                        2 => (
                            typed_data_physical_boundary_doc_with_value_len(
                                primary_len,
                                chain_id,
                                None,
                                value_len,
                            ),
                            &["chainId", "verifyingContract"],
                        ),
                        3 => (
                            typed_data_physical_boundary_doc_with_value_len(
                                primary_len,
                                chain_id,
                                Some("D"),
                                value_len,
                            ),
                            &["name", "chainId", "verifyingContract"],
                        ),
                        4 => (
                            typed_data_full_domain_doc(primary_len, chain_id, value_len),
                            &["name", "version", "chainId", "verifyingContract", "salt"],
                        ),
                        _ => unreachable!("the matrix has five domain shapes"),
                    };
                    let payload = typed_data_request(&json);
                    assert_typed_data_legacy_parity(
                        &payload,
                        domain_slots,
                        &alloc::format!(
                            "chain_id={chain_id}, primary_len={primary_len}, \
                             value_len={value_len}, domain_shape={domain_shape}"
                        ),
                    );
                }
            }
        }
    }
}

#[test]
fn eth_unified_typed_data_two_field_preserves_legacy_order() {
    let payload = typed_data_request(&typed_data_two_field_doc());
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "chainId", "verifyingContract"],
        "two-field 20/90-byte values",
    );
}

#[test]
fn eth_unified_one_field_typed_data_preserves_legacy_order_without_pointer() {
    let payload = typed_data_request(&one_field_typed_data());
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        rendered,
        [
            "ETHEREUM",
            "TYPE MiXeD",
            "DOMAIN",
            "NAME USD Coin",
            "VERSION 2",
            "VERIFYING CONTRACT 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
            "SALT 0x1111111111111111111111111111111111111111111111111111111111111111",
            "MiXeDField HeLLoWorLD",
        ],
        "one-field typed data must retain Legacy order and payload case: {rendered:?}"
    );
    assert_no_details_pointers(&rendered);
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "version", "verifyingContract", "salt"],
        "mixed-case one-field typed data",
    );
}

#[test]
fn eth_unified_eight_line_summary_preserves_legacy_order_without_pointer() {
    let payload = typed_data_request(&eight_line_summary_typed_data());
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        rendered,
        [
            "ETHEREUM",
            "TYPE T",
            "DOMAIN",
            "NAME D",
            "VERSION 1",
            "CHAIN 1 ETHEREUM MAINNET",
            "VERIFYING CONTRACT 0x2222222222222222222222222222222222222222",
            "x 1",
        ],
        "the typed-data view must retain Legacy's domain-before-fields order: {rendered:?}"
    );
    assert_no_details_pointers(&rendered);
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "version", "chainId", "verifyingContract"],
        "eight-line typed data",
    );
}

#[test]
fn eth_unified_five_line_summary_preserves_legacy_order_without_pointer() {
    let payload = typed_data_request(&five_line_summary_typed_data());
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert_eq!(
        rendered,
        [
            "ETHEREUM",
            "TYPE T",
            "DOMAIN",
            "NAME D",
            "VERIFYING CONTRACT NONE",
        ],
        "a short typed-data view must retain Legacy order without a pointer: {rendered:?}"
    );
    assert_no_details_pointers(&rendered);
    assert_typed_data_legacy_parity(&payload, &["name"], "five-line typed data");
}

#[test]
fn eth_unified_small_typed_data_array_stays_itemized() {
    let payload = typed_data_request(&typed_data_capacity_doc(1, 0));
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "version", "chainId", "verifyingContract"],
        "small folded array",
    );
    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert!(rendered.contains(&"a0 8 ITEMS"), "{rendered:?}");
    assert!(rendered.contains(&"AND 5 MORE (3 OF 8)"), "{rendered:?}");
}

#[test]
fn eth_unified_eight_array_typed_data_preserves_legacy_sequence() {
    let payload = typed_data_request(&typed_data_capacity_doc(8, 0));
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(legacy_rendered.len(), 47, "{legacy_rendered:?}");
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "version", "chainId", "verifyingContract"],
        "eight folded arrays",
    );

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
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
fn eth_unified_typed_data_at_legacy_line_cap_preserves_legacy_sequence() {
    let payload = typed_data_request(&typed_data_capacity_doc(7, 6));
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(
        legacy_rendered.len(),
        review::REVIEW_LINES_MAX,
        "the boundary fixture must exactly fill Legacy's review-line budget: {legacy_rendered:?}"
    );
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "version", "chainId", "verifyingContract"],
        "typed data at Legacy line cap",
    );

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    assert!(
        rendered.contains(&"a0 8 ITEMS"),
        "folded arrays must retain their itemized count rows: {rendered:?}"
    );
}

#[test]
fn eth_unified_scalar_heavy_nested_struct_preserves_legacy_sequence() {
    let payload = typed_data_request_with_chain(&long_scalar_nested_doc(), Some(1));
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(
        legacy_rendered.len(),
        review::REVIEW_LINES_MAX,
        "{legacy_rendered:?}"
    );
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "version", "chainId", "verifyingContract"],
        "scalar-heavy nested structs",
    );

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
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
fn eth_unified_long_domain_name_preserves_legacy_sequence() {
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
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "version", "chainId", "verifyingContract"],
        "93-byte domain name",
    );

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
    let expected = alloc::format!("NAME {domain_name}");
    assert!(
        rendered.contains(&expected.as_str()),
        "the 93-byte domain name must stay on one NAME value line: {rendered:?}"
    );
    assert!(!rendered.contains(&"DOMAIN NAME"), "{rendered:?}");
}

#[test]
fn eth_unified_long_name_unfolded_arrays_preserve_legacy_sequence() {
    let payload = typed_data_request(&long_name_unfolded_array_doc());
    let legacy_view = legacy(&payload);
    let legacy_rendered = lines(&legacy_view);
    assert_eq!(
        legacy_rendered.len(),
        review::REVIEW_LINES_MAX,
        "{legacy_rendered:?}"
    );
    assert_typed_data_legacy_parity(
        &payload,
        &["name", "chainId", "verifyingContract"],
        "long-name unfolded arrays",
    );

    let unified = direct(ReviewStyle::Unified, &payload);
    let rendered = lines(&unified);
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
    assert_typed_data_legacy_parity(&payload, &["name", "chainId"], "missing verifying contract");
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
