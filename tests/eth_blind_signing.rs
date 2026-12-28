//! Blind ETH calldata review and direct-signing cap regressions.
//!
//! The request fixtures are synthetic but use the production CBOR/RLP builders. The
//! digest vectors are independently frozen Keccak-256 commitments of
//! `uint256(calldata.len()) || calldata`.

#![cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use shlosilo::business::review::{self, ReviewStyle};
use shlosilo::chain::eth::rlp;
use shlosilo::encoding::cbor;
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::rng::identity::ReviewDigest;

const DESTINATION: [u8; 20] = [0x11u8; 20];

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn request_map(sign_data: &[u8], data_type: u64) -> Vec<u8> {
    cbor::encode_map(&[
        (
            cbor::encode_uint(1),
            cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
        ),
        (cbor::encode_uint(2), cbor::encode_bytes(sign_data)),
        (cbor::encode_uint(3), cbor::encode_uint(data_type)),
        (cbor::encode_uint(4), cbor::encode_uint(1)),
    ])
}

fn destination_bytes(destination: Option<[u8; 20]>) -> Vec<u8> {
    match destination {
        Some(address) => rlp::encode_bytes(&address),
        None => rlp::encode_bytes(b""),
    }
}

fn legacy_body(calldata: &[u8], destination: Option<[u8; 20]>) -> Vec<u8> {
    rlp::encode_list(&[
        rlp::encode_uint(7),
        rlp::encode_uint(1_000_000_000),
        rlp::encode_uint(60_000),
        destination_bytes(destination),
        rlp::encode_uint(1),
        rlp::encode_bytes(calldata),
        rlp::encode_uint(1),
        rlp::encode_bytes(b""),
        rlp::encode_bytes(b""),
    ])
}

fn fee_market_body(calldata: &[u8], destination: Option<[u8; 20]>) -> Vec<u8> {
    let mut out = vec![0x02u8];
    out.extend_from_slice(&rlp::encode_list(&[
        rlp::encode_uint(1),
        rlp::encode_uint(7),
        rlp::encode_uint(1_000_000_000),
        rlp::encode_uint(2_000_000_000),
        rlp::encode_uint(60_000),
        destination_bytes(destination),
        rlp::encode_uint(1),
        rlp::encode_bytes(calldata),
        rlp::encode_list(&[]),
    ]));
    out
}

fn payload(calldata: &[u8], fee_market: bool, destination: Option<[u8; 20]>) -> Vec<u8> {
    let (body, data_type) = if fee_market {
        (fee_market_body(calldata, destination), 4)
    } else {
        (legacy_body(calldata, destination), 1)
    };
    request_map(&body, data_type)
}

fn review_of(
    calldata: &[u8],
    fee_market: bool,
    destination: Option<[u8; 20]>,
    style: ReviewStyle,
) -> Result<review::ReviewView, shlosilo::error::ShlosiloError> {
    let request = payload(calldata, fee_market, destination);
    let mut ws = vec![0u8; shlosilo::ffi::c_abi::review_ws_len()];
    review::build_eth_with_style(&request, &mut ws, style)
}

fn rendered(view: &review::ReviewView) -> String {
    let mut out = String::new();
    for line in view.lines() {
        out.push_str(line.as_str());
        out.push('\n');
    }
    out
}

fn rendered_calldata_hex(view: &review::ReviewView) -> String {
    view.lines()
        .iter()
        .filter_map(|line| line.as_str().strip_prefix("HEX "))
        .inspect(|line| {
            assert!(!line.is_empty(), "HEX lines must carry calldata bytes");
            assert_eq!(line.len() % 2, 0, "HEX lines must carry whole bytes");
            assert!(
                line.len()
                    <= 2 * shlosilo::chain::eth::calldata::CALLDATA_REVIEW_HEX_BYTES_PER_LINE,
                "HEX line exceeds the 50-byte budget: {line}"
            );
        })
        .flat_map(|line| line.chars())
        .collect()
}

fn digest_line(view: &review::ReviewView) -> Option<&str> {
    view.lines()
        .iter()
        .find_map(|line| line.as_str().strip_prefix("CALLDATA KECCAK256 "))
}

fn blind_data(len: usize) -> Vec<u8> {
    let mut data = vec![0u8; len];
    for (index, byte) in data.iter_mut().enumerate() {
        *byte = index as u8;
    }
    data
}

#[test]
fn unknown_calldata_renders_every_byte_and_commits_to_digest_line() {
    let data = hex_decode("deadbeef00");
    for fee_market in [false, true] {
        for style in [ReviewStyle::Legacy, ReviewStyle::Unified] {
            let view = review_of(&data, fee_market, Some(DESTINATION), style).expect("review");
            assert_eq!(rendered_calldata_hex(&view), hex(&data));
            assert_eq!(
                digest_line(&view),
                Some("ee8733d8516271d7bf174ba28d71ac84174472979cb7731a1e900d76397af602")
            );
            assert_ne!(view.flags & review::flag::CALLDATA_CONFIRM, 0);
            assert_ne!(view.flags & review::flag::UNKNOWN_CALLDATA, 0);

            let digest = review::review_digest(&view);
            let without_digest = ReviewDigest::from_canonical_segments(
                view.lines()
                    .iter()
                    .map(|line| line.as_str().as_bytes())
                    .filter(|line| !line.starts_with(b"CALLDATA KECCAK256 ")),
            );
            assert_ne!(
                digest, without_digest,
                "digest line is part of ReviewDigest"
            );
        }
    }
}

#[test]
fn blind_calldata_nonce_preserves_bytes_digest_and_confirmation_flags() {
    let data = hex_decode("deadbeef00");
    for fee_market in [false, true] {
        for style in [ReviewStyle::Legacy, ReviewStyle::Unified] {
            let view = review_of(&data, fee_market, Some(DESTINATION), style).expect("review");
            let rendered_lines = view
                .lines()
                .iter()
                .map(|line| line.as_str())
                .collect::<Vec<_>>();
            let chain_line = match style {
                ReviewStyle::Legacy => "CHAIN 1 ethereum mainnet",
                ReviewStyle::Unified => "CHAIN 1 ETHEREUM MAINNET",
            };
            assert_eq!(rendered_lines[1], chain_line, "{rendered_lines:?}");
            assert_eq!(
                rendered_lines.get(2),
                Some(&"NONCE 7"),
                "blind calldata must retain its transaction nonce after CHAIN: {rendered_lines:?}"
            );
            assert_eq!(rendered_calldata_hex(&view), hex(&data));
            assert_eq!(
                digest_line(&view),
                Some("ee8733d8516271d7bf174ba28d71ac84174472979cb7731a1e900d76397af602")
            );
            assert_eq!(
                view.calldata_confirmation_line(),
                Some(
                    "CALLDATA KECCAK256 ee8733d8516271d7bf174ba28d71ac84174472979cb7731a1e900d76397af602"
                ),
                "the independent confirmation must still use the calldata digest line"
            );
            assert_eq!(
                view.flags & (review::flag::CALLDATA_CONFIRM | review::flag::UNKNOWN_CALLDATA),
                review::flag::CALLDATA_CONFIRM | review::flag::UNKNOWN_CALLDATA
            );
            let text = rendered(&view);
            assert!(text.contains("VALUE 1 WEI"), "{text}");
            if fee_market {
                assert!(text.contains("MAX COST 120000000000001 WEI"), "{text}");
                assert!(text.contains("MAX FEE 2000000000 WEI"), "{text}");
                assert!(text.contains("PRIORITY FEE 1000000000 WEI"), "{text}");
                assert!(!text.contains("GAS PRICE"), "{text}");
            } else {
                assert!(text.contains("MAX COST 60000000000001 WEI"), "{text}");
                assert!(text.contains("GAS PRICE 1000000000 WEI"), "{text}");
                assert!(!text.contains("MAX FEE"), "{text}");
                assert!(!text.contains("PRIORITY FEE"), "{text}");
            }
        }
    }
}

#[test]
fn calldata_confirmation_line_is_the_last_digest_only_for_blind_calls() {
    let blind = review_of(
        &hex_decode("deadbeef00"),
        true,
        Some(DESTINATION),
        ReviewStyle::Legacy,
    )
    .unwrap();
    assert_eq!(
        blind.calldata_confirmation_line(),
        blind.lines().last().map(|line| line.as_str())
    );
    assert!(blind
        .calldata_confirmation_line()
        .is_some_and(|line| line.starts_with("CALLDATA KECCAK256 ")));

    let empty = review_of(&[], true, Some(DESTINATION), ReviewStyle::Legacy).unwrap();
    assert_eq!(empty.calldata_confirmation_line(), None);

    let transfer = hex_decode(concat!(
        "a9059cbb",
        "0000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de734",
        "0000000000000000000000000000000000000000000000000000000000000064"
    ));
    let decoded = review_of(&transfer, true, Some(DESTINATION), ReviewStyle::Legacy).unwrap();
    assert_eq!(decoded.calldata_confirmation_line(), None);
}

#[test]
fn tail_mutation_changes_calldata_digest_and_review_digest() {
    let first = hex_decode("deadbeef00");
    let second = hex_decode("deadbeef01");
    let first_view = review_of(&first, true, Some(DESTINATION), ReviewStyle::Legacy).unwrap();
    let second_view = review_of(&second, true, Some(DESTINATION), ReviewStyle::Legacy).unwrap();
    assert_eq!(
        digest_line(&first_view),
        Some("ee8733d8516271d7bf174ba28d71ac84174472979cb7731a1e900d76397af602")
    );
    assert_eq!(
        digest_line(&second_view),
        Some("728d0750970dfdb9399186631e80a231cde824d82b1eee163bd8e945808bd605")
    );
    assert_ne!(digest_line(&first_view), digest_line(&second_view));
    assert_ne!(
        review::review_digest(&first_view),
        review::review_digest(&second_view)
    );
}

#[test]
fn unfinished_calldata_shapes_require_confirmation_and_show_full_bytes() {
    let transfer_selector = hex_decode("a9059cbb");
    let mut shape_mismatch = transfer_selector.clone();
    shape_mismatch.extend_from_slice(&[0u8; 64]);
    shape_mismatch.push(0xff);
    let cases = [
        ("shape mismatch", shape_mismatch, true),
        ("known selector", hex_decode("42842e0e010203"), false),
        ("decode error", hex_decode("deadbe"), true),
    ];
    for (label, data, unknown_warning) in cases {
        let view = review_of(&data, true, Some(DESTINATION), ReviewStyle::Legacy)
            .unwrap_or_else(|error| panic!("{label} review: {error:?}"));
        assert_ne!(view.flags & review::flag::CALLDATA_CONFIRM, 0, "{label}");
        assert_eq!(
            view.flags & review::flag::UNKNOWN_CALLDATA != 0,
            unknown_warning,
            "{label}"
        );
        assert_eq!(rendered_calldata_hex(&view), hex(&data), "{label}");
        assert_eq!(digest_line(&view).map(str::len), Some(64), "{label}");
    }
}

#[test]
fn empty_and_fully_decoded_calldata_do_not_require_blind_confirmation() {
    let empty = review_of(&[], true, Some(DESTINATION), ReviewStyle::Legacy).unwrap();
    assert!(rendered(&empty).contains("DATA: NONE"));
    assert_eq!(empty.flags & review::flag::CALLDATA_CONFIRM, 0);
    assert!(digest_line(&empty).is_none());

    let transfer = hex_decode(concat!(
        "a9059cbb",
        "0000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de734",
        "0000000000000000000000000000000000000000000000000000000000000064"
    ));
    let decoded = review_of(&transfer, true, Some(DESTINATION), ReviewStyle::Legacy).unwrap();
    let text = rendered(&decoded);
    assert!(text.contains("ERC20 TRANSFER"), "{text}");
    assert!(text.contains("RECIPIENT"), "{text}");
    assert_eq!(decoded.flags & review::flag::CALLDATA_CONFIRM, 0);
    assert!(digest_line(&decoded).is_none());
}

#[test]
fn blind_calldata_cap_accepts_512_and_refuses_513_in_both_styles_and_schemes() {
    let accepted = blind_data(512);
    let refused = blind_data(513);
    for fee_market in [false, true] {
        for style in [ReviewStyle::Legacy, ReviewStyle::Unified] {
            let view = review_of(&accepted, fee_market, Some(DESTINATION), style)
                .expect("512-byte blind calldata is reviewable");
            assert_eq!(rendered_calldata_hex(&view), hex(&accepted));
            assert_eq!(digest_line(&view).map(str::len), Some(64));

            let error = review_of(&refused, fee_market, Some(DESTINATION), style)
                .err()
                .expect("513-byte blind calldata must be refused");
            assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
        }
    }
}

#[test]
fn contract_creation_bytecode_is_not_blind_calldata() {
    let bytecode = blind_data(513);
    for fee_market in [false, true] {
        for style in [ReviewStyle::Legacy, ReviewStyle::Unified] {
            let view = review_of(&bytecode, fee_market, None, style).unwrap();
            assert_eq!(view.flags & review::flag::CALLDATA_CONFIRM, 0);
            assert!(digest_line(&view).is_none());
            assert!(rendered(&view).contains("DEPLOY"));
        }
    }
}

fn hex_decode(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}
