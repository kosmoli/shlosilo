//! Shared Ethereum review fixtures: real UR, valid typed-data documents, and
//! programmatically encoded signing requests. Kept behind `chain-eth` plus
//! `alloc-fallback` because the integration tests use the allocating test face.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use shlosilo::encoding::cbor;
use shlosilo::ur::ur_decode;

include!("eth_consts.rs");

/// The verified EIP-1559 mainnet transfer used by the smoke and carrier tests.
pub fn real_request_payload() -> Vec<u8> {
    ur_decode::decode(ETH_SIGN_REQUEST_URI)
        .expect("the shared Ethereum UR decodes")
        .as_ref()
        .to_vec()
}

/// The review workspace the C-ABI carves (`review_ws_len()` bytes; the page only
/// uses the typed-data tail of it).
pub fn review_ws() -> Vec<u8> {
    alloc::vec![0u8; shlosilo::ffi::c_abi::review_ws_len()]
}

/// Encode the registry-shaped `eth-sign-request` map.
pub fn request_map(sign_data: &[u8], data_type: u64, chain_id: Option<u64>) -> Vec<u8> {
    let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = alloc::vec![
        (
            cbor::encode_uint(1),
            cbor::encode_tag(37, &cbor::encode_bytes(&[0x9bu8; 16])),
        ),
        (cbor::encode_uint(2), cbor::encode_bytes(sign_data)),
        (cbor::encode_uint(3), cbor::encode_uint(data_type)),
    ];
    if let Some(id) = chain_id {
        pairs.push((cbor::encode_uint(4), cbor::encode_uint(id)));
    }
    cbor::encode_map(&pairs)
}

/// An `eth-sign-request` payload carrying `json` as EIP-712 typed data (`data_type` 2).
pub fn typed_data_request(json: &str) -> Vec<u8> {
    typed_data_request_with_chain(json, None)
}

/// The same typed-data request with key 4 (`chain_id`).
pub fn typed_data_request_with_chain(json: &str, chain_id: Option<u64>) -> Vec<u8> {
    request_map(json.as_bytes(), 2, chain_id)
}

/// A typed-data document with the standard four-field domain (bound to USDC on
/// chain 1), `extra` appended to the type table, and the given root.
pub fn doc(extra: &str, primary: &str, message: &str) -> String {
    format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}},{{"name":"version","type":"string"}},{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}}]{extra}}},"primaryType":"{primary}","domain":{{"name":"USD Coin","version":"2","chainId":1,"verifyingContract":"{USDC}"}},"message":{message}}}"#,
    )
}

/// One real ERC-2612 permit.
pub fn permit() -> String {
    doc(
        r#","Permit":[{"name":"owner","type":"address"},{"name":"spender","type":"address"},{"name":"value","type":"uint256"},{"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"}]"#,
        "Permit",
        r#"{"owner":"0x1111111111111111111111111111111111111111","spender":"0x2222222222222222222222222222222222222222","value":"1000000","nonce":0,"deadline":1700000000}"#,
    )
}

/// A carrier-sized ERC-2612 permit with the standard five message fields and
/// only the chain / verifying-contract domain slots. The full four-slot
/// `permit()` baseline is intentionally unchanged; this variant keeps the
/// unchanged Legacy sequence within the carrier's six-line page budget.
pub fn typed_data_permit_doc() -> String {
    format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}}],"Permit":[{{"name":"owner","type":"address"}},{{"name":"spender","type":"address"}},{{"name":"value","type":"uint256"}},{{"name":"nonce","type":"uint256"}},{{"name":"deadline","type":"uint256"}}]}},"primaryType":"Permit","domain":{{"chainId":1,"verifyingContract":"{USDC}"}},"message":{{"owner":"0x1111111111111111111111111111111111111111","spender":"0x2222222222222222222222222222222222222222","value":"1000000","nonce":0,"deadline":1700000000}}}}"#,
    )
}

/// A valid one-field EIP-712 document with all domain detail slots. The mixed
/// casing pins that Unified preserves payload-controlled type/field/value case.
pub fn one_field_typed_data() -> String {
    r#"{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"verifyingContract","type":"address"},{"name":"salt","type":"bytes32"}],"MiXeD":[{"name":"MiXeDField","type":"string"}]},"primaryType":"MiXeD","domain":{"name":"USD Coin","version":"2","verifyingContract":"0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48","salt":"0x1111111111111111111111111111111111111111111111111111111111111111"},"message":{"MiXeDField":"HeLLoWorLD"}}"#.to_string()
}

/// A typed-data document with four domain slots and one message field. Unified
/// retains Legacy's eight-line domain-before-fields sequence without a pointer.
pub fn eight_line_summary_typed_data() -> String {
    r#"{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],"T":[{"name":"x","type":"uint256"}]},"primaryType":"T","domain":{"name":"D","version":"1","chainId":1,"verifyingContract":"0x2222222222222222222222222222222222222222"},"message":{"x":1}}"#.to_string()
}

/// A short typed-data document with only `domain.name`; Unified keeps Legacy's
/// five-line sequence and emits no details pointer.
pub fn five_line_summary_typed_data() -> String {
    r#"{"types":{"EIP712Domain":[{"name":"name","type":"string"}],"T":[]},"primaryType":"T","domain":{"name":"D"},"message":{}}"#.to_string()
}

/// The EIP-712 physical-row boundary without domain details: a primary type of
/// `primary_len` bytes, only `chainId` / `verifyingContract` in the domain, and
/// a 40-byte first string value. At 21 columns a 32-byte primary type makes
/// Legacy use exactly eleven physical rows.
pub fn typed_data_physical_boundary_doc(primary_len: usize, chain_id: u64) -> String {
    typed_data_physical_boundary_doc_with_domain_name(primary_len, chain_id, None)
}

/// The same physical-row boundary with an optional `domain.name` detail.
pub fn typed_data_physical_boundary_doc_with_domain_name(
    primary_len: usize,
    chain_id: u64,
    domain_name: Option<&str>,
) -> String {
    typed_data_physical_boundary_doc_with_value_len(primary_len, chain_id, domain_name, 40)
}

/// The same physical-row boundary with a caller-controlled string-value length.
pub fn typed_data_physical_boundary_doc_with_value_len(
    primary_len: usize,
    chain_id: u64,
    domain_name: Option<&str>,
    value_len: usize,
) -> String {
    assert!(
        (1..=32).contains(&primary_len),
        "the primary-type boundary must be within 1..=32 bytes"
    );
    let primary = "P".repeat(primary_len);
    let value = "v".repeat(value_len);
    let (domain_fields, domain_values) = match domain_name {
        Some(name) => (
            r#"{"name":"name","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}"#,
            format!(
                r#""name":"{name}","chainId":{chain_id},"verifyingContract":"0x2222222222222222222222222222222222222222""#
            ),
        ),
        None => (
            r#"{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}"#,
            format!(
                r#""chainId":{chain_id},"verifyingContract":"0x2222222222222222222222222222222222222222""#
            ),
        ),
    };
    format!(
        r#"{{"types":{{"EIP712Domain":[{domain_fields}],"{primary}":[{{"name":"s","type":"string"}}]}},"primaryType":"{primary}","domain":{{{domain_values}}},"message":{{"s":"{value}"}}}}"#,
    )
}

/// A typed-data document with no domain slots at all: no chain and no verifying
/// contract. The review must still print `DOMAIN` and `VERIFYING CONTRACT NONE`.
pub fn typed_data_no_chain_or_contract_doc(primary_len: usize, value_len: usize) -> String {
    assert!(
        (1..=32).contains(&primary_len),
        "the primary-type boundary must be within 1..=32 bytes"
    );
    let primary = "P".repeat(primary_len);
    let value = "v".repeat(value_len);
    format!(
        r#"{{"types":{{"EIP712Domain":[],"{primary}":[{{"name":"s","type":"string"}}]}},"primaryType":"{primary}","domain":{{}},"message":{{"s":"{value}"}}}}"#,
    )
}

/// A typed-data document whose only domain slot is `name = D`; it has neither
/// a chain id nor a verifying contract.
pub fn typed_data_domain_name_doc(primary_len: usize, value_len: usize) -> String {
    assert!(
        (1..=32).contains(&primary_len),
        "the primary-type boundary must be within 1..=32 bytes"
    );
    let primary = "P".repeat(primary_len);
    let value = "v".repeat(value_len);
    format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}}],"{primary}":[{{"name":"s","type":"string"}}]}},"primaryType":"{primary}","domain":{{"name":"D"}},"message":{{"s":"{value}"}}}}"#,
    )
}

/// A typed-data document with every canonical domain slot filled. This keeps
/// the `VERSION` / `SALT` fixed-label cases in the parity matrix.
pub fn typed_data_full_domain_doc(primary_len: usize, chain_id: u64, value_len: usize) -> String {
    assert!(
        (1..=32).contains(&primary_len),
        "the primary-type boundary must be within 1..=32 bytes"
    );
    let primary = "P".repeat(primary_len);
    let value = "v".repeat(value_len);
    format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}},{{"name":"version","type":"string"}},{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}},{{"name":"salt","type":"bytes32"}}],"{primary}":[{{"name":"s","type":"string"}}]}},"primaryType":"{primary}","domain":{{"name":"D","version":"1","chainId":{chain_id},"verifyingContract":"0x2222222222222222222222222222222222222222","salt":"0x1111111111111111111111111111111111111111111111111111111111111111"}},"message":{{"s":"{value}"}}}}"#,
    )
}

/// The two-field pagination counterexample: a 20-byte string followed by a
/// 90-byte string, with a domain name that used to move behind both fields.
pub fn typed_data_two_field_doc() -> String {
    let a = "v".repeat(20);
    let b = "v".repeat(90);
    format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}},{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}}],"T":[{{"name":"a","type":"string"}},{{"name":"b","type":"string"}}]}},"primaryType":"T","domain":{{"name":"D","chainId":1,"verifyingContract":"0x2222222222222222222222222222222222222222"}},"message":{{"a":"{a}","b":"{b}"}}}}"#,
    )
}

/// A valid typed-data document made of folded `uint256[]` fields and scalar
/// fields. The spec-review capacity fixtures use eight arrays (Legacy: 47
/// lines) and seven arrays plus six scalars (Legacy: exactly
/// `review::REVIEW_LINES_MAX`).
pub fn typed_data_capacity_doc(arrays: usize, scalars: usize) -> String {
    use core::fmt::Write;

    let mut json = String::new();
    json.push_str(
        r#"{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],"T":["#,
    );
    for i in 0..arrays {
        if i != 0 {
            json.push(',');
        }
        write!(&mut json, r#"{{"name":"a{i}","type":"uint256[]"}}"#)
            .expect("writing a typed-data array declaration cannot fail");
    }
    for i in 0..scalars {
        if i != 0 || arrays != 0 {
            json.push(',');
        }
        write!(&mut json, r#"{{"name":"s{i}","type":"uint256"}}"#)
            .expect("writing a typed-data scalar declaration cannot fail");
    }
    json.push(']');
    json.push_str(
        r#"},"primaryType":"T","domain":{"name":"D","version":"1","chainId":1,"verifyingContract":"0x2222222222222222222222222222222222222222"},"message":{"#,
    );
    for i in 0..arrays {
        if i != 0 {
            json.push(',');
        }
        write!(&mut json, r#""a{i}":[1,2,3,4,5,6,7,8]"#)
            .expect("writing a typed-data array value cannot fail");
    }
    for i in 0..scalars {
        if i != 0 || arrays != 0 {
            json.push(',');
        }
        write!(&mut json, r#""s{i}":{}"#, i + 1)
            .expect("writing a typed-data scalar value cannot fail");
    }
    json.push_str("}}");
    json
}

/// The scalar-heavy nested-struct capacity regression: seven top-level string
/// scalars plus two 16-field `Inner` structs, all values 15 bytes.
pub fn long_scalar_nested_doc() -> String {
    long_scalar_nested_doc_with_domain_name("D")
}

/// Same capacity shape with a caller-controlled domain name, used to pin the
/// Unified detail label width at the 104-column boundary.
pub fn long_scalar_nested_doc_with_domain_name(domain_name: &str) -> String {
    use core::fmt::Write;

    let value = "vvvvvvvvvvvvvvv";
    let mut top_fields = String::new();
    let mut top_values = String::new();
    for i in 0..7 {
        if i != 0 {
            top_fields.push(',');
            top_values.push(',');
        }
        write!(&mut top_fields, r#"{{"name":"s{i}","type":"string"}}"#)
            .expect("writing a top-level scalar declaration cannot fail");
        write!(&mut top_values, r#""s{i}":"{value}""#)
            .expect("writing a top-level scalar value cannot fail");
    }
    top_fields.push_str(r#",{"name":"inner1","type":"Inner"},{"name":"inner2","type":"Inner"}"#);
    top_values.push_str(r#","inner1":{"#);
    top_values.push_str(&inner_message(value));
    top_values.push('}');
    top_values.push_str(r#","inner2":{"#);
    top_values.push_str(&inner_message(value));
    top_values.push('}');

    format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}},{{"name":"version","type":"string"}},{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}}],"T":[{top_fields}],"Inner":[{inner_fields}]}},"primaryType":"T","domain":{{"name":"{domain_name}","version":"1","chainId":1,"verifyingContract":"0x2222222222222222222222222222222222222222"}},"message":{{{top_values}}}}}"#,
        inner_fields = inner_fields()
    )
}

fn inner_fields() -> String {
    let mut fields = String::new();
    for i in 0..16 {
        if i != 0 {
            fields.push(',');
        }
        fields.push_str(&alloc::format!(r#"{{"name":"f{i}","type":"string"}}"#));
    }
    fields
}

fn inner_message(value: &str) -> String {
    let mut message = String::new();
    for i in 0..16 {
        if i != 0 {
            message.push(',');
        }
        message.push_str(&alloc::format!(r#""f{i}":"{value}""#));
    }
    message
}

/// The long-name unfolded-array capacity regression: ten 32-byte field names,
/// each a three-element string array with 29-byte values, plus two scalars.
/// Legacy is exactly `review::REVIEW_LINES_MAX`.
pub fn long_name_unfolded_array_doc() -> String {
    let names = (0..10)
        .map(|i| alloc::format!("{i:02}{}", "a".repeat(30)))
        .collect::<Vec<_>>();
    let value = "v".repeat(29);
    let arrays = names
        .iter()
        .map(|name| alloc::format!(r#"{{"name":"{name}","type":"string[]"}}"#))
        .collect::<Vec<_>>()
        .join(",");
    let array_values = names
        .iter()
        .map(|name| alloc::format!(r#""{name}":["{value}","{value}","{value}"]"#))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}},{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}}],"T":[{arrays},{{"name":"s0","type":"uint256"}},{{"name":"s1","type":"uint256"}}]}},"primaryType":"T","domain":{{"name":"D","chainId":1,"verifyingContract":"0x2222222222222222222222222222222222222222"}},"message":{{{array_values},"s0":1,"s1":2}}}}"#
    )
}

/// Encode an unsigned EIP-1559 request with explicit transaction facts.
pub fn fee_market_request(
    chain_id: u64,
    destination: Option<[u8; 20]>,
    amount: u128,
    gas_limit: u64,
    max_fee: u128,
    priority_fee: u128,
    calldata: &[u8],
) -> Vec<u8> {
    fee_market_request_with_nonce(
        chain_id,
        0,
        destination,
        amount,
        gas_limit,
        max_fee,
        priority_fee,
        calldata,
    )
}

/// Encode an unsigned EIP-1559 request with an explicit transaction nonce.
#[allow(clippy::too_many_arguments)] // Explicit fixture facts stay readable at call sites.
pub fn fee_market_request_with_nonce(
    chain_id: u64,
    nonce: u64,
    destination: Option<[u8; 20]>,
    amount: u128,
    gas_limit: u64,
    max_fee: u128,
    priority_fee: u128,
    calldata: &[u8],
) -> Vec<u8> {
    use shlosilo::chain::eth::rlp;

    let fields = alloc::vec![
        rlp::encode_uint(u128::from(chain_id)),
        rlp::encode_uint(u128::from(nonce)),
        rlp::encode_uint(priority_fee),
        rlp::encode_uint(max_fee),
        rlp::encode_uint(u128::from(gas_limit)),
        match destination {
            Some(destination) => rlp::encode_bytes(&destination),
            None => rlp::encode_bytes(&[]),
        },
        rlp::encode_uint(amount),
        rlp::encode_bytes(calldata),
        rlp::encode_list(&[]),
    ];
    let mut raw = alloc::vec![0x02u8];
    raw.extend_from_slice(&rlp::encode_list(&fields));
    request_map(&raw, 4, Some(chain_id))
}

/// Encode an EIP-155 legacy signing request with explicit transaction facts.
pub fn legacy_request(
    chain_id: u64,
    destination: Option<[u8; 20]>,
    amount: u128,
    gas_limit: u64,
    gas_price: u128,
    calldata: &[u8],
) -> Vec<u8> {
    legacy_request_with_nonce(
        chain_id,
        0,
        destination,
        amount,
        gas_limit,
        gas_price,
        calldata,
    )
}

/// Encode an EIP-155 legacy signing request with an explicit transaction nonce.
pub fn legacy_request_with_nonce(
    chain_id: u64,
    nonce: u64,
    destination: Option<[u8; 20]>,
    amount: u128,
    gas_limit: u64,
    gas_price: u128,
    calldata: &[u8],
) -> Vec<u8> {
    use shlosilo::chain::eth::eip155::{self, Eip155Transaction};

    let raw = eip155::signing_preimage(&Eip155Transaction {
        chain_id,
        nonce,
        gas_price,
        gas_limit,
        destination,
        amount,
        data: calldata.to_vec().into(),
    });
    request_map(&raw, 1, Some(chain_id))
}

/// Encode an EIP-191 personal-sign request.
pub fn personal_request(message: &[u8]) -> Vec<u8> {
    request_map(message, 3, None)
}
