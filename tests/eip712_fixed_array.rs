//! Task 1C.1: EIP-712 fixed-array length validation on both faces.
//!
//! The alloc face is exercised through JSON and through a directly constructed
//! `Eip712Value`; the pool face is exercised through its public parse/hash entry
//! points. Every malformed suffix is refused by both parsers with the task's
//! required error kind (the alloc JSON entry keeps its existing `JsonError`).

#![cfg(feature = "chain-eth")]
#![cfg(feature = "alloc-fallback")]

use shlosilo::chain::eth::eip712::{self, Eip712Value, JsonError, TypedData, Types};
use shlosilo::chain::eth::eip712_pool::{self, Eip712Field, Eip712Node, Eip712Pool, Eip712Type};
use shlosilo::error::{Result, ShlosiloError, ShlosiloErrorKind};
use std::collections::BTreeMap;

fn document(primary: &str, field_name: &str, field_type: &str, value: &str) -> String {
    format!(
        r#"{{"types":{{"EIP712Domain":[],"{primary}":[{{"name":"{field_name}","type":"{field_type}"}}]}},"primaryType":"{primary}","domain":{{}},"message":{{"{field_name}":{value}}}}}"#
    )
}

fn alloc_parse(json: &str) -> std::result::Result<TypedData, JsonError> {
    eip712::parse_typed_data_v4(json)
}

fn alloc_digest(json: &str) -> Result<[u8; 32]> {
    let typed = alloc_parse(json)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    typed.signing_hash()
}

fn with_pool<R>(json: &str, f: impl FnOnce(&Eip712Pool<'_>) -> R) -> Result<R> {
    let mut arena = vec![0u8; 8 * 1024];
    let mut nodes = vec![Eip712Node::default(); 4096];
    let mut types = vec![Eip712Type::default(); 64];
    let mut fields = vec![Eip712Field::default(); 256];
    let pool = eip712_pool::parse(
        json.as_bytes(),
        &mut arena,
        &mut nodes,
        &mut types,
        &mut fields,
    )?;
    Ok(f(&pool))
}

fn pool_parse(json: &str) -> Result<()> {
    with_pool(json, |_| ())
}

fn pool_digest(json: &str) -> Result<[u8; 32]> {
    with_pool(json, eip712_pool::signing_hash_pool)?
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn uint(n: u64) -> Eip712Value {
    let mut word = [0u8; 32];
    word[24..].copy_from_slice(&n.to_be_bytes());
    Eip712Value::Uint256(word)
}

fn fixed_types() -> Types {
    let mut types = BTreeMap::new();
    types.insert("EIP712Domain".to_string(), Vec::new());
    types.insert(
        "FixedArrayTest".to_string(),
        vec![("values".to_string(), "uint256[2]".to_string())],
    );
    types
}

fn fixed_value(count: usize) -> Eip712Value {
    Eip712Value::Struct(
        "FixedArrayTest".to_string(),
        vec![Eip712Value::Array(
            (1..=count).map(|n| uint(n as u64)).collect(),
        )],
    )
}

fn unused_malformed_document(field_type: &str) -> String {
    format!(
        r#"{{"types":{{"EIP712Domain":[],"T":[{{"name":"value","type":"uint256"}}],"Unused":[{{"name":"bad","type":"{field_type}"}}]}},"primaryType":"T","domain":{{}},"message":{{"value":1}}}}"#
    )
}

#[test]
fn fixed_uint256_array_hashes_with_alloc_pool_parity() {
    let json = document("FixedArrayTest", "values", "uint256[2]", "[1,2]");
    let alloc = alloc_digest(&json).expect("alloc fixed array");
    let pool = pool_digest(&json).expect("pool fixed array");
    assert_eq!(hex(&alloc), hex(&pool), "alloc/pool parity");

    // Corrected independent Keccak/EIP-712 oracle for the standard encodeType
    // `FixedArrayTest(uint256[2] values)`; see ORACLE-DEVIATION.md in the evidence root.
    assert_eq!(
        hex(&alloc),
        "6b794b48e3d070bf6a55c6f209c9f17d9b9ce0d5d61ce8b4ffc480d40b6e1ef5",
        "standard EIP-712 fixed-array digest"
    );
}

#[test]
fn dynamic_uint256_array_hashes_with_alloc_pool_parity() {
    for values in ["[]", "[1]", "[1,2,3]"] {
        let json = document("DynamicArrayTest", "values", "uint256[]", values);
        let alloc = alloc_digest(&json).expect("alloc dynamic array");
        let pool = pool_digest(&json).expect("pool dynamic array");
        assert_eq!(hex(&alloc), hex(&pool), "dynamic array {values}");
    }
}

#[test]
fn fixed_array_length_mismatch_is_refused_by_alloc_json() {
    for values in ["[1]", "[1,2,3]"] {
        let json = document("FixedArrayTest", "values", "uint256[2]", values);
        let err = alloc_parse(&json).expect_err("alloc JSON must enforce fixed length");
        assert_eq!(err, JsonError::UnexpectedChar('?', 0), "{values}");
    }
}

#[test]
fn fixed_array_length_mismatch_is_refused_by_alloc_encode() {
    for count in [1usize, 3] {
        let err = eip712::hash_struct("FixedArrayTest", &fixed_value(count), &fixed_types())
            .expect_err("direct alloc API must enforce fixed length");
        assert_eq!(
            err.kind,
            ShlosiloErrorKind::EncodingInvalidFormat,
            "{count}"
        );
    }
}

#[test]
fn fixed_array_length_mismatch_is_refused_by_pool_parse() {
    for values in ["[1]", "[1,2,3]"] {
        let json = document("FixedArrayTest", "values", "uint256[2]", values);
        let err = pool_parse(&json).expect_err("pool parse must enforce fixed length");
        assert_eq!(
            err.kind,
            ShlosiloErrorKind::EncodingInvalidFormat,
            "{values}"
        );
    }
}

#[test]
fn zero_length_fixed_array_is_refused() {
    let json = document("ZeroArrayTest", "values", "uint256[0]", "[]");
    assert!(alloc_parse(&json).is_err(), "alloc JSON uint256[0]");
    let err = pool_parse(&json).expect_err("pool uint256[0]");
    assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn malformed_array_suffixes_are_refused() {
    for ty in [
        "uint256[x]",
        "uint256[-1]",
        "uint256[01]",
        "uint256[2",
        "uint2562]",
        "uint2562",
        "uint256[2]x",
        "uint256[2][3]",
    ] {
        let json = document("MalformedArrayTest", "values", ty, "[1,2]");
        assert!(alloc_parse(&json).is_err(), "alloc JSON accepted {ty}");
        let err = pool_parse(&json).expect_err("pool accepted malformed suffix");
        assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat, "{ty}");

        // The direct alloc API must not bypass suffix validation either. `uint2562`
        // has no bracket and is rejected by the existing atom-width validators.
        if ty.contains('[') || ty.contains(']') {
            let mut types = BTreeMap::new();
            types.insert("EIP712Domain".to_string(), Vec::new());
            types.insert(
                "MalformedArrayTest".to_string(),
                vec![("values".to_string(), ty.to_string())],
            );
            let value = Eip712Value::Struct(
                "MalformedArrayTest".to_string(),
                vec![Eip712Value::Array(vec![uint(1), uint(2)])],
            );
            let err = eip712::hash_struct("MalformedArrayTest", &value, &types)
                .expect_err("direct alloc API accepted malformed suffix");
            assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat, "{ty}");
        }
    }
}

#[test]
fn unused_malformed_declaration_is_refused_by_alloc_json() {
    for ty in ["uint256[0]", "uint256[x]", "uint256[2][3]"] {
        let json = unused_malformed_document(ty);
        let err = alloc_parse(&json).expect_err("alloc JSON accepted unused malformed declaration");
        assert_eq!(err, JsonError::UnexpectedChar('?', 0), "{ty}");
    }
}

#[test]
fn unused_malformed_declaration_is_refused_by_pool_parse() {
    for ty in ["uint256[0]", "uint256[x]", "uint256[2][3]"] {
        let json = unused_malformed_document(ty);
        let err = pool_parse(&json).expect_err("pool accepted unused malformed declaration");
        assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat, "{ty}");
    }
}

#[test]
fn direct_encode_type_refuses_malformed_suffix() {
    for ty in ["uint256[0]", "uint256[x]", "uint256[2][3]"] {
        let mut types = BTreeMap::new();
        types.insert("T".to_string(), vec![("value".to_string(), ty.to_string())]);
        let err = eip712::encode_type("T", &types)
            .expect_err("direct encode_type accepted malformed suffix");
        assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat, "{ty}");
    }
}

#[test]
fn direct_encode_type_refuses_unused_malformed_declaration() {
    for ty in ["uint256[2][3] bad", "uint256[2][3]", "uint256[x]"] {
        let mut types = BTreeMap::new();
        types.insert(
            "T".to_string(),
            vec![("value".to_string(), "uint256".to_string())],
        );
        types.insert(
            "Unused".to_string(),
            vec![("bad".to_string(), ty.to_string())],
        );
        let err = eip712::encode_type("T", &types)
            .expect_err("direct encode_type accepted unused malformed declaration");
        assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat, "{ty}");
    }
}

#[test]
fn type_hash_refuses_unused_malformed_declaration() {
    for ty in ["uint256[2][3] bad", "uint256[2][3]", "uint256[x]"] {
        let mut types = BTreeMap::new();
        types.insert(
            "T".to_string(),
            vec![("value".to_string(), "uint256".to_string())],
        );
        types.insert(
            "Unused".to_string(),
            vec![("bad".to_string(), ty.to_string())],
        );
        let err = eip712::type_hash("T", &types)
            .expect_err("type_hash accepted unused malformed declaration");
        assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat, "{ty}");
    }
}

#[test]
fn array_typed_field_with_non_array_json_is_refused() {
    for ty in ["uint256[2]", "uint256[]"] {
        let json = document("ArrayShapeTest", "values", ty, "1");
        assert!(
            alloc_parse(&json).is_err(),
            "alloc JSON accepted scalar for {ty}"
        );
        let err = pool_parse(&json).expect_err("pool accepted scalar for array field");
        assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat, "{ty}");
    }
}

#[test]
fn fixed_struct_array_hashes_with_alloc_pool_parity() {
    let json = r#"{"types":{"EIP712Domain":[],"Group":[{"name":"people","type":"Person[2]"}],"Person":[{"name":"name","type":"string"}]},"primaryType":"Group","domain":{},"message":{"people":[{"name":"Alice"},{"name":"Bob"}]}}"#;
    let alloc = alloc_digest(json).expect("alloc fixed struct array");
    let pool = pool_digest(json).expect("pool fixed struct array");
    assert_eq!(hex(&alloc), hex(&pool), "fixed struct array parity");
}
