//! ETH EIP-712 typed data signing (Phase 5 v9.1)
//!
//! Implements EIP-712 typed data hash + ECDSA sign. Fully supports the domain separator (domainSeparator)
//! and recursive struct hash (hashStruct) computation.
//!
//! **No JSON parser implemented** (the caller parses the typed data JSON → types + values);
//! we provide a Rust enum API (`Eip712TypeDef` / `Eip712Value`) so callers can construct directly.
//!
//! ## Algorithm summary
//!
//! ```text
//! signingHash = keccak256(0x1901 || domainSeparator || hashStruct(message))
//! domainSeparator = hashStruct(EIP712Domain)
//! hashStruct(s) = keccak256(typeHash(s) || encodeData(s))
//! typeHash(s) = keccak256("Type1(Type2 x,uint256 y,...)")
//! encodeData(s) = fields encoded by type:
//!   - bytesN: N bytes (left-padded with zeros for int, right-padded for address)
//!   - string: keccak256(bytes)
//!   - bytes: keccak256(bytes)
//!   - int/N: 32 bytes big-endian (signed)
//!   - uint/N: 32 bytes big-endian (unsigned)
//!   - bool: 32 bytes (0x00..00 or 0x00..01)
//!   - address: 32 bytes (left-padded with zeros to 32 bytes)
//!   - bytes32: 32 bytes raw
//!   - struct: hashStruct(s) (recursive)
//!   - arrayN[k] of T: keccak256(encodeData(t1) || ... || encodeData(tk))
//! ```text

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;
use super::eip712_type::{parse_array_type, ArrayTypeParse};
use crate::chain::eth::sign;
use crate::encoding::keccak256;
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::types::SecretBytes;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[cfg(test)]
extern crate std;

// ─── Type definitions ──────────────────────────────────────────────────────

/// EIP-712 typed data type definition:
/// `typeName -> Vec<(fieldName, fieldType)>`
///
/// e.g.:
/// ```text
/// "EIP712Domain" -> [("name", "string"), ("version", "string"), ("chainId", "uint256"), ("verifyingContract", "address")]
/// "Mail" -> [("from", "Person"), ("to", "Person"), ("contents", "string")]
/// "Person" -> [("name", "string"), ("wallet", "address")]
/// ```text
pub type Types = BTreeMap<String, Vec<(String, String)>>;

/// EIP-712 value: tree structure, supports arbitrary nesting of structs and arrays
#[derive(Clone, Debug)]
pub enum Eip712Value {
    /// bytes32 raw 32 bytes
    Bytes32([u8; 32]),
    /// address (20 bytes)
    Address([u8; 20]),
    /// uint256 (32 bytes big-endian)
    Uint256([u8; 32]),
    /// int256 (32 bytes signed big-endian)
    Int256([u8; 32]),
    /// bool
    Bool(bool),
    /// string (UTF-8 bytes)
    String(Vec<u8>),
    /// dynamic bytes
    Bytes(Vec<u8>),
    /// struct reference: (typeName, fieldValues in struct declaration order)
    Struct(String, Vec<Eip712Value>),
    /// array of T (fixed or dynamic)
    Array(Vec<Eip712Value>),
}

/// EIP-712 Domain (matches EIP712Domain typed data)
#[derive(Clone, Debug, Default)]
pub struct Eip712Domain {
    pub name: Option<String>,
    pub version: Option<String>,
    pub chain_id: Option<[u8; 32]>,
    pub verifying_contract: Option<[u8; 20]>,
    pub salt: Option<[u8; 32]>,
}

// ─── typeHash (encode_type + keccak256) ──────────────────────────────

/// Build the EIP-712 type signature: `TypeName(Type1 field1,Type2 field2,...)`
/// Fields sorted alphabetically (per the EIP-712 spec)
pub fn encode_type(primary_type: &str, types: &Types) -> Result<String> {
    // Validate every declaration, including types the primary type never reaches.
    // Direct encode_type/type_hash callers must not bypass the JSON/pool parsers'
    // shared array-suffix syntax checks.
    for fields in types.values() {
        for (_, ty) in fields {
            if matches!(parse_array_type(ty), ArrayTypeParse::Invalid) {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
        }
    }

    // Check the primary_type exists
    let fields = types.get(primary_type).ok_or_else(|| {
        ShlosiloError::with_context(
            ShlosiloErrorKind::EncodingInvalidFormat,
            crate::error::ErrorContext::None, /* was format */
        )
    })?;

    // Fields of the primary type are listed directly (no alphabetical sorting? EIP-712 spec says yes)
    let mut type_str = String::from(primary_type);
    type_str.push('(');
    for (i, (name, ty)) in fields.iter().enumerate() {
        if i > 0 {
            type_str.push(',');
        }
        type_str.push_str(ty);
        type_str.push(' ');
        type_str.push_str(name);
    }
    type_str.push(')');

    // Recursively insert subtypes (alphabetical by type name)
    let mut visited = alloc::collections::BTreeSet::new();
    visited.insert(primary_type.to_string());
    add_subtypes(primary_type, types, &mut visited, &mut type_str)?;

    Ok(type_str)
}

fn add_subtypes(
    type_name: &str,
    types: &Types,
    visited: &mut alloc::collections::BTreeSet<String>,
    out: &mut String,
) -> Result<()> {
    let fields = types.get(type_name).ok_or_else(|| {
        ShlosiloError::with_context(
            ShlosiloErrorKind::EncodingInvalidFormat,
            crate::error::ErrorContext::None, /* was format */
        )
    })?;
    // Collect unvisited sub-struct type names
    let mut sub_types: alloc::collections::BTreeSet<String> = alloc::collections::BTreeSet::new();
    for (_, ty) in fields {
        // Parse the atom type (e.g. "Person" from "Person", "Mail[2]" from "Mail[]")
        let atom = atom_type(ty)?;
        if !is_atom(atom) {
            // A struct type; check whether recursion is needed
            if !visited.contains(atom) {
                sub_types.insert(atom.to_string());
            }
        }
    }
    for sub in &sub_types {
        // A later branch of this frame may already have emitted `sub` (a diamond: A
        // reaches C directly and through B). The candidate set was collected before the
        // loop, so it must be re-checked here — without this the type is written twice
        // and `typeHash` stops matching every standard implementation, which makes the
        // signature verify against a different digest than the wallet's.
        if visited.contains(sub) {
            continue;
        }
        visited.insert(sub.clone());
        // Recurse into sub structs
        let sub_fields = types.get(sub).ok_or_else(|| {
            ShlosiloError::with_context(
                ShlosiloErrorKind::EncodingInvalidFormat,
                crate::error::ErrorContext::None, /* was format */
            )
        })?;
        out.push_str(sub);
        out.push('(');
        for (i, (name, ty)) in sub_fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(ty);
            out.push(' ');
            out.push_str(name);
        }
        out.push(')');
        // Subtypes of the sub struct
        add_subtypes(sub, types, visited, out)?;
    }
    Ok(())
}

/// Strip array suffix: "Person[2]" -> "Person", "uint256[]" -> "uint256"
fn atom_type(ty: &str) -> Result<&str> {
    match parse_array_type(ty) {
        ArrayTypeParse::Array(array) => Ok(array.element),
        ArrayTypeParse::Scalar => Ok(ty),
        ArrayTypeParse::Invalid => {
            Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))
        }
    }
}

/// Whether it is an atom type (EIP-712 predefined: bytesN, string, bytes, intN, uintN, bool, address)
fn is_atom(ty: &str) -> bool {
    matches!(ty, "string" | "bytes" | "address" | "bool")
        || ty.starts_with("int")
        || ty.starts_with("uint")
        || bytes_n_width(ty).is_some()
}

/// Width of a `bytesN` atom, validated against the EIP-712 atom set (N in 1..=32).
///
/// A3c-F2 (external audit 2026-11-19, verified 2026-11-20): the value branch used to accept any N and
/// only compare it with the payload length, so `bytes33` with 33 bytes of hex indexed `padded[..33]` on
/// a `[u8; 32]` and panicked (a device abort). The type is now rejected before any slicing.
fn bytes_n_width(ty: &str) -> Option<usize> {
    let suffix = ty.strip_prefix("bytes")?;
    if suffix.is_empty() || !suffix.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    match suffix.parse::<usize>() {
        Ok(n) if (1..=32).contains(&n) => Some(n),
        _ => None,
    }
}

/// Does a 32-byte big-endian value fit the declared `intN` / `uintN` width?
///
/// A3c-F17 (2026-11-20): the width in the type name was never checked, so `uint8` happily accepted a
/// 256-bit value. Bytes above the declared width must be the correct extension (zeros for unsigned,
/// the sign byte for signed), and the width must be a multiple of 8 within 8..=256.
fn fits_declared_width(bytes: &[u8; 32], ty: &str, signed: bool) -> bool {
    let suffix = if signed { &ty[3..] } else { &ty[4..] };
    let bits: u32 = if suffix.is_empty() {
        256
    } else {
        match suffix.parse::<u32>() {
            Ok(b) => b,
            Err(_) => return false,
        }
    };
    if bits == 0 || bits > 256 || !bits.is_multiple_of(8) {
        return false;
    }
    let covered = (bits / 8) as usize;
    let top = 32 - covered;
    if signed {
        let sign_byte = if bytes[top] & 0x80 != 0 { 0xffu8 } else { 0x00 };
        bytes[..top].iter().all(|&b| b == sign_byte)
    } else {
        bytes[..top].iter().all(|&b| b == 0)
    }
}

/// Compute typeHash: `keccak256(type_signature_string)`
pub fn type_hash(primary_type: &str, types: &Types) -> Result<[u8; 32]> {
    let type_str = encode_type(primary_type, types)?;
    keccak256::hash(type_str.as_bytes())
}

// ─── encode_data ──────────────────────────────────────────────────

/// Compute hashStruct: `keccak256(typeHash || encodeData(s))`
pub fn hash_struct(primary_type: &str, value: &Eip712Value, types: &Types) -> Result<[u8; 32]> {
    let type_hash_bytes = type_hash(primary_type, types)?;
    let encoded = encode_data(primary_type, value, types)?;
    let mut concat = Vec::with_capacity(32 + encoded.len());
    concat.extend_from_slice(&type_hash_bytes);
    concat.extend_from_slice(&encoded);
    keccak256::hash(&concat)
}

/// Encode a struct (without the typeHash prefix)
fn encode_data(primary_type: &str, value: &Eip712Value, types: &Types) -> Result<Vec<u8>> {
    let fields = types.get(primary_type).ok_or_else(|| {
        ShlosiloError::with_context(
            ShlosiloErrorKind::EncodingInvalidFormat,
            crate::error::ErrorContext::None, /* was format */
        )
    })?;
    // Must be a Struct type, fields length matches
    let field_values = match value {
        Eip712Value::Struct(_, vs) => vs,
        _ => {
            return Err(ShlosiloError::with_context(
                ShlosiloErrorKind::EncodingInvalidFormat,
                crate::error::ErrorContext::None, /* was format */
            ));
        }
    };
    if field_values.len() != fields.len() {
        return Err(ShlosiloError::with_context(
            ShlosiloErrorKind::EncodingInvalidFormat,
            crate::error::ErrorContext::None, /* was format */
        ));
    }
    let mut out = Vec::with_capacity(32 * fields.len());
    for ((_name, ty), v) in fields.iter().zip(field_values.iter()) {
        let encoded = encode_value(ty, v, types)?;
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

fn encode_value(ty: &str, value: &Eip712Value, types: &Types) -> Result<Vec<u8>> {
    // Handle the array suffix through the shared parser. The length check lives
    // here as well as in JSON conversion because callers can construct values directly.
    match parse_array_type(ty) {
        ArrayTypeParse::Invalid => {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        ArrayTypeParse::Array(array) => {
            let array_values = match value {
                Eip712Value::Array(vs) => vs,
                _ => {
                    return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
                }
            };
            if array
                .fixed_len
                .is_some_and(|expected| expected != array_values.len())
            {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            // keccak256(concat(encodeData(t1), encodeData(t2), ...))
            let mut encoded_items = Vec::with_capacity(32 * array_values.len());
            for item in array_values {
                encoded_items.extend_from_slice(&encode_value(array.element, item, types)?);
            }
            return Ok(keccak256::hash(&encoded_items)?.to_vec());
        }
        ArrayTypeParse::Scalar => {}
    }

    // atom type / struct
    match value {
        Eip712Value::Bytes32(b) => Ok(b.to_vec()),
        Eip712Value::Address(a) => {
            // address → 32 bytes (left-padded)
            let mut out = [0u8; 32];
            out[12..].copy_from_slice(a);
            Ok(out.to_vec())
        }
        Eip712Value::Uint256(u) => Ok(u.to_vec()),
        Eip712Value::Int256(i) => Ok(i.to_vec()),
        Eip712Value::Bool(b) => {
            let mut out = [0u8; 32];
            out[31] = if *b { 1 } else { 0 };
            Ok(out.to_vec())
        }
        Eip712Value::String(s) => Ok(keccak256::hash(s)?.to_vec()),
        Eip712Value::Bytes(b) => Ok(keccak256::hash(b)?.to_vec()),
        Eip712Value::Struct(name, vs) => {
            // Recursive
            hash_struct(name, &Eip712Value::Struct(name.clone(), vs.clone()), types)
                .map(|h| h.to_vec())
        }
        Eip712Value::Array(_) => {
            // Already handled above
            Err(ShlosiloError::with_context(
                ShlosiloErrorKind::EncodingInvalidFormat,
                crate::error::ErrorContext::None, /* was format */
            ))
        }
    }
}

// ─── domainSeparator ────────────────────────────────────────────────

impl Eip712Domain {
    /// Build the domain type definition (standard EIP712Domain fields, per the EIP-712 spec)
    pub fn standard_type_def() -> Types {
        let mut types = BTreeMap::new();
        types.insert(
            "EIP712Domain".to_string(),
            alloc::vec![
                ("name".to_string(), "string".to_string()),
                ("version".to_string(), "string".to_string()),
                ("chainId".to_string(), "uint256".to_string()),
                ("verifyingContract".to_string(), "address".to_string()),
            ],
        );
        types
    }

    /// Compute domainSeparator = hashStruct(EIP712Domain)
    pub fn separator(&self) -> Result<[u8; 32]> {
        self.separator_with_types(&Self::standard_type_def())
    }

    /// Custom type definition (e.g. with salt)
    pub fn separator_with_types(&self, types: &Types) -> Result<[u8; 32]> {
        let fields = types.get("EIP712Domain").ok_or_else(|| {
            ShlosiloError::with_context(
                ShlosiloErrorKind::EncodingInvalidFormat,
                crate::error::ErrorContext::None,
            )
        })?;
        // Build the field values
        let mut values = Vec::with_capacity(fields.len());
        for (name, ty) in fields {
            // A3c-F16 (external audit 2026-11-19, verified 2026-11-20): a declared domain field with no
            // value used to be hashed as a zero value. The digest then covered a field set the request
            // never filled in, and the signature was over a domain the counterparty does not compute.
            // Declaration and value must agree; anything else is a malformed request.
            let missing = || {
                ShlosiloError::with_context(
                    ShlosiloErrorKind::EncodingInvalidFormat,
                    crate::error::ErrorContext::None,
                )
            };
            let v = match (name.as_str(), ty.as_str()) {
                ("name", "string") => {
                    Eip712Value::String(self.name.clone().ok_or_else(missing)?.into_bytes())
                }
                ("version", "string") => {
                    Eip712Value::String(self.version.clone().ok_or_else(missing)?.into_bytes())
                }
                ("chainId", "uint256") => Eip712Value::Uint256(self.chain_id.ok_or_else(missing)?),
                ("verifyingContract", "address") => {
                    Eip712Value::Address(self.verifying_contract.ok_or_else(missing)?)
                }
                ("salt", "bytes32") => Eip712Value::Bytes32(self.salt.ok_or_else(missing)?),
                _ => return Err(missing()),
            };
            values.push(v);
        }
        let domain_struct = Eip712Value::Struct("EIP712Domain".to_string(), values);
        hash_struct("EIP712Domain", &domain_struct, types)
    }
}

// ─── signing_hash ──────────────────────────────────────────────────

/// Compute the EIP-712 signing hash:
/// `keccak256(0x1901 || domainSeparator || hashStruct(message))`
pub fn signing_hash(
    domain: &Eip712Domain,
    primary_type: &str,
    message: &Eip712Value,
    types: &Types,
) -> Result<[u8; 32]> {
    let domain_separator = domain.separator_with_types(types)?;
    let struct_hash = hash_struct(primary_type, message, types)?;
    let mut concat = Vec::with_capacity(2 + 32 + 32);
    concat.push(0x19);
    concat.push(0x01);
    concat.extend_from_slice(&domain_separator);
    concat.extend_from_slice(&struct_hash);
    keccak256::hash(&concat)
}

/// EIP-712 signing input
/// P1-03: the private key uses `SecretBytes<32>` — no Clone or Debug, ZeroizeOnDrop, constant-time comparison.
pub struct Eip712SignInput<'a> {
    pub domain: Eip712Domain,
    pub primary_type: String,
    pub message: Eip712Value,
    pub types: Types,
    /// A2-08 (2026-11-19 audit): borrowed, like the 1559/EIP-155 sign inputs - the signer only reads it.
    pub private_key: &'a SecretBytes<32>,
}

/// EIP-712 signing output
#[derive(Clone, Debug)]
pub struct Eip712SignedTx {
    pub signing_hash: [u8; 32],
    pub r: [u8; 32],
    pub s: [u8; 32],
    /// y_parity: 0 or 1 (introduced by EIP-1552)
    pub y_parity: u8,
}

/// Sign EIP-712 typed data
pub fn sign_eip712(input: &Eip712SignInput<'_>) -> Result<Eip712SignedTx> {
    let sk = sign::sk_from_pk(input.private_key.expose())?;
    let sighash = signing_hash(
        &input.domain,
        &input.primary_type,
        &input.message,
        &input.types,
    )?;

    let mut r_bytes = [0u8; 32];
    let mut s_bytes = [0u8; 32];
    let y_parity = sign::apply_low_s(&sighash, &sk, &mut r_bytes, &mut s_bytes)?;

    Ok(Eip712SignedTx {
        signing_hash: sighash,
        r: r_bytes,
        s: s_bytes,
        y_parity,
    })
}

// ─── TypedData top-level structure (v9.1.1) ───────────────────────────────────

/// Full EIP-712 typed data structure: domain + primary_type + message + types
#[derive(Clone, Debug)]
pub struct TypedData {
    pub types: Types,
    pub primary_type: String,
    pub domain: Eip712Domain,
    pub message: Eip712Value,
}

impl TypedData {
    pub fn new(
        types: Types,
        primary_type: String,
        domain: Eip712Domain,
        message: Eip712Value,
    ) -> Self {
        Self {
            types,
            primary_type,
            domain,
            message,
        }
    }

    /// Compute the signing hash
    pub fn signing_hash(&self) -> Result<[u8; 32]> {
        signing_hash(&self.domain, &self.primary_type, &self.message, &self.types)
    }

    /// Sign (reused by v9.1\'s sign_eip712)
    pub fn sign(&self, private_key: &SecretBytes<32>) -> Result<Eip712SignedTx> {
        let input = Eip712SignInput {
            domain: self.domain.clone(),
            primary_type: self.primary_type.clone(),
            message: self.message.clone(),
            types: self.types.clone(),
            private_key,
        };
        sign_eip712(&input)
    }

    /// Screen summary (L1 pure, for L3 display)
    /// Format: "Type: field1=val1, field2=val2 | Type.subfield=value"
    pub fn summary(&self) -> String {
        format!(
            "Type: {}\nDomain: {}\nMessage: {}",
            self.primary_type,
            self.domain.summary(),
            summary_value(&self.primary_type, &self.message, &self.types, 0)
        )
    }
}

impl Eip712Domain {
    /// Short summary
    pub fn summary(&self) -> String {
        let mut s = String::from("EIP712Domain{");
        let mut first = true;
        if let Some(name) = &self.name {
            s.push_str(&format!("name=\"{}\"", name));
            first = false;
        }
        if let Some(v) = &self.version {
            if !first {
                s.push(',');
            }
            s.push_str(&format!("version=\"{}\"", v));
            first = false;
        }
        if let Some(c) = &self.chain_id {
            if !first {
                s.push(',');
            }
            s.push_str(&format!("chainId=0x{}", hex_encode_short(c)));
            first = false;
        }
        if let Some(vc) = &self.verifying_contract {
            if !first {
                s.push(',');
            }
            s.push_str(&format!(
                "verifyingContract=0x{}",
                hex_encode_short(&{
                    let mut a = [0u8; 32];
                    a[12..].copy_from_slice(vc);
                    a
                })
            ));
            first = false;
        }
        if let Some(salt) = &self.salt {
            if !first {
                s.push(',');
            }
            s.push_str(&format!("salt=0x{}", hex_encode_short(salt)));
        }
        s.push('}');
        s
    }
}

/// Recursively generate a value summary
#[allow(clippy::only_used_in_recursion)] // array elements reuse the outer type_name during recursion
fn summary_value(type_name: &str, value: &Eip712Value, types: &Types, depth: usize) -> String {
    let indent = "  ".repeat(depth);
    match value {
        Eip712Value::Bytes32(b) => format!("0x{}", hex_encode_short(b)),
        Eip712Value::Address(a) => {
            let mut padded = [0u8; 32];
            padded[12..].copy_from_slice(a);
            format!("0x{}", hex_encode_short(&padded))
        }
        Eip712Value::Uint256(u) => format!("0x{}", hex_encode_short(u)),
        Eip712Value::Int256(i) => format!("0x{}", hex_encode_short(i)),
        Eip712Value::Bool(b) => format!("{}", b),
        Eip712Value::String(s) => {
            // UTF-8 lossy display
            match core::str::from_utf8(s) {
                Ok(utf8) => format!("\"{}\"", utf8),
                Err(_) => format!("0x{}", hex_encode_short(s)),
            }
        }
        Eip712Value::Bytes(b) => format!("0x{}", hex_encode_short(b)),
        Eip712Value::Struct(name, fields) => {
            let mut s = format!("{}{} {{", indent, name);
            let empty = Vec::new();
            let field_defs = types.get(name).unwrap_or(&empty);
            for (i, v) in fields.iter().enumerate() {
                let field_name = field_defs.get(i).map(|(n, _)| n.as_str()).unwrap_or("?");
                let field_type = field_defs.get(i).map(|(_, t)| t.as_str()).unwrap_or("?");
                s.push('\n');
                s.push_str(&format!(
                    "{}  {}: {}",
                    indent,
                    field_name,
                    summary_value(field_type, v, types, depth + 1)
                ));
            }
            s.push('\n');
            s.push_str(&format!("{}{}", indent, "}"));
            s
        }
        Eip712Value::Array(items) => {
            let mut s = String::from("[");
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&summary_value(type_name, item, types, depth));
            }
            s.push(']');
            s
        }
    }
}

fn hex_encode_short(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&alloc::format!("{:02x}", b));
    }
    s
}

// ─── JSON Parser (v9.1.1 self-implemented, zero dependencies) ────────────────────────────────

/// Minimal JSON value
#[derive(Clone, Debug)]
pub enum JsonValue {
    Null,
    Bool(bool),
    /// Integer (all numbers in EIP-712 JSON are parsed as i64; big numbers use strings)
    Num(i64),
    String_(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

/// JSON parse error
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    UnexpectedEnd,
    UnexpectedChar(char, usize),
    InvalidEscape(char),
    InvalidUnicodeEscape,
    InvalidNumber(usize),
    TrailingData,
    ExpectedKey,
    ExpectedColon,
    NumberOutOfRange,
    /// A3c-F14 (2026-11-20): the same key appeared twice in one object. Silently keeping the last
    /// value lets a request mean two different things to this parser and to the wallet that built it.
    DuplicateKey,
    /// A3c-F15 (2026-11-20): recursion depth budget exceeded.
    TooDeep,
    /// A3c-F15 (2026-11-20): total node budget exceeded.
    TooManyNodes,
    /// A3c-F15 (2026-11-20): the JSON document itself is larger than the entry budget.
    InputTooLarge,
}

impl core::fmt::Display for JsonError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            JsonError::UnexpectedEnd => f.write_str("unexpected end of input"),
            JsonError::UnexpectedChar(c, p) => {
                write!(f, "unexpected character '{}' at position {}", c, p)
            }
            JsonError::InvalidEscape(c) => write!(f, "invalid escape character '{}'", c),
            JsonError::InvalidUnicodeEscape => f.write_str("invalid \\u escape"),
            JsonError::InvalidNumber(p) => write!(f, "invalid number at position {}", p),
            JsonError::TrailingData => f.write_str("trailing data after JSON value"),
            JsonError::ExpectedKey => f.write_str("expected string key"),
            JsonError::ExpectedColon => f.write_str("expected ':'"),
            JsonError::NumberOutOfRange => f.write_str("number out of range"),
            JsonError::DuplicateKey => f.write_str("duplicate object key"),
            JsonError::TooDeep => f.write_str("JSON nesting too deep"),
            JsonError::TooManyNodes => f.write_str("JSON node budget exceeded"),
            JsonError::InputTooLarge => f.write_str("JSON input over budget"),
        }
    }
}

/// Parse a JSON string (trailing whitespace allowed)
pub fn parse_json(s: &str) -> core::result::Result<JsonValue, JsonError> {
    if s.len() > JSON_MAX_LEN {
        return Err(JsonError::InputTooLarge);
    }
    let mut p = Parser {
        input: s,
        pos: 0,
        depth: 0,
        nodes: 0,
    };
    p.skip_ws();
    let v = p.parse_value()?;
    p.skip_ws();
    if p.pos < p.input.len() {
        return Err(JsonError::TrailingData);
    }
    Ok(v)
}

// A3c-F15 (external audit 2026-11-19, verified 2026-11-20): the typed-data JSON resource
// budgets — unbounded recursion (a device abort) or unbounded allocation from a small
// document. Their one home is `super::eip712_pool`, which is compiled on every face; this
// alloc parser is an `alloc-fallback`/test convenience, so it imports them. The two
// acceptance surfaces must not drift apart.
use super::eip712_pool::{JSON_MAX_DEPTH, JSON_MAX_LEN, JSON_MAX_NODES};

struct Parser<'a> {
    input: &'a str,
    pos: usize,
    depth: u32,
    nodes: u32,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> {
        self.input[self.pos..].chars().next()
    }

    fn advance(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> core::result::Result<JsonValue, JsonError> {
        // A3c-F15: every parsed value costs one node, containers included.
        self.nodes += 1;
        if self.nodes > JSON_MAX_NODES {
            return Err(JsonError::TooManyNodes);
        }
        self.skip_ws();
        match self.peek() {
            Some('n') => self.parse_null(),
            Some('t') | Some('f') => self.parse_bool(),
            Some('"') => self.parse_string().map(JsonValue::String_),
            Some('[') => self.parse_array(),
            Some('{') => self.parse_object(),
            Some(c) if c == '-' || c.is_ascii_digit() => self.parse_number(),
            Some(c) => Err(JsonError::UnexpectedChar(c, self.pos)),
            None => Err(JsonError::UnexpectedEnd),
        }
    }

    fn parse_null(&mut self) -> core::result::Result<JsonValue, JsonError> {
        if self.input[self.pos..].starts_with("null") {
            self.pos += 4;
            Ok(JsonValue::Null)
        } else {
            Err(JsonError::UnexpectedChar('n', self.pos))
        }
    }

    fn parse_bool(&mut self) -> core::result::Result<JsonValue, JsonError> {
        if self.input[self.pos..].starts_with("true") {
            self.pos += 4;
            Ok(JsonValue::Bool(true))
        } else if self.input[self.pos..].starts_with("false") {
            self.pos += 5;
            Ok(JsonValue::Bool(false))
        } else {
            match self.peek() {
                Some(c) => Err(JsonError::UnexpectedChar(c, self.pos)),
                None => Err(JsonError::UnexpectedEnd),
            }
        }
    }

    fn parse_string(&mut self) -> core::result::Result<String, JsonError> {
        if self.advance() != Some('"') {
            return Err(JsonError::UnexpectedChar('"', self.pos));
        }
        let mut out = String::new();
        loop {
            match self.advance() {
                Some('"') => return Ok(out),
                Some('\\') => {
                    let esc = self.advance().ok_or(JsonError::UnexpectedEnd)?;
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        'b' => out.push('\u{08}'),
                        'f' => out.push('\u{0c}'),
                        'u' => {
                            // \uXXXX → 4 hex digits
                            let hex_str = self
                                .input
                                .get(self.pos..self.pos + 4)
                                .ok_or(JsonError::InvalidUnicodeEscape)?;
                            self.pos += 4;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| JsonError::InvalidUnicodeEscape)?;
                            let c = char::from_u32(code).ok_or(JsonError::InvalidUnicodeEscape)?;
                            out.push(c);
                        }
                        _ => return Err(JsonError::InvalidEscape(esc)),
                    }
                }
                Some(c) => out.push(c),
                None => return Err(JsonError::UnexpectedEnd),
            }
        }
    }

    fn parse_number(&mut self) -> core::result::Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some('-') {
            self.pos += 1;
        }
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = &self.input[start..self.pos];
        let n: i64 = s.parse().map_err(|_| JsonError::NumberOutOfRange)?;
        Ok(JsonValue::Num(n))
    }

    fn parse_array(&mut self) -> core::result::Result<JsonValue, JsonError> {
        // A3c-F15: depth is checked on entry and released on every exit path (including Err).
        self.depth += 1;
        if self.depth > JSON_MAX_DEPTH {
            return Err(JsonError::TooDeep);
        }
        let out = self.parse_array_inner();
        self.depth -= 1;
        out
    }

    fn parse_array_inner(&mut self) -> core::result::Result<JsonValue, JsonError> {
        self.advance(); // '['
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.pos += 1;
            return Ok(JsonValue::Array(arr));
        }
        loop {
            arr.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                }
                Some(']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(arr));
                }
                Some(c) => return Err(JsonError::UnexpectedChar(c, self.pos)),
                None => return Err(JsonError::UnexpectedEnd),
            }
        }
    }

    fn parse_object(&mut self) -> core::result::Result<JsonValue, JsonError> {
        // A3c-F15: same depth accounting as parse_array.
        self.depth += 1;
        if self.depth > JSON_MAX_DEPTH {
            return Err(JsonError::TooDeep);
        }
        let out = self.parse_object_inner();
        self.depth -= 1;
        out
    }

    fn parse_object_inner(&mut self) -> core::result::Result<JsonValue, JsonError> {
        self.advance(); // '{'
        let mut obj = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.pos += 1;
            return Ok(JsonValue::Object(obj));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.advance() != Some(':') {
                return Err(JsonError::ExpectedColon);
            }
            let value = self.parse_value()?;
            // A3c-F14: a duplicate key must not silently replace the earlier value - the digest would
            // then cover a different field set than the one the counterparty sees.
            if obj.insert(key, value).is_some() {
                return Err(JsonError::DuplicateKey);
            }
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.pos += 1;
                }
                Some('}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(obj));
                }
                Some(c) => return Err(JsonError::UnexpectedChar(c, self.pos)),
                None => return Err(JsonError::UnexpectedEnd),
            }
        }
    }
}

// ─── JSON → Eip712TypedData (v9.1.1) ──────────────────────────────────

/// Parse EIP-712 typed data JSON (eth_signTypedData_v4 standard format)
pub fn parse_typed_data_v4(json: &str) -> core::result::Result<TypedData, JsonError> {
    let v = parse_json(json)?;
    let obj = match v {
        JsonValue::Object(o) => o,
        _ => return Err(JsonError::UnexpectedChar('?', 0)),
    };

    // types: { TypeName: [{name: ..., type: ...}, ...] }
    let types_json = obj.get("types").ok_or(JsonError::ExpectedKey)?;
    let mut types: Types = BTreeMap::new();
    if let JsonValue::Object(type_map) = types_json {
        for (type_name, fields_json) in type_map {
            if let JsonValue::Array(fields_arr) = fields_json {
                let mut fields = Vec::new();
                for f in fields_arr {
                    if let JsonValue::Object(fo) = f {
                        let name = match fo.get("name") {
                            Some(JsonValue::String_(s)) => s.clone(),
                            _ => return Err(JsonError::ExpectedKey),
                        };
                        let ty = match fo.get("type") {
                            Some(JsonValue::String_(s)) => s.clone(),
                            _ => return Err(JsonError::ExpectedKey),
                        };
                        if matches!(parse_array_type(&ty), ArrayTypeParse::Invalid) {
                            return Err(JsonError::UnexpectedChar('?', 0));
                        }
                        fields.push((name, ty));
                    } else {
                        return Err(JsonError::UnexpectedChar('?', self_pos(f)));
                    }
                }
                types.insert(type_name.clone(), fields);
            } else {
                return Err(JsonError::UnexpectedChar('?', self_pos(fields_json)));
            }
        }
    } else {
        return Err(JsonError::UnexpectedChar('?', self_pos(types_json)));
    }

    // primaryType
    let primary_type = match obj.get("primaryType") {
        Some(JsonValue::String_(s)) => s.clone(),
        _ => return Err(JsonError::ExpectedKey),
    };

    // domain
    let domain_json = obj.get("domain").ok_or(JsonError::ExpectedKey)?;
    let domain = json_to_domain(domain_json)?;

    // message
    let message_json = obj.get("message").ok_or(JsonError::ExpectedKey)?;
    let message = json_to_eip712_value(message_json, &primary_type, &types)?;

    Ok(TypedData {
        types,
        primary_type,
        domain,
        message,
    })
}

fn self_pos(v: &JsonValue) -> usize {
    let _ = v;
    0
}

/// JSON object → Eip712Domain
fn json_to_domain(v: &JsonValue) -> core::result::Result<Eip712Domain, JsonError> {
    let obj = match v {
        JsonValue::Object(o) => o,
        _ => return Err(JsonError::UnexpectedChar('?', 0)),
    };
    let mut d = Eip712Domain::default();
    if let Some(JsonValue::String_(s)) = obj.get("name") {
        d.name = Some(s.clone());
    }
    if let Some(JsonValue::String_(s)) = obj.get("version") {
        d.version = Some(s.clone());
    }
    if let Some(JsonValue::Num(n)) = obj.get("chainId") {
        let mut bytes = [0u8; 32];
        bytes[32 - 8..].copy_from_slice(&n.to_be_bytes());
        d.chain_id = Some(bytes);
    }
    if let Some(JsonValue::String_(s)) = obj.get("verifyingContract") {
        // 0x-prefixed 42-char hex → 20-byte address
        if let Some(addr_bytes) = parse_address_hex(s) {
            d.verifying_contract = Some(addr_bytes);
        }
    }
    if let Some(JsonValue::String_(s)) = obj.get("salt") {
        if let Some(salt_bytes) = parse_bytes32_hex(s) {
            d.salt = Some(salt_bytes);
        }
    }
    Ok(d)
}

/// JSON value → Eip712Value (per the field type of type_name)
fn json_to_eip712_value(
    json: &JsonValue,
    type_name: &str,
    types: &Types,
) -> core::result::Result<Eip712Value, JsonError> {
    // Handle the array suffix through the shared parser. JSON conversion is the
    // first alloc-face boundary, so reject a bad declaration or count here.
    match parse_array_type(type_name) {
        ArrayTypeParse::Invalid => return Err(JsonError::UnexpectedChar('?', 0)),
        ArrayTypeParse::Array(array) => {
            if let JsonValue::Array(arr) = json {
                if array
                    .fixed_len
                    .is_some_and(|expected| expected != arr.len())
                {
                    return Err(JsonError::UnexpectedChar('?', 0));
                }
                let mut items = Vec::with_capacity(arr.len());
                for item in arr {
                    items.push(json_to_eip712_value(item, array.element, types)?);
                }
                return Ok(Eip712Value::Array(items));
            } else {
                return Err(JsonError::UnexpectedChar('?', 0));
            }
        }
        ArrayTypeParse::Scalar => {}
    }

    // bytes32 / uint256 / int256 / address / bool / string / bytes
    match type_name {
        "string" => {
            if let JsonValue::String_(s) = json {
                Ok(Eip712Value::String(s.as_bytes().to_vec()))
            } else {
                Err(JsonError::UnexpectedChar('?', 0))
            }
        }
        "bytes" => {
            // bytes may be a 0x hex string
            if let JsonValue::String_(s) = json {
                if let Some(bytes) = parse_dynamic_bytes_hex(s) {
                    Ok(Eip712Value::Bytes(bytes))
                } else {
                    Ok(Eip712Value::Bytes(s.as_bytes().to_vec()))
                }
            } else {
                Err(JsonError::UnexpectedChar('?', 0))
            }
        }
        "bool" => {
            if let JsonValue::Bool(b) = json {
                Ok(Eip712Value::Bool(*b))
            } else {
                Err(JsonError::UnexpectedChar('?', 0))
            }
        }
        "address" => {
            if let JsonValue::String_(s) = json {
                if let Some(addr) = parse_address_hex(s) {
                    Ok(Eip712Value::Address(addr))
                } else {
                    Err(JsonError::UnexpectedChar('?', 0))
                }
            } else {
                Err(JsonError::UnexpectedChar('?', 0))
            }
        }
        t if t.starts_with("uint") || t == "uint256" => {
            if let JsonValue::String_(s) = json {
                // uint256 is often given as a string (to avoid precision loss)
                if let Some(bytes) = parse_uint256_string(s) {
                    if !fits_declared_width(&bytes, t, false) {
                        return Err(JsonError::UnexpectedChar('?', 0));
                    }
                    Ok(Eip712Value::Uint256(bytes))
                } else {
                    Err(JsonError::UnexpectedChar('?', 0))
                }
            } else if let JsonValue::Num(n) = json {
                // A3c-F17: a negative number is not a uint. It used to be encoded as its two's
                // complement and signed as a huge positive value.
                if *n < 0 {
                    return Err(JsonError::UnexpectedChar('?', 0));
                }
                let mut bytes = [0u8; 32];
                bytes[32 - 8..].copy_from_slice(&n.to_be_bytes());
                if !fits_declared_width(&bytes, t, false) {
                    return Err(JsonError::UnexpectedChar('?', 0));
                }
                Ok(Eip712Value::Uint256(bytes))
            } else {
                Err(JsonError::UnexpectedChar('?', 0))
            }
        }
        t if t.starts_with("int") || t == "int256" => {
            if let JsonValue::String_(s) = json {
                if let Some(bytes) = parse_int256_string(s) {
                    if !fits_declared_width(&bytes, t, true) {
                        return Err(JsonError::UnexpectedChar('?', 0));
                    }
                    Ok(Eip712Value::Int256(bytes))
                } else {
                    Err(JsonError::UnexpectedChar('?', 0))
                }
            } else if let JsonValue::Num(n) = json {
                // A3c-F17: negative values are sign-extended (0xff above the value), not zero-extended
                // - the old shape hashed -1 as a small positive number.
                let mut bytes = [0u8; 32];
                if *n < 0 {
                    bytes = [0xffu8; 32];
                }
                bytes[32 - 8..].copy_from_slice(&n.to_be_bytes());
                if !fits_declared_width(&bytes, t, true) {
                    return Err(JsonError::UnexpectedChar('?', 0));
                }
                Ok(Eip712Value::Int256(bytes))
            } else {
                Err(JsonError::UnexpectedChar('?', 0))
            }
        }
        t if bytes_n_width(t).is_some() => {
            // bytesN (fixed size); A3c-F2: the width is validated as 1..=32 before any slicing
            if let JsonValue::String_(s) = json {
                if let Some(bytes) = parse_dynamic_bytes_hex(s) {
                    let n: usize = bytes_n_width(t).ok_or(JsonError::UnexpectedChar('?', 0))?;
                    if bytes.len() == n {
                        let mut padded = [0u8; 32];
                        padded[..n].copy_from_slice(&bytes);
                        Ok(Eip712Value::Bytes32(padded))
                    } else {
                        Err(JsonError::UnexpectedChar('?', 0))
                    }
                } else {
                    Err(JsonError::UnexpectedChar('?', 0))
                }
            } else {
                Err(JsonError::UnexpectedChar('?', 0))
            }
        }
        // struct type
        type_name => {
            if let JsonValue::Object(obj) = json {
                let fields = types.get(type_name).ok_or(JsonError::ExpectedKey)?;
                let mut field_values = Vec::with_capacity(fields.len());
                for (name, ty) in fields {
                    let v = obj.get(name).ok_or(JsonError::ExpectedKey)?;
                    field_values.push(json_to_eip712_value(v, ty, types)?);
                }
                Ok(Eip712Value::Struct(type_name.to_string(), field_values))
            } else {
                Err(JsonError::UnexpectedChar('?', 0))
            }
        }
    }
}

/// Parse a "0x..." hex string
fn parse_hex_bytes(s: &str) -> Option<Vec<u8>> {
    let hex = s.strip_prefix("0x").unwrap_or(s);
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let bytes = hex.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_address_hex(s: &str) -> Option<[u8; 20]> {
    let bytes = parse_hex_bytes(s)?;
    if bytes.len() != 20 {
        return None;
    }
    let mut arr = [0u8; 20];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

fn parse_bytes32_hex(s: &str) -> Option<[u8; 32]> {
    let bytes = parse_hex_bytes(s)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

fn parse_dynamic_bytes_hex(s: &str) -> Option<Vec<u8>> {
    if s.starts_with("0x") {
        parse_hex_bytes(s)
    } else {
        None
    }
}

/// Parse a uint256 string (0x hex or decimal allowed, arbitrary precision supported)
fn parse_uint256_string(s: &str) -> Option<[u8; 32]> {
    if s.starts_with("0x") || s.starts_with("0X") {
        let bytes = parse_hex_bytes(s)?;
        if bytes.len() > 32 {
            return None;
        }
        let mut arr = [0u8; 32];
        arr[32 - bytes.len()..].copy_from_slice(&bytes);
        Some(arr)
    } else {
        // Decimal arbitrary precision: computed manually byte by byte
        let mut arr = [0u8; 32];
        for c in s.chars() {
            if !c.is_ascii_digit() {
                return None;
            }
            let digit = c as u16 - b'0' as u16;
            // arr *= 10, then + digit
            let mut carry: u16 = 0;
            for i in (0..32).rev() {
                let prod = (arr[i] as u16) * 10 + carry;
                arr[i] = (prod & 0xff) as u8;
                carry = prod >> 8;
            }
            // A3c-F18 (external audit 2026-11-19, verified 2026-11-20): the carry out of the top byte
            // was dropped, so an out-of-range decimal silently became a DIFFERENT value (2^256+6 used
            // to hash exactly like 6). Only the following add-digit carry used to be checked.
            if carry != 0 {
                return None;
            }
            // arr += digit (low end)
            let mut c2: u16 = digit;
            for i in (0..32).rev() {
                let sum = arr[i] as u16 + c2;
                arr[i] = (sum & 0xff) as u8;
                c2 = sum >> 8;
                if c2 == 0 {
                    break;
                }
            }
            if c2 != 0 {
                return None; // overflow
            }
        }
        Some(arr)
    }
}

/// Parse an int256 string (negatives allowed)
fn parse_int256_string(s: &str) -> Option<[u8; 32]> {
    if s.starts_with("0x") {
        parse_uint256_string(s) // int256 hex, same as uint256 two\'s complement
    } else {
        let negative = s.starts_with('-');
        let abs_str = if negative { &s[1..] } else { s };
        let n: u64 = abs_str.parse().ok()?;
        let mut arr = [0u8; 32];
        if negative {
            // Two's complement: 2^256 - n, computed as (!n) + 1 so there is no borrow bookkeeping to
            // get wrong. A3c-N1 (found while verifying A3c-F17, 2026-11-20): the previous shape did
            // `0u16 - byte - borrow`, which panics on an overflow-checked (debug) build for ANY
            // negative value - the device builds without checks and got the right answer, so the
            // breakage only showed up under test.
            let mut bytes = [0u8; 32];
            bytes[32 - 8..].copy_from_slice(&n.to_be_bytes());
            let mut result = [0u8; 32];
            for i in 0..32 {
                result[i] = !bytes[i];
            }
            let mut carry: u16 = 1;
            for i in (0..32).rev() {
                let sum = result[i] as u16 + carry;
                result[i] = sum as u8;
                carry = sum >> 8;
            }
            arr = result;
        } else {
            arr[32 - 8..].copy_from_slice(&n.to_be_bytes());
        }
        Some(arr)
    }
}

// ─── Human-Readable Parser (v9.1.1 self-implemented, zero dependencies) ──────────────────────────────

/// Parse an EIP-712 v1 human-readable typed data string
/// e.g. `Mail(Person from,Person to,string contents)Person(string name,address wallet)`
/// + a companion message (whitespace-separated key/value pairs)
pub fn parse_typed_data_human_readable(types_str: &str) -> core::result::Result<Types, JsonError> {
    let mut p = HumanReadableParser {
        input: types_str,
        pos: 0,
    };
    p.skip_ws();
    let types = p.parse_types()?;
    p.skip_ws();
    if p.pos < p.input.len() {
        return Err(JsonError::TrailingData);
    }
    Ok(types)
}

struct HumanReadableParser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> HumanReadableParser<'a> {
    fn peek(&self) -> Option<char> {
        self.input[self.pos..].chars().next()
    }

    fn advance(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
    }

    /// Parse a TypeName(field_type field_name, ...) sequence
    fn parse_types(&mut self) -> core::result::Result<Types, JsonError> {
        let mut types = BTreeMap::new();
        while self.peek().is_some() {
            self.skip_ws();
            if self.peek().is_none() {
                break;
            }
            // TypeName
            let type_name = self.parse_identifier()?;
            if self.advance() != Some('(') {
                return Err(JsonError::UnexpectedChar('(', self.pos));
            }
            // fields
            let mut fields = Vec::new();
            self.skip_ws();
            if self.peek() == Some(')') {
                self.pos += 1;
            } else {
                loop {
                    self.skip_ws();
                    let field_type = self.parse_identifier()?;
                    self.skip_ws();
                    let field_name = self.parse_identifier()?;
                    fields.push((field_name, field_type));
                    self.skip_ws();
                    match self.peek() {
                        Some(',') => {
                            self.pos += 1;
                        }
                        Some(')') => {
                            self.pos += 1;
                            break;
                        }
                        Some(c) => return Err(JsonError::UnexpectedChar(c, self.pos)),
                        None => return Err(JsonError::UnexpectedEnd),
                    }
                }
            }
            types.insert(type_name, fields);
        }
        Ok(types)
    }

    fn parse_identifier(&mut self) -> core::result::Result<String, JsonError> {
        let start = self.pos;
        while let Some(c) = self.peek() {
            if c.is_alphanumeric() || c == '_' || c == '[' || c == ']' {
                self.pos += c.len_utf8();
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(JsonError::ExpectedKey);
        }
        Ok(self.input[start..self.pos].to_string())
    }
}

// ─── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn hex_decode(s: &str) -> Vec<u8> {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let mut i = 0;
        while i < bytes.len() {
            let hi = match bytes[i] {
                b'0'..=b'9' => bytes[i] - b'0',
                b'a'..=b'f' => bytes[i] - b'a' + 10,
                b'A'..=b'F' => bytes[i] - b'A' + 10,
                _ => panic!("invalid hex"),
            };
            let lo = match bytes[i + 1] {
                b'0'..=b'9' => bytes[i + 1] - b'0',
                b'a'..=b'f' => bytes[i + 1] - b'a' + 10,
                b'A'..=b'F' => bytes[i + 1] - b'A' + 10,
                _ => panic!("invalid hex"),
            };
            out.push((hi << 4) | lo);
            i += 2;
        }
        out
    }

    fn mail_types() -> Types {
        let mut types = BTreeMap::new();
        types.insert(
            "EIP712Domain".to_string(),
            alloc::vec![
                ("name".to_string(), "string".to_string()),
                ("version".to_string(), "string".to_string()),
                ("chainId".to_string(), "uint256".to_string()),
                ("verifyingContract".to_string(), "address".to_string()),
            ],
        );
        types.insert(
            "Person".to_string(),
            alloc::vec![
                ("name".to_string(), "string".to_string()),
                ("wallet".to_string(), "address".to_string()),
            ],
        );
        types.insert(
            "Mail".to_string(),
            alloc::vec![
                ("from".to_string(), "Person".to_string()),
                ("to".to_string(), "Person".to_string()),
                ("contents".to_string(), "string".to_string()),
            ],
        );
        types
    }

    /// EIP-712 spec official example: signing hash should be
    /// `d4fd0e7886e54c16a24e747f2af9dd8dd530b32793f9c9f9520bec70ac7c7bc0`
    #[test]
    fn eip712_spec_example() {
        let types = mail_types();

        let domain = Eip712Domain {
            name: Some("Ether Mail".to_string()),
            version: Some("1".to_string()),
            chain_id: Some({
                let mut b = [0u8; 32];
                b[31] = 1;
                b
            }),
            verifying_contract: Some({
                // EIP-712 official test vector: EtherMail verifying contract (all-CC address)

                [0xCCu8; 20]
            }),
            salt: None,
        };

        let alice_addr: [u8; 20] = hex_decode("CD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826")
            .try_into()
            .unwrap();
        let bob_addr: [u8; 20] = hex_decode("bBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB")
            .try_into()
            .unwrap();

        let alice = Eip712Value::Struct(
            "Person".to_string(),
            vec![
                Eip712Value::String(b"Cow".to_vec()),
                Eip712Value::Address(alice_addr),
            ],
        );

        let bob = Eip712Value::Struct(
            "Person".to_string(),
            vec![
                Eip712Value::String(b"Bob".to_vec()),
                Eip712Value::Address(bob_addr),
            ],
        );

        let mail = Eip712Value::Struct(
            "Mail".to_string(),
            vec![alice, bob, Eip712Value::String(b"Hello, Bob!".to_vec())],
        );

        let signing_hash_bytes = signing_hash(&domain, "Mail", &mail, &types).unwrap();
        let expected_hex = "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2";
        let expected = hex_decode(expected_hex);
        assert_eq!(
            &signing_hash_bytes[..],
            &expected[..],
            "EIP-712 spec example signing hash mismatch"
        );
    }

    /// Test typeHash alone
    #[test]
    fn type_hash_spec() {
        let types = mail_types();
        let h = type_hash("EIP712Domain", &types).unwrap();
        let expected =
            hex_decode("8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f");
        assert_eq!(&h[..], &expected[..], "domain typeHash mismatch");
    }

    /// Test the Mail typeHash alone
    #[test]
    fn mail_type_hash_spec() {
        let types = mail_types();
        let h = type_hash("Mail", &types).unwrap();
        let expected =
            hex_decode("a0cedeb2dc280ba39b857546d74f5549c3a1d7bdc2dd96bf881f76108e23dac2");
        assert_eq!(&h[..], &expected[..], "Mail typeHash mismatch");
    }

    /// Domain separator test
    #[test]
    fn domain_separator_spec() {
        let types = mail_types();
        let domain = Eip712Domain {
            name: Some("Ether Mail".to_string()),
            version: Some("1".to_string()),
            chain_id: Some({
                let mut b = [0u8; 32];
                b[31] = 1;
                b
            }),
            verifying_contract: Some({
                // EIP-712 official test vector: EtherMail verifying contract (all-CC address)

                [0xCCu8; 20]
            }),
            salt: None,
        };
        let sep = domain.separator_with_types(&types).unwrap();
        let expected =
            hex_decode("f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f");
        assert_eq!(&sep[..], &expected[..], "domainSeparator mismatch");
    }

    /// Full sign_eip712 + compare the signing hash
    /// Uses the full spec test vector (name=Ether Mail, alice 0xCD2a..., bob 0xbBbB...)
    /// Expected signing hash: 0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2
    ///
    /// **r/s are not compared**: shlosilo uses k256 0.14 (RFC6979 + low-s + y_parity flip),
    /// while the spec example uses ethereumjs util (RFC6979 + high-s, y_parity=0). The same sighash has two valid signatures.
    /// The spec v=28 corresponds to high-s; shlosilo defaults to low-s, so y_parity may = 1 (after the flip).
    /// **If shlosilo is high-s, then y_parity=0**; if low-s then low-s + y_parity=1.
    #[test]
    fn sign_eip712_full_pipeline() {
        // spec test private key = keccak256("cow")
        let private_key_bytes =
            hex_decode("c85ef7d16391b42513a3f97753017c4d7343c8406e034a8cbf16d6dc7c6e3c89");
        let mut private_key = [0u8; 32];
        private_key.copy_from_slice(&private_key_bytes);
        let private_key = SecretBytes::take(&mut private_key);

        let types = mail_types();
        let domain = Eip712Domain {
            name: Some("Ether Mail".to_string()),
            version: Some("1".to_string()),
            chain_id: Some({
                let mut b = [0u8; 32];
                b[31] = 1;
                b
            }),
            verifying_contract: Some({
                // EIP-712 official test vector: EtherMail verifying contract (all-CC address)

                [0xCCu8; 20]
            }),
            salt: None,
        };
        let alice_addr: [u8; 20] = hex_decode("CD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826")
            .try_into()
            .unwrap();
        let bob_addr: [u8; 20] = hex_decode("bBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB")
            .try_into()
            .unwrap();

        let alice = Eip712Value::Struct(
            "Person".to_string(),
            vec![
                Eip712Value::String(b"Cow".to_vec()),
                Eip712Value::Address(alice_addr),
            ],
        );
        let bob = Eip712Value::Struct(
            "Person".to_string(),
            vec![
                Eip712Value::String(b"Bob".to_vec()),
                Eip712Value::Address(bob_addr),
            ],
        );
        let mail = Eip712Value::Struct(
            "Mail".to_string(),
            vec![alice, bob, Eip712Value::String(b"Hello, Bob!".to_vec())],
        );

        let input = Eip712SignInput {
            domain,
            primary_type: "Mail".to_string(),
            message: mail,
            types,
            private_key: &private_key,
        };
        let signed = sign_eip712(&input).unwrap();

        // Verify signing hash matches spec (this is the security-critical value)
        let expected_hash = "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2";
        let expected_hash_bytes = hex_decode(expected_hash);
        assert_eq!(
            &signed.signing_hash[..],
            &expected_hash_bytes[..],
            "signing hash should match EIP-712 spec"
        );
        // y_parity 0 or 1 are both normal (depends on the RFC6979 k + low-s flip)
        assert!(signed.y_parity == 0 || signed.y_parity == 1);
        // r, s are 32 non-zero bytes
        assert_ne!(signed.r, [0u8; 32]);
        assert_ne!(signed.s, [0u8; 32]);
    }

    /// Determinism
    #[test]
    fn deterministic_signing() {
        let private_key_bytes =
            hex_decode("4646464646464646464646464646464646464646464646464646464646464646");
        let mut private_key = [0u8; 32];
        private_key.copy_from_slice(&private_key_bytes);
        let private_key = SecretBytes::take(&mut private_key);

        let types = mail_types();
        let domain = Eip712Domain {
            name: Some("Test".to_string()),
            version: Some("1".to_string()),
            chain_id: Some([0u8; 32]),
            // A3c-F16: mail_types() declares verifyingContract, so the value must be present. This
            // used to be None and the separator silently hashed a zero address instead.
            verifying_contract: Some([0u8; 20]),
            salt: None,
        };
        let msg = Eip712Value::Struct(
            "Mail".to_string(),
            vec![
                Eip712Value::Struct(
                    "Person".to_string(),
                    vec![
                        Eip712Value::String(b"Alice".to_vec()),
                        Eip712Value::Address([1u8; 20]),
                    ],
                ),
                Eip712Value::Struct(
                    "Person".to_string(),
                    vec![
                        Eip712Value::String(b"Bob".to_vec()),
                        Eip712Value::Address([2u8; 20]),
                    ],
                ),
                Eip712Value::String(b"hi".to_vec()),
            ],
        );

        let input = Eip712SignInput {
            domain,
            primary_type: "Mail".to_string(),
            message: msg,
            types,
            private_key: &private_key,
        };
        let s1 = sign_eip712(&input).unwrap();
        let s2 = sign_eip712(&input).unwrap();
        assert_eq!(s1.r, s2.r);
        assert_eq!(s1.s, s2.s);
        assert_eq!(s1.y_parity, s2.y_parity);
    }

    /// Different domain → different hash
    #[test]
    fn different_domain_different_hash() {
        let types = mail_types();
        let d1 = Eip712Domain {
            name: Some("App1".to_string()),
            version: Some("1".to_string()),
            chain_id: Some([0u8; 32]),
            // A3c-F16: declared by mail_types(), so it has to carry a value.
            verifying_contract: Some([0u8; 20]),
            salt: None,
        };
        let mut d2 = d1.clone();
        d2.name = Some("App2".to_string());
        let msg = Eip712Value::Struct(
            "Mail".to_string(),
            vec![
                Eip712Value::Struct(
                    "Person".to_string(),
                    vec![
                        Eip712Value::String(b"x".to_vec()),
                        Eip712Value::Address([1u8; 20]),
                    ],
                ),
                Eip712Value::Struct(
                    "Person".to_string(),
                    vec![
                        Eip712Value::String(b"y".to_vec()),
                        Eip712Value::Address([2u8; 20]),
                    ],
                ),
                Eip712Value::String(b"z".to_vec()),
            ],
        );
        let h1 = signing_hash(&d1, "Mail", &msg, &types).unwrap();
        let h2 = signing_hash(&d2, "Mail", &msg, &types).unwrap();
        assert_ne!(h1, h2);
    }

    /// Array support
    #[test]
    fn array_field() {
        // Types: Person has address[] wallets
        let mut types = BTreeMap::new();
        types.insert(
            "Person".to_string(),
            alloc::vec![
                ("name".to_string(), "string".to_string()),
                ("wallets".to_string(), "address[]".to_string()),
            ],
        );
        let person = Eip712Value::Struct(
            "Person".to_string(),
            vec![
                Eip712Value::String(b"Alice".to_vec()),
                Eip712Value::Array(vec![
                    Eip712Value::Address([1u8; 20]),
                    Eip712Value::Address([2u8; 20]),
                ]),
            ],
        );
        let hash = hash_struct("Person", &person, &types).unwrap();
        // Do not verify concrete values, just confirm no panic
        assert_eq!(hash.len(), 32);
    }

    // ─── v9.1.1 JSON Parser + Human-Readable Parser + TypedData API ───

    /// JSON parser basic tests: object / string / number / bool / null / array
    #[test]
    fn json_parser_basic() {
        let v = parse_json(r#"{"name": "Alice", "age": 30, "active": true, "tags": ["a", "b"]}"#)
            .unwrap();
        match v {
            JsonValue::Object(obj) => {
                assert_eq!(obj.len(), 4);
                match obj.get("name").unwrap() {
                    JsonValue::String_(s) => assert_eq!(s, "Alice"),
                    _ => panic!("expected string"),
                }
                match obj.get("age").unwrap() {
                    JsonValue::Num(n) => assert_eq!(*n, 30),
                    _ => panic!("expected number"),
                }
            }
            _ => panic!("expected object"),
        }
    }

    /// JSON parser error handling
    #[test]
    fn json_parser_errors() {
        assert!(parse_json("").is_err());
        assert!(parse_json("{").is_err());
        assert!(parse_json("{\"a\": }").is_err());
        assert!(parse_json("{\"a\" \"b\"}").is_err());
        assert!(parse_json("[1, 2,").is_err());
        assert!(parse_json("{\"a\": 1} extra").is_err());
    }

    #[test]
    fn json_parser_empty_bool_is_unexpected_end() {
        let mut parser = Parser {
            input: "",
            pos: 0,
            depth: 0,
            nodes: 0,
        };
        assert!(matches!(parser.parse_bool(), Err(JsonError::UnexpectedEnd)));
    }

    /// parse_typed_data_v4 + signing_hash end-to-end (full JSON of EIP-712 Example.js)
    #[test]
    fn parse_typed_data_v4_full() {
        let json = r#"{
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "Person": [
                    {"name": "name", "type": "string"},
                    {"name": "wallet", "type": "address"}
                ],
                "Mail": [
                    {"name": "from", "type": "Person"},
                    {"name": "to", "type": "Person"},
                    {"name": "contents", "type": "string"}
                ]
            },
            "primaryType": "Mail",
            "domain": {
                "name": "Ether Mail",
                "version": "1",
                "chainId": 1,
                "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
            },
            "message": {
                "from": {
                    "name": "Cow",
                    "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"
                },
                "to": {
                    "name": "Bob",
                    "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"
                },
                "contents": "Hello, Bob!"
            }
        }"#;

        let td = parse_typed_data_v4(json).unwrap();
        assert_eq!(td.primary_type, "Mail");
        assert_eq!(td.domain.name.as_deref(), Some("Ether Mail"));
        assert_eq!(td.domain.chain_id.unwrap()[31], 1);

        // Verify the signing hash matches the v9.1 spec
        let expected_hash = "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2";
        let h = td.signing_hash().unwrap();
        let expected = hex_decode(expected_hash);
        assert_eq!(
            &h[..],
            &expected[..],
            "JSON v4 parse → signing_hash mismatch"
        );
    }

    /// parse_typed_data_v4 with uint256 as a string (big number, avoiding precision loss)
    #[test]
    fn parse_typed_data_v4_uint256_string() {
        // Simplified uint256 string test
        let json = r#"{
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"}
                ],
                "Permit": [
                    {"name": "value", "type": "uint256"}
                ]
            },
            "primaryType": "Permit",
            "domain": {"name": "Dai", "version": "1"},
            "message": {
                "value": "115792089237316195423570985008687907853269984665640564039457584007913129639935"
            }
        }"#;
        let r = parse_typed_data_v4(json);
        match r {
            Ok(td) => {
                match &td.message {
                    Eip712Value::Struct(_, fields) => match &fields[0] {
                        Eip712Value::Uint256(bytes) => {
                            // 2^256 - 1
                            assert!(bytes.iter().all(|b| *b == 0xff));
                        }
                        _ => panic!("expected uint256, got {:?}", fields[0]),
                    },
                    _ => panic!("expected struct"),
                }
            }
            Err(e) => panic!("parse error: {:?}", e),
        }
    }

    /// Human-readable parser: Mail(Person from,Person to,string contents)Person(string name,address wallet)
    #[test]
    fn human_readable_parser_basic() {
        let types_str =
            "Mail(Person from,Person to,string contents)Person(string name,address wallet)";
        let types = parse_typed_data_human_readable(types_str).unwrap();
        assert!(types.contains_key("Mail"));
        assert!(types.contains_key("Person"));
        let mail_fields = types.get("Mail").unwrap();
        assert_eq!(mail_fields.len(), 3);
        assert_eq!(mail_fields[0].1, "Person");
        assert_eq!(mail_fields[0].0, "from");
    }

    /// TypedData.signing_hash + sign top-level API
    #[test]
    fn typed_data_top_level_api() {
        let private_key_bytes =
            hex_decode("c85ef7d16391b42513a3f97753017c4d7343c8406e034a8cbf16d6dc7c6e3c89");
        let mut private_key = [0u8; 32];
        private_key.copy_from_slice(&private_key_bytes);
        let private_key = SecretBytes::take(&mut private_key);

        let json = r#"{
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"},
                    {"name": "chainId", "type": "uint256"},
                    {"name": "verifyingContract", "type": "address"}
                ],
                "Person": [
                    {"name": "name", "type": "string"},
                    {"name": "wallet", "type": "address"}
                ],
                "Mail": [
                    {"name": "from", "type": "Person"},
                    {"name": "to", "type": "Person"},
                    {"name": "contents", "type": "string"}
                ]
            },
            "primaryType": "Mail",
            "domain": {
                "name": "Ether Mail",
                "version": "1",
                "chainId": 1,
                "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"
            },
            "message": {
                "from": {"name": "Cow", "wallet": "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"},
                "to": {"name": "Bob", "wallet": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"},
                "contents": "Hello, Bob!"
            }
        }"#;

        let td = parse_typed_data_v4(json).unwrap();
        let signed = td.sign(&private_key).unwrap();

        // spec verification: the signing hash matches
        let expected_hash = "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2";
        assert_eq!(
            &signed.signing_hash[..],
            &hex_decode(expected_hash)[..],
            "TypedData.sign() signing_hash mismatch"
        );
        assert!(signed.y_parity == 0 || signed.y_parity == 1);
    }

    /// TypedData.summary for L3 display
    #[test]
    fn typed_data_summary() {
        let json = r#"{
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"}
                ],
                "Person": [
                    {"name": "name", "type": "string"},
                    {"name": "wallet", "type": "address"}
                ],
                "Mail": [
                    {"name": "from", "type": "Person"},
                    {"name": "to", "type": "Person"},
                    {"name": "contents", "type": "string"}
                ]
            },
            "primaryType": "Mail",
            "domain": {
                "name": "Test",
                "version": "1"
            },
            "message": {
                "from": {"name": "Alice", "wallet": "0x000000000000000000000000000000000000c0c0"},
                "to": {"name": "Bob", "wallet": "0x000000000000000000000000000000000000b0b0"},
                "contents": "Hi!"
            }
        }"#;
        let td = parse_typed_data_v4(json).unwrap();
        let summary = td.summary();
        // Verify the summary contains domain + message info
        assert!(summary.contains("EIP712Domain"));
        assert!(summary.contains("Alice"));
        assert!(summary.contains("Bob"));
        assert!(summary.contains("Hi!"));
    }

    /// Array field parsing
    #[test]
    fn parse_typed_data_v4_array() {
        let json = r#"{
            "types": {
                "EIP712Domain": [
                    {"name": "name", "type": "string"},
                    {"name": "version", "type": "string"}
                ],
                "Multi": [
                    {"name": "values", "type": "uint256[]"}
                ]
            },
            "primaryType": "Multi",
            "domain": {"name": "Test", "version": "1"},
            "message": {
                "values": ["1", "2", "3"]
            }
        }"#;
        let td = parse_typed_data_v4(json).unwrap();
        match &td.message {
            Eip712Value::Struct(_, fields) => match &fields[0] {
                Eip712Value::Array(arr) => {
                    assert_eq!(arr.len(), 3);
                    match &arr[0] {
                        Eip712Value::Uint256(b) => assert_eq!(b[31], 1),
                        _ => panic!("expected uint256"),
                    }
                }
                _ => panic!("expected array"),
            },
            _ => panic!("expected struct"),
        }
    }
}

/// A3c bucket D pins (2026-11-20): the typed-data face is not wired to any product path today
/// (`sign_eth` rejects TypedData / PersonalMessage), so these are the standing guards that must be
/// green before typed-data signing is ever enabled.
#[cfg(test)]
mod a3c_pins {
    use super::*;

    fn hash_of(field_type: &str, value_literal: &str) -> core::result::Result<[u8; 32], JsonError> {
        let json = alloc::format!(
            r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}}],"M":[{{"name":"v","type":"{field_type}"}}]}},"primaryType":"M","domain":{{"name":"t"}},"message":{{"v":{value_literal}}}}}"#
        );
        parse_typed_data_v4(&json)?
            .signing_hash()
            .map_err(|_| JsonError::ExpectedKey)
    }

    /// A3c-F2: a bytesN wider than 32 bytes must be rejected as a type, not sliced.
    #[test]
    fn bytes_n_over_32_is_rejected_instead_of_panicking() {
        // 33 payload bytes declared as bytes33 - the old code did padded[..33] on a [u8; 32]
        let bad = hash_of(
            "bytes33",
            r#""0x010101010101010101010101010101010101010101010101010101010101010101""#,
        );
        assert!(bad.is_err(), "bytes33 must not be an accepted atom");
        // control: bytes32 with 32 bytes hashes
        assert!(hash_of(
            "bytes32",
            r#""0x0101010101010101010101010101010101010101010101010101010101010101""#
        )
        .is_ok());
        // and bytes1 with one byte
        assert!(hash_of("bytes1", r#""0x01""#).is_ok());
    }

    /// A3c-F14: duplicate object keys are an error, not a silent overwrite.
    #[test]
    fn duplicate_json_key_is_rejected() {
        match parse_json(r#"{"a":1,"a":2}"#) {
            Err(JsonError::DuplicateKey) => {}
            other => panic!("expected DuplicateKey, got {other:?}"),
        }
        // control: distinct keys parse
        assert!(parse_json(r#"{"a":1,"b":2}"#).is_ok());
    }

    /// A3c-F15: depth, node and input budgets.
    #[test]
    fn json_resource_budgets_are_enforced() {
        let deep: alloc::string::String = {
            let mut s = alloc::string::String::new();
            for _ in 0..(JSON_MAX_DEPTH as usize + 4) {
                s.push('[');
            }
            for _ in 0..(JSON_MAX_DEPTH as usize + 4) {
                s.push(']');
            }
            s
        };
        match parse_json(&deep) {
            Err(JsonError::TooDeep) => {}
            other => panic!("expected TooDeep, got {other:?}"),
        }

        // within the depth budget still parses (control)
        let shallow = "[[[[]]]]";
        assert!(parse_json(shallow).is_ok());

        // node budget: a flat array longer than JSON_MAX_NODES elements
        let mut wide = alloc::string::String::from("[");
        for i in 0..(JSON_MAX_NODES as usize + 8) {
            if i > 0 {
                wide.push(',');
            }
            wide.push('0');
        }
        wide.push(']');
        match parse_json(&wide) {
            Err(JsonError::TooManyNodes) => {}
            other => panic!("expected TooManyNodes, got {other:?}"),
        }

        // input budget
        let mut huge = alloc::string::String::from("\"");
        for _ in 0..(JSON_MAX_LEN + 16) {
            huge.push('a');
        }
        huge.push('"');
        match parse_json(&huge) {
            Err(JsonError::InputTooLarge) => {}
            other => panic!("expected InputTooLarge, got {other:?}"),
        }
    }

    /// A3c-F17: a negative JSON integer is sign-extended, and an unsigned type refuses it.
    #[test]
    fn negative_integers_are_sign_extended_and_unsigned_refuses_them() {
        let as_number = hash_of("int256", "-1").unwrap();
        let sign_extended =
            hash_of("int256", &alloc::format!("\"0x{}\"", "ff".repeat(32))).unwrap();
        let zero_extended = hash_of(
            "int256",
            &alloc::format!("\"0x{}{}\"", "00".repeat(24), "ff".repeat(8)),
        )
        .unwrap();
        assert_eq!(
            as_number, sign_extended,
            "int256(-1) must be 32 bytes of 0xff"
        );
        assert_ne!(
            as_number, zero_extended,
            "zero extension is the old, wrong encoding"
        );

        // uint256 must refuse a negative number outright
        assert!(hash_of("uint256", "-1").is_err());

        // declared widths are enforced
        assert!(hash_of("uint8", "200").is_ok());
        assert!(hash_of("uint8", "300").is_err());
        assert!(hash_of("int8", "100").is_ok());
        assert!(hash_of("int8", "200").is_err());
    }

    /// A3c-F18: a decimal string that does not fit 256 bits is refused instead of wrapping.
    #[test]
    fn decimal_overflow_is_rejected() {
        // 2^256 - 1 fits
        assert!(hash_of(
            "uint256",
            r#""115792089237316195423570985008687907853269984665640564039457584007913129639935""#
        )
        .is_ok());
        // 2^256 + 6 used to hash exactly like 6
        let over =
            r#""115792089237316195423570985008687907853269984665640564039457584007913129639942""#;
        assert!(hash_of("uint256", over).is_err());
        assert!(hash_of("uint256", r#""6""#).is_ok());
    }

    /// A3c-N1: a negative DECIMAL int256 string works (it used to panic on an overflow-checked build).
    #[test]
    fn negative_decimal_int256_matches_the_number_form() {
        let from_string = hash_of("int256", "\"-1\"").unwrap();
        let from_number = hash_of("int256", "-1").unwrap();
        assert_eq!(
            from_string, from_number,
            "both spellings of -1 must produce the same typed-data hash"
        );
        // -2 as well, so the borrow-free two's complement is exercised past the n=1 case
        let a = hash_of("int256", "\"-2\"").unwrap();
        let b = hash_of("int256", "-2").unwrap();
        assert_eq!(a, b);
    }

    /// A3c-F16: a domain field that the types declare but the domain does not fill in is an error.
    #[test]
    fn declared_domain_field_without_a_value_is_rejected() {
        let mut types = Types::new();
        types.insert(
            "EIP712Domain".to_string(),
            alloc::vec![
                ("name".to_string(), "string".to_string()),
                ("salt".to_string(), "bytes32".to_string()),
            ],
        );
        let domain = Eip712Domain {
            name: Some("t".to_string()),
            version: None,
            chain_id: None,
            verifying_contract: None,
            salt: None, // declared above, but no value
        };
        assert!(
            domain.separator_with_types(&types).is_err(),
            "a declared field with no value must not be hashed as zero"
        );
        // control: filling the value makes it hash
        let mut ok = domain;
        ok.salt = Some([0u8; 32]);
        assert!(ok.separator_with_types(&types).is_ok());
    }
}
