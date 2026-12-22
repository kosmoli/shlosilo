//! ETH calldata ABI decoding (hardcoded selectors, not a generic ABI JSON)
//!
//! Phase 5 v9.17
//!
//! ERC-20：`transfer` / `approve` / `increaseAllowance` / `transferFrom`
//! ERC-721/1155: `setApprovalForAll` fully decoded; `safeTransferFrom*` recognized by selector only.

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;

// Consumers live behind alloc-fallback / cfg(test).
#[cfg(any(feature = "alloc-fallback", test))]
#[allow(unused_imports)]
use alloc::string::String;

use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};

/// Decoded calldata (for the confirmation screen, not a signing input)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodedCalldata {
    Empty,
    Transfer {
        to: [u8; 20],
        amount: [u8; 32],
    },
    Approve {
        spender: [u8; 20],
        amount: [u8; 32],
    },
    IncreaseAllowance {
        spender: [u8; 20],
        added: [u8; 32],
    },
    TransferFrom {
        from: [u8; 20],
        to: [u8; 20],
        amount: [u8; 32],
    },
    SetApprovalForAll {
        operator: [u8; 20],
        approved: bool,
    },
    /// 721/1155 etc.: recognize the selector, do not split dynamic args
    KnownSelector {
        name: &'static str,
        selector: [u8; 4],
    },
    Unknown {
        selector: [u8; 4],
    },
    /// A3c-F12 (external audit 2026-11-19, verified 2026-11-20): a known selector whose calldata does
    /// NOT have that shape's canonical length. The extra (or missing) bytes are still signed, so this
    /// call is not the plain shape it looks like — name it, but say the shape did not match instead of
    /// decoding two words and pretending the rest does not exist.
    ShapeMismatch {
        selector: [u8; 4],
        name: &'static str,
    },
}

const SEL_TRANSFER: [u8; 4] = [0xa9, 0x05, 0x9c, 0xbb];
const SEL_APPROVE: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];
const SEL_INCREASE: [u8; 4] = [0x39, 0x50, 0x93, 0x51];
const SEL_TRANSFER_FROM: [u8; 4] = [0x23, 0xb8, 0x72, 0xdd];
const SEL_SET_APPROVAL: [u8; 4] = [0xa2, 0x2c, 0xb4, 0x65];
const SEL_SAFE721: [u8; 4] = [0x42, 0x84, 0x2e, 0x0e];
const SEL_SAFE721_DATA: [u8; 4] = [0xb8, 0x8d, 0x4f, 0xde];
const SEL_SAFE1155: [u8; 4] = [0xf2, 0x42, 0x43, 0x2a];

fn err() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
}

fn word(input: &[u8], i: usize) -> Result<&[u8; 32]> {
    let start = 4 + i * 32;
    let end = start + 32;
    if input.len() < end {
        return Err(err());
    }
    input[start..end].try_into().map_err(|_| err())
}

fn address_word(w: &[u8; 32]) -> Result<[u8; 20]> {
    if w[..12].iter().any(|&b| b != 0) {
        return Err(err());
    }
    let mut a = [0u8; 20];
    a.copy_from_slice(&w[12..]);
    Ok(a)
}

fn bool_word(w: &[u8; 32]) -> Result<bool> {
    if w[..31].iter().any(|&b| b != 0) {
        return Err(err());
    }
    match w[31] {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(err()),
    }
}

fn amount_word(w: &[u8; 32]) -> [u8; 32] {
    *w
}

pub fn decode_calldata(input: &[u8]) -> Result<DecodedCalldata> {
    if input.is_empty() {
        return Ok(DecodedCalldata::Empty);
    }
    if input.len() < 4 {
        return Err(err());
    }
    let mut sel = [0u8; 4];
    sel.copy_from_slice(&input[..4]);
    // A3c-F12 (2026-11-20): every fixed shape below has an EXACT canonical length. Anything longer
    // carries bytes that get signed but were not decoded; anything shorter cannot be that call at all.
    // Both cases must be surfaced instead of decoding the shape we happened to find first.
    let exact = |want: usize, name: &'static str| -> Option<DecodedCalldata> {
        if input.len() == want {
            None
        } else {
            Some(DecodedCalldata::ShapeMismatch {
                selector: sel,
                name,
            })
        }
    };
    match sel {
        SEL_TRANSFER => {
            if let Some(d) = exact(4 + 64, "erc20 transfer") {
                return Ok(d);
            }
            let to = address_word(word(input, 0)?)?;
            let amount = amount_word(word(input, 1)?);
            Ok(DecodedCalldata::Transfer { to, amount })
        }
        SEL_APPROVE => {
            if let Some(d) = exact(4 + 64, "erc20 approve") {
                return Ok(d);
            }
            let spender = address_word(word(input, 0)?)?;
            let amount = amount_word(word(input, 1)?);
            Ok(DecodedCalldata::Approve { spender, amount })
        }
        SEL_INCREASE => {
            if let Some(d) = exact(4 + 64, "erc20 increase allowance") {
                return Ok(d);
            }
            let spender = address_word(word(input, 0)?)?;
            let added = amount_word(word(input, 1)?);
            Ok(DecodedCalldata::IncreaseAllowance { spender, added })
        }
        SEL_TRANSFER_FROM => {
            if let Some(d) = exact(4 + 96, "erc20 transfer from") {
                return Ok(d);
            }
            let from = address_word(word(input, 0)?)?;
            let to = address_word(word(input, 1)?)?;
            let amount = amount_word(word(input, 2)?);
            Ok(DecodedCalldata::TransferFrom { from, to, amount })
        }
        SEL_SET_APPROVAL => {
            if let Some(d) = exact(4 + 64, "set approval for all") {
                return Ok(d);
            }
            let operator = address_word(word(input, 0)?)?;
            let approved = bool_word(word(input, 1)?)?;
            Ok(DecodedCalldata::SetApprovalForAll { operator, approved })
        }
        SEL_SAFE721 | SEL_SAFE721_DATA | SEL_SAFE1155 => Ok(DecodedCalldata::KnownSelector {
            name: "safeTransferFrom",
            selector: sel,
        }),
        _ => Ok(DecodedCalldata::Unknown { selector: sel }),
    }
}

/// Maximum blind calldata size that can be rendered and directly signed in phase 1.
pub const CALLDATA_REVIEW_MAX_BYTES: usize = 512;
/// Maximum calldata bytes rendered on one `HEX ` review line.
pub const CALLDATA_REVIEW_HEX_BYTES_PER_LINE: usize = 50;

/// Shared classification used by both review rendering and the direct-sign cap gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CalldataReviewPlan {
    /// No calldata: no extra confirmation or raw-byte review is needed.
    Empty,
    /// A fully decoded fixed-shape call.
    Decoded(DecodedCalldata),
    /// A recognized or unknown call whose complete argument bytes were not decoded.
    Blind(DecodedCalldata),
    /// The calldata could not be decoded (for example, fewer than four bytes).
    DecodeError,
}

impl CalldataReviewPlan {
    /// Whether this plan needs the independent blind-calldata confirmation flag.
    pub const fn requires_confirmation(&self) -> bool {
        matches!(self, Self::Blind(_) | Self::DecodeError)
    }

    /// The decoded presentation facts, when decoding produced a named shape.
    pub fn decoded(&self) -> Option<&DecodedCalldata> {
        match self {
            Self::Decoded(decoded) | Self::Blind(decoded) => Some(decoded),
            Self::Empty | Self::DecodeError => None,
        }
    }
}

fn check_blind_cap(len: usize) -> Result<()> {
    if len > CALLDATA_REVIEW_MAX_BYTES {
        Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))
    } else {
        Ok(())
    }
}

/// Classify calldata once for review and direct signing.
///
/// Empty and fully decoded calls keep their existing behavior. Known selectors with
/// undecoded arguments, unknown selectors, shape mismatches, and decode errors are
/// blind/unfinished and are refused above [`CALLDATA_REVIEW_MAX_BYTES`].
pub fn review_plan(input: &[u8]) -> Result<CalldataReviewPlan> {
    if input.is_empty() {
        return Ok(CalldataReviewPlan::Empty);
    }
    match decode_calldata(input) {
        Ok(decoded) => match decoded {
            DecodedCalldata::KnownSelector { .. }
            | DecodedCalldata::Unknown { .. }
            | DecodedCalldata::ShapeMismatch { .. } => {
                check_blind_cap(input.len())?;
                Ok(CalldataReviewPlan::Blind(decoded))
            }
            decoded => Ok(CalldataReviewPlan::Decoded(decoded)),
        },
        Err(_) => {
            check_blind_cap(input.len())?;
            Ok(CalldataReviewPlan::DecodeError)
        }
    }
}

/// Validate the shared blind-calldata cap without rendering or allocating.
pub fn validate_calldata_review(input: &[u8]) -> Result<()> {
    review_plan(input).map(|_| ())
}

/// Commit to calldata as `Keccak256(uint256(len) || calldata)` without allocating.
pub fn calldata_commitment(input: &[u8]) -> [u8; 32] {
    let mut length = [0u8; 32];
    length[24..].copy_from_slice(&(input.len() as u64).to_be_bytes());
    let mut sink = crate::encoding::keccak256::KeccakSink::new();
    sink.absorb(&length);
    sink.absorb(input);
    sink.finalize()
}

/// Format a 32-byte big-endian amount per token decimals (keystone `parse_amount` behavior)
#[cfg(any(feature = "alloc-fallback", test))]
pub fn format_token_amount(amount: &[u8; 32], decimals: u32) -> Result<String> {
    if decimals > 77 {
        return Err(err());
    }
    let mut digits = [0u8; 78];
    for &b in amount {
        let mut carry = b as u16;
        for i in (0..78).rev() {
            let v = digits[i] as u16 * 256 + carry;
            digits[i] = (v % 10) as u8;
            carry = v / 10;
        }
    }
    let dec = decimals as usize;
    let int_end = 78 - dec;
    let mut int_start = 0;
    while int_start + 1 < int_end && digits[int_start] == 0 {
        int_start += 1;
    }
    let mut s = String::new();
    for &d in &digits[int_start..int_end] {
        s.push(char::from(b'0' + d));
    }
    if dec == 0 {
        return Ok(s);
    }
    let frac = &digits[int_end..];
    if frac.iter().all(|&d| d == 0) {
        return Ok(s);
    }
    s.push('.');
    let mut frac_end = frac.len();
    while frac_end > 0 && frac[frac_end - 1] == 0 {
        frac_end -= 1;
    }
    for &d in &frac[..frac_end] {
        s.push(char::from(b'0' + d));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::keccak256;
    use alloc::vec;
    use alloc::vec::Vec;

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn selector(sig: &str) -> [u8; 4] {
        let h = keccak256::hash(sig.as_bytes()).unwrap();
        let mut s = [0u8; 4];
        s.copy_from_slice(&h[..4]);
        s
    }

    #[test]
    fn blind_review_plan_classifies_unfinished_calldata() {
        assert_eq!(review_plan(&[]).unwrap(), CalldataReviewPlan::Empty);
        assert!(matches!(
            review_plan(&hex_decode("42842e0e")).unwrap(),
            CalldataReviewPlan::Blind(DecodedCalldata::KnownSelector { .. })
        ));
        assert!(matches!(
            review_plan(&hex_decode("deadbeef00")).unwrap(),
            CalldataReviewPlan::Blind(DecodedCalldata::Unknown { .. })
        ));
        assert!(matches!(
            review_plan(&hex_decode("a9059cbb00")).unwrap(),
            CalldataReviewPlan::Blind(DecodedCalldata::ShapeMismatch { .. })
        ));
        assert_eq!(
            review_plan(&hex_decode("deadbe")).unwrap(),
            CalldataReviewPlan::DecodeError
        );
    }

    #[test]
    fn blind_review_plan_caps_only_unfinished_calldata() {
        let accepted = vec![0u8; CALLDATA_REVIEW_MAX_BYTES];
        assert!(review_plan(&accepted).is_ok());
        let mut refused = accepted;
        refused.push(0);
        assert_eq!(
            review_plan(&refused).unwrap_err().kind,
            crate::error::ShlosiloErrorKind::BufferTooSmall
        );
    }

    #[test]
    fn calldata_commitment_uses_uint256_length_prefix() {
        assert_eq!(
            crate::encoding::hex::encode(&calldata_commitment(&hex_decode("deadbeef00"))),
            "ee8733d8516271d7bf174ba28d71ac84174472979cb7731a1e900d76397af602"
        );
        assert_eq!(
            crate::encoding::hex::encode(&calldata_commitment(&hex_decode("deadbeef01"))),
            "728d0750970dfdb9399186631e80a231cde824d82b1eee163bd8e945808bd605"
        );
    }

    #[test]
    fn selectors_match_canonical() {
        assert_eq!(
            selector("transfer(address,uint256)"),
            hex_decode("a9059cbb")[..]
        );
        assert_eq!(
            selector("approve(address,uint256)"),
            hex_decode("095ea7b3")[..]
        );
        assert_eq!(
            selector("increaseAllowance(address,uint256)"),
            hex_decode("39509351")[..]
        );
        assert_eq!(
            selector("transferFrom(address,address,uint256)"),
            hex_decode("23b872dd")[..]
        );
        assert_eq!(
            selector("setApprovalForAll(address,bool)"),
            hex_decode("a22cb465")[..]
        );
        assert_eq!(
            selector("safeTransferFrom(address,address,uint256)"),
            hex_decode("42842e0e")[..]
        );
        assert_eq!(
            selector("safeTransferFrom(address,address,uint256,bytes)"),
            hex_decode("b88d4fde")[..]
        );
        assert_eq!(
            selector("safeTransferFrom(address,address,uint256,uint256,bytes)"),
            hex_decode("f242432a")[..]
        );
    }

    #[test]
    fn keystone_parse_erc20_transfer() {
        let input = hex_decode(
            "a9059cbb0000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de7340000000000000000000000000000000000000000000000000000000000000064",
        );
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::Transfer { to, amount } => {
                assert_eq!(
                    crate::encoding::hex::encode(&to),
                    "5df9b87991262f6ba471f09758cde1c0fc1de734"
                );
                assert_eq!(
                    format_token_amount(&amount, 18).unwrap(),
                    "0.0000000000000001"
                );
            }
            other => panic!("expected Transfer, got {other:?}"),
        }
    }

    /// A3c-F12 (external audit 2026-11-19, verified 2026-11-20): a fixed-shape call must match the
    /// canonical length exactly. A `transfer` selector followed by the two words AND more bytes is a
    /// different (possibly hostile) call — those extra bytes are still signed, so classifying it as a
    /// plain `Transfer` overstates what was decoded.
    #[test]
    fn fixed_shape_with_trailing_bytes_is_not_a_plain_transfer() {
        let canonical = hex_decode(
            "a9059cbb0000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de7340000000000000000000000000000000000000000000000000000000000000064",
        );
        assert!(matches!(
            decode_calldata(&canonical).unwrap(),
            DecodedCalldata::Transfer { .. }
        ));

        let mut overlong = canonical.clone();
        overlong.extend_from_slice(&hex_decode("deadbeef"));
        match decode_calldata(&overlong).unwrap() {
            DecodedCalldata::ShapeMismatch { name, .. } => assert_eq!(name, "erc20 transfer"),
            other => panic!("trailing bytes must not decode as a plain call, got {other:?}"),
        }

        // every fixed shape that has an exact canonical length
        let approve = hex_decode(
            "095ea7b30000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de7340000000000000000000000000000000000000000000000000000000000000064",
        );
        assert!(matches!(
            decode_calldata(&approve).unwrap(),
            DecodedCalldata::Approve { .. }
        ));
        let mut short = approve.clone();
        short.truncate(short.len() - 1); // 67 bytes: between canonical and garbage
        assert!(
            !matches!(
                decode_calldata(&short).unwrap(),
                DecodedCalldata::Approve { .. }
            ),
            "a truncated word boundary must not decode as approve"
        );
    }

    #[test]
    fn keystone_parse_erc20_transfer_ten_tokens() {
        let input = hex_decode(
            "a9059cbb0000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de7340000000000000000000000000000000000000000000000008ac7230489e80000",
        );
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::Transfer { amount, .. } => {
                assert_eq!(format_token_amount(&amount, 18).unwrap(), "10");
            }
            other => panic!("expected Transfer, got {other:?}"),
        }
    }

    #[test]
    fn keystone_parse_erc20_transfer_zero() {
        let input = hex_decode(
            "a9059cbb0000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de7340000000000000000000000000000000000000000000000000000000000000000",
        );
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::Transfer { amount, .. } => {
                assert_eq!(format_token_amount(&amount, 18).unwrap(), "0");
            }
            other => panic!("expected Transfer, got {other:?}"),
        }
    }

    #[test]
    fn keystone_parse_erc20_transfer_max_uint() {
        let input = hex_decode(
            "a9059cbb0000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de734ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        );
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::Transfer { amount, .. } => {
                assert_eq!(
                    format_token_amount(&amount, 18).unwrap(),
                    "115792089237316195423570985008687907853269984665640564039457.584007913129639935"
                );
            }
            other => panic!("expected Transfer, got {other:?}"),
        }
    }

    #[test]
    fn keystone_parse_erc20_approve() {
        let input = hex_decode(
            "095ea7b30000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de73400000000000000000000000000000000000000000000000000000000006acfc0",
        );
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::Approve { spender, amount } => {
                assert_eq!(
                    crate::encoding::hex::encode(&spender),
                    "5df9b87991262f6ba471f09758cde1c0fc1de734"
                );
                assert_eq!(format_token_amount(&amount, 18).unwrap(), "0.000000000007");
            }
            other => panic!("expected Approve, got {other:?}"),
        }
    }

    #[test]
    fn decode_transfer_from() {
        let input = hex_decode(
            "23b872dd000000000000000000000000111111111111111111111111111111111111111100000000000000000000000022222222222222222222222222222222222222220000000000000000000000000000000000000000000000000000000000000001",
        );
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::TransferFrom { from, to, amount } => {
                assert_eq!(
                    crate::encoding::hex::encode(&from),
                    "1111111111111111111111111111111111111111"
                );
                assert_eq!(
                    crate::encoding::hex::encode(&to),
                    "2222222222222222222222222222222222222222"
                );
                assert_eq!(format_token_amount(&amount, 0).unwrap(), "1");
            }
            other => panic!("expected TransferFrom, got {other:?}"),
        }
    }

    #[test]
    fn decode_increase_allowance() {
        let input = hex_decode(
            "395093510000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de7340000000000000000000000000000000000000000000000000de0b6b3a7640000",
        );
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::IncreaseAllowance { spender, added } => {
                assert_eq!(
                    crate::encoding::hex::encode(&spender),
                    "5df9b87991262f6ba471f09758cde1c0fc1de734"
                );
                assert_eq!(format_token_amount(&added, 18).unwrap(), "1");
            }
            other => panic!("expected IncreaseAllowance, got {other:?}"),
        }
    }

    #[test]
    fn decode_set_approval_for_all() {
        let input = hex_decode(
            "a22cb4650000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de7340000000000000000000000000000000000000000000000000000000000000001",
        );
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::SetApprovalForAll { operator, approved } => {
                assert_eq!(
                    crate::encoding::hex::encode(&operator),
                    "5df9b87991262f6ba471f09758cde1c0fc1de734"
                );
                assert!(approved);
            }
            other => panic!("expected SetApprovalForAll, got {other:?}"),
        }
    }

    #[test]
    fn decode_erc721_safe_transfer_selector_only() {
        let input = hex_decode("42842e0e");
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::KnownSelector { name, selector } => {
                assert_eq!(name, "safeTransferFrom");
                assert_eq!(selector, hex_decode("42842e0e")[..]);
            }
            other => panic!("expected KnownSelector, got {other:?}"),
        }
    }

    #[test]
    fn decode_empty_is_native() {
        assert_eq!(decode_calldata(&[]).unwrap(), DecodedCalldata::Empty);
    }

    #[test]
    fn decode_unknown_selector() {
        let input =
            hex_decode("deadbeef0000000000000000000000000000000000000000000000000000000000000000");
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::Unknown { selector } => {
                assert_eq!(selector, hex_decode("deadbeef")[..]);
            }
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn dirty_address_padding_rejected() {
        // first 12 bytes of address word not zero
        let input = hex_decode(
            "a9059cbb0000000000000000000000015df9b87991262f6ba471f09758cde1c0fc1de7340000000000000000000000000000000000000000000000000000000000000001",
        );
        assert!(decode_calldata(&input).is_err());
    }

    #[test]
    fn transfer_too_short_rejected() {
        let input =
            hex_decode("a9059cbb0000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de734");
        // A3c-F12 (2026-11-20): a call that does not have the shape's canonical length is no longer an
        // Err — it is reported as `ShapeMismatch`, which the review screen renders as
        // "<name> shape does not match" and flags. Err here would collapse it into "unknown contract"
        // and lose the fact that the selector IS a known ERC-20 method.
        match decode_calldata(&input).unwrap() {
            DecodedCalldata::ShapeMismatch { name, .. } => assert_eq!(name, "erc20 transfer"),
            other => panic!("short transfer must be a shape mismatch, got {other:?}"),
        }
    }
}
