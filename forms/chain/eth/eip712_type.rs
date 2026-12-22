//! Shared, no-allocation EIP-712 array-suffix syntax.
//!
//! Both the allocating value tree and the zero-heap pool use this parser so a
//! fixed-length declaration cannot be interpreted differently by the two faces.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ArrayType<'a> {
    pub element: &'a str,
    pub fixed_len: Option<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ArrayTypeParse<'a> {
    Scalar,
    Array(ArrayType<'a>),
    Invalid,
}

pub(crate) fn parse_array_type(ty: &str) -> ArrayTypeParse<'_> {
    let Some(open) = ty.find('[') else {
        return if ty.contains(']') {
            ArrayTypeParse::Invalid
        } else {
            ArrayTypeParse::Scalar
        };
    };
    let Some(close) = ty[open + 1..].find(']').map(|at| open + 1 + at) else {
        return ArrayTypeParse::Invalid;
    };
    if close + 1 != ty.len() {
        return ArrayTypeParse::Invalid;
    }
    let element = &ty[..open];
    if element.is_empty() || element.contains(['[', ']']) {
        return ArrayTypeParse::Invalid;
    }
    let length = &ty[open + 1..close];
    if length.is_empty() {
        return ArrayTypeParse::Array(ArrayType {
            element,
            fixed_len: None,
        });
    }
    let bytes = length.as_bytes();
    if bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return ArrayTypeParse::Invalid;
    }
    let Some(fixed_len) = bytes.iter().try_fold(0usize, |acc, &digit| {
        acc.checked_mul(10)?.checked_add(usize::from(digit - b'0'))
    }) else {
        return ArrayTypeParse::Invalid;
    };
    if fixed_len == 0 {
        return ArrayTypeParse::Invalid;
    }
    ArrayTypeParse::Array(ArrayType {
        element,
        fixed_len: Some(fixed_len),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_dynamic_and_fixed_arrays() {
        assert_eq!(
            parse_array_type("uint256[]"),
            ArrayTypeParse::Array(ArrayType {
                element: "uint256",
                fixed_len: None,
            })
        );
        assert_eq!(
            parse_array_type("Person[2]"),
            ArrayTypeParse::Array(ArrayType {
                element: "Person",
                fixed_len: Some(2),
            })
        );
        assert_eq!(parse_array_type("uint256"), ArrayTypeParse::Scalar);
    }

    #[test]
    fn rejects_malformed_suffixes() {
        for ty in [
            "uint256[0]",
            "uint256[x]",
            "uint256[-1]",
            "uint256[01]",
            "uint256[2",
            "uint2562]",
            "uint256[2]x",
            "uint256[2][3]",
            "uint256[999999999999999999999999999999999999999999]",
            "[2]",
        ] {
            assert_eq!(parse_array_type(ty), ArrayTypeParse::Invalid, "{ty}");
        }
    }
}
