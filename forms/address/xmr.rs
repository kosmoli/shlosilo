//! XMR address encoding (base58 + Keccak256 checksum + network byte + spend_pub + view_pub)
//!
//! Phase 5 v4 real implementation: wraps `base58-monero 2.0` + `monero-ed25519`
//!
//! ## Algorithm (XMR standard address)
//!
//! 1. payload = 1 byte network + 32 bytes spend_pub + 32 bytes view_pub (65 bytes)
//! 2. checksum = Keccak256(payload)[:4]
//! 3. bytes_to_encode = payload || checksum (69 bytes)
//! 4. address = base58_monero_encode(bytes_to_encode) (~95 chars)
//!
//! **Note**:
//! - Keccak-256 is **not** SHA3-256 (different nonce), but tiny-keccak defaults to Keccak-256 ✓
//! - XMR base58 ≠ Bitcoin base58（8-byte blocks）
//!
//! ## Network bytes
//!
//! | Network | byte |
//! |---------|------|
//! | Mainnet | 0x12 |
//! | Stagenet | 0x18 |
//! | Testnet | 0x35 |
//!
//! ## v2.4 security fixes
//!
//! - Both `&Ed25519Point` are borrows, no clone copies
//! - The output XmrAddress is a `heapless::String<128>` (stack allocated)
//!
//! ## v2 §2.3 algorithm decisions
//!
//! ✅ **wrap base58-monero** (official monero-rs, audited multiple times; encode/decode class)

use crate::curve_primitive::ed25519::{point_to_compressed, Ed25519Point};
use crate::encoding::keccak256;
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::network::Network;
use base58_monero::base58::{encode_block, BASE58_CHARS, ENCODED_BLOCK_SIZES, FULL_BLOCK_SIZE};
use core::fmt;

/// Maximum XMR address length (base58-encoding 69 bytes = 8-byte × 8 + 5-byte tail → 11×8 + 7 = 95 chars, safe margin below 128)
pub const XMR_ADDRESS_MAX_LEN: usize = 128;

/// XMR standard/subaddress payload length.
const XMR_PAYLOAD_LEN: usize = 65; // 1 byte prefix + 32 spend_pub + 32 view_pub
/// XMR integrated-address payload length.
const XMR_INTEGRATED_PAYLOAD_LEN: usize = 73; // standard payload + 8-byte payment id
/// Largest payload any XMR address kind carries.
const XMR_MAX_PAYLOAD_LEN: usize = XMR_INTEGRATED_PAYLOAD_LEN;
/// XMR Keccak-256 checksum length.
const XMR_CHECKSUM_LEN: usize = 4;

/// wallet2's `cryptonote_config.h` prefix table, selected by network and address family.
fn xmr_address_prefix(network: Network, kind: XmrAddressKind) -> Result<u8> {
    use XmrAddressKind::{Integrated, Standard, Subaddress};
    match (network, kind) {
        (Network::MoneroMainnet, Standard) => Ok(0x12),
        (Network::MoneroMainnet, Integrated) => Ok(0x13),
        (Network::MoneroMainnet, Subaddress) => Ok(0x2a),
        (Network::MoneroStagenet, Standard) => Ok(0x18),
        (Network::MoneroStagenet, Integrated) => Ok(0x19),
        (Network::MoneroStagenet, Subaddress) => Ok(0x24),
        (Network::MoneroTestnet, Standard) => Ok(0x35),
        (Network::MoneroTestnet, Integrated) => Ok(0x36),
        (Network::MoneroTestnet, Subaddress) => Ok(0x3f),
        _ => Err(ShlosiloError::new(ShlosiloErrorKind::NetworkUnrecognized)),
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct XmrAddress {
    bytes: heapless::String<XMR_ADDRESS_MAX_LEN>,
}

impl AsRef<str> for XmrAddress {
    fn as_ref(&self) -> &str {
        self.bytes.as_str()
    }
}

impl fmt::Display for XmrAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.bytes)
    }
}

impl fmt::Debug for XmrAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.bytes.as_str();
        if s.len() > 12 {
            write!(f, "XmrAddress({}…{})", &s[..8], &s[s.len() - 6..])
        } else {
            write!(f, "XmrAddress(<redacted>)")
        }
    }
}

/// The address family encoded by a Monero address prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum XmrAddressKind {
    /// A standard mainnet/stagenet/testnet account address.
    Standard,
    /// A standard address carrying an 8-byte payment id.
    Integrated,
    /// A subaddress (one-time receive address).
    Subaddress,
}

/// Encode a standard XMR address from borrowed curve points.
///
/// The output is the canonical 95-character base58 form. Both points are borrowed;
/// no private-key material is copied into an owned intermediate.
pub fn encode(
    spend_pub: &Ed25519Point,
    view_pub: &Ed25519Point,
    network: Network,
) -> Result<XmrAddress> {
    encode_compressed(
        &point_to_compressed(spend_pub),
        &point_to_compressed(view_pub),
        network,
        XmrAddressKind::Standard,
        None,
    )
}

/// Encode any XMR address family from the compressed public keys carried by an
/// unsigned transaction destination.
///
/// This is the fixed-capacity counterpart of wallet2's
/// `tx_destination_entry::address(nettype, payment_id)`: when `original` is empty,
/// wallet2 derives the displayed address from exactly these keys, the network and
/// the address-family flags. The caller must validate the curve points and the
/// flag combination before relying on the result; this function only enforces the
/// payment-id shape and performs the canonical encoding.
pub fn encode_compressed(
    spend_pub: &[u8; 32],
    view_pub: &[u8; 32],
    network: Network,
    kind: XmrAddressKind,
    payment_id: Option<[u8; 8]>,
) -> Result<XmrAddress> {
    let prefix = xmr_address_prefix(network, kind)?;
    let mut payload = heapless::Vec::<u8, XMR_MAX_PAYLOAD_LEN>::new();
    payload
        .push(prefix)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    payload
        .extend_from_slice(spend_pub)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    payload
        .extend_from_slice(view_pub)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    match kind {
        XmrAddressKind::Integrated => {
            let payment_id = payment_id.ok_or_else(invalid_address)?;
            payload
                .extend_from_slice(&payment_id)
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        }
        XmrAddressKind::Standard | XmrAddressKind::Subaddress => {
            if payment_id.is_some() {
                return Err(invalid_address());
            }
        }
    }
    debug_assert_eq!(
        payload.len(),
        match kind {
            XmrAddressKind::Integrated => XMR_INTEGRATED_PAYLOAD_LEN,
            XmrAddressKind::Standard | XmrAddressKind::Subaddress => XMR_PAYLOAD_LEN,
        }
    );
    encode_payload(&payload)
}

/// Append the Monero checksum and base58-encode complete 8-byte blocks plus the
/// final short block. This is byte-identical to `base58_monero::encode` without
/// its intermediate `String`, and works for both 69-byte and 77-byte addresses.
fn encode_payload(payload: &[u8]) -> Result<XmrAddress> {
    let checksum_full = keccak256::hash(payload)?;
    let checksum = &checksum_full[..XMR_CHECKSUM_LEN];
    let full_len = payload.len() / FULL_BLOCK_SIZE * FULL_BLOCK_SIZE;

    let mut address = heapless::String::<XMR_ADDRESS_MAX_LEN>::new();
    encode_blocks_into(&mut address, &payload[..full_len])?;

    let mut tail_block = heapless::Vec::<u8, FULL_BLOCK_SIZE>::new();
    tail_block
        .extend_from_slice(&payload[full_len..])
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    tail_block
        .extend_from_slice(checksum)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
    encode_blocks_into(&mut address, &tail_block)?;

    Ok(XmrAddress { bytes: address })
}

fn encode_blocks_into(
    dst: &mut heapless::String<XMR_ADDRESS_MAX_LEN>,
    mut data: &[u8],
) -> Result<()> {
    while !data.is_empty() {
        let n = core::cmp::min(data.len(), FULL_BLOCK_SIZE);
        let block = encode_block(&data[..n])
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        for c in block[..ENCODED_BLOCK_SIZES[n]].iter() {
            dst.push(*c)
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingBufferOverflow))?;
        }
        data = &data[n..];
    }
    Ok(())
}

/// A checksummed Monero address decoded without heap allocation. Standard
/// addresses and subaddresses carry 65 payload bytes; integrated addresses add
/// an 8-byte payment id before the checksum.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedXmrAddress {
    /// Network encoded in the address prefix.
    pub network: Network,
    /// Address family encoded by the prefix and payload length.
    pub kind: XmrAddressKind,
    /// Spend public key carried by the address.
    pub spend_public_key: [u8; 32],
    /// View public key carried by the address.
    pub view_public_key: [u8; 32],
    /// Integrated-address payment id, when present.
    pub payment_id: Option<[u8; 8]>,
}

fn invalid_address() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
}

fn decode_base58_block(block: &[u8], size: usize) -> Result<[u8; FULL_BLOCK_SIZE]> {
    let mut value = 0u128;
    for &c in block {
        let digit = BASE58_CHARS
            .iter()
            .position(|&x| x == c)
            .ok_or_else(invalid_address)? as u128;
        value = value
            .checked_mul(58)
            .and_then(|v| v.checked_add(digit))
            .ok_or_else(invalid_address)?;
    }
    let max = if size == FULL_BLOCK_SIZE {
        1u128 << 64
    } else {
        1u128 << (size * 8)
    };
    if value >= max {
        return Err(invalid_address());
    }
    let bytes = (value as u64).to_be_bytes();
    let mut out = [0u8; FULL_BLOCK_SIZE];
    out[FULL_BLOCK_SIZE - size..].copy_from_slice(&bytes[FULL_BLOCK_SIZE - size..]);
    Ok(out)
}

fn decode_raw(encoded: &[u8]) -> Result<([u8; 77], usize)> {
    if encoded.is_empty() || encoded.len() > 106 {
        return Err(invalid_address());
    }

    let mut decoded = [0u8; 77];
    let mut decoded_len = 0usize;
    let mut pos = 0usize;
    while pos < encoded.len() {
        let block_len = core::cmp::min(encoded.len() - pos, ENCODED_BLOCK_SIZES[FULL_BLOCK_SIZE]);
        let size = ENCODED_BLOCK_SIZES
            .iter()
            .position(|&x| x == block_len)
            .ok_or_else(invalid_address)?;
        if size == 0 {
            return Err(invalid_address());
        }
        let block = decode_base58_block(&encoded[pos..pos + block_len], size)?;
        let end = decoded_len
            .checked_add(size)
            .filter(|&end| end <= decoded.len())
            .ok_or_else(invalid_address)?;
        decoded[decoded_len..end].copy_from_slice(&block[FULL_BLOCK_SIZE - size..]);
        decoded_len = end;
        pos += block_len;
    }
    Ok((decoded, decoded_len))
}

/// Decode and verify a standard, integrated, or subaddress Monero address.
/// This is the fixed-capacity counterpart of [`encode`]: it uses the same
/// audited block alphabet and checksum, validates both public keys with the
/// canonical Ed25519 decompression used by wallet2's `check_key`, and never
/// allocates a `Vec` or `String`.
pub fn decode_checked(encoded: &[u8]) -> Result<DecodedXmrAddress> {
    let (decoded, decoded_len) = decode_raw(encoded)?;
    if decoded_len != 69 && decoded_len != 77 {
        return Err(invalid_address());
    }
    let payload_len = decoded_len - XMR_CHECKSUM_LEN;
    let checksum = keccak256::hash(&decoded[..payload_len])?;
    if decoded[payload_len..decoded_len] != checksum[..XMR_CHECKSUM_LEN] {
        return Err(invalid_address());
    }

    let (network, kind, expected_len) = match decoded[0] {
        0x12 => (Network::MoneroMainnet, XmrAddressKind::Standard, 69),
        0x13 => (Network::MoneroMainnet, XmrAddressKind::Integrated, 77),
        0x18 => (Network::MoneroStagenet, XmrAddressKind::Standard, 69),
        0x19 => (Network::MoneroStagenet, XmrAddressKind::Integrated, 77),
        0x35 => (Network::MoneroTestnet, XmrAddressKind::Standard, 69),
        0x36 => (Network::MoneroTestnet, XmrAddressKind::Integrated, 77),
        0x2a => (Network::MoneroMainnet, XmrAddressKind::Subaddress, 69),
        0x24 => (Network::MoneroStagenet, XmrAddressKind::Subaddress, 69),
        0x3f => (Network::MoneroTestnet, XmrAddressKind::Subaddress, 69),
        _ => return Err(invalid_address()),
    };
    if decoded_len != expected_len {
        return Err(invalid_address());
    }

    let spend_public_key = decoded[1..33].try_into().map_err(|_| invalid_address())?;
    let view_public_key = decoded[33..65].try_into().map_err(|_| invalid_address())?;
    if crate::monero_ed25519::CompressedPoint::from(spend_public_key)
        .decompress()
        .is_none()
        || crate::monero_ed25519::CompressedPoint::from(view_public_key)
            .decompress()
            .is_none()
    {
        return Err(invalid_address());
    }
    let payment_id = match kind {
        XmrAddressKind::Integrated => {
            Some(decoded[65..73].try_into().map_err(|_| invalid_address())?)
        }
        XmrAddressKind::Standard | XmrAddressKind::Subaddress => None,
    };
    Ok(DecodedXmrAddress {
        network,
        kind,
        spend_public_key,
        view_public_key,
        payment_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::curve_primitive::ed25519::{base_mul, scalar_from_bytes};
    use alloc::string::String;

    fn encode_raw_address(
        prefix: u8,
        spend: [u8; 32],
        view: [u8; 32],
        payment_id: Option<[u8; 8]>,
    ) -> String {
        let mut payload = heapless::Vec::<u8, 77>::new();
        payload.push(prefix).unwrap();
        payload.extend_from_slice(&spend).unwrap();
        payload.extend_from_slice(&view).unwrap();
        if let Some(payment_id) = payment_id {
            payload.extend_from_slice(&payment_id).unwrap();
        }
        let checksum = keccak256::hash(&payload).unwrap();
        payload.extend_from_slice(&checksum[..4]).unwrap();
        base58_monero::base58::encode(&payload).unwrap()
    }

    /// XMR Mainnet address length = 95 chars
    #[test]
    fn address_length_mainnet() {
        let sk1 = scalar_from_bytes(&[1u8; 32]).unwrap();
        let sk2 = scalar_from_bytes(&[2u8; 32]).unwrap();
        let pk1 = base_mul(&sk1);
        let pk2 = base_mul(&sk2);
        let addr = encode(&pk1, &pk2, Network::MoneroMainnet).unwrap();
        assert_eq!(addr.as_ref().len(), 95);
    }

    /// XMR Stagenet / Testnet have different prefixes
    #[test]
    fn network_prefix_different() {
        let sk1 = scalar_from_bytes(&[1u8; 32]).unwrap();
        let sk2 = scalar_from_bytes(&[2u8; 32]).unwrap();
        let pk1 = base_mul(&sk1);
        let pk2 = base_mul(&sk2);

        let mainnet = encode(&pk1, &pk2, Network::MoneroMainnet).unwrap();
        let stagenet = encode(&pk1, &pk2, Network::MoneroStagenet).unwrap();
        let testnet = encode(&pk1, &pk2, Network::MoneroTestnet).unwrap();

        // An XMR Mainnet address usually starts with \'4\' (0x12 = 18; 18 = 0x12 → "4" is the 19th base58-monero char)
        // Stagenet usually \'7\' (0x18 = 24)
        // Testnet usually \'9\' or \'B\' (0x35 = 53)
        // Actual chars depend on the algorithm, but **the first two chars should differ**
        assert_ne!(&mainnet.as_ref()[..2], &stagenet.as_ref()[..2]);
        assert_ne!(&mainnet.as_ref()[..2], &testnet.as_ref()[..2]);
        assert_ne!(&stagenet.as_ref()[..2], &testnet.as_ref()[..2]);
    }

    /// Determinism: same sk + network → same address
    #[test]
    fn deterministic_encoding() {
        let sk1 = scalar_from_bytes(&[3u8; 32]).unwrap();
        let sk2 = scalar_from_bytes(&[4u8; 32]).unwrap();
        let pk1 = base_mul(&sk1);
        let pk2 = base_mul(&sk2);
        let addr1 = encode(&pk1, &pk2, Network::MoneroMainnet).unwrap();
        let addr2 = encode(&pk1, &pk2, Network::MoneroMainnet).unwrap();
        assert_eq!(addr1.as_ref(), addr2.as_ref());
    }

    /// Different sk → different addresses; same sk re-run base_mul → same address
    #[test]
    fn different_spend_pub_different_address() {
        let sk1 = scalar_from_bytes(&[5u8; 32]).unwrap();
        let sk2 = scalar_from_bytes(&[6u8; 32]).unwrap();
        let pk1 = base_mul(&sk1);
        let pk2 = base_mul(&sk2);

        // pk1 vs pk2 differ
        assert_ne!(point_to_compressed(&pk1), point_to_compressed(&pk2));

        // spend_pub differs → addresses differ
        let addr1 = encode(&pk1, &pk2, Network::MoneroMainnet).unwrap();
        let addr_swap = encode(&pk2, &pk1, Network::MoneroMainnet).unwrap();
        assert_ne!(addr1.as_ref(), addr_swap.as_ref());

        // Calling again with the same pk1 + pk2 → the same address (deterministic)
        let pk1_again = base_mul(&sk1);
        let pk2_again = base_mul(&sk2);
        let addr1_again = encode(&pk1_again, &pk2_again, Network::MoneroMainnet).unwrap();
        assert_eq!(addr1.as_ref(), addr1_again.as_ref());

        // Different network → different address
        let addr_testnet = encode(&pk1, &pk2, Network::MoneroTestnet).unwrap();
        assert_ne!(addr1.as_ref(), addr_testnet.as_ref());
    }

    /// Non-XMR network errors
    #[test]
    fn non_xmr_network_rejected() {
        let sk1 = scalar_from_bytes(&[7u8; 32]).unwrap();
        let sk2 = scalar_from_bytes(&[8u8; 32]).unwrap();
        let pk1 = base_mul(&sk1);
        let pk2 = base_mul(&sk2);
        let result = encode(&pk1, &pk2, Network::BitcoinMainnet);
        assert!(result.is_err());
    }

    /// XMR address prefix verification (the exact prefix depends on base58-monero 8-byte block encoding;
    /// we only need to verify that the three networks encode different addresses and the length is 95 chars):
    #[test]
    fn xmr_address_differs_by_network() {
        let sk = scalar_from_bytes(&[9u8; 32]).unwrap();
        let pk = base_mul(&sk);

        let mainnet = encode(&pk, &pk, Network::MoneroMainnet).unwrap();
        let stagenet = encode(&pk, &pk, Network::MoneroStagenet).unwrap();
        let testnet = encode(&pk, &pk, Network::MoneroTestnet).unwrap();

        // The XMR addresses of the three networks should be completely different
        assert_ne!(mainnet.as_ref(), stagenet.as_ref());
        assert_ne!(mainnet.as_ref(), testnet.as_ref());
        assert_ne!(stagenet.as_ref(), testnet.as_ref());

        // Lengths are all 95 chars (Monero standard)
        assert_eq!(mainnet.as_ref().len(), 95);
        assert_eq!(stagenet.as_ref().len(), 95);
        assert_eq!(testnet.as_ref().len(), 95);
    }

    #[test]
    fn decode_raw_matches_audited_decoder() {
        let sk1 = scalar_from_bytes(&[14u8; 32]).unwrap();
        let sk2 = scalar_from_bytes(&[15u8; 32]).unwrap();
        let address = encode(&base_mul(&sk1), &base_mul(&sk2), Network::MoneroMainnet).unwrap();
        let expected = base58_monero::base58::decode(address.as_ref()).unwrap();
        let (actual, len) = decode_raw(address.as_ref().as_bytes()).unwrap();
        assert_eq!(len, expected.len(), "raw decoded length");
        assert_eq!(&actual[..len], expected.as_slice(), "raw decoded bytes");
    }

    #[test]
    fn decode_checked_roundtrips_standard_addresses() {
        let sk1 = scalar_from_bytes(&[10u8; 32]).unwrap();
        let sk2 = scalar_from_bytes(&[11u8; 32]).unwrap();
        let pk1 = base_mul(&sk1);
        let pk2 = base_mul(&sk2);
        for network in [
            Network::MoneroMainnet,
            Network::MoneroStagenet,
            Network::MoneroTestnet,
        ] {
            let address = encode(&pk1, &pk2, network).unwrap();
            let decoded = decode_checked(address.as_ref().as_bytes()).unwrap();
            assert_eq!(decoded.network, network);
            assert_eq!(decoded.kind, XmrAddressKind::Standard);
            assert_eq!(decoded.spend_public_key, point_to_compressed(&pk1));
            assert_eq!(decoded.view_public_key, point_to_compressed(&pk2));
            assert_eq!(decoded.payment_id, None);
        }
    }

    #[test]
    fn encode_compressed_matches_wallet2_prefixes_for_every_kind() {
        let spend = point_to_compressed(&base_mul(&scalar_from_bytes(&[31u8; 32]).unwrap()));
        let view = point_to_compressed(&base_mul(&scalar_from_bytes(&[32u8; 32]).unwrap()));
        let payment_id = [0xa5u8; 8];

        for (network, standard_prefix, integrated_prefix, subaddress_prefix) in [
            (Network::MoneroMainnet, 0x12, 0x13, 0x2a),
            (Network::MoneroStagenet, 0x18, 0x19, 0x24),
            (Network::MoneroTestnet, 0x35, 0x36, 0x3f),
        ] {
            for (kind, prefix, pid) in [
                (XmrAddressKind::Standard, standard_prefix, None),
                (
                    XmrAddressKind::Integrated,
                    integrated_prefix,
                    Some(payment_id),
                ),
                (XmrAddressKind::Subaddress, subaddress_prefix, None),
            ] {
                let address = encode_compressed(&spend, &view, network, kind, pid).unwrap();
                let expected = encode_raw_address(prefix, spend, view, pid);
                assert_eq!(address.as_ref(), expected, "{network:?} {kind:?}");
                let decoded = decode_checked(address.as_ref().as_bytes()).unwrap();
                assert_eq!(decoded.network, network);
                assert_eq!(decoded.kind, kind);
                assert_eq!(decoded.spend_public_key, spend);
                assert_eq!(decoded.view_public_key, view);
                assert_eq!(decoded.payment_id, pid);
            }
        }

        assert!(encode_compressed(
            &spend,
            &view,
            Network::MoneroMainnet,
            XmrAddressKind::Standard,
            Some(payment_id),
        )
        .is_err());
        assert!(encode_compressed(
            &spend,
            &view,
            Network::MoneroMainnet,
            XmrAddressKind::Integrated,
            None,
        )
        .is_err());
    }

    #[test]
    fn decode_checked_accepts_integrated_and_subaddresses_on_every_network() {
        let spend = point_to_compressed(&base_mul(&scalar_from_bytes(&[21u8; 32]).unwrap()));
        let view = point_to_compressed(&base_mul(&scalar_from_bytes(&[22u8; 32]).unwrap()));
        let payment_id = [0xa5u8; 8];

        for (network, integrated_prefix, subaddress_prefix) in [
            (Network::MoneroMainnet, 0x13, 0x2a),
            (Network::MoneroStagenet, 0x19, 0x24),
            (Network::MoneroTestnet, 0x36, 0x3f),
        ] {
            let integrated = encode_raw_address(integrated_prefix, spend, view, Some(payment_id));
            let decoded = decode_checked(integrated.as_bytes()).unwrap();
            assert_eq!(decoded.network, network);
            assert_eq!(decoded.kind, XmrAddressKind::Integrated);
            assert_eq!(decoded.spend_public_key, spend);
            assert_eq!(decoded.view_public_key, view);
            assert_eq!(decoded.payment_id, Some(payment_id));

            let subaddress = encode_raw_address(subaddress_prefix, spend, view, None);
            let decoded = decode_checked(subaddress.as_bytes()).unwrap();
            assert_eq!(decoded.network, network);
            assert_eq!(decoded.kind, XmrAddressKind::Subaddress);
            assert_eq!(decoded.spend_public_key, spend);
            assert_eq!(decoded.view_public_key, view);
            assert_eq!(decoded.payment_id, None);
        }
    }

    #[test]
    fn decode_checked_rejects_invalid_curve_points() {
        let spend = point_to_compressed(&base_mul(&scalar_from_bytes(&[21u8; 32]).unwrap()));
        let view = point_to_compressed(&base_mul(&scalar_from_bytes(&[22u8; 32]).unwrap()));
        // 0xff.. is a non-canonical field element. Zero bytes, by contrast,
        // encode a valid (torsion) curve point and match wallet2's check_key.
        let invalid = [0xffu8; 32];
        let bad_spend = encode_raw_address(0x12, invalid, view, None);
        let bad_view = encode_raw_address(0x12, spend, invalid, None);
        let bad_subaddress = encode_raw_address(0x2a, invalid, view, None);
        assert!(decode_checked(bad_spend.as_bytes()).is_err());
        assert!(decode_checked(bad_view.as_bytes()).is_err());
        assert!(decode_checked(bad_subaddress.as_bytes()).is_err());

        let torsion = encode_raw_address(0x12, [0u8; 32], view, None);
        assert!(decode_checked(torsion.as_bytes()).is_ok());
    }

    #[test]
    fn decode_checked_rejects_prefix_length_mismatches() {
        let spend = point_to_compressed(&base_mul(&scalar_from_bytes(&[21u8; 32]).unwrap()));
        let view = point_to_compressed(&base_mul(&scalar_from_bytes(&[22u8; 32]).unwrap()));
        let standard_with_pid = encode_raw_address(0x12, spend, view, Some([0xa5u8; 8]));
        let integrated_without_pid = encode_raw_address(0x13, spend, view, None);
        assert!(decode_checked(standard_with_pid.as_bytes()).is_err());
        assert!(decode_checked(integrated_without_pid.as_bytes()).is_err());
    }

    #[test]
    fn decode_checked_rejects_bad_checksum_and_non_address_text() {
        let sk1 = scalar_from_bytes(&[12u8; 32]).unwrap();
        let sk2 = scalar_from_bytes(&[13u8; 32]).unwrap();
        let address = encode(&base_mul(&sk1), &base_mul(&sk2), Network::MoneroMainnet).unwrap();
        let mut corrupted = address.as_ref().as_bytes().to_vec();
        let replacement = if corrupted.last() == Some(&b'1') {
            b'2'
        } else {
            b'1'
        };
        *corrupted.last_mut().unwrap() = replacement;
        assert!(decode_checked(&corrupted).is_err());
        assert!(decode_checked(b"not-an-address").is_err());
        assert!(decode_checked(b"").is_err());
    }
}
