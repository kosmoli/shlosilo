//! Account, session, request, attempt, and review identities.
//!
//! Canonical encodings are deterministic, little-endian, length-prefixed, and
//! allocation-free. Unknown discriminants and lossy length conversions are
//! rejected rather than normalized.

use crate::encoding::keccak256::KeccakSink;
use crate::network::Network;
use crate::types::chain_kind::ChainKind;
use sha2::{Digest, Sha256};

/// Numeric registries used by [`RequestIdentity`].
///
/// Network IDs deliberately reuse the existing [`Network`] discriminants; the
/// other registries are kept here so validation cannot silently default an
/// unknown value.
pub mod registry {
    use super::{ChainKind, Network};

    /// Bitcoin chain discriminant reused from [`ChainKind`].
    pub const CHAIN_ID_BTC: u8 = ChainKind::Btc as u8;
    /// Ethereum chain discriminant reused from [`ChainKind`].
    pub const CHAIN_ID_ETH: u8 = ChainKind::Eth as u8;
    /// Monero chain discriminant reused from [`ChainKind`].
    pub const CHAIN_ID_XMR: u8 = ChainKind::Xmr as u8;

    /// ECDSA-secp256k1 algorithm identifier.
    pub const ALGORITHM_ID_ECDSA: u16 = 1;
    /// BIP-340 Schnorr algorithm identifier.
    pub const ALGORITHM_ID_BIP340: u16 = 2;
    /// Monero CLSAG algorithm identifier.
    pub const ALGORITHM_ID_CLSAG: u16 = 3;
    /// Monero Schnorr algorithm identifier.
    pub const ALGORITHM_ID_MONERO_SCHNORR: u16 = 4;
    // MuSig2 (5) is reserved for a future implementation and is rejected.

    /// Indexed/CAKE tail-view identifier.
    pub const TAIL_VIEW_INDEXED: u8 = 0;
    /// Keyed tail-view identifier.
    pub const TAIL_VIEW_KEYED: u8 = 1;
    /// Tail view not applicable to this request.
    pub const TAIL_VIEW_NOT_APPLICABLE: u8 = 255;

    /// Seed-backed key source.
    pub const KEY_SOURCE_SEED: u8 = 0;
    /// Ephemeral session key source.
    pub const KEY_SOURCE_SESSION: u8 = 1;
    /// Secure-element key source.
    pub const KEY_SOURCE_SECURE_ELEMENT: u8 = 2;
    /// Physical/dice entropy key source.
    pub const KEY_SOURCE_PHYSICAL_DICE: u8 = 3;
    /// Key source not applicable to an accountless request.
    pub const KEY_SOURCE_NOT_APPLICABLE: u8 = 255;

    /// Bitcoin mainnet identifier reused from [`Network`].
    pub const NETWORK_ID_BITCOIN_MAINNET: u8 = Network::BitcoinMainnet as u8;
    /// Ethereum mainnet identifier reused from [`Network`].
    pub const NETWORK_ID_ETHEREUM_MAINNET: u8 = Network::EthereumMainnet as u8;
    /// Monero mainnet identifier reused from [`Network`].
    pub const NETWORK_ID_MONERO_MAINNET: u8 = Network::MoneroMainnet as u8;
}

/// Stable account identity. The caller commits to key source, account index,
/// and the account's stable public identity before constructing this value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AccountIdentity(
    /// Stable 32-byte account identity.
    pub [u8; 32],
);

/// Per-product-session identity used only for attempt/handle lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionIdentity(
    /// Fresh 32-byte product-session identity.
    pub [u8; 32],
);

/// One-shot attempt identifier derived from request, session, and nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttemptId(
    /// Canonical 32-byte attempt identifier.
    pub [u8; 32],
);

/// Digest of the canonical semantic review model shown to the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReviewDigest(
    /// SHA-256 review digest.
    pub [u8; 32],
);

/// Digest of the complete canonical request identity and payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestDigest(
    /// Keccak-256 request digest.
    pub [u8; 32],
);

/// Complete request identity consumed by the canonical request encoder.
///
/// `account_id = None` selects the accountless domain. It does not encode an
/// implicit all-zero account. `type_tag` and `payload` are opaque bytes and are
/// never interpreted as UTF-8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestIdentity<'a> {
    /// Chain discriminant; see [`registry::CHAIN_ID_BTC`] and related constants.
    pub chain_id: u8,
    /// Network discriminant reused from [`Network`].
    pub network_id: u8,
    /// Real EIP-155 chain ID, or zero for chainless/non-ETH requests.
    pub evm_chain_id: u64,
    /// Algorithm discriminant encoded as `u16 LE` in the request digest.
    pub algorithm_id: u16,
    /// Tail-view discriminant; see [`registry::TAIL_VIEW_INDEXED`].
    pub tail_view: u8,
    /// Key-source discriminant; accountless requests must use N/A (`255`).
    pub key_source_id: u8,
    /// `Some` selects the account-bound domain; `None` selects the accountless domain.
    pub account_id: Option<[u8; 32]>,
    /// Raw path bytes: zero or more `u32 LE` components, without the length prefix.
    pub derivation_path: &'a [u8],
    /// Opaque UR type-tag bytes; never interpreted as UTF-8.
    pub type_tag: &'a [u8],
    /// Complete opaque request payload bytes.
    pub payload: &'a [u8],
}

/// Rejection reasons for identity validation and canonical encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    /// Chain discriminant is outside the implemented registry.
    UnknownChainId(u8),
    /// Network discriminant is not defined by [`Network`].
    UnknownNetworkId(u8),
    /// A nonzero EVM chain ID was supplied for a non-ETH chain family.
    EvmChainIdOnNonEthChain(u64),
    /// Algorithm discriminant is unknown or reserved for a future implementation.
    UnknownAlgorithmId(u16),
    /// Tail-view discriminant is outside the registry.
    UnknownTailView(u8),
    /// Key-source discriminant is outside the registry.
    UnknownKeySourceId(u8),
    /// Accountless requests cannot carry derivation-path bytes.
    AccountlessDerivationPathNotEmpty(usize),
    /// Accountless requests must use [`registry::KEY_SOURCE_NOT_APPLICABLE`].
    AccountlessKeySourceNotApplicable(u8),
    /// Derivation-path byte length is not divisible by four.
    InvalidDerivationPathLength(usize),
    /// Derivation-path byte length does not fit the canonical `u16 LE` prefix.
    DerivationPathLengthOverflow(usize),
    /// Type-tag byte length does not fit the canonical `u32 LE` prefix.
    TypeTagLengthOverflow(usize),
    /// Payload byte length does not fit the canonical `u64 LE` prefix.
    PayloadLengthOverflow(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EncodedLengths {
    derivation_path: u16,
    type_tag: u32,
    payload: u64,
}

fn validate_lengths(
    derivation_path_len: usize,
    type_tag_len: usize,
    payload_len: usize,
) -> Result<EncodedLengths, IdentityError> {
    let derivation_path = u16::try_from(derivation_path_len)
        .map_err(|_| IdentityError::DerivationPathLengthOverflow(derivation_path_len))?;
    if !derivation_path_len.is_multiple_of(4) {
        return Err(IdentityError::InvalidDerivationPathLength(
            derivation_path_len,
        ));
    }
    let type_tag = u32::try_from(type_tag_len)
        .map_err(|_| IdentityError::TypeTagLengthOverflow(type_tag_len))?;
    let payload = u64::try_from(payload_len)
        .map_err(|_| IdentityError::PayloadLengthOverflow(payload_len))?;
    Ok(EncodedLengths {
        derivation_path,
        type_tag,
        payload,
    })
}

impl<'a> RequestIdentity<'a> {
    fn validate_registry_and_lengths(&self) -> Result<EncodedLengths, IdentityError> {
        use registry::*;

        if !matches!(self.chain_id, CHAIN_ID_BTC | CHAIN_ID_ETH | CHAIN_ID_XMR) {
            return Err(IdentityError::UnknownChainId(self.chain_id));
        }
        if self.evm_chain_id != 0 && self.chain_id != CHAIN_ID_ETH {
            return Err(IdentityError::EvmChainIdOnNonEthChain(self.evm_chain_id));
        }
        if Network::from_u8(self.network_id).is_none() {
            return Err(IdentityError::UnknownNetworkId(self.network_id));
        }
        if !matches!(
            self.algorithm_id,
            ALGORITHM_ID_ECDSA
                | ALGORITHM_ID_BIP340
                | ALGORITHM_ID_CLSAG
                | ALGORITHM_ID_MONERO_SCHNORR
        ) {
            return Err(IdentityError::UnknownAlgorithmId(self.algorithm_id));
        }
        if !matches!(
            self.tail_view,
            TAIL_VIEW_INDEXED | TAIL_VIEW_KEYED | TAIL_VIEW_NOT_APPLICABLE
        ) {
            return Err(IdentityError::UnknownTailView(self.tail_view));
        }
        if !matches!(
            self.key_source_id,
            KEY_SOURCE_SEED
                | KEY_SOURCE_SESSION
                | KEY_SOURCE_SECURE_ELEMENT
                | KEY_SOURCE_PHYSICAL_DICE
                | KEY_SOURCE_NOT_APPLICABLE
        ) {
            return Err(IdentityError::UnknownKeySourceId(self.key_source_id));
        }
        if self.account_id.is_none() {
            if !self.derivation_path.is_empty() {
                return Err(IdentityError::AccountlessDerivationPathNotEmpty(
                    self.derivation_path.len(),
                ));
            }
            if self.key_source_id != KEY_SOURCE_NOT_APPLICABLE {
                return Err(IdentityError::AccountlessKeySourceNotApplicable(
                    self.key_source_id,
                ));
            }
        }
        validate_lengths(
            self.derivation_path.len(),
            self.type_tag.len(),
            self.payload.len(),
        )
    }

    /// Compute the account-bound or accountless canonical request digest.
    pub fn request_digest(&self) -> Result<RequestDigest, IdentityError> {
        let lengths = self.validate_registry_and_lengths()?;
        let mut sink = KeccakSink::new();

        match self.account_id {
            Some(account_id) => {
                sink.absorb(b"shlosilo/request/v2");
                sink.absorb(&[self.chain_id, self.network_id]);
                sink.absorb(&self.algorithm_id.to_le_bytes());
                sink.absorb(&[self.tail_view, self.key_source_id]);
                sink.absorb(&account_id);
                sink.absorb(&lengths.derivation_path.to_le_bytes());
                sink.absorb(self.derivation_path);
            }
            None => {
                sink.absorb(b"shlosilo/request/v2/no-account");
                sink.absorb(&[self.chain_id, self.network_id]);
                sink.absorb(&self.algorithm_id.to_le_bytes());
                sink.absorb(&[self.tail_view]);
            }
        }

        sink.absorb(&lengths.type_tag.to_le_bytes());
        sink.absorb(self.type_tag);
        sink.absorb(&lengths.payload.to_le_bytes());
        sink.absorb(self.payload);
        if self.evm_chain_id != 0 {
            sink.absorb(b"shlosilo/request/v2/evm-chain-id");
            sink.absorb(&self.evm_chain_id.to_le_bytes());
        }
        Ok(RequestDigest(sink.finalize()))
    }
}

impl AttemptId {
    /// Derive the canonical pairing attempt ID with the v1 pairing domain.
    ///
    /// The encoding is `domain || payload_len(u64 LE) || payload || session_id
    /// || attempt_nonce(u64 LE)`, separating pairing from signing even when the
    /// product session uses nonce zero.
    pub fn derive_pairing(
        payload: &[u8],
        session_identity: SessionIdentity,
        attempt_nonce: u64,
    ) -> Self {
        let mut sink = KeccakSink::new();
        sink.absorb(b"shlosilo/pairing-attempt/v1");
        sink.absorb(&(payload.len() as u64).to_le_bytes());
        sink.absorb(payload);
        sink.absorb(&session_identity.0);
        sink.absorb(&attempt_nonce.to_le_bytes());
        Self(sink.finalize())
    }

    /// Derive the attempt ID with the canonical v2 attempt domain.
    pub fn derive(
        request_digest: RequestDigest,
        session_identity: SessionIdentity,
        attempt_nonce: u64,
    ) -> Self {
        let mut sink = KeccakSink::new();
        sink.absorb(b"shlosilo/attempt/v2");
        sink.absorb(&request_digest.0);
        sink.absorb(&session_identity.0);
        sink.absorb(&attempt_nonce.to_le_bytes());
        Self(sink.finalize())
    }
}

impl ReviewDigest {
    /// Hash caller-supplied canonical review-model bytes with the v2 domain.
    pub fn from_canonical_model(canonical_review_model_bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"shlosilo/review/v2");
        hasher.update(canonical_review_model_bytes);
        Self(hasher.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derivation_path_length_conversion_overflow_is_rejected() {
        assert_eq!(
            validate_lengths(usize::MAX, 0, 0),
            Err(IdentityError::DerivationPathLengthOverflow(usize::MAX))
        );
    }

    #[test]
    fn type_tag_length_conversion_overflow_is_rejected() {
        assert_eq!(
            validate_lengths(0, usize::MAX, 0),
            Err(IdentityError::TypeTagLengthOverflow(usize::MAX))
        );
    }

    #[test]
    fn maximum_derivation_path_length_is_checked_before_encoding() {
        assert_eq!(
            validate_lengths(u16::MAX as usize - 3, 0, 0),
            Ok(EncodedLengths {
                derivation_path: u16::MAX - 3,
                type_tag: 0,
                payload: 0,
            })
        );
        assert_eq!(
            validate_lengths(u16::MAX as usize, 0, 0),
            Err(IdentityError::InvalidDerivationPathLength(
                u16::MAX as usize
            ))
        );
        assert_eq!(
            validate_lengths(u16::MAX as usize + 1, 0, 0),
            Err(IdentityError::DerivationPathLengthOverflow(
                u16::MAX as usize + 1
            ))
        );
    }
}
