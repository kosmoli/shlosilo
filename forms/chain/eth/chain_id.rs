//! Shared EVM chain-ID validation and Ethereum family-network mapping.
//!
//! `Network` is a chain-family fallback, not an EIP-155 chain identity. Unknown
//! nonzero chain IDs remain valid and use Ethereum mainnet as the neutral family
//! fallback while the request identity carries the real ID separately.

use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::network::Network;

fn invalid_chain() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::NetworkUnrecognized)
}

/// Reject the reserved zero chain ID.
pub fn validate_nonzero(chain_id: u64) -> Result<()> {
    if chain_id == 0 {
        Err(invalid_chain())
    } else {
        Ok(())
    }
}

/// Validate an envelope chain ID on a request with no payload chain ID.
pub fn validate_envelope_chain_id(envelope_chain_id: Option<i128>) -> Result<()> {
    if let Some(chain_id) = envelope_chain_id {
        if chain_id <= 0 {
            return Err(invalid_chain());
        }
    }
    Ok(())
}

/// Require a nonzero payload chain ID and, when present, a matching envelope.
pub fn check_envelope_payload(
    envelope_chain_id: Option<i128>,
    payload_chain_id: u64,
) -> Result<()> {
    validate_nonzero(payload_chain_id)?;
    if let Some(envelope_chain_id) = envelope_chain_id {
        if envelope_chain_id != i128::from(payload_chain_id) {
            return Err(invalid_chain());
        }
    }
    Ok(())
}

/// Map a real EIP-155 chain ID to the existing Ethereum family fallback.
pub fn network_for_chain(chain_id: u64) -> Result<Network> {
    validate_nonzero(chain_id)?;
    Ok(match chain_id {
        1 => Network::EthereumMainnet,
        11_155_111 => Network::EthereumSepolia,
        5 => Network::EthereumGoerli,
        _ => Network::EthereumMainnet,
    })
}

/// Preserve an Ethereum fallback for chainless requests; otherwise use mainnet.
pub fn fallback_network(fallback: Network) -> Network {
    if fallback.chain_kind() == crate::types::chain_kind::ChainKind::Eth {
        fallback
    } else {
        Network::EthereumMainnet
    }
}
