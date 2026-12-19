//! Session-owned Monero subaddress ownership index.
//!
//! Data only: derivation and lookup live in `chain::xmr::subaddress`. Keeping the
//! storage type here lets `KeySession` carry the cache without a types -> chain
//! dependency.

use zeroize::Zeroize;

/// `(SUB_LOOKAHEAD_MAJOR + 1) * (SUB_LOOKAHEAD_MINOR + 1)` = 9 * 201.
pub(crate) const SUBADDRESS_CACHE_ENTRIES: usize = 1_809;

/// Compact ownership filter for the exact Monero subaddress lookahead window.
///
/// `hashes` is sorted; `indices` stores the matching cache index. A hash hit is
/// never trusted by itself: the chain layer recomputes and compares the full
/// 32-byte spend public key before returning ownership.
#[derive(Zeroize)]
pub(crate) struct MoneroSubaddressCache {
    pub(crate) hashes: [u32; SUBADDRESS_CACHE_ENTRIES],
    pub(crate) indices: [u16; SUBADDRESS_CACHE_ENTRIES],
}
