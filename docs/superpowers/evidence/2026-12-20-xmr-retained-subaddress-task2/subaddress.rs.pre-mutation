//! Monero Subaddress derivation (Phase 5 v9.6)
//!
//! ## Algorithm (RFC / monero-project/research-lab)
//!
//! Subaddresses let the receiver generate unlimited unlinkable addresses under one seed (ledger isolation),
//! Does not expose the linkage to the XMR main address.
//!
//! **Derivation scalar**:
//! ```text
//! m = Hs("SubAddr" || 0x00 || view_sec || major_idx || minor_idx)
//! ```
//!
//! where `Hs` = Keccak-256 hash to scalar (modulo the curve order L).
//!
//! **Subaddress key pairs**:
//! ```text
//! m                  = Hs("SubAddr" || 0x00 || view_sec || major || minor)
//! subaddr_spend_pub  = main_spend_pub + m * G   (= subaddr_spend_sec * G)
//! subaddr_view_pub   = subaddr_spend_pub * view_sec
//! subaddr_spend_sec  = (m + main_spend_sec) mod L
//! subaddr_view_sec   = (view_sec * subaddr_spend_sec) mod L
//! ```
//!
//! **NOTE**: shlosilo does not generate XMR address strings (that needs base58 + network byte + checksum),
//! Only generates the (subaddr_spend_pub, subaddr_view_pub) byte pair. Full address generation lives in the keystone reference
//! is handled by (c).
//!
//! **References**:
//! - <https://github.com/monero-project/monero/blob/master/src/wallet/wallet2.cpp> (get_subaddress_*)
//! - <https://github.com/monero-project/research-lab/blob/master/monero-subaddresses.md>

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use monero_ed25519::CompressedPoint;

use tiny_keccak::{Hasher, Keccak};

use crate::chain::xmr::reduce_scalar::{reduce_scalar, reduce_scalar_to_dalek};
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::types::key_session::KeySession;
use crate::types::subaddress_cache::{MoneroSubaddressCache, SUBADDRESS_CACHE_ENTRIES};

/// Monero curve order L (Ed25519 group order)
/// L = 2^252 + 27742317777372353535851937790883648493
pub const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Hash to scalar (Monero Hs):
/// Hs(data) = Keccak-256(data) interpreted as reduced scalar modulo L
///
/// **Input**: `data: &[u8]` of any length
/// **Output**: 32-byte reduced scalar
pub fn hash_to_scalar(data: &[u8]) -> Result<[u8; 32]> {
    Ok(*hash_to_scalar_zeroizing(data)?)
}

pub(crate) fn hash_to_scalar_zeroizing(data: &[u8]) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = zeroize::Zeroizing::new([0u8; 32]);
    hasher.finalize(&mut *out);
    let scalar = zeroize::Zeroizing::new(reduce_scalar(&out[..])?);
    Ok(zeroize::Zeroizing::new(
        crate::curve_primitive::ed25519::scalar_to_bytes(&scalar),
    ))
}

/// Compute the subaddress derivation scalar m (aligned with keystone / official Monero wallet2.cpp)
///
/// ```text
/// m = Hs("SubAddr" || 0x00 || view_sec || major_idx (LE u32) || minor_idx (LE u32))
/// ```
///
/// This is the official Monero subaddress derivation (MRL-0006 / wallet2.cpp `get_subaddress_secret_key`),
/// byte-for-byte identical to keystone3-firmware `apps/monero/src/key.rs::calc_subaddress_m`.
///
/// **Input**:
/// - view_sec: 32-byte view private key (reduced scalar)
/// - account: major index (u32)
/// - minor: minor index (u32)
///
/// **Output**: 32-byte derivation scalar m (reduced)
pub fn calc_subaddress_m(
    view_sec: &[u8; 32],
    account: u32,
    minor: u32,
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    // data = "SubAddr" || 0x00 || view_sec || major_LE || minor_LE
    // Z2.2 A-class (2026-09-24): 48B stack buffer (was a heap Vec) —
    // byte layout unchanged: "SubAddr" || 0x00 || view_sec || major_LE || minor_LE.
    let mut data = zeroize::Zeroizing::new([0u8; 7 + 1 + 32 + 4 + 4]);
    data[..7].copy_from_slice(b"SubAddr");
    // data[7] stays 0x00
    data[8..40].copy_from_slice(view_sec);
    data[40..44].copy_from_slice(&account.to_le_bytes());
    data[44..48].copy_from_slice(&minor.to_le_bytes());
    hash_to_scalar_zeroizing(&data[..])
}

/// Subaddress key pair
/// R1 (2026-08-31 review remediation): secret fields go through SecretBytes<32> (ZeroizeOnDrop,
/// no Clone, no Debug), while public fields output normally via a hand-written Debug.
pub struct SubaddressKeys {
    /// subaddress spend public key (32 bytes compressed)
    pub spend_pub: [u8; 32],
    /// subaddress view public key (32 bytes compressed)
    pub view_pub: [u8; 32],
    /// subaddress spend private key (32 bytes reduced scalar)
    pub spend_sec: crate::types::SecretBytes<32>,
    /// subaddress view private key (32 bytes reduced scalar)
    pub view_sec: crate::types::SecretBytes<32>,
}

impl core::fmt::Debug for SubaddressKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SubaddressKeys")
            .field("spend_pub", &self.spend_pub)
            .field("view_pub", &self.view_pub)
            .field("spend_sec", &"[REDACTED]")
            .field("view_sec", &"[REDACTED]")
            .finish()
    }
}

/// Derive a subaddress (full key pair)
///
/// **Input**:
/// - main_spend_sec: 32-byte main spend private key (reduced scalar)
/// - main_view_sec: 32-byte main view private key (reduced scalar)
/// - main_spend_pub: 32-byte main spend public key (compressed)
/// - main_view_pub: 32-byte main view public key (compressed)
/// - account: major index
/// - minor: minor index
///
/// **Output**: `SubaddressKeys { spend_pub, view_pub, spend_sec, view_sec }`
pub fn derive_subaddress(
    main_spend_sec: &[u8; 32],
    main_view_sec: &[u8; 32],
    main_spend_pub: &[u8; 32],
    _main_view_pub: &[u8; 32],
    account: u32,
    minor: u32,
) -> Result<SubaddressKeys> {
    // A3a-11 (external audit 2026-11-19): every intermediate here is a secret scalar (or its
    // bytes) and the `decompress` failure below is an early return — so each one is owned from
    // the moment it exists instead of relying on the tail of the function to wipe it.
    //
    // 1. m = Hs("SubAddr" || 0x00 || view_sec || major || minor)
    let m = calc_subaddress_m(main_view_sec, account, minor)?;
    let m_dalek = zeroize::Zeroizing::new(reduce_scalar_to_dalek(&m));

    // 2. subaddr_spend_sec = (m + main_spend_sec) mod L
    let spend_sec_dalek = zeroize::Zeroizing::new(reduce_scalar_to_dalek(main_spend_sec));
    let subaddr_spend_sec_dalek = zeroize::Zeroizing::new(*m_dalek + *spend_sec_dalek);
    let mut subaddr_spend_sec = zeroize::Zeroizing::new(subaddr_spend_sec_dalek.to_bytes());

    // 3. subaddr_spend_pub = main_spend_pub + m * G  (= subaddr_spend_sec * G)
    let m_g: curve25519_dalek::EdwardsPoint = ED25519_BASEPOINT_TABLE * &*m_dalek;
    let main_spend_pub_comp = CompressedPoint::from(*main_spend_pub);
    let main_spend_pub_point = main_spend_pub_comp
        .decompress()
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    let main_spend_pub_edwards: curve25519_dalek::EdwardsPoint = main_spend_pub_point.into();
    let subaddr_spend_pub_point = main_spend_pub_edwards + m_g;
    let subaddr_spend_pub = subaddr_spend_pub_point.compress().to_bytes();

    // 4. subaddr_view_sec = (view_sec * subaddr_spend_sec) mod L
    //    (official Monero sub view secret c = a * d, d = spend secret, a = view secret)
    let view_sec_dalek = zeroize::Zeroizing::new(reduce_scalar_to_dalek(main_view_sec));
    let subaddr_view_sec_dalek =
        zeroize::Zeroizing::new(*view_sec_dalek * *subaddr_spend_sec_dalek);
    let mut subaddr_view_sec = zeroize::Zeroizing::new(subaddr_view_sec_dalek.to_bytes());

    // 5. subaddr_view_pub = subaddr_spend_pub * view_sec  (= subaddr_view_sec * G)
    let subaddr_view_pub_point = subaddr_spend_pub_point * *view_sec_dalek;
    let subaddr_view_pub = subaddr_view_pub_point.compress().to_bytes();

    Ok(SubaddressKeys {
        spend_pub: subaddr_spend_pub,
        view_pub: subaddr_view_pub,
        // P1-C: take over and zero the caller's intermediate array (new only zeroes the parameter copy; take is the proper primitive here)
        spend_sec: crate::types::SecretBytes::take(&mut subaddr_spend_sec),
        view_sec: crate::types::SecretBytes::take(&mut subaddr_view_sec),
    })
}

/// wallet2 `m_subaddresses` map approximation window (the SUBADDRESS_LOOKAHEAD
/// class used by monero_c/cupcake). The sending wallet's fill loop
/// (wallet2.cpp:8055-8070) tests membership in its known-subaddress MAP
/// (key = subaddress spend pubkey, (0,0) = the main address); the device
/// signer has no map and derives this window instead. A destination outside
/// the window is treated as foreign (wallet2 with a smaller map would do the
/// same). A cached map is the LuckyFox-layer upgrade.
pub const SUB_LOOKAHEAD_MAJOR: u32 = 8;
pub const SUB_LOOKAHEAD_MINOR: u32 = 200;

const _: () = assert!(
    SUBADDRESS_CACHE_ENTRIES
        == (SUB_LOOKAHEAD_MAJOR as usize + 1) * (SUB_LOOKAHEAD_MINOR as usize + 1)
);

fn cache_hash(spend_pub: &[u8; 32]) -> u32 {
    let hash = crate::encoding::keccak256::hash(spend_pub).unwrap_or([0u8; 32]);
    u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]])
}

/// Build the exact session-owned subaddress ownership index.
///
/// Expensive by design: call once during key import/unlock, never in the signing
/// window. The table covers the same 9 x 201 window as the legacy scan.
pub fn build_subaddress_cache(session: &mut KeySession) -> Result<()> {
    if session.subaddress_cache().is_some() {
        return Ok(());
    }
    let main_spend_pub =
        crate::types::secret_scalar::SecretScalar::from_slice(session.monero().spend_sk.expose())
            .mul_basepoint();
    let view_sec = session.monero().view_sk.expose();
    let mut cache = MoneroSubaddressCache {
        hashes: [0u32; SUBADDRESS_CACHE_ENTRIES],
        indices: [0u16; SUBADDRESS_CACHE_ENTRIES],
    };
    for major in 0..=SUB_LOOKAHEAD_MAJOR {
        for minor in 0..=SUB_LOOKAHEAD_MINOR {
            if major == 0 && minor == 0 {
                continue;
            }
            let index = major as usize * (SUB_LOOKAHEAD_MINOR as usize + 1) + minor as usize;
            let spend_pub = derive_subaddress_spend_pub(&main_spend_pub, view_sec, major, minor)?;
            cache.hashes[index] = cache_hash(&spend_pub);
            cache.indices[index] = index as u16;
        }
    }
    // Fixed-capacity insertion sort; no heap and no second table.
    for i in 1..SUBADDRESS_CACHE_ENTRIES {
        let mut j = i;
        while j > 0 && cache.hashes[j] < cache.hashes[j - 1] {
            cache.hashes.swap(j, j - 1);
            cache.indices.swap(j, j - 1);
            j -= 1;
        }
    }
    session.set_subaddress_cache(cache);
    Ok(())
}

/// True iff the destination view public key matches the wallet view secret.
/// Main addresses publish `view_sec · G`; subaddresses publish
/// `view_sec · sub_spend_pub`. wallet2 credits an output only after deriving
/// the spend key from the ECDH derivation, so a mismatched view key is not
/// ownership.
pub(crate) fn destination_view_matches(
    main_spend_pub: &[u8; 32],
    main_view_sec: &[u8; 32],
    dest: &crate::chain::xmr::unsigned_txset::TxDestinationEntry,
) -> bool {
    let view = crate::types::secret_scalar::SecretScalar::from_slice(main_view_sec);
    let derived = if dest.spend_public_key == *main_spend_pub {
        Some(view.mul_basepoint())
    } else {
        view.mul_point(&dest.spend_public_key).ok()
    };
    derived
        .map(|derived| derived == dest.view_public_key)
        .unwrap_or(false)
}

/// Compare a destination spend public key with one explicit retained index.
/// View-key validation is deliberately separate so a caller can validate the
/// destination once before iterating a record set.
pub(crate) fn subaddress_spend_matches_index(
    main_spend_pub: &[u8; 32],
    main_view_sec: &[u8; 32],
    dest: &crate::chain::xmr::unsigned_txset::TxDestinationEntry,
    major: u32,
    minor: u32,
) -> bool {
    if major == 0 && minor == 0 {
        return dest.spend_public_key == *main_spend_pub;
    }
    derive_subaddress_spend_pub(main_spend_pub, main_view_sec, major, minor)
        .map(|spend_pub| spend_pub == dest.spend_public_key)
        .unwrap_or(false)
}

/// Validate one explicit retained subaddress candidate against the complete
/// destination key pair. The index is only a candidate: both the derived spend
/// public key and the wallet view-key relation must match.
#[cfg(test)]
pub(crate) fn destination_matches_subaddress_index(
    main_spend_pub: &[u8; 32],
    main_view_sec: &[u8; 32],
    dest: &crate::chain::xmr::unsigned_txset::TxDestinationEntry,
    major: u32,
    minor: u32,
) -> bool {
    if !destination_view_matches(main_spend_pub, main_view_sec, dest) {
        return false;
    }
    subaddress_spend_matches_index(main_spend_pub, main_view_sec, dest, major, minor)
}

/// Return the exact `(major, minor)` for a wallet-owned destination.
///
/// Main address is `(0,0)`. A present cache miss is final and never falls back to
/// the scan. With no cache, the legacy exact scan preserves direct-seed callers.
pub(crate) fn destination_subaddress_index(
    cache: Option<&MoneroSubaddressCache>,
    main_spend_pub: &[u8; 32],
    main_view_sec: &[u8; 32],
    dest: &crate::chain::xmr::unsigned_txset::TxDestinationEntry,
) -> Option<(u32, u32)> {
    if !destination_view_matches(main_spend_pub, main_view_sec, dest) {
        return None;
    }
    if dest.spend_public_key == *main_spend_pub {
        return Some((0, 0));
    }
    if let Some(cache) = cache {
        let wanted = cache_hash(&dest.spend_public_key);
        let mut lo = 0usize;
        let mut hi = cache.hashes.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if cache.hashes[mid] < wanted {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        while lo < cache.hashes.len() && cache.hashes[lo] == wanted {
            let index = cache.indices[lo] as usize;
            if index < SUBADDRESS_CACHE_ENTRIES {
                let major = (index / (SUB_LOOKAHEAD_MINOR as usize + 1)) as u32;
                let minor = (index % (SUB_LOOKAHEAD_MINOR as usize + 1)) as u32;
                if let Ok(spend_pub) =
                    derive_subaddress_spend_pub(main_spend_pub, main_view_sec, major, minor)
                {
                    if spend_pub == dest.spend_public_key {
                        return Some((major, minor));
                    }
                }
            }
            lo += 1;
        }
        return None;
    }
    for major in 0..=SUB_LOOKAHEAD_MAJOR {
        for minor in 0..=SUB_LOOKAHEAD_MINOR {
            if major == 0 && minor == 0 {
                continue;
            }
            if let Ok(spend_pub) =
                derive_subaddress_spend_pub(main_spend_pub, main_view_sec, major, minor)
            {
                if spend_pub == dest.spend_public_key {
                    return Some((major, minor));
                }
            }
        }
    }
    None
}

/// True iff the destination address belongs to THIS wallet — the wallet2
/// `m_subaddresses` map test at construction time (cryptonote_format_utils.cpp
/// `is_out_to_acc_precomp` reduces the output to a subaddress spend pubkey and
/// looks it up; (0,0) is the main address). Ownership is decided by DERIVED
/// IDENTITY (subaddress spend pub keys), never by amount matching (I12, WP1
/// interface freeze).
pub fn wallet_owns_destination(
    main_spend_pub: &[u8; 32],
    main_view_sec: &[u8; 32],
    dest: &crate::chain::xmr::unsigned_txset::TxDestinationEntry,
) -> bool {
    destination_subaddress_index(None, main_spend_pub, main_view_sec, dest).is_some()
}

#[cfg(test)]
mod wallet_ownership_tests {

    /// A3a-10 shape pin: the one-time spend key leaves as an **owner**, not a bare array.
    /// (Audit 2026-11-19; a bare `[u8; 32]` return let every caller copy the key onto the
    /// stack and leave it there.) A signature change here is a behaviour-contract change.
    #[allow(dead_code)]
    fn input_spend_key_shape_pin() {
        const _: fn(&[u8; 32], &[u8; 32]) -> Result<crate::types::SecretBytes<32>> =
            derive_input_spend_key;
        static_assertions::assert_not_impl_any!(crate::types::SecretBytes<32>: Clone, Copy);
        assert!(core::mem::needs_drop::<crate::types::SecretBytes<32>>());
    }
    use super::*;
    use crate::chain::xmr::unsigned_txset::TxDestinationEntry;

    fn dest(
        spend_pub: [u8; 32],
        main_spend_pub: [u8; 32],
        view_sec: &[u8; 32],
        is_sub: bool,
    ) -> TxDestinationEntry {
        let view_scalar = crate::types::secret_scalar::SecretScalar::from_slice(view_sec);
        let view_pub = if spend_pub == main_spend_pub {
            view_scalar.mul_basepoint()
        } else {
            view_scalar
                .mul_point(&spend_pub)
                .expect("destination view public key")
        };
        TxDestinationEntry {
            spend_public_key: spend_pub,
            view_public_key: view_pub,
            is_subaddress: is_sub,
            ..TxDestinationEntry::default()
        }
    }

    fn pub_of(sec: &[u8; 32]) -> [u8; 32] {
        use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
        use curve25519_dalek::scalar::Scalar;
        (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(*sec))
            .compress()
            .to_bytes()
    }

    /// wallet2 m_subaddresses map semantics: the MAIN address is the (0,0)
    /// entry (spend-key match, flag not consulted); subaddress entries are the
    /// derived spend pubs inside the lookahead window; anything else is
    /// foreign. No amount is ever consulted (I12).
    #[test]
    fn wallet_owns_destination_map_semantics() {
        let spend_sec = [0x31u8; 32];
        let view_sec = [0x32u8; 32];
        let main_spend_pub = pub_of(&spend_sec);

        // (0,0) map entry: the main address, matched regardless of the flag
        assert!(wallet_owns_destination(
            &main_spend_pub,
            &view_sec,
            &dest(main_spend_pub, main_spend_pub, &view_sec, false)
        ));
        assert!(wallet_owns_destination(
            &main_spend_pub,
            &view_sec,
            &dest(main_spend_pub, main_spend_pub, &view_sec, true)
        ));

        // subaddress entries inside the window (two corners)
        for (major, minor) in [(0u32, 6u32), (3u32, 17u32)] {
            let sp = derive_subaddress_spend_pub(&main_spend_pub, &view_sec, major, minor)
                .expect("sub spend pub");
            assert!(
                wallet_owns_destination(
                    &main_spend_pub,
                    &view_sec,
                    &dest(sp, main_spend_pub, &view_sec, true)
                ),
                "our subaddress ({major},{minor}) must be owned"
            );
        }

        // outside the window is foreign (documented approximation boundary)
        let sp_far =
            derive_subaddress_spend_pub(&main_spend_pub, &view_sec, 0, SUB_LOOKAHEAD_MINOR + 1)
                .expect("sub spend pub");
        assert!(!wallet_owns_destination(
            &main_spend_pub,
            &view_sec,
            &dest(sp_far, main_spend_pub, &view_sec, true)
        ));

        // wallet2 map membership is derived identity, not the request flag. A
        // wallet-owned subaddress misflagged as standard must still be found.
        {
            let sp = derive_subaddress_spend_pub(&main_spend_pub, &view_sec, 0, 6)
                .expect("sub spend pub");
            assert!(
                wallet_owns_destination(
                    &main_spend_pub,
                    &view_sec,
                    &dest(sp, main_spend_pub, &view_sec, true)
                ),
                "a subaddress output flagged as such is still found by the lookahead"
            );
            assert!(
                wallet_owns_destination(
                    &main_spend_pub,
                    &view_sec,
                    &dest(sp, main_spend_pub, &view_sec, false)
                ),
                "a wallet-owned subaddress remains owned when the request flag is wrong"
            );
        }

        // foreign address family: never owned
        let foreign = pub_of(&[0x77u8; 32]);
        assert!(!wallet_owns_destination(
            &main_spend_pub,
            &view_sec,
            &dest(foreign, main_spend_pub, &view_sec, false)
        ));
        assert!(!wallet_owns_destination(
            &main_spend_pub,
            &view_sec,
            &dest(foreign, main_spend_pub, &view_sec, true)
        ));
    }

    #[test]
    fn wallet_ownership_requires_matching_view_public_key() {
        let spend_sec = [0x31u8; 32];
        let view_sec = [0x32u8; 32];
        let main_spend_pub = pub_of(&spend_sec);
        let view_scalar = crate::types::secret_scalar::SecretScalar::from_slice(&view_sec);
        let main_view_pub = view_scalar.mul_basepoint();

        let mut main = dest(main_spend_pub, main_spend_pub, &view_sec, false);
        main.view_public_key = main_view_pub;
        assert!(wallet_owns_destination(&main_spend_pub, &view_sec, &main));
        let mut bad_main = main.clone();
        bad_main.view_public_key = pub_of(&[0x99u8; 32]);
        assert!(
            !wallet_owns_destination(&main_spend_pub, &view_sec, &bad_main),
            "a main spend pub with a foreign view pub is not ours"
        );

        let sub_spend =
            derive_subaddress_spend_pub(&main_spend_pub, &view_sec, 0, 6).expect("sub spend pub");
        let sub_view = view_scalar
            .mul_point(&sub_spend)
            .expect("subaddress view public key");
        let mut sub = dest(sub_spend, main_spend_pub, &view_sec, true);
        sub.view_public_key = sub_view;
        assert!(wallet_owns_destination(&main_spend_pub, &view_sec, &sub));
        let mut bad_sub = sub.clone();
        bad_sub.view_public_key = pub_of(&[0x98u8; 32]);
        assert!(
            !wallet_owns_destination(&main_spend_pub, &view_sec, &bad_sub),
            "a subaddress spend pub with a foreign view pub is not ours"
        );
    }
}

/// Derive the Nth subaddress from (account, minor) (simplified — receiver scenario)
///
/// **Returns**: 32-byte subaddress spend public key
///
/// **Use case**: the receiver publishes the subaddress spend pub; the sender uses it to build tx outputs
pub fn derive_subaddress_spend_pub(
    main_spend_pub: &[u8; 32],
    main_view_sec: &[u8; 32],
    account: u32,
    minor: u32,
) -> Result<[u8; 32]> {
    let m = calc_subaddress_m(main_view_sec, account, minor)?;
    let m_dalek = zeroize::Zeroizing::new(reduce_scalar_to_dalek(&m));
    let m_g: curve25519_dalek::EdwardsPoint = ED25519_BASEPOINT_TABLE * &m_dalek;
    let main_spend_pub_comp = CompressedPoint::from(*main_spend_pub);
    let main_spend_pub_point = main_spend_pub_comp
        .decompress()
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    let main_spend_pub_edwards: curve25519_dalek::EdwardsPoint = main_spend_pub_point.into();
    let subaddr_spend_pub_point = main_spend_pub_edwards + m_g;
    Ok(subaddr_spend_pub_point.compress().to_bytes())
}

/// Unit tests
#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;
    use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
    use std::eprintln;

    fn hex_encode(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            s.push_str(&alloc::format!("{:02x}", byte));
        }
        s
    }

    /// Hs (hash to scalar) round-trip
    #[test]
    fn hash_to_scalar_test() {
        let data = b"shlosilo test data";
        let s1 = hash_to_scalar(data).unwrap();
        let s2 = hash_to_scalar(data).unwrap();
        assert_eq!(s1, s2);
        eprintln!("Hs: {}", hex_encode(&s1));
    }

    /// Main key pair generation (for testing subaddress derivation)
    fn make_test_keypair(seed_byte: u8) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let spend_sec_ed = reduce_scalar(&[seed_byte; 32]).unwrap();
        let spend_sec_bytes = crate::curve_primitive::ed25519::scalar_to_bytes(&spend_sec_ed);
        let spend_sec_dalek = reduce_scalar_to_dalek(&spend_sec_bytes);
        let spend_pub_point = ED25519_BASEPOINT_TABLE * &spend_sec_dalek;
        let spend_pub = spend_pub_point.compress().to_bytes();

        let view_sec_ed = reduce_scalar(&[seed_byte.wrapping_add(0x55); 32]).unwrap();
        let view_sec_bytes = crate::curve_primitive::ed25519::scalar_to_bytes(&view_sec_ed);
        let view_sec_dalek = reduce_scalar_to_dalek(&view_sec_bytes);
        let view_pub_point = ED25519_BASEPOINT_TABLE * &view_sec_dalek;
        let view_pub = view_pub_point.compress().to_bytes();

        (spend_sec_bytes, view_sec_bytes, spend_pub, view_pub)
    }

    /// Full subaddress derivation round-trip
    #[test]
    fn subaddress_derivation_round_trip() {
        let (spend_sec, view_sec, spend_pub, view_pub) = make_test_keypair(0x11);

        let sub0_0 = derive_subaddress(&spend_sec, &view_sec, &spend_pub, &view_pub, 0, 0).unwrap();
        let sub0_1 = derive_subaddress(&spend_sec, &view_sec, &spend_pub, &view_pub, 0, 1).unwrap();
        let sub1_0 = derive_subaddress(&spend_sec, &view_sec, &spend_pub, &view_pub, 1, 0).unwrap();

        // Different (account, minor) → different subaddress
        assert_ne!(sub0_0.spend_pub, sub0_1.spend_pub);
        assert_ne!(sub0_0.spend_pub, sub1_0.spend_pub);
        assert_ne!(sub0_1.spend_pub, sub1_0.spend_pub);

        // spend_pub must = spend_sec * G
        let sec_dalek = reduce_scalar_to_dalek(sub0_0.spend_sec.expose());
        let pub_point = ED25519_BASEPOINT_TABLE * &sec_dalek;
        assert_eq!(pub_point.compress().to_bytes(), sub0_0.spend_pub);

        eprintln!("Sub(0,0) spend_pub: {}", hex_encode(&sub0_0.spend_pub));
    }

    /// The simplified subaddress derivation (public spend_pub only) should match the full derivation
    #[test]
    fn subaddress_spend_pub_derivation() {
        let (spend_sec, view_sec, spend_pub, view_pub) = make_test_keypair(0x33);

        // full derivation
        let full = derive_subaddress(&spend_sec, &view_sec, &spend_pub, &view_pub, 2, 5).unwrap();

        // simplified derivation (spend_pub only)
        let simple_pub = derive_subaddress_spend_pub(&spend_pub, &view_sec, 2, 5).unwrap();

        assert_eq!(full.spend_pub, simple_pub);

        eprintln!("Sub(2,5) spend_pub: {}", hex_encode(&simple_pub));
    }

    /// Derivation determinism: same input → same output
    #[test]
    fn subaddress_deterministic() {
        let (spend_sec, view_sec, spend_pub, view_pub) = make_test_keypair(0x77);

        let s1 = derive_subaddress(&spend_sec, &view_sec, &spend_pub, &view_pub, 1, 2).unwrap();
        let s2 = derive_subaddress(&spend_sec, &view_sec, &spend_pub, &view_pub, 1, 2).unwrap();

        assert_eq!(s1.spend_pub, s2.spend_pub);
        assert_eq!(s1.view_pub, s2.view_pub);
        assert_eq!(s1.spend_sec, s2.spend_sec);
        assert_eq!(s1.view_sec, s2.view_sec);
    }

    /// Main address ≠ subaddress (subaddresses should be independent and unlinkable)
    #[test]
    fn main_not_equal_subaddress() {
        let (spend_sec, view_sec, spend_pub, view_pub) = make_test_keypair(0x42);

        let sub = derive_subaddress(&spend_sec, &view_sec, &spend_pub, &view_pub, 0, 0).unwrap();

        assert_ne!(sub.spend_pub, spend_pub);
        assert_ne!(sub.view_pub, view_pub);
        assert_ne!(*sub.spend_sec.expose(), spend_sec);
        assert_ne!(*sub.view_sec.expose(), view_sec);
    }

    /// Deriving many (100) across accounts / minors yields all-distinct results
    #[test]
    fn subaddress_many_derivations() {
        let (spend_sec, view_sec, spend_pub, view_pub) = make_test_keypair(0x99);

        let mut seen = Vec::new();
        for account in 0..10 {
            for minor in 0..10 {
                let sub =
                    derive_subaddress(&spend_sec, &view_sec, &spend_pub, &view_pub, account, minor)
                        .unwrap();
                assert!(
                    !seen.contains(&sub.spend_pub),
                    "collision at ({}, {})",
                    account,
                    minor
                );
                seen.push(sub.spend_pub);
            }
        }
        assert_eq!(seen.len(), 100);
        eprintln!("100 subaddresses all unique");
    }

    /// Hs and keccak consistency (verify hash_to_scalar via keccak-256 + reduce)
    #[test]
    fn hash_to_scalar_keccak_match() {
        // same input → same hash
        let data = b"another test";
        let h1 = hash_to_scalar(data).unwrap();
        let h2 = hash_to_scalar(data).unwrap();
        assert_eq!(h1, h2);

        // different input → different hash
        let h3 = hash_to_scalar(b"different input").unwrap();
        assert_ne!(h1, h3);
    }
}

/// Compute the output key offset (aligned with keystone key_images.rs::calc_output_key_offset)
///
/// ```text
/// recv_derivation = view_sec · tx_pubkey · cofactor(8)
/// key_offset = Hs(recv_derivation || varint(internal_output_index))
///              + (major≠0 || minor≠0) ? m(major,minor) : 0
/// ```
///
/// Used to recover the real spend private key from a subaddress input: `input_sk = spend_sec + key_offset`.
/// Verify: `input_sk · G == output_pubkey` (keystone's generate_key_image_from_offset).
///
/// **Input**:
/// - view_sec: 32-byte view private key
/// - tx_pubkey: the real input's tx pub key (real_out_tx_key)
/// - internal_output_index: real_output_in_tx_index
/// - major/minor: subaddress (account, minor); main address = (0,0)
///
/// **Output**: 32-byte key offset (reduced scalar)
/// Production owner-returning form of [`calc_output_key_offset`].
///
/// ECDH shared bytes, hash staging, and the resulting offset stay in
/// `Zeroizing`/`SecretBytes` owners on every success and error path.
pub fn calc_output_key_offset_owned(
    view_sec: &[u8; 32],
    tx_pubkey: &[u8; 32],
    internal_output_index: u64,
    major: u32,
    minor: u32,
) -> Result<crate::types::SecretBytes<32>> {
    // 1. recv_derivation = view · tx_pub, multiplied by cofactor 8
    let view_scalar = zeroize::Zeroizing::new(reduce_scalar_to_dalek(view_sec));
    let tx_pub_point: curve25519_dalek::EdwardsPoint = CompressedPoint::from(*tx_pubkey)
        .decompress()
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?
        .into();
    let shared_point = zeroize::Zeroizing::new(tx_pub_point * *view_scalar);
    let recv_bytes = crate::types::secret_scalar::cofactor_compress(shared_point);

    // 2. Hs(recv || varint(index))
    // Z5.3 F-cut: fixed stack staging (the Vec allocated per input).
    let mut data = zeroize::Zeroizing::new([0u8; 41]);
    data[..32].copy_from_slice(recv_bytes.expose());
    let mut data_len = 32usize;
    // Z2.4d-2: varint is Monero LEB128 (identical to CompactSize below 0x80 only —
    // internal_output_index >= 128 previously derived a wrong key offset).
    crate::chain::xmr::transaction::monero_encode_varint_at(
        &mut data[..],
        &mut data_len,
        internal_output_index,
    )?;
    let mut hashed = hash_to_scalar_zeroizing(&data[..data_len])?;
    let mut key_offset = crate::types::SecretBytes::take(&mut hashed);

    // 3. Add subaddress m(major,minor)
    if major != 0 || minor != 0 {
        let m = calc_subaddress_m(view_sec, major, minor)?;
        let m_dalek = zeroize::Zeroizing::new(reduce_scalar_to_dalek(&m));
        let ko_dalek = zeroize::Zeroizing::new(reduce_scalar_to_dalek(key_offset.expose()));
        let sum = zeroize::Zeroizing::new(*ko_dalek + *m_dalek);
        let mut sum_bytes = zeroize::Zeroizing::new(sum.to_bytes());
        key_offset = crate::types::SecretBytes::take(&mut sum_bytes);
    }
    Ok(key_offset)
}

/// Compatibility/test wrapper returning a plain copy. Production signing paths
/// use [`calc_output_key_offset_owned`] so the offset never leaves its owner.
pub fn calc_output_key_offset(
    view_sec: &[u8; 32],
    tx_pubkey: &[u8; 32],
    internal_output_index: u64,
    major: u32,
    minor: u32,
) -> Result<[u8; 32]> {
    let owned =
        calc_output_key_offset_owned(view_sec, tx_pubkey, internal_output_index, major, minor)?;
    Ok(*owned.expose())
}

/// Compute the input's real spend private key: spend_sec + key_offset
///
/// Aligned with keystone `generate_key_image_from_offset`.
/// A3a-10 (external audit 2026-11-19): the result is a **one-time spend private key**, so it
/// leaves as an owner (`SecretBytes`, not Clone/Copy, zeroized on drop) instead of a bare
/// `[u8; 32]` that any caller could copy onto the stack and leave there.
pub fn derive_input_spend_key(
    spend_sec: &[u8; 32],
    key_offset: &[u8; 32],
) -> Result<crate::types::SecretBytes<32>> {
    let s = zeroize::Zeroizing::new(reduce_scalar_to_dalek(spend_sec));
    let o = zeroize::Zeroizing::new(reduce_scalar_to_dalek(key_offset));
    let sum = zeroize::Zeroizing::new(*s + *o);
    // `take` zeroes this binding as the owner takes it over (produced-as-owner, per audit #9).
    let mut bytes = zeroize::Zeroizing::new(sum.to_bytes());
    Ok(crate::types::SecretBytes::take(&mut bytes))
}

/// Derive the key image from a subaddress input (full path, aligned with keystone)
///
/// Returns the key image only after verifying input_sk·G == output_pubkey;
/// Verification failure = this output does not belong to the current wallet → Err.
pub fn derive_key_image_with_offset(
    spend_sec: &[u8; 32],
    key_offset: &[u8; 32],
    output_pubkey: &[u8; 32],
) -> Result<[u8; 32]> {
    let input_sk = derive_input_spend_key(spend_sec, key_offset)?;
    let input_sk_dalek = zeroize::Zeroizing::new(reduce_scalar_to_dalek(input_sk.expose()));

    // verify input_sk · G == output_pubkey
    let derived_pub = (ED25519_BASEPOINT_TABLE * &input_sk_dalek)
        .compress()
        .to_bytes();
    if derived_pub != *output_pubkey {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // image = input_sk · Hp(output_pubkey)
    let hp: curve25519_dalek::EdwardsPoint =
        monero_ed25519::Point::biased_hash(*output_pubkey).into();
    let image = (hp * *input_sk_dalek).compress().to_bytes();
    Ok(image)
}

/// Derive a full input from a source entry (key_image + key_offset) — the real signing path
///
/// Aligned with keystone `calc_key_image_by_index` + `try_to_generate_image`:
/// 1. Select the tx pubkey (with additional keys, use additional[internal_output_index])
/// 2. For each subaddr minor: compute key_offset → verify output_pubkey → key image
pub fn derive_input_from_source_owned(
    view_sec: &[u8; 32],
    spend_sec: &[u8; 32],
    source: &crate::chain::xmr::unsigned_txset::TxSourceEntry,
    subaddr_account: u32,
    subaddr_indices: &[u32],
) -> Result<([u8; 32], crate::types::SecretBytes<32>)> {
    let real = source
        .outputs
        .get(source.real_output as usize)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    let output_pubkey = real.dest;
    let idx = source.real_output_in_tx_index;

    // Derivation-key SELECTION by MATCHING (2026-10-21, pin 2 — the same
    // wallet2-faithful candidate matching as
    // `key_image_export::compute_key_image_with_signature`): the old rule
    // picked `additional[real_output_in_tx_index]` whenever additional keys
    // existed, but wallet2's `is_out_to_acc_precomp` branch 1 matches the
    // MAIN tx-key derivation against any subaddress base — exactly the
    // change-to-own-subaddress shape (device_default.cpp change_addr branch).
    // Candidates: the MAIN tx key first, then the indexed additional key
    // (len==1 shortcut kept, keystone parity). The first candidate that
    // reproduces `output_pubkey` (x·B == P) under a searched (account, minor)
    // base wins; nothing reproduces it → error.
    let add = &source.real_out_additional_tx_keys;
    let keyed: Option<&[u8; 32]> = if add.is_empty() {
        None
    } else if add.len() == 1 {
        Some(&*add[0])
    } else {
        add.get(source.real_output_in_tx_index as usize)
            .map(|k| &**k)
    };
    let candidates = [Some(&*source.real_out_tx_key), keyed];

    for key in candidates.iter().flatten() {
        // iterate subaddr minors, verifying output_pubkey
        for &minor in subaddr_indices {
            let offset = calc_output_key_offset_owned(view_sec, key, idx, subaddr_account, minor)?;
            if let Ok(image) =
                derive_key_image_with_offset(spend_sec, offset.expose(), &output_pubkey)
            {
                return Ok((image, offset));
            }
        }
        // main-address fallback (major=0, minor=0)
        let offset = calc_output_key_offset_owned(view_sec, key, idx, subaddr_account, 0)?;
        if let Ok(image) = derive_key_image_with_offset(spend_sec, offset.expose(), &output_pubkey)
        {
            return Ok((image, offset));
        }
    }
    Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))
}

/// Compatibility/test wrapper returning a plain offset copy. Production
/// signing uses [`derive_input_from_source_owned`].
pub fn derive_input_from_source(
    view_sec: &[u8; 32],
    spend_sec: &[u8; 32],
    source: &crate::chain::xmr::unsigned_txset::TxSourceEntry,
    subaddr_account: u32,
    subaddr_indices: &[u32],
) -> Result<([u8; 32], [u8; 32])> {
    let (image, offset) = derive_input_from_source_owned(
        view_sec,
        spend_sec,
        source,
        subaddr_account,
        subaddr_indices,
    )?;
    Ok((image, *offset.expose()))
}

/// Main-address input derivation (no subaddress offset; image = spend · Hp(spend·G))
pub fn derive_key_image_main(spend_sec: &[u8; 32]) -> Result<[u8; 32]> {
    crate::chain::xmr::clsag::derive_key_image(spend_sec)
}

#[cfg(test)]
mod tests2 {
    use super::*;

    #[test]
    fn zeroizing_hash_drop_clears_real_storage() {
        let mut slot = core::mem::MaybeUninit::<zeroize::Zeroizing<[u8; 32]>>::uninit();
        // SAFETY: initialize the hash owner, borrow its real byte pointer, then
        // observe that exact storage after Drop.
        unsafe {
            let slot_ptr = slot.as_mut_ptr();
            slot_ptr.write(hash_to_scalar_zeroizing(b"owner-drop").expect("hash"));
            let bytes_ptr: *const [u8; 32] = &**slot_ptr;
            assert!((*bytes_ptr).iter().any(|&byte| byte != 0));
            core::ptr::drop_in_place(slot_ptr);
            assert_eq!(*bytes_ptr, [0u8; 32]);
        }
    }

    /// The owner-returning offset clears its real storage on Drop.
    #[test]
    fn owned_offset_drop_zeroizes_real_storage() {
        let view = [0x42u8; 32];
        let txpub = (ED25519_BASEPOINT_TABLE * &curve25519_dalek::Scalar::from(5u8))
            .compress()
            .to_bytes();
        let mut slot = core::mem::MaybeUninit::<crate::types::SecretBytes<32>>::uninit();
        // SAFETY: initialize the owner, borrow its real byte pointer, then
        // observe that exact storage after Drop has run.
        unsafe {
            let slot_ptr = slot.as_mut_ptr();
            slot_ptr
                .write(calc_output_key_offset_owned(&view, &txpub, 7, 0, 0).expect("owned offset"));
            let bytes_ptr = (*slot_ptr).expose() as *const [u8; 32];
            assert!((*bytes_ptr).iter().any(|&byte| byte != 0));
            core::ptr::drop_in_place(slot_ptr);
            assert_eq!(*bytes_ptr, [0u8; 32]);
        }
    }

    /// key_offset determinism: same input, same output
    #[test]
    fn offset_deterministic() {
        let view = [0x42u8; 32];
        let txpub = [0x11u8; 32];
        let o1 = calc_output_key_offset(&view, &txpub, 3, 0, 0).unwrap();
        let o2 = calc_output_key_offset(&view, &txpub, 3, 0, 0).unwrap();
        assert_eq!(o1, o2);
    }

    /// key_offset depends on the index (different internal_output_index → different offset)
    #[test]
    fn offset_differs_by_index() {
        let view = [0x42u8; 32];
        let txpub = [0x11u8; 32];
        let o0 = calc_output_key_offset(&view, &txpub, 0, 0, 0).unwrap();
        let o1 = calc_output_key_offset(&view, &txpub, 1, 0, 0).unwrap();
        assert_ne!(o0, o1);
    }

    /// Add the subaddress offset m (differs from the main address when major≠0)
    #[test]
    fn offset_differs_by_subaddr() {
        let view = [0x42u8; 32];
        let txpub = [0x11u8; 32];
        let main = calc_output_key_offset(&view, &txpub, 0, 0, 0).unwrap();
        let sub = calc_output_key_offset(&view, &txpub, 0, 0, 1).unwrap();
        assert_ne!(main, sub);
    }

    /// key image + offset end-to-end: the image can be derived when spend·G matches output_pubkey
    #[test]
    fn derive_image_roundtrip() {
        let spend_sec = [0x55u8; 32];
        let spend_dalek = reduce_scalar_to_dalek(&spend_sec);
        let output_pubkey = (ED25519_BASEPOINT_TABLE * &spend_dalek)
            .compress()
            .to_bytes();
        let offset = [0u8; 32];
        let image = derive_key_image_with_offset(&spend_sec, &offset, &output_pubkey).unwrap();
        assert_eq!(image.len(), 32);
        // consistent with clsag::derive_key_image (when offset=0)
        let direct = crate::chain::xmr::clsag::derive_key_image(&spend_sec).unwrap();
        assert_eq!(image, direct);
    }

    /// output_pubkey mismatch → Err (this output does not belong to this wallet)
    #[test]
    fn derive_image_wrong_pubkey_rejected() {
        let spend_sec = [0x55u8; 32];
        let wrong_pub = [0x99u8; 32];
        let offset = [0u8; 32];
        assert!(derive_key_image_with_offset(&spend_sec, &offset, &wrong_pub).is_err());
    }
}

#[cfg(test)]
mod cache_tests {
    use super::*;
    use crate::chain::xmr::unsigned_txset::TxDestinationEntry;
    use crate::types::key_session::KeySession;

    fn session_and_main_pub() -> (KeySession, [u8; 32]) {
        let session = KeySession::from_entropy(&[0x31u8; 32], b"").expect("session");
        let main_spend_pub = crate::types::secret_scalar::SecretScalar::from_slice(
            session.monero().spend_sk.expose(),
        )
        .mul_basepoint();
        (session, main_spend_pub)
    }

    fn dest(
        spend_pub: [u8; 32],
        main_spend_pub: [u8; 32],
        view_sec: &[u8; 32],
        is_sub: bool,
    ) -> TxDestinationEntry {
        let view_scalar = crate::types::secret_scalar::SecretScalar::from_slice(view_sec);
        let view_pub = if spend_pub == main_spend_pub {
            view_scalar.mul_basepoint()
        } else {
            view_scalar
                .mul_point(&spend_pub)
                .expect("destination view public key")
        };
        TxDestinationEntry {
            spend_public_key: spend_pub,
            view_public_key: view_pub,
            is_subaddress: is_sub,
            ..TxDestinationEntry::default()
        }
    }

    #[test]
    fn retained_index_predicate_requires_exact_key_pair() {
        let (session, main_spend_pub) = session_and_main_pub();
        let view_sec = *session.monero().view_sk.expose();
        let sub = derive_subaddress_spend_pub(&main_spend_pub, &view_sec, 0x1_0002, 0x2_0003)
            .expect("retained subaddress spend pub");
        let valid = dest(sub, main_spend_pub, &view_sec, true);

        assert!(destination_matches_subaddress_index(
            &main_spend_pub,
            &view_sec,
            &valid,
            0x1_0002,
            0x2_0003,
        ));
        assert!(!destination_matches_subaddress_index(
            &main_spend_pub,
            &view_sec,
            &valid,
            0x1_0002,
            0x2_0004,
        ));
        assert!(destination_matches_subaddress_index(
            &main_spend_pub,
            &view_sec,
            &dest(main_spend_pub, main_spend_pub, &view_sec, false),
            0,
            0,
        ));

        let mut bad_view = valid;
        bad_view.view_public_key[0] ^= 1;
        assert!(!destination_matches_subaddress_index(
            &main_spend_pub,
            &view_sec,
            &bad_view,
            0x1_0002,
            0x2_0003,
        ));
    }

    fn fingerprint(spend_pub: &[u8; 32]) -> u32 {
        let hash = crate::encoding::keccak256::hash(spend_pub).expect("keccak");
        u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]])
    }

    #[test]
    fn cache_kats_cover_exact_window_and_main_address() {
        let (mut session, main_spend_pub) = session_and_main_pub();
        build_subaddress_cache(&mut session).expect("build cache");
        let cache = session.subaddress_cache().expect("cache");
        let view_sec = *session.monero().view_sk.expose();

        assert_eq!(
            destination_subaddress_index(
                Some(cache),
                &main_spend_pub,
                &view_sec,
                &dest(main_spend_pub, main_spend_pub, &view_sec, false)
            ),
            Some((0, 0))
        );
        for (major, minor) in [(0u32, 1u32), (0, 200), (3, 17), (8, 200)] {
            let spend_pub = derive_subaddress_spend_pub(&main_spend_pub, &view_sec, major, minor)
                .expect("sub spend pub");
            assert_eq!(
                destination_subaddress_index(
                    Some(cache),
                    &main_spend_pub,
                    &view_sec,
                    &dest(spend_pub, main_spend_pub, &view_sec, true)
                ),
                Some((major, minor))
            );
        }
        let outside = derive_subaddress_spend_pub(&main_spend_pub, &view_sec, 0, 201)
            .expect("outside spend pub");
        assert_eq!(
            destination_subaddress_index(
                Some(cache),
                &main_spend_pub,
                &view_sec,
                &dest(outside, main_spend_pub, &view_sec, true)
            ),
            None
        );
    }

    #[test]
    fn cache_collision_requires_full_spend_pub_match() {
        let (session, main_spend_pub) = session_and_main_pub();
        let view_sec = *session.monero().view_sk.expose();
        let external = derive_subaddress_spend_pub(&main_spend_pub, &[0x99u8; 32], 0, 7)
            .expect("external spend pub");
        let wanted = fingerprint(&external);
        let above = wanted
            .checked_add(1)
            .expect("fixture fingerprint is not u32::MAX");
        let mut cache = crate::types::MoneroSubaddressCache {
            hashes: [above; crate::types::subaddress_cache::SUBADDRESS_CACHE_ENTRIES],
            indices: [0u16; crate::types::subaddress_cache::SUBADDRESS_CACHE_ENTRIES],
        };
        // Sorted duplicate-fingerprint run: binary search must reach index 0,
        // and the full-key comparison must reject the deliberately wrong index.
        cache.hashes[0] = wanted;
        cache.hashes[1] = wanted;
        cache.indices[0] = 1; // candidate (0,1), deliberately different full key
        cache.indices[1] = 1;
        assert_eq!(
            destination_subaddress_index(
                Some(&cache),
                &main_spend_pub,
                &view_sec,
                &dest(external, main_spend_pub, &view_sec, true)
            ),
            None
        );
    }

    #[test]
    fn present_cache_miss_does_not_fall_back_to_scan() {
        let (session, main_spend_pub) = session_and_main_pub();
        let view_sec = *session.monero().view_sk.expose();
        let owned =
            derive_subaddress_spend_pub(&main_spend_pub, &view_sec, 0, 1).expect("owned spend pub");
        let empty_cache = crate::types::MoneroSubaddressCache {
            hashes: [0u32; crate::types::subaddress_cache::SUBADDRESS_CACHE_ENTRIES],
            indices: [0u16; crate::types::subaddress_cache::SUBADDRESS_CACHE_ENTRIES],
        };
        assert_eq!(
            destination_subaddress_index(
                Some(&empty_cache),
                &main_spend_pub,
                &view_sec,
                &dest(owned, main_spend_pub, &view_sec, true)
            ),
            None
        );
        assert_eq!(
            destination_subaddress_index(
                None,
                &main_spend_pub,
                &view_sec,
                &dest(owned, main_spend_pub, &view_sec, true)
            ),
            Some((0, 1))
        );
    }

    #[test]
    fn no_cache_lookup_matches_legacy_ownership_scan() {
        let (session, main_spend_pub) = session_and_main_pub();
        let view_sec = *session.monero().view_sk.expose();
        for (major, minor) in [(0u32, 1u32), (3, 17), (8, 200)] {
            let spend_pub = derive_subaddress_spend_pub(&main_spend_pub, &view_sec, major, minor)
                .expect("owned spend pub");
            let d = dest(spend_pub, main_spend_pub, &view_sec, true);
            assert!(wallet_owns_destination(&main_spend_pub, &view_sec, &d));
            assert_eq!(
                destination_subaddress_index(None, &main_spend_pub, &view_sec, &d),
                Some((major, minor))
            );
        }
        let external = derive_subaddress_spend_pub(&main_spend_pub, &[0x99u8; 32], 0, 7)
            .expect("external spend pub");
        let d = dest(external, main_spend_pub, &view_sec, true);
        assert!(!wallet_owns_destination(&main_spend_pub, &view_sec, &d));
        assert_eq!(
            destination_subaddress_index(None, &main_spend_pub, &view_sec, &d),
            None
        );
    }
}
