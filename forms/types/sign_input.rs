use crate::entropy::mnemonic::Mnemonic;
use crate::types::key_session::KeySession;

/// Signing input (v2 §1.1 dual flows: default dice-roll zero-storage + alternative TRNG/SE persistence)
///
/// **v2.4 security**: the `Mnemonic` variant holds an owned `Mnemonic` — dropped out of scope right after the business module signs.
/// `passphrase` is a `&[u8]` borrow. The `Seed` variant is a `&[u8; 64]` borrow.
pub enum SignInput<'a> {
    /// Default: zero-storage flow (mnemonic QR + passphrase restores the seed on the spot)
    Mnemonic {
        mnemonic: Mnemonic,
        passphrase: &'a [u8],
    },
    /// Alternative: a seed read from an SE chip / HSM
    Seed { seed: &'a [u8; 64] },
    /// Persistent/imported key session; borrows its seed and session-owned signing cache.
    Session(&'a KeySession),
}

impl SignInput<'_> {
    /// Borrow the exact subaddress ownership index attached to a key session.
    #[cfg(feature = "chain-xmr")]
    pub(crate) fn subaddress_cache(&self) -> Option<&crate::types::MoneroSubaddressCache> {
        match self {
            SignInput::Session(session) => session.subaddress_cache(),
            SignInput::Seed { .. } | SignInput::Mnemonic { .. } => None,
        }
    }
}
