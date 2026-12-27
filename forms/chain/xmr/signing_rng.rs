//! §B.5 RNG injection decision (2026-08-28): entropy injection + a mature CSPRNG.
//!
//! Layered contract:
//! - L3 is responsible for entropy acquisition (TRNG / getrandom() / dice / camera) and commits to a source and a minimum
//!   min-entropy (≥128 bit recommended). This module does not verify entropy quality; the length check is only a misuse guard.
//! - L2 uses HKDF-SHA256 to derive an independent RNG seed per crate-internal purpose sub-domain.
//! - The L1 chain layer only consumes `RngCore + CryptoRng` and is unaware of the entropy source.
//!
//! Security roles (§B.5 bolded decision):
//! - **entropy provides unpredictability** (the root of security);
//! - **the tx digest is context/domain separation and does not count toward entropy bits** — the attacker knows
//!   the construction data, so low-entropy entropy remains enumerable; mixing in a hash adds no entropy.
//!
//! All construction uses mature, audited crates — zero homemade DRBGs:
//! `HKDF-SHA256(ikm=32B entropy, salt=32 zero bytes, info=label‖context‖purpose‖subindex) → 32B seed → ChaCha20Rng`。
//!
//! Same entropy + same construction → same signature stream: a **feature** (deterministic retry
//! property); r only serves this transaction's outputs, with no cross-transaction collision.
//!
//! **Defense in depth (Z2.4d-3)**: L2 derives every stream from a per-message context, so
//! different transactions can never share a nonce/k EVEN IF the same entropy is fed twice
//! (L3 mis-call, retry, state recovery). The L3 fresh-entropy-per-operation contract stays
//! mandatory as the first wall — L1/L2 must never treat upstream uniqueness as the sole
//! precondition for nonce safety (TRNG acquisition is decoupled from core logic by design).

use rand_chacha::rand_core::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;

use crate::encoding::keccak256::KeccakSink;
use crate::types::push::Sink as _;

/// Production request entropy length (exact, not a minimum).
pub const ENTROPY_LEN: usize = 32;

/// Volatile byte wipe shared by the RNG owner and its forensic unit test.
///
/// # Safety
/// The caller must provide a valid, writable region of `len` bytes. The region
/// may contain uninitialized padding because this function only writes.
fn volatile_wipe(bytes: *mut u8, len: usize) {
    for index in 0..len {
        // SAFETY: the caller guarantees a valid writable region for `len` bytes.
        unsafe { bytes.add(index).write_volatile(0) };
    }
}

/// `ChaCha20Rng` does not implement `Zeroize`; this owner wipes its complete
/// inline state with volatile writes on every drop path.
pub(crate) struct ZeroizingChaCha20Rng {
    rng: ChaCha20Rng,
}

impl ZeroizingChaCha20Rng {
    fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            rng: ChaCha20Rng::from_seed(seed),
        }
    }
}

impl Zeroize for ZeroizingChaCha20Rng {
    fn zeroize(&mut self) {
        // SAFETY: `rng` is an inline concrete value with no references or
        // self-pointers. `addr_of_mut!` forms a valid mutable pointer for the
        // lifetime of `&mut self`; only writes are performed, and every byte of
        // the value is covered. Volatile stores prevent elision.
        let bytes = core::ptr::addr_of_mut!(self.rng).cast::<u8>();
        let len = core::mem::size_of::<ChaCha20Rng>();
        // SAFETY: `bytes` covers the live inline RNG value for `len` bytes.
        volatile_wipe(bytes, len);
    }
}

impl Drop for ZeroizingChaCha20Rng {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl RngCore for ZeroizingChaCha20Rng {
    fn next_u32(&mut self) -> u32 {
        self.rng.next_u32()
    }

    fn next_u64(&mut self) -> u64 {
        self.rng.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.rng.fill_bytes(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> core::result::Result<(), rand_core::Error> {
        self.rng.try_fill_bytes(dest)
    }
}

impl rand_core::CryptoRng for ZeroizingChaCha20Rng {}

/// RNG purpose sub-domains. Each purpose gets an independent KDF derivation; they share no byte stream —
/// refactoring the internal RNG consumption order in sign no longer breaks deterministic vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RngPurpose {
    /// Transaction ephemeral key r (tx public key R = rG, standard notation; the subaddress special case is noted separately)
    TxKey,
    /// Bulletproof+ blinding
    BulletproofPlus,
    /// CLSAG signatures. `Clsag(u32)` selects independent substreams when needed;
    /// current production binds `Clsag(0)` to the request/transaction context v2
    /// and consumes it sequentially across inputs.
    Clsag(u32),
    /// Export-envelope encryption: ChaCha nonce + Monero Schnorr k (the signature
    /// over keccak256(nonce‖ciphertext)). Z2.4d-3: dedicated domain — this stream
    /// previously rode the BulletproofPlus label with a CONSTANT context, so two
    /// different transactions signed under the same entropy reused the same nonce
    /// AND the same k (two-time pad + Schnorr k-reuse → view_sk recovery).
    ExportEncrypt,
    /// Per-output key-image accompanying signatures. Kept separate from the
    /// envelope stream so ExportEncrypt always consumes nonce first, then k.
    ExportKeyImage,
}

impl RngPurpose {
    /// info domain label (first half of the label ‖ 32B context concatenation)
    fn label(&self) -> &'static str {
        match self {
            RngPurpose::TxKey => "shlosilo/xmr/tx-key",
            RngPurpose::BulletproofPlus => "shlosilo/xmr/bulletproof+",
            // the clsag index is encoded into the second half of info; see purpose_rng
            RngPurpose::Clsag(_) => "shlosilo/xmr/clsag",
            RngPurpose::ExportEncrypt => "shlosilo/xmr/export-encrypt",
            RngPurpose::ExportKeyImage => "shlosilo/xmr/export-key-image",
        }
    }
}

/// Export-context domain v2: binds the request/attempt identity and the full
/// container or pairing payload before deriving the export stream.
pub const EXPORT_CTX_DOMAIN: &[u8] = b"shlosilo/xmr/export-encrypt/ctx-v2";

/// Z2.4d-3: the sanctioned derivation for export-envelope randomness. Use this
/// (not a hand-rolled `purpose_rng` call) so the domain label and context binding
/// cannot drift apart again.
pub fn export_encrypt_rng(
    entropy: &[u8],
    ctx: &[u8; 32],
) -> Result<impl RngCore + rand_core::CryptoRng, RngSeedError> {
    purpose_rng(entropy, RngPurpose::ExportEncrypt, ctx)
}

/// Dedicated stream for per-output key-image accompanying signatures.
pub(crate) fn export_key_image_rng(
    entropy: &[u8],
    ctx: &[u8; 32],
) -> Result<impl RngCore + rand_core::CryptoRng, RngSeedError> {
    purpose_rng(entropy, RngPurpose::ExportKeyImage, ctx)
}

/// Entropy injection error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RngSeedError {
    /// Production request entropy must be exactly [`ENTROPY_LEN`] bytes.
    InvalidEntropyLength(usize),
}

impl From<RngSeedError> for crate::error::ShlosiloError {
    fn from(e: RngSeedError) -> Self {
        match e {
            RngSeedError::InvalidEntropyLength(n) => crate::error::ShlosiloError::with_context(
                crate::error::ShlosiloErrorKind::EntropyInjectionInvalid,
                crate::error::ErrorContext::ActualLength(n),
            ),
        }
    }
}

/// Derive the 32-byte HKDF seed for one purpose.
///
/// `context` is the normative 32-byte request/transaction context (domain
/// separation; not counted as entropy). The same `(entropy, purpose, context)`
/// triple always produces the same seed and stream.
pub(crate) fn purpose_seed(
    entropy: &[u8],
    purpose: RngPurpose,
    context: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, RngSeedError> {
    if entropy.len() != ENTROPY_LEN {
        return Err(RngSeedError::InvalidEntropyLength(entropy.len()));
    }
    let (purpose_index, sub_index): (u32, u32) = match purpose {
        RngPurpose::TxKey => (0, 0),
        RngPurpose::BulletproofPlus => (1, 0),
        RngPurpose::Clsag(index) => (2, index),
        RngPurpose::ExportEncrypt => (3, 0),
        RngPurpose::ExportKeyImage => (4, 0),
    };
    let mut info = [0u8; 80];
    let label = purpose.label();
    let mut off = 0usize;
    info[..label.len()].copy_from_slice(label.as_bytes());
    off += label.len();
    info[off..off + 32].copy_from_slice(context);
    off += 32;
    info[off..off + 4].copy_from_slice(&purpose_index.to_le_bytes());
    off += 4;
    info[off..off + 4].copy_from_slice(&sub_index.to_le_bytes());
    off += 4;

    let salt = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(Some(&salt), entropy);
    let mut seed = Zeroizing::new([0u8; 32]);
    // 32B OKM always succeeds for HKDF-SHA256.
    hk.expand(&info[..off], seed.as_mut()).unwrap();
    Ok(seed)
}

/// Derive the deterministic RNG for one purpose from a fresh 32-byte root.
pub(crate) fn purpose_rng(
    entropy: &[u8],
    purpose: RngPurpose,
    context: &[u8; 32],
) -> Result<ZeroizingChaCha20Rng, RngSeedError> {
    let seed = purpose_seed(entropy, purpose, context)?;
    Ok(ZeroizingChaCha20Rng::from_seed(*seed))
}

/// Sample a nonzero Ed25519 scalar from 32 bytes reduced modulo `l`.
pub(crate) fn sample_scalar_32(rng: &mut impl RngCore) -> Zeroizing<Scalar> {
    loop {
        let mut raw = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(raw.as_mut());
        let scalar = Zeroizing::new(Scalar::from_bytes_mod_order(*raw));
        if *scalar != Scalar::ZERO {
            return scalar;
        }
    }
}

/// Sample a nonzero Ed25519 scalar from a 64-byte wide sample reduced modulo `l`.
pub(crate) fn sample_scalar_64(rng: &mut impl RngCore) -> Zeroizing<Scalar> {
    loop {
        let mut raw = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(raw.as_mut());
        let scalar = Zeroizing::new(Scalar::from_bytes_mod_order_wide(&raw));
        if *scalar != Scalar::ZERO {
            return scalar;
        }
    }
}

/// Consume the export nonce as an explicit 8-byte little-endian value.
/// Monero wire serialization converts the value to big-endian separately.
pub(crate) fn draw_export_nonce(rng: &mut impl RngCore) -> [u8; 8] {
    let mut nonce = [0u8; 8];
    rng.fill_bytes(&mut nonce);
    nonce
}

/// Hash `domain || request_binding || container_or_payload` for export context v2.
pub(crate) fn export_context_v2(
    request_binding: &[u8; 32],
    write_container: impl FnOnce(
        &mut KeccakSink,
    ) -> core::result::Result<(), crate::error::ShlosiloError>,
) -> core::result::Result<[u8; 32], crate::error::ShlosiloError> {
    let mut sink = KeccakSink::new();
    sink.put(EXPORT_CTX_DOMAIN)?;
    sink.put(request_binding)?;
    write_container(&mut sink)?;
    Ok(sink.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::RngCore;

    const CTX_A: [u8; 32] = [1u8; 32];
    const CTX_B: [u8; 32] = [2u8; 32];

    fn entropy() -> [u8; 32] {
        let mut e = [0u8; 32];
        for (i, b) in e.iter_mut().enumerate() {
            *b = i as u8;
        }
        e
    }

    fn stream(rng: &mut impl RngCore) -> [u8; 64] {
        let mut out = [0u8; 64];
        rng.fill_bytes(&mut out);
        out
    }

    /// Fixed (entropy, purpose, context) → deterministic output (deterministic retry property)
    #[test]
    fn deterministic_same_inputs_same_stream() {
        let e = entropy();
        let x = stream(&mut purpose_rng(&e, RngPurpose::TxKey, &CTX_A).unwrap());
        let y = stream(&mut purpose_rng(&e, RngPurpose::TxKey, &CTX_A).unwrap());
        assert_eq!(x, y);
    }

    /// Different context (= different tx construction data) → different stream (domain separation)
    #[test]
    fn different_context_different_stream() {
        let e = entropy();
        let x = stream(&mut purpose_rng(&e, RngPurpose::TxKey, &CTX_A).unwrap());
        let y = stream(&mut purpose_rng(&e, RngPurpose::TxKey, &CTX_B).unwrap());
        assert_ne!(x, y);
    }

    /// Different entropy → different stream (the root of unpredictability)
    #[test]
    fn different_entropy_different_stream() {
        let mut e = entropy();
        e[0] ^= 1;
        let x = stream(&mut purpose_rng(&entropy(), RngPurpose::TxKey, &CTX_A).unwrap());
        let y = stream(&mut purpose_rng(&e, RngPurpose::TxKey, &CTX_A).unwrap());
        assert_ne!(x, y);
    }

    /// Purpose sub-domains are mutually independent (tx-key ≠ bp+ ≠ clsag(i), including clsag index distinction)
    #[test]
    fn purposes_are_domain_separated() {
        let e = entropy();
        let mut streams = [
            stream(&mut purpose_rng(&e, RngPurpose::TxKey, &CTX_A).unwrap()),
            stream(&mut purpose_rng(&e, RngPurpose::BulletproofPlus, &CTX_A).unwrap()),
            stream(&mut purpose_rng(&e, RngPurpose::Clsag(0), &CTX_A).unwrap()),
            stream(&mut purpose_rng(&e, RngPurpose::Clsag(1), &CTX_A).unwrap()),
        ];
        for i in 0..4 {
            for j in i + 1..4 {
                assert_ne!(streams[i], streams[j], "purpose {} == purpose {}", i, j);
            }
        }
        let _ = &mut streams; // silence unused assign in release
    }

    /// Misuse guard: production roots must be exactly 32 bytes.
    #[test]
    fn short_entropy_rejected() {
        for length in [0usize, 15, 16, 31, 33, 64] {
            let e = [0u8; 64];
            assert_eq!(
                purpose_rng(&e[..length], RngPurpose::TxKey, &CTX_A)
                    .err()
                    .unwrap(),
                RngSeedError::InvalidEntropyLength(length)
            );
        }
        assert!(purpose_rng(&[0u8; 32], RngPurpose::TxKey, &CTX_A).is_ok());
    }

    /// Cross-validate HKDF-SHA256 correctness against RFC 5869 official Test Case 1
    /// （IKM=0x0b×22, salt=0x000102..., info=0xf0f1..., L=42）
    #[test]
    fn hkdf_rfc5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00u8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0u8, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).unwrap();
        let expect: [u8; 42] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];
        assert_eq!(okm, expect);
    }

    /// Z2.4d-3 permanent nail: EVERY RngPurpose owns a disjoint stream even under an
    /// identical (entropy, context). The export stream once rode the BulletproofPlus
    /// label — the collision that let one entropy signing two transactions reuse the
    /// same ChaCha nonce AND Schnorr k. All-pairs comparison so any future purpose
    /// joining this list is automatically covered.
    #[test]
    fn all_purpose_streams_disjoint_under_same_ctx() {
        let e = [7u8; 32];
        let ctx = [9u8; 32];
        let purposes: [(RngPurpose, &str); 6] = [
            (RngPurpose::TxKey, "TxKey"),
            (RngPurpose::BulletproofPlus, "BulletproofPlus"),
            (RngPurpose::Clsag(0), "Clsag(0)"),
            (RngPurpose::Clsag(1), "Clsag(1)"),
            (RngPurpose::ExportEncrypt, "ExportEncrypt"),
            (RngPurpose::ExportKeyImage, "ExportKeyImage"),
        ];
        let mut streams = [[0u8; 64]; 6];
        for (i, (p, _)) in purposes.iter().enumerate() {
            purpose_rng(&e, *p, &ctx)
                .unwrap()
                .fill_bytes(&mut streams[i]);
        }
        for i in 0..streams.len() {
            for j in (i + 1)..streams.len() {
                assert_ne!(
                    streams[i], streams[j],
                    "purpose stream collision: {} vs {} (same ctx)",
                    purposes[i].1, purposes[j].1
                );
            }
        }
    }
}

#[cfg(test)]
mod kdf_vector_tests {
    use super::*;
    use rand_chacha::rand_core::RngCore;

    #[allow(dead_code)]
    mod vectors {
        include!("../../../tests/fixtures/rng_kdf_vectors.rs");
    }

    fn decode_hex<const N: usize>(value: &str) -> [u8; N] {
        let bytes = value.as_bytes();
        assert_eq!(bytes.len(), N * 2);
        let mut out = [0u8; N];
        for (index, byte) in out.iter_mut().enumerate() {
            let pair = core::str::from_utf8(&bytes[index * 2..index * 2 + 2]).unwrap();
            *byte = u8::from_str_radix(pair, 16).unwrap();
        }
        out
    }

    fn purpose(name: &str) -> RngPurpose {
        match name {
            "TxKey" => RngPurpose::TxKey,
            "BulletproofPlus" => RngPurpose::BulletproofPlus,
            "Clsag" => RngPurpose::Clsag(0),
            "ExportEncrypt" => RngPurpose::ExportEncrypt,
            "ExportKeyImage" => RngPurpose::ExportKeyImage,
            other => panic!("unknown purpose {other}"),
        }
    }

    #[test]
    fn purpose_seed_and_stream_match_python_vectors() {
        for vector in vectors::PURPOSE_VECTORS {
            let seed = purpose_seed(
                vectors::ROOT_ENTROPY,
                purpose(vector.name),
                &vectors::CONTEXT,
            )
            .expect("derive purpose seed");
            assert_eq!(
                &seed[..],
                decode_hex::<32>(vector.okm_hex),
                "{}",
                vector.name
            );

            let mut rng = purpose_rng(
                vectors::ROOT_ENTROPY,
                purpose(vector.name),
                &vectors::CONTEXT,
            )
            .unwrap();
            let mut first = [0u8; 64];
            rng.fill_bytes(&mut first);
            assert_eq!(
                first,
                decode_hex::<64>(vector.stream64_hex),
                "{}",
                vector.name
            );
            let mut next = [0u8; 64];
            rng.fill_bytes(&mut next);
            assert_eq!(next, decode_hex::<64>(vector.next64_hex), "{}", vector.name);
        }
    }

    #[test]
    fn production_root_entropy_must_be_exactly_32_bytes() {
        for length in [0usize, 16, 31, 33, 64] {
            let entropy = [0x5au8; 64];
            assert_eq!(
                purpose_rng(&entropy[..length], RngPurpose::TxKey, &vectors::CONTEXT)
                    .err()
                    .unwrap(),
                RngSeedError::InvalidEntropyLength(length)
            );
        }
        assert!(purpose_rng(vectors::ROOT_ENTROPY, RngPurpose::TxKey, &vectors::CONTEXT).is_ok());
    }

    struct ZeroThenOneRng {
        calls: usize,
    }

    impl RngCore for ZeroThenOneRng {
        fn next_u32(&mut self) -> u32 {
            let mut bytes = [0u8; 4];
            self.fill_bytes(&mut bytes);
            u32::from_le_bytes(bytes)
        }

        fn next_u64(&mut self) -> u64 {
            let mut bytes = [0u8; 8];
            self.fill_bytes(&mut bytes);
            u64::from_le_bytes(bytes)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0);
            if self.calls > 0 {
                dest[0] = 1;
            }
            self.calls += 1;
        }

        fn try_fill_bytes(
            &mut self,
            dest: &mut [u8],
        ) -> core::result::Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    #[test]
    fn scalar_samplers_reject_zero_and_retry() {
        let mut rng32 = ZeroThenOneRng { calls: 0 };
        assert_eq!(
            *sample_scalar_32(&mut rng32),
            curve25519_dalek::scalar::Scalar::ONE
        );
        assert_eq!(rng32.calls, 2);

        let mut rng64 = ZeroThenOneRng { calls: 0 };
        assert_eq!(
            *sample_scalar_64(&mut rng64),
            curve25519_dalek::scalar::Scalar::ONE
        );
        assert_eq!(rng64.calls, 2);
    }

    #[test]
    fn rng_state_wipe_zeroizes_every_byte_without_reading_padding() {
        assert!(core::mem::needs_drop::<ZeroizingChaCha20Rng>());
        let mut state = [0xA5u8; core::mem::size_of::<ChaCha20Rng>()];
        volatile_wipe(state.as_mut_ptr(), state.len());
        assert!(state.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn real_rng_owner_drop_is_safe() {
        let rng = purpose_rng(&[0x5a; 32], RngPurpose::TxKey, &[0x11; 32]).unwrap();
        drop(rng);
    }

    struct RecordingRng {
        lengths: [usize; 8],
        calls: usize,
    }

    impl RngCore for RecordingRng {
        fn next_u32(&mut self) -> u32 {
            let mut bytes = [0u8; 4];
            self.fill_bytes(&mut bytes);
            u32::from_le_bytes(bytes)
        }

        fn next_u64(&mut self) -> u64 {
            let mut bytes = [0u8; 8];
            self.fill_bytes(&mut bytes);
            u64::from_le_bytes(bytes)
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            if self.calls < self.lengths.len() {
                self.lengths[self.calls] = dest.len();
            }
            for (index, byte) in dest.iter_mut().enumerate() {
                *byte = (index as u8).wrapping_add(self.calls as u8).wrapping_add(1);
            }
            self.calls += 1;
        }

        fn try_fill_bytes(
            &mut self,
            dest: &mut [u8],
        ) -> core::result::Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    #[test]
    fn export_nonce_is_eight_le_bytes_before_schnorr_k() {
        let mut rng = RecordingRng {
            lengths: [0; 8],
            calls: 0,
        };
        let nonce = draw_export_nonce(&mut rng);
        assert_eq!(nonce, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(rng.calls, 1);
        assert_eq!(rng.lengths[0], 8);
    }

    #[test]
    fn export_nonce_then_k_match_python_vector() {
        let mut rng = purpose_rng(
            vectors::ROOT_ENTROPY,
            RngPurpose::ExportEncrypt,
            &vectors::CONTEXT,
        )
        .unwrap();
        let nonce_le = draw_export_nonce(&mut rng);
        assert_eq!(nonce_le, vectors::EXPORT_NONCE_LE);
        let k = sample_scalar_32(&mut rng);
        assert_eq!(k.to_bytes(), vectors::EXPORT_K_SCALAR);
        assert_eq!(
            u64::from_le_bytes(nonce_le).to_be_bytes(),
            u64::from_le_bytes(vectors::EXPORT_NONCE_LE).to_be_bytes()
        );

        let mut raw_rng = purpose_rng(
            vectors::ROOT_ENTROPY,
            RngPurpose::ExportEncrypt,
            &vectors::CONTEXT,
        )
        .unwrap();
        let _ = draw_export_nonce(&mut raw_rng);
        let mut k_raw = [0u8; 32];
        raw_rng.fill_bytes(&mut k_raw);
        assert_eq!(k_raw, vectors::EXPORT_K_RAW);
        assert_eq!(
            Scalar::from_bytes_mod_order(k_raw).to_bytes(),
            vectors::EXPORT_K_SCALAR
        );
    }

    #[test]
    fn export_context_v2_matches_python_vector() {
        let actual = export_context_v2(&vectors::EXPORT_BINDING, |sink| {
            sink.put(vectors::EXPORT_CONTAINER)
        })
        .unwrap();
        assert_eq!(actual, vectors::EXPORT_CONTEXT_V2);
    }
}
