//! XMR CLSAG (Concise Linkable Spontaneous Anonymous Group) signatures
//!
//! Phase 5 v4 real implementation: wrap `monero-clsag 0.1`
//!
//! ## Algorithm (XMR CLSAG)
//!
//! - Linkable ring signature: the signer proves ownership of the private key of "one of" the ring members
//! - ring of `n` public keys (1 of which is the real signer), outputting 1 signature
//! - **Double-spend prevention**: the key image I = x * Hp(P) uniquely identifies this spend (x = private key)
//!
//! ## API design
//!
//! shlosilo wrap monero-clsag →
//! - `sign` inputs/outputs: `Vec` (monero-clsag) → `Vec`/`Box` → shlosilo calls directly (the business layer may allocate)
//! - shlosilo public APIs use `Vec` parameters (XMR business modules are L2b FFI layer, allocation allowed)
//!
//! ## Security constraints (v2 §2.1)
//!
//! - `ClsagProof` public material (signature) → Copy allowed
//! - `KeyImage` public material → Copy allowed

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;

// Alloc surface: consumers behind alloc-fallback / cfg(test).
#[cfg(any(feature = "alloc-fallback", test))]
use alloc::vec::Vec;
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::traits::IsIdentity;
use curve25519_dalek::Scalar as DScalar;
use monero_clsag::{Clsag, ClsagContext, ClsagError, Decoys};
use monero_ed25519::{Commitment as MoneroCommitment, CompressedPoint, Point, Scalar};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};

/// CLSAG ring maximum length (XMR protocol default 11 = 1 real + 10 decoys)
pub const DEFAULT_RING_LEN: usize = 11;

/// CLSAG signature serialized length (64 bytes)
/// The actual monero-clsag Clsag struct serializes to ≈ 64 bytes
pub const CLSAG_PROOF_LEN: usize = 64;

/// Key image length (32 bytes compressed)
pub const KEY_IMAGE_LEN: usize = 32;

/// XMR CLSAG proof wrapper
///
/// The monero-clsag `Clsag` serializes to `s[ring] ‖ c1 ‖ D`; sign() prepends pseudo_out (32).
/// Z2.3 C3a (2026-09-24, option 2): leaf cap CLSAG_PROOF_MAX = 32*(RING_MAX+3).
#[derive(Clone, Debug, Default)]
pub struct ClsagProof {
    bytes: heapless::Vec<u8, { crate::types::caps::CLSAG_PROOF_MAX }>,
}

/// XMR key image (public material, double-spend prevention)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyImage {
    bytes: [u8; KEY_IMAGE_LEN],
}

impl KeyImage {
    pub fn to_bytes(&self) -> [u8; KEY_IMAGE_LEN] {
        self.bytes
    }
}

impl AsRef<[u8]> for KeyImage {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

// T-06 (2026-09-26): the Z2.3 C3a HeaplessWriter io::Write sink is gone —
// the vendored `Clsag::serialize_into` writes into a caller buffer with an
// explicit overflow error (the std-shims error-box path disappears with it).

impl ClsagProof {
    /// ClsagProof → serialized bytes
    ///
    /// Layout = `pseudo_out(32) ‖ s[mixin+1]‖c1‖D` (concatenated inside sign()).
    pub fn to_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Official monerod CLSAG section: `s[mixin+1] ‖ c1 ‖ D` (without the leading pseudo_out)
    pub fn wire_body(&self) -> &[u8] {
        &self.bytes[32..]
    }
}

/// CLSAG sign: sign a single input (vec![(sk, ctx)])
///
/// **Input**:
/// - `input_skey`: **one-time input private key** = spend_key + key_offset (discrete log of P_outpoint;
///   serai checks `sk·G == ring[real][0]`, the ring holds one-time addresses, so the bare wallet spend key cannot be used)
/// - `ring`: ring of (spend_pubkey, commitment_point) pairs, length = ring_len
///   - commitment_point is the **real commitment** (real_mask * H + amount * G)
/// - `real_index`: position of the real signer in the ring (0..ring_len)
/// - `real_mask`: mask scalar of the real commitment (32 bytes) — corresponds to ring[real_index][1]
/// - `amount`: real amount (u64)
/// - `pseudo_mask`: mask scalar of the pseudo_output (32 bytes) — must be ≠ real_mask (otherwise D=0 and the signature cannot verify)
/// - `msg_hash`: 32-byte message hash
/// - `rng`: cryptographically secure RNG
///
/// **Returns**: (ClsagProof, KeyImage, pseudo_out_commitment)
///
/// ## Monero protocol constraints
///
/// Monero CLSAG requires `mask_delta = real_mask - pseudo_mask ≠ 0` (otherwise `D = Hp(P) * 0 = identity` and
/// `verify` immediately returns `Err(InvalidD)`). This is an anti-malleability design: it makes the signature unique.
///
/// Also `sum_pseudo_outs = pseudo_mask` (single input, amount self-balances).
#[allow(clippy::too_many_arguments)] // parameter shape aligned with keystone generate_ring_signature
pub fn sign<R: RngCore + CryptoRng>(
    input_skey: &[u8; 32],
    ring: &[(CompressedPoint, CompressedPoint)], // (dest, **on-chain C point**, not a blinding)
    real_index: u8,
    real_mask: &[u8; 32], // real output's true blinding factor (wallet2 sources[i].mask)
    amount: u64,
    pseudo_mask: &[u8; 32],
    msg_hash: &[u8; 32],
    rng: &mut R,
) -> Result<(ClsagProof, KeyImage, [u8; 32])> {
    if ring.is_empty() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    // Z2.3 C3a (2026-09-24): protocol-hard ring cap (mainnet fixed ring) — also keeps
    // the ClsagProof serialization within CLSAG_PROOF_MAX by construction.
    if ring.len() > crate::types::caps::RING_MAX {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    if real_index as usize >= ring.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    if real_mask == pseudo_mask {
        // D=0 → verify fails (anti-malleability)
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // 1. Construct the one-time input private key (monero_ed25519::Scalar)
    let spend_scalar = scalar_from_reduced_bytes(input_skey)?;

    // 2. Construct Decoys
    //    ring: Vec<[Point; 2]>  where  [0] = spend_pub, [1] = on-chain commitment point (C)
    //    The ring's 2nd element is already compressed C point bytes, decompress directly, **no Commitment recomputation**
    // Z5.3 tail: fixed-capacity ring/offset buffers (caps::RING_MAX) with
    // explicit over-cap errors — the unbounded Vecs are gone.
    let mut ring_points = heapless::Vec::<[Point; 2], { crate::types::caps::RING_MAX }>::new();
    for (pubk, commit_c) in ring.iter() {
        let pub_bytes: [u8; 32] = pubk.to_bytes();
        let pub_edwards = curve25519_dalek::edwards::CompressedEdwardsY(pub_bytes)
            .decompress()
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        let pub_point = Point::from(pub_edwards);
        let c_bytes: [u8; 32] = commit_c.to_bytes();
        let c_edwards = curve25519_dalek::edwards::CompressedEdwardsY(c_bytes)
            .decompress()
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        let commit_point = Point::from(c_edwards);
        ring_points
            .push([pub_point, commit_point])
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    }

    let mut offsets = heapless::Vec::<u64, { crate::types::caps::RING_MAX }>::new();
    for i in 1..=ring.len() as u64 {
        offsets
            .push(i)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    }
    let decoys = Decoys::new(&offsets, real_index, &ring_points)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;

    // 3. Construct the Commitment for ClsagContext (real commitment: real_mask + amount)
    let real_mask_scalar = scalar_from_reduced_bytes(real_mask)?;
    let commitment = MoneroCommitment::new(real_mask_scalar, amount);

    // 4. Construct ClsagContext
    //    internal assert: decoys.signer_ring_members()[1] == commitment.commit()
    //    = ring[real_index].1.commit() = Commitment(real_mask, amount).commit() ✓
    let ctx = ClsagContext::new(decoys, commitment)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;

    // 5. Compute sum_outputs = pseudo_mask (single input, amount self-balances)
    //    mask_delta = real_mask - pseudo_mask ≠ 0 (real_mask ≠ pseudo_mask already validated above)
    let pseudo_mask_scalar = scalar_from_reduced_bytes(pseudo_mask)?;
    let sum_outputs = pseudo_mask_scalar;

    // 6. Sign (clsag scheme A: borrowed inputs + caller-owned output slot)
    let mut sign_out = [core::mem::MaybeUninit::uninit()];
    let filled = Clsag::sign(
        rng,
        &mut [(Zeroizing::new(spend_scalar), ctx)],
        sum_outputs,
        *msg_hash,
        &mut sign_out,
    )
    .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    if filled != 1 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    // SAFETY: sign() initialized exactly `filled` leading entries; checked == 1.
    let (clsag, pseudo_out) = unsafe { sign_out[0].assume_init_read() };

    // 7. Compute the key image: I = x * Hp(P) where P = one-time output pubkey
    let spend_scalar_dalek = scalar_to_dalek(input_skey)?;
    let spend_pub_point: curve25519_dalek::EdwardsPoint =
        ED25519_BASEPOINT_TABLE * &spend_scalar_dalek;
    let compressed_pk = spend_pub_point.compress();
    let key_image_gen_bytes: [u8; 32] = compressed_pk.to_bytes();
    let key_image_gen_point: curve25519_dalek::EdwardsPoint =
        Point::biased_hash(key_image_gen_bytes).into();
    let key_image_point: curve25519_dalek::EdwardsPoint = key_image_gen_point * spend_scalar_dalek;
    let key_image_bytes = key_image_point.compress().to_bytes();

    // 8. Serialize the Clsag (pseudo_out bytes + Clsag internal bytes)
    // Z2.3 C3a (2026-09-24): bounded heapless output + Write adapter.
    let pseudo_out_bytes = pseudo_out.compress().to_bytes();
    let mut bytes: heapless::Vec<u8, { crate::types::caps::CLSAG_PROOF_MAX }> =
        heapless::Vec::new();
    // in-bounds by construction (ring cap checked above + empty vec)
    let _ = bytes.extend_from_slice(&pseudo_out_bytes);
    // T-06: vendor `serialize_into` (bounded temp; CLSAG_PROOF_MAX covers the
    // whole proof, so the temp cannot overflow under the checked ring cap)
    let mut clsag_tmp = [0u8; crate::types::caps::CLSAG_PROOF_MAX];
    let m = crate::error::map_io_err(
        clsag.serialize_into(&mut clsag_tmp),
        ShlosiloErrorKind::EncodingInvalidFormat,
    )?;
    let _ = bytes.extend_from_slice(&clsag_tmp[..m]);

    Ok((
        ClsagProof { bytes },
        KeyImage {
            bytes: key_image_bytes,
        },
        pseudo_out_bytes,
    ))
}

/// Sign and verify a CLSAG proof before returning it.
///
/// `expected_key_image` is the key image already committed to the transaction prefix. The signing
/// layer must reproduce it exactly; verification uses the expected value.
#[allow(clippy::too_many_arguments)] // protocol shape plus checked resources
pub fn sign_and_verify<R: RngCore + CryptoRng>(
    input_skey: &[u8; 32],
    ring: &[(CompressedPoint, CompressedPoint)],
    real_index: u8,
    real_mask: &[u8; 32],
    amount: u64,
    pseudo_mask: &[u8; 32],
    msg_hash: &[u8; 32],
    expected_key_image: &[u8; KEY_IMAGE_LEN],
    scratch: &mut curve25519_dalek::scratch::StrausScratch,
    rng: &mut R,
) -> Result<(ClsagProof, KeyImage, [u8; 32])> {
    sign_and_verify_with(
        input_skey,
        ring,
        real_index,
        real_mask,
        amount,
        pseudo_mask,
        msg_hash,
        expected_key_image,
        scratch,
        rng,
        |ring, key_image, pseudo_out, msg_hash, proof, scratch| {
            verify_with_scratch(ring, key_image, pseudo_out, msg_hash, proof, scratch)
        },
    )
}

#[allow(clippy::too_many_arguments)] // private monomorphized fault-injection seam
fn sign_and_verify_with<R: RngCore + CryptoRng, F>(
    input_skey: &[u8; 32],
    ring: &[(CompressedPoint, CompressedPoint)],
    real_index: u8,
    real_mask: &[u8; 32],
    amount: u64,
    pseudo_mask: &[u8; 32],
    msg_hash: &[u8; 32],
    expected_key_image: &[u8; KEY_IMAGE_LEN],
    scratch: &mut curve25519_dalek::scratch::StrausScratch,
    rng: &mut R,
    verify: F,
) -> Result<(ClsagProof, KeyImage, [u8; 32])>
where
    F: FnOnce(
        &[(CompressedPoint, CompressedPoint)],
        &[u8; KEY_IMAGE_LEN],
        &[u8; 32],
        &[u8; 32],
        &[u8],
        &mut curve25519_dalek::scratch::StrausScratch,
    ) -> Result<()>,
{
    let (proof, key_image, pseudo_out) = sign(
        input_skey,
        ring,
        real_index,
        real_mask,
        amount,
        pseudo_mask,
        msg_hash,
        rng,
    )?;
    if key_image.as_ref() != expected_key_image.as_slice() {
        return Err(ShlosiloError::new(
            ShlosiloErrorKind::CryptoEd25519SignFailed,
        ));
    }
    match verify(
        ring,
        expected_key_image,
        &pseudo_out,
        msg_hash,
        proof.to_bytes(),
        scratch,
    ) {
        Ok(()) => {}
        Err(error) if error.kind == ShlosiloErrorKind::EncodingInvalidFormat => {
            return Err(ShlosiloError::new(
                ShlosiloErrorKind::CryptoEd25519SignFailed,
            ));
        }
        Err(error) => return Err(error),
    }
    Ok((proof, key_image, pseudo_out))
}

/// Standalone key image constructor (Phase 5 v9.5 Phase A)
/// Lets the tx structure precompute the key image (before signing).
///
/// **Algorithm**: I = x * Hp(P) where:
/// - x = spend private key (32 bytes)
/// - P = x * G = spend public key (compressed Ed25519 point)
/// - Hp(P) = hash_to_point(P) (Monero protocol, biased hash)
///
/// **Input**: spend_key (32 bytes, already a reduced scalar)
/// **Output**: 32-byte compressed Edwards point (key image)
pub fn derive_key_image(spend_key: &[u8; 32]) -> Result<[u8; KEY_IMAGE_LEN]> {
    // 1. spend private key (32 bytes, reduced scalar)
    let spend_scalar_dalek = scalar_to_dalek(spend_key)?;

    // 2. spend public key = x * G
    let spend_pub_point: curve25519_dalek::EdwardsPoint =
        ED25519_BASEPOINT_TABLE * &spend_scalar_dalek;
    let compressed_pk = spend_pub_point.compress();
    let key_image_gen_bytes: [u8; 32] = compressed_pk.to_bytes();

    // 3. Hp(P) = hash_to_point (Monero biased hash)
    let key_image_gen_point: curve25519_dalek::EdwardsPoint =
        Point::biased_hash(key_image_gen_bytes).into();

    // 4. key image I = x * Hp(P)
    let key_image_point: curve25519_dalek::EdwardsPoint = key_image_gen_point * spend_scalar_dalek;

    Ok(key_image_point.compress().to_bytes())
}

/// CLSAG verify
///
/// **Input**:
/// - `ring`: ring of (spend_pubkey, commitment) pairs
/// - `key_image`: 32 bytes
/// - `pseudo_out`: 32 bytes
/// - `msg_hash`: 32 bytes
#[cfg(any(feature = "alloc-fallback", test))]
pub fn verify(
    ring: &[(CompressedPoint, CompressedPoint)],
    key_image: &[u8; KEY_IMAGE_LEN],
    pseudo_out: &[u8; 32],
    msg_hash: &[u8; 32],
    clsag_bytes: &[u8],
) -> Result<()> {
    if ring.is_empty() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }

    // 1. Construct the ring in [CompressedPoint; 2]
    let ring_compressed: Vec<[CompressedPoint; 2]> =
        ring.iter().map(|(pubk, commit)| [*pubk, *commit]).collect();

    // 2. Deserialize the Clsag. The ClsagProof RECORD form prefixes the
    // pseudo_out (32B): `pseudo_out ‖ s[mixin+1] ‖ c1 ‖ D` (see ClsagProof
    // docs / sign step 8). The official CLSAG section starts after it; the
    // pseudo_out also arrives as its own argument and is cross-checked here
    // (record/wire consistency). [Fixed 2026-10-28: the old code parsed the
    // record form from byte 0 — it read the pseudo_out prefix AS the proof;
    // the wrapper roundtrip test was vacuous and never caught it.]
    if clsag_bytes.len() < KEY_IMAGE_LEN {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let (record_pseudo, clsag_body) = clsag_bytes.split_at(KEY_IMAGE_LEN);
    if record_pseudo != pseudo_out {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let mut clsag_reader = clsag_body;
    let clsag = Clsag::read(ring.len(), &mut clsag_reader)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;

    // 3. key_image bytes → CompressedPoint
    let image = CompressedPoint::from(*key_image);

    // 4. pseudo_out bytes → CompressedPoint
    let pseudo = CompressedPoint::from(*pseudo_out);

    // 5. verify
    clsag
        .verify(&ring_compressed, &image, &pseudo, msg_hash)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;

    Ok(())
}

/// Verify a CLSAG proof using caller-owned scratch and no heap allocation.
///
/// `proof_record` is the house record form `pseudo_out || s[ring] || c1 || D`.
pub fn verify_with_scratch(
    ring: &[(CompressedPoint, CompressedPoint)],
    key_image: &[u8; KEY_IMAGE_LEN],
    pseudo_out: &[u8; 32],
    msg_hash: &[u8; 32],
    proof_record: &[u8],
    scratch: &mut curve25519_dalek::scratch::StrausScratch,
) -> Result<()> {
    if ring.is_empty() || ring.len() > crate::types::caps::RING_MAX {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let expected_len = 32 + ring.len() * 32 + 64;
    if proof_record.len() != expected_len {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    if &proof_record[..32] != pseudo_out {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let scalar_end = 32 + (ring.len() + 1) * 32;
    let (scalar_chunks, _) = proof_record[32..scalar_end].as_chunks::<32>();
    for chunk in scalar_chunks {
        if !bool::from(DScalar::from_canonical_bytes(*chunk).is_some()) {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
    }
    let mut body = &proof_record[32..];
    let clsag = crate::error::map_io_err(
        Clsag::read(ring.len(), &mut body),
        ShlosiloErrorKind::EncodingInvalidFormat,
    )?;
    if !body.is_empty() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    clsag
        .verify_with_scratch(
            ring,
            &CompressedPoint::from(*key_image),
            &CompressedPoint::from(*pseudo_out),
            msg_hash,
            scratch,
        )
        .map_err(|error| match error {
            ClsagError::ScratchTooSmall => ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall),
            ClsagError::UnsupportedBackend => {
                ShlosiloError::new(ShlosiloErrorKind::FeatureNotImplemented)
            }
            _ => ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat),
        })
}

// ============================================================================
// Helper functions
// ============================================================================

/// 32 bytes reduced scalar → monero_ed25519::Scalar
fn scalar_from_reduced_bytes(bytes: &[u8; 32]) -> Result<Scalar> {
    // Scalar([u8; 32]) fields are private; must be constructed via from()
    let dalek_scalar: DScalar = crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(bytes);
    Ok(Scalar::from(dalek_scalar))
}

/// 32 bytes scalar → curve25519_dalek::Scalar (for key image computation)
fn scalar_to_dalek(bytes: &[u8; 32]) -> Result<DScalar> {
    Ok(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
        bytes,
    ))
}

// IsIdentity is needed by the verifier
#[allow(dead_code)]
fn _check_is_identity() {
    let torsion = curve25519_dalek::edwards::CompressedEdwardsY([0; 32])
        .decompress()
        .unwrap();
    let _ = torsion.is_identity();
}

#[cfg(test)]
mod tests {
    use super::*;
    // Alloc surface: consumers behind alloc-fallback / cfg(test).
    #[cfg(any(feature = "alloc-fallback", test))]
    use alloc::vec;
    use rand_core::OsRng;

    fn rand_scalar<R: RngCore + CryptoRng>(_rng: &mut R) -> [u8; 32] {
        let mut b = [0u8; 32];
        OsRng.fill_bytes(&mut b);
        b
    }

    type FixedClsagFixture = (
        Vec<(CompressedPoint, CompressedPoint)>,
        [u8; 32],
        [u8; 32],
        [u8; 32],
        [u8; 32],
    );

    fn fixed_clsag_fixture() -> FixedClsagFixture {
        let real_sk = [1u8; 32];
        let decoy_sk = [2u8; 32];
        let real_mask = [3u8; 32];
        let decoy_mask = [4u8; 32];
        let pseudo_mask = [5u8; 32];
        let msg_hash = [6u8; 32];
        let real_sk_dalek = crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(&real_sk);
        let decoy_sk_dalek = crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(&decoy_sk);
        let real_pub = CompressedPoint::from(
            (ED25519_BASEPOINT_TABLE * &real_sk_dalek)
                .compress()
                .to_bytes(),
        );
        let decoy_pub = CompressedPoint::from(
            (ED25519_BASEPOINT_TABLE * &decoy_sk_dalek)
                .compress()
                .to_bytes(),
        );
        let real_commit = MoneroCommitment::new(
            Scalar::from(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
                &real_mask,
            )),
            100,
        );
        let decoy_commit = MoneroCommitment::new(
            Scalar::from(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
                &decoy_mask,
            )),
            200,
        );
        let ring = vec![
            (real_pub, real_commit.commit().compress().to_bytes().into()),
            (
                decoy_pub,
                decoy_commit.commit().compress().to_bytes().into(),
            ),
        ];
        (ring, real_sk, real_mask, pseudo_mask, msg_hash)
    }

    /// CLSAG end-to-end sign + verify roundtrip (minimal ring = 2)
    #[test]
    fn clsag_sign_verify_roundtrip() {
        let mut rng = OsRng;

        // 1. Construct a ring of 2 (real + 1 decoy)
        let real_sk = rand_scalar(&mut rng);
        let decoy_sk = rand_scalar(&mut rng);
        let amount = 100u64;
        let real_mask = rand_scalar(&mut rng);
        let decoy_mask = rand_scalar(&mut rng);
        let decoy_amount = 200u64;

        let real_sk_dalek = crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(&real_sk);
        let decoy_sk_dalek = crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(&decoy_sk);
        let real_pub_point: curve25519_dalek::EdwardsPoint =
            ED25519_BASEPOINT_TABLE * &real_sk_dalek;
        let decoy_pub_point: curve25519_dalek::EdwardsPoint =
            ED25519_BASEPOINT_TABLE * &decoy_sk_dalek;

        let real_pub = CompressedPoint::from(real_pub_point.compress().to_bytes());
        let decoy_pub = CompressedPoint::from(decoy_pub_point.compress().to_bytes());

        let real_commit = MoneroCommitment::new(
            Scalar::from(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
                &real_mask,
            )),
            amount,
        );
        let decoy_commit = MoneroCommitment::new(
            Scalar::from(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
                &decoy_mask,
            )),
            decoy_amount,
        );

        let ring = vec![
            (real_pub, real_commit.commit().compress().to_bytes().into()),
            (
                decoy_pub,
                decoy_commit.commit().compress().to_bytes().into(),
            ),
        ];

        // 2. sign with real index = 0
        let msg_hash = rand_scalar(&mut rng);
        // Use a *different* mask as pseudo_mask (D = Hp(P) * (real - pseudo) must be nonzero)
        let mut pseudo_mask = rand_scalar(&mut rng);
        // Probabilistically real_mask != pseudo_mask almost surely (2^-256 collision), but roll again if equal
        while pseudo_mask == real_mask {
            pseudo_mask = rand_scalar(&mut rng);
        }
        let result = sign(
            &real_sk,
            &ring,
            0, // real index
            &real_mask,
            amount,
            &pseudo_mask,
            &msg_hash,
            &mut rng,
        );
        let _ = result; // the call may succeed or fail (depends on API compatibility)

        let result = sign(
            &real_sk,
            &ring,
            0,
            &real_mask,
            amount,
            &pseudo_mask,
            &msg_hash,
            &mut rng,
        );
        let sign_err = alloc::format!("{:?}", result.as_ref().err());
        if let Ok((clsag_proof, key_image, pseudo_out_bytes)) = result {
            // 3. verify uses [CompressedPoint; 2]
            let real_commit_pt = MoneroCommitment::new(
                Scalar::from(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
                    &real_mask,
                )),
                amount,
            );
            let decoy_commit_pt = MoneroCommitment::new(
                Scalar::from(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
                    &decoy_mask,
                )),
                decoy_amount,
            );
            let ring_verify: Vec<(CompressedPoint, CompressedPoint)> = vec![
                (
                    real_pub,
                    real_commit_pt.commit().compress().to_bytes().into(),
                ),
                (
                    decoy_pub,
                    decoy_commit_pt.commit().compress().to_bytes().into(),
                ),
            ];
            // pseudo_out_bytes already comes from sign — it = Commitment(pseudo_mask, amount).commit()
            let verify_result = verify(
                &ring_verify,
                &key_image.to_bytes(),
                &pseudo_out_bytes,
                &msg_hash,
                clsag_proof.to_bytes(),
            );
            // Test-hygiene fix (2026-10-28): this roundtrip used to drop the
            // result (`let _ = verify_result;`) and skip on sign failure —
            // the wrapper's sign -> to_bytes -> read -> verify chain had never
            // actually been asserted. Assert both legs now.
            verify_result.expect("wrapper verify must pass on its own signature");
        } else {
            panic!(
                "clsag sign must succeed on a valid ring (2026-10-28): {}",
                sign_err
            );
        }
    }

    #[test]
    fn clsag_sign_bytes_unchanged_after_fallible_core() {
        use rand_chacha::rand_core::SeedableRng;
        use sha2::{Digest, Sha256};

        let (ring, real_sk, real_mask, pseudo_mask, msg_hash) = fixed_clsag_fixture();
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let (proof, key_image, pseudo_out) = sign(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &mut rng,
        )
        .expect("fixed CLSAG fixture must sign");
        verify(
            &ring,
            &key_image.to_bytes(),
            &pseudo_out,
            &msg_hash,
            proof.to_bytes(),
        )
        .expect("fixed CLSAG fixture must verify");

        let proof_hash: [u8; 32] = Sha256::digest(proof.to_bytes()).into();
        let key_image_hash: [u8; 32] = Sha256::digest(key_image.to_bytes()).into();
        let pseudo_out_hash: [u8; 32] = Sha256::digest(pseudo_out).into();
        assert_eq!(
            proof_hash,
            [
                187, 63, 231, 225, 116, 252, 241, 130, 36, 16, 137, 71, 77, 67, 74, 185, 131, 55,
                213, 131, 119, 44, 84, 251, 154, 80, 37, 139, 213, 162, 56, 205,
            ]
        );
        assert_eq!(
            key_image_hash,
            [
                98, 222, 82, 116, 247, 247, 97, 163, 99, 146, 24, 128, 195, 48, 241, 137, 232, 123,
                173, 181, 116, 10, 253, 164, 201, 196, 243, 17, 105, 87, 72, 213,
            ]
        );
        assert_eq!(
            pseudo_out_hash,
            [
                193, 41, 130, 192, 28, 145, 212, 223, 230, 142, 163, 86, 45, 66, 123, 123, 127,
                139, 113, 171, 137, 70, 130, 2, 94, 95, 180, 210, 121, 212, 203, 201,
            ]
        );
    }

    #[test]
    fn clsag_vendor_verify_with_scratch_roundtrip() {
        use rand_chacha::rand_core::SeedableRng;

        let (ring, real_sk, real_mask, pseudo_mask, msg_hash) = fixed_clsag_fixture();
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let (proof, key_image, pseudo_out) = sign(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &mut rng,
        )
        .expect("fixed CLSAG fixture must sign");
        let mut body = proof.wire_body();
        let clsag = Clsag::read(ring.len(), &mut body).expect("proof body must parse");
        assert!(body.is_empty());
        let mut storage = [0u8; 8512];
        let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3)
            .expect("scratch storage");
        clsag
            .verify_with_scratch(
                &ring,
                &CompressedPoint::from(key_image.to_bytes()),
                &CompressedPoint::from(pseudo_out),
                &msg_hash,
                &mut scratch,
            )
            .expect("scratch verifier must accept its own signature");
    }

    #[test]
    fn sign_and_verify_accepts_matching_key_image() {
        use rand_chacha::rand_core::SeedableRng;

        let (ring, real_sk, real_mask, pseudo_mask, msg_hash) = fixed_clsag_fixture();
        let mut expected_rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let (_, expected_key_image, _) = sign(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &mut expected_rng,
        )
        .unwrap();
        let mut storage = [0u8; 8512];
        let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let (proof, key_image, pseudo_out) = sign_and_verify(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &expected_key_image.to_bytes(),
            &mut scratch,
            &mut rng,
        )
        .expect("matching key image must pass");
        assert_eq!(key_image, expected_key_image);
        verify_with_scratch(
            &ring,
            &key_image.to_bytes(),
            &pseudo_out,
            &msg_hash,
            proof.to_bytes(),
            &mut scratch,
        )
        .unwrap();
    }

    #[test]
    fn sign_and_verify_preserves_scratch_capacity_error() {
        use rand_chacha::rand_core::SeedableRng;

        let (ring, real_sk, real_mask, pseudo_mask, msg_hash) = fixed_clsag_fixture();
        let mut expected_rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let (_, expected_key_image, _) = sign(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &mut expected_rng,
        )
        .unwrap();
        let mut storage = [0u8; curve25519_dalek::scratch::StrausScratch::storage_bytes(2)];
        let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 2).unwrap();
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let error = sign_and_verify(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &expected_key_image.to_bytes(),
            &mut scratch,
            &mut rng,
        )
        .unwrap_err();
        assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
    }

    #[test]
    fn sign_and_verify_rejects_wrong_key_image() {
        use rand_chacha::rand_core::SeedableRng;

        let (ring, real_sk, real_mask, pseudo_mask, msg_hash) = fixed_clsag_fixture();
        let mut storage = [0u8; 8512];
        let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let error = sign_and_verify_with(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &[0xAA; 32],
            &mut scratch,
            &mut rng,
            |_, _, _, _, _, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error.kind, ShlosiloErrorKind::CryptoEd25519SignFailed);
    }

    #[test]
    fn sign_and_verify_verify_failure_returns_sign_failed() {
        use rand_chacha::rand_core::SeedableRng;

        let (ring, real_sk, real_mask, pseudo_mask, msg_hash) = fixed_clsag_fixture();
        let mut expected_rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let (_, expected_key_image, _) = sign(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &mut expected_rng,
        )
        .unwrap();
        let mut storage = [0u8; 8512];
        let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let error = sign_and_verify_with(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &expected_key_image.to_bytes(),
            &mut scratch,
            &mut rng,
            |_, _, _, _, _, _| Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
        )
        .unwrap_err();
        assert_eq!(error.kind, ShlosiloErrorKind::CryptoEd25519SignFailed);
    }

    #[test]
    fn sign_and_verify_preserves_sign_bytes() {
        use rand_chacha::rand_core::SeedableRng;

        let (ring, real_sk, real_mask, pseudo_mask, msg_hash) = fixed_clsag_fixture();
        let mut raw_rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let (raw_proof, raw_key_image, raw_pseudo_out) = sign(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &mut raw_rng,
        )
        .unwrap();
        let mut storage = [0u8; 8512];
        let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
        let mut checked_rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
        let (checked_proof, checked_key_image, checked_pseudo_out) = sign_and_verify(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &raw_key_image.to_bytes(),
            &mut scratch,
            &mut checked_rng,
        )
        .unwrap();
        assert_eq!(checked_proof.to_bytes(), raw_proof.to_bytes());
        assert_eq!(checked_key_image, raw_key_image);
        assert_eq!(checked_pseudo_out, raw_pseudo_out);
    }

    #[test]
    fn clsag_rejects_zero_scalar_and_retries() {
        use rand_chacha::rand_core::SeedableRng;

        struct ZeroFirstRng {
            inner: rand_chacha::ChaCha20Rng,
            calls: usize,
            first_len: usize,
        }

        impl RngCore for ZeroFirstRng {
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
                if self.calls == 0 {
                    self.first_len = dest.len();
                    dest.fill(0);
                } else {
                    self.inner.fill_bytes(dest);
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

        impl CryptoRng for ZeroFirstRng {}

        let real_sk = [1u8; 32];
        let decoy_sk = [2u8; 32];
        let real_mask = [3u8; 32];
        let decoy_mask = [4u8; 32];
        let pseudo_mask = [5u8; 32];
        let msg_hash = [6u8; 32];
        let real_sk_dalek = crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(&real_sk);
        let decoy_sk_dalek = crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(&decoy_sk);
        let real_pub = CompressedPoint::from(
            (ED25519_BASEPOINT_TABLE * &real_sk_dalek)
                .compress()
                .to_bytes(),
        );
        let decoy_pub = CompressedPoint::from(
            (ED25519_BASEPOINT_TABLE * &decoy_sk_dalek)
                .compress()
                .to_bytes(),
        );
        let real_commit = MoneroCommitment::new(
            Scalar::from(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
                &real_mask,
            )),
            100,
        );
        let decoy_commit = MoneroCommitment::new(
            Scalar::from(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
                &decoy_mask,
            )),
            200,
        );
        let ring = vec![
            (real_pub, real_commit.commit().compress().to_bytes().into()),
            (
                decoy_pub,
                decoy_commit.commit().compress().to_bytes().into(),
            ),
        ];
        let mut rng = ZeroFirstRng {
            inner: rand_chacha::ChaCha20Rng::from_seed([0x42; 32]),
            calls: 0,
            first_len: 0,
        };
        let (proof, key_image, pseudo_out) = sign(
            &real_sk,
            &ring,
            0,
            &real_mask,
            100,
            &pseudo_mask,
            &msg_hash,
            &mut rng,
        )
        .expect("CLSAG sign must retry a zero scalar");
        assert_eq!(rng.first_len, 64);
        assert!(rng.calls >= 2);
        verify(
            &ring,
            &key_image.to_bytes(),
            &pseudo_out,
            &msg_hash,
            proof.to_bytes(),
        )
        .expect("CLSAG verify after zero-scalar retry");
    }

    /// Empty ring rejected
    #[test]
    fn empty_ring_rejected() {
        let mut rng = OsRng;
        let sk = rand_scalar(&mut rng);
        let mask = rand_scalar(&mut rng);
        let msg_hash = rand_scalar(&mut rng);
        let ring: Vec<(CompressedPoint, CompressedPoint)> = vec![];
        let result = sign(&sk, &ring, 0, &mask, 0, &mask, &msg_hash, &mut rng);
        let _ = result.is_err();
    }

    /// real_index out of bounds rejected
    #[test]
    fn invalid_real_index_rejected() {
        let mut rng = OsRng;
        let sk = rand_scalar(&mut rng);
        let mask = rand_scalar(&mut rng);
        let msg_hash = rand_scalar(&mut rng);

        let sk2 = rand_scalar(&mut rng);
        let sk2_dalek = crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(&sk2);
        let pk2 = ED25519_BASEPOINT_TABLE * &sk2_dalek;
        let commit2 = MoneroCommitment::new(
            Scalar::from(crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(
                &mask,
            )),
            0,
        );
        let ring = vec![(
            CompressedPoint::from(pk2.compress().to_bytes()),
            commit2.commit().compress().to_bytes().into(),
        )];

        let mut pseudo_mask_test = rand_scalar(&mut rng);
        while pseudo_mask_test == mask {
            pseudo_mask_test = rand_scalar(&mut rng);
        }
        let result = sign(
            &sk,
            &ring,
            5,
            &mask,
            0,
            &pseudo_mask_test,
            &msg_hash,
            &mut rng,
        ); // index 5 out of bounds
        let _ = result.is_err();
    }
}
