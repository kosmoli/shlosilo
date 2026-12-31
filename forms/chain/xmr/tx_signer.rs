//! P1-06 real signing path: unsigned_txset → signed tx
//!
//! Aligned with keystone transfer.rs::construct_tx + transfer_key.rs + monero wallet2 genRctSimple:
//! 1. tx_key = random scalar r; with a subaddress output, tx_pub = r·B_sub (keystone transaction_keys)
//! 2. per-output: ECDH → shared_key = Hs(8Ra || varint(o))；
//!    mask = Hs("commitment_mask" || shared_key); amount encryption = Hs("amount"||shared_key)[..8] XOR
//! 3. extra = txpub (+ r·B_sub if subaddress and no additional keys) + requested payment id
//!    (encrypted with the unique recipient's 8Ra), or the legacy no-PID dummy
//! 4. BP+ over output commitments（bp_version=4 → RCTTypeBulletproofPlus, wire type=6）
//! 5. pseudo_out_i: genRctSimple chain `a[i]=rng (i<last), a[last]=Σout_masks−Σprev`; single input = Σout_masks
//! 6. assemble prefix → msg_hash = keccak(prefix) → CLSAG → full tx

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;

use crate::chain::xmr::rct_sig::prove_bulletproofs_plus;
// Alloc surface: consumers behind alloc-fallback / cfg(test).
#[cfg(any(feature = "alloc-fallback", test))]
use alloc::vec::Vec;
use monero_ed25519::CompressedPoint;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

/// Drop guard for the real mask working set — the single responsible party for zeroizing secrets.
/// The guard holds the Vec from creation until the function exits (normal return or any `?` path);
/// Drop erases it uniformly. Reads go only through the `get()` read-only borrow; there is no API that takes data away
/// (audit #6 re-review P1-01: into_inner used to unwrap before the CLSAG section, letting the last
/// error-path segment skip zeroization — eliminated per re-review recommendation).
/// Z5.3 F-cut: fixed owner capacity — the input count is bounded upstream by
/// the workspace sizing; over-cap push asserts loudly (G1, never truncate).
const MASK_GUARD_CAP: usize = 16;
/// Z5.3 F-cut: ring backing input bound (same bound as the mask guard).
/// Input tables the signer builds per transaction (`rings`, `tx_inputs`,
/// `ring_lens`), caller-carved: sized by the platform profile so the task stack no
/// longer grows with the input ceiling.
pub(crate) const MAX_INPUTS_TRACKED: usize = crate::limits::XMR_INPUTS_MAX;
/// Z5.3 F-cut: CLSAG wire body bound (s[ring] + c1 + D).
const CLSAG_WIRE_MAX: usize = 32 + (crate::types::caps::RING_MAX * 32) + 64;
/// Fixed staging capacity for the single aggregated BP+ signature.
/// 832 B is the measured maximum for `XMR_SIGN_OUTPUTS_MAX = 16` outputs.
const BP_SIGNATURE_BUF_BYTES: usize = 832;

struct ZeroizingMaskGuard {
    /// Z2.5 ledger: SECRET-OWNER container (audit #6/#8/#9 semantics — take-over
    /// copies + Drop zeroize + shadow attribution). Not plain storage: Z3 may swap
    /// the backing for a caller slab without changing the owner semantics.
    // Z5.3 F-cut: fixed-capacity owner storage (the Vec grew per input).
    // Over-cap push is an explicit panic-loud assert (never a silent drop).
    masks: [[u8; 32]; MASK_GUARD_CAP],
    len: usize,
    /// Audit #9 P2-01: owner identity tag — shadow records carry kind so tests can attribute precisely
    /// (closes the attribution gap where "the global latest slot cannot distinguish input_sk/real_mask")
    #[cfg(test)]
    kind: &'static str,
}
impl ZeroizingMaskGuard {
    /// Canonical vin order support (2026-10-24): the per-input secret arrays are
    /// filled in construction order and then permuted in lockstep with the
    /// public vin arrays by an in-place selection sort (no extra storage, no
    /// second secret derivation).
    /// Returns false when an index is out of range. Callers treat that as an internal
    /// invariant violation and refuse the request; `forms` must never abort the device
    /// (2026-11-15 red line), and the vin-order sort's bounds make this unreachable.
    fn swap(&mut self, a: usize, b: usize) -> bool {
        if a >= self.len || b >= self.len {
            return false;
        }
        self.masks.swap(a, b);
        true
    }

    #[allow(unused_variables)] // kind is used only by the cfg(test) shadow observer
    fn new(kind: &'static str) -> Self {
        Self {
            len: 0,
            masks: [[0u8; 32]; MASK_GUARD_CAP],
            #[cfg(test)]
            kind,
        }
    }
    /// Take-over semantics: after copying into the owner, **immediately zero the caller's buffer** — audit #8 P1-01,
    /// eliminating the "second live copy caused by [u8;32] being Copy"
    /// Returns false when the guard is full (caller maps it to `BufferTooSmall`).
    fn push_take(&mut self, mask: &mut [u8; 32]) -> bool {
        if self.len >= self.masks.len() {
            return false;
        }
        self.masks[self.len] = *mask;
        self.len += 1;
        mask.zeroize();
        true
    }
    /// Read-only borrow — data is never taken away; zeroization is fully handled by Drop
    /// (audit #6 re-review P1-01: into_inner would release protection before the last error-path segment)
    fn get(&self, idx: usize) -> Option<&[u8; 32]> {
        if idx < self.len {
            Some(&self.masks[idx])
        } else {
            None
        }
    }
}
/// Audit #7 Gate2 #1: test shadow buffer — landing spot for the real backing copy after Drop zeroization.
/// Compiled only under test; the static lifetime lets "observe Drop effects after consuming the guard" be UB-free.
#[cfg(test)]
mod shadow {
    // Test env = host (std feature); introduce std locally per existing convention inside this no_std crate
    extern crate std;
    use std::sync::{Mutex, MutexGuard};
    pub struct ShadowRecord {
        pub kind: &'static str,
        pub masks: alloc::vec::Vec<[u8; 32]>,
    }
    pub static SHADOW_RECORDS: Mutex<alloc::vec::Vec<ShadowRecord>> =
        Mutex::new(alloc::vec::Vec::new());
    static SHADOW_TX_LOCK: Mutex<()> = Mutex::new(());

    /// Audit #12 P2-01 transaction isolation: begin = clear before the call + hold the transaction lock; the
    /// returned Invocation holds the lock until Drop (parallel tests serialize into their own transactions);
    /// take_last = consumed-once marker after the call (record removed; cannot be consumed twice).
    pub struct Invocation {
        _lock: MutexGuard<'static, ()>,
    }

    impl Invocation {
        /// Take (consumptively) the last record in this transaction matching kind.
        pub fn take_last(self, kind: &str) -> Option<ShadowRecord> {
            let mut v = SHADOW_RECORDS.lock().unwrap_or_else(|e| e.into_inner());
            let idx = v.iter().rposition(|r| r.kind == kind)?;
            Some(v.remove(idx))
            // the transaction lock is released when self drops
        }
    }

    pub fn begin_invocation() -> Invocation {
        let lock = SHADOW_TX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        SHADOW_RECORDS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        Invocation { _lock: lock }
    }
}

/// Official genRctSimple pseudo-output mask chain:
/// `a[i] = random` (i < last), `a[last] = Σout_masks − Σ_{j<last} a[j]`.
/// Single input ⇒ last=0 ⇒ a[0] = Σout_masks, byte-for-byte identical to the existing `sum_outputs` semantics,
/// and consumes no extra rng (locks single-input determinism).
fn derive_pseudo_masks<R: RngCore>(
    n_in: usize,
    sum_out_masks: &crate::types::secret_scalar::SecretScalar,
    rng: &mut R,
) -> Result<ZeroizingMaskGuard> {
    if n_in == 0 {
        return Err(err());
    }
    let mut dest = ZeroizingMaskGuard::new("pseudo_mask");
    let mut sum_prev = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order([0u8; 32]);
    for i in 0..n_in {
        let mask = if i + 1 == n_in {
            sum_out_masks.sub_secret(&sum_prev)
        } else {
            let scalar = crate::chain::xmr::signing_rng::sample_scalar_64(rng);
            let m =
                crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(scalar.to_bytes());
            sum_prev = sum_prev.add_secret(&m);
            m
        };
        let mut bytes = mask.to_bytes();
        dest.push_take(&mut bytes);
    }
    sum_prev.zeroize_now();
    Ok(dest)
}

impl Drop for ZeroizingMaskGuard {
    fn drop(&mut self) {
        for m in self.masks.iter_mut() {
            m.zeroize();
        }
        // Audit #7 Gate2 #1: test visibility — copy the zeroized real backing into the static shadow;
        // tests consume records by kind within a transaction (begin_invocation holds the lock + clears first)
        // = observing the real Drop effect, no UB, no parallel clobbering (audit #12 P2-01)
        #[cfg(test)]
        {
            shadow::SHADOW_RECORDS
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(shadow::ShadowRecord {
                    kind: self.kind,
                    masks: self.masks[..self.len].to_vec(),
                });
        }
    }
}

use crate::chain::xmr::clsag::{self as clsag_mod};
#[cfg(test)]
use crate::chain::xmr::subaddress::hash_to_scalar;
use crate::chain::xmr::subaddress::hash_to_scalar_zeroizing;
use crate::chain::xmr::transaction::{
    bytes_to_monerod_scalar, monerod_scalar_to_bytes, TransactionPrefix, TxExtra, TxInput, TxOutput,
};
use crate::chain::xmr::unsigned_txset::{
    is_change_destination, requested_payment_id, same_address, validate_tx_semantics,
    TxConstructionData, TxDestinationEntry, TxPaymentId, XMR_OUTPUTS_MAX,
};
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
#[cfg(feature = "tx-phase-timing-ffi")]
use crate::tx_phase_hook::PhaseProbe;

// monero-ed25519 Pedersen commitment (same type as tx_builder)
type MonCommitment = monero_ed25519::Commitment;

/// RingCT wire type for the only range-proof form this signer emits.
///
/// The prover always emits Bulletproof+, so only `bp_version == 4` may be
/// labeled `RCTTypeBulletproofPlus` (wire type 6). Other versions, including
/// 0 and 3, are rejected rather than attaching another RCT type to a BP+ body.
pub fn resolve_rct_type(bp_version: u64) -> Result<u8> {
    match bp_version {
        4 => Ok(6), // RCTTypeBulletproofPlus
        _ => Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
    }
}

fn err() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
}

#[cfg(test)]
fn bytes_to_scalar(bytes: &[u8; 32]) -> curve25519_dalek::scalar::Scalar {
    curve25519_dalek::scalar::Scalar::from_bytes_mod_order(*bytes)
}

/// per-output derivation (shared key + mask + encrypted amount) — keystone commitments_and_encrypted_amounts
///
/// Audit #9 P1-03: shared_key/commitment_mask are ECDH-derived secrets — fields use a SecretBytes
/// owner (ZeroizeOnDrop) directly, protected from the moment of creation (eliminating both the
/// pre-construction `?` and the Copy source-copy problem). encrypted_amount/stealth/view_tag/
/// additional_tx_key are on-chain-visible data, not secrets, and are not erased.
struct OutputDerivation {
    /// 8Ra = r·A_v·8 (or change: view_sec·tx_pub·8)
    /// Audit #9 P1-03: secret fields use a SecretBytes owner from creation (ZeroizeOnDrop;
    /// previously a plain [u8;32] Copy field copied at construction — pre-construction `?` and source copies were never erased)
    shared_key: crate::types::SecretBytes<32>,
    /// 8Ra (cofactored ECDH shared point) — kept for the claimability
    /// self-audit (PIN-3, 2026-10-28) and owned from creation.
    eight_ra: crate::types::SecretBytes<32>,
    commitment_mask: crate::types::SecretBytes<32>,
    encrypted_amount: [u8; 8],
    stealth_address: [u8; 32],
    /// On-chain-visible data (public point), not a secret — no owner needed (audit #9 recheck:
    /// erasing it in the hand-written Drop last round was over-erasure; restored to array type)
    additional_tx_key: Option<[u8; 32]>,
    view_tag: u8,
}

/// Per-output additional tx-key derivation. The oracle generates a fresh
/// random keypair per destination (`keypair::generate`); this path derives the
/// per-output secret deterministically from the tx secret as a purpose
/// subdomain (§B.5 discipline — no fresh RNG surface, allocation-free):
/// `r_i = Hs("shlosilo/additional_tx_key" || r || varint(output_index))`.
/// Receiver-visible semantics are identical (each output gets an independent
/// r_i; only the per-output pubkeys cross the wire).
pub(crate) fn derive_output_add_key(
    r_bytes: &zeroize::Zeroizing<[u8; 32]>,
    index: usize,
) -> Result<crate::types::secret_scalar::SecretScalar> {
    let mut buf = zeroize::Zeroizing::new([0u8; 64]);
    buf[..26].copy_from_slice(b"shlosilo/additional_tx_key");
    buf[26..58].copy_from_slice(&**r_bytes);
    let mut len = 58usize;
    crate::chain::xmr::transaction::monero_encode_varint_at(&mut buf[..], &mut len, index as u64)?;
    Ok(
        crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(*hash_to_scalar_zeroizing(
            &buf[..len],
        )?),
    )
}

/// Per-output derivation, mirroring wallet2 `generate_output_ephemeral_keys`
/// (the oracle, cryptonote_tx_utils.cpp / device_default.cpp): a subaddress
/// destination with additional keys derives `ecdh = r_i · B_s` from the
/// PER-OUTPUT key r_i (never the main tx secret); everything else derives
/// `ecdh = r · B_dest` from the main tx secret. `r_i` is the per-output secret
/// (Some exactly when the additional-key table is in play and the dest is a
/// subaddress). The additional TABLE pubkey is computed by the caller (one
/// entry per vout, wallet2 rule).
fn derive_output(
    r: &crate::types::secret_scalar::SecretScalar,
    r_i: Option<&crate::types::secret_scalar::SecretScalar>,
    _view_sec: &[u8; 32],
    dest: &TxDestinationEntry,
    _tx_pub: &[u8; 32],
    index: usize,
) -> Result<OutputDerivation> {
    // Audit #10 P1-03: whitelisted point multiplication — secrets are never
    // exposed as &Scalar; decompression/multiplication happen internally.
    let ecdh_bytes = if let Some(ri) = r_i {
        ri.mul_point_secret(&dest.view_public_key)?
    } else {
        r.mul_point_secret(&dest.view_public_key)?
    };
    let ecdh_point = zeroize::Zeroizing::new(
        CompressedPoint::from(*ecdh_bytes.expose())
            .decompress()
            .ok_or_else(err)?
            .into(),
    );

    // 8Ra = ecdh · cofactor(8), compressed then || varint(index)
    let eight_ra = crate::types::secret_scalar::cofactor_compress(ecdh_point);

    // Audit #8 P0-01: temporary buffers go into Zeroizing from creation (avoiding manual cleanup ordering
    // affecting protocol semantics — previously od_data was zeroized before its consumers, so stealth used
    // Hs(empty) and the output address was wrong; zeroize on a Vec = clear + erase capacity)
    // Z5.3 F-cut: fixed stack staging (byte-identical hash inputs; the Vec
    // capacity-33 staging allocated per output).
    let mut od_data = zeroize::Zeroizing::new([0u8; 48]);
    od_data[..32].copy_from_slice(eight_ra.expose());
    let mut od_len = 32usize;
    crate::chain::xmr::transaction::monero_encode_varint_at(
        &mut od_data[..],
        &mut od_len,
        index as u64,
    )?;

    let mut hashed = hash_to_scalar_zeroizing(&od_data[..od_len])?;
    let shared_key = crate::types::SecretBytes::take(&mut hashed);

    // mask = Hs("commitment_mask" || shared_key)
    let mut mask_data = zeroize::Zeroizing::new([0u8; 47]);
    mask_data[..15].copy_from_slice(b"commitment_mask");
    mask_data[15..].copy_from_slice(shared_key.expose());
    let commitment_mask = {
        let mut hashed = hash_to_scalar_zeroizing(&mask_data[..])?;
        crate::types::SecretBytes::take(&mut hashed)
    };

    // enc amount = amount XOR Hs("amount"||shared_key)[..8] (LE)
    let mut amt_data = zeroize::Zeroizing::new([0u8; 38]);
    amt_data[..6].copy_from_slice(b"amount");
    amt_data[6..].copy_from_slice(shared_key.expose());
    let amt_mask = zeroize::Zeroizing::new(crate::encoding::keccak256::hash(&amt_data[..])?);
    let mut mask8 = zeroize::Zeroizing::new([0u8; 8]);
    mask8.copy_from_slice(&amt_mask[..8]);
    let amount_bytes = dest.amount.to_le_bytes();
    let mut encrypted_amount = zeroize::Zeroizing::new([0u8; 8]);
    for i in 0..8 {
        encrypted_amount[i] = amount_bytes[i] ^ mask8[i];
    }
    let encrypted_amount = *encrypted_amount;

    // stealth = B_dest + Hs(8Ra||varint(idx))·G(monero one-time address)
    // Audit #8 P0-01: Hs(8Ra||o) = shared_key (same hash) — reuse it directly
    // Audit #11 P1-02: Hs(shared_key) goes into a SecretScalar owner (the previous version's
    // hs_z = hs_scalar only zeroized the Copy copy, and decompression `?` happened before zeroization — two gaps);
    // spend key decompression moved before any secret derivation; all `?`s are covered by the owner's Drop
    let b_dest: curve25519_dalek::EdwardsPoint = CompressedPoint::from(dest.spend_public_key)
        .decompress()
        .ok_or_else(err)?
        .into();
    let hs = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(*shared_key.expose());
    let stealth_address = hs.mul_basepoint_add_point(&b_dest);

    // view tag = keccak("view_tag" || 8Ra || varint(o))[0]
    let mut vt_data = zeroize::Zeroizing::new([0u8; 50]);
    vt_data[..8].copy_from_slice(b"view_tag");
    vt_data[8..40].copy_from_slice(eight_ra.expose());
    let mut vt_len = 40usize;
    crate::chain::xmr::transaction::monero_encode_varint_at(
        &mut vt_data[..],
        &mut vt_len,
        index as u64,
    )?;
    let vtag_full = zeroize::Zeroizing::new(crate::encoding::keccak256::hash(&vt_data[..vt_len])?);
    let view_tag = vtag_full[0];

    // The additional TABLE pubkey is caller-owned (wallet2 pushes one entry
    // per vout — std and change outputs included — when the table is needed).
    let additional_tx_key = None;

    Ok(OutputDerivation {
        shared_key,
        eight_ra,
        commitment_mask,
        encrypted_amount,
        stealth_address,
        additional_tx_key,
        view_tag,
    })
}

/// PIN-3 (2026-10-28, F7-recovery lesson): claimability self-audit. Before an
/// output leaves the signer, the RECEIVER-side algebraic identity must resolve
/// for the true vout position: the shared key must be Hs(8Ra || varint(pos)),
/// `stealth - shared*G` must equal the destination spend key, and the view tag
/// must match derive_view_tag(8Ra, pos). This pins the two degrees of freedom
/// the F7 bug abused (additional-key choice and index) against the wallet2
/// receive rule — a mis-derived output can no longer leave the device.
fn verify_claim_identity(
    d: &OutputDerivation,
    eight_ra: &[u8; 32],
    pos: usize,
    dest: &TxDestinationEntry,
) -> Result<()> {
    use crate::chain::xmr::view_tag::derive_view_tag;
    let unclaimable = || ShlosiloError::new(ShlosiloErrorKind::OutputUnclaimable);
    // 1) index binding: the shared key must be the receiver's formula at pos
    let mut od = zeroize::Zeroizing::new([0u8; 48]);
    od[..32].copy_from_slice(eight_ra);
    let mut od_len = 32usize;
    crate::chain::xmr::transaction::monero_encode_varint_at(&mut od[..], &mut od_len, pos as u64)?;
    let mut hashed = hash_to_scalar_zeroizing(&od[..od_len])?;
    let shared = crate::types::SecretBytes::take(&mut hashed);
    if shared.expose() != d.shared_key.expose() {
        return Err(unclaimable());
    }
    // 2) view-tag binding
    if derive_view_tag(eight_ra, pos as u64) != d.view_tag {
        return Err(unclaimable());
    }
    // 3) claim identity: stealth == dest.spend + shared*G
    let b_dest: curve25519_dalek::EdwardsPoint = CompressedPoint::from(dest.spend_public_key)
        .decompress()
        .ok_or_else(err)?
        .into();
    let hs = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(*shared.expose());
    if hs.mul_basepoint_add_point(&b_dest) != d.stealth_address {
        return Err(unclaimable());
    }
    Ok(())
}

/// payment_id_xor = keccak(8Ra || 0x8d)[..8]
fn payment_id_xor(ecdh_view_times_tx_pub: &[u8; 32]) -> zeroize::Zeroizing<[u8; 8]> {
    // Z5.3 tail cut: fixed stack staging (the Vec allocated per call).
    let mut data = zeroize::Zeroizing::new([0u8; 33]);
    data[..32].copy_from_slice(ecdh_view_times_tx_pub);
    data[32] = 0x8d;
    let h =
        zeroize::Zeroizing::new(crate::encoding::keccak256::hash(&data[..]).unwrap_or([0u8; 32]));
    let mut out = zeroize::Zeroizing::new([0u8; 8]);
    out.copy_from_slice(&h[..8]);
    out
}

/// Construct and sign a full transaction from TxConstructionData (P1-06 core entry point)
///
/// **Input**:
/// - tx_data: parsed unsigned tx construction data (one tx)
/// - spend_sec / view_sec: derived wallet keys
/// - rng: randomness source (L3 injected; on device = TRNG)
///
/// **Output**: fully signed Transaction (wire format ready to use)
/// Z3.2b: per-tx wire slot cap (matches business `TX_BYTES_SLOT_MAX`; the
/// real monerod wire is ~2KiB single-input, cap 16KiB covers multi-input).
pub const TX_WIRE_SLOT_MAX: usize = 16 * 1024;

#[cfg(any(feature = "alloc-fallback", test))]
pub fn sign_tx_from_construction<R: RngCore + CryptoRng + Clone>(
    tx_data: &TxConstructionData,
    spend_sec: &[u8; 32],
    view_sec: &[u8; 32],
    rng: &mut R,
) -> Result<Vec<u8>> {
    // Convenience wrapper: r is generated randomly on the spot (use the _with_rngs variant when the §B.5 purpose subdomain is caller-determined).
    // With a single rng, consume in order: first 32B for r, the remaining stream for BP+/CLSAG (backwards compatible).
    // Audit #7 Gate1 #3: r is a Monero transaction secret key — Zeroizing along the whole path
    let r_bytes = {
        let r_scalar = crate::chain::xmr::signing_rng::sample_scalar_32(rng);
        zeroize::Zeroizing::new(r_scalar.to_bytes())
    };
    // Audit #8 P1-02: r is no longer materialized as a plain Copy Scalar — _with_rngs now takes a
    // Zeroizing byte owner, converted to a Scalar on demand at internal use sites (temporary, never lands)
    let mut rng2 = rng.clone();
    sign_tx_from_construction_with_rngs(tx_data, spend_sec, view_sec, &r_bytes, rng, &mut rng2)
}

/// Core signing (§B.5 decision): tx_key r is injected by the caller (purpose subdomain derivation),
/// bp_rng feeds Bulletproof+, and clsag_rng feeds CLSAG. Current production passes one
/// Clsag(0)-derived stream per transaction, bound to RequestDigest + tx ordinal + canonical
/// construction context v2; this signer consumes it sequentially across inputs.
/// Z3.2b legacy convenience (tests): returns the wire as an owned Vec. The
/// production path writes straight into the caller workspace via the `_into`
/// core; this shell is slated for Z3.5 shell collection (test-only surface).
#[cfg(any(feature = "alloc-fallback", test))]
pub fn sign_tx_from_construction_with_rngs<B: RngCore + CryptoRng, C: RngCore + CryptoRng>(
    tx_data: &TxConstructionData,
    spend_sec: &[u8; 32],
    view_sec: &[u8; 32],
    r_bytes: &zeroize::Zeroizing<[u8; 32]>,
    bp_rng: &mut B,
    clsag_rng: &mut C,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4096);
    // The caller-workspace core sizes by what it writes; here the Vec backend
    // grows infallibly — a fixed staging slice keeps the same core shape.
    let mut staging = alloc::vec![0u8; TX_WIRE_SLOT_MAX];
    // Z5.3 transitional: the wrapper self-provisions one staging Vec for the
    // BP+ prove scratch (the ws path passes a carved buffer; tracked).
    let mut multiexp_terms = Vec::with_capacity(crate::types::caps::SIGN_WS_BP_TERMS);
    multiexp_terms.resize(
        crate::types::caps::SIGN_WS_BP_TERMS,
        (
            curve25519_dalek::Scalar::ZERO,
            curve25519_dalek::constants::ED25519_BASEPOINT_POINT,
        ),
    );
    // Z5.3 D-cut transitional: the wrapper self-provisions the straus
    // scratch storage alongside the terms buffer (tracked).
    let mut straus_storage = alloc::vec![
        0u8;
        curve25519_dalek::scratch::StrausScratch::storage_bytes(
            crate::types::caps::SIGN_WS_BP_TERMS
        )
    ];
    let mut straus_scratch = match curve25519_dalek::scratch::StrausScratch::new(
        &mut straus_storage,
        crate::types::caps::SIGN_WS_BP_TERMS,
    )
    .map(|s| s.with_chunk_terms(crate::types::caps::SIGN_BP_CHUNK_TERMS))
    {
        Ok(s) => s,
        Err(_) => return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
    };
    let mut wip_storage = alloc::vec![
        0u8;
        monero_bulletproofs::WipScratch::storage_bytes(crate::types::caps::SIGN_WS_BP_TERMS)
    ];
    let mut wip_scratch = monero_bulletproofs::WipScratch::new(
        &mut wip_storage,
        crate::types::caps::SIGN_WS_BP_TERMS,
    )
    .ok_or(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    // Transitional wrapper (alloc-fallback / tests): provision the per-input tables
    // here exactly as the workspace carve does, so the core has one input shape.
    type RingRow = [(CompressedPoint, CompressedPoint); crate::types::caps::RING_MAX];
    let zero = CompressedPoint::from([0u8; 32]);
    let mut rings_buf = alloc::vec![[(zero, zero); crate::types::caps::RING_MAX];
        crate::limits::XMR_INPUTS_MAX];
    let mut tx_inputs_buf = alloc::vec![TxInput::new(heapless::Vec::new(), [0u8; 32]);
        crate::limits::XMR_INPUTS_MAX];
    let mut ring_lens_buf = alloc::vec![0usize; crate::limits::XMR_INPUTS_MAX];
    let rows: &mut [RingRow] = {
        // SAFETY: `vec![vec![...]]` is exactly `[cap][RING_MAX]` of the same element type.
        unsafe {
            core::slice::from_raw_parts_mut(
                rings_buf.as_mut_ptr().cast::<RingRow>(),
                rings_buf.len(),
            )
        }
    };
    let n = sign_tx_from_construction_with_rngs_into(
        tx_data,
        spend_sec,
        view_sec,
        r_bytes,
        bp_rng,
        clsag_rng,
        &mut staging,
        InputTables {
            rings: rows,
            tx_inputs: &mut tx_inputs_buf,
            ring_lens: &mut ring_lens_buf,
        },
        &mut multiexp_terms,
        &mut straus_scratch,
        &mut wip_scratch,
    )?;
    out.extend_from_slice(&staging[..n]);
    Ok(out)
}

/// Caller-carved backing for the three per-input tables.
///
/// Every slice is fully initialized by the carve before it is handed here (rings to
/// zero points, `tx_inputs` to empty inputs, `ring_lens` to 0), so this struct carries
/// plain `&mut` slices rather than `MaybeUninit`: initialise-on-carve costs one pass
/// over `XMR_INPUTS_MAX` slots and removes an unsafe read-before-write contract from
/// the signing core.
pub struct InputTables<'a> {
    /// `[cap][RING_MAX]` of (dest one-time address, on-chain commitment point).
    pub rings: &'a mut [[(CompressedPoint, CompressedPoint); crate::types::caps::RING_MAX]],
    /// `[cap]` of (relative key offsets, key image) in construction order.
    pub tx_inputs: &'a mut [crate::chain::xmr::transaction::TxInput],
    /// `[cap]` ring length per input.
    pub ring_lens: &'a mut [usize],
}

/// Number of populated sources in a construction record.
fn source_count(tx_data: &TxConstructionData) -> usize {
    tx_data.sources.iter().flatten().count()
}

/// The signer's fixed tables: `PREFIX_INPUTS_MAX` inputs, `PREFIX_OUTPUTS_MAX`
/// outputs. Exceeding either is a **recoverable capacity error** - the wallet can
/// hand over a smaller spend - and must be reported as such (BufferTooSmall ->
/// "REQUEST TOO LARGE" on screen). It used to `assert!` inside the build loop,
/// which panicked the whole device on the 17th input (2026-11-15).
/// Outputs the signer can actually answer: the BP+ commitment table holds
/// `monero_bulletproofs::MAX_COMMITMENTS` (16) aggregated commitments, one per output.
///
/// A3a-01 (external audit 2026-11-19): this used to be `PREFIX_OUTPUTS_MAX` (64), so a
/// 17..=64-output request passed the entry check and then panicked on
/// `commitments[..outs_len]` — before the back end ever got the chance to refuse. The
/// wire format can carry more outputs, but this implementation proves one BP+ batch, so
/// the honest answer is a recoverable capacity error.
pub(crate) const XMR_SIGN_OUTPUTS_MAX: usize = XMR_OUTPUTS_MAX;

pub(crate) fn check_table_caps(inputs: usize, outputs: usize) -> Result<()> {
    use crate::chain::xmr::transaction::PREFIX_INPUTS_MAX;
    if inputs > PREFIX_INPUTS_MAX || outputs > XMR_SIGN_OUTPUTS_MAX {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    Ok(())
}

/// A3a-02 (external audit 2026-11-19): the per-input tables are CARVED BY THE CALLER, so
/// the config cap says nothing about how long they really are. Before this guard the
/// build loop indexed `tx_inputs[i]` / `rings[i]` with only the config cap checked, i.e.
/// a legal-looking call with a short workspace panicked instead of answering
/// `BufferTooSmall`. Checked once at the entry, before any secret is derived.
pub(crate) fn check_table_lengths(
    inputs: usize,
    tx_inputs_len: usize,
    rings_len: usize,
    ring_lens_len: usize,
) -> Result<()> {
    if inputs > tx_inputs_len || inputs > rings_len || inputs > ring_lens_len {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    Ok(())
}

/// Public per-output derivation facts shared by the wire signer and the
/// wallet2 cold-map key-image recomputation. Keeping one planner prevents the
/// two consumers from drifting on change ECDH or additional-key selection.
pub(crate) struct OutputDerivationPlan {
    pub(crate) need_additional_txkeys: bool,
    pub(crate) change_eight_ra: crate::types::SecretBytes<32>,
    pub(crate) tx_pub: [u8; 32],
}

impl OutputDerivationPlan {
    /// wallet2 uses the per-output secret only for subaddress destinations
    /// when the additional-key table is active. Standard destinations keep the
    /// main tx secret even when that table is present.
    pub(crate) fn uses_per_output_key(&self, dest: &TxDestinationEntry) -> bool {
        self.need_additional_txkeys && dest.is_subaddress
    }
}

/// Validate an injected transaction key before any output derivation.
fn checked_tx_key(
    r_bytes: &zeroize::Zeroizing<[u8; 32]>,
) -> Result<crate::types::secret_scalar::SecretScalar> {
    let r = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(**r_bytes);
    if r.is_zero() {
        return Err(ShlosiloError::new(
            ShlosiloErrorKind::EntropyInjectionInvalid,
        ));
    }
    Ok(r)
}

/// Mirror wallet2's transaction-key classification and change ECDH exactly.
pub(crate) fn plan_output_derivations(
    tx_data: &TxConstructionData,
    view_sec: &[u8; 32],
    r_bytes: &zeroize::Zeroizing<[u8; 32]>,
) -> Result<OutputDerivationPlan> {
    let r = checked_tx_key(r_bytes)?;
    let is_change_dest = |d: &TxDestinationEntry| is_change_destination(tx_data, d);
    let mut num_std = 0usize;
    let mut num_sub = 0usize;
    let mut single_dest_sub: Option<[u8; 32]> = None;
    for (index, destination) in tx_data.splitted_dsts.iter().enumerate() {
        if is_change_dest(destination) {
            continue;
        }
        // Change destinations are not recipients and must not enter the
        // duplicate-address history. Otherwise a zero change dummy sharing the
        // recipient's key pair can suppress that recipient and force TxPub=rG.
        if tx_data
            .splitted_dsts
            .iter()
            .take(index)
            .any(|previous| !is_change_dest(previous) && same_address(previous, destination))
        {
            continue;
        }
        if destination.is_subaddress {
            num_sub += 1;
            single_dest_sub = Some(destination.spend_public_key);
        } else {
            num_std += 1;
        }
    }
    let need_additional_txkeys = num_sub > 0 && (num_std > 0 || num_sub > 1);
    let single_sub_shape = num_std == 0 && num_sub == 1;
    let tx_pub_point = if single_sub_shape {
        let sub = single_dest_sub.ok_or_else(err)?;
        r.mul_point(&sub)?
    } else {
        r.mul_basepoint()
    };
    let point = crate::types::secret_scalar::SecretScalar::from_slice(view_sec)
        .mul_point_secret(&tx_pub_point)?;
    let change_ecdh_pt = zeroize::Zeroizing::new(
        CompressedPoint::from(*point.expose())
            .decompress()
            .ok_or_else(err)?
            .into(),
    );
    Ok(OutputDerivationPlan {
        need_additional_txkeys,
        change_eight_ra: crate::types::secret_scalar::cofactor_compress(change_ecdh_pt),
        tx_pub: tx_pub_point,
    })
}

/// Core signing into a caller-workspace slot (Z3.2b). `out` receives the
/// official monerod wire directly; over-slot raises explicit BufferTooSmall
/// (RequiredLength), never truncation.
/// `multiexp_terms` is the caller-owned BP+ prove scratch (Z5.3 pool cut):
/// At least `caps::SIGN_WS_BP_TERMS` entries; over-cap is an explicit Err
/// before any proving starts. The ws path carves it from `SignWs`; wrappers
/// self-provision one staging Vec (tracked transitional).
// Every argument is an independent caller-owned concern (tx data, two key
// halves, the tx secret, two purpose-subdomain RNGs, the wire out slot, and
// the BP+ prove scratch); bundling them would obscure the ownership contracts.
#[allow(clippy::too_many_arguments)]
pub fn sign_tx_from_construction_with_rngs_into<B: RngCore + CryptoRng, C: RngCore + CryptoRng>(
    tx_data: &TxConstructionData,
    spend_sec: &[u8; 32],
    view_sec: &[u8; 32],
    r_bytes: &zeroize::Zeroizing<[u8; 32]>,
    bp_rng: &mut B,
    clsag_rng: &mut C,
    out: &mut [u8],
    tables: InputTables<'_>,
    multiexp_terms: &mut [(curve25519_dalek::Scalar, curve25519_dalek::EdwardsPoint)],
    straus: &mut curve25519_dalek::scratch::StrausScratch,
    wip: &mut monero_bulletproofs::WipScratch,
) -> Result<usize> {
    if tx_data.splitted_dsts.is_empty() || tx_data.sources.is_empty() {
        return Err(err());
    }
    // Review and signing must agree on the complete semantic transaction
    // before any key material is used: economics, output ceiling, curve
    // points, address text/type binding, payment ids and change identity.
    validate_tx_semantics(tx_data)?;
    // Audit #9 P1-02: r is a transaction secret key — SecretScalar owner
    // (dalek Scalar is Copy with no Drop; plain bindings on `?` paths would never be zeroized);
    // consumption goes through with_scalar borrows; no plain Scalar bindings at the outer layer
    let r = checked_tx_key(r_bytes)?;
    // Capacity, not corruption (2026-11-15): a request with more sources/outputs
    // than the fixed tables hold is RECOVERABLE - the wallet can re-select fewer
    // coins - so it must come back as BufferTooSmall ("REQUEST TOO LARGE"), never
    // as a panic. `check_table_caps` is the pinned contract for both counts.
    check_table_caps(source_count(tx_data), tx_data.splitted_dsts.len())?;
    // A3a-02: the caller carves these tables, so their real lengths are part of the
    // contract (the config cap above does not imply them).
    check_table_lengths(
        source_count(tx_data),
        tables.tx_inputs.len(),
        tables.rings.len(),
        tables.ring_lens.len(),
    )?;
    // Change is always wallet-owned. External recipients use their own view
    // secret, so only the change key pair can be validated against ours here;
    // non-change ownership is filtered by destination_subaddress_index.
    let main_spend_pub =
        crate::types::secret_scalar::SecretScalar::from_slice(spend_sec).mul_basepoint();
    if tx_data.change_dts.amount > 0
        && !crate::chain::xmr::subaddress::destination_view_matches(
            &main_spend_pub,
            view_sec,
            &tx_data.change_dts,
        )
    {
        return Err(ShlosiloError::new(ShlosiloErrorKind::InvariantViolation));
    }
    let rct_type = resolve_rct_type(tx_data.rct_config.bp_version)?;

    // One planner owns the wallet2 classification and change ECDH rules; the
    // cold-map KI path in business::sign consumes the same plan.
    let output_plan = plan_output_derivations(tx_data, view_sec, r_bytes)?;
    let need_additional_txkeys = output_plan.need_additional_txkeys;
    let change_eight_ra = &output_plan.change_eight_ra;
    let tx_pub = output_plan.tx_pub;
    let is_change_dest = |d: &TxDestinationEntry| is_change_destination(tx_data, d);

    #[cfg(feature = "tx-phase-timing-ffi")]
    let mut px2 = PhaseProbe::start(2);
    // ---- 2. per-output derivation (keystone commitments_and_encrypted_amounts) ----

    // Z5.3 tail cut: fixed per-output staging (the Vec grew per output; the
    // placeholder owners are overwritten in-loop and zeroized on drop).
    //
    // Sized by the SIGNING output ceiling, not the wire model's: this array is
    // `OutInfo` x 64 in the wire bound (>=26 KB of stack, and the sign path's
    // deepest frame), while a signed transaction can never carry more than
    // `XMR_SIGN_OUTPUTS_MAX` destinations (`check_table_caps` rejects it before
    // this point). 16 entries is the whole legal domain.
    const OUTINFO_MAX: usize = XMR_SIGN_OUTPUTS_MAX;
    const _: () = assert!(OUTINFO_MAX <= crate::chain::xmr::transaction::PREFIX_OUTPUTS_MAX);
    if tx_data.splitted_dsts.len() > OUTINFO_MAX {
        // Unreachable behind `check_table_caps`; kept so the fixed array can
        // never be indexed past its end if that gate ever moves.
        return Err(err());
    }
    let outinfo_placeholder = || OutInfo {
        deriv: OutputDerivation {
            shared_key: crate::types::SecretBytes::new([0u8; 32]),
            eight_ra: crate::types::SecretBytes::zeroed(),
            commitment_mask: crate::types::SecretBytes::new([0u8; 32]),
            encrypted_amount: [0u8; 8],
            stealth_address: [0u8; 32],
            view_tag: 0,
            additional_tx_key: None,
        },
        is_change: false,
        dest: crate::chain::xmr::unsigned_txset::TxDestinationEntry {
            original: heapless::Vec::new(),
            amount: 0,
            spend_public_key: [0u8; 32],
            view_public_key: [0u8; 32],
            is_subaddress: false,
            is_integrated: false,
        },
        change_eight_ra: None,
    };
    let mut outs: [OutInfo; OUTINFO_MAX] = core::array::from_fn(|_| outinfo_placeholder());
    let mut outs_len = 0usize;

    for (i, dest) in tx_data.splitted_dsts.iter().enumerate() {
        let is_change = is_change_dest(dest);
        // Oracle: one additional key per destination (change included) and one
        // table pubkey per VOUT when the table is in play — the stock receiver
        // indexes it by output position and requires len == vout count.
        let r_i = if need_additional_txkeys {
            Some(derive_output_add_key(r_bytes, i)?)
        } else {
            None
        };
        let add_pub = match r_i.as_ref() {
            Some(ri) => Some(if dest.is_subaddress {
                ri.mul_point(&dest.spend_public_key)?
            } else {
                ri.mul_basepoint()
            }),
            None => None,
        };
        if is_change {
            // change uses the view_sec·TxPub path: manual derivation (derive_output's r·A_v does not apply)
            // Audit #8 P1-02: change-branch temporary buffers follow the same discipline as the main branch (Zeroizing owner)
            // Audit #11 P1-03: hashes go straight into the owner where produced (no more plain arrays landing)
            let shared_key = {
                // Z5.3 final sweep: fixed stack staging (was Vec).
                let mut od = zeroize::Zeroizing::new([0u8; 48]);
                od[..32].copy_from_slice(change_eight_ra.expose());
                let mut od_len = 32usize;
                crate::chain::xmr::transaction::monero_encode_varint_at(
                    &mut od[..],
                    &mut od_len,
                    i as u64,
                )?;
                let mut hashed = hash_to_scalar_zeroizing(&od[..od_len])?;
                crate::types::SecretBytes::take(&mut hashed)
            };
            let commitment_mask = {
                let mut md = zeroize::Zeroizing::new([0u8; 47]);
                md[..15].copy_from_slice(b"commitment_mask");
                md[15..].copy_from_slice(shared_key.expose());
                let mut hashed = hash_to_scalar_zeroizing(&md[..])?;
                crate::types::SecretBytes::take(&mut hashed)
            };
            let encrypted_amount = {
                let mut ad = zeroize::Zeroizing::new([0u8; 38]);
                ad[..6].copy_from_slice(b"amount");
                ad[6..].copy_from_slice(shared_key.expose());
                let h = zeroize::Zeroizing::new(crate::encoding::keccak256::hash(&ad[..])?);
                let mut m8 = zeroize::Zeroizing::new([0u8; 8]);
                m8.copy_from_slice(&h[..8]);
                let amount_bytes = dest.amount.to_le_bytes();
                let mut encrypted_amount = zeroize::Zeroizing::new([0u8; 8]);
                for i in 0..8 {
                    encrypted_amount[i] = amount_bytes[i] ^ m8[i];
                }
                *encrypted_amount
            };
            // stealth (change also outputs a one-time address) — audit #11 P1-03:
            // hs goes into a SecretScalar owner; decompression moved earlier, all `?`s covered by the owner's Drop
            let b_dest: curve25519_dalek::EdwardsPoint =
                CompressedPoint::from(dest.spend_public_key)
                    .decompress()
                    .ok_or_else(err)?
                    .into();
            let hs = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(
                *shared_key.expose(),
            );
            let stealth_address = hs.mul_basepoint_add_point(&b_dest);
            // view tag
            let mut vt = zeroize::Zeroizing::new([0u8; 50]);
            vt[..8].copy_from_slice(b"view_tag");
            vt[8..40].copy_from_slice(change_eight_ra.expose());
            let mut vt_len = 40usize;
            crate::chain::xmr::transaction::monero_encode_varint_at(
                &mut vt[..],
                &mut vt_len,
                i as u64,
            )?;
            let vt_full = zeroize::Zeroizing::new(crate::encoding::keccak256::hash(&vt[..vt_len])?);
            outs[outs_len] = OutInfo {
                deriv: OutputDerivation {
                    shared_key,
                    commitment_mask,
                    encrypted_amount,
                    stealth_address,
                    additional_tx_key: add_pub,
                    eight_ra: crate::types::SecretBytes::zeroed(),
                    view_tag: vt_full[0],
                },
                is_change: true,
                dest: dest.clone(),
                change_eight_ra: Some(change_eight_ra),
            };
            verify_claim_identity(&outs[outs_len].deriv, outs[outs_len].eight_ra(), i, dest)?;
            outs_len += 1;
        } else {
            let ecdh_r_i = if output_plan.uses_per_output_key(dest) {
                r_i.as_ref()
            } else {
                None
            };
            let mut deriv = derive_output(&r, ecdh_r_i, view_sec, dest, &tx_pub, i)?;
            deriv.additional_tx_key = add_pub;
            verify_claim_identity(&deriv, deriv.eight_ra.expose(), i, dest)?;
            outs[outs_len] = OutInfo {
                deriv,
                is_change: false,
                dest: dest.clone(),
                change_eight_ra: None,
            };
            outs_len += 1;
        }
    }

    // ---- 3. extra（txpub + additional keys + payment_id XOR(change)）----
    let mut extra = TxExtra::new().with_tx_pub_key(tx_pub);
    for o in &outs[..outs_len] {
        if let Some(add) = o.deriv.additional_tx_key {
            extra = extra.with_additional_pub_key(add)?;
        }
    }
    // Real payment ids come from the reviewed request. wallet2's <=2-output
    // zero encrypted dummy normalizes to no PID; only that path keeps the
    // historical two-output change-ECDH dummy bytes.
    match requested_payment_id(tx_data)? {
        Some(TxPaymentId::Encrypted8(payment_id)) => {
            // Mirror `recipients`: a self-payment may share the change address,
            // so classify the unique recipient by residual amount rather than
            // by the signer's address-only change flag.
            let mut change_remaining = tx_data.change_dts.amount;
            let recipient = outs[..outs_len]
                .iter()
                .find(|output| {
                    let mut recipient_amount = output.dest.amount;
                    if change_remaining > 0 && same_address(&output.dest, &tx_data.change_dts) {
                        let taken = recipient_amount.min(change_remaining);
                        recipient_amount -= taken;
                        change_remaining -= taken;
                    }
                    recipient_amount > 0
                })
                .ok_or_else(err)?;
            // Monero encrypts PID with the main tx key and destination view
            // pub. Validation permits standard/integrated recipients, or a
            // single subaddress recipient only when every non-change output
            // is that same subaddress and no same-address change output has a
            // positive recipient residual.
            let eight_ra = r.mul_point_cofactor(&recipient.dest.view_public_key)?;
            let xor = crate::chain::xmr::view_tag::payment_id_xor(eight_ra.expose());
            extra = extra.with_encrypted_payment_id(
                crate::chain::xmr::view_tag::encrypt_payment_id(&payment_id, &xor),
            );
        }
        None => {
            // splitted_dsts.len()==2 and has change → encrypted payment_id into extra (keystone extra())
            // In the fixture the change is the main address; its payment_id_xors come from the 8Ra of view_sec·TxPub XOR an all-zero pid
            if tx_data.splitted_dsts.len() == 2 {
                if let Some(o) = outs.iter().find(|o| o.is_change) {
                    let xor = payment_id_xor(o.eight_ra());
                    let zero_pid = [0u8; 8];
                    let mut enc8 = [0u8; 8];
                    for i in 0..8 {
                        enc8[i] = zero_pid[i] ^ xor[i];
                    }
                    extra = extra.with_encrypted_payment_id(enc8);
                }
            }
        }
    }

    // ---- 4. outputs ----
    // Z5.3 H-cut: fixed staging feeding the prefix (was Vec).
    let mut tx_outputs: [TxOutput; crate::chain::xmr::transaction::PREFIX_OUTPUTS_MAX] =
        core::array::from_fn(|_| TxOutput::new_tagged(0, [0u8; 32], 0));
    let mut tx_outputs_len = 0usize;
    for o in &outs[..outs_len] {
        if tx_outputs_len >= crate::chain::xmr::transaction::PREFIX_OUTPUTS_MAX {
            return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
        }
        tx_outputs[tx_outputs_len] = TxOutput::new_tagged(
            0, // in an RCT tx's wire/prefix, vout amounts are always 0 (real amounts live in ecdhInfo)
            o.deriv.stealth_address,
            o.deriv.view_tag,
        );
        tx_outputs_len += 1;
    }

    // ---- 5. inputs: key_offsets(relative) + key images ----
    // Caller-carved tables (phase 4a): the three per-input arrays no longer live on the
    // task stack. The carve initialised every slot, so they are plain slices.
    let InputTables {
        rings,
        tx_inputs,
        ring_lens,
    } = tables;
    let mut tx_inputs_len = 0usize;
    // Audit #6 re-review Gate1 #4: empty sources already rejected at function entry; n>=1 enters the secret
    // owner setup. Multi-input follows the genRctSimple chain; no hard rejection here anymore.
    let mut input_real_masks = ZeroizingMaskGuard::new("real_mask");
    // Z5.3 F-cut: fixed ring backing (the Vec-of-Vecs grew per input and
    // per ring member). Over-cap asserts loudly (G1).
    // (rings / ring_lens come from `tables`, carved and initialised by the caller.)
    // Audit #7 Gate1 #4: key_offset is a secret used to build the one-time spend key —
    // never lands in a Vec; input_sk is derived immediately inside the loop into a ZeroizingGuard (owner holds it to the end)
    let mut input_sks = ZeroizingMaskGuard::new("input_sk");
    for (i_track, src) in tx_data.sources.iter().flatten().enumerate() {
        // key offsets: absolute→relative (monero absolute_output_offsets_to_relative, ascending differences)
        // Z2.3 (2026-09-24, option 2): leaf cap RING_MAX (protocol-hard ring size).
        let mut offs: heapless::Vec<u64, { crate::types::caps::RING_MAX }> = heapless::Vec::new();
        for o in src.outputs.iter() {
            offs.push(o.index)
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
        }
        offs.sort_unstable();
        for i in (1..offs.len()).rev() {
            offs[i] -= offs[i - 1];
        }
        // Audit #9 P1-01: the offset is returned as a SecretBytes owner; no
        // plain Copy binding or success-path-only manual zeroization is needed.
        let (key_image, key_offset) =
            crate::chain::xmr::subaddress::derive_input_from_source_owned(
                view_sec,
                spend_sec,
                src,
                tx_data.subaddr_account,
                &tx_data.subaddr_indices,
            )?;
        if tx_inputs_len >= tx_inputs.len() {
            // A3a-02: bound by the caller's ACTUAL slice, not the config cap — the entry
            // guard makes this unreachable, but forms must never abort the device
            // (2026-11-15 red line), so the tightest bound stays here too.
            return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
        }
        tx_inputs[tx_inputs_len] = TxInput::new(offs.clone(), key_image);
        tx_inputs_len += 1;
        // key_offset is derived and consumed immediately (no intermediate Vec); zeroized in place after push_take
        // A3a-10: the derived one-time spend key arrives as an owner (`SecretBytes`); the
        // pool takes it over in place, which also zeroes the owner's copy.
        let mut input_sk =
            crate::chain::xmr::subaddress::derive_input_spend_key(spend_sec, key_offset.expose())?;
        if !input_sks.push_take(input_sk.expose_mut()) {
            // Guard full: capacity, reported like every other over-cap refusal.
            return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
        } // input_sk taken over in place into the owner; key_offset drops zeroized here
          // P1-03 + audit #8 P1-01: mask written into a local buffer then taken over in place via push_take
          // (after push the caller's buffer is zeroized immediately; no second live copy exists)
        let mut mask_copy = [0u8; 32];
        src.mask.write_into(&mut mask_copy);
        if !input_real_masks.push_take(&mut mask_copy) {
            return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
        } // TxSourceEntry.mask = the real output's true blinding factor
          // (OutputEntry.mask is the on-chain C point; treating real_entry.mask as a blinding to recompute is wrong)
          // ring members: (dest one-time address, on-chain commitment C point bytes).
          // OutputEntry.mask = the on-chain outPk commitment (not a blinding factor), used directly as a point;
          // monerod verify reads the same C from the chain — both sides' inputs must match byte for byte.
          // Both bounds are enforced up front by check_table_caps (input count) and by the
          // ring protocol cap; they stay non-panicking because `forms` must never abort.
        if i_track >= ring_lens.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
        }
        if src.outputs.len() > crate::types::caps::RING_MAX {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        // A3a-02 (external audit 2026-11-19): the ring row holds RING_MAX members. The
        // `offs` push above already refuses a 17th member (heapless capacity), but that
        // made a wire-driven bound implicit and invisible in review; state it here.
        if src.outputs.len() > crate::types::caps::RING_MAX {
            return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
        }
        for (j, o) in src.outputs.iter().enumerate() {
            rings[i_track][j] = (CompressedPoint::from(o.dest), CompressedPoint::from(o.mask));
        }
        ring_lens[i_track] = src.outputs.len();
    }

    // ---- 5b. canonical vin order (2026-10-24 incident) ----
    // monero's `check_tx_inputs` rejects any tx whose vin key images are not
    // strictly DESCENDING ("transaction has unsorted inputs", blockchain.cpp:
    // `memcmp(current, last) >= 0`). wallet2 sorts the sources by key image
    // before signing; mirror that here. The per-source derivations above ran
    // once in construction order (they are NOT re-run — the derivation path is
    // not idempotent for matching probes), so the arrays are permuted in
    // lockstep afterwards with an in-place selection sort: zero extra storage
    // and construction-order independent output.
    let mut vin_order: [u8; MAX_INPUTS_TRACKED] = core::array::from_fn(|i| i as u8);
    for i in 0..tx_inputs_len {
        let mut best = i;
        for j in (i + 1)..tx_inputs_len {
            if tx_inputs[j].key_image > tx_inputs[best].key_image {
                best = j;
            }
        }
        if best != i {
            tx_inputs.swap(i, best);
            rings.swap(i, best);
            ring_lens.swap(i, best);
            // vin_order is a plain array (infallible swap); the secret guards report
            // bounds violations instead of panicking.
            vin_order.swap(i, best);
            if !input_sks.swap(i, best) || !input_real_masks.swap(i, best) {
                // Bounds are i, best < tx_inputs_len == the number of pushes, so this is
                // unreachable; refusing beats aborting (forms red line).
                return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
            }
        }
    }

    #[cfg(feature = "tx-phase-timing-ffi")]
    if let Some(p) = px2.as_mut() {
        p.end();
    }
    #[cfg(feature = "tx-phase-timing-ffi")]
    let mut px3 = PhaseProbe::start(3);
    // ---- 6. prefix hash (CLSAG message additionally needs rct base + BP elements; see step 8) ----
    // Z5.3 tail: the clones are moves — `tx_inputs`/`tx_outputs`/`extra` are
    // dead after this point (the wire reuses `prefix_bytes`, per the
    // consensus-critical serialize-once invariant below).
    // Non-zero unlock_time is deprecated for new transactions and refused by
    // validate_tx_semantics above; the signed prefix always carries zero.
    let prefix = TransactionPrefix::new(
        0,
        &tx_inputs[..tx_inputs_len],
        &tx_outputs[..tx_outputs_len],
        extra,
    )?;
    // Serialize once and reuse these exact bytes for both the CLSAG message and
    // final wire. This invariant is consensus-critical: even a valid field
    // omitted only from the hash-side serializer makes the signature unverifiable.
    // Z5.3: prefix serializes into its FINAL wire position — the hashed
    // bytes are literally the wire bytes (the serialize-once invariant gets
    // stronger). `off` is the wire cursor from here to the end.
    let mut off = 0usize;
    prefix.serialize_into(out, &mut off)?;
    let prefix_hash = crate::encoding::keccak256::hash(&out[..off])?;

    // ---- 7. BP+ over output commitments ----
    // x8/x9/x10: rct_base drill-down sub-probes (bb3aa58 follow-up)
    #[cfg(feature = "tx-phase-timing-ffi")]
    let mut px8 = PhaseProbe::start(8);
    // Z5.1 (2026-09-25): commitments live in a fixed Zeroizing owner (the
    // mask-bearing values keep their wipe duty HERE — the vendor witness now
    // borrows; see the vendor patch note). Capacity = MAX_COMMITMENTS (the
    // BP+ protocol cap), so the fixed array can never bind.
    let mut commitments = zeroize::Zeroizing::new(core::array::from_fn::<
        MonCommitment,
        { XMR_SIGN_OUTPUTS_MAX },
        _,
    >(|_| {
        MonCommitment::new(monero_ed25519::Scalar::ZERO, 0)
    }));
    let n_commitments = outs_len;
    for (slot, o) in commitments[..n_commitments]
        .iter_mut()
        .zip(outs[..outs_len].iter())
    {
        *slot = MonCommitment::new(
            bytes_to_monerod_scalar(o.deriv.commitment_mask.expose()),
            o.dest.amount,
        );
    }
    #[cfg(feature = "tx-phase-timing-ffi")]
    if let Some(p) = px8.as_mut() {
        p.end();
    }
    #[cfg(feature = "tx-phase-timing-ffi")]
    let mut px9 = PhaseProbe::start(9);
    // Audit #7 Gate1 #5: commitments are public on-chain data (Pedersen commitments are broadcast with the tx and contain
    // no mask plaintext); clone is not a secret-copy problem — but the value has no consumers after this, so move it to eliminate the copy
    let bp = prove_bulletproofs_plus(
        bp_rng,
        &commitments[..n_commitments],
        multiexp_terms,
        straus,
        wip,
    )?;
    #[cfg(feature = "tx-phase-timing-ffi")]
    if let Some(p) = px9.as_mut() {
        p.end();
    }
    #[cfg(feature = "tx-phase-timing-ffi")]
    let mut px11 = PhaseProbe::start(11);
    // Σ out masks: curve25519_dalek scalar field arithmetic, then converted back to monero bytes
    // Audit #9 P1-02: sum of blinding masks — SecretScalar owner (zeroized by Drop on error paths;
    // m inside the loop is erased after use, never landing in a plain binding)
    let mut sum_out_masks =
        crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(monerod_scalar_to_bytes(
            &bytes_to_monerod_scalar(outs[0].deriv.commitment_mask.expose()),
        ));
    for o in &outs[1..] {
        // Audit #12 P1-01: summands are owners from creation (the old code bound m as a plain Scalar,
        // fed through add_assign(&Scalar) with cleanup relying solely on manual zeroize — early `?` returns
        // or future refactors would leak erasure; SecretScalar Drop covers the whole path)
        let m = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(
            monerod_scalar_to_bytes(&bytes_to_monerod_scalar(o.deriv.commitment_mask.expose())),
        );
        sum_out_masks.add_assign(&m);
    }

    // ---- 8. full_message = H(prefix_hash ‖ H(rct_base) ‖ H(BP+ fields)) ----
    // The official get_pre_mlsag_hash first concatenates and hashes BP+ fields A,A1,B,r1,s1,d1,L*,R*,
    // then does a final cn_fast_hash over the three 32B hashes; signature_write provides the field string without count.
    let base_start = off;
    {
        crate::types::push::push_slice(out, &mut off, &[rct_type])?;
        crate::chain::xmr::transaction::monero_encode_varint_at(
            out,
            &mut off,
            compute_fee(tx_data),
        )?;
        for o in &outs[..outs_len] {
            crate::types::push::push_slice(out, &mut off, &o.deriv.encrypted_amount)?;
        }
        for o in &outs[..outs_len] {
            let c = MonCommitment::new(
                bytes_to_monerod_scalar(o.deriv.commitment_mask.expose()),
                o.dest.amount,
            );
            crate::types::push::push_slice(out, &mut off, &c.commit().compress().to_bytes())?;
        }
    }
    let rct_base_hash = crate::encoding::keccak256::hash(&out[base_start..off])?;
    #[cfg(feature = "tx-phase-timing-ffi")]
    if let Some(p) = px11.as_mut() {
        p.end();
    }
    #[cfg(feature = "tx-phase-timing-ffi")]
    let mut px10 = PhaseProbe::start(10);
    // Z5.3 tail: fixed buffer instead of a Vec; capacity is named above.
    let mut bp_sig_bytes = [0u8; BP_SIGNATURE_BUF_BYTES];
    let bp_sig_len = crate::error::map_io_err(
        bp.signature_serialize_into(&mut bp_sig_bytes),
        ShlosiloErrorKind::EncodingInvalidFormat,
    )?;
    // get_pre_mlsag_hash hashes the flattened BP+ fields first, then hashes
    // exactly three 32-byte keys: prefix hash, base hash, and BP+ fields hash.
    let bp_sig_hash = crate::encoding::keccak256::hash(&bp_sig_bytes[..bp_sig_len])?;
    let mut full_msg_in = [0u8; 96];
    full_msg_in[..32].copy_from_slice(&prefix_hash);
    full_msg_in[32..64].copy_from_slice(&rct_base_hash);
    full_msg_in[64..].copy_from_slice(&bp_sig_hash);
    let msg_hash = crate::encoding::keccak256::hash(&full_msg_in)?;

    // Audit #6 re-review Gate1 #1: the guard is never unwrapped and holds the Vec until the function exits —
    // when any `?` in the CLSAG section (derive_input_spend_key / clsag sign) fails,
    // Drop still erases all masks (re-review evidence: 3 kinds of early returns after into_inner skipped zeroization)

    #[cfg(feature = "tx-phase-timing-ffi")]
    if let Some(p) = px10.as_mut() {
        p.end();
    }
    #[cfg(feature = "tx-phase-timing-ffi")]
    if let Some(p) = px3.as_mut() {
        p.end();
    }
    #[cfg(feature = "tx-phase-timing-ffi")]
    let mut px4 = PhaseProbe::start(4);
    // ---- 9. CLSAG per input: pseudo_mask follows the genRctSimple chain ----
    // Official: a[i]=skGen (i<last); a[last]=Σout_masks−Σprev_pseudo.
    // Single input ⇒ no rng consumed, a[0]=Σout_masks, consistent with the existing monero-clsag sum_outputs semantics.
    // Per input, clsag::sign is called with sum_outputs = that input's a[i] — with a single-element list
    // the library treats sum_outputs as the last mask, equivalent to using our precomputed a[i].
    let pseudo_masks = derive_pseudo_masks(tx_data.sources.len(), &sum_out_masks, clsag_rng)?;
    // Z5.3 F-cut: fixed CLSAG wire + pseudo-out staging.
    let mut clsag_wire = [[0u8; CLSAG_WIRE_MAX]; MAX_INPUTS_TRACKED];
    let mut clsag_wire_lens = [0usize; MAX_INPUTS_TRACKED];
    let mut pseudo_outs_arr = [[0u8; 32]; MAX_INPUTS_TRACKED];
    let mut pseudo_outs_len = 0usize;

    for i in 0..tx_inputs_len {
        // canonical vin order: the per-input arrays are sorted; pick the source
        // through the permutation so ring/mask/sk/amount all describe the same
        // input (2026-10-24 incident fix).
        let src = tx_data
            .sources
            .iter()
            .flatten()
            .nth(vin_order[i] as usize)
            .ok_or_else(err)?;
        let ring: &[(CompressedPoint, CompressedPoint)] = &rings[i][..ring_lens[i]];
        // Audit #7 Gate1 #5: pseudo_mask is a blinding scalar — owner holds it to the end
        let pseudo_mask_bytes: &[u8; 32] = pseudo_masks.get(i).ok_or_else(err)?;
        // Gate1 #2: read-only borrow; no plain stack copies created
        let real_mask_bytes: &[u8; 32] = input_real_masks.get(i).ok_or_else(err)?;

        // CLSAG signing private key = one-time input sk (spend + key_offset) — already derived into the
        // ZeroizingMaskGuard in the collection loop; read-only borrow here (audit #7 Gate1 #4)
        let input_sk_bytes: &[u8; 32] = input_sks.get(i).ok_or_else(err)?;
        let real_output = u8::try_from(src.real_output).map_err(|_| err())?;
        let (clsag_proof, _ki, pseudo_out_bytes) = clsag_mod::sign_and_verify(
            input_sk_bytes,
            ring,
            real_output,
            real_mask_bytes,
            src.amount,
            pseudo_mask_bytes,
            &msg_hash,
            &tx_inputs[i].key_image,
            straus,
            clsag_rng,
        )?;
        // proof.bytes layout = pseudo_out(32) ‖ s[mixin+1] ‖ c1(32) ‖ D(32)
        let body = clsag_proof.wire_body();
        if body.len() > CLSAG_WIRE_MAX {
            return Err(err());
        }
        clsag_wire[i][..body.len()].copy_from_slice(body);
        clsag_wire_lens[i] = body.len();
        debug_assert_eq!(clsag_proof.to_bytes().len(), 32 + ring_lens[i] * 32 + 64);
        pseudo_outs_arr[pseudo_outs_len] = pseudo_out_bytes;
        pseudo_outs_len += 1;
    }

    // Audit #6 re-review: the single responsible party for mask zeroization = ZeroizingMaskGuard::drop,
    // executed automatically on function exit (normal return or any `?` path); no manual cleanup points.

    // Audit #7 Gate1 #5 + #9 P1-02: sum_out_masks is the sum of output blindings —
    // no consumers after the CLSAG loop, zeroize explicitly; error paths covered by SecretScalar Drop
    // (dalek Scalar is itself Copy with no Drop — last round's comment was an incorrect safety claim)
    sum_out_masks.zeroize_now();

    #[cfg(feature = "tx-phase-timing-ffi")]
    if let Some(p) = px4.as_mut() {
        p.end();
    }
    #[cfg(feature = "tx-phase-timing-ffi")]
    let mut px5 = PhaseProbe::start(5);
    // ---- 10. official monerod wire serialization ----
    // Z5.3: nbp + the BP+ proof land in place as well; the tail assembler
    // only appends CLSAGs and pseudoOuts over the remaining slot.
    crate::types::push::push_slice(out, &mut off, &[1u8])?; // nbp varint = 1
    let bp_wire_len = crate::error::map_io_err(
        bp.serialize_into(&mut out[off..]),
        ShlosiloErrorKind::EncodingInvalidFormat,
    )?;
    off += bp_wire_len;
    let mut sink = crate::types::push::SinkCursor::new(&mut out[off..]);
    let r = build_official_wire(
        &mut sink,
        &clsag_wire,
        &clsag_wire_lens,
        &pseudo_outs_arr,
        pseudo_outs_len,
    );
    #[cfg(feature = "tx-phase-timing-ffi")]
    if let Some(p) = px5.as_mut() {
        p.end();
    }
    r?;
    Ok(off + sink.pos())
}

/// fee = inputs − splitted outputs (change already included in splitted)
fn compute_fee(tx_data: &TxConstructionData<'_>) -> u64 {
    let input_sum: u64 = tx_data.sources.iter().flatten().map(|s| s.amount).sum();
    let out_sum: u64 = tx_data.splitted_dsts.iter().map(|d| d.amount).sum();
    input_sum.saturating_sub(out_sum)
}

struct OutInfo<'a> {
    deriv: OutputDerivation,
    is_change: bool,
    dest: TxDestinationEntry,
    change_eight_ra: Option<&'a crate::types::SecretBytes<32>>,
}

impl<'a> OutInfo<'a> {
    fn eight_ra(&self) -> &[u8; 32] {
        self.change_eight_ra
            .map(|owner| owner.expose())
            .unwrap_or_else(|| self.deriv.eight_ra.expose())
    }
}

/// Assemble the official monerod wire-format transaction (binary_archive layout reverse-confirmed by P1-06 oracle)
///
/// Layout: `prefix ‖ rct_base ‖ prunable`, no total-length prefix; ecdhInfo/outPk/CLSAGs/pseudoOuts
/// arrays are all **count-free** (binary_archive's no-arg `begin_array()` overload); vin has a variant
/// tag 0x02 and a VARINT amount; vout amount uses VARINT.
fn build_official_wire<S: crate::types::push::Sink>(
    out: &mut S,
    clsag_wire: &[[u8; CLSAG_WIRE_MAX]],
    clsag_wire_lens: &[usize],
    pseudo_outs: &[[u8; 32]],
    pseudo_outs_len: usize,
) -> Result<()> {
    // Z3.2b: Sink-generic assembly. Z5.3: prefix, rct base, nbp and the BP+
    // proof are already at their final wire positions (serialize-once: those
    // are the very bytes hashed above); this tail appends the rest in order:
    // CLSAGs (no count; element count inferred from mixin+1): s[ring]‖c1‖D,
    // then pseudoOuts (no count). Byte layout unchanged.
    for (w, len) in clsag_wire.iter().zip(clsag_wire_lens.iter()) {
        out.put(&w[..*len])?;
    }
    for po in &pseudo_outs[..pseudo_outs_len] {
        out.put(po)?;
    }
    Ok(())
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[test]
    fn rct_type_resolver_accepts_only_bp4_bulletproof_plus() {
        assert_eq!(resolve_rct_type(4).expect("BP+ version 4"), 6);
        for bp_version in [0, 1, 2, 3, 5, u64::MAX] {
            let error = resolve_rct_type(bp_version)
                .expect_err("only bp_version 4 has a matching prover and wire type");
            assert_eq!(
                error.kind,
                ShlosiloErrorKind::EncodingInvalidFormat,
                "bp_version={bp_version} must fail closed"
            );
        }
    }

    #[test]
    fn bp_signature_fits_staging_buffer_for_nine_through_sixteen_outputs() {
        use alloc::vec;
        use rand_chacha::rand_core::SeedableRng;

        let mut covered = 0usize;
        for n in 9..=XMR_SIGN_OUTPUTS_MAX {
            let mut rng = rand_chacha::ChaCha20Rng::from_seed([n as u8; 32]);
            let commitments: Vec<MonCommitment> = (0..n)
                .map(|i| {
                    let mut mask_bytes = [0u8; 32];
                    mask_bytes[..8].copy_from_slice(&((i as u64) + 1).to_le_bytes());
                    MonCommitment::new(
                        bytes_to_monerod_scalar(&mask_bytes),
                        ((i as u64) + 1) * 1_000_000,
                    )
                })
                .collect();
            let mut terms = vec![
                (
                    curve25519_dalek::Scalar::ZERO,
                    curve25519_dalek::constants::ED25519_BASEPOINT_POINT,
                );
                crate::types::caps::SIGN_WS_BP_TERMS
            ];
            let mut straus_storage = vec![
                0u8;
                curve25519_dalek::scratch::StrausScratch::storage_bytes(
                    crate::types::caps::SIGN_WS_BP_TERMS,
                )
            ];
            let mut straus = curve25519_dalek::scratch::StrausScratch::new(
                &mut straus_storage,
                crate::types::caps::SIGN_WS_BP_TERMS,
            )
            .expect("sized Straus storage");
            let mut wip_storage = vec![
                0u8;
                monero_bulletproofs::WipScratch::storage_bytes(
                    crate::types::caps::SIGN_WS_BP_TERMS,
                )
            ];
            let mut wip = monero_bulletproofs::WipScratch::new(
                &mut wip_storage,
                crate::types::caps::SIGN_WS_BP_TERMS,
            )
            .expect("sized WIP storage");
            let bp =
                prove_bulletproofs_plus(&mut rng, &commitments, &mut terms, &mut straus, &mut wip)
                    .unwrap_or_else(|error| panic!("n={n}: BP+ prove failed: {error:?}"));

            let mut signature = [0u8; BP_SIGNATURE_BUF_BYTES];
            let serialized = bp.signature_serialize_into(&mut signature);
            assert!(
                serialized.is_ok(),
                "BP+ signature-buffer assertion: n={n}, capacity={}, result={serialized:?}",
                signature.len()
            );
            let len = serialized.expect("serialization succeeded");
            assert_eq!(len, 832, "n={n}: exact BP+ signature length");
            covered += 1;
        }
        assert_eq!(covered, 8, "regression must cover every n in 9..=16");
    }

    /// Drop zeroization observability: read guard.masks directly in the same module — all zeros after drop.
    /// (GPT re-review Gate1 #5: fault-injection anchors must test the owner's Drop path,
    /// not just the final error code)
    /// Audit #7 Gate2 #1: real Drop observation — after the guard's Drop zeroizes its own backing,
    /// the copy lands in the static shadow buffer SHADOW_POST_DROP; the guard is genuinely consumed via
    /// Box::into_raw + drop_in_place and the test reads the static shadow asserting all zeros (no UB: the shadow's
    /// lifetime is independent of the guard). Previous version's flaw (re-review P1-01): only ran a zeroize
    /// loop over a manual Vec, never triggering a real Drop.
    #[test]
    fn guard_drop_zeroizes_real_backing() {
        // Audit #8 P1-03 revision: an ordinary Box drop(g) consumes the guard — Drop does zeroize +
        // copy into the synchronized Mutex shadow; reading the shadow afterwards observes the real Drop effect, no UB,
        // no leaks, parallel-safe (passes Miri --test-threads=2). The old raw-pointer/deliberate-leak
        // struct approach was removed (failed Miri leak check).
        let invocation = shadow::begin_invocation();
        let g = {
            let mut g = ZeroizingMaskGuard::new("test");
            let mut a = [0xAAu8; 32];
            g.push_take(&mut a);
            let mut b = [0x55u8; 32];
            g.push_take(&mut b);
            g
        };
        drop(g); // real Drop: zeroize + Mutex shadow copy
        let shadow = invocation
            .take_last("test")
            .expect("shadow must be populated by guard Drop in this invocation");
        assert_eq!(
            shadow.masks.len(),
            2,
            "shadow must capture the dropped guard's masks"
        );
        assert!(
            shadow.masks.iter().all(|m| m.iter().all(|&b| b == 0)),
            "real guard Drop must zeroize its own backing"
        );
    }

    /// Audit #7 Gate1 #4: owner type invariants — not Clone/not Copy, needs_drop is true
    #[test]
    fn guard_owner_type_invariants() {
        assert!(core::mem::needs_drop::<ZeroizingMaskGuard>());
        static_assertions::assert_not_impl_any!(ZeroizingMaskGuard: Clone, Copy);
        // OutputDerivation is likewise a secret owner (contains shared_key/commitment_mask)
        assert!(core::mem::needs_drop::<OutputDerivation>());
        static_assertions::assert_not_impl_any!(OutputDerivation: Clone, Copy);
    }

    fn assert_secret_bytes_owner(_: &crate::types::SecretBytes<32>) {}

    #[test]
    fn output_plan_change_eight_ra_is_owned_and_drop_zeroizes() {
        assert!(core::mem::needs_drop::<OutputDerivationPlan>());
        static_assertions::assert_not_impl_any!(OutputDerivationPlan: Clone, Copy);
        let mut slot = core::mem::MaybeUninit::<OutputDerivationPlan>::uninit();
        // SAFETY: the slot is initialized before any field access, and the raw
        // bytes pointer is used only for deliberate test-only drop forensics.
        unsafe {
            let slot_ptr = slot.as_mut_ptr();
            slot_ptr.write(OutputDerivationPlan {
                need_additional_txkeys: true,
                change_eight_ra: crate::types::SecretBytes::new([0xA5u8; 32]),
                tx_pub: [0x11u8; 32],
            });
            assert_secret_bytes_owner(&(*slot_ptr).change_eight_ra);
            let bytes_ptr = (*slot_ptr).change_eight_ra.expose() as *const [u8; 32];
            assert_eq!(core::ptr::read_unaligned(bytes_ptr), [0xA5u8; 32]);
            core::ptr::drop_in_place(slot_ptr);
            assert_eq!(core::ptr::read_unaligned(bytes_ptr), [0u8; 32]);
        }
    }

    #[test]
    fn output_derivation_eight_ra_is_owned_and_drop_zeroizes() {
        let mut slot = core::mem::MaybeUninit::<OutputDerivation>::uninit();
        // SAFETY: initialize the whole value, borrow the owner's real byte
        // pointer, then observe that exact storage after its Drop has run.
        unsafe {
            let slot_ptr = slot.as_mut_ptr();
            slot_ptr.write(OutputDerivation {
                shared_key: crate::types::SecretBytes::new([0x22u8; 32]),
                eight_ra: crate::types::SecretBytes::new([0x5Au8; 32]),
                commitment_mask: crate::types::SecretBytes::new([0x33u8; 32]),
                encrypted_amount: [0u8; 8],
                stealth_address: [0u8; 32],
                additional_tx_key: None,
                view_tag: 0,
            });
            assert_secret_bytes_owner(&(*slot_ptr).eight_ra);
            let bytes_ptr = (*slot_ptr).eight_ra.expose() as *const [u8; 32];
            assert_eq!(core::ptr::read_unaligned(bytes_ptr), [0x5Au8; 32]);
            core::ptr::drop_in_place(slot_ptr);
            assert_eq!(core::ptr::read_unaligned(bytes_ptr), [0u8; 32]);
        }
    }

    /// get() is a read-only borrow: returns a reference to the data without transferring ownership (the guard still holds it and still owns zeroization)
    #[test]
    fn guard_get_is_borrow_not_take() {
        let mut g = ZeroizingMaskGuard::new("test");
        let mut c = [0x42u8; 32];
        g.push_take(&mut c);
        {
            let borrowed = g.get(0).expect("idx 0 must exist");
            assert_eq!(borrowed[0], 0x42);
        }
        // the guard still holds the data (after get)
        assert_eq!(g.len /* logical (Z5.3 fixed backing) */, 1);
        assert_eq!(g.masks[0][0], 0x42);
    }

    /// genRctSimple: single input a[0] = Σout, and consumes no rng (locks existing determinism).
    #[test]
    fn pseudo_mask_chain_single_equals_sum_and_consumes_no_rng() {
        use rand_chacha::rand_core::{RngCore, SeedableRng};
        let mut sum_bytes = [0u8; 32];
        sum_bytes[0] = 7;
        let sum = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(sum_bytes);
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x11u8; 32]);
        let mut rng_clone = rng.clone();
        let g = derive_pseudo_masks(1, &sum, &mut rng).expect("n=1");
        assert_eq!(g.get(0).expect("mask 0"), &sum.to_bytes());
        assert_eq!(g.len /* logical (Z5.3 fixed backing) */, 1);
        // no rng consumed: another fill should match a clone never touched by derive
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        rng.fill_bytes(&mut a);
        rng_clone.fill_bytes(&mut b);
        assert_eq!(a, b, "n=1 must not consume clsag rng");
    }

    #[test]
    fn injected_tx_key_zero_is_rejected_before_derivation() {
        let zero = zeroize::Zeroizing::new([0u8; 32]);
        let error = checked_tx_key(&zero).unwrap_err();
        assert_eq!(error.kind, ShlosiloErrorKind::EntropyInjectionInvalid);

        let nonzero = zeroize::Zeroizing::new([1u8; 32]);
        assert!(!checked_tx_key(&nonzero).unwrap().is_zero());
    }

    #[test]
    fn bp_plus_scalar_sampler_rejects_zero_and_retries() {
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

        impl rand_core::CryptoRng for ZeroFirstRng {}

        let mut rng = ZeroFirstRng {
            inner: rand_chacha::ChaCha20Rng::from_seed([0x24; 32]),
            calls: 0,
            first_len: 0,
        };
        let scalar = monero_ed25519::Scalar::random(&mut rng);
        assert_ne!(
            scalar,
            monero_ed25519::Scalar::from(curve25519_dalek::Scalar::ZERO)
        );
        assert_eq!(rng.first_len, 64);
        assert!(rng.calls >= 2);
    }

    /// genRctSimple: n=2, a[0] comes from rng, a[1] = Σout − a[0], Σa = Σout.
    #[test]
    fn pseudo_mask_chain_two_last_equals_sum_minus_first() {
        use curve25519_dalek::Scalar;
        use rand_chacha::rand_core::{RngCore, SeedableRng};
        let mut sum_bytes = [0u8; 32];
        sum_bytes[0] = 9;
        let sum = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(sum_bytes);
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x22u8; 32]);
        let mut rng_expect = rng.clone();
        let g = derive_pseudo_masks(2, &sum, &mut rng).expect("n=2");
        let mut raw = [0u8; 64];
        rng_expect.fill_bytes(&mut raw);
        let first = Scalar::from_bytes_mod_order_wide(&raw);
        let last = Scalar::from_bytes_mod_order(sum.to_bytes()) - first;
        assert_eq!(g.get(0).expect("mask 0"), &first.to_bytes());
        assert_eq!(g.get(1).expect("mask 1"), &last.to_bytes());
        let total = first + last;
        assert_eq!(total.to_bytes(), sum.to_bytes());
    }

    /// genRctSimple: any n, Σa[i] = Σout_masks (scalar form of the balance).
    #[test]
    fn pseudo_mask_chain_n3_sums_to_sum_out() {
        use curve25519_dalek::Scalar;
        use rand_chacha::rand_core::SeedableRng;
        let mut sum_bytes = [0u8; 32];
        sum_bytes[0] = 11;
        let sum = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(sum_bytes);
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x33u8; 32]);
        let g = derive_pseudo_masks(3, &sum, &mut rng).expect("n=3");
        assert_eq!(g.len /* logical (Z5.3 fixed backing) */, 3);
        let mut acc = Scalar::ZERO;
        for i in 0..3 {
            acc += Scalar::from_bytes_mod_order(*g.get(i).expect("mask"));
        }
        assert_eq!(acc.to_bytes(), sum.to_bytes());
    }

    /// n=0 rejected (shape, before any secret owner is set up).
    #[test]
    fn pseudo_mask_chain_zero_inputs_rejected() {
        use rand_chacha::rand_core::SeedableRng;
        let sum = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order([1u8; 32]);
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x44u8; 32]);
        assert!(derive_pseudo_masks(0, &sum, &mut rng).is_err());
    }

    /// Audit #11 P0-01 (second layer): a hostile destination view key ([0x02;32]
    /// undecompressible) through the public signer — must return Err, not panic (the re-review PoC
    /// observed a panic via catch_unwind; with panic=abort on device this is a full-device DoS).
    #[test]
    fn hostile_destination_point_returns_err_not_panic() {
        use crate::chain::xmr::unsigned_txset::{
            OutputEntry, RctConfig, TxDestinationEntry, TxSourceEntry,
        };
        use crate::types::SecretBytes;

        let test_seed = [0x42u8; 64];
        let path = crate::derivation::monero_reduce_scalar::MoneroPath::mainnet(0);
        let kp = crate::derivation::monero_reduce_scalar::derive(&test_seed, &path).unwrap();
        let spend_sec =
            *crate::curve_primitive::ed25519::scalar_to_secret_bytes(kp.spend_priv()).expose();
        let view_sec =
            *crate::curve_primitive::ed25519::scalar_to_secret_bytes(kp.view_priv()).expose();

        let source = TxSourceEntry {
            outputs: heapless::Vec::from_slice(&[OutputEntry {
                index: 0,
                dest: [0x33u8; 32],
                mask: [0x33u8; 32],
            }])
            .unwrap(),
            real_output: 0,
            real_out_tx_key: zeroize::Zeroizing::new([0; 32]),
            real_out_additional_tx_keys: heapless::Vec::new(),
            real_output_in_tx_index: 0,
            amount: 1000,
            rct: true,
            mask: SecretBytes::new([0x66u8; 32]),
            multisig_kLRki: crate::chain::xmr::unsigned_txset::MultisigKLRki::new(
                [0; 32], [0; 32], [0; 32], [0; 32],
            ),
        };
        // hostile destination: view_public_key = [0x02;32] (re-review PoC encoding)
        let dest = TxDestinationEntry {
            original: heapless::Vec::new(),
            amount: 900,
            spend_public_key: [0x02u8; 32],
            view_public_key: [0x02u8; 32],
            is_subaddress: false,
            is_integrated: false,
        };
        let mut t_src = [None; 1];
        let mut t_src_f = crate::types::SliceVec::new(&mut t_src);
        t_src_f.push(Some(source)).unwrap();
        let mut t_sd =
            core::array::from_fn::<TxDestinationEntry, 1, _>(|_| TxDestinationEntry::default());
        let mut t_sd_f = crate::types::SliceVec::new(&mut t_sd);
        t_sd_f.push(dest.clone()).unwrap();
        let mut t_sel = [0usize; 1];
        let mut t_sel_f = crate::types::SliceVec::new(&mut t_sel);
        t_sel_f.push(0usize).unwrap();
        let mut t_extra: [u8; 0] = [];
        let mut t_dests: [TxDestinationEntry; 0] = [];
        let mut t_sub: [u32; 0] = [];
        let tx_data = crate::chain::xmr::unsigned_txset::TxConstructionData {
            sources: t_src_f,
            change_dts: dest.clone(),
            splitted_dsts: t_sd_f,
            selected_transfers: t_sel_f,
            extra: crate::types::SliceVec::new(&mut t_extra),
            unlock_time: 0,
            use_rct: 1,
            rct_config: RctConfig::default(),
            dests: crate::types::SliceVec::new(&mut t_dests),
            subaddr_account: 0,
            subaddr_indices: crate::types::SliceVec::new(&mut t_sub),
        };

        use rand_chacha::rand_core::SeedableRng;
        let rng = rand_chacha::ChaCha20Rng::from_seed([0x77u8; 32]);
        let mut bp_rng = rng.clone();
        let mut clsag_rng = rng.clone();
        let r_bytes = zeroize::Zeroizing::new([0x77u8; 32]);
        let result = sign_tx_from_construction_with_rngs(
            &tx_data,
            &spend_sec,
            &view_sec,
            &r_bytes,
            &mut bp_rng,
            &mut clsag_rng,
        );
        // hostile input → Err (no panic — this test surviving is the proof)
        let e = result.unwrap_err();
        assert_eq!(e.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    }
}

#[cfg(test)]
fn test_wallet_keys() -> ([u8; 32], [u8; 32]) {
    let test_seed = [0x42u8; 64];
    let path = crate::derivation::monero_reduce_scalar::MoneroPath::mainnet(0);
    let kp = crate::derivation::monero_reduce_scalar::derive(&test_seed, &path).unwrap();
    (
        *crate::curve_primitive::ed25519::scalar_to_secret_bytes(kp.spend_priv()).expose(),
        *crate::curve_primitive::ed25519::scalar_to_secret_bytes(kp.view_priv()).expose(),
    )
}

#[cfg(test)]
fn point_of(n: u64) -> [u8; 32] {
    (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &curve25519_dalek::Scalar::from(n))
        .compress()
        .to_bytes()
}

#[cfg(test)]
fn mask_of(b: u8) -> [u8; 32] {
    [b; 32]
}

#[cfg(test)]
fn test_dest(amount: u64, pt: [u8; 32], is_subaddress: bool) -> TxDestinationEntry {
    TxDestinationEntry {
        original: heapless::Vec::new(),
        amount,
        spend_public_key: pt,
        view_public_key: pt,
        is_subaddress,
        is_integrated: false,
    }
}

#[cfg(test)]
fn test_main_dest(amount: u64, spend_sec: &[u8; 32], view_sec: &[u8; 32]) -> TxDestinationEntry {
    TxDestinationEntry {
        original: heapless::Vec::new(),
        amount,
        spend_public_key: crate::types::secret_scalar::SecretScalar::from_slice(spend_sec)
            .mul_basepoint(),
        view_public_key: crate::types::secret_scalar::SecretScalar::from_slice(view_sec)
            .mul_basepoint(),
        is_subaddress: false,
        is_integrated: false,
    }
}

/// Build a source owned by this wallet: real dest = (spend+offset)·G, real C = Commit(mask, amount).
#[cfg(test)]
fn owned_source(
    spend_sec: &[u8; 32],
    view_sec: &[u8; 32],
    amount: u64,
    real_mask: [u8; 32],
    tx_pub: [u8; 32],
    decoy_k: u64,
) -> crate::chain::xmr::unsigned_txset::TxSourceEntry {
    use crate::chain::xmr::unsigned_txset::{OutputEntry, TxSourceEntry};
    use crate::types::SecretBytes;
    let key_offset =
        crate::chain::xmr::subaddress::calc_output_key_offset(view_sec, &tx_pub, 0, 0, 0).unwrap();
    let spend_scalar = curve25519_dalek::Scalar::from_bytes_mod_order(*spend_sec);
    let offset_scalar = curve25519_dalek::Scalar::from_bytes_mod_order(key_offset);
    let wallet_dest = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &(spend_scalar + offset_scalar))
        .compress()
        .to_bytes();
    let c_real = MonCommitment::new(bytes_to_monerod_scalar(&real_mask), amount)
        .commit()
        .compress()
        .to_bytes();
    TxSourceEntry {
        outputs: heapless::Vec::from_slice(&[
            OutputEntry {
                index: 0,
                dest: wallet_dest,
                mask: c_real,
            },
            OutputEntry {
                index: 100,
                dest: point_of(decoy_k),
                mask: point_of(decoy_k + 10),
            },
        ])
        .unwrap(),
        real_output: 0,
        real_out_tx_key: zeroize::Zeroizing::new(tx_pub),
        real_out_additional_tx_keys: heapless::Vec::new(),
        real_output_in_tx_index: 0,
        amount,
        rct: true,
        mask: SecretBytes::new(real_mask),
        multisig_kLRki: crate::chain::xmr::unsigned_txset::MultisigKLRki::new(
            [0; 32], [0; 32], [0; 32], [0; 32],
        ),
    }
}

/// Official verRctSemanticsSimple: ΣpseudoOuts = ΣoutPk + fee·H.
#[cfg(test)]
fn assert_rct_simple_balance(wire: &[u8], expect_fee: u64) {
    use crate::chain::xmr::transaction::monero_decode_varint;
    use curve25519_dalek::traits::Identity;
    let mut pos = 0;
    let prefix = TransactionPrefix::deserialize(wire, &mut pos).expect("prefix");
    let n_in = prefix.inputs_len;
    let n_out = prefix.outputs_len;
    assert!(n_in >= 1);
    assert!(n_out >= 1);
    pos += 1; // rct type
    let fee = monero_decode_varint(wire, &mut pos).expect("fee");
    assert_eq!(fee, expect_fee);
    pos += n_out * 8; // ecdhInfo
    let mut sum_out = curve25519_dalek::EdwardsPoint::identity();
    for _ in 0..n_out {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&wire[pos..pos + 32]);
        pos += 32;
        sum_out += curve25519_dalek::edwards::CompressedEdwardsY(pk)
            .decompress()
            .expect("outPk");
    }
    let fee_bytes = MonCommitment::new(bytes_to_monerod_scalar(&[0u8; 32]), fee)
        .commit()
        .compress()
        .to_bytes();
    sum_out += curve25519_dalek::edwards::CompressedEdwardsY(fee_bytes)
        .decompress()
        .expect("fee·H");
    let pseudo_start = wire.len() - n_in * 32;
    let mut sum_pseudo = curve25519_dalek::EdwardsPoint::identity();
    for i in 0..n_in {
        let off = pseudo_start + i * 32;
        let mut po = [0u8; 32];
        po.copy_from_slice(&wire[off..off + 32]);
        sum_pseudo += curve25519_dalek::edwards::CompressedEdwardsY(po)
            .decompress()
            .expect("pseudoOut");
    }
    assert_eq!(
        sum_pseudo.compress().to_bytes(),
        sum_out.compress().to_bytes(),
        "ΣpseudoOuts must equal ΣoutPk + fee·H"
    );
}

/// Audit #9 P2-03 reversal of the former "multi-input rejection": a real 2-input signer must succeed,
/// and ΣpseudoOuts = ΣoutPk + fee·H (official verRctSemanticsSimple).
/// TxConstructionData built by hand, no env dependency. Not placed in guard_tests: it contains a BP+ proof,
/// which the Miri `guard_` subset cannot finish.
#[test]
fn multi_input_signer_succeeds_and_balances() {
    let (spend_sec, view_sec) = test_wallet_keys();
    let dest_pt = point_of(1);
    let dest = test_dest(2500, dest_pt, false);
    let change = test_main_dest(400, &spend_sec, &view_sec);
    let mut t_src: [Option<crate::chain::xmr::unsigned_txset::TxSourceEntry>; 2] =
        core::array::from_fn(|_| None);
    let mut t_src_f = crate::types::SliceVec::new(&mut t_src);
    t_src_f
        .push(Some(owned_source(
            &spend_sec,
            &view_sec,
            1000,
            mask_of(0x66),
            point_of(5),
            2,
        )))
        .unwrap();
    t_src_f
        .push(Some(owned_source(
            &spend_sec,
            &view_sec,
            2000,
            mask_of(0x77),
            point_of(6),
            3,
        )))
        .unwrap();
    let mut t_sd =
        core::array::from_fn::<TxDestinationEntry, 2, _>(|_| TxDestinationEntry::default());
    let mut t_sd_f = crate::types::SliceVec::new(&mut t_sd);
    t_sd_f.push(change.clone()).unwrap();
    t_sd_f.push(dest.clone()).unwrap();
    let mut t_sel = [0usize; 2];
    let mut t_sel_f = crate::types::SliceVec::new(&mut t_sel);
    t_sel_f.push(0usize).unwrap();
    t_sel_f.push(1usize).unwrap();
    let mut t_extra: [u8; 0] = [];
    let mut t_dests: [TxDestinationEntry; 0] = [];
    let mut t_sub: [u32; 0] = [];
    let tx_data = crate::chain::xmr::unsigned_txset::TxConstructionData {
        sources: t_src_f,
        change_dts: change.clone(),
        splitted_dsts: t_sd_f,
        selected_transfers: t_sel_f,
        extra: crate::types::SliceVec::new(&mut t_extra),
        unlock_time: 0,
        use_rct: 1,
        rct_config: crate::chain::xmr::unsigned_txset::RctConfig::default(),
        dests: crate::types::SliceVec::new(&mut t_dests),
        subaddr_account: 0,
        subaddr_indices: crate::types::SliceVec::new(&mut t_sub),
    };

    use rand_chacha::rand_core::SeedableRng;
    let rng = rand_chacha::ChaCha20Rng::from_seed([0x77u8; 32]);
    let mut bp_rng = rng.clone();
    let mut clsag_rng = rng.clone();
    let r_bytes = zeroize::Zeroizing::new([0x77u8; 32]);
    let wire = sign_tx_from_construction_with_rngs(
        &tx_data,
        &spend_sec,
        &view_sec,
        &r_bytes,
        &mut bp_rng,
        &mut clsag_rng,
    )
    .expect("2-input signer must succeed");
    assert_rct_simple_balance(&wire, 100);
}

/// The public signer must run the same semantic gate as review before it uses
/// any key material. Invalid recipient text is enough to refuse the request;
/// without the gate the otherwise valid transaction below would sign.
#[test]
fn signer_rejects_invalid_recipient_text_before_signing() {
    let (spend_sec, view_sec) = test_wallet_keys();
    let mut dest = test_dest(900, point_of(1), false);
    dest.original
        .extend_from_slice(b"not-an-address")
        .expect("fixed-cap address text");
    let change = test_dest(0, point_of(2), false);

    let mut t_src = [None];
    let mut sources = crate::types::SliceVec::new(&mut t_src);
    sources
        .push(Some(owned_source(
            &spend_sec,
            &view_sec,
            1000,
            mask_of(0x66),
            point_of(5),
            2,
        )))
        .unwrap();
    let mut t_sd = [TxDestinationEntry::default()];
    let mut outputs = crate::types::SliceVec::new(&mut t_sd);
    outputs.push(dest).unwrap();
    let mut t_sel = [0usize];
    let mut selected = crate::types::SliceVec::new(&mut t_sel);
    selected.push(0).unwrap();
    let mut t_extra: [u8; 0] = [];
    let mut t_dests: [TxDestinationEntry; 0] = [];
    let mut t_sub: [u32; 0] = [];
    let tx_data = crate::chain::xmr::unsigned_txset::TxConstructionData {
        sources,
        change_dts: change,
        splitted_dsts: outputs,
        selected_transfers: selected,
        extra: crate::types::SliceVec::new(&mut t_extra),
        unlock_time: 0,
        use_rct: 1,
        rct_config: crate::chain::xmr::unsigned_txset::RctConfig::default(),
        dests: crate::types::SliceVec::new(&mut t_dests),
        subaddr_account: 0,
        subaddr_indices: crate::types::SliceVec::new(&mut t_sub),
    };

    use rand_chacha::rand_core::SeedableRng;
    let rng = rand_chacha::ChaCha20Rng::from_seed([0x77u8; 32]);
    let mut bp_rng = rng.clone();
    let mut clsag_rng = rng.clone();
    let r_bytes = zeroize::Zeroizing::new([0x77u8; 32]);
    let error = sign_tx_from_construction_with_rngs(
        &tx_data,
        &spend_sec,
        &view_sec,
        &r_bytes,
        &mut bp_rng,
        &mut clsag_rng,
    )
    .unwrap_err();
    assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

/// Audit #8 Gate0 #2: output derivation KAT — byte-exact formula lock-in without external keys,
/// as a normal test (previously XMR output correctness had no ordinary gate, so the P0-01 regression
/// went unnoticed). Vectors = snapshots of the implementation's protocol-formula derivation; real oracle
/// cross-validation is in p63 (ignored, needs env).
#[test]
fn output_derivation_kat() {
    // fixed inputs: r = 0x11.., dest view/spend = 0x22/0x33.., amount = 12345
    let r = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order([0x11u8; 32]);
    let dest = TxDestinationEntry {
        original: heapless::Vec::new(),
        amount: 12_345,
        spend_public_key: [0x33u8; 32],
        view_public_key: [0x22u8; 32],
        is_subaddress: false,
        is_integrated: false,
    };
    let d = derive_output(&r, None, &[0u8; 32], &dest, &[0u8; 32], 0).unwrap();

    // 8Ra point = 8·(r·A_v); independent recomputation (the KAT is the verifier — using dalek math directly)
    let a_v: curve25519_dalek::EdwardsPoint = CompressedPoint::from([0x22u8; 32])
        .decompress()
        .unwrap()
        .into();
    let r_scalar = curve25519_dalek::scalar::Scalar::from_bytes_mod_order([0x11u8; 32]);
    let eight_ra = (a_v * r_scalar).mul_by_cofactor().compress().to_bytes();
    // shared_key = Hs(8Ra || varint(0)) — varint(0) = [0]
    let mut expect_od = alloc::vec::Vec::new();
    expect_od.extend_from_slice(&eight_ra);
    expect_od.push(0);
    let expect_shared = hash_to_scalar(&expect_od).unwrap();
    assert_eq!(d.shared_key.expose(), &expect_shared);

    // stealth = B_dest + Hs(8Ra||0)·G — same hash as shared_key (P0-01 anchor)
    let hs_scalar = bytes_to_scalar(&expect_shared);
    let b_dest: curve25519_dalek::EdwardsPoint = CompressedPoint::from([0x33u8; 32])
        .decompress()
        .unwrap()
        .into();
    let expect_stealth = (b_dest
        + curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &hs_scalar)
        .compress()
        .to_bytes();
    assert_eq!(d.stealth_address, expect_stealth);

    // enc amount = amount XOR Hs("amount"||shared_key)[..8]
    let mut amt = alloc::vec::Vec::new();
    amt.extend_from_slice(b"amount");
    amt.extend_from_slice(&expect_shared);
    let h = crate::encoding::keccak256::hash(&amt).unwrap();
    let m8 = u64::from_le_bytes(h[..8].try_into().unwrap());
    assert_eq!(d.encrypted_amount, (12_345u64 ^ m8).to_le_bytes());

    // view_tag = keccak("view_tag"||8Ra||0)[0]
    let mut vt = alloc::vec::Vec::new();
    vt.extend_from_slice(b"view_tag");
    vt.extend_from_slice(&eight_ra);
    vt.push(0);
    assert_eq!(
        d.view_tag,
        crate::encoding::keccak256::hash(&vt).unwrap()[0]
    );
}

/// Audit #8 Gate2 P1-04: signer-level fault injection — reusing GPT plan 2:
/// construct a naturally reachable clsag failure point (decoy C point [0x99;32] is undecompressible; real_output=0
/// is legal for a two-element ring) so the real clsag_mod::sign fails stably after all owners (real mask/input
/// sk/rings) are set up; a static shadow proves the guard's Drop really zeroized on the error path
/// (the shadow holds the masks at Drop time).
/// Audit #12 P2-01: the shadow gains an invocation token — the test first calls begin_invocation()
/// to take a token, the guard Drop is stamped with the current token, and the test consumes records by token.
/// Parallel tests no longer clobber each other through a single slot (transaction isolation, beyond just removing data races).
#[test]
fn signer_clsag_failure_populates_then_drops_owner() {
    use crate::chain::xmr::unsigned_txset::{
        OutputEntry, RctConfig, TxDestinationEntry, TxSourceEntry,
    };
    use crate::types::SecretBytes;

    // the test's own wallet → derive_input_from_source succeeds
    let test_seed = [0x42u8; 64];
    let path = crate::derivation::monero_reduce_scalar::MoneroPath::mainnet(0);
    let kp = crate::derivation::monero_reduce_scalar::derive(&test_seed, &path).unwrap();
    let spend_sec =
        *crate::curve_primitive::ed25519::scalar_to_secret_bytes(kp.spend_priv()).expose();
    let view_sec =
        *crate::curve_primitive::ed25519::scalar_to_secret_bytes(kp.view_priv()).expose();

    // valid curve point (decompressible): 1·G
    let pt =
        curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &curve25519_dalek::Scalar::from(1u8);
    let pt_bytes = pt.compress().to_bytes();
    // decoy C point: all 0x99, undecompressible — Edwards decompression must fail
    // → clsag sign errors at decoy decompression — all owners are set up by then
    let bad_c: [u8; 32] = [0x99u8; 32];
    // the real output dest must pass ownership validation: dest = (spend + offset)·G,
    // offset = calc_output_key_offset(view_sec, tx_pub, 0, 0, 0)
    let tx_pub_bytes: [u8; 32] = pt_bytes; // real_out_tx_key (a point; just needs to be decompressible)
    let key_offset =
        crate::chain::xmr::subaddress::calc_output_key_offset(&view_sec, &tx_pub_bytes, 0, 0, 0)
            .unwrap();
    let spend_scalar = curve25519_dalek::Scalar::from_bytes_mod_order(spend_sec);
    let offset_scalar = curve25519_dalek::Scalar::from_bytes_mod_order(key_offset);
    let wallet_dest = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &(spend_scalar + offset_scalar))
        .compress()
        .to_bytes();
    let mk_output = move |i: u64, c: [u8; 32], d: [u8; 32]| OutputEntry {
        index: i * 100,
        dest: d,
        mask: c, // on-chain C point
    };

    let source = TxSourceEntry {
        outputs: heapless::Vec::from_slice(&[
            mk_output(0, pt_bytes, wallet_dest), // real: passes ownership validation
            mk_output(1, bad_c, pt_bytes),       // decoy: invalid C point → clsag fails
        ])
        .unwrap(),
        real_output: 0, // real is legal (derive_input_from_source passes)
        real_out_tx_key: zeroize::Zeroizing::new(tx_pub_bytes),
        real_out_additional_tx_keys: heapless::Vec::new(),
        real_output_in_tx_index: 0,
        amount: 1000,
        rct: true,
        mask: SecretBytes::new([0x66u8; 32]), // real mask (will be set up by the guard)
        multisig_kLRki: crate::chain::xmr::unsigned_txset::MultisigKLRki::new(
            [0; 32], [0; 32], [0; 32], [0; 32],
        ),
    };
    let dest = TxDestinationEntry {
        original: heapless::Vec::new(),
        amount: 900,
        spend_public_key: pt_bytes,
        view_public_key: pt_bytes,
        is_subaddress: false,
        is_integrated: false,
    };
    // Zero change keeps the economics valid (1000 in, 900 out, 100 fee) so the
    // injected decoy failure below is reached after the shared validation.
    let change_dest = test_main_dest(0, &spend_sec, &view_sec);
    let mut t_src = [None; 1];
    let mut t_src_f = crate::types::SliceVec::new(&mut t_src);
    t_src_f.push(Some(source)).unwrap();
    let mut t_sd =
        core::array::from_fn::<TxDestinationEntry, 1, _>(|_| TxDestinationEntry::default());
    let mut t_sd_f = crate::types::SliceVec::new(&mut t_sd);
    t_sd_f.push(dest.clone()).unwrap();
    let mut t_sel = [0usize; 1];
    let mut t_sel_f = crate::types::SliceVec::new(&mut t_sel);
    t_sel_f.push(0usize).unwrap();
    let mut t_extra: [u8; 0] = [];
    let mut t_dests: [TxDestinationEntry; 0] = [];
    let mut t_sub: [u32; 0] = [];
    let tx_data = crate::chain::xmr::unsigned_txset::TxConstructionData {
        sources: t_src_f,
        change_dts: change_dest,
        splitted_dsts: t_sd_f,
        selected_transfers: t_sel_f,
        extra: crate::types::SliceVec::new(&mut t_extra),
        unlock_time: 0,
        use_rct: 1,
        rct_config: RctConfig::default(),
        dests: crate::types::SliceVec::new(&mut t_dests),
        subaddr_account: 0,
        subaddr_indices: crate::types::SliceVec::new(&mut t_sub),
    };

    use rand_chacha::rand_core::SeedableRng;
    let invocation = shadow::begin_invocation();
    let rng = rand_chacha::ChaCha20Rng::from_seed([0x77u8; 32]);
    let mut bp_rng = rng.clone();
    let mut clsag_rng = rng.clone();
    let r_bytes = zeroize::Zeroizing::new([0x77u8; 32]);
    let result = sign_tx_from_construction_with_rngs(
        &tx_data,
        &spend_sec,
        &view_sec,
        &r_bytes,
        &mut bp_rng,
        &mut clsag_rng,
    );
    // the failure must happen (fault point = decoy commitment decompression; real_output=0
    // is legal for a two-element ring); the key evidence is the shadow assertion below
    assert!(
        result.is_err(),
        "invalid decoy commitment must fail at clsag decompression"
    );

    // consumptive per-transaction record retrieval = this test's own guard Drop (audit #12 P2-01 transaction
    // isolation); kind attributes precisely — the owner closest to the failure point is the real_mask guard
    // (decoy C point undecompressible → clsag sign decompression failure)
    let inner = invocation
        .take_last("real_mask")
        .expect("guard Drop must have populated shadow in this invocation");
    assert_eq!(
        inner.kind, "real_mask",
        "shadow must attribute to the real-mask owner (P2-01)"
    );
    assert_eq!(
        inner.masks.len(),
        1,
        "guard must have held 1 real mask when clsag sign failed"
    );
    assert!(
        inner.masks[0].iter().all(|&b| b == 0),
        "error-path guard Drop must zeroize the real mask"
    );
}

/// Multi-input failure path: the second input's decoy C is undecompressible → Err, and the real_mask owner held 2 masks, all zeroized by Drop.
#[test]
fn multi_input_clsag_failure_drops_all_owners() {
    use crate::chain::xmr::unsigned_txset::{OutputEntry, RctConfig, TxSourceEntry};
    use crate::types::SecretBytes;

    let (spend_sec, view_sec) = test_wallet_keys();
    let dest = test_main_dest(900, &spend_sec, &view_sec);
    let good = owned_source(&spend_sec, &view_sec, 1000, mask_of(0x66), point_of(5), 2);

    // this test's transaction opens before any guard Drop (cleared before the call + lock held)
    let invocation = shadow::begin_invocation();

    let tx_pub = point_of(6);
    let key_offset =
        crate::chain::xmr::subaddress::calc_output_key_offset(&view_sec, &tx_pub, 0, 0, 0).unwrap();
    let spend_scalar = curve25519_dalek::Scalar::from_bytes_mod_order(spend_sec);
    let offset_scalar = curve25519_dalek::Scalar::from_bytes_mod_order(key_offset);
    let wallet_dest = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &(spend_scalar + offset_scalar))
        .compress()
        .to_bytes();
    let c_real = MonCommitment::new(bytes_to_monerod_scalar(&mask_of(0x77)), 2000)
        .commit()
        .compress()
        .to_bytes();
    let bad = TxSourceEntry {
        outputs: heapless::Vec::from_slice(&[
            OutputEntry {
                index: 0,
                dest: wallet_dest,
                mask: c_real,
            },
            OutputEntry {
                index: 100,
                dest: point_of(3),
                mask: [0x99u8; 32], // undecompressible → clsag fails
            },
        ])
        .unwrap(),
        real_output: 0,
        real_out_tx_key: zeroize::Zeroizing::new(tx_pub),
        real_out_additional_tx_keys: heapless::Vec::new(),
        real_output_in_tx_index: 0,
        amount: 2000,
        rct: true,
        mask: SecretBytes::new(mask_of(0x77)),
        multisig_kLRki: crate::chain::xmr::unsigned_txset::MultisigKLRki::new(
            [0; 32], [0; 32], [0; 32], [0; 32],
        ),
    };
    let mut t_src: [Option<crate::chain::xmr::unsigned_txset::TxSourceEntry>; 2] =
        core::array::from_fn(|_| None);
    let mut t_src_f = crate::types::SliceVec::new(&mut t_src);
    t_src_f.push(Some(good)).unwrap();
    t_src_f.push(Some(bad)).unwrap();
    let mut t_sd =
        core::array::from_fn::<TxDestinationEntry, 1, _>(|_| TxDestinationEntry::default());
    let mut t_sd_f = crate::types::SliceVec::new(&mut t_sd);
    t_sd_f.push(dest.clone()).unwrap();
    let mut t_sel = [0usize; 2];
    let mut t_sel_f = crate::types::SliceVec::new(&mut t_sel);
    t_sel_f.push(0usize).unwrap();
    t_sel_f.push(1usize).unwrap();
    let mut t_extra: [u8; 0] = [];
    let mut t_dests: [TxDestinationEntry; 0] = [];
    let mut t_sub: [u32; 0] = [];
    let tx_data = crate::chain::xmr::unsigned_txset::TxConstructionData {
        sources: t_src_f,
        change_dts: dest.clone(),
        splitted_dsts: t_sd_f,
        selected_transfers: t_sel_f,
        extra: crate::types::SliceVec::new(&mut t_extra),
        unlock_time: 0,
        use_rct: 1,
        rct_config: RctConfig::default(),
        dests: crate::types::SliceVec::new(&mut t_dests),
        subaddr_account: 0,
        subaddr_indices: crate::types::SliceVec::new(&mut t_sub),
    };
    use rand_chacha::rand_core::SeedableRng;
    let rng = rand_chacha::ChaCha20Rng::from_seed([0x77u8; 32]);
    let mut bp_rng = rng.clone();
    let mut clsag_rng = rng.clone();
    let r_bytes = zeroize::Zeroizing::new([0x77u8; 32]);
    let result = sign_tx_from_construction_with_rngs(
        &tx_data,
        &spend_sec,
        &view_sec,
        &r_bytes,
        &mut bp_rng,
        &mut clsag_rng,
    );
    assert!(result.is_err(), "invalid decoy on input 1 must fail");
    let inner = invocation
        .take_last("real_mask")
        .expect("guard Drop must have populated shadow in this invocation");
    assert_eq!(inner.kind, "real_mask");
    assert_eq!(
        inner.masks.len(),
        2,
        "both real masks must be in the owner when clsag fails"
    );
    assert!(
        inner.masks.iter().all(|m| m.iter().all(|&b| b == 0)),
        "error-path Drop must zeroize all real masks"
    );
}

/// change-branch KAT: ecdh = view_sec · TxPub, stealth = B + Hs(8Ra||varint(i))·G.
#[test]
fn change_output_derivation_kat() {
    let (spend_sec, view_sec) = test_wallet_keys();
    let dest_pt = point_of(1);
    let dest = test_dest(900, dest_pt, false);
    let change = test_main_dest(100, &spend_sec, &view_sec);
    let change_pt = change.spend_public_key;
    let mut t_src: [Option<crate::chain::xmr::unsigned_txset::TxSourceEntry>; 1] = [None; 1];
    let mut t_src_f = crate::types::SliceVec::new(&mut t_src);
    t_src_f
        .push(Some(owned_source(
            &spend_sec,
            &view_sec,
            1100,
            mask_of(0x66),
            point_of(5),
            2,
        )))
        .unwrap();
    let mut t_sd =
        core::array::from_fn::<TxDestinationEntry, 2, _>(|_| TxDestinationEntry::default());
    let mut t_sd_f = crate::types::SliceVec::new(&mut t_sd);
    t_sd_f.push(change.clone()).unwrap();
    t_sd_f.push(dest.clone()).unwrap();
    let mut t_sel = [0usize; 1];
    let mut t_sel_f = crate::types::SliceVec::new(&mut t_sel);
    t_sel_f.push(0usize).unwrap();
    let mut t_extra: [u8; 0] = [];
    let mut t_dests: [TxDestinationEntry; 0] = [];
    let mut t_sub: [u32; 0] = [];
    let tx_data = crate::chain::xmr::unsigned_txset::TxConstructionData {
        sources: t_src_f,
        change_dts: change.clone(),
        splitted_dsts: t_sd_f,
        selected_transfers: t_sel_f,
        extra: crate::types::SliceVec::new(&mut t_extra),
        unlock_time: 0,
        use_rct: 1,
        rct_config: crate::chain::xmr::unsigned_txset::RctConfig::default(),
        dests: crate::types::SliceVec::new(&mut t_dests),
        subaddr_account: 0,
        subaddr_indices: crate::types::SliceVec::new(&mut t_sub),
    };
    use rand_chacha::rand_core::SeedableRng;
    let rng = rand_chacha::ChaCha20Rng::from_seed([0x55u8; 32]);
    let mut bp_rng = rng.clone();
    let mut clsag_rng = rng.clone();
    let r_bytes = zeroize::Zeroizing::new([0x11u8; 32]);
    let wire = sign_tx_from_construction_with_rngs(
        &tx_data,
        &spend_sec,
        &view_sec,
        &r_bytes,
        &mut bp_rng,
        &mut clsag_rng,
    )
    .expect("1-input change path must succeed");
    let mut pos = 0;
    let prefix = TransactionPrefix::deserialize(&wire, &mut pos).expect("prefix");
    assert_eq!(prefix.outputs_len, 2);

    // independently recompute change (index=0): 8Ra = 8·(view·tx_pub); tx_pub = r·G
    let r = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(*r_bytes);
    let tx_pub = r.mul_basepoint();
    let v = crate::types::secret_scalar::SecretScalar::from_slice(&view_sec);
    let ecdh = v.mul_point(&tx_pub).unwrap();
    let ecdh_pt: curve25519_dalek::EdwardsPoint =
        CompressedPoint::from(ecdh).decompress().unwrap().into();
    let eight_ra = ecdh_pt.mul_by_cofactor().compress().to_bytes();
    let mut od = alloc::vec::Vec::new();
    od.extend_from_slice(&eight_ra);
    od.push(0); // varint(0)
    let shared = hash_to_scalar(&od).unwrap();
    let hs = bytes_to_scalar(&shared);
    let b_change: curve25519_dalek::EdwardsPoint = CompressedPoint::from(change_pt)
        .decompress()
        .unwrap()
        .into();
    let expect_stealth = (b_change + curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &hs)
        .compress()
        .to_bytes();
    assert_eq!(
        prefix.outputs[0].stealth_address, expect_stealth,
        "change stealth must use view_sec·TxPub, not r·A_v"
    );
}

/// subaddress output KAT: additional_tx_key = r·B_sub.
#[test]
fn subaddress_output_derivation_kat() {
    let r = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order([0x11u8; 32]);
    let dest = TxDestinationEntry {
        original: heapless::Vec::new(),
        amount: 12_345,
        spend_public_key: [0x33u8; 32],
        view_public_key: [0x22u8; 32],
        is_subaddress: true,
        is_integrated: false,
    };
    // 2026-10-23 (wallet2 oracle contract): the additional-key TABLE is
    // caller-owned — one entry per vout indexed by output position; the
    // per-output secret comes from derive_output_add_key and the table pubkey
    // is r_i·A_s (subaddress) / r_i·G (std). derive_output itself emits no
    // table entry (the old "r·B_sub" convention broke the stock receiver).
    let d = derive_output(&r, None, &[0u8; 32], &dest, &[0u8; 32], 0).unwrap();
    assert!(d.additional_tx_key.is_none());
    let r_bytes = zeroize::Zeroizing::new([0x42u8; 32]);
    let r_0 = derive_output_add_key(&r_bytes, 0).unwrap();
    let r_1 = derive_output_add_key(&r_bytes, 1).unwrap();
    assert_ne!(
        r_0.mul_basepoint(),
        r_1.mul_basepoint(),
        "per-output additional keys must be index-distinct"
    );
    let expect_sub = r_0.mul_point(&dest.spend_public_key).unwrap();
    let expect_std = r_0.mul_basepoint();
    assert_ne!(
        expect_sub, expect_std,
        "subaddress table entry must scale A_s, not G"
    );
    // the non-subaddress path emits no additional key through derive_output
    // either (control, guarding against a tautological test)
    let dest_main = TxDestinationEntry {
        is_subaddress: false,
        ..dest
    };
    let d_main = derive_output(&r, None, &[0u8; 32], &dest_main, &[0u8; 32], 0).unwrap();
    assert!(d_main.additional_tx_key.is_none());
}

/// 2026-10-23 fund-loss pin (the 0.0002-looked-lost incident): EVERY output of
/// a multi-destination (D-shape) transaction must be recognizable by the
/// STOCK wallet2 receiver rule (cryptonote_format_utils.cpp
/// `is_out_to_acc_precomp`):
///   branch 1 — the main tx pubkey against the receiver's (major,minor) base;
///   branch 2 — `additional_tx_public_keys[output_index]` — hard-indexed by
///   VOUT position, with the table length REQUIRED to equal the vout count.
/// The pre-fix signer emitted a per-subaddress-dest table (short one entry +
/// shifted by one), so every additional-key-derived output was invisible to
/// its recipient forever. This pin runs the full signer over the D shape and
/// replays the stock lookup for each output against the real wire.
#[test]
fn dshape_every_output_stock_recognizable() {
    use crate::chain::xmr::subaddress::{calc_output_key_offset, derive_subaddress};
    use crate::chain::xmr::transaction::TransactionPrefix;
    use crate::chain::xmr::view_tag::{derive_view_tag, eight_ra};

    /// Stock receiver lookup (wallet2 is_out_to_acc_precomp semantics):
    /// branch 1 = main tx pubkey; branch 2 = additional[output_index] (an
    /// out-of-range index fails the whole lookup).
    #[allow(clippy::too_many_arguments)] // the stock lookup's full parameter set
    fn stock_recognizes(
        out_pub: &[u8; 32],
        out_tag: u8,
        output_index: usize,
        receiver_view: &[u8; 32],
        receiver_spend: &[u8; 32],
        major: u32,
        minor: u32,
        tx_pub: &[u8; 32],
        additional: &[[u8; 32]],
    ) -> bool {
        let try_key = |key: &[u8; 32]| -> bool {
            let Ok(offset) =
                calc_output_key_offset(receiver_view, key, output_index as u64, major, minor)
            else {
                return false;
            };
            let sk = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(*receiver_spend)
                + curve25519_dalek::scalar::Scalar::from_bytes_mod_order(offset);
            let pub_prime = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &sk)
                .compress()
                .to_bytes();
            if pub_prime != *out_pub {
                return false;
            }
            // the view tag rides the same shared derivation
            let eight = eight_ra(receiver_view, key).expect("eight");
            derive_view_tag(eight.expose(), output_index as u64) == out_tag
        };
        if try_key(tx_pub) {
            return true;
        }
        // wallet2 hard rule: the output index must land inside the table
        if output_index >= additional.len() {
            return false;
        }
        try_key(&additional[output_index])
    }

    // receiver S = self (change + self-pay); T = the second recipient;
    // H = the external hot wallet (main address).
    let (s_spend, s_view) = test_wallet_keys();
    let s_spend_pub =
        crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(s_spend).mul_basepoint();
    let s_view_pub =
        crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(s_view).mul_basepoint();
    let t_spend = [0x55u8; 32];
    let t_view = [0x56u8; 32];
    let h_spend = [0x57u8; 32];
    let h_view = [0x58u8; 32];
    let t_spend_pub =
        crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(t_spend).mul_basepoint();
    let t_view_pub =
        crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(t_view).mul_basepoint();
    let t_keys = derive_subaddress(&t_spend, &t_view, &t_spend_pub, &t_view_pub, 0, 6).unwrap();
    let s_sub = derive_subaddress(&s_spend, &s_view, &s_spend_pub, &s_view_pub, 0, 1).unwrap();

    let mk_dest =
        |amount: u64, spend_pub: [u8; 32], view_pub: [u8; 32], is_sub: bool| TxDestinationEntry {
            original: heapless::Vec::new(),
            amount,
            spend_public_key: spend_pub,
            view_public_key: view_pub,
            is_subaddress: is_sub,
            is_integrated: false,
        };
    let h_dest = mk_dest(
        200,
        crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(h_spend).mul_basepoint(),
        crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(h_view).mul_basepoint(),
        false,
    );
    let s_sub_dest = mk_dest(200, s_sub.spend_pub, s_sub.view_pub, true);
    let t_sub_dest = mk_dest(200, t_keys.spend_pub, t_keys.view_pub, true);
    let change = mk_dest(300, s_spend_pub, s_view_pub, false);

    // sources: one input owned by S (the change returns to S)
    let mut t_src: [Option<crate::chain::xmr::unsigned_txset::TxSourceEntry>; 1] =
        core::array::from_fn(|_| None);
    let mut t_src_f = crate::types::SliceVec::new(&mut t_src);
    t_src_f
        .push(Some(owned_source(
            &s_spend,
            &s_view,
            1000,
            mask_of(0x66),
            point_of(5),
            2,
        )))
        .unwrap();
    // vout order = dest order: hot / self-pay / TEST1 / change
    let mut t_sd =
        core::array::from_fn::<TxDestinationEntry, 4, _>(|_| TxDestinationEntry::default());
    let mut t_sd_f = crate::types::SliceVec::new(&mut t_sd);
    t_sd_f.push(h_dest.clone()).unwrap();
    t_sd_f.push(s_sub_dest.clone()).unwrap();
    t_sd_f.push(t_sub_dest.clone()).unwrap();
    t_sd_f.push(change.clone()).unwrap();
    let mut t_sel = [0usize; 1];
    let mut t_sel_f = crate::types::SliceVec::new(&mut t_sel);
    t_sel_f.push(0usize).unwrap();
    let mut t_extra: [u8; 0] = [];
    let mut t_dests: [TxDestinationEntry; 0] = [];
    let mut t_sub: [u32; 0] = [];
    let tx_data = crate::chain::xmr::unsigned_txset::TxConstructionData {
        sources: t_src_f,
        change_dts: change.clone(),
        splitted_dsts: t_sd_f,
        selected_transfers: t_sel_f,
        extra: crate::types::SliceVec::new(&mut t_extra),
        unlock_time: 0,
        use_rct: 1,
        rct_config: crate::chain::xmr::unsigned_txset::RctConfig::default(),
        dests: crate::types::SliceVec::new(&mut t_dests),
        subaddr_account: 0,
        subaddr_indices: crate::types::SliceVec::new(&mut t_sub),
    };

    use rand_chacha::rand_core::SeedableRng;
    let rng = rand_chacha::ChaCha20Rng::from_seed([0x77u8; 32]);
    let mut bp_rng = rng.clone();
    let mut clsag_rng = rng.clone();
    let r_bytes = zeroize::Zeroizing::new([0x77u8; 32]);
    let wire = sign_tx_from_construction_with_rngs(
        &tx_data,
        &s_spend,
        &s_view,
        &r_bytes,
        &mut bp_rng,
        &mut clsag_rng,
    )
    .expect("D-shape signer must succeed");

    let mut pos = 0;
    let prefix = TransactionPrefix::deserialize(&wire, &mut pos).expect("prefix");
    let add_table = prefix.extra.additional_pub_keys.clone();
    assert_eq!(
        add_table.len(),
        prefix.outputs_len,
        "wallet2 requires one additional pubkey per vout (lookup_acc_outs CHECK)"
    );
    // the main tx pubkey must be r·G (the single-subaddress tweak is a
    // different shape and must NOT fire here)
    let tx_pub =
        crate::types::secret_scalar::SecretScalar::from_bytes_mod_order(*r_bytes).mul_basepoint();
    assert_eq!(
        prefix.extra.tx_pub_key,
        Some(tx_pub),
        "mixed shape: R = r·G"
    );

    // stock recognition per output
    let mut recognized = 0usize;
    for (i, out) in prefix.outputs[..prefix.outputs_len].iter().enumerate() {
        let tag = out.view_tag.unwrap_or(0);
        let ok_h = stock_recognizes(
            &out.stealth_address,
            tag,
            i,
            &h_view,
            &h_spend,
            0,
            0,
            &tx_pub,
            &add_table,
        );
        let ok_s_sub = stock_recognizes(
            &out.stealth_address,
            tag,
            i,
            &s_view,
            &s_spend,
            0,
            1,
            &tx_pub,
            &add_table,
        );
        let ok_t_sub = stock_recognizes(
            &out.stealth_address,
            tag,
            i,
            &t_view,
            &t_spend,
            0,
            6,
            &tx_pub,
            &add_table,
        );
        let ok_s_main = stock_recognizes(
            &out.stealth_address,
            tag,
            i,
            &s_view,
            &s_spend,
            0,
            0,
            &tx_pub,
            &add_table,
        );
        assert!(
            ok_h || ok_s_sub || ok_t_sub || ok_s_main,
            "vout{i} must be recognized by its recipient under the stock wallet2 rule              (branch 1 main key or branch 2 additional[output_index])"
        );
        recognized += 1;
    }
    assert_eq!(recognized, prefix.outputs_len);
}

/// PIN-3 tests (2026-10-28): the claimability self-audit must pass for a
/// well-formed derivation and bite on both F7 degrees of freedom (wrong
/// index / wrong destination) plus tag tampering.
#[cfg(test)]
mod claim_identity_tests {
    use super::*;

    /// A valid curve point derived from a scalar — the derivation math
    /// decompresses keys, so garbage bytes would fail before the audit runs.
    fn pt(s: u8) -> [u8; 32] {
        use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
        use curve25519_dalek::scalar::Scalar;
        (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order([s; 32]))
            .compress()
            .to_bytes()
    }

    fn test_dest() -> TxDestinationEntry {
        TxDestinationEntry {
            amount: 100,
            spend_public_key: pt(7),
            view_public_key: pt(9),
            is_subaddress: true,
            is_integrated: false,
            ..TxDestinationEntry::default()
        }
    }

    #[test]
    fn well_formed_output_verifies() {
        let r = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order([3u8; 32]);
        let dest = test_dest();
        let d = derive_output(&r, None, &[0u8; 32], &dest, &[0u8; 32], 5).unwrap();
        verify_claim_identity(&d, d.eight_ra.expose(), 5, &dest)
            .expect("well-formed output must verify");
    }

    #[test]
    fn wrong_position_index_rejected() {
        let r = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order([3u8; 32]);
        let dest = test_dest();
        let d = derive_output(&r, None, &[0u8; 32], &dest, &[0u8; 32], 5).unwrap();
        // the F7 index axis: derived at 5, claimed at 4 -> refuse
        assert!(verify_claim_identity(&d, d.eight_ra.expose(), 4, &dest).is_err());
    }

    #[test]
    fn wrong_destination_rejected() {
        let r = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order([3u8; 32]);
        let dest = test_dest();
        let d = derive_output(&r, None, &[0u8; 32], &dest, &[0u8; 32], 5).unwrap();
        let mut other = test_dest();
        other.spend_public_key = pt(8);
        assert!(verify_claim_identity(&d, d.eight_ra.expose(), 5, &other).is_err());
    }

    #[test]
    fn tampered_tag_rejected() {
        let r = crate::types::secret_scalar::SecretScalar::from_bytes_mod_order([3u8; 32]);
        let dest = test_dest();
        let mut d = derive_output(&r, None, &[0u8; 32], &dest, &[0u8; 32], 5).unwrap();
        d.view_tag ^= 0x55;
        assert!(verify_claim_identity(&d, d.eight_ra.expose(), 5, &dest).is_err());
    }
}

#[cfg(test)]
mod capacity_pins {
    use super::*;
    use crate::chain::xmr::transaction::{PREFIX_INPUTS_MAX, PREFIX_OUTPUTS_MAX};

    /// The fixed tables must refuse oversize, not abort (2026-11-15).
    ///
    /// Before this pin the 17th input walked into `assert!(.., "too many inputs")`
    /// inside the build loop and panicked the device. The refusal is now a
    /// `BufferTooSmall` at the entry, which the screen renders as "request too
    /// large" - a recoverable answer (the wallet can spend fewer coins).
    /// A3a-01 (external audit 2026-11-19): the OUTPUT cap must be the BP+ commitment
    /// table capacity, not `PREFIX_OUTPUTS_MAX`. The signer builds
    /// `commitments[..outs_len]` over a fixed 16-slot array, so 17..=64 outputs
    /// panicked inside the slice before the back end could refuse.
    #[test]
    fn output_cap_is_the_commitment_table_not_the_prefix_table() {
        use crate::chain::xmr::tx_signer::XMR_SIGN_OUTPUTS_MAX;
        assert_eq!(
            XMR_SIGN_OUTPUTS_MAX, 16,
            "BP+ commits at most 16 outputs per proof"
        );
        assert!(check_table_caps(1, XMR_SIGN_OUTPUTS_MAX).is_ok());
        assert_eq!(
            check_table_caps(1, XMR_SIGN_OUTPUTS_MAX + 1)
                .err()
                .map(|e| e.kind),
            Some(ShlosiloErrorKind::BufferTooSmall),
            "17 outputs must be a capacity error, never a slice panic"
        );
    }

    /// A3a-02 (external audit 2026-11-19): the entry guarded the input count against the
    /// CONFIG cap instead of the caller's actual slices, so a short `tx_inputs` slice
    /// panicked on `tx_inputs[i]`. The guard below is the pinned contract.
    #[test]
    fn short_caller_tables_are_refused_before_any_derivation() {
        assert!(check_table_lengths(2, 2, 2, 2).is_ok());
        for (inputs, ti, rings, lens) in
            [(2usize, 1usize, 2usize, 2usize), (2, 2, 1, 2), (2, 2, 2, 1)]
        {
            assert_eq!(
                check_table_lengths(inputs, ti, rings, lens)
                    .err()
                    .map(|e| e.kind),
                Some(ShlosiloErrorKind::BufferTooSmall),
                "inputs={inputs} tx_inputs={ti} rings={rings} ring_lens={lens} must be refused"
            );
        }
    }

    #[test]
    fn table_caps_refuse_instead_of_panicking() {
        // A3a-01 tightened the output side from PREFIX_OUTPUTS_MAX (64) to the BP+
        // commitment table (16); the input side still uses the prefix table.
        assert!(check_table_caps(PREFIX_INPUTS_MAX, XMR_SIGN_OUTPUTS_MAX).is_ok());
        assert!(check_table_caps(1, 1).is_ok());

        let too_many_inputs = check_table_caps(PREFIX_INPUTS_MAX + 1, 1);
        assert_eq!(
            too_many_inputs.err().map(|e| e.kind),
            Some(ShlosiloErrorKind::BufferTooSmall),
            "one input past the table must be a capacity error"
        );

        // Both the old (prefix-table) and the real (commitment-table) boundary must now
        // come back as a capacity error rather than reaching the slice.
        for outputs in [XMR_SIGN_OUTPUTS_MAX + 1, PREFIX_OUTPUTS_MAX] {
            assert_eq!(
                check_table_caps(1, outputs).err().map(|e| e.kind),
                Some(ShlosiloErrorKind::BufferTooSmall),
                "{outputs} outputs must be a capacity error"
            );
        }
    }

    /// ...and that error code is the one the screen words as "REQUEST TOO LARGE".
    #[test]
    fn the_refusal_uses_the_request_too_large_wording() {
        let code = crate::error::ShlosiloErrorCode::BufferTooSmall as i32;
        let text = crate::failure_text::sign_failure_text(code)
            .to_str()
            .unwrap_or("");
        assert!(
            text.contains("REQUEST TOO LARGE"),
            "BufferTooSmall must say 'REQUEST TOO LARGE', got: {text}"
        );
    }
}

#[cfg(test)]
mod clsag_wiring_tests {
    use alloc::string::String;
    use alloc::vec::Vec;

    fn is_identifier_continue(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'_'
    }

    fn raw_string_open(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
        let mut cursor = start;
        if bytes.get(cursor) == Some(&b'b') && bytes.get(cursor + 1) == Some(&b'r') {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'r') {
            return None;
        }
        if start > 0 && is_identifier_continue(bytes[start - 1]) {
            return None;
        }
        cursor += 1;
        let hash_start = cursor;
        while bytes.get(cursor) == Some(&b'#') {
            cursor += 1;
        }
        if bytes.get(cursor) == Some(&b'"') {
            Some((cursor, cursor - hash_start))
        } else {
            None
        }
    }

    fn mask_raw_string(
        bytes: &[u8],
        masked: &mut [u8],
        start: usize,
        quote: usize,
        hashes: usize,
    ) -> usize {
        for byte in &mut masked[start..quote] {
            if *byte != b'\n' && *byte != b'\r' {
                *byte = b' ';
            }
        }
        masked[quote] = b' ';
        let mut index = quote + 1;
        while index < bytes.len() {
            if bytes[index] == b'"' {
                let mut after = index + 1;
                let mut count = 0usize;
                while count < hashes && bytes.get(after) == Some(&b'#') {
                    count += 1;
                    after += 1;
                }
                if count == hashes {
                    for byte in &mut masked[index..after] {
                        if *byte != b'\n' && *byte != b'\r' {
                            *byte = b' ';
                        }
                    }
                    return after;
                }
            }
            if bytes[index] != b'\n' && bytes[index] != b'\r' {
                masked[index] = b' ';
            }
            index += 1;
        }
        panic!("unterminated raw string in CLSAG source slice");
    }

    fn is_hex_digit(byte: u8) -> bool {
        byte.is_ascii_hexdigit()
    }

    fn char_literal_end(source: &str, start: usize) -> Option<usize> {
        let bytes = source.as_bytes();
        if bytes.get(start) != Some(&b'\'') {
            return None;
        }
        let mut cursor = start + 1;
        if cursor >= bytes.len() {
            return None;
        }
        if bytes[cursor] == b'\\' {
            cursor += 1;
            let escape = *bytes.get(cursor)?;
            cursor += 1;
            match escape {
                b'x' => {
                    match bytes.get(cursor) {
                        Some(byte) if is_hex_digit(*byte) => cursor += 1,
                        _ => return None,
                    }
                    match bytes.get(cursor) {
                        Some(byte) if is_hex_digit(*byte) => cursor += 1,
                        _ => return None,
                    }
                }
                b'u' => {
                    if bytes.get(cursor) != Some(&b'{') {
                        return None;
                    }
                    cursor += 1;
                    let mut digits = 0usize;
                    while let Some(byte) = bytes.get(cursor) {
                        if *byte == b'}' {
                            break;
                        }
                        if !is_hex_digit(*byte) {
                            return None;
                        }
                        digits += 1;
                        cursor += 1;
                    }
                    if digits == 0 || bytes.get(cursor) != Some(&b'}') {
                        return None;
                    }
                    cursor += 1;
                }
                b'n' | b'r' | b't' | b'0' | b'\\' | b'\'' | b'"' => {}
                _ => return None,
            }
        } else {
            let character = source[cursor..].chars().next()?;
            cursor += character.len_utf8();
        }
        if bytes.get(cursor) == Some(&b'\'') {
            Some(cursor + 1)
        } else {
            None
        }
    }

    fn mask_non_code(source: &str) -> String {
        let bytes = source.as_bytes();
        let mut masked = bytes.to_vec();
        let mut index = 0usize;
        while index < bytes.len() {
            if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'/') {
                masked[index] = b' ';
                masked[index + 1] = b' ';
                index += 2;
                while index < bytes.len() && bytes[index] != b'\n' {
                    masked[index] = b' ';
                    index += 1;
                }
            } else if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
                let mut depth = 1usize;
                masked[index] = b' ';
                masked[index + 1] = b' ';
                index += 2;
                while index < bytes.len() && depth != 0 {
                    if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
                        masked[index] = b' ';
                        masked[index + 1] = b' ';
                        depth += 1;
                        index += 2;
                    } else if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
                        masked[index] = b' ';
                        masked[index + 1] = b' ';
                        depth -= 1;
                        index += 2;
                    } else {
                        if bytes[index] != b'\n' && bytes[index] != b'\r' {
                            masked[index] = b' ';
                        }
                        index += 1;
                    }
                }
                assert_eq!(depth, 0, "unterminated block comment in CLSAG source slice");
            } else if let Some((quote, hashes)) = raw_string_open(bytes, index) {
                index = mask_raw_string(bytes, &mut masked, index, quote, hashes);
            } else if bytes[index] == b'"' {
                masked[index] = b' ';
                index += 1;
                while index < bytes.len() {
                    if bytes[index] == b'\\' {
                        masked[index] = b' ';
                        index += 1;
                        if index < bytes.len() {
                            if bytes[index] != b'\n' && bytes[index] != b'\r' {
                                masked[index] = b' ';
                            }
                            index += 1;
                        }
                    } else if bytes[index] == b'"' {
                        masked[index] = b' ';
                        index += 1;
                        break;
                    } else {
                        if bytes[index] != b'\n' && bytes[index] != b'\r' {
                            masked[index] = b' ';
                        }
                        index += 1;
                    }
                }
            } else if bytes[index] == b'\'' {
                if let Some(end) = char_literal_end(source, index) {
                    for byte in &mut masked[index..end] {
                        if *byte != b'\n' && *byte != b'\r' {
                            *byte = b' ';
                        }
                    }
                    index = end;
                } else {
                    index += 1;
                }
            } else {
                index += 1;
            }
        }
        String::from_utf8(masked).expect("source masking preserves UTF-8")
    }

    fn compact_source(source: &str) -> String {
        source.split_whitespace().collect()
    }

    fn checked_call_arguments(source: &str) -> &str {
        let needle = "clsag_mod::sign_and_verify(";
        let call_start = source.find(needle).expect("checked wrapper call");
        let open = call_start + needle.len() - 1;
        let bytes = source.as_bytes();
        let mut depth = 0usize;
        let mut index = open;
        while index < bytes.len() {
            match bytes[index] {
                b'(' => depth += 1,
                b')' => {
                    depth = depth.checked_sub(1).expect("unbalanced call parentheses");
                    if depth == 0 {
                        return &source[open + 1..index];
                    }
                }
                _ => {}
            }
            index += 1;
        }
        panic!("unterminated checked wrapper argument list");
    }

    fn split_top_level_arguments(source: &str) -> Vec<&str> {
        let bytes = source.as_bytes();
        let mut arguments = Vec::new();
        let mut start = 0usize;
        let mut paren_depth = 0usize;
        let mut bracket_depth = 0usize;
        let mut brace_depth = 0usize;
        let mut index = 0usize;
        while index < bytes.len() {
            match bytes[index] {
                b'(' => paren_depth += 1,
                b')' => paren_depth = paren_depth.checked_sub(1).expect("unbalanced parentheses"),
                b'[' => bracket_depth += 1,
                b']' => bracket_depth = bracket_depth.checked_sub(1).expect("unbalanced brackets"),
                b'{' => brace_depth += 1,
                b'}' => brace_depth = brace_depth.checked_sub(1).expect("unbalanced braces"),
                b',' if paren_depth == 0 && bracket_depth == 0 && brace_depth == 0 => {
                    arguments.push(source[start..index].trim());
                    start = index + 1;
                }
                _ => {}
            }
            index += 1;
        }
        let tail = source[start..].trim();
        if !tail.is_empty() || arguments.is_empty() {
            arguments.push(tail);
        }
        arguments
    }

    #[test]
    fn mask_non_code_hides_raw_strings_and_char_literals() {
        let source = concat!(
            "let _ = r#\"line1\nline2\"#;\n",
            "let wide = r##\"raw\"#still\"##;\n",
            "let ch = '\\''; let x = 'x'; let lifetime = 'a;\n",
        );
        let masked = mask_non_code(source);
        assert_eq!(masked.len(), source.len());
        assert_eq!(masked.matches('\n').count(), source.matches('\n').count());
        assert!(!masked.contains("line1"));
        assert!(!masked.contains("still"));
        let char_source = masked.split("let ch = ").nth(1).expect("char source");
        assert!(char_source.split(';').next().unwrap().trim().is_empty());
        let x_source = masked.split("let x = ").nth(1).expect("char source");
        assert!(x_source.split(';').next().unwrap().trim().is_empty());
        assert!(masked.contains("let lifetime = 'a;"));
    }

    #[test]
    fn production_clsag_loop_uses_checked_wrapper() {
        let source = include_str!("tx_signer.rs");
        let start = source
            .find("// ---- 9. CLSAG per input")
            .expect("CLSAG loop marker");
        let end = start
            + source[start..]
                .find("// Audit #6 re-review")
                .expect("CLSAG loop end marker");
        let loop_source = compact_source(&mask_non_code(&source[start..end]));
        assert_eq!(
            loop_source.matches("clsag_mod::sign_and_verify(").count(),
            1,
            "masked CLSAG loop must contain exactly one checked wrapper call"
        );
        assert!(
            !loop_source.contains("clsag_mod::sign("),
            "masked CLSAG loop must not call raw sign"
        );

        let arguments = split_top_level_arguments(checked_call_arguments(&loop_source));
        let expected = [
            "input_sk_bytes",
            "ring",
            "real_output",
            "real_mask_bytes",
            "src.amount",
            "pseudo_mask_bytes",
            "&msg_hash",
            "&tx_inputs[i].key_image",
            "straus",
            "clsag_rng",
        ];
        assert_eq!(
            arguments.len(),
            expected.len(),
            "checked wrapper must receive exactly 10 arguments"
        );
        assert_eq!(
            arguments, expected,
            "checked wrapper arguments are out of order"
        );
    }
}
