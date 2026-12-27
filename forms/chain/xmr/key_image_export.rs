//! XMR key image export end-to-end flow (aligned with keystone `generate_export_ur_data`).
//!
//! Steps ①→② of the three-step wire protocol:
//! 1. Wallet (hot side) `export_outputs` → `OUTPUT_EXPORT_MAGIC` encrypted payload → XmrOutput UR
//! 2. Device decrypts → validates pk1/pk2 ownership → computes key image + accompanying signature per output
//!    → `KEY_IMAGE_EXPORT_MAGIC` encryption → XmrKeyImage UR
//!
//! Encryption wrapper layer (aligned with keystone `utils/mod.rs`):
//! ```text
//! encrypt: [magic][8B nonce BE][ChaCha20Legacy(cryptonight_hash_v0(view_sk), nonce)(
//!           [u32 LE 0 if key-image magic][pk1][pk2](export magic only)][data][64B sig])]
//! sig    : Monero Schnorr (c, r) over keccak256(nonce || ciphertext-before-sig),
//!          pubkey = view_pub — see the dual implementation in unsigned_txset::check_monero_signature
//! ```

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;

// Alloc surface: the convenience shells + test helpers behind alloc-fallback;
// the `_into` cores below are caller-storage (zero-alloc, incl. the CryptoNight
// key derivation over the caller's `cn_scratch`).
#[cfg(any(feature = "alloc-fallback", test))]
use alloc::vec::Vec;

use chacha20::cipher::{KeyIvInit as _, StreamCipher as _};
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use monero_ed25519::Point;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::chain::xmr::output_export::{ExportedTransferDetail, ExportedTransferDetails};
use crate::chain::xmr::signing_rng::{draw_export_nonce, sample_scalar_32};
use crate::chain::xmr::unsigned_txset::check_monero_signature;
use crate::encoding::keccak256;
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};

pub const OUTPUT_EXPORT_MAGIC: &[u8] = b"Monero output export\x04";
pub const KEY_IMAGE_EXPORT_MAGIC: &[u8] = b"Monero key image export\x03";
const NONCE_LEN: usize = 8;
const SIG_LEN: usize = 64;
const PUBKEY_LEN: usize = 32;

fn err() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
}

/// Zeroize-on-drop guard over the request/wire scratch of
/// [`generate_key_image_export_into`]: the decrypted request plaintext is a
/// transient that must be gone on EVERY exit path — the foreign-pk rejection
/// and the epee-parse `?` used to return with it still resident (the explicit
/// `scratch.zeroize()` only ran on the happy path).
struct ScratchWipe<'a>(&'a mut [u8]);

impl Drop for ScratchWipe<'_> {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.0.zeroize();
    }
}

/// Decrypted export payload: (pk1, pk2, zeroizing plaintext).
#[cfg(any(feature = "alloc-fallback", test))]
pub type ExportPayload = ([u8; 32], [u8; 32], zeroize::Zeroizing<Vec<u8>>);

/// Decrypt an export-class payload (OUTPUT/KEY_IMAGE magic share a structure).
///
/// Returns `(pk1, pk2, plaintext)`; pk1/pk2 exist only for OUTPUT/KEY_IMAGE magic
/// (unsigned/signed txset have no such section). Signature verified first (anti-tamper), then decrypted.
#[cfg(any(feature = "alloc-fallback", test))]
pub fn decrypt_export_payload(
    data: &[u8],
    magic: &[u8],
    view_sk: &[u8; 32],
) -> Result<ExportPayload> {
    // Z2.4d-5 staging convenience (allocates); core is `decrypt_export_payload_into`.
    let mut scratch = zeroize::Zeroizing::new(alloc::vec![0u8; data.len()]);
    let mut cn_scratch = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
    let (pk1, pk2, n) =
        decrypt_export_payload_into(data, magic, view_sk, &mut scratch, &mut cn_scratch, None)?;
    Ok((pk1, pk2, zeroize::Zeroizing::new(scratch[..n].to_vec())))
}

/// Fused core (Z2.4d-5): decrypts into caller storage. `scratch[..n]` is the
/// request plaintext (request details — same non-secret class as `details_out`),
/// held as a TRANSIENT: this core wipes the tail beyond `n` before return and
/// callers wipe the whole scratch on every exit path (the zeroize-on-drop
/// guard in [`generate_key_image_export_into`]). Signature verified first
/// (anti-tamper).
/// `cn_scratch` is the CryptoNight-V0 key-derivation scratchpad (≥
/// `types::caps::SIGN_WS_CN_SCRATCH`, u128-aligned — see
/// `unsigned_txset::chacha_key_from_view_sk`); it is secret-bearing and wiped
/// by the CN core on every exit path.
/// `trace` receives the crash-forensics phase ladder (see
/// `types::phase_trace`); `None` = nobody is watching. It is a parameter, not a
/// global, so this layer never depends on `ffi` (external audit 2026-11-19 A3a-18).
pub fn decrypt_export_payload_into(
    data: &[u8],
    magic: &[u8],
    view_sk: &[u8; 32],
    scratch: &mut [u8],
    cn_scratch: &mut [u8],
    trace: crate::types::phase_trace::PhaseTrace,
) -> Result<([u8; 32], [u8; 32], usize)> {
    use zeroize::Zeroize;
    if data.len() < magic.len() + NONCE_LEN + SIG_LEN {
        return Err(err());
    }
    if &data[..magic.len()] != magic {
        return Err(err());
    }

    // raw = nonce || ciphertext (the signature covers nonce||cipher, aligned with keystone raw_data)
    let raw = &data[magic.len()..];
    let nonce = &raw[..NONCE_LEN];
    let sig = &data[data.len() - SIG_LEN..];
    let raw_data = &data[magic.len()..data.len() - SIG_LEN];

    // 1. Monero Schnorr verification (view_pub over keccak256(nonce||cipher))
    let v_scalar = crate::types::secret_scalar::SecretScalar::from_slice(view_sk);
    let view_pub = v_scalar.mul_basepoint();
    let msg_hash = keccak256::hash(raw_data)?;
    crate::types::phase_trace::mark(trace, crate::types::phase_trace::PHASE_SIG_VERIFY);
    if !check_monero_signature(&msg_hash, &view_pub, sig)? {
        // Signature failure under the active seed is the wrong-seed/request
        // mismatch class, not a device crypto fault.
        return Err(crate::error::ShlosiloError::new(
            crate::error::ShlosiloErrorKind::SeedMismatch,
        ));
    }
    crate::types::phase_trace::mark(trace, crate::types::phase_trace::PHASE_SIG_OK);

    // 2. ChaCha20-Legacy decryption into the caller scratch
    // Z2.2 (2026-09-24): ChaCha key material zeroized on drop.
    // Zero-alloc (pairing): CN-V0 derives over the caller's `cn_scratch` —
    // same wiring as `unsigned_txset::chacha_key_from_view_sk`.
    let key = crate::chain::xmr::unsigned_txset::chacha_key_from_view_sk(view_sk, cn_scratch)?;
    crate::types::phase_trace::mark(trace, crate::types::phase_trace::PHASE_CN_DONE);
    let mut cipher =
        chacha20::ChaCha20Legacy::new_from_slices(key.as_slice(), nonce).map_err(|_| err())?;
    let ct = &raw_data[NONCE_LEN..];
    if scratch.len() < ct.len() {
        return Err(crate::error::ShlosiloError::new(
            crate::error::ShlosiloErrorKind::BufferTooSmall,
        ));
    }
    let plain: &mut [u8] = &mut scratch[..ct.len()];
    plain.copy_from_slice(ct);
    cipher.apply_keystream(plain);

    // 3. key-image magic has a leading u32 LE 0; both export magics carry pk1||pk2
    let start = if magic == KEY_IMAGE_EXPORT_MAGIC {
        4
    } else {
        0
    };
    if plain.len() < start + PUBKEY_LEN * 2 {
        scratch[..ct.len()].zeroize();
        return Err(err());
    }
    let mut pk1 = [0u8; 32];
    let mut pk2 = [0u8; 32];
    pk1.copy_from_slice(&plain[start..start + PUBKEY_LEN]);
    pk2.copy_from_slice(&plain[start + PUBKEY_LEN..start + PUBKEY_LEN * 2]);
    let payload_start = start + PUBKEY_LEN * 2;
    let payload_len = plain.len() - payload_start;
    scratch.copy_within(payload_start..payload_start + payload_len, 0);
    // forms-internal duty: everything beyond the payload is wiped before return.
    scratch[payload_len..].zeroize();
    Ok((pk1, pk2, payload_len))
}

/// Encrypt an export-class payload (aligned with keystone `encrypt_data_with_pvk`).
/// Z2.4d-5: staging convenience over `encrypt_export_payload_into`; test-only —
/// the production path calls the into-core directly.
#[cfg(test)]
fn encrypt_export_payload<R: RngCore + CryptoRng>(
    magic: &[u8],
    view_sk: &[u8; 32],
    spend_pub: &[u8; 32],
    view_pub: &[u8; 32],
    data: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>> {
    // Z2.4d-5 staging convenience (allocates); core is `encrypt_export_payload_into`.
    let mut out = alloc::vec![0u8; magic.len() + NONCE_LEN + 4 + 64 + data.len() + SIG_LEN];
    let mut cn_scratch = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
    let n = encrypt_export_payload_into(
        magic,
        view_sk,
        spend_pub,
        view_pub,
        0u32, /* test fixtures are single-slot (offset 0) */
        data,
        rng,
        &mut out,
        &mut cn_scratch,
    )?;
    out.truncate(n);
    Ok(out)
}

/// Fused core (Z2.4d-5): writes `magic ‖ nonce ‖ ChaCha(sections) ‖ sig` straight
/// into `out` — the plaintext sections stream through the keystream and never
/// materialize (same shape as `SignedTxSet::encrypt_signed_txset_into`). Byte-identical
/// to the former buffer-based body under the same RNG (nonce draw first, then the
/// signature k). The output is ciphertext (not sensitive). `cn_scratch` is the
/// CryptoNight-V0 key-derivation scratchpad (same contract as
/// [`decrypt_export_payload_into`]).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_export_payload_into<R: RngCore + CryptoRng>(
    magic: &[u8],
    view_sk: &[u8; 32],
    spend_pub: &[u8; 32],
    view_pub: &[u8; 32],
    // KEY_IMAGE response plaintext field 1: the wallet2 import maps records
    // onto `m_transfers[offset + n]` (2026-10-16 mainnet regression: the old
    // hardcoded 0 pinned every record to transfer 0 -- harmless for
    // single-transfer wallets, wrong-slot signature failure once the
    // request's offset went non-zero).
    key_image_offset: u32,
    data: &[u8],
    rng: &mut R,
    out: &mut [u8],
    cn_scratch: &mut [u8],
) -> Result<usize> {
    use crate::types::push::{push_slice, EncryptingSink, Sink as _, SinkCursor};
    // Z2.2 (2026-09-24): ChaCha key material zeroized on drop.
    // Zero-alloc (pairing): CN-V0 derives over the caller's `cn_scratch`.
    let key = crate::chain::xmr::unsigned_txset::chacha_key_from_view_sk(view_sk, cn_scratch)?;
    let nonce_num = u64::from_le_bytes(draw_export_nonce(rng)).to_be_bytes();
    let cipher =
        chacha20::ChaCha20Legacy::new_from_slices(key.as_slice(), &nonce_num).map_err(|_| err())?;

    // Signature: Monero Schnorr over keccak256(nonce || ciphertext), key = view_sk
    let v_scalar = zeroize::Zeroizing::new(
        crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(view_sk),
    );

    // stage 1: magic ‖ nonce ‖ ciphertext — sections stream through the keystream
    let ct_end = {
        let mut w = SinkCursor::new(out);
        w.put(magic)?;
        w.put(&nonce_num)?;
        let mut enc = EncryptingSink::new(w, cipher);
        // Plaintext sections: key-image magic has a leading u32 LE 0; export magic carries pk1||pk2
        if magic == KEY_IMAGE_EXPORT_MAGIC {
            enc.put(&key_image_offset.to_le_bytes())?;
        }
        enc.put(spend_pub)?;
        enc.put(view_pub)?;
        enc.put(data)?;
        enc.pos()
    };
    // stage 2: sig over keccak256(nonce ‖ ciphertext) — contiguous in `out` after the magic
    let msg_hash = keccak256::hash(&out[magic.len()..ct_end])?;
    let sig = generate_monero_signature(&msg_hash, &v_scalar, rng)?;
    let mut n = 0usize;
    push_slice(&mut out[ct_end..], &mut n, &sig)?;
    Ok(ct_end + n)
}

/// Monero Schnorr generation side (aligned with keystone `generate_signature`):
/// k random → K = k·B → c = Hs(hash || P || K) → r = k − c·x.
/// Verification side `check_monero_signature`: c·P + r·B == K.
pub fn generate_monero_signature<R: RngCore + CryptoRng>(
    hash: &[u8; 32],
    sec: &Scalar,
    rng: &mut R,
) -> Result<[u8; 64]> {
    loop {
        // Appendix C.4/C.5: export streams consume a 32-byte nonzero Schnorr k.
        // The shared sampler owns zero rejection and retry.
        let k = sample_scalar_32(rng);
        let kb = (ED25519_BASEPOINT_TABLE * &*k).compress().to_bytes();
        let pub_b = (ED25519_BASEPOINT_TABLE * sec).compress().to_bytes();

        // Z2.4d-5: stack buffer (was a 96B Vec on the signing path)
        let mut data = [0u8; 96];
        data[..32].copy_from_slice(hash);
        data[32..64].copy_from_slice(&pub_b);
        data[64..].copy_from_slice(&kb);
        let c_bytes = crate::chain::xmr::subaddress::hash_to_scalar(&data)?;
        let c = Scalar::from_bytes_mod_order(c_bytes);
        if c == Scalar::ZERO {
            continue;
        }
        let r = *k - c * sec;
        if r == Scalar::ZERO {
            continue;
        }
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&c.to_bytes());
        sig[32..].copy_from_slice(&r.to_bytes());
        return Ok(sig);
    }
}

/// Key image accompanying signature (aligned with keystone `generate_ring_signature`, ring=1).
///
/// Single-element ring signature (MLSAG special case): h = Hs(prefix || k·B || k·Hp(P)),
/// c = h, r = k − c·x. The verifier recomputes Hs(prefix || r·B + c·P || r·Hp(P) + c·I).
/// `prefix_hash` = the key image itself (keystone passes image.compress().0).
fn generate_key_image_signature<R: RngCore + CryptoRng>(
    prefix_hash: &[u8; 32],
    input_sk: &Scalar,
    rng: &mut R,
) -> Result<[u8; 64]> {
    use curve25519_dalek::EdwardsPoint;
    // P = x·G；I = x·Hp(P)
    let p_point: EdwardsPoint = ED25519_BASEPOINT_TABLE * input_sk;
    let p_bytes = p_point.compress().to_bytes();
    let i_point: EdwardsPoint = Point::biased_hash(p_bytes).into();

    loop {
        let k = sample_scalar_32(rng);
        let kb = (ED25519_BASEPOINT_TABLE * &*k).compress().to_bytes();
        let khp = (*k * i_point).compress().to_bytes();

        // Z2.4d-5: stack buffer (was a 96B Vec on the signing path)
        let mut buff = [0u8; 96];
        buff[..32].copy_from_slice(prefix_hash);
        buff[32..64].copy_from_slice(&kb);
        buff[64..].copy_from_slice(&khp);
        let h_bytes = crate::chain::xmr::subaddress::hash_to_scalar(&buff)?;
        let c = Scalar::from_bytes_mod_order(h_bytes);
        if c == Scalar::ZERO {
            continue;
        }
        let r = *k - c * input_sk;
        if r == Scalar::ZERO {
            continue;
        }

        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&c.to_bytes());
        sig[32..].copy_from_slice(&r.to_bytes());
        return Ok(sig);
    }
}

/// End-to-end: XmrOutput payload → XmrKeyImage payload (isomorphic to keystone generate_export_ur_data).
///
/// `key_image_rng` supplies per-output accompanying-signature nonces; `encrypt_rng`
/// supplies the envelope nonce then Schnorr `k`. Production derives them from
/// independent ExportKeyImage / ExportEncrypt purpose streams.
///
/// `view_sk`/`spend_sk` are held by the caller in Zeroizing; this function takes only borrows (v2-security §2)
/// and creates no extra copies. Computes a key image + accompanying signature for EVERY parsed output —
/// NO `is_key_image_request()` filtering (keystone computes all outputs and the CLI golden
/// (`export_key_images`) covers all of them; filtering would break golden compatibility).
/// The flag is advisory metadata for the hot side, not a device-side selector.
#[cfg(any(feature = "alloc-fallback", test))]
pub fn generate_key_image_export<K: RngCore + CryptoRng, E: RngCore + CryptoRng>(
    view_sk: &[u8; 32],
    spend_sk: &[u8; 32],
    request_payload: &[u8],
    details_out: &mut [ExportedTransferDetail],
    key_image_rng: &mut K,
    encrypt_rng: &mut E,
) -> Result<Vec<u8>> {
    // Z2.4d-5 staging convenience (allocates); core is `generate_key_image_export_into`.
    let mut scratch = alloc::vec![0u8; request_payload.len().max(1024)];
    let mut records_out: alloc::vec::Vec<([u8; 32], [u8; 64])> = alloc::vec::Vec::new();
    records_out.resize(details_out.len().max(1), ([0u8; 32], [0u8; 64]));
    let mut out = alloc::vec![0u8; 8192];
    let mut cn_scratch = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
    let (n, _offset) = generate_key_image_export_into(
        view_sk,
        spend_sk,
        request_payload,
        &mut scratch,
        details_out,
        &mut records_out,
        &mut out,
        key_image_rng,
        encrypt_rng,
        &mut cn_scratch,
        None,
    )?;
    out.truncate(n);
    Ok(out)
}

/// Fused core (Z2.4d-5): request decrypt→parse→key images→response encrypt in one
/// pass. `scratch` is storage only — the request plaintext transient is wiped on
/// EVERY exit path (a zeroize-on-drop guard; same contract as
/// `decrypt_and_parse_unsigned_tx`), then reused to stage the response records
/// (public data) for the keystream sections.
/// `records_out` holds the computed (image, sig) pairs; `out` receives ciphertext.
/// `key_image_rng` is consumed only by per-output signatures; `encrypt_rng` is
/// reserved for the envelope nonce/k pair.
/// `cn_scratch` is the CryptoNight-V0 key-derivation scratchpad (same contract
/// as [`decrypt_export_payload_into`]; used sequentially by the decrypt and
/// encrypt derivations).
#[allow(clippy::too_many_arguments)]
pub fn generate_key_image_export_into<K: RngCore + CryptoRng, E: RngCore + CryptoRng>(
    view_sk: &[u8; 32],
    spend_sk: &[u8; 32],
    request_payload: &[u8],
    scratch: &mut [u8],
    details_out: &mut [ExportedTransferDetail],
    records_out: &mut [([u8; 32], [u8; 64])],
    out: &mut [u8],
    key_image_rng: &mut K,
    encrypt_rng: &mut E,
    cn_scratch: &mut [u8],
    trace: crate::types::phase_trace::PhaseTrace,
) -> Result<(usize, u64)> {
    use crate::types::push::SinkCursor;
    use zeroize::Zeroize as _;
    // Zeroize-on-drop: the request plaintext leaves the scratch on every exit
    // path (the foreign-pk / parse `?` below included).
    let scratch = ScratchWipe(scratch);
    // 1. Decrypt the OUTPUT_EXPORT payload into the scratch, validate pk1/pk2 ownership
    crate::types::phase_trace::mark(trace, crate::types::phase_trace::PHASE_DECRYPT_IN);
    let (pk1, pk2, req_len) = decrypt_export_payload_into(
        request_payload,
        OUTPUT_EXPORT_MAGIC,
        view_sk,
        scratch.0,
        cn_scratch,
        trace,
    )?;

    // Secret-bearing scalar stack copies are Zeroizing so they are wiped on
    // drop (the raw `spend_sk` borrow stays with the key holder).
    let spend_sk_scalar = Zeroizing::new(Scalar::from_bytes_mod_order(*spend_sk));
    let spend_pub = (ED25519_BASEPOINT_TABLE * &*spend_sk_scalar)
        .compress()
        .to_bytes();
    let v_scalar = crate::types::secret_scalar::SecretScalar::from_slice(view_sk);
    let view_pub = v_scalar.mul_basepoint();

    crate::types::phase_trace::mark(trace, crate::types::phase_trace::PHASE_OWNERSHIP);
    // Ownership validation (keystone panics — we return an error code; a signer must not panic)
    // Kind reuse: `PsbtOwnershipMismatch` is the stable code for "ownership
    // binding failure" (-15) — here the XMR pk1/pk2 binding, distinct from a
    // malformed container (-21) or a failed envelope signature (-40).
    if pk1 != spend_pub || pk2 != view_pub {
        return Err(crate::error::ShlosiloError::new(
            crate::error::ShlosiloErrorKind::PsbtOwnershipMismatch,
        ));
    }

    // 2. Parse the outputs (Z2.3 C3b-1: details list into caller storage)
    crate::types::phase_trace::mark(trace, crate::types::phase_trace::PHASE_PARSED);
    let details = ExportedTransferDetails::from_bytes(&scratch.0[..req_len], details_out)?;
    // request plaintext transient done with — wiped before anything else happens
    scratch.0.zeroize();

    // 3. Compute key image + accompanying signature per output into the caller slot
    let count = details.details.len();
    if count > records_out.len() {
        return Err(crate::error::ShlosiloError::new(
            crate::error::ShlosiloErrorKind::BufferTooSmall,
        ));
    }
    // Crash-forensics phase marker (3 = before the per-output loop): the
    // device blackbox needs this point because the heavy key-image work below
    // is where the pairing leg wedges. No-op without a registered host hook.
    crate::types::phase_trace::mark(trace, crate::types::phase_trace::PHASE_PAIR_LOOP);
    for (i, detail) in details.details.iter().enumerate() {
        let rec =
            compute_key_image_with_signature(view_sk, &spend_sk_scalar, detail, key_image_rng)?;
        records_out[i] = rec;
    }

    // 4. KEY_IMAGE_EXPORT_MAGIC encryption — records stream through the keystream
    //    (wire staged in the same scratch; it holds public data only).
    let mut w = SinkCursor::new(&mut *scratch.0);
    crate::chain::xmr::output_export::write_key_images(&records_out[..count], &mut w)?;
    let wire_len = w.pos();
    let written = encrypt_export_payload_into(
        KEY_IMAGE_EXPORT_MAGIC,
        view_sk,
        &spend_pub,
        &view_pub,
        u32::try_from(details.offset).map_err(|_| {
            crate::error::ShlosiloError::new(crate::error::ShlosiloErrorKind::EncodingInvalidFormat)
        })?,
        &scratch.0[..wire_len],
        encrypt_rng,
        out,
        cn_scratch,
    )?;
    // The export's wallet-index base: response record `i` is the TRUE key
    // image of wallet transfer `offset + i` (the phone imports the response
    // positionally at this offset). Carried out so the flow can retain
    // wallet-transfer-indexed records for the sign leg (tx2 wire fix).
    Ok((written, details.offset))
}

/// Derive the matched per-output secret using wallet2's candidate order.
fn derive_input_sk(
    view_sk: &[u8; 32],
    spend_sk: &Scalar,
    detail: &ExportedTransferDetail,
) -> Result<Zeroizing<Scalar>> {
    // Derivation-key SELECTION by MATCHING (2026-10-16, wallet2
    // `is_out_to_acc_precomp` parity): the old (major,minor) index rule picked
    // additional_tx_keys[idx] for subaddress records, but a change output to
    // the wallet's OWN subaddress derives from the MAIN tx key (device_default
    // change_addr branch) -- index-picking rejected or mis-derived it. Try
    // every candidate derivation key and take the first whose x*G equals the
    // record's output pubkey. This also dissolves the len==1/idx>0 shortcut
    // divergence: matching never indexes.
    fn input_key_matches(sk: &Scalar, want: &[u8; 32]) -> bool {
        (ED25519_BASEPOINT_TABLE * sk).compress().to_bytes() == *want
    }
    let spend_owner = zeroize::Zeroizing::new(*spend_sk);
    let derive_candidate = |key: &[u8; 32]| -> Option<Zeroizing<Scalar>> {
        let offset = crate::chain::xmr::subaddress::calc_output_key_offset_owned(
            view_sk,
            key,
            detail.internal_output_index,
            detail.major,
            detail.minor,
        )
        .ok()?;
        let offset_scalar = zeroize::Zeroizing::new(Scalar::from_bytes_mod_order(*offset.expose()));
        Some(Zeroizing::new(*spend_owner + *offset_scalar))
    };
    // Candidate set is wallet2-faithful (bounded, not exhaustive): the main
    // tx key (branch 1: change-to-own-subaddress) plus the INDEXED additional
    // key (branch 2: `additional[idx]`, out-of-range = reject, matching
    // wallet2 L1080). The len==1 shortcut (keystone parity) keeps accepting
    // idx>0 against the single additional key.
    let mut input_sk =
        derive_candidate(&detail.tx_pubkey).filter(|sk| input_key_matches(sk, &detail.pubkey));
    if input_sk.is_none() {
        let idx = usize::try_from(detail.internal_output_index).ok();
        let add = &detail.additional_tx_keys;
        let keyed: Option<&[u8; 32]> = if add.len() == 1 {
            Some(&*add[0])
        } else {
            idx.and_then(|i| add.get(i)).map(|k| &**k)
        };
        if let Some(k) = keyed {
            input_sk = derive_candidate(k).filter(|sk| input_key_matches(sk, &detail.pubkey));
        }
    }

    // input_sk = spend_sk + offset; verifies input_sk·G == output_pubkey.
    // Zeroizing: the per-output ephemeral secret is wiped from the stack on
    // drop (every exit path below included).
    let input_sk = input_sk.ok_or_else(err)?;
    let input_pub = (ED25519_BASEPOINT_TABLE * &*input_sk).compress().to_bytes();
    if input_pub != detail.pubkey {
        return Err(err());
    }
    Ok(input_sk)
}

/// Compute `I = input_sk · Hp(P)` for an already-derived input secret.
fn key_image_from_input_sk(detail: &ExportedTransferDetail, input_sk: &Scalar) -> [u8; 32] {
    let point: curve25519_dalek::EdwardsPoint = Point::biased_hash(detail.pubkey).into();
    (point * input_sk).compress().to_bytes()
}

/// Compute one transfer's key image using the pairing path's exact derivation.
pub(crate) fn compute_key_image(
    view_sk: &[u8; 32],
    spend_sk: &Scalar,
    detail: &ExportedTransferDetail,
) -> Result<[u8; 32]> {
    let input_sk = derive_input_sk(view_sk, spend_sk, detail)?;
    Ok(key_image_from_input_sk(detail, &input_sk))
}

/// Single-output key image + signature (aligned with keystone `generate_key_image`).
fn compute_key_image_with_signature<R: RngCore + CryptoRng>(
    view_sk: &[u8; 32],
    spend_sk: &Scalar,
    detail: &ExportedTransferDetail,
    rng: &mut R,
) -> Result<([u8; 32], [u8; 64])> {
    let input_sk = derive_input_sk(view_sk, spend_sk, detail)?;
    let image = key_image_from_input_sk(detail, &input_sk);

    // Accompanying signature: prefix = the image itself
    let sig = generate_key_image_signature(&image, &input_sk, rng)?;
    Ok((image, sig))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::xmr::output_export::deserialize_key_images;
    use rand_chacha::rand_core::SeedableRng;

    fn rng_from(seed: u64) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::seed_from_u64(seed)
    }

    struct ZeroZeroThenOneRng {
        calls: usize,
        lengths: [usize; 8],
    }

    impl ZeroZeroThenOneRng {
        fn new() -> Self {
            Self {
                calls: 0,
                lengths: [0; 8],
            }
        }
    }

    impl RngCore for ZeroZeroThenOneRng {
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
            if self.calls < 2 {
                dest.fill(0);
            } else {
                dest.fill(1);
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

    impl CryptoRng for ZeroZeroThenOneRng {}

    struct ExportOrderRng {
        calls: usize,
        lengths: [usize; 8],
    }

    impl ExportOrderRng {
        fn new() -> Self {
            Self {
                calls: 0,
                lengths: [0; 8],
            }
        }
    }

    impl RngCore for ExportOrderRng {
        fn next_u32(&mut self) -> u32 {
            let mut bytes = [0u8; 4];
            self.fill_bytes(&mut bytes);
            u32::from_le_bytes(bytes)
        }

        fn next_u64(&mut self) -> u64 {
            // Deliberately different from fill_bytes: production must consume an
            // explicit 8-byte LE draw, not RngCore::next_u64.
            0xDEAD_BEEF
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            if self.calls < self.lengths.len() {
                self.lengths[self.calls] = dest.len();
            }
            match self.calls {
                0 => {
                    for (index, byte) in dest.iter_mut().enumerate() {
                        *byte = (index + 1) as u8;
                    }
                }
                1 => dest.fill(0),
                _ => dest.fill(1),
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

    impl CryptoRng for ExportOrderRng {}

    #[test]
    fn monero_schnorr_export_stream_rejects_zero_k_and_retries() {
        let sec = Scalar::from_bytes_mod_order([7u8; 32]);
        let hash = [0x33u8; 32];
        let mut rng = ZeroZeroThenOneRng::new();
        let sig = generate_monero_signature(&hash, &sec, &mut rng).unwrap();
        assert_eq!(&rng.lengths[..2], &[32, 32]);
        let pubkey = (ED25519_BASEPOINT_TABLE * &sec).compress().to_bytes();
        assert!(check_monero_signature(&hash, &pubkey, &sig).unwrap());
    }

    #[test]
    fn key_image_signature_rejects_zero_k_and_retries() {
        let input_sk = Scalar::from_bytes_mod_order([7u8; 32]);
        let prefix = [0x44u8; 32];
        let mut rng = ZeroZeroThenOneRng::new();
        let sig = generate_key_image_signature(&prefix, &input_sk, &mut rng).unwrap();
        assert_eq!(&rng.lengths[..2], &[32, 32]);
        let c = Scalar::from_bytes_mod_order(sig[..32].try_into().unwrap());
        let r = Scalar::from_bytes_mod_order(sig[32..].try_into().unwrap());
        assert_ne!(c, Scalar::ZERO);
        assert_ne!(r, Scalar::ZERO);
    }

    #[test]
    fn export_encryption_consumes_nonce_then_32_byte_k() {
        let mut rng = ExportOrderRng::new();
        let mut out = [0u8; 512];
        let mut cn_scratch = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
        let len = encrypt_export_payload_into(
            OUTPUT_EXPORT_MAGIC,
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 32],
            0,
            &[0x44; 4],
            &mut rng,
            &mut out,
            &mut cn_scratch,
        )
        .unwrap();
        assert!(len > 0);
        assert_eq!(&rng.lengths[..3], &[8, 32, 32]);
        let nonce_start = OUTPUT_EXPORT_MAGIC.len();
        assert_eq!(
            &out[nonce_start..nonce_start + 8],
            &[8, 7, 6, 5, 4, 3, 2, 1],
            "nonce must be the BE wire form of the explicit 8-byte LE draw"
        );
    }

    fn make_keypair(seed: u8) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        let sk = Scalar::from_bytes_mod_order([seed; 32]);
        let sk_b = sk.to_bytes();
        let pk = (ED25519_BASEPOINT_TABLE * &sk).compress().to_bytes();
        (sk_b, pk, sk_b, pk) // (spend_sk, spend_pub, view_sk, view_pub)
    }

    fn valid_main_address_detail(view_sk: &[u8; 32], spend_sk: &Scalar) -> ExportedTransferDetail {
        let tx_pubkey = [0x22u8; 32];
        let offset =
            crate::chain::xmr::subaddress::calc_output_key_offset(view_sk, &tx_pubkey, 0, 0, 0)
                .unwrap();
        let input_sk = *spend_sk + Scalar::from_bytes_mod_order(offset);
        ExportedTransferDetail {
            pubkey: (ED25519_BASEPOINT_TABLE * &input_sk).compress().to_bytes(),
            tx_pubkey,
            ..ExportedTransferDetail::default()
        }
    }

    #[test]
    fn compute_key_image_matches_pairing_image() {
        let (spend_sk, _, view_sk, _) = make_keypair(5);
        let spend_sk = Scalar::from_bytes_mod_order(spend_sk);
        let detail = valid_main_address_detail(&view_sk, &spend_sk);
        let mut rng = rng_from(5);

        let (pairing_image, _) =
            compute_key_image_with_signature(&view_sk, &spend_sk, &detail, &mut rng).unwrap();
        let image = compute_key_image(&view_sk, &spend_sk, &detail).unwrap();

        assert_eq!(image, pairing_image);
    }

    #[test]
    fn compute_key_image_rejects_unmatched_output_pubkey() {
        let (spend_sk, _, view_sk, _) = make_keypair(5);
        let spend_sk = Scalar::from_bytes_mod_order(spend_sk);
        let mut detail = valid_main_address_detail(&view_sk, &spend_sk);
        detail.pubkey = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order([99u8; 32]))
            .compress()
            .to_bytes();

        let refused = compute_key_image(&view_sk, &spend_sk, &detail)
            .expect_err("an output pubkey matching no candidate must be refused");
        assert_eq!(refused.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    }

    #[test]
    fn derive_input_sk_uses_checked_output_index_conversion() {
        let source = include_str!("key_image_export.rs");
        let production = source
            .split("#[cfg(test)]\nmod tests {")
            .next()
            .expect("test module marker");

        assert!(production.contains("usize::try_from(detail.internal_output_index).ok()"));
        let truncating_cast = concat!("detail.internal_output_index", " as usize");
        assert!(!production.contains(truncating_cast));
    }

    /// A3a-18 (external audit 2026-11-19): the phase ladder reaches an observer passed as a
    /// parameter, in the order the device blackbox expects — and a `None` trace is silent.
    /// This is what replaced the 7 direct `ffi::crash_phase::mark` calls in this file.
    #[test]
    fn phase_trace_is_injected_and_ordered() {
        use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
        static SEEN: AtomicU8 = AtomicU8::new(0xFF);
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        fn observe(p: u8) {
            SEEN.store(p, Ordering::SeqCst);
            COUNT.fetch_add(1, Ordering::SeqCst);
        }

        let (_, spend_pub, view_sk, view_pub) = make_keypair(1);
        let mut rng = rng_from(7);
        // Minimal OUTPUT_EXPORT request body: one output record's worth of bytes is enough —
        // this test only asserts WHERE the ladder reports, not what the parse accepts.
        let body = [1u8; 24];
        let enc = encrypt_export_payload(
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &spend_pub,
            &view_pub,
            &body,
            &mut rng,
        )
        .expect("encrypt");

        // None trace: silent, no panic.
        let mut scratch = alloc::vec![0u8; enc.len()];
        let mut cn = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
        let _ = decrypt_export_payload_into(
            &enc,
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &mut scratch,
            &mut cn,
            None,
        );
        assert_eq!(
            COUNT.load(Ordering::SeqCst),
            0,
            "None must not report phases"
        );

        // Injected trace: the ladder reaches the observer (signature-verify, then CN-done).
        let mut scratch = alloc::vec![0u8; enc.len()];
        let mut cn = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
        let _ = decrypt_export_payload_into(
            &enc,
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &mut scratch,
            &mut cn,
            Some(observe),
        );
        assert_eq!(
            SEEN.load(Ordering::SeqCst),
            crate::types::phase_trace::PHASE_CN_DONE,
            "the last phase of a decrypt leg must reach the observer"
        );
        assert!(
            COUNT.load(Ordering::SeqCst) >= 2,
            "signature-verify and CN-done are both reported"
        );
    }

    #[test]
    fn export_encrypt_decrypt_round_trip() {
        let mut rng = rng_from(1);
        let (_, spend_pub, view_sk, view_pub) = make_keypair(1);
        let data = b"hello wire";

        let enc = encrypt_export_payload(
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &spend_pub,
            &view_pub,
            data,
            &mut rng,
        )
        .unwrap();
        let (pk1, pk2, plain) =
            decrypt_export_payload(&enc, OUTPUT_EXPORT_MAGIC, &view_sk).unwrap();
        assert_eq!(pk1, spend_pub);
        assert_eq!(pk2, view_pub);
        assert_eq!(*plain, data.to_vec());
    }

    #[test]
    fn wrong_magic_rejected() {
        let mut rng = rng_from(2);
        let (_, spend_pub, view_sk, view_pub) = make_keypair(2);
        let enc = encrypt_export_payload(
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &spend_pub,
            &view_pub,
            b"x",
            &mut rng,
        )
        .unwrap();
        assert!(decrypt_export_payload(&enc, KEY_IMAGE_EXPORT_MAGIC, &view_sk).is_err());
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let mut rng = rng_from(3);
        let (_, spend_pub, view_sk, view_pub) = make_keypair(3);
        let mut enc = encrypt_export_payload(
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &spend_pub,
            &view_pub,
            b"payload",
            &mut rng,
        )
        .unwrap();
        let last = enc.len() - 1;
        enc[last] ^= 0x01;
        assert!(decrypt_export_payload(&enc, OUTPUT_EXPORT_MAGIC, &view_sk).is_err());
    }

    #[test]
    fn wrong_view_key_rejected() {
        let mut rng = rng_from(4);
        let (_, spend_pub, view_sk, view_pub) = make_keypair(4);
        let enc = encrypt_export_payload(
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &spend_pub,
            &view_pub,
            b"payload",
            &mut rng,
        )
        .unwrap();
        let (_, _, other_view, _) = make_keypair(99);
        let refused = decrypt_export_payload(&enc, OUTPUT_EXPORT_MAGIC, &other_view)
            .expect_err("a different view key must be refused");
        assert_eq!(refused.kind, crate::error::ShlosiloErrorKind::SeedMismatch);
    }

    #[test]
    fn key_image_export_end_to_end() {
        // End-to-end: build an output export (with 1 main-address output) → full flow → decrypt and verify
        let mut rng = rng_from(5);
        let (spend_sk, spend_pub, view_sk, view_pub) = make_keypair(5);

        // Build the plaintext ExportedTransferDetails (main-address output: major=0,minor=0)
        let mut plain = Vec::new();
        plain.extend_from_slice(&[0x03]); // has_transfers
        plain.extend_from_slice(&[0x00]); // offset
        plain.extend_from_slice(&[0x01]); // total
        plain.extend_from_slice(&[0x01]); // record_count
                                          // detail: version, pubkey, idx, gidx, tx_pubkey, flags, amount, keys, major, minor
        plain.extend_from_slice(&[0x01]); // version
                                          // output pubkey = input_sk·G，input_sk = spend + offset(0)
        let offset =
            crate::chain::xmr::subaddress::calc_output_key_offset(&view_sk, &[0x22u8; 32], 0, 0, 0)
                .unwrap();
        let input_sk =
            Scalar::from_bytes_mod_order(spend_sk) + Scalar::from_bytes_mod_order(offset);
        let out_pub = (ED25519_BASEPOINT_TABLE * &input_sk).compress().to_bytes();
        plain.extend_from_slice(&out_pub);
        plain.extend_from_slice(&[0x00]); // idx=0
        plain.extend_from_slice(&[0x64]); // gidx=100
        plain.extend_from_slice(&[0x22u8; 32]); // tx_pubkey
        plain.push(0b0001_0100); // rct + key_image_request
        plain.extend_from_slice(&[0x80, 0x89, 0x2f]); // amount varint-ish
        plain.extend_from_slice(&[0x00]); // no additional keys
        plain.extend_from_slice(&[0x00, 0x00]); // major=0 minor=0

        let enc_req = encrypt_export_payload(
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &spend_pub,
            &view_pub,
            &plain,
            &mut rng,
        )
        .unwrap();

        // Device-side full flow
        let mut pool: [ExportedTransferDetail; 4] =
            core::array::from_fn(|_| ExportedTransferDetail::default());
        let mut encrypt_rng = rng_from(0xC1);
        let enc_resp = generate_key_image_export(
            &view_sk,
            &spend_sk,
            &enc_req,
            &mut pool,
            &mut rng,
            &mut encrypt_rng,
        )
        .unwrap();

        // Hot-side decryption (verified via the monero decryption path)
        let (_, _, resp_plain) =
            decrypt_export_payload(&enc_resp, KEY_IMAGE_EXPORT_MAGIC, &view_sk).unwrap();
        let records = deserialize_key_images(&resp_plain);

        // Z2.4d-5 twin: into-core == convenience under the SAME rng seed (self-contained)
        let mut det_c: [ExportedTransferDetail; 4] =
            core::array::from_fn(|_| ExportedTransferDetail::default());
        let mut rng_c = rng_from(0xC0);
        let mut encrypt_rng_c = rng_from(0xC1);
        let conv = generate_key_image_export(
            &view_sk,
            &spend_sk,
            &enc_req,
            &mut det_c,
            &mut rng_c,
            &mut encrypt_rng_c,
        )
        .unwrap();
        {
            let mut scratch2 = alloc::vec![0u8; enc_req.len() + 1024];
            let mut details2: [ExportedTransferDetail; 4] =
                core::array::from_fn(|_| ExportedTransferDetail::default());
            let mut recs2: alloc::vec::Vec<([u8; 32], [u8; 64])> =
                alloc::vec![( [0u8; 32], [0u8; 64] ); 4];
            let mut rng2 = rng_from(0xC0);
            let mut encrypt_rng2 = rng_from(0xC1);
            let mut out2 = alloc::vec![0u8; 8192];
            let mut cn2 = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
            let (n2, _off2) = generate_key_image_export_into(
                &view_sk,
                &spend_sk,
                &enc_req,
                &mut scratch2,
                &mut details2,
                &mut recs2,
                &mut out2,
                &mut rng2,
                &mut encrypt_rng2,
                &mut cn2,
                None,
            )
            .unwrap();
            // the e2e above used a seeded rng as well — same seed, same bytes
            assert_eq!(
                &out2[..n2],
                &conv[..],
                "generate_key_image_export_into != convenience"
            );
        }
        assert_eq!(records.len(), 1);

        // Independent key image recomputation cross-check
        let (image, sig) = &records[0];
        let expected: [u8; 32] = {
            let hp: curve25519_dalek::EdwardsPoint = Point::biased_hash(out_pub).into();
            (hp * input_sk).compress().to_bytes()
        };
        assert_eq!(*image, expected);

        // Accompanying signature verification (single-ring Hs recomputation)
        let i_point: curve25519_dalek::EdwardsPoint = Point::biased_hash(out_pub).into();
        let c = Scalar::from_canonical_bytes(sig[..32].try_into().unwrap()).unwrap();
        let r = Scalar::from_canonical_bytes(sig[32..].try_into().unwrap()).unwrap();
        let lhs = (ED25519_BASEPOINT_TABLE * &r) + (ED25519_BASEPOINT_TABLE * &c);
        let rhs = (r * i_point) + (c * i_point);
        // Expectation: Hs(prefix || r·B + c·P || r·I + c·I) == c, where P = input_sk·G = out_pub
        // P point: input_sk·G
        let p_point = ED25519_BASEPOINT_TABLE * &input_sk;
        let rb = (ED25519_BASEPOINT_TABLE * &r).compress().to_bytes();
        let r_p = (r * p_point).compress().to_bytes();
        let _ = lhs;
        let _ = rhs;
        let _ = r_p;
        let _ = rb;
        // Full verification: recompute the challenge
        let mut buff = Vec::new();
        buff.extend_from_slice(image);
        // k·B cannot be recomputed (k is lost) → verification formula: Hs(prefix || r·B + c·P || r·I + c·I) == c
        //   r·B + c·P（P=input_sk·G=out_pub）
        let s1 = (ED25519_BASEPOINT_TABLE * &r) + (c * p_point);
        //   r·Hp(P) + c·I = (r + c·input_sk)·Hp(P)
        let s2 = (r + c * input_sk) * i_point;
        let mut vbuf = Vec::new();
        vbuf.extend_from_slice(image);
        vbuf.extend_from_slice(&s1.compress().to_bytes());
        vbuf.extend_from_slice(&s2.compress().to_bytes());
        let h = crate::chain::xmr::subaddress::hash_to_scalar(&vbuf).unwrap();
        assert_eq!(h, c.to_bytes());
    }

    #[test]
    fn keystone_cross_fixture_output_export() {
        // fixture from keystone fork apps/monero test_generate_signature
        const PVK_HEX: &str = "bb4346a861b208744ff939ff1faacbbe0c5298a4996f4de05e0d9c04c769d501";
        const DATA_HEX: &str = "4d6f6e65726f206f7574707574206578706f727404eb5fb0d1fc8358931053f6e24d93ec0766aad43a54453593287d0d3dcfdef9371f411a0e179a9c1b0da94a3fe3d51cccf3573c01b6f8d6ee215caf3238976d8e9af5347e44b0d575fa622accdd4b4d5d272e13d77ff897752f52d7617be986efb4d2b1f841bae6c1d041d6ff9df46262b1251a988d5b0fbe5012d2af7b9ff318381bfd8cbe06af6e0750c16ff7a61d31d36526d83d7b6b614b2fd602941f2e94de01d0e3fc5a84414cdeabd943e5d8f0226ab7bea5e47c97253bf2f062e92a6bf27b6099a47cb8bca47e5ad544049611d77bfeb5c16b5b7849ce5d46bb928ce2e9a2b6679653a769f53c7c17d3e91df35ae7b62a4cffcea2d25df1c2e21a58b1746aae00a273317ec3873c53d8ae71d89d70637a6bd1da974e548b48a0f96d119f0f7d04ff034bb7fed3dbe9081d3e3a3212d330328c0edbacad85bab43780f9b5dfd81f359b0827146ebc421e60dba0badab1941bc31a0086aac99d59f55f07d58c02a48a3e1f70222bae1a612dacd09d0b176345a115e6ae6523ecbc346d8a8078111da7f9932f31d6e35500f5195cfdfe6b6eb2b223d171430a1cb7e11a51ac41d06f3a81546378b1ff342a18fb1f01cfd10df9c1ac86531456f240e5500d9c7ba4c47ba8d4455ea2b7e460ee207c064b76019f6bb4efe5a3e27a126b0c8be6a2e6f3d7ede9580ff49598501aafa36187896e245d64461f9f1c24323b1271af9e0a7a9108422de5ecfdaccdcb2b4520a6d75b2511be6f17a272d21e05ead99818e697559714af0a220494004e393eeefdfe029cff0db22c3adadf6f00edbf6bf4fcbcfc1e225451be3c1c700fe796fce6480b02d0cb1f9fbcf6c05895df2eeb8192980df50a0523922c1247fef83a5f631cf64132125477e1a3b13bcbaa691da1e9b45288eb6c7669e7a7857f87ed45f74725b72b4604fda6b44d3999e1d6fab0786f9b14f00a6518ca3fbc5f865d9fc8acd6e5773208";
        let view_sk: [u8; 32] = hex_to_32(PVK_HEX);
        let data = hex_bytes(DATA_HEX);
        let _ = &data;

        let (pk1, pk2, plain) = crate::chain::xmr::key_image_export::decrypt_export_payload(
            &data,
            crate::chain::xmr::key_image_export::OUTPUT_EXPORT_MAGIC,
            &view_sk,
        )
        .expect("shlosilo must decrypt keystone fixture");
        let _ = pk1;

        use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
        use curve25519_dalek::scalar::Scalar;
        let v = Scalar::from_bytes_mod_order(view_sk);
        let view_pub = (ED25519_BASEPOINT_TABLE * &v).compress().to_bytes();
        assert_eq!(pk2, view_pub);

        let mut pool: [crate::chain::xmr::output_export::ExportedTransferDetail; 16] =
            core::array::from_fn(|_| {
                crate::chain::xmr::output_export::ExportedTransferDetail::default()
            });
        let details = crate::chain::xmr::output_export::ExportedTransferDetails::from_bytes(
            &plain, &mut pool,
        )
        .expect("plaintext must parse as ExportedTransferDetails");
        assert!(!details.details.is_empty());
        assert!(details.details.len() <= 8);
        // The first output is a key_image_request with a known amount (characteristic of real wallet data)
        assert!(details.details[0].is_key_image_request());
        assert!(details.details[0].amount > 0);
    }

    /// Z-hygiene (pairing review): the decrypted request plaintext must be
    /// wiped on EVERY error path (zeroize-on-drop guard) — the foreign-pk
    /// rejection and the epee-parse failure both used to return with it still
    /// resident in the scratch.
    #[test]
    fn error_paths_wipe_scratch() {
        fn run_err(enc_req: &[u8], view_sk: &[u8; 32], spend_sk: &[u8; 32]) -> bool {
            let mut scratch = alloc::vec![0xEEu8; 2048];
            let mut details: [ExportedTransferDetail; 2] =
                core::array::from_fn(|_| ExportedTransferDetail::default());
            let mut recs = [([0u8; 32], [0u8; 64]); 2];
            let mut out = alloc::vec![0u8; 4096];
            let mut cn = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
            let mut rng = rng_from(0x33);
            let mut encrypt_rng = rng_from(0x34);
            let r = generate_key_image_export_into(
                view_sk,
                spend_sk,
                enc_req,
                &mut scratch,
                &mut details,
                &mut recs,
                &mut out,
                &mut rng,
                &mut encrypt_rng,
                &mut cn,
                None,
            );
            assert!(r.is_err());
            scratch.iter().all(|&b| b == 0)
        }

        let (spend_sk, spend_pub, view_sk, view_pub) = make_keypair(7);

        // case 1: foreign pk1/pk2 — ownership rejection AFTER decryption (the
        // request plaintext is fully resident when the error fires)
        let (_, foreign_spend_pub, _, foreign_view_pub) = make_keypair(8);
        let mut rng = rng_from(0x31);
        let enc_req = encrypt_export_payload(
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &foreign_spend_pub,
            &foreign_view_pub,
            b"\x01\x00\x01\x00",
            &mut rng,
        )
        .unwrap();
        assert!(
            run_err(&enc_req, &view_sk, &spend_sk),
            "foreign-pk error path must wipe the scratch"
        );

        // case 2: valid envelope, epee parse failure (claims 2 records,
        // carries none — malformed under the wallet2/keystone grammar;
        // note `02 00` = a 0-record export is LEGAL since the 2026-10-11
        // loop-bound fix, so the failing shape must claim missing records)
        let enc_req = encrypt_export_payload(
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &spend_pub,
            &view_pub,
            b"\x01\x00\x02\x02",
            &mut rng,
        )
        .unwrap();
        assert!(
            run_err(&enc_req, &view_sk, &spend_sk),
            "epee-parse error path must wipe the scratch"
        );
    }

    fn hex_to_32(h: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }
    fn hex_bytes(h: &str) -> Vec<u8> {
        (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    /// Z2.4d-5 twins: into-cores must be byte-identical to the conveniences, and the
    /// decrypt core must wipe the scratch tail (sentinel).
    #[test]
    fn export_cores_match_conveniences() {
        let view_sk = [0x11u8; 32];
        let spend_pub = [0x22u8; 32];
        let view_pub = {
            use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
            use curve25519_dalek::scalar::Scalar;
            (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(view_sk))
                .compress()
                .to_bytes()
        };
        let data = [0xABu8; 40];

        // encrypt twin
        let mut r1 = rng_from(0x51);
        let conv = encrypt_export_payload(
            KEY_IMAGE_EXPORT_MAGIC,
            &view_sk,
            &spend_pub,
            &view_pub,
            &data,
            &mut r1,
        )
        .unwrap();
        let mut r2 = rng_from(0x51);
        let mut buf = alloc::vec![0u8; 4096];
        let mut cn = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
        let n = encrypt_export_payload_into(
            KEY_IMAGE_EXPORT_MAGIC,
            &view_sk,
            &spend_pub,
            &view_pub,
            0u32,
            &data,
            &mut r2,
            &mut buf,
            &mut cn,
        )
        .unwrap();
        assert_eq!(&buf[..n], &conv[..], "encrypt into != convenience");

        // decrypt twin + tail wipe
        let mut scratch = alloc::vec![0xEEu8; 1024];
        let mut cn2 = alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
        let (pk1, pk2, plen) = decrypt_export_payload_into(
            &conv,
            KEY_IMAGE_EXPORT_MAGIC,
            &view_sk,
            &mut scratch,
            &mut cn2,
            None,
        )
        .unwrap();
        assert_eq!(pk1, spend_pub);
        assert_eq!(pk2, view_pub);
        assert_eq!(&scratch[..plen], &data[..]);
        assert!(
            scratch[plen..].iter().all(|&b| b == 0),
            "decrypt core must wipe the scratch tail (forms-internal zeroization duty)"
        );
        let (cpk1, cpk2, cplain) =
            decrypt_export_payload(&conv, KEY_IMAGE_EXPORT_MAGIC, &view_sk).unwrap();
        assert_eq!(cpk1, pk1);
        assert_eq!(cpk2, pk2);
        assert_eq!(&cplain[..], &data[..], "decrypt into != convenience");
    }
}
