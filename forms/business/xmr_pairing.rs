//! Cake direct pairing — output-export receive leg (T3).
//!
//! One business chain (isomorphic to keystone `generate_export_ur_data`):
//! 1. `xmr-output` UR payload (the `Monero output export\x04` encrypted container)
//!    → `decrypt_export_payload` (signature first, then decrypt)
//! 2. epee parse (`ExportedTransferDetails`) + pk1/pk2 ownership validation
//!    (pk1 must equal spend_pub, pk2 must equal view_pub derived from the
//!    session keys — a foreign request is rejected before any key image exists)
//! 3. per-output key image + accompanying signature → `Monero key image export\x03`
//!    encrypted container — the `xmr-keyimage` UR payload bytes, written to the
//!    caller's output buffer verbatim.
//!
//! Key source: the caller (FFI) borrows the keys from a [`KeySession`] read
//! port (`KeySession::monero`) — plaintext key bytes never cross the FFI
//! boundary (v2 §4.1). Intermediate buffers are wiped before return (the
//! request plaintext transient is wiped inside the chain core; the workspace
//! scratch is wiped here).

use rand_core::{CryptoRng, RngCore};

use crate::chain::xmr::key_image_export::{
    generate_key_image_export_into, KEY_IMAGE_EXPORT_MAGIC, OUTPUT_EXPORT_MAGIC,
};
use crate::chain::xmr::output_export::{ExportedTransferDetail, KEY_IMAGE_RECORD_LEN};
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::rng::identity::{AttemptId, SessionIdentity};
use crate::rng::request::RequestEntropy;
use crate::types::key_session::KeySession;

/// Worst-case wire size of one parsed detail record: the output/tx pubkeys and
/// flags byte, every varint at u64 worst case (10 B), and EXTRA_KEYS_MAX
/// additional keys. The scratch sizing derives from this so a max-size record
/// stream cannot overflow the decrypted-request transient.
const DETAIL_WIRE_MAX: usize = 10
    + 32 // version varint + output pubkey
    + 10 + 10 // internal / global output index varints
    + 32 // tx pubkey
    + 1 // flags
    + 10 // amount varint
    + 10 // additional-keys count varint
    + 32 * crate::types::caps::EXTRA_KEYS_MAX
    + 10 + 10; // major / minor varints
/// Request plaintext scratch cap (decrypted request transient + response wire
/// staging — whichever is larger). The encrypted request itself is budgeted
/// upstream at `MULTIPART_PAYLOAD_MAX_LEN`. Derived, not tuned: request =
/// 4-byte offset + pk1/pk2 + the header varints + worst-case records; response
/// = 24+8 header + offset + pk1/pk2 + 96 B records + 64 B signature.
const PAIRING_SCRATCH_LEN: usize = {
    let request = 104 + PAIRING_DETAILS_MAX * DETAIL_WIRE_MAX;
    let response = 164 + PAIRING_RECORDS_MAX * KEY_IMAGE_RECORD_LEN;
    if request > response {
        request
    } else {
        response
    }
};
/// Output-detail pool (deployment parameter; over-cap surfaces as an explicit
/// `Err(BufferTooSmall)`, never truncation). 32 = 4x the largest observed real
/// wallet (8 transfers, the tx2 fixture — built at the old cap); >32 transfers
/// is a documented -20 boundary (pool §37). Dynamic/streaming sizing remains
/// the LuckyFox-era candidate if real wallets outgrow this.
// REVISIT 2026-10-29: the 38-record live case failed HERE (the parse-side
// cap is separate from the store/response cap) — raised to 64 in lockstep.
// Same endgame note as PAIRING_RECORDS_MAX (pool #55 C/D decision).
// WP4 (2026-11-03): 64 -> 128, kept EQUAL to PAIRING_RECORDS_MAX — the details
// pool parses the wallet's request while the records cap bounds our answer;
// mismatched caps would refuse a 65..128-output export on the request side
// even though the response side accepts it (audit finding of the WP4 test
// sweep). Pool lives in PSRAM (caller-carved PairingWs).
pub(crate) const PAIRING_DETAILS_MAX: usize = 128;
/// Key-image record pool (one 96 B record per output) — mirrors the details
/// cap so every parsed output is answered. The C-side retention mirror is
/// `PAIRING_KI_MAX` in flux/forgebox/src/tasks/product_task.c.
/// KI pairing record cap. Origin (2026-10-21): 4x the largest observed
/// wallet (the 1021 test wallet = 8 transfers) under the zero-heap rule of
/// fixed static caps. REVISIT LOG (2026-10-29): a Cake `Outputs (all)` of
/// 38 records broke the 32 cap (pairing leg refused with BufferTooSmall,
/// surfaced to the user as a silent failure); raised to 64 for headroom.
/// 64 only buys — real wallets hold hundreds of outputs, and the real wall is
/// the positional full-array protocol shape itself (wallet2
/// `import_key_images` semantics). Endgames (persistent store + paged sync
/// vs keystone-shape empty-array + keyed map) are the LuckyFox-phase C/D
/// decision (pool #55). Rule regardless of cap: an over-cap refusal MUST be
/// visibly reported (split-code red line). Mirror: flux/forgebox product_task.c
/// PAIRING_KI_MAX.
// WP4 (2026-11-02): 64 -> 128. Real-ecosystem evidence: this cap was hit at
// 75 records by a real wallet's output history during the Feather A/B test,
// and cup/keystone-class devices carry no such cap at all. Memory note: the
// pairing workspace is caller-allocated in PSRAM (ExtMalloc on forgebox).
/// Ceiling on key-image records per pairing response. Platform profile knob
/// (`limits/<profile>.toml`): the response buffer is sized from it, and the forgebox
/// C side reads the same number from the generated header.
const PAIRING_RECORDS_MAX: usize = crate::limits::PAIRING_RECORDS_MAX;

/// Caller-provisioned workspace for the receive leg (Z3 caller-workspace
/// discipline — forms allocates nothing on this path). Carved from raw caller
/// bytes by [`carve_pairing_ws`].
pub struct PairingWs<'a> {
    /// Decrypted-request transient + response wire staging (wiped before return).
    scratch: &'a mut [u8],
    /// CryptoNight-V0 key-derivation scratchpad (algorithm-defined 2MB — the
    /// same `types::caps::SIGN_WS_CN_SCRATCH` constant as the sign ws slot).
    /// Secret-bearing (key-derivation intermediate): the CN core zeroes it on
    /// every exit path, restoring the carve's documented zero-fill state.
    cn_scratch: &'a mut [u8],
    /// Parsed output details (public material).
    details: &'a mut [ExportedTransferDetail],
    /// Computed (image, sig) records (public material).
    records: &'a mut [([u8; 32], [u8; 64])],
}

fn align_up(off: usize, align: usize) -> usize {
    (off + align - 1) & !(align - 1)
}

fn ws_next(off: &mut usize, align: usize, size: usize) -> usize {
    let start = align_up(*off, align);
    *off = start + size;
    start
}

/// Workspace layout — ONE computation shared by [`pairing_ws_len`] and
/// [`carve_pairing_ws`] (the probe and the carve must never disagree; each
/// slot's offset comes from this struct only).
struct PairingWsLayout {
    scratch: usize,
    cn_scratch: usize,
    details: usize,
    records: usize,
    total: usize,
}

impl PairingWsLayout {
    fn compute() -> Self {
        let mut off = 0usize;
        let scratch = ws_next(&mut off, 1, PAIRING_SCRATCH_LEN);
        // CN-V0 scratchpad: u128 alignment governs the slot (the CN core
        // validates it — same slot rule as `SignWsLayout`'s cn overlay).
        let cn_scratch = ws_next(
            &mut off,
            core::mem::align_of::<u128>(),
            crate::types::caps::SIGN_WS_CN_SCRATCH,
        );
        let a_d = core::mem::align_of::<ExportedTransferDetail>().max(8);
        let details = ws_next(
            &mut off,
            a_d,
            core::mem::size_of::<ExportedTransferDetail>() * PAIRING_DETAILS_MAX,
        );
        let a_r = core::mem::align_of::<([u8; 32], [u8; 64])>().max(8);
        let records = ws_next(
            &mut off,
            a_r,
            core::mem::size_of::<([u8; 32], [u8; 64])>() * PAIRING_RECORDS_MAX,
        );
        // Trailing pad to the widest alignment plus the worst-case base shift: the length
        // query must be a SUFFICIENT number, or a caller that allocates exactly `total`
        // could fail to carve an unaligned buffer. (Same rule as `SignWsLayout`.)
        let total = align_up(off, PAIRING_WS_BASE_ALIGN) + (PAIRING_WS_BASE_ALIGN - 1);
        PairingWsLayout {
            scratch,
            cn_scratch,
            details,
            records,
            total,
        }
    }
}

/// Alignment the workspace **base** must have. `PairingWsLayout` computes every offset as
/// if the buffer started here, so the carve aligns the base up to it and `total` carries
/// the worst-case slack.
///
/// External audit 2026-11-19 A2-03: the carve aligned only the *relative* offsets and
/// accepted any base. A safe Rust caller passing `&mut raw[1..]` therefore got
/// `&mut [ExportedTransferDetail]` — a type containing `u64` — at an odd address, which is
/// undefined behaviour; the C entry's `# Safety` cannot constrain Rust callers at all.
pub(crate) const PAIRING_WS_BASE_ALIGN: usize = 16;

/// Total caller-workspace bytes required by [`carve_pairing_ws`].
pub fn pairing_ws_len() -> usize {
    PairingWsLayout::compute().total
}

/// Carve a [`PairingWs`] out of a caller workspace buffer (the same pattern as
/// `business::sign::carve_sign_ws`). Returns `None` when `buf` is smaller than
/// [`pairing_ws_len`] — the carve never partially succeeds.
///
/// # Safety contract (internal unsafe, ffi-seam pattern)
/// The typed spans reinterpret caller bytes; every slot is explicitly
/// initialized after carving (`ExportedTransferDetail::default()`, records
/// zeroed) so no uninit value is ever observable.
pub fn carve_pairing_ws(buf: &mut [u8]) -> Option<PairingWs<'_>> {
    let l = PairingWsLayout::compute();
    if buf.len() < l.total {
        return None;
    }
    buf[..l.total].fill(0);
    // Align the base up before any offset is applied: `total` carries the worst-case
    // shift, so the last span still ends inside `buf` (see `PAIRING_WS_BASE_ALIGN`).
    let base: *mut u8 = {
        let raw = buf.as_mut_ptr() as usize;
        let aligned = align_up(raw, PAIRING_WS_BASE_ALIGN);
        debug_assert!(aligned + l.total - (PAIRING_WS_BASE_ALIGN - 1) <= raw + buf.len());
        aligned as *mut u8
    };
    // SAFETY: offsets are disjoint by construction (the same computation
    // `pairing_ws_len` reports); every element is initialized below before the
    // slices are handed out; all spans derive from one base pointer.
    unsafe fn at<'a, T>(base: *mut u8, off: usize, count: usize) -> &'a mut [T] {
        // SAFETY: caller (this carve) guarantees `off`/`count` come from the
        // pairing workspace layout and stay inside one base allocation.
        unsafe { core::slice::from_raw_parts_mut(base.add(off) as *mut T, count) }
    }
    let scratch: &mut [u8] = unsafe { at(base, l.scratch, PAIRING_SCRATCH_LEN) };
    let cn_scratch: &mut [u8] =
        unsafe { at(base, l.cn_scratch, crate::types::caps::SIGN_WS_CN_SCRATCH) };
    let details: &mut [ExportedTransferDetail] =
        unsafe { at(base, l.details, PAIRING_DETAILS_MAX) };
    for s in details.iter_mut() {
        unsafe { core::ptr::write(s, ExportedTransferDetail::default()) };
    }
    let records: &mut [([u8; 32], [u8; 64])] = unsafe { at(base, l.records, PAIRING_RECORDS_MAX) };
    for r in records.iter_mut() {
        unsafe { core::ptr::write(r, ([0u8; 32], [0u8; 64])) };
    }
    Some(PairingWs {
        scratch,
        cn_scratch,
        details,
        records,
    })
}

/// Receive-leg outcome.
#[derive(Clone, Copy, Debug)]
pub struct OutputExportOutcome {
    /// Bytes written to `out` — the `Monero key image export\x03` container,
    /// i.e. the `xmr-keyimage` UR payload (encode with `UrTypeTag::XmrKeyImage`).
    pub written: usize,
    /// Outputs parsed from the request (= key images produced).
    pub output_count: usize,
}

/// Crate-private raw pairing signer behind
/// [`process_output_export_with_entropy_keys`].
///
/// Records-retention face (tx2 wire fix): in addition to the response
/// container, hands back the (wallet transfer index, true key image) pairs
/// the device just derived — the sign leg fills the signed container's
/// wallet-transfer-indexed `key_images` array from these
/// ([`crate::business::sign::WalletKiRecord`]).
///
/// `ki_out` is caller storage: empty = no retention requested (skipped);
/// non-empty but smaller than the export's record count = `BufferTooSmall`.
/// Record `i` is the true key image of wallet transfer `offset + i` (the
/// phone imports the response positionally at the export offset).
#[allow(clippy::too_many_arguments)] // caller-storage records face (8 args, one call site each)
fn process_output_export_with_records<K: RngCore + CryptoRng, E: RngCore + CryptoRng>(
    view_sk: &[u8; 32],
    spend_sk: &[u8; 32],
    payload: &[u8],
    ws: &mut PairingWs<'_>,
    out: &mut [u8],
    key_image_rng: &mut K,
    encrypt_rng: &mut E,
    ki_out: &mut [crate::business::sign::WalletKiRecord],
    ki_written: &mut usize,
    trace: crate::types::phase_trace::PhaseTrace,
) -> Result<OutputExportOutcome> {
    use zeroize::Zeroize as _;
    // The fused chain core: decrypt (signature first) → parse → pk1/pk2
    // ownership check → key images → KEY_IMAGE_EXPORT encryption. The request
    // plaintext transient is wiped inside the core before the response is
    // built; the CN scratchpad is wiped by the CN core on every exit path.
    let (written, offset) = generate_key_image_export_into(
        view_sk,
        spend_sk,
        payload,
        ws.scratch,
        ws.details,
        ws.records,
        out,
        key_image_rng,
        encrypt_rng,
        ws.cn_scratch,
        trace,
    )?;
    // forms wipe duty: the scratch staged the response wire records (public
    // material) — wipe regardless before the workspace leaves this function.
    ws.scratch.zeroize();
    // Container shape pin: `magic ‖ nonce(8) ‖ ChaCha(u32le tag ‖ pk1 ‖ pk2 ‖
    // count×96B records) ‖ sig(64)` — count derived from the exact length so
    // the caller learns how many outputs were answered (asserted in tests).
    let overhead = KEY_IMAGE_EXPORT_MAGIC.len() + 8 + 4 + 64 + 64;
    if written < overhead || !(written - overhead).is_multiple_of(KEY_IMAGE_RECORD_LEN) {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let output_count = (written - overhead) / KEY_IMAGE_RECORD_LEN;
    // Records retention: response record `i` = wallet transfer `offset + i`.
    *ki_written = 0;
    if !ki_out.is_empty() {
        if ki_out.len() < output_count {
            return Err(ShlosiloError::with_context(
                ShlosiloErrorKind::BufferTooSmall,
                crate::error::ErrorContext::RequiredLength(output_count),
            ));
        }
        // fix37: bind every record to THIS wallet's fingerprint. The ownership
        // check inside the core already pinned the request's pk1/pk2 to this
        // session's spend/view pubs, so re-deriving them here yields exactly
        // the pubs the records were computed under.
        let wfp = {
            use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
            use curve25519_dalek::scalar::Scalar;
            let spend_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(*spend_sk))
                .compress()
                .to_bytes();
            let view_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(*view_sk))
                .compress()
                .to_bytes();
            crate::business::sign::wallet_fingerprint(&spend_pub, &view_pub)
        };
        for (i, (image, _sig)) in ws.records[..output_count].iter().enumerate() {
            let transfer_idx = u32::try_from(offset + i as u64)
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
            // I13: the mapping key rides the record. Response record i and
            // detail i are born in the same parse pass in the same order — a
            // missing detail refuses the retention (never a zero key).
            let detail = ws
                .details
                .get(i)
                .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
            ki_out[i] = crate::business::sign::WalletKiRecord {
                transfer_idx,
                wallet_fp: wfp,
                key_image: *image,
                out_pub: detail.pubkey,
                subaddress_major: detail.major,
                subaddress_minor: detail.minor,
            };
            *ki_written = i + 1;
        }
    }
    Ok(OutputExportOutcome {
        written,
        output_count,
    })
}

/// Failure of the request-entropy-bound pairing consumer.
#[derive(Debug)]
pub enum PairingEntropyError {
    /// The payload/session/nonce derivation or the entropy handle binding did
    /// not match the caller's expected attempt ID.
    AttemptMismatch {
        /// Attempt ID derived from the exact pairing context.
        expected: AttemptId,
        /// Attempt ID carried by the supplied request entropy.
        actual: AttemptId,
    },
    /// The underlying export/pairing operation failed.
    Business(ShlosiloError),
}

impl From<ShlosiloError> for PairingEntropyError {
    fn from(error: ShlosiloError) -> Self {
        Self::Business(error)
    }
}

impl From<crate::chain::xmr::signing_rng::RngSeedError> for PairingEntropyError {
    fn from(error: crate::chain::xmr::signing_rng::RngSeedError) -> Self {
        Self::Business(ShlosiloError::from(error))
    }
}

/// Session-bound pairing consumer for one request-bound entropy capability.
///
/// Forms owns the pairing attempt-id derivation and export RNG context. The
/// caller supplies only the exact payload/session/nonce and a [`RequestEntropy`]
/// handle value; its raw root never crosses the C ABI. The entropy is consumed
/// on entry, including mismatch and business-failure paths.
#[allow(clippy::too_many_arguments)] // frozen pairing context + caller storage
pub fn process_output_export_with_entropy(
    session: &KeySession,
    payload: &[u8],
    session_identity: SessionIdentity,
    attempt_nonce: u64,
    expected_attempt_id: AttemptId,
    entropy: RequestEntropy,
    ws: &mut PairingWs<'_>,
    out: &mut [u8],
    ki_out: &mut [crate::business::sign::WalletKiRecord],
    ki_written: &mut usize,
    trace: crate::types::phase_trace::PhaseTrace,
) -> core::result::Result<OutputExportOutcome, PairingEntropyError> {
    let keys = session.monero();
    process_output_export_with_entropy_keys(
        keys.view_sk.expose(),
        keys.spend_sk.expose(),
        payload,
        session_identity,
        attempt_nonce,
        expected_attempt_id,
        entropy,
        ws,
        out,
        ki_out,
        ki_written,
        trace,
    )
}

/// Keys-based pairing consumer for one request-bound entropy capability.
///
/// This is the shared implementation behind the frozen KeySession face and the
/// Rust shell. Forms owns the canonical attempt-id check and export RNG context;
/// the caller supplies derived key borrows and a [`RequestEntropy`] value, never
/// a raw root. The entropy is consumed on entry, including mismatch and
/// business-failure paths.
#[allow(clippy::too_many_arguments)] // frozen pairing context + caller storage
pub fn process_output_export_with_entropy_keys(
    view_sk: &[u8; 32],
    spend_sk: &[u8; 32],
    payload: &[u8],
    session_identity: SessionIdentity,
    attempt_nonce: u64,
    expected_attempt_id: AttemptId,
    entropy: RequestEntropy,
    ws: &mut PairingWs<'_>,
    out: &mut [u8],
    ki_out: &mut [crate::business::sign::WalletKiRecord],
    ki_written: &mut usize,
    trace: crate::types::phase_trace::PhaseTrace,
) -> core::result::Result<OutputExportOutcome, PairingEntropyError> {
    let derived = AttemptId::derive_pairing(payload, session_identity, attempt_nonce);
    let actual = entropy.attempt_id();
    if derived != expected_attempt_id || actual != expected_attempt_id {
        return Err(PairingEntropyError::AttemptMismatch {
            expected: expected_attempt_id,
            actual,
        });
    }
    let ctx = crate::chain::xmr::signing_rng::export_context_v2(&expected_attempt_id.0, |sink| {
        use crate::types::push::Sink as _;
        sink.put(payload)
    })?;
    let mut key_image_rng =
        crate::chain::xmr::signing_rng::export_key_image_rng(entropy.root(), &ctx)?;
    let mut encrypt_rng = crate::chain::xmr::signing_rng::export_encrypt_rng(entropy.root(), &ctx)?;
    process_output_export_with_records(
        view_sk,
        spend_sk,
        payload,
        ws,
        out,
        &mut key_image_rng,
        &mut encrypt_rng,
        ki_out,
        ki_written,
        trace,
    )
    .map_err(PairingEntropyError::Business)
}

/// Re-export for the receive-side callers that only need the request magic
/// (decode routing / pre-flight checks).
pub const REQUEST_MAGIC: &[u8] = OUTPUT_EXPORT_MAGIC;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::types::SecretBytes;

    /// A2-03 (external audit 2026-11-19): the workspace base is aligned up before any
    /// offset is applied. A caller handing in a deliberately misaligned sub-slice
    /// (`&mut raw[1..]`) must still get 8/16-aligned typed spans — before the fix the
    /// `u64`-bearing `ExportedTransferDetail` pool landed at an odd address (UB).
    #[test]
    fn carve_aligns_base_for_misaligned_buffer() {
        let total = pairing_ws_len();
        // Deterministically hand the carve a buffer whose address is 1 mod 16.
        let mut raw = alloc::vec![0u8; total + PAIRING_WS_BASE_ALIGN + 1];
        let start = {
            let a = raw.as_ptr() as usize;
            ((a + PAIRING_WS_BASE_ALIGN - 1) & !(PAIRING_WS_BASE_ALIGN - 1)) + 1 - a
        };
        let buf = &mut raw[start..start + total];
        assert_eq!(
            buf.as_ptr() as usize % PAIRING_WS_BASE_ALIGN,
            1,
            "the fixture must really be misaligned"
        );
        let ws = carve_pairing_ws(buf).expect("carve must succeed for a misaligned base");
        assert_eq!(
            ws.details.as_ptr() as usize % core::mem::align_of::<ExportedTransferDetail>(),
            0
        );
        assert_eq!(ws.records.as_ptr() as usize % 8, 0);
        assert_eq!(
            ws.cn_scratch.as_ptr() as usize % core::mem::align_of::<u128>(),
            0
        );
        // The length query stays sufficient: a buffer of exactly `total` bytes also carves.
        let mut exact = alloc::vec![0u8; total];
        assert!(carve_pairing_ws(&mut exact).is_some());
        // ... and one byte short still fails as a whole (never partially succeeds).
        assert!(carve_pairing_ws(&mut exact[..total - 1]).is_none());
    }
    use crate::chain::xmr::key_image_export::{
        decrypt_export_payload, encrypt_export_payload_into,
    };
    use crate::chain::xmr::output_export::deserialize_key_images_into;
    use alloc::vec;
    use alloc::vec::Vec;
    use rand_chacha::rand_core::SeedableRng;

    fn rng_from(seed: u64) -> rand_chacha::ChaCha20Rng {
        rand_chacha::ChaCha20Rng::seed_from_u64(seed)
    }

    fn make_keypair(seed: u8) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
        use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
        use curve25519_dalek::scalar::Scalar;
        let sk = Scalar::from_bytes_mod_order([seed; 32]);
        let sk_b = sk.to_bytes();
        let pk = (ED25519_BASEPOINT_TABLE * &sk).compress().to_bytes();
        (sk_b, pk, sk_b, pk) // (spend_sk, spend_pub, view_sk, view_pub)
    }

    /// One main-address output with the key-image-request bit set (the same
    /// plaintext shape the real wallet emits).
    fn request_plain(view_sk: &[u8; 32], spend_sk: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
        use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
        use curve25519_dalek::scalar::Scalar;
        let mut plain = Vec::new();
        plain.extend_from_slice(&[0x03]); // has_transfers
        plain.extend_from_slice(&[0x00]); // offset
        plain.extend_from_slice(&[0x01]); // total
        plain.extend_from_slice(&[0x01]); // record_count (ignored)
        plain.extend_from_slice(&[0x01]); // version
        let offset =
            crate::chain::xmr::subaddress::calc_output_key_offset(view_sk, &[0x22u8; 32], 0, 0, 0)
                .unwrap();
        let input_sk =
            Scalar::from_bytes_mod_order(*spend_sk) + Scalar::from_bytes_mod_order(offset);
        let out_pub = (ED25519_BASEPOINT_TABLE * &input_sk).compress().to_bytes();
        plain.extend_from_slice(&out_pub);
        plain.extend_from_slice(&[0x00]); // idx=0
        plain.extend_from_slice(&[0x64]); // gidx=100
        plain.extend_from_slice(&[0x22u8; 32]); // tx_pubkey
        plain.push(0b0001_0100); // rct + key_image_request
        plain.extend_from_slice(&[0x80, 0x89, 0x2f]); // amount
        plain.extend_from_slice(&[0x00]); // no additional keys
        plain.extend_from_slice(&[0x00, 0x00]); // major=0 minor=0
        (plain, out_pub)
    }

    fn make_request(view_sk: &[u8; 32], spend_sk: &[u8; 32], seed: u64) -> (Vec<u8>, [u8; 32]) {
        use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
        use curve25519_dalek::scalar::Scalar;
        let (plain, out_pub) = request_plain(view_sk, spend_sk);
        let spend_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(*spend_sk))
            .compress()
            .to_bytes();
        let view_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(*view_sk))
            .compress()
            .to_bytes();
        let mut rng = rng_from(seed);
        let mut buf = vec![0u8; 2048];
        let mut cn = vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
        let n = encrypt_export_payload_into(
            OUTPUT_EXPORT_MAGIC,
            view_sk,
            &spend_pub,
            &view_pub,
            0u32,
            &plain,
            &mut rng,
            &mut buf,
            &mut cn,
        )
        .unwrap();
        buf.truncate(n);
        (buf, out_pub)
    }

    fn ws_buf() -> Vec<u8> {
        vec![0u8; pairing_ws_len()]
    }

    struct RecordingRng {
        inner: rand_chacha::ChaCha20Rng,
        lengths: [usize; 8],
        calls: usize,
    }

    impl RecordingRng {
        fn new(seed: u8) -> Self {
            Self {
                inner: rand_chacha::ChaCha20Rng::from_seed([seed; 32]),
                lengths: [0; 8],
                calls: 0,
            }
        }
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
            self.inner.fill_bytes(dest);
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

    impl CryptoRng for RecordingRng {}

    #[test]
    fn production_pairing_stream_order_is_nonce_then_k() {
        let (spend_sk, _, view_sk, _) = make_keypair(5);
        let (req, _) = make_request(&view_sk, &spend_sk, 7);
        let mut ws_raw = ws_buf();
        let mut ws = carve_pairing_ws(&mut ws_raw).unwrap();
        let mut key_image_rng = RecordingRng::new(0x31);
        let mut encrypt_rng = RecordingRng::new(0x32);
        let mut out = vec![0u8; 2048];
        process_output_export_with_records(
            &view_sk,
            &spend_sk,
            &req,
            &mut ws,
            &mut out,
            &mut key_image_rng,
            &mut encrypt_rng,
            &mut [],
            &mut 0,
            None,
        )
        .unwrap();
        assert_eq!(key_image_rng.lengths[0], 32, "per-output signature k");
        assert_eq!(encrypt_rng.lengths[0], 8, "envelope nonce must be first");
        assert_eq!(
            encrypt_rng.lengths[1], 32,
            "envelope Schnorr k must be second"
        );
    }

    /// End-to-end: request container → process_output_export_with_records →
    /// decrypt the response → 1 record, key image matches the independent
    /// recomputation.
    #[test]
    fn process_output_export_end_to_end() {
        let (spend_sk, _, view_sk, _) = make_keypair(5);
        let (req, out_pub) = make_request(&view_sk, &spend_sk, 7);
        let mut ws_raw = ws_buf();
        let mut ws = carve_pairing_ws(&mut ws_raw).unwrap();
        let mut key_image_rng = rng_from(11);
        let mut encrypt_rng = rng_from(12);
        let mut out = vec![0u8; 2048];
        let outcome = process_output_export_with_records(
            &view_sk,
            &spend_sk,
            &req,
            &mut ws,
            &mut out,
            &mut key_image_rng,
            &mut encrypt_rng,
            &mut [],
            &mut 0,
            None,
        )
        .unwrap();
        assert_eq!(outcome.output_count, 1);
        assert_eq!(
            outcome.written,
            KEY_IMAGE_EXPORT_MAGIC.len() + 140 + KEY_IMAGE_RECORD_LEN
        );

        // Hot-side read-back
        let (_, _, resp_plain) =
            decrypt_export_payload(&out[..outcome.written], KEY_IMAGE_EXPORT_MAGIC, &view_sk)
                .unwrap();
        let mut recs = [([0u8; 32], [0u8; 64]); 8];
        let n = deserialize_key_images_into(&resp_plain, &mut recs).unwrap();
        assert_eq!(n, 1);
        // Independent key image recomputation
        use curve25519_dalek::scalar::Scalar;
        use monero_ed25519::Point;
        let offset =
            crate::chain::xmr::subaddress::calc_output_key_offset(&view_sk, &[0x22u8; 32], 0, 0, 0)
                .unwrap();
        let input_sk =
            Scalar::from_bytes_mod_order(spend_sk) + Scalar::from_bytes_mod_order(offset);
        let hp: curve25519_dalek::EdwardsPoint = Point::biased_hash(out_pub).into();
        let expect: [u8; 32] = (hp * input_sk).compress().to_bytes();
        assert_eq!(recs[0].0, expect);
    }

    /// Foreign request (pk1/pk2 not derived from these keys) is rejected
    /// before any key image is produced — and the decrypted request plaintext
    /// does not survive the rejection.
    #[test]
    fn foreign_request_rejected() {
        let (spend_sk, _, view_sk, _) = make_keypair(5);
        let (other_spend, _, other_view, _) = make_keypair(9);
        // Encrypt a request under the OTHER wallet's envelope
        let (req, _) = make_request(&other_view, &other_spend, 3);
        let mut ws_raw = ws_buf();
        let mut ws = carve_pairing_ws(&mut ws_raw).unwrap();
        let mut key_image_rng = rng_from(1);
        let mut encrypt_rng = rng_from(2);
        let mut out = vec![0u8; 2048];
        let r = process_output_export_with_records(
            &view_sk,
            &spend_sk,
            &req,
            &mut ws,
            &mut out,
            &mut key_image_rng,
            &mut encrypt_rng,
            &mut [],
            &mut 0,
            None,
        );
        assert!(r.is_err(), "foreign pk1/pk2 must be rejected");

        // Case 2: OUR envelope (signature + ChaCha verify) but foreign pk1/pk2
        // — the ownership rejection fires AFTER decryption, i.e. the request
        // plaintext is fully resident when the error path runs.
        let (_, f_spend_pub, _, f_view_pub) = make_keypair(9);
        let (plain, _) = request_plain(&view_sk, &spend_sk);
        let mut rng = rng_from(4);
        let mut buf = vec![0u8; 2048];
        let mut cn = vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH];
        let n = encrypt_export_payload_into(
            OUTPUT_EXPORT_MAGIC,
            &view_sk,
            &f_spend_pub,
            &f_view_pub,
            0u32,
            &plain,
            &mut rng,
            &mut buf,
            &mut cn,
        )
        .unwrap();
        buf.truncate(n);
        let mut ws_raw = ws_buf();
        let mut ws = carve_pairing_ws(&mut ws_raw).unwrap();
        let mut out = vec![0u8; 2048];
        let r = process_output_export_with_records(
            &view_sk,
            &spend_sk,
            &buf,
            &mut ws,
            &mut out,
            &mut rng,
            &mut rng_from(2),
            &mut [],
            &mut 0,
            None,
        );
        assert!(
            r.is_err(),
            "foreign pk1/pk2 must be rejected (post-decrypt)"
        );
        // Error-path wipe duty: the decrypted request plaintext must not
        // survive the rejection (the chain core's zeroize-on-drop guard).
        assert!(
            ws.scratch.iter().all(|&b| b == 0),
            "error path must wipe the pairing ws scratch"
        );
    }

    /// Both request-entropy consumer faces must produce the same bytes and
    /// retained records for the same payload/session/nonce/root tuple.
    #[test]
    fn entropy_consumer_faces_are_byte_identical() {
        let session = KeySession::from_entropy(&[0x11u8; 16], b"").unwrap();
        let keys = session.monero();
        let view_sk = *keys.view_sk.expose();
        let spend_sk = *keys.spend_sk.expose();
        let (req, _) = make_request(&view_sk, &spend_sk, 7);
        let session_identity = SessionIdentity([0xa1; 32]);
        let attempt_id = AttemptId::derive_pairing(&req, session_identity, 0);
        let root = [0x42; 32];

        let mut ws_a = ws_buf();
        let mut wa = carve_pairing_ws(&mut ws_a).unwrap();
        let mut ws_b = ws_buf();
        let mut wb = carve_pairing_ws(&mut ws_b).unwrap();
        let mut out_a = vec![0xa5; 2048];
        let mut out_b = vec![0x5a; 2048];
        let mut ki_a = [crate::business::sign::WalletKiRecord {
            transfer_idx: u32::MAX,
            wallet_fp: [0xa5; 8],
            key_image: [0xa5; 32],
            out_pub: [0xa5; 32],
            subaddress_major: 0xaaaa,
            subaddress_minor: 0x5555,
        }];
        let mut ki_b = [crate::business::sign::WalletKiRecord {
            transfer_idx: u32::MAX,
            wallet_fp: [0x5a; 8],
            key_image: [0x5a; 32],
            out_pub: [0x5a; 32],
            subaddress_major: 0xaaaa,
            subaddress_minor: 0x5555,
        }];
        let mut ki_written_a = 0;
        let mut ki_written_b = 0;
        let a = process_output_export_with_entropy(
            &session,
            &req,
            session_identity,
            0,
            attempt_id,
            RequestEntropy::from_platform(SecretBytes::new(root), attempt_id),
            &mut wa,
            &mut out_a,
            &mut ki_a,
            &mut ki_written_a,
            None,
        )
        .unwrap();
        let b = process_output_export_with_entropy_keys(
            &view_sk,
            &spend_sk,
            &req,
            session_identity,
            0,
            attempt_id,
            RequestEntropy::from_platform(SecretBytes::new(root), attempt_id),
            &mut wb,
            &mut out_b,
            &mut ki_b,
            &mut ki_written_b,
            None,
        )
        .unwrap();
        assert_eq!(a.written, b.written);
        assert_eq!(a.output_count, b.output_count);
        assert_eq!(ki_written_a, ki_written_b);
        assert_eq!(ki_written_a, 1);
        assert_eq!(
            &out_a[..a.written],
            &out_b[..b.written],
            "entropy consumer faces are byte-identical"
        );
        assert_eq!(ki_a[0].transfer_idx, ki_b[0].transfer_idx);
        assert_eq!(ki_a[0].wallet_fp, ki_b[0].wallet_fp);
        assert_eq!(ki_a[0].key_image, ki_b[0].key_image);
        assert_eq!(ki_a[0].out_pub, ki_b[0].out_pub);
        assert_eq!(ki_a[0].subaddress_major, ki_b[0].subaddress_major);
        assert_eq!(ki_a[0].subaddress_minor, ki_b[0].subaddress_minor);
    }

    /// Both sides of the canonical attempt-id guard fail closed on both faces,
    /// without publishing output or retention records.
    #[test]
    fn entropy_consumers_reject_attempt_mismatch_without_writing() {
        let session = KeySession::from_entropy(&[0x11u8; 16], b"").unwrap();
        let keys = session.monero();
        let view_sk = *keys.view_sk.expose();
        let spend_sk = *keys.spend_sk.expose();
        let (req, _) = make_request(&view_sk, &spend_sk, 7);
        let session_identity = SessionIdentity([0xa1; 32]);
        let canonical = AttemptId::derive_pairing(&req, session_identity, 0);

        for session_face in [true, false] {
            for expected_is_canonical in [true, false] {
                let (expected, bound) = if expected_is_canonical {
                    (canonical, AttemptId([0x99; 32]))
                } else {
                    (AttemptId([0x88; 32]), canonical)
                };
                let mut ws_raw = ws_buf();
                let mut ws = carve_pairing_ws(&mut ws_raw).unwrap();
                let mut out = vec![0xa5; 2048];
                let mut ki = [crate::business::sign::WalletKiRecord {
                    transfer_idx: u32::MAX,
                    wallet_fp: [0xa5; 8],
                    key_image: [0xa5; 32],
                    out_pub: [0xa5; 32],
                    subaddress_major: 0xaaaa,
                    subaddress_minor: 0x5555,
                }];
                let mut ki_written = 7;
                let result = if session_face {
                    process_output_export_with_entropy(
                        &session,
                        &req,
                        session_identity,
                        0,
                        expected,
                        RequestEntropy::from_platform(SecretBytes::new([0x42; 32]), bound),
                        &mut ws,
                        &mut out,
                        &mut ki,
                        &mut ki_written,
                        None,
                    )
                } else {
                    process_output_export_with_entropy_keys(
                        &view_sk,
                        &spend_sk,
                        &req,
                        session_identity,
                        0,
                        expected,
                        RequestEntropy::from_platform(SecretBytes::new([0x42; 32]), bound),
                        &mut ws,
                        &mut out,
                        &mut ki,
                        &mut ki_written,
                        None,
                    )
                };
                match result {
                    Err(PairingEntropyError::AttemptMismatch {
                        expected: actual_expected,
                        actual,
                    }) => {
                        assert_eq!(actual_expected, expected);
                        assert_eq!(actual, bound);
                    }
                    Err(other) => panic!("unexpected pairing error: {other:?}"),
                    Ok(_) => panic!("mismatched attempt id must be refused"),
                }
                assert!(out.iter().all(|&byte| byte == 0xa5));
                assert_eq!(ki[0].transfer_idx, u32::MAX);
                assert_eq!(ki[0].wallet_fp, [0xa5; 8]);
                assert_eq!(ki[0].key_image, [0xa5; 32]);
                assert_eq!(ki[0].out_pub, [0xa5; 32]);
                assert_eq!(ki[0].subaddress_major, 0xaaaa);
                assert_eq!(ki[0].subaddress_minor, 0x5555);
                assert_eq!(ki_written, 7);
            }
        }
    }

    /// Workspace discipline: under-capacity never partially carves.
    #[test]
    fn carve_rejects_short_buffer() {
        let mut small = vec![0u8; pairing_ws_len() - 1];
        assert!(carve_pairing_ws(&mut small).is_none());
    }

    /// Layout pin: the carve and the probe share one layout computation — the
    /// CN scratchpad slot is exactly `SIGN_WS_CN_SCRATCH` bytes at u128
    /// alignment (the CN core's validation contract).
    #[test]
    fn ws_layout_pin() {
        use crate::types::caps::SIGN_WS_CN_SCRATCH;
        let mut raw = ws_buf();
        let ws = carve_pairing_ws(&mut raw).unwrap();
        assert_eq!(ws.cn_scratch.len(), SIGN_WS_CN_SCRATCH);
        assert_eq!(
            ws.cn_scratch.as_ptr() as usize % core::mem::align_of::<u128>(),
            0,
            "CN core requires u128-aligned scratch"
        );
        assert_eq!(ws.scratch.len(), PAIRING_SCRATCH_LEN);
        assert!(pairing_ws_len() >= PAIRING_SCRATCH_LEN + SIGN_WS_CN_SCRATCH);
    }

    /// Reuse-order pin: a second call on the SAME workspace (fixed RNG seeds)
    /// must be byte-identical — stale-scratch accumulation in the pairing chain
    /// only strikes on the second-and-later use of one ws.
    #[test]
    fn ws_reuse_deterministic() {
        let (spend_sk, _, view_sk, _) = make_keypair(6);
        let (req, _) = make_request(&view_sk, &spend_sk, 8);
        let mut ws_raw = ws_buf();
        let mut ws = carve_pairing_ws(&mut ws_raw).unwrap();
        let mut out1 = vec![0u8; 2048];
        let mut out2 = vec![0u8; 2048];
        let a = process_output_export_with_records(
            &view_sk,
            &spend_sk,
            &req,
            &mut ws,
            &mut out1,
            &mut rng_from(21),
            &mut rng_from(22),
            &mut [],
            &mut 0,
            None,
        )
        .unwrap();
        let b = process_output_export_with_records(
            &view_sk,
            &spend_sk,
            &req,
            &mut ws,
            &mut out2,
            &mut rng_from(21),
            &mut rng_from(22),
            &mut [],
            &mut 0,
            None,
        )
        .unwrap();
        assert_eq!(a.written, b.written);
        assert_eq!(
            &out1[..a.written],
            &out2[..b.written],
            "same ws reused must be byte-identical (stale-scratch pin)"
        );
    }
}
