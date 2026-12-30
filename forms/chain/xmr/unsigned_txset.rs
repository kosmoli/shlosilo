//! XMR unsigned_txset parsing (P1-06, 2026-08-26)
//!
//! Format (measured in P6.3 + aligned with keystone apps/monero/src/transfer.rs):
//! ```text
//! magic "Monero unsigned tx set\x05" (23B)
//! nonce 8B
//! ciphertext (ChaCha20-Legacy, key = cryptonight_hash_v0(view_sk))
//! trailing 64B = Ed25519 signature (view_pub over keccak256(nonce||ciphertext))
//! ```
//!
//! Decrypted plaintext = epee binary_archive:
//! ```text
//! version varint (0x02)
//! txes_len varint
//!   per tx:
//!     sources_len varint
//!       per source:
//!         outputs_len varint
//!           per output: 0x02 varint + index varint + dest 32B + mask 32B
//!         real_output u64LE
//!         real_out_tx_key 32B
//!         real_out_additional_tx_keys_len varint + 32B each
//!         real_output_in_tx_index u64LE
//!         amount u64LE (FIELD)
//!         rct bool 1B
//!         mask 32B
//!         multisig_kLRki 128B (k, L, R, ki 32B each)
//!     change_dts: tx_destination_entry (original varint+bytes, amount VARINT,
//!                                        spend 32B, view 32B, is_sub 1B, is_int 1B)
//!     splitted_dsts_len varint + entries
//!     selected_transfers_len varint + varint each
//!     extra_len varint + bytes
//!     unlock_time u64LE
//!     use_rct u8
//!     RCTConfig: version varint + range_proof_type varint + bp_version varint
//!     dests_len varint + entries
//!     subaddr_account u32LE
//!     subaddr_indices_len varint + varint each
//! remainder = transfers segment (the display layer skips parsing it)
//! ```

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;

// Alloc surface: consumers behind alloc-fallback / cfg(test).
#[cfg(any(feature = "alloc-fallback", test))]
use alloc::vec::Vec;

// Consumers live behind alloc-fallback / cfg(test); unused on the no-alloc face.
#[allow(unused_imports)]
use chacha20::cipher::{KeyIvInit, StreamCipher};
// Consumers live behind alloc-fallback / cfg(test); unused on the no-alloc face.
#[allow(unused_imports)]
use chacha20::ChaCha20Legacy;

use crate::address::xmr::{decode_checked, DecodedXmrAddress, XmrAddressKind};
use crate::chain::xmr::output_export::{ExportedTransferDetail, ExportedTransferDetails};
use crate::chain::xmr::transaction::TxExtra;
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::network::Network;
use crate::types::caps::DEST_ORIGINAL_MAX;

fn err() -> ShlosiloError {
    ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
}

/// unsigned_txset magic (measured in P6.3)
pub const UNSIGNED_TX_PREFIX: &[u8] = b"Monero unsigned tx set\x05";
const MAGIC_LEN: usize = 23;
const SIG_LEN: usize = 64;
const NONCE_LEN: usize = 8;

/// Maximum outputs the signer can prove in one BP+ batch. Review uses the
/// same ceiling so a request cannot be displayed and approved only to be
/// refused by the signing backend.
pub const XMR_OUTPUTS_MAX: usize = monero_bulletproofs::MAX_COMMITMENTS;

// ============ Readers (epee binary_archive helpers) ============

/// Audit #12 P1-03: entry total budget. Aligned with the multipart payload cap (an encrypted blob can only be
/// smaller; decrypted plaintext can never exceed the total wire input). Malicious but signature-valid requests hit the entry
/// it rejects and never enters any allocation path.
const UNSIGNED_TXSET_MAX_PLAIN_LEN: usize = crate::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN;

/// Budgeted count read (audit #12 P1-03, X1 single-helper discipline — shared by the whole checkpoint family):
/// varint → usize fallible conversion (rejects 32-bit narrowing wraps) → physical feasibility check
/// (count × min_elem_bytes > remaining bytes = physically unparseable; reject before allocating).
/// min_elem_bytes is the element's minimum wire size (conservative lower bound); a value of 0 is defensive
/// treated as 1 (divide-by-zero guard; lesson from audit #7 P2-01).
pub(crate) fn read_count(data: &[u8], off: &mut usize, min_elem_bytes: usize) -> Result<usize> {
    let v = read_varint(data, off)?;
    let count = v;
    let remaining = data.len().saturating_sub(*off);
    let count = usize::try_from(count).map_err(|_| err())?;
    if count > remaining / min_elem_bytes.max(1) {
        return Err(err());
    }
    Ok(count)
}

pub(crate) fn read_varint(data: &[u8], off: &mut usize) -> Result<u64> {
    let mut value: u64 = 0;
    let mut shift = 0;
    loop {
        let b = *data.get(*off).ok_or_else(err)?;
        *off += 1;
        // A3a-06 (external audit 2026-11-19): the last group may only carry the bits
        // that still fit a u64. At shift 63 a byte with anything above bit 0 set used to
        // be shifted out silently — the wire said one number and we read another.
        // (Minimal-encoding strictness is NOT enforced here on purpose: monerod's own
        // reader does not enforce it, and refusing non-minimal varints risks rejecting a
        // container a real wallet produced. Tracked separately.)
        if shift + 7 > 64 && (b & 0x7f) as u64 > (u64::MAX >> shift) {
            return Err(err());
        }
        value |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 64 {
            return Err(err());
        }
    }
    Ok(value)
}

pub(crate) fn read_u8(data: &[u8], off: &mut usize) -> Result<u8> {
    let b = *data.get(*off).ok_or_else(err)?;
    *off += 1;
    Ok(b)
}

fn read_bool(data: &[u8], off: &mut usize) -> Result<bool> {
    Ok(read_u8(data, off)? != 0)
}

/// Canonical ULEB128 for the construction-data contract only.  The general
/// Monero wire readers above intentionally retain legacy tolerance.
fn read_canonical_varint(data: &[u8], off: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for index in 0..10 {
        let byte = read_u8(data, off)?;
        // At shift 63 only bit 0 fits.  This also rejects a continuation bit
        // on the tenth byte, so encodings longer than ten bytes fail closed.
        if index == 9 && byte > 1 {
            return Err(err());
        }
        value |= ((byte & 0x7f) as u64) << (7 * index);
        if byte & 0x80 == 0 {
            if index > 0 && byte == 0 {
                return Err(err());
            }
            return Ok(value);
        }
    }
    Err(err())
}

fn read_canonical_bool(data: &[u8], off: &mut usize) -> Result<bool> {
    match read_u8(data, off)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(err()),
    }
}

fn read_construction_varint(data: &[u8], off: &mut usize, strict: bool) -> Result<u64> {
    if strict {
        read_canonical_varint(data, off)
    } else {
        read_varint(data, off)
    }
}

fn read_construction_bool(data: &[u8], off: &mut usize, strict: bool) -> Result<bool> {
    if strict {
        read_canonical_bool(data, off)
    } else {
        read_bool(data, off)
    }
}

fn read_construction_count(
    data: &[u8],
    off: &mut usize,
    strict: bool,
    min_elem_bytes: usize,
) -> Result<usize> {
    let count = usize::try_from(read_construction_varint(data, off, strict)?).map_err(|_| err())?;
    let remaining = data.len().saturating_sub(*off);
    if count > remaining / min_elem_bytes.max(1) {
        return Err(err());
    }
    Ok(count)
}

fn read_u32(data: &[u8], off: &mut usize) -> Result<u32> {
    let s = data.get(*off..*off + 4).ok_or_else(err)?;
    *off += 4;
    Ok(u32::from_le_bytes(s.try_into().unwrap()))
}

pub(crate) fn read_u64(data: &[u8], off: &mut usize) -> Result<u64> {
    let s = data.get(*off..*off + 8).ok_or_else(err)?;
    *off += 8;
    Ok(u64::from_le_bytes(s.try_into().unwrap()))
}

fn read_bytes<'a>(data: &'a [u8], off: &mut usize, len: usize) -> Result<&'a [u8]> {
    // Audit #12 P1-03: offset+len via checked_add (both 32-bit truncation and 64-bit overflow
    // a real issue), values fetched with get (single out-of-bounds check); failure performs no allocation.
    // Z3.1: returns a borrow of the input span (was to_vec) — callers copy into
    // their own fixed-cap destinations.
    let end = off.checked_add(len).ok_or_else(err)?;
    let s = data.get(*off..end).ok_or_else(err)?;
    *off = end;
    Ok(s)
}

pub(crate) fn read_u8_32(data: &[u8], off: &mut usize) -> Result<[u8; 32]> {
    let v = read_bytes(data, off, 32)?;
    Ok(v.try_into().unwrap())
}

// ============ Data structures (aligned with keystone transfer.rs) ============

#[derive(Clone, Debug)]
pub struct OutputEntry {
    pub index: u64,
    pub dest: [u8; 32],
    pub mask: [u8; 32],
}

/// Audit #5 P1-02: de-Clone — k/l/r are sensitive scalars; serialization only uses `&TxSourceEntry`,
/// Clone is unnecessary (the earlier "wire DTO re-serialization need" rationale does not hold)
pub struct MultisigKLRki {
    /// A3a-15 (external audit 2026-11-19): k/l/r are multisig random masks (sensitive
    /// scalars). They were `pub [u8; 32]` with a `Drop` that erased the struct's own copies —
    /// which does nothing for `let stolen = entry.multisig_kLRki.k;`, a plain array with no
    /// owner. `SecretBytes` is the type-level answer: no Copy, zeroized where it lands.
    k: crate::types::SecretBytes<32>,
    l: crate::types::SecretBytes<32>,
    r: crate::types::SecretBytes<32>,
    /// The key image is public chain data — deliberately NOT an owner type (over-erasing
    /// public material is its own mistake).
    pub ki: [u8; 32],
}

impl MultisigKLRki {
    /// A3a-13 (external audit 2026-11-19): the wire reader fills plain arrays first, so it
    /// must hand them over with this constructor — `take` wipes the caller's buffers as the
    /// owner takes them, where `new` only erased its own parameter copies.
    pub fn take(k: &mut [u8; 32], l: &mut [u8; 32], r: &mut [u8; 32], ki: [u8; 32]) -> Self {
        Self {
            k: crate::types::SecretBytes::take(k),
            l: crate::types::SecretBytes::take(l),
            r: crate::types::SecretBytes::take(r),
            ki,
        }
    }

    pub fn new(k: [u8; 32], l: [u8; 32], r: [u8; 32], ki: [u8; 32]) -> Self {
        Self {
            k: crate::types::SecretBytes::new(k),
            l: crate::types::SecretBytes::new(l),
            r: crate::types::SecretBytes::new(r),
            ki,
        }
    }
    pub fn k(&self) -> &[u8; 32] {
        self.k.expose()
    }
    pub fn l(&self) -> &[u8; 32] {
        self.l.expose()
    }
    pub fn r(&self) -> &[u8; 32] {
        self.r.expose()
    }
}

/// P1-03 (2026-09-01 audit #4): the real output's true blinding factor — a sensitive scalar.
///
/// Type-split decision: the wire DTO (`TxSourceEntry`) is separated from signing secrets. mask uses
/// `SecretBytes<32>` (not Clone, ZeroizeOnDrop) — previously a bare `[u8; 32]`
/// no Drop, so it would spread through memory via `TxSourceEntry` Clone/copies and never be erased.
/// Plaintext access must go through `.expose()` (grep audit point).
pub type SourceMask = crate::types::SecretBytes<32>;

/// R1: k/r are multisig random masks (sensitive) — redacted in Debug
impl core::fmt::Debug for MultisigKLRki {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MultisigKLRki")
            .field("k", &"[REDACTED]")
            .field("l", &"[REDACTED]")
            .field("r", &"[REDACTED]")
            .field("ki", &"[REDACTED]")
            .finish()
    }
}

#[allow(non_snake_case)] // multisig_kLRki field name aligned with official Monero wire naming
pub struct TxSourceEntry {
    /// ring members (protocol-hard RING_MAX; Z2.3 C3c: heapless leaf)
    pub outputs: heapless::Vec<OutputEntry, { crate::types::caps::RING_MAX }>,
    pub real_output: u64,
    /// Z2.1 S5b (2026-09-24): R1-sensitive (redacted in Debug) — zeroized on drop (was bare).
    pub real_out_tx_key: zeroize::Zeroizing<[u8; 32]>,
    /// Z2.1 S5 (2026-09-24): R1-sensitive family — element-zeroized heapless leaf (Z2.3 C3c).
    pub real_out_additional_tx_keys:
        heapless::Vec<zeroize::Zeroizing<[u8; 32]>, { crate::types::caps::EXTRA_KEYS_MAX }>,
    pub real_output_in_tx_index: u64,
    pub amount: u64,
    pub rct: bool,
    /// P1-03: true blinding factor (SecretBytes; no Clone, no Debug, ZeroizeOnDrop)
    pub mask: SourceMask,
    #[allow(non_snake_case)] // field names aligned with the official Monero MultisigKLRki struct
    pub multisig_kLRki: MultisigKLRki,
}

/// R1: real_out_tx_key / mask / multisig_kLRki are all sensitive scalars — redacted in Debug
impl core::fmt::Debug for TxSourceEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TxSourceEntry")
            .field("outputs", &self.outputs.len())
            .field("real_output", &self.real_output)
            .field("real_out_tx_key", &"[REDACTED]")
            .field(
                "real_out_additional_tx_keys",
                &self.real_out_additional_tx_keys.len(),
            )
            .field("real_output_in_tx_index", &self.real_output_in_tx_index)
            .field("amount", &self.amount)
            .field("rct", &self.rct)
            .field("mask", &"[REDACTED]")
            .field("multisig_kLRki", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Default)]
pub struct TxDestinationEntry {
    /// Z3.1 leaf: fixed-cap address string (was container `Vec<u8>`).
    /// Real Monero addresses are ≤106B; over-cap is an explicit parse Err
    /// (soft cap per the caps table policy — never truncation).
    pub original: heapless::Vec<u8, DEST_ORIGINAL_MAX>,
    pub amount: u64,
    pub spend_public_key: [u8; 32],
    pub view_public_key: [u8; 32],
    pub is_subaddress: bool,
    pub is_integrated: bool,
}

#[derive(Clone, Debug)]
pub struct RctConfig {
    pub version: u64,
    pub range_proof_type: u64,
    pub bp_version: u64,
}

impl Default for RctConfig {
    fn default() -> Self {
        Self {
            version: 0,
            range_proof_type: 3,
            bp_version: 4,
        }
    }
}

/// P1-03: TxSourceEntry holds a non-Clone secret (mask) → this struct no longer derives Clone.
/// wire serialization goes by reference (write_construction_data); the sign path moves.
/// Z2.3 C3c (2026-09-24, option 2): all six lists are caller-storage SliceVecs.
#[derive(Debug)]
pub struct TxConstructionData<'a> {
    pub sources: crate::types::SliceVec<'a, Option<TxSourceEntry>>,
    pub change_dts: TxDestinationEntry,
    pub splitted_dsts: crate::types::SliceVec<'a, TxDestinationEntry>,
    pub selected_transfers: crate::types::SliceVec<'a, usize>,
    pub extra: crate::types::SliceVec<'a, u8>,
    pub unlock_time: u64,
    pub use_rct: u8,
    pub rct_config: RctConfig,
    pub dests: crate::types::SliceVec<'a, TxDestinationEntry>,
    pub subaddr_account: u32,
    pub subaddr_indices: crate::types::SliceVec<'a, u32>,
}

/// Monero address equality is the pair of public keys. The amount and the
/// wallet-supplied address text are not identity: two outputs may pay the same
/// address, and a self-payment may share the change address while carrying a
/// different amount.
#[inline]
pub fn same_address(a: &TxDestinationEntry, b: &TxDestinationEntry) -> bool {
    a.spend_public_key == b.spend_public_key && a.view_public_key == b.view_public_key
}

/// wallet2 excludes destinations matching the change address from recipient
/// classification even when their amount is zero (the privacy dummy). Positive
/// aliases with zero change remain ordinary outputs for review/ownership.
pub(crate) fn is_change_destination(
    tx: &TxConstructionData<'_>,
    dest: &TxDestinationEntry,
) -> bool {
    same_address(dest, &tx.change_dts) && (tx.change_dts.amount > 0 || dest.amount == 0)
}

/// The authoritative outputs are `splitted_dsts`: those are the entries the
/// signer turns into transaction outputs. `dests` is pre-splitting wallet
/// metadata and is deliberately not consulted here.
pub struct Recipients<'a> {
    dests: core::slice::Iter<'a, TxDestinationEntry>,
    change: &'a TxDestinationEntry,
    change_remaining: u64,
}

impl<'a> Iterator for Recipients<'a> {
    type Item = (&'a TxDestinationEntry, u64);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let dest = self.dests.next()?;
            let mut recipient_amount = dest.amount;
            if self.change_remaining > 0 && same_address(dest, self.change) {
                let taken = recipient_amount.min(self.change_remaining);
                recipient_amount -= taken;
                self.change_remaining -= taken;
            }
            if recipient_amount > 0 {
                return Some((dest, recipient_amount));
            }
        }
    }
}

/// Walk actual outputs after removing the claimed change. A residual paid to
/// the change address remains a recipient (a self-payment), matching wallet2's
/// `describe_transfer` accounting.
pub fn recipients<'a>(tx: &'a TxConstructionData<'_>) -> Recipients<'a> {
    Recipients {
        dests: tx.splitted_dsts.iter(),
        change: &tx.change_dts,
        change_remaining: tx.change_dts.amount,
    }
}

/// Recipient outputs grouped by full address, in first-output order, matching
/// wallet2's per-transaction `classify_addresses`/`describe_transfer` view.
/// The fixed capacity is the signer's output ceiling; no allocation is used.
pub fn recipient_groups<'a>(
    tx: &'a TxConstructionData<'_>,
) -> Result<heapless::Vec<(&'a TxDestinationEntry, u64), XMR_OUTPUTS_MAX>> {
    let mut groups: heapless::Vec<(&'a TxDestinationEntry, u64), XMR_OUTPUTS_MAX> =
        heapless::Vec::new();
    for (dest, amount) in recipients(tx) {
        let mut found = false;
        for group in groups.iter_mut() {
            if same_address(group.0, dest) {
                group.1 = group.1.checked_add(amount).ok_or_else(err)?;
                found = true;
                break;
            }
        }
        if !found {
            groups
                .push((dest, amount))
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
        }
    }
    Ok(groups)
}

/// Payment id parsed from an unsigned transaction's `extra`.
///
/// Monero v0.18.5.1's wallet2 creation path rejects standalone plaintext PIDs,
/// so the only supported representation is the encrypted 8-byte shape.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxPaymentId {
    /// Encrypted 8-byte payment id (tag 0x02, length 9 = 0x01 || enc).
    Encrypted8([u8; 8]),
}

impl TxPaymentId {
    /// The payment-id payload bytes, without the extra-nonce discriminator.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::Encrypted8(bytes) => bytes,
        }
    }

    /// Whether the payload is the encrypted 8-byte shape.
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted8(_))
    }
}

/// Parse the payment id from an unsigned transaction's extra field. Monero
/// selects the first supported `tx_extra_nonce` field; obsolete plaintext
/// shapes are rejected by `TxExtra::deserialize` before this helper returns.
pub fn payment_id_from_extra(extra: &[u8]) -> Result<Option<TxPaymentId>> {
    let mut pos = 0usize;
    let parsed = TxExtra::deserialize(extra, &mut pos)?;
    if pos != extra.len() {
        return Err(err());
    }
    Ok(parsed.encrypted_payment_id.map(TxPaymentId::Encrypted8))
}

/// The payment id the operator actually requested, normalized exactly as
/// wallet2's unsigned export requires. `cryptonote_tx_utils.cpp:309-334`
/// adds `Encrypted8(null_hash8)` only when `destinations.size() <= 2`, and
/// `wallet2.cpp:931-946,7678-7681` preserves that decrypted dummy. It is
/// therefore no-PID metadata for one/two-output transactions, not a real PID.
/// Larger transactions keep the zero encrypted value as a real requested PID.
pub(crate) fn requested_payment_id(tx: &TxConstructionData<'_>) -> Result<Option<TxPaymentId>> {
    match payment_id_from_extra(&tx.extra)? {
        Some(TxPaymentId::Encrypted8(bytes)) if bytes == [0; 8] && tx.splitted_dsts.len() <= 2 => {
            Ok(None)
        }
        payment_id => Ok(payment_id),
    }
}

/// The 8-byte payload accepted by the integrated-address path. Encrypted
/// 8-byte requests keep their existing behavior.
pub(crate) fn integrated_payment_id8(payment_id: &TxPaymentId) -> Option<[u8; 8]> {
    match payment_id {
        TxPaymentId::Encrypted8(bytes) => Some(*bytes),
    }
}

/// Checked economic totals for one construction-data transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxAmounts {
    /// Sum of all source amounts.
    pub input_total: u64,
    /// Sum of every actual output in `splitted_dsts`.
    pub output_total: u64,
    /// Claimed change amount.
    pub change: u64,
    /// Output total after subtracting change.
    pub send_total: u64,
    /// Input total minus output total.
    pub fee: u64,
}

/// Validate the economic facts shared by review and signing. Every sum is
/// checked; change must be paid by outputs to the same full address; and the
/// resulting fee must be non-negative. A failure means the container cannot be
/// both reviewed and signed as the same transaction.
pub fn validate_and_sum_tx(tx: &TxConstructionData<'_>) -> Result<TxAmounts> {
    if tx.splitted_dsts.len() > XMR_OUTPUTS_MAX {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    let mut input_total = 0u64;
    for source in tx.sources.iter().flatten() {
        input_total = input_total.checked_add(source.amount).ok_or_else(err)?;
    }

    let mut output_total = 0u64;
    for dest in tx.splitted_dsts.iter() {
        output_total = output_total.checked_add(dest.amount).ok_or_else(err)?;
    }

    let mut walk = recipients(tx);
    let mut send_total = 0u64;
    for (_, amount) in walk.by_ref() {
        send_total = send_total.checked_add(amount).ok_or_else(err)?;
    }
    if walk.change_remaining != 0 {
        return Err(err());
    }

    let fee = input_total.checked_sub(output_total).ok_or_else(err)?;
    Ok(TxAmounts {
        input_total,
        output_total,
        change: tx.change_dts.amount,
        send_total,
        fee,
    })
}

fn validate_curve_point(bytes: [u8; 32]) -> Result<()> {
    if crate::monero_ed25519::CompressedPoint::from(bytes)
        .decompress()
        .is_none()
    {
        return Err(err());
    }
    Ok(())
}

fn destination_kind(dest: &TxDestinationEntry) -> Result<XmrAddressKind> {
    match (dest.is_subaddress, dest.is_integrated) {
        (false, false) => Ok(XmrAddressKind::Standard),
        (false, true) => Ok(XmrAddressKind::Integrated),
        (true, false) => Ok(XmrAddressKind::Subaddress),
        (true, true) => Err(err()),
    }
}

/// Decode wallet-controlled address text and bind it to the selected network.
/// Semantic-only callers may omit `network`; review and sign faces supply it so
/// a wrong-network destination is rejected before any output is signed.
fn decode_destination_network(
    dest: &TxDestinationEntry,
    network: Option<Network>,
) -> Result<DecodedXmrAddress> {
    if dest.original.is_empty() {
        return Err(err());
    }
    let decoded = decode_checked(&dest.original).map_err(|_| err())?;
    if network.is_some_and(|network| decoded.network != network) {
        return Err(err());
    }
    Ok(decoded)
}

/// Validate wallet-controlled address text against the output the signer will
/// create. Semantic-only callers may omit `network`; review and sign faces
/// supply the selected network so a wrong-network destination is rejected.
fn validate_destination_text(
    dest: &TxDestinationEntry,
    network: Option<Network>,
) -> Result<DecodedXmrAddress> {
    let decoded = decode_destination_network(dest, network)?;
    if decoded.spend_public_key != dest.spend_public_key
        || decoded.view_public_key != dest.view_public_key
    {
        return Err(err());
    }
    let expected_kind = destination_kind(dest)?;
    if decoded.kind != expected_kind {
        return Err(err());
    }
    match decoded.kind {
        XmrAddressKind::Integrated if decoded.payment_id.is_none() => return Err(err()),
        XmrAddressKind::Standard | XmrAddressKind::Subaddress if decoded.payment_id.is_some() => {
            return Err(err());
        }
        _ => {}
    }
    Ok(decoded)
}

/// Reject RCT construction forms this Bulletproof+ signer cannot produce.
///
/// `use_rct` is wallet2's serialized `construction_flags`: bit 0 enables
/// RingCT and bit 1 enables view tags. The wire model has no separate grouping
/// field, so only the carried flags and RCT config are checked here.
fn validate_rct_config(tx: &TxConstructionData<'_>) -> Result<()> {
    if tx.use_rct & 1 == 0
        || tx.rct_config.version != 0
        || !(1..=3).contains(&tx.rct_config.range_proof_type)
        || tx.rct_config.bp_version != 4
    {
        return Err(err());
    }
    Ok(())
}

/// Reject source indices that would narrow or select outside their wire tables.
/// A single additional tx key is an intentional compression shortcut: its
/// `real_output_in_tx_index` is not used to select an element.
fn validate_source_indices(tx: &TxConstructionData<'_>) -> Result<()> {
    for source in tx.sources.iter().flatten() {
        let real_output = usize::try_from(source.real_output).map_err(|_| err())?;
        if real_output >= source.outputs.len() {
            return Err(err());
        }
        u8::try_from(source.real_output).map_err(|_| err())?;

        if source.real_out_additional_tx_keys.len() > 1 {
            let additional_index =
                usize::try_from(source.real_output_in_tx_index).map_err(|_| err())?;
            if additional_index >= source.real_out_additional_tx_keys.len() {
                return Err(err());
            }
        }
    }
    Ok(())
}

fn validate_tx_semantics_inner(
    tx: &TxConstructionData<'_>,
    network: Option<Network>,
) -> Result<()> {
    // Monero deprecates non-zero unlock_time for new transactions. Keep the wire
    // field for historical/coinbase format completeness, but refuse it before
    // any transaction secret is derived.
    if tx.unlock_time != 0 {
        return Err(err());
    }
    if tx.sources.iter().flatten().next().is_none() || tx.splitted_dsts.is_empty() {
        return Err(err());
    }
    validate_rct_config(tx)?;
    validate_source_indices(tx)?;
    validate_and_sum_tx(tx)?;
    if tx.change_dts.amount > 0 {
        if tx.change_dts.is_integrated {
            return Err(err());
        }
        validate_curve_point(tx.change_dts.spend_public_key)?;
        validate_curve_point(tx.change_dts.view_public_key)?;
        if !tx.change_dts.original.is_empty() {
            validate_destination_text(&tx.change_dts, network)?;
        }
    }

    // Every wallet-supplied destination string is network-bound, including
    // zero-amount privacy dummies and outputs fully claimed as change. The
    // recipient walk below intentionally yields only positive residuals, so it
    // cannot be the sole place that checks the network. Keep this pass
    // network-only: funded recipients still receive the full text/key/kind
    // validation below, and non-recipient ownership failures retain their
    // established error kinds.
    for dest in tx.splitted_dsts.iter() {
        if !dest.original.is_empty() {
            decode_destination_network(dest, network)?;
        }
    }

    let payment_id = requested_payment_id(tx)?;
    if payment_id
        .as_ref()
        .is_some_and(|payment_id| payment_id.is_encrypted())
        && tx
            .splitted_dsts
            .iter()
            .any(|dest| dest.amount == 0 && dest.is_subaddress)
    {
        return Err(err());
    }
    let mut integrated: Option<(&TxDestinationEntry, [u8; 8])> = None;
    for (dest, _residual) in recipients(tx) {
        let kind = destination_kind(dest)?;
        let decoded = if dest.original.is_empty() {
            // wallet2's `tx_destination_entry::address` derives the canonical
            // address from the output keys when `original` is empty. The signer
            // has always accepted that shape; the review face derives the same
            // text instead of rejecting a real wallet request.
            validate_curve_point(dest.spend_public_key)?;
            validate_curve_point(dest.view_public_key)?;
            None
        } else {
            Some(validate_destination_text(dest, network)?)
        };
        if kind == XmrAddressKind::Integrated {
            let pid = match decoded {
                Some(decoded) => decoded.payment_id.ok_or_else(err)?,
                None => payment_id
                    .as_ref()
                    .and_then(integrated_payment_id8)
                    .ok_or_else(err)?,
            };
            if let Some((previous, previous_pid)) = integrated {
                if !same_address(previous, dest) || previous_pid != pid {
                    return Err(err());
                }
            } else {
                integrated = Some((dest, pid));
            }
        }
    }

    if let Some((_, integrated_pid)) = integrated {
        let payment_id = payment_id.ok_or_else(err)?;
        if integrated_payment_id8(&payment_id) != Some(integrated_pid) {
            return Err(err());
        }
    }
    if let Some(payment_id) = payment_id {
        if payment_id.is_encrypted() {
            let groups = recipient_groups(tx)?;
            if groups.len() != 1 {
                return Err(err());
            }
            let mut subaddress_recipient: Option<&TxDestinationEntry> = None;
            for (dest, _) in recipients(tx) {
                if dest.is_subaddress {
                    if let Some(previous) = subaddress_recipient {
                        if !same_address(previous, dest) {
                            return Err(err());
                        }
                    } else {
                        subaddress_recipient = Some(dest);
                    }
                }
            }
            if let Some(subaddress_recipient) = subaddress_recipient {
                // Only the zero-amount entry at the change address is wallet2's
                // privacy dummy. Other zero-amount destinations are real outputs
                // and must still satisfy the same-subaddress/PID rule.
                let mut change_remaining = tx.change_dts.amount;
                for dest in tx.splitted_dsts.iter() {
                    if is_change_destination(tx, dest) {
                        let taken = dest.amount.min(change_remaining);
                        change_remaining -= taken;
                        if dest.amount > taken {
                            return Err(err());
                        }
                    } else if !dest.is_subaddress || !same_address(dest, subaddress_recipient) {
                        return Err(err());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Validate every semantic fact the signer relies on, without a network
/// selector: RCT construction flags/config, economics, output ceiling, curve
/// points, address text/type binding when text is present, integrated-address
/// payment-id binding, and wallet2's single-recipient rule for encrypted
/// payment ids. When a
/// positive-residual recipient is a subaddress, every non-change output must
/// be that same subaddress; change outputs may coexist. Same-address outputs
/// consume the claimed non-zero change in wire order, and any positive residual
/// at the change address is refused. A zero change entry is no change: positive
/// aliases remain ordinary outputs and must still satisfy the same-subaddress
/// rule. A zero-amount destination at the change address is wallet2's standard
/// privacy dummy: it stays a real output but is excluded from PID recipient
/// shaping. Zero-amount subaddress outputs are refused before recipient grouping
/// because the planner classifies them while the review recipient walk drops
/// them. This preserves the receiver-decryptable single-subaddress shape while
/// refusing other zero outputs, other subaddresses, mixed-kind duplicate keys
/// and hidden self-payment residuals. Programmatic callers may omit recipient
/// display text; the review face derives it from the output keys.
pub fn validate_tx_semantics(tx: &TxConstructionData<'_>) -> Result<()> {
    validate_tx_semantics_inner(tx, None)
}

/// [`validate_tx_semantics`] plus the review face's selected-network check.
pub fn validate_unsigned_tx(tx: &TxConstructionData<'_>, network: Network) -> Result<()> {
    validate_tx_semantics_inner(tx, Some(network))
}

/// P1-03: contains TxConstructionData (not Clone) → this struct no longer derives Clone
/// Z2.3 C3c: `txes` slots are `Option` (TxConstructionData holds SliceVecs, no Default).
#[derive(Debug)]
pub struct UnsignedTx<'a> {
    pub txes: crate::types::SliceVec<'a, Option<TxConstructionData<'a>>>,
    /// Present only when the caller supplies transfer-detail storage to the
    /// strict parser. The lightweight review parser leaves this as `None`.
    pub transfers: Option<ExportedTransferDetails<'a>>,
}

fn validate_txset_inner(unsigned: &UnsignedTx<'_>, network: Option<Network>) -> Result<()> {
    if unsigned.txes.is_empty() {
        return Err(err());
    }
    let mut change: Option<&TxDestinationEntry> = None;
    let mut payment_id: Option<TxPaymentId> = None;
    let mut payment_id_seen = false;
    for tx in unsigned.txes.iter().flatten() {
        validate_tx_semantics_inner(tx, network)?;
        let current_payment_id = requested_payment_id(tx)?;
        if payment_id_seen && payment_id != current_payment_id {
            return Err(err());
        }
        payment_id = current_payment_id;
        payment_id_seen = true;
        if tx.change_dts.amount > 0 {
            if let Some(previous) = change {
                if !same_address(previous, &tx.change_dts)
                    || previous.is_subaddress != tx.change_dts.is_subaddress
                    || previous.is_integrated != tx.change_dts.is_integrated
                {
                    return Err(err());
                }
            } else {
                change = Some(&tx.change_dts);
            }
        }
    }
    Ok(())
}

/// Validate all transactions, wallet2's invariant that one unsigned set uses
/// the same non-zero change address for every transaction, and the invariant
/// that every transaction carries the same payment id (including absence).
/// Zero-default no-change transactions do not participate in the change comparison.
pub fn validate_txset_semantics(unsigned: &UnsignedTx<'_>) -> Result<()> {
    validate_txset_inner(unsigned, None)
}

/// [`validate_txset_semantics`] plus the review face's selected-network check.
pub fn validate_unsigned_txset(unsigned: &UnsignedTx<'_>, network: Network) -> Result<()> {
    validate_txset_inner(unsigned, Some(network))
}

/// Z2.3 C3c: caller storage bundle for the unsigned-txset model (consumed by value).
/// One flat pool per list; per-tx chunks are carved with `split_at_mut` during parsing.
pub struct UnsignedTxPools<'a> {
    pub txes: &'a mut [Option<TxConstructionData<'a>>],
    pub sources: &'a mut [Option<TxSourceEntry>],
    pub splitted_dsts: &'a mut [TxDestinationEntry],
    pub selected_transfers: &'a mut [usize],
    pub extra: &'a mut [u8],
    pub dests: &'a mut [TxDestinationEntry],
    pub subaddr_indices: &'a mut [u32],
}

// ============ Decryption ============

/// Monero-style Schnorr verification (aligned with keystone utils/sign.rs::check_signature)
///
/// Signature format (c 32B, r 32B); verification:
/// ```text
/// R = s·B - c·P            (s = r, P = the public key point)
/// c' = Hs(hash || P || R)
/// valid ⇔ c' == c
/// ```
///
/// **NOTE**: this is not standard Ed25519! It is Monero's custom crypto_ops::check_signature.
pub(crate) fn check_monero_signature(
    hash: &[u8; 32],
    pubkey: &[u8; 32],
    sig: &[u8],
) -> Result<bool> {
    if sig.len() != 64 {
        return Err(err());
    }
    let c_bytes: [u8; 32] = sig[..32].try_into().unwrap();
    let r_bytes: [u8; 32] = sig[32..].try_into().unwrap();

    use curve25519_dalek::scalar::Scalar;
    use curve25519_dalek::traits::IsIdentity as _;
    use subtle::ConstantTimeEq as _;
    let c_opt = Scalar::from_canonical_bytes(c_bytes);
    let r_opt = Scalar::from_canonical_bytes(r_bytes);
    if bool::from(c_opt.is_none()) || bool::from(r_opt.is_none()) {
        return Ok(false);
    }
    let c_scalar = c_opt.unwrap();
    let r_scalar = r_opt.unwrap();
    if r_scalar == Scalar::ZERO {
        return Ok(false);
    }

    let p_point: curve25519_dalek::EdwardsPoint = monero_ed25519::CompressedPoint::from(*pubkey)
        .decompress()
        .ok_or_else(err)?
        .into();

    // R = c·P + r·B — matches monero crypto.cpp::check_signature's
    // ge_double_scalarmult_base_vartime(tmp2, c, P, r); on the generation side r = k − c·sec,
    // hence a valid signature satisfies c·P + r·B == k·B.
    let r_point = curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &r_scalar;
    let c_times_p = p_point * c_scalar;
    let result_point = r_point + c_times_p;
    if result_point.is_identity() {
        return Ok(false);
    }

    // c' = Hs(hash || P || R)
    let mut data = [0u8; 96];
    let mut n = 0usize;
    data[n..n + 32].copy_from_slice(hash);
    n += 32;
    data[n..n + 32].copy_from_slice(pubkey);
    n += 32;
    data[n..n + 32].copy_from_slice(&result_point.compress().to_bytes());
    n += 32;
    let c2 = crate::chain::xmr::subaddress::hash_to_scalar(&data[..n])?;
    let c2_opt = Scalar::from_canonical_bytes(c2);
    if bool::from(c2_opt.is_none()) {
        return Ok(false);
    }
    let c2_scalar = c2_opt.unwrap();

    Ok(bool::from((c2_scalar - c_scalar).ct_eq(&Scalar::ZERO)))
}

/// pub wrapper: Monero Schnorr verification (reused for the signed_txset encrypted round-trip cross-check)
pub fn verify_monero_signature_pubkey(
    hash: &[u8; 32],
    pubkey: &[u8; 32],
    sig: &[u8],
) -> Result<bool> {
    check_monero_signature(hash, pubkey, sig)
}

/// ChaCha20 key = CryptoNight-V0(view_sk). 2MB scratchpad — the dominant cost of XMR signing on device;
/// Computing CN once per call for the same view_sk in decrypt-unsigned + encrypt-signed doubles the cost; callers should reuse it.
/// Audit #12 P1-02: returns a Zeroizing owner, never landing in a plain [u8;32] binding; internal to the crate
/// helper (the old pub let callers "wrap Zeroizing on the outside" — wrapping an owner after construction does not erase the source binding).
pub(crate) fn chacha_key_from_view_sk(
    view_sk: &[u8; 32],
    scratch: &mut [u8],
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let h = cuprate_cryptonight::cryptonight_hash_v0_into(view_sk, scratch)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
    Ok(zeroize::Zeroizing::new(h))
}

/// Decrypt an unsigned_txset (aligned with keystone decrypt_data_with_pvk)
///
/// Flow: magic check → nonce=8B → Ed25519 verification (view_pub over
/// keccak256(nonce||ciphertext), trailing 64B) → ChaCha20-Legacy keystream.
/// Verification failure = data tampered or view key mismatch → reject.
#[cfg(any(feature = "alloc-fallback", test))]
pub fn decrypt_unsigned_txset(
    data: &[u8],
    view_sk: &[u8; 32],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let key = chacha_key_from_view_sk(
        view_sk,
        &mut alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH],
    )?;
    decrypt_unsigned_txset_with_chacha_key(data, view_sk, &key)
}

/// same as `decrypt_unsigned_txset`; the ChaCha key is injected by the caller (avoids recomputing CN).
/// Audit #12 P1-02: plaintext is owner-wrapped — returns Zeroizing<Vec<u8>>; error/early-return
/// paths covered by Drop; no longer returns a plain Vec.
#[cfg(any(feature = "alloc-fallback", test))]
pub(crate) fn decrypt_unsigned_txset_with_chacha_key(
    data: &[u8],
    view_sk: &[u8; 32],
    chacha_key: &zeroize::Zeroizing<[u8; 32]>,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    if data.len() < MAGIC_LEN + NONCE_LEN + SIG_LEN {
        return Err(err());
    }
    if &data[..MAGIC_LEN] != UNSIGNED_TX_PREFIX {
        return Err(err());
    }

    // raw_data = nonce || ciphertext (the range covered by the signature)
    let raw_data = &data[MAGIC_LEN..data.len() - SIG_LEN];
    let nonce = &raw_data[..NONCE_LEN];
    let sig_bytes = &data[data.len() - SIG_LEN..];

    // 1. Monero-style Schnorr verification (aligned with keystone check_signature)
    //    signature format = (c 32B, r 32B); verification:
    //      R = sB - cP
    //      Hs(hash || P || R) == c
    //    **not standard Ed25519** (Monero's custom crypto_ops::check_signature)
    // monero secret_key_to_public_key = s·G, **no Ed25519 clamp**
    // (cannot use curve_primitive::scalar_from_bytes — SigningKey clamps!)
    use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
    let v_scalar = zeroize::Zeroizing::new(
        crate::chain::xmr::reduce_scalar::reduce_scalar_to_dalek(view_sk),
    );
    let view_pub = (ED25519_BASEPOINT_TABLE * &v_scalar).compress().to_bytes();
    let msg_hash = crate::encoding::keccak256::hash(raw_data)?;
    if !check_monero_signature(&msg_hash, &view_pub, sig_bytes)? {
        return Err(crate::error::ShlosiloError::new(
            crate::error::ShlosiloErrorKind::SeedMismatch,
        ));
    }

    // 2. ChaCha20-Legacy decryption
    let mut cipher = ChaCha20Legacy::new_from_slices(&**chacha_key, nonce).map_err(|_| err())?;
    let mut plain = zeroize::Zeroizing::new(raw_data[NONCE_LEN..].to_vec());
    cipher.apply_keystream(&mut plain);
    Ok(plain)
}

// ============ epee deserialize ============

#[cfg(any(feature = "alloc-fallback", test))]
pub(crate) fn read_destination_entry(data: &[u8], off: &mut usize) -> Result<TxDestinationEntry> {
    read_construction_destination_entry(data, off, false)
}

fn read_construction_destination_entry(
    data: &[u8],
    off: &mut usize,
    strict: bool,
) -> Result<TxDestinationEntry> {
    let original_len =
        usize::try_from(read_construction_varint(data, off, strict)?).map_err(|_| err())?;
    // Z3.1: leaf cap — over-cap address strings are invalid format (real Monero
    // addresses ≤ DEST_ORIGINAL_MAX), explicit Err before the read.
    if original_len > DEST_ORIGINAL_MAX {
        return Err(err());
    }
    let original_src = read_bytes(data, off, original_len)?;
    let mut original = heapless::Vec::new();
    original
        .extend_from_slice(original_src)
        .map_err(|_| err())?;
    let amount = read_construction_varint(data, off, strict)?;
    let spend_public_key = read_u8_32(data, off)?;
    let view_public_key = read_u8_32(data, off)?;
    let is_subaddress = read_construction_bool(data, off, strict)?;
    let is_integrated = read_construction_bool(data, off, strict)?;
    Ok(TxDestinationEntry {
        original,
        amount,
        spend_public_key,
        view_public_key,
        is_subaddress,
        is_integrated,
    })
}

fn read_construction_output_entry(
    data: &[u8],
    off: &mut usize,
    strict: bool,
) -> Result<OutputEntry> {
    // std::pair is a class in binary_archive, prefixed with a field-count 0x02.
    // Legacy readers historically ignored this tag; the canonical construction
    // contract requires the exact value.
    let pair_tag = read_construction_varint(data, off, strict)?;
    if strict && pair_tag != 2 {
        return Err(err());
    }
    let index = read_construction_varint(data, off, strict)?;
    let dest = read_u8_32(data, off)?;
    let mask = read_u8_32(data, off)?;
    Ok(OutputEntry { index, dest, mask })
}

fn read_construction_source_entry(
    data: &[u8],
    off: &mut usize,
    strict: bool,
) -> Result<TxSourceEntry> {
    // OutputEntry wire minimum = varint pair_tag(1) + varint index(1) + 64B = 66
    let outputs_len = read_construction_count(data, off, strict, 66)?;
    // Z2.3 C3c: protocol-hard ring cap (explicit Err, never truncates)
    if outputs_len > crate::types::caps::RING_MAX {
        return Err(err());
    }
    let mut outputs = heapless::Vec::new();
    for _ in 0..outputs_len {
        outputs
            .push(read_construction_output_entry(data, off, strict)?)
            .map_err(|_| err())?;
    }
    let real_output = read_u64(data, off)?;
    let real_out_tx_key = zeroize::Zeroizing::new(read_u8_32(data, off)?);
    // additional tx key wire minimum = 32B
    let additional_len = read_construction_count(data, off, strict, 32)?;
    let mut real_out_additional_tx_keys = heapless::Vec::new();
    for _ in 0..additional_len {
        real_out_additional_tx_keys
            .push(zeroize::Zeroizing::new(read_u8_32(data, off)?))
            .map_err(|_| err())?;
    }
    let real_output_in_tx_index = read_u64(data, off)?;
    let amount = read_u64(data, off)?; // FIELD(uint64) = 8B LE
    let rct = read_construction_bool(data, off, strict)?;
    // P1-03: mask goes through SecretBytes take (the read-in buffer copy is zeroed immediately)
    let mut mask_buf = read_u8_32(data, off)?;
    let mask = crate::types::SecretBytes::take(&mut mask_buf);
    let mut k = read_u8_32(data, off)?;
    let mut l = read_u8_32(data, off)?;
    let mut r = read_u8_32(data, off)?;
    let ki = read_u8_32(data, off)?;
    Ok(TxSourceEntry {
        outputs,
        real_output,
        real_out_tx_key,
        real_out_additional_tx_keys,
        real_output_in_tx_index,
        amount,
        rct,
        mask,
        multisig_kLRki: MultisigKLRki::take(&mut k, &mut l, &mut r, ki),
    })
}

/// Minimum wire size in bytes of TxConstructionData (protocol constant; audit #13 §4 requires it defined in one place).
/// With zero sources/dests the per-field minimal encoding totals 90B; see the notes inside deserialize_unsigned_tx for the breakdown.
/// Any remaining bytes below this value cannot hold 1 legal transaction (count upper bound = remaining / 90).
const MIN_TX_CONSTRUCTION_DATA_WIRE: usize = 90;

/// Z2.3 C3c: parse-into — carve-as-you-read (each count is known when its field is
/// reached; `split_at_mut` hands out disjoint caller-pool chunks, safe-Rust).
#[cfg(any(feature = "alloc-fallback", test))]
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
pub(crate) fn read_tx_construction_data<'a>(
    data: &[u8],
    off: &mut usize,
    sources_rest: &mut &'a mut [Option<TxSourceEntry>],
    splitted_rest: &mut &'a mut [TxDestinationEntry],
    sel_rest: &mut &'a mut [usize],
    extra_rest: &mut &'a mut [u8],
    dests_rest: &mut &'a mut [TxDestinationEntry],
    subidx_rest: &mut &'a mut [u32],
) -> Result<TxConstructionData<'a>> {
    read_tx_construction_data_inner(
        data,
        off,
        sources_rest,
        splitted_rest,
        sel_rest,
        extra_rest,
        dests_rest,
        subidx_rest,
        false,
    )
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn read_tx_construction_data_inner<'a>(
    data: &[u8],
    off: &mut usize,
    sources_rest: &mut &'a mut [Option<TxSourceEntry>],
    splitted_rest: &mut &'a mut [TxDestinationEntry],
    sel_rest: &mut &'a mut [usize],
    extra_rest: &mut &'a mut [u8],
    dests_rest: &mut &'a mut [TxDestinationEntry],
    subidx_rest: &mut &'a mut [u32],
    strict: bool,
) -> Result<TxConstructionData<'a>> {
    // TxSourceEntry wire minimum = outputs_len(1) + outputs(66) + 8+32+1 (keys len + key + ...)
    // conservatively 100; in practice any malicious value is rejected by subsequent field reads
    // (sources_len=0 is legal: count=0 always passes the 0 > remaining/100 check, no false rejection)
    let sources_len = read_construction_count(data, off, strict, 100)?;
    // Pool side: an input-feasible demand larger than the remaining pool is
    // explicit overload Err, never a split_at_mut panic (fuzz 2026-09-25).
    if sources_len > sources_rest.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    let (chunk, rest) = core::mem::take(&mut *sources_rest).split_at_mut(sources_len);
    *sources_rest = rest;
    let mut sources = crate::types::SliceVec::new(chunk);
    for _ in 0..sources_len {
        sources
            .push(Some(read_construction_source_entry(data, off, strict)?))
            .map_err(|_| err())?;
    }
    let change_dts = read_construction_destination_entry(data, off, strict)?;
    // TxDestinationEntry wire minimum = original_len(1) + varint amount(1) + 64 + 2 ≈ 68
    let splitted_dsts_len = read_construction_count(data, off, strict, 68)?;
    // Pool side: an input-feasible demand larger than the remaining pool is
    // explicit overload Err, never a split_at_mut panic (fuzz 2026-09-25).
    if splitted_dsts_len > splitted_rest.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    let (chunk, rest) = core::mem::take(&mut *splitted_rest).split_at_mut(splitted_dsts_len);
    *splitted_rest = rest;
    let mut splitted_dsts = crate::types::SliceVec::new(chunk);
    for _ in 0..splitted_dsts_len {
        splitted_dsts
            .push(read_construction_destination_entry(data, off, strict)?)
            .map_err(|_| err())?;
    }
    let selected_len = read_construction_count(data, off, strict, 1)?;
    // Pool side: an input-feasible demand larger than the remaining pool is
    // explicit overload Err, never a split_at_mut panic (fuzz 2026-09-25).
    if selected_len > sel_rest.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    let (chunk, rest) = core::mem::take(&mut *sel_rest).split_at_mut(selected_len);
    *sel_rest = rest;
    let mut selected_transfers = crate::types::SliceVec::new(chunk);
    for _ in 0..selected_len {
        // u64 → usize fallible (rejects narrowing wraps on 32-bit)
        selected_transfers
            .push(usize::try_from(read_construction_varint(data, off, strict)?).map_err(|_| err())?)
            .map_err(|_| err())?;
    }
    let extra_len =
        usize::try_from(read_construction_varint(data, off, strict)?).map_err(|_| err())?;
    // Input-side bounds first (fuzz crash-91cc406b class: a claimed length may
    // exceed the remaining input — slicing must be Err, never a range panic).
    let extra_end = (*off).checked_add(extra_len).ok_or_else(err)?;
    let extra_src = data.get(*off..extra_end).ok_or_else(err)?;
    // Pool side: an input-feasible demand larger than the remaining pool is
    // explicit overload Err, never a split_at_mut panic (fuzz 2026-09-25).
    if extra_len > extra_rest.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    let (chunk, rest) = core::mem::take(&mut *extra_rest).split_at_mut(extra_len);
    *extra_rest = rest;
    *off = extra_end;
    // The payload must be filled in THROUGH the SliceVec. `SliceVec::new`
    // resets the wrapped chunk to `T::default()` placeholders and starts at
    // len 0, so the old "copy then wrap" order silently wiped the copied bytes
    // and the parsed `extra` came back empty — the parse -> re-serialize
    // round-trip dropped the extra field and the signer's embedded
    // construction data lost it (signed_tx_set round-trip must be
    // byte-identical, extra preserved). Capacity contract stays intact: the
    // chunk is exactly `extra_len` long and `push` refuses over-capacity with
    // an explicit error (never a silent truncation).
    let mut extra = crate::types::SliceVec::new(chunk);
    for b in extra_src.iter() {
        extra.push(*b).map_err(|_| err())?;
    }
    let unlock_time = read_u64(data, off)?;
    let use_rct = read_u8(data, off)?;
    // wallet2.h serializes the historical `use_rct` byte as construction_flags:
    // bit 0 = RingCT, bit 1 = view tags.  Preserve every known value 0..=3;
    // signing semantics separately require bit 0.
    if strict && use_rct > 3 {
        return Err(err());
    }
    let version = read_construction_varint(data, off, strict)?;
    let range_proof_type = read_construction_varint(data, off, strict)?;
    let bp_version = read_construction_varint(data, off, strict)?;
    let dests_len = read_construction_count(data, off, strict, 68)?;
    // Pool side: an input-feasible demand larger than the remaining pool is
    // explicit overload Err, never a split_at_mut panic (fuzz 2026-09-25).
    if dests_len > dests_rest.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    let (chunk, rest) = core::mem::take(&mut *dests_rest).split_at_mut(dests_len);
    *dests_rest = rest;
    let mut dests = crate::types::SliceVec::new(chunk);
    for _ in 0..dests_len {
        dests
            .push(read_construction_destination_entry(data, off, strict)?)
            .map_err(|_| err())?;
    }
    let subaddr_account = read_u32(data, off)?;
    let subaddr_indices_len = read_construction_count(data, off, strict, 1)?;
    // Pool side: an input-feasible demand larger than the remaining pool is
    // explicit overload Err, never a split_at_mut panic (fuzz 2026-09-25).
    if subaddr_indices_len > subidx_rest.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    let (chunk, rest) = core::mem::take(&mut *subidx_rest).split_at_mut(subaddr_indices_len);
    *subidx_rest = rest;
    let mut subaddr_indices = crate::types::SliceVec::new(chunk);
    for _ in 0..subaddr_indices_len {
        // u64 → u32 fallible (rejects high-bit truncation wraps like 256→0)
        subaddr_indices
            .push(u32::try_from(read_construction_varint(data, off, strict)?).map_err(|_| err())?)
            .map_err(|_| err())?;
    }
    Ok(TxConstructionData {
        sources,
        change_dts,
        splitted_dsts,
        selected_transfers,
        extra,
        unlock_time,
        use_rct,
        rct_config: RctConfig {
            version,
            range_proof_type,
            bp_version,
        },
        dests,
        subaddr_account,
        subaddr_indices,
    })
}

// Z2.4d-2: writers generic over `Sink` (cursor = zero-heap, Vec = staging).
use crate::types::push::Sink;

#[allow(dead_code)] // consumed behind the gate on the alloc face
fn put_varint<S: Sink>(out: &mut S, n: u64) -> Result<()> {
    let mut tmp = [0u8; 10];
    let mut pos = 0usize;
    crate::chain::xmr::transaction::monero_encode_varint_at(&mut tmp, &mut pos, n)?;
    out.put(&tmp[..pos])
}

/// Core writer (Z2.4d-2): epee wire form of the txes segment, any `Sink`.
#[allow(dead_code)] // consumed behind the gate on the alloc face
fn write_unsigned_tx<S: Sink>(tx: &UnsignedTx<'_>, out: &mut S) -> Result<()> {
    if tx.txes.iter().any(|slot| slot.is_none()) {
        return Err(err());
    }
    for construction in tx.txes.iter().flatten() {
        crate::chain::xmr::signed_txset::validate_construction_data(construction)?;
    }
    let txes_len = u64::try_from(tx.txes.len()).map_err(|_| err())?;
    put_varint(out, 2)?;
    put_varint(out, txes_len)?;
    for construction in tx.txes.iter().flatten() {
        crate::chain::xmr::signed_txset::write_construction_data(out, construction)?;
    }
    Ok(())
}

/// Zero-heap fallible serialization into a caller buffer; returns bytes written.
/// The plaintext contains mask/kLRki secret fields, so the caller retains
/// zeroization duty for `out`. Structural/construction validation happens before
/// the first write; a short buffer may still return `BufferTooSmall` after a
/// partial write.
pub fn serialize_unsigned_tx_into(tx: &UnsignedTx<'_>, out: &mut [u8]) -> Result<usize> {
    let mut w = crate::types::push::SinkCursor::new(out);
    write_unsigned_tx(tx, &mut w)?;
    Ok(w.pos())
}

/// Fallible epee serialization (dual of `deserialize_unsigned_tx`; excludes the
/// trailing transfers segment). The output contains mask/kLRki secret fields;
/// the Vec is guarded by `Zeroizing` from creation, including error paths.
/// Staging convenience (allocates). Production zero-heap paths use
/// `serialize_unsigned_tx_into`.
#[cfg(any(feature = "alloc-fallback", test))]
pub fn try_serialize_unsigned_tx(tx: &UnsignedTx<'_>) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut out = zeroize::Zeroizing::new(Vec::new());
    write_unsigned_tx(tx, &mut *out)?;
    Ok(out)
}

/// Panicking convenience wrapper around [`try_serialize_unsigned_tx`].
/// Audit #12 P1-02: the output contains mask/kLRki secret fields and is returned
/// as a self-zeroizing owner. Prefer the fallible or zero-heap face for invalid
/// input; on error the guard zeroizes before this wrapper panics.
#[cfg(any(feature = "alloc-fallback", test))]
pub fn serialize_unsigned_tx(tx: &UnsignedTx<'_>) -> zeroize::Zeroizing<Vec<u8>> {
    try_serialize_unsigned_tx(tx).expect("invalid unsigned tx construction")
}

/// Fused decrypt+parse (Z2.4d-3): the decrypted container is a forms-internal
/// transient — decrypted into `scratch` (storage provided by the caller; zeroization is
/// forms' duty, done here before return on every path), parsed into `pools`. The caller
/// provides storage only and never holds live secrets.
pub fn decrypt_and_parse_unsigned_tx<'a>(
    data: &[u8],
    view_sk: &[u8; 32],
    chacha_key: &zeroize::Zeroizing<[u8; 32]>,
    scratch: &mut [u8],
    pools: UnsignedTxPools<'a>,
) -> Result<UnsignedTx<'a>> {
    decrypt_and_parse_unsigned_tx_inner(data, view_sk, chacha_key, scratch, pools, None)
}

/// Fused decrypt+strict-parse for the signing path. The leg-3 transfer suffix
/// is parsed into caller-owned storage; the lightweight entry above keeps its
/// historical ignore-remainder behaviour.
pub fn decrypt_and_parse_unsigned_tx_with_transfers<'a>(
    data: &[u8],
    view_sk: &[u8; 32],
    chacha_key: &zeroize::Zeroizing<[u8; 32]>,
    scratch: &mut [u8],
    pools: UnsignedTxPools<'a>,
    details_out: &'a mut [ExportedTransferDetail],
) -> Result<UnsignedTx<'a>> {
    decrypt_and_parse_unsigned_tx_inner(
        data,
        view_sk,
        chacha_key,
        scratch,
        pools,
        Some(details_out),
    )
}

fn decrypt_and_parse_unsigned_tx_inner<'a>(
    data: &[u8],
    view_sk: &[u8; 32],
    chacha_key: &zeroize::Zeroizing<[u8; 32]>,
    scratch: &mut [u8],
    pools: UnsignedTxPools<'a>,
    details_out: Option<&'a mut [ExportedTransferDetail]>,
) -> Result<UnsignedTx<'a>> {
    // Consumers live behind alloc-fallback / cfg(test); unused on the no-alloc face.
    #[allow(unused_imports)]
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    // Consumers live behind alloc-fallback / cfg(test); unused on the no-alloc face.
    #[allow(unused_imports)]
    use chacha20::ChaCha20Legacy;
    use zeroize::Zeroize;

    if data.len() < MAGIC_LEN + NONCE_LEN + SIG_LEN {
        return Err(err());
    }
    if &data[..MAGIC_LEN] != UNSIGNED_TX_PREFIX {
        return Err(err());
    }
    // raw_data = nonce || ciphertext (the range covered by the signature)
    let raw_data = &data[MAGIC_LEN..data.len() - SIG_LEN];
    let nonce = &raw_data[..NONCE_LEN];
    let sig_bytes = &data[data.len() - SIG_LEN..];

    // Schnorr verification first (anti-tamper), same as the split path
    use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
    use curve25519_dalek::scalar::Scalar;
    let v_scalar = zeroize::Zeroizing::new(Scalar::from_bytes_mod_order(*view_sk));
    let view_pub = (ED25519_BASEPOINT_TABLE * &*v_scalar).compress().to_bytes();
    let msg_hash = crate::encoding::keccak256::hash(raw_data)?;
    if !check_monero_signature(&msg_hash, &view_pub, sig_bytes)? {
        return Err(crate::error::ShlosiloError::new(
            crate::error::ShlosiloErrorKind::SeedMismatch,
        ));
    }

    let ct = &raw_data[NONCE_LEN..];
    if scratch.len() < ct.len() {
        return Err(crate::error::ShlosiloError::new(
            crate::error::ShlosiloErrorKind::BufferTooSmall,
        ));
    }
    let plain: &mut [u8] = &mut scratch[..ct.len()];
    plain.copy_from_slice(ct);
    let mut cipher = ChaCha20Legacy::new_from_slices(&**chacha_key, nonce).map_err(|_| err())?;
    cipher.apply_keystream(plain);
    let result = match details_out {
        Some(details_out) => deserialize_unsigned_tx_with_transfers(plain, pools, details_out),
        None => deserialize_unsigned_tx(plain, pools),
    };
    // forms-internal secret duty: the whole plaintext scratch is wiped before return,
    // on every path (Ok and Err alike) — not just the ct region the caller never
    // asked to police.
    scratch.zeroize();
    result
}

/// epee deserialize (aligned with keystone UnsignedTx::deserialize).
/// Audit #12 P1-03: three layers of entry resource budgeting — total length budget (before allocation) → txes count
/// physical feasibility → field-by-field checked reads; malicious but signature-valid requests reliably return Err.
/// Z2.3 C3c (2026-09-24, option 2): parse-into — the model lives in caller pools
/// (`UnsignedTxPools`), per-tx chunks carved with `split_at_mut` (capacity is a
/// deployment parameter; over-cap is explicit Err).
pub fn deserialize_unsigned_tx<'a>(
    bytes: &[u8],
    pools: UnsignedTxPools<'a>,
) -> Result<UnsignedTx<'a>> {
    deserialize_unsigned_tx_inner(bytes, pools, None)
}

/// Strict epee deserialize for the signing path, including wallet2's leg-3
/// `new_transfers` suffix when present. The suffix is parsed into caller-owned
/// storage, must exact-consume its remainder, and every transfer curve point
/// must decompress. An absent suffix is accepted as `Some(empty)` because the
/// test serializer intentionally emits only the `txes` segment.
pub fn deserialize_unsigned_tx_with_transfers<'a>(
    bytes: &[u8],
    pools: UnsignedTxPools<'a>,
    details_out: &'a mut [ExportedTransferDetail],
) -> Result<UnsignedTx<'a>> {
    deserialize_unsigned_tx_inner(bytes, pools, Some(details_out))
}

fn deserialize_unsigned_tx_inner<'a>(
    bytes: &[u8],
    pools: UnsignedTxPools<'a>,
    details_out: Option<&'a mut [ExportedTransferDetail]>,
) -> Result<UnsignedTx<'a>> {
    if bytes.len() > UNSIGNED_TXSET_MAX_PLAIN_LEN {
        return Err(err());
    }
    let mut off = 0usize;
    let version = read_varint(bytes, &mut off)?;
    if version != 2 {
        return Err(err());
    }
    // TxConstructionData wire minimum = 90B accounted field by field (audit #13 P1-01, zero sources/dests):
    //   sources_len 1 + change_dts 68 + splitted_dsts_len 1 + selected_len 1
    //   + extra_len 1 + unlock_time 8 + use_rct 1 + version 1 + range_proof_type 1
    //   + bp_version 1 + dests_len 1 + subaddr_account 4 + subaddr_indices_len 1
    // the old value of 100 (bd7cf3b) rejected legitimate zero-input txs (92B top-level wire); a regression introduced by remedi
    // maliciously large counts are still rejected before with_capacity.
    let UnsignedTxPools {
        txes: txes_pool,
        mut sources,
        mut splitted_dsts,
        mut selected_transfers,
        mut extra,
        mut dests,
        mut subaddr_indices,
    } = pools;
    let mut txes = crate::types::SliceVec::new(txes_pool);
    let txes_len = read_count(bytes, &mut off, MIN_TX_CONSTRUCTION_DATA_WIRE)?;
    let strict_construction = details_out.is_some();
    for _ in 0..txes_len {
        let d = read_tx_construction_data_inner(
            bytes,
            &mut off,
            &mut sources,
            &mut splitted_dsts,
            &mut selected_transfers,
            &mut extra,
            &mut dests,
            &mut subaddr_indices,
            strict_construction,
        )?;
        txes.push(Some(d)).map_err(|_| err())?;
    }
    // The lightweight review path deliberately ignores the transfers suffix.
    // The strict sign path parses it into caller storage and validates every
    // curve point; `from_bytes` pins exact consumption for both the empty and
    // non-empty wire forms.
    let transfers = match details_out {
        None => None,
        Some(details_out) => {
            let remainder = bytes.get(off..).ok_or_else(err)?;
            let transfers = if remainder.is_empty() {
                ExportedTransferDetails {
                    offset: 0,
                    size: 0,
                    tuple_form: false,
                    details: crate::types::SliceVec::new(details_out),
                }
            } else {
                ExportedTransferDetails::from_bytes(remainder, details_out)?
            };
            transfers.validate_curve_points()?;
            Some(transfers)
        }
    };
    Ok(UnsignedTx { txes, transfers })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::xmr::XmrAddressKind;
    use crate::chain::xmr::transaction::TxExtra;
    use crate::curve_primitive::ed25519::{base_mul, point_to_compressed, scalar_from_bytes};
    use crate::network::Network;

    fn point(seed: u8) -> [u8; 32] {
        point_to_compressed(&base_mul(&scalar_from_bytes(&[seed; 32]).unwrap()))
    }

    fn raw_address(
        prefix: u8,
        spend: [u8; 32],
        view: [u8; 32],
        payment_id: Option<[u8; 8]>,
    ) -> heapless::Vec<u8, DEST_ORIGINAL_MAX> {
        let mut payload = heapless::Vec::<u8, 77>::new();
        payload.push(prefix).unwrap();
        payload.extend_from_slice(&spend).unwrap();
        payload.extend_from_slice(&view).unwrap();
        if let Some(payment_id) = payment_id {
            payload.extend_from_slice(&payment_id).unwrap();
        }
        let checksum = crate::encoding::keccak256::hash(&payload).unwrap();
        payload.extend_from_slice(&checksum[..4]).unwrap();
        let encoded = base58_monero::base58::encode(&payload).unwrap();
        heapless::Vec::from_slice(encoded.as_bytes()).unwrap()
    }

    fn addressed_dest(
        amount: u64,
        spend_seed: u8,
        view_seed: u8,
        network: Network,
        kind: XmrAddressKind,
        payment_id: Option<[u8; 8]>,
    ) -> TxDestinationEntry {
        let spend = point(spend_seed);
        let view = point(view_seed);
        let (prefix, is_subaddress, is_integrated) = match (network, kind) {
            (Network::MoneroMainnet, XmrAddressKind::Standard) => (0x12, false, false),
            (Network::MoneroStagenet, XmrAddressKind::Standard) => (0x18, false, false),
            (Network::MoneroTestnet, XmrAddressKind::Standard) => (0x35, false, false),
            (Network::MoneroMainnet, XmrAddressKind::Integrated) => (0x13, false, true),
            (Network::MoneroStagenet, XmrAddressKind::Integrated) => (0x19, false, true),
            (Network::MoneroTestnet, XmrAddressKind::Integrated) => (0x36, false, true),
            (Network::MoneroMainnet, XmrAddressKind::Subaddress) => (0x2a, true, false),
            (Network::MoneroStagenet, XmrAddressKind::Subaddress) => (0x24, true, false),
            (Network::MoneroTestnet, XmrAddressKind::Subaddress) => (0x3f, true, false),
            _ => panic!("test requested a non-XMR network"),
        };
        TxDestinationEntry {
            original: raw_address(prefix, spend, view, payment_id),
            amount,
            spend_public_key: spend,
            view_public_key: view,
            is_subaddress,
            is_integrated,
        }
    }

    fn standard_dest(amount: u64, spend_seed: u8, view_seed: u8) -> TxDestinationEntry {
        addressed_dest(
            amount,
            spend_seed,
            view_seed,
            Network::MoneroMainnet,
            XmrAddressKind::Standard,
            None,
        )
    }

    fn source(amount: u64) -> TxSourceEntry {
        TxSourceEntry {
            outputs: heapless::Vec::from_slice(&[OutputEntry {
                index: 0,
                dest: [0x11u8; 32],
                mask: [0x22u8; 32],
            }])
            .unwrap(),
            real_output: 0,
            real_out_tx_key: zeroize::Zeroizing::new([0x33u8; 32]),
            real_out_additional_tx_keys: heapless::Vec::new(),
            real_output_in_tx_index: 0,
            amount,
            rct: true,
            mask: crate::types::SecretBytes::new([0x66u8; 32]),
            multisig_kLRki: MultisigKLRki::new([0; 32], [0; 32], [0; 32], [0; 32]),
        }
    }

    fn dest(amount: u64, spend: u8, view: u8) -> TxDestinationEntry {
        TxDestinationEntry {
            original: heapless::Vec::new(),
            amount,
            spend_public_key: [spend; 32],
            view_public_key: [view; 32],
            is_subaddress: false,
            is_integrated: false,
        }
    }

    struct TestStorage {
        sources: [Option<TxSourceEntry>; 1],
        outputs: [TxDestinationEntry; 17],
        selected: [usize; 17],
        extra: [u8; 64],
        extra_len: usize,
        dests: [TxDestinationEntry; 0],
        sub: [u32; 0],
    }

    impl TestStorage {
        fn new() -> Self {
            Self {
                sources: [None; 1],
                outputs: core::array::from_fn(|_| TxDestinationEntry::default()),
                selected: [0; 17],
                extra: [0; 64],
                extra_len: 0,
                dests: [],
                sub: [],
            }
        }

        fn set_extra(&mut self, extra: &[u8]) {
            self.extra_len = extra.len();
            self.extra[..extra.len()].copy_from_slice(extra);
        }

        fn tx(
            &mut self,
            source: Option<TxSourceEntry>,
            outputs: &[TxDestinationEntry],
            change: TxDestinationEntry,
        ) -> TxConstructionData<'_> {
            let mut sources = crate::types::SliceVec::new(&mut self.sources);
            if let Some(source) = source {
                sources.push(Some(source)).unwrap();
            }
            let mut outputs_vec = crate::types::SliceVec::new(&mut self.outputs);
            for dest in outputs {
                outputs_vec.push(dest.clone()).unwrap();
            }
            let extra_bytes = self.extra;
            let extra_len = self.extra_len;
            let mut extra = crate::types::SliceVec::new(&mut self.extra);
            for &byte in &extra_bytes[..extra_len] {
                extra.push(byte).unwrap();
            }
            TxConstructionData {
                sources,
                change_dts: change,
                splitted_dsts: outputs_vec,
                selected_transfers: crate::types::SliceVec::new(&mut self.selected),
                extra,
                unlock_time: 0,
                use_rct: 1,
                rct_config: RctConfig::default(),
                dests: crate::types::SliceVec::new(&mut self.dests),
                subaddr_account: 0,
                subaddr_indices: crate::types::SliceVec::new(&mut self.sub),
            }
        }
    }

    fn assert_tx_and_txset_reject(tx: TxConstructionData<'_>) {
        let err = validate_tx_semantics(&tx).expect_err("empty transaction must be rejected");
        assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat);
        let mut txes = [None];
        let mut slots = crate::types::SliceVec::new(&mut txes);
        slots.push(Some(tx)).unwrap();
        let unsigned = UnsignedTx {
            txes: slots,
            transfers: None,
        };
        let err = validate_txset_semantics(&unsigned)
            .expect_err("txset containing an empty transaction must be rejected");
        assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    }

    #[test]
    fn shared_validators_reject_empty_sources() {
        let mut storage = TestStorage::new();
        // Zero amount keeps the economics valid, so only the non-empty guard can refuse it.
        let tx = storage.tx(None, &[dest(0, 1, 2)], TxDestinationEntry::default());
        assert_tx_and_txset_reject(tx);
    }

    #[test]
    fn shared_validators_reject_unpopulated_source_slots() {
        let mut storage = TestStorage::new();
        let mut tx = storage.tx(None, &[dest(0, 1, 2)], TxDestinationEntry::default());
        tx.sources.push(None).unwrap();
        assert_tx_and_txset_reject(tx);
    }

    #[test]
    fn shared_validators_reject_empty_destinations() {
        let mut storage = TestStorage::new();
        let tx = storage.tx(Some(source(0)), &[], TxDestinationEntry::default());
        assert_tx_and_txset_reject(tx);
    }

    #[test]
    fn shared_validators_reject_empty_sources_and_destinations() {
        let mut storage = TestStorage::new();
        let tx = storage.tx(None, &[], TxDestinationEntry::default());
        assert_tx_and_txset_reject(tx);
    }

    #[test]
    fn same_address_uses_both_public_keys() {
        let a = dest(10, 1, 2);
        let different_view = dest(99, 1, 3);
        let different_amount = dest(0, 1, 2);
        assert!(!same_address(&a, &different_view));
        assert!(same_address(&a, &different_amount));
    }

    #[test]
    fn recipients_subtract_change_and_keep_self_payment_residual() {
        let mut storage = TestStorage::new();
        let tx = storage.tx(
            None,
            &[dest(40, 1, 2), dest(60, 3, 4), dest(25, 1, 2)],
            dest(50, 1, 2),
        );
        let got: Vec<(&TxDestinationEntry, u64)> = recipients(&tx).collect();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1, 60);
        assert_eq!(got[1].1, 15);
    }

    #[test]
    fn validate_and_sum_tx_checks_change_and_fee() {
        let mut storage = TestStorage::new();
        let valid = storage.tx(
            Some(source(100)),
            &[dest(40, 1, 2), dest(50, 3, 4)],
            dest(40, 1, 2),
        );
        assert_eq!(
            validate_and_sum_tx(&valid).unwrap(),
            TxAmounts {
                input_total: 100,
                output_total: 90,
                change: 40,
                send_total: 50,
                fee: 10,
            }
        );
        drop(valid);

        let unpaid_change = storage.tx(
            Some(source(100)),
            &[dest(40, 1, 2), dest(50, 3, 4)],
            dest(50, 1, 2),
        );
        assert!(validate_and_sum_tx(&unpaid_change).is_err());
        drop(unpaid_change);

        let negative_fee = storage.tx(
            Some(source(80)),
            &[dest(40, 1, 2), dest(50, 3, 4)],
            dest(40, 1, 2),
        );
        assert!(validate_and_sum_tx(&negative_fee).is_err());
    }

    #[test]
    fn txset_change_consistency_ignores_zero_default() {
        let mut zero_storage = TestStorage::new();
        let zero_tx = zero_storage.tx(
            Some(source(100)),
            &[standard_dest(100, 1, 2)],
            TxDestinationEntry::default(),
        );
        let mut change_storage = TestStorage::new();
        let change = standard_dest(40, 3, 4);
        let change_tx = change_storage.tx(
            Some(source(100)),
            &[standard_dest(60, 5, 6), change.clone()],
            change,
        );
        let mut txes = [None, None];
        let mut slots = crate::types::SliceVec::new(&mut txes);
        slots.push(Some(zero_tx)).unwrap();
        slots.push(Some(change_tx)).unwrap();
        let unsigned = UnsignedTx {
            txes: slots,
            transfers: None,
        };
        assert!(validate_unsigned_txset(&unsigned, Network::MoneroMainnet).is_ok());
    }

    #[test]
    fn txset_change_consistency_rejects_different_non_zero_change() {
        let mut first_storage = TestStorage::new();
        let first_change = standard_dest(40, 3, 4);
        let first_tx = first_storage.tx(
            Some(source(100)),
            &[standard_dest(60, 5, 6), first_change.clone()],
            first_change,
        );
        let mut second_storage = TestStorage::new();
        let second_change = standard_dest(40, 7, 8);
        let second_tx = second_storage.tx(
            Some(source(100)),
            &[standard_dest(60, 9, 10), second_change.clone()],
            second_change,
        );
        let mut txes = [None, None];
        let mut slots = crate::types::SliceVec::new(&mut txes);
        slots.push(Some(first_tx)).unwrap();
        slots.push(Some(second_tx)).unwrap();
        let unsigned = UnsignedTx {
            txes: slots,
            transfers: None,
        };
        assert!(validate_unsigned_txset(&unsigned, Network::MoneroMainnet).is_err());
    }

    #[test]
    fn txset_payment_id_consistency_includes_none_and_encrypted8() {
        fn extra(payment_id: Option<TxPaymentId>) -> Vec<u8> {
            match payment_id {
                None => Vec::new(),
                Some(TxPaymentId::Encrypted8(bytes)) => {
                    TxExtra::new().with_encrypted_payment_id(bytes).serialize()
                }
            }
        }

        fn validate_pair(first: Option<TxPaymentId>, second: Option<TxPaymentId>) -> Result<()> {
            let change = standard_dest(40, 3, 4);
            let mut first_storage = TestStorage::new();
            first_storage.set_extra(&extra(first));
            let first_tx = first_storage.tx(
                Some(source(100)),
                &[standard_dest(60, 5, 6), change.clone()],
                change.clone(),
            );
            let mut second_storage = TestStorage::new();
            second_storage.set_extra(&extra(second));
            let second_tx = second_storage.tx(
                Some(source(100)),
                &[standard_dest(60, 5, 6), change.clone()],
                change,
            );
            let mut txes = [None, None];
            let mut slots = crate::types::SliceVec::new(&mut txes);
            slots.push(Some(first_tx)).unwrap();
            slots.push(Some(second_tx)).unwrap();
            validate_txset_semantics(&UnsignedTx {
                txes: slots,
                transfers: None,
            })
        }

        let encrypted8 = TxPaymentId::Encrypted8([0x11; 8]);
        let other_encrypted8 = TxPaymentId::Encrypted8([0x22; 8]);
        for (first, second) in [
            (None, Some(encrypted8)),
            (Some(encrypted8), None),
            (Some(encrypted8), Some(other_encrypted8)),
        ] {
            assert!(
                validate_pair(first, second).is_err(),
                "mismatched payment-id facts must refuse the whole txset: {first:?} vs {second:?}"
            );
        }
        assert!(validate_pair(None, None).is_ok());
        assert!(validate_pair(Some(encrypted8), Some(encrypted8)).is_ok());
    }

    #[test]
    fn txset_payment_id_consistency_rejects_standalone_plaintext() {
        fn plain8() -> Vec<u8> {
            let mut bytes = Vec::from([0x02u8, 8]);
            bytes.extend_from_slice(&[0x11; 8]);
            bytes
        }
        fn plain32() -> Vec<u8> {
            let mut bytes = Vec::from([0x02u8, 33, 0x00]);
            bytes.extend_from_slice(&[0x22; 32]);
            bytes
        }
        fn validate_raw_pair(first: &[u8], second: &[u8]) -> Result<()> {
            let change = standard_dest(40, 3, 4);
            let mut first_storage = TestStorage::new();
            first_storage.set_extra(first);
            let first_tx = first_storage.tx(
                Some(source(100)),
                &[standard_dest(60, 5, 6), change.clone()],
                change.clone(),
            );
            let mut second_storage = TestStorage::new();
            second_storage.set_extra(second);
            let second_tx = second_storage.tx(
                Some(source(100)),
                &[standard_dest(60, 5, 6), change.clone()],
                change,
            );
            let mut txes = [None, None];
            let mut slots = crate::types::SliceVec::new(&mut txes);
            slots.push(Some(first_tx)).unwrap();
            slots.push(Some(second_tx)).unwrap();
            validate_txset_semantics(&UnsignedTx {
                txes: slots,
                transfers: None,
            })
        }

        for plain in [plain8(), plain32()] {
            let error = validate_raw_pair(&plain, &plain)
                .expect_err("matching standalone plaintext PIDs must still fail closed");
            assert_eq!(
                error.kind,
                crate::error::ShlosiloErrorKind::EncodingInvalidFormat
            );
        }
    }

    #[test]
    fn requested_payment_id_normalizes_only_the_two_output_zero_dummy() {
        let zero_dummy = TxExtra::new().with_encrypted_payment_id([0; 8]).serialize();

        let change = standard_dest(40, 3, 4);
        let mut two_storage = TestStorage::new();
        two_storage.set_extra(&zero_dummy);
        let two_outputs = two_storage.tx(
            Some(source(100)),
            &[standard_dest(60, 5, 6), change.clone()],
            change.clone(),
        );
        assert_eq!(requested_payment_id(&two_outputs).unwrap(), None);

        let mut three_storage = TestStorage::new();
        three_storage.set_extra(&zero_dummy);
        let three_outputs = three_storage.tx(
            Some(source(100)),
            &[standard_dest(30, 5, 6), standard_dest(30, 5, 6), change],
            standard_dest(40, 3, 4),
        );
        assert_eq!(
            requested_payment_id(&three_outputs).unwrap(),
            Some(TxPaymentId::Encrypted8([0; 8]))
        );

        let mut two_with_zero_storage = TestStorage::new();
        two_with_zero_storage.set_extra(&zero_dummy);
        let two_with_zero = two_with_zero_storage.tx(
            Some(source(100)),
            &[standard_dest(60, 5, 6), standard_dest(0, 7, 8)],
            standard_dest(40, 3, 4),
        );
        assert_eq!(requested_payment_id(&two_with_zero).unwrap(), None);

        let mut three_with_zero_storage = TestStorage::new();
        three_with_zero_storage.set_extra(&zero_dummy);
        let three_with_zero = three_with_zero_storage.tx(
            Some(source(100)),
            &[
                standard_dest(30, 5, 6),
                standard_dest(30, 5, 6),
                standard_dest(0, 7, 8),
            ],
            standard_dest(40, 3, 4),
        );
        assert_eq!(
            requested_payment_id(&three_with_zero).unwrap(),
            Some(TxPaymentId::Encrypted8([0; 8]))
        );
    }

    #[test]
    fn txset_payment_id_consistency_accepts_mixed_no_pid_output_counts() {
        let change = standard_dest(40, 3, 4);
        let mut no_pid_storage = TestStorage::new();
        let no_pid_three_outputs = no_pid_storage.tx(
            Some(source(100)),
            &[
                standard_dest(30, 5, 6),
                standard_dest(30, 5, 6),
                change.clone(),
            ],
            change.clone(),
        );
        let mut dummy_storage = TestStorage::new();
        dummy_storage.set_extra(&TxExtra::new().with_encrypted_payment_id([0; 8]).serialize());
        let dummy_two_outputs = dummy_storage.tx(
            Some(source(100)),
            &[standard_dest(60, 5, 6), change.clone()],
            change.clone(),
        );
        let mut txes = [None, None];
        let mut slots = crate::types::SliceVec::new(&mut txes);
        slots.push(Some(no_pid_three_outputs)).unwrap();
        slots.push(Some(dummy_two_outputs)).unwrap();
        assert!(validate_txset_semantics(&UnsignedTx {
            txes: slots,
            transfers: None,
        })
        .is_ok());

        let mut first_storage = TestStorage::new();
        first_storage.set_extra(
            &TxExtra::new()
                .with_encrypted_payment_id([0x11; 8])
                .serialize(),
        );
        let first = first_storage.tx(
            Some(source(100)),
            &[standard_dest(60, 5, 6), change.clone()],
            change.clone(),
        );
        let mut second_storage = TestStorage::new();
        second_storage.set_extra(
            &TxExtra::new()
                .with_encrypted_payment_id([0x22; 8])
                .serialize(),
        );
        let second = second_storage.tx(
            Some(source(100)),
            &[standard_dest(60, 5, 6), change.clone()],
            change,
        );
        let mut txes = [None, None];
        let mut slots = crate::types::SliceVec::new(&mut txes);
        slots.push(Some(first)).unwrap();
        slots.push(Some(second)).unwrap();
        assert!(validate_txset_semantics(&UnsignedTx {
            txes: slots,
            transfers: None,
        })
        .is_err());
    }

    #[test]
    fn encrypted_payment_id_requires_exactly_one_recipient_group() {
        let payment_id = TxPaymentId::Encrypted8([0xa5; 8]);
        let encrypted_extra = TxExtra::new()
            .with_encrypted_payment_id([0xa5; 8])
            .serialize();

        let change = standard_dest(100, 3, 4);
        let mut zero_storage = TestStorage::new();
        zero_storage.set_extra(&encrypted_extra);
        let outputs = [change.clone()];
        let zero_recipients = zero_storage.tx(Some(source(100)), &outputs, change);
        assert!(
            validate_tx_semantics(&zero_recipients).is_err(),
            "change alone must not count as the unique encrypted-PID recipient"
        );

        let change = standard_dest(40, 3, 4);
        let mut one_storage = TestStorage::new();
        one_storage.set_extra(&encrypted_extra);
        let one_recipient = one_storage.tx(
            Some(source(100)),
            &[standard_dest(60, 5, 6), change.clone()],
            change,
        );
        assert!(validate_tx_semantics(&one_recipient).is_ok());

        let change = standard_dest(40, 3, 4);
        let mut two_storage = TestStorage::new();
        two_storage.set_extra(&encrypted_extra);
        let two_recipients = two_storage.tx(
            Some(source(100)),
            &[
                standard_dest(30, 5, 6),
                standard_dest(30, 7, 8),
                change.clone(),
            ],
            change,
        );
        assert!(validate_tx_semantics(&two_recipients).is_err());
        assert_eq!(payment_id, TxPaymentId::Encrypted8([0xa5; 8]));
    }

    #[test]
    fn recipient_groups_aggregate_repeated_addresses_per_transaction() {
        let mut storage = TestStorage::new();
        let tx = storage.tx(
            None,
            &[dest(40, 1, 2), dest(60, 3, 4), dest(25, 1, 2)],
            dest(50, 1, 2),
        );
        let groups = recipient_groups(&tx).unwrap();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].0.spend_public_key, [3u8; 32]);
        assert_eq!(groups[0].1, 60);
        assert_eq!(groups[1].0.spend_public_key, [1u8; 32]);
        assert_eq!(groups[1].1, 15);
    }

    #[test]
    fn payment_id_from_extra_accepts_only_encrypted8_or_none() {
        let encrypted8 = [0x5au8; 8];
        let parsed = payment_id_from_extra(
            &TxExtra::new()
                .with_encrypted_payment_id(encrypted8)
                .serialize(),
        )
        .unwrap()
        .unwrap();
        assert_eq!(parsed, TxPaymentId::Encrypted8(encrypted8));
        assert_eq!(parsed.bytes(), &encrypted8[..]);
        assert!(parsed.is_encrypted());
        assert!(payment_id_from_extra(&[]).unwrap().is_none());
    }

    #[test]
    fn payment_id_from_extra_rejects_standalone_plain8_and_plain32() {
        let mut plain8 = Vec::from([0x02u8, 8]);
        plain8.extend_from_slice(&[0xa5; 8]);
        let mut plain32 = Vec::from([0x02u8, 33, 0x00]);
        plain32.extend_from_slice(&core::array::from_fn::<u8, 32, _>(|i| i as u8));

        for bytes in [plain8, plain32] {
            let error = payment_id_from_extra(&bytes)
                .expect_err("standalone plaintext PIDs must fail closed");
            assert_eq!(
                error.kind,
                crate::error::ShlosiloErrorKind::EncodingInvalidFormat
            );
        }
    }

    #[test]
    fn payment_id_from_extra_preserves_zero_payloads() {
        assert_eq!(
            payment_id_from_extra(&TxExtra::new().with_encrypted_payment_id([0; 8]).serialize())
                .unwrap(),
            Some(TxPaymentId::Encrypted8([0; 8]))
        );
        assert!(payment_id_from_extra(&[]).unwrap().is_none());

        let mut plain8 = Vec::from([0x02u8, 8]);
        plain8.extend_from_slice(&[0; 8]);
        let error = payment_id_from_extra(&plain8)
            .expect_err("zero plaintext PID remains obsolete and must fail closed");
        assert_eq!(
            error.kind,
            crate::error::ShlosiloErrorKind::EncodingInvalidFormat
        );

        let mut plain32 = Vec::from([0x02u8, 33, 0x00]);
        plain32.extend_from_slice(&[0; 32]);
        let error = payment_id_from_extra(&plain32)
            .expect_err("zero plaintext32 PID remains obsolete and must fail closed");
        assert_eq!(
            error.kind,
            crate::error::ShlosiloErrorKind::EncodingInvalidFormat
        );
    }

    #[test]
    fn payment_id_from_extra_rejects_mixed_plaintext_and_encrypted_duplicates() {
        let encrypted = || {
            let mut bytes = Vec::from([0x02u8, 9, 0x01]);
            bytes.extend_from_slice(&[0x11; 8]);
            bytes
        };
        let plain8 = || {
            let mut bytes = Vec::from([0x02u8, 8]);
            bytes.extend_from_slice(&[0x22; 8]);
            bytes
        };
        let plain32 = || {
            let mut bytes = Vec::from([0x02u8, 33, 0x00]);
            bytes.extend_from_slice(&[0x33; 32]);
            bytes
        };

        for plain in [plain8(), plain32()] {
            let mut plain_first = plain.clone();
            plain_first.extend(encrypted());
            let error = payment_id_from_extra(&plain_first)
                .expect_err("plaintext-first mixed duplicate must fail closed");
            assert_eq!(
                error.kind,
                crate::error::ShlosiloErrorKind::EncodingInvalidFormat
            );

            let mut encrypted_first = encrypted();
            encrypted_first.extend(plain);
            let error = payment_id_from_extra(&encrypted_first)
                .expect_err("encrypted-first mixed duplicate must fail closed");
            assert_eq!(
                error.kind,
                crate::error::ShlosiloErrorKind::EncodingInvalidFormat
            );
        }
    }

    #[test]
    fn payment_id_from_extra_keeps_first_encrypted8_tag() {
        let mut bytes = Vec::from([0x02u8, 9, 0x01]);
        bytes.extend_from_slice(&[0x11; 8]);
        bytes.extend_from_slice(&[0x02, 9, 0x01]);
        bytes.extend_from_slice(&[0x22; 8]);
        assert_eq!(
            payment_id_from_extra(&bytes).unwrap(),
            Some(TxPaymentId::Encrypted8([0x11; 8])),
            "first encrypted8 duplicate must win"
        );
    }

    #[test]
    fn payment_id_from_extra_rejects_illegal_payment_id_shapes() {
        for len in [0u8, 1, 7, 8, 10, 32, 33, 34, 255] {
            let mut bytes = Vec::from([0x02u8, len]);
            bytes.resize(2 + usize::from(len), 0x5a);
            let error = payment_id_from_extra(&bytes)
                .expect_err("illegal payment-id lengths must fail closed");
            assert_eq!(
                error.kind,
                crate::error::ShlosiloErrorKind::EncodingInvalidFormat
            );
        }

        for discriminator in [0u8, 2, 0xff] {
            let mut bad_discriminator = Vec::from([0x02u8, 9, discriminator]);
            bad_discriminator.extend_from_slice(&[0x5a; 8]);
            let error = payment_id_from_extra(&bad_discriminator)
                .expect_err("a length-9 nonce without the 0x01 discriminator must fail closed");
            assert_eq!(
                error.kind,
                crate::error::ShlosiloErrorKind::EncodingInvalidFormat
            );
        }

        let mut valid_first = Vec::from([0x02u8, 9, 0x01]);
        valid_first.extend_from_slice(&[0x11; 8]);
        valid_first.extend_from_slice(&[0x02, 7]);
        valid_first.extend_from_slice(&[0x5a; 7]);
        let error = payment_id_from_extra(&valid_first)
            .expect_err("an illegal duplicate length must fail closed");
        assert_eq!(
            error.kind,
            crate::error::ShlosiloErrorKind::EncodingInvalidFormat
        );
    }

    #[test]
    fn payment_id_from_extra_rejects_plaintext_first_mixed_duplicate() {
        let mut bytes = Vec::from([0x02u8, 8]);
        bytes.extend_from_slice(&[0x11; 8]);
        bytes.extend_from_slice(&[0x02, 9, 0x01]);
        bytes.extend_from_slice(&[0x22; 8]);
        bytes.extend_from_slice(&[0x02, 33, 0x00]);
        bytes.extend_from_slice(&[0x33; 32]);
        let error = payment_id_from_extra(&bytes)
            .expect_err("plaintext-first mixed duplicates must fail closed");
        assert_eq!(
            error.kind,
            crate::error::ShlosiloErrorKind::EncodingInvalidFormat
        );
    }

    #[test]
    fn validate_tx_semantics_accepts_standard_and_subaddresses() {
        for kind in [XmrAddressKind::Standard, XmrAddressKind::Subaddress] {
            let mut storage = TestStorage::new();
            let recipient = addressed_dest(60, 1, 2, Network::MoneroMainnet, kind, None);
            let change = standard_dest(40, 3, 4);
            let tx = storage.tx(Some(source(100)), &[recipient, change.clone()], change);
            assert!(validate_tx_semantics(&tx).is_ok());
            assert!(validate_unsigned_tx(&tx, Network::MoneroMainnet).is_ok());
        }
    }

    #[test]
    fn validate_unsigned_tx_rejects_wrong_network_and_text_key_mismatch() {
        let recipient = standard_dest(60, 1, 2);
        let change = standard_dest(40, 3, 4);
        let mut storage = TestStorage::new();
        let tx = storage.tx(
            Some(source(100)),
            &[recipient.clone(), change.clone()],
            change.clone(),
        );
        assert!(validate_unsigned_tx(&tx, Network::MoneroStagenet).is_err());
        drop(tx);

        let mut wrong_text = recipient;
        wrong_text.original = standard_dest(0, 9, 9).original;
        let tx = storage.tx(Some(source(100)), &[wrong_text, change.clone()], change);
        assert!(validate_tx_semantics(&tx).is_err());
    }

    #[test]
    fn validate_unsigned_txset_accepts_empty_recipient_text_and_derives_from_keys() {
        let mut recipient = standard_dest(60, 1, 2);
        recipient.original.clear();
        // The text-only decoder still rejects an absent address string.
        assert!(validate_destination_text(&recipient, Some(Network::MoneroMainnet)).is_err());
        let change = standard_dest(40, 3, 4);
        let mut storage = TestStorage::new();
        let tx = storage.tx(Some(source(100)), &[recipient, change.clone()], change);
        // wallet2's semantic gate has no text requirement: output keys and
        // address-family flags are authoritative, with or without a network.
        assert!(validate_unsigned_tx(&tx, Network::MoneroMainnet).is_ok());
        let mut txes = [None];
        let mut tx_vec = crate::types::SliceVec::new(&mut txes);
        tx_vec.push(Some(tx)).unwrap();
        let set = UnsignedTx {
            txes: tx_vec,
            transfers: None,
        };
        assert!(validate_unsigned_txset(&set, Network::MoneroMainnet).is_ok());
    }

    #[test]
    fn validate_tx_semantics_rejects_flag_and_change_point_mismatches() {
        let recipient = standard_dest(60, 1, 2);
        let change = standard_dest(40, 3, 4);
        let mut storage = TestStorage::new();
        let mut wrong_flags = recipient.clone();
        wrong_flags.is_integrated = true;
        let tx = storage.tx(
            Some(source(100)),
            &[wrong_flags, change.clone()],
            change.clone(),
        );
        assert!(validate_tx_semantics(&tx).is_err());
        drop(tx);

        let mut bad_change = change.clone();
        bad_change.original.clear();
        bad_change.spend_public_key = [0xffu8; 32];
        let tx = storage.tx(
            Some(source(100)),
            &[recipient, bad_change.clone()],
            bad_change,
        );
        assert!(validate_tx_semantics(&tx).is_err());
    }

    #[test]
    fn validate_tx_semantics_rejects_integrated_text_marked_standard() {
        let payment_id = [0xa5u8; 8];
        let recipient = addressed_dest(
            60,
            1,
            2,
            Network::MoneroMainnet,
            XmrAddressKind::Integrated,
            Some(payment_id),
        );
        let change = standard_dest(40, 3, 4);
        let mut storage = TestStorage::new();
        let mut wrong_flags = recipient;
        wrong_flags.is_integrated = false;
        let tx = storage.tx(Some(source(100)), &[wrong_flags, change.clone()], change);
        assert!(validate_tx_semantics(&tx).is_err());
    }

    #[test]
    fn validate_tx_semantics_binds_integrated_payment_id() {
        let payment_id = [0xa5u8; 8];
        let recipient = addressed_dest(
            60,
            1,
            2,
            Network::MoneroMainnet,
            XmrAddressKind::Integrated,
            Some(payment_id),
        );
        let change = standard_dest(40, 3, 4);
        let mut storage = TestStorage::new();
        storage.set_extra(
            &TxExtra::new()
                .with_encrypted_payment_id(payment_id)
                .serialize(),
        );
        let tx = storage.tx(
            Some(source(100)),
            &[recipient.clone(), change.clone()],
            change.clone(),
        );
        assert!(validate_tx_semantics(&tx).is_ok());
        drop(tx);

        storage.set_extra(
            &TxExtra::new()
                .with_encrypted_payment_id([0xb6u8; 8])
                .serialize(),
        );
        let tx = storage.tx(
            Some(source(100)),
            &[recipient.clone(), change.clone()],
            change.clone(),
        );
        assert!(validate_tx_semantics(&tx).is_err());
        drop(tx);

        storage.set_extra(&[]);
        let tx = storage.tx(Some(source(100)), &[recipient, change.clone()], change);
        assert!(validate_tx_semantics(&tx).is_err());
    }

    #[test]
    fn validate_tx_semantics_rejects_standalone_plaintext_with_standard_recipient() {
        let mut plain8 = Vec::from([0x02u8, 8]);
        plain8.extend_from_slice(&[0x11; 8]);
        let mut plain32 = Vec::from([0x02u8, 33, 0x00]);
        plain32.extend_from_slice(&[0x22; 32]);

        for extra in [plain8, plain32] {
            let change = standard_dest(40, 3, 4);
            let mut storage = TestStorage::new();
            storage.set_extra(&extra);
            let tx = storage.tx(
                Some(source(100)),
                &[standard_dest(60, 1, 2), change.clone()],
                change,
            );
            let error = validate_tx_semantics(&tx)
                .expect_err("standalone plaintext PID must fail before semantic validation");
            assert_eq!(
                error.kind,
                crate::error::ShlosiloErrorKind::EncodingInvalidFormat
            );
        }
    }

    #[test]
    fn validate_tx_semantics_rejects_standalone_plaintext_for_integrated_address() {
        let integrated_pid = [0xa5u8; 8];
        let mut plain8 = Vec::from([0x02u8, 8]);
        plain8.extend_from_slice(&integrated_pid);
        let mut plain32 = Vec::from([0x02u8, 33, 0x00]);
        plain32.extend_from_slice(&core::array::from_fn::<u8, 32, _>(|i| i as u8));

        for extra in [plain8, plain32] {
            for keep_text in [true, false] {
                let mut recipient = addressed_dest(
                    60,
                    1,
                    2,
                    Network::MoneroMainnet,
                    XmrAddressKind::Integrated,
                    Some(integrated_pid),
                );
                if !keep_text {
                    recipient.original.clear();
                }
                let change = standard_dest(40, 3, 4);
                let mut storage = TestStorage::new();
                storage.set_extra(&extra);
                let tx = storage.tx(Some(source(100)), &[recipient, change.clone()], change);
                let error = validate_tx_semantics(&tx)
                    .expect_err("standalone plaintext PID must fail for an integrated address");
                assert_eq!(
                    error.kind,
                    crate::error::ShlosiloErrorKind::EncodingInvalidFormat
                );
            }
        }
    }

    #[test]
    fn validate_tx_semantics_rejects_encrypted_pid_with_multiple_recipients() {
        let payment_id = [0xa5u8; 8];
        let mut storage = TestStorage::new();
        storage.set_extra(
            &TxExtra::new()
                .with_encrypted_payment_id(payment_id)
                .serialize(),
        );
        let tx = storage.tx(
            Some(source(100)),
            &[
                standard_dest(30, 1, 2),
                standard_dest(30, 3, 4),
                standard_dest(40, 5, 6),
            ],
            standard_dest(40, 5, 6),
        );
        assert!(validate_tx_semantics(&tx).is_err());
    }

    #[test]
    fn validate_and_sum_tx_rejects_more_outputs_than_the_signer() {
        let mut storage = TestStorage::new();
        let outputs: Vec<TxDestinationEntry> = (0..17).map(|_| dest(1, 1, 2)).collect();
        let tx = storage.tx(Some(source(17)), &outputs, dest(0, 1, 2));
        assert!(validate_and_sum_tx(&tx).is_err());
    }

    #[test]
    fn validate_txset_semantics_rejects_cross_transaction_change_mismatch() {
        let mut first = TestStorage::new();
        let first_change = standard_dest(40, 3, 4);
        let first_tx = first.tx(
            Some(source(100)),
            &[standard_dest(60, 1, 2), first_change.clone()],
            first_change,
        );
        let mut second = TestStorage::new();
        let second_change = standard_dest(40, 5, 6);
        let second_tx = second.tx(
            Some(source(100)),
            &[standard_dest(60, 1, 2), second_change.clone()],
            second_change,
        );
        let mut txes = [None, None];
        let mut tx_vec = crate::types::SliceVec::new(&mut txes);
        tx_vec.push(Some(first_tx)).unwrap();
        tx_vec.push(Some(second_tx)).unwrap();
        let set = UnsignedTx {
            txes: tx_vec,
            transfers: None,
        };
        assert!(validate_txset_semantics(&set).is_err());
    }

    /// P6.3 real fixture plaintext (/tmp/txset_plain.bin, 1952B) — included from file
    /// Verify deserialize matches the python parsing (1 input ring16, change+dest, fee)
    #[test]
    fn deserialize_p63_fixture_plain() {
        // fixture plaintext is too large to embed — build a minimal verification from known P6.3 key values:
        // verified via the read_destination_entry unit test + known offsets (see the test below)
        // full fixture parsing lives in the integration test tests/p63_xmr_unsigned.rs (include_bytes)
        let _ = UNSIGNED_TX_PREFIX;
    }

    /// Z2.3 C3c: outcome-only parser helpers for the robustness tests (pools are
    /// macro-local; the parsed model never escapes the statement).
    macro_rules! deser_outcome {
        ($bytes:expr, $pat:pat => $ret:expr) => {{
            let mut p_txes: [Option<TxConstructionData<'_>>; 4] = core::array::from_fn(|_| None);
            let mut p_src: [Option<TxSourceEntry>; 8] = core::array::from_fn(|_| None);
            let mut p_sd =
                core::array::from_fn::<TxDestinationEntry, 8, _>(|_| TxDestinationEntry::default());
            let mut p_sel = [0usize; 16];
            let mut p_ex = [0u8; 4096];
            let mut p_de =
                core::array::from_fn::<TxDestinationEntry, 8, _>(|_| TxDestinationEntry::default());
            let mut p_su = [0u32; 16];
            match deserialize_unsigned_tx(
                $bytes,
                UnsignedTxPools {
                    txes: &mut p_txes,
                    sources: &mut p_src,
                    splitted_dsts: &mut p_sd,
                    selected_transfers: &mut p_sel,
                    extra: &mut p_ex,
                    dests: &mut p_de,
                    subaddr_indices: &mut p_su,
                },
            ) {
                $pat => $ret,
                _ => !$ret,
            }
        }};
    }
    macro_rules! deser_ok {
        ($bytes:expr) => { deser_outcome!($bytes, Ok(_) => true) };
    }
    macro_rules! deser_err {
        ($bytes:expr) => { deser_outcome!($bytes, Err(_) => true) };
    }

    /// A3a-06: a varint whose final group overflows u64 must be an error, not a silently
    /// truncated value. (10 groups of 0xff..: the 10th group may carry only bit 0.)
    #[test]
    fn read_varint_rejects_overflowing_final_group() {
        // 9 × 0xff (continuation) + 0xff: would need 70 bits → refused.
        let mut bad = [0xffu8; 10];
        bad[9] = 0xff;
        let mut off = 0usize;
        assert!(super::read_varint(&bad, &mut off).is_err());

        // u64::MAX is 9 × 0xff + 0x01 → legal.
        let mut max = [0xffu8; 10];
        max[9] = 0x01;
        let mut off = 0usize;
        assert_eq!(super::read_varint(&max, &mut off).unwrap(), u64::MAX);
    }

    /// Reader: varint, standard LEB128
    #[test]
    fn read_varint_basic() {
        let data = [0x80u8, 0xd7, 0xb0, 0xfb, 0x06]; // 1869360000
        let mut off = 0;
        assert_eq!(read_varint(&data, &mut off).unwrap(), 1869360000);
        assert_eq!(off, 5);
    }

    /// Reader: short varint
    #[test]
    fn read_varint_short() {
        let data = [0x02u8];
        let mut off = 0;
        assert_eq!(read_varint(&data, &mut off).unwrap(), 2);
        assert_eq!(off, 1);
    }

    /// Reader: out of bounds → Err
    #[test]
    fn read_overflow_rejected() {
        let data = [0x01u8];
        let mut off = 5;
        assert!(read_u32(&data, &mut off).is_err());
    }

    /// Reader: u64 LE
    #[test]
    fn read_u64_le() {
        let data = [0x0du8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let mut off = 0;
        assert_eq!(read_u64(&data, &mut off).unwrap(), 13);
    }

    /// decrypt: bad magic → Err
    #[test]
    fn decrypt_bad_magic_rejected() {
        let data = b"not the magic at all...........";
        let view = [0u8; 32];
        assert!(decrypt_unsigned_txset(data, &view).is_err());
    }

    /// decrypt: too short → Err
    #[test]
    fn decrypt_too_short_rejected() {
        let view = [0u8; 32];
        assert!(decrypt_unsigned_txset(b"Monero unsigned tx set\x05short", &view).is_err());
    }

    // ── P1-03 (audit #4): compile-time secret owner discipline ──

    /// mask (the true blinding factor) must have Drop — the anchor for the ZeroizeOnDrop erasure proof
    #[test]
    fn p103_source_mask_needs_drop() {
        assert!(core::mem::needs_drop::<SourceMask>());
        // and not Clone — secret copies must not proliferate
        static_assertions::assert_not_impl_any!(SourceMask: Clone, Copy);
    }

    /// TxSourceEntry is no longer Clone as a whole (contains the mask/kLRki secrets)
    #[test]
    fn p103_tx_source_entry_not_clone() {
        static_assertions::assert_not_impl_any!(TxSourceEntry: Clone, Copy);
        // host-side structs likewise not Clone — secrets cannot spread through the struct tree
        static_assertions::assert_not_impl_any!(TxConstructionData<'static>: Clone);
        static_assertions::assert_not_impl_any!(UnsignedTx<'static>: Clone);
    }

    /// MultisigKLRki has Drop (erases k/l/r) and is not Clone (audit #5 P1-02:
    /// serialization only needs a reference, so the Clone rationale does not hold — sensitive scalar copies must not proliferate)
    #[test]
    fn p103_multisig_klrki_needs_drop() {
        assert!(core::mem::needs_drop::<MultisigKLRki>());
        static_assertions::assert_not_impl_any!(MultisigKLRki: Clone, Copy);
    }

    /// serialize ↔ deserialize duality: 1 source / 2 dests, amount as varint.
    #[test]
    fn serialize_deserialize_roundtrip_minimal() {
        let src = TxSourceEntry {
            outputs: heapless::Vec::from_slice(&[OutputEntry {
                index: 7,
                dest: [0x11u8; 32],
                mask: [0x22u8; 32],
            }])
            .unwrap(),
            real_output: 0,
            real_out_tx_key: zeroize::Zeroizing::new([0x33u8; 32]),
            real_out_additional_tx_keys: heapless::Vec::new(),
            real_output_in_tx_index: 0,
            amount: 1000,
            rct: true,
            mask: crate::types::SecretBytes::new([0x66u8; 32]),
            multisig_kLRki: MultisigKLRki::new([0; 32], [0; 32], [0; 32], [0; 32]),
        };
        let dest = TxDestinationEntry {
            original: heapless::Vec::new(),
            amount: 900,
            spend_public_key: [0x44u8; 32],
            view_public_key: [0x55u8; 32],
            is_subaddress: false,
            is_integrated: false,
        };
        let change = TxDestinationEntry {
            original: heapless::Vec::new(),
            amount: 50,
            spend_public_key: [0x44u8; 32],
            view_public_key: [0x55u8; 32],
            is_subaddress: false,
            is_integrated: false,
        };
        let mut u_src = [None; 1];
        let mut u_src_f = crate::types::SliceVec::new(&mut u_src);
        u_src_f.push(Some(src)).unwrap();
        let mut u_sd =
            core::array::from_fn::<TxDestinationEntry, 2, _>(|_| TxDestinationEntry::default());
        let mut u_sd_f = crate::types::SliceVec::new(&mut u_sd);
        u_sd_f.push(change.clone()).unwrap();
        u_sd_f.push(dest.clone()).unwrap();
        let mut u_sel = [0usize; 1];
        let mut u_sel_f = crate::types::SliceVec::new(&mut u_sel);
        u_sel_f.push(0usize).unwrap();
        let mut u_extra: [u8; 0] = [];
        let mut u_dests: [TxDestinationEntry; 0] = [];
        let mut u_sub: [u32; 0] = [];
        let mut u_txd = [None; 1];
        let mut u_txd_f = crate::types::SliceVec::new(&mut u_txd);
        u_txd_f
            .push(Some(TxConstructionData {
                sources: u_src_f,
                change_dts: change.clone(),
                splitted_dsts: u_sd_f,
                selected_transfers: u_sel_f,
                extra: crate::types::SliceVec::new(&mut u_extra),
                unlock_time: 0,
                use_rct: 1,
                rct_config: RctConfig {
                    version: 0,
                    range_proof_type: 3,
                    bp_version: 4,
                },
                dests: crate::types::SliceVec::new(&mut u_dests),
                subaddr_account: 0,
                subaddr_indices: crate::types::SliceVec::new(&mut u_sub),
            }))
            .unwrap();
        let tx = UnsignedTx {
            txes: u_txd_f,
            transfers: None,
        };
        let bytes = serialize_unsigned_tx(&tx);
        // Z2.4d-2 twin: into-core byte-identical to the staging convenience
        let mut twin = alloc::vec![0u8; 4096];
        let twin_n = serialize_unsigned_tx_into(&tx, &mut twin).unwrap();
        assert_eq!(
            &twin[..twin_n],
            &bytes[..],
            "serialize_unsigned_tx_into twin"
        );
        let mut bp_txes: [Option<TxConstructionData<'_>>; 1] = core::array::from_fn(|_| None);
        let mut bp_src: [Option<TxSourceEntry>; 1] = core::array::from_fn(|_| None);
        let mut bp_sd =
            core::array::from_fn::<TxDestinationEntry, 2, _>(|_| TxDestinationEntry::default());
        let mut bp_sel = [0usize; 1];
        let mut bp_extra: [u8; 512] = [0u8; 512];
        let mut bp_dests: [TxDestinationEntry; 0] = [];
        let mut bp_sub: [u32; 0] = [];
        let back = deserialize_unsigned_tx(
            &bytes,
            UnsignedTxPools {
                txes: &mut bp_txes,
                sources: &mut bp_src,
                splitted_dsts: &mut bp_sd,
                selected_transfers: &mut bp_sel,
                extra: &mut bp_extra,
                dests: &mut bp_dests,
                subaddr_indices: &mut bp_sub,
            },
        )
        .expect("deserialize");
        assert_eq!(back.txes.len(), 1);
        let d = back.txes.iter().flatten().next().unwrap();
        assert_eq!(d.sources.len(), 1);
        let s0 = d.sources.iter().flatten().next().unwrap();
        assert_eq!(s0.amount, 1000);
        assert_eq!(s0.outputs[0].index, 7);
        assert_eq!(d.change_dts.amount, 50);
        assert_eq!(d.splitted_dsts[1].amount, 900);
        assert_eq!(d.rct_config.bp_version, 4);
        let bytes2 = serialize_unsigned_tx(&back);
        assert_eq!(bytes, bytes2);
    }

    /// construction_data.extra must survive parse -> re-serialize (pool #39:
    /// `SliceVec::new` resets the chunk it wraps, so filling the caller pool
    /// BEFORE the wrap silently wiped the payload and the writer re-emitted
    /// extra_len=0). Pin: a non-empty extra round-trips byte-identically and
    /// comes back out of the parse with its bytes intact.
    #[test]
    fn construction_extra_survives_parse_reserialize() {
        let src = TxSourceEntry {
            outputs: heapless::Vec::from_slice(&[OutputEntry {
                index: 7,
                dest: [0x11u8; 32],
                mask: [0x22u8; 32],
            }])
            .unwrap(),
            real_output: 0,
            real_out_tx_key: zeroize::Zeroizing::new([0x33u8; 32]),
            real_out_additional_tx_keys: heapless::Vec::new(),
            real_output_in_tx_index: 0,
            amount: 1000,
            rct: true,
            mask: crate::types::SecretBytes::new([0x66u8; 32]),
            multisig_kLRki: MultisigKLRki::new([0; 32], [0; 32], [0; 32], [0; 32]),
        };
        let dest = TxDestinationEntry {
            original: heapless::Vec::new(),
            amount: 900,
            spend_public_key: [0x44u8; 32],
            view_public_key: [0x55u8; 32],
            is_subaddress: false,
            is_integrated: false,
        };
        let mut u_src = [None; 1];
        let mut u_src_f = crate::types::SliceVec::new(&mut u_src);
        u_src_f.push(Some(src)).unwrap();
        let mut u_sd = [dest.clone()];
        let mut u_sd_f = crate::types::SliceVec::new(&mut u_sd);
        u_sd_f.push(dest.clone()).unwrap();
        let mut u_sel = [0usize; 1];
        let mut u_sel_f = crate::types::SliceVec::new(&mut u_sel);
        u_sel_f.push(0usize).unwrap();
        // non-empty extra filled THROUGH the SliceVec (the very contract whose
        // violation dropped the field)
        let mut u_extra = [0u8; 3];
        let mut u_extra_f = crate::types::SliceVec::new(&mut u_extra);
        u_extra_f.push(0x01).unwrap();
        u_extra_f.push(0x02).unwrap();
        u_extra_f.push(0x03).unwrap();
        let mut u_dests: [TxDestinationEntry; 0] = [];
        let mut u_sub: [u32; 0] = [];
        let mut u_txd = [None; 1];
        let mut u_txd_f = crate::types::SliceVec::new(&mut u_txd);
        u_txd_f
            .push(Some(TxConstructionData {
                sources: u_src_f,
                change_dts: dest.clone(),
                splitted_dsts: u_sd_f,
                selected_transfers: u_sel_f,
                extra: u_extra_f,
                unlock_time: 0,
                use_rct: 1,
                rct_config: RctConfig {
                    version: 0,
                    range_proof_type: 3,
                    bp_version: 4,
                },
                dests: crate::types::SliceVec::new(&mut u_dests),
                subaddr_account: 0,
                subaddr_indices: crate::types::SliceVec::new(&mut u_sub),
            }))
            .unwrap();
        let tx = UnsignedTx {
            txes: u_txd_f,
            transfers: None,
        };
        let bytes = serialize_unsigned_tx(&tx);
        let mut bp_txes: [Option<TxConstructionData<'_>>; 1] = core::array::from_fn(|_| None);
        let mut bp_src: [Option<TxSourceEntry>; 1] = core::array::from_fn(|_| None);
        let mut bp_sd =
            core::array::from_fn::<TxDestinationEntry, 1, _>(|_| TxDestinationEntry::default());
        let mut bp_sel = [0usize; 1];
        let mut bp_extra = [0u8; 512];
        let mut bp_dests: [TxDestinationEntry; 0] = [];
        let mut bp_sub: [u32; 0] = [];
        let back = deserialize_unsigned_tx(
            &bytes,
            UnsignedTxPools {
                txes: &mut bp_txes,
                sources: &mut bp_src,
                splitted_dsts: &mut bp_sd,
                selected_transfers: &mut bp_sel,
                extra: &mut bp_extra,
                dests: &mut bp_dests,
                subaddr_indices: &mut bp_sub,
            },
        )
        .expect("deserialize");
        let d = back.txes.iter().flatten().next().unwrap();
        assert_eq!(
            &d.extra[..],
            &[0x01, 0x02, 0x03],
            "parsed construction_data.extra must carry the wire payload (not a wiped, empty chunk)"
        );
        let bytes2 = serialize_unsigned_tx(&back);
        assert_eq!(
            bytes, bytes2,
            "parse -> re-serialize must be byte-identical incl. the extra field"
        );
    }

    /// encrypt_unsigned ↔ decrypt_unsigned duality.
    #[test]
    fn encrypt_decrypt_unsigned_roundtrip() {
        use rand_chacha::rand_core::SeedableRng;
        let mut e_txd: [Option<TxConstructionData<'_>>; 0] = [];
        let plain = serialize_unsigned_tx(&UnsignedTx {
            txes: crate::types::SliceVec::new(&mut e_txd),
            transfers: None,
        });
        let view = [0xABu8; 32];
        let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x11u8; 32]);
        let enc =
            crate::chain::xmr::signed_txset::encrypt_unsigned_txset(plain.clone(), &view, &mut rng)
                .expect("encrypt");
        let dec = decrypt_unsigned_txset(&enc, &view).expect("decrypt");
        assert_eq!(*dec, *plain);
        // Z2.4d-3: fused decrypt+parse == split path, and the plaintext scratch is wiped
        {
            let key = chacha_key_from_view_sk(
                &view,
                &mut alloc::vec![0u8; crate::types::caps::SIGN_WS_CN_SCRATCH],
            )
            .unwrap();
            let mut scratch = alloc::vec![0u8; enc.len()];
            scratch.fill(0xEE); // sentinel: wiped region must not retain it
            let mut u_t = [None; 1];
            let mut u_src = [None; 1];
            let mut u_sd =
                core::array::from_fn::<TxDestinationEntry, 2, _>(|_| TxDestinationEntry::default());
            let mut u_sel = [0usize; 1];
            let mut u_extra = [0u8; 64];
            let mut u_dests: [TxDestinationEntry; 0] = [];
            let mut u_sub: [u32; 0] = [];
            let fused = decrypt_and_parse_unsigned_tx(
                &enc,
                &view,
                &key,
                &mut scratch,
                UnsignedTxPools {
                    txes: &mut u_t,
                    sources: &mut u_src,
                    splitted_dsts: &mut u_sd,
                    selected_transfers: &mut u_sel,
                    extra: &mut u_extra,
                    dests: &mut u_dests,
                    subaddr_indices: &mut u_sub,
                },
            )
            .expect("fused decrypt_and_parse");
            assert_eq!(fused.txes.len(), 0); // same empty-txes shape as `plain`
            assert!(
                scratch.iter().all(|&b| b == 0),
                "plaintext scratch not wiped"
            );
        }
    }

    /// Audit #12 P1-02 API gate: the owner types for plaintext/ciphertext/CN key must carry
    /// Drop zeroes (Zeroizing); error paths and early returns are covered by Drop.
    #[test]
    fn plaintext_owner_types_have_drop() {
        assert!(core::mem::needs_drop::<zeroize::Zeroizing<Vec<u8>>>());
        assert!(core::mem::needs_drop::<zeroize::Zeroizing<[u8; 32]>>());
    }

    // ============ Audit #12 P1-03: parser resource budget bounds ============

    /// read_count physical feasibility bound (pure helper tested directly; final state of #6 re-review P2-01 —
    /// no reliance on timing/allocation observation): reject whenever count > remaining/min_elem.
    #[test]
    fn read_count_physical_feasibility_boundaries() {
        // count=1, 19 bytes remain after varint, min_elem=10 → 1 ≤ 19/10=1, feasible
        let data = [1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut off = 0usize;
        assert_eq!(read_count(&data, &mut off, 10).unwrap(), 1);
        // count=2, 9 bytes remain after varint, min_elem=5 → 2 > 9/5=1 → reject
        let data2 = [2u8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut off2 = 0usize;
        assert!(read_count(&data2, &mut off2, 5).is_err());
        // min_elem=0 defense (no panic; lesson from #7 P2-01): count=9, 9 remain, treated as 1 → 9 ≤ 9
        let data3 = [9u8, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut off3 = 0usize;
        assert_eq!(read_count(&data3, &mut off3, 0).unwrap(), 9);
        // u64::MAX count → usize::try_from rejects on 32-bit / physically-infeasible check rejects on 64-bit
        let huge = {
            // LEB128 of u64::MAX
            [0xffu8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]
        };
        let mut off4 = 0usize;
        assert!(read_count(&huge, &mut off4, 1).is_err());
    }

    /// Entry total budget: plaintext > UNSIGNED_TXSET_MAX_PLAIN_LEN (16384) rejected before allocation.
    #[test]
    fn entry_total_budget_rejects_oversize() {
        let big = alloc::vec![0u8; UNSIGNED_TXSET_MAX_PLAIN_LEN + 1];
        assert!(deser_err!(&big));
        // in-bounds shapes (empty txset is legal) must not be wrongly rejected
        let ok = alloc::vec![2u8, 0];
        assert!(deser_ok!(&ok));
    }

    /// Entry total budget lower-bound positive case (audit #14 §4.1): exactly MAX=16384B is acceptable.
    /// The trailing transfers segment is tolerated for the display layer; it can be built with version=2 + txes_len=0 + padding.
    /// The total-budget dimension is now closed on all four sides: empty txset accepted / MAX accepted / MAX+1 rejected / huge varint rejected.
    #[test]
    fn entry_total_budget_max_exact_accepted() {
        let mut w = alloc::vec![2u8, 0]; // version=2 + txes_len=0
        w.resize(UNSIGNED_TXSET_MAX_PLAIN_LEN, 0x41);
        assert_eq!(w.len(), UNSIGNED_TXSET_MAX_PLAIN_LEN);
        assert!(deser_ok!(&w), "MAX exact must be accepted");
    }

    /// Malicious corpus: legal version=2 + huge txes count → physical feasibility
    /// rejected before with_capacity (hostile but structurally valid wire; release-blocking acceptance).
    #[test]
    fn malicious_huge_txes_count_rejected_pre_alloc() {
        // version=2(1B) + txes_len = u64::MAX LEB128(10B)
        let mut wire = alloc::vec![2u8];
        wire.extend_from_slice(&[0xffu8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]);
        assert!(deser_err!(&wire));
        // secondary extreme: within budget but physically infeasible (60000 × 100B >> 16KiB budget)
        let mut wire2 = alloc::vec![2u8];
        // LEB128 of 60000 = 0xF0 0xD4 0x03
        wire2.extend_from_slice(&[0xf0, 0xd4, 0x03]);
        assert!(deser_err!(&wire2));
    }

    // ── P1-01 (audit #13): legal minimum wire bounds (bd7cf3b regression-fix acceptance) ──

    /// Minimal legal TxConstructionData wire with zero sources/dests (90B, accounted field by field
    /// see the MIN_TX_CONSTRUCTION_DATA_WIRE comment).
    fn min_tx_construction_data_wire() -> alloc::vec::Vec<u8> {
        let mut d = alloc::vec::Vec::new();
        d.push(0); // sources_len = 0
                   // change_dts destination minimum 68B
        d.push(0); // original_len = 0
        d.push(0); // amount varint 0
        d.extend_from_slice(&[0u8; 32]); // spend_public_key
        d.extend_from_slice(&[0u8; 32]); // view_public_key
        d.push(0); // is_subaddress
        d.push(0); // is_integrated
        d.push(0); // splitted_dsts_len = 0
        d.push(0); // selected_len = 0
        d.push(0); // extra_len = 0
        d.extend_from_slice(&[0u8; 8]); // unlock_time u64
        d.push(0); // use_rct u8
        d.push(1); // version varint 1
        d.push(0); // range_proof_type varint 0
        d.push(0); // bp_version varint 0
        d.push(0); // dests_len = 0
        d.extend_from_slice(&[0, 0, 0, 0]); // subaddr_account u32
        d.push(0); // subaddr_indices_len = 0
        d
    }

    /// Top-level wire assembly: version=2 + txes_len + body.
    fn top_wire(txes_len: u8, body: &[u8]) -> alloc::vec::Vec<u8> {
        let mut w = alloc::vec![2u8, txes_len];
        w.extend_from_slice(body);
        w
    }

    /// The legal minimum must be accepted (audit #13 P1-01: bd7cf3b's 100B lower bound wrongly rejected this shape).
    #[test]
    fn a13_min_legal_wire_accepted() {
        let wire = top_wire(1, &min_tx_construction_data_wire()); // 92B
        assert_eq!(wire.len(), 92);
        let mut p_txes: [Option<TxConstructionData<'_>>; 4] = core::array::from_fn(|_| None);
        let mut p_src: [Option<TxSourceEntry>; 4] = core::array::from_fn(|_| None);
        let mut p_sd =
            core::array::from_fn::<TxDestinationEntry, 4, _>(|_| TxDestinationEntry::default());
        let mut p_sel = [0usize; 4];
        let mut p_ex = [0u8; 256];
        let mut p_de =
            core::array::from_fn::<TxDestinationEntry, 4, _>(|_| TxDestinationEntry::default());
        let mut p_su = [0u32; 4];
        let tx = deserialize_unsigned_tx(
            &wire,
            UnsignedTxPools {
                txes: &mut p_txes,
                sources: &mut p_src,
                splitted_dsts: &mut p_sd,
                selected_transfers: &mut p_sel,
                extra: &mut p_ex,
                dests: &mut p_de,
                subaddr_indices: &mut p_su,
            },
        )
        .expect("legal minimal wire must parse");
        assert_eq!(tx.txes.len(), 1);
        let t0 = tx.txes.iter().flatten().next().unwrap();
        assert!(t0.sources.is_empty());
        assert!(t0.dests.is_empty());
    }

    /// Fuzz smoke regression (2026-09-25, crash-91cc406b class): the extra_len
    /// claim must be bounds-checked against the INPUT before slicing — a claim
    /// larger than the remaining wire must Err, never a range panic. (The pre-fix
    /// code checked the claim against the pool and then sliced the input
    /// unchecked.) extra_len sits at body offset 71 in the minimal wire.
    #[test]
    fn a13_inflated_extra_len_rejected() {
        let mut body = min_tx_construction_data_wire();
        body[71] = 200; // claims 200B of tx extra; only 18B remain
        let wire = top_wire(1, &body);
        assert!(deser_err!(&wire));
    }

    /// Parser total-function invariant (fuzz smoke class): every prefix of a
    /// legal wire must yield Ok/Err — never a panic at any cut.
    #[test]
    fn a13_prefix_totality_no_panic() {
        let wire = top_wire(1, &min_tx_construction_data_wire());
        for cut in 0..=wire.len() {
            let _ = deser_outcome!(&wire[..cut], Ok(_) => true);
        }
    }

    /// Pool-side overload contract (fuzz 2026-09-25): an input-feasible demand
    /// larger than the remaining POOL must yield Err(BufferTooSmall) — never a
    /// split_at_mut panic. subaddr_indices_len sits at body offset 89 here.
    #[test]
    fn a13_pool_over_demand_is_err() {
        let mut body = min_tx_construction_data_wire();
        body[89] = 1; // one subaddr index
        body.push(0); // its varint
        let wire = top_wire(1, &body);
        let mut p_txes: [Option<TxConstructionData<'_>>; 1] = core::array::from_fn(|_| None);
        let mut p_src: [Option<TxSourceEntry>; 0] = [];
        let mut p_sd: [TxDestinationEntry; 0] = [];
        let mut p_sel = [0usize; 0];
        let mut p_ex = [0u8; 0];
        let mut p_de: [TxDestinationEntry; 0] = [];
        let mut p_su = [0u32; 0]; // demand is 1, pool is 0
        let r = deserialize_unsigned_tx(
            &wire,
            UnsignedTxPools {
                txes: &mut p_txes,
                sources: &mut p_src,
                splitted_dsts: &mut p_sd,
                selected_transfers: &mut p_sel,
                extra: &mut p_ex,
                dests: &mut p_de,
                subaddr_indices: &mut p_su,
            },
        );
        assert!(matches!(
            r,
            Err(e) if e.kind == crate::error::ShlosiloErrorKind::BufferTooSmall
        ));
    }

    /// 89B remaining (< the 90 lower bound) with count=1 must be rejected — the lower bound still applies.
    #[test]
    fn a13_below_min_rejected() {
        let body = min_tx_construction_data_wire();
        let truncated = &body[..body.len() - 1]; // 89B
        let wire = top_wire(1, truncated);
        assert!(deser_err!(&wire));
    }

    /// count=2 but only 92B remain < 2×90=180 → physically infeasible, rejected (the count upper bound still applies).
    #[test]
    fn a13_count2_infeasible_rejected() {
        let body = min_tx_construction_data_wire();
        let wire = top_wire(2, &body); // 90B remain, 2 > 90/90=1 → reject
        assert!(deser_err!(&wire));
    }

    /// Two minimal legal transactions (180B remaining at top level) must be accepted — the multi-tx boundary.
    #[test]
    fn a13_two_min_txes_accepted() {
        let body = min_tx_construction_data_wire();
        let mut both = body.clone();
        both.extend_from_slice(&body);
        let wire = top_wire(2, &both); // 180B remain, 2 ≤ 180/90=2 → OK
        let mut p_txes: [Option<TxConstructionData<'_>>; 4] = core::array::from_fn(|_| None);
        let mut p_src: [Option<TxSourceEntry>; 4] = core::array::from_fn(|_| None);
        let mut p_sd =
            core::array::from_fn::<TxDestinationEntry, 4, _>(|_| TxDestinationEntry::default());
        let mut p_sel = [0usize; 4];
        let mut p_ex = [0u8; 512];
        let mut p_de =
            core::array::from_fn::<TxDestinationEntry, 4, _>(|_| TxDestinationEntry::default());
        let mut p_su = [0u32; 4];
        let tx = deserialize_unsigned_tx(
            &wire,
            UnsignedTxPools {
                txes: &mut p_txes,
                sources: &mut p_src,
                splitted_dsts: &mut p_sd,
                selected_transfers: &mut p_sel,
                extra: &mut p_ex,
                dests: &mut p_de,
                subaddr_indices: &mut p_su,
            },
        )
        .expect("two minimal txes must parse");
        assert_eq!(tx.txes.len(), 2);
    }

    #[test]
    fn unsigned_writer_rejects_source_holes_before_any_write() {
        let mut storage = TestStorage::new();
        let mut construction = storage.tx(None, &[], TxDestinationEntry::default());
        construction.sources.push(None).unwrap();
        let mut txes = [None];
        let mut slots = crate::types::SliceVec::new(&mut txes);
        slots.push(Some(construction)).unwrap();
        let unsigned = UnsignedTx {
            txes: slots,
            transfers: None,
        };
        let mut buf = [0xaa; 64];
        {
            let mut sink = crate::types::push::SinkCursor::new(&mut buf);
            let err = write_unsigned_tx(&unsigned, &mut sink).expect_err("source hole");
            assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat);
            assert_eq!(
                sink.pos(),
                0,
                "source hole must be rejected before version/count"
            );
        }
        assert!(buf.iter().all(|&byte| byte == 0xaa));
    }

    #[test]
    fn unsigned_writer_rejects_tx_holes_before_any_write() {
        let mut txes = [None];
        let mut slots = crate::types::SliceVec::new(&mut txes);
        slots.push(None).unwrap();
        let unsigned = UnsignedTx {
            txes: slots,
            transfers: None,
        };
        let mut buf = [0xaa; 64];
        {
            let mut sink = crate::types::push::SinkCursor::new(&mut buf);
            let err = write_unsigned_tx(&unsigned, &mut sink).expect_err("tx hole");
            assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat);
            assert_eq!(
                sink.pos(),
                0,
                "tx hole must be rejected before version/count"
            );
        }
        assert!(buf.iter().all(|&byte| byte == 0xaa));
    }
}
