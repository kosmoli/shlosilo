//! Monero Transaction full serialization (Phase 5 v9.5 Phase A)
//!
//! Implements:
//! - XMR tx structure: `Transaction` / `TransactionPrefix` / `TxInput` / `TxOutput` / `extra`
//! - tx serialization (varint encoding)
//! - Round-trip tests
//! - Key image construction (reuses the v8 CLSAG `derive_key_image`)
//!
//! **Not implemented (later in Phase B + C)**:
//! - RingCT signatures (rctSigBase + rctSigPrunable) — Phase B
//! - Bulletproofs+ generation — Phase B
//! - CLSAG sign integration — Phase B
//! - encrypted_amounts (epee) — Phase B
//! - End-to-end construct → sign → serialize → verify — Phase C
//!
//! ## Algorithm
//!
//! Monero tx format (BIP-style v2, post hard-fork):
//! ```text
//! TransactionPrefix {
//!   u8 version,         // always 2
//!   varint unlock_time,
//!   varint input_count,
//!   TxInput[input_count] {
//!     key_offsets: relative_output_indexes,  // ring members
//!     key_image: 32 bytes
//!   },
//!   varint output_count,
//!   TxOutput[output_count] {
//!     amount: u64,     // 0 for RingCT
//!     type: u8,        // 0x02 for TxOutToTaggedKey, 0x03 for TxOutToKey
//!     stealth_address: 32 bytes
//!   },
//!   varint extra_size,
//!   extra_bytes,
//! }
//! + rct_signatures: { type, txnFee, pseudoOuts, ... }
//! ```
//!
//! **Note**: shlosilo implements version=2 only (RingCT mandatory). Pre-RingCT (version=1) has been deprecated on mainnet.
//!
//! **Reference**: <https://github.com/monero-project/monero/blob/master/src/cryptonote_basic/cryptonote_format_utils.cpp>

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;
// Alloc surface: consumers behind alloc-fallback / cfg(test).
#[cfg(any(feature = "alloc-fallback", test))]
use alloc::vec::Vec;

use crate::chain::xmr::clsag::derive_key_image;
use crate::curve_primitive::ed25519::{scalar_to_secret_bytes, Ed25519Scalar as ShlosiloScalar};
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::types::caps::{RING_MAX, TX_EXTRA_NONCE_MAX, TX_EXTRA_PUBKEYS_MAX};
use monero_ed25519::{CompressedPoint, Scalar};

/// XMR tx version: 2 = RingCT (post-fork, only valid in mainnet)
pub const TX_VERSION: u8 = 2;

/// P1-02 discipline (2026-09-24 T-01): wire u64 -> usize fallible conversion —
/// silently truncating `as usize` on 32-bit targets would desync the parser.
fn wire_len(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))
}

/// Monero tx input (ring member + key image)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxInput {
    /// ring members' offsets (relative to actual spend)
    /// Z2.3 (2026-09-24, option 2): leaf collection, protocol-hard cap RING_MAX.
    pub key_offsets: heapless::Vec<u64, RING_MAX>,
    /// key image (32 bytes, Ed25519 compressed point)
    pub key_image: [u8; 32],
}

impl TxInput {
    /// Empty input: no key offsets, zeroed key image. Const so static/workspace
    /// provisioning can spell "initialised" without an allocator.
    pub const EMPTY: Self = Self {
        key_offsets: heapless::Vec::new(),
        key_image: [0u8; 32],
    };

    /// Construct a RingCT `txin_to_key` input.
    pub fn new(key_offsets: heapless::Vec<u64, RING_MAX>, key_image: [u8; 32]) -> Self {
        Self {
            key_offsets,
            key_image,
        }
    }

    /// Exact serialized length (pairs with `serialize_into`).
    pub fn serialized_len(&self) -> usize {
        2 + monero_varint_len(self.key_offsets.len() as u64)
            + self
                .key_offsets
                .iter()
                .map(|o| monero_varint_len(*o))
                .sum::<usize>()
            + 32
    }

    /// Serialize into a caller buffer (Z2.4d C-class). Byte-identical to `serialize`.
    pub fn serialize_into(&self, out: &mut [u8], n: &mut usize) -> Result<()> {
        use crate::types::push::push_slice;
        push_slice(out, n, &[0x02])?; // txin_to_key variant tag
        monero_encode_varint_at(out, n, 0)?; // RingCT input amount
        monero_encode_varint_at(out, n, self.key_offsets.len() as u64)?;
        for offset in &self.key_offsets {
            monero_encode_varint_at(out, n, *offset)?;
        }
        push_slice(out, n, &self.key_image)
    }

    /// Serialize a `txin_to_key` input as it appears in a transaction prefix.
    ///
    /// - variant tag `0x02`
    /// - varint amount (`0` for RingCT v2 transactions)
    /// - varint key_offsets.len
    /// - varint key_offsets[i]
    /// - 32 bytes key_image
    ///
    /// Test/legacy convenience (allocates). Production writes through `serialize_into`.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x02); // txin_to_key variant tag
        monero_encode_varint(&mut out, 0); // RingCT input amount
        monero_encode_varint(&mut out, self.key_offsets.len() as u64);
        for offset in &self.key_offsets {
            monero_encode_varint(&mut out, *offset);
        }
        out.extend_from_slice(&self.key_image);
        out
    }

    pub fn deserialize(bytes: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= bytes.len() || bytes[*pos] != 0x02 {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        *pos += 1;
        let amount = monero_decode_varint(bytes, pos)?;
        if amount != 0 {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let n = monero_decode_varint(bytes, pos)?;
        // Z2.3 (2026-09-24, option 2): leaf cap RING_MAX (protocol-hard) — over-cap
        // ring offsets are consensus-invalid; explicit Err, never truncation.
        let mut key_offsets: heapless::Vec<u64, RING_MAX> = heapless::Vec::new();
        for _ in 0..n {
            key_offsets
                .push(monero_decode_varint(bytes, pos)?)
                .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
        }
        if *pos + 32 > bytes.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let mut key_image = [0u8; 32];
        key_image.copy_from_slice(&bytes[*pos..*pos + 32]);
        *pos += 32;
        Ok(Self {
            key_offsets,
            key_image,
        })
    }
}

/// TxOut type (BIP format, used in TransactionOutput)
pub mod out_type {
    /// Legacy (pre-RingCT, deprecated)
    pub const TX_OUT_GEN: u8 = 0x00;
    /// TxOutToKey: standard stealth output (RingCT compatible)
    pub const TX_OUT_TO_KEY: u8 = 0x02;
    /// TxOutToTaggedKey: tagged-key output (subaddress)
    pub const TX_OUT_TO_TAGGED_KEY: u8 = 0x03;
}

/// Monero tx output (stealth address + amount)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutput {
    /// amount (0 for RingCT — actual amount hidden in encrypted_amounts)
    pub amount: u64,
    /// output type (see `out_type`)
    pub output_type: u8,
    /// stealth address / tagged key (32 bytes Ed25519 compressed point)
    pub stealth_address: [u8; 32],
    /// view tag (1 byte when type 0x03; None for type 0x02)
    pub view_tag: Option<u8>,
}

impl TxOutput {
    /// Construct a P2WPKH-style output
    pub fn new(amount: u64, stealth_address: [u8; 32]) -> Self {
        Self {
            amount,
            output_type: out_type::TX_OUT_TO_KEY,
            stealth_address,
            view_tag: None,
        }
    }

    /// Construct a tagged-key output (with view tag)
    pub fn new_tagged(amount: u64, stealth_address: [u8; 32], view_tag: u8) -> Self {
        Self {
            amount,
            output_type: out_type::TX_OUT_TO_TAGGED_KEY,
            stealth_address,
            view_tag: Some(view_tag),
        }
    }

    /// Exact serialized length (pairs with `serialize_into`).
    pub fn serialized_len(&self) -> usize {
        monero_varint_len(self.amount)
            + 1
            + 32
            + usize::from(self.output_type == out_type::TX_OUT_TO_TAGGED_KEY)
    }

    /// Serialize into a caller buffer (Z2.4d C-class). Byte-identical to `serialize`.
    pub fn serialize_into(&self, out: &mut [u8], n: &mut usize) -> Result<()> {
        use crate::types::push::{push_byte, push_slice};
        monero_encode_varint_at(out, n, self.amount)?;
        push_byte(out, n, self.output_type)?;
        push_slice(out, n, &self.stealth_address)?;
        if self.output_type == out_type::TX_OUT_TO_TAGGED_KEY {
            push_byte(out, n, self.view_tag.unwrap_or(0))?;
        }
        Ok(())
    }

    /// Serialize the output (official binary_archive: amount is a VARINT, not 8B LE)
    ///
    /// - varint(amount) + type + stealth_address [+ view_tag]
    ///
    /// Test/legacy convenience (allocates). Production writes through `serialize_into`.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        monero_encode_varint(&mut out, self.amount);
        out.push(self.output_type);
        out.extend_from_slice(&self.stealth_address);
        if self.output_type == out_type::TX_OUT_TO_TAGGED_KEY {
            out.push(self.view_tag.unwrap_or(0));
        }
        out
    }

    pub fn deserialize(bytes: &[u8], pos: &mut usize) -> Result<Self> {
        let amount = monero_decode_varint(bytes, pos)?;
        // T-01-class hardening (found by fuzz smoke 2026-09-25): every field read
        // is bounds-checked before indexing/slicing — a truncated wire must Err,
        // never a range panic (panic=abort on device = DoS).
        if *pos >= bytes.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let output_type = bytes[*pos];
        *pos += 1;
        if *pos + 32 > bytes.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let mut stealth_address = [0u8; 32];
        stealth_address.copy_from_slice(&bytes[*pos..*pos + 32]);
        *pos += 32;
        let view_tag = if output_type == out_type::TX_OUT_TO_TAGGED_KEY {
            if *pos >= bytes.len() {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            let t = bytes[*pos];
            *pos += 1;
            Some(t)
        } else {
            None
        };
        Ok(Self {
            amount,
            output_type,
            stealth_address,
            view_tag,
        })
    }
}

/// extra field (BIP format, Monero protocol set)
///
/// Monero v0.18.5.1's wallet2 creation path rejects standalone plaintext
/// payment IDs. This model keeps only the supported encrypted 8-byte PID
/// (`0x02 || 0x09 || 0x01 || enc8`); raw `tx_extra_nonce` fields (tag `0x05`)
/// remain independent and unchanged.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TxExtra {
    /// tx public key (transaction extra field tag 0x01, length 32)
    pub tx_pub_key: Option<[u8; 32]>,
    /// additional public keys (tag 0x04, each varint length + 32 bytes)
    /// Z2.3 (2026-09-24, option 2): leaf cap TX_EXTRA_PUBKEYS_MAX (soft, Err on overflow).
    pub additional_pub_keys: heapless::Vec<[u8; 32], TX_EXTRA_PUBKEYS_MAX>,
    /// Encrypted payment ID (extra nonce: tag 0x02, length 9 = 0x01 || enc[8]).
    pub encrypted_payment_id: Option<[u8; 8]>,
    /// nonce (raw bytes, optional field)
    /// Z2.3 (2026-09-24, option 2): leaf cap TX_EXTRA_NONCE_MAX (soft, Err on overflow).
    pub nonce: Option<heapless::Vec<u8, TX_EXTRA_NONCE_MAX>>,
}

impl TxExtra {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_tx_pub_key(mut self, pk: [u8; 32]) -> Self {
        self.tx_pub_key = Some(pk);
        self
    }

    pub fn with_additional_pub_key(mut self, pk: [u8; 32]) -> Result<Self> {
        self.additional_pub_keys
            .push(pk)
            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
        Ok(self)
    }

    pub fn with_encrypted_payment_id(mut self, enc: [u8; 8]) -> Self {
        self.encrypted_payment_id = Some(enc);
        self
    }

    /// Exact serialized length (pairs with `serialize_into`).
    pub fn serialized_len(&self) -> usize {
        let mut len = 0usize;
        if self.tx_pub_key.is_some() {
            len += 1 + 32;
        }
        if !self.additional_pub_keys.is_empty() {
            len += 1
                + monero_varint_len(self.additional_pub_keys.len() as u64)
                + 32 * self.additional_pub_keys.len();
        }
        if self.encrypted_payment_id.is_some() {
            len += 3 + 8;
        }
        if let Some(n) = &self.nonce {
            len += 1 + monero_varint_len(n.len() as u64) + n.len();
        }
        len
    }

    /// Serialize into a caller buffer (Z2.4d C-class). Byte-identical to `serialize`.
    pub fn serialize_into(&self, out: &mut [u8], n: &mut usize) -> Result<()> {
        use crate::types::push::{push_byte, push_slice};
        if let Some(pk) = &self.tx_pub_key {
            push_byte(out, n, 0x01)?;
            push_slice(out, n, pk)?;
        }
        if !self.additional_pub_keys.is_empty() {
            push_byte(out, n, 0x04)?;
            monero_encode_varint_at(out, n, self.additional_pub_keys.len() as u64)?;
            for pk in &self.additional_pub_keys {
                push_slice(out, n, pk)?;
            }
        }
        if let Some(enc) = &self.encrypted_payment_id {
            push_slice(out, n, &[0x02, 9, 0x01])?;
            push_slice(out, n, enc)?;
        }
        if let Some(nb) = &self.nonce {
            push_byte(out, n, 0x05)?;
            monero_encode_varint_at(out, n, nb.len() as u64)?;
            push_slice(out, n, nb)?;
        }
        Ok(())
    }

    /// Test/legacy convenience (allocates). Production writes through `serialize_into`.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // tx_pub_key: tag 0x01 + 32B raw (official tx_extra_pub_key has no length field)
        if let Some(pk) = &self.tx_pub_key {
            out.push(0x01);
            out.extend_from_slice(pk);
        }
        // additional_pub_keys: tag 0x04 + varint count + N×32B (FIELD(vector) carries a count)
        if !self.additional_pub_keys.is_empty() {
            out.push(0x04);
            monero_encode_varint(&mut out, self.additional_pub_keys.len() as u64);
            for pk in &self.additional_pub_keys {
                out.extend_from_slice(pk);
            }
        }
        // Supported payment ID: encrypted 0x01 || enc[8]. Monero v0.18.5.1
        // rejects standalone plaintext 8/32-byte IDs, so no other 0x02 shape
        // is serialized.
        if let Some(enc) = &self.encrypted_payment_id {
            out.push(0x02);
            out.push(9);
            out.push(0x01);
            out.extend_from_slice(enc);
        }
        // nonce (tag 0x05, varint len, raw bytes)
        if let Some(n) = &self.nonce {
            out.push(0x05);
            monero_encode_varint(&mut out, n.len() as u64);
            out.extend_from_slice(n);
        }
        out
    }

    pub fn deserialize(bytes: &[u8], pos: &mut usize) -> Result<Self> {
        let mut extra = Self::new();
        let mut payment_id_seen = false;
        while *pos < bytes.len() {
            let tag = bytes[*pos];
            *pos += 1;
            // Official format: 32B bare key directly after tx_extra_pub_key(0x01), no length field;
            // the other fields have a varint length prefix
            if tag == 0x01 {
                if *pos + 32 > bytes.len() {
                    return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
                }
                // A3a-07 (external audit 2026-11-19), settled against the reference: a repeat
                // of this tag is **not** an error — monero's `parse_tx_extra` simply collects
                // every field, and `get_tx_pub_key_from_extra` selects by index through
                // `find_tx_extra_field_by_type(fields, out, index = 0)` (i.e. the FIRST match).
                // This reader used to overwrite, so with two `0x01` fields it kept the last one
                // and disagreed with every wallet reading the same bytes. First wins now.
                if extra.tx_pub_key.is_none() {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&bytes[*pos..*pos + 32]);
                    extra.tx_pub_key = Some(pk);
                }
                *pos += 32;
                continue;
            }
            // P0-01-class hardening (2026-09-24 T-01): fallible u64 -> usize +
            // checked_add — a wire u64::MAX must yield Err, never an
            // addition-overflow panic (panic=abort on device = DoS) or a wrapped
            // bounds check followed by a slice panic. `len` is a byte length for
            // every tag except 0x04 (key count, bounded precisely in that arm).
            let len = wire_len(monero_decode_varint(bytes, pos)?)?;
            if (*pos)
                .checked_add(len)
                .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?
                > bytes.len()
            {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            match tag {
                0x04 => {
                    // additional_pub_keys: len is the **key count** (FIELD(vector)'s count), not a byte count
                    let keys_bytes = len.checked_mul(32).ok_or_else(|| {
                        ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
                    })?;
                    if (*pos).checked_add(keys_bytes).ok_or_else(|| {
                        ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
                    })? > bytes.len()
                    {
                        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
                    }
                    for _ in 0..len {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&bytes[*pos..*pos + 32]);
                        extra
                            .additional_pub_keys
                            .push(pk)
                            .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
                        *pos += 32;
                    }
                }
                0x02 => {
                    // Monero v0.18.5.1's wallet2 creation path rejects
                    // standalone plaintext PIDs. Accept only 0x01 || enc[8];
                    // validate every duplicate but keep wallet2's
                    // first-matching-field selection.
                    if len != 9 || bytes[*pos] != 0x01 {
                        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
                    }
                    if !payment_id_seen {
                        let mut enc = [0u8; 8];
                        enc.copy_from_slice(&bytes[*pos + 1..*pos + 9]);
                        extra.encrypted_payment_id = Some(enc);
                        payment_id_seen = true;
                    }
                    *pos += len;
                }
                0x05 => {
                    let data = heapless::Vec::from_slice(&bytes[*pos..*pos + len])
                        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
                    extra.nonce = Some(data);
                    *pos += len;
                }
                // unknown tag — skip
                _ => {
                    *pos += len;
                }
            }
        }
        Ok(extra)
    }
}

/// Monero transaction prefix (BIP format, before RCT signatures)
/// Z5.3 H-cut: fixed-capacity input/output backing (was Vec) — the prefix
/// owns sized storage on both the sign and deserialize paths; over-cap is an
/// explicit Err (G1). The logical lengths drive serialization.
pub const PREFIX_INPUTS_MAX: usize = crate::limits::XMR_INPUTS_MAX;
pub const PREFIX_OUTPUTS_MAX: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionPrefix {
    /// version (always 2)
    pub version: u8,
    /// unlock_time (block height or timestamp; 0 = no lock)
    pub unlock_time: u64,
    /// inputs
    pub inputs: [TxInput; PREFIX_INPUTS_MAX],
    pub inputs_len: usize,
    /// outputs
    pub outputs: [TxOutput; PREFIX_OUTPUTS_MAX],
    pub outputs_len: usize,
    /// extra field
    pub extra: TxExtra,
}

impl TransactionPrefix {
    pub fn new(
        unlock_time: u64,
        inputs: &[TxInput],
        outputs: &[TxOutput],
        extra: TxExtra,
    ) -> Result<Self> {
        if inputs.len() > PREFIX_INPUTS_MAX || outputs.len() > PREFIX_OUTPUTS_MAX {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let mut inputs_arr =
            core::array::from_fn(|_| TxInput::new(heapless::Vec::new(), [0u8; 32]));
        let mut outputs_arr = core::array::from_fn(|_| TxOutput::new_tagged(0, [0u8; 32], 0));
        inputs_arr[..inputs.len()].clone_from_slice(inputs);
        outputs_arr[..outputs.len()].clone_from_slice(outputs);
        Ok(Self::new_raw(
            unlock_time,
            inputs_arr,
            inputs.len(),
            outputs_arr,
            outputs.len(),
            extra,
        ))
    }

    fn new_raw(
        unlock_time: u64,
        inputs: [TxInput; PREFIX_INPUTS_MAX],
        inputs_len: usize,
        outputs: [TxOutput; PREFIX_OUTPUTS_MAX],
        outputs_len: usize,
        extra: TxExtra,
    ) -> Self {
        Self {
            version: TX_VERSION,
            unlock_time,
            inputs,
            inputs_len,
            outputs,
            outputs_len,
            extra,
        }
    }

    /// Exact serialized length (pairs with `serialize_into`).
    ///
    /// A3a-20 (external audit 2026-11-19): the sums used to run over the whole backing arrays
    /// while the count prefixes and `serialize_into` use `inputs_len` / `outputs_len`. A pool
    /// that still holds stale entries past the logical length therefore made this over-report
    /// (a caller sizing a buffer from it gets a harmless oversized buffer, but the number was
    /// simply wrong, and the reverse — an under-report — is the shape that overflows).
    pub fn serialized_len(&self) -> usize {
        1 + monero_varint_len(self.unlock_time)
            + monero_varint_len(self.inputs_len as u64)
            + self.inputs[..self.inputs_len]
                .iter()
                .map(|i| i.serialized_len())
                .sum::<usize>()
            + monero_varint_len(self.outputs_len as u64)
            + self.outputs[..self.outputs_len]
                .iter()
                .map(|o| o.serialized_len())
                .sum::<usize>()
            + monero_varint_len(self.extra.serialized_len() as u64)
            + self.extra.serialized_len()
    }

    /// Serialize into a caller buffer (Z2.4d C-class). Byte-identical to `serialize`.
    pub fn serialize_into(&self, out: &mut [u8], n: &mut usize) -> Result<()> {
        use crate::types::push::push_byte;
        push_byte(out, n, self.version)?;
        monero_encode_varint_at(out, n, self.unlock_time)?;
        monero_encode_varint_at(out, n, self.inputs_len as u64)?;
        for input in self.inputs[..self.inputs_len].iter() {
            input.serialize_into(out, n)?;
        }
        monero_encode_varint_at(out, n, self.outputs_len as u64)?;
        for output in self.outputs[..self.outputs_len].iter() {
            output.serialize_into(out, n)?;
        }
        monero_encode_varint_at(out, n, self.extra.serialized_len() as u64)?;
        self.extra.serialize_into(out, n)?;
        Ok(())
    }

    /// Test/legacy convenience (allocates). Production writes through `serialize_into`.
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.version);
        monero_encode_varint(&mut out, self.unlock_time);
        monero_encode_varint(&mut out, self.inputs_len as u64);
        for input in self.inputs[..self.inputs_len].iter() {
            let bytes = input.serialize();
            out.extend_from_slice(&bytes);
        }
        monero_encode_varint(&mut out, self.outputs_len as u64);
        for output in self.outputs[..self.outputs_len].iter() {
            let bytes = output.serialize();
            out.extend_from_slice(&bytes);
        }
        let extra_bytes = self.extra.serialize();
        monero_encode_varint(&mut out, extra_bytes.len() as u64);
        out.extend_from_slice(&extra_bytes);
        out
    }

    pub fn deserialize(bytes: &[u8], pos: &mut usize) -> Result<Self> {
        if *pos >= bytes.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let version = bytes[*pos];
        *pos += 1;
        if version != TX_VERSION {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let unlock_time = monero_decode_varint(bytes, pos)?;
        // P0-01-class hardening (2026-09-24 T-01): bound the count by wire
        // feasibility before preallocation (min serialized input = varint
        // offsets count + one offset varint + 32B key image = 34B) — a malicious
        // count must Err, never reach with_capacity (capacity-overflow abort).
        let n_inputs = monero_decode_varint(bytes, pos)?;
        if n_inputs > (bytes.len().saturating_sub(*pos) / 34) as u64
            || n_inputs as usize > PREFIX_INPUTS_MAX
        {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let mut inputs_arr =
            core::array::from_fn(|_| TxInput::new(heapless::Vec::new(), [0u8; 32]));
        for slot in inputs_arr.iter_mut().take(n_inputs as usize) {
            *slot = TxInput::deserialize(bytes, pos)?;
        }
        // Same feasibility bound as inputs (min serialized output = varint amount
        // + type byte + 32B stealth address = 34B).
        let n_outputs = monero_decode_varint(bytes, pos)?;
        if n_outputs > (bytes.len().saturating_sub(*pos) / 34) as u64
            || n_outputs as usize > PREFIX_OUTPUTS_MAX
        {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let mut outputs_arr = core::array::from_fn(|_| TxOutput::new_tagged(0, [0u8; 32], 0));
        for slot in outputs_arr.iter_mut().take(n_outputs as usize) {
            *slot = TxOutput::deserialize(bytes, pos)?;
        }
        // P0-01-class hardening (2026-09-24 T-01): fallible u64 -> usize + checked_add.
        let extra_len = wire_len(monero_decode_varint(bytes, pos)?)?;
        let extra_end = (*pos)
            .checked_add(extra_len)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if extra_end > bytes.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let extra = TxExtra::deserialize(&bytes[*pos..extra_end], &mut 0)?;
        *pos = extra_end;
        // (count bounds enforced before the fills above)
        Ok(Self {
            version,
            unlock_time,
            inputs: inputs_arr,
            inputs_len: n_inputs as usize,
            outputs: outputs_arr,
            outputs_len: n_outputs as usize,
            extra,
        })
    }
}

/// Complete Monero transaction (prefix + RCT signatures placeholder)
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg(any(feature = "alloc-fallback", test))]
pub struct Transaction {
    pub prefix: TransactionPrefix,
    /// rct_signatures bytes (Phase B/C will populate with actual RctSigBase + Prunable)
    /// Phase A: set to an empty Vec (no RCT, but this is an invalid mainnet tx; for structural tests only)
    pub rct_signatures: Vec<u8>,
}

#[cfg(any(feature = "alloc-fallback", test))]
struct TransactionPrefixFacts<'a> {
    n_in: usize,
    n_out: usize,
    ring_lens: [usize; PREFIX_INPUTS_MAX],
    extra: &'a [u8],
}

#[cfg(any(feature = "alloc-fallback", test))]
impl Transaction {
    pub fn new(prefix: TransactionPrefix) -> Self {
        Self {
            prefix,
            rct_signatures: Vec::new(),
        }
    }

    /// Construct transaction with pre-serialized RCT signatures bytes
    pub fn new_with_rct(prefix: TransactionPrefix, rct_signatures: Vec<u8>) -> Self {
        Self {
            prefix,
            rct_signatures,
        }
    }

    /// Serialize complete tx
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = self.prefix.serialize();
        // RCT signatures serialized as varint len + bytes
        // Even when empty, we need varint(0) marker
        monero_encode_varint(&mut out, self.rct_signatures.len() as u64);
        out.extend_from_slice(&self.rct_signatures);
        out
    }

    /// Pool #52 ① support: skip a MONERO-WIRE transaction (the shape
    /// `pending_tx.tx` carries — prefix + structured rct signatures, no length
    /// prefix). Layout = cryptonote::transaction::serialize + rctSig::serialize
    /// (binary_archive): version varint, unlock varint, vin, vout, extra, then
    /// rct_type and its type-6 (BulletproofPlus) body. Returns Err on any shape
    /// outside what our signer emits (v2 + txin_to_key + txout_to_key + type 6).
    #[cfg(any(feature = "alloc-fallback", test))]
    fn skip_transaction_prefix<'a>(
        data: &'a [u8],
        off: &mut usize,
    ) -> Result<TransactionPrefixFacts<'a>> {
        use crate::chain::xmr::unsigned_txset::{read_count, read_u8, read_u8_32, read_varint};
        let err = || ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat);
        let version = read_varint(data, off)?;
        if version != 2 {
            return Err(err()); // our signer emits v2 only
        }
        let _unlock = read_varint(data, off)?;
        // vin: txin_to_key = tag(0x02) + amount varint + key_offsets (varint count
        // + varint each) + key image 32B
        let n_in = read_count(data, off, 42)?;
        // One ceiling for the whole pipeline: the same profile value the signer's tables use.
        if n_in > PREFIX_INPUTS_MAX {
            return Err(err()); // ring_lens bookkeeping bound
        }
        let mut ring_lens = [0usize; PREFIX_INPUTS_MAX];
        for (i, slot) in ring_lens.iter_mut().enumerate().take(n_in) {
            if read_u8(data, off)? != 2 {
                return Err(err());
            }
            let _amount = read_varint(data, off)?;
            let n_off = read_count(data, off, 1)?;
            // the CLSAG s-array size = this input's ring size (mixin+1), consumed
            // later WITHOUT a size prefix
            *slot = n_off;
            let _i = i;
            for _ in 0..n_off {
                let _ = read_varint(data, off)?;
            }
            let _ki = read_u8_32(data, off)?;
        }
        // vout: amount varint + target variant tag + key 32B; since the view-tag
        // hardfork outputs are txout_to_tagged_key (tag 3) with a trailing 1B
        // view tag — plain txout_to_key is tag 2.
        let n_out = read_count(data, off, 34)?;
        for _ in 0..n_out {
            let _amount = read_varint(data, off)?;
            match read_u8(data, off)? {
                2 => {
                    let _key = read_u8_32(data, off)?;
                }
                3 => {
                    let _key = read_u8_32(data, off)?;
                    let _view_tag = read_u8(data, off)?;
                }
                _ => return Err(err()),
            }
        }
        // extra: varint length + verbatim bytes
        let n_extra = read_count(data, off, 1)?;
        if *off + n_extra > data.len() {
            return Err(err());
        }
        let extra = &data[*off..*off + n_extra];
        *off += n_extra;
        Ok(TransactionPrefixFacts {
            n_in,
            n_out,
            ring_lens,
            extra,
        })
    }

    /// Acceptance probe: count outputs in the signer's v2 Monero wire prefix.
    /// This shares the production prefix walk used by the signed-container parser
    /// and rejects truncated or unsupported shapes without allocating.
    /// Test/acceptance-only; not a product parsing entry.
    #[doc(hidden)]
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn transaction_output_count(data: &[u8]) -> Result<usize> {
        let mut off = 0usize;
        Ok(Transaction::skip_transaction_prefix(data, &mut off)?.n_out)
    }

    /// Acceptance probe: return the parsed tx extra from the signer's v2 wire.
    /// Test/acceptance-only; not a product parsing entry.
    #[doc(hidden)]
    #[cfg(any(feature = "alloc-fallback", test))]
    pub fn transaction_extra(data: &[u8]) -> Result<TxExtra> {
        let mut off = 0usize;
        let facts = Transaction::skip_transaction_prefix(data, &mut off)?;
        let mut extra_pos = 0usize;
        let extra = TxExtra::deserialize(facts.extra, &mut extra_pos)?;
        if extra_pos != facts.extra.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        Ok(extra)
    }

    #[cfg(any(feature = "alloc-fallback", test))]
    pub(crate) fn skip_transaction_wire(data: &[u8], off: &mut usize) -> Result<()> {
        use crate::chain::xmr::unsigned_txset::{read_count, read_u8, read_u8_32, read_varint};
        let err = || ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat);
        let facts = Transaction::skip_transaction_prefix(data, off)?;
        let n_in = facts.n_in;
        let n_out = facts.n_out;
        let ring_lens = facts.ring_lens;
        // rct: type 6 = BulletproofPlus aggregated
        if read_u8(data, off)? != 6 {
            return Err(err());
        }
        // base: txnFee varint, ecdhInfo (8B per out), outPk (32B per out)
        let _txn_fee = read_varint(data, off)?;
        for _ in 0..n_out {
            if *off + 8 > data.len() {
                return Err(err());
            }
            *off += 8;
        }
        for _ in 0..n_out {
            let _commitment = read_u8_32(data, off)?;
        }
        // prunable: bulletproofs_plus (vector), CLSAGs (one per input), pseudoOuts
        let n_bp = read_count(data, off, 192)?;
        for _ in 0..n_bp {
            // A, A1, B, r1, s1, d1 — 6 x 32B
            for _ in 0..6 {
                let _ = read_u8_32(data, off)?;
            }
            // L, R: varint count + 32B each
            let n_l = read_count(data, off, 32)?;
            for _ in 0..n_l {
                let _ = read_u8_32(data, off)?;
            }
            let n_r = read_count(data, off, 32)?;
            for _ in 0..n_r {
                let _ = read_u8_32(data, off)?;
            }
        }
        for (i, n_s) in ring_lens.iter().copied().enumerate().take(n_in) {
            // CLSAG wire: s[mixin+1] WITHOUT a size prefix ("the size prefixes are
            // not in the data" — rctTypes.h), then c1 (32B), D (32B)
            for _ in 0..n_s {
                let _ = read_u8_32(data, off)?;
            }
            let _c1 = read_u8_32(data, off)?;
            let _d = read_u8_32(data, off)?;
            let _ = i;
        }
        // pseudoOuts: exactly n_in x 32B, NO count prefix
        // (PREPARE_CUSTOM_VECTOR_SERIALIZATION(inputs, pseudoOuts))
        for _ in 0..n_in {
            let _pseudo_out = read_u8_32(data, off)?;
        }
        Ok(())
    }

    pub fn deserialize(bytes: &[u8], pos: &mut usize) -> Result<Self> {
        let prefix = TransactionPrefix::deserialize(bytes, pos)?;
        // P0-01-class hardening (2026-09-24 T-01): fallible u64 -> usize + checked_add.
        let rct_len = wire_len(monero_decode_varint(bytes, pos)?)?;
        let rct_end = (*pos)
            .checked_add(rct_len)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if rct_end > bytes.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let rct_signatures = bytes[*pos..rct_end].to_vec();
        *pos = rct_end;
        Ok(Self {
            prefix,
            rct_signatures,
        })
    }
}

/// T-01 (2026-09-24) regression: malicious wire lengths must yield Err — never an
/// addition-overflow / slice panic (panic=abort DoS) or a capacity-overflow abort.
#[cfg(test)]
mod wire_hardening_tests {

    /// A3a-07 (external audit 2026-11-19): a repeated `TX_EXTRA_TAG_PUBKEY` is not an error in
    /// the reference (monero's `parse_tx_extra` collects every field and
    /// `get_tx_pub_key_from_extra` takes index 0), so the reader must keep the FIRST key.
    /// It used to overwrite, i.e. keep the last one, and disagree with every wallet reading
    /// the same bytes.
    #[test]
    fn repeated_tx_pub_key_keeps_the_first() {
        let mut bytes = alloc::vec::Vec::new();
        bytes.push(0x01);
        bytes.extend_from_slice(&[0xaa; 32]);
        bytes.push(0x01);
        bytes.extend_from_slice(&[0xbb; 32]);
        let mut pos = 0usize;
        let extra = TxExtra::deserialize(&bytes, &mut pos).expect("duplicate tag must parse");
        assert_eq!(pos, bytes.len());
        assert_eq!(extra.tx_pub_key, Some([0xaa; 32]), "first tag must win");
    }

    /// A3a-20 (external audit 2026-11-19): the length must describe the LOGICAL prefix.
    /// `inputs_len` / `outputs_len` are what `serialize_into` writes; summing over the whole
    /// backing arrays reported more whenever a pool held stale entries.
    #[test]
    fn serialized_len_counts_the_logical_prefix_only() {
        use crate::chain::xmr::transaction::{TransactionPrefix, TxExtra, TxInput, TxOutput};
        let inp_a = TxInput::new(heapless::Vec::new(), [0x11; 32]);
        let inp_b = TxInput::new(heapless::Vec::new(), [0x22; 32]);
        let out_a = TxOutput::new_tagged(0, [0x33; 32], 0);
        let out_b = TxOutput::new_tagged(0, [0x44; 32], 0);
        let mut prefix =
            TransactionPrefix::new(0, &[inp_a, inp_b], &[out_a, out_b], TxExtra::new())
                .expect("prefix");
        // Simulate a pool that still holds a stale entry past the logical length.
        prefix.inputs_len = 1;
        prefix.outputs_len = 1;
        assert_eq!(
            prefix.serialized_len(),
            prefix.serialize().len(),
            "length must match what serialization actually writes"
        );
    }
    use super::*;

    #[cfg(feature = "alloc-fallback")]
    #[test]
    fn transaction_output_count_matches_wallet2_signed_fixture() {
        const DEV_VIEW_SK: [u8; 32] = [
            0xdd, 0x87, 0x2c, 0xe8, 0x67, 0x39, 0xd7, 0x8d, 0xf0, 0x71, 0xd7, 0xf9, 0xef, 0x72,
            0x91, 0x3b, 0xd5, 0xf3, 0xc2, 0xdb, 0x02, 0xcb, 0x55, 0x5c, 0x24, 0x4b, 0x07, 0x6e,
            0xfa, 0x5a, 0x9a, 0x0f,
        ];
        let enc = include_bytes!("../../../tests/fixtures/signed_txset_1in_fresh.bin");
        let plain = crate::chain::xmr::signed_txset::decrypt_signed_txset(enc, &DEV_VIEW_SK)
            .expect("decrypt wallet2 signed fixture");
        assert_eq!(&plain[..3], &[0, 1, 1], "signed txset/ptx framing");
        assert_eq!(
            Transaction::transaction_output_count(&plain[3..]).expect("count wallet2 outputs"),
            2,
            "wallet2 signed fixture has two outputs"
        );
        let extra = Transaction::transaction_extra(&plain[3..]).expect("parse wallet2 extra");
        assert!(extra.tx_pub_key.is_some(), "wallet2 tx public key");
        assert!(
            extra.encrypted_payment_id.is_some(),
            "wallet2 encrypted PID dummy"
        );
    }

    /// Fuzz smoke regression (2026-09-25): output-entry field reads were
    /// unguarded — a truncated wire must Err at each cut, never panic.
    #[test]
    fn output_entry_truncated_rejected() {
        // amount(0) + type(0x02) + 32B stealth — every strict prefix must Err.
        let mut wire = alloc::vec![0x00u8, 0x02];
        wire.extend_from_slice(&[0x42u8; 32]);
        for cut in 0..wire.len() {
            let mut pos = 0usize;
            assert!(
                TxOutput::deserialize(&wire[..cut], &mut pos).is_err(),
                "cut {cut} must Err"
            );
        }
        // complete wire parses
        let mut pos = 0usize;
        assert!(TxOutput::deserialize(&wire, &mut pos).is_ok());
    }

    /// extra tag 0x05 (nonce) declaring u64::MAX length
    #[test]
    fn extra_huge_len_rejected() {
        let mut extra = alloc::vec![0x05u8];
        monero_encode_varint(&mut extra, u64::MAX);
        extra.extend_from_slice(&[0u8; 8]);
        assert!(TxExtra::deserialize(&extra, &mut 0).is_err());
    }

    /// extra tag 0x04 declaring a u64::MAX key COUNT (len is count, not bytes)
    #[test]
    fn extra_huge_key_count_rejected() {
        let mut extra = alloc::vec![0x04u8];
        monero_encode_varint(&mut extra, u64::MAX);
        extra.extend_from_slice(&[0u8; 40]);
        assert!(TxExtra::deserialize(&extra, &mut 0).is_err());
    }

    /// prefix with a huge input count must Err before any preallocation
    #[test]
    fn prefix_huge_input_count_rejected() {
        let mut p = alloc::vec![TX_VERSION];
        monero_encode_varint(&mut p, 0); // unlock_time
        monero_encode_varint(&mut p, u64::MAX); // n_inputs
        assert!(TransactionPrefix::deserialize(&p, &mut 0).is_err());
    }

    /// prefix with a huge extra_size must Err (no overflow/slice panic)
    #[test]
    fn prefix_huge_extra_len_rejected() {
        let mut p = alloc::vec![TX_VERSION];
        monero_encode_varint(&mut p, 0); // unlock_time
        monero_encode_varint(&mut p, 0); // n_inputs
        monero_encode_varint(&mut p, 0); // n_outputs
        monero_encode_varint(&mut p, u64::MAX); // extra_size
        assert!(TransactionPrefix::deserialize(&p, &mut 0).is_err());
    }

    /// Z2.2: the Vec shape and the slice-cursor core must be byte-identical.
    #[test]
    fn encode_varint_shapes_identical() {
        for n in [
            0u64,
            1,
            0xfc,
            0xfd,
            0xffff,
            0x1_0000,
            0xffff_ffff,
            0x1_0000_0000,
            u64::MAX,
        ] {
            let mut v = alloc::vec::Vec::new();
            encode_varint(&mut v, n);
            let mut buf = [0u8; 9];
            let mut pos = 0usize;
            encode_varint_at(&mut buf, &mut pos, n).unwrap();
            assert_eq!(v.as_slice(), &buf[..pos], "n = {n}");
        }
    }
}

/// Construct key image from a 32-byte spend private key (32 bytes)
///
/// Re-export from clsag module for convenience. Actual implementation in chain/xmr/clsag.rs.
pub fn construct_key_image(spend_key: &[u8; 32]) -> Result<[u8; 32]> {
    derive_key_image(spend_key)
}

/// Convert 32 bytes to monero-ed25519 Scalar
///
/// First reduced via curve25519-dalek's `from_bytes_mod_order` — some scalars in the Monero protocol
/// (e.g. decoy commitment masks) are not guaranteed canonical, and `Scalar::read` would reject them.
pub fn bytes_to_monerod_scalar(bytes: &[u8; 32]) -> Scalar {
    // T-06 (2026-09-26): direct construction replaces the reduce→bytes→read
    // cursor path. `Scalar::from(dalek)` stores `to_bytes()` of the reduced
    // scalar — byte-identical to the old reduce→read result (which stored the
    // same canonical bytes after its canonicity check).
    Scalar::from(curve25519_dalek::Scalar::from_bytes_mod_order(*bytes))
}

/// Convert shlosilo Scalar to monero-ed25519 Scalar
///
/// XMR specific type bridge. Both are 32-byte scalars, but monero-ed25519 Scalar is newtype.
/// shlosilo uses reduced scalars (32 bytes), so we can use `Scalar::read` via Cursor.
pub fn shlosilo_scalar_to_monerod(s: &ShlosiloScalar) -> Scalar {
    // T-06: direct construction keeps the old contract exactly — the old
    // `Scalar::read` path rejected non-canonical bytes (panic via expect), and
    // stored the canonical bytes unchanged. `from_canonical_bytes` + the same
    // expect message preserves both halves; `Scalar::from` stores the same
    // bytes for canonical input.
    let bytes = scalar_to_secret_bytes(s);
    let canonical = Option::<curve25519_dalek::Scalar>::from(
        curve25519_dalek::Scalar::from_canonical_bytes(*bytes.expose()),
    )
    .expect("shlosilo scalar is reduced");
    Scalar::from(canonical)
}

// T-06 (2026-09-26): `Read32Cursor` + its std-shims `io::Read` impl are gone —
// the scalar conversion paths above construct `monero_ed25519::Scalar`
// directly (byte-identical semantics, documented at each site).

/// Convert monero-ed25519 CompressedPoint to 32-byte array
pub fn compressed_point_to_bytes(p: &CompressedPoint) -> [u8; 32] {
    p.to_bytes()
}

/// Convert monero-ed25519 Scalar to 32-byte array
pub fn monerod_scalar_to_bytes(s: &Scalar) -> [u8; 32] {
    <[u8; 32]>::from(*s)
}

/// Monero protocol varint encoding (BTC compact size style)
///
/// Z2.2 (2026-09-24): delegates to `encode_varint_at` — the Vec and slice-cursor call
/// shapes share one core and are byte-identical by construction
/// (see `encode_varint_shapes_identical`).
#[cfg(any(feature = "alloc-fallback", test))]
pub fn encode_varint(out: &mut Vec<u8>, n: u64) {
    let mut tmp = [0u8; 9];
    let mut pos = 0usize;
    // 9 bytes is the exact CompactSize maximum (0xff + u64 LE); infallible here.
    let _ = encode_varint_at(&mut tmp, &mut pos, n);
    out.extend_from_slice(&tmp[..pos]);
}

/// Bounded slice-cursor core for the BTC-style CompactSize varint (Z2.2 A-class,
/// zero-heap call shape for stack buffers).
pub fn encode_varint_at(out: &mut [u8], pos: &mut usize, n: u64) -> Result<()> {
    fn put(out: &mut [u8], pos: &mut usize, bytes: &[u8]) -> Result<()> {
        let end = (*pos)
            .checked_add(bytes.len())
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if end > out.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        out[*pos..end].copy_from_slice(bytes);
        *pos = end;
        Ok(())
    }
    if n < 0xfd {
        put(out, pos, &[n as u8])
    } else if n <= 0xffff {
        put(out, pos, &[0xfd])?;
        put(out, pos, &(n as u16).to_le_bytes())
    } else if n <= 0xffff_ffff {
        put(out, pos, &[0xfe])?;
        put(out, pos, &(n as u32).to_le_bytes())
    } else {
        put(out, pos, &[0xff])?;
        put(out, pos, &n.to_le_bytes())
    }
}

/// Monero (LEB128) varint: 7-bit groups, low byte first, the high bit = continuation flag.
/// Note this differs semantically from `encode_varint` (Bitcoin-style prefix + fixed-width LE, BTC module only);
/// do not mix them — confirmed empirically by the P1-06 oracle.
/// Monero LEB128 varint length in bytes (exact, pairs with `monero_encode_varint_at`).
pub fn monero_varint_len(mut n: u64) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

/// Bounded slice-cursor core for the Monero LEB128 varint (Z2.4d, zero-heap call shape).
pub fn monero_encode_varint_at(out: &mut [u8], pos: &mut usize, mut n: u64) -> Result<()> {
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        let end = (*pos)
            .checked_add(1)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        if end > out.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        if n == 0 {
            out[*pos] = b;
            *pos = end;
            return Ok(());
        }
        out[*pos] = b | 0x80;
        *pos = end;
    }
}

/// Vec-delegating convenience (test/legacy); production writes through `monero_encode_varint_at`.
#[cfg(any(feature = "alloc-fallback", test))]
pub fn monero_encode_varint(out: &mut Vec<u8>, mut n: u64) {
    loop {
        let b = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

/// Monero LEB128 varint decode. Returns (value, new position).
pub fn monero_decode_varint(bytes: &[u8], pos: &mut usize) -> Result<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    loop {
        if *pos >= bytes.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        let b = bytes[*pos];
        *pos += 1;
        if shift >= 64 {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        result |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

#[cfg(test)]
mod tests {
    /// Z5.3 H-cut test shim: the Vec-arg call shape kept stable while the
    /// constructor grew bounds + a Result.
    fn prefix_new_for_test(
        unlock_time: u64,
        inputs: alloc::vec::Vec<TxInput>,
        outputs: alloc::vec::Vec<TxOutput>,
        extra: TxExtra,
    ) -> TransactionPrefix {
        TransactionPrefix::new(unlock_time, &inputs, &outputs, extra).unwrap()
    }

    extern crate std;
    use super::*;
    // Alloc surface: consumers behind alloc-fallback / cfg(test).
    #[cfg(any(feature = "alloc-fallback", test))]
    use alloc::string::String;
    // Alloc surface: consumers behind alloc-fallback / cfg(test).
    #[cfg(any(feature = "alloc-fallback", test))]
    use alloc::vec;
    use std::eprintln;

    fn hex_encode(b: &[u8]) -> String {
        let mut s = String::with_capacity(b.len() * 2);
        for byte in b {
            s.push_str(&alloc::format!("{:02x}", byte));
        }
        s
    }

    /// varint round-trip
    #[test]
    fn varint_round_trip() {
        let mut out = Vec::new();
        monero_encode_varint(&mut out, 0);
        assert_eq!(out, vec![0]);
        let mut pos = 0;
        assert_eq!(monero_decode_varint(&out, &mut pos).unwrap(), 0);
        assert_eq!(pos, 1);

        out.clear();
        monero_encode_varint(&mut out, 100);
        assert_eq!(out, vec![100]);
        let mut pos = 0;
        assert_eq!(monero_decode_varint(&out, &mut pos).unwrap(), 100);

        out.clear();
        monero_encode_varint(&mut out, 1000);
        // 1000 = 0x3e8 → LEB128: low 7 bits 0x68|0x80, high part 0x07
        assert_eq!(out, vec![0xe8, 0x07]);
        let mut pos = 0;
        assert_eq!(monero_decode_varint(&out, &mut pos).unwrap(), 1000);
    }

    /// TxInput serialize round-trip
    #[test]
    fn tx_input_round_trip() {
        let input = TxInput {
            key_offsets: heapless::Vec::from_slice(&[10, 25, 100, 250]).unwrap(),
            key_image: [0x42; 32],
        };
        let bytes = input.serialize();
        assert_eq!(&bytes[..3], &[0x02, 0x00, 0x04]);
        let mut pos = 0;
        let parsed = TxInput::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(parsed, input);
        assert_eq!(pos, bytes.len());
    }

    /// The bytes hashed as the transaction prefix must include the input
    /// variant tag and RingCT amount. Omitting either makes CLSAG signatures
    /// locally self-consistent but invalid to monerod.
    #[test]
    fn tx_prefix_includes_full_txin_to_key_encoding() {
        let prefix = prefix_new_for_test(
            0,
            vec![TxInput::new(
                heapless::Vec::from_slice(&[5, 7]).unwrap(),
                [0x11; 32],
            )],
            vec![],
            TxExtra::new(),
        );
        let bytes = prefix.serialize();

        assert_eq!(
            &bytes[..8],
            &[2, 0, 1, 0x02, 0, 2, 5, 7],
            "version, unlock, vin count, variant, amount, offset count, offsets",
        );
    }

    /// TxOutput serialize round-trip
    #[test]
    fn tx_output_round_trip() {
        let output = TxOutput::new(100_000_000_000, [0xab; 32]); // 100 XMR
        let bytes = output.serialize();
        let mut pos = 0;
        let parsed = TxOutput::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(parsed, output);
        assert_eq!(parsed.output_type, out_type::TX_OUT_TO_KEY);
        assert_eq!(pos, bytes.len());
    }

    /// TxOutput tagged (subaddress)
    #[test]
    fn tx_output_tagged() {
        let output = TxOutput::new_tagged(50_000_000_000, [0xcd; 32], 0xab);
        assert_eq!(output.output_type, out_type::TX_OUT_TO_TAGGED_KEY);
        assert_eq!(output.view_tag, Some(0xab));
        let bytes = output.serialize();
        assert_eq!(bytes[bytes.len() - 1], 0xab);
        let mut pos = 0;
        let parsed = TxOutput::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(parsed, output);
    }

    /// TxExtra with tx_pub_key + additional pub_keys
    #[test]
    fn tx_extra_round_trip() {
        let extra = TxExtra::new()
            .with_tx_pub_key([0xab; 32])
            .with_additional_pub_key([0xcd; 32])
            .and_then(|e| e.with_additional_pub_key([0xef; 32]))
            .unwrap();
        let bytes = extra.serialize();
        let mut pos = 0;
        let parsed = TxExtra::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(parsed, extra);
        assert_eq!(pos, bytes.len());
    }

    #[test]
    fn tx_extra_encrypted_payment_id_round_trip() {
        let extra = TxExtra::new()
            .with_tx_pub_key([0x11; 32])
            .with_encrypted_payment_id([0x42; 8]);
        let bytes = extra.serialize();
        let mut pos = 0;
        let parsed = TxExtra::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(parsed.encrypted_payment_id, Some([0x42; 8]));
        assert_eq!(pos, bytes.len());
        assert_eq!(extra.serialized_len(), bytes.len());
    }

    #[test]
    fn tx_extra_rejects_standalone_plain8_and_plain32() {
        let mut plain8 = Vec::from([0x02u8, 8]);
        plain8.extend_from_slice(&[0x11; 8]);
        let mut plain32 = Vec::from([0x02u8, 33, 0x00]);
        plain32.extend_from_slice(&[0x22; 32]);

        for (label, bytes) in [("plain8", plain8), ("plain32", plain32)] {
            let mut pos = 0;
            let error = TxExtra::deserialize(&bytes, &mut pos)
                .expect_err("standalone plaintext PIDs must fail closed");
            assert_eq!(
                error.kind,
                ShlosiloErrorKind::EncodingInvalidFormat,
                "{label} must be EncodingInvalidFormat"
            );
        }
    }

    #[test]
    fn tx_extra_rejects_mixed_plaintext_and_encrypted_duplicates_in_both_orders() {
        let encrypted = || {
            let mut bytes = Vec::from([0x02u8, 9, 0x01]);
            bytes.extend_from_slice(&[0x33; 8]);
            bytes
        };
        let plain8 = || {
            let mut bytes = Vec::from([0x02u8, 8]);
            bytes.extend_from_slice(&[0x44; 8]);
            bytes
        };
        let plain32 = || {
            let mut bytes = Vec::from([0x02u8, 33, 0x00]);
            bytes.extend_from_slice(&[0x55; 32]);
            bytes
        };

        let mut cases = Vec::new();
        for (label, plain) in [("plain8", plain8()), ("plain32", plain32())] {
            let mut plain_first = plain.clone();
            plain_first.extend(encrypted());
            cases.push((alloc::format!("{label}-then-encrypted"), plain_first));

            let mut encrypted_first = encrypted();
            encrypted_first.extend(plain);
            cases.push((alloc::format!("encrypted-then-{label}"), encrypted_first));

            let mut plain_middle = encrypted();
            plain_middle.extend(if label == "plain8" {
                plain8()
            } else {
                plain32()
            });
            plain_middle.extend(encrypted());
            cases.push((alloc::format!("{label}-between-encrypted"), plain_middle));
        }

        for (label, bytes) in cases {
            let mut pos = 0;
            let error = TxExtra::deserialize(&bytes, &mut pos)
                .expect_err("mixed plaintext/encrypted duplicates must fail closed");
            assert_eq!(
                error.kind,
                ShlosiloErrorKind::EncodingInvalidFormat,
                "{label} must be EncodingInvalidFormat"
            );
        }
    }

    #[test]
    fn tx_extra_raw_nonce_tag_05_is_not_a_payment_id() {
        let payload = [0x02, 8, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];
        let mut bytes = Vec::from([0x05u8, payload.len() as u8]);
        bytes.extend_from_slice(&payload);
        let mut pos = 0;
        let parsed = TxExtra::deserialize(&bytes, &mut pos).expect("raw nonce remains supported");
        assert_eq!(pos, bytes.len());
        assert_eq!(parsed.encrypted_payment_id, None);
        assert_eq!(parsed.nonce.as_deref(), Some(&payload[..]));
        assert_eq!(parsed.serialize(), bytes);
    }

    #[test]
    fn tx_prefix_rejects_standalone_plaintext_pid_extra() {
        let mut plain8 = Vec::from([0x02u8, 8]);
        plain8.extend_from_slice(&[0x11; 8]);
        let mut plain32 = Vec::from([0x02u8, 33, 0x00]);
        plain32.extend_from_slice(&[0x22; 32]);

        for (label, extra) in [("plain8", plain8), ("plain32", plain32)] {
            let mut bytes = Vec::from([2u8, 0, 0, 0, extra.len() as u8]);
            bytes.extend_from_slice(&extra);
            let mut pos = 0;
            let error = TransactionPrefix::deserialize(&bytes, &mut pos)
                .expect_err("a prefix carrying standalone plaintext PID must fail closed");
            assert_eq!(
                error.kind,
                ShlosiloErrorKind::EncodingInvalidFormat,
                "{label} prefix must be EncodingInvalidFormat"
            );
        }
    }

    #[test]
    fn tx_extra_zero_encrypted_payment_id_remains_distinct_from_no_pid() {
        let empty = TxExtra::new();
        assert!(empty.serialize().is_empty());
        let mut pos = 0;
        assert_eq!(TxExtra::deserialize(&[], &mut pos).unwrap(), empty);

        let encrypted8 = TxExtra::new().with_encrypted_payment_id([0; 8]);
        pos = 0;
        let parsed = TxExtra::deserialize(&encrypted8.serialize(), &mut pos).unwrap();
        assert_eq!(parsed.encrypted_payment_id, Some([0; 8]));
    }

    #[test]
    fn tx_extra_encrypted_payment_id_exact_bytes() {
        let encrypted = [0xa5u8; 8];
        let mut bytes = Vec::from([0x02u8, 9, 0x01]);
        bytes.extend_from_slice(&encrypted);
        let mut pos = 0;
        let parsed = TxExtra::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(pos, bytes.len());
        assert_eq!(parsed.encrypted_payment_id, Some(encrypted));
        assert_eq!(parsed.serialize(), bytes);

        let extra = TxExtra::new().with_encrypted_payment_id(encrypted);
        assert_eq!(extra.serialize(), bytes);
        assert_eq!(extra.serialized_len(), bytes.len());
        let mut out = [0u8; 11];
        let mut written = 0;
        extra.serialize_into(&mut out, &mut written).unwrap();
        assert_eq!(&out[..written], bytes.as_slice());
    }

    #[test]
    fn tx_prefix_encrypted_payment_id_round_trip() {
        let encrypted = [0xa5u8; 8];
        let extra = TxExtra::new().with_encrypted_payment_id(encrypted);
        let prefix = prefix_new_for_test(0, vec![], vec![], extra.clone());
        let bytes = prefix.serialize();
        assert_eq!(prefix.serialized_len(), bytes.len());
        let mut pos = 0;
        let parsed = TransactionPrefix::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(parsed, prefix);
        assert_eq!(parsed.extra.encrypted_payment_id, Some(encrypted));
        assert_eq!(pos, bytes.len());
    }

    #[test]
    fn tx_extra_rejects_illegal_payment_id_shapes() {
        for len in [0u8, 1, 7, 8, 10, 32, 33, 34, 255] {
            let mut bytes = Vec::from([0x02u8, len]);
            bytes.resize(2 + usize::from(len), 0x5a);
            let mut pos = 0;
            let error = TxExtra::deserialize(&bytes, &mut pos)
                .expect_err("illegal payment-id lengths must fail closed");
            assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
        }

        for discriminator in [0u8, 2, 0xff] {
            let mut bad_discriminator = Vec::from([0x02u8, 9, discriminator]);
            bad_discriminator.extend_from_slice(&[0x5a; 8]);
            let mut pos = 0;
            let error = TxExtra::deserialize(&bad_discriminator, &mut pos)
                .expect_err("a length-9 nonce without the 0x01 discriminator must fail closed");
            assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
        }
    }

    #[test]
    fn tx_extra_rejects_illegal_duplicate_payment_id_shapes() {
        let mut valid_first = Vec::from([0x02u8, 9, 0x01]);
        valid_first.extend_from_slice(&[0x11; 8]);

        let mut bad_length = valid_first.clone();
        bad_length.extend_from_slice(&[0x02, 7]);
        bad_length.extend_from_slice(&[0x5a; 7]);
        let mut pos = 0;
        let error = TxExtra::deserialize(&bad_length, &mut pos)
            .expect_err("an illegal duplicate length must fail closed");
        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);

        let mut bad_encrypted = valid_first.clone();
        bad_encrypted.extend_from_slice(&[0x02, 9, 0x02]);
        bad_encrypted.extend_from_slice(&[0x5a; 8]);
        let mut pos = 0;
        let error = TxExtra::deserialize(&bad_encrypted, &mut pos)
            .expect_err("an illegal duplicate discriminator must fail closed");
        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);

        let mut bad_plain8 = valid_first.clone();
        bad_plain8.extend_from_slice(&[0x02, 8]);
        bad_plain8.extend_from_slice(&[0x5a; 8]);
        let mut pos = 0;
        let error = TxExtra::deserialize(&bad_plain8, &mut pos)
            .expect_err("a plaintext duplicate after encrypted8 must fail closed");
        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);

        let mut bad_plain32 = valid_first;
        bad_plain32.extend_from_slice(&[0x02, 33, 0x00]);
        bad_plain32.extend_from_slice(&[0x5a; 32]);
        let mut pos = 0;
        let error = TxExtra::deserialize(&bad_plain32, &mut pos)
            .expect_err("a plaintext32 duplicate after encrypted8 must fail closed");
        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    }

    #[test]
    fn tx_extra_duplicate_encrypted_payment_ids_keep_the_first_field() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0x02, 0x09, 0x01]);
        bytes.extend_from_slice(&[0x11; 8]);
        bytes.extend_from_slice(&[0x02, 0x09, 0x01]);
        bytes.extend_from_slice(&[0x22; 8]);
        let mut pos = 0;
        let parsed = TxExtra::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(
            parsed.encrypted_payment_id,
            Some([0x11; 8]),
            "first encrypted8 duplicate must win"
        );
        assert_eq!(pos, bytes.len());
    }

    /// TransactionPrefix round-trip
    #[test]
    fn tx_prefix_round_trip() {
        let prefix = prefix_new_for_test(
            100, // unlock_time = block 100
            vec![
                TxInput {
                    key_offsets: heapless::Vec::from_slice(&[1, 2, 3]).unwrap(),
                    key_image: [0x11; 32],
                },
                TxInput {
                    key_offsets: heapless::Vec::from_slice(&[4, 5, 6]).unwrap(),
                    key_image: [0x22; 32],
                },
            ],
            vec![
                TxOutput::new(50_000_000_000, [0x33; 32]),
                TxOutput::new(50_000_000_000, [0x44; 32]),
            ],
            TxExtra::new().with_tx_pub_key([0x55; 32]),
        );
        let bytes = prefix.serialize();
        let mut pos = 0;
        let parsed = TransactionPrefix::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(parsed, prefix);
        assert_eq!(pos, bytes.len());
    }

    /// Transaction (no RCT) round-trip
    #[test]
    fn tx_round_trip_no_rct() {
        let prefix = prefix_new_for_test(
            0,
            vec![TxInput {
                key_offsets: heapless::Vec::from_slice(&[1]).unwrap(),
                key_image: [0x42; 32],
            }],
            vec![TxOutput::new(1000, [0xab; 32])],
            TxExtra::new().with_tx_pub_key([0xcd; 32]),
        );
        let tx = Transaction::new(prefix);
        let bytes = tx.serialize();
        let mut pos = 0;
        let parsed = Transaction::deserialize(&bytes, &mut pos).unwrap();
        assert_eq!(parsed, tx);
        assert_eq!(parsed.rct_signatures.len(), 0);
    }

    /// Out-of-bounds error handling
    #[test]
    fn tx_empty_deserialize() {
        let bytes = [];
        let mut pos = 0;
        assert!(TransactionPrefix::deserialize(&bytes, &mut pos).is_err());
    }

    /// invalid version
    #[test]
    fn tx_invalid_version() {
        let bytes = vec![0x01]; // version 1 = pre-RingCT, deprecated
        let mut pos = 0;
        assert!(TransactionPrefix::deserialize(&bytes, &mut pos).is_err());
    }

    /// Key image construction
    #[test]
    fn key_image_construction() {
        // dummy spend key (32 bytes)
        let spend_key = [0x42u8; 32];
        let ki = construct_key_image(&spend_key).unwrap();
        assert_eq!(ki.len(), 32);
        eprintln!("key_image: {}", hex_encode(&ki));
    }

    /// shlosilo Scalar → monero-ed25519 Scalar bridge
    #[test]
    fn scalar_bridge() {
        // Use reduce_scalar to ensure the bytes are a reduced scalar
        // (otherwise monero-ed25519 Scalar::read fails: "unreduced scalar")
        use crate::chain::xmr::reduce_scalar::reduce_scalar;
        let shlosilo_scalar = reduce_scalar(&[0x33u8; 32]).unwrap();
        let monerod_scalar = shlosilo_scalar_to_monerod(&shlosilo_scalar);
        let bytes = monerod_scalar_to_bytes(&monerod_scalar);
        // the bytes should equal the shlosilo scalar's 32-byte representation
        let shlosilo_bytes =
            crate::curve_primitive::ed25519::scalar_to_secret_bytes(&shlosilo_scalar);
        assert_eq!(bytes, *shlosilo_bytes.expose());
    }

    /// Encoded prefix byte structure sanity check
    #[test]
    fn prefix_byte_structure() {
        let prefix = prefix_new_for_test(0, vec![], vec![], TxExtra::new());
        let bytes = prefix.serialize();
        // byte 0: version = 2
        assert_eq!(bytes[0], TX_VERSION);
        // byte 1: varint(unlock_time) = 0
        assert_eq!(bytes[1], 0);
        // byte 2: varint(input_count) = 0
        assert_eq!(bytes[2], 0);
        // byte 3: varint(output_count) = 0
        assert_eq!(bytes[3], 0);
        // byte 4: varint(extra_size) = 0
        assert_eq!(bytes[4], 0);
        assert_eq!(bytes.len(), 5);
    }

    /// Z2.4d: `serialize_into` must be byte-identical to the alloc convenience.
    #[test]
    fn serialize_into_matches_convenience() {
        let mut offs = heapless::Vec::new();
        offs.push(0).unwrap();
        offs.push(300).unwrap();
        let input = TxInput::new(offs, [7u8; 32]);
        let output = TxOutput::new_tagged(12345, [9u8; 32], 0xab);
        let extra = TxExtra::new().with_encrypted_payment_id([5u8; 8]);
        let prefix = prefix_new_for_test(
            7,
            alloc::vec![input.clone()],
            alloc::vec![output.clone()],
            extra.clone(),
        );

        let mut buf = [0u8; 1024];
        let mut n = 0;
        input.serialize_into(&mut buf, &mut n).unwrap();
        assert_eq!(&buf[..n], input.serialize().as_slice(), "TxInput");
        n = 0;
        output.serialize_into(&mut buf, &mut n).unwrap();
        assert_eq!(&buf[..n], output.serialize().as_slice(), "TxOutput");
        n = 0;
        extra.serialize_into(&mut buf, &mut n).unwrap();
        assert_eq!(&buf[..n], extra.serialize().as_slice(), "TxExtra");
        n = 0;
        prefix.serialize_into(&mut buf, &mut n).unwrap();
        assert_eq!(
            &buf[..n],
            prefix.serialize().as_slice(),
            "TransactionPrefix"
        );
    }
}
