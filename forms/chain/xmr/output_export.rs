//! XMR output export parsing (the keystone XmrOutput request side).
//!
//! Aligned with keystone `apps/monero/src/outputs.rs` `ExportedTransferDetails::from_bytes`
//! (the epee binary_archive variant, the Feather export_outputs format).
//!
//! Wire format (decrypted plaintext):
//! ```text
//! [varint head marker]  — wallet2 emits 3 (tuple arity); 0 = empty short-form
//! [varint offset]
//! [varint total]  — transfers.size(); on partial/chunked exports it EXCEEDS
//!                   the records actually carried here
//! [varint record_count]  — vector length prefix = the record LOOP BOUND
//!                          (keystone's outputs.rs loops THIS varint; 2026-10-11
//!                          looped `total` bug fix + stream-exhaustion pin)
//! per transfer:
//!   [varint ignored_version]
//!   [32B output_pubkey]
//!   [varint internal_output_index]
//!   [varint global_output_index]
//!   [32B tx_pubkey]
//!   [1B flags]
//!   [varint amount]
//!   [varint additional_tx_keys_count] + count × [32B key]
//!   [varint major]
//!   [varint minor]
//! ```
//!
//! v2-security §2 constraint: pure parsing (L1), no side effects; sensitive fields (additional_tx_keys)
//! are kept as ordinary bytes — this structure is **public material** (output pubkey/index/amount are on-chain or public);
//! only spend/view private keys are sensitive, and this module never touches them.

#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;

#[cfg(test)] // Z3.5: only the test conveniences need Vec now
use alloc::vec::Vec;

use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};
use crate::types::SliceVec;

/// A single transfer detail (aligned with keystone `ExportedTransferDetail`).
#[derive(Clone, Default)]
pub struct ExportedTransferDetail {
    /// Wire `version` field. Parsing ignores it semantically, but the writer
    /// preserves it so parse→write can reproduce the original bytes.
    pub version: u64,
    pub pubkey: [u8; 32],
    pub internal_output_index: u64,
    pub global_output_index: u64,
    pub tx_pubkey: [u8; 32],
    pub flags: u8,
    pub amount: u64,
    /// v2-security §2 (module docs) marks this sensitive; wire-adjacent usage reads like
    /// tx pubkeys — zeroize-wrapped defensively either way (Z2.1 S3, 2026-09-24).
    /// Z2.3 C3b-1: element-level `Zeroizing` over a capped heapless leaf (drop zeroizes
    /// every key; no collection-level Zeroize impl exists for heapless).
    pub additional_tx_keys:
        heapless::Vec<zeroize::Zeroizing<[u8; 32]>, { crate::types::caps::EXTRA_KEYS_MAX }>,
    pub major: u32,
    pub minor: u32,
}

/// Z2.1 S3 (2026-09-24): manual Debug — `Zeroizing` has no Debug impl; the sensitive
/// `additional_tx_keys` field is redacted (R1-style, cf. TxSourceEntry).
impl core::fmt::Debug for ExportedTransferDetail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExportedTransferDetail")
            .field("version", &self.version)
            .field("pubkey", &self.pubkey)
            .field("internal_output_index", &self.internal_output_index)
            .field("global_output_index", &self.global_output_index)
            .field("tx_pubkey", &self.tx_pubkey)
            .field("flags", &self.flags)
            .field("amount", &self.amount)
            .field("additional_tx_keys", &"[REDACTED]")
            .field("major", &self.major)
            .field("minor", &self.minor)
            .finish()
    }
}

impl ExportedTransferDetail {
    /// flags bit semantics (keystone outputs.rs, all u8 bits).
    pub fn is_spent(&self) -> bool {
        self.flags & 0b0000_0001 != 0
    }
    pub fn is_frozen(&self) -> bool {
        self.flags & 0b0000_0010 != 0
    }
    pub fn is_rct(&self) -> bool {
        self.flags & 0b0000_0100 != 0
    }
    pub fn is_key_image_known(&self) -> bool {
        self.flags & 0b0000_1000 != 0
    }
    pub fn is_key_image_request(&self) -> bool {
        self.flags & 0b0001_0000 != 0
    }
    pub fn is_key_image_partial(&self) -> bool {
        self.flags & 0b0010_0000 != 0
    }
}

/// The parsed full export (aligned with keystone `ExportedTransferDetails`).
/// Z2.3 C3b-1 (2026-09-24, option 2): `details` is a caller-storage SliceVec.
#[derive(Debug)]
pub struct ExportedTransferDetails<'a> {
    pub offset: u64,
    pub size: u64,
    /// True for the full `3 / offset / size / count` tuple, false for the
    /// one-byte empty short form. Preserved for byte-identical re-serialization.
    pub tuple_form: bool,
    pub details: SliceVec<'a, ExportedTransferDetail>,
}

fn read_varint(data: &[u8], off: &mut usize) -> Result<u64> {
    let mut value: u64 = 0;
    let mut shift = 0u32;
    loop {
        let b = *data
            .get(*off)
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
        *off += 1;
        // Monero/keystone varint: 7 bits per byte, high bit = continue
        // (LEB128, aligned with keystone varinteger::decode_with_offset).
        // The tenth group may carry only bit 0; anything higher would be
        // shifted out of u64 and silently change the wire value.
        if shift + 7 > 64 && u64::from(b & 0x7F) > (u64::MAX >> shift) {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        value |= u64::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 64 {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
    }
    Ok(value)
}

fn read_u8_32(data: &[u8], off: &mut usize) -> Result<[u8; 32]> {
    if data.len() < *off + 32 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&data[*off..*off + 32]);
    *off += 32;
    Ok(out)
}

fn validate_curve_point(bytes: [u8; 32]) -> Result<()> {
    if crate::monero_ed25519::CompressedPoint::from(bytes)
        .decompress()
        .is_none()
    {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    Ok(())
}

impl ExportedTransferDetails<'_> {
    /// Validate every curve point carried by the export. Wallet2 uses these
    /// points to derive output key images, so accepting a non-point would turn
    /// a malformed suffix into a signing failure later in the keyed path.
    pub fn validate_curve_points(&self) -> Result<()> {
        for detail in self.details.iter() {
            validate_curve_point(detail.pubkey)?;
            validate_curve_point(detail.tx_pubkey)?;
            for key in detail.additional_tx_keys.iter() {
                validate_curve_point(**key)?;
            }
        }
        Ok(())
    }

    /// Aligned with keystone `ExportedTransferDetails::from_bytes`.
    /// Z2.3 C3b-1 (2026-09-24, option 2): parse-into — the details list lives in a
    /// caller-provided slice (capacity is a deployment parameter, over-cap is explicit Err).
    pub fn from_bytes<'a>(
        bytes: &[u8],
        details_out: &'a mut [ExportedTransferDetail],
    ) -> Result<ExportedTransferDetails<'a>> {
        let mut off = 0usize;
        let has_transfers = read_varint(bytes, &mut off)?;
        // keystone3-firmware `rust/apps/monero/src/outputs.rs:58-61`:
        // only the empty short form (0) and the full tuple arity (3) are legal.
        if has_transfers != 0 && has_transfers != 3 {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        if has_transfers == 0 {
            // A3a-04 (external audit 2026-11-19): the reference implementation checks
            // exhaustion in the empty form too — keystone3-firmware
            // `rust/apps/monero/src/outputs.rs:62-65`:
            //     if tuple_fields == 0 {
            //         if reader.remaining() != 0 { return Err(FormatError); }
            //         ...
            // We returned early instead, so trailing bytes after the "no transfers" head
            // were accepted here while the same bytes were rejected in the non-empty form.
            if off != bytes.len() {
                return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
            }
            return Ok(ExportedTransferDetails {
                offset: 0,
                size: 0,
                tuple_form: false,
                details: SliceVec::new(details_out),
            });
        }
        let offset = read_varint(bytes, &mut off)?;
        // transfers.size() (total; on partial/chunked exports it EXCEEDS the
        // records actually carried in this container)
        let _value_offset = read_varint(bytes, &mut off)?;
        // Record count = the vector length prefix. keystone's reference
        // `outputs.rs` loops on THIS varint (2026-10-11 fix: the old loop ran
        // on `total`, reading past the stream on any total>count container --
        // e.g. Cake's `outputs(partial)` export -- and surfaced as -21).
        let _value_size = read_varint(bytes, &mut off)?;

        let mut details = SliceVec::new(details_out);
        for _ in 0.._value_size {
            // version field ignored semantically, preserved for byte-identical writing
            let version = read_varint(bytes, &mut off)?;
            let pubkey = read_u8_32(bytes, &mut off)?;
            let internal_output_index = read_varint(bytes, &mut off)?;
            let global_output_index = read_varint(bytes, &mut off)?;
            let tx_pubkey = read_u8_32(bytes, &mut off)?;
            let flags = *bytes
                .get(off)
                .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
            off += 1;
            let amount = read_varint(bytes, &mut off)?;
            // Z2.3 C3b-1: fallible count + element-zeroized leaf cap (no `as usize` truncation).
            let keys_num = read_varint(bytes, &mut off)?;
            if keys_num > crate::types::caps::EXTRA_KEYS_MAX as u64 {
                return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
            }
            let mut additional_tx_keys = heapless::Vec::new();
            for _ in 0..keys_num {
                additional_tx_keys
                    .push(zeroize::Zeroizing::new(read_u8_32(bytes, &mut off)?))
                    .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
            }
            // A3a-08 (external audit 2026-11-19): these were `as u32`, so an
            // out-of-range wire value silently became a DIFFERENT valid derivation
            // position. Subaddress indices are u32 by definition; anything larger is a
            // malformed container, not a number to truncate.
            let major = match u32::try_from(read_varint(bytes, &mut off)?) {
                Ok(v) => v,
                Err(_) => return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
            };
            let minor = match u32::try_from(read_varint(bytes, &mut off)?) {
                Ok(v) => v,
                Err(_) => return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
            };

            details.push(ExportedTransferDetail {
                version,
                pubkey,
                internal_output_index,
                global_output_index,
                tx_pubkey,
                flags,
                amount,
                additional_tx_keys,
                major,
                minor,
            })?;
        }

        // Stream exhaustion pin (2026-10-11): the tuple carries exactly
        // `count` records and nothing else -- trailing bytes mean a layout
        // divergence and must not be silently ignored (the old parser
        // under-read without error when count > total).
        if off != bytes.len() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        Ok(ExportedTransferDetails {
            offset,
            size: _value_offset,
            tuple_form: true,
            details,
        })
    }
}

fn write_varint<S: crate::types::push::Sink>(mut value: u64, out: &mut S) -> Result<()> {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.put_u8(byte)?;
        if value == 0 {
            return Ok(());
        }
    }
}

/// Serialize an output export in the wallet2 / keystone wire shape.
///
/// This is the write-side companion of [`ExportedTransferDetails::from_bytes`].
/// It preserves the tuple-vs-short-empty form and every record field, including
/// the otherwise semantically ignored `version`, so a real wallet2 plaintext can
/// be parsed and written back byte-for-byte.
pub fn write_output_export<S: crate::types::push::Sink>(
    export: &ExportedTransferDetails<'_>,
    out: &mut S,
) -> Result<()> {
    if !export.tuple_form {
        if export.offset != 0 || export.size != 0 || !export.details.is_empty() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
        return out.put_u8(0);
    }

    write_varint(3, out)?;
    write_varint(export.offset, out)?;
    write_varint(export.size, out)?;
    write_varint(export.details.len() as u64, out)?;
    for detail in export.details.iter() {
        write_varint(detail.version, out)?;
        out.put(&detail.pubkey)?;
        write_varint(detail.internal_output_index, out)?;
        write_varint(detail.global_output_index, out)?;
        out.put(&detail.tx_pubkey)?;
        out.put_u8(detail.flags)?;
        write_varint(detail.amount, out)?;
        write_varint(detail.additional_tx_keys.len() as u64, out)?;
        for key in detail.additional_tx_keys.iter() {
            out.put(&**key)?;
        }
        write_varint(u64::from(detail.major), out)?;
        write_varint(u64::from(detail.minor), out)?;
    }
    Ok(())
}

/// Serialize into a caller buffer; returns bytes written.
pub fn serialize_output_export_into(
    export: &ExportedTransferDetails<'_>,
    out: &mut [u8],
) -> Result<usize> {
    use crate::types::push::SinkCursor;
    let mut writer = SinkCursor::new(out);
    write_output_export(export, &mut writer)?;
    Ok(writer.pos())
}

/// The wire of key-image-with-signature: a continuous stream of `[32B image][64B signature]` records,
/// aligned with keystone `KeyImages::to_bytes` / `From<&Vec<u8>>` (96B stride).
pub const KEY_IMAGE_RECORD_LEN: usize = 96;

/// Serialize `[(image, sig)]` — isomorphic to keystone `KeyImages::to_bytes`.
/// Z2.4d-5: streaming record writer (any `Sink`) — production streams the records
/// straight into the export keystream with no wire buffer at all.
pub fn write_key_images<S: crate::types::push::Sink>(
    images: &[([u8; 32], [u8; 64])],
    out: &mut S,
) -> Result<()> {
    for (image, sig) in images {
        out.put(image)?;
        out.put(sig)?;
    }
    Ok(())
}

/// Serialize into a caller buffer; returns bytes written (Z2.4d-5 core).
pub fn serialize_key_images_into(images: &[([u8; 32], [u8; 64])], out: &mut [u8]) -> Result<usize> {
    use crate::types::push::SinkCursor;
    let mut w = SinkCursor::new(out);
    write_key_images(images, &mut w)?;
    Ok(w.pos())
}

/// Staging convenience (allocates). Production paths use `serialize_key_images_into`
/// or the streaming `write_key_images`.
#[cfg(test)] // Z3.5 collection: test-only convenience (into-core is the production face)
pub fn serialize_key_images(images: &[([u8; 32], [u8; 64])]) -> Vec<u8> {
    let mut data = Vec::with_capacity(images.len() * KEY_IMAGE_RECORD_LEN);
    for (image, sig) in images {
        data.extend_from_slice(image);
        data.extend_from_slice(sig);
    }
    data
}

/// Deserialize a stream of 96B records.
///
/// A3a-05 (external audit 2026-11-19) — **checked against the reference, kept as is**.
/// keystone3-firmware `rust/apps/monero/src/key_images.rs:81-89` reads
/// `while (data.len() - i) > 64 { … data[i+32..i+96].try_into().unwrap() … i += 96; }`, i.e.
/// it stops on a remainder of 64 bytes or less and DROPS it — the same "a trailing
/// partial record is not a record" rule this function implements with `>= 96`. The
/// reference additionally panics on a remainder of 65..=95 (`unwrap` on a short slice);
/// we answer `Ok(n)` and leave the remainder unconsumed, which is strictly safer and keeps
/// the wire behaviour identical for every input the reference survives.
///
/// A truncated stream is therefore not silently accepted at the protocol level: the sign
/// leg refuses when the retained records do not cover the container's key-image span
/// (`KeyImageRecordsMissing`, -34).
/// Parse 96B records into caller storage (Z2.4d-5 core); returns record count.
/// Trailing remnant shorter than one record is dropped (keystone `From<&Vec<u8>>`
/// semantics, unchanged).
pub fn deserialize_key_images_into(data: &[u8], out: &mut [([u8; 32], [u8; 64])]) -> Result<usize> {
    let mut n = 0usize;
    let mut i = 0usize;
    while (data.len() - i) >= KEY_IMAGE_RECORD_LEN {
        if n >= out.len() {
            return Err(crate::error::ShlosiloError::new(
                crate::error::ShlosiloErrorKind::BufferTooSmall,
            ));
        }
        let mut image = [0u8; 32];
        let mut sig = [0u8; 64];
        image.copy_from_slice(&data[i..i + 32]);
        sig.copy_from_slice(&data[i + 32..i + KEY_IMAGE_RECORD_LEN]);
        out[n] = (image, sig);
        n += 1;
        i += KEY_IMAGE_RECORD_LEN;
    }
    Ok(n)
}

/// Staging convenience (allocates). Production paths use `deserialize_key_images_into`.
#[cfg(test)] // Z3.5 collection: test-only convenience
pub fn deserialize_key_images(data: &[u8]) -> Vec<([u8; 32], [u8; 64])> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while data.len() >= i + KEY_IMAGE_RECORD_LEN {
        let mut image = [0u8; 32];
        let mut sig = [0u8; 64];
        image.copy_from_slice(&data[i..i + 32]);
        sig.copy_from_slice(&data[i + 32..i + 96]);
        out.push((image, sig));
        i += KEY_IMAGE_RECORD_LEN;
    }
    out
}

#[cfg(test)]
mod tests {
    /// A3a-04 (external audit 2026-11-19): the empty "no transfers" form must reject
    /// trailing bytes, exactly like the reference does
    /// (keystone `outputs.rs:62-65`). Before this pin we returned before the exhaustion
    /// check, so `0x00 ‖ <anything>` parsed as a clean empty export.
    #[test]
    fn empty_export_form_rejects_trailing_bytes() {
        let mut details: [ExportedTransferDetail; 4] = core::array::from_fn(|_| Default::default());
        // 0x00 = "no transfers" — alone, this is a legal empty export
        assert!(ExportedTransferDetails::from_bytes(&[0x00], &mut details).is_ok());
        // ...but not with bytes behind it
        for tail in [
            alloc::vec![0x00u8, 0x00],
            alloc::vec![0x00, 0x01],
            alloc::vec![0x00, 0xff, 0x00],
        ] {
            assert!(
                ExportedTransferDetails::from_bytes(&tail, &mut details).is_err(),
                "trailing bytes after the empty form must be refused: {tail:?}"
            );
        }
    }

    use super::*;
    use alloc::vec;

    #[test]
    fn read_varint_rejects_tenth_group_overflow() {
        let mut max = [0xffu8; 10];
        max[9] = 0x01;
        let mut off = 0usize;
        assert_eq!(read_varint(&max, &mut off).unwrap(), u64::MAX);

        let mut overflow = [0x80u8; 10];
        overflow[9] = 0x02;
        let mut off = 0usize;
        assert_eq!(
            read_varint(&overflow, &mut off).unwrap_err().kind,
            ShlosiloErrorKind::EncodingInvalidFormat
        );
    }

    #[test]
    fn writer_preserves_empty_forms_and_varint_boundaries() {
        let mut pool: [ExportedTransferDetail; 1] =
            core::array::from_fn(|_| ExportedTransferDetail::default());
        for wire in [&[0u8][..], &[3u8, 0, 0, 0][..]] {
            let parsed =
                ExportedTransferDetails::from_bytes(wire, &mut pool).expect("parse empty export");
            let mut out = [0u8; 8];
            let n = serialize_output_export_into(&parsed, &mut out).expect("write empty export");
            assert_eq!(&out[..n], wire, "empty form must keep its original shape");
        }

        let details = SliceVec::new(&mut pool);
        let export = ExportedTransferDetails {
            offset: 128,
            size: u64::MAX,
            tuple_form: true,
            details,
        };
        let mut out = [0u8; 16];
        let n = serialize_output_export_into(&export, &mut out).expect("write varints");
        assert_eq!(
            &out[..n],
            &[3, 0x80, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0],
            "writer must emit canonical LEB128 at the 7-bit and u64 boundaries"
        );
    }

    #[test]
    fn writer_rejects_inconsistent_short_form() {
        let mut pool: [ExportedTransferDetail; 1] =
            core::array::from_fn(|_| ExportedTransferDetail::default());
        let mut details = SliceVec::new(&mut pool);
        details
            .push(ExportedTransferDetail::default())
            .expect("one detail");
        let export = ExportedTransferDetails {
            offset: 0,
            size: 1,
            tuple_form: false,
            details,
        };
        let mut out = [0u8; 8];
        assert_eq!(
            serialize_output_export_into(&export, &mut out)
                .unwrap_err()
                .kind,
            ShlosiloErrorKind::EncodingInvalidFormat
        );
    }

    #[test]
    fn writer_pins_multiple_records_and_additional_keys() {
        use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
        use curve25519_dalek::scalar::Scalar;

        let point = |n: u64| {
            (ED25519_BASEPOINT_TABLE * &Scalar::from(n))
                .compress()
                .to_bytes()
        };
        let (pk1, pk2, tx_pubkey, additional_key) = (point(1), point(2), point(3), point(4));

        let mut pool: [ExportedTransferDetail; 2] =
            core::array::from_fn(|_| ExportedTransferDetail::default());
        let mut details = SliceVec::new(&mut pool);
        details
            .push(ExportedTransferDetail {
                version: 1,
                pubkey: pk1,
                internal_output_index: 1,
                global_output_index: 2,
                tx_pubkey,
                flags: 0x0c,
                amount: 100,
                additional_tx_keys: heapless::Vec::from_slice(&[zeroize::Zeroizing::new(
                    additional_key,
                )])
                .unwrap(),
                major: 0,
                minor: 0,
            })
            .expect("first detail");
        details
            .push(ExportedTransferDetail {
                version: 2,
                pubkey: pk2,
                internal_output_index: 3,
                global_output_index: 4,
                tx_pubkey,
                flags: 0x01,
                amount: 200,
                additional_tx_keys: heapless::Vec::new(),
                major: 1,
                minor: 2,
            })
            .expect("second detail");

        let export = ExportedTransferDetails {
            offset: 7,
            size: 9,
            tuple_form: true,
            details,
        };
        let mut out = [0u8; 256];
        let written = serialize_output_export_into(&export, &mut out).expect("write export");

        // Independent expected byte layout: header, then two records. The first
        // record carries one additional tx key; the second carries none.
        let mut expected = Vec::new();
        expected.extend_from_slice(&[3, 7, 9, 2, 1]);
        expected.extend_from_slice(&pk1);
        expected.extend_from_slice(&[1, 2]);
        expected.extend_from_slice(&tx_pubkey);
        expected.extend_from_slice(&[0x0c, 100, 1]);
        expected.extend_from_slice(&additional_key);
        expected.extend_from_slice(&[0, 0]);
        expected.extend_from_slice(&[2]);
        expected.extend_from_slice(&pk2);
        expected.extend_from_slice(&[3, 4]);
        expected.extend_from_slice(&tx_pubkey);
        expected.extend_from_slice(&[0x01, 0xc8, 0x01, 0, 1, 2]);
        assert_eq!(
            &out[..written],
            expected.as_slice(),
            "writer must preserve record order and additional-key bytes"
        );
    }

    #[test]
    fn export_parser_rejects_tenth_group_overflow() {
        let mut bytes = [0x80u8; 10];
        bytes[9] = 0x02;
        let mut details: [ExportedTransferDetail; 4] = core::array::from_fn(|_| Default::default());
        assert_eq!(
            ExportedTransferDetails::from_bytes(&bytes, &mut details)
                .unwrap_err()
                .kind,
            ShlosiloErrorKind::EncodingInvalidFormat
        );
    }

    #[test]
    fn tuple_head_rejects_one_and_two() {
        let mut details: [ExportedTransferDetail; 4] = core::array::from_fn(|_| Default::default());
        for head in [1u8, 2] {
            assert_eq!(
                ExportedTransferDetails::from_bytes(&[head, 0, 0, 0], &mut details)
                    .unwrap_err()
                    .kind,
                ShlosiloErrorKind::EncodingInvalidFormat,
                "tuple head {head} must be refused"
            );
        }
    }

    #[test]
    fn tuple_head_three_parses() {
        let mut details: [ExportedTransferDetail; 4] = core::array::from_fn(|_| Default::default());
        let parsed = ExportedTransferDetails::from_bytes(&[3, 0, 0, 0], &mut details).unwrap();
        assert_eq!((parsed.offset, parsed.size), (0, 0));
        assert!(parsed.details.is_empty());
    }

    fn encode_varint_leb(v: u64) -> Vec<u8> {
        // Independent implementation for fixture construction (does not depend on transaction::encode_varint; cross-validated)
        let mut out = Vec::new();
        let mut v = v;
        loop {
            let b = (v & 0x7F) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
        out
    }

    fn make_detail_bytes(idx: u64, with_key_image_request: bool) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&encode_varint_leb(1)); // version
        b.extend_from_slice(&[0x11u8; 32]); // output pubkey
        b.extend_from_slice(&encode_varint_leb(idx)); // internal_output_index
        b.extend_from_slice(&encode_varint_leb(idx + 1000)); // global_output_index
        b.extend_from_slice(&[0x22u8; 32]); // tx_pubkey
        let flags: u8 = if with_key_image_request {
            0b0001_0100
        } else {
            0b0000_0100
        };
        b.push(flags);
        b.extend_from_slice(&encode_varint_leb(123_456_789)); // amount piconero
        b.extend_from_slice(&encode_varint_leb(1)); // 1 additional key
        b.extend_from_slice(&[0x33u8; 32]);
        b.extend_from_slice(&encode_varint_leb(1)); // major (subaddress)
        b.extend_from_slice(&encode_varint_leb(2)); // minor
        b
    }

    #[test]
    fn parse_single_detail() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&encode_varint_leb(3)); // has_transfers
        bytes.extend_from_slice(&encode_varint_leb(0)); // offset
        bytes.extend_from_slice(&encode_varint_leb(1)); // total
        bytes.extend_from_slice(&encode_varint_leb(1)); // record_count
        bytes.extend_from_slice(&make_detail_bytes(0, false));

        let mut pool: [ExportedTransferDetail; 4] =
            core::array::from_fn(|_| ExportedTransferDetail::default());
        let parsed = ExportedTransferDetails::from_bytes(&bytes, &mut pool).unwrap();
        assert_eq!(parsed.details.len(), 1);
        let d = &parsed.details[0];
        assert_eq!(d.pubkey, [0x11u8; 32]);
        assert_eq!(d.tx_pubkey, [0x22u8; 32]);
        assert_eq!(d.internal_output_index, 0);
        assert_eq!(d.global_output_index, 1000);
        assert_eq!(d.amount, 123_456_789);
        assert!(d.is_rct());
        assert!(!d.is_key_image_request());
        assert_eq!(d.major, 1);
        assert_eq!(d.minor, 2);
        assert_eq!(d.additional_tx_keys.len(), 1);
        assert_eq!(*d.additional_tx_keys[0], [0x33u8; 32]);
    }

    #[test]
    fn parse_multiple_details() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&encode_varint_leb(3));
        bytes.extend_from_slice(&encode_varint_leb(42));
        bytes.extend_from_slice(&encode_varint_leb(3)); // total
        bytes.extend_from_slice(&encode_varint_leb(3)); // record_count
        bytes.extend_from_slice(&make_detail_bytes(0, true));
        bytes.extend_from_slice(&make_detail_bytes(1, true));
        bytes.extend_from_slice(&make_detail_bytes(2, false));

        let mut pool: [ExportedTransferDetail; 4] =
            core::array::from_fn(|_| ExportedTransferDetail::default());
        let parsed = ExportedTransferDetails::from_bytes(&bytes, &mut pool).unwrap();
        assert_eq!(parsed.offset, 42);
        assert_eq!(parsed.details.len(), 3);
        assert!(parsed.details[0].is_key_image_request());
        assert!(parsed.details[1].is_key_image_request());
        assert!(!parsed.details[2].is_key_image_request());
    }

    #[test]
    fn no_transfers_short_form() {
        let mut pool: [ExportedTransferDetail; 4] =
            core::array::from_fn(|_| ExportedTransferDetail::default());
        let parsed = ExportedTransferDetails::from_bytes(&[0x00], &mut pool).unwrap();
        assert!(parsed.details.is_empty());
    }

    #[test]
    fn truncated_input_rejected() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&encode_varint_leb(3));
        bytes.extend_from_slice(&encode_varint_leb(0));
        bytes.extend_from_slice(&encode_varint_leb(1));
        bytes.extend_from_slice(&encode_varint_leb(0));
        bytes.extend_from_slice(&make_detail_bytes(0, false));
        // Truncated pubkey
        bytes.truncate(bytes.len() - 10);
        let mut pool: [ExportedTransferDetail; 4] =
            core::array::from_fn(|_| ExportedTransferDetail::default());
        assert!(ExportedTransferDetails::from_bytes(&bytes, &mut pool).is_err());
    }

    #[test]
    fn key_images_round_trip() {
        let records = vec![([0xAAu8; 32], [0xBBu8; 64]), ([0xCCu8; 32], [0xDDu8; 64])];
        let bytes = serialize_key_images(&records);
        assert_eq!(bytes.len(), 2 * KEY_IMAGE_RECORD_LEN);
        let back = deserialize_key_images(&bytes);
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].0, [0xAAu8; 32]);
        assert_eq!(back[1].1, [0xDDu8; 64]);
    }

    #[test]
    fn key_images_partial_tail_dropped() {
        // keystone From<&Vec<u8>>: while (data.len() - i) > 64 → the trailing remnant is dropped
        let mut bytes = serialize_key_images(&[([0xAAu8; 32], [0xBBu8; 64])]);
        bytes.extend_from_slice(&[0xFFu8; 50]);
        let back = deserialize_key_images(&bytes);
        assert_eq!(back.len(), 1);
    }
}
