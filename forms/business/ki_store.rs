//! Pairing key-image retention store policy (fix37), extracted from the
//! forgebox task glue (`product_task.c`) so the semantics are host-testable.
//!
//! Scope note: this module owns ONLY the pure store policy. The storage
//! arrays stay with the L3 host (caller-storage / zero-alloc discipline), and
//! the sign leg's read-side fingerprint filter lives in [`crate::business::sign`].
//!
//! The invariants below are the fail-closed retention merge contract:
//!
//! - **I1 card swap voids the whole store**: a homogeneous non-empty incoming
//!   batch clears the store when **any live store record** has a different
//!   `wallet_fp`. This also cleans legacy mixed stores.
//! - **I2 same (fp, idx) overwrites**: a record matching an existing slot by
//!   `(wallet_fp, transfer_idx)` overwrites that slot in place.
//! - **I3 append and capacity**: no match → append at `len`; store full → the
//!   record is dropped (the sign leg's conservative gap filler covers). Updates
//!   of existing slots still happen when the store is full.
//! - **I3b incoming-batch truncation**: after whole-batch validation, at most
//!   `capacity` incoming records are considered (mirrors the C loop bound
//!   `i < PAIRING_KI_MAX`).
//! - **I4 fail-closed batch validation**: before any mutation, `len` must be
//!   in range, every incoming record must share one `wallet_fp`, and incoming
//!   `transfer_idx` values must be unique. Validation covers the entire incoming
//!   slice, including records beyond capacity that will later be truncated.

use crate::business::sign::WalletKiRecord;

/// Per-batch merge accounting (diagnostics / tests; callers may ignore).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MergeStats {
    /// I1 fired: the store was voided before merging.
    pub cleared: bool,
    /// Existing slots overwritten (I2).
    pub updated: usize,
    /// New slots appended (I3).
    pub appended: usize,
    /// Records dropped because the store was full (I3).
    pub dropped: usize,
}

/// Rejection reasons for the fail-closed retention merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KiStoreMergeError {
    /// The caller-supplied live length exceeds the store capacity.
    InvalidLength,
    /// Incoming records do not all share one wallet fingerprint.
    MixedFingerprint,
    /// Incoming records contain a duplicate wallet transfer index.
    DuplicateIndex,
}

/// Union-merge `incoming` into `store[..*len]`, updating `*len` only on success.
///
/// `store` is caller storage (its `len()` is the capacity). The entire incoming
/// batch is validated before any mutation; validation includes records beyond
/// the capacity that will later be truncated. Pure: no allocation, no I/O.
pub fn merge_pairing_records(
    store: &mut [WalletKiRecord],
    len: &mut usize,
    incoming: &[WalletKiRecord],
) -> Result<MergeStats, KiStoreMergeError> {
    let cap = store.len();
    if *len > cap {
        return Err(KiStoreMergeError::InvalidLength);
    }
    if incoming.is_empty() {
        return Ok(MergeStats::default());
    }

    let wallet_fp = incoming[0].wallet_fp;
    if incoming.iter().any(|rec| rec.wallet_fp != wallet_fp) {
        return Err(KiStoreMergeError::MixedFingerprint);
    }
    for (index, rec) in incoming.iter().enumerate() {
        if incoming[..index]
            .iter()
            .any(|previous| previous.transfer_idx == rec.transfer_idx)
        {
            return Err(KiStoreMergeError::DuplicateIndex);
        }
    }

    let mut stats = MergeStats::default();

    // I1: any live foreign record voids the whole store, including legacy mixes.
    if *len > 0 && store[..*len].iter().any(|rec| rec.wallet_fp != wallet_fp) {
        *len = 0;
        stats.cleared = true;
    }

    // I3b: at most `cap` incoming records are considered after validation.
    for rec in incoming.iter().take(cap) {
        // I2: match by (wallet_fp, transfer_idx) — first match wins.
        let mut j = 0usize;
        while j < *len {
            if store[j].transfer_idx == rec.transfer_idx && store[j].wallet_fp == rec.wallet_fp {
                break;
            }
            j += 1;
        }
        // I3: full store drops appends (updates matched above survive).
        if j >= cap {
            stats.dropped += 1;
            continue;
        }
        store[j] = *rec;
        if j == *len {
            *len += 1;
            stats.appended += 1;
        } else {
            stats.updated += 1;
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    const FP_A: [u8; 8] = [0xA0; 8];
    const FP_B: [u8; 8] = [0xB0; 8];

    fn rec(fp: [u8; 8], idx: u32, ki: u8) -> WalletKiRecord {
        WalletKiRecord {
            transfer_idx: idx,
            wallet_fp: fp,
            key_image: [ki; 32],
            out_pub: [ki; 32],
            subaddress_major: idx,
            subaddress_minor: u32::from(ki),
        }
    }

    fn store3() -> [WalletKiRecord; 4] {
        [rec(FP_A, 0, 0xEE); 4] // 0xEE = poison; slots must never leak into results
    }

    fn key_images(store: &[WalletKiRecord], len: usize) -> Vec<[u8; 32]> {
        store[..len].iter().map(|r| r.key_image).collect()
    }

    fn assert_records_eq(actual: &[WalletKiRecord], expected: &[WalletKiRecord]) {
        assert_eq!(actual.len(), expected.len());
        for (index, (actual, expected)) in actual.iter().zip(expected).enumerate() {
            assert_eq!(
                actual.transfer_idx, expected.transfer_idx,
                "record {index} idx"
            );
            assert_eq!(actual.wallet_fp, expected.wallet_fp, "record {index} fp");
            assert_eq!(actual.key_image, expected.key_image, "record {index} ki");
            assert_eq!(actual.out_pub, expected.out_pub, "record {index} out_pub");
            assert_eq!(
                actual.subaddress_major, expected.subaddress_major,
                "record {index} major"
            );
            assert_eq!(
                actual.subaddress_minor, expected.subaddress_minor,
                "record {index} minor"
            );
        }
    }

    #[test]
    fn empty_batch_is_noop_even_on_wallet_change() {
        let mut store = store3();
        let mut len = 1;
        store[0] = rec(FP_A, 0, 0x01);
        let stats = merge_pairing_records(&mut store, &mut len, &[]).unwrap();
        assert!(!stats.cleared, "empty batch must not void the store");
        assert_eq!((stats.updated, stats.appended, stats.dropped), (0, 0, 0));
        assert_eq!(len, 1);
        assert_eq!(key_images(&store, len), vec![[0x01; 32]]);
    }

    #[test]
    fn empty_store_appends_without_clear() {
        let mut store = store3();
        let mut len = 0;
        let stats = merge_pairing_records(&mut store, &mut len, &[rec(FP_A, 0, 0x02)]).unwrap();
        assert!(!stats.cleared);
        assert_eq!(stats.appended, 1);
        assert_eq!(len, 1);
    }

    #[test]
    fn same_fp_same_idx_overwrites_in_place() {
        // I2
        let mut store = store3();
        let mut len = 2;
        store[0] = rec(FP_A, 0, 0x01);
        store[1] = rec(FP_A, 1, 0x02);
        let stats = merge_pairing_records(&mut store, &mut len, &[rec(FP_A, 1, 0x22)]).unwrap();
        assert!(!stats.cleared);
        assert_eq!((stats.updated, stats.appended, stats.dropped), (1, 0, 0));
        assert_eq!(len, 2);
        assert_eq!(key_images(&store, len), vec![[0x01; 32], [0x22; 32]]);
        assert_eq!(store[0].subaddress_major, 0);
        assert_eq!(store[0].subaddress_minor, 0x01);
        assert_eq!(store[1].subaddress_major, 1);
        assert_eq!(store[1].subaddress_minor, 0x22);
    }

    #[test]
    fn same_fp_new_idx_appends() {
        // I3
        let mut store = store3();
        let mut len = 1;
        store[0] = rec(FP_A, 0, 0x01);
        let stats = merge_pairing_records(&mut store, &mut len, &[rec(FP_A, 5, 0x55)]).unwrap();
        assert_eq!((stats.updated, stats.appended), (0, 1));
        assert_eq!(len, 2);
        assert_eq!(key_images(&store, len), vec![[0x01; 32], [0x55; 32]]);
    }

    #[test]
    fn wallet_change_voids_whole_store_then_appends() {
        // I1 — the fix37 card-swap semantics: stale records are void, never mixed.
        let mut store = store3();
        let mut len = 2;
        store[0] = rec(FP_A, 0, 0x01);
        store[1] = rec(FP_A, 1, 0x02);
        let stats = merge_pairing_records(&mut store, &mut len, &[rec(FP_B, 0, 0xB1)]).unwrap();
        assert!(stats.cleared);
        assert_eq!((stats.updated, stats.appended, stats.dropped), (0, 1, 0));
        assert_eq!(len, 1);
        assert_eq!(key_images(&store, len), vec![[0xB1; 32]]);
    }

    #[test]
    fn full_store_drops_appends_but_still_updates() {
        // I3: full → drop; I2 updates survive a full store.
        let mut store = [rec(FP_A, 0, 0x01), rec(FP_A, 1, 0x02)];
        let mut len = 2;
        let stats = merge_pairing_records(
            &mut store,
            &mut len,
            &[rec(FP_A, 1, 0x22), rec(FP_A, 7, 0x77)],
        )
        .unwrap();
        assert_eq!((stats.updated, stats.appended, stats.dropped), (1, 0, 1));
        assert_eq!(len, 2);
        assert_eq!(key_images(&store, len), vec![[0x01; 32], [0x22; 32]]);
    }

    #[test]
    fn incoming_batch_truncated_at_capacity() {
        // I3b: at most `capacity` incoming records are considered.
        let mut store = store3(); // capacity 4
        let mut len = 0;
        let batch: Vec<WalletKiRecord> = (0..6u8).map(|i| rec(FP_A, u32::from(i), i)).collect();
        let stats = merge_pairing_records(&mut store, &mut len, &batch).unwrap();
        assert_eq!(stats.appended, 4, "only capacity records considered");
        assert_eq!(len, 4);
        assert_eq!(
            key_images(&store, len),
            vec![[0x00; 32], [0x01; 32], [0x02; 32], [0x03; 32]]
        );
    }

    #[test]
    fn mixed_fingerprint_batch_is_rejected_without_mutation() {
        let mut store = store3();
        let mut len = 2;
        store[0] = rec(FP_A, 0, 0x01);
        store[1] = rec(FP_A, 1, 0x02);
        let before = store;
        let batch = [rec(FP_A, 9, 0x99), rec(FP_B, 10, 0xBB)];

        assert_eq!(
            merge_pairing_records(&mut store, &mut len, &batch),
            Err(KiStoreMergeError::MixedFingerprint)
        );
        assert_eq!(len, 2, "mixed batch must not change len");
        assert_records_eq(&store, &before);
    }

    #[test]
    fn duplicate_transfer_index_batch_is_rejected_without_mutation() {
        let mut store = store3();
        let mut len = 1;
        store[0] = rec(FP_A, 0, 0x01);
        let before = store;
        let batch = [rec(FP_A, 7, 0x77), rec(FP_A, 7, 0x78)];

        assert_eq!(
            merge_pairing_records(&mut store, &mut len, &batch),
            Err(KiStoreMergeError::DuplicateIndex)
        );
        assert_eq!(len, 1, "duplicate batch must not change len");
        assert_records_eq(&store, &before);
    }

    #[test]
    fn invalid_length_is_rejected_without_mutation() {
        let mut store = store3();
        let before = store;
        let mut len = 5;
        assert_eq!(
            merge_pairing_records(&mut store, &mut len, &[rec(FP_A, 0, 0x01)]),
            Err(KiStoreMergeError::InvalidLength)
        );
        assert_eq!(len, 5);
        assert_records_eq(&store, &before);
    }

    #[test]
    fn beyond_capacity_mixed_tail_is_rejected_without_mutation() {
        let mut store = store3();
        let mut len = 1;
        store[0] = rec(FP_A, 0, 0x01);
        let before = store;
        let batch = [
            rec(FP_A, 1, 0x11),
            rec(FP_A, 2, 0x12),
            rec(FP_A, 3, 0x13),
            rec(FP_A, 4, 0x14),
            rec(FP_B, 5, 0x15),
        ];
        assert_eq!(
            merge_pairing_records(&mut store, &mut len, &batch),
            Err(KiStoreMergeError::MixedFingerprint)
        );
        assert_eq!(len, 1);
        assert_records_eq(&store, &before);
    }

    #[test]
    fn beyond_capacity_duplicate_tail_is_rejected_without_mutation() {
        let mut store = store3();
        let mut len = 1;
        store[0] = rec(FP_A, 0, 0x01);
        let before = store;
        let batch = [
            rec(FP_A, 1, 0x11),
            rec(FP_A, 2, 0x12),
            rec(FP_A, 3, 0x13),
            rec(FP_A, 4, 0x14),
            rec(FP_A, 4, 0x15),
        ];
        assert_eq!(
            merge_pairing_records(&mut store, &mut len, &batch),
            Err(KiStoreMergeError::DuplicateIndex)
        );
        assert_eq!(len, 1);
        assert_records_eq(&store, &before);
    }

    #[test]
    fn any_live_store_mismatch_clears_legacy_mixed_store() {
        let mut store = store3();
        let mut len = 2;
        store[0] = rec(FP_A, 0, 0x01);
        store[1] = rec(FP_B, 1, 0x02);
        let incoming = rec(FP_A, 2, 0x22);
        let stats = merge_pairing_records(&mut store, &mut len, &[incoming]).unwrap();
        assert!(stats.cleared, "a mismatch after store[0] must still clear");
        assert_eq!((stats.updated, stats.appended, stats.dropped), (0, 1, 0));
        assert_eq!(len, 1);
        assert_records_eq(
            &store,
            &[
                incoming,
                rec(FP_B, 1, 0x02),
                rec(FP_A, 0, 0xEE),
                rec(FP_A, 0, 0xEE),
            ],
        );
    }

    #[test]
    fn successful_same_fp_merge_preserves_legacy_record_bytes() {
        let mut store = store3();
        let mut len = 2;
        store[0] = rec(FP_A, 0, 0x01);
        store[1] = rec(FP_A, 1, 0x02);
        let updated = rec(FP_A, 1, 0x21);
        let appended = rec(FP_A, 2, 0x22);
        let stats = merge_pairing_records(&mut store, &mut len, &[updated, appended]).unwrap();
        assert!(!stats.cleared);
        assert_eq!((stats.updated, stats.appended, stats.dropped), (1, 1, 0));
        assert_eq!(len, 3);
        assert_records_eq(
            &store,
            &[rec(FP_A, 0, 0x01), updated, appended, rec(FP_A, 0, 0xEE)],
        );
    }

    #[test]
    fn update_survives_wallet_change_and_full_combo() {
        // I1 + I3 interaction: after a wallet-change clear the store is empty,
        // so a batch up to capacity appends cleanly even from a previously
        // full store.
        let mut store = [rec(FP_A, 0, 0x01), rec(FP_A, 1, 0x02)];
        let mut len = 2;
        let stats = merge_pairing_records(
            &mut store,
            &mut len,
            &[rec(FP_B, 0, 0xB0), rec(FP_B, 1, 0xB1)],
        )
        .unwrap();
        assert!(stats.cleared);
        assert_eq!((stats.updated, stats.appended, stats.dropped), (0, 2, 0));
        assert_eq!(len, 2);
        assert_eq!(key_images(&store, len), vec![[0xB0; 32], [0xB1; 32]]);
    }
}
