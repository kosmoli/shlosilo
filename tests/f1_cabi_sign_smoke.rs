//! F1 (pool #14, closed 2026-10-28): forgebox C-ABI smoke on REAL XMR
//! fixtures — the positive face the p002 boundary tests lacked.
//!
//! History note: the pool asked for the "2-input fixture" (P2IN's
//! unsigned_txset_2in.bin). The C-ABI key sources are BIP-39 entropy-bound
//! (KeySession/Legacy derive keys from entropy — the 10-07 key-supply
//! decision: seed = BIP-39), and P2IN is a NATIVE-key wallet unreachable
//! from any in-tree entropy (probed: 3 entropies x accounts 0-3, no match).
//! Its 2-input face is therefore covered at the raw-key layer by
//! tests/xmr_sign_zero_alloc.rs (now un-gated, P2IN keys embedded), while
//! this smoke drives the production-class REAL
//! 4-input capture (the 2026-10-23 D-shape fixture, TEST2 wallet) through
//! the C-ABI handle chain (review -> request entropy -> prepared attempt -> sign).
//! Unbound WP4 Indexed/Keyed/out-of-range checks, the A2-06 regressions
//! `bound_profile_rejects_mismatched_tail_view_before_entropy` and
//! `bound_profile_accepts_own_tail_view`, and the prepared-sign refusal when no
//! pairing retention records are available all use the same handle chain.
//!
//! Pins:
//! 1. handle-chain happy path: OK + non-trivial signed container
//! 2. prepared XMR sign refuses without pairing records
//! 3. a tampered payload is REJECTED before entropy, attempt, or sign
//! 4. the pinned TEST2 key material equals its BIP-39 derivation
//! 5. unbound WP4 views and the named A2-06 bound-profile reject/accept
//!    regressions use the handle chain
//!
//! Contract facts found the hard way (kept in comments so nobody re-trips):
//! - output buffers OVER the contract cap (16384) are REJECTED with
//!   BufferTooSmall (-20) by checked_slice_mut — bigger is not safer;
//! - Network::MoneroMainnet = 90 (0 is BitcoinMainnet and the sign core
//!   rejects the chain-kind mismatch).
// Chain axis: this file drives the xmr surface; without that switch the
// API it uses does not exist.
#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

mod common;

use common::rng_ffi::*;
use shlosilo::business::sign::WalletKiRecord;
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::error::ShlosiloErrorCode;
use shlosilo::ffi::error_code::OK;
use shlosilo::ffi::rng_source::shlosilo_review_attempt_id_ffi;
use shlosilo::rng::identity::SessionIdentity;
use shlosilo::types::key_session::KeySession;

const CONSTRUCTION: &[u8] = include_bytes!("fixtures/xmr_construction_unsorted_1023.bin");

// TEST2 test-wallet secrets (test-only; same material as golden_vin_order_1024).
const TEST2_ENTROPY: [u8; 32] = [
    0x57, 0xaa, 0x02, 0x25, 0x12, 0xf8, 0x65, 0x0c, 0xb8, 0x1d, 0xd3, 0xc9, 0x6c, 0x90, 0xc8, 0x03,
    0x8f, 0xc7, 0x20, 0x80, 0x3c, 0xdb, 0x50, 0xb2, 0x19, 0x8e, 0x8f, 0xf2, 0x26, 0xed, 0x0f, 0x5e,
];
const TEST2_VIEW_SK: [u8; 32] = [
    0x8d, 0xea, 0xed, 0xf1, 0x13, 0x7e, 0x24, 0xb9, 0xed, 0x25, 0x38, 0xae, 0x99, 0x53, 0x2f, 0x0f,
    0xf7, 0x71, 0x7c, 0x3c, 0x52, 0xd1, 0x16, 0x9c, 0xb0, 0x06, 0x88, 0x1c, 0x48, 0xa7, 0xbb, 0x04,
];
const TEST2_SPEND_SK: [u8; 32] = [
    0x12, 0x83, 0xcb, 0xd5, 0x3a, 0x57, 0x9f, 0x0e, 0x34, 0x90, 0xf3, 0xd9, 0x97, 0x8d, 0x7d, 0x42,
    0x3f, 0x98, 0x69, 0x23, 0xb3, 0x25, 0xa2, 0x33, 0x45, 0x4f, 0xb9, 0x91, 0xd0, 0xbb, 0x28, 0x0d,
];

/// Network::MoneroMainnet discriminant (forms/network.rs) — 0 would be
/// BitcoinMainnet and the sign core rejects the chain-kind mismatch.
const MONERO_MAINNET: u32 = 90;

/// The TEST2 wallet's full key-image table (transfer position -> KI hex) —
/// the same anchor golden_vin_order_1024 pins. The sign's key_images_list
/// spans 0..=max(selected), with selected positions derived from the tx
/// sources and the OTHER holes filled from the pairing retention records
/// (forms/business/sign.rs) — a hole neither side fills refuses the sign
/// with KeyImageRecordMissing (-34). The device gets this table from the
/// keyimages-sync pairing beat (fix37 store).
const KI_HEX: [&str; 13] = [
    "49e43bb86116b14855827c2c3f17852e7455fc18ceb3f1822e970c007e585ab5",
    "2c85f150ef6de077ad85b15a7345dc3143ca72b4d69fc84241545f4a393a915c",
    "7306860214b4150ea4a3d28e615ed8931f2b0c4fea5331d7e2d80848662a9f80",
    "c0e6f88e409815a9cfb72b6ce479a2d1a45a24a3670f3436b225a9b808be422f",
    "dbb3d6b755d76e458c53844e93a694a5f791b81cb6f1c81822bfe897b1b42599",
    "865ad3ac91cde0c32a7d1e8ddc00a9fce4ce7cffdd8118e54e9ffbbe019bcea1",
    "431e1a493aa06bab0200fa43cf792f8329d4ed22f28563eea24c4986949cca5e",
    "75bbf00fd5437d3053dfc528eeb97b781350fca8f5cea20229017c6fd4d50d09",
    "1d4e1c5514bf53f12df4b277cb2b6ffd363d03fdaab439db9bcdb54b7c20166e",
    "b91046b0bc1decbdd70ca3914013e49839335c329016f613a3646f39ee03ac4c",
    "01616a00aa30eb73be7929ae5f18e41fca68302e9e81ef9783df2baf39595284",
    "ac27a182204551051e0de64910e95df8ad944ec093d3ae0aacd5bacf51a59362",
    "dec877e35f6c7f14361167e4d27472b404403775113d79b37c29d0332c446587",
];

fn hex32(h: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

fn test2_records() -> (Vec<WalletKiRecord>, usize) {
    use shlosilo::business::sign::wallet_fingerprint;
    use shlosilo::chain::xmr::key_image_export::{decrypt_export_payload, OUTPUT_EXPORT_MAGIC};
    use shlosilo::chain::xmr::output_export::{ExportedTransferDetail, ExportedTransferDetails};
    use shlosilo::chain::xmr::subaddress::{
        calc_output_key_offset_owned, derive_input_from_source, derive_key_image_with_offset,
        derive_subaddress_spend_pub, wallet_owns_destination,
    };
    use shlosilo::chain::xmr::unsigned_txset::{
        deserialize_unsigned_tx, TxConstructionData, TxDestinationEntry, TxSourceEntry,
        UnsignedTxPools,
    };

    // 1. Parse the construction and derive the pairing KI records from the
    //    wallet — the same data the device's fix37 pairing store holds.
    let w = wire();
    let mut p_txes = core::array::from_fn::<Option<TxConstructionData<'_>>, 8, _>(|_| None);
    let mut p_src = core::array::from_fn::<Option<TxSourceEntry>, 32, _>(|_| None);
    let mut p_sd =
        core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
    let mut p_sel = [0usize; 256];
    let mut p_ex = [0u8; 8192];
    let mut p_de =
        core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
    let mut p_su = [0u32; 256];
    let utx = deserialize_unsigned_tx(
        &w,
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
    .expect("parse 1023 construction");
    let tx = utx.txes.iter().flatten().next().expect("one construction");
    let n_in = tx.sources.iter().flatten().count();
    assert_eq!(n_in, 4, "the D-shape fixture has four inputs");

    let m = Mnemonic::from_entropy(&TEST2_ENTROPY).expect("mnemonic");
    let seed = m.to_seed(b"").expect("seed");
    let path = shlosilo::derivation::monero_reduce_scalar::MoneroPath::mainnet(0);
    let kp =
        shlosilo::derivation::monero_reduce_scalar::derive(seed.as_ref(), &path).expect("derive");
    let spend_sec =
        *shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes(kp.spend_priv()).expose();
    let view_sec =
        *shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes(kp.view_priv()).expose();
    let spend_pub = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(spend_sec))
        .compress()
        .to_bytes();
    let view_pub = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(view_sec))
        .compress()
        .to_bytes();
    let fp = wallet_fingerprint(&spend_pub, &view_pub);

    // Real wallet2 output-export table for TEST2. Transfer order is the
    // export order; each record's out_pub and exact index come from the same
    // detail, never from unsigned-destination order or a default index.
    let mut export_details = core::array::from_fn::<ExportedTransferDetail, 128, _>(|_| {
        ExportedTransferDetail::default()
    });
    let export_bytes = include_bytes!("fixtures/test2_outputs_all.bin");
    let (_, _, export_plain) = decrypt_export_payload(export_bytes, OUTPUT_EXPORT_MAGIC, &view_sec)
        .expect("decrypt export");
    let export = ExportedTransferDetails::from_bytes(&export_plain, &mut export_details)
        .expect("parse real TEST2 output export");
    assert!(export.details.len() >= KI_HEX.len());

    // Retain the historical anchored slots plus real export details that
    // match a destination in this construction. Selection is by exact derived
    // spend public key, never by destination/export position.
    // Match wallet2's bounded candidate order: main tx key first, then the
    // indexed additional key (or the sole additional key). This is the same
    // selection rule as the production pairing path.
    fn exported_key_image(
        spend_sec: &[u8; 32],
        view_sec: &[u8; 32],
        detail: &ExportedTransferDetail,
        slot: usize,
    ) -> [u8; 32] {
        let mut keys = vec![&detail.tx_pubkey];
        let idx = usize::try_from(detail.internal_output_index).ok();
        let additional = if detail.additional_tx_keys.len() == 1 {
            Some(&detail.additional_tx_keys[0])
        } else {
            idx.and_then(|i| detail.additional_tx_keys.get(i))
        };
        if let Some(key) = additional {
            keys.push(key);
        }
        for key in keys {
            if let Ok(offset) = calc_output_key_offset_owned(
                view_sec,
                key,
                detail.internal_output_index,
                detail.major,
                detail.minor,
            ) {
                if let Ok(image) =
                    derive_key_image_with_offset(spend_sec, offset.expose(), &detail.pubkey)
                {
                    return image;
                }
            }
        }
        panic!("selected export key image at slot {slot}: no wallet2 candidate matched");
    }

    let mut records = Vec::new();
    for (i, detail) in export.details.iter().enumerate() {
        let spend_pub = if (detail.major, detail.minor) == (0, 0) {
            spend_pub
        } else {
            derive_subaddress_spend_pub(&spend_pub, &view_sec, detail.major, detail.minor)
                .unwrap_or_else(|error| panic!("export spend pub at slot {i}: {error:?}"))
        };
        let matches_destination = tx
            .splitted_dsts
            .iter()
            .any(|dest| dest.spend_public_key == spend_pub);
        if i >= KI_HEX.len() && !matches_destination {
            continue;
        }
        let key_image = exported_key_image(&spend_sec, &view_sec, detail, i);
        if let Some(expected) = KI_HEX.get(i) {
            assert_eq!(
                key_image,
                hex32(expected),
                "historical KI anchor at slot {i}"
            );
        }
        records.push(WalletKiRecord {
            transfer_idx: i as u32,
            wallet_fp: fp,
            key_image,
            out_pub: detail.pubkey,
            subaddress_major: detail.major,
            subaddress_minor: detail.minor,
        });
    }
    let mut covered_owned = 0usize;
    for dest in tx.splitted_dsts.iter() {
        if !wallet_owns_destination(&spend_pub, &view_sec, dest) {
            continue;
        }
        let exact_index = if dest.spend_public_key == spend_pub {
            Some((0, 0))
        } else {
            let mut found = None;
            'scan: for major in 0..=8 {
                for minor in 0..=200 {
                    if let Ok(candidate) =
                        derive_subaddress_spend_pub(&spend_pub, &view_sec, major, minor)
                    {
                        if candidate == dest.spend_public_key {
                            found = Some((major, minor));
                            break 'scan;
                        }
                    }
                }
            }
            found
        }
        .expect("owned destination must have an exact legacy index");
        assert!(
            records
                .iter()
                .any(|record| (record.subaddress_major, record.subaddress_minor) == exact_index),
            "real export must cover every owned destination"
        );
        covered_owned += 1;
    }
    assert!(covered_owned > 0, "fixture must contain owned destinations");
    let selected_transfers: Vec<usize> = tx.selected_transfers.iter().copied().take(n_in).collect();
    let selected_indices: Vec<(u32, u32)> = selected_transfers
        .iter()
        .map(|&index| {
            let record = &records[index];
            (record.subaddress_major, record.subaddress_minor)
        })
        .collect();
    let isolation_slot = records
        .iter()
        .enumerate()
        .find(|(_, record)| {
            let index = (record.subaddress_major, record.subaddress_minor);
            record.transfer_idx as usize >= KI_HEX.len()
                && !selected_indices.contains(&index)
                && records
                    .iter()
                    .filter(|other| (other.subaddress_major, other.subaddress_minor) == index)
                    .count()
                    == 1
        })
        .map(|(slot, _)| slot)
        .expect("a unique unselected real export index must match a destination");
    // Sanity: the retention table must agree with the fresh derivation on the
    // actually-selected positions (the pairing beat stores derived KIs).
    for (i, src) in tx.sources.iter().flatten().enumerate() {
        let (image, _mask) = derive_input_from_source(
            &view_sec,
            &spend_sec,
            src,
            tx.subaddr_account,
            &tx.subaddr_indices,
        )
        .expect("derive input (ownership verified inside)");
        assert_eq!(
            image, records[tx.selected_transfers[i]].key_image,
            "retention record must equal the derived key image at slot {}",
            i
        );
    }

    (records, isolation_slot)
}

// Fresh tx-key entropy: fixed value keeps the smoke deterministic-ish.
const FRESH_ENTROPY: [u8; 32] = [
    0x5c, 0x81, 0xd4, 0xe2, 0x9a, 0x07, 0xb6, 0x3f, 0x18, 0xe5, 0xc0, 0x7d, 0x62, 0xa9, 0x4b, 0x38,
    0xf0, 0xe1, 0xc7, 0x5a, 0x26, 0xd8, 0xb3, 0x94, 0x01, 0xf7, 0xea, 0x2c, 0x5b, 0x6d, 0x83, 0x19,
];

#[test]
fn unbound_wp4_source_uses_handle_chain_not_legacy_raw_entropy() {
    let source = include_str!("f1_cabi_sign_smoke.rs");
    let start = source
        .rfind("// WP4_UNBOUND_BEGIN")
        .expect("unbound WP4 region start marker");
    let end = source
        .rfind("// WP4_UNBOUND_END")
        .expect("unbound WP4 region end marker");
    let region = &source[start..end];
    assert!(
        !region.contains("FRESH_ENTROPY.as_ptr()"),
        "unbound WP4 must not pass raw entropy to a legacy signer"
    );
    assert!(
        region.contains("sign_with_tail_view(0, &records)"),
        "unbound WP4 must sign Indexed through the handle-chain helper"
    );
    assert!(
        region.contains("sign_with_tail_view(1, &records)"),
        "unbound WP4 must sign Keyed through the handle-chain helper"
    );
    assert!(
        region.contains("ReviewHandle::open"),
        "unbound WP4 must reject an invalid view through review_open"
    );

    let reject_start = source
        .rfind("// A2_06_REJECT_BEGIN")
        .expect("bound A2-06 reject region start marker");
    let reject_end = source
        .rfind("// A2_06_REJECT_END")
        .expect("bound A2-06 reject region end marker");
    let reject_region = &source[reject_start..reject_end];
    assert!(
        reject_region.contains("shlosilo_review_open_ffi("),
        "bound-profile mismatch must be rejected by review_open"
    );
    assert!(
        !reject_region.contains("FRESH_ENTROPY.as_ptr()"),
        "bound-profile reject regression must not pass raw entropy"
    );

    let accept_start = source
        .rfind("// A2_06_ACCEPT_BEGIN")
        .expect("bound A2-06 accept region start marker");
    let accept_end = source
        .rfind("// A2_06_ACCEPT_END")
        .expect("bound A2-06 accept region end marker");
    let accept_region = &source[accept_start..accept_end];
    assert!(
        accept_region.contains("ReviewHandle::open"),
        "bound-profile own-view control must use the handle chain"
    );
    assert!(
        accept_region.contains("sign_prepared("),
        "bound-profile own-view control must sign through a prepared attempt"
    );
    assert!(
        !accept_region.contains("FRESH_ENTROPY.as_ptr()"),
        "bound-profile accept regression must not pass raw entropy"
    );
}

fn wire() -> Vec<u8> {
    let mut w = vec![0x02u8, 0x01u8];
    w.extend_from_slice(CONSTRUCTION);
    w
}

/// The UR payload shape the C-ABI review/sign chain expects: the ENCRYPTED
/// unsigned-txset blob (the fixture family is encrypted too). Feeding the
/// plain construction gets rejected (-21): the core decrypts the payload
/// with the derived view key first (found the hard way 2026-10-28).
fn enc_payload() -> Vec<u8> {
    use rand_chacha::rand_core::SeedableRng;
    use shlosilo::chain::xmr::signed_txset::encrypt_unsigned_txset;
    use shlosilo::chain::xmr::unsigned_txset::{
        deserialize_unsigned_tx, serialize_unsigned_tx, TxConstructionData, TxDestinationEntry,
        TxSourceEntry, UnsignedTxPools,
    };
    let mut p_txes = core::array::from_fn::<Option<TxConstructionData<'_>>, 8, _>(|_| None);
    let mut p_src = core::array::from_fn::<Option<TxSourceEntry>, 32, _>(|_| None);
    let mut p_sd =
        core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
    let mut p_sel = [0usize; 256];
    let mut p_ex = [0u8; 8192];
    let mut p_de =
        core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
    let mut p_su = [0u32; 256];
    let utx = deserialize_unsigned_tx(
        &wire(),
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
    .expect("parse 1023 construction");
    let plain = serialize_unsigned_tx(&utx);
    // RequestDigest v2 commits to the exact encrypted payload. Keep the input
    // envelope byte-stable or every derived stream (and the golden) changes.
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([0xC1; 32]);
    encrypt_unsigned_txset(plain, &TEST2_VIEW_SK, &mut rng)
        .expect("encrypt")
        .to_vec()
}

/// Contract pin: the prepared handle chain still refuses an XMR sign whose
/// wallet-indexed key_images span cannot be filled without pairing retention
/// (KeyImageRecordsMissing = -34). The attempt is consumed on this actual
/// signing outcome; no placeholder key image may be emitted.
#[test]
fn f1_prepared_sign_refuses_xmr_without_records() {
    let session = KeySession::from_entropy(&TEST2_ENTROPY, b"").expect("real TEST2 KeySession");
    let payload = enc_payload();
    let context = ReviewContext::new("xmr-txunsigned", MONERO_MAINNET as u8, 0, 1, None);
    let session_id = SessionIdentity([0x36; 32]);
    let attempt_nonce = 12;
    let mut review = ReviewHandle::open(&session, &payload, &context, session_id, attempt_nonce)
        .expect("real XMR review opens");
    assert_eq!(review.requirement(), 1, "XMR review must require entropy");

    let mut attempt_id = [0u8; 32];
    let rc = unsafe { shlosilo_review_attempt_id_ffi(review.as_ptr(), attempt_id.as_mut_ptr()) };
    assert_eq!(rc, OK, "review attempt-id query must succeed: {rc}");
    let mut source =
        SourceHandle::open(EntropyScript::from_roots([FRESH_ENTROPY])).expect("source opens");
    let mut entropy = source
        .acquire(&attempt_id)
        .expect("request entropy acquires for the reviewed attempt");
    assert_eq!(source.script().calls(), 1, "acquire calls the source once");
    assert_eq!(source.close(), 0, "entropy source closes after acquire");
    let mut attempt = AttemptHandle::prepare(&mut review, Some(&mut entropy))
        .expect("reviewed XMR attempt prepares without retention records");
    assert!(review.as_ptr().is_null(), "prepare consumes the review");
    assert!(
        entropy.as_ptr().is_null(),
        "prepare consumes request entropy"
    );

    let signed = sign_prepared(&mut attempt, &[]);
    assert_eq!(
        signed.rc,
        ShlosiloErrorCode::KeyImageRecordsMissing as i32,
        "prepared XMR sign must refuse when retention cannot fill the key-image span"
    );
    assert_eq!(signed.len, 0, "refused sign must publish no bytes");
    assert!(
        signed.bytes.is_empty(),
        "refused sign must emit no container"
    );
    assert!(
        attempt.as_ptr().is_null(),
        "actual prepared-sign outcome consumes the attempt"
    );
}

/// Discriminating pin: a tampered payload cannot authenticate under the
/// active seed (SeedMismatch = -36). The handle chain rejects it during
/// review, before request entropy, attempt preparation, or signing.
#[test]
fn f1_review_open_rejects_tampered_payload() {
    use shlosilo::ffi::rng_source::{
        shlosilo_review_handle_ws_len, shlosilo_review_open_ffi, ShlosiloReviewedRequest,
        ShlosiloSigningRequestContext,
    };

    let session = KeySession::from_entropy(&TEST2_ENTROPY, b"").expect("real TEST2 KeySession");
    let context = ReviewContext::new("xmr-txunsigned", MONERO_MAINNET as u8, 0, 1, None);
    let session_id = SessionIdentity([0x36; 32]);
    let attempt_nonce = 12;
    let mut source =
        SourceHandle::open(EntropyScript::from_roots([FRESH_ENTROPY])).expect("source opens");

    // Control: the same real fixture publishes review output and classifies as
    // entropy-required, but review alone never calls the source.
    let clean = enc_payload();
    let clean_review = ReviewHandle::open(&session, &clean, &context, session_id, attempt_nonce)
        .expect("clean XMR review opens");
    assert!(clean_review.used() > 0, "clean review must publish lines");
    assert_eq!(
        clean_review.requirement(),
        1,
        "XMR review must require entropy"
    );
    drop(clean_review);
    assert_eq!(
        source.script().calls(),
        0,
        "review must not acquire entropy"
    );

    let mut bad = enc_payload();
    let mid = bad.len() / 2;
    bad[mid] ^= 0x01;
    let need = unsafe { shlosilo_review_handle_ws_len(context.type_name().as_ptr()) } as usize;
    assert!(need > 0, "XMR review workspace must be available");
    let mut ws = AlignedWorkspace::new(need);
    let mut lines = vec![0u8; shlosilo::ffi::c_abi::REVIEW_LINES_BUF];
    let mut review = core::ptr::null_mut::<ShlosiloReviewedRequest>();
    let mut used = 0xdead_beef;
    let mut count = 0xdead_beef;
    let mut flags = 0xdead_beef;
    let mut in_out = 0xdead_beef;
    let mut break_mask = 0xdead_beef_dead_beef;
    let ffi_context = ShlosiloSigningRequestContext {
        type_tag: context.type_name().as_ptr().cast::<u8>(),
        type_tag_len: context.type_name().to_bytes().len() as u32,
        network_fallback: context.network_fallback,
        tail_view: context.tail_view,
        key_source_id: context.key_source_id,
        account_id: context
            .account_id
            .as_ref()
            .map_or(core::ptr::null(), |id| id.as_ptr()),
    };
    let rc = unsafe {
        shlosilo_review_open_ffi(
            &session,
            bad.as_ptr(),
            bad.len() as u32,
            &ffi_context,
            session_id.0.as_ptr(),
            attempt_nonce,
            ws.as_mut_slice().as_mut_ptr(),
            need as u32,
            lines.as_mut_ptr(),
            lines.len() as u32,
            &mut used,
            &mut count,
            &mut flags,
            &mut in_out,
            &mut break_mask,
            &mut review,
        )
    };
    assert_eq!(
        rc,
        ShlosiloErrorCode::SeedMismatch as i32,
        "a tampered payload must fail seed authentication during review"
    );
    assert_eq!(
        source.script().calls(),
        0,
        "tampered review must not call entropy"
    );
    assert!(
        review.is_null(),
        "rejected review must not publish a handle"
    );
    // No review handle means the chain cannot advance to attempt_prepare or sign_prepared.
    assert_eq!(used, 0, "rejected review must report no written lines");
    assert_eq!(count, 0, "rejected review must report no line count");
    assert_eq!(flags, 0, "rejected review must report no flags");
    assert_eq!(
        in_out, 0,
        "rejected review must report no input/output counts"
    );
    assert_eq!(break_mask, 0, "rejected review must report no break mask");
    const HANDLE_HEADER_LEN: usize = 24;
    assert_eq!(
        ws.as_slice()[4],
        shlosilo::ffi::rng_handle::HandleState::Failed as u8,
        "rejected review must mark its handle workspace failed"
    );
    let preserved = unsafe {
        // SAFETY: the failed workspace preserves an inline ShlosiloHandle at
        // the frozen header boundary; the allocation is live and aligned.
        core::ptr::read_unaligned(
            ws.as_slice()
                .as_ptr()
                .add(HANDLE_HEADER_LEN)
                .cast::<shlosilo::ffi::rng_handle::ShlosiloHandle>(),
        )
    };
    assert_eq!(
        preserved.workspace_ptr() as usize,
        ws.as_slice().as_ptr() as usize
    );
    assert_eq!(preserved.generation(), 1);
    let payload_offset =
        HANDLE_HEADER_LEN + core::mem::size_of::<shlosilo::ffi::rng_handle::ShlosiloHandle>();
    assert!(
        ws.as_slice()[payload_offset..]
            .iter()
            .all(|byte| *byte == 0),
        "rejected review must wipe its payload and tail"
    );
    assert!(
        lines.iter().all(|byte| *byte == 0),
        "rejected review must leave its zero-initialized output sanitized"
    );
    assert_eq!(source.close(), 0);
}

#[test]
fn bound_profile_rejects_mismatched_tail_view_before_entropy() {
    // A2_06_REJECT_BEGIN
    use shlosilo::ffi::rng_source::{
        shlosilo_review_handle_ws_len, shlosilo_review_open_ffi, ShlosiloReviewedRequest,
        ShlosiloSigningRequestContext,
    };

    let mut session = KeySession::from_entropy(&TEST2_ENTROPY, b"").expect("real TEST2 KeySession");
    shlosilo::profile::profile_bind(&mut session, shlosilo::profile::ProfileId::CakeCupcake)
        .expect("bind CakeCupcake");
    let enc = enc_payload();
    let bad_context = ReviewContext::new("xmr-txunsigned", MONERO_MAINNET as u8, 1, 1, None);
    let session_id = SessionIdentity([0x36; 32]);
    let attempt_nonce = 12;
    let mut source =
        SourceHandle::open(EntropyScript::from_roots([FRESH_ENTROPY])).expect("source opens");

    let need = unsafe { shlosilo_review_handle_ws_len(bad_context.type_name().as_ptr()) } as usize;
    assert!(need > 0, "XMR review workspace must be available");
    let mut ws = AlignedWorkspace::new(need);
    let mut lines = vec![0xAA; shlosilo::ffi::c_abi::REVIEW_LINES_BUF];
    let mut review = core::ptr::dangling_mut::<ShlosiloReviewedRequest>();
    let mut used = 0xdead_beef;
    let mut count = 0xdead_beef;
    let mut flags = 0xdead_beef;
    let mut in_out = 0xdead_beef;
    let mut break_mask = 0xdead_beef_dead_beef;
    let ffi_context = ShlosiloSigningRequestContext {
        type_tag: bad_context.type_name().as_ptr().cast::<u8>(),
        type_tag_len: bad_context.type_name().to_bytes().len() as u32,
        network_fallback: bad_context.network_fallback,
        tail_view: bad_context.tail_view,
        key_source_id: bad_context.key_source_id,
        account_id: core::ptr::null(),
    };
    let rc = unsafe {
        shlosilo_review_open_ffi(
            &session,
            enc.as_ptr(),
            enc.len() as u32,
            &ffi_context,
            session_id.0.as_ptr(),
            attempt_nonce,
            ws.as_mut_slice().as_mut_ptr(),
            need as u32,
            lines.as_mut_ptr(),
            lines.len() as u32,
            &mut used,
            &mut count,
            &mut flags,
            &mut in_out,
            &mut break_mask,
            &mut review,
        )
    };
    assert_eq!(
        rc,
        ShlosiloErrorCode::InvalidArgument as i32,
        "a CakeCupcake-bound session must refuse Keyed review (got {rc})"
    );
    assert!(
        review.is_null(),
        "mismatched review must not publish a handle"
    );
    assert_eq!(used, 0, "mismatched review must report no written lines");
    assert_eq!(count, 0, "mismatched review must report no line count");
    assert_eq!(flags, 0, "mismatched review must report no flags");
    assert_eq!(
        in_out, 0,
        "mismatched review must report no input/output counts"
    );
    assert_eq!(break_mask, 0, "mismatched review must report no break mask");
    assert!(
        lines.iter().all(|byte| *byte == 0xAA),
        "mismatched review must not publish or sanitize the caller's line buffer"
    );
    assert_eq!(
        source.script().calls(),
        0,
        "mismatched review must not call entropy"
    );
    assert_eq!(source.close(), 0, "entropy source closes after rejection");
    // A2_06_REJECT_END
}

#[test]
fn bound_profile_accepts_own_tail_view() {
    // A2_06_ACCEPT_BEGIN
    let mut session = KeySession::from_entropy(&TEST2_ENTROPY, b"").expect("real TEST2 KeySession");
    shlosilo::profile::profile_bind(&mut session, shlosilo::profile::ProfileId::CakeCupcake)
        .expect("bind CakeCupcake");
    let enc = enc_payload();
    let good_context = ReviewContext::new("xmr-txunsigned", MONERO_MAINNET as u8, 0, 1, None);
    let session_id = SessionIdentity([0x36; 32]);
    let attempt_nonce = 12;
    let mut review = ReviewHandle::open(&session, &enc, &good_context, session_id, attempt_nonce)
        .expect("bound CakeCupcake session reviews Indexed");
    assert!(review.used() > 0, "bound own-view review publishes lines");
    let mut attempt_id = [0u8; 32];
    let rc = unsafe { shlosilo_review_attempt_id_ffi(review.as_ptr(), attempt_id.as_mut_ptr()) };
    assert_eq!(rc, OK, "bound own-view attempt-id query must succeed: {rc}");
    let mut source = SourceHandle::open(EntropyScript::from_roots([FRESH_ENTROPY]))
        .expect("scripted entropy source opens");
    let mut entropy = source
        .acquire(&attempt_id)
        .expect("bound own-view request entropy acquires");
    assert_eq!(source.script().calls(), 1, "acquire calls the source once");
    assert_eq!(source.close(), 0, "entropy source closes after acquire");
    let mut attempt = AttemptHandle::prepare(&mut review, Some(&mut entropy))
        .expect("bound own-view attempt prepares");
    let signed = sign_prepared(&mut attempt, &test2_records().0);
    assert_eq!(signed.rc, OK, "bound own-view prepared sign must return OK");
    assert!(signed.len > 1000, "bound own-view control signs real bytes");
    // A2_06_ACCEPT_END
}

#[test]
fn f1_handle_chain_real_fixture_ok() {
    let (records, isolation_slot) = test2_records();
    let mut incomplete_records = records.clone();
    incomplete_records[isolation_slot].subaddress_major = u32::MAX;
    incomplete_records[isolation_slot].subaddress_minor = u32::MAX;

    // 2. Real KeySession plus the handle-backed RNG chain. The review binds
    //    the exact TEST2 request/session/network/tail context and publishes the
    //    attempt id used to acquire one scripted request-entropy capability.
    let session = KeySession::from_entropy(&TEST2_ENTROPY, b"").expect("real TEST2 KeySession");
    let enc = enc_payload();

    // ── WP4 (2026-11-02): unbound wire-view selection through the handle chain ──
    // WP4_UNBOUND_BEGIN
    // Indexed (0) is pinned to the fixed handle-chain golden; Keyed (1) must
    // differ and parse to an EMPTY positional key_images array; an out-of-range
    // view must fail in review_open before entropy or signing.
    let (indexed, keyed, incomplete) = {
        let sign_with_tail_view = |tail_view: u8, records: &[WalletKiRecord]| -> SignOutput {
            let context =
                ReviewContext::new("xmr-txunsigned", MONERO_MAINNET as u8, tail_view, 1, None);
            let session_id = SessionIdentity([0x36; 32]);
            let attempt_nonce = 12;
            let mut review =
                ReviewHandle::open(&session, &enc, &context, session_id, attempt_nonce)
                    .expect("real XMR review opens for the selected tail view");
            assert_eq!(review.requirement(), 1, "XMR review must require entropy");

            let mut attempt_id = [0u8; 32];
            let rc =
                unsafe { shlosilo_review_attempt_id_ffi(review.as_ptr(), attempt_id.as_mut_ptr()) };
            assert_eq!(rc, OK, "review attempt-id query must succeed: {rc}");

            let mut source = SourceHandle::open(EntropyScript::from_roots([FRESH_ENTROPY]))
                .expect("scripted entropy source opens");
            let mut entropy = source
                .acquire(&attempt_id)
                .expect("request entropy acquires for the reviewed attempt");
            assert_eq!(
                source.script().calls(),
                1,
                "acquire must call the source once"
            );
            assert_eq!(source.close(), 0, "entropy source closes after acquire");

            let mut attempt = AttemptHandle::prepare(&mut review, Some(&mut entropy))
                .expect("reviewed XMR attempt prepares");
            assert!(review.as_ptr().is_null(), "prepare consumes the review");
            assert!(
                entropy.as_ptr().is_null(),
                "prepare consumes request entropy"
            );

            let signed = sign_prepared(&mut attempt, records);
            assert_eq!(
                signed.rc, OK,
                "prepared sign of the real 4-input fixture must return OK"
            );
            assert!(
                signed.len > 1000,
                "signed container must be non-trivial (actual={})",
                signed.len
            );
            assert_eq!(signed.bytes.len(), signed.len as usize);
            assert!(
                attempt.as_ptr().is_null(),
                "successful prepared sign consumes the attempt"
            );
            signed
        };

        let indexed = sign_with_tail_view(0, &records);
        let incomplete = sign_with_tail_view(0, &incomplete_records);
        let keyed = sign_with_tail_view(1, &records);
        (indexed, keyed, incomplete)
    };
    assert_eq!(indexed.rc, OK, "Indexed view=0 must sign");
    assert_eq!(keyed.rc, OK, "Keyed view=1 must sign");
    assert_eq!(incomplete.rc, OK, "one-record-missing control must sign");

    let bad_context = ReviewContext::new("xmr-txunsigned", MONERO_MAINNET as u8, 7, 1, None);
    let bad_rc = match ReviewHandle::open(
        &session,
        &enc,
        &bad_context,
        SessionIdentity([0x36; 32]),
        12,
    ) {
        Ok(_) => panic!("review_open must reject an out-of-range tail view"),
        Err(rc) => rc,
    };
    assert_eq!(
        bad_rc,
        ShlosiloErrorCode::InvariantViolation as i32,
        "unknown tail view must fail in review_open (got {bad_rc})"
    );
    // WP4_UNBOUND_END

    // The RNG contract derives request-bound entropy, so the legacy raw-entropy
    // entry is not a byte oracle for this path. Pin the deterministic handle-chain
    // Indexed container; Keyed/tail semantics are asserted independently below.
    use sha2::{Digest, Sha256};
    // The real export covers every owned destination, so retained-only signing
    // reproduces the prior full-coverage golden. The one-record-missing control
    // below isolates the retained-miss delta without changing any other input.
    const INDEXED_GOLDEN_LEN: u32 = 12120;
    // RNG contract v2: RequestDigest-bound TxKey/BP+/CLSAG streams intentionally
    // change the fixed-entropy container. External wallet2/device oracles remain
    // pinned independently; this is the current handle-chain determinism golden.
    const INDEXED_GOLDEN_SHA256: [u8; 32] = [
        100, 186, 245, 38, 23, 146, 53, 87, 15, 192, 167, 115, 71, 40, 240, 36, 225, 120, 79, 230,
        73, 76, 182, 115, 133, 187, 170, 152, 41, 99, 246, 145,
    ];
    assert_eq!(
        indexed.len, INDEXED_GOLDEN_LEN,
        "Indexed handle-chain container length drifted"
    );
    let indexed_digest = Sha256::digest(&indexed.bytes);
    assert_eq!(
        &indexed_digest[..],
        &INDEXED_GOLDEN_SHA256,
        "Indexed handle-chain container bytes drifted"
    );
    assert_ne!(
        keyed.bytes, indexed.bytes,
        "Keyed view=1 must materialize a different tail"
    );
    // Parse both: Indexed keeps the wallet-indexed array; Keyed empties it.
    use shlosilo::chain::xmr::signed_txset::TxKeyImageEntry;
    fn tail_ki_data(enc_out: &[u8]) -> (Vec<TxKeyImageEntry>, Vec<Vec<u8>>, usize) {
        use shlosilo::chain::xmr::signed_txset::{
            decrypt_signed_txset, deserialize_signed_plain, PendingTx, SignedTxSetPools,
        };
        use shlosilo::chain::xmr::unsigned_txset::{TxDestinationEntry, TxSourceEntry};
        let plain = decrypt_signed_txset(enc_out, &TEST2_VIEW_SK)
            .expect("decrypt")
            .to_vec();
        let mut p_txes = core::array::from_fn::<Option<PendingTx<'_>>, 2, _>(|_| None);
        let mut sel = [0u8; 64];
        let mut ki_str = [0u8; 4096];
        let mut dests =
            core::array::from_fn::<TxDestinationEntry, 16, _>(|_| TxDestinationEntry::default());
        let mut sources = core::array::from_fn::<Option<TxSourceEntry>, 32, _>(|_| None);
        let mut splitted =
            core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
        let mut cons_sel = [0usize; 256];
        let mut extra = [0u8; 8192];
        let mut cons_dests =
            core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
        let mut subidx = [0u32; 256];
        let mut key_images = [[0u8; 32]; 16];
        let mut tki =
            core::array::from_fn::<TxKeyImageEntry, 64, _>(|_| TxKeyImageEntry::default());
        let set = deserialize_signed_plain(
            &plain,
            &mut SignedTxSetPools {
                ptx: &mut p_txes,
                sel: &mut sel,
                ki_str: &mut ki_str,
                dests: &mut dests,
                sources: &mut sources,
                splitted: &mut splitted,
                cons_sel: &mut cons_sel,
                extra: &mut extra,
                cons_dests: &mut cons_dests,
                subidx: &mut subidx,
                key_images: &mut key_images,
                tx_key_images: &mut tki,
            },
        )
        .expect("parse signed");
        assert!(
            !set.tx_key_images.is_empty(),
            "keyed map must carry the two-fill union"
        );
        (
            set.tx_key_images.iter().copied().collect(),
            set.ptx
                .iter()
                .flatten()
                .map(|tx| tx.tx_bytes.to_vec())
                .collect(),
            set.key_images.len(),
        )
    }
    let (indexed_entries, indexed_txs, indexed_positional) = tail_ki_data(&indexed.bytes);
    let (incomplete_entries, incomplete_txs, _) = tail_ki_data(&incomplete.bytes);
    let (keyed_entries, _, keyed_positional) = tail_ki_data(&keyed.bytes);
    assert!(
        indexed_positional > 0,
        "Indexed tail keeps the positional array"
    );
    assert_eq!(
        keyed_positional, 0,
        "Keyed tail empties the positional array"
    );
    assert_eq!(
        indexed_txs, incomplete_txs,
        "retained ownership must not change signed transaction bytes"
    );
    assert_eq!(
        indexed_entries.len(),
        incomplete_entries.len() + 1,
        "removing one retained index must omit exactly one TKI entry"
    );
    let mut matched = 0usize;
    let mut omitted = None;
    for entry in &indexed_entries {
        if incomplete_entries.get(matched).is_some_and(|candidate| {
            candidate.output_pubkey == entry.output_pubkey && candidate.key_image == entry.key_image
        }) {
            matched += 1;
        } else if omitted.replace(*entry).is_some() {
            panic!("one-record-missing control must differ by exactly one TKI entry");
        }
    }
    assert_eq!(
        matched,
        incomplete_entries.len(),
        "all incomplete-control entries must survive unchanged"
    );
    let omitted = omitted.expect("one omitted TKI entry");
    println!(
        "RETAINED_DELTA full_entries={} incomplete_entries={} omitted_pub={:02x?} omitted_ki={:02x?}",
        indexed_entries.len(),
        incomplete_entries.len(),
        omitted.output_pubkey,
        omitted.key_image
    );
    assert_eq!(
        incomplete.len, 12055,
        "one-record-missing control must be exactly one 65-byte entry shorter"
    );
    let incomplete_digest = Sha256::digest(&incomplete.bytes);
    assert_eq!(
        &incomplete_digest[..],
        &[
            179, 202, 136, 124, 83, 254, 237, 52, 98, 211, 213, 97, 47, 212, 32, 184, 251, 98, 201,
            50, 111, 51, 147, 104, 87, 168, 152, 72, 105, 172, 99, 16
        ],
        "one-record-missing control must reproduce the isolated omission digest"
    );
    assert!(
        !keyed_entries.is_empty(),
        "Keyed tail must keep the AllPlusRetained TKI map"
    );
}

/// Semantic anchor (test constitution #1): the pinned raw key material must
/// equal the BIP-39 -> MoneroPath derivation of the pinned entropy.
#[test]
fn test2_keys_match_bip39_derivation() {
    let m = Mnemonic::from_entropy(&TEST2_ENTROPY).expect("mnemonic");
    let seed = m.to_seed(b"").expect("seed");
    let path = shlosilo::derivation::monero_reduce_scalar::MoneroPath::mainnet(0);
    let kp =
        shlosilo::derivation::monero_reduce_scalar::derive(seed.as_ref(), &path).expect("derive");
    assert_eq!(
        shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes(kp.spend_priv()).expose(),
        &TEST2_SPEND_SK,
        "pinned spend key must equal the BIP-39 derivation"
    );
    assert_eq!(
        shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes(kp.view_priv()).expose(),
        &TEST2_VIEW_SK,
        "pinned view key must equal the BIP-39 derivation"
    );
}
