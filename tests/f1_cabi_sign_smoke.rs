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
//! this smoke drives the C-ABI entries with the production-class REAL
//! 4-input capture (the 2026-10-23 D-shape fixture, TEST2 wallet) through
//! the handle chain (review -> request entropy -> prepared attempt -> sign).
//! Unbound WP4 Indexed/Keyed/out-of-range checks and the A2-06 bound-profile
//! view guard use the same handle chain. Only the legacy typed refusal remains
//! a Task 2.3d regression.
//!
//! Pins:
//! 1. handle-chain happy path: OK + non-trivial signed container
//! 2. legacy typed XMR entry refuses without pairing records
//! 3. a tampered payload is REJECTED before entropy, attempt, or sign
//! 4. the pinned TEST2 key material equals its BIP-39 derivation
//! 5. unbound WP4 views and the bound-profile guard use the handle chain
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
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::error::ShlosiloErrorCode;
use shlosilo::ffi::c_abi::r3::shlosilo_sign_typed_ffi;
use shlosilo::ffi::c_abi::shlosilo_sign_ws_len;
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

// Fresh tx-key entropy: fixed value keeps the smoke deterministic-ish.
const FRESH_ENTROPY: [u8; 32] = [
    0x5c, 0x81, 0xd4, 0xe2, 0x9a, 0x07, 0xb6, 0x3f, 0x18, 0xe5, 0xc0, 0x7d, 0x62, 0xa9, 0x4b, 0x38,
    0xf0, 0xe1, 0xc7, 0x5a, 0x26, 0xd8, 0xb3, 0x94, 0x01, 0xf7, 0xea, 0x2c, 0x5b, 0x6d, 0x83, 0x19,
];

/// The sign family's output budget — checked_slice_mut REJECTS an over-cap
/// buffer with BufferTooSmall (-20); 16384 is the proven size (golden).
const OUT_CAP: usize = 16384;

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
        !region.contains("shlosilo_sign_session_view_ffi("),
        "unbound WP4 must not call the legacy raw-entropy view entry"
    );
    assert!(
        !region.contains("FRESH_ENTROPY.as_ptr()"),
        "unbound WP4 must not pass raw entropy to a legacy signer"
    );
    assert!(
        region.contains("sign_with_tail_view(0)"),
        "unbound WP4 must sign Indexed through the handle-chain helper"
    );
    assert!(
        region.contains("sign_with_tail_view(1)"),
        "unbound WP4 must sign Keyed through the handle-chain helper"
    );
    assert!(
        region.contains("ReviewHandle::open"),
        "unbound WP4 must reject an invalid view through review_open"
    );

    let legacy_call_lines: Vec<usize> = source
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            line.trim_start()
                .starts_with("shlosilo_sign_session_view_ffi(")
                .then_some(index)
        })
        .collect();
    assert!(
        legacy_call_lines.is_empty(),
        "the legacy raw-entropy view entry must not be called (lines {:?})",
        legacy_call_lines
    );

    let bound_start = source
        .rfind("// A2_06_BOUND_BEGIN")
        .expect("bound A2-06 region start marker");
    let bound_end = source
        .rfind("// A2_06_BOUND_END")
        .expect("bound A2-06 region end marker");
    let bound_region = &source[bound_start..bound_end];
    assert!(
        bound_region.contains("ReviewHandle::open"),
        "bound-profile own-view control must use the handle chain"
    );
    assert!(
        bound_region.contains("shlosilo_review_open_ffi("),
        "bound-profile mismatch must be rejected by review_open"
    );
    assert!(
        !bound_region.contains("FRESH_ENTROPY.as_ptr()"),
        "bound-profile guard must not pass raw entropy"
    );
}

fn mnemonic_indices() -> Vec<u16> {
    let m = Mnemonic::from_entropy(&TEST2_ENTROPY).expect("mnemonic");
    let idx: Vec<u16> = m.indices().to_vec();
    assert_eq!(idx.len(), 24, "32B entropy = 24 words");
    idx
}

fn wire() -> Vec<u8> {
    let mut w = vec![0x02u8, 0x01u8];
    w.extend_from_slice(CONSTRUCTION);
    w
}

/// The UR payload shape the C-ABI sign entries expect: the ENCRYPTED
/// unsigned-txset blob (the fixture family is encrypted too). Feeding the
/// plain construction gets rejected (-21): the core decrypts the payload
/// with the derived view key first (found the hard way 2026-10-28).
fn enc_payload() -> Vec<u8> {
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
    encrypt_unsigned_txset(plain, &TEST2_VIEW_SK, &mut rand_core::OsRng)
        .expect("encrypt")
        .to_vec()
}

fn sign_typed(payload: &[u8]) -> (i32, u32) {
    let idx = mnemonic_indices();
    let ws_len = shlosilo_sign_ws_len();
    let mut ws = vec![0u8; ws_len as usize];
    let mut out = vec![0u8; OUT_CAP];
    let mut actual: u32 = 0;
    let rc = unsafe {
        shlosilo_sign_typed_ffi(
            c"xmr-txunsigned".as_ptr(),
            payload.as_ptr(),
            payload.len() as u32,
            idx.as_ptr(),
            idx.len() as i32,
            core::ptr::null(),
            0,
            MONERO_MAINNET,
            FRESH_ENTROPY.as_ptr(),
            FRESH_ENTROPY.len() as u32,
            out.as_mut_ptr(),
            out.len() as u32,
            &mut actual,
            ws.as_mut_ptr(),
            ws_len,
            core::ptr::null_mut(),
            0,
        )
    };
    (rc, actual)
}

/// Contract pin: the Legacy typed entry passes NO pairing retention records
/// ("no pairing retention on the legacy fixture path"), and the sign core
/// REFUSES an XMR sign whose key_images span a retention record cannot fill
/// (KeyImageRecordMissing = -34). XMR signs must go through the session
/// entry with records. [2026-10-28: this started as a happy-path smoke and
/// became a contract pin when the refusal surfaced the retention rule.]
#[test]
fn f1_typed_entry_refuses_xmr_without_records() {
    let (rc, actual) = sign_typed(&enc_payload());
    assert_eq!(
        rc, -34,
        "Legacy typed XMR sign must refuse with KeyImageRecordsMissing"
    );
    let _ = actual;
}

/// Discriminating pin: a tampered payload cannot authenticate under the
/// active seed (SeedMismatch = -36). The handle chain rejects it during
/// review, before request entropy, attempt preparation, or signing.
#[test]
fn f1_sign_typed_ffi_rejects_tampered_payload() {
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
fn f1_sign_session_ffi_real_fixture_ok() {
    use shlosilo::business::sign::{wallet_fingerprint, WalletKiRecord};
    use shlosilo::chain::xmr::subaddress::derive_input_from_source;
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
    let spend_sec = shlosilo::curve_primitive::ed25519::scalar_to_bytes(kp.spend_priv());
    let view_sec = shlosilo::curve_primitive::ed25519::scalar_to_bytes(kp.view_priv());
    let spend_pub = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(spend_sec))
        .compress()
        .to_bytes();
    let view_pub = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(view_sec))
        .compress()
        .to_bytes();
    let fp = wallet_fingerprint(&spend_pub, &view_pub);

    // The FULL wallet table (like the device's pairing store after a
    // keyimages sync) — selected positions get re-derived authoritative, the
    // other holes come from these retention records.
    let records: Vec<WalletKiRecord> = KI_HEX
        .iter()
        .enumerate()
        .map(|(i, h)| WalletKiRecord {
            transfer_idx: i as u32,
            wallet_fp: fp,
            key_image: hex32(h),
            out_pub: [i as u8; 32],
        })
        .collect();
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

    // 2. Real KeySession plus the handle-backed RNG chain. The review binds
    //    the exact TEST2 request/session/network/tail context and publishes the
    //    attempt id used to acquire one scripted request-entropy capability.
    let mut session = KeySession::from_entropy(&TEST2_ENTROPY, b"").expect("real TEST2 KeySession");
    let enc = enc_payload();

    // ── WP4 (2026-11-02): unbound wire-view selection through the handle chain ──
    // WP4_UNBOUND_BEGIN
    // Indexed (0) is pinned to the fixed handle-chain golden; Keyed (1) must
    // differ and parse to an EMPTY positional key_images array; an out-of-range
    // view must fail in review_open before entropy or signing.
    let (indexed, keyed) = {
        let sign_with_tail_view = |tail_view: u8| -> SignOutput {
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

            let signed = sign_prepared(&mut attempt, &records);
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

        let indexed = sign_with_tail_view(0);
        let keyed = sign_with_tail_view(1);
        (indexed, keyed)
    };
    assert_eq!(indexed.rc, OK, "Indexed view=0 must sign");
    assert_eq!(keyed.rc, OK, "Keyed view=1 must sign");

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

    // A2-06: a session bound to a dialect must not review or sign the other
    // dialect's tail. The handle path enforces this at review_open, before
    // any line is published or entropy can be acquired.
    // A2_06_BOUND_BEGIN
    use shlosilo::ffi::rng_source::{
        shlosilo_review_handle_ws_len, shlosilo_review_open_ffi, ShlosiloReviewedRequest,
        ShlosiloSigningRequestContext,
    };
    shlosilo::profile::profile_bind(&mut session, shlosilo::profile::ProfileId::CakeCupcake)
        .expect("bind CakeCupcake");
    let bad_context = ReviewContext::new("xmr-txunsigned", MONERO_MAINNET as u8, 1, 1, None);
    let session_id = SessionIdentity([0x36; 32]);
    let attempt_nonce = 12;
    let need = unsafe { shlosilo_review_handle_ws_len(bad_context.type_name().as_ptr()) } as usize;
    let mut ws = AlignedWorkspace::new(need);
    let mut lines = vec![0xAA; shlosilo::ffi::c_abi::REVIEW_LINES_BUF];
    let mut review = core::ptr::null_mut::<ShlosiloReviewedRequest>();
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

    // Control: the bound own view still reviews and signs real bytes.
    let good_context = ReviewContext::new("xmr-txunsigned", MONERO_MAINNET as u8, 0, 1, None);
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
    let signed = sign_prepared(&mut attempt, &records);
    assert_eq!(signed.rc, OK, "bound own-view prepared sign must return OK");
    assert!(signed.len > 1000, "bound own-view control signs real bytes");
    // A2_06_BOUND_END

    // The RNG contract derives request-bound entropy, so the legacy raw-entropy
    // entry is not a byte oracle for this path. Pin the deterministic handle-chain
    // Indexed container; Keyed/tail semantics are asserted independently below.
    use sha2::{Digest, Sha256};
    const INDEXED_GOLDEN_LEN: u32 = 12120;
    const INDEXED_GOLDEN_SHA256: [u8; 32] = [
        62, 4, 98, 195, 113, 0, 138, 131, 146, 145, 117, 213, 234, 168, 86, 86, 36, 163, 129, 227,
        122, 227, 112, 143, 227, 139, 34, 9, 74, 58, 184, 98,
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
    fn tail_ki_len(enc_out: &[u8]) -> usize {
        use shlosilo::chain::xmr::signed_txset::{
            decrypt_signed_txset, deserialize_signed_plain, PendingTx, SignedTxSetPools,
            TxKeyImageEntry,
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
        set.key_images.len()
    }
    let ki_i = tail_ki_len(&indexed.bytes);
    let ki_k = tail_ki_len(&keyed.bytes);
    assert!(
        ki_i > 0,
        "Indexed tail keeps the positional array (got {ki_i})"
    );
    assert_eq!(
        ki_k, 0,
        "Keyed tail must ship an EMPTY positional array (got {ki_k})"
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
        shlosilo::curve_primitive::ed25519::scalar_to_bytes(kp.spend_priv()),
        TEST2_SPEND_SK,
        "pinned spend key must equal the BIP-39 derivation"
    );
    assert_eq!(
        shlosilo::curve_primitive::ed25519::scalar_to_bytes(kp.view_priv()),
        TEST2_VIEW_SK,
        "pinned view key must equal the BIP-39 derivation"
    );
}
