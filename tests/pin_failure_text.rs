//! P0-①/② (pool #57/#58, 2026-10-30): the fixed failure-vocabulary pins.
//!
//! Split-code red line (2026-10-12/13): every user-visible failure surface is a
//! FIXED word-table entry — no rc codes, no QR-derived strings, no internal
//! detail on screen. The KI-cap case (2026-10-29) showed a -20 failure
//! wearing the -34 wording ("key images out of date"): the code→word
//! mapping had zero test face. These pins freeze the FULL mapping
//! byte-exactly and chain it to the error kinds that reach it.
//!
//! Single source of truth: `shlosilo::failure_text` (the C side renders via
//! the FFI lookups — ki_store precedent: C keeps only glue).
//!
//! Chain pinned here (the "visible-error chain"):
//!   ShlosiloErrorKind -> ShlosiloErrorCode (i32, L2b) -> fixed screen text.
//! The end-to-end leg over a REAL sign run (foreign-fp records -> refusal)
//! lives in tests/pin_signed_key_images_wallet_indexed.rs.

// Chain axis: this file drives the xmr surface; without that switch the
// API it uses does not exist.
#![cfg(feature = "chain-xmr")]

use shlosilo::business::sign::{wallet_fingerprint, WalletKiRecord};
use shlosilo::business::xmr_pairing::{
    carve_pairing_ws, pairing_ws_len, process_output_export_with_records,
};
use shlosilo::chain::xmr::key_image_export::{encrypt_export_payload_into, OUTPUT_EXPORT_MAGIC};
use shlosilo::chain::xmr::subaddress::calc_output_key_offset;
use shlosilo::error::{ShlosiloError, ShlosiloErrorCode, ShlosiloErrorKind};
use shlosilo::failure_text::{
    pairing_failure_hint, pairing_failure_reason, seed_scan_alive, seed_scan_computing,
    seed_scan_key_loaded, seed_scan_key_replaced, seed_scan_need_session, seed_scan_point_to_qr,
    seed_scan_prompt, seed_scan_rejected, seed_scan_scanning, seed_scan_unreadable,
    seed_scan_wrong_plate, seed_scan_wrong_qr, seed_scan_wrong_unsigned, sign_failure_text,
};

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use rand_chacha::rand_core::SeedableRng as _;

// ---------------------------------------------------------------------------
// 1. Sign-page failure text: full fixed templates, byte-exact
// ---------------------------------------------------------------------------

/// Every mapped code class must render EXACTLY the fixed three-line template
/// burned into the shipped vocabulary. A mapping drift (the -20-wearing--34
/// class of bug) turns this red.
#[test]
fn sign_failure_text_matches_fixed_vocabulary() {
    assert_eq!(
        sign_failure_text(-34).to_bytes(),
        b"sign failed\nwallet key images out of date\nre-run the wallet key image sync, then retry"
    );
    assert_eq!(
        sign_failure_text(-35).to_bytes(),
        b"sign failed\nwallet key images out of date\nre-run the wallet key image sync, then retry"
    );
    assert_eq!(
        sign_failure_text(-20).to_bytes(),
        b"sign failed\nrequest too large\npay with fewer inputs, or split the payment"
    );
    assert_eq!(
        sign_failure_text(-21).to_bytes(),
        b"sign failed\nrequest data not recognized\nre-create the payment and retry"
    );
    assert_eq!(
        sign_failure_text(-2).to_bytes(),
        b"sign failed\nrequest not accepted\nre-create the payment and retry"
    );
    // The BTC/EVM sign path's own failure classes (2026-11-12): before this
    // they all collapsed to "unknown code", so a real-device failure told us
    // nothing at all.
    assert_eq!(
        sign_failure_text(-30).to_bytes(),
        b"sign failed\nrequest container damaged\nre-scan the request"
    );
    assert_eq!(
        sign_failure_text(-32).to_bytes(),
        b"sign failed\nrequest path not supported\nuse a standard account from this wallet"
    );
    assert_eq!(
        sign_failure_text(-12).to_bytes(),
        b"sign failed\nnetwork not recognized\ncheck the wallet network setting"
    );
    for code in [-10, -13, -14] {
        assert_eq!(
            sign_failure_text(code).to_bytes(),
            b"sign failed\nrequest type not supported\nuse a single-key account",
            "code {code} must carry the unsupported-shape class"
        );
    }
    assert_eq!(
        sign_failure_text(-40).to_bytes(),
        b"sign failed\ndevice could not complete the signature\nretry once, then report the device"
    );
    assert_eq!(
        sign_failure_text(-15).to_bytes(),
        b"sign failed\nrequest not from this wallet\nuse the wallet this device was set up for"
    );
    // -16: the request carried no prevout for an input (the wallet could not
    // fetch the previous transaction). Distinct from ownership: there we know the
    // keys are not ours, here we cannot know anything about the input.
    assert_eq!(
        sign_failure_text(-16).to_bytes(),
        b"sign failed\nrequest input data missing\nre-create the payment and retry"
    );
    // unmapped codes collapse to the generic "unknown code" entry (class only)
    assert_eq!(
        sign_failure_text(-1).to_bytes(),
        b"sign failed\ninternal error (unknown code)\nreboot the device and retry"
    );
    assert_eq!(
        sign_failure_text(-99).to_bytes(),
        b"sign failed\ninternal error (unknown code)\nreboot the device and retry"
    );
    assert_eq!(
        sign_failure_text(7).to_bytes(),
        b"sign failed\ninternal error (unknown code)\nreboot the device and retry"
    );
}

#[test]
fn seed_scan_words_match_fixed_vocabulary() {
    assert_eq!(seed_scan_prompt().to_bytes(), b"scan qr");
    assert_eq!(seed_scan_alive().to_bytes(), b"key session alive");
    assert_eq!(seed_scan_computing().to_bytes(), b"computing");
    assert_eq!(seed_scan_scanning().to_bytes(), b"scanning");
    assert_eq!(seed_scan_key_loaded().to_bytes(), b"KEY LOADED");
    assert_eq!(seed_scan_key_replaced().to_bytes(), b"KEY REPLACED");
    assert_eq!(seed_scan_point_to_qr().to_bytes(), b"point camera at QR");
    assert_eq!(seed_scan_wrong_plate().to_bytes(), b"wrong qr: seed plate");
    assert_eq!(seed_scan_wrong_qr().to_bytes(), b"wrong qr");
    assert_eq!(
        seed_scan_wrong_unsigned().to_bytes(),
        b"wrong qr: unsigned tx"
    );
    assert_eq!(seed_scan_unreadable().to_bytes(), b"seed plate unreadable");
    assert_eq!(seed_scan_rejected().to_bytes(), b"seed plate rejected");
    assert_eq!(
        seed_scan_need_session().to_bytes(),
        b"scan seed plate first"
    );

    for words in [
        seed_scan_scanning(),
        seed_scan_point_to_qr(),
        seed_scan_wrong_plate(),
        seed_scan_wrong_qr(),
        seed_scan_wrong_unsigned(),
        seed_scan_key_loaded(),
        seed_scan_key_replaced(),
    ] {
        let text = words.to_str().unwrap();
        assert!(text.is_ascii(), "{text}");
        assert!(text.len() <= 21, "{text}");
    }
}

// ---------------------------------------------------------------------------
// 2. Pairing failure words: reason + hint per class, byte-exact
// ---------------------------------------------------------------------------

#[test]
fn pairing_failure_words_match_fixed_vocabulary() {
    // -20: wallet too large for pairing (the 2026-10-29 record-cap class)
    assert_eq!(
        pairing_failure_reason(-20).to_bytes(),
        b"too many outputs for this device"
    );
    assert_eq!(
        pairing_failure_hint(-20).to_bytes(),
        b"device limit reached"
    );
    // -21: container shape
    assert_eq!(
        pairing_failure_reason(-21).to_bytes(),
        b"output format not recognized"
    );
    assert_eq!(
        pairing_failure_hint(-21).to_bytes(),
        b"move camera away, retry"
    );
    // -40: envelope signature
    assert_eq!(
        pairing_failure_reason(-40).to_bytes(),
        b"output signature check failed"
    );
    // -15: pk1/pk2 ownership binding
    assert_eq!(
        pairing_failure_reason(-15).to_bytes(),
        b"output not from this wallet"
    );
    // -2: data error
    assert_eq!(pairing_failure_reason(-2).to_bytes(), b"data error");
    // everything else: unrecognized output
    assert_eq!(
        pairing_failure_reason(-1).to_bytes(),
        b"unrecognized output"
    );
    assert_eq!(pairing_failure_reason(0).to_bytes(), b"unrecognized output");
    assert_eq!(
        pairing_failure_hint(-40).to_bytes(),
        b"move camera away, retry"
    );
}

// ---------------------------------------------------------------------------
// 3. Error-kind -> code -> word chain (the fp-mismatch visibility chain)
// ---------------------------------------------------------------------------

/// fix37 fp binding (pool #57): a wallet-fp mismatch surfaces as
/// `KeyImageRecordMissing` -> FFI -34 -> the fixed "wallet key images out of
/// date" word. The chain must hold end-to-end at the mapping level.
#[test]
fn fp_mismatch_chain_reaches_visible_word() {
    let err = ShlosiloError::new(ShlosiloErrorKind::KeyImageRecordMissing);
    let code = ShlosiloErrorCode::from_shlosilo_error(err);
    assert_eq!(code, -34);
    assert_eq!(
        sign_failure_text(code).to_bytes(),
        b"sign failed\nwallet key images out of date\nre-run the wallet key image sync, then retry"
    );

    let err = ShlosiloError::new(ShlosiloErrorKind::KeyImageRecordMismatch);
    let code = ShlosiloErrorCode::from_shlosilo_error(err);
    assert_eq!(code, -35);
    assert_eq!(
        sign_failure_text(code).to_bytes(),
        b"sign failed\nwallet key images out of date\nre-run the wallet key image sync, then retry"
    );
}

// ---------------------------------------------------------------------------
// 4. fp coverage pin (pool #58): the pairing leg stamps EVERY retained record
//    with this wallet's fingerprint — 100% coverage, no unstamped record may
//    leave the retention path.
// ---------------------------------------------------------------------------

fn point(sk: &[u8; 32]) -> [u8; 32] {
    (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(*sk))
        .compress()
        .to_bytes()
}

fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            break;
        }
        out.push(b | 0x80);
    }
}

/// Two-output main-address export plaintext (same shape family as
/// tests/pin_details_pool_over8.rs — wallet-faithful one-time output keys).
fn build_plain(count: usize, view_sk: &[u8; 32], spend_sk: &[u8; 32]) -> Vec<u8> {
    let mut plain = Vec::new();
    encode_varint(1, &mut plain); // has_transfers
    encode_varint(0, &mut plain); // offset
    encode_varint(count as u64, &mut plain); // transfers total
    encode_varint(count as u64, &mut plain); // record count
    for i in 0..count {
        let tx_sk = [0x24u8.wrapping_add(i as u8 * 5); 32];
        let tx_pub = point(&tx_sk);
        let off = calc_output_key_offset(view_sk, &tx_pub, i as u64, 0, 0).unwrap();
        let input_sk = Scalar::from_bytes_mod_order(*spend_sk) + Scalar::from_bytes_mod_order(off);
        let out_pub = (ED25519_BASEPOINT_TABLE * &input_sk).compress().to_bytes();

        encode_varint(1, &mut plain); // record version
        plain.extend_from_slice(&out_pub); // output pubkey
        encode_varint(i as u64, &mut plain); // internal_output_index
        encode_varint(10 + i as u64, &mut plain); // global_output_index
        plain.extend_from_slice(&tx_pub); // tx_pubkey
        plain.push(0b0000_0100); // flags (main address, no key-image request bit)
        encode_varint(1_000_000 + i as u64, &mut plain); // amount (piconero)
        encode_varint(0, &mut plain); // additional_tx_keys count
        encode_varint(0, &mut plain); // major
        encode_varint(0, &mut plain); // minor
    }
    plain
}

/// fp coverage: every record produced by the pairing receive leg carries the
/// wallet fingerprint of the key session it was derived under (fix37 binding),
/// and its true wallet transfer index. No unstamped / mis-stamped record may
/// enter retention — the sign leg's fp filter depends on this coverage.
#[test]
fn pairing_records_are_wallet_fp_stamped() {
    let view_sk = [6u8; 32];
    let spend_sk = [5u8; 32];
    let spend_pub = point(&spend_sk);
    let view_pub = point(&view_sk);
    let expected_fp = wallet_fingerprint(&spend_pub, &view_pub);

    const COUNT: usize = 2;
    let plain = build_plain(COUNT, &view_sk, &spend_sk);
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(22);
    let mut req_buf = vec![0u8; 16384];
    let mut cn = vec![0u8; shlosilo::types::caps::SIGN_WS_CN_SCRATCH];
    let req_n = encrypt_export_payload_into(
        OUTPUT_EXPORT_MAGIC,
        &view_sk,
        &spend_pub,
        &view_pub,
        0u32,
        &plain,
        &mut rng,
        &mut req_buf,
        &mut cn,
    )
    .expect("request container build");

    let mut out = vec![0u8; 16384];
    let mut ws_raw = vec![0u8; pairing_ws_len()];
    let mut ws = carve_pairing_ws(&mut ws_raw).expect("carve pairing ws");
    let mut ki_out = [WalletKiRecord {
        transfer_idx: u32::MAX,
        wallet_fp: [0u8; 8],
        key_image: [0u8; 32],
        out_pub: [0xFF; 32],
    }; COUNT];
    let mut ki_written = 0usize;

    let outcome = process_output_export_with_records(
        &view_sk,
        &spend_sk,
        &req_buf[..req_n],
        &mut ws,
        &mut out,
        &mut rng,
        &mut ki_out,
        &mut ki_written,
        None,
    )
    .expect("pairing receive leg must succeed");

    assert_eq!(outcome.output_count, COUNT);
    assert_eq!(ki_written, COUNT, "every output record must be retained");
    for (i, r) in ki_out[..ki_written].iter().enumerate() {
        assert_eq!(
            r.wallet_fp, expected_fp,
            "record {i} must be stamped with THIS wallet's fingerprint"
        );
        assert_eq!(
            r.transfer_idx, i as u32,
            "record {i} must carry its wallet transfer index"
        );
    }
}
