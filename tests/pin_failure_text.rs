//! P0-①/② (pool #57/#58, 2026-10-30): the fixed failure-vocabulary pins.
//!
//! Split-code red line (2026-10-12/13): every user-visible failure surface is a
//! FIXED word-table entry — no rc codes, no QR-derived strings, no internal
//! detail on screen. The KI-cap case (2026-10-29) showed a -20 failure
//! wearing the -34 wording ("KEY IMAGES OUT OF DATE"): the code→word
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

#[allow(dead_code)]
#[path = "common/capability_pairing.rs"]
mod capability_pairing;

use shlosilo::business::sign::{wallet_fingerprint, WalletKiRecord};
use shlosilo::business::xmr_pairing::{carve_pairing_ws, pairing_ws_len};
use shlosilo::chain::xmr::key_image_export::{encrypt_export_payload_into, OUTPUT_EXPORT_MAGIC};
use shlosilo::chain::xmr::subaddress::calc_output_key_offset;
use shlosilo::error::{ShlosiloError, ShlosiloErrorCode, ShlosiloErrorKind};
use shlosilo::failure_text::{
    pairing_failure_hint, pairing_failure_reason, pairing_seed_mismatch_text, seed_scan_alive,
    seed_scan_computing, seed_scan_key_loaded, seed_scan_key_replaced, seed_scan_need_session,
    seed_scan_point_to_qr, seed_scan_prompt, seed_scan_rejected, seed_scan_scanning,
    seed_scan_unreadable, seed_scan_wrong_plate, seed_scan_wrong_qr, seed_scan_wrong_unsigned,
    sign_failure_text,
};
use shlosilo::rng::identity::SessionIdentity;

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use rand_chacha::rand_core::SeedableRng as _;

const SESSION_ID: SessionIdentity = SessionIdentity([0x47; 32]);
const ROOT: [u8; 32] = [0x16; 32];
const ATTEMPT_NONCE: u64 = 0;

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
        b"SIGN FAILED\nKEY IMAGES OUT OF DATE\nRE-RUN THE KEY IMAGE SYNC, THEN RETRY"
    );
    assert_eq!(
        sign_failure_text(-35).to_bytes(),
        b"SIGN FAILED\nKEY IMAGES OUT OF DATE\nRE-RUN THE KEY IMAGE SYNC, THEN RETRY"
    );
    assert_eq!(
        sign_failure_text(ShlosiloErrorCode::SeedMismatch as i32).to_bytes(),
        b"SIGN FAILED\nSEED DOES NOT MATCH\nSCAN THE MATCHING SEED PLATE"
    );
    assert_eq!(
        sign_failure_text(ShlosiloErrorCode::ReviewedPayloadMismatch as i32).to_bytes(),
        b"SIGN FAILED\nREQUEST CHANGED AFTER REVIEW\nSCAN THE REQUEST AGAIN"
    );
    assert_eq!(
        sign_failure_text(-20).to_bytes(),
        b"SIGN FAILED\nREQUEST TOO LARGE\nPAY WITH FEWER INPUTS, OR SPLIT THE PAYMENT"
    );
    assert_eq!(
        sign_failure_text(-21).to_bytes(),
        b"SIGN FAILED\nREQUEST DATA NOT RECOGNIZED\nRE-CREATE THE PAYMENT AND RETRY"
    );
    assert_eq!(
        sign_failure_text(-2).to_bytes(),
        b"SIGN FAILED\nREQUEST NOT ACCEPTED\nRE-CREATE THE PAYMENT AND RETRY"
    );
    // The BTC/EVM sign path's own failure classes (2026-11-12): before this
    // they all collapsed to "UNKNOWN CODE", so a real-device failure told us
    // nothing at all.
    assert_eq!(
        sign_failure_text(-30).to_bytes(),
        b"SIGN FAILED\nREQUEST CONTAINER DAMAGED\nRE-SCAN THE REQUEST"
    );
    assert_eq!(
        sign_failure_text(-32).to_bytes(),
        b"SIGN FAILED\nREQUEST PATH NOT SUPPORTED\nUSE A STANDARD ACCOUNT"
    );
    assert_eq!(
        sign_failure_text(-12).to_bytes(),
        b"SIGN FAILED\nNETWORK NOT RECOGNIZED\nCHECK THE NETWORK SETTING"
    );
    for code in [-10, -13, -14] {
        assert_eq!(
            sign_failure_text(code).to_bytes(),
            b"SIGN FAILED\nREQUEST TYPE NOT SUPPORTED\nUSE A SINGLE-KEY ACCOUNT",
            "code {code} must carry the unsupported-shape class"
        );
    }
    assert_eq!(
        sign_failure_text(-40).to_bytes(),
        b"SIGN FAILED\nDEVICE COULD NOT COMPLETE THE SIGNATURE\nRETRY ONCE, THEN REPORT THE DEVICE"
    );
    assert_eq!(
        sign_failure_text(-15).to_bytes(),
        b"SIGN FAILED\nREQUEST NOT FROM THIS SEED\nSCAN THE MATCHING SEED PLATE"
    );
    // -16: the request carried no prevout for an input (the wallet could not
    // fetch the previous transaction). Distinct from ownership: there we know the
    // keys are not ours, here we cannot know anything about the input.
    assert_eq!(
        sign_failure_text(-16).to_bytes(),
        b"SIGN FAILED\nREQUEST INPUT DATA MISSING\nRE-CREATE THE PAYMENT AND RETRY"
    );
    // unmapped codes collapse to the generic "UNKNOWN CODE" entry (class only)
    assert_eq!(
        sign_failure_text(-1).to_bytes(),
        b"SIGN FAILED\nINTERNAL ERROR (UNKNOWN CODE)\nREBOOT THE DEVICE AND RETRY"
    );
    assert_eq!(
        sign_failure_text(-99).to_bytes(),
        b"SIGN FAILED\nINTERNAL ERROR (UNKNOWN CODE)\nREBOOT THE DEVICE AND RETRY"
    );
    assert_eq!(
        sign_failure_text(7).to_bytes(),
        b"SIGN FAILED\nINTERNAL ERROR (UNKNOWN CODE)\nREBOOT THE DEVICE AND RETRY"
    );
}

#[test]
fn seed_scan_words_match_fixed_vocabulary() {
    assert_eq!(seed_scan_prompt().to_bytes(), b"SCAN QR");
    assert_eq!(seed_scan_alive().to_bytes(), b"KEY SESSION ALIVE");
    assert_eq!(seed_scan_computing().to_bytes(), b"COMPUTING");
    assert_eq!(seed_scan_scanning().to_bytes(), b"SCANNING");
    assert_eq!(seed_scan_key_loaded().to_bytes(), b"KEY LOADED");
    assert_eq!(seed_scan_key_replaced().to_bytes(), b"KEY REPLACED");
    assert_eq!(seed_scan_point_to_qr().to_bytes(), b"POINT CAMERA AT QR");
    assert_eq!(seed_scan_wrong_plate().to_bytes(), b"WRONG QR: SEED PLATE");
    assert_eq!(seed_scan_wrong_qr().to_bytes(), b"WRONG QR");
    assert_eq!(
        seed_scan_wrong_unsigned().to_bytes(),
        b"WRONG QR: UNSIGNED TX"
    );
    assert_eq!(seed_scan_unreadable().to_bytes(), b"SEED PLATE UNREADABLE");
    assert_eq!(seed_scan_rejected().to_bytes(), b"SEED PLATE REJECTED");
    assert_eq!(
        seed_scan_need_session().to_bytes(),
        b"SCAN SEED PLATE FIRST"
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
        b"TOO MANY OUTPUTS FOR THIS DEVICE"
    );
    assert_eq!(
        pairing_failure_hint(-20).to_bytes(),
        b"DEVICE LIMIT REACHED"
    );
    // -21: container shape
    assert_eq!(
        pairing_failure_reason(-21).to_bytes(),
        b"OUTPUT FORMAT NOT RECOGNIZED"
    );
    assert_eq!(
        pairing_failure_hint(-21).to_bytes(),
        b"MOVE CAMERA AWAY, RETRY"
    );
    // -36: request envelope verified against a different seed.
    assert_eq!(
        pairing_failure_reason(-36).to_bytes(),
        b"SEED DOES NOT MATCH"
    );
    assert_eq!(
        pairing_failure_hint(-36).to_bytes(),
        b"SCAN THE MATCHING SEED PLATE"
    );
    assert_eq!(
        pairing_seed_mismatch_text().to_bytes(),
        b"PAIRING FAILED\nSEED DOES NOT MATCH\nSCAN THE MATCHING SEED PLATE"
    );
    // -40: envelope signature
    assert_eq!(
        pairing_failure_reason(-40).to_bytes(),
        b"OUTPUT SIGNATURE CHECK FAILED"
    );
    // -15: pk1/pk2 ownership binding
    assert_eq!(
        pairing_failure_reason(-15).to_bytes(),
        b"OUTPUT NOT FROM THIS SEED"
    );
    // -2: data error
    assert_eq!(pairing_failure_reason(-2).to_bytes(), b"DATA ERROR");
    // everything else: unrecognized output
    assert_eq!(
        pairing_failure_reason(-1).to_bytes(),
        b"UNRECOGNIZED OUTPUT"
    );
    assert_eq!(pairing_failure_reason(0).to_bytes(), b"UNRECOGNIZED OUTPUT");
    assert_eq!(
        pairing_failure_hint(-40).to_bytes(),
        b"MOVE CAMERA AWAY, RETRY"
    );
}

#[test]
fn every_fixed_ui_entry_is_ascii_uppercase() {
    fn assert_upper(text: &str) {
        assert!(text.is_ascii(), "{text:?} is not ASCII");
        assert!(
            text.bytes().all(|byte| !byte.is_ascii_lowercase()),
            "{text:?} contains lowercase UI text"
        );
        assert!(
            text.bytes().any(|byte| byte.is_ascii_uppercase()),
            "{text:?} has no uppercase letters"
        );
    }

    for code in [
        ShlosiloErrorCode::KeyImageRecordsMissing as i32,
        ShlosiloErrorCode::KeyImageRecordsMismatch as i32,
        ShlosiloErrorCode::SeedMismatch as i32,
        ShlosiloErrorCode::ReviewedPayloadMismatch as i32,
        ShlosiloErrorCode::BufferTooSmall as i32,
        ShlosiloErrorCode::EncodingError as i32,
        ShlosiloErrorCode::InvalidArgument as i32,
        ShlosiloErrorCode::InvalidUrPayload as i32,
        ShlosiloErrorCode::InvalidDerivationPath as i32,
        ShlosiloErrorCode::UnsupportedNetwork as i32,
        ShlosiloErrorCode::UnsupportedChainKind as i32,
        ShlosiloErrorCode::MultisigNotSupported as i32,
        ShlosiloErrorCode::FeatureNotImplemented as i32,
        ShlosiloErrorCode::CryptoError as i32,
        ShlosiloErrorCode::PsbtOwnershipRejected as i32,
        ShlosiloErrorCode::PrevoutMissing as i32,
        -12_345,
    ] {
        assert_upper(sign_failure_text(code).to_str().unwrap());
    }
    for code in [-20, -21, -36, -40, -15, -2, -1, 0, 12_345] {
        assert_upper(pairing_failure_reason(code).to_str().unwrap());
        assert_upper(pairing_failure_hint(code).to_str().unwrap());
    }
    for words in [
        pairing_seed_mismatch_text(),
        seed_scan_prompt(),
        seed_scan_alive(),
        seed_scan_computing(),
        seed_scan_scanning(),
        seed_scan_key_loaded(),
        seed_scan_key_replaced(),
        seed_scan_point_to_qr(),
        seed_scan_unreadable(),
        seed_scan_rejected(),
        seed_scan_need_session(),
        seed_scan_wrong_qr(),
        seed_scan_wrong_plate(),
        seed_scan_wrong_unsigned(),
    ] {
        assert_upper(words.to_str().unwrap());
    }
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
        b"SIGN FAILED\nKEY IMAGES OUT OF DATE\nRE-RUN THE KEY IMAGE SYNC, THEN RETRY"
    );

    let err = ShlosiloError::new(ShlosiloErrorKind::KeyImageRecordMismatch);
    let code = ShlosiloErrorCode::from_shlosilo_error(err);
    assert_eq!(code, -35);
    assert_eq!(
        sign_failure_text(code).to_bytes(),
        b"SIGN FAILED\nKEY IMAGES OUT OF DATE\nRE-RUN THE KEY IMAGE SYNC, THEN RETRY"
    );
}

#[test]
fn seed_mismatch_chain_reaches_visible_words() {
    let err = ShlosiloError::new(ShlosiloErrorKind::SeedMismatch);
    let code = ShlosiloErrorCode::from_shlosilo_error(err);
    assert_eq!(code, ShlosiloErrorCode::SeedMismatch as i32);
    assert_eq!(
        sign_failure_text(code).to_bytes(),
        b"SIGN FAILED\nSEED DOES NOT MATCH\nSCAN THE MATCHING SEED PLATE"
    );
    assert_eq!(
        pairing_failure_reason(code).to_bytes(),
        b"SEED DOES NOT MATCH"
    );
    assert_eq!(
        pairing_failure_hint(code).to_bytes(),
        b"SCAN THE MATCHING SEED PLATE"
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
    encode_varint(3, &mut plain); // has_transfers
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
        subaddress_major: 0xffff,
        subaddress_minor: 0xeeee,
    }; COUNT];
    let mut ki_written = 0usize;

    let outcome = capability_pairing::pair_with_workspace(
        &view_sk,
        &spend_sk,
        &req_buf[..req_n],
        &ROOT,
        SESSION_ID,
        ATTEMPT_NONCE,
        &mut ws,
        &mut out,
        &mut ki_out,
        &mut ki_written,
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
