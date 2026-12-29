//! Public capability-pairing contract tests.
//!
//! The expected values come from wallet2/monero-wallet-cli golden bytes or
//! from independent Keccak-256/curve25519 derivations in this file. The helper
//! under test is never used as its own oracle.

#![cfg(feature = "chain-xmr")]

#[allow(dead_code)]
#[path = "common/capability_pairing.rs"]
mod capability_pairing;

#[cfg(feature = "alloc-fallback")]
use capability_pairing::pair_business_with_workspace;
use capability_pairing::{attempt_id, pair_with_workspace, pair_with_workspace_traced};
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(feature = "alloc-fallback")]
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
#[cfg(feature = "alloc-fallback")]
use curve25519_dalek::scalar::Scalar;
#[cfg(feature = "alloc-fallback")]
use rand_chacha::rand_core::SeedableRng;
use sha3::{Digest, Keccak256};
use shlosilo::business::sign::WalletKiRecord;
use shlosilo::business::xmr_pairing::{
    carve_pairing_ws, pairing_ws_len, process_output_export_with_entropy_keys, PairingEntropyError,
};
#[cfg(feature = "alloc-fallback")]
use shlosilo::chain::xmr::key_image_export::{
    decrypt_export_payload, encrypt_export_payload_into, KEY_IMAGE_EXPORT_MAGIC,
    OUTPUT_EXPORT_MAGIC,
};
#[cfg(feature = "alloc-fallback")]
use shlosilo::chain::xmr::output_export::{
    deserialize_key_images_into, serialize_output_export_into, ExportedTransferDetail,
    ExportedTransferDetails, KEY_IMAGE_RECORD_LEN,
};
#[cfg(feature = "alloc-fallback")]
use shlosilo::chain::xmr::subaddress::calc_output_key_offset;
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::rng::identity::{AttemptId, SessionIdentity};
use shlosilo::rng::request::RequestEntropy;
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
#[cfg(feature = "alloc-fallback")]
use shlosilo::types::key_session::KeySession;
use shlosilo::types::phase_trace::{
    PHASE_CN_DONE, PHASE_DECRYPT_IN, PHASE_OWNERSHIP, PHASE_PARSED, PHASE_SIG_OK, PHASE_SIG_VERIFY,
};
use shlosilo::types::SecretBytes;
#[cfg(feature = "alloc-fallback")]
use shlosilo::types::SliceVec;

const ROOT: [u8; 32] = [0x5a; 32];
const SESSION_ID: SessionIdentity = SessionIdentity([0x36; 32]);
const NONCE: u64 = 11;
const TEST0830_SPEND_SK_HEX: &str =
    "e79adeb18e8ba56cd18589e86b35676da68d1158d21e525d5d7083a2e8c7ec03";
const TEST0830_VIEW_SK_HEX: &str =
    "c16b3a4be2a4d1206d715988401174d9fae7ac682e8312a3826d1876569d5b04";
const WALLET2_OUTPUTS: &[u8] = include_bytes!("fixtures/test0830_outputs_all.bin");
#[cfg(feature = "alloc-fallback")]
const WALLET2_CLI_KEY_IMAGES: &[u8] = include_bytes!("fixtures/test0830_cli_ki_all.bin");

static TRACE_PHASES: AtomicU32 = AtomicU32::new(0);

fn record_phase(phase: u8) {
    TRACE_PHASES.fetch_or(1 << phase, Ordering::SeqCst);
}

fn hex32(value: &str) -> [u8; 32] {
    assert_eq!(value.len(), 64, "fixture key must be exactly 32 bytes");
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .expect("fixture key hex digit");
    }
    out
}

fn independent_attempt_id(
    payload: &[u8],
    session_id: SessionIdentity,
    attempt_nonce: u64,
) -> AttemptId {
    let mut hash = Keccak256::new();
    hash.update(b"shlosilo/pairing-attempt/v1");
    hash.update((payload.len() as u64).to_le_bytes());
    hash.update(payload);
    hash.update(session_id.0);
    hash.update(attempt_nonce.to_le_bytes());
    AttemptId(hash.finalize().into())
}

#[cfg(feature = "alloc-fallback")]
fn independent_wallet_fingerprint(spend_pub: &[u8; 32], view_pub: &[u8; 32]) -> [u8; 8] {
    let mut hash = Keccak256::new();
    hash.update(spend_pub);
    hash.update(view_pub);
    let digest = hash.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

#[cfg(feature = "alloc-fallback")]
fn point(secret: &[u8; 32]) -> [u8; 32] {
    (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(*secret))
        .compress()
        .to_bytes()
}

#[cfg(feature = "alloc-fallback")]
fn hash_to_scalar(bytes: &[u8]) -> [u8; 32] {
    Scalar::from_bytes_mod_order(Keccak256::digest(bytes).into()).to_bytes()
}

/// Independent Monero Schnorr check for the export container envelope.
#[cfg(feature = "alloc-fallback")]
fn verify_container_signature(container: &[u8], magic: &[u8], view_sk: &[u8; 32]) -> bool {
    if container.len() < magic.len() + 8 + 64 {
        return false;
    }
    let raw = &container[magic.len()..container.len() - 64];
    let signature = &container[container.len() - 64..];
    let message = Keccak256::digest(raw);
    let view_pub = point(view_sk);
    let c = Scalar::from_bytes_mod_order(signature[..32].try_into().expect("c"));
    let r = Scalar::from_bytes_mod_order(signature[32..].try_into().expect("r"));
    let p: curve25519_dalek::EdwardsPoint =
        shlosilo::monero_ed25519::CompressedPoint::from(view_pub)
            .decompress()
            .expect("view public point")
            .into();
    let r_point = (ED25519_BASEPOINT_TABLE * &r) + (p * c);
    let mut transcript = [0u8; 96];
    transcript[..32].copy_from_slice(&message);
    transcript[32..64].copy_from_slice(&view_pub);
    transcript[64..].copy_from_slice(&r_point.compress().to_bytes());
    hash_to_scalar(&transcript) == c.to_bytes()
}

/// Independent ring-one check for one `[image || signature]` record.
#[cfg(feature = "alloc-fallback")]
fn verify_key_image_signature(image: &[u8; 32], signature: &[u8; 64], out_pub: &[u8; 32]) -> bool {
    let c = Scalar::from_bytes_mod_order(signature[..32].try_into().expect("c"));
    let r = Scalar::from_bytes_mod_order(signature[32..].try_into().expect("r"));
    let p: curve25519_dalek::EdwardsPoint =
        shlosilo::monero_ed25519::CompressedPoint::from(*out_pub)
            .decompress()
            .expect("output public point")
            .into();
    let i: curve25519_dalek::EdwardsPoint = shlosilo::monero_ed25519::CompressedPoint::from(*image)
        .decompress()
        .expect("key image point")
        .into();
    let hp_p: curve25519_dalek::EdwardsPoint =
        shlosilo::monero_ed25519::Point::biased_hash(*out_pub).into();
    let left = (ED25519_BASEPOINT_TABLE * &r) + (p * c);
    let right = (hp_p * r) + (i * c);
    let mut transcript = [0u8; 96];
    transcript[..32].copy_from_slice(image);
    transcript[32..64].copy_from_slice(&left.compress().to_bytes());
    transcript[64..].copy_from_slice(&right.compress().to_bytes());
    hash_to_scalar(&transcript) == c.to_bytes()
}

#[cfg(feature = "alloc-fallback")]
fn independent_key_image(
    view_sk: &[u8; 32],
    spend_sk: &[u8; 32],
    detail: &ExportedTransferDetail,
) -> [u8; 32] {
    let offset = calc_output_key_offset(
        view_sk,
        &detail.tx_pubkey,
        detail.internal_output_index,
        detail.major,
        detail.minor,
    )
    .expect("output key offset");
    let input_secret =
        Scalar::from_bytes_mod_order(*spend_sk) + Scalar::from_bytes_mod_order(offset);
    let hp: curve25519_dalek::EdwardsPoint =
        shlosilo::monero_ed25519::Point::biased_hash(detail.pubkey).into();
    (hp * input_secret).compress().to_bytes()
}

fn sentinel_records() -> [WalletKiRecord; 4] {
    [WalletKiRecord {
        transfer_idx: 0xaaaa,
        wallet_fp: [0xa5; 8],
        key_image: [0xa5; 32],
        out_pub: [0xa5; 32],
        subaddress_major: 0xaaaa,
        subaddress_minor: 0x5555,
    }; 4]
}

fn assert_sentinel_records(records: &[WalletKiRecord; 4]) {
    assert!(records.iter().all(|record| {
        record.transfer_idx == 0xaaaa
            && record.wallet_fp == [0xa5; 8]
            && record.key_image == [0xa5; 32]
            && record.out_pub == [0xa5; 32]
            && record.subaddress_major == 0xaaaa
            && record.subaddress_minor == 0x5555
    }));
}

#[cfg(feature = "alloc-fallback")]
fn decrypt_records(container: &[u8], view_sk: &[u8; 32]) -> Vec<([u8; 32], [u8; 64])> {
    let (_pk1, _pk2, plain) = decrypt_export_payload(container, KEY_IMAGE_EXPORT_MAGIC, view_sk)
        .expect("decrypt key-image export");
    let mut records = [([0u8; 32], [0u8; 64]); 8];
    let count = deserialize_key_images_into(&plain, &mut records).expect("parse key-image records");
    records[..count].to_vec()
}

#[cfg(feature = "alloc-fallback")]
fn request_detail(payload: &[u8], view_sk: &[u8; 32]) -> ExportedTransferDetail {
    let (_pk1, _pk2, plain) = decrypt_export_payload(payload, OUTPUT_EXPORT_MAGIC, view_sk)
        .expect("decrypt output export");
    let mut pool: [ExportedTransferDetail; 8] =
        core::array::from_fn(|_| ExportedTransferDetail::default());
    let details =
        ExportedTransferDetails::from_bytes(&plain, &mut pool).expect("parse output export");
    assert_eq!(details.details.len(), 1);
    details.details[0].clone()
}

#[cfg(feature = "alloc-fallback")]
fn synthetic_two_output_request() -> (Vec<u8>, KeySession, Vec<ExportedTransferDetail>) {
    let session = KeySession::from_entropy(&[0x11u8; 16], b"").expect("synthetic pairing session");
    let keys = session.monero();
    let view_sk = keys.view_sk.expose();
    let spend_sk = keys.spend_sk.expose();
    let mut storage: [ExportedTransferDetail; 2] =
        core::array::from_fn(|_| ExportedTransferDetail::default());
    for (index, detail) in storage.iter_mut().enumerate() {
        let tx_pub = point(&[0x22u8 + index as u8; 32]);
        let (major, minor) = [(0x1_0002, 0x1_0005), (0x2_0003, 0x2_0007)][index];
        let offset = calc_output_key_offset(view_sk, &tx_pub, index as u64, major, minor)
            .expect("synthetic offset");
        let input_secret =
            Scalar::from_bytes_mod_order(*spend_sk) + Scalar::from_bytes_mod_order(offset);
        detail.version = 1;
        detail.pubkey = (ED25519_BASEPOINT_TABLE * &input_secret)
            .compress()
            .to_bytes();
        detail.internal_output_index = index as u64;
        detail.global_output_index = 100 + index as u64;
        detail.tx_pubkey = tx_pub;
        detail.flags = 0b0001_0100;
        detail.amount = 1_000_000_000 + index as u64;
        detail.major = major;
        detail.minor = minor;
    }
    let mut slots: [ExportedTransferDetail; 2] =
        core::array::from_fn(|_| ExportedTransferDetail::default());
    let mut details = SliceVec::new(&mut slots);
    for detail in &storage {
        details.push(detail.clone()).expect("two detail slots");
    }
    let export = ExportedTransferDetails {
        offset: 7,
        size: 9,
        tuple_form: true,
        details,
    };
    let mut plain = vec![0u8; 1024];
    let plain_len = serialize_output_export_into(&export, &mut plain).expect("serialize request");
    plain.truncate(plain_len);

    let spend_pub = point(spend_sk);
    let view_pub = point(view_sk);
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(7);
    let mut container = vec![0u8; 2048];
    let mut cn = vec![0u8; shlosilo::types::caps::SIGN_WS_CN_SCRATCH];
    let written = encrypt_export_payload_into(
        OUTPUT_EXPORT_MAGIC,
        view_sk,
        &spend_pub,
        &view_pub,
        7,
        &plain,
        &mut rng,
        &mut container,
        &mut cn,
    )
    .expect("encrypt synthetic request");
    container.truncate(written);
    (container, session, storage.to_vec())
}

#[test]
fn pairing_attempt_id_matches_independent_keccak_oracle() {
    let payload = b"pairing-vector-v1";
    let session_id = SessionIdentity(core::array::from_fn(|index| index as u8));
    let nonce = 0x0102_0304_0506_0708u64;
    let expected = independent_attempt_id(payload, session_id, nonce);
    assert_eq!(attempt_id(payload, session_id, nonce), expected);
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn capability_pairing_matches_wallet2_cli_golden_and_retention() {
    let spend_sk = hex32(TEST0830_SPEND_SK_HEX);
    let view_sk = hex32(TEST0830_VIEW_SK_HEX);
    let detail = request_detail(WALLET2_OUTPUTS, &view_sk);
    let golden = decrypt_records(WALLET2_CLI_KEY_IMAGES, &view_sk);
    assert_eq!(golden.len(), 1, "wallet2 CLI golden has one record");

    let mut backing = vec![0u8; pairing_ws_len()];
    let mut ws = carve_pairing_ws(&mut backing).expect("carve pairing workspace");
    let mut out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut retained = sentinel_records();
    let mut retained_len = 0usize;
    let outcome = pair_with_workspace(
        &view_sk,
        &spend_sk,
        WALLET2_OUTPUTS,
        &ROOT,
        SESSION_ID,
        NONCE,
        &mut ws,
        &mut out,
        &mut retained,
        &mut retained_len,
    )
    .expect("capability pairing on wallet2 golden request");

    let overhead = KEY_IMAGE_EXPORT_MAGIC.len() + 8 + 4 + 64 + 64;
    assert_eq!(outcome.output_count, 1);
    assert_eq!(outcome.written, overhead + KEY_IMAGE_RECORD_LEN);
    assert_eq!(retained_len, 1);

    let ours = decrypt_records(&out[..outcome.written], &view_sk);
    assert_eq!(ours.len(), 1);
    assert_eq!(
        ours[0].0, golden[0].0,
        "key image must match wallet2 CLI golden"
    );
    assert!(
        verify_key_image_signature(&ours[0].0, &ours[0].1, &detail.pubkey),
        "ours record signature"
    );
    assert!(
        verify_key_image_signature(&golden[0].0, &golden[0].1, &detail.pubkey),
        "CLI golden signature"
    );
    assert!(verify_container_signature(
        &out[..outcome.written],
        KEY_IMAGE_EXPORT_MAGIC,
        &view_sk
    ));
    assert!(verify_container_signature(
        WALLET2_CLI_KEY_IMAGES,
        KEY_IMAGE_EXPORT_MAGIC,
        &view_sk
    ));

    let spend_pub = point(&spend_sk);
    let view_pub = point(&view_sk);
    assert_eq!(retained[0].transfer_idx, 0);
    assert_eq!(retained[0].subaddress_major, detail.major);
    assert_eq!(retained[0].subaddress_minor, detail.minor);
    assert_eq!(retained[0].out_pub, detail.pubkey);
    assert_eq!(retained[0].key_image, golden[0].0);
    assert_eq!(
        retained[0].wallet_fp,
        independent_wallet_fingerprint(&spend_pub, &view_pub)
    );
    assert_eq!(
        independent_key_image(&view_sk, &spend_sk, &detail),
        golden[0].0
    );
}

#[test]
fn capability_pairing_forwards_phase_trace() {
    let spend_sk = hex32(TEST0830_SPEND_SK_HEX);
    let view_sk = hex32(TEST0830_VIEW_SK_HEX);
    let mut backing = vec![0u8; pairing_ws_len()];
    let mut ws = carve_pairing_ws(&mut backing).expect("carve pairing workspace");
    let mut out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut retained = sentinel_records();
    let mut retained_len = 0usize;
    TRACE_PHASES.store(0, Ordering::SeqCst);

    let outcome = pair_with_workspace_traced(
        &view_sk,
        &spend_sk,
        WALLET2_OUTPUTS,
        &ROOT,
        SESSION_ID,
        NONCE,
        &mut ws,
        &mut out,
        &mut retained,
        &mut retained_len,
        Some(record_phase),
    )
    .expect("capability pairing with phase trace");

    assert_eq!(outcome.output_count, 1);
    assert_eq!(retained_len, 1);
    let expected = (1 << PHASE_DECRYPT_IN)
        | (1 << PHASE_SIG_VERIFY)
        | (1 << PHASE_SIG_OK)
        | (1 << PHASE_CN_DONE)
        | (1 << PHASE_OWNERSHIP)
        | (1 << PHASE_PARSED);
    assert_eq!(
        TRACE_PHASES.load(Ordering::SeqCst) & expected,
        expected,
        "helper must forward the production phase observer"
    );
}

#[test]
fn pairing_attempt_mismatch_has_no_output_or_retention_side_effects() {
    let spend_sk = hex32(TEST0830_SPEND_SK_HEX);
    let view_sk = hex32(TEST0830_VIEW_SK_HEX);
    let correct = independent_attempt_id(WALLET2_OUTPUTS, SESSION_ID, NONCE);
    let wrong = AttemptId([0x99; 32]);

    for (expected, entropy_id) in [(wrong, correct), (correct, wrong)] {
        let mut backing = vec![0u8; pairing_ws_len()];
        let mut ws = carve_pairing_ws(&mut backing).expect("carve pairing workspace");
        let mut out = vec![0xa5; SIGN_OUTPUT_BUF_MAX_LEN];
        let mut retained = sentinel_records();
        let mut retained_len = 0xdead_beef;
        let entropy = RequestEntropy::from_platform(SecretBytes::new(ROOT), entropy_id);
        let error = process_output_export_with_entropy_keys(
            &view_sk,
            &spend_sk,
            WALLET2_OUTPUTS,
            SESSION_ID,
            NONCE,
            expected,
            entropy,
            &mut ws,
            &mut out,
            &mut retained,
            &mut retained_len,
            None,
        )
        .expect_err("mismatched attempt binding must be rejected");
        match error {
            PairingEntropyError::AttemptMismatch {
                expected: actual_expected,
                actual,
            } => {
                assert_eq!(actual_expected, expected);
                assert_eq!(actual, entropy_id);
            }
            PairingEntropyError::Business(error) => {
                panic!("attempt mismatch escaped as business error: {error:?}")
            }
        }
        assert!(out.iter().all(|byte| *byte == 0xa5));
        assert_sentinel_records(&retained);
        assert_eq!(retained_len, 0xdead_beef);
    }
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn business_wrapper_retains_multiple_wallet_indexed_records() {
    let (payload, session, details) = synthetic_two_output_request();
    let keys = session.monero();
    let view_sk = keys.view_sk.expose();
    let spend_sk = keys.spend_sk.expose();
    let mut backing = vec![0u8; pairing_ws_len()];
    let mut ws = carve_pairing_ws(&mut backing).expect("carve pairing workspace");
    let mut out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut retained = sentinel_records();
    let mut retained_len = 0usize;
    let outcome = pair_business_with_workspace(
        view_sk,
        spend_sk,
        &payload,
        &ROOT,
        SESSION_ID,
        NONCE,
        &mut ws,
        &mut out,
        &mut retained,
        &mut retained_len,
    )
    .expect("business-error pairing wrapper");

    assert_eq!(outcome.output_count, 2);
    assert_eq!(retained_len, 2);
    let records = decrypt_records(&out[..outcome.written], view_sk);
    assert_eq!(records.len(), 2);

    // Retention is metadata-only: the same request and entropy with no KI
    // storage must produce byte-identical response bytes.
    let mut baseline_backing = vec![0u8; pairing_ws_len()];
    let mut baseline_ws = carve_pairing_ws(&mut baseline_backing).expect("carve baseline ws");
    let mut baseline_out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut baseline_len = 0usize;
    let baseline = pair_business_with_workspace(
        view_sk,
        spend_sk,
        &payload,
        &ROOT,
        SESSION_ID,
        NONCE,
        &mut baseline_ws,
        &mut baseline_out,
        &mut [],
        &mut baseline_len,
    )
    .expect("pairing without retention");
    assert_eq!(baseline_len, 0);
    assert_eq!(baseline.written, outcome.written);
    assert_eq!(
        &baseline_out[..baseline.written],
        &out[..outcome.written],
        "retained subaddress metadata must not change response bytes"
    );

    let spend_pub = point(spend_sk);
    let view_pub = point(view_sk);
    let fingerprint = independent_wallet_fingerprint(&spend_pub, &view_pub);
    for (index, detail) in details.iter().enumerate() {
        assert_eq!(retained[index].transfer_idx, 7 + index as u32);
        assert_eq!(retained[index].subaddress_major, detail.major);
        assert_eq!(retained[index].subaddress_minor, detail.minor);
        assert_eq!(retained[index].out_pub, detail.pubkey);
        assert_eq!(retained[index].wallet_fp, fingerprint);
        assert_eq!(retained[index].key_image, records[index].0);
        assert_eq!(
            independent_key_image(view_sk, spend_sk, detail),
            records[index].0
        );
        assert!(verify_key_image_signature(
            &records[index].0,
            &records[index].1,
            &detail.pubkey
        ));
    }
    assert!(verify_container_signature(
        &out[..outcome.written],
        KEY_IMAGE_EXPORT_MAGIC,
        view_sk
    ));
}

#[test]
fn pairing_helper_rejects_non_32_byte_entropy_before_business_work() {
    let mut backing = vec![0u8; pairing_ws_len()];
    let mut ws = carve_pairing_ws(&mut backing).expect("carve pairing workspace");
    let mut out = vec![0xa5; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut retained = sentinel_records();
    let mut retained_len = 0xdead_beef;
    let error = pair_with_workspace(
        &[0u8; 32],
        &[0u8; 32],
        b"",
        &[0x5a; 31],
        SESSION_ID,
        NONCE,
        &mut ws,
        &mut out,
        &mut retained,
        &mut retained_len,
    )
    .expect_err("pairing entropy must be exactly 32 bytes");
    match error {
        PairingEntropyError::Business(error) => {
            assert_eq!(error.kind, ShlosiloErrorKind::EntropyInjectionInvalid)
        }
        PairingEntropyError::AttemptMismatch { .. } => {
            panic!("invalid entropy length escaped as attempt mismatch")
        }
    }
    assert!(out.iter().all(|byte| *byte == 0xa5));
    assert_sentinel_records(&retained);
    assert_eq!(retained_len, 0xdead_beef);
}
