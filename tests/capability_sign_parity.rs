//! Temporary migration gate: records current behavior.
//!
//! This file compares the legacy raw signer with the public capability path on
//! the same deterministic fixtures and the same 32-byte request root. It is
//! intentionally temporary: remove it when the raw signing APIs are deleted.

#![cfg(all(
    feature = "alloc-fallback",
    feature = "chain-btc",
    feature = "chain-eth",
    feature = "chain-xmr"
))]

#[path = "common/capability_sign.rs"]
mod capability_sign;

mod common;

use capability_sign::{review_and_prepare, sign, sign_with_workspace, SignOptions};
use sha2::{Digest, Sha256};
use shlosilo::business::sign::{
    carve_sign_ws, sign_with_entropy_ws_views, wallet_fingerprint_from_seed, SignInput,
    SignWsLayout, WalletKiRecord,
};
use shlosilo::canonical::TailView;
use shlosilo::chain::xmr::signed_txset::decrypt_signed_txset;
use shlosilo::encoding::cbor;
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::rng::request::PreparedAttempt;
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_encode::UrTypeTag;

const ROOT: [u8; 32] = [0x77; 32];
const BTC_ENTROPY: [u8; 16] = [
    0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29, 0x16,
];
const BTC_PSBT: &[u8] = include_bytes!("fixtures/core_regtest_p2pkh_1in1out.psbt");
const XMR_CLSAG_UNSIGNED: &[u8] = include_bytes!("fixtures/unsigned_fa_subaddr.bin");
const XMR_CLSAG_GOLD: &[u8] = include_bytes!("fixtures/ours_signed_fa.bin");
const XMR_KEYED_UNSIGNED: &[u8] = include_bytes!("fixtures/xmr_leg3_never_paired.bin");

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use core::fmt::Write as _;
        write!(&mut out, "{byte:02x}").expect("write hex");
    }
    out
}

fn assert_parity(label: &str, raw: &[u8], capability: &[u8]) {
    assert_eq!(
        raw.len(),
        capability.len(),
        "{label}: raw and capability output lengths differ"
    );
    assert_eq!(
        raw, capability,
        "{label}: raw and capability output bytes differ"
    );
    println!(
        "PARITY {label}: bytes={} raw_sha256={} capability_sha256={} differences=0",
        raw.len(),
        sha256_hex(raw),
        sha256_hex(capability)
    );
}

fn btc_seed() -> [u8; 64] {
    let mnemonic = Mnemonic::from_entropy(&BTC_ENTROPY).expect("valid BTC fixture mnemonic");
    let mut seed = [0u8; 64];
    shlosilo::business::restore_seed::restore_seed(&mnemonic, b"", &mut seed)
        .expect("restore BTC fixture seed");
    seed
}

fn signed_plain_first_key_image(plain: &[u8]) -> [u8; 32] {
    fn varint(bytes: &[u8], pos: &mut usize) -> u64 {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = bytes[*pos];
            *pos += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return value;
            }
            shift += 7;
        }
    }

    let mut pos = 0usize;
    assert_eq!(plain[pos], 0, "signed tx set version");
    pos += 1;
    assert_eq!(varint(plain, &mut pos), 1, "single pending tx");
    assert_eq!(plain[pos], 1, "pending tx version");
    pos += 1;
    assert_eq!(varint(plain, &mut pos), 2, "transaction version");
    let _unlock = varint(plain, &mut pos);
    assert_eq!(varint(plain, &mut pos), 1, "single input");
    assert_eq!(plain[pos], 0x02, "txin_to_key tag");
    pos += 1;
    let _amount = varint(plain, &mut pos);
    let offsets = varint(plain, &mut pos);
    for _ in 0..offsets {
        let _relative = varint(plain, &mut pos);
    }
    let mut image = [0u8; 32];
    image.copy_from_slice(&plain[pos..pos + 32]);
    image
}

fn xmr_lab() -> KeySession {
    KeySession::from_entropy(&[0x22; 32], b"").expect("public XMR lab session")
}

fn xmr_clsag_records(session: &KeySession) -> Vec<WalletKiRecord> {
    let gold = decrypt_signed_txset(XMR_CLSAG_GOLD, session.monero().view_sk.expose())
        .expect("decrypt archived XMR CLSAG gold");
    let source_image = signed_plain_first_key_image(&gold);
    let fingerprint = wallet_fingerprint_from_seed(session.seed().expose());
    (0..8u32)
        .map(|index| WalletKiRecord {
            transfer_idx: index,
            wallet_fp: fingerprint,
            key_image: source_image,
            out_pub: [index as u8; 32],
        })
        .collect()
}

#[test]
fn btc_ecdsa_raw_and_capability_are_byte_identical() {
    let seed = btc_seed();
    let payload = cbor::encode_bytes(BTC_PSBT);

    let mut raw_backing = vec![0u8; SignWsLayout::compute().total];
    let mut raw_ws = carve_sign_ws(&mut raw_backing).expect("carve raw BTC workspace");
    let mut raw_out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let raw_n = sign_with_entropy_ws_views(
        TailView::CAKE,
        SignInput::Seed { seed: &seed },
        UrTypeTag::CryptoPsbt,
        &payload,
        &[],
        &ROOT,
        Some(&mut raw_ws),
        None,
        &mut raw_out,
    )
    .expect("raw BTC ECDSA sign");

    let mut capability_backing = vec![0u8; SignWsLayout::compute().total];
    let mut capability_ws =
        carve_sign_ws(&mut capability_backing).expect("carve capability BTC workspace");
    let mut capability_out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let capability_n = sign_with_workspace(
        SignInput::Seed { seed: &seed },
        UrTypeTag::CryptoPsbt,
        &payload,
        &ROOT,
        SignOptions::for_tag(UrTypeTag::CryptoPsbt),
        &mut capability_ws,
        None,
        &mut capability_out,
    )
    .expect("capability BTC ECDSA sign");

    assert_parity(
        "BTC ECDSA",
        &raw_out[..raw_n],
        &capability_out[..capability_n],
    );
    println!("SAME_SIGNWS BTC: review_and_classify + sign_prepared sequential reuse passed");
}

#[test]
fn eth_eip1559_raw_and_capability_are_byte_identical() {
    let seed = [0x42u8; 64];
    let decoded = shlosilo::ur::ur_decode::decode(common::ETH_SIGN_REQUEST_URI)
        .expect("decode shared valid EIP-1559 request");
    let payload = decoded.as_ref().to_vec();

    let mut raw_backing = vec![0u8; SignWsLayout::compute().total];
    let mut raw_ws = carve_sign_ws(&mut raw_backing).expect("carve raw ETH workspace");
    let mut raw_out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let raw_n = sign_with_entropy_ws_views(
        TailView::CAKE,
        SignInput::Seed { seed: &seed },
        UrTypeTag::EthSignRequest,
        &payload,
        &[],
        &ROOT,
        Some(&mut raw_ws),
        None,
        &mut raw_out,
    )
    .expect("raw ETH EIP-1559 sign");

    let mut capability_backing = vec![0u8; SignWsLayout::compute().total];
    let mut capability_ws =
        carve_sign_ws(&mut capability_backing).expect("carve capability ETH workspace");
    let mut capability_out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let capability_n = sign_with_workspace(
        SignInput::Seed { seed: &seed },
        UrTypeTag::EthSignRequest,
        &payload,
        &ROOT,
        SignOptions::for_tag(UrTypeTag::EthSignRequest),
        &mut capability_ws,
        None,
        &mut capability_out,
    )
    .expect("capability ETH EIP-1559 sign");

    assert_parity(
        "ETH EIP-1559",
        &raw_out[..raw_n],
        &capability_out[..capability_n],
    );
}

#[test]
fn xmr_clsag_raw_and_capability_are_byte_identical() {
    let session = xmr_lab();
    let records = xmr_clsag_records(&session);

    let mut raw_backing = vec![0u8; SignWsLayout::compute().total];
    let mut raw_ws = carve_sign_ws(&mut raw_backing).expect("carve raw XMR CLSAG workspace");
    let mut raw_out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let raw_n = sign_with_entropy_ws_views(
        TailView::CAKE,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        XMR_CLSAG_UNSIGNED,
        &records,
        &ROOT,
        Some(&mut raw_ws),
        None,
        &mut raw_out,
    )
    .expect("raw XMR CLSAG sign");

    let mut capability_backing = vec![0u8; SignWsLayout::compute().total];
    let mut capability_ws =
        carve_sign_ws(&mut capability_backing).expect("carve capability XMR CLSAG workspace");
    let mut capability_out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let options = SignOptions {
        ki_records: &records,
        ..SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let capability_n = sign_with_workspace(
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        XMR_CLSAG_UNSIGNED,
        &ROOT,
        options,
        &mut capability_ws,
        None,
        &mut capability_out,
    )
    .expect("capability XMR CLSAG sign");

    assert_parity(
        "XMR CLSAG",
        &raw_out[..raw_n],
        &capability_out[..capability_n],
    );
}

#[test]
fn xmr_keyed_raw_and_capability_are_byte_identical() {
    let session = xmr_lab();

    let mut raw_backing = vec![0u8; SignWsLayout::compute().total];
    let mut raw_ws = carve_sign_ws(&mut raw_backing).expect("carve raw XMR KEYED workspace");
    let mut raw_out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let raw_n = sign_with_entropy_ws_views(
        TailView::KEYED,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        XMR_KEYED_UNSIGNED,
        &[],
        &ROOT,
        Some(&mut raw_ws),
        None,
        &mut raw_out,
    )
    .expect("raw XMR KEYED sign");

    let mut capability_backing = vec![0u8; SignWsLayout::compute().total];
    let mut capability_ws =
        carve_sign_ws(&mut capability_backing).expect("carve capability XMR KEYED workspace");
    let mut capability_out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let options = SignOptions {
        tail: TailView::KEYED,
        ..SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let capability_n = sign_with_workspace(
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        XMR_KEYED_UNSIGNED,
        &ROOT,
        options,
        &mut capability_ws,
        None,
        &mut capability_out,
    )
    .expect("capability XMR KEYED sign");

    assert_parity(
        "XMR KEYED",
        &raw_out[..raw_n],
        &capability_out[..capability_n],
    );
}

#[test]
fn deterministic_review_ignores_supplied_entropy() {
    let seed = btc_seed();
    let payload = cbor::encode_bytes(BTC_PSBT);
    let attempt = review_and_prepare(
        SignInput::Seed { seed: &seed },
        UrTypeTag::CryptoPsbt,
        &payload,
        &[0xa5; 31],
        SignOptions::for_tag(UrTypeTag::CryptoPsbt),
    )
    .expect("deterministic review must ignore entropy");
    assert!(matches!(attempt, PreparedAttempt::Deterministic(_)));
}

#[test]
fn randomized_review_requires_exactly_32_entropy_bytes() {
    let session = xmr_lab();
    for len in [31usize, 33] {
        let entropy = vec![0x5a; len];
        let error = review_and_prepare(
            SignInput::Seed {
                seed: session.seed().expose(),
            },
            UrTypeTag::XmrTxUnsigned,
            XMR_KEYED_UNSIGNED,
            &entropy,
            SignOptions::for_tag(UrTypeTag::XmrTxUnsigned),
        )
        .expect_err("randomized review must reject a non-32-byte root");
        assert_eq!(error.kind, ShlosiloErrorKind::EntropyInjectionInvalid);
    }
    let attempt = review_and_prepare(
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        XMR_KEYED_UNSIGNED,
        &ROOT,
        SignOptions::for_tag(UrTypeTag::XmrTxUnsigned),
    )
    .expect("randomized review with a 32-byte root");
    assert!(matches!(attempt, PreparedAttempt::Randomized { .. }));
}

#[test]
fn sign_allocates_max_output_then_copies_to_the_caller() {
    let seed = btc_seed();
    let payload = cbor::encode_bytes(BTC_PSBT);
    let mut out = vec![0u8; 4096];
    let written = sign(
        SignInput::Seed { seed: &seed },
        UrTypeTag::CryptoPsbt,
        &payload,
        &ROOT,
        &mut out,
    )
    .expect("capability sign into a smaller caller buffer");
    assert!(written > 0 && written <= out.len());

    let mut too_small = [0xa5u8; 1];
    let error = sign(
        SignInput::Seed { seed: &seed },
        UrTypeTag::CryptoPsbt,
        &payload,
        &ROOT,
        &mut too_small,
    )
    .expect_err("a one-byte caller buffer cannot receive the signed artifact");
    assert_eq!(error.kind, ShlosiloErrorKind::BufferTooSmall);
    assert_eq!(
        too_small,
        [0xa5],
        "failed copy must leave caller storage untouched"
    );
}
