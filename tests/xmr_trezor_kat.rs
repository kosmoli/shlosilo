//! Monero C++ known-answer vectors for CLSAG and Bulletproofs+.
//!
//! Source: trezor-firmware `349bcae8571a2a92fd59d90b62ac912eb25049a5`:
//! - `core/tests/test_apps.monero.clsag.py::test_monero_generated_clsag_01`
//! - `core/tests/test_apps.monero.clsag.py::test_monero_generated_clsag_02`
//! - `core/tests/test_apps.monero.bulletproof.py::bproof_plus_2`
//! - `core/tests/test_apps.monero.bulletproof.py::bproof_plus_2_invalid`
//!
//! These are verification-only KATs. CLSAG and Bulletproofs+ proofs are public
//! wire artifacts; no randomized signing output is compared.

#![cfg(all(feature = "alloc-fallback", feature = "chain-xmr"))]

// Each integration target compiles this shared KAT module independently and
// uses a different subset of its constants and helpers.
#[allow(dead_code)]
#[path = "support/clsag_kat.rs"]
mod clsag_kat;

use clsag_kat::{clsag_record, clsag_ring, hex_bytes, point};
use monero_bulletproofs::Bulletproof;
use monero_ed25519::CompressedPoint;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use shlosilo::chain::xmr::{clsag, rct_sig};

const BP_VALID_V: [&str; 2] = [
    "e0dae61095ac728a15d4d9754f1f9f956c22d4fa2deee2c0ff1def031b083e02",
    "5b424ecb1f8ea02351d324296a34a0608ecc104610feaad06e6002f61992bfe1",
];
const BP_VALID_A: &str = "6ae6f16a6b01cf494fb2cf368573365293f76c624cfc11152d648479238e9319";
const BP_VALID_A1: &str = "33ad318a44df6f14a945e6d051911ab9a24841457d15d62bd1436fb3edc8a193";
const BP_VALID_B: &str = "5f56531cb8e78dbb3450f1d599a6d4c7f5e4c04ee3e7015643c19a528bcbb109";
const BP_VALID_R1: &str = "40ad8a9c6b3bdd95c7fb8605e50135050e64f1ce29d1c4b37b1271e658354500";
const BP_VALID_S1: &str = "aed959c770499134aaa7e099f566dac56ee12959d797b62a3d8d1037b790b806";
const BP_VALID_D1: &str = "395a1e8d3df8e90e716fdeaa493090782c8db922337d09a36b50c1f02cd8e100";
const BP_VALID_L: [&str; 7] = [
    "ed2d768bb9c8b5a9fa24c90b5831d3cceb3e78cef45eba90e52f89a2b3c859d2",
    "7f25cc8e211783e9c1b80dd13ee286943da0ec07bd33291536639432758f6927",
    "7bae3d31f4e2a6d78d74d2bcb6d0656e4222161423d635f7ce08805e96cec83e",
    "c87f949f70cf569c4baa332612305733fd19a2262490c55ec88c16a68d7b5e7d",
    "34d06caf0d02129ebcc8bf318da8f6a0ddfaf2c7cb85f4144726561cefc86dcd",
    "ab3effd3a2706591774e013c76f5b8ece9e58abf7efc0a11b479f9d2a89d0c55",
    "ebf8d34e6643533bf73b13d2dd56aeaf2113fb3017d39bc6db6a2f71bc1d53f1",
];
const BP_VALID_R: [&str; 7] = [
    "27e146e61e88944246dcd90ddb4284923c7fdc6fd6a187ed2efa3dcb8c380346",
    "fab99152d48d835b9a01cdbec46301db0f57ca091f6cbaa0b45c8498f18babe1",
    "8467f87acd7be026a27ed798cca6cc1526b0f805ac534a9c5162a9cd75460011",
    "f421fa4bda1dba042ca56c6bdce313dc8d18cee084d722af47447ce54b6ff8df",
    "8dd5dabc0ad67c83f42668e96bf5ee6741bcd8e661eda1e8ce6a23d84cf0b5b5",
    "fcf20a7775699b0456542930b2374b233fb3f8f79e1911428157631a20b3c3ad",
    "66e477bd93dabb184e2738829320bf8e60f6b4b476ca0fbc1013af28e8de34c1",
];

const BP_INVALID_V: [&str; 2] = [
    "e0dae61095ac728a15d4d9754f1f9f956c22d4fa2deee2c0ff1def031b083e02",
    "5b424ecb1f8ea02351d324296a34a0608ecc104610feaad06e6002f61992bfe1",
];
const BP_INVALID_A: &str = "6ae6f16a6b01cf494fb2cf368573365293f76c624cfc11152d648479238e9309";
const BP_INVALID_A1: &str = "33ad318a44df6f14a945e6d051911ab9a24841457d15d62bd1436fb3edc8a193";
const BP_INVALID_B: &str = "5f56531cb8e78dbb3450f1d599a6d4c7f5e4c04ee3e7015643c19a528bcbb109";
const BP_INVALID_R1: &str = "40ad8a9c6b3bdd95c7fb8605e50135050e64f1ce29d1c4b37b1271e658354500";
const BP_INVALID_S1: &str = "aed959c770499134aaa7e099f566dac56ee12959d797b62a3d8d1037b790b806";
const BP_INVALID_D1: &str = "395a1e8d3df8e90e716fdeaa493090782c8db922337d09a36b50c1f02cd8e100";
const BP_INVALID_L: [&str; 7] = [
    "ed2d768bb9c8b5a9fa24c90b5831d3cceb3e78cef45eba90e52f89a2b3c859d2",
    "7f25cc8e211783e9c1b80dd13ee286943da0ec07bd33291536639432758f6927",
    "7bae3d31f4e2a6d78d74d2bcb6d0656e4222161423d635f7ce08805e96cec83e",
    "c87f949f70cf569c4baa332612305733fd19a2262490c55ec88c16a68d7b5e7d",
    "34d06caf0d02129ebcc8bf318da8f6a0ddfaf2c7cb85f4144726561cefc86dcd",
    "ab3effd3a2706591774e013c76f5b8ece9e58abf7efc0a11b479f9d2a89d0c55",
    "ebf8d34e6643533bf73b13d2dd56aeaf2113fb3017d39bc6db6a2f71bc1d53f1",
];
const BP_INVALID_R: [&str; 7] = [
    "27e146e61e88944246dcd90ddb4284923c7fdc6fd6a187ed2efa3dcb8c380346",
    "fab99152d48d835b9a01cdbec46301db0f57ca091f6cbaa0b45c8498f18babe1",
    "8467f87acd7be026a27ed798cca6cc1526b0f805ac534a9c5162a9cd75460011",
    "f421fa4bda1dba042ca56c6bdce313dc8d18cee084d722af47447ce54b6ff8df",
    "8dd5dabc0ad67c83f42668e96bf5ee6741bcd8e661eda1e8ce6a23d84cf0b5b5",
    "fcf20a7775699b0456542930b2374b233fb3f8f79e1911428157631a20b3c3ad",
    "66e477bd93dabb184e2738829320bf8e60f6b4b476ca0fbc1013af28e8de34c1",
];

fn verify_clsag(
    ring: &[[&str; 2]],
    msg: &str,
    cout: &str,
    s_i: &str,
    s_d: &str,
    sc1: &str,
    ss: &[&str],
) -> Result<(), shlosilo::error::ShlosiloError> {
    clsag::verify(
        &clsag_ring(ring),
        &hex_bytes::<32>(s_i),
        &hex_bytes::<32>(cout),
        &hex_bytes::<32>(msg),
        &clsag_record(cout, ss, sc1, s_d),
    )
}

#[test]
fn trezor_clsag_01_verifies() {
    assert!(verify_clsag(
        &clsag_kat::CLSAG_01_RING,
        clsag_kat::CLSAG_01_MSG,
        clsag_kat::CLSAG_01_COUT,
        clsag_kat::CLSAG_01_SI,
        clsag_kat::CLSAG_01_SD,
        clsag_kat::CLSAG_01_SC1,
        &clsag_kat::CLSAG_01_SS,
    )
    .is_ok());
}

#[test]
fn trezor_clsag_02_verifies() {
    assert!(verify_clsag(
        &clsag_kat::CLSAG_02_RING,
        clsag_kat::CLSAG_02_MSG,
        clsag_kat::CLSAG_02_COUT,
        clsag_kat::CLSAG_02_SI,
        clsag_kat::CLSAG_02_SD,
        clsag_kat::CLSAG_02_SC1,
        &clsag_kat::CLSAG_02_SS,
    )
    .is_ok());
}

#[test]
fn trezor_clsag_single_field_mutations_are_rejected() {
    let mut msg = hex_bytes::<32>(clsag_kat::CLSAG_01_MSG);
    msg[0] ^= 1;
    let msg_hex = msg
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert!(
        verify_clsag(
            &clsag_kat::CLSAG_01_RING,
            &msg_hex,
            clsag_kat::CLSAG_01_COUT,
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SC1,
            &clsag_kat::CLSAG_01_SS,
        )
        .is_err(),
        "message mutation accepted"
    );

    let mut changed_ss = clsag_kat::CLSAG_01_SS;
    changed_ss[0] = clsag_kat::CLSAG_01_SS[1];
    assert!(
        verify_clsag(
            &clsag_kat::CLSAG_01_RING,
            clsag_kat::CLSAG_01_MSG,
            clsag_kat::CLSAG_01_COUT,
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SC1,
            &changed_ss,
        )
        .is_err(),
        "ss mutation accepted"
    );

    assert!(
        verify_clsag(
            &clsag_kat::CLSAG_01_RING,
            clsag_kat::CLSAG_01_MSG,
            clsag_kat::CLSAG_01_COUT,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SC1,
            &clsag_kat::CLSAG_01_SS,
        )
        .is_err(),
        "key image mutation accepted"
    );

    assert!(
        verify_clsag(
            &clsag_kat::CLSAG_01_RING,
            clsag_kat::CLSAG_01_MSG,
            clsag_kat::CLSAG_01_RING[0][1],
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SC1,
            &clsag_kat::CLSAG_01_SS,
        )
        .is_err(),
        "pseudo-output mutation accepted"
    );

    assert!(
        verify_clsag(
            &clsag_kat::CLSAG_01_RING,
            clsag_kat::CLSAG_01_MSG,
            clsag_kat::CLSAG_01_COUT,
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SC1,
            &clsag_kat::CLSAG_01_SS,
        )
        .is_err(),
        "D mutation accepted"
    );

    assert!(
        verify_clsag(
            &clsag_kat::CLSAG_01_RING,
            clsag_kat::CLSAG_01_MSG,
            clsag_kat::CLSAG_01_COUT,
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SS[0],
            &clsag_kat::CLSAG_01_SS,
        )
        .is_err(),
        "c1 mutation accepted"
    );

    let mut changed_ring = clsag_kat::CLSAG_01_RING;
    changed_ring[0][0] = clsag_kat::CLSAG_01_RING[1][0];
    assert!(
        verify_clsag(
            &changed_ring,
            clsag_kat::CLSAG_01_MSG,
            clsag_kat::CLSAG_01_COUT,
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SC1,
            &clsag_kat::CLSAG_01_SS,
        )
        .is_err(),
        "ring destination mutation accepted"
    );

    changed_ring = clsag_kat::CLSAG_01_RING;
    changed_ring[0][1] = clsag_kat::CLSAG_01_RING[1][1];
    assert!(
        verify_clsag(
            &changed_ring,
            clsag_kat::CLSAG_01_MSG,
            clsag_kat::CLSAG_01_COUT,
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SC1,
            &clsag_kat::CLSAG_01_SS,
        )
        .is_err(),
        "ring commitment mutation accepted"
    );
}

fn bp_plus_bytes(fields: [&str; 6], l: &[&str], r: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in fields {
        out.extend_from_slice(&hex_bytes::<32>(field));
    }
    out.push(u8::try_from(l.len()).expect("BP+ L length fits u8"));
    for field in l {
        out.extend_from_slice(&hex_bytes::<32>(field));
    }
    out.push(u8::try_from(r.len()).expect("BP+ R length fits u8"));
    for field in r {
        out.extend_from_slice(&hex_bytes::<32>(field));
    }
    out
}

// Trezor serializes proof V as commitment * INV_EIGHT. The Rust verifier takes
// real commitments and applies INV_EIGHT itself when constructing the transcript.
fn bp_commitments(values: &[&str]) -> Vec<CompressedPoint> {
    values
        .iter()
        .map(|value| {
            let point: curve25519_dalek::EdwardsPoint = point(value)
                .decompress()
                .expect("Trezor BP+ commitment decompress")
                .into();
            CompressedPoint::from(point.mul_by_cofactor().compress().to_bytes())
        })
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn bp_valid_wire() -> Vec<u8> {
    bp_plus_bytes(
        [
            BP_VALID_A,
            BP_VALID_A1,
            BP_VALID_B,
            BP_VALID_R1,
            BP_VALID_S1,
            BP_VALID_D1,
        ],
        &BP_VALID_L,
        &BP_VALID_R,
    )
}

fn read_bp_plus(bytes: &[u8]) -> Bulletproof {
    let mut cursor = bytes;
    let proof = Bulletproof::read_plus(&mut cursor).expect("Trezor BP+2 wire decode");
    assert!(cursor.is_empty(), "BP+2 wire has trailing bytes");
    proof
}

#[test]
fn trezor_bp_plus_2_wire_is_pinned() {
    let bytes = bp_valid_wire();
    assert_eq!(bytes.len(), 642);
    assert_eq!(
        sha256_hex(&bytes),
        "d5f01fdaecedaef3881a1c1a5d5fe19e89edd9c46019cc9f1dc4c9b059ed0294"
    );
}

#[test]
fn trezor_bp_plus_2_valid_verifies() {
    let proof = read_bp_plus(&bp_valid_wire());
    assert!(rct_sig::verify_bulletproofs_plus(
        &mut OsRng,
        &proof,
        &bp_commitments(&BP_VALID_V)
    ));
}

#[test]
fn trezor_bp_plus_2_invalid_is_rejected() {
    let bytes = bp_plus_bytes(
        [
            BP_INVALID_A,
            BP_INVALID_A1,
            BP_INVALID_B,
            BP_INVALID_R1,
            BP_INVALID_S1,
            BP_INVALID_D1,
        ],
        &BP_INVALID_L,
        &BP_INVALID_R,
    );
    let proof = read_bp_plus(&bytes);
    assert!(!rct_sig::verify_bulletproofs_plus(
        &mut OsRng,
        &proof,
        &bp_commitments(&BP_INVALID_V)
    ));
}

#[test]
fn trezor_bp_plus_2_field_mutations_are_rejected() {
    let valid = bp_valid_wire();

    for offset in [0, 32, 64, 193, 418] {
        let mut bytes = valid.clone();
        bytes[offset] ^= 1;
        let proof = read_bp_plus(&bytes);
        assert!(
            !rct_sig::verify_bulletproofs_plus(&mut OsRng, &proof, &bp_commitments(&BP_VALID_V)),
            "BP+2 point mutation accepted at offset {offset}"
        );
    }

    for (dst, src) in [(96, 128), (128, 160), (160, 96)] {
        let mut bytes = valid.clone();
        let replacement = bytes[src..src + 32].to_vec();
        bytes[dst..dst + 32].copy_from_slice(&replacement);
        let proof = read_bp_plus(&bytes);
        assert!(
            !rct_sig::verify_bulletproofs_plus(&mut OsRng, &proof, &bp_commitments(&BP_VALID_V)),
            "BP+2 scalar mutation accepted at offset {dst}"
        );
    }

    let mut commitments = bp_commitments(&BP_VALID_V);
    commitments[0] = commitments[1];
    let proof = read_bp_plus(&valid);
    assert!(!rct_sig::verify_bulletproofs_plus(
        &mut OsRng,
        &proof,
        &commitments
    ));
}
