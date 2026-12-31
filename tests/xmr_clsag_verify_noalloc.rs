#![cfg(feature = "chain-xmr")]

// Each integration target compiles this shared KAT module independently and
// uses a different subset of its constants and helpers.
#[allow(dead_code)]
#[path = "support/clsag_kat.rs"]
mod clsag_kat;

use rand_chacha::rand_core::SeedableRng;
use shlosilo::chain::xmr::{clsag, reduce_scalar};
use shlosilo::curve25519_dalek;
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::monero_ed25519::{Commitment, CompressedPoint, Scalar};

#[derive(Clone)]
struct Fixture {
    ring: Vec<(CompressedPoint, CompressedPoint)>,
    proof: Vec<u8>,
    key_image: [u8; 32],
    pseudo_out: [u8; 32],
    msg_hash: [u8; 32],
}

fn fixture() -> Fixture {
    let real_sk = [1u8; 32];
    let decoy_sk = [2u8; 32];
    let real_mask = [3u8; 32];
    let decoy_mask = [4u8; 32];
    let pseudo_mask = [5u8; 32];
    let msg_hash = [6u8; 32];
    let real_sk_dalek = reduce_scalar::reduce_scalar_to_dalek(&real_sk);
    let decoy_sk_dalek = reduce_scalar::reduce_scalar_to_dalek(&decoy_sk);
    let real_pub = CompressedPoint::from(
        (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &real_sk_dalek)
            .compress()
            .to_bytes(),
    );
    let decoy_pub = CompressedPoint::from(
        (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &decoy_sk_dalek)
            .compress()
            .to_bytes(),
    );
    let real_commit = Commitment::new(
        Scalar::from(reduce_scalar::reduce_scalar_to_dalek(&real_mask)),
        100,
    );
    let decoy_commit = Commitment::new(
        Scalar::from(reduce_scalar::reduce_scalar_to_dalek(&decoy_mask)),
        200,
    );
    let ring = vec![
        (real_pub, real_commit.commit().compress().to_bytes().into()),
        (
            decoy_pub,
            decoy_commit.commit().compress().to_bytes().into(),
        ),
    ];
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
    let (proof, key_image, pseudo_out) = clsag::sign(
        &real_sk,
        &ring,
        0,
        &real_mask,
        100,
        &pseudo_mask,
        &msg_hash,
        &mut rng,
    )
    .expect("fixed CLSAG fixture must sign");
    Fixture {
        ring,
        proof: proof.to_bytes().to_vec(),
        key_image: key_image.to_bytes(),
        pseudo_out,
        msg_hash,
    }
}

fn verify(
    fixture: &Fixture,
    proof_record: &[u8],
    scratch: &mut curve25519_dalek::scratch::StrausScratch,
) -> Result<(), ShlosiloError> {
    clsag::verify_with_scratch(
        &fixture.ring,
        &fixture.key_image,
        &fixture.pseudo_out,
        &fixture.msg_hash,
        proof_record,
        scratch,
    )
}

#[test]
fn valid_record_verifies() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    verify(&fixture, &fixture.proof, &mut scratch).expect("valid record must verify");
}

#[test]
fn record_length_mismatch_rejected() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut short = fixture.proof.clone();
    short.pop();
    assert_eq!(
        verify(&fixture, &short, &mut scratch).unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
}

#[test]
fn record_prefix_mismatch_rejected() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut record = fixture.proof.clone();
    record[0] ^= 1;
    assert_eq!(
        verify(&fixture, &record, &mut scratch).unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
}

#[test]
fn noncanonical_scalar_rejected() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut record = fixture.proof.clone();
    record[32..64].copy_from_slice(&[
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ]);
    assert_eq!(
        verify(&fixture, &record, &mut scratch).unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
}

#[test]
fn trailing_byte_rejected() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut record = fixture.proof.clone();
    record.push(0);
    assert_eq!(
        verify(&fixture, &record, &mut scratch).unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
}

#[test]
fn scratch_too_small_returns_buffer_too_small() {
    let fixture = fixture();
    let mut storage = [0u8; curve25519_dalek::scratch::StrausScratch::storage_bytes(2)];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 2).unwrap();
    assert_eq!(
        verify(&fixture, &fixture.proof, &mut scratch)
            .unwrap_err()
            .kind,
        ShlosiloErrorKind::BufferTooSmall
    );
}

#[cfg(feature = "alloc-fallback")]
fn trezor_fixture(
    ring: &[[&str; 2]],
    msg: &str,
    cout: &str,
    s_i: &str,
    s_d: &str,
    sc1: &str,
    ss: &[&str],
) -> Fixture {
    Fixture {
        ring: clsag_kat::clsag_ring(ring),
        proof: clsag_kat::clsag_record(cout, ss, sc1, s_d),
        key_image: clsag_kat::hex_bytes(s_i),
        pseudo_out: clsag_kat::hex_bytes(cout),
        msg_hash: clsag_kat::hex_bytes(msg),
    }
}

#[cfg(feature = "alloc-fallback")]
fn trezor_vectors() -> [Fixture; 2] {
    [
        trezor_fixture(
            &clsag_kat::CLSAG_01_RING,
            clsag_kat::CLSAG_01_MSG,
            clsag_kat::CLSAG_01_COUT,
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SC1,
            &clsag_kat::CLSAG_01_SS,
        ),
        trezor_fixture(
            &clsag_kat::CLSAG_02_RING,
            clsag_kat::CLSAG_02_MSG,
            clsag_kat::CLSAG_02_COUT,
            clsag_kat::CLSAG_02_SI,
            clsag_kat::CLSAG_02_SD,
            clsag_kat::CLSAG_02_SC1,
            &clsag_kat::CLSAG_02_SS,
        ),
    ]
}

#[cfg(feature = "alloc-fallback")]
fn record_for_ring_len(fixture: &Fixture, ring_len: usize) -> Vec<u8> {
    let c1_offset = 32 + fixture.ring.len() * 32;
    assert_eq!(fixture.proof.len(), c1_offset + 64);
    let mut record = Vec::with_capacity(32 + ring_len * 32 + 64);
    record.extend_from_slice(&fixture.pseudo_out);
    let s0 = &fixture.proof[32..64];
    for _ in 0..ring_len {
        record.extend_from_slice(s0);
    }
    record.extend_from_slice(&fixture.proof[c1_offset..]);
    record
}

#[cfg(feature = "alloc-fallback")]
fn verify_both(fixture: &Fixture) -> (Result<(), ShlosiloError>, Result<(), ShlosiloError>) {
    let mut storage = [0u8; curve25519_dalek::scratch::StrausScratch::storage_bytes(3)];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    (
        clsag::verify(
            &fixture.ring,
            &fixture.key_image,
            &fixture.pseudo_out,
            &fixture.msg_hash,
            &fixture.proof,
        ),
        verify(fixture, &fixture.proof, &mut scratch),
    )
}

#[cfg(feature = "alloc-fallback")]
fn assert_verifiers_reject(fixture: &Fixture, field: &str) {
    let (alloc, scratch) = verify_both(fixture);
    let alloc_kind = alloc.unwrap_err();
    assert_eq!(
        alloc_kind.kind,
        ShlosiloErrorKind::EncodingInvalidFormat,
        "alloc verifier must reject {field}"
    );
    assert_eq!(
        scratch.unwrap_err().kind,
        alloc_kind.kind,
        "verifiers must agree on the error kind for {field}"
    );
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn alloc_and_scratch_verifiers_agree_on_valid_vectors() {
    for (index, fixture) in trezor_vectors().iter().enumerate() {
        let (alloc, scratch) = verify_both(fixture);
        alloc.unwrap_or_else(|error| {
            panic!(
                "alloc verifier rejected Trezor CLSAG KAT {}: {error:?}",
                index + 1
            )
        });
        scratch.unwrap_or_else(|error| {
            panic!(
                "scratch verifier rejected Trezor CLSAG KAT {}: {error:?}",
                index + 1
            )
        });
    }
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn alloc_and_scratch_verifiers_reject_same_mutations() {
    for fixture in trezor_vectors() {
        for index in 0..fixture.ring.len() {
            let mut mutated = fixture.clone();
            let dst = 32 + index * 32;
            let src = 32 + ((index + 1) % fixture.ring.len()) * 32;
            assert_ne!(
                &fixture.proof[dst..dst + 32],
                &fixture.proof[src..src + 32],
                "s[{index}] mutation must change the field"
            );
            let mut replacement = [0u8; 32];
            replacement.copy_from_slice(&fixture.proof[src..src + 32]);
            mutated.proof[dst..dst + 32].copy_from_slice(&replacement);
            let field = format!("s[{index}]");
            assert_verifiers_reject(&mutated, &field);
        }

        let mut mutated = fixture.clone();
        let c1_offset = 32 + fixture.ring.len() * 32;
        assert_ne!(
            &fixture.proof[c1_offset..c1_offset + 32],
            &fixture.proof[32..64],
            "c1 mutation must change the field"
        );
        let mut replacement = [0u8; 32];
        replacement.copy_from_slice(&fixture.proof[32..64]);
        mutated.proof[c1_offset..c1_offset + 32].copy_from_slice(&replacement);
        assert_verifiers_reject(&mutated, "c1");

        let mut mutated = fixture.clone();
        let d_offset = fixture.proof.len() - 32;
        let replacement = fixture.ring[0].1.to_bytes();
        assert_ne!(
            &fixture.proof[d_offset..],
            &replacement,
            "D mutation must change the field"
        );
        mutated.proof[d_offset..].copy_from_slice(&replacement);
        assert_verifiers_reject(&mutated, "D");

        let mut mutated = fixture.clone();
        assert_ne!(
            fixture.key_image, fixture.pseudo_out,
            "key image mutation must change the field"
        );
        mutated.key_image = fixture.pseudo_out;
        assert_verifiers_reject(&mutated, "key image");

        let mut mutated = fixture.clone();
        let replacement = fixture.ring[0].1.to_bytes();
        assert_ne!(
            fixture.pseudo_out, replacement,
            "pseudo-output mutation must change the field"
        );
        mutated.pseudo_out = replacement;
        mutated.proof[..32].copy_from_slice(&replacement);
        assert_verifiers_reject(&mutated, "pseudo-output");

        let mut mutated = fixture.clone();
        mutated.msg_hash[0] ^= 1;
        assert_verifiers_reject(&mutated, "message");

        let mut mutated = fixture.clone();
        assert_ne!(
            fixture.ring[0].0, fixture.ring[1].0,
            "ring destination mutation must change the field"
        );
        mutated.ring[0].0 = fixture.ring[1].0;
        assert_verifiers_reject(&mutated, "ring destination");

        let mut mutated = fixture.clone();
        assert_ne!(
            fixture.ring[0].1, fixture.ring[1].1,
            "ring commitment mutation must change the field"
        );
        mutated.ring[0].1 = fixture.ring[1].1;
        assert_verifiers_reject(&mutated, "ring commitment");
    }
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn empty_ring_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    fixture.proof = record_for_ring_len(&fixture, 0);
    fixture.ring.clear();
    assert_eq!(fixture.proof.len(), 96);
    assert_verifiers_reject(&fixture, "empty ring");
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn ring_over_cap_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    fixture.proof = record_for_ring_len(&fixture, 17);
    let member = fixture.ring[0];
    fixture.ring.resize(17, member);
    assert_eq!(fixture.ring.len(), 17);
    assert_eq!(fixture.proof.len(), 640);
    assert_verifiers_reject(&fixture, "17-member ring");
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn identity_key_image_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    fixture.key_image = identity;
    assert_verifiers_reject(&fixture, "identity key image");
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn torsion_key_image_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    fixture.key_image = [0u8; 32];
    assert_verifiers_reject(&fixture, "all-zero torsion key image");
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn identity_d_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let d_offset = fixture.proof.len() - 32;
    fixture.proof[d_offset..].copy_from_slice(&identity);
    assert_verifiers_reject(&fixture, "identity D");
}
