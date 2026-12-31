#![cfg(feature = "chain-xmr")]

use rand_chacha::rand_core::SeedableRng;
use shlosilo::chain::xmr::{clsag, reduce_scalar};
use shlosilo::curve25519_dalek;
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::monero_ed25519::{Commitment, CompressedPoint, Scalar};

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
