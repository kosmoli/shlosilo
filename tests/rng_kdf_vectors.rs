//! Public export-stream KDF vectors for #126 Task 3.2.

#![cfg(feature = "chain-xmr")]

use rand_chacha::rand_core::RngCore;
use shlosilo::chain::xmr::signing_rng::export_encrypt_rng;
use shlosilo::error::ShlosiloErrorKind;

#[allow(dead_code)]
#[path = "fixtures/rng_kdf_vectors.rs"]
mod vectors;

fn decode_hex<const N: usize>(value: &str) -> [u8; N] {
    let bytes = value.as_bytes();
    assert_eq!(bytes.len(), N * 2);
    let mut out = [0u8; N];
    for (index, byte) in out.iter_mut().enumerate() {
        let pair = std::str::from_utf8(&bytes[index * 2..index * 2 + 2]).unwrap();
        *byte = u8::from_str_radix(pair, 16).unwrap();
    }
    out
}

#[test]
fn export_stream_matches_python_vector() {
    let vector = vectors::PURPOSE_VECTORS
        .iter()
        .find(|vector| vector.name == "ExportEncrypt")
        .unwrap();
    let mut rng = export_encrypt_rng(vectors::ROOT_ENTROPY, &vectors::CONTEXT).unwrap();
    let mut first = [0u8; 64];
    rng.fill_bytes(&mut first);
    assert_eq!(first, decode_hex::<64>(vector.stream64_hex));
    let mut next = [0u8; 64];
    rng.fill_bytes(&mut next);
    assert_eq!(next, decode_hex::<64>(vector.next64_hex));
}

#[test]
fn export_rejects_non_32_byte_roots() {
    for length in [0usize, 16, 31, 33, 64] {
        let entropy = [0x5au8; 64];
        let error = export_encrypt_rng(&entropy[..length], &vectors::CONTEXT)
            .err()
            .unwrap();
        assert_eq!(
            shlosilo::error::ShlosiloError::from(error).kind,
            ShlosiloErrorKind::EntropyInjectionInvalid
        );
    }
}
