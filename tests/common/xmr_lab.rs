//! Shared public stagenet-lab fixture material for XMR review tests.

#![allow(dead_code)]

use shlosilo::business::sign::SignWsLayout;
use shlosilo::chain::xmr::review_facts;
use shlosilo::chain::xmr::signed_txset::encrypt_unsigned_txset;
use shlosilo::chain::xmr::unsigned_txset::{
    decrypt_unsigned_txset, deserialize_unsigned_tx, serialize_unsigned_tx,
};
use shlosilo::derivation::monero_reduce_scalar::{derive, MoneroPath};

/// The stagenet lab wallet's BIP-39 seed (public test material: the fixture is encrypted under
/// a key anybody can re-derive, and the wallet never held real funds).
pub const LAB_SEED_HEX: &str = "70917bed4c059d5cefa8511eb432b7a39cfb96ef6687e72e68f61abb5d038e94c3c8251a7aef75ae2e641c9d6500ab3ac0bcb9e26abfa06a2c62ef77fb1fcb5f";
/// The same wallet's stagenet address — the fixture pays this address (a self-transfer).
pub const LAB_ADDRESS: &str = "59XTb28LSyCW8V1vMQZcfLFNuVUTTm8rp23NRiULyUbdQ8eWa4kNygGdCMjuTF8yHW7kySrSq7qbQLfkaPAycvEBDdVAWtX";
pub const LAB_UNSIGNED: &[u8] = include_bytes!("../fixtures/xmr_stagenet_lab_unsigned.bin");

pub fn lab_seed() -> [u8; 64] {
    let mut seed = [0u8; 64];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&LAB_SEED_HEX[index * 2..index * 2 + 2], 16).expect("hex seed");
    }
    seed
}

/// The wallet's Monero view key, derived exactly the way the product shell derives it
/// (`derivation::monero_reduce_scalar` over the seed, account 0).
pub fn lab_view_sk() -> [u8; 32] {
    let kp = derive(&lab_seed(), &MoneroPath::mainnet(0)).expect("monero derivation");
    *shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes(kp.view_priv()).expose()
}

/// A workspace the size of the span the session lends the review (the sign workspace).
pub fn review_span() -> Vec<u8> {
    vec![0u8; SignWsLayout::compute().total]
}

/// The lab container for style tests, preserving the original bytes whenever the profile's
/// plaintext budget can parse them. `tiny-test` deliberately caps UR payloads at 1,920 B while
/// the lab plaintext is 1,957 B; its style coverage therefore re-encrypts the same real lab
/// transaction without the ignored transfer suffix (1,873 B). Transaction facts, keys and
/// destination are unchanged, and the original fixture remains the source of truth.
pub fn lab_unsigned_for_style() -> zeroize::Zeroizing<Vec<u8>> {
    let view_sk = lab_view_sk();
    let plain = decrypt_unsigned_txset(LAB_UNSIGNED, &view_sk).expect("decrypt the lab fixture");
    if plain.len() <= shlosilo::limits::UR_PAYLOAD_MAX {
        return zeroize::Zeroizing::new(LAB_UNSIGNED.to_vec());
    }

    let parse_len = plain.len().min(shlosilo::limits::UR_PAYLOAD_MAX);
    let mut ws = review_span();
    let workspace = review_facts::carve(&mut ws, LAB_UNSIGNED.len()).expect("carve review pools");
    let unsigned = deserialize_unsigned_tx(&plain[..parse_len], workspace.pools)
        .expect("parse the lab transaction inside the tiny-test plaintext budget");
    let txes_only = serialize_unsigned_tx(&unsigned);
    assert!(
        txes_only.len() <= shlosilo::limits::UR_PAYLOAD_MAX,
        "the txes-only lab container must fit the profile plaintext budget"
    );
    let mut rng = shlosilo::chain::xmr::signing_rng::export_encrypt_rng(&[0x22; 32], &[0x22; 32])
        .expect("derive the test export RNG");
    encrypt_unsigned_txset(txes_only, &view_sk, &mut rng)
        .expect("re-encrypt the txes-only lab container")
}
