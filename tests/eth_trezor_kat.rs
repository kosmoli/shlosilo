//! Host-only Trezor KAT borrowings for Ethereum.
//!
//! Pinned upstream: trezor-firmware@349bcae8571a2a92fd59d90b62ac912eb25049a5.
//! EIP-1559: common/tests/fixtures/ethereum/sign_tx_eip1559.json
//!   ::nodata (verified below).
//! Legacy approve: common/tests/fixtures/ethereum/sign_tx_erc20.json
//!   ::approve_known_token_known_chain (verified below).
//! EIP-712: common/tests/fixtures/ethereum/sign_typed_data.json
//!   ::basic_data, the standard Mail message rather than a domain-only case
//!   (verified below).
//!
//! Provenance: the pinned EIP-712 fixture declares the all-x12 mnemonic in its
//! setup; basic_data uses path m/44'/60'/0'/0/0 and its result address is the
//! all-x12 key's address.

#![cfg(all(feature = "chain-eth", feature = "alloc-fallback"))]

use shlosilo::chain::eth::{eip155, eip1559, eip712, sign as eth_sign};
use shlosilo::curve_primitive::secp256k1::{base_mul, point_to_uncompressed};
use shlosilo::derivation::bip32_secp256k1::derive_from_seed;
use shlosilo::derivation::path::DerivationPath;
use shlosilo::encoding::keccak256;

const MAINNET_CHAIN_ID: u64 = 1;
const ALL_SEED_HEX: &str = "c76c4ac4f4e4a00d6b274d5c39c700bb4a7ddc04fbc6f78e85ca75007b5b495f74a9043eeb77bdd53aa6fc3a0e31462270316fa04b8c19114c8798706cd02ac8";
const ALCOHOL_SEED_HEX: &str = "1ebf38d0b1fc10ac12059141276c1b8b7a410ba43d04bbe9f3a371d884a304400b6a39fda34e5b282a3717663fb337954df3dadf802a4cba3d008d5e2988f70a";
const APPROVE_DATA: &str = "095ea7b3000000000000000000000000574bbb36871ba6b78e27f4b4dcfb76ea0091880b0000000000000000000000000000000000000000000000000000000000000064";
const BASIC_DATA: &str = r#"{"types":{"EIP712Domain":[{"name":"name","type":"string"},{"name":"version","type":"string"},{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],"Person":[{"name":"name","type":"string"},{"name":"wallet","type":"address"}],"Mail":[{"name":"from","type":"Person"},{"name":"to","type":"Person"},{"name":"contents","type":"string"}]},"primaryType":"Mail","domain":{"name":"Ether Mail","version":"1","chainId":1,"verifyingContract":"0x1e0Ae8205e9726E6F296ab8869160A6423E2337E"},"message":{"from":{"name":"Cow","wallet":"0xc0004B62C5A39a728e4Af5bee0c6B4a4E54b15ad"},"to":{"name":"Bob","wallet":"0x54B0Fa66A065748C40dCA2C7Fe125A2028CF9982"},"contents":"Hello, Bob!"}}"#;

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    assert!(s.len().is_multiple_of(2), "odd fixture hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("fixture hex"))
        .collect()
}

fn fixed<const N: usize>(s: &str) -> [u8; N] {
    let bytes = hex_decode(s);
    assert_eq!(bytes.len(), N, "fixed fixture hex length");
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    out
}

fn seed(hex: &str) -> [u8; 64] {
    fixed::<64>(hex)
}

fn device_pubkey(seed: &[u8; 64], path: &str) -> [u8; 64] {
    let path = DerivationPath::parse(path).expect("fixture derivation path");
    let sk = derive_from_seed(seed, &path).expect("derive fixture key");
    let uncompressed = point_to_uncompressed(&base_mul(&sk));
    let mut out = [0u8; 64];
    out.copy_from_slice(&uncompressed[1..]);
    out
}

fn signature(r: &str, s: &str, v: u8) -> [u8; 65] {
    let mut sig = [0u8; 65];
    sig[..32].copy_from_slice(&fixed::<32>(r));
    sig[32..64].copy_from_slice(&fixed::<32>(s));
    sig[64] = v;
    sig
}

fn eip1559_nodata_tx() -> eip1559::Eip1559Transaction<'static> {
    eip1559::Eip1559Transaction {
        chain_id: 1,
        nonce: 0,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 20,
        gas_limit: 20,
        destination: Some(fixed::<20>("0x1d1c328764a41bda0492b66baa30c4a339ff85ef")),
        amount: 10,
        data: Vec::new().into(),
    }
}

fn approve_tx(data: &[u8]) -> eip155::Eip155Transaction<'_> {
    eip155::Eip155Transaction {
        chain_id: MAINNET_CHAIN_ID,
        nonce: 0,
        gas_price: 20,
        gas_limit: 20,
        destination: Some(fixed::<20>("0xdac17f958d2ee523a2206206994597c13d831ec7")),
        amount: 0,
        data: data.into(),
    }
}

#[test]
fn trezor_eip1559_nodata_recovers_to_all_seed_path_100() {
    // verified: sign_tx_eip1559.json::nodata, all x12, m/44'/60'/0'/0/100.
    let tx = eip1559_nodata_tx();
    let digest = eip1559::signing_hash(&tx).expect("EIP-1559 signing hash");
    let sig = signature(
        "2ceeaabc994fbce2fbd66551f9d48fc711c8db2a12e93779eeddede11e41f636",
        "2db4a9ecc73da91206f84397ae9287a399076fdc01ed7f3c6554b1c57c39bf8c",
        27 + 1,
    );
    let recovered = eth_sign::ecdsa_recover(&digest, &sig).expect("recover Trezor signature");
    assert_eq!(
        recovered,
        device_pubkey(&seed(ALL_SEED_HEX), "m/44'/60'/0'/0/100"),
    );
}

#[test]
fn trezor_legacy_approve_recovers_to_alcohol_path_zero() {
    // verified: sign_tx_erc20.json::approve_known_token_known_chain, legacy v=37.
    let data = hex_decode(APPROVE_DATA);
    let tx = approve_tx(&data);
    let digest = eip155::signing_hash(&tx).expect("EIP-155 signing hash");
    let legacy_v = 37u64;
    let parity = legacy_v
        .checked_sub(35 + 2 * MAINNET_CHAIN_ID)
        .expect("legacy v is in the EIP-155 range");
    assert_eq!(parity, 0, "fixture v=37 on chain 1 has yParity 0");
    let sig = signature(
        "3be4aa3820a4afd92664f1d6811610c7205fcb34da3dbacc881f514b04d46276",
        "7367fa66ebf7cb0f8497b035d9de6e035cd9c24f04a19b106c62b1cfb96393ce",
        27 + parity as u8,
    );
    let recovered = eth_sign::ecdsa_recover(&digest, &sig).expect("recover Trezor signature");
    assert_eq!(
        recovered,
        device_pubkey(&seed(ALCOHOL_SEED_HEX), "m/44'/60'/0'/0/0"),
    );
}

#[test]
fn trezor_eip712_basic_mail_digest_and_signature_match_fixture_key() {
    // verified: sign_typed_data.json::basic_data. The fixture setup is all x12,
    // path m/44'/60'/0'/0/0; its result address is 0x73d0385F...2736A8.
    let typed = eip712::parse_typed_data_v4(BASIC_DATA).expect("parse standard Mail");
    assert_eq!(typed.primary_type, "Mail");
    let digest = typed.signing_hash().expect("EIP-712 signing hash");
    assert_eq!(
        digest,
        fixed::<32>("4762063f25f0f9b6edd11959193c99f386f03fcc11b74b941e3e9b0adc48c6cb"),
    );
    let sig = signature(
        "2c2d8c7c1facf5bdcd997b5435bb42f3f4170a111ce079c94b5d1e34414f7656",
        "0c4600d2167568e052ab846555bd590de93bb230987766c636613262eaeb8bdc",
        28,
    );
    let recovered = eth_sign::ecdsa_recover(&digest, &sig).expect("recover Trezor signature");
    assert_eq!(
        recovered,
        device_pubkey(&seed(ALL_SEED_HEX), "m/44'/60'/0'/0/0"),
    );
    let address_hash = keccak256::hash(&recovered).expect("hash recovered pubkey");
    assert_eq!(
        &address_hash[12..],
        &fixed::<20>("0x73d0385F4d8E00C5e6504C6030F47BF6212736A8"),
        "fixture result address must match the recovered all-x12 key",
    );
    assert_ne!(
        recovered,
        device_pubkey(&seed(ALCOHOL_SEED_HEX), "m/44'/60'/0'/0/0"),
        "the alcohol path0 key differs from the all-x12 key committed by this fixture",
    );
}

fn assert_original_approve_signature_rejects_single_field_mutation(offset: usize, field: &str) {
    let original = hex_decode(APPROVE_DATA);
    let mut mutated = original.clone();
    mutated[offset] ^= 0x01;
    assert_eq!(
        original
            .iter()
            .zip(&mutated)
            .filter(|(before, after)| before != after)
            .count(),
        1,
        "only the {field} field may change",
    );
    let original_digest = eip155::signing_hash(&approve_tx(&original)).expect("original digest");
    let mutated_digest = eip155::signing_hash(&approve_tx(&mutated)).expect("mutated digest");
    assert_ne!(
        mutated_digest, original_digest,
        "{field} must enter the digest"
    );
    let legacy_v = 37u64;
    let parity = legacy_v
        .checked_sub(35 + 2 * MAINNET_CHAIN_ID)
        .expect("EIP-155 v");
    let sig = signature(
        "3be4aa3820a4afd92664f1d6811610c7205fcb34da3dbacc881f514b04d46276",
        "7367fa66ebf7cb0f8497b035d9de6e035cd9c24f04a19b106c62b1cfb96393ce",
        27 + parity as u8,
    );
    let recovered =
        eth_sign::ecdsa_recover(&mutated_digest, &sig).expect("recover original signature");
    assert_ne!(
        recovered,
        device_pubkey(&seed(ALCOHOL_SEED_HEX), "m/44'/60'/0'/0/0"),
        "original approve signature must not authorize mutated {field}",
    );
}

#[test]
fn approve_spender_single_field_mutation_invalidates_original_signature() {
    // verified: ERC-20 approve(address,uint256): selector(4) + first word(32),
    // address occupies the low 20 bytes, so byte 16 is inside the spender field.
    assert_original_approve_signature_rejects_single_field_mutation(4 + 12, "spender");
}

#[test]
fn approve_amount_single_field_mutation_invalidates_original_signature() {
    // verified: the amount is the second ABI word; its least-significant byte is
    // at selector(4) + first word(32) + 31 = 67.
    assert_original_approve_signature_rejects_single_field_mutation(4 + 32 + 31, "amount");
}
