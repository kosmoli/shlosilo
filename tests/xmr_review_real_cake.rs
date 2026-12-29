//! Real Cake Wallet regression: an unsigned destination may carry empty
//! `original` text. wallet2 derives the canonical address from the output keys,
//! network and address-family flags; the review face must do the same.
#![cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]

use shlosilo::business::review;
use shlosilo::business::sign::SignWsLayout;
use shlosilo::chain::xmr::unsigned_txset::{
    decrypt_unsigned_txset, deserialize_unsigned_tx, validate_txset_semantics, TxDestinationEntry,
    UnsignedTxPools,
};
use shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes;
use shlosilo::derivation::monero_reduce_scalar::{derive, MoneroPath};
use shlosilo::encoding::keccak256;
use shlosilo::network::Network;
use shlosilo::types::caps;

/// Public test-wallet material: TEST2's BIP-39 seed, derived by the same
/// entropy -> mnemonic -> PBKDF2 chain the device uses.
const TEST2_SEED_HEX: &str = "4f6afb3128e4282d99d60d35009aa6b006d1721fad3dfef08f167673391c19f1d5acb0ff96de7bf32f2976a753ee918aef24ad7e133b6c79b942fd095057fcf8";
const REAL_CAKE_UNSIGNED: &[u8] = include_bytes!("fixtures/xmr_cake_mainnet_empty_original.bin");

fn test2_seed() -> [u8; 64] {
    let mut seed = [0u8; 64];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&TEST2_SEED_HEX[index * 2..index * 2 + 2], 16).expect("hex seed");
    }
    seed
}

fn test2_view_sk() -> [u8; 32] {
    let kp = derive(&test2_seed(), &MoneroPath::mainnet(0)).expect("monero derivation");
    *scalar_to_secret_bytes(kp.view_priv()).expose()
}

fn review_span() -> Vec<u8> {
    vec![0u8; SignWsLayout::compute().total]
}

fn lines(view: &review::ReviewView) -> Vec<String> {
    view.lines()
        .iter()
        .map(|line| line.as_str().to_string())
        .collect()
}

fn wallet2_address(prefix: u8, dest: &TxDestinationEntry) -> String {
    let mut payload = Vec::with_capacity(69);
    payload.push(prefix);
    payload.extend_from_slice(&dest.spend_public_key);
    payload.extend_from_slice(&dest.view_public_key);
    let checksum = keccak256::hash(&payload).expect("keccak");
    payload.extend_from_slice(&checksum[..4]);
    base58_monero::base58::encode(&payload).expect("base58")
}

#[test]
fn real_cake_empty_original_subaddress_reviews_with_wallet2_address() {
    let view_sk = test2_view_sk();
    let plain = decrypt_unsigned_txset(REAL_CAKE_UNSIGNED, &view_sk).expect("decrypt real Cake");
    let mut txes: Vec<_> = (0..caps::SIGN_WS_TXES).map(|_| None).collect();
    let mut sources: Vec<_> = (0..caps::SIGN_WS_SOURCES).map(|_| None).collect();
    let mut splits = vec![TxDestinationEntry::default(); caps::SIGN_WS_SPLITS];
    let mut selected = vec![0usize; caps::SIGN_WS_SEL];
    let mut extra = vec![0u8; caps::SIGN_WS_EXTRA];
    let mut dests = vec![TxDestinationEntry::default(); caps::SIGN_WS_DESTS];
    let mut sub = vec![0u32; caps::SIGN_WS_SUBIDX];
    let txset = deserialize_unsigned_tx(
        &plain,
        UnsignedTxPools {
            txes: &mut txes,
            sources: &mut sources,
            splitted_dsts: &mut splits,
            selected_transfers: &mut selected,
            extra: &mut extra,
            dests: &mut dests,
            subaddr_indices: &mut sub,
        },
    )
    .expect("parse real Cake");

    // The low-level signer and the review face share this semantic gate.
    validate_txset_semantics(&txset).expect("empty original is valid wallet2 input");
    let tx = txset.txes.iter().flatten().next().expect("one transaction");
    let dest = tx
        .splitted_dsts
        .iter()
        .find(|dest| dest.amount != 0)
        .expect("one funded destination");
    assert!(
        dest.original.is_empty(),
        "this fixture pins the real Cake shape"
    );
    assert!(dest.is_subaddress);
    assert!(!dest.is_integrated);
    let expected = wallet2_address(0x2a, dest); // wallet2 mainnet subaddress prefix

    let mut ws = review_span();
    let view = review::build_xmr_request(
        &view_sk,
        REAL_CAKE_UNSIGNED,
        Network::MoneroMainnet,
        &mut ws,
    )
    .expect("real Cake unsigned request reviews");
    let shown = lines(&view);
    assert_eq!(
        &shown[..4],
        [
            "XMR SEND",
            "IN 1 / OUT 1",
            "SEND 0.00141718 XMR",
            "FEE 0.00012248 XMR",
        ],
        "summary must match the real Cake construction: {shown:#?}"
    );
    let to_row = shown
        .iter()
        .find(|line| line.starts_with("TO: "))
        .expect("destination row");
    assert_eq!(to_row, &format!("TO: {expected}"));
    assert_eq!(
        shown.last().map(String::as_str),
        Some("AMOUNT 0.00141718 XMR SUB")
    );
}
