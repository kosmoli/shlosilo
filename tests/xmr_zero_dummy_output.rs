//! wallet2 zero-change privacy dummy regression.
//!
//! Real Cake unsigned contains a zero-amount destination when change is zero.
//! wallet2 signs it as a real RingCT v2 output, classifies it as change for
//! tx-key selection, and shuffles final output order. Review still counts only
//! funded recipient groups. The signed fixture was produced by
//! monero-wallet-cli v0.18.5.1 from the real Cake unsigned.
#![cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]

#[allow(dead_code)]
#[path = "common/capability_sign.rs"]
mod capability_sign;

use rand_core::SeedableRng as _;
use shlosilo::business::sign::{SignInput, WalletKiRecord};
use shlosilo::canonical::TailView;
use shlosilo::chain::xmr::clsag::derive_key_image;
use shlosilo::chain::xmr::signed_txset::{
    decrypt_signed_txset, deserialize_signed_plain, encrypt_unsigned_txset, PendingTx,
    SignedTxSetPools, TxKeyImageEntry,
};
use shlosilo::chain::xmr::subaddress::{
    calc_output_key_offset, derive_input_from_source_owned, derive_input_spend_key,
    derive_subaddress,
};
use shlosilo::chain::xmr::transaction::{Transaction, TransactionPrefix, TxExtra};
use shlosilo::chain::xmr::tx_signer::sign_tx_from_construction_with_rngs;
use shlosilo::chain::xmr::unsigned_txset::{
    decrypt_unsigned_txset, deserialize_unsigned_tx, same_address, serialize_unsigned_tx,
    TxDestinationEntry, UnsignedTxPools,
};
use shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes;
use shlosilo::derivation::monero_reduce_scalar::{derive, MoneroPath};
use shlosilo::network::Network;
use shlosilo::types::caps;
use shlosilo::ur::ur_encode::UrTypeTag;

const TEST2_SEED_HEX: &str = "4f6afb3128e4282d99d60d35009aa6b006d1721fad3dfef08f167673391c19f1d5acb0ff96de7bf32f2976a753ee918aef24ad7e133b6c79b942fd095057fcf8";
const REAL_CAKE_UNSIGNED: &[u8] = include_bytes!("fixtures/xmr_cake_mainnet_empty_original.bin");
const WALLET2_SIGNED: &[u8] =
    include_bytes!("fixtures/xmr_cake_mainnet_zero_dummy_wallet2_signed.bin");
const SAME_KEY_PID: [u8; 8] = [0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0xed, 0x0f];

fn test2_seed() -> [u8; 64] {
    let mut seed = [0u8; 64];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&TEST2_SEED_HEX[index * 2..index * 2 + 2], 16).expect("hex seed");
    }
    seed
}

fn test2_material() -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    let kp = derive(&test2_seed(), &MoneroPath::mainnet(0)).expect("derive TEST2");
    let spend_sec = scalar_to_secret_bytes(kp.spend_priv());
    let view_sec = scalar_to_secret_bytes(kp.view_priv());
    let spend_pub = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(*spend_sec.expose()))
        .compress()
        .to_bytes();
    let view_pub = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(*view_sec.expose()))
        .compress()
        .to_bytes();
    (*spend_sec.expose(), *view_sec.expose(), spend_pub, view_pub)
}

fn real_cake_selected_zero(
    spend_sec: &[u8; 32],
    view_sec: &[u8; 32],
    spend_pub: &[u8; 32],
    view_pub: &[u8; 32],
    owned_dummy: bool,
) -> (zeroize::Zeroizing<Vec<u8>>, Vec<WalletKiRecord>) {
    let plain = decrypt_unsigned_txset(REAL_CAKE_UNSIGNED, view_sec).expect("decrypt real Cake");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splits = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut sub = [0u32; 256];
    let mut unsigned = deserialize_unsigned_tx(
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
    let construction = unsigned.txes.iter_mut().flatten().next().expect("one tx");
    assert_eq!(construction.selected_transfers.len(), 1);
    assert_eq!(construction.selected_transfers[0], 15);
    let source = construction
        .sources
        .iter()
        .flatten()
        .next()
        .expect("one source");
    let (source_ki, _) = derive_input_from_source_owned(
        view_sec,
        spend_sec,
        source,
        construction.subaddr_account,
        &construction.subaddr_indices,
    )
    .expect("derive real Cake input key image");
    let real_index = usize::try_from(source.real_output).expect("real output index");
    let mut fp_material = [0u8; 64];
    fp_material[..32].copy_from_slice(spend_pub);
    fp_material[32..].copy_from_slice(view_pub);
    let fp_hash = shlosilo::encoding::keccak256::hash(&fp_material).expect("wallet fingerprint");
    let wallet_fp = core::array::from_fn(|index| fp_hash[index]);
    let record = WalletKiRecord {
        transfer_idx: 0,
        wallet_fp,
        key_image: source_ki,
        out_pub: source.outputs[real_index].dest,
        subaddress_major: 0,
        subaddress_minor: construction.subaddr_indices[0],
    };
    // The archived real Cake request carries selected transfer 15, but its
    // original 16-slot retention snapshot is not in the case bundle. Normalize
    // only the positional index to zero and supply the source-derived record so
    // the Wallet2Owned branch is exercised with the real source/destination
    // cryptography. Exact real bytes remain covered by the KEYED regression.
    if owned_dummy {
        for dest in construction.splitted_dsts.iter_mut() {
            if dest.amount == 0 && same_address(dest, &construction.change_dts) {
                dest.spend_public_key = *spend_pub;
                dest.view_public_key = *view_pub;
                dest.is_subaddress = false;
            }
        }
        construction.change_dts.spend_public_key = *spend_pub;
        construction.change_dts.view_public_key = *view_pub;
        construction.change_dts.is_subaddress = false;
    }
    construction.selected_transfers.clear();
    construction
        .selected_transfers
        .push(0)
        .expect("selected transfer zero");
    let mutated_plain = serialize_unsigned_tx(&unsigned);
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x44; 32]);
    let mutated = encrypt_unsigned_txset(mutated_plain, view_sec, &mut rng)
        .expect("encrypt selected-zero real Cake");
    (mutated, vec![record])
}

fn real_cake_same_key_dummy(dummy_first: bool) -> (zeroize::Zeroizing<Vec<u8>>, u32, u32) {
    let (spend_sec, view_sec, spend_pub, view_pub) = test2_material();
    let plain = decrypt_unsigned_txset(REAL_CAKE_UNSIGNED, &view_sec).expect("decrypt real Cake");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splits = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut sub = [0u32; 256];
    let mut unsigned = deserialize_unsigned_tx(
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
    let construction = unsigned.txes.iter_mut().flatten().next().expect("one tx");
    assert_eq!(construction.splitted_dsts.len(), 2);
    assert_eq!(construction.splitted_dsts[0].amount, 0);
    assert!(construction.splitted_dsts[1].amount > 0);
    let recipient = &construction.splitted_dsts[1];
    let (major, minor) = recipient_index(&spend_sec, &view_sec, &spend_pub, &view_pub, recipient);
    let recipient_spend = recipient.spend_public_key;
    let recipient_view = recipient.view_public_key;
    let dummy = &mut construction.splitted_dsts[0];
    dummy.spend_public_key = recipient_spend;
    dummy.view_public_key = recipient_view;
    dummy.is_subaddress = false;
    dummy.is_integrated = false;
    construction.change_dts.spend_public_key = recipient_spend;
    construction.change_dts.view_public_key = recipient_view;
    construction.change_dts.is_subaddress = false;
    construction.change_dts.is_integrated = false;
    if !dummy_first {
        construction.splitted_dsts.swap(0, 1);
    }
    let replacement = TxExtra::new()
        .with_encrypted_payment_id(SAME_KEY_PID)
        .serialize();
    construction.extra.clear();
    for byte in replacement {
        construction.extra.push(byte).expect("extra capacity");
    }
    let mutated_plain = serialize_unsigned_tx(&unsigned);
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x55; 32]);
    let mutated = encrypt_unsigned_txset(mutated_plain, &view_sec, &mut rng)
        .expect("encrypt same-key zero dummy");
    (mutated, major, minor)
}

fn recipient_index(
    spend_sec: &[u8; 32],
    view_sec: &[u8; 32],
    spend_pub: &[u8; 32],
    view_pub: &[u8; 32],
    recipient: &TxDestinationEntry,
) -> (u32, u32) {
    for major in 0..2u32 {
        for minor in 0..64u32 {
            let keys = derive_subaddress(spend_sec, view_sec, spend_pub, view_pub, major, minor)
                .expect("derive TEST2 subaddress");
            if keys.spend_pub == recipient.spend_public_key
                && keys.view_pub == recipient.view_public_key
            {
                return (major, minor);
            }
        }
    }
    panic!("real Cake recipient is a TEST2 subaddress");
}

fn recipient_output(
    spend_sec: &[u8; 32],
    view_sec: &[u8; 32],
    tx_pub: &[u8; 32],
    index: u64,
    major: u32,
    minor: u32,
) -> [u8; 32] {
    let offset =
        calc_output_key_offset(view_sec, tx_pub, index, major, minor).expect("receiver offset");
    let input_sk = derive_input_spend_key(spend_sec, &offset).expect("receiver spend secret");
    (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(*input_sk.expose()))
        .compress()
        .to_bytes()
}

fn dummy_output(
    view_sec: &[u8; 32],
    tx_pub: &[u8; 32],
    index: u64,
    spend_pub: &[u8; 32],
) -> [u8; 32] {
    let offset = calc_output_key_offset(view_sec, tx_pub, index, 0, 0).expect("dummy offset");
    let hs = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(offset);
    let spend_point: curve25519_dalek::EdwardsPoint =
        monero_ed25519::CompressedPoint::from(*spend_pub)
            .decompress()
            .expect("dummy spend point")
            .into();
    ((curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &hs) + spend_point)
        .compress()
        .to_bytes()
}

fn parse_signed_prefix_and_map_entries(
    container: &[u8],
    view_sec: &[u8; 32],
) -> (TransactionPrefix, Vec<TxKeyImageEntry>) {
    let plain = decrypt_signed_txset(container, view_sec).expect("decrypt signed container");
    let mut ptx = core::array::from_fn::<Option<PendingTx<'_>>, 2, _>(|_| None);
    let mut sel = [0u8; 256];
    let mut ki_str = [0u8; 4096];
    let mut dests = core::array::from_fn::<_, 16, _>(|_| TxDestinationEntry::default());
    let mut sources = core::array::from_fn::<_, 32, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 64, _>(|_| TxDestinationEntry::default());
    let mut cons_sel = [0usize; 256];
    let mut extra = [0u8; 8192];
    let mut cons_dests = core::array::from_fn::<_, 64, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 256];
    let mut key_images = [[0u8; 32]; 512];
    let mut tx_key_images =
        core::array::from_fn::<TxKeyImageEntry, 320, _>(|_| TxKeyImageEntry::default());
    let signed = deserialize_signed_plain(
        &plain,
        &mut SignedTxSetPools {
            ptx: &mut ptx,
            sel: &mut sel,
            ki_str: &mut ki_str,
            dests: &mut dests,
            sources: &mut sources,
            splitted: &mut splitted,
            cons_sel: &mut cons_sel,
            extra: &mut extra,
            cons_dests: &mut cons_dests,
            subidx: &mut subidx,
            key_images: &mut key_images,
            tx_key_images: &mut tx_key_images,
        },
    )
    .expect("parse signed container");
    let pending = signed.ptx.iter().flatten().next().expect("signed tx");
    let mut position = 0usize;
    let prefix = TransactionPrefix::deserialize(pending.tx_bytes, &mut position)
        .expect("parse signed prefix");
    let map_entries = signed.tx_key_images.iter().copied().collect();
    (prefix, map_entries)
}

#[test]
fn wallet2_zero_dummy_shape_is_an_independent_oracle() {
    let (spend_sec, view_sec, spend_pub, view_pub) = test2_material();
    let unsigned_plain =
        decrypt_unsigned_txset(REAL_CAKE_UNSIGNED, &view_sec).expect("decrypt real Cake");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splits = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut sub = [0u32; 256];
    let unsigned = deserialize_unsigned_tx(
        &unsigned_plain,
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
    let construction = unsigned.txes.iter().flatten().next().expect("one tx");
    assert_eq!(construction.splitted_dsts.len(), 2);
    assert_eq!(construction.splitted_dsts[0].amount, 0);
    assert_eq!(construction.splitted_dsts[1].amount, 1_417_180_000);
    let recipient = &construction.splitted_dsts[1];
    let (major, minor) = recipient_index(&spend_sec, &view_sec, &spend_pub, &view_pub, recipient);

    let (prefix, _) = parse_signed_prefix_and_map_entries(WALLET2_SIGNED, &view_sec);
    assert_eq!(
        prefix.outputs_len, 2,
        "wallet2 signs the zero dummy as a real vout"
    );
    assert!(prefix.extra.additional_pub_keys.is_empty());
    assert!(prefix.extra.encrypted_payment_id.is_some());
    let tx_pub = prefix.extra.tx_pub_key.expect("main tx public key");
    let recipient_matches: Vec<_> = (0..2u64)
        .filter(|index| {
            recipient_output(&spend_sec, &view_sec, &tx_pub, *index, major, minor)
                == prefix.outputs[*index as usize].stealth_address
        })
        .collect();
    let dummy_matches: Vec<_> = (0..2u64)
        .filter(|index| {
            dummy_output(
                &view_sec,
                &tx_pub,
                *index,
                &construction.splitted_dsts[0].spend_public_key,
            ) == prefix.outputs[*index as usize].stealth_address
        })
        .collect();
    assert_eq!(recipient_matches.len(), 1, "wallet2 recipient output");
    assert_eq!(dummy_matches.len(), 1, "wallet2 dummy output");
    assert_ne!(
        recipient_matches[0], dummy_matches[0],
        "two distinct outputs"
    );
}

#[test]
fn signer_keeps_zero_dummy_and_uses_actual_output_indices() {
    let (spend_sec, view_sec, spend_pub, view_pub) = test2_material();
    let plain = decrypt_unsigned_txset(REAL_CAKE_UNSIGNED, &view_sec).expect("decrypt real Cake");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splits = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut sub = [0u32; 256];
    let unsigned = deserialize_unsigned_tx(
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
    let construction = unsigned.txes.iter().flatten().next().expect("one tx");
    let recipient = &construction.splitted_dsts[1];
    let (major, minor) = recipient_index(&spend_sec, &view_sec, &spend_pub, &view_pub, recipient);
    let mut bp_rng = rand_chacha::ChaCha20Rng::from_seed([0x5a; 32]);
    let mut clsag_rng = rand_chacha::ChaCha20Rng::from_seed([0xa5; 32]);
    let signed = sign_tx_from_construction_with_rngs(
        construction,
        &spend_sec,
        &view_sec,
        &zeroize::Zeroizing::new([0x11; 32]),
        &mut bp_rng,
        &mut clsag_rng,
    )
    .expect("sign real Cake");
    assert_eq!(
        Transaction::transaction_output_count(&signed).expect("count signed outputs"),
        2,
        "the zero dummy must remain a real output"
    );
    let mut position = 0usize;
    let prefix =
        TransactionPrefix::deserialize(&signed, &mut position).expect("parse signed prefix");
    assert!(
        prefix.extra.additional_pub_keys.is_empty(),
        "zero change dummy must be excluded from recipient classification"
    );
    assert!(
        prefix.extra.encrypted_payment_id.is_some(),
        "two actual outputs must keep wallet2's no-PID dummy"
    );
    let tx_pub = prefix.extra.tx_pub_key.expect("main tx public key");
    assert_eq!(
        dummy_output(
            &view_sec,
            &tx_pub,
            0,
            &construction.splitted_dsts[0].spend_public_key,
        ),
        prefix.outputs[0].stealth_address,
        "zero dummy must use change ECDH at output index 0"
    );
    assert_eq!(
        recipient_output(&spend_sec, &view_sec, &tx_pub, 1, major, minor),
        prefix.outputs[1].stealth_address,
        "funded recipient must use its actual output index 1"
    );
}

#[test]
fn capability_cold_map_keeps_zero_dummy() {
    let (_, view_sec, _, _) = test2_material();
    let seed = test2_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroMainnet,
        tail: TailView::KEYED,
        ki_records: &[],
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let written = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        REAL_CAKE_UNSIGNED,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect("real Cake must sign through the capability cold-map path");
    let (prefix, map_entries) = parse_signed_prefix_and_map_entries(&output[..written], &view_sec);
    assert_eq!(
        prefix.outputs_len, 2,
        "capability path must keep the zero dummy"
    );
    assert!(prefix.extra.additional_pub_keys.is_empty());
    assert!(prefix.extra.encrypted_payment_id.is_some());
    let expected: Vec<_> = prefix.outputs[..prefix.outputs_len]
        .iter()
        .map(|output| output.stealth_address)
        .collect();
    let map_keys: Vec<_> = map_entries
        .iter()
        .map(|entry| entry.output_pubkey)
        .collect();
    assert_eq!(
        map_keys, expected,
        "cold-map keys must equal signed output pubkeys"
    );
}

#[test]
fn cake_cold_map_retained_miss_excludes_owned_recipient_and_foreign_dummy() {
    let (spend_sec, view_sec, spend_pub, view_pub) = test2_material();
    let seed = test2_seed();
    let (mutated, records) =
        real_cake_selected_zero(&spend_sec, &view_sec, &spend_pub, &view_pub, false);
    assert_eq!(records.len(), 1);
    let options = capability_sign::SignOptions {
        network: Network::MoneroMainnet,
        tail: TailView::CAKE,
        ki_records: &records,
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let written = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        &mutated,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect("real Cake must sign through the Wallet2Owned cold-map path");
    let (prefix, map_entries) = parse_signed_prefix_and_map_entries(&output[..written], &view_sec);
    assert_eq!(prefix.outputs_len, 2);
    assert!(prefix.extra.additional_pub_keys.is_empty());
    assert!(prefix.extra.encrypted_payment_id.is_some());
    // The recipient is a TEST2-owned subaddress, but this normalized retention
    // set intentionally contains only the source record. Wallet2Owned therefore
    // omits the recipient on an exact-index miss; the foreign zero dummy is also
    // absent. This is a retention-miss test, not an external-recipient test.
    assert!(
        map_entries.is_empty(),
        "retained-only miss must omit the owned recipient; the foreign zero dummy must also be absent"
    );
}

#[test]
fn cake_cold_map_keeps_wallet_owned_zero_dummy() {
    let (spend_sec, view_sec, spend_pub, view_pub) = test2_material();
    let seed = test2_seed();
    let (mutated, records) =
        real_cake_selected_zero(&spend_sec, &view_sec, &spend_pub, &view_pub, true);
    assert_eq!(records.len(), 1);
    let options = capability_sign::SignOptions {
        network: Network::MoneroMainnet,
        tail: TailView::CAKE,
        ki_records: &records,
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let written = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        &mutated,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect("wallet-owned zero dummy must sign through the Wallet2Owned cold-map path");
    let (prefix, map_entries) = parse_signed_prefix_and_map_entries(&output[..written], &view_sec);
    assert_eq!(prefix.outputs_len, 2);
    assert!(prefix.extra.additional_pub_keys.is_empty());
    assert!(prefix.extra.encrypted_payment_id.is_some());
    // The recipient is a TEST2-owned subaddress, but this normalized retention
    // set intentionally contains only the source record. Wallet2Owned therefore
    // omits the recipient on an exact-index miss; the wallet-owned zero dummy
    // remains in the map.
    assert_eq!(
        map_entries.len(),
        1,
        "Wallet2Owned must keep the wallet-owned zero dummy and omit the owned recipient on a retained-index miss"
    );
    assert_eq!(
        map_entries[0].output_pubkey,
        prefix.outputs[0].stealth_address
    );
    assert_ne!(
        map_entries[0].output_pubkey,
        prefix.outputs[1].stealth_address
    );

    let tx_pub = prefix.extra.tx_pub_key.expect("main tx public key");
    let offset = calc_output_key_offset(&view_sec, &tx_pub, 0, 0, 0).expect("dummy offset");
    let input_sk = derive_input_spend_key(&spend_sec, &offset).expect("dummy input secret");
    let expected_pub = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &curve25519_dalek::scalar::Scalar::from_bytes_mod_order(*input_sk.expose()))
        .compress()
        .to_bytes();
    assert_eq!(expected_pub, prefix.outputs[0].stealth_address);
    assert_eq!(
        map_entries[0].key_image,
        derive_key_image(input_sk.expose()).expect("dummy receiver key image"),
        "Wallet2Owned must emit the dummy's true receiver key image"
    );
}

fn assert_same_key_zero_dummy_pid(dummy_first: bool, recipient_output_index: u64) {
    let (spend_sec, view_sec, _, _) = test2_material();
    let seed = test2_seed();
    let (mutated, major, minor) = real_cake_same_key_dummy(dummy_first);
    let options = capability_sign::SignOptions {
        network: Network::MoneroMainnet,
        tail: TailView::KEYED,
        ki_records: &[],
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let written = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        &mutated,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect("same-key zero dummy must sign");
    let (prefix, _) = parse_signed_prefix_and_map_entries(&output[..written], &view_sec);
    assert_eq!(prefix.outputs_len, 2);
    assert!(prefix.extra.additional_pub_keys.is_empty());
    let tx_pub = prefix.extra.tx_pub_key.expect("main tx public key");
    assert_eq!(
        recipient_output(
            &spend_sec,
            &view_sec,
            &tx_pub,
            recipient_output_index,
            major,
            minor,
        ),
        prefix.outputs[recipient_output_index as usize].stealth_address,
        "same-key zero dummy must not suppress the funded subaddress recipient"
    );
    assert_eq!(
        decrypt_single_subaddress_pid(&prefix, &view_sec),
        SAME_KEY_PID,
        "receiver must decrypt the real PID from the single-subaddress TxPub shape"
    );
}

#[test]
fn same_key_zero_dummy_first_pid_is_receiver_decryptable() {
    assert_same_key_zero_dummy_pid(true, 1);
}

#[test]
fn same_key_zero_dummy_last_pid_is_receiver_decryptable() {
    assert_same_key_zero_dummy_pid(false, 0);
}

fn decrypt_single_subaddress_pid(prefix: &TransactionPrefix, view_sec: &[u8; 32]) -> [u8; 8] {
    let tx_pub = prefix.extra.tx_pub_key.expect("main tx public key");
    let tx_point: curve25519_dalek::EdwardsPoint = monero_ed25519::CompressedPoint::from(tx_pub)
        .decompress()
        .expect("tx public point")
        .into();
    let view_scalar = curve25519_dalek::scalar::Scalar::from_bytes_mod_order(*view_sec);
    let eight_ra = (tx_point * view_scalar)
        .mul_by_cofactor()
        .compress()
        .to_bytes();
    let mut preimage = [0u8; 33];
    preimage[..32].copy_from_slice(&eight_ra);
    preimage[32] = 0x8d;
    let xor = shlosilo::encoding::keccak256::hash(&preimage).expect("payment-id xor hash");
    let encrypted = prefix.extra.encrypted_payment_id.expect("encrypted PID");
    core::array::from_fn(|index| encrypted[index] ^ xor[index])
}

#[test]
fn real_cake_zero_dummy_with_real_pid_is_receiver_decryptable() {
    let (_, view_sec, _, _) = test2_material();
    let requested_pid = [0x21, 0x43, 0x65, 0x87, 0xa9, 0xcb, 0xed, 0x0f];
    let plain = decrypt_unsigned_txset(REAL_CAKE_UNSIGNED, &view_sec).expect("decrypt real Cake");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splits = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut sub = [0u32; 256];
    let mut unsigned = deserialize_unsigned_tx(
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
    let construction = unsigned.txes.iter_mut().flatten().next().expect("one tx");
    let replacement = TxExtra::new()
        .with_encrypted_payment_id(requested_pid)
        .serialize();
    construction.extra.clear();
    for byte in replacement {
        construction.extra.push(byte).expect("extra capacity");
    }
    let mutated_plain = serialize_unsigned_tx(&unsigned);
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x33; 32]);
    let mutated = encrypt_unsigned_txset(mutated_plain, &view_sec, &mut rng)
        .expect("encrypt mutated real Cake");

    let seed = test2_seed();
    let options = capability_sign::SignOptions {
        network: Network::MoneroMainnet,
        tail: TailView::KEYED,
        ki_records: &[],
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0xa5; caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let written = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        &mutated,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect("real PID plus zero change dummy must sign");
    let (prefix, _) = parse_signed_prefix_and_map_entries(&output[..written], &view_sec);
    assert_eq!(prefix.outputs_len, 2);
    assert!(prefix.extra.additional_pub_keys.is_empty());
    assert_eq!(
        decrypt_single_subaddress_pid(&prefix, &view_sec),
        requested_pid,
        "receiver must decrypt the real PID from main TxPub and its main view secret"
    );
}
