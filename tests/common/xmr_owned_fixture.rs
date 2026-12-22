// Shared real-fixture patcher for XMR ownership/cache tests.

use alloc::vec::Vec;
use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use rand_chacha::rand_core::SeedableRng as _;
use shlosilo::business::sign::wallet_fingerprint_from_seed;
use shlosilo::chain::xmr::signed_txset::{
    deserialize_signed_plain, encrypt_unsigned_txset, PendingTx, SignedTxSetPools, TxKeyImageEntry,
};
use shlosilo::chain::xmr::subaddress::derive_subaddress;
use shlosilo::chain::xmr::unsigned_txset::{
    decrypt_unsigned_txset, deserialize_unsigned_tx, same_address, serialize_unsigned_tx,
    TxDestinationEntry, UnsignedTxPools,
};
use shlosilo::types::key_session::KeySession;

pub fn lab() -> (KeySession, [u8; 32], [u8; 32], [u8; 8]) {
    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab session");
    let spend = *session.monero().spend_sk.expose();
    let view = *session.monero().view_sk.expose();
    let fingerprint = wallet_fingerprint_from_seed(session.seed().expose());
    (session, spend, view, fingerprint)
}

fn external(spend_byte: u8, view_byte: u8) -> TxDestinationEntry {
    let spend = Scalar::from_bytes_mod_order([spend_byte; 32]);
    let view = Scalar::from_bytes_mod_order([view_byte; 32]);
    let spend_point = ED25519_BASEPOINT_TABLE * &spend;
    TxDestinationEntry {
        original: heapless::Vec::new(),
        amount: 0,
        spend_public_key: spend_point.compress().to_bytes(),
        view_public_key: (view * spend_point).compress().to_bytes(),
        is_subaddress: true,
        is_integrated: false,
    }
}

pub fn signed_tx_key_images(plain: &[u8]) -> Vec<TxKeyImageEntry> {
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
    let mut key_images = [[0u8; 32]; 128];
    let mut tx_key_images =
        core::array::from_fn::<TxKeyImageEntry, 320, _>(|_| TxKeyImageEntry::default());
    let signed = deserialize_signed_plain(
        plain,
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
    .expect("parse signed fixture");
    signed.tx_key_images.iter().copied().collect()
}

#[allow(dead_code)]
pub struct DestinationSecrets {
    pub spend_sk: shlosilo::types::SecretBytes<32>,
    pub view_sk: shlosilo::types::SecretBytes<32>,
}

pub fn patched_fixture_with_secrets(
    view_sk: &[u8; 32],
    fixture: &[u8],
    additional: bool,
    own_sub_change: bool,
    bad_change_view: bool,
    own_standard_self_pay: bool,
    collect_secrets: bool,
) -> (zeroize::Zeroizing<Vec<u8>>, Vec<DestinationSecrets>) {
    let plain = decrypt_unsigned_txset(fixture, view_sk).expect("decrypt fixture");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 8];
    let mut unsigned = deserialize_unsigned_tx(
        &plain,
        UnsignedTxPools {
            txes: &mut txes,
            sources: &mut sources,
            splitted_dsts: &mut splitted,
            selected_transfers: &mut selected,
            extra: &mut extra,
            dests: &mut dests,
            subaddr_indices: &mut subidx,
        },
    )
    .expect("parse fixture");
    let mut tx = unsigned.txes[0].take().expect("fixture tx");
    let mut extended = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut outputs = shlosilo::types::SliceVec::new(&mut extended[..]);
    for output in tx.splitted_dsts.iter() {
        outputs.push(output.clone()).expect("output capacity");
    }
    tx.splitted_dsts = outputs;

    let old_change = tx.change_dts.clone();
    let (_, spend, view, _) = lab();
    let spend_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(spend))
        .compress()
        .to_bytes();
    let view_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(view))
        .compress()
        .to_bytes();
    let change_keys = own_sub_change.then(|| {
        let keys = derive_subaddress(&spend, &view, &spend_pub, &view_pub, 1, 0)
            .expect("owned subaddress change");
        (*keys.spend_sec.expose(), keys.spend_pub, keys.view_pub)
    });
    let bad_view = bad_change_view.then(|| {
        (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order([0x99u8; 32]))
            .compress()
            .to_bytes()
    });
    for output in tx.splitted_dsts.iter_mut() {
        if same_address(output, &old_change) {
            if let Some((_, spend_pub, view_pub)) = change_keys {
                output.spend_public_key = spend_pub;
                output.view_public_key = view_pub;
                output.is_subaddress = true;
            }
            if let Some(bad_view) = bad_view {
                output.view_public_key = bad_view;
                output.original.clear();
            }
        }
    }
    if let Some((_, spend_pub, view_pub)) = change_keys {
        tx.change_dts.spend_public_key = spend_pub;
        tx.change_dts.view_public_key = view_pub;
        tx.change_dts.is_subaddress = true;
    }
    if let Some(bad_view) = bad_view {
        tx.change_dts.view_public_key = bad_view;
    }

    let mut first = external(0x77, 0x78);
    first.amount = tx.splitted_dsts[0].amount;
    tx.splitted_dsts[0] = first;
    if additional {
        let mut second = external(0x79, 0x7a);
        second.amount = 0;
        tx.splitted_dsts
            .push(second)
            .expect("second external output");
    }
    if own_standard_self_pay {
        tx.splitted_dsts
            .push(TxDestinationEntry {
                original: heapless::Vec::new(),
                amount: 0,
                spend_public_key: spend_pub,
                view_public_key: view_pub,
                is_subaddress: false,
                is_integrated: false,
            })
            .expect("own standard self-pay output");
    }
    let mut destination_secrets = Vec::new();
    if collect_secrets {
        for (index, output) in tx.splitted_dsts.iter_mut().enumerate() {
            if same_address(output, &tx.change_dts) {
                continue;
            }
            let spend_byte = 0x77u8.wrapping_add((index as u8).wrapping_mul(2));
            let view_byte = spend_byte.wrapping_add(1);
            let mut replacement = external(spend_byte, view_byte);
            replacement.amount = output.amount;
            *output = replacement;
        }
        for (index, output) in tx.splitted_dsts.iter().enumerate() {
            let (spend_sk, view_sk) = if same_address(output, &tx.change_dts) {
                if let Some((spend_sk, _, view_sk)) = change_keys {
                    (spend_sk, view_sk)
                } else {
                    (spend, view)
                }
            } else {
                let spend_byte = 0x77u8.wrapping_add((index as u8).wrapping_mul(2));
                let view_byte = spend_byte.wrapping_add(1);
                (
                    Scalar::from_bytes_mod_order([spend_byte; 32]).to_bytes(),
                    Scalar::from_bytes_mod_order([view_byte; 32]).to_bytes(),
                )
            };
            destination_secrets.push(DestinationSecrets {
                spend_sk: shlosilo::types::SecretBytes::new(spend_sk),
                view_sk: shlosilo::types::SecretBytes::new(view_sk),
            });
        }
    }
    tx.change_dts.original.clear();
    // These fixtures exercise output ownership/ECDH, not payment IDs. The
    // source fixture's encrypted PID targets a subaddress and is now correctly
    // refused; drop that unrelated field so the ownership assertions reach
    // their intended production path.
    tx.extra.clear();
    unsigned.txes[0] = Some(tx);

    let patched = serialize_unsigned_tx(&unsigned);
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x23);
    let encrypted =
        encrypt_unsigned_txset(patched, view_sk, &mut rng).expect("encrypt patched fixture");
    (encrypted, destination_secrets)
}

pub fn patched_fixture(
    view_sk: &[u8; 32],
    fixture: &[u8],
    additional: bool,
    own_sub_change: bool,
    bad_change_view: bool,
    own_standard_self_pay: bool,
) -> zeroize::Zeroizing<Vec<u8>> {
    patched_fixture_with_secrets(
        view_sk,
        fixture,
        additional,
        own_sub_change,
        bad_change_view,
        own_standard_self_pay,
        false,
    )
    .0
}

/// Foreign change spend key with a view key that is internally consistent with
/// the active wallet view secret. View-only validation must not accept it.
#[allow(dead_code)]
pub fn foreign_spend_matching_view_change(
    view_sk: &[u8; 32],
    fixture: &[u8],
) -> zeroize::Zeroizing<Vec<u8>> {
    let plain = decrypt_unsigned_txset(fixture, view_sk).expect("decrypt fixture");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 8];
    let mut unsigned = deserialize_unsigned_tx(
        &plain,
        UnsignedTxPools {
            txes: &mut txes,
            sources: &mut sources,
            splitted_dsts: &mut splitted,
            selected_transfers: &mut selected,
            extra: &mut extra,
            dests: &mut dests,
            subaddr_indices: &mut subidx,
        },
    )
    .expect("parse fixture");
    let tx = unsigned.txes[0].as_mut().expect("fixture tx");
    let old_change = tx.change_dts.clone();
    let (_, _, view, _) = lab();
    let foreign_spend = Scalar::from_bytes_mod_order([0x55; 32]);
    let foreign_point = ED25519_BASEPOINT_TABLE * &foreign_spend;
    let foreign_pub = foreign_point.compress().to_bytes();
    let foreign_view = (Scalar::from_bytes_mod_order(view) * foreign_point)
        .compress()
        .to_bytes();
    for output in tx.splitted_dsts.iter_mut() {
        if same_address(output, &old_change) {
            output.spend_public_key = foreign_pub;
            output.view_public_key = foreign_view;
            output.is_subaddress = true;
        }
    }
    tx.change_dts.spend_public_key = foreign_pub;
    tx.change_dts.view_public_key = foreign_view;
    tx.change_dts.is_subaddress = true;
    tx.change_dts.original.clear();
    let patched = serialize_unsigned_tx(&unsigned);
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x24);
    encrypt_unsigned_txset(patched, view_sk, &mut rng).expect("encrypt foreign-change fixture")
}

/// Stock wallet2 no-change/sweep shape: `change_dts` keeps its zero default and
/// the former change value is folded into a recipient output.
#[allow(dead_code)]
pub fn no_change_fixture(view_sk: &[u8; 32], fixture: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    let plain = decrypt_unsigned_txset(fixture, view_sk).expect("decrypt fixture");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 8];
    let mut unsigned = deserialize_unsigned_tx(
        &plain,
        UnsignedTxPools {
            txes: &mut txes,
            sources: &mut sources,
            splitted_dsts: &mut splitted,
            selected_transfers: &mut selected,
            extra: &mut extra,
            dests: &mut dests,
            subaddr_indices: &mut subidx,
        },
    )
    .expect("parse fixture");
    for tx in unsigned.txes.iter_mut().flatten() {
        let old_change = tx.change_dts.clone();
        if old_change.amount == 0 {
            continue;
        }
        if tx
            .splitted_dsts
            .iter()
            .any(|output| !same_address(output, &old_change))
        {
            let recipient = tx
                .splitted_dsts
                .iter_mut()
                .find(|output| !same_address(output, &old_change))
                .expect("recipient output");
            recipient.amount += old_change.amount;
        } else {
            let external = external(0x31, 0x32);
            let recipient = tx
                .splitted_dsts
                .iter_mut()
                .find(|output| same_address(output, &old_change))
                .expect("change output");
            recipient.spend_public_key = external.spend_public_key;
            recipient.view_public_key = external.view_public_key;
            recipient.is_subaddress = external.is_subaddress;
            recipient.original.clear();
        }
        let mut kept = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
        let mut kept_len = 0usize;
        for output in tx.splitted_dsts.iter() {
            if !same_address(output, &old_change) {
                kept[kept_len] = output.clone();
                kept_len += 1;
            }
        }
        tx.splitted_dsts.clear();
        for output in kept.into_iter().take(kept_len) {
            tx.splitted_dsts
                .push(output)
                .expect("rebuild no-change outputs");
        }
        if let Some(recipient) = tx
            .dests
            .iter_mut()
            .find(|output| !same_address(output, &old_change))
        {
            recipient.amount += old_change.amount;
        }
        tx.change_dts = TxDestinationEntry::default();
    }
    shlosilo::chain::xmr::unsigned_txset::validate_unsigned_txset(
        &unsigned,
        shlosilo::network::Network::MoneroStagenet,
    )
    .expect("validate no-change fixture");
    let patched = serialize_unsigned_tx(&unsigned);
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x25);
    encrypt_unsigned_txset(patched, view_sk, &mut rng).expect("encrypt no-change fixture")
}

/// Zero-amount change whose address aliases the sole recipient. Review must
/// treat the output as a recipient; the signer must not take the change ECDH
/// branch merely because the address matches.
#[allow(dead_code)]
pub fn zero_change_alias_fixture(
    view_sk: &[u8; 32],
    fixture: &[u8],
    owned: bool,
) -> zeroize::Zeroizing<Vec<u8>> {
    let no_change = no_change_fixture(view_sk, fixture);
    let plain = decrypt_unsigned_txset(&no_change, view_sk).expect("decrypt no-change fixture");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 8];
    let mut unsigned = deserialize_unsigned_tx(
        &plain,
        UnsignedTxPools {
            txes: &mut txes,
            sources: &mut sources,
            splitted_dsts: &mut splitted,
            selected_transfers: &mut selected,
            extra: &mut extra,
            dests: &mut dests,
            subaddr_indices: &mut subidx,
        },
    )
    .expect("parse no-change fixture");
    for tx in unsigned.txes.iter_mut().flatten() {
        let mut recipient = tx
            .splitted_dsts
            .iter()
            .next()
            .expect("recipient output")
            .clone();
        if owned {
            let (_, spend, view, _) = lab();
            let spend_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(spend))
                .compress()
                .to_bytes();
            let view_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(view))
                .compress()
                .to_bytes();
            let sub = derive_subaddress(&spend, &view, &spend_pub, &view_pub, 1, 0)
                .expect("owned subaddress recipient");
            recipient.spend_public_key = sub.spend_pub;
            recipient.view_public_key = sub.view_pub;
            recipient.is_subaddress = true;
            recipient.original.clear();
        }
        tx.splitted_dsts[0] = recipient.clone();
        tx.change_dts = recipient;
        tx.change_dts.amount = 0;
        tx.change_dts.original.clear();
    }
    shlosilo::chain::xmr::unsigned_txset::validate_unsigned_txset(
        &unsigned,
        shlosilo::network::Network::MoneroStagenet,
    )
    .expect("validate zero-change alias fixture");
    let patched = serialize_unsigned_tx(&unsigned);
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x26);
    encrypt_unsigned_txset(patched, view_sk, &mut rng).expect("encrypt zero-change alias fixture")
}

/// Mixed standard + owned-subaddress recipients with a zero-amount change
/// aliasing the subaddress. Additional keys are active, so recipient and change
/// ECDH are observably different.
#[allow(dead_code)]
pub fn zero_change_mixed_alias_fixture(
    view_sk: &[u8; 32],
    fixture: &[u8],
) -> zeroize::Zeroizing<Vec<u8>> {
    let plain = decrypt_unsigned_txset(fixture, view_sk).expect("decrypt fixture");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 8];
    let mut unsigned = deserialize_unsigned_tx(
        &plain,
        UnsignedTxPools {
            txes: &mut txes,
            sources: &mut sources,
            splitted_dsts: &mut splitted,
            selected_transfers: &mut selected,
            extra: &mut extra,
            dests: &mut dests,
            subaddr_indices: &mut subidx,
        },
    )
    .expect("parse no-change fixture");
    for tx in unsigned.txes.iter_mut().flatten() {
        let standard_amount = tx.splitted_dsts[0].amount;
        let owned_amount = tx.splitted_dsts[1].amount;
        let standard_spend = Scalar::from_bytes_mod_order([0x41; 32]);
        let standard_view = Scalar::from_bytes_mod_order([0x42; 32]);
        let standard = TxDestinationEntry {
            amount: standard_amount,
            spend_public_key: (ED25519_BASEPOINT_TABLE * &standard_spend)
                .compress()
                .to_bytes(),
            view_public_key: (ED25519_BASEPOINT_TABLE * &standard_view)
                .compress()
                .to_bytes(),
            is_subaddress: false,
            is_integrated: false,
            original: heapless::Vec::new(),
        };
        let (_, spend, view, _) = lab();
        let spend_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(spend))
            .compress()
            .to_bytes();
        let view_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(view))
            .compress()
            .to_bytes();
        let sub = derive_subaddress(&spend, &view, &spend_pub, &view_pub, 1, 0)
            .expect("owned subaddress recipient");
        let mut owned = TxDestinationEntry {
            amount: owned_amount,
            spend_public_key: sub.spend_pub,
            view_public_key: sub.view_pub,
            is_subaddress: true,
            is_integrated: false,
            original: heapless::Vec::new(),
        };
        tx.splitted_dsts[0] = standard;
        tx.splitted_dsts[1] = owned.clone();
        owned.amount = 0;
        owned.original.clear();
        tx.change_dts = owned;
        tx.extra.clear();
    }
    shlosilo::chain::xmr::unsigned_txset::validate_unsigned_txset(
        &unsigned,
        shlosilo::network::Network::MoneroStagenet,
    )
    .expect("validate mixed alias fixture");
    let patched = serialize_unsigned_tx(&unsigned);
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x27);
    encrypt_unsigned_txset(patched, view_sk, &mut rng).expect("encrypt mixed alias fixture")
}
