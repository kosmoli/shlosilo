//! Task 3: keyed XMR signing consumes wallet2's leg-3 transfer suffix.
//!
//! Real encrypted fixtures + public lab entropy `0x22 × 32`; every assertion
//! goes through the production sign, decrypt and parse entries.
#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

use shlosilo::business::review;
use shlosilo::business::sign::{
    carve_sign_ws, wallet_fingerprint, SignInput, SignWsLayout, WalletKiRecord,
};
use shlosilo::canonical::{KeyImagesPositionalView, TailView, TxKeyImagesView};
use shlosilo::chain::xmr::output_export::ExportedTransferDetail;
use shlosilo::chain::xmr::signed_txset::{
    decrypt_signed_txset, deserialize_signed_plain, PendingTx, SignedTxSetPools, TxKeyImageEntry,
};
use shlosilo::chain::xmr::transaction::TransactionPrefix;
use shlosilo::chain::xmr::unsigned_txset::{
    decrypt_unsigned_txset, deserialize_unsigned_tx_with_transfers, TxDestinationEntry,
    UnsignedTxPools,
};
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::network::Network;
use shlosilo::rng::identity::ReviewDigest;
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_encode::UrTypeTag;

#[allow(dead_code)]
#[path = "common/capability_sign.rs"]
mod capability_sign;

const NEVER_PAIRED: &[u8] = include_bytes!("fixtures/xmr_leg3_never_paired.bin");
const AFTER_PAIRING: &[u8] = include_bytes!("fixtures/xmr_leg3_after_pairing.bin");

struct Lab {
    session: KeySession,
    fingerprint: [u8; 8],
}

impl Lab {
    fn new() -> Self {
        let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab KeySession");
        let point = |sk: &[u8; 32]| {
            (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
                * &curve25519_dalek::Scalar::from_bytes_mod_order(*sk))
                .compress()
                .to_bytes()
        };
        let spend_pub = point(session.monero().spend_sk.expose());
        let view_pub = point(session.monero().view_sk.expose());
        let fingerprint = wallet_fingerprint(&spend_pub, &view_pub);
        Self {
            session,
            fingerprint,
        }
    }

    fn view_sk(&self) -> &[u8; 32] {
        self.session.monero().view_sk.expose()
    }
}

fn unsigned_fixture(encrypted: &[u8], view_sk: &[u8; 32]) -> (Vec<ExportedTransferDetail>, usize) {
    let plain = decrypt_unsigned_txset(encrypted, view_sk).expect("decrypt unsigned fixture");
    let mut txes = core::array::from_fn::<_, 2, _>(|_| None);
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 8];
    let mut extra = [0u8; 1024];
    let mut dests = core::array::from_fn::<_, 8, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 8];
    let mut details = core::array::from_fn::<_, 16, _>(|_| ExportedTransferDetail::default());
    let unsigned = deserialize_unsigned_tx_with_transfers(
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
        &mut details,
    )
    .expect("strict parse unsigned fixture");
    let new_outputs = unsigned
        .txes
        .iter()
        .flatten()
        .map(|tx| tx.splitted_dsts.len())
        .sum();
    let transfers = unsigned
        .transfers
        .expect("strict parser returns a transfers segment")
        .details
        .iter()
        .cloned()
        .collect();
    (transfers, new_outputs)
}

fn sign_options<'a>(
    tail: TailView,
    ki_records: &'a [WalletKiRecord],
) -> capability_sign::SignOptions<'a> {
    capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        tail,
        ki_records,
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    }
}

fn sign_fixture(
    encrypted: &[u8],
    tail: TailView,
    records: &[WalletKiRecord],
    empty_tki: bool,
) -> Result<Vec<u8>, shlosilo::error::ShlosiloError> {
    let lab = Lab::new();
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("carve sign workspace");
    if empty_tki {
        ws.tki = &mut [];
    }
    let mut output = vec![0u8; 65536];
    let n = capability_sign::sign_with_workspace(
        SignInput::Seed {
            seed: lab.session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        encrypted,
        &[0x22; 32],
        sign_options(tail, records),
        &mut ws,
        None,
        &mut output,
    )?;
    let plain = decrypt_signed_txset(&output[..n], lab.view_sk())?;
    Ok(plain.to_vec())
}

fn assert_mixed_tail_refused(tail: TailView) {
    let lab = Lab::new();
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("carve sign workspace");
    let mut output = vec![0xA5u8; 65536];
    let result = capability_sign::sign_with_workspace(
        SignInput::Seed {
            seed: lab.session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        NEVER_PAIRED,
        &[0x22; 32],
        sign_options(tail, &[]),
        &mut ws,
        None,
        &mut output,
    );
    let err = result.expect_err("mixed TailView must be rejected before signing");
    assert_eq!(err.kind, ShlosiloErrorKind::BufferKindMismatch);
    assert!(
        output.iter().all(|&byte| byte == 0xA5),
        "a refused mixed TailView must not write signed output"
    );
}

fn signed_tail(plain: &[u8]) -> (Vec<TxKeyImageEntry>, Vec<[u8; 32]>, Vec<[u8; 32]>) {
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
    let set = deserialize_signed_plain(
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
    .expect("parse signed plaintext");
    let mut new_outputs = Vec::new();
    for ptx in set.ptx.iter().flatten() {
        let mut offset = 0usize;
        let prefix =
            TransactionPrefix::deserialize(ptx.tx_bytes, &mut offset).expect("parse tx prefix");
        new_outputs.extend(
            prefix.outputs[..prefix.outputs_len]
                .iter()
                .map(|output| output.stealth_address),
        );
    }
    (
        set.tx_key_images.iter().copied().collect(),
        set.key_images.iter().copied().collect(),
        new_outputs,
    )
}

fn valid_point(scalar: u64) -> [u8; 32] {
    (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &curve25519_dalek::Scalar::from(scalar))
        .compress()
        .to_bytes()
}

fn retained_copy(lab: &Lab, entry: TxKeyImageEntry) -> WalletKiRecord {
    WalletKiRecord {
        // Outside every fixture's selected-transfer span: this record can only
        // participate in the keyed-map union, not positional gap coverage.
        transfer_idx: u32::MAX,
        wallet_fp: lab.fingerprint,
        key_image: entry.key_image,
        out_pub: entry.output_pubkey,
        subaddress_major: 0,
        subaddress_minor: 0,
    }
}

#[test]
fn keyed_never_paired_emits_every_transfer_pubkey_without_retention() {
    let lab = Lab::new();
    let (transfers, new_outputs) = unsigned_fixture(NEVER_PAIRED, lab.view_sk());
    assert_eq!(transfers.len(), 14, "real never-paired suffix");

    let plain = sign_fixture(NEVER_PAIRED, TailView::KEYED, &[], false)
        .expect("keyed sign must not require positional retention");
    let (map, positional, signed_new_outputs) = signed_tail(&plain);
    assert!(
        positional.is_empty(),
        "keyed view keeps the positional array empty"
    );
    assert_eq!(
        signed_new_outputs.len(),
        new_outputs,
        "signed tx output count"
    );
    assert_eq!(
        map.len(),
        new_outputs + transfers.len(),
        "keyed map is the disjoint new-output + leg-3 union"
    );

    let map_outputs: Vec<[u8; 32]> = map[..new_outputs]
        .iter()
        .map(|entry| entry.output_pubkey)
        .collect();
    assert_eq!(
        map_outputs, signed_new_outputs,
        "the first entries are the new outputs in signed-tx order"
    );
    let map_transfers: Vec<[u8; 32]> = map[new_outputs..]
        .iter()
        .map(|entry| entry.output_pubkey)
        .collect();
    let expected_transfers: Vec<[u8; 32]> = transfers.iter().map(|detail| detail.pubkey).collect();
    assert_eq!(
        map_transfers, expected_transfers,
        "leg-3 entries follow the new outputs in fixture order"
    );

    for transfer in &transfers {
        assert_eq!(
            map.iter()
                .filter(|entry| entry.output_pubkey == transfer.pubkey)
                .count(),
            1,
            "transfer pubkey must appear exactly once"
        );
    }
}

#[test]
fn keyed_reviewed_never_paired_emits_sixteen_entries_without_retention() {
    let lab = Lab::new();
    let mut review_backing = vec![0u8; SignWsLayout::compute().total];
    let view = review::build_xmr_request(
        lab.view_sk(),
        NEVER_PAIRED,
        Network::MoneroStagenet,
        &mut review_backing,
    )
    .expect("build the canonical stagenet review");
    let review_digest = ReviewDigest::from_canonical_segments(
        view.lines().iter().map(|line| line.as_str().as_bytes()),
    );
    let mut backing = vec![0u8; SignWsLayout::compute().total];
    let mut ws = carve_sign_ws(&mut backing).expect("carve sign workspace");
    let mut output = vec![0u8; 65536];
    let mut options = sign_options(TailView::KEYED, &[]);
    options.review_digest = review_digest;
    let n = capability_sign::sign_with_workspace(
        SignInput::Seed {
            seed: lab.session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        NEVER_PAIRED,
        &[0x22; 32],
        options,
        &mut ws,
        None,
        &mut output,
    )
    .expect("reviewed keyed sign must not require positional retention");
    let plain = decrypt_signed_txset(&output[..n], lab.view_sk()).expect("decrypt signed fixture");
    let (map, positional, _) = signed_tail(&plain);
    assert!(
        positional.is_empty(),
        "reviewed keyed view keeps the positional array empty"
    );
    assert_eq!(map.len(), 16, "reviewed keyed map has all sixteen entries");
}

#[test]
fn stagenet_network_selection_reaches_review_and_capability_identity() {
    let lab = Lab::new();
    let network = Network::MoneroStagenet;
    let mut review_backing = vec![0u8; SignWsLayout::compute().total];
    let review_result =
        review::build_xmr_request(lab.view_sk(), NEVER_PAIRED, network, &mut review_backing);
    assert!(
        review_result.is_ok(),
        "the explicitly selected stagenet network must accept the stagenet fixture"
    );

    let options = capability_sign::SignOptions {
        network,
        tail: TailView::KEYED,
        ki_records: &[],
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let attempt = capability_sign::review_and_prepare(
        SignInput::Seed {
            seed: lab.session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        NEVER_PAIRED,
        &[0x22; 32],
        options,
    )
    .expect("capability review with the selected network");
    assert_eq!(
        attempt.reviewed().identity().network_id,
        network as u8,
        "the explicit network selection must reach the capability identity"
    );
}

#[test]
fn keyed_after_pairing_empty_suffix_emits_only_new_outputs() {
    let lab = Lab::new();
    let (transfers, new_outputs) = unsigned_fixture(AFTER_PAIRING, lab.view_sk());
    assert!(transfers.is_empty(), "real after-pairing suffix is empty");

    let plain = sign_fixture(AFTER_PAIRING, TailView::KEYED, &[], false)
        .expect("keyed sign with an empty suffix must succeed without retention");
    let (map, positional, signed_new_outputs) = signed_tail(&plain);
    assert!(
        positional.is_empty(),
        "keyed view keeps the positional array empty"
    );
    assert_eq!(signed_new_outputs.len(), new_outputs);
    assert_eq!(
        map.len(),
        new_outputs,
        "only the transaction's new outputs ship"
    );
}

#[test]
fn indexed_never_paired_without_retention_still_refuses_the_gap() {
    let err = sign_fixture(NEVER_PAIRED, TailView::CAKE, &[], false)
        .expect_err("indexed signing still requires positional coverage");
    assert_eq!(err.kind, ShlosiloErrorKind::KeyImageRecordMissing);
}

#[test]
fn mixed_indexed_position_keyed_map_refuses() {
    assert_mixed_tail_refused(TailView {
        key_images: KeyImagesPositionalView::WalletIndexedFull,
        tx_key_images: TxKeyImagesView::AllPlusRetained,
    });
}

#[test]
fn mixed_empty_position_wallet2_map_refuses() {
    assert_mixed_tail_refused(TailView {
        key_images: KeyImagesPositionalView::Empty,
        tx_key_images: TxKeyImagesView::Wallet2Owned,
    });
}

#[test]
fn duplicate_retained_pubkey_is_emitted_once() {
    let lab = Lab::new();
    let out_pub = valid_point(7);
    let key_image = [0x91; 32];
    let records = [
        WalletKiRecord {
            transfer_idx: 100,
            wallet_fp: lab.fingerprint,
            key_image,
            out_pub,
            subaddress_major: 0,
            subaddress_minor: 0,
        },
        WalletKiRecord {
            transfer_idx: 101,
            wallet_fp: lab.fingerprint,
            key_image,
            out_pub,
            subaddress_major: 0,
            subaddress_minor: 0,
        },
    ];
    let (_, new_outputs) = unsigned_fixture(AFTER_PAIRING, lab.view_sk());

    let plain = sign_fixture(AFTER_PAIRING, TailView::KEYED, &records, false)
        .expect("identical duplicate retention is skipped");
    let (map, _, _) = signed_tail(&plain);
    assert_eq!(map.len(), new_outputs + 1, "one retained entry, not two");
    assert_eq!(
        map.iter()
            .filter(|entry| entry.output_pubkey == out_pub)
            .count(),
        1
    );
    assert_eq!(
        map.iter()
            .find(|entry| entry.output_pubkey == out_pub)
            .unwrap()
            .key_image,
        key_image
    );
}

#[test]
fn mismatched_duplicate_retained_pubkey_refuses() {
    let lab = Lab::new();
    let out_pub = valid_point(8);
    let records = [
        WalletKiRecord {
            transfer_idx: 100,
            wallet_fp: lab.fingerprint,
            key_image: [0xA1; 32],
            out_pub,
            subaddress_major: 0,
            subaddress_minor: 0,
        },
        WalletKiRecord {
            transfer_idx: 101,
            wallet_fp: lab.fingerprint,
            key_image: [0xB2; 32],
            out_pub,
            subaddress_major: 0,
            subaddress_minor: 0,
        },
    ];

    let err = sign_fixture(AFTER_PAIRING, TailView::KEYED, &records, false)
        .expect_err("conflicting key images for one output pubkey must refuse");
    assert_eq!(err.kind, ShlosiloErrorKind::KeyImageRecordMismatch);
}

#[test]
fn empty_tki_workspace_fails_buffer_too_small() {
    let err = sign_fixture(NEVER_PAIRED, TailView::KEYED, &[], true)
        .expect_err("an empty keyed-map workspace cannot accept the union");
    assert_eq!(err.kind, ShlosiloErrorKind::BufferTooSmall);
}

#[test]
fn transfer_retained_duplicate_is_skipped() {
    let lab = Lab::new();
    let (transfers, new_outputs) = unsigned_fixture(NEVER_PAIRED, lab.view_sk());
    let baseline_plain =
        sign_fixture(NEVER_PAIRED, TailView::KEYED, &[], false).expect("baseline keyed sign");
    let (baseline_map, _, _) = signed_tail(&baseline_plain);
    let entry = baseline_map[new_outputs];
    assert_eq!(
        entry.output_pubkey, transfers[0].pubkey,
        "first leg-3 entry"
    );
    let records = [retained_copy(&lab, entry)];

    let plain = sign_fixture(NEVER_PAIRED, TailView::KEYED, &records, false)
        .expect("retained copy of a leg-3 entry is a duplicate");
    let (map, _, _) = signed_tail(&plain);
    assert_eq!(map.len(), baseline_map.len(), "duplicate adds no map entry");
    assert_eq!(
        map.iter()
            .filter(|candidate| candidate.output_pubkey == entry.output_pubkey)
            .count(),
        1
    );
    assert_eq!(
        map.iter()
            .find(|candidate| candidate.output_pubkey == entry.output_pubkey)
            .unwrap()
            .key_image,
        entry.key_image
    );
}

#[test]
fn transfer_retained_mismatch_refuses() {
    let lab = Lab::new();
    let (_, new_outputs) = unsigned_fixture(NEVER_PAIRED, lab.view_sk());
    let baseline_plain =
        sign_fixture(NEVER_PAIRED, TailView::KEYED, &[], false).expect("baseline keyed sign");
    let (baseline_map, _, _) = signed_tail(&baseline_plain);
    let mut record = retained_copy(&lab, baseline_map[new_outputs]);
    record.key_image[0] ^= 0x01;

    let err = sign_fixture(NEVER_PAIRED, TailView::KEYED, &[record], false)
        .expect_err("retained leg-3 copy with a different image must refuse");
    assert_eq!(err.kind, ShlosiloErrorKind::KeyImageRecordMismatch);
}

#[test]
fn new_output_retained_duplicate_is_skipped() {
    let lab = Lab::new();
    let (_, new_outputs) = unsigned_fixture(AFTER_PAIRING, lab.view_sk());
    assert!(new_outputs > 0, "after-pairing fixture has new outputs");
    let baseline_plain =
        sign_fixture(AFTER_PAIRING, TailView::KEYED, &[], false).expect("baseline keyed sign");
    let (baseline_map, _, baseline_outputs) = signed_tail(&baseline_plain);
    let entry = baseline_map[0];
    assert_eq!(entry.output_pubkey, baseline_outputs[0], "first new output");
    let records = [retained_copy(&lab, entry)];

    let plain = sign_fixture(AFTER_PAIRING, TailView::KEYED, &records, false)
        .expect("retained copy of a new output is a duplicate");
    let (map, _, _) = signed_tail(&plain);
    assert_eq!(map.len(), baseline_map.len(), "duplicate adds no map entry");
    assert_eq!(
        map.iter()
            .filter(|candidate| candidate.output_pubkey == entry.output_pubkey)
            .count(),
        1
    );
    assert_eq!(
        map.iter()
            .find(|candidate| candidate.output_pubkey == entry.output_pubkey)
            .unwrap()
            .key_image,
        entry.key_image
    );
}

#[test]
fn new_output_retained_mismatch_refuses() {
    let lab = Lab::new();
    let baseline_plain =
        sign_fixture(AFTER_PAIRING, TailView::KEYED, &[], false).expect("baseline keyed sign");
    let (baseline_map, _, _) = signed_tail(&baseline_plain);
    let mut record = retained_copy(&lab, baseline_map[0]);
    record.key_image[0] ^= 0x01;

    let err = sign_fixture(AFTER_PAIRING, TailView::KEYED, &[record], false)
        .expect_err("retained new-output copy with a different image must refuse");
    assert_eq!(err.kind, ShlosiloErrorKind::KeyImageRecordMismatch);
}
