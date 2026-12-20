//! `Wallet2Owned` key images must use the signer's exact per-output ECDH path.
//!
//! The receiver oracle is independent of the production KI helper: it decodes
//! the signed transaction, then uses `calc_output_key_offset` and
//! `derive_key_image_with_offset` on the actual TxPub/output index.

#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

extern crate alloc;

use std::vec::Vec;

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use shlosilo::business::sign::{SignInput, WalletKiRecord};
use shlosilo::canonical::TailView;
use shlosilo::chain::xmr::signed_txset::{
    decrypt_signed_txset, deserialize_signed_plain, PendingTx, SignedTxSetPools, TxKeyImageEntry,
};
use shlosilo::chain::xmr::subaddress::{
    build_subaddress_cache, calc_output_key_offset, derive_key_image_with_offset,
};
use shlosilo::chain::xmr::transaction::TransactionPrefix;
use shlosilo::chain::xmr::unsigned_txset::{same_address, TxDestinationEntry};
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::network::Network;
use shlosilo::ur::ur_encode::UrTypeTag;

#[allow(dead_code)]
#[path = "common/capability_sign.rs"]
mod capability_sign;

#[allow(dead_code)]
#[path = "common/xmr_owned_fixture.rs"]
mod xmr_owned_fixture;
use xmr_owned_fixture::{
    foreign_spend_matching_view_change, lab, no_change_fixture, patched_fixture_with_secrets,
    signed_tx_key_images, zero_change_alias_fixture, zero_change_mixed_alias_fixture,
    DestinationSecrets,
};

fn patched_fixture(
    view_sk: &[u8; 32],
    additional: bool,
    own_sub_change: bool,
    bad_change_view: bool,
    own_standard_self_pay: bool,
) -> zeroize::Zeroizing<Vec<u8>> {
    xmr_owned_fixture::patched_fixture(
        view_sk,
        ENCRYPTED_FIXTURE,
        additional,
        own_sub_change,
        bad_change_view,
        own_standard_self_pay,
    )
}

const ENCRYPTED_FIXTURE: &[u8] = include_bytes!("fixtures/tx2_cake_real_unsigned.bin");

fn records(fingerprint: [u8; 8]) -> Vec<WalletKiRecord> {
    (0..5u32)
        .map(|index| {
            let (subaddress_major, subaddress_minor) = match index {
                1 => (1, 0),
                _ => (0, 0),
            };
            WalletKiRecord {
                wallet_fp: fingerprint,
                transfer_idx: index,
                key_image: [index as u8 + 1; 32],
                out_pub: [0u8; 32],
                subaddress_major,
                subaddress_minor,
            }
        })
        .collect()
}

fn assert_owned_key_images(additional: bool, own_sub_change: bool, own_standard_self_pay: bool) {
    let (session, spend, view, fingerprint) = lab();
    let encrypted = patched_fixture(
        &view,
        additional,
        own_sub_change,
        false,
        own_standard_self_pay,
    );
    let records = records(fingerprint);
    let mut output = vec![0u8; 65536];
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        tail: TailView::CAKE,
        ki_records: &records,
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let written = capability_sign::sign_with_options(
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        &encrypted,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect("Wallet2Owned sign must mirror the signer ECDH path");

    let plain = decrypt_signed_txset(&output[..written], &view).expect("decrypt signed fixture");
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
    .expect("parse signed fixture");
    let pending = signed.ptx.iter().flatten().next().expect("signed tx");
    let mut position = 0;
    let prefix =
        TransactionPrefix::deserialize(pending.tx_bytes, &mut position).expect("signed prefix");
    let tx_pub = prefix.extra.tx_pub_key.expect("tx pubkey");
    let main_spend_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(spend))
        .compress()
        .to_bytes();
    let main_view_pub = (ED25519_BASEPOINT_TABLE * &Scalar::from_bytes_mod_order(view))
        .compress()
        .to_bytes();

    let mut checked = 0;
    for (index, destination) in pending.construction_data.splitted_dsts.iter().enumerate() {
        let is_change = pending.construction_data.change_dts.amount > 0
            && same_address(destination, &pending.construction_data.change_dts);
        let is_main_self_pay = !is_change
            && destination.spend_public_key == main_spend_pub
            && destination.view_public_key == main_view_pub;
        if !is_change && !is_main_self_pay {
            continue;
        }
        let (major, minor) = if is_change && own_sub_change {
            (1, 0)
        } else {
            (0, 0)
        };
        let offset = calc_output_key_offset(&view, &tx_pub, index as u64, major, minor)
            .expect("receiver offset");
        let stealth = prefix.outputs[index].stealth_address;
        let input_sk = shlosilo::chain::xmr::subaddress::derive_input_spend_key(&spend, &offset)
            .expect("receiver spend secret");
        let derived_pub = (ED25519_BASEPOINT_TABLE
            * &Scalar::from_bytes_mod_order(*input_sk.expose()))
            .compress()
            .to_bytes();
        assert_eq!(
            derived_pub, stealth,
            "receiver derived spend key does not open output {index}"
        );
        let expected =
            derive_key_image_with_offset(&spend, &offset, &stealth).unwrap_or_else(|error| {
                panic!("receiver key image at output {index}, index {major},{minor}: {error:?}")
            });
        let actual = signed
            .tx_key_images
            .iter()
            .find(|entry| entry.output_pubkey == stealth)
            .map(|entry| entry.key_image);
        assert_eq!(actual, Some(expected), "owned output KI at output {index}");
        checked += 1;
    }
    let expected_owned = if own_standard_self_pay { 2 } else { 1 };
    assert_eq!(checked, expected_owned, "all owned outputs are checked");
}

#[test]
fn capability_retained_miss_omits_owned_output_but_complete_records_include_it() {
    let (session, _, view, fingerprint) = lab();
    let encrypted = zero_change_alias_fixture(&view, ENCRYPTED_FIXTURE, true);
    let complete = records(fingerprint);
    let mut incomplete = complete.clone();
    for record in &mut incomplete {
        record.subaddress_major = 0;
        record.subaddress_minor = 0;
    }
    for (records, expected_map_len) in [(&incomplete, 0), (&complete, 1)] {
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            tail: TailView::CAKE,
            ki_records: records,
            session_id: capability_sign::DEFAULT_SESSION_ID,
            attempt_nonce: 0,
            ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
        };
        let mut output = vec![0u8; 65536];
        let written = capability_sign::sign_with_options(
            SignInput::Seed {
                seed: session.seed().expose(),
            },
            UrTypeTag::XmrTxUnsigned,
            &encrypted,
            &[0x77; 32],
            options,
            &mut output,
        )
        .expect("zero-change recipient must reach the new-output ownership branch");
        let plain =
            decrypt_signed_txset(&output[..written], &view).expect("decrypt signed fixture");
        assert_eq!(signed_tx_key_images(&plain).len(), expected_map_len);
    }
}

#[test]
fn wallet2_owned_single_external_subaddress_uses_change_ecdh() {
    assert_owned_key_images(false, false, false);
}

#[test]
fn wallet2_owned_additional_keys_use_per_output_ecdh_for_change() {
    assert_owned_key_images(true, true, false);
}

#[test]
fn wallet2_owned_additional_keys_standard_self_pay_uses_main_tx_key() {
    assert_owned_key_images(true, true, true);
}

#[test]
fn wallet2_owned_rejects_change_with_mismatched_view_key() {
    let (session, _, view, fingerprint) = lab();
    let encrypted = patched_fixture(&view, false, false, true, false);
    let records = records(fingerprint);
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        tail: TailView::CAKE,
        ki_records: &records,
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0u8; 65536];
    let result = capability_sign::sign_with_options(
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        &encrypted,
        &[0x77; 32],
        options,
        &mut output,
    );
    match result {
        Err(error) => assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation),
        Ok(_) => panic!("a mismatched destination view key must fail closed"),
    }
}

#[test]
fn wallet2_owned_rejects_foreign_change_spend_with_matching_view() {
    let (mut session, _, view, _) = lab();
    shlosilo::business::sign::prepare_session_signing_cache(&mut session)
        .expect("build session cache");
    let encrypted = foreign_spend_matching_view_change(&view, ENCRYPTED_FIXTURE);
    for use_session in [false, true] {
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            tail: TailView::CAKE,
            ki_records: &[],
            session_id: capability_sign::DEFAULT_SESSION_ID,
            attempt_nonce: 0,
            ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
        };
        let input = if use_session {
            SignInput::Session(&session)
        } else {
            SignInput::Seed {
                seed: session.seed().expose(),
            }
        };
        let mut output = vec![0u8; 65536];
        let result = capability_sign::sign_with_options(
            input,
            UrTypeTag::XmrTxUnsigned,
            &encrypted,
            &[0x77; 32],
            options,
            &mut output,
        );
        assert_eq!(
            result.expect_err("foreign change must be rejected").kind,
            ShlosiloErrorKind::InvariantViolation
        );
        assert!(
            output.iter().all(|byte| *byte == 0),
            "no signed artifact may be emitted"
        );
    }
}

#[test]
fn wallet2_owned_accepts_stock_no_change_sweep() {
    let (mut session, _, view, fingerprint) = lab();
    shlosilo::business::sign::prepare_session_signing_cache(&mut session)
        .expect("build session cache");
    let encrypted = no_change_fixture(&view, ENCRYPTED_FIXTURE);
    let records = records(fingerprint);
    for use_session in [false, true] {
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            tail: TailView::CAKE,
            ki_records: &records,
            session_id: capability_sign::DEFAULT_SESSION_ID,
            attempt_nonce: 0,
            ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
        };
        let input = if use_session {
            SignInput::Session(&session)
        } else {
            SignInput::Seed {
                seed: session.seed().expose(),
            }
        };
        let mut output = vec![0u8; 65536];
        let written = capability_sign::sign_with_options(
            input,
            UrTypeTag::XmrTxUnsigned,
            &encrypted,
            &[0x77; 32],
            options,
            &mut output,
        )
        .expect("stock no-change sweep must sign");
        assert!(written > 0);
        let signed =
            shlosilo::chain::xmr::signed_txset::decrypt_signed_txset(&output[..written], &view)
                .expect("decrypt signed no-change fixture");
        assert!(!signed.is_empty());
        assert!(
            signed_tx_key_images(&signed).is_empty(),
            "external-only no-change output has no wallet-owned map entry"
        );
    }
}

#[test]
fn zero_change_alias_is_signed_as_recipient() {
    let (mut session, _, view, fingerprint) = lab();
    shlosilo::business::sign::prepare_session_signing_cache(&mut session)
        .expect("build session cache");
    let encrypted = zero_change_alias_fixture(&view, ENCRYPTED_FIXTURE, false);
    let records = records(fingerprint);
    let secrets = [DestinationSecrets {
        spend_sk: shlosilo::types::SecretBytes::new([0x31; 32]),
        view_sk: shlosilo::types::SecretBytes::new([0x32; 32]),
    }];
    for use_session in [false, true] {
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            tail: TailView::CAKE,
            ki_records: &records,
            session_id: capability_sign::DEFAULT_SESSION_ID,
            attempt_nonce: 0,
            ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
        };
        let input = if use_session {
            SignInput::Session(&session)
        } else {
            SignInput::Seed {
                seed: session.seed().expose(),
            }
        };
        let mut output = vec![0u8; 65536];
        let written = capability_sign::sign_with_options(
            input,
            UrTypeTag::XmrTxUnsigned,
            &encrypted,
            &[0x77; 32],
            options,
            &mut output,
        )
        .expect("zero-change alias must sign");
        let signed =
            shlosilo::chain::xmr::signed_txset::decrypt_signed_txset(&output[..written], &view)
                .expect("decrypt signed alias fixture");
        let (outputs, _, _, _) = signed_outputs_and_map(&signed, &view, &secrets);
        assert_eq!(outputs.len(), 1, "one recipient output must be emitted");
    }
}

#[test]
fn zero_change_owned_alias_is_signed_as_recipient() {
    let (mut session, spend, view, fingerprint) = lab();
    shlosilo::business::sign::prepare_session_signing_cache(&mut session)
        .expect("build session cache");
    let encrypted = zero_change_alias_fixture(&view, ENCRYPTED_FIXTURE, true);
    let records = records(fingerprint);
    let secrets = [DestinationSecrets {
        spend_sk: shlosilo::types::SecretBytes::new(spend),
        view_sk: shlosilo::types::SecretBytes::new(view),
    }];
    for use_session in [false, true] {
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            tail: TailView::CAKE,
            ki_records: &records,
            session_id: capability_sign::DEFAULT_SESSION_ID,
            attempt_nonce: 0,
            ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
        };
        let input = if use_session {
            SignInput::Session(&session)
        } else {
            SignInput::Seed {
                seed: session.seed().expose(),
            }
        };
        let mut output = vec![0u8; 65536];
        let written = capability_sign::sign_with_options(
            input,
            UrTypeTag::XmrTxUnsigned,
            &encrypted,
            &[0x77; 32],
            options,
            &mut output,
        )
        .expect("owned zero-change alias must sign");
        let signed =
            shlosilo::chain::xmr::signed_txset::decrypt_signed_txset(&output[..written], &view)
                .expect("decrypt signed owned alias fixture");
        let (outputs, actual, _, receiver_keys) = signed_outputs_and_map(&signed, &view, &secrets);
        assert_eq!(outputs.len(), 1, "one recipient output must be emitted");
        assert_eq!(actual.len(), 1, "owned recipient must have one KI entry");
        assert_eq!(actual[0].output_pubkey, outputs[0]);
        let offset = calc_output_key_offset(&view, &receiver_keys[0], 0, 1, 0)
            .expect("owned subaddress recipient offset");
        let expected_image =
            derive_key_image_with_offset(&spend, &offset, &outputs[0]).expect("true receiver KI");
        assert_eq!(actual[0].key_image, expected_image);
    }
}

#[test]
fn zero_change_mixed_alias_uses_recipient_ecdh_and_true_ki() {
    let (mut session, spend, view, fingerprint) = lab();
    shlosilo::business::sign::prepare_session_signing_cache(&mut session)
        .expect("build session cache");
    let encrypted = zero_change_mixed_alias_fixture(&view, ENCRYPTED_FIXTURE);
    let records = records(fingerprint);
    let secrets = [
        DestinationSecrets {
            spend_sk: shlosilo::types::SecretBytes::new([0x41; 32]),
            view_sk: shlosilo::types::SecretBytes::new([0x42; 32]),
        },
        DestinationSecrets {
            spend_sk: shlosilo::types::SecretBytes::new(spend),
            view_sk: shlosilo::types::SecretBytes::new(view),
        },
    ];
    for use_session in [false, true] {
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            tail: TailView::CAKE,
            ki_records: &records,
            session_id: capability_sign::DEFAULT_SESSION_ID,
            attempt_nonce: 0,
            ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
        };
        let input = if use_session {
            SignInput::Session(&session)
        } else {
            SignInput::Seed {
                seed: session.seed().expose(),
            }
        };
        let mut output = vec![0u8; 65536];
        let written = capability_sign::sign_with_options(
            input,
            UrTypeTag::XmrTxUnsigned,
            &encrypted,
            &[0x77; 32],
            options,
            &mut output,
        )
        .expect("mixed zero-change alias must sign");
        let signed =
            shlosilo::chain::xmr::signed_txset::decrypt_signed_txset(&output[..written], &view)
                .expect("decrypt signed mixed alias fixture");
        let (outputs, actual, _, receiver_keys) = signed_outputs_and_map(&signed, &view, &secrets);
        assert_eq!(outputs.len(), 2, "both recipient outputs must be emitted");
        assert_eq!(
            actual.len(),
            1,
            "only the owned subaddress enters the cold map"
        );
        let entry = actual
            .iter()
            .find(|entry| entry.output_pubkey == outputs[1])
            .expect("owned subaddress KI entry");
        let offset = calc_output_key_offset(&view, &receiver_keys[1], 1, 1, 0)
            .expect("owned subaddress recipient offset");
        let expected_image =
            derive_key_image_with_offset(&spend, &offset, &outputs[1]).expect("true receiver KI");
        assert_eq!(entry.key_image, expected_image);
    }
}

type SignedOutputsAndMap = (
    Vec<[u8; 32]>,
    Vec<TxKeyImageEntry>,
    Vec<TxKeyImageEntry>,
    Vec<[u8; 32]>,
);

fn signed_outputs_and_map(
    plain: &[u8],
    view_sk: &[u8; 32],
    secrets: &[DestinationSecrets],
) -> SignedOutputsAndMap {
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
    let mut outputs = Vec::new();
    let mut expected = Vec::new();
    let mut receiver_keys = Vec::new();
    for pending in signed.ptx.iter().flatten() {
        let mut position = 0;
        let prefix =
            TransactionPrefix::deserialize(pending.tx_bytes, &mut position).expect("signed prefix");
        assert_eq!(
            prefix.outputs_len,
            pending.construction_data.splitted_dsts.len(),
            "output/destination alignment"
        );
        let mut num_sub = 0usize;
        let mut num_std = 0usize;
        for (index, dest) in pending.construction_data.splitted_dsts.iter().enumerate() {
            if pending.change_dts.amount > 0 && same_address(dest, &pending.change_dts) {
                continue;
            }
            if pending
                .construction_data
                .splitted_dsts
                .iter()
                .take(index)
                .any(|previous| same_address(previous, dest))
            {
                continue;
            }
            if dest.is_subaddress {
                num_sub += 1;
            } else {
                num_std += 1;
            }
        }
        let need_additional = num_sub > 0 && (num_std > 0 || num_sub > 1);
        assert_eq!(
            prefix.outputs_len,
            secrets.len(),
            "destination secret alignment"
        );
        for (index, output) in prefix.outputs[..prefix.outputs_len].iter().enumerate() {
            let dest = &pending.construction_data.splitted_dsts[index];
            let is_change =
                pending.change_dts.amount > 0 && same_address(dest, &pending.change_dts);
            let receiver_key = if !is_change && need_additional && dest.is_subaddress {
                prefix.extra.additional_pub_keys[index]
            } else {
                prefix.extra.tx_pub_key.expect("main tx pubkey")
            };
            receiver_keys.push(receiver_key);
            let eight = if is_change {
                let tx_pub = prefix.extra.tx_pub_key.expect("main tx pubkey");
                let tx_point: curve25519_dalek::EdwardsPoint =
                    monero_ed25519::CompressedPoint::from(tx_pub)
                        .decompress()
                        .expect("tx pubkey point")
                        .into();
                (tx_point * Scalar::from_bytes_mod_order(*view_sk))
                    .mul_by_cofactor()
                    .compress()
                    .to_bytes()
            } else {
                let r_g_point: curve25519_dalek::EdwardsPoint =
                    monero_ed25519::CompressedPoint::from(receiver_key)
                        .decompress()
                        .expect("output tx pubkey point")
                        .into();
                let view = Scalar::from_bytes_mod_order(*secrets[index].view_sk.expose());
                (r_g_point * view).mul_by_cofactor().compress().to_bytes()
            };
            assert_eq!(
                shlosilo::chain::xmr::view_tag::stealth_address(
                    &eight,
                    index as u64,
                    &dest.spend_public_key,
                )
                .expect("independent stealth derivation"),
                output.stealth_address,
                "independent ECDH must reproduce output {index}"
            );
            let mut od = [0u8; 42];
            od[..32].copy_from_slice(&eight);
            let mut od_len = 32usize;
            shlosilo::chain::xmr::transaction::monero_encode_varint_at(
                &mut od[..],
                &mut od_len,
                index as u64,
            )
            .expect("output varint");
            let hs = Scalar::from_bytes_mod_order(
                shlosilo::chain::xmr::subaddress::hash_to_scalar(&od[..od_len])
                    .expect("shared-key hash"),
            );
            let hp: curve25519_dalek::EdwardsPoint =
                monero_ed25519::Point::biased_hash(output.stealth_address).into();
            outputs.push(output.stealth_address);
            expected.push(TxKeyImageEntry {
                output_pubkey: output.stealth_address,
                key_image: (hp * hs).compress().to_bytes(),
            });
        }
    }
    let actual = signed
        .tx_key_images
        .iter()
        .take(outputs.len())
        .copied()
        .collect();
    (outputs, actual, expected, receiver_keys)
}

fn assert_allplus_map_matches_signed_outputs(additional: bool, own_sub_change: bool) {
    let (session, _, view, _) = lab();
    let (encrypted, secrets) = patched_fixture_with_secrets(
        &view,
        ENCRYPTED_FIXTURE,
        additional,
        own_sub_change,
        false,
        false,
        true,
    );
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        tail: TailView::KEYED,
        ki_records: &[],
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![0u8; 65536];
    let written = capability_sign::sign_with_options(
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        &encrypted,
        &[0x77; 32],
        options,
        &mut output,
    )
    .expect("AllPlusRetained sign");
    let plain = decrypt_signed_txset(&output[..written], &view).expect("decrypt signed fixture");
    let (outputs, actual, expected, _) = signed_outputs_and_map(&plain, &view, &secrets);
    assert_eq!(
        actual
            .iter()
            .map(|entry| entry.output_pubkey)
            .collect::<Vec<_>>(),
        outputs,
        "keyed map keys must equal signed outputs"
    );
    assert_eq!(actual.len(), expected.len(), "key-image entry count");
    for (index, (actual, expected)) in actual.iter().zip(expected.iter()).enumerate() {
        assert_eq!(actual.output_pubkey, expected.output_pubkey);
        assert_eq!(
            actual.key_image, expected.key_image,
            "AllPlusRetained must keep hs-only key images at output {index}"
        );
    }
}

#[test]
fn allplus_change_guard_ignores_retained_index_completeness() {
    let (session, _, view, fingerprint) = lab();
    let encrypted = patched_fixture(&view, true, true, false, false);
    let mut complete = records(fingerprint);
    complete.truncate(1);
    complete[0].out_pub = [0x5a; 32];
    complete[0].subaddress_major = 1;
    complete[0].subaddress_minor = 0;
    let mut incomplete = complete.clone();
    for record in &mut incomplete {
        record.subaddress_major = 0;
        record.subaddress_minor = 0;
    }
    let mut artifacts = Vec::new();
    for records in [&incomplete, &complete] {
        let options = capability_sign::SignOptions {
            network: Network::MoneroStagenet,
            tail: TailView::KEYED,
            ki_records: records,
            session_id: capability_sign::DEFAULT_SESSION_ID,
            attempt_nonce: 0,
            ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
        };
        let mut output = vec![0u8; 65536];
        let written = capability_sign::sign_with_options(
            SignInput::Seed {
                seed: session.seed().expose(),
            },
            UrTypeTag::XmrTxUnsigned,
            &encrypted,
            &[0x77; 32],
            options,
            &mut output,
        )
        .expect("AllPlus must not consult retained ownership indices");
        artifacts.push(output[..written].to_vec());
    }
    assert_eq!(
        artifacts[0], artifacts[1],
        "retained index completeness must not change AllPlus output"
    );
}

#[test]
fn allplus_single_subaddress_map_matches_signed_outputs() {
    assert_allplus_map_matches_signed_outputs(false, false);
}

#[test]
fn allplus_additional_subaddress_map_matches_signed_outputs() {
    assert_allplus_map_matches_signed_outputs(true, true);
}

#[test]
fn seed_and_session_sign_byte_identical_wallet2_owned_outputs() {
    let (mut session, _, view, fingerprint) = lab();
    let encrypted = patched_fixture(&view, true, true, false, false);
    let records = records(fingerprint);
    let options = capability_sign::SignOptions {
        network: Network::MoneroStagenet,
        tail: TailView::CAKE,
        ki_records: &records,
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut seed_output = vec![0u8; 65536];
    let seed_written = capability_sign::sign_with_options(
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        UrTypeTag::XmrTxUnsigned,
        &encrypted,
        &[0x77; 32],
        options,
        &mut seed_output,
    )
    .expect("seed sign");

    build_subaddress_cache(&mut session).expect("session cache");
    let mut session_output = vec![0u8; 65536];
    let session_written = capability_sign::sign_with_options(
        SignInput::Session(&session),
        UrTypeTag::XmrTxUnsigned,
        &encrypted,
        &[0x77; 32],
        options,
        &mut session_output,
    )
    .expect("session sign");
    assert_eq!(seed_written, session_written);
    assert_eq!(
        seed_output, session_output,
        "input variant must not change signing"
    );
}
