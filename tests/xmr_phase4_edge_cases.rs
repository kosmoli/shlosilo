//! Phase 4.1 host edge cases for the real Cake stagenet fixture.
//!
//! The negative arms mutate one decoded construction field (or one retained
//! wallet record), re-encrypt with the production encoder, and read the result
//! back with the production parser before entering the capability signer.
//! Every sign borrows a raw-allocation `KeySession`; after the call returns,
//! the session is dropped in place and its seed/spend/view bytes are observed
//! through allocation-relative offsets. No dropped wrapper is read back.
//!
//! Output sentinels prove that the public capability call publishes no
//! artifact on failure. The capability helper stages output in a temporary
//! buffer and its `VolatileScrub` erases that buffer on every exit; these tests
//! do not directly prove whether `sign_prepared` wrote that temporary buffer.

#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

use core::ptr;
use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};

use rand_chacha::rand_core::SeedableRng as _;
use shlosilo::address::xmr::decode_checked;
use shlosilo::business::sign::{wallet_fingerprint_from_seed, SignInput, WalletKiRecord};
use shlosilo::canonical::TailView;
use shlosilo::chain::xmr::signed_txset::{
    decrypt_signed_txset, deserialize_signed_plain, encrypt_unsigned_txset, PendingTx,
    SignedTxSetPools, TxKeyImageEntry,
};
use shlosilo::chain::xmr::subaddress::derive_input_from_source_owned;
use shlosilo::chain::xmr::transaction::TransactionPrefix;
use shlosilo::chain::xmr::unsigned_txset::{
    decrypt_unsigned_txset, deserialize_unsigned_tx, recipients, serialize_unsigned_tx,
    validate_unsigned_txset, TxConstructionData, TxDestinationEntry, TxSourceEntry,
    UnsignedTxPools,
};
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_encode::UrTypeTag;

#[allow(dead_code)]
#[path = "common/capability_sign.rs"]
mod capability_sign;

const FIXTURE: &[u8] = include_bytes!("fixtures/tx2_cake_real_unsigned.bin");
const LAB_ENTROPY: [u8; 32] = [0x22; 32];
const FIXTURE_MAX_SELECTED: usize = 5;
const OUTPUT_SENTINEL: u8 = 0xA5;

fn lab_session() -> KeySession {
    KeySession::from_entropy(&LAB_ENTROPY, b"").expect("published lab KeySession")
}

fn fixture_wallet_fp() -> [u8; 8] {
    wallet_fingerprint_from_seed(lab_session().seed().expose())
}

/// Pairing-beat retention for the non-selected wallet positions 0..=4.
fn fixture_gap_records() -> Vec<WalletKiRecord> {
    let fp = fixture_wallet_fp();
    (0..FIXTURE_MAX_SELECTED as u32)
        .map(|transfer_idx| WalletKiRecord {
            transfer_idx,
            wallet_fp: fp,
            key_image: [0x10 + transfer_idx as u8; 32],
            out_pub: [0xA0 + transfer_idx as u8; 32],
            subaddress_major: 0,
            subaddress_minor: 0,
        })
        .collect()
}

struct Pools<'a> {
    txes: [Option<TxConstructionData<'a>>; 1],
    sources: [Option<TxSourceEntry>; 1],
    splitted_dsts: [TxDestinationEntry; 2],
    selected_transfers: [usize; 1],
    extra: [u8; 4096],
    dests: [TxDestinationEntry; 2],
    subaddr_indices: [u32; 4],
}

impl<'a> Pools<'a> {
    fn new() -> Self {
        Self {
            txes: [None],
            sources: [None],
            splitted_dsts: core::array::from_fn(|_| TxDestinationEntry::default()),
            selected_transfers: [0],
            extra: [0; 4096],
            dests: core::array::from_fn(|_| TxDestinationEntry::default()),
            subaddr_indices: [0; 4],
        }
    }

    fn as_mut(&'a mut self) -> UnsignedTxPools<'a> {
        UnsignedTxPools {
            txes: &mut self.txes,
            sources: &mut self.sources,
            splitted_dsts: &mut self.splitted_dsts,
            selected_transfers: &mut self.selected_transfers,
            extra: &mut self.extra,
            dests: &mut self.dests,
            subaddr_indices: &mut self.subaddr_indices,
        }
    }
}

#[derive(Debug)]
struct FixtureFacts {
    destination_network: Network,
    source_count: usize,
    destination_count: usize,
    funded_recipient_count: usize,
    funded_recipient_original_lens: Vec<usize>,
    change_original_len: usize,
    selected_transfers: Vec<usize>,
    subaddr_account: u32,
    subaddr_indices: Vec<u32>,
    source_key_image: Result<[u8; 32], ShlosiloErrorKind>,
}

#[derive(Debug)]
struct FixtureInspection {
    facts: FixtureFacts,
    stagenet: Result<(), ShlosiloError>,
    mainnet: Result<(), ShlosiloError>,
}

/// Production-parser readback, including both network validations and the
/// source-derived key image used as the independent selected-record oracle.
fn inspect_fixture(encrypted: &[u8]) -> FixtureInspection {
    let session = lab_session();
    let plain = decrypt_unsigned_txset(encrypted, session.monero().view_sk.expose())
        .expect("decrypt fixture with production decoder");
    let mut pools = Pools::new();
    let unsigned = deserialize_unsigned_tx(&plain, pools.as_mut()).expect("parse unsigned fixture");
    assert_eq!(unsigned.txes.len(), 1, "fixture transaction count");

    let tx = unsigned.txes.iter().flatten().next().expect("fixture tx");
    let destination = tx
        .splitted_dsts
        .iter()
        .next()
        .expect("fixture recipient destination");
    let decoded = decode_checked(&destination.original).expect("decode destination original");
    let source = tx.sources.iter().flatten().next().expect("fixture source");
    let source_key_image = derive_input_from_source_owned(
        session.monero().view_sk.expose(),
        session.monero().spend_sk.expose(),
        source,
        tx.subaddr_account,
        &tx.subaddr_indices,
    )
    .map(|(key_image, _offset)| key_image)
    .map_err(|error| error.kind);

    let facts = FixtureFacts {
        destination_network: decoded.network,
        source_count: tx.sources.iter().flatten().count(),
        destination_count: tx.splitted_dsts.len(),
        funded_recipient_count: recipients(tx).count(),
        funded_recipient_original_lens: recipients(tx)
            .map(|(destination, _)| destination.original.len())
            .collect(),
        change_original_len: tx.change_dts.original.len(),
        selected_transfers: tx.selected_transfers.iter().copied().collect(),
        subaddr_account: tx.subaddr_account,
        subaddr_indices: tx.subaddr_indices.iter().copied().collect(),
        source_key_image,
    };
    let stagenet = validate_unsigned_txset(&unsigned, Network::MoneroStagenet);
    let mainnet = validate_unsigned_txset(&unsigned, Network::MoneroMainnet);
    FixtureInspection {
        facts,
        stagenet,
        mainnet,
    }
}

/// Decode the real fixture, apply one model mutation, serialize with the
/// production writer, and re-encrypt with the production encoder.
fn encrypted_with_mutation(
    mutate: impl FnOnce(&mut TxConstructionData<'_>),
) -> zeroize::Zeroizing<Vec<u8>> {
    let session = lab_session();
    let view_sk = session.monero().view_sk.expose();
    let plain = decrypt_unsigned_txset(FIXTURE, view_sk).expect("decrypt real fixture");
    let mutated_plain = {
        let mut pools = Pools::new();
        let mut unsigned =
            deserialize_unsigned_tx(&plain, pools.as_mut()).expect("parse real fixture");
        let tx = unsigned
            .txes
            .iter_mut()
            .flatten()
            .next()
            .expect("fixture tx for mutation");
        mutate(tx);
        serialize_unsigned_tx(&unsigned)
    };
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(0x22);
    encrypt_unsigned_txset(mutated_plain, view_sk, &mut rng).expect("re-encrypt mutated fixture")
}

#[derive(Debug)]
struct SignedFacts {
    written: usize,
    tx_count: usize,
    inputs_len: usize,
    outputs_len: usize,
    selected_transfers: Vec<u8>,
    construction_selected_transfers: Vec<usize>,
    subaddr_indices: Vec<u32>,
    key_images: Vec<[u8; 32]>,
}

/// Decrypt and parse a successful capability artifact through production
/// decoders, including the embedded transaction prefix.
fn parse_signed_fixture(encrypted: &[u8], written: usize) -> SignedFacts {
    assert!(
        written > 0,
        "successful sign must produce a non-empty artifact"
    );
    let session = lab_session();
    let plain = decrypt_signed_txset(&encrypted[..written], session.monero().view_sk.expose())
        .expect("decrypt signed fixture");
    let mut ptx = core::array::from_fn::<Option<PendingTx<'_>>, 1, _>(|_| None);
    let mut sel = [0u8; 8];
    let mut ki_str = [0u8; 128];
    let mut dests = core::array::from_fn::<_, 4, _>(|_| TxDestinationEntry::default());
    let mut sources = core::array::from_fn::<_, 2, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 4, _>(|_| TxDestinationEntry::default());
    let mut cons_sel = [0usize; 8];
    let mut extra = [0u8; 4096];
    let mut cons_dests = core::array::from_fn::<_, 4, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 8];
    let mut key_images = [[0u8; 32]; 16];
    let mut tx_key_images =
        core::array::from_fn::<TxKeyImageEntry, 16, _>(|_| TxKeyImageEntry::default());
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
    .expect("parse signed plaintext");

    let pending = signed
        .ptx
        .iter()
        .flatten()
        .next()
        .expect("signed pending tx");
    let mut position = 0usize;
    let prefix = TransactionPrefix::deserialize(pending.tx_bytes, &mut position)
        .expect("parse signed transaction prefix");
    SignedFacts {
        written,
        tx_count: signed.ptx.len(),
        inputs_len: prefix.inputs_len,
        outputs_len: prefix.outputs_len,
        selected_transfers: pending.selected_transfers.iter().copied().collect(),
        construction_selected_transfers: pending
            .construction_data
            .selected_transfers
            .iter()
            .copied()
            .collect(),
        subaddr_indices: pending
            .construction_data
            .subaddr_indices
            .iter()
            .copied()
            .collect(),
        key_images: signed.key_images.iter().copied().collect(),
    }
}

#[derive(Debug)]
struct SessionWipe {
    seed_zero: bool,
    spend_zero: bool,
    view_zero: bool,
}

impl SessionWipe {
    fn assert_all_zero(&self) {
        assert!(self.seed_zero, "session seed bytes survived drop");
        assert!(self.spend_zero, "session spend bytes survived drop");
        assert!(self.view_zero, "session view bytes survived drop");
    }
}

fn volatile_bytes_are(base: *mut u8, offset: usize, len: usize, expected: u8) -> bool {
    let mut matches = true;
    for index in 0..len {
        // SAFETY: `base` is the live allocation returned for `layout`, and the
        // allocation-relative `offset..offset + len` range was derived from
        // public accessors while the session was initialized. The allocation
        // has not been deallocated at any read site.
        let byte = unsafe { base.add(offset + index).read_volatile() };
        matches &= byte == expected;
    }
    matches
}

fn volatile_bytes_have_nonzero(base: *mut u8, offset: usize, len: usize) -> bool {
    let mut nonzero = false;
    for index in 0..len {
        // SAFETY: same live-allocation and in-bounds range contract as
        // `volatile_bytes_are`.
        nonzero |= unsafe { base.add(offset + index).read_volatile() } != 0;
    }
    nonzero
}

struct SignRun {
    result: Result<SignedFacts, ShlosiloError>,
    wipe: SessionWipe,
}

/// Exercise the public capability path with a raw-allocation session and
/// inspect the caller output plus all three secret byte ranges after drop.
fn sign_with_session(encrypted: &[u8], records: &[WalletKiRecord], network: Network) -> SignRun {
    let layout = Layout::new::<KeySession>();
    // SAFETY: `layout` is non-zero-sized and correctly aligned for
    // `KeySession`; `alloc_zeroed` returns either a unique allocation of that
    // layout or null, which is handled before any pointer use.
    let base = unsafe { alloc_zeroed(layout) };
    if base.is_null() {
        handle_alloc_error(layout);
    }
    // SAFETY: `base` is non-null, aligned, and points to storage for one
    // `KeySession`. No value is initialized there yet; `write` moves the new
    // session into the allocation and the moved-from local is not dropped.
    unsafe { ptr::write(base.cast::<KeySession>(), lab_session()) };

    let (seed_offset, spend_offset, view_offset) = {
        // SAFETY: the allocation was initialized immediately above and has not
        // moved. This shared borrow ends at the block, before the in-place
        // destructor runs. Field pointers are used only to compute offsets
        // inside this same allocation and are never retained across drop.
        let session = unsafe { &*base.cast::<KeySession>() };
        (
            unsafe { session.seed().expose().as_ptr().offset_from(base) as usize },
            unsafe {
                session
                    .monero()
                    .spend_sk
                    .expose()
                    .as_ptr()
                    .offset_from(base) as usize
            },
            unsafe { session.monero().view_sk.expose().as_ptr().offset_from(base) as usize },
        )
    };
    debug_assert!(seed_offset + 64 <= layout.size());
    debug_assert!(spend_offset + 32 <= layout.size());
    debug_assert!(view_offset + 32 <= layout.size());
    let live_nonzero = volatile_bytes_have_nonzero(base, seed_offset, 64)
        && volatile_bytes_have_nonzero(base, spend_offset, 32)
        && volatile_bytes_have_nonzero(base, view_offset, 32);

    let options = capability_sign::SignOptions {
        network,
        tail: TailView::CAKE,
        ki_records: records,
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    };
    let mut output = vec![OUTPUT_SENTINEL; SIGN_OUTPUT_BUF_MAX_LEN];
    let result = {
        // SAFETY: the session remains initialized in the allocation for the
        // whole borrow. The reference ends at this block, before drop.
        let session = unsafe { &*base.cast::<KeySession>() };
        capability_sign::sign_with_options(
            SignInput::Session(session),
            UrTypeTag::XmrTxUnsigned,
            encrypted,
            &[0x77; 32],
            options,
            &mut output,
        )
    };

    // SAFETY: no live reference to the session remains. The allocation still
    // owns one initialized `KeySession`, so this runs its zeroizing destructor
    // exactly once. The allocation itself remains alive for forensic reads.
    unsafe { ptr::drop_in_place(base.cast::<KeySession>()) };
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    let wipe = SessionWipe {
        seed_zero: volatile_bytes_are(base, seed_offset, 64, 0),
        spend_zero: volatile_bytes_are(base, spend_offset, 32, 0),
        view_zero: volatile_bytes_are(base, view_offset, 32, 0),
    };
    // SAFETY: the value has been dropped exactly once, no reference or field
    // pointer into it remains, and `base` is deallocated with the same layout
    // while its provenance is still valid.
    unsafe { dealloc(base, layout) };
    assert!(
        live_nonzero,
        "zeroization control requires non-zero seed/spend/view before signing"
    );
    wipe.assert_all_zero();

    let result = match result {
        Ok(written) => {
            assert!(
                output[written..]
                    .iter()
                    .all(|&byte| byte == OUTPUT_SENTINEL),
                "successful sign wrote beyond its reported length"
            );
            Ok(parse_signed_fixture(&output, written))
        }
        Err(error) => {
            assert!(
                output.iter().all(|&byte| byte == OUTPUT_SENTINEL),
                "failed capability sign changed the caller output sentinel"
            );
            Err(error)
        }
    };
    SignRun { result, wipe }
}

fn expect_success(run: SignRun) -> SignedFacts {
    run.wipe.assert_all_zero();
    run.result.expect("capability sign must succeed")
}

fn expect_error(run: SignRun, expected: ShlosiloErrorKind) {
    run.wipe.assert_all_zero();
    match run.result {
        Err(error) => assert_eq!(
            error.kind, expected,
            "wrong rejection kind; expected {expected:?}, got {error:?}"
        ),
        Ok(facts) => panic!("expected {expected:?}, but signing succeeded: {facts:?}"),
    }
}

#[test]
fn untampered_indexed_fixture_signs_and_zeroizes_session() {
    let encrypted = encrypted_with_mutation(|_| {});
    let inspection = inspect_fixture(&encrypted);
    assert_eq!(
        inspection.facts.destination_network,
        Network::MoneroStagenet
    );
    assert!(
        inspection.stagenet.is_ok(),
        "stock stagenet fixture must validate"
    );
    assert_eq!(
        inspection.facts.selected_transfers,
        vec![FIXTURE_MAX_SELECTED]
    );
    assert_eq!(inspection.facts.subaddr_indices, vec![0]);

    let records = fixture_gap_records();
    let signed = expect_success(sign_with_session(
        &encrypted,
        &records,
        Network::MoneroStagenet,
    ));
    assert_eq!(signed.tx_count, 1);
    assert!(signed.written > 0, "signed artifact must be non-empty");
    assert_eq!(signed.inputs_len, 1);
    assert_eq!(signed.outputs_len, inspection.facts.destination_count);
    assert_eq!(signed.selected_transfers, vec![FIXTURE_MAX_SELECTED as u8]);
    assert_eq!(
        signed.construction_selected_transfers,
        vec![FIXTURE_MAX_SELECTED]
    );
    assert_eq!(signed.subaddr_indices, vec![0]);
    assert_eq!(signed.key_images.len(), FIXTURE_MAX_SELECTED + 1);
    for record in &records {
        assert_eq!(
            signed.key_images[record.transfer_idx as usize], record.key_image,
            "retained record at wallet index {} must survive signing",
            record.transfer_idx
        );
    }
    assert_eq!(
        signed.key_images[FIXTURE_MAX_SELECTED],
        *inspection
            .facts
            .source_key_image
            .as_ref()
            .expect("stock fixture source key image must derive"),
        "selected slot must contain the production-derived source key image"
    );
}

#[test]
fn wrong_network_is_rejected_before_signing_and_zeroizes_session() {
    let inspection = inspect_fixture(FIXTURE);
    assert_eq!(
        inspection.facts.destination_network,
        Network::MoneroStagenet,
        "destination original must decode as stagenet"
    );
    assert_eq!(
        inspection.facts.funded_recipient_count, 1,
        "the fixture has one funded recipient after change claiming"
    );
    assert_eq!(
        inspection.facts.funded_recipient_original_lens,
        vec![0],
        "the funded recipient has no original text, so the network validator derives none"
    );
    assert_eq!(
        inspection.facts.change_original_len, 0,
        "the change destination has no original text for the network validator to inspect"
    );
    assert!(inspection.stagenet.is_ok(), "stagenet validation must pass");
    let mainnet_validation_kind = inspection.mainnet.as_ref().map_err(|error| error.kind);

    let encrypted = encrypted_with_mutation(|_| {});
    let records = fixture_gap_records();
    let signed = expect_success(sign_with_session(
        &encrypted,
        &records,
        Network::MoneroStagenet,
    ));
    assert_eq!(signed.tx_count, 1);
    assert!(signed.written > 0, "signed artifact must be non-empty");

    let rejected = sign_with_session(&encrypted, &records, Network::MoneroMainnet);
    rejected.wipe.assert_all_zero();
    let mainnet_sign_kind = rejected
        .result
        .as_ref()
        .map(|_| ())
        .map_err(|error| error.kind);
    assert_eq!(
        (mainnet_validation_kind, mainnet_sign_kind),
        (
            Err(ShlosiloErrorKind::EncodingInvalidFormat),
            Err(ShlosiloErrorKind::EncodingInvalidFormat)
        ),
        "mainnet must reject at both production validation and capability signing"
    );
}

#[test]
fn indexed_selected_transfer_tamper_is_rejected_without_artifact() {
    let encrypted = encrypted_with_mutation(|tx| {
        assert_eq!(tx.selected_transfers.len(), 1);
        tx.selected_transfers[0] = FIXTURE_MAX_SELECTED - 1;
    });
    let inspection = inspect_fixture(&encrypted);
    assert!(
        inspection.stagenet.is_ok(),
        "mutated fixture must still parse"
    );
    assert_eq!(inspection.facts.source_count, 1);
    assert_eq!(inspection.facts.selected_transfers, vec![4]);

    expect_error(
        sign_with_session(&encrypted, &fixture_gap_records(), Network::MoneroStagenet),
        ShlosiloErrorKind::KeyImageRecordMismatch,
    );
}

#[test]
fn indexed_gap_record_tamper_is_rejected_without_artifact() {
    let encrypted = encrypted_with_mutation(|_| {});
    let inspection = inspect_fixture(&encrypted);
    assert!(
        inspection.stagenet.is_ok(),
        "stock fixture must still parse"
    );
    assert_eq!(
        inspection.facts.selected_transfers,
        vec![FIXTURE_MAX_SELECTED]
    );

    let mut records = fixture_gap_records();
    records[4].transfer_idx = 6;
    let indices: Vec<u32> = records.iter().map(|record| record.transfer_idx).collect();
    assert_eq!(indices, vec![0, 1, 2, 3, 6]);
    assert!(
        !indices.contains(&4),
        "the mutation must leave wallet index 4 uncovered"
    );

    expect_error(
        sign_with_session(&encrypted, &records, Network::MoneroStagenet),
        ShlosiloErrorKind::KeyImageRecordMissing,
    );
}

#[test]
fn indexed_selected_record_tamper_is_rejected_without_artifact() {
    let encrypted = encrypted_with_mutation(|_| {});
    let inspection = inspect_fixture(&encrypted);
    assert!(
        inspection.stagenet.is_ok(),
        "stock fixture must still parse"
    );
    assert_eq!(
        inspection.facts.selected_transfers,
        vec![FIXTURE_MAX_SELECTED]
    );

    let source_key_image = *inspection
        .facts
        .source_key_image
        .as_ref()
        .expect("stock fixture source key image must derive");
    let mut wrong_key_image = source_key_image;
    wrong_key_image[0] ^= 0x80;
    let mut records = fixture_gap_records();
    records.push(WalletKiRecord {
        transfer_idx: FIXTURE_MAX_SELECTED as u32,
        wallet_fp: fixture_wallet_fp(),
        key_image: wrong_key_image,
        out_pub: [0xCB; 32],
        subaddress_major: 0,
        subaddress_minor: 0,
    });
    let selected_records: Vec<&WalletKiRecord> = records
        .iter()
        .filter(|record| record.transfer_idx == FIXTURE_MAX_SELECTED as u32)
        .collect();
    assert_eq!(selected_records.len(), 1);
    assert_eq!(selected_records[0].key_image, wrong_key_image);
    assert_ne!(
        selected_records[0].key_image, source_key_image,
        "the selected-index record must contradict the production-derived key image"
    );

    expect_error(
        sign_with_session(&encrypted, &records, Network::MoneroStagenet),
        ShlosiloErrorKind::KeyImageRecordMismatch,
    );
}

#[test]
fn indexed_subaddress_tamper_is_rejected_without_artifact() {
    let encrypted = encrypted_with_mutation(|tx| {
        assert_eq!(tx.subaddr_indices.len(), 1);
        assert_eq!(tx.subaddr_indices[0], 0);
        tx.subaddr_indices[0] = 1;
    });
    let inspection = inspect_fixture(&encrypted);
    assert!(
        inspection.stagenet.is_ok(),
        "mutated fixture must still parse"
    );
    assert_eq!(inspection.facts.subaddr_account, 0);
    assert_eq!(inspection.facts.subaddr_indices, vec![1]);
    assert_eq!(
        inspection.facts.source_key_image,
        Err(ShlosiloErrorKind::EncodingInvalidFormat),
        "tampered subaddress index must reach and fail production input derivation"
    );

    expect_error(
        sign_with_session(&encrypted, &fixture_gap_records(), Network::MoneroStagenet),
        ShlosiloErrorKind::EncodingInvalidFormat,
    );
}
