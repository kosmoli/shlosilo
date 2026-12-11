//! Real wallet2 leg-3 transfer fixtures and the strict optional parser.
//!
//! The encrypted containers were produced on stagenet with the public lab
//! entropy `0x22 × 32`. Decryption derives the view key through `KeySession`,
//! matching the device path rather than embedding a copied key constant.
#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

use shlosilo::chain::xmr::output_export::{ExportedTransferDetail, ExportedTransferDetails};
use shlosilo::chain::xmr::unsigned_txset::{
    decrypt_unsigned_txset, deserialize_unsigned_tx, deserialize_unsigned_tx_with_transfers,
    serialize_unsigned_tx, TxConstructionData, TxDestinationEntry, TxSourceEntry, UnsignedTxPools,
};
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::types::{key_session::KeySession, SliceVec};

const NEVER_PAIRED: &[u8] = include_bytes!("fixtures/xmr_leg3_never_paired.bin");
const AFTER_PAIRING: &[u8] = include_bytes!("fixtures/xmr_leg3_after_pairing.bin");
const OFFSET8: &[u8] = include_bytes!("fixtures/xmr_leg3_offset8.bin");

const FIXTURES: [(&str, &[u8], u64, u64, usize); 3] = [
    ("never_paired", NEVER_PAIRED, 0, 14, 14),
    ("after_pairing", AFTER_PAIRING, 14, 14, 0),
    ("offset8", OFFSET8, 8, 10, 2),
];

struct Pools<'a> {
    txes: [Option<TxConstructionData<'a>>; 2],
    sources: [Option<TxSourceEntry>; 2],
    splitted_dsts: [TxDestinationEntry; 4],
    selected_transfers: [usize; 4],
    extra: [u8; 1024],
    dests: [TxDestinationEntry; 4],
    subaddr_indices: [u32; 4],
}

impl<'a> Pools<'a> {
    fn new() -> Self {
        Self {
            txes: [None, None],
            sources: [None, None],
            splitted_dsts: core::array::from_fn(|_| TxDestinationEntry::default()),
            selected_transfers: [0; 4],
            extra: [0; 1024],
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

fn details_pool() -> [ExportedTransferDetail; 16] {
    core::array::from_fn(|_| ExportedTransferDetail::default())
}

fn decrypt_fixture(encrypted: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab KeySession");
    decrypt_unsigned_txset(encrypted, session.monero().view_sk.expose())
        .expect("decrypt real wallet2 fixture with the derived view key")
}

fn txes_only_plain() -> zeroize::Zeroizing<Vec<u8>> {
    let plain = decrypt_fixture(NEVER_PAIRED);
    let mut pools = Pools::new();
    let lightweight = deserialize_unsigned_tx(&plain, pools.as_mut()).expect("lightweight parse");
    serialize_unsigned_tx(&lightweight)
}

#[test]
fn real_fixture_transfer_tuples_and_curve_points() {
    for &(name, encrypted, expected_offset, expected_size, expected_count) in &FIXTURES {
        let plain = decrypt_fixture(encrypted);
        let mut pools = Pools::new();
        let mut details = details_pool();
        let unsigned = deserialize_unsigned_tx_with_transfers(&plain, pools.as_mut(), &mut details)
            .unwrap_or_else(|err| panic!("{name}: strict parse failed: {err:?}"));
        assert_eq!(unsigned.txes.len(), 1, "{name}: transaction count");

        let transfers = unsigned.transfers.as_ref().expect("{name}: transfers");
        assert_eq!(
            (transfers.offset, transfers.size, transfers.details.len()),
            (expected_offset, expected_size, expected_count),
            "{name}: offset/total/count"
        );
        transfers
            .validate_curve_points()
            .unwrap_or_else(|err| panic!("{name}: invalid transfer curve point: {err:?}"));
    }
}

#[test]
fn lightweight_parser_ignores_remainder_and_returns_none() {
    let plain = decrypt_fixture(NEVER_PAIRED);
    let mut with_trailing_byte = plain.to_vec();
    with_trailing_byte.push(0x00);

    for bytes in [plain.as_slice(), with_trailing_byte.as_slice()] {
        let mut pools = Pools::new();
        let unsigned = deserialize_unsigned_tx(bytes, pools.as_mut()).expect("lightweight parse");
        assert_eq!(unsigned.txes.len(), 1);
        assert!(
            unsigned.transfers.is_none(),
            "review parser stays lightweight"
        );
    }
}

#[test]
fn strict_parser_accepts_absent_remainder_as_empty() {
    let txes_only = txes_only_plain();
    let mut pools = Pools::new();
    let mut details = details_pool();
    let unsigned = deserialize_unsigned_tx_with_transfers(&txes_only, pools.as_mut(), &mut details)
        .expect("txes-only test serializer remains compatible");
    let transfers = unsigned.transfers.expect("absent remainder is Some(empty)");
    assert_eq!((transfers.offset, transfers.size), (0, 0));
    assert!(transfers.details.is_empty());
}

#[test]
fn strict_parser_rejects_overflowing_transfer_varint() {
    let mut bytes = txes_only_plain().to_vec();
    bytes.extend_from_slice(&[0x80; 9]);
    bytes.push(0x02);
    let mut pools = Pools::new();
    let mut details = details_pool();
    let err =
        deserialize_unsigned_tx_with_transfers(&bytes, pools.as_mut(), &mut details).unwrap_err();
    assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn strict_parser_rejects_invalid_transfer_tuple_heads() {
    for head in [1u8, 2] {
        let mut bytes = txes_only_plain().to_vec();
        bytes.extend_from_slice(&[head, 0, 0, 0]);
        let mut pools = Pools::new();
        let mut details = details_pool();
        let err = deserialize_unsigned_tx_with_transfers(&bytes, pools.as_mut(), &mut details)
            .unwrap_err();
        assert_eq!(
            err.kind,
            ShlosiloErrorKind::EncodingInvalidFormat,
            "tuple head {head} must be refused"
        );
    }
}

#[test]
fn strict_parser_accepts_transfer_tuple_head_three() {
    let mut bytes = txes_only_plain().to_vec();
    bytes.extend_from_slice(&[3, 0, 0, 0]);
    let mut pools = Pools::new();
    let mut details = details_pool();
    let unsigned = deserialize_unsigned_tx_with_transfers(&bytes, pools.as_mut(), &mut details)
        .expect("tuple head 3 is the reference full form");
    let transfers = unsigned.transfers.expect("present transfers");
    assert_eq!((transfers.offset, transfers.size), (0, 0));
    assert!(transfers.details.is_empty());
}

#[test]
fn strict_parser_rejects_malformed_trailing_bytes() {
    for &(name, encrypted, ..) in &FIXTURES {
        let plain = decrypt_fixture(encrypted);
        let mut malformed = plain.to_vec();
        malformed.push(0x00);
        let mut pools = Pools::new();
        let mut details = details_pool();
        let err = deserialize_unsigned_tx_with_transfers(&malformed, pools.as_mut(), &mut details)
            .unwrap_err();
        assert_eq!(
            err.kind,
            ShlosiloErrorKind::EncodingInvalidFormat,
            "{name}: present transfers must exact-consume"
        );
    }
}

#[test]
fn strict_parser_rejects_invalid_curve_point() {
    let plain = decrypt_fixture(NEVER_PAIRED);
    let mut pools = Pools::new();
    let mut details = details_pool();
    let unsigned = deserialize_unsigned_tx_with_transfers(&plain, pools.as_mut(), &mut details)
        .expect("valid fixture");
    let pubkey = unsigned.transfers.as_ref().unwrap().details[0].pubkey;

    // The transfers segment is the suffix, so the last occurrence is in it.
    let pos = plain
        .windows(32)
        .rposition(|window| window == pubkey.as_slice())
        .expect("first transfer pubkey occurs in the fixture");
    let mut corrupted = plain.to_vec();
    corrupted[pos..pos + 32].fill(0xff);

    // The lightweight entry still ignores the same malformed remainder.
    let mut pools = Pools::new();
    let lightweight = deserialize_unsigned_tx(&corrupted, pools.as_mut())
        .expect("lightweight parser ignores transfer contents");
    assert!(lightweight.transfers.is_none());

    let mut pools = Pools::new();
    let mut details = details_pool();
    let err = deserialize_unsigned_tx_with_transfers(&corrupted, pools.as_mut(), &mut details)
        .unwrap_err();
    assert_eq!(err.kind, ShlosiloErrorKind::EncodingInvalidFormat);
}

#[test]
fn validate_curve_points_checks_pubkey_tx_pubkey_and_every_additional_key() {
    fn point(scalar: u64) -> [u8; 32] {
        (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
            * &curve25519_dalek::Scalar::from(scalar))
            .compress()
            .to_bytes()
    }

    let valid = ExportedTransferDetail {
        pubkey: point(1),
        tx_pubkey: point(2),
        additional_tx_keys: heapless::Vec::from_slice(&[
            zeroize::Zeroizing::new(point(3)),
            zeroize::Zeroizing::new(point(4)),
        ])
        .unwrap(),
        ..ExportedTransferDetail::default()
    };

    let assert_invalid = |detail: ExportedTransferDetail| {
        let mut slot = [ExportedTransferDetail::default()];
        let mut details = SliceVec::new(&mut slot);
        details.push(detail).unwrap();
        let transfers = ExportedTransferDetails {
            offset: 0,
            size: 1,
            tuple_form: true,
            details,
        };
        assert_eq!(
            transfers.validate_curve_points().unwrap_err().kind,
            ShlosiloErrorKind::EncodingInvalidFormat
        );
    };

    let mut bad = valid.clone();
    bad.pubkey = [0xff; 32];
    assert_invalid(bad);

    let mut bad = valid.clone();
    bad.tx_pubkey = [0xff; 32];
    assert_invalid(bad);

    for index in 0..valid.additional_tx_keys.len() {
        let mut bad = valid.clone();
        bad.additional_tx_keys[index] = zeroize::Zeroizing::new([0xff; 32]);
        assert_invalid(bad);
    }
}

#[test]
fn strict_parser_rejects_transfer_pool_overflow() {
    let plain = decrypt_fixture(NEVER_PAIRED);
    let mut pools = Pools::new();
    let mut details = details_pool();
    let err = deserialize_unsigned_tx_with_transfers(&plain, pools.as_mut(), &mut details[..13])
        .unwrap_err();
    assert_eq!(err.kind, ShlosiloErrorKind::BufferTooSmall);
}
