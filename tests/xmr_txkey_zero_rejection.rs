//! Legacy TxKey entry points must reject zero scalars instead of deriving a
//! zero transaction key. The convenience wrapper retries a zero draw; the
//! injected-r core returns EntropyInjectionInvalid before output derivation.

#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

use rand_chacha::rand_core::{CryptoRng, RngCore, SeedableRng};

const DEV_SPEND_SK: [u8; 32] = [
    0xd8, 0xcd, 0x34, 0xaf, 0xac, 0x38, 0xfe, 0x95, 0xa2, 0x04, 0x39, 0xc2, 0x73, 0x8c, 0xb5, 0xfa,
    0xc0, 0xad, 0x29, 0x97, 0xe8, 0x35, 0x16, 0x45, 0x4b, 0x70, 0x20, 0x33, 0xb3, 0xed, 0xa5, 0x03,
];
const DEV_VIEW_SK: [u8; 32] = [
    0xdd, 0x87, 0x2c, 0xe8, 0x67, 0x39, 0xd7, 0x8d, 0xf0, 0x71, 0xd7, 0xf9, 0xef, 0x72, 0x91, 0x3b,
    0xd5, 0xf3, 0xc2, 0xdb, 0x02, 0xcb, 0x55, 0x5c, 0x24, 0x4b, 0x07, 0x6e, 0xfa, 0x5a, 0x9a, 0x0f,
];

#[derive(Clone)]
struct ZeroFirstRng {
    inner: rand_chacha::ChaCha20Rng,
    calls: usize,
}

impl ZeroFirstRng {
    fn new() -> Self {
        Self {
            inner: rand_chacha::ChaCha20Rng::from_seed([0x42; 32]),
            calls: 0,
        }
    }
}

impl RngCore for ZeroFirstRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_le_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        if self.calls == 0 {
            dest.fill(0);
        } else {
            self.inner.fill_bytes(dest);
        }
        self.calls += 1;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_chacha::rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for ZeroFirstRng {}

#[test]
fn tx_key_zero_is_rejected_or_retried_at_both_public_entries() {
    use shlosilo::chain::xmr::tx_signer::{
        sign_tx_from_construction, sign_tx_from_construction_with_rngs,
    };
    use shlosilo::chain::xmr::unsigned_txset::{
        decrypt_unsigned_txset, deserialize_unsigned_tx, TxConstructionData, TxDestinationEntry,
        TxSourceEntry, UnsignedTxPools,
    };
    use shlosilo::error::ShlosiloErrorKind;

    let encrypted = include_bytes!("fixtures/unsigned_txset_2in_dev.bin");
    let plain = decrypt_unsigned_txset(encrypted, &DEV_VIEW_SK).expect("decrypt fixture");
    let mut txes = core::array::from_fn::<Option<TxConstructionData<'_>>, 8, _>(|_| None);
    let mut sources = core::array::from_fn::<Option<TxSourceEntry>, 32, _>(|_| None);
    let mut split =
        core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
    let mut selected = [0usize; 256];
    let mut extra = [0u8; 8192];
    let mut dests =
        core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
    let mut subaddr = [0u32; 256];
    let unsigned = deserialize_unsigned_tx(
        &plain,
        UnsignedTxPools {
            txes: &mut txes,
            sources: &mut sources,
            splitted_dsts: &mut split,
            selected_transfers: &mut selected,
            extra: &mut extra,
            dests: &mut dests,
            subaddr_indices: &mut subaddr,
        },
    )
    .expect("parse fixture");
    let tx = unsigned.txes.iter().flatten().next().expect("one tx");

    let zero_r = zeroize::Zeroizing::new([0u8; 32]);
    let mut bp = rand_chacha::ChaCha20Rng::from_seed([0xB1; 32]);
    let mut clsag = rand_chacha::ChaCha20Rng::from_seed([0xC1; 32]);
    let error = sign_tx_from_construction_with_rngs(
        tx,
        &DEV_SPEND_SK,
        &DEV_VIEW_SK,
        &zero_r,
        &mut bp,
        &mut clsag,
    )
    .unwrap_err();
    assert_eq!(error.kind, ShlosiloErrorKind::EntropyInjectionInvalid);

    let mut rng = ZeroFirstRng::new();
    let signed = sign_tx_from_construction(tx, &DEV_SPEND_SK, &DEV_VIEW_SK, &mut rng)
        .expect("zero-first TxKey draw must retry and sign");
    assert!(!signed.is_empty());
    assert!(rng.calls >= 2, "zero TxKey draw must be retried");
}
