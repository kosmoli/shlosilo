//! P6.6: build a signable 1-input XMR UR from the smoke test's existing idx12 mnemonic.
//! Measures BP+ peak heap on device; does not depend on env credentials.
//!
//! Also builds the DICE-wallet variant (`dice_xmr_ur_for_production_path`):
//! production images have no `entropy` console command (bench-only, audit
//! #17), so their session wallet is the built-in dice fixture
//! (flux/pico2/src/sign_smoke.rs::fixture_mnemonic). The production path can
//! only sign a fixture encrypted to THAT wallet - this test builds one,
//! mirroring the device's derivation exactly (same rolls -> create_account ->
//! from_indices -> restore_seed).
// Chain axis: this file drives the xmr surface; without that switch the
// API it uses does not exist.
#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

use rand_chacha::rand_core::SeedableRng;
use shlosilo::business::sign::SignInput;
use shlosilo::canonical::TailView;
use shlosilo::chain::xmr::signed_txset::encrypt_unsigned_txset;
use shlosilo::chain::xmr::transaction::bytes_to_monerod_scalar;
use shlosilo::chain::xmr::unsigned_txset::{
    serialize_unsigned_tx, MultisigKLRki, OutputEntry, RctConfig, TxConstructionData,
    TxDestinationEntry, TxSourceEntry, UnsignedTx,
};
use shlosilo::derivation::monero_reduce_scalar::{derive, MoneroPath};
use shlosilo::entropy::mnemonic::{Mnemonic, WordCount};
use shlosilo::network::Network;
use shlosilo::types::SecretBytes;
use shlosilo::ur::ur_encode::{encode, UrTypeTag, UR_PAYLOAD_MAX_LEN};

#[allow(dead_code)]
#[path = "common/capability_sign.rs"]
mod capability_sign;

fn sign_options() -> capability_sign::SignOptions<'static> {
    capability_sign::SignOptions {
        network: Network::MoneroMainnet,
        tail: TailView::CAKE,
        ki_records: &[],
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::XmrTxUnsigned)
    }
}

/// kept in sync with the forgebox-helloworld smoke `idx12` (entropy 0x11×16, a valid 12-word mnemonic).
const SMOKE_IDX12: [u16; 12] = [
    136, 1092, 546, 273, 136, 1092, 546, 273, 136, 1092, 546, 283,
];

fn point_of(n: u64) -> [u8; 32] {
    (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &curve25519_dalek::Scalar::from(n))
        .compress()
        .to_bytes()
}

fn owned_source_ring16(
    spend_sec: &[u8; 32],
    view_sec: &[u8; 32],
    amount: u64,
    real_mask: [u8; 32],
    tx_pub: [u8; 32],
) -> TxSourceEntry {
    use monero_ed25519::Commitment as MonCommitment;
    let key_offset =
        shlosilo::chain::xmr::subaddress::calc_output_key_offset(view_sec, &tx_pub, 0, 0, 0)
            .unwrap();
    let spend_scalar = curve25519_dalek::Scalar::from_bytes_mod_order(*spend_sec);
    let offset_scalar = curve25519_dalek::Scalar::from_bytes_mod_order(key_offset);
    let wallet_dest = (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE
        * &(spend_scalar + offset_scalar))
        .compress()
        .to_bytes();
    let c_real = MonCommitment::new(bytes_to_monerod_scalar(&real_mask), amount)
        .commit()
        .compress()
        .to_bytes();
    let mut outputs = heapless::Vec::new();
    outputs
        .push(OutputEntry {
            index: 0,
            dest: wallet_dest,
            mask: c_real,
        })
        .unwrap();
    for i in 1u64..16 {
        outputs
            .push(OutputEntry {
                index: i * 17,
                dest: point_of(100 + i),
                mask: point_of(200 + i),
            })
            .unwrap();
    }
    TxSourceEntry {
        outputs,
        real_output: 0,
        real_out_tx_key: tx_pub.into(),
        real_out_additional_tx_keys: heapless::Vec::new(),
        real_output_in_tx_index: 0,
        amount,
        rct: true,
        mask: SecretBytes::new(real_mask),
        multisig_kLRki: MultisigKLRki::new([0; 32], [0; 32], [0; 32], [0; 32]),
    }
}

/// Seed -> the encrypted unsigned txset + its UR, for the wallet `seed`.
/// Shared by the idx12 test and the dice-wallet (production-path) test.
fn build_fixture(seed: &[u8; 64]) -> (String, zeroize::Zeroizing<Vec<u8>>) {
    let kp = derive(seed, &MoneroPath::mainnet(0)).unwrap();
    let spend_sec =
        *shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes(kp.spend_priv()).expose();
    let view_sec =
        *shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes(kp.view_priv()).expose();

    let dest_pt = point_of(1);
    let change = main_dest(400, &spend_sec, &view_sec);
    let pay = dest(500, dest_pt);
    let mut f_src = [None; 1];
    let mut f_src_f = shlosilo::types::SliceVec::new(&mut f_src);
    f_src_f
        .push(Some(owned_source_ring16(
            &spend_sec,
            &view_sec,
            1000,
            [0x66u8; 32],
            point_of(5),
        )))
        .unwrap();
    let mut f_sd =
        core::array::from_fn::<TxDestinationEntry, 2, _>(|_| TxDestinationEntry::default());
    let mut f_sd_f = shlosilo::types::SliceVec::new(&mut f_sd);
    f_sd_f.push(change.clone()).unwrap();
    f_sd_f.push(pay.clone()).unwrap();
    let mut f_sel = [0usize; 1];
    let mut f_sel_f = shlosilo::types::SliceVec::new(&mut f_sel);
    f_sel_f.push(0usize).unwrap();
    let mut f_extra: [u8; 0] = [];
    let mut f_dests: [TxDestinationEntry; 0] = [];
    let mut f_sub: [u32; 0] = [];
    let mut f_txd = [None; 1];
    let mut f_txd_f = shlosilo::types::SliceVec::new(&mut f_txd);
    f_txd_f
        .push(Some(TxConstructionData {
            sources: f_src_f,
            change_dts: change.clone(),
            splitted_dsts: f_sd_f,
            selected_transfers: f_sel_f,
            extra: shlosilo::types::SliceVec::new(&mut f_extra),
            unlock_time: 0,
            use_rct: 1,
            rct_config: RctConfig {
                version: 0,
                range_proof_type: 3,
                bp_version: 4,
            },
            dests: shlosilo::types::SliceVec::new(&mut f_dests),
            subaddr_account: 0,
            subaddr_indices: shlosilo::types::SliceVec::new(&mut f_sub),
        }))
        .unwrap();
    let unsigned = UnsignedTx {
        txes: f_txd_f,
        transfers: None,
    };
    let plain = serialize_unsigned_tx(&unsigned);
    let mut enc_rng = rand_chacha::ChaCha20Rng::from_seed([0xABu8; 32]);
    let encrypted = encrypt_unsigned_txset(plain, &view_sec, &mut enc_rng).expect("encrypt");
    assert!(
        encrypted.len() <= UR_PAYLOAD_MAX_LEN,
        "encrypted {} > UR_PAYLOAD_MAX_LEN",
        encrypted.len()
    );

    let ur = encode(UrTypeTag::XmrTxUnsigned, &encrypted).expect("encode UR");
    assert!(
        ur.as_str().len() < 4096,
        "URI {} >= ffi 4096",
        ur.as_str().len()
    );
    assert!(ur.as_str().starts_with("ur:xmr-txunsigned/"));
    (ur.as_str().to_string(), encrypted)
}

fn seed_of(indices: &[u16; 12]) -> [u8; 64] {
    let m = Mnemonic::from_indices(indices, WordCount::Words12).expect("mnemonic");
    let mut seed = [0u8; 64];
    shlosilo::business::restore_seed::restore_seed(&m, &[], &mut seed).expect("restore");
    seed
}

fn smoke_seed() -> [u8; 64] {
    seed_of(&SMOKE_IDX12)
}

/// The built-in dice fixture, mirroring flux/pico2/src/sign_smoke.rs
/// (`fixture_rolls` + `fixture_mnemonic`): 64 x d6, [1..6] cycling.
fn dice_seed() -> [u8; 64] {
    let mut rolls = [0u8; 64];
    for (i, r) in rolls.iter_mut().enumerate() {
        *r = (i % 6 + 1) as u8;
    }
    let mut mnemonic_buf = [0u8; 24];
    shlosilo::business::create_account::create_account(
        WordCount::Words12,
        6,
        &rolls,
        b"",
        &mut mnemonic_buf,
    )
    .expect("create_account on the dice rolls");
    let mut indices = [0u16; 12];
    for (i, idx) in indices.iter_mut().enumerate() {
        *idx = u16::from_le_bytes([mnemonic_buf[i * 2], mnemonic_buf[i * 2 + 1]]);
    }
    assert_eq!(indices[0], 1565, "device smoke report word0");
    seed_of(&indices)
}

fn dest(amount: u64, pt: [u8; 32]) -> TxDestinationEntry {
    TxDestinationEntry {
        original: heapless::Vec::new(),
        amount,
        spend_public_key: pt,
        view_public_key: pt,
        is_subaddress: false,
        is_integrated: false,
    }
}

fn main_dest(amount: u64, spend_sec: &[u8; 32], view_sec: &[u8; 32]) -> TxDestinationEntry {
    TxDestinationEntry {
        original: heapless::Vec::new(),
        amount,
        spend_public_key: shlosilo::types::secret_scalar::SecretScalar::from_slice(spend_sec)
            .mul_basepoint(),
        view_public_key: shlosilo::types::secret_scalar::SecretScalar::from_slice(view_sec)
            .mul_basepoint(),
        is_subaddress: false,
        is_integrated: false,
    }
}

#[test]
fn idx12_xmr_ur_signs_and_fits_single_fragment() {
    let seed = smoke_seed();
    let (ur, encrypted) = build_fixture(&seed);

    let entropy = [0x77u8; 32];
    let mut out = vec![0u8; 16384];
    let n = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        &encrypted,
        &entropy,
        sign_options(),
        &mut out,
    )
    .expect("sign idx12 xmr");
    assert!(n > 64, "signed blob too small: {n}");

    std::fs::write("/tmp/xmr_smoke_ur.txt", &ur).expect("write ur");
    std::fs::write("/tmp/xmr_smoke_enc.bin", &encrypted).expect("write enc");
    // The host recomputation with the same fixed entropy the A/B uses; the
    // device blob (bench/xmr_sign.py) must match this byte-for-byte.
    std::fs::write("/tmp/xmr_host_signed.bin", &out[..n]).expect("write host signed");
    eprintln!(
        "XMR smoke UR: encrypted={} uri={} signed={}",
        encrypted.len(),
        ur.len(),
        n
    );
}

/// Production-path fixture: encrypted to the dice wallet, which is what a
/// production image signs with (no `entropy` command there). Feed
/// /tmp/xmr_dice_ur.txt to a production board and decrypt the fetched blob
/// with the dice view key (xmr_device_blob_verify::device_blob_decrypts_dice).
#[test]
fn dice_xmr_ur_for_production_path() {
    let seed = dice_seed();
    let (ur, encrypted) = build_fixture(&seed);

    // Sanity: the dice wallet must be able to sign its own fixture.
    let entropy = [0x77u8; 32];
    let mut out = vec![0u8; 16384];
    let n = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed },
        UrTypeTag::XmrTxUnsigned,
        &encrypted,
        &entropy,
        sign_options(),
        &mut out,
    )
    .expect("sign dice xmr");
    assert!(n > 64, "signed blob too small: {n}");

    std::fs::write("/tmp/xmr_dice_ur.txt", &ur).expect("write dice ur");
    std::fs::write("/tmp/xmr_dice_enc.bin", &encrypted).expect("write dice enc");
    eprintln!(
        "dice XMR UR: encrypted={} uri={} host-signed={}",
        encrypted.len(),
        ur.len(),
        n
    );
}

// ── Allocation pin (A4 pico2 leak, 2026-11-21) ──────────────────────────────
//
// pico2 builds `shlosilo` with `default-features = false, features = ["alloc-fallback"]`. On that
// face the BP+ generator tables are decompressed into leaked Vecs; the fallback is meant to be
// ONE-SHOT but never published its tables, so every sign re-ran the decompress and leaked another
// 2 x 163,840 B (measured on hardware with `alloctrace`: +327,680 B per XMR sign, linear).
//
// The pin does not compare a live-byte balance (that is skewed by buffers allocated before the
// window and freed inside it, e.g. the 2 MiB CN scratchpad). It counts the signature event instead:
// a single allocation of >= 160 KiB in the sign path IS the table decompress, so after the warm-up
// sign there must be NONE.
// The table vectors are exactly 163,840 B (1,024 points x 160 B extended coordinates); the CN
// scratchpad is 2 MiB and is legitimately allocated per sign, so the band is narrow on purpose.
const LEAK_BAND_LO: usize = 160_000;
const LEAK_BAND_HI: usize = 200_000;

static BIG_EVENTS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static COUNTING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

struct ProbeAlloc;

unsafe impl std::alloc::GlobalAlloc for ProbeAlloc {
    unsafe fn alloc(&self, l: std::alloc::Layout) -> *mut u8 {
        let p = unsafe { std::alloc::System.alloc(l) };
        if !p.is_null()
            && (LEAK_BAND_LO..LEAK_BAND_HI).contains(&l.size())
            && COUNTING.load(core::sync::atomic::Ordering::Relaxed)
        {
            BIG_EVENTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: std::alloc::Layout) {
        unsafe { std::alloc::System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: std::alloc::Layout, n: usize) -> *mut u8 {
        let q = unsafe { std::alloc::System.realloc(p, l, n) };
        if !q.is_null()
            && (LEAK_BAND_LO..LEAK_BAND_HI).contains(&n)
            && COUNTING.load(core::sync::atomic::Ordering::Relaxed)
        {
            BIG_EVENTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        q
    }
}
#[global_allocator]
static PROBE_ALLOC: ProbeAlloc = ProbeAlloc;

fn big_events() -> usize {
    BIG_EVENTS.load(core::sync::atomic::Ordering::Relaxed)
}

#[test]
fn xmr_sign_does_not_leak_generator_tables() {
    let seed = smoke_seed();
    let (_ur, encrypted) = build_fixture(&seed);
    let entropy = [0x77u8; 32];
    let mut out = vec![0u8; 16384];

    let mut sign_once = || -> usize {
        capability_sign::sign_with_options(
            SignInput::Seed { seed: &seed },
            UrTypeTag::XmrTxUnsigned,
            &encrypted,
            &entropy,
            sign_options(),
            &mut out,
        )
        .expect("sign")
    };

    let _ = sign_once(); // warm-up: the one-shot table decompress (and its retained 2 x 160 KiB)
    let _ = sign_once(); // second: the cache must serve this one (pre-fix it leaked again)

    COUNTING.store(true, core::sync::atomic::Ordering::Relaxed);
    let n2 = sign_once();
    let seen2 = big_events();
    let n3 = sign_once();
    let seen3 = big_events() - seen2;
    COUNTING.store(false, core::sync::atomic::Ordering::Relaxed);

    eprintln!(
        "PIN generator-table-size allocations ({LEAK_BAND_LO}..{LEAK_BAND_HI} B): sign2={seen2} \
         sign3={seen3} (signed {n2}/{n3} B)"
    );
    assert_eq!(
        seen2, 0,
        "a later XMR sign must not decompress the generator tables again (that is the 160 KiB leak)"
    );
    assert_eq!(seen3, 0, "and it must stay flat on further signs");
}
