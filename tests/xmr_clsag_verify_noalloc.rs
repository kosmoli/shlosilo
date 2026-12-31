#![cfg(feature = "chain-xmr")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

// Each integration target compiles this shared KAT module independently and
// uses a different subset of its constants and helpers.
#[allow(dead_code)]
#[path = "support/clsag_kat.rs"]
mod clsag_kat;

#[allow(dead_code)]
#[path = "support/xmr_fixture_keys.rs"]
mod xmr_fixture_keys;

struct CountingAllocator;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_ZEROED: AtomicUsize = AtomicUsize::new(0);
static REALLOCS: AtomicUsize = AtomicUsize::new(0);
static DEALLOCS: AtomicUsize = AtomicUsize::new(0);
static MEASURE_SERIAL: Mutex<()> = Mutex::new(());

thread_local! {
    static MEASURING: Cell<bool> = const { Cell::new(false) };
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = MEASURING.try_with(|measuring| {
            if measuring.get() {
                ALLOCS.fetch_add(1, Ordering::Relaxed);
            }
        });
        System.alloc(layout)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let _ = MEASURING.try_with(|measuring| {
            if measuring.get() {
                ALLOC_ZEROED.fetch_add(1, Ordering::Relaxed);
            }
        });
        System.alloc_zeroed(layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let _ = MEASURING.try_with(|measuring| {
            if measuring.get() {
                REALLOCS.fetch_add(1, Ordering::Relaxed);
            }
        });
        System.realloc(ptr, layout, new_size)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let _ = MEASURING.try_with(|measuring| {
            if measuring.get() {
                DEALLOCS.fetch_add(1, Ordering::Relaxed);
            }
        });
        System.dealloc(ptr, layout);
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[derive(Default, Debug)]
struct AllocationCounts {
    alloc: usize,
    alloc_zeroed: usize,
    realloc: usize,
    dealloc: usize,
}

impl AllocationCounts {
    fn is_zero(&self) -> bool {
        self.alloc == 0 && self.alloc_zeroed == 0 && self.realloc == 0 && self.dealloc == 0
    }
}

struct MeasuringGuard;

impl Drop for MeasuringGuard {
    fn drop(&mut self) {
        let _ = MEASURING.try_with(|measuring| measuring.set(false));
    }
}

fn measured<T>(f: impl FnOnce() -> T) -> (T, AllocationCounts) {
    let _guard = MEASURE_SERIAL
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    ALLOCS.store(0, Ordering::Relaxed);
    ALLOC_ZEROED.store(0, Ordering::Relaxed);
    REALLOCS.store(0, Ordering::Relaxed);
    DEALLOCS.store(0, Ordering::Relaxed);
    let _ = MEASURING.try_with(|measuring| measuring.set(true));
    let _reset = MeasuringGuard;
    let result = f();
    let counts = AllocationCounts {
        alloc: ALLOCS.load(Ordering::Relaxed),
        alloc_zeroed: ALLOC_ZEROED.load(Ordering::Relaxed),
        realloc: REALLOCS.load(Ordering::Relaxed),
        dealloc: DEALLOCS.load(Ordering::Relaxed),
    };
    (result, counts)
}

use rand_chacha::rand_core::SeedableRng;
use shlosilo::chain::xmr::{clsag, reduce_scalar};
use shlosilo::curve25519_dalek;
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::monero_ed25519::{Commitment, CompressedPoint, Scalar};

#[derive(Clone)]
struct Fixture {
    ring: Vec<(CompressedPoint, CompressedPoint)>,
    proof: Vec<u8>,
    key_image: [u8; 32],
    pseudo_out: [u8; 32],
    msg_hash: [u8; 32],
}

fn fixture() -> Fixture {
    let real_sk = [1u8; 32];
    let decoy_sk = [2u8; 32];
    let real_mask = [3u8; 32];
    let decoy_mask = [4u8; 32];
    let pseudo_mask = [5u8; 32];
    let msg_hash = [6u8; 32];
    let real_sk_dalek = reduce_scalar::reduce_scalar_to_dalek(&real_sk);
    let decoy_sk_dalek = reduce_scalar::reduce_scalar_to_dalek(&decoy_sk);
    let real_pub = CompressedPoint::from(
        (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &real_sk_dalek)
            .compress()
            .to_bytes(),
    );
    let decoy_pub = CompressedPoint::from(
        (curve25519_dalek::constants::ED25519_BASEPOINT_TABLE * &decoy_sk_dalek)
            .compress()
            .to_bytes(),
    );
    let real_commit = Commitment::new(
        Scalar::from(reduce_scalar::reduce_scalar_to_dalek(&real_mask)),
        100,
    );
    let decoy_commit = Commitment::new(
        Scalar::from(reduce_scalar::reduce_scalar_to_dalek(&decoy_mask)),
        200,
    );
    let ring = vec![
        (real_pub, real_commit.commit().compress().to_bytes().into()),
        (
            decoy_pub,
            decoy_commit.commit().compress().to_bytes().into(),
        ),
    ];
    let mut rng = rand_chacha::ChaCha20Rng::from_seed([0x42; 32]);
    let (proof, key_image, pseudo_out) = clsag::sign(
        &real_sk,
        &ring,
        0,
        &real_mask,
        100,
        &pseudo_mask,
        &msg_hash,
        &mut rng,
    )
    .expect("fixed CLSAG fixture must sign");
    Fixture {
        ring,
        proof: proof.to_bytes().to_vec(),
        key_image: key_image.to_bytes(),
        pseudo_out,
        msg_hash,
    }
}

fn verify(
    fixture: &Fixture,
    proof_record: &[u8],
    scratch: &mut curve25519_dalek::scratch::StrausScratch,
) -> Result<(), ShlosiloError> {
    clsag::verify_with_scratch(
        &fixture.ring,
        &fixture.key_image,
        &fixture.pseudo_out,
        &fixture.msg_hash,
        proof_record,
        scratch,
    )
}

#[test]
fn valid_record_verifies() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    verify(&fixture, &fixture.proof, &mut scratch).expect("valid record must verify");
}

#[test]
fn record_length_mismatch_rejected() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut short = fixture.proof.clone();
    short.pop();
    assert_eq!(
        verify(&fixture, &short, &mut scratch).unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
}

#[test]
fn record_prefix_mismatch_rejected() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut record = fixture.proof.clone();
    record[0] ^= 1;
    assert_eq!(
        verify(&fixture, &record, &mut scratch).unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
}

#[test]
fn noncanonical_scalar_rejected() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut record = fixture.proof.clone();
    record[32..64].copy_from_slice(&[
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ]);
    assert_eq!(
        verify(&fixture, &record, &mut scratch).unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
}

#[test]
fn trailing_byte_rejected() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut record = fixture.proof.clone();
    record.push(0);
    assert_eq!(
        verify(&fixture, &record, &mut scratch).unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
}

#[test]
fn scratch_too_small_returns_buffer_too_small() {
    let fixture = fixture();
    let mut storage = [0u8; curve25519_dalek::scratch::StrausScratch::storage_bytes(2)];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 2).unwrap();
    assert_eq!(
        verify(&fixture, &fixture.proof, &mut scratch)
            .unwrap_err()
            .kind,
        ShlosiloErrorKind::BufferTooSmall
    );
}

#[cfg(feature = "alloc-fallback")]
fn trezor_fixture(
    ring: &[[&str; 2]],
    msg: &str,
    cout: &str,
    s_i: &str,
    s_d: &str,
    sc1: &str,
    ss: &[&str],
) -> Fixture {
    Fixture {
        ring: clsag_kat::clsag_ring(ring),
        proof: clsag_kat::clsag_record(cout, ss, sc1, s_d),
        key_image: clsag_kat::hex_bytes(s_i),
        pseudo_out: clsag_kat::hex_bytes(cout),
        msg_hash: clsag_kat::hex_bytes(msg),
    }
}

#[cfg(feature = "alloc-fallback")]
fn trezor_vectors() -> [Fixture; 2] {
    [
        trezor_fixture(
            &clsag_kat::CLSAG_01_RING,
            clsag_kat::CLSAG_01_MSG,
            clsag_kat::CLSAG_01_COUT,
            clsag_kat::CLSAG_01_SI,
            clsag_kat::CLSAG_01_SD,
            clsag_kat::CLSAG_01_SC1,
            &clsag_kat::CLSAG_01_SS,
        ),
        trezor_fixture(
            &clsag_kat::CLSAG_02_RING,
            clsag_kat::CLSAG_02_MSG,
            clsag_kat::CLSAG_02_COUT,
            clsag_kat::CLSAG_02_SI,
            clsag_kat::CLSAG_02_SD,
            clsag_kat::CLSAG_02_SC1,
            &clsag_kat::CLSAG_02_SS,
        ),
    ]
}

#[cfg(feature = "alloc-fallback")]
fn record_for_ring_len(fixture: &Fixture, ring_len: usize) -> Vec<u8> {
    let c1_offset = 32 + fixture.ring.len() * 32;
    assert_eq!(fixture.proof.len(), c1_offset + 64);
    let mut record = Vec::with_capacity(32 + ring_len * 32 + 64);
    record.extend_from_slice(&fixture.pseudo_out);
    let s0 = &fixture.proof[32..64];
    for _ in 0..ring_len {
        record.extend_from_slice(s0);
    }
    record.extend_from_slice(&fixture.proof[c1_offset..]);
    record
}

#[cfg(feature = "alloc-fallback")]
fn verify_both(fixture: &Fixture) -> (Result<(), ShlosiloError>, Result<(), ShlosiloError>) {
    let mut storage = [0u8; curve25519_dalek::scratch::StrausScratch::storage_bytes(3)];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    (
        clsag::verify(
            &fixture.ring,
            &fixture.key_image,
            &fixture.pseudo_out,
            &fixture.msg_hash,
            &fixture.proof,
        ),
        verify(fixture, &fixture.proof, &mut scratch),
    )
}

#[cfg(feature = "alloc-fallback")]
fn assert_verifiers_reject(fixture: &Fixture, field: &str) {
    let (alloc, scratch) = verify_both(fixture);
    let alloc_kind = alloc.unwrap_err();
    assert_eq!(
        alloc_kind.kind,
        ShlosiloErrorKind::EncodingInvalidFormat,
        "alloc verifier must reject {field}"
    );
    assert_eq!(
        scratch.unwrap_err().kind,
        alloc_kind.kind,
        "verifiers must agree on the error kind for {field}"
    );
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn alloc_and_scratch_verifiers_agree_on_valid_vectors() {
    for (index, fixture) in trezor_vectors().iter().enumerate() {
        let (alloc, scratch) = verify_both(fixture);
        alloc.unwrap_or_else(|error| {
            panic!(
                "alloc verifier rejected Trezor CLSAG KAT {}: {error:?}",
                index + 1
            )
        });
        scratch.unwrap_or_else(|error| {
            panic!(
                "scratch verifier rejected Trezor CLSAG KAT {}: {error:?}",
                index + 1
            )
        });
    }
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn alloc_and_scratch_verifiers_reject_same_mutations() {
    for fixture in trezor_vectors() {
        for index in 0..fixture.ring.len() {
            let mut mutated = fixture.clone();
            let dst = 32 + index * 32;
            let src = 32 + ((index + 1) % fixture.ring.len()) * 32;
            assert_ne!(
                &fixture.proof[dst..dst + 32],
                &fixture.proof[src..src + 32],
                "s[{index}] mutation must change the field"
            );
            let mut replacement = [0u8; 32];
            replacement.copy_from_slice(&fixture.proof[src..src + 32]);
            mutated.proof[dst..dst + 32].copy_from_slice(&replacement);
            let field = format!("s[{index}]");
            assert_verifiers_reject(&mutated, &field);
        }

        let mut mutated = fixture.clone();
        let c1_offset = 32 + fixture.ring.len() * 32;
        assert_ne!(
            &fixture.proof[c1_offset..c1_offset + 32],
            &fixture.proof[32..64],
            "c1 mutation must change the field"
        );
        let mut replacement = [0u8; 32];
        replacement.copy_from_slice(&fixture.proof[32..64]);
        mutated.proof[c1_offset..c1_offset + 32].copy_from_slice(&replacement);
        assert_verifiers_reject(&mutated, "c1");

        let mut mutated = fixture.clone();
        let d_offset = fixture.proof.len() - 32;
        let replacement = fixture.ring[0].1.to_bytes();
        assert_ne!(
            &fixture.proof[d_offset..],
            &replacement,
            "D mutation must change the field"
        );
        mutated.proof[d_offset..].copy_from_slice(&replacement);
        assert_verifiers_reject(&mutated, "D");

        let mut mutated = fixture.clone();
        assert_ne!(
            fixture.key_image, fixture.pseudo_out,
            "key image mutation must change the field"
        );
        mutated.key_image = fixture.pseudo_out;
        assert_verifiers_reject(&mutated, "key image");

        let mut mutated = fixture.clone();
        let replacement = fixture.ring[0].1.to_bytes();
        assert_ne!(
            fixture.pseudo_out, replacement,
            "pseudo-output mutation must change the field"
        );
        mutated.pseudo_out = replacement;
        mutated.proof[..32].copy_from_slice(&replacement);
        assert_verifiers_reject(&mutated, "pseudo-output");

        let mut mutated = fixture.clone();
        mutated.msg_hash[0] ^= 1;
        assert_verifiers_reject(&mutated, "message");

        let mut mutated = fixture.clone();
        assert_ne!(
            fixture.ring[0].0, fixture.ring[1].0,
            "ring destination mutation must change the field"
        );
        mutated.ring[0].0 = fixture.ring[1].0;
        assert_verifiers_reject(&mutated, "ring destination");

        let mut mutated = fixture.clone();
        assert_ne!(
            fixture.ring[0].1, fixture.ring[1].1,
            "ring commitment mutation must change the field"
        );
        mutated.ring[0].1 = fixture.ring[1].1;
        assert_verifiers_reject(&mutated, "ring commitment");
    }
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn empty_ring_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    fixture.proof = record_for_ring_len(&fixture, 0);
    fixture.ring.clear();
    assert_eq!(fixture.proof.len(), 96);
    assert_verifiers_reject(&fixture, "empty ring");
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn ring_over_cap_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    fixture.proof = record_for_ring_len(&fixture, 17);
    let member = fixture.ring[0];
    fixture.ring.resize(17, member);
    assert_eq!(fixture.ring.len(), 17);
    assert_eq!(fixture.proof.len(), 640);
    assert_verifiers_reject(&fixture, "17-member ring");
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn identity_key_image_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    fixture.key_image = identity;
    assert_verifiers_reject(&fixture, "identity key image");
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn torsion_key_image_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    fixture.key_image = [0u8; 32];
    assert_verifiers_reject(&fixture, "all-zero torsion key image");
}

#[test]
#[cfg(feature = "alloc-fallback")]
fn identity_d_rejected() {
    let mut fixture = trezor_vectors()[0].clone();
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let d_offset = fixture.proof.len() - 32;
    fixture.proof[d_offset..].copy_from_slice(&identity);
    assert_verifiers_reject(&fixture, "identity D");
}

#[test]
fn probe_fixture_verifies() {
    let fixture = include_bytes!("../probes/noalloc/fixtures/clsag_01.bin");
    assert_eq!(fixture.len(), 1248);
    let (ring_bytes, rest) = fixture.split_at(11 * 64);
    let ring: Vec<(CompressedPoint, CompressedPoint)> = ring_bytes
        .as_chunks::<64>()
        .0
        .iter()
        .map(|row| {
            let dest: [u8; 32] = row[..32].try_into().unwrap();
            let commitment: [u8; 32] = row[32..].try_into().unwrap();
            (
                CompressedPoint::from(dest),
                CompressedPoint::from(commitment),
            )
        })
        .collect();
    assert_eq!(ring.len(), 11);
    let key_image: &[u8; 32] = rest[..32].try_into().unwrap();
    let pseudo_out: &[u8; 32] = rest[32..64].try_into().unwrap();
    let msg_hash: &[u8; 32] = rest[64..96].try_into().unwrap();
    let proof = &rest[96..];
    assert_eq!(proof.len(), 448);
    let mut storage = [0u8; curve25519_dalek::scratch::StrausScratch::storage_bytes(12)];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 12).unwrap();
    clsag::verify_with_scratch(&ring, key_image, pseudo_out, msg_hash, proof, &mut scratch)
        .expect("probe fixture must verify");
}

#[test]
fn allocation_counter_observes_alloc() {
    let layout = Layout::from_size_align(32, 8).unwrap();
    let (_, counts) = measured(|| unsafe {
        let pointer = std::alloc::alloc(layout);
        assert!(!pointer.is_null());
        std::ptr::write_volatile(pointer, 0x5a);
        assert_eq!(std::ptr::read_volatile(pointer), 0x5a);
        std::hint::black_box(pointer);
        std::alloc::dealloc(pointer, layout);
    });
    assert!(counts.alloc > 0, "alloc hook must fire: {counts:?}");
    assert!(counts.dealloc > 0, "dealloc hook must fire: {counts:?}");
}

#[test]
fn allocation_counter_observes_alloc_zeroed() {
    let layout = Layout::from_size_align(32, 8).unwrap();
    let (_, counts) = measured(|| unsafe {
        let pointer = std::alloc::alloc_zeroed(layout);
        assert!(!pointer.is_null());
        assert_eq!(std::ptr::read_volatile(pointer), 0);
        std::hint::black_box(pointer);
        std::alloc::dealloc(pointer, layout);
    });
    assert!(
        counts.alloc_zeroed > 0,
        "alloc_zeroed hook must fire: {counts:?}"
    );
    assert!(counts.dealloc > 0, "dealloc hook must fire: {counts:?}");
}

#[test]
fn allocation_counter_observes_realloc() {
    let layout = Layout::from_size_align(32, 8).unwrap();
    let (_, counts) = measured(|| unsafe {
        let pointer = std::alloc::alloc(layout);
        assert!(!pointer.is_null());
        let pointer = std::alloc::realloc(pointer, layout, 4096);
        assert!(!pointer.is_null());
        std::ptr::write_volatile(pointer, 0x6b);
        assert_eq!(std::ptr::read_volatile(pointer), 0x6b);
        std::hint::black_box(pointer);
        std::alloc::dealloc(pointer, Layout::from_size_align(4096, 8).unwrap());
    });
    assert!(counts.realloc > 0, "realloc hook must fire: {counts:?}");
    assert!(counts.dealloc > 0, "dealloc hook must fire: {counts:?}");
}

#[test]
fn valid_verify_zero_alloc() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let (result, counts) = measured(|| verify(&fixture, &fixture.proof, &mut scratch));
    result.expect("valid record must verify");
    assert!(counts.is_zero(), "valid verify allocated: {counts:?}");
}

#[test]
fn invalid_scalar_zero_alloc() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut record = fixture.proof.clone();
    record[32..64].copy_from_slice(&[
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ]);
    let (result, counts) = measured(|| verify(&fixture, &record, &mut scratch));
    assert_eq!(
        result.unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
    assert!(
        counts.is_zero(),
        "invalid scalar path allocated: {counts:?}"
    );
}

#[test]
fn short_record_zero_alloc() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut record = fixture.proof.clone();
    record.pop();
    let (result, counts) = measured(|| verify(&fixture, &record, &mut scratch));
    assert_eq!(
        result.unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
    assert!(counts.is_zero(), "short-record path allocated: {counts:?}");
}

#[test]
fn trailing_record_zero_alloc() {
    let fixture = fixture();
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let mut record = fixture.proof.clone();
    record.push(0);
    let (result, counts) = measured(|| verify(&fixture, &record, &mut scratch));
    assert_eq!(
        result.unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
    assert!(
        counts.is_zero(),
        "trailing-record path allocated: {counts:?}"
    );
}

#[test]
fn wrong_key_image_zero_alloc() {
    let mut fixture = fixture();
    fixture.key_image = [0xAA; 32];
    let mut storage = [0u8; 8512];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 3).unwrap();
    let (result, counts) = measured(|| verify(&fixture, &fixture.proof, &mut scratch));
    assert_eq!(
        result.unwrap_err().kind,
        ShlosiloErrorKind::EncodingInvalidFormat
    );
    assert!(
        counts.is_zero(),
        "wrong-key-image path allocated: {counts:?}"
    );
}

#[test]
fn scratch_too_small_zero_alloc() {
    let fixture = fixture();
    let mut storage = [0u8; curve25519_dalek::scratch::StrausScratch::storage_bytes(2)];
    let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, 2).unwrap();
    let (result, counts) = measured(|| verify(&fixture, &fixture.proof, &mut scratch));
    assert_eq!(result.unwrap_err().kind, ShlosiloErrorKind::BufferTooSmall);
    assert!(
        counts.is_zero(),
        "scratch-capacity path allocated: {counts:?}"
    );
}

#[cfg(feature = "alloc-fallback")]
fn check_real_construction(
    plain: &[u8],
    spend_sk: &[u8; 32],
    view_sk: &[u8; 32],
    expected_inputs: usize,
) {
    use shlosilo::chain::xmr::subaddress::{
        derive_input_from_source_owned, derive_input_spend_key,
    };
    use shlosilo::chain::xmr::unsigned_txset::{
        deserialize_unsigned_tx, TxConstructionData, TxDestinationEntry, TxSourceEntry,
        UnsignedTxPools,
    };

    let mut p_txes = core::array::from_fn::<Option<TxConstructionData<'_>>, 8, _>(|_| None);
    let mut p_src = core::array::from_fn::<Option<TxSourceEntry>, 32, _>(|_| None);
    let mut p_sd =
        core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
    let mut p_sel = [0usize; 256];
    let mut p_ex = [0u8; 8192];
    let mut p_de =
        core::array::from_fn::<TxDestinationEntry, 64, _>(|_| TxDestinationEntry::default());
    let mut p_su = [0u32; 256];
    let unsigned = deserialize_unsigned_tx(
        plain,
        UnsignedTxPools {
            txes: &mut p_txes,
            sources: &mut p_src,
            splitted_dsts: &mut p_sd,
            selected_transfers: &mut p_sel,
            extra: &mut p_ex,
            dests: &mut p_de,
            subaddr_indices: &mut p_su,
        },
    )
    .expect("parse real construction fixture");
    assert_eq!(unsigned.txes.iter().flatten().count(), 1);
    let tx = unsigned.txes.iter().flatten().next().unwrap();
    assert_eq!(tx.sources.iter().flatten().count(), expected_inputs);

    for (input_index, source) in tx.sources.iter().flatten().enumerate() {
        let (expected_key_image, key_offset) = derive_input_from_source_owned(
            view_sk,
            spend_sk,
            source,
            tx.subaddr_account,
            &tx.subaddr_indices,
        )
        .expect("derive construction input");
        let input_sk = derive_input_spend_key(spend_sk, key_offset.expose())
            .expect("derive one-time input spend key");
        let ring: Vec<(CompressedPoint, CompressedPoint)> = source
            .outputs
            .iter()
            .map(|output| {
                (
                    CompressedPoint::from(output.dest),
                    CompressedPoint::from(output.mask),
                )
            })
            .collect();
        let real_index = u8::try_from(source.real_output).expect("real output index fits u8");
        let real_mask = source.mask.expose();
        let pseudo_mask = [0x42u8; 32];
        let msg_hash = [0x99u8; 32];
        assert_ne!(real_mask, &pseudo_mask);

        let mut raw_rng = rand_chacha::ChaCha20Rng::from_seed([0xA5; 32]);
        let (raw_proof, raw_key_image, raw_pseudo_out) = clsag::sign(
            input_sk.expose(),
            &ring,
            real_index,
            real_mask,
            source.amount,
            &pseudo_mask,
            &msg_hash,
            &mut raw_rng,
        )
        .expect("raw real-fixture sign");
        assert_eq!(raw_key_image.to_bytes(), expected_key_image);

        let capacity = ring.len() + 1;
        let mut storage =
            vec![0u8; curve25519_dalek::scratch::StrausScratch::storage_bytes(capacity)];
        let mut scratch = curve25519_dalek::scratch::StrausScratch::new(&mut storage, capacity)
            .expect("real-fixture scratch");
        let mut checked_rng = rand_chacha::ChaCha20Rng::from_seed([0xA5; 32]);
        let (checked_proof, checked_key_image, checked_pseudo_out) = clsag::sign_and_verify(
            input_sk.expose(),
            &ring,
            real_index,
            real_mask,
            source.amount,
            &pseudo_mask,
            &msg_hash,
            &expected_key_image,
            &mut scratch,
            &mut checked_rng,
        )
        .expect("checked real-fixture sign");
        assert_eq!(checked_proof.to_bytes(), raw_proof.to_bytes());
        assert_eq!(checked_key_image.to_bytes(), raw_key_image.to_bytes());
        assert_eq!(checked_pseudo_out, raw_pseudo_out);
        assert_eq!(checked_key_image.to_bytes(), expected_key_image);
        clsag::verify_with_scratch(
            &ring,
            &expected_key_image,
            &checked_pseudo_out,
            &msg_hash,
            checked_proof.to_bytes(),
            &mut scratch,
        )
        .expect("verify checked real-fixture proof");
        eprintln!(
            "real_fixture input={} ring={} proof_len={} key_image={}",
            input_index + 1,
            ring.len(),
            checked_proof.to_bytes().len(),
            hex(&expected_key_image)
        );
    }
}

#[cfg(feature = "alloc-fallback")]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn real_fixture_1in_sign_and_verify() {
    let encrypted = include_bytes!("fixtures/unsigned_txset_1in_fresh.bin");
    let plain = shlosilo::chain::xmr::unsigned_txset::decrypt_unsigned_txset(
        encrypted,
        &xmr_fixture_keys::DEV_VIEW_SK,
    )
    .expect("decrypt 1-input fixture");
    check_real_construction(
        &plain,
        &xmr_fixture_keys::DEV_SPEND_SK,
        &xmr_fixture_keys::DEV_VIEW_SK,
        1,
    );
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn real_fixture_2in_sign_and_verify() {
    let encrypted = include_bytes!("fixtures/unsigned_txset_2in_dev.bin");
    let plain = shlosilo::chain::xmr::unsigned_txset::decrypt_unsigned_txset(
        encrypted,
        &xmr_fixture_keys::DEV_VIEW_SK,
    )
    .expect("decrypt 2-input fixture");
    check_real_construction(
        &plain,
        &xmr_fixture_keys::DEV_SPEND_SK,
        &xmr_fixture_keys::DEV_VIEW_SK,
        2,
    );
}

#[cfg(feature = "alloc-fallback")]
#[test]
fn real_fixture_4in_sign_and_verify() {
    let construction = include_bytes!("fixtures/xmr_construction_unsorted_1023.bin");
    let mut wire = vec![0x02u8, 0x01u8];
    wire.extend_from_slice(construction);
    check_real_construction(
        &wire,
        &xmr_fixture_keys::TEST2_SPEND_SK,
        &xmr_fixture_keys::TEST2_VIEW_SK,
        4,
    );
}
