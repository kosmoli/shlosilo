//! Manual host benchmark for the CLSAG alloc/scratch verifier path.
//!
//! The fixture secrets are synthetic and deterministic. Preflight proof
//! verification, KAT self-checks, fixture generation, scratch construction,
//! RNG construction, and artifact hashing all happen outside the measured
//! windows. Verify-only and sign+verify intentionally time verification.
//!
//! Arm totals are sums of per-input elapsed times, not whole-loop wall-clock.
//! p95 uses nearest-rank; stdev is population stdev. Arms run in fixed order.

#![cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]

use std::env;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::hint::black_box;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use sha2::{Digest, Sha256};
use shlosilo::chain::xmr::clsag;
use shlosilo::curve25519_dalek;
use shlosilo::curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use shlosilo::curve25519_dalek::scratch::StrausScratch;
use shlosilo::monero_ed25519::{Commitment, CompressedPoint, Scalar};
use zeroize::Zeroizing;

#[path = "support/clsag_kat.rs"]
mod clsag_kat;

const DEFAULT_SEED: u64 = 0x434c_5341_475f_5631;
const DEFAULT_SAMPLES: usize = 30;
const WARMUP: usize = 3;
const FIXTURE_HASH_DOMAIN: &[u8] = b"shlosilo/clsag-verify-bench-fixture/v1\0";

type Signed = (clsag::ClsagProof, clsag::KeyImage, [u8; 32]);

struct Config {
    ring: usize,
    inputs: usize,
    samples: usize,
    seed: u64,
    out: Option<PathBuf>,
}

impl Config {
    fn from_env() -> Self {
        let ring = required_usize("CLSAG_BENCH_RING");
        if !matches!(ring, 2 | 8 | 16) {
            panic!("CLSAG_BENCH_RING must be one of 2, 8, 16");
        }

        let inputs = required_usize("CLSAG_BENCH_INPUTS");
        if !matches!(inputs, 1 | 2 | 4) {
            panic!("CLSAG_BENCH_INPUTS must be one of 1, 2, 4");
        }

        let samples = match env::var("CLSAG_BENCH_SAMPLES") {
            Ok(value) => value
                .parse::<usize>()
                .unwrap_or_else(|_| panic!("CLSAG_BENCH_SAMPLES must be an integer")),
            Err(env::VarError::NotPresent) => DEFAULT_SAMPLES,
            Err(env::VarError::NotUnicode(_)) => {
                panic!("CLSAG_BENCH_SAMPLES must be valid UTF-8")
            }
        };
        if samples < 30 {
            panic!("CLSAG_BENCH_SAMPLES must be at least 30");
        }

        let seed = match env::var("CLSAG_BENCH_SEED") {
            Ok(value) => parse_seed(&value),
            Err(env::VarError::NotPresent) => DEFAULT_SEED,
            Err(env::VarError::NotUnicode(_)) => panic!("CLSAG_BENCH_SEED must be valid UTF-8"),
        };

        let out = env::var_os("CLSAG_BENCH_OUT").map(PathBuf::from);
        if let Some(path) = &out {
            if let Some(extension) = path.extension() {
                let extension = extension
                    .to_str()
                    .unwrap_or_else(|| panic!("CLSAG_BENCH_OUT extension must be UTF-8"));
                if !extension.eq_ignore_ascii_case("json") && !extension.eq_ignore_ascii_case("csv")
                {
                    panic!("CLSAG_BENCH_OUT must end in .json or .csv, or have no extension");
                }
            }
        }

        Self {
            ring,
            inputs,
            samples,
            seed,
            out,
        }
    }
}

fn required_usize(name: &str) -> usize {
    env::var(name)
        .unwrap_or_else(|_| panic!("{name} is required"))
        .parse()
        .unwrap_or_else(|_| panic!("{name} must be an integer"))
}

fn parse_seed(value: &str) -> u64 {
    let (digits, radix) = match value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        Some(digits) => (digits, 16),
        None => (value, 10),
    };
    u64::from_str_radix(digits, radix).unwrap_or_else(|_| panic!("CLSAG_BENCH_SEED must be a u64"))
}

#[derive(Clone)]
struct PublicFixture {
    ring: Vec<(CompressedPoint, CompressedPoint)>,
    proof: Vec<u8>,
    key_image: [u8; 32],
    pseudo_out: [u8; 32],
    msg_hash: [u8; 32],
    amount: u64,
}

struct BenchInput {
    public: PublicFixture,
    spend_key: Zeroizing<[u8; 32]>,
    real_mask: Zeroizing<[u8; 32]>,
    pseudo_mask: Zeroizing<[u8; 32]>,
    sign_seed: [u8; 32],
}

fn derived_seed(domain: &[u8], seed: u64, index: usize) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(seed.to_le_bytes());
    hash.update((index as u64).to_le_bytes());
    hash.finalize().into()
}

fn random_scalar_bytes(rng: &mut ChaCha20Rng) -> Zeroizing<[u8; 32]> {
    let scalar = Scalar::random(rng);
    let dalek: curve25519_dalek::Scalar = scalar.into();
    Zeroizing::new(dalek.to_bytes())
}

fn canonical_scalar(bytes: &[u8; 32]) -> Scalar {
    Scalar::from(
        curve25519_dalek::Scalar::from_canonical_bytes(*bytes)
            .expect("benchmark scalar must be canonical"),
    )
}

fn public_key(secret_key: &[u8; 32]) -> CompressedPoint {
    let scalar = curve25519_dalek::Scalar::from_canonical_bytes(*secret_key)
        .expect("benchmark secret key must be canonical");
    CompressedPoint::from((ED25519_BASEPOINT_TABLE * &scalar).compress().to_bytes())
}

fn commitment(mask: &[u8; 32], amount: u64) -> CompressedPoint {
    Commitment::new(canonical_scalar(mask), amount)
        .commit()
        .compress()
}

fn build_input(config: &Config, input_index: usize, rng: &mut ChaCha20Rng) -> BenchInput {
    let spend_key = random_scalar_bytes(rng);
    let real_mask = random_scalar_bytes(rng);
    let mut pseudo_mask = random_scalar_bytes(rng);
    while *pseudo_mask == *real_mask {
        pseudo_mask = random_scalar_bytes(rng);
    }

    let amount = 1_000_000 + input_index as u64 * 1_000_003;
    let mut msg_hash = [0u8; 32];
    let mut message = Sha256::new();
    message.update(b"shlosilo/clsag-verify-bench-message/v1\0");
    message.update(config.seed.to_le_bytes());
    message.update((input_index as u64).to_le_bytes());
    msg_hash.copy_from_slice(&message.finalize());

    let mut ring = Vec::with_capacity(config.ring);
    ring.push((public_key(&spend_key), commitment(&real_mask, amount)));
    for member_index in 1..config.ring {
        let decoy_key = random_scalar_bytes(rng);
        let decoy_mask = random_scalar_bytes(rng);
        let decoy_amount = amount + member_index as u64 * 7_919;
        ring.push((
            public_key(&decoy_key),
            commitment(&decoy_mask, decoy_amount),
        ));
    }

    let sign_seed = derived_seed(
        b"shlosilo/clsag-verify-bench-sign/v1\0",
        config.seed,
        input_index,
    );
    let mut sign_rng = ChaCha20Rng::from_seed(sign_seed);
    let (proof, key_image, pseudo_out) = clsag::sign(
        &spend_key,
        &ring,
        0,
        &real_mask,
        amount,
        &pseudo_mask,
        &msg_hash,
        &mut sign_rng,
    )
    .expect("deterministic benchmark fixture must sign");

    BenchInput {
        public: PublicFixture {
            ring,
            proof: proof.to_bytes().to_vec(),
            key_image: key_image.to_bytes(),
            pseudo_out,
            msg_hash,
            amount,
        },
        spend_key,
        real_mask,
        pseudo_mask,
        sign_seed,
    }
}

fn verify_both(fixture: &PublicFixture, scratch: &mut StrausScratch<'_>) {
    clsag::verify(
        &fixture.ring,
        &fixture.key_image,
        &fixture.pseudo_out,
        &fixture.msg_hash,
        &fixture.proof,
    )
    .unwrap_or_else(|error| panic!("alloc verifier rejected benchmark fixture: {error:?}"));
    clsag::verify_with_scratch(
        &fixture.ring,
        &fixture.key_image,
        &fixture.pseudo_out,
        &fixture.msg_hash,
        &fixture.proof,
        scratch,
    )
    .unwrap_or_else(|error| panic!("scratch verifier rejected benchmark fixture: {error:?}"));
}

fn trezor_fixture(
    ring: &[[&str; 2]],
    msg: &str,
    cout: &str,
    s_i: &str,
    s_d: &str,
    sc1: &str,
    ss: &[&str],
) -> PublicFixture {
    PublicFixture {
        ring: clsag_kat::clsag_ring(ring),
        proof: clsag_kat::clsag_record(cout, ss, sc1, s_d),
        key_image: clsag_kat::hex_bytes(s_i),
        pseudo_out: clsag_kat::hex_bytes(cout),
        msg_hash: clsag_kat::hex_bytes(msg),
        amount: 0,
    }
}

fn harness_self_check() {
    let vectors = [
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
    ];

    let capacity = vectors[0].ring.len() + 1;
    let mut storage = vec![0u8; StrausScratch::storage_bytes(capacity)];
    let mut scratch = StrausScratch::new(&mut storage, capacity).expect("KAT scratch storage");
    for (index, fixture) in vectors.iter().enumerate() {
        clsag::verify(
            &fixture.ring,
            &fixture.key_image,
            &fixture.pseudo_out,
            &fixture.msg_hash,
            &fixture.proof,
        )
        .unwrap_or_else(|error| {
            panic!(
                "alloc verifier rejected Trezor KAT {}: {error:?}",
                index + 1
            )
        });
        clsag::verify_with_scratch(
            &fixture.ring,
            &fixture.key_image,
            &fixture.pseudo_out,
            &fixture.msg_hash,
            &fixture.proof,
            &mut scratch,
        )
        .unwrap_or_else(|error| {
            panic!(
                "scratch verifier rejected Trezor KAT {}: {error:?}",
                index + 1
            )
        });
    }
}

#[derive(Clone, Copy)]
enum Arm {
    SignOnly,
    VerifyOnly,
    SignVerify,
}

impl Arm {
    fn name(self) -> &'static str {
        match self {
            Self::SignOnly => "sign-only",
            Self::VerifyOnly => "verify-only",
            Self::SignVerify => "sign+verify",
        }
    }
}

#[derive(Clone, Copy)]
struct Stats {
    median_ns: f64,
    p95_ns: u128,
    min_ns: u128,
    max_ns: u128,
    mean_ns: f64,
    stdev_ns: f64,
}

impl Stats {
    fn from_samples(samples: &[u128]) -> Self {
        assert!(!samples.is_empty(), "benchmark samples must not be empty");
        let mut sorted = samples.to_vec();
        sorted.sort_unstable();
        let count = sorted.len();
        let median_ns = if count % 2 == 1 {
            sorted[count / 2] as f64
        } else {
            (sorted[count / 2 - 1] as f64 + sorted[count / 2] as f64) / 2.0
        };
        let p95_index = count - count / 20 - 1;
        let mean_ns = sorted.iter().copied().sum::<u128>() as f64 / count as f64;
        let variance = sorted
            .iter()
            .map(|value| {
                let delta = *value as f64 - mean_ns;
                delta * delta
            })
            .sum::<f64>()
            / count as f64;
        Self {
            median_ns,
            p95_ns: sorted[p95_index],
            min_ns: sorted[0],
            max_ns: sorted[count - 1],
            mean_ns,
            stdev_ns: variance.sqrt(),
        }
    }
}

struct InputResult {
    samples_ns: Vec<u128>,
    stats: Stats,
}

struct ArmResult {
    arm: Arm,
    totals_ns: Vec<u128>,
    stats: Stats,
    per_input: Vec<InputResult>,
}

fn assert_signed_matches(input: &BenchInput, signed: Signed) {
    let (proof, key_image, pseudo_out) = signed;
    assert_eq!(
        proof.to_bytes(),
        input.public.proof.as_slice(),
        "sign-only output must match the precomputed deterministic proof"
    );
    assert_eq!(
        key_image.to_bytes(),
        input.public.key_image,
        "sign-only key image must match the precomputed fixture"
    );
    assert_eq!(
        pseudo_out, input.public.pseudo_out,
        "sign-only pseudo-output must match the precomputed fixture"
    );
}

fn sign_once(input: &BenchInput) -> u128 {
    let mut rng = ChaCha20Rng::from_seed(input.sign_seed);
    let start = Instant::now();
    let signed = clsag::sign(
        &input.spend_key,
        &input.public.ring,
        0,
        &input.real_mask,
        input.public.amount,
        &input.pseudo_mask,
        &input.public.msg_hash,
        &mut rng,
    )
    .expect("benchmark sign must succeed");
    let elapsed = start.elapsed();
    black_box(&signed);
    assert_signed_matches(input, signed);
    elapsed.as_nanos()
}

fn verify_once(input: &BenchInput, scratch: &mut StrausScratch<'_>) -> u128 {
    let start = Instant::now();
    let result = clsag::verify_with_scratch(
        black_box(&input.public.ring),
        black_box(&input.public.key_image),
        black_box(&input.public.pseudo_out),
        black_box(&input.public.msg_hash),
        black_box(&input.public.proof),
        scratch,
    );
    let elapsed = start.elapsed();
    black_box(&result);
    result.expect("benchmark scratch verification must succeed");
    elapsed.as_nanos()
}

fn sign_verify_once(input: &BenchInput, scratch: &mut StrausScratch<'_>) -> u128 {
    let mut rng = ChaCha20Rng::from_seed(input.sign_seed);
    let start = Instant::now();
    let signed = clsag::sign(
        &input.spend_key,
        &input.public.ring,
        0,
        &input.real_mask,
        input.public.amount,
        &input.pseudo_mask,
        &input.public.msg_hash,
        &mut rng,
    )
    .expect("benchmark sign must succeed");
    let (proof, key_image, pseudo_out) = signed;
    let key_image_bytes = key_image.to_bytes();
    let verified = clsag::verify_with_scratch(
        &input.public.ring,
        &key_image_bytes,
        &pseudo_out,
        &input.public.msg_hash,
        proof.to_bytes(),
        scratch,
    );
    let elapsed = start.elapsed();
    black_box((&proof, &key_image, &pseudo_out, &verified));
    verified.expect("benchmark combined verification must succeed");
    assert_signed_matches(input, (proof, key_image, pseudo_out));
    elapsed.as_nanos()
}

fn measure_one(input: &BenchInput, arm: Arm, scratch: &mut StrausScratch<'_>) -> u128 {
    match arm {
        Arm::SignOnly => sign_once(input),
        Arm::VerifyOnly => verify_once(input, scratch),
        Arm::SignVerify => sign_verify_once(input, scratch),
    }
}

fn measure_arm(
    inputs: &[BenchInput],
    samples: usize,
    arm: Arm,
    scratch: &mut StrausScratch<'_>,
) -> ArmResult {
    for _ in 0..WARMUP {
        for input in inputs {
            let _ = measure_one(input, arm, scratch);
        }
    }

    let mut totals_ns = Vec::with_capacity(samples);
    let mut per_input_ns = vec![Vec::with_capacity(samples); inputs.len()];
    for _ in 0..samples {
        let mut total = 0u128;
        for (input_index, input) in inputs.iter().enumerate() {
            let elapsed = measure_one(input, arm, scratch);
            per_input_ns[input_index].push(elapsed);
            total += elapsed;
        }
        totals_ns.push(total);
    }

    let stats = Stats::from_samples(&totals_ns);
    let per_input = per_input_ns
        .into_iter()
        .map(|samples_ns| {
            let stats = Stats::from_samples(&samples_ns);
            InputResult { samples_ns, stats }
        })
        .collect();
    ArmResult {
        arm,
        totals_ns,
        stats,
        per_input,
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

fn fixture_sha256(inputs: &[BenchInput]) -> String {
    let mut hash = Sha256::new();
    hash.update(FIXTURE_HASH_DOMAIN);
    hash.update((inputs.len() as u64).to_le_bytes());
    for input in inputs {
        let fixture = &input.public;
        hash.update(fixture.msg_hash);
        hash.update(fixture.amount.to_le_bytes());
        hash.update(fixture.pseudo_out);
        hash.update(fixture.key_image);
        hash.update((fixture.proof.len() as u64).to_le_bytes());
        hash.update(&fixture.proof);
        hash.update((fixture.ring.len() as u64).to_le_bytes());
        for (destination, commitment) in &fixture.ring {
            hash.update(destination.to_bytes());
            hash.update(commitment.to_bytes());
        }
    }
    hex(&hash.finalize())
}

fn artifact_sha256() -> String {
    let path = env::current_exe().expect("current test executable");
    let mut file =
        File::open(&path).unwrap_or_else(|error| panic!("cannot open {}: {error}", path.display()));
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
    }
    hex(&hash.finalize())
}

fn target_triple() -> String {
    if let Ok(target) = env::var("CLSAG_BENCH_TARGET") {
        return target;
    }
    if let Some(target) = option_env!("TARGET") {
        return target.to_owned();
    }

    let arch = if cfg!(target_arch = "x86_64") {
        "x86_64"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else if cfg!(target_arch = "arm") {
        if cfg!(target_feature = "v7") {
            "armv7"
        } else {
            "arm"
        }
    } else {
        std::env::consts::ARCH
    };
    let vendor = if cfg!(target_vendor = "apple") {
        "apple"
    } else if cfg!(target_vendor = "pc") {
        "pc"
    } else {
        "unknown"
    };
    let os = match std::env::consts::OS {
        "macos" => "darwin",
        os => os,
    };
    let environment = if cfg!(target_env = "gnu") {
        "gnu"
    } else if cfg!(target_env = "musl") {
        "musl"
    } else if cfg!(target_env = "msvc") {
        "msvc"
    } else {
        ""
    };
    let abi = if cfg!(target_abi = "eabihf") {
        "eabihf"
    } else if cfg!(target_abi = "eabi") {
        "eabi"
    } else {
        ""
    };
    let mut suffix = environment.to_owned();
    suffix.push_str(abi);
    if suffix.is_empty() {
        format!("{arch}-{vendor}-{os}")
    } else {
        format!("{arch}-{vendor}-{os}-{suffix}")
    }
}

struct Report<'a> {
    config: &'a Config,
    proof_len: usize,
    fixture_sha256: &'a str,
    artifact_sha256: &'a str,
    target: &'a str,
    scratch_capacity: usize,
    scratch_storage_bytes: usize,
    arms: &'a [ArmResult],
}

impl Report<'_> {
    fn json(&self) -> String {
        let mut out = String::new();
        writeln!(out, "{{").expect("write to String");
        writeln!(out, "  \"schema\": \"clsag-verify-bench-v1\",").expect("write to String");
        writeln!(out, "  \"ring\": {},", self.config.ring).expect("write to String");
        writeln!(out, "  \"inputs\": {},", self.config.inputs).expect("write to String");
        writeln!(out, "  \"samples\": {},", self.config.samples).expect("write to String");
        writeln!(out, "  \"warmup\": {WARMUP},").expect("write to String");
        writeln!(out, "  \"seed\": {},", self.config.seed).expect("write to String");
        writeln!(out, "  \"proof_len\": {},", self.proof_len).expect("write to String");
        writeln!(
            out,
            "  \"fixture_sha256\": {},",
            json_string(self.fixture_sha256)
        )
        .expect("write to String");
        writeln!(
            out,
            "  \"artifact_sha256\": {},",
            json_string(self.artifact_sha256)
        )
        .expect("write to String");
        writeln!(out, "  \"target\": {},", json_string(self.target)).expect("write to String");
        writeln!(
            out,
            "  \"scratch_capacity\": {},\n  \"scratch_storage_bytes\": {},\n  \"arms\": [",
            self.scratch_capacity, self.scratch_storage_bytes
        )
        .expect("write to String");
        for (index, arm) in self.arms.iter().enumerate() {
            if index != 0 {
                out.push(',');
            }
            writeln!(out).expect("write to String");
            write!(
                out,
                "    {{\"arm\":{},\"samples\":{},\"stats\":{},\"per_input\":{}}}",
                json_string(arm.arm.name()),
                arm.totals_ns.len(),
                stats_json(arm.stats),
                per_input_json(&arm.per_input)
            )
            .expect("write to String");
        }
        writeln!(out, "\n  ]\n}}").expect("write to String");
        out
    }

    fn csv(&self) -> String {
        let mut out = String::from(
            "ring,inputs,arm,samples,warmup,seed,proof_len,fixture_sha256,artifact_sha256,target,scratch_capacity,scratch_storage_bytes,stats,per_input\n",
        );
        for arm in self.arms {
            let fields = [
                self.config.ring.to_string(),
                self.config.inputs.to_string(),
                csv_string(arm.arm.name()),
                arm.totals_ns.len().to_string(),
                WARMUP.to_string(),
                self.config.seed.to_string(),
                self.proof_len.to_string(),
                csv_string(self.fixture_sha256),
                csv_string(self.artifact_sha256),
                csv_string(self.target),
                self.scratch_capacity.to_string(),
                self.scratch_storage_bytes.to_string(),
                csv_string(&stats_json(arm.stats)),
                csv_string(&per_input_json(&arm.per_input)),
            ];
            out.push_str(&fields.join(","));
            out.push('\n');
        }
        out
    }

    fn print_summary(&self) {
        println!(
            "CLSAG verify benchmark: ring={} inputs={} samples={} warmup={WARMUP} seed={}",
            self.config.ring, self.config.inputs, self.config.samples, self.config.seed
        );
        println!("harness_self_check=ok trezor_kats=2");
        println!("proof_len={}", self.proof_len);
        println!("fixture_sha256={}", self.fixture_sha256);
        println!("artifact_sha256={}", self.artifact_sha256);
        println!("target={}", self.target);
        println!(
            "scratch_capacity={} scratch_storage_bytes={}",
            self.scratch_capacity, self.scratch_storage_bytes
        );
        for arm in self.arms {
            let stats = arm.stats;
            println!(
                "{}: median_ns={} p95_ns={} min_ns={} max_ns={} mean_ns={} stdev_ns={}",
                arm.arm.name(),
                stats.median_ns,
                stats.p95_ns,
                stats.min_ns,
                stats.max_ns,
                stats.mean_ns,
                stats.stdev_ns
            );
            for (input_index, input) in arm.per_input.iter().enumerate() {
                let stats = input.stats;
                println!(
                    "  input={}: median_ns={} p95_ns={} min_ns={} max_ns={} mean_ns={} stdev_ns={}",
                    input_index + 1,
                    stats.median_ns,
                    stats.p95_ns,
                    stats.min_ns,
                    stats.max_ns,
                    stats.mean_ns,
                    stats.stdev_ns
                );
            }
        }
    }
}

fn stats_json(stats: Stats) -> String {
    format!(
        "{{\"median_ns\":{},\"p95_ns\":{},\"min_ns\":{},\"max_ns\":{},\"mean_ns\":{},\"stdev_ns\":{}}}",
        stats.median_ns,
        stats.p95_ns,
        stats.min_ns,
        stats.max_ns,
        stats.mean_ns,
        stats.stdev_ns
    )
}

fn samples_json(samples: &[u128]) -> String {
    let mut out = String::from("[");
    for (index, sample) in samples.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        write!(out, "{sample}").expect("write to String");
    }
    out.push(']');
    out
}

fn per_input_json(per_input: &[InputResult]) -> String {
    let mut out = String::from("[");
    for (index, input) in per_input.iter().enumerate() {
        if index != 0 {
            out.push(',');
        }
        write!(
            out,
            "{{\"input\":{},\"stats\":{},\"samples_ns\":{}}}",
            index + 1,
            stats_json(input.stats),
            samples_json(&input.samples_ns)
        )
        .expect("write to String");
    }
    out.push(']');
    out
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            character if character <= '\u{1f}' => {
                write!(out, "\\u{:04x}", character as u32).expect("write to String");
            }
            character => out.push(character),
        }
    }
    out.push('"');
    out
}

fn csv_string(value: &str) -> String {
    let mut out = String::from("\"");
    for character in value.chars() {
        if character == '"' {
            out.push_str("\"\"");
        } else {
            out.push(character);
        }
    }
    out.push('"');
    out
}

fn write_report(path: &Path, contents: &str) {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)
            .unwrap_or_else(|error| panic!("cannot create {}: {error}", parent.display()));
    }
    fs::write(path, contents)
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", path.display()));
}

#[test]
#[ignore = "manual benchmark"]
fn clsag_verify_benchmark() {
    let config = Config::from_env();
    harness_self_check();

    let mut fixture_rng = ChaCha20Rng::from_seed(derived_seed(
        b"shlosilo/clsag-verify-bench-fixture-rng/v1\0",
        config.seed,
        0,
    ));
    let inputs: Vec<BenchInput> = (0..config.inputs)
        .map(|index| build_input(&config, index, &mut fixture_rng))
        .collect();

    let scratch_capacity = config.ring + 1;
    let scratch_storage_bytes = StrausScratch::storage_bytes(scratch_capacity);
    let mut scratch_storage = vec![0u8; scratch_storage_bytes];
    let mut scratch = StrausScratch::new(&mut scratch_storage, scratch_capacity)
        .expect("benchmark scratch storage");
    assert_eq!(scratch.terms_cap(), scratch_capacity);
    for input in &inputs {
        verify_both(&input.public, &mut scratch);
    }

    let fixture_sha256 = fixture_sha256(&inputs);
    let artifact_sha256 = artifact_sha256();
    let target = target_triple();
    let proof_len = inputs[0].public.proof.len();

    let arms = [
        measure_arm(&inputs, config.samples, Arm::SignOnly, &mut scratch),
        measure_arm(&inputs, config.samples, Arm::VerifyOnly, &mut scratch),
        measure_arm(&inputs, config.samples, Arm::SignVerify, &mut scratch),
    ];
    let report = Report {
        config: &config,
        proof_len,
        fixture_sha256: &fixture_sha256,
        artifact_sha256: &artifact_sha256,
        target: &target,
        scratch_capacity,
        scratch_storage_bytes,
        arms: &arms,
    };
    report.print_summary();

    if let Some(path) = &config.out {
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .map(str::to_ascii_lowercase);
        let contents = match extension.as_deref() {
            Some("csv") => report.csv(),
            _ => report.json(),
        };
        write_report(path, &contents);
        println!("wrote_benchmark_output={}", path.display());
    } else {
        println!("{}", report.json());
    }
}
