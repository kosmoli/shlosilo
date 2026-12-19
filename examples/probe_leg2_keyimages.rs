//! Read-only probe (leg 2 side): take a wallet `Monero output export` container
//! (leg 1), run shlosilo's own pairing core over it, and write the
//! `Monero key image export` container (leg 2) the wallet would import.
//!
//! This is the DEVICE side of the pairing round, exercised on the host so the
//! #116 `offset` experiment can run without flashing hardware. It reads a file
//! and writes a file; it never touches a wallet, a daemon or the network.
//!
//! Usage:
//!   cargo run --example probe_leg2_keyimages --features alloc-fallback,chain-xmr -- \
//!       <output_export.bin> <spend_sk_hex> <view_sk_hex> <out_keyimages.bin>
#![cfg(feature = "alloc-fallback")]

#[allow(dead_code)]
#[path = "../tests/common/capability_pairing.rs"]
mod capability_pairing;

use rand_core::RngCore as _;
use shlosilo::business::sign::WalletKiRecord;
use shlosilo::business::xmr_pairing::{carve_pairing_ws, pairing_ws_len};
use shlosilo::chain::xmr::output_export::ExportedTransferDetail;
use shlosilo::rng::identity::SessionIdentity;

const SESSION_ID: SessionIdentity = SessionIdentity([0x47; 32]);
const ATTEMPT_NONCE: u64 = 0;

fn hex32(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().expect("32-byte hex")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        eprintln!("usage: probe_leg2_keyimages <output_export.bin> <spend_sk> <view_sk> <out.bin>");
        std::process::exit(2);
    }
    let payload = std::fs::read(&args[1]).expect("read leg-1 container");
    let spend = hex32(args[2].trim());
    let view = hex32(args[3].trim());
    let out_path = &args[4];

    println!("leg1 container   : {} bytes", payload.len());

    let need = pairing_ws_len();
    println!("pairing ws need  : {need} bytes");
    let mut buf = vec![0u8; need];
    let mut ws = carve_pairing_ws(&mut buf).expect("carve pairing ws at exactly total");

    // Caller-side retention records (the sign leg's data source today).
    let mut ki_records: Vec<WalletKiRecord> = Vec::new();
    let mut ki_written = 0usize;
    let mut out = vec![0u8; payload.len() + 4096];

    let mut root = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut root);
    let outcome = capability_pairing::pair_with_workspace(
        &view,
        &spend,
        &payload,
        &root,
        SESSION_ID,
        ATTEMPT_NONCE,
        &mut ws,
        &mut out,
        &mut ki_records,
        &mut ki_written,
    )
    .expect("pairing core");

    println!("leg2 container   : {} bytes", outcome.written);
    println!("outputs answered : {}", outcome.output_count);
    println!("records retained : {ki_written}");
    for (i, r) in ki_records.iter().enumerate().take(ki_written) {
        println!(
            "  record[{i}] transfer_idx={} ki={}",
            r.transfer_idx,
            hex_encode(&r.key_image)
        );
    }

    std::fs::write(out_path, &out[..outcome.written]).expect("write leg-2 container");
    println!("wrote {out_path}");

    // Cross-check: how many details the parse saw, via the ws pool.
    let _ = core::mem::size_of::<ExportedTransferDetail>();
}

fn hex_encode(b: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for x in b.iter() {
        s.push_str(&format!("{x:02x}"));
    }
    s
}
