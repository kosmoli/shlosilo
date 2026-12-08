//! Read-only probe: decrypt a real `xmr-txunsigned` container (leg 3) and
//! measure the trailing `ExportedTransferDetails` segment that shlosilo's
//! production parser deliberately skips.
//!
//! Purpose (pool #116 prerequisite): decide whether `export_outputs()`'s
//! `all=false` prefix skip makes `offset > 0` on a real wallet, because that
//! decides whether the indexed form can drop legs 1+2.
//!
//! Nothing here signs, broadcasts or mutates a wallet. It only reads a
//! container file and prints integers.
//!
//! Usage:
//!   cargo run --example probe_leg3_transfers --features alloc-fallback,chain-xmr -- \
//!       <container.bin> <view_sk_hex>
#![cfg(feature = "alloc-fallback")]

use shlosilo::chain::xmr::unsigned_txset::decrypt_unsigned_txset;

fn hex32(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().expect("32-byte hex")
}

/// epee varint (LEB128) — mirrors `output_export.rs::read_varint`.
fn read_varint(data: &[u8], off: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*off)?;
        *off += 1;
        value |= u64::from(b & 0x7F) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            break;
        }
        if shift >= 64 {
            return None;
        }
    }
    Some(value)
}

/// Walk the txes segment exactly as far as shlosilo's own parser does, so the
/// remainder is the transfers segment. Returns the byte offset where the
/// transfers segment starts.
///
/// This re-walks the construction data with the same field order as
/// `unsigned_txset.rs::read_tx_construction_data` (see the module doc block
/// at the top of that file). Any parse failure is reported, never guessed.
fn walk_txes(plain: &[u8]) -> Result<usize, String> {
    let mut off = 0usize;
    let version = read_varint(plain, &mut off).ok_or("version varint")?;
    if version != 2 {
        return Err(format!("version {version} != 2"));
    }
    let txes_len = read_varint(plain, &mut off).ok_or("txes_len")?;
    for t in 0..txes_len {
        walk_tx_construction(plain, &mut off).map_err(|e| format!("tx[{t}]: {e}"))?;
    }
    Ok(off)
}

fn skip_bytes(plain: &[u8], off: &mut usize, n: usize) -> Result<(), String> {
    if plain.len() < *off + n {
        return Err("short read".into());
    }
    *off += n;
    Ok(())
}

fn read_u64le(plain: &[u8], off: &mut usize) -> Result<u64, String> {
    if plain.len() < *off + 8 {
        return Err("short u64".into());
    }
    let v = u64::from_le_bytes(plain[*off..*off + 8].try_into().unwrap());
    *off += 8;
    Ok(v)
}

fn read_u32le(plain: &[u8], off: &mut usize) -> Result<u32, String> {
    if plain.len() < *off + 4 {
        return Err("short u32".into());
    }
    let v = u32::from_le_bytes(plain[*off..*off + 4].try_into().unwrap());
    *off += 4;
    Ok(v)
}

fn read_dest(plain: &[u8], off: &mut usize) -> Result<(), String> {
    let n = read_varint(plain, off).ok_or("dest original len")? as usize;
    skip_bytes(plain, off, n)?;
    // amount is a VARINT in the unsigned-txset destination entry
    read_varint(plain, off).ok_or("dest amount")?;
    skip_bytes(plain, off, 32)?; // spend_public_key
    skip_bytes(plain, off, 32)?; // view_public_key
    skip_bytes(plain, off, 1)?; // is_subaddress
    skip_bytes(plain, off, 1)?; // is_integrated
    Ok(())
}

fn walk_tx_construction(plain: &[u8], off: &mut usize) -> Result<(), String> {
    let sources_len = read_varint(plain, off).ok_or("sources_len")?;
    for s in 0..sources_len {
        let outputs_len = read_varint(plain, off).ok_or("outputs_len")?;
        for _ in 0..outputs_len {
            // 0x02 element marker + index varint + dest 32B + mask 32B
            let marker = read_varint(plain, off).ok_or("output marker")?;
            if marker != 2 {
                return Err(format!("output marker {marker} != 2"));
            }
            read_varint(plain, off).ok_or("output index")?;
            skip_bytes(plain, off, 32)?;
            skip_bytes(plain, off, 32)?;
        }
        read_u64le(plain, off).map_err(|e| format!("src{s} real_output: {e}"))?;
        skip_bytes(plain, off, 32)?; // real_out_tx_key
        let extra = read_varint(plain, off).ok_or("real_out_additional len")?;
        skip_bytes(plain, off, 32 * extra as usize)?;
        read_u64le(plain, off)?; // real_output_in_tx_index
        read_u64le(plain, off)?; // amount (FIELD, u64 LE)
        skip_bytes(plain, off, 1)?; // rct bool
        skip_bytes(plain, off, 32)?; // mask
        skip_bytes(plain, off, 128)?; // multisig_kLRki (k, L, R, ki)
    }
    read_dest(plain, off).map_err(|e| format!("change_dts: {e}"))?;
    let splits = read_varint(plain, off).ok_or("splitted_dsts_len")?;
    for _ in 0..splits {
        read_dest(plain, off)?;
    }
    let sel = read_varint(plain, off).ok_or("selected_len")?;
    let mut selected = Vec::new();
    for _ in 0..sel {
        selected.push(read_varint(plain, off).ok_or("selected element")?);
    }
    let extra_len = read_varint(plain, off).ok_or("extra_len")? as usize;
    skip_bytes(plain, off, extra_len)?;
    read_u64le(plain, off)?; // unlock_time
    skip_bytes(plain, off, 1)?; // use_rct
    read_varint(plain, off).ok_or("rct version")?;
    read_varint(plain, off).ok_or("range_proof_type")?;
    read_varint(plain, off).ok_or("bp_version")?;
    let dests_len = read_varint(plain, off).ok_or("dests_len")?;
    for _ in 0..dests_len {
        read_dest(plain, off)?;
    }
    read_u32le(plain, off)?; // subaddr_account
    let sub = read_varint(plain, off).ok_or("subaddr_indices_len")?;
    for _ in 0..sub {
        read_varint(plain, off).ok_or("subaddr index")?;
    }
    // selected_transfers are needed by the caller; stash them via a side
    // channel on the returned struct in main instead — this walker only
    // reports the segment boundary.
    let _ = &selected;
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: probe_leg3_transfers <container.bin> <view_sk_hex>");
        std::process::exit(2);
    }
    let data = std::fs::read(&args[1]).expect("read container");
    let view = hex32(args[2].trim());

    println!("container        : {} bytes", data.len());
    let plain = decrypt_unsigned_txset(&data, &view).expect("decrypt (Schnorr + ChaCha)");
    println!("plaintext        : {} bytes", plain.len());

    let txes_end = match walk_txes(&plain) {
        Ok(v) => v,
        Err(e) => {
            println!("TXES WALK FAILED : {e}");
            std::process::exit(1);
        }
    };
    println!("txes segment end : {txes_end}");

    let rest = &plain[txes_end..];
    println!("transfers segment: {} bytes", rest.len());
    if rest.is_empty() {
        println!("==> NO transfers segment (empty short-form or absent)");
        return;
    }

    let mut off = 0usize;
    let head = read_varint(rest, &mut off).expect("head marker");
    println!("head marker      : {head}");
    if head == 0 {
        println!(
            "==> EMPTY short-form; trailing bytes after head = {}",
            rest.len() - off
        );
        return;
    }
    if head != 3 {
        println!("==> UNEXPECTED head marker {head} (expected 0 or 3)");
        std::process::exit(1);
    }
    let offset = read_varint(rest, &mut off).expect("offset");
    let total = read_varint(rest, &mut off).expect("total (m_transfers.size())");
    let count = read_varint(rest, &mut off).expect("record_count");

    println!();
    println!("=== the numbers #116 depends on ===");
    println!("offset           : {offset}   <-- wallet transfer index of details[0]");
    println!("total            : {total}    <-- wallet m_transfers.size()");
    println!("record_count     : {count}    <-- details actually carried");
    println!("header bytes     : {off}");
    println!();
    if offset == 0 {
        println!("==> offset == 0: transfers cover the WHOLE table; indexed could fill the");
        println!("    positional array from leg 3 alone (pool #116 benefit 3 HOLDS).");
    } else {
        println!("==> offset > 0: export_outputs(all=false) skipped a known+!request prefix.");
        println!("    Indexed positional array would be missing positions 0..{offset}");
        println!("    -> gap policy v2 refuses (KeyImageRecordMissing). Benefit 3 FAILS for");
        println!("    indexed; only keyed (empty positional array) is unaffected.");
    }
}
