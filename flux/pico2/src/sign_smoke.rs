//! On-device signing smoke: exercises the business layer (create_account /
//! export_readonly / sign) with the same fixed fixtures the host-sim uses
//! (flux/host-sim/sim_l3.c), so the board's output can be diffed against the
//! host oracle.
//!
//! Rust-native: calls the `forms` core directly (no FFI). The whole run is
//! synchronous - the fixtures are pure functions of their inputs (dice rolls
//! go through exact rejection sampling, no RNG; BTC/ETH signing is RFC-6979
//! deterministic) - so it can execute on the embassy executor without
//! borrowing an async context.
//!
//! Delivery: the report is computed once at boot and stored here; it is then
//! served by `console_report_task` on a 20 s cycle. Output that is produced
//! before a host opens the USB port is not reliably delivered to a reader
//! that attaches later (observed on Linux cdc_acm - even a reader that opens
//! within half a second of the node appearing, with ModemManager stopped,
//! sees none of it). Serving the report periodically puts it on the live
//! path, which is trustworthy, and makes the console dependable for a reader
//! that attaches at any time.

#[cfg(test)]
extern crate std;

use core::cell::UnsafeCell;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicUsize, Ordering};

use shlosilo::business;
use shlosilo::derivation::path::DerivationPath;
use shlosilo::entropy::mnemonic::{Mnemonic, WordCount};
use shlosilo::error::ShlosiloError;
use shlosilo::network::Network;
use shlosilo::ur::ur_decode;

/// Fixed dice-roll fixture (matches flux/host-sim/sim_l3.c): 64 x d6,
/// [1..6] cycling. 64 rolls exceed the 128-bit floor for a 12-word mnemonic.
#[cfg(feature = "bench")]
fn fixture_rolls() -> [u8; 64] {
    let mut rolls = [0u8; 64];
    for (i, r) in rolls.iter_mut().enumerate() {
        *r = (i % 6 + 1) as u8;
    }
    rolls
}

/// The dice-fixture mnemonic (create_account on the fixed rolls). Also the
/// console channel's default session key.
#[cfg(feature = "bench")]
pub(crate) fn fixture_mnemonic() -> Result<Mnemonic, ShlosiloError> {
    let rolls = fixture_rolls();
    let mut mnemonic_buf = [0u8; 24];
    business::create_account::create_account(
        WordCount::Words12,
        6,
        &rolls,
        b"",
        &mut mnemonic_buf,
    )?;
    let mut indices = [0u16; 12];
    for (i, idx) in indices.iter_mut().enumerate() {
        *idx = u16::from_le_bytes([mnemonic_buf[i * 2], mnemonic_buf[i * 2 + 1]]);
    }
    mnemonic_buf.fill(0);
    Mnemonic::from_indices(&indices, WordCount::Words12)
}

const REPORT_CAP: usize = 1024;

/// The stored report: written exactly once at boot, then read by the
/// reporting task on every cycle.
///
/// Bench-only (A4-02): the payload is the fixture parity report.
#[cfg(feature = "bench")]
struct Report {
    len: AtomicUsize,
    buf: UnsafeCell<[u8; REPORT_CAP]>,
}

// SAFETY: single writer (the console task, at boot) publishes `len` with
// Release only after the bytes are in place; readers load `len` with Acquire
// and then read exactly that many bytes. No reader exists before boot
// completes, and the content is immutable afterwards.
#[cfg(feature = "bench")]
unsafe impl Sync for Report {}

#[cfg(feature = "bench")]
static REPORT: Report = Report {
    len: AtomicUsize::new(0),
    buf: UnsafeCell::new([0u8; REPORT_CAP]),
};

#[cfg(feature = "bench")]
fn store(s: &str) {
    let n = core::cmp::min(s.len(), REPORT_CAP);
    // SAFETY: the single writer runs at boot; no concurrent readers exist
    // until `len` is published below.
    let buf = unsafe { &mut *REPORT.buf.get() };
    buf[..n].copy_from_slice(&s.as_bytes()[..n]);
    REPORT.len.store(n, Ordering::Release);
}

/// The stored report, or `None` if the smoke has not finished (never happens
/// after the boot second; the reporting task handles it anyway).
#[cfg(feature = "bench")]
pub fn report() -> Option<&'static str> {
    let n = REPORT.len.load(Ordering::Acquire);
    if n == 0 {
        return None;
    }
    // SAFETY: `len` was published after these bytes were written; the range
    // is within the buffer by construction.
    let buf = unsafe { &*REPORT.buf.get() };
    core::str::from_utf8(&buf[..n]).ok()
}

/// Minimal fixed-buffer writer: truncates silently at capacity (the report
/// fits with a wide margin; truncation would be a code-size bug, not a
/// runtime condition worth an error path here).
pub(crate) struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> BufWriter<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.pos]).unwrap_or("<non-utf8>")
    }
}

impl core::fmt::Write for BufWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = core::cmp::min(s.len(), self.buf.len().saturating_sub(self.pos));
        self.buf[self.pos..self.pos + n].copy_from_slice(&s.as_bytes()[..n]);
        self.pos += n;
        Ok(())
    }
}

/// Render bytes as lowercase hex into `out`; returns the hex &str.
pub(crate) fn to_hex<'a>(bytes: &[u8], out: &'a mut [u8]) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    assert!(out.len() >= bytes.len() * 2, "hex buffer too small");
    for (i, b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    core::str::from_utf8(&out[..bytes.len() * 2]).unwrap_or("<hex>")
}

/// A4-12: a 64-byte secret buffer that wipes on EVERY exit, including the `?`
/// returns in the middle of the flow.
///
/// The flow used to call `seed.fill(0)` at the bottom, which every early return
/// skipped - and even on the success path a plain `fill` is a dead store the
/// optimizer is free to delete once the buffer is unreachable. The wipe here is a
/// volatile walk in `Drop` (the same idiom the C side uses for its password and
/// plate copies), so it runs on all exits and cannot be elided.
#[cfg(feature = "bench")]
struct SeedScrub([u8; 64]);

#[cfg(feature = "bench")]
impl SeedScrub {
    fn zeroed() -> Self {
        Self([0u8; 64])
    }

    fn fill_target(&mut self) -> &mut [u8; 64] {
        &mut self.0
    }

    fn bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

#[cfg(feature = "bench")]
impl Drop for SeedScrub {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            // SAFETY: `b` is a live, aligned, exclusively borrowed u8.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

/// Run the fixture flow once and store the report (three steps when ETH is
/// enabled, two otherwise). `heap_probe` reports (used, free, peak) from the
/// caller's allocator so the report can carry heap figures without this module
/// knowing the allocator.
#[cfg(feature = "bench")]
pub fn run(heap_probe: fn() -> (usize, usize, usize)) -> Result<(), ShlosiloError> {
    let mut scratch = [0u8; REPORT_CAP];
    let mut w = BufWriter::new(&mut scratch);
    let result = run_inner(&mut w, heap_probe);
    if let Err(e) = &result {
        let _ = writeln!(w, "[smoke] FAILED: {:?}", e.kind);
    }
    store(w.as_str());
    result
}

#[cfg(feature = "bench")]
fn run_inner(
    w: &mut BufWriter<'_>,
    heap_probe: fn() -> (usize, usize, usize),
) -> Result<(), ShlosiloError> {
    run_inner_with_chain_set(w, heap_probe, shlosilo::limits::CHAIN_ETH)
}

#[cfg(feature = "bench")]
fn run_inner_with_chain_set(
    w: &mut BufWriter<'_>,
    heap_probe: fn() -> (usize, usize, usize),
    chain_eth: bool,
) -> Result<(), ShlosiloError> {
    let (used_before, free_before, peak_before) = heap_probe();

    // ── Step 1: create_account — dice rolls → mnemonic indices ──
    let mnemonic = fixture_mnemonic()?;
    let mut indices = [0u16; 12];
    indices.copy_from_slice(mnemonic.indices());
    let _ = writeln!(
        w,
        "[smoke] create_account ok: idx = {} {} {} {} {} {} {} {} {} {} {} {}",
        indices[0],
        indices[1],
        indices[2],
        indices[3],
        indices[4],
        indices[5],
        indices[6],
        indices[7],
        indices[8],
        indices[9],
        indices[10],
        indices[11]
    );

    // ── Step 2: export_readonly — mnemonic → crypto-hdkey UR ──
    // A4-12: the seed lives in a buffer that wipes on every exit (including the
    // `?` returns below), not in a plain array scrubbed only on success.
    let mut seed = SeedScrub::zeroed();
    business::restore_seed::restore_seed(&mnemonic, b"", seed.fill_target())?;
    let path = DerivationPath::from_flat([44u32 | 0x8000_0000, 0x8000_0000, 0x8000_0000, 0, 0])?;
    let mut export_out = [0u8; 2048];
    let export_len = business::export_readonly::export_readonly(
        business::export_readonly::ExportProtocol::CryptoHdKey,
        seed.bytes(),
        Network::BitcoinMainnet,
        core::slice::from_ref(&path),
        &mut export_out,
    )?;
    let uri = core::str::from_utf8(&export_out[..export_len]).unwrap_or("<non-utf8>");
    let _ = writeln!(w, "[smoke] export_readonly ok: {uri}");

    // ── Step 3: sign — ETH-only fixture leg ──
    if chain_eth {
        // Kept inside the runtime chain branch so BTC-only images do not carry it.
        const ETH_SIGN_REQUEST_URI: &str = "ur:eth-sign-request/oxadtpdagdndcawmgtfrkigrpmndutdnbtkgfssbjnaohddmaowpadlalrfrnysgaelrktecmwaelfgmaymwcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcplfaxvdlartlalalaaxaaaaadylgymome";

        let decoded = ur_decode::decode(ETH_SIGN_REQUEST_URI)?;
        // Note: the C-side FFI entry additionally runs its network check
        // (check_network) before signing - that check lives at the host boundary
        // (the FFI layer owns the network parameter) and is a no-op for this ETH
        // fixture under the host-sim's network argument; the direct Rust path
        // goes straight to the business layer the same way.
        let signing_mnemonic = Mnemonic::from_indices(&indices, WordCount::Words12)?;
        let input = business::sign::SignInput::Mnemonic {
            mnemonic: signing_mnemonic,
            passphrase: b"",
        };
        let mut sign_out = [0u8; 512];
        // BTC/ETH do not consume injected entropy (RFC-6979); empty slice per the
        // §B.5 contract.
        let sign_len = business::sign::sign_with_entropy(
            input,
            decoded.type_tag(),
            decoded.as_ref(),
            &[],
            &mut sign_out,
        )?;
        let mut hex_buf = [0u8; 1024];
        let hex = to_hex(&sign_out[..sign_len], &mut hex_buf);
        let _ = writeln!(w, "[smoke] sign ok: {sign_len} bytes");
        let _ = writeln!(w, "[smoke] signed: {hex}");
    }

    // Sensitive stack material dies here: `seed` is a SeedScrub, whose Drop walks the
    // buffer with volatile writes - the single wipe point for the success path AND
    // every `?` return above.
    drop(seed);

    let (used_after, free_after, peak_after) = heap_probe();
    let _ = writeln!(
        w,
        "[smoke] heap used/free/peak: {used_before} {free_before} {peak_before} -> {used_after} {free_after} {peak_after}"
    );

    Ok(())
}

#[cfg(all(test, feature = "bench"))]
mod tests {
    use super::*;

    #[test]
    fn boot_smoke_skips_eth_when_chain_disabled() {
        let mut scratch = [0u8; REPORT_CAP];
        let mut w = BufWriter::new(&mut scratch);
        let result = run_inner_with_chain_set(&mut w, || (0, 0, 0), false);
        std::println!("{}", w.as_str());
        result.expect("boot smoke with ETH disabled failed");

        let output = w.as_str();
        assert!(output.contains("[smoke] create_account ok"));
        assert!(output.contains("[smoke] export_readonly ok"));
        assert!(output.contains("[smoke] heap used/free/peak"));
        assert!(!output.contains("[smoke] FAILED"));
        assert!(!output.contains("[smoke] sign ok"));
    }

    #[test]
    fn boot_smoke_wrapper_matches_compiled_chain_set() {
        let mut scratch = [0u8; REPORT_CAP];
        let mut w = BufWriter::new(&mut scratch);
        let result = run_inner(&mut w, || (0, 0, 0));
        std::println!("{}", w.as_str());
        result.expect("boot smoke wrapper failed");

        let output = w.as_str();
        assert!(output.contains("[smoke] create_account ok"));
        assert!(output.contains("[smoke] export_readonly ok"));
        assert!(output.contains("[smoke] heap used/free/peak"));
        assert!(!output.contains("[smoke] FAILED"));
        assert_eq!(
            output.contains("[smoke] sign ok"),
            shlosilo::limits::CHAIN_ETH
        );
    }
}
