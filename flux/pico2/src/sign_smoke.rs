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

#[cfg(feature = "bench")]
extern crate alloc;
#[cfg(test)]
extern crate std;

#[cfg(feature = "bench")]
use core::cell::UnsafeCell;
#[cfg(feature = "bench")]
use core::fmt::Write as _;
#[cfg(feature = "bench")]
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg(feature = "bench")]
use crate::sign_capability::{VolatileScrub, copy_output, sign_with_workspace};
#[cfg(feature = "bench")]
use shlosilo::business;
#[cfg(feature = "bench")]
use shlosilo::business::sign::{SignInput, SignWsLayout, carve_sign_ws};
#[cfg(feature = "bench")]
use shlosilo::derivation::path::DerivationPath;
#[cfg(feature = "bench")]
use shlosilo::entropy::mnemonic::{Mnemonic, WordCount};
#[cfg(feature = "bench")]
use shlosilo::error::ShlosiloError;
#[cfg(feature = "bench")]
use shlosilo::network::Network;
#[cfg(feature = "bench")]
use shlosilo::types::SecretBytes;
#[cfg(feature = "bench")]
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
#[cfg(feature = "bench")]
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

#[cfg(feature = "bench")]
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
    // A4-12: the seed lives in a zeroizing owner on every exit, including the
    // `?` returns below, and is restored only once for export and signing.
    let mut seed = SecretBytes::<64>::zeroed();
    business::restore_seed::restore_seed(&mnemonic, b"", seed.expose_mut())?;
    let path = DerivationPath::from_flat([44u32 | 0x8000_0000, 0x8000_0000, 0x8000_0000, 0, 0])?;
    let mut export_out = [0u8; 2048];
    let export_len = business::export_readonly::export_readonly(
        business::export_readonly::ExportProtocol::CryptoHdKey,
        seed.expose(),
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
        // The capability path reviews and prepares this deterministic request
        // in the same workspace used by `sign_prepared`.
        let mut sign_out = [0u8; 512];
        let sign_len = {
            let mut workspace = alloc::vec![0u8; SignWsLayout::compute().total];
            let mut staging = alloc::vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
            let mut workspace_scrub = VolatileScrub::new(workspace.as_mut_slice());
            let mut staging_scrub = VolatileScrub::new(staging.as_mut_slice());
            let mut ws = carve_sign_ws(workspace_scrub.as_mut()).ok_or_else(|| {
                ShlosiloError::new(shlosilo::error::ShlosiloErrorKind::BufferTooSmall)
            })?;
            let written = sign_with_workspace(
                SignInput::Seed {
                    seed: seed.expose(),
                },
                decoded.type_tag(),
                Network::EthereumMainnet,
                decoded.as_ref(),
                None,
                &mut ws,
                None,
                staging_scrub.as_mut(),
            )?;
            copy_output(staging_scrub.as_ref(), written, &mut sign_out)?
        };
        let mut hex_buf = [0u8; 1024];
        let hex = to_hex(&sign_out[..sign_len], &mut hex_buf);
        let _ = writeln!(w, "[smoke] sign ok: {sign_len} bytes");
        let _ = writeln!(w, "[smoke] signed: {hex}");
    }

    // Sensitive stack material dies here: `seed` is a `SecretBytes<64>`, whose
    // zeroizing drop covers the success path and every `?` return above.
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
