//! Candidate per-request entropy adapter for LuckyFox.
//!
//! The production carrier currently implements the shell's `fill_entropy` seam
//! with the default `None`, so randomized legs fail closed. This module is not
//! wired into the product loop yet; it retains the platform read helpers for the
//! task that supplies fresh bytes for one reviewed attempt at a time.
//!
//! # Board: `/dev/hwrng`
//!
//! The RV1103 exposes the SoC's TRNG as `/dev/hwrng` (driver `rockchip`, measured on the
//! board: 32 B reads come back full). A board adapter that cannot read it must return
//! `None`; it must never silently replace hardware entropy with something else.
//!
//! # Host: `/dev/urandom`, with one line saying so
//!
//! A future host adapter may read `/dev/urandom` directly and print one ASCII line
//! on stderr. That adapter must be called only for a randomized leg, never cached
//! across attempts, and never used to derive the non-secret session identity.
//!
//! The gate is `#[cfg(target_arch = "arm")]`, i.e. compile-time: the board is armv7l, the
//! host is x86_64. A board build therefore **cannot** fall back — the fallback is not
//! compiled into it at all.
//!
//! # Why 32 bytes per randomized leg
//!
//! forms' misuse guard requires ≥16 B (`signing_rng::ENTROPY_MIN_LEN`); 32 B is one full
//! HKDF input block. Each successful call must return a fresh read for that one leg.

use std::fs::File;
use std::io::Read;
use zeroize::Zeroizing;

/// Entropy-root length for one randomized request/attempt.
pub const ENTROPY_LEN: usize = 32;

// forms' misuse guard is the floor this slice has to clear (16 B); 32 is one HKDF block. A
// compile-time receipt, because a too-short slice would be refused by forms at run time on
// the one leg that needs it.
const _: () = assert!(ENTROPY_LEN >= shlosilo::chain::xmr::signing_rng::ENTROPY_MIN_LEN);

/// The hardware TRNG node this board exposes.
const HWRNG: &str = "/dev/hwrng";

/// The host stand-in, used only by a non-board build (see the module docs).
///
/// Gated on the same switch that gates the fallback: in a board build this constant does not
/// exist, so nothing can reach for a fallback that is not there.
#[cfg(not(target_arch = "arm"))]
const HOST_FALLBACK: &str = "/dev/urandom";

/// Read one candidate per-request entropy root.
///
/// A future carrier adapter calls this from `fill_entropy` for one randomized
/// leg. Every failure is one ASCII line for the caller to print, naming the node —
/// no entropy byte ever reaches a message.
pub fn run_entropy() -> Result<Zeroizing<[u8; ENTROPY_LEN]>, String> {
    let mut bytes = Zeroizing::new([0u8; ENTROPY_LEN]);
    match read_exact_from(HWRNG, &mut *bytes) {
        Ok(()) => Ok(bytes),
        Err(error) => {
            // A board build has no licence to invent a source: the failure is the answer.
            #[cfg(target_arch = "arm")]
            {
                Err(format!("{HWRNG}: {error}"))
            }
            // A host build says which source it used, once.
            #[cfg(not(target_arch = "arm"))]
            {
                eprintln!(
                    "entropy: {HWRNG}: {error} (host build: falling back to {HOST_FALLBACK})"
                );
                read_exact_from(HOST_FALLBACK, &mut *bytes)
                    .map_err(|e| format!("{HOST_FALLBACK}: {e}"))?;
                Ok(bytes)
            }
        }
    }
}

/// Read entropy for a host-only mode without probing the board TRNG.
///
/// `--product-dry-run` currently does not call this helper: randomized legs fail
/// closed until the Task 1.6 per-request adapter lands, and tests inject scripted
/// entropy through `ScriptedEntropyCarrier`. A future adapter may use this host
/// read; a board build refuses rather than silently substituting host entropy.
pub fn run_host_entropy() -> Result<Zeroizing<[u8; ENTROPY_LEN]>, String> {
    #[cfg(target_arch = "arm")]
    {
        Err(String::from("host entropy is unavailable on board builds"))
    }
    #[cfg(not(target_arch = "arm"))]
    {
        let mut bytes = Zeroizing::new([0u8; ENTROPY_LEN]);
        eprintln!("entropy: {HOST_FALLBACK} (host-only mode)");
        read_exact_from(HOST_FALLBACK, &mut *bytes)
            .map_err(|error| format!("{HOST_FALLBACK}: {error}"))?;
        Ok(bytes)
    }
}

/// Fill `dest` from `node` in one read, refusing a short read.
///
/// A short read would leave the tail zeroed, i.e. silently reduce the entropy for that
/// request while looking like success — so it is an error here rather than a retry loop.
fn read_exact_from(node: &str, dest: &mut [u8]) -> Result<(), String> {
    let mut file = File::open(node).map_err(|e| e.to_string())?;
    let mut filled = 0usize;
    while filled < dest.len() {
        let n = file.read(&mut dest[filled..]).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!("short read ({} of {} bytes)", filled, dest.len()));
        }
        filled += n;
    }
    // All-zero entropy is a dead TRNG reporting success, not randomness: refuse it.
    if dest.iter().all(|&b| b == 0) {
        return Err(String::from("all-zero read"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host face of the contract: this machine has no `/dev/hwrng`, so each read gets the
    /// fallback — the full 32 bytes, non-zero (a dead source is refused, never returned), and
    /// two calls are two independent reads rather than one cached slice (I4: no reuse).
    #[test]
    fn a_host_read_gets_full_fresh_entropy() {
        let first: Zeroizing<[u8; ENTROPY_LEN]> =
            run_entropy().expect("a host read finds a source");
        assert_eq!(first.len(), ENTROPY_LEN);
        assert!(first.iter().any(|&b| b != 0), "a zero read is refused");
        let second = run_entropy().expect("a second read");
        assert_ne!(first, second, "each read is its own (never reused)");
    }

    /// A missing node is an error, not a zero-filled buffer: the whole point of the module is
    /// that no request signs from `[0u8; 32]`.
    #[test]
    fn a_missing_node_is_an_error_not_zeros() {
        let mut buf = [0u8; ENTROPY_LEN];
        let error = read_exact_from("/nonexistent/hwrng", &mut buf).expect_err("no such node");
        assert!(!error.is_empty());
        // The buffer was not touched, so nothing downstream can mistake this for a read.
        assert_eq!(buf, [0u8; ENTROPY_LEN]);
    }
}
