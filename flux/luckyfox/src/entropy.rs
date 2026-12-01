//! The run's entropy: drawn once, lent to `flux/shell` for the whole run.
//!
//! Design 2026-11-30 §2 I4 and §3.3: the shell never draws, caches or reuses randomness of
//! its own — the caller of `run_once` lends one slice per run, and forms' derivation binds
//! each leg's stream to that leg's own request bytes. This module is the carrier half of
//! that contract: it is the only place in this crate that touches a random device.
//!
//! # Board: `/dev/hwrng`
//!
//! The RV1103 exposes the SoC's TRNG as `/dev/hwrng` (driver `rockchip`, measured on the
//! board: 32 B reads come back full). A **board build that cannot read it is a hard error**:
//! a signer that silently replaced hardware entropy with something else would be lying
//! about where its nonces came from, and XMR signing is exactly the leg where that matters.
//!
//! # Host: `/dev/urandom`, with one line saying so
//!
//! `--dump-pages` / `--dump-frames` and the host TDD loop have no hwrng node, and the host
//! artifacts are compared for **byte equality** rather than for freshness. So a non-board
//! build falls back to `/dev/urandom` and prints one ASCII line on stderr, because a run log
//! that does not say which source it used cannot be judged afterwards.
//!
//! The gate is `#[cfg(target_arch = "arm")]`, i.e. compile-time: the board is armv7l, the
//! host is x86_64. A board build therefore **cannot** fall back — the fallback is not
//! compiled into it at all — and a host build always can. A runtime check would let a
//! mis-built board image run on the fallback and only say so in a log line nobody reads.
//!
//! # Why 32 bytes, once per run
//!
//! forms' misuse guard requires ≥16 B (`signing_rng::ENTROPY_MIN_LEN`); 32 B is one full
//! HKDF input block and matches what the pairing FFI path is exercised with. It is read
//! **once** per run and never re-derived, re-mixed or reused for a second run: fresh process,
//! fresh read.

use std::fs::File;
use std::io::Read;
use zeroize::Zeroizing;

/// Bytes one run borrows as entropy.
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

/// Read this run's entropy.
///
/// Called once per run by the mode that is about to hand it to [`shlosilo_flux_shell::ShellConfig`].
/// Every failure is one ASCII line for the caller to print, naming the node — no entropy
/// byte ever reaches a message.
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
/// `--product-dry-run` promises that it opens no hardware device. On a host this reads
/// `/dev/urandom` directly; a board build refuses rather than silently substituting host
/// entropy for the TRNG.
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
/// A short read would leave the tail zeroed, i.e. silently reduce the entropy the run gets
/// while looking like success — so it is an error here rather than a retry loop.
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

    /// The host face of the contract: this machine has no `/dev/hwrng`, so the run gets the
    /// fallback — the full 32 bytes, non-zero (a dead source is refused, never returned), and
    /// two calls are two independent reads rather than one cached slice (I4: no reuse).
    #[test]
    fn a_host_run_gets_full_fresh_entropy() {
        let first: Zeroizing<[u8; ENTROPY_LEN]> = run_entropy().expect("a host run finds a source");
        assert_eq!(first.len(), ENTROPY_LEN);
        assert!(first.iter().any(|&b| b != 0), "a zero read is refused");
        let second = run_entropy().expect("a second read");
        assert_ne!(first, second, "each read is its own (never reused)");
    }

    /// A missing node is an error, not a zero-filled buffer: the whole point of the module is
    /// that a run never signs from `[0u8; 32]`.
    #[test]
    fn a_missing_node_is_an_error_not_zeros() {
        let mut buf = [0u8; ENTROPY_LEN];
        let error = read_exact_from("/nonexistent/hwrng", &mut buf).expect_err("no such node");
        assert!(!error.is_empty());
        // The buffer was not touched, so nothing downstream can mistake this for a read.
        assert_eq!(buf, [0u8; ENTROPY_LEN]);
    }
}
