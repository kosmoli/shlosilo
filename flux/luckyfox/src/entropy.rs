//! Per-request entropy source for LuckyFox.
//!
//! [`HwrngEntropySource`] is the carrier's platform boundary. The shell calls it once for each
//! randomized signing or pairing request, after review/classification and exchange deduplication.
//! Every call opens the platform node again and returns a fresh root; nothing is cached across
//! requests or process lifetime. Failures are returned to the carrier and do not latch the source,
//! so a later request can retry.
//!
//! # Board: `/dev/hwrng` only
//!
//! The RV1103 exposes the SoC's TRNG as `/dev/hwrng` (driver `rockchip`, measured on the board:
//! 32 B reads come back full). A board build that cannot read it fails closed. It must never
//! silently replace hardware entropy with a host source.
//!
//! # Host: `/dev/urandom` only
//!
//! A non-arm build reads `/dev/urandom` directly and prints one ASCII receipt line on stderr per
//! successful read. This source is used only for randomized legs, never cached across attempts,
//! and never used to derive the non-secret session identity.
//!
//! The node is selected with `#[cfg(target_arch = "arm")]`: the board is armv7l and the host is
//! x86_64. A board build therefore cannot fall back — the host node is not compiled into it.
//!
//! # Why 32 bytes per randomized request
//!
//! forms' misuse guard requires ≥16 B (`signing_rng::ENTROPY_MIN_LEN`); 32 B is one full HKDF input
//! block. Each successful call returns a fresh read for that one request.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

/// Entropy-root length for one randomized request/attempt.
pub const ENTROPY_LEN: usize = 32;

// forms' misuse guard is the floor this slice has to clear (16 B); 32 is one HKDF block. A
// compile-time receipt, because a too-short slice would be refused by forms at run time on
// the one leg that needs it.
const _: () = assert!(ENTROPY_LEN >= shlosilo::chain::xmr::signing_rng::ENTROPY_MIN_LEN);

/// The only entropy node compiled into a board build.
#[cfg(target_arch = "arm")]
const SOURCE: &str = "/dev/hwrng";

/// The only entropy node compiled into a host build.
#[cfg(not(target_arch = "arm"))]
const SOURCE: &str = "/dev/urandom";

/// Reusable handle for fresh, per-request platform entropy.
///
/// The handle intentionally owns no root or cached bytes. [`Self::fill_request`] performs a new
/// open/read on every call, and every owned root buffer is zeroizing.
#[derive(Default)]
pub struct HwrngEntropySource;

impl HwrngEntropySource {
    /// Read one fresh 32-byte root from this build's platform node.
    ///
    /// A host build prints exactly one source receipt after each successful read. Errors name the
    /// node but never include entropy bytes. No failure state is retained.
    pub fn fill_request(&mut self) -> Result<Zeroizing<[u8; ENTROPY_LEN]>, String> {
        self.fill_request_with_receipt(SOURCE, true)
    }

    /// Read one root and optionally print the host success receipt.
    ///
    /// The receipt is emitted only after the read succeeds, so a failed source contributes no
    /// stderr line and the shell/product loop remains the single failure reporter.
    fn fill_request_with_receipt(
        &self,
        node: impl AsRef<Path>,
        receipt: bool,
    ) -> Result<Zeroizing<[u8; ENTROPY_LEN]>, String> {
        let root = self.fill_request_from(node)?;
        if receipt {
            #[cfg(not(target_arch = "arm"))]
            eprintln!("entropy: {SOURCE} (host-only mode)");
        }
        Ok(root)
    }

    /// The same read path over an explicit node, kept private for failure/retry tests.
    fn fill_request_from(
        &self,
        node: impl AsRef<Path>,
    ) -> Result<Zeroizing<[u8; ENTROPY_LEN]>, String> {
        let node = node.as_ref();
        let mut bytes = Zeroizing::new([0u8; ENTROPY_LEN]);
        read_exact_from(node, &mut *bytes)
            .map_err(|error| format!("{}: {error}", node.display()))?;
        Ok(bytes)
    }
}

/// Fill `dest` from `node`, refusing a short or all-zero read.
///
/// A short read would leave the tail zeroed, silently reducing the entropy for that request while
/// looking like success. A read loop accepts partial kernel reads but never accepts a short final
/// buffer. All-zero entropy is a dead source reporting success, not randomness, and is refused.
fn read_exact_from(node: impl AsRef<Path>, dest: &mut [u8]) -> Result<(), String> {
    let node = node.as_ref();
    let mut file = File::open(node).map_err(|error| error.to_string())?;
    let mut filled = 0usize;
    while filled < dest.len() {
        let n = file
            .read(&mut dest[filled..])
            .map_err(|error| error.to_string())?;
        if n == 0 {
            return Err(format!("short read ({} of {} bytes)", filled, dest.len()));
        }
        filled += n;
    }
    if dest.iter().all(|&byte| byte == 0) {
        return Err(String::from("all-zero read"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn fixture_path(label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "shlosilo-luckyfox-entropy-{label}-{}-{nonce}",
            std::process::id()
        ))
    }

    #[test]
    fn two_source_calls_return_different_nonzero_roots() {
        let mut source = HwrngEntropySource::default();
        let first = source.fill_request().expect("first source read");
        let second = source.fill_request().expect("second source read");

        assert_eq!(first.len(), 32);
        assert_eq!(second.len(), 32);
        assert!(first.iter().any(|&byte| byte != 0), "zero first root");
        assert!(second.iter().any(|&byte| byte != 0), "zero second root");
        assert_ne!(first, second, "each request must get a fresh root");
    }

    #[test]
    fn a_missing_node_is_an_error_not_zeros() {
        let mut buf = [0u8; ENTROPY_LEN];
        let error = read_exact_from("/nonexistent/hwrng", &mut buf).expect_err("no such node");
        assert!(!error.is_empty());
        // The buffer was not touched, so nothing downstream can mistake this for a read.
        assert_eq!(buf, [0u8; ENTROPY_LEN]);
    }

    #[test]
    fn source_failures_do_not_latch_and_are_retryable() {
        let path = fixture_path("retry");
        let source = HwrngEntropySource::default();
        let error = source
            .fill_request_from(&path)
            .expect_err("missing node must fail");
        assert!(error.contains("retry"), "error must name the node: {error}");

        fs::write(&path, [0x5au8; ENTROPY_LEN]).expect("write entropy fixture");
        let root = source
            .fill_request_from(&path)
            .expect("the same source must retry after a failure");
        assert_eq!(root.as_slice(), &[0x5au8; ENTROPY_LEN]);
        fs::remove_file(path).expect("remove entropy fixture");
    }

    #[test]
    fn short_and_all_zero_reads_fail_closed() {
        let path = fixture_path("invalid");
        let source = HwrngEntropySource::default();

        fs::write(&path, [0x5au8; ENTROPY_LEN - 1]).expect("write short fixture");
        let error = source
            .fill_request_from(&path)
            .expect_err("short read must fail");
        assert!(error.contains("short read"), "{error}");

        fs::write(&path, [0u8; ENTROPY_LEN]).expect("write zero fixture");
        let error = source
            .fill_request_from(&path)
            .expect_err("all-zero read must fail");
        assert!(error.contains("all-zero"), "{error}");

        fs::remove_file(path).expect("remove entropy fixture");
    }

    #[cfg(not(target_arch = "arm"))]
    #[test]
    fn source_receipt_is_one_line_on_success_and_silent_on_failure() {
        const CHILD: &str = "SHLOSILO_ENTROPY_RECEIPT_CHILD";
        match std::env::var(CHILD).as_deref() {
            Ok("success") => {
                HwrngEntropySource::default()
                    .fill_request()
                    .expect("host entropy read");
                return;
            }
            Ok("failure") => {
                let error = HwrngEntropySource::default()
                    .fill_request_with_receipt("/nonexistent/shlosilo-entropy-receipt", true)
                    .expect_err("missing node must fail");
                assert!(error.contains("nonexistent"), "{error}");
                return;
            }
            _ => {}
        }

        let executable = std::env::current_exe().expect("test executable");
        let test_name =
            "entropy::tests::source_receipt_is_one_line_on_success_and_silent_on_failure";
        let success = std::process::Command::new(&executable)
            .args(["--nocapture", "--exact", test_name])
            .env(CHILD, "success")
            .output()
            .expect("run success child");
        assert!(success.status.success(), "success child failed");
        let stderr = String::from_utf8_lossy(&success.stderr);
        assert_eq!(
            stderr.lines().count(),
            1,
            "success receipt lines: {stderr:?}"
        );
        assert_eq!(
            stderr.lines().next(),
            Some("entropy: /dev/urandom (host-only mode)")
        );

        let failure = std::process::Command::new(&executable)
            .args(["--nocapture", "--exact", test_name])
            .env(CHILD, "failure")
            .output()
            .expect("run failure child");
        assert!(failure.status.success(), "failure child failed");
        assert!(
            failure.stderr.is_empty(),
            "failed source must not print a receipt: {:?}",
            String::from_utf8_lossy(&failure.stderr)
        );
    }
}
