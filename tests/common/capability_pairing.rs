//! Shared test/example helper for the public XMR pairing capability API.
//!
//! The helper is self-contained and uses only public forms types/functions.
//! It derives the pairing attempt identifier, validates and binds a 32-byte
//! platform root through `RequestEntropy::from_platform`, and calls the
//! frozen keys-based pairing consumer. It does not import a zeroization crate;
//! the local root copy is scrubbed by a volatile-write drop guard.

#![cfg(feature = "chain-xmr")]

use core::sync::atomic::{compiler_fence, Ordering};

use shlosilo::business::sign::WalletKiRecord;
use shlosilo::business::xmr_pairing::{
    process_output_export_with_entropy_keys, OutputExportOutcome, PairingEntropyError, PairingWs,
};
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::rng::identity::{AttemptId, SessionIdentity};
use shlosilo::rng::request::RequestEntropy;
use shlosilo::types::phase_trace::PhaseTrace;
use shlosilo::types::SecretBytes;

/// Derive the canonical pairing attempt identifier from public context.
pub fn attempt_id(payload: &[u8], session_id: SessionIdentity, attempt_nonce: u64) -> AttemptId {
    AttemptId::derive_pairing(payload, session_id, attempt_nonce)
}

struct Scrub32([u8; 32]);

impl Scrub32 {
    fn from_slice(bytes: &[u8]) -> Result<Self, ShlosiloError> {
        if bytes.len() != 32 {
            return Err(ShlosiloError::new(
                ShlosiloErrorKind::EntropyInjectionInvalid,
            ));
        }
        let mut root = [0u8; 32];
        root.copy_from_slice(bytes);
        Ok(Self(root))
    }
}

impl Drop for Scrub32 {
    fn drop(&mut self) {
        for byte in self.0.iter_mut() {
            // SAFETY: `byte` points into this live stack value.
            unsafe { core::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

/// Pair one output-export request through the public capability consumer.
///
/// `expected_attempt_id` is derived here from the exact payload/session/nonce,
/// then the supplied 32-byte root is bound to that identifier. The caller owns
/// the pairing workspace, output buffer, and retained-record storage.
#[allow(clippy::too_many_arguments)]
pub fn pair_with_workspace(
    view_sk: &[u8; 32],
    spend_sk: &[u8; 32],
    payload: &[u8],
    entropy: &[u8],
    session_id: SessionIdentity,
    attempt_nonce: u64,
    ws: &mut PairingWs<'_>,
    out: &mut [u8],
    ki_out: &mut [WalletKiRecord],
    ki_written: &mut usize,
) -> Result<OutputExportOutcome, PairingEntropyError> {
    pair_with_workspace_traced(
        view_sk,
        spend_sk,
        payload,
        entropy,
        session_id,
        attempt_nonce,
        ws,
        out,
        ki_out,
        ki_written,
        None,
    )
}

/// Pair one output-export request while forwarding the production phase observer.
#[allow(clippy::too_many_arguments)]
pub fn pair_with_workspace_traced(
    view_sk: &[u8; 32],
    spend_sk: &[u8; 32],
    payload: &[u8],
    entropy: &[u8],
    session_id: SessionIdentity,
    attempt_nonce: u64,
    ws: &mut PairingWs<'_>,
    out: &mut [u8],
    ki_out: &mut [WalletKiRecord],
    ki_written: &mut usize,
    trace: PhaseTrace,
) -> Result<OutputExportOutcome, PairingEntropyError> {
    let expected = attempt_id(payload, session_id, attempt_nonce);
    let root = Scrub32::from_slice(entropy).map_err(PairingEntropyError::Business)?;
    let entropy = RequestEntropy::from_platform(SecretBytes::new(root.0), expected);
    process_output_export_with_entropy_keys(
        view_sk,
        spend_sk,
        payload,
        session_id,
        attempt_nonce,
        expected,
        entropy,
        ws,
        out,
        ki_out,
        ki_written,
        trace,
    )
}

/// Business-error wrapper for callers that only consume `ShlosiloError`.
#[allow(clippy::too_many_arguments)]
pub fn pair_business_with_workspace(
    view_sk: &[u8; 32],
    spend_sk: &[u8; 32],
    payload: &[u8],
    entropy: &[u8],
    session_id: SessionIdentity,
    attempt_nonce: u64,
    ws: &mut PairingWs<'_>,
    out: &mut [u8],
    ki_out: &mut [WalletKiRecord],
    ki_written: &mut usize,
) -> Result<OutputExportOutcome, ShlosiloError> {
    pair_with_workspace(
        view_sk,
        spend_sk,
        payload,
        entropy,
        session_id,
        attempt_nonce,
        ws,
        out,
        ki_out,
        ki_written,
    )
    .map_err(|error| match error {
        PairingEntropyError::Business(error) => error,
        PairingEntropyError::AttemptMismatch { .. } => {
            ShlosiloError::new(ShlosiloErrorKind::InvariantViolation)
        }
    })
}
