//! Review/sign binding: the bytes you signed are the bytes that were reviewed.
//!
//! # Why this module exists (chain-axis design §5, S11a)
//!
//! The review face and the signing face take the same payload **twice**: a carrier reviews a
//! request, the operator confirms, and the carrier signs. Nothing in the type system said those
//! two payloads were the same buffer — the invariant rested on the carrier's discipline, which is
//! exactly the kind of guarantee that survives until someone refactors a buffer.
//!
//! This module gives the invariant a shape that can be checked: capability
//! construction through [`crate::rng::request::ReviewedRequest::review`] binds
//! the exact request bytes to their canonical identity, and
//! [`crate::business::sign::sign_prepared`] revalidates that binding at the
//! final production boundary. A mismatch is `ReviewedPayloadMismatch` — the
//! dedicated kind for a request changing between review and signing.
//!
//! Production C-ABI note: the handle-backed path publishes a
//! [`crate::rng::request::ReviewedRequest`] and uses
//! [`crate::business::sign::sign_prepared`] via
//! `ffi/rng_source.rs::shlosilo_sign_prepared_ffi`. It exposes the signing attempt ID through
//! `shlosilo_review_attempt_id_ffi` rather than returning a raw digest. [`ReviewedDigest`] remains
//! the canonical review data used to bind the request bytes.
//!
//! # What this deliberately does NOT do (Kosmo's ruling, 2026-11-26)
//!
//! It does not authorize anything. `forms` holds no flow state: there is no `approved: bool`, no
//! latch, no session. Whether the operator actually pressed confirm is the product flow's
//! business, and that lives in `flux/shell` — the shell is what calls review, waits for the
//! confirmation action, and only then calls sign. Two separate invariants:
//!
//!   * **所审即所签** (this module): the bytes signed are the bytes reviewed. Data identity.
//!   * **未授权不得签** (`flux/shell`): nothing is signed without the operator's confirmation.
//!     Flow obbligation.
//!
//! Keeping them apart is what lets a carrier compose them differently (a session-based flow, a
//! single-shot flow) without `forms` learning about either.
//!
//! # What it cannot promise
//!
//! A digest proves the bytes match; it does not prove the operator read them. That is a UI
//! question and is pinned by the review-face tests, not here.

use crate::encoding::sha256;
use crate::error::{Result, ShlosiloError, ShlosiloErrorKind};

/// SHA-256 of exactly the request bytes the review face rendered.
///
/// Deliberately opaque and `Copy`: it is data about the request, not a capability. Carrying it
/// costs 32 bytes and no allocation. The handle-backed production FFI retains it inside
/// [`crate::rng::request::ReviewedRequest`] and exposes the attempt ID instead of returning this
/// digest as a raw `[u8; 32]`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReviewedDigest([u8; 32]);

impl ReviewedDigest {
    /// Digest the request bytes that were just rendered for review.
    ///
    /// # Errors
    /// Only if the hash itself fails (it cannot for SHA-256 over a slice), so callers treat the
    /// result as infallible in practice.
    pub fn of(payload: &[u8]) -> Result<Self> {
        let digest = sha256::hash(payload)?;
        Ok(Self(digest))
    }

    /// Wrap a digest supplied by a caller retaining a raw digest across a reboot.
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl core::fmt::Debug for ReviewedDigest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // A digest is not secret, but printing it in full makes log lines long and is never what
        // a reader wants; the first four bytes identify it well enough for forensics.
        write!(
            f,
            "ReviewedDigest({:02x}{:02x}{:02x}{:02x}…)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// Check that `payload` is byte-for-byte the request `reviewed` was taken from.
///
/// Pure raw-digest utility retained for callers that already carry
/// [`ReviewedDigest`]; the capability path uses
/// [`crate::rng::request::ReviewedRequest`] and revalidates at `sign_prepared`.
/// A carrier can still fail fast before it stages entropy, opens a workspace,
/// or touches key material.
///
/// # Errors
/// `ReviewedPayloadMismatch` when the digests differ.
pub fn verify_reviewed(payload: &[u8], reviewed: ReviewedDigest) -> Result<()> {
    let actual = ReviewedDigest::of(payload)?;
    if actual != reviewed {
        return Err(ShlosiloError::new(
            ShlosiloErrorKind::ReviewedPayloadMismatch,
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::request::ReviewedRequest;

    const REQUEST: &[u8] = b"\x01\x02\x03 a request the operator reviewed";

    fn keyed_review<'a>(request: &'a [u8], seed: &'a [u8; 64]) -> ReviewedRequest<'a> {
        use crate::business::sign::SignInput;
        use crate::canonical::TailView;
        use crate::rng::identity::{registry, RequestIdentity, SessionIdentity};

        let identity = RequestIdentity {
            chain_id: registry::CHAIN_ID_XMR,
            network_id: registry::NETWORK_ID_MONERO_MAINNET,
            evm_chain_id: 0,
            algorithm_id: registry::ALGORITHM_ID_CLSAG,
            tail_view: registry::TAIL_VIEW_KEYED,
            key_source_id: registry::KEY_SOURCE_SEED,
            account_id: Some([0x11; 32]),
            derivation_path: &[],
            type_tag: b"xmr-txunsigned",
            payload: request,
        };
        ReviewedRequest::review(
            request,
            identity,
            SignInput::Seed { seed },
            TailView::KEYED,
            b"",
            SessionIdentity([0x36; 32]),
            0,
        )
        .unwrap()
    }

    #[test]
    fn digest_is_of_the_exact_bytes() {
        let a = ReviewedDigest::of(REQUEST).unwrap();
        let b = ReviewedDigest::of(REQUEST).unwrap();
        assert_eq!(a, b, "the same bytes must digest the same way");
        assert_eq!(a.to_bytes().len(), 32);
    }

    #[test]
    fn a_single_changed_byte_changes_the_digest() {
        let mut other = REQUEST.to_vec();
        other[0] ^= 0x01;
        assert_ne!(
            ReviewedDigest::of(REQUEST).unwrap(),
            ReviewedDigest::of(&other).unwrap(),
            "one flipped bit must not digest equal — otherwise the binding is decoration"
        );
    }

    #[test]
    fn verify_accepts_the_reviewed_bytes() {
        let reviewed = ReviewedDigest::of(REQUEST).unwrap();
        verify_reviewed(REQUEST, reviewed).expect("the reviewed bytes must verify");
    }

    #[test]
    fn verify_refuses_bytes_that_were_not_reviewed() {
        let reviewed = ReviewedDigest::of(REQUEST).unwrap();
        let mut tampered = REQUEST.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        let err = verify_reviewed(&tampered, reviewed).expect_err("must refuse");
        assert_eq!(err.kind, ShlosiloErrorKind::ReviewedPayloadMismatch);
    }

    #[test]
    fn verify_refuses_a_digest_from_another_request() {
        // The interesting case for a carrier: right payload, digest kept from a previous request.
        let elsewhere = ReviewedDigest::of(b"a different request").unwrap();
        let err = verify_reviewed(REQUEST, elsewhere).expect_err("must refuse");
        assert_eq!(err.kind, ShlosiloErrorKind::ReviewedPayloadMismatch);
    }

    /// Two independent immutable same-length buffers make the mirror explicit:
    /// review A must not carry request B, and the constructor rejects before
    /// prepare/sign can touch seed, workspace, output, or signer state.
    #[test]
    fn review_rejects_immutable_mirror_before_prepare() {
        use crate::business::sign::SignInput;
        use crate::canonical::TailView;
        use crate::rng::identity::{registry, RequestIdentity, SessionIdentity};
        use crate::rng::request::ReviewError;

        let other = b"\x01\x02\x03 a request the operator revieweX";
        assert_eq!(other.len(), REQUEST.len());
        let identity = RequestIdentity {
            chain_id: registry::CHAIN_ID_BTC,
            network_id: registry::NETWORK_ID_BITCOIN_MAINNET,
            evm_chain_id: 0,
            algorithm_id: registry::ALGORITHM_ID_ECDSA,
            tail_view: registry::TAIL_VIEW_NOT_APPLICABLE,
            key_source_id: registry::KEY_SOURCE_SEED,
            account_id: Some([0x11; 32]),
            derivation_path: &[],
            type_tag: b"crypto-psbt",
            payload: REQUEST,
        };
        let seed = [0u8; 64];
        let error = ReviewedRequest::review(
            other,
            identity,
            SignInput::Seed { seed: &seed },
            TailView::CAKE,
            b"canonical-review-model",
            SessionIdentity([0x36; 32]),
            0,
        )
        .expect_err("review A must not carry request B");
        assert_eq!(error, ReviewError::RequestPayloadMismatch);
    }

    /// The keyed-tail digest constructor keeps the same mismatch ordering even
    /// when mnemonic restoration would fail first on the signing path.
    #[test]
    fn review_with_digest_rejects_keyed_immutable_mirror_before_prepare() {
        use crate::business::sign::SignInput;
        use crate::canonical::TailView;
        use crate::entropy::mnemonic::{Mnemonic, WordCount};
        use crate::rng::identity::{registry, RequestIdentity, ReviewDigest, SessionIdentity};
        use crate::rng::request::ReviewError;

        let other = b"\x01\x02\x03 a request the operator revieweX";
        assert_eq!(other.len(), REQUEST.len());
        let identity = RequestIdentity {
            chain_id: registry::CHAIN_ID_XMR,
            network_id: crate::network::Network::MoneroMainnet as u8,
            evm_chain_id: 0,
            algorithm_id: registry::ALGORITHM_ID_CLSAG,
            tail_view: registry::TAIL_VIEW_KEYED,
            key_source_id: registry::KEY_SOURCE_SEED,
            account_id: Some([0x11; 32]),
            derivation_path: &[],
            type_tag: b"xmr-txunsigned",
            payload: REQUEST,
        };
        let mnemonic = Mnemonic::from_indices(&[0; 12], WordCount::Words12).unwrap();
        let review_digest = ReviewDigest::from_canonical_segments(core::iter::empty());
        let error = ReviewedRequest::review_with_digest(
            other,
            identity,
            SignInput::Mnemonic {
                mnemonic,
                passphrase: &[],
            },
            TailView::KEYED,
            review_digest,
            SessionIdentity([0x36; 32]),
            0,
        )
        .expect_err("keyed review A must not carry request B");
        assert_eq!(error, ReviewError::RequestPayloadMismatch);
    }

    #[test]
    fn an_empty_request_is_reviewable_and_binds() {
        // Degenerate but reachable: an empty payload must not become a wildcard that anything
        // verifies against.
        let empty = ReviewedDigest::of(b"").unwrap();
        verify_reviewed(b"", empty).expect("empty binds to empty");
        assert!(verify_reviewed(b"x", empty).is_err());
    }

    #[test]
    fn sign_prepared_revalidates_immutable_mirror_before_preflight() {
        use crate::business::sign::sign_prepared;
        use crate::error::ShlosiloErrorKind;
        use crate::rng::request::PreparedAttempt;
        use crate::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;

        let request_a = b"request-A";
        let request_b = b"request-B";
        assert_eq!(request_a.len(), request_b.len());
        let seed = [0u8; 64];
        let mut reviewed = keyed_review(request_a, &seed);

        // Test-only mirror: neither borrowed request buffer is mutated.
        reviewed.identity_mut().payload = request_b;
        let mut out = [0xa5u8; SIGN_OUTPUT_BUF_MAX_LEN];
        let error = sign_prepared(
            PreparedAttempt::Deterministic(reviewed),
            &[],
            None,
            None,
            &mut out,
        )
        .expect_err("a mismatched immutable mirror must be refused");

        assert_eq!(
            error.kind,
            ShlosiloErrorKind::ReviewedPayloadMismatch,
            "the final boundary must reject the mirror before preflight or signing"
        );
        assert!(
            out.iter().all(|byte| *byte == 0xa5),
            "the consumed attempt must leave the output sentinel untouched"
        );
    }

    #[test]
    fn sign_prepared_byte_guard_rejects_mirror_with_matching_recomputed_digest() {
        use crate::business::sign::sign_prepared;
        use crate::error::ShlosiloErrorKind;
        use crate::rng::request::PreparedAttempt;
        use crate::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;

        let request_a = b"request-A";
        let request_b = b"request-B";
        assert_eq!(request_a.len(), request_b.len());
        let seed = [0u8; 64];
        let mut reviewed = keyed_review(request_a, &seed);
        reviewed.identity_mut().payload = request_b;
        // Make the digest guard agree with the mutated identity so this pin
        // reaches the independent byte-equality guard at the final boundary.
        *reviewed.request_digest_mut() = reviewed.identity().request_digest().unwrap();

        let mut out = [0xa5u8; SIGN_OUTPUT_BUF_MAX_LEN];
        let error = sign_prepared(
            PreparedAttempt::Deterministic(reviewed),
            &[],
            None,
            None,
            &mut out,
        )
        .expect_err("request and identity bytes must match even when digests agree");

        assert_eq!(error.kind, ShlosiloErrorKind::ReviewedPayloadMismatch);
        assert!(out.iter().all(|byte| *byte == 0xa5));
    }

    #[test]
    fn sign_prepared_revalidates_identity_digest_before_preflight() {
        use crate::business::sign::sign_prepared;
        use crate::error::ShlosiloErrorKind;
        use crate::network::Network;
        use crate::rng::request::PreparedAttempt;
        use crate::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;

        let request = b"request-A";
        let seed = [0u8; 64];
        let mut reviewed = keyed_review(request, &seed);
        reviewed.identity_mut().network_id = Network::MoneroStagenet as u8;

        let mut out = [0xa5u8; SIGN_OUTPUT_BUF_MAX_LEN];
        let error = sign_prepared(
            PreparedAttempt::Deterministic(reviewed),
            &[],
            None,
            None,
            &mut out,
        )
        .expect_err("a changed identity must not retain the reviewed request digest");

        assert_eq!(
            error.kind,
            ShlosiloErrorKind::ReviewedPayloadMismatch,
            "the recomputed identity digest must match the reviewed digest"
        );
        assert!(
            out.iter().all(|byte| *byte == 0xa5),
            "digest rejection must leave the output sentinel untouched"
        );
    }

    #[test]
    fn sign_prepared_maps_invalid_identity_to_invariant_violation() {
        use crate::business::sign::sign_prepared;
        use crate::error::ShlosiloErrorKind;
        use crate::rng::request::PreparedAttempt;
        use crate::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;

        let request = b"request-A";
        let seed = [0u8; 64];
        let mut reviewed = keyed_review(request, &seed);
        reviewed.identity_mut().chain_id = 0xff;

        let mut out = [0xa5u8; SIGN_OUTPUT_BUF_MAX_LEN];
        let error = sign_prepared(
            PreparedAttempt::Deterministic(reviewed),
            &[],
            None,
            None,
            &mut out,
        )
        .expect_err("an invalid mutated identity must be refused");

        assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
        assert!(out.iter().all(|byte| *byte == 0xa5));
    }

    #[cfg(feature = "chain-eth")]
    #[test]
    fn sign_prepared_revalidates_evm_chain_id_at_independent_preflight() {
        use crate::business::sign::{sign_prepared, SignInput};
        use crate::canonical::TailView;
        use crate::error::ShlosiloErrorKind;
        use crate::rng::identity::{registry, RequestIdentity, SessionIdentity};
        use crate::rng::request::PreparedAttempt;
        use crate::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
        use alloc::vec;

        let fields = vec![
            crate::chain::eth::rlp::encode_uint(137),
            crate::chain::eth::rlp::encode_uint(0),
            crate::chain::eth::rlp::encode_uint(1),
            crate::chain::eth::rlp::encode_uint(100),
            crate::chain::eth::rlp::encode_uint(21_000),
            crate::chain::eth::rlp::encode_bytes(&[0x11; 20]),
            crate::chain::eth::rlp::encode_uint(1),
            crate::chain::eth::rlp::encode_bytes(&[]),
            crate::chain::eth::rlp::encode_list(&[]),
        ];
        let mut raw = vec![0x02];
        raw.extend_from_slice(&crate::chain::eth::rlp::encode_list(&fields));
        let request = crate::encoding::cbor::encode_map(&[
            (
                crate::encoding::cbor::encode_uint(1),
                crate::encoding::cbor::encode_tag(
                    37,
                    &crate::encoding::cbor::encode_bytes(&[0x9b; 16]),
                ),
            ),
            (
                crate::encoding::cbor::encode_uint(2),
                crate::encoding::cbor::encode_bytes(&raw),
            ),
            (
                crate::encoding::cbor::encode_uint(3),
                crate::encoding::cbor::encode_uint(4),
            ),
            (
                crate::encoding::cbor::encode_uint(4),
                crate::encoding::cbor::encode_uint(137),
            ),
        ]);
        let identity = RequestIdentity {
            chain_id: registry::CHAIN_ID_ETH,
            network_id: crate::network::Network::EthereumMainnet as u8,
            evm_chain_id: 137,
            algorithm_id: registry::ALGORITHM_ID_ECDSA,
            tail_view: registry::TAIL_VIEW_NOT_APPLICABLE,
            key_source_id: registry::KEY_SOURCE_SEED,
            account_id: Some([0x11; 32]),
            derivation_path: &[],
            type_tag: b"eth-sign-request",
            payload: &request,
        };
        let seed = [0u8; 64];
        let mut reviewed = ReviewedRequest::review(
            &request,
            identity,
            SignInput::Seed { seed: &seed },
            TailView::CAKE,
            b"evm-chain-id-preflight",
            SessionIdentity([0x36; 32]),
            0,
        )
        .expect("valid Ethereum review");

        reviewed.identity_mut().evm_chain_id = 138;
        // Refresh the stored digest so the independent preflight comparison is
        // the guard that rejects this identity mutation.
        *reviewed.request_digest_mut() = reviewed.identity().request_digest().unwrap();

        let mut out = [0xa5u8; SIGN_OUTPUT_BUF_MAX_LEN];
        let error = sign_prepared(
            PreparedAttempt::Deterministic(reviewed),
            &[],
            None,
            None,
            &mut out,
        )
        .expect_err("preflight must compare the real EVM chain ID");

        assert_eq!(error.kind, ShlosiloErrorKind::InvariantViolation);
        assert!(out.iter().all(|byte| *byte == 0xa5));
    }
}
