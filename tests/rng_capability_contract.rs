//! Affine RNG capability contract tests.
//!
//! These tests pin the review/request binding, entropy-to-attempt binding,
//! one-shot ownership, and deterministic/randomized preparation policy.

use shlosilo::rng::identity::{
    AttemptId, IdentityError, RequestIdentity, ReviewDigest, SessionIdentity,
};
use shlosilo::rng::request::{
    EntropyRequirement, PrepareError, PreparedAttempt, RequestEntropy, ReviewError, ReviewedRequest,
};
use static_assertions::assert_not_impl_any;

const REQUEST_A: &[u8] = b"request-A";
const REQUEST_B: &[u8] = b"request-B";
const SECRET_REQUEST: &[u8] = b"secret-request-payload";
const REVIEW_MODEL: &[u8] = b"canonical-review-model";
const SESSION: SessionIdentity = SessionIdentity([0x24; 32]);
const ATTEMPT_NONCE: u64 = 7;

assert_not_impl_any!(RequestEntropy: Clone, Copy);
assert_not_impl_any!(ReviewedRequest<'static>: Clone, Copy);
assert_not_impl_any!(PreparedAttempt<'static>: Clone, Copy);

fn identity_for(payload: &[u8]) -> RequestIdentity<'_> {
    RequestIdentity {
        chain_id: 0,
        network_id: 0,
        algorithm_id: 1,
        tail_view: 0,
        key_source_id: 0,
        account_id: Some([0x11; 32]),
        derivation_path: &[],
        type_tag: b"crypto-psbt",
        payload,
    }
}

fn review(request: &[u8]) -> Result<ReviewedRequest<'_>, ReviewError> {
    ReviewedRequest::review(
        request,
        identity_for(request),
        REVIEW_MODEL,
        SESSION,
        ATTEMPT_NONCE,
    )
}

fn assert_review_surface(reviewed: &ReviewedRequest<'_>, request: &[u8]) {
    let identity = identity_for(request);
    let request_digest = identity.request_digest().expect("valid request identity");
    assert_eq!(reviewed.request(), request);
    assert_eq!(reviewed.request_digest(), request_digest);
    assert_eq!(
        reviewed.review_digest(),
        ReviewDigest::from_canonical_model(REVIEW_MODEL)
    );
    assert_eq!(
        reviewed.attempt_id(),
        AttemptId::derive(request_digest, SESSION, ATTEMPT_NONCE)
    );
    assert_eq!(reviewed.identity(), identity);
}

#[test]
fn review_binds_the_exact_request_identity_and_attempt() {
    let reviewed = review(REQUEST_A).expect("valid review");
    assert_review_surface(&reviewed, REQUEST_A);
}

#[test]
fn review_rejects_same_length_request_payload_mismatch() {
    assert_eq!(REQUEST_A.len(), REQUEST_B.len());
    let error = ReviewedRequest::review(
        REQUEST_B,
        identity_for(REQUEST_A),
        REVIEW_MODEL,
        SESSION,
        ATTEMPT_NONCE,
    )
    .expect_err("review A must not carry request B");
    assert_eq!(error, ReviewError::RequestPayloadMismatch);
}

#[test]
fn review_rejects_different_length_request_payload_mismatch() {
    let error = ReviewedRequest::review(
        b"request-B-with-a-different-length",
        identity_for(REQUEST_A),
        REVIEW_MODEL,
        SESSION,
        ATTEMPT_NONCE,
    )
    .expect_err("request and identity payload lengths must match");
    assert_eq!(error, ReviewError::RequestPayloadMismatch);
}

#[test]
fn payload_mismatch_is_rejected_before_identity_hashing() {
    let identity = RequestIdentity {
        chain_id: 2,
        ..identity_for(REQUEST_A)
    };
    let error = ReviewedRequest::review(REQUEST_B, identity, REVIEW_MODEL, SESSION, ATTEMPT_NONCE)
        .expect_err("payload guard must run before identity validation and hashing");
    assert_eq!(error, ReviewError::RequestPayloadMismatch);
}

#[test]
fn review_propagates_identity_errors_for_matching_payloads() {
    let identity = RequestIdentity {
        chain_id: 2,
        ..identity_for(REQUEST_A)
    };
    let error = ReviewedRequest::review(REQUEST_A, identity, REVIEW_MODEL, SESSION, ATTEMPT_NONCE)
        .expect_err("invalid identity must be rejected");
    assert_eq!(
        error,
        ReviewError::Identity(IdentityError::UnknownChainId(2))
    );
}

#[test]
fn deterministic_preparation_exposes_exact_review_without_entropy() {
    let reviewed = review(REQUEST_A).expect("valid review");
    let prepared =
        PreparedAttempt::prepare(reviewed, EntropyRequirement::None, None).expect("deterministic");
    assert!(matches!(&prepared, PreparedAttempt::Deterministic(_)));
    assert!(prepared.entropy().is_none());
    assert_review_surface(prepared.reviewed(), REQUEST_A);
}

#[test]
fn randomized_preparation_exposes_exact_review_and_matching_entropy() {
    let reviewed = review(REQUEST_A).expect("valid review");
    let attempt_id = reviewed.attempt_id();
    let entropy = RequestEntropy::from_platform([0x42; 32], attempt_id);
    let prepared = PreparedAttempt::prepare(reviewed, EntropyRequirement::Once, Some(entropy))
        .expect("randomized");
    assert!(matches!(&prepared, PreparedAttempt::Randomized { .. }));
    assert_review_surface(prepared.reviewed(), REQUEST_A);
    assert_eq!(
        prepared.entropy().expect("entropy").attempt_id(),
        attempt_id
    );
}

#[test]
fn deterministic_preparation_rejects_unexpected_entropy() {
    let reviewed = review(REQUEST_A).expect("valid review");
    let entropy = RequestEntropy::from_platform([0x42; 32], reviewed.attempt_id());
    let error = PreparedAttempt::prepare(reviewed, EntropyRequirement::None, Some(entropy))
        .expect_err("deterministic preparation must not consume entropy");
    assert_eq!(error, PrepareError::UnexpectedEntropy);
}

#[test]
fn requirement_error_precedes_attempt_mismatch() {
    let reviewed = review(REQUEST_A).expect("valid review");
    let actual = AttemptId::derive(reviewed.request_digest(), SESSION, ATTEMPT_NONCE + 1);
    let entropy = RequestEntropy::from_platform([0x42; 32], actual);
    let error = PreparedAttempt::prepare(reviewed, EntropyRequirement::None, Some(entropy))
        .expect_err("unexpected entropy must be rejected before attempt matching");
    assert_eq!(error, PrepareError::UnexpectedEntropy);
}

#[test]
fn randomized_preparation_requires_entropy() {
    let reviewed = review(REQUEST_A).expect("valid review");
    let error = PreparedAttempt::prepare(reviewed, EntropyRequirement::Once, None)
        .expect_err("randomized preparation requires entropy");
    assert_eq!(error, PrepareError::MissingEntropy);
}

#[test]
fn randomized_preparation_rejects_mismatched_attempt_id() {
    let reviewed = review(REQUEST_A).expect("valid review");
    let expected = reviewed.attempt_id();
    let actual = AttemptId::derive(reviewed.request_digest(), SESSION, ATTEMPT_NONCE + 1);
    assert_ne!(expected, actual);
    let entropy = RequestEntropy::from_platform([0x42; 32], actual);
    let error = PreparedAttempt::prepare(reviewed, EntropyRequirement::Once, Some(entropy))
        .expect_err("entropy from another attempt must be rejected");
    assert_eq!(error, PrepareError::AttemptMismatch { expected, actual });
}

#[test]
fn debug_output_redacts_request_payload_and_entropy_root() {
    let reviewed = review(SECRET_REQUEST).expect("valid review");
    let reviewed_debug = format!("{reviewed:?}");
    assert!(!reviewed_debug.contains("secret-request-payload"));

    let prepared =
        PreparedAttempt::prepare(reviewed, EntropyRequirement::None, None).expect("deterministic");
    let prepared_debug = format!("{prepared:?}");
    assert!(!prepared_debug.contains("secret-request-payload"));

    let entropy = RequestEntropy::from_platform([0xa5; 32], prepared.reviewed().attempt_id());
    let entropy_debug = format!("{entropy:?}");
    assert!(!entropy_debug.contains(&format!("{:?}", [0xa5; 32])));
}
