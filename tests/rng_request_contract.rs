//! Safe-Rust capability binding across account and key-source identities.

#![cfg(feature = "chain-xmr")]

use shlosilo::business::sign::SignInput;
use shlosilo::canonical::TailView;
use shlosilo::network::Network;
use shlosilo::rng::identity::{registry, AttemptId, RequestIdentity, SessionIdentity};
use shlosilo::rng::request::{
    EntropyRequirement, PrepareError, PreparedAttempt, RequestEntropy, ReviewedRequest,
};
use shlosilo::types::key_session::KeySession;
use shlosilo::types::SecretBytes;

const REQUEST: &[u8] = include_bytes!("fixtures/xmr_stagenet_lab_unsigned.bin");
const SESSION_ID: SessionIdentity = SessionIdentity([0x36; 32]);
const ATTEMPT_NONCE: u64 = 12;
const ROOT: [u8; 32] = [0x5a; 32];
const ACCOUNT_A: [u8; 32] = [0xa1; 32];
const ACCOUNT_B: [u8; 32] = [0xb2; 32];

fn review<'a>(
    account_id: [u8; 32],
    key_source_id: u8,
    sign_input: SignInput<'a>,
) -> ReviewedRequest<'a> {
    let identity = RequestIdentity {
        chain_id: registry::CHAIN_ID_XMR,
        network_id: Network::MoneroStagenet as u8,
        evm_chain_id: 0,
        algorithm_id: registry::ALGORITHM_ID_CLSAG,
        tail_view: registry::TAIL_VIEW_INDEXED,
        key_source_id,
        account_id: Some(account_id),
        derivation_path: &[],
        type_tag: b"xmr-txunsigned",
        payload: REQUEST,
    };
    ReviewedRequest::review(
        REQUEST,
        identity,
        sign_input,
        TailView::CAKE,
        b"rng-request-identity-contract",
        SESSION_ID,
        ATTEMPT_NONCE,
    )
    .expect("real XMR request reviews under the explicit identity")
}

fn assert_cross_attempt_rejected(
    reviewed: ReviewedRequest<'_>,
    expected: AttemptId,
    entropy_attempt: AttemptId,
) {
    let entropy = RequestEntropy::from_platform(SecretBytes::new(ROOT), entropy_attempt);
    let error = PreparedAttempt::prepare(reviewed, EntropyRequirement::Once, Some(entropy))
        .expect_err("entropy bound to another identity must be rejected");
    assert_eq!(
        error,
        PrepareError::AttemptMismatch {
            expected,
            actual: entropy_attempt,
        }
    );
}

#[test]
fn account_identity_changes_request_and_attempt_and_rejects_cross_account_entropy() {
    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab KeySession");
    let account_a = review(
        ACCOUNT_A,
        registry::KEY_SOURCE_SEED,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
    );
    let account_a_repeat = review(
        ACCOUNT_A,
        registry::KEY_SOURCE_SEED,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
    );
    let account_b = review(
        ACCOUNT_B,
        registry::KEY_SOURCE_SEED,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
    );

    let digest_a = account_a.request_digest();
    let attempt_a = account_a.attempt_id();
    let digest_b = account_b.request_digest();
    let attempt_b = account_b.attempt_id();
    assert_eq!(digest_a, account_a_repeat.request_digest());
    assert_eq!(attempt_a, account_a_repeat.attempt_id());
    assert_ne!(digest_a, digest_b, "account id is part of RequestDigest");
    assert_ne!(attempt_a, attempt_b, "account id changes AttemptId");

    let entropy_a = RequestEntropy::from_platform(SecretBytes::new(ROOT), attempt_a);
    let prepared_a = PreparedAttempt::prepare(account_a, EntropyRequirement::Once, Some(entropy_a))
        .expect("matching account-A entropy prepares account A");
    assert_eq!(prepared_a.reviewed().request_digest(), digest_a);
    assert_cross_attempt_rejected(account_b, attempt_b, attempt_a);
}

#[test]
fn key_source_identity_changes_request_and_attempt_and_rejects_cross_source_entropy() {
    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab KeySession");
    let seed_source = review(
        ACCOUNT_A,
        registry::KEY_SOURCE_SEED,
        SignInput::Seed {
            seed: session.seed().expose(),
        },
    );
    let session_source = review(
        ACCOUNT_A,
        registry::KEY_SOURCE_SESSION,
        SignInput::Session(&session),
    );

    let seed_digest = seed_source.request_digest();
    let seed_attempt = seed_source.attempt_id();
    let session_digest = session_source.request_digest();
    let session_attempt = session_source.attempt_id();
    assert_ne!(
        seed_digest, session_digest,
        "key-source id is part of RequestDigest"
    );
    assert_ne!(
        seed_attempt, session_attempt,
        "key-source id changes AttemptId"
    );

    let entropy = RequestEntropy::from_platform(SecretBytes::new(ROOT), seed_attempt);
    let prepared = PreparedAttempt::prepare(seed_source, EntropyRequirement::Once, Some(entropy))
        .expect("matching seed-source entropy prepares the seed-source review");
    assert_eq!(prepared.reviewed().request_digest(), seed_digest);
    assert_cross_attempt_rejected(session_source, session_attempt, seed_attempt);
}
