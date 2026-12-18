//! Contract tests for the shared host RNG FFI helper.

#![allow(dead_code)]

mod common;

use common::rng_ffi::{AlignedWorkspace, EntropyScript, SourceHandle, ERR_ENTROPY_UNAVAILABLE};

#[test]
fn aligned_workspace_and_scripted_entropy_are_always_available() {
    let mut workspace = AlignedWorkspace::new(33);
    assert_eq!(workspace.len(), 33);
    assert!(!workspace.is_empty());
    assert_eq!(workspace.as_slice().len(), 33);
    assert!(workspace.as_slice().iter().all(|byte| *byte == 0));
    assert!((workspace.as_slice().as_ptr() as usize).is_multiple_of(16));
    workspace.as_mut_slice()[32] = 0xa5;
    assert_eq!(workspace.as_slice()[32], 0xa5);

    let mut source = SourceHandle::open(EntropyScript::from_results([
        Ok([0x5a; 32]),
        Err(ERR_ENTROPY_UNAVAILABLE),
        Ok([0x24; 32]),
    ]))
    .expect("source opens");
    assert_eq!(source.script().calls(), 0);

    let mut entropy = source.acquire(&[0x41; 32]).expect("first acquire");
    assert_eq!(source.script().calls(), 1);
    assert_eq!(entropy.close(), 0);

    assert_eq!(
        source.acquire(&[0x42; 32]).err(),
        Some(ERR_ENTROPY_UNAVAILABLE)
    );
    assert_eq!(source.script().calls(), 2);

    let entropy = source.acquire(&[0x43; 32]).expect("retry after failure");
    assert_eq!(source.script().calls(), 3);
    drop(entropy);
    assert_eq!(source.close(), 0);
}

#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
fn open_eth_review<'a>(
    session: &'a shlosilo::types::key_session::KeySession,
    request: &'a [u8],
    session_id: shlosilo::rng::identity::SessionIdentity,
    attempt_nonce: u64,
) -> common::rng_ffi::ReviewHandle<'a> {
    use common::rng_ffi::{ReviewContext, ReviewHandle};

    let context = ReviewContext::new("eth-sign-request", 1, 255, 1, None);
    ReviewHandle::open(session, request, &context, session_id, attempt_nonce)
        .expect("ETH review opens")
}

#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
#[test]
fn deterministic_review_rejects_closed_entropy_and_stays_retryable() {
    use common::rng_ffi::{AttemptHandle, ERR_HANDLE_INVALID};
    use shlosilo::rng::identity::SessionIdentity;
    use shlosilo::types::key_session::KeySession;

    let session = KeySession::from_entropy(&[0x11; 16], b"").expect("real KeySession");
    let request = common::eth_lab::real_request_payload();
    let mut review = open_eth_review(&session, &request, SessionIdentity([0x28; 32]), 9);
    assert_eq!(review.requirement(), 0);

    let mut source =
        SourceHandle::open(EntropyScript::from_roots([[0x5a; 32]])).expect("source opens");
    let mut entropy = source.acquire(&[0x99; 32]).expect("entropy acquires");
    assert_eq!(entropy.close(), 0);
    assert!(entropy.as_ptr().is_null());

    assert_eq!(
        AttemptHandle::prepare(&mut review, Some(&mut entropy)).err(),
        Some(ERR_HANDLE_INVALID)
    );
    assert!(
        !review.as_ptr().is_null(),
        "rejected input must not consume review"
    );
    assert_eq!(review.requirement(), 0);

    let mut attempt = AttemptHandle::prepare(&mut review, None).expect("review remains retryable");
    assert!(review.as_ptr().is_null());
    assert_eq!(attempt.close(), 0);
}

#[cfg(all(
    feature = "chain-eth",
    feature = "alloc-fallback",
    feature = "prim-scalar-reduce"
))]
#[test]
fn deterministic_review_rejects_consumed_entropy_and_stays_retryable() {
    use common::rng_ffi::{AttemptHandle, ERR_ENTROPY_REQUIREMENT, ERR_HANDLE_INVALID};
    use shlosilo::rng::identity::SessionIdentity;
    use shlosilo::types::key_session::KeySession;

    let session = KeySession::from_entropy(&[0x11; 16], b"").expect("real KeySession");
    let request = common::eth_lab::real_request_payload();
    let mut consumed_review = open_eth_review(&session, &request, SessionIdentity([0x29; 32]), 10);
    let mut retry_review = open_eth_review(&session, &request, SessionIdentity([0x2a; 32]), 11);

    let mut source =
        SourceHandle::open(EntropyScript::from_roots([[0x5a; 32]])).expect("source opens");
    let mut entropy = source.acquire(&[0x98; 32]).expect("entropy acquires");
    assert_eq!(
        AttemptHandle::prepare(&mut consumed_review, Some(&mut entropy)).err(),
        Some(ERR_ENTROPY_REQUIREMENT)
    );
    assert!(entropy.as_ptr().is_null());

    assert_eq!(
        AttemptHandle::prepare(&mut retry_review, Some(&mut entropy)).err(),
        Some(ERR_HANDLE_INVALID)
    );
    assert!(!retry_review.as_ptr().is_null());
    assert_eq!(retry_review.requirement(), 0);

    let mut attempt = AttemptHandle::prepare(&mut retry_review, None)
        .expect("review remains retryable after consumed entropy rejection");
    assert!(retry_review.as_ptr().is_null());
    assert_eq!(attempt.close(), 0);
}

#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
fn xmr_attempt_id(
    session: &shlosilo::types::key_session::KeySession,
    request: &[u8],
    session_id: shlosilo::rng::identity::SessionIdentity,
    attempt_nonce: u64,
) -> [u8; 32] {
    use shlosilo::business::sign::{review_and_classify, SignInput, SigningRequestContext};
    use shlosilo::canonical::TailView;
    use shlosilo::network::Network;
    use shlosilo::rng::identity::ReviewDigest;
    use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
    use shlosilo::ur::ur_encode::UrTypeTag;

    let (reviewed, _) = review_and_classify(
        request,
        SigningRequestContext {
            type_tag: UrTypeTag::XmrTxUnsigned,
            type_tag_bytes: b"xmr-txunsigned",
            network: Network::MoneroStagenet,
            tail: TailView::CAKE,
            key_source_id: 1,
            account_id: None,
        },
        SignInput::Seed {
            seed: session.seed().expose(),
        },
        ReviewDigest([0; 32]),
        session_id,
        attempt_nonce,
        SIGN_OUTPUT_BUF_MAX_LEN,
        None,
        None,
    )
    .expect("reference XMR classification");
    reviewed.attempt_id().0
}

#[cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]
#[test]
fn entropy_required_review_rejects_closed_entropy_and_stays_retryable() {
    use common::rng_ffi::{AttemptHandle, ReviewContext, ReviewHandle, ERR_HANDLE_INVALID};
    use shlosilo::rng::identity::SessionIdentity;
    use shlosilo::types::key_session::KeySession;

    use common::xmr_lab::{lab_seed, LAB_UNSIGNED};
    use shlosilo::network::Network;

    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab KeySession");
    assert_eq!(session.seed().expose(), &lab_seed());
    let context = ReviewContext::new("xmr-txunsigned", Network::MoneroStagenet as u8, 0, 1, None);
    let session_id = SessionIdentity([0x36; 32]);
    let attempt_nonce = 11;
    let mut review =
        ReviewHandle::open(&session, LAB_UNSIGNED, &context, session_id, attempt_nonce)
            .expect("XMR review opens");
    assert_eq!(review.requirement(), 1);

    let mut source = SourceHandle::open(EntropyScript::from_roots([[0x5a; 32], [0x24; 32]]))
        .expect("source opens");
    let mut closed = source.acquire(&[0; 32]).expect("first entropy acquires");
    assert_eq!(closed.close(), 0);
    assert!(closed.as_ptr().is_null());

    assert_eq!(
        AttemptHandle::prepare(&mut review, Some(&mut closed)).err(),
        Some(ERR_HANDLE_INVALID)
    );
    assert!(
        !review.as_ptr().is_null(),
        "rejected input must not consume entropy-required review"
    );
    assert_eq!(review.requirement(), 1);

    let expected = xmr_attempt_id(&session, LAB_UNSIGNED, session_id, attempt_nonce);
    let mut entropy = source.acquire(&expected).expect("valid entropy acquires");
    let mut attempt = AttemptHandle::prepare(&mut review, Some(&mut entropy))
        .expect("review remains retryable with valid entropy");
    assert!(review.as_ptr().is_null());
    assert!(entropy.as_ptr().is_null());
    assert_eq!(attempt.close(), 0);
}
