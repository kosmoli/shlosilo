//! Root-boundary contract for dependency-free RNG test fixtures.
//!
//! Support roots become one-shot request entropy only here, through
//! `RequestEntropy::from_platform`.

use rng_test_support::{FixedEntropy, ScriptedEntropy};
use shlosilo::rng::{identity::AttemptId, request::RequestEntropy};
use shlosilo::types::SecretBytes;

const ROOT_A: [u8; 32] = [0x11; 32];
const ROOT_B: [u8; 32] = [0x22; 32];
const ATTEMPT_A: AttemptId = AttemptId([0xa1; 32]);
const ATTEMPT_B: AttemptId = AttemptId([0xa2; 32]);
const ATTEMPT_C: AttemptId = AttemptId([0xa3; 32]);

#[test]
fn fixed_root_wraps_with_the_supplied_attempt_binding() {
    let fixed = FixedEntropy::new(ROOT_A);
    let entropy = RequestEntropy::from_platform(SecretBytes::new(fixed.root()), ATTEMPT_A);

    assert_eq!(entropy.attempt_id(), ATTEMPT_A);
}

#[test]
fn scripted_roots_wrap_in_order_and_exhaust_before_construction() {
    let roots = [ROOT_A, ROOT_B];
    let mut scripted = ScriptedEntropy::new(roots);

    let first_root = scripted.next_root().expect("first scripted root");
    let first = RequestEntropy::from_platform(SecretBytes::new(first_root), ATTEMPT_A);
    assert_eq!(first.attempt_id(), ATTEMPT_A);

    let second_root = scripted.next_root().expect("second scripted root");
    let second = RequestEntropy::from_platform(SecretBytes::new(second_root), ATTEMPT_B);
    assert_eq!(second.attempt_id(), ATTEMPT_B);

    let exhausted_root = scripted.next_root();
    assert!(exhausted_root.is_none());
    let exhausted_entropy =
        exhausted_root.map(|root| RequestEntropy::from_platform(SecretBytes::new(root), ATTEMPT_C));
    assert!(exhausted_entropy.is_none());
}
