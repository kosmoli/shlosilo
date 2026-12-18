//! Compile-time pins for the frozen handle-backed RNG C-ABI surface.
//!
//! These intentionally use the exact Rust types from `forms/ffi/rng_source.rs`;
//! a pointer, width, or return-type drift is a compile error.

use core::ffi::{c_int, c_uint};
use shlosilo::business::sign::WalletKiRecord;
use shlosilo::ffi::rng_source::{
    shlosilo_attempt_prepare_ffi, shlosilo_review_open_ffi, shlosilo_sign_prepared_ffi,
    ShlosiloPreparedAttempt, ShlosiloRequestEntropy, ShlosiloReviewedRequest,
    ShlosiloSigningRequestContext,
};
use shlosilo::types::key_session::KeySession;

#[test]
fn review_open_signature_pin() {
    const _: unsafe extern "C" fn(
        *const KeySession,
        *const u8,
        c_uint,
        *const ShlosiloSigningRequestContext,
        *const u8,
        u64,
        *mut u8,
        c_uint,
        *mut u8,
        c_uint,
        *mut c_uint,
        *mut c_uint,
        *mut c_uint,
        *mut c_uint,
        *mut u64,
        *mut *mut ShlosiloReviewedRequest,
    ) -> c_int = shlosilo_review_open_ffi;
}

#[test]
fn attempt_prepare_signature_pin() {
    const _: unsafe extern "C" fn(
        *mut ShlosiloReviewedRequest,
        *mut ShlosiloRequestEntropy,
        *mut u8,
        c_uint,
        *mut *mut ShlosiloPreparedAttempt,
    ) -> c_int = shlosilo_attempt_prepare_ffi;
}

#[test]
fn sign_prepared_signature_pin() {
    const _: unsafe extern "C" fn(
        *mut ShlosiloPreparedAttempt,
        *const WalletKiRecord,
        c_uint,
        *mut u8,
        c_uint,
        *mut c_uint,
        *mut u8,
        c_uint,
        *mut u8,
        c_uint,
    ) -> c_int = shlosilo_sign_prepared_ffi;
}

#[cfg(feature = "chain-xmr")]
#[test]
fn xmr_pairing_prepared_signature_pin() {
    use shlosilo::ffi::rng_source::shlosilo_xmr_pairing_prepared_ffi;

    const _: unsafe extern "C" fn(
        *const KeySession,
        *const u8,
        c_uint,
        *const u8,
        u64,
        *const u8,
        *mut ShlosiloRequestEntropy,
        *mut u8,
        c_uint,
        *mut c_uint,
        *mut u8,
        c_uint,
        *mut WalletKiRecord,
        c_uint,
        *mut c_uint,
    ) -> c_int = shlosilo_xmr_pairing_prepared_ffi;
}
