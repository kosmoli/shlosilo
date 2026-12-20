//! Production QR FFI must publish a session with its signing cache ready.

#![cfg(feature = "chain-xmr")]

use shlosilo_flux_keysource::keysource::ffi::{
    shlosilo_keysource_qr_close_ffi, shlosilo_keysource_qr_open_ffi, shlosilo_keysource_qr_ws_len,
};

#[test]
fn qr_ffi_builds_cache_before_publishing() {
    let entropy = [0x11u8; 16];
    let mut workspace = vec![0u8; shlosilo_keysource_qr_ws_len() as usize];
    let mut session = core::ptr::null();
    let rc = unsafe {
        shlosilo_keysource_qr_open_ffi(
            workspace.as_mut_ptr(),
            workspace.len() as core::ffi::c_uint,
            entropy.as_ptr(),
            entropy.len() as core::ffi::c_uint,
            &mut session,
        )
    };
    assert_eq!(rc, 0, "QR FFI open must succeed");
    assert!(!session.is_null(), "QR FFI open must publish a session");
    // SAFETY: the successful open returned the live workspace-owned session;
    // it remains valid until the matching close below.
    assert!(
        unsafe { (*session).has_subaddress_cache() },
        "production QR FFI must build the cache before publication"
    );
    assert_eq!(
        unsafe { shlosilo_keysource_qr_close_ffi(workspace.as_mut_ptr()) },
        0
    );
}
