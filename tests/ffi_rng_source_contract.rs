//! Contract tests for the handle-backed entropy source and request-entropy FFI.

use core::ffi::{c_int, c_uint, c_void};
use core::mem::size_of;
use core::ptr;
use core::slice;
use std::cell::Cell;

use shlosilo::ffi::rng_handle::ShlosiloHandle;
use shlosilo::ffi::rng_source::{
    shlosilo_attempt_ws_len, shlosilo_entropy_source_close_ffi, shlosilo_entropy_source_open_ffi,
    shlosilo_entropy_source_ws_len, shlosilo_pairing_attempt_id_ffi,
    shlosilo_request_entropy_acquire_ffi, shlosilo_request_entropy_close_ffi,
    shlosilo_request_entropy_ws_len, shlosilo_review_handle_ws_len, shlosilo_review_lines_cap_ffi,
    shlosilo_sign_output_cap_ffi, ShlosiloEntropySource, ShlosiloRequestEntropy,
};

const ERR_ENTROPY_UNAVAILABLE: c_int = -41;
const ERR_ENTROPY_UNHEALTHY: c_int = -42;
const ERR_HANDLE_INVALID: c_int = -43;
const ERR_HANDLE_REENTRY: c_int = -50;

struct FillContext {
    calls: Cell<c_uint>,
    mode: Cell<c_int>,
    root: [u8; 32],
    reenter: Cell<bool>,
    source_alias: Cell<*mut ShlosiloEntropySource>,
    reentry_rc: Cell<c_int>,
}

extern "C" fn fill(out: *mut u8, out_len: c_uint, ctx: *mut c_void) -> c_int {
    // SAFETY: the test keeps FillContext live and uniquely borrowed for the call.
    let ctx = unsafe { &mut *(ctx.cast::<FillContext>()) };
    ctx.calls.set(ctx.calls.get() + 1);
    if ctx.reenter.replace(false) {
        // A copied alias exercises re-entry without clearing the caller's live slot.
        let mut alias = ctx.source_alias.get();
        ctx.reentry_rc
            .set(unsafe { shlosilo_entropy_source_close_ffi(&mut alias) });
    }
    let mode = ctx.mode.get();
    if mode < 0 {
        return mode;
    }
    if out_len != 32 {
        return ERR_ENTROPY_UNAVAILABLE;
    }
    // SAFETY: the callback contract supplies 32 writable bytes.
    unsafe {
        for (i, byte) in ctx.root.iter().enumerate() {
            *out.add(i) = *byte;
        }
    }
    0
}

fn aligned_storage(len: usize) -> Vec<u128> {
    vec![0; len.div_ceil(16)]
}

fn open_source(ctx: &mut FillContext) -> (Vec<u128>, *mut ShlosiloEntropySource) {
    let need = shlosilo_entropy_source_ws_len() as usize;
    assert!(need > 0);
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    ctx.source_alias = Cell::new(ptr::null_mut());
    let mut source = ptr::dangling_mut::<ShlosiloEntropySource>();
    let rc = unsafe {
        shlosilo_entropy_source_open_ffi(
            ws,
            need as c_uint,
            Some(fill),
            (ctx as *mut FillContext).cast::<c_void>(),
            &mut source,
        )
    };
    assert_eq!(rc, 0, "source open must succeed");
    assert!(!source.is_null());
    ctx.source_alias.set(source);
    // The returned pointer must live in the caller-owned workspace payload.
    let start = ws as usize;
    assert!((start..start + need).contains(&(source as usize)));
    (storage, source)
}

#[test]
fn review_lines_capacity_query_returns_exact_abi_capacity() {
    assert_eq!(
        shlosilo_review_lines_cap_ffi(),
        shlosilo::ffi::c_abi::REVIEW_LINES_BUF as c_uint
    );
}

#[test]
fn sign_output_capacity_query_returns_exact_abi_capacity() {
    assert_eq!(
        shlosilo_sign_output_cap_ffi(),
        shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN as c_uint
    );
}

#[test]
fn capacity_queries_are_pure_with_and_without_an_open_source() {
    let mut ctx = FillContext {
        calls: Cell::new(0),
        mode: Cell::new(0),
        root: [0x5a; 32],
        reenter: Cell::new(false),
        source_alias: Cell::new(ptr::null_mut()),
        reentry_rc: Cell::new(99),
    };
    let (_storage, mut source) = open_source(&mut ctx);

    for _ in 0..4 {
        assert!(shlosilo_review_lines_cap_ffi() > 0);
        assert!(shlosilo_sign_output_cap_ffi() > 0);
        assert_eq!(ctx.calls.get(), 0, "capacity queries must not call fill");
    }

    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
    assert!(shlosilo_review_lines_cap_ffi() > 0);
    assert!(shlosilo_sign_output_cap_ffi() > 0);
    assert_eq!(
        ctx.calls.get(),
        0,
        "closed-source queries must not call fill"
    );
}

#[test]
fn source_open_and_all_queries_never_call_fill() {
    let mut ctx = FillContext {
        calls: Cell::new(0),
        mode: Cell::new(0),
        root: [0x5a; 32],
        reenter: Cell::new(false),
        source_alias: Cell::new(ptr::null_mut()),
        reentry_rc: Cell::new(99),
    };
    let (_storage, mut source) = open_source(&mut ctx);
    assert_eq!(ctx.calls.get(), 0, "open must not call fill");

    assert!(shlosilo_entropy_source_ws_len() > 0);
    assert!(shlosilo_request_entropy_ws_len() > 0);
    #[cfg(feature = "chain-eth")]
    assert!(unsafe { shlosilo_review_handle_ws_len(c"eth-sign-request".as_ptr()) } > 0);
    #[cfg(not(feature = "chain-eth"))]
    assert_eq!(
        unsafe { shlosilo_review_handle_ws_len(c"eth-sign-request".as_ptr()) },
        0
    );
    assert!(shlosilo_attempt_ws_len() > 0);
    let mut pairing_id = [0u8; 32];
    let session_id = [0x11u8; 32];
    let rc = unsafe {
        shlosilo_pairing_attempt_id_ffi(
            b"pairing-probe".as_ptr(),
            13,
            session_id.as_ptr(),
            7,
            pairing_id.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(ctx.calls.get(), 0, "queries must not call fill");

    let rc = unsafe { shlosilo_entropy_source_close_ffi(&mut source) };
    assert_eq!(rc, 0);
    assert!(source.is_null());
    assert_eq!(ctx.calls.get(), 0, "close must not call fill");
}

#[test]
fn acquire_rejects_misaligned_source_and_keeps_source_retryable() {
    let mut ctx = FillContext {
        calls: Cell::new(0),
        mode: Cell::new(0),
        root: [0x5a; 32],
        reenter: Cell::new(false),
        source_alias: Cell::new(ptr::null_mut()),
        reentry_rc: Cell::new(99),
    };
    let (_source_storage, mut source) = open_source(&mut ctx);
    let need = shlosilo_request_entropy_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let attempt_id = [0x41u8; 32];
    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    let misaligned = source
        .cast::<u8>()
        .wrapping_add(1)
        .cast::<ShlosiloEntropySource>();
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            misaligned,
            attempt_id.as_ptr(),
            ws,
            need as c_uint,
            &mut entropy,
        )
    };
    assert_eq!(rc, ERR_HANDLE_INVALID);
    assert!(entropy.is_null());
    assert_eq!(ctx.calls.get(), 0);

    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            source,
            attempt_id.as_ptr(),
            ws,
            need as c_uint,
            &mut entropy,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(ctx.calls.get(), 1);
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) },
        0
    );
    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
}

#[test]
fn acquire_calls_fill_exactly_once_and_binds_attempt_id() {
    let mut ctx = FillContext {
        calls: Cell::new(0),
        mode: Cell::new(0),
        root: [0x24; 32],
        reenter: Cell::new(false),
        source_alias: Cell::new(ptr::null_mut()),
        reentry_rc: Cell::new(99),
    };
    let (_source_storage, mut source) = open_source(&mut ctx);
    let need = shlosilo_request_entropy_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let attempt_id = [0x77u8; 32];
    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            source,
            attempt_id.as_ptr(),
            ws,
            need as c_uint,
            &mut entropy,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(ctx.calls.get(), 1, "acquire must call fill exactly once");
    assert!(!entropy.is_null());
    let start = ws as usize;
    assert!((start..start + need).contains(&(entropy as usize)));

    let rc = unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) };
    assert_eq!(rc, 0);
    assert!(entropy.is_null());
    assert_eq!(ctx.calls.get(), 1);
    let rc = unsafe { shlosilo_entropy_source_close_ffi(&mut source) };
    assert_eq!(rc, 0);
}

#[test]
fn acquire_through_copied_source_alias_keeps_canonical_source_usable() {
    let mut ctx = FillContext {
        calls: Cell::new(0),
        mode: Cell::new(0),
        root: [0x5a; 32],
        reenter: Cell::new(false),
        source_alias: Cell::new(ptr::null_mut()),
        reentry_rc: Cell::new(99),
    };
    let (source_storage, mut source) = open_source(&mut ctx);
    let handle_value = unsafe { ptr::read(source.cast::<ShlosiloHandle>()) };
    let mut alias_storage = aligned_storage(size_of::<ShlosiloHandle>());
    // SAFETY: the separate allocation is aligned for ShlosiloHandle and live for the test.
    let source_alias = unsafe {
        ptr::write(
            alias_storage.as_mut_ptr().cast::<ShlosiloHandle>(),
            handle_value,
        );
        alias_storage.as_mut_ptr().cast::<ShlosiloEntropySource>()
    };
    let source_need = shlosilo_entropy_source_ws_len() as usize;
    let canonical_start = source_storage.as_ptr() as usize;
    let canonical_end = canonical_start + source_need;
    let alias_start = alias_storage.as_ptr() as usize;
    let alias_end = alias_start + size_of::<ShlosiloHandle>();
    assert!(
        alias_end <= canonical_start || canonical_end <= alias_start,
        "copied handle alias must use separate storage"
    );

    let need = shlosilo_request_entropy_ws_len() as usize;
    let mut first_storage = aligned_storage(need);
    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            source_alias,
            [0x61u8; 32].as_ptr(),
            first_storage.as_mut_ptr().cast::<u8>(),
            need as c_uint,
            &mut entropy,
        )
    };
    assert_eq!(rc, 0, "acquire must accept a copied source handle alias");
    assert_eq!(
        ctx.calls.get(),
        1,
        "alias acquire must call fill exactly once"
    );
    assert!(!entropy.is_null());
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) },
        0
    );

    let mut second_storage = aligned_storage(need);
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            source,
            [0x62u8; 32].as_ptr(),
            second_storage.as_mut_ptr().cast::<u8>(),
            need as c_uint,
            &mut entropy,
        )
    };
    assert_eq!(
        rc, 0,
        "canonical source must remain usable after alias acquire"
    );
    assert_eq!(
        ctx.calls.get(),
        2,
        "canonical retry must call fill exactly once"
    );
    assert!(!entropy.is_null());
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) },
        0
    );
    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
}

#[test]
fn callback_failures_map_and_leave_source_retryable() {
    for (callback_rc, expected) in [
        (ERR_ENTROPY_UNAVAILABLE, ERR_ENTROPY_UNAVAILABLE),
        (ERR_ENTROPY_UNHEALTHY, ERR_ENTROPY_UNHEALTHY),
        (-7, ERR_ENTROPY_UNAVAILABLE),
    ] {
        let mut ctx = FillContext {
            calls: Cell::new(0),
            mode: Cell::new(callback_rc),
            root: [0x5a; 32],
            reenter: Cell::new(false),
            source_alias: Cell::new(ptr::null_mut()),
            reentry_rc: Cell::new(99),
        };
        let (_source_storage, mut source) = open_source(&mut ctx);
        let need = shlosilo_request_entropy_ws_len() as usize;
        let mut storage = aligned_storage(need);
        let ws = storage.as_mut_ptr().cast::<u8>();
        let attempt_id = [0x31u8; 32];
        let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
        let rc = unsafe {
            shlosilo_request_entropy_acquire_ffi(
                source,
                attempt_id.as_ptr(),
                ws,
                need as c_uint,
                &mut entropy,
            )
        };
        assert_eq!(rc, expected, "callback {callback_rc} mapping");
        assert!(entropy.is_null(), "failure must clear the out-slot");
        assert_eq!(ctx.calls.get(), 1);

        ctx.mode.set(0);
        let rc = unsafe {
            shlosilo_request_entropy_acquire_ffi(
                source,
                attempt_id.as_ptr(),
                ws,
                need as c_uint,
                &mut entropy,
            )
        };
        assert_eq!(rc, 0, "source must remain retryable after callback failure");
        assert_eq!(ctx.calls.get(), 2);
        assert!(!entropy.is_null());
        assert_eq!(
            unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) },
            0
        );
        assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
    }
}

#[test]
fn all_zero_root_is_unhealthy_and_source_is_retryable() {
    let mut ctx = FillContext {
        calls: Cell::new(0),
        mode: Cell::new(0),
        root: [0u8; 32],
        reenter: Cell::new(false),
        source_alias: Cell::new(ptr::null_mut()),
        reentry_rc: Cell::new(99),
    };
    let (_source_storage, mut source) = open_source(&mut ctx);
    let need = shlosilo_request_entropy_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let attempt_id = [0x41u8; 32];
    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            source,
            attempt_id.as_ptr(),
            ws,
            need as c_uint,
            &mut entropy,
        )
    };
    assert_eq!(rc, ERR_ENTROPY_UNHEALTHY);
    assert!(entropy.is_null());
    assert_eq!(ctx.calls.get(), 1);

    ctx.root = [0x42; 32];
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            source,
            attempt_id.as_ptr(),
            ws,
            need as c_uint,
            &mut entropy,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(ctx.calls.get(), 2);
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) },
        0
    );
    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
}

#[test]
fn callback_reentry_returns_handle_reentry_and_preserves_source_payload() {
    let mut ctx = FillContext {
        calls: Cell::new(0),
        mode: Cell::new(0),
        root: [0x5a; 32],
        reenter: Cell::new(true),
        source_alias: Cell::new(ptr::null_mut()),
        reentry_rc: Cell::new(99),
    };
    let (mut source_storage, mut source) = open_source(&mut ctx);
    let source_need = shlosilo_entropy_source_ws_len() as usize;
    let source_ws = source_storage.as_mut_ptr().cast::<u8>();
    // SAFETY: source_ws points to the live source workspace.
    let before = unsafe { slice::from_raw_parts(source_ws, source_need) }.to_vec();

    let need = shlosilo_request_entropy_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let attempt_id = [0x53u8; 32];
    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            source,
            attempt_id.as_ptr(),
            ws,
            need as c_uint,
            &mut entropy,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(ctx.calls.get(), 1);
    assert_eq!(ctx.reentry_rc.get(), ERR_HANDLE_REENTRY);
    // SAFETY: source_ws still points to the live source workspace.
    let after = unsafe { slice::from_raw_parts(source_ws, source_need) };
    assert_eq!(
        after,
        before.as_slice(),
        "re-entry must not touch source payload"
    );

    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) },
        0
    );
    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
}

#[test]
fn callback_source_reopen_returns_handle_reentry_and_preserves_payload() {
    struct ReopenFillContext {
        calls: Cell<c_uint>,
        source_ws: *mut u8,
        source_ws_len: c_uint,
        reopen_rc: Cell<c_int>,
        reopen_slot_cleared: Cell<bool>,
        root: [u8; 32],
    }

    extern "C" fn reopen_fill(out: *mut u8, out_len: c_uint, ctx: *mut c_void) -> c_int {
        // SAFETY: the test keeps ReopenFillContext live and uniquely borrowed.
        let ctx = unsafe { &mut *(ctx.cast::<ReopenFillContext>()) };
        ctx.calls.set(ctx.calls.get() + 1);
        let mut reopened = ptr::dangling_mut::<ShlosiloEntropySource>();
        let rc = unsafe {
            shlosilo_entropy_source_open_ffi(
                ctx.source_ws,
                ctx.source_ws_len,
                Some(reopen_fill),
                (ctx as *mut ReopenFillContext).cast::<c_void>(),
                &mut reopened,
            )
        };
        ctx.reopen_rc.set(rc);
        ctx.reopen_slot_cleared.set(reopened.is_null());
        if out_len != 32 {
            return ERR_ENTROPY_UNAVAILABLE;
        }
        // SAFETY: the callback contract supplies 32 writable bytes.
        unsafe {
            for (i, byte) in ctx.root.iter().enumerate() {
                *out.add(i) = *byte;
            }
        }
        0
    }

    let source_need = shlosilo_entropy_source_ws_len() as usize;
    assert!(source_need > 0);
    let mut source_storage = aligned_storage(source_need);
    let source_ws = source_storage.as_mut_ptr().cast::<u8>();
    let mut ctx = ReopenFillContext {
        calls: Cell::new(0),
        source_ws,
        source_ws_len: source_need as c_uint,
        reopen_rc: Cell::new(99),
        reopen_slot_cleared: Cell::new(false),
        root: [0x6a; 32],
    };
    let mut source = ptr::dangling_mut::<ShlosiloEntropySource>();
    let rc = unsafe {
        shlosilo_entropy_source_open_ffi(
            source_ws,
            source_need as c_uint,
            Some(reopen_fill),
            (&mut ctx as *mut ReopenFillContext).cast::<c_void>(),
            &mut source,
        )
    };
    assert_eq!(rc, 0, "source open must succeed");
    assert!(!source.is_null());
    // SAFETY: source_ws points to the live source workspace.
    let before = unsafe { slice::from_raw_parts(source_ws, source_need) }.to_vec();

    let need = shlosilo_request_entropy_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let attempt_id = [0x54u8; 32];
    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    let rc = unsafe {
        shlosilo_request_entropy_acquire_ffi(
            source,
            attempt_id.as_ptr(),
            ws,
            need as c_uint,
            &mut entropy,
        )
    };
    assert_eq!(rc, 0, "outer acquire must succeed after rejected reopen");
    assert_eq!(ctx.calls.get(), 1, "acquire must call fill exactly once");
    assert_eq!(ctx.reopen_rc.get(), ERR_HANDLE_REENTRY);
    assert!(
        ctx.reopen_slot_cleared.get(),
        "reopen must clear its out-slot"
    );
    // SAFETY: source_ws still points to the live source workspace.
    let after = unsafe { slice::from_raw_parts(source_ws, source_need) };
    assert_eq!(
        after,
        before.as_slice(),
        "re-entry must not touch source payload"
    );

    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) },
        0
    );
    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
}

#[test]
fn null_and_stale_handles_use_frozen_error_codes_and_clear_slots() {
    let mut source = ptr::dangling_mut::<ShlosiloEntropySource>();
    let rc = unsafe { shlosilo_entropy_source_close_ffi(&mut source) };
    assert_eq!(rc, ERR_HANDLE_INVALID);
    assert!(source.is_null());

    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    let rc = unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) };
    assert_eq!(rc, ERR_HANDLE_INVALID);
    assert!(entropy.is_null());

    let mut ctx = FillContext {
        calls: Cell::new(0),
        mode: Cell::new(0),
        root: [0x5a; 32],
        reenter: Cell::new(false),
        source_alias: Cell::new(ptr::null_mut()),
        reentry_rc: Cell::new(99),
    };
    let (_source_storage, mut source) = open_source(&mut ctx);
    let need = shlosilo_request_entropy_ws_len() as usize;
    let mut storage = aligned_storage(need);
    let ws = storage.as_mut_ptr().cast::<u8>();
    let attempt_id = [0x61u8; 32];
    let mut entropy = ptr::dangling_mut::<ShlosiloRequestEntropy>();
    assert_eq!(
        unsafe {
            shlosilo_request_entropy_acquire_ffi(
                source,
                attempt_id.as_ptr(),
                ws,
                need as c_uint,
                &mut entropy,
            )
        },
        0
    );
    assert_eq!(
        unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) },
        0
    );
    let rc = unsafe { shlosilo_request_entropy_close_ffi(&mut entropy) };
    assert_eq!(rc, ERR_HANDLE_INVALID, "NULL alias after close is invalid");
    assert!(entropy.is_null());
    assert_eq!(unsafe { shlosilo_entropy_source_close_ffi(&mut source) }, 0);
}
