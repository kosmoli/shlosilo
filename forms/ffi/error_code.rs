//! ShlosiloError → i32 C-ABI error code conversion (v2 §3.5)
//!
//! C-ABI functions return `i32`: 0 = Ok, negative = error code
//!
//! numeric layout **identical** to ShlosiloErrorKind — L3 gets an i32 and dispatches straight to error handling
//!
//! **Phase 2.5 stub**: converts ShlosiloErrorKind 1:1
//! Phase 5 real implementation: adds the C-ABI-specific wrapping error code (-1 = Unknown)

use crate::error::{ShlosiloError, ShlosiloErrorCode};

/// ShlosiloError → i32 C-ABI error code (stable negative layout, see `ShlosiloErrorCode`)
///
/// **R2 remediation (2026-08-31)**: the original implementation returned a positive number directly via `err.kind as i32` (e.g. 0x0201_0003),
/// contradicting the C-ABI contract of "0 = Ok, negative = error". Now goes through `ShlosiloErrorCode::from_shlosilo_error`
/// stable negative-code mapping (error.rs L2b classification). The raw kind value is still available via Debug logs.
pub fn to_ffi_code(err: &ShlosiloError) -> i32 {
    ShlosiloErrorCode::from_shlosilo_error(*err)
}

/// Generic error (catch-all): a caller receiving this i32 should fall back to the generic error UI
///
/// **Error code alignment (2026-08-31, prerequisite for C host integration)**: after the R2 remediation, `to_ffi_code` goes through
/// `ShlosiloErrorCode` stable negative codes, but these four FFI early-return constants are still independent legacy values
/// (ERR_BUFFER_TOO_SMALL=-3 conflicted with the mapped code BufferTooSmall=-20). Now all folded into
/// `ShlosiloErrorCode` enum as the single source of truth:
/// - ERR_UNKNOWN = UnknownError = -1
/// - ERR_NULL_POINTER = InvalidArgument = -2 (a null argument is an invalid argument)
/// - ERR_BUFFER_TOO_SMALL = BufferTooSmall = **-20** (the old -3 is retired; shlosilo.h updated accordingly)
/// - ERR_PANIC = FfiPanic = -4 (FFI-specific; newly added to the enum)
pub const ERR_UNKNOWN: i32 = ShlosiloErrorCode::UnknownError as i32;
pub const ERR_NULL_POINTER: i32 = ShlosiloErrorCode::InvalidArgument as i32;
pub const ERR_BUFFER_TOO_SMALL: i32 = ShlosiloErrorCode::BufferTooSmall as i32;
pub const ERR_PANIC: i32 = ShlosiloErrorCode::FfiPanic as i32;
/// Z5.2b: generator table storage slot already provided/consumed (terminal).
/// A bare code in the -10..-40 FFI space (same style as -21/-30), not an enum
/// variant: this is an FFI-contract outcome, not a `ShlosiloError` kind.
pub const ERR_SLOT_CONSUMED: i32 = -22;

/// Task 5a: QR key-source session slot already occupied — a live session
/// holds the single slot of the caller's keysource workspace (a second
/// `shlosilo_keysource_qr_open_ffi` on the same workspace answers this before
/// touching anything). Same bare-code style as `ERR_SLOT_CONSUMED`: an
/// FFI-contract outcome of the flux-side glue, not a `ShlosiloError` kind.
pub const ERR_SLOT_OCCUPIED: i32 = -23;

/// Task 8: SE key-source password unlock rejected — the credential was
/// refused (wrong password, empty, or over the SE password bound). One-shot:
/// the glue never retries and never downgrades to another key source. Bare
/// code, same style as `ERR_SLOT_OCCUPIED`.
pub const ERR_AUTH_FAILED: i32 = -24;

/// Task 8: SE key-source secure-element communication failure — the
/// SE/keystore path failed for a reason that is not the password (transport,
/// key-piece derivation, slot read). Bare code, same style as above.
pub const ERR_SE_COMM: i32 = -25;

/// Phase 2 RNG handle contract: entropy source unavailable/timed out.
pub const ERR_ENTROPY_UNAVAILABLE: i32 = -41;
/// Phase 2 RNG handle contract: entropy source unhealthy or returned all-zero root.
pub const ERR_ENTROPY_UNHEALTHY: i32 = -42;
/// Phase 2 RNG handle contract: null, malformed, or unknown opaque handle.
pub const ERR_HANDLE_INVALID: i32 = -43;
/// Phase 2 RNG handle contract: one-shot handle already consumed or closed.
pub const ERR_HANDLE_CONSUMED: i32 = -44;
/// Phase 2 RNG handle contract: stale handle generation.
pub const ERR_HANDLE_GENERATION: i32 = -45;
/// Phase 2 RNG handle contract: reviewed request bytes/identity changed.
pub const ERR_REQUEST_IDENTITY: i32 = -46;
/// Phase 2 RNG handle contract: review/entropy attempt IDs differ.
pub const ERR_ATTEMPT_MISMATCH: i32 = -47;
/// Phase 2 RNG handle contract: deterministic/randomized policy mismatch.
pub const ERR_ENTROPY_REQUIREMENT: i32 = -48;
/// Phase 2 RNG handle contract: output buffer violates the frozen policy.
pub const ERR_OUTPUT_POLICY: i32 = -49;
/// Phase 2 RNG handle contract: callback re-entered a busy handle workspace.
pub const ERR_HANDLE_REENTRY: i32 = -50;

/// Success
pub const OK: i32 = ShlosiloErrorCode::Ok as i32;

/// i32 → &'static str (error description for the L3 UI to display)
///
/// For debugging — the L3 production UI should dispatch on integers, not strings
pub fn describe(code: i32) -> &'static str {
    match code {
        OK => "OK",
        ERR_UNKNOWN => "Unknown error",
        ERR_NULL_POINTER => "Null pointer passed to FFI",
        ERR_BUFFER_TOO_SMALL => "Output buffer too small",
        ERR_PANIC => "Rust panic caught at FFI boundary",
        -10 => "Unsupported chain kind",
        -11 => "Unsupported export protocol",
        -12 => "Unsupported network",
        -13 => "Multisig not supported",
        -14 => "Feature not implemented",
        -15 => "PSBT ownership rejected",
        -21 => "Encoding error",
        -22 => "Generator table slot already consumed",
        -23 => "Key session slot already occupied",
        -24 => "Auth failed (password rejected)",
        -25 => "Secure element communication failure",
        ERR_ENTROPY_UNAVAILABLE => "Entropy unavailable",
        ERR_ENTROPY_UNHEALTHY => "Entropy unhealthy",
        ERR_HANDLE_INVALID => "Invalid RNG handle",
        ERR_HANDLE_CONSUMED => "RNG handle already consumed",
        ERR_HANDLE_GENERATION => "Stale RNG handle generation",
        ERR_REQUEST_IDENTITY => "Reviewed request identity mismatch",
        ERR_ATTEMPT_MISMATCH => "Attempt ID mismatch",
        ERR_ENTROPY_REQUIREMENT => "Entropy requirement mismatch",
        ERR_OUTPUT_POLICY => "Output policy violation",
        ERR_HANDLE_REENTRY => "RNG handle re-entry",
        -30 => "Invalid UR payload",
        -31 => "Invalid mnemonic",
        -32 => "Invalid derivation path",
        -33 => "Invalid dice rolls",
        -40 => "Crypto error",
        -99 => "Invariant violation",
        _ => "Error code from Rust FFI",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{ShlosiloError, ShlosiloErrorKind};

    #[test]
    fn ok_is_zero() {
        assert_eq!(OK, 0);
    }

    #[test]
    fn ffi_code_is_negative_stable() {
        // R2: FFI error codes must be negative (0=Ok contract); go through the stable ShlosiloErrorCode mapping
        let err = ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall);
        assert_eq!(to_ffi_code(&err), -20);
        assert!(to_ffi_code(&err) < 0);
        let ur_err = ShlosiloError::new(ShlosiloErrorKind::UrPayloadInvalidCbor);
        assert_eq!(to_ffi_code(&ur_err), -30);
        assert_eq!(to_ffi_code(&ShlosiloError::ok()), 0);
    }

    #[test]
    fn describe_known_codes() {
        assert_eq!(describe(OK), "OK");
        assert_eq!(describe(ERR_NULL_POINTER), "Null pointer passed to FFI");
        // Task 5b blind spot: the bare FFI-contract codes (-22/-23) have no
        // ShlosiloErrorKind backing — pin their UI strings explicitly.
        assert_eq!(
            describe(ERR_SLOT_CONSUMED),
            "Generator table slot already consumed"
        );
        assert_eq!(describe(ERR_SLOT_CONSUMED), describe(-22));
        assert_eq!(
            describe(ERR_SLOT_OCCUPIED),
            "Key session slot already occupied"
        );
        assert_eq!(describe(ERR_SLOT_OCCUPIED), describe(-23));
        assert_eq!(describe(ERR_AUTH_FAILED), "Auth failed (password rejected)");
        assert_eq!(describe(ERR_AUTH_FAILED), describe(-24));
        assert_eq!(
            describe(ERR_SE_COMM),
            "Secure element communication failure"
        );
        assert_eq!(describe(ERR_SE_COMM), describe(-25));
    }
}
