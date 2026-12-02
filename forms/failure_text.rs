//! Fixed user-facing failure vocabulary (split-code red line, 2026-10-12/13).
//!
//! Every failure the user can see maps through a fixed word table: one
//! ambiguous phrase per failure class, no rc codes, no QR-derived strings, no
//! internal detail on screen. The 2026-10-29 KI-cap case proved why the
//! mapping needs its own test face: a `-20` (buffer/cap) failure was wearing
//! the `-34` ("key images out of date") wording on the only diagnostic
//! channel we have — the screen.
//!
//! Single source of truth: the table lives HERE as `CStr` literals (one
//! representation, no str/c-str drift); the forgebox UI renders these through
//! the FFI lookups (`shlosilo_sign_failure_text` /
//! `shlosilo_pairing_failure_reason` / `shlosilo_pairing_failure_hint`) and
//! keeps only glue (ki_store precedent). Pinned byte-exactly by
//! `tests/pin_failure_text.rs`.
//!
//! Scope note: the QR-type vocabulary (`ur`-derived strings -> "unknown code"
//! class words, product_task.c) is the same red line family but an input-side
//! table; it stays on the C side for now (pool #57 note).

use core::ffi::CStr;

use crate::error::ShlosiloErrorCode;

/// Sign-page failure text: the complete fixed three-line template for a C-ABI
/// error code. Unmapped codes collapse to the generic "unknown code" entry
/// (class only — the split-code rule keeps diagnostics out of user text).
pub fn sign_failure_text(code: i32) -> &'static CStr {
    match code {
        // KeyImageRecordsMissing / KeyImageRecordsMismatch: the wallet's key
        // image picture is out of step with the device's retention (fix37 fp
        // binding refuses / v2 gap policy refuses / mismatch guard refuses).
        x if x == ShlosiloErrorCode::KeyImageRecordsMissing as i32
            || x == ShlosiloErrorCode::KeyImageRecordsMismatch as i32 =>
        {
            c"sign failed
wallet key images out of date
re-run the wallet key image sync, then retry"
        }
        // ReviewedPayloadMismatch: the request mutated between the review page and the
        // signature. Not a request-shape problem (the same bytes would have signed a
        // moment earlier), so the hint is to start over rather than to change the
        // payment. One phrase, no diagnostics: the code itself is the diagnostic.
        x if x == ShlosiloErrorCode::ReviewedPayloadMismatch as i32 => {
            c"sign failed
request changed after review
scan the request again from your wallet"
        }
        // BufferTooSmall: signed output or request exceeded a fixed buffer
        // (too many inputs / outputs for one transaction).
        x if x == ShlosiloErrorCode::BufferTooSmall as i32 => {
            c"sign failed
request too large
pay with fewer inputs, or split the payment"
        }
        // EncodingError: the scanned request could not be decoded or parsed.
        x if x == ShlosiloErrorCode::EncodingError as i32 => {
            c"sign failed
request data not recognized
re-create the payment and retry"
        }
        // InvalidArgument: the request was parsed but rejected by the
        // signer's input contract.
        x if x == ShlosiloErrorCode::InvalidArgument as i32 => {
            c"sign failed
request not accepted
re-create the payment and retry"
        }
        // InvalidUrPayload: the UR container itself was torn (fountain
        // reassembly produced a message that is not our container).
        x if x == ShlosiloErrorCode::InvalidUrPayload as i32 => {
            c"sign failed
request container damaged
re-scan the request"
        }
        // InvalidDerivationPath: the request asked for a path this device does
        // not derive (foreign purpose / wrong account depth). Retrying the same
        // request cannot help, so the hint must send the user back to the wallet.
        x if x == ShlosiloErrorCode::InvalidDerivationPath as i32 => {
            c"sign failed
request path not supported
use a standard account from this wallet"
        }
        // UnsupportedNetwork: the request's network does not match the wallet's.
        x if x == ShlosiloErrorCode::UnsupportedNetwork as i32 => {
            c"sign failed
network not recognized
check the wallet network setting"
        }
        // UnsupportedChainKind / MultisigNotSupported / FeatureNotImplemented:
        // a shape this firmware does not sign yet (e.g. a multisig account or a
        // script-path spend). One class, one phrase - the user's next move is
        // the same for all three.
        x if x == ShlosiloErrorCode::UnsupportedChainKind as i32
            || x == ShlosiloErrorCode::MultisigNotSupported as i32
            || x == ShlosiloErrorCode::FeatureNotImplemented as i32 =>
        {
            c"sign failed
request type not supported
use a single-key account"
        }
        // CryptoError: the signing math itself failed (bad request key material
        // or an internal fault). A retry is worth one attempt.
        x if x == ShlosiloErrorCode::CryptoError as i32 => {
            c"sign failed
device could not complete the signature
retry once, then report the device"
        }
        // PsbtOwnershipRejected: the request's derivation records name a
        // different wallet. Distinct from "network not recognized" - this is
        // about WHOSE keys, not which chain.
        x if x == ShlosiloErrorCode::PsbtOwnershipRejected as i32 => {
            c"sign failed
request not from this wallet
use the wallet this device was set up for"
        }
        // PrevoutMissing: an input arrived with no prevout data, so the device
        // cannot tell which script it would be satisfying. Not a normal request
        // shape (the wallet could not fetch the previous transaction); the user's
        // move is to re-create the payment, not to retry this one.
        x if x == ShlosiloErrorCode::PrevoutMissing as i32 => {
            c"sign failed
request input data missing
re-create the payment and retry"
        }
        // Unmapped code -- fixed "unknown code" entry, class only.
        _ => {
            c"sign failed
internal error (unknown code)
reboot the device and retry"
        }
    }
}

/// Pairing (scan-page) failure reason line: one fixed phrase per diagnostic
/// class (2026-10-11 split + 2026-10-29 record-cap class).
pub fn pairing_failure_reason(code: i32) -> &'static CStr {
    match code {
        // -20: wallet too large for pairing (record/details cap).
        x if x == ShlosiloErrorCode::BufferTooSmall as i32 => c"too many outputs for this device",
        // -21: container shape.
        x if x == ShlosiloErrorCode::EncodingError as i32 => c"output format not recognized",
        // -40: envelope signature.
        x if x == ShlosiloErrorCode::CryptoError as i32 => c"output signature check failed",
        // -15: pk1/pk2 ownership binding.
        x if x == ShlosiloErrorCode::PsbtOwnershipRejected as i32 => c"output not from this wallet",
        // -2: data error.
        x if x == ShlosiloErrorCode::InvalidArgument as i32 => c"data error",
        _ => c"unrecognized output",
    }
}

/// Pairing failure hint line: the per-class next-step hint (the -20 class
/// must NOT suggest retrying — the cap does not clear on retry).
pub fn pairing_failure_hint(code: i32) -> &'static CStr {
    if code == ShlosiloErrorCode::BufferTooSmall as i32 {
        c"device limit reached"
    } else {
        c"move camera away, retry"
    }
}

/// Prompt for the seed-plate scan page.
pub fn seed_scan_prompt() -> &'static CStr {
    c"scan qr"
}

/// Persistent liveness row for an actual key session.
pub fn seed_scan_alive() -> &'static CStr {
    c"key session alive"
}

/// Transient status while a completed request is being prepared for review.
pub fn seed_scan_computing() -> &'static CStr {
    c"computing"
}

/// Normal product scanning after a symbol has been decoded.
pub fn seed_scan_scanning() -> &'static CStr {
    c"scanning"
}

/// A seed plate created or confirmed the live key session.
pub fn seed_scan_key_loaded() -> &'static CStr {
    c"KEY LOADED"
}

/// A different seed plate replaced the live key session.
pub fn seed_scan_key_replaced() -> &'static CStr {
    c"KEY REPLACED"
}

/// Idle product scanning: the live view is waiting for a decoded QR symbol.
pub const fn seed_scan_point_to_qr() -> &'static CStr {
    c"point camera at QR"
}

/// A seed plate could not be decoded.
pub fn seed_scan_unreadable() -> &'static CStr {
    c"seed plate unreadable"
}

/// A decoded seed plate was rejected.
pub fn seed_scan_rejected() -> &'static CStr {
    c"seed plate rejected"
}

/// A request needs a live key session first.
pub fn seed_scan_need_session() -> &'static CStr {
    c"scan seed plate first"
}

/// A decoded QR was not valid for the current stage.
pub fn seed_scan_wrong_qr() -> &'static CStr {
    c"wrong qr"
}

/// A request or unrelated QR arrived before a seed plate.
pub fn seed_scan_wrong_plate() -> &'static CStr {
    c"wrong qr: seed plate"
}

/// XMR pairing completed; a different UR type arrived.
pub fn seed_scan_wrong_unsigned() -> &'static CStr {
    c"wrong qr: unsigned tx"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The review-mismatch code must reach its own page, not the generic
    /// "unknown code" one: the operator needs to know the request changed, and
    /// the generic page would send them looking for a different problem.
    #[test]
    fn reviewed_payload_mismatch_has_its_own_page() {
        let own = sign_failure_text(ShlosiloErrorCode::ReviewedPayloadMismatch as i32)
            .to_str()
            .unwrap();
        let generic = sign_failure_text(-12345).to_str().unwrap();
        assert!(own.contains("request changed after review"), "{own}");
        assert!(own.contains("scan the request again"), "{own}");
        assert_ne!(own, generic);
        // Whatever else happens, the page must never leak the numeric code or an
        // internal path: the first line is always the same fixed opener.
        assert!(own.starts_with("sign failed\n"), "{own}");
        assert!(!own.contains("-17"), "{own}");
    }
}
