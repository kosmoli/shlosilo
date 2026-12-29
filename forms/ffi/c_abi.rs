//! C-ABI shim functions for L3 imperative shell (v2 §3.5 + §7.3)
//!
//! **P6.0e finalized form**:
//! - Length-style functions carry an `actual_len: *mut c_uint` out-param (the return value is only a status code)
//! - null pointer → ERR_NULL_POINTER (no longer BufferTooSmall)
//! - catch_unwind kept (zero-cost fallback: under release panic = abort it is a no-op)
//!
//! **v2 §4.1 invariants**:
//! - ❌ seed never crosses the FFI — handle-backed signing borrows a
//!   `KeySession`; mnemonic indices remain only on non-signing export/create
//!   entries
//! - ✅ FFI accepts public material and returns public output
//! - ✅ handle-backed signing borrows a flux-constructed `KeySession`; no
//!   seed/mnemonic parameter crosses the FFI, and the session is dropped in
//!   place via `shlosilo_session_free_ffi`

#[cfg(feature = "std")]
extern crate std;

// Z6 (C1 remediation, 2026-10-07): `alloc` is gated again. Nothing on the
// production face allocates — the session handle reclaim is a plain
// `drop_in_place` over CALLER-owned storage (R3/Z3.3c caller-workspace
// contract, see `shlosilo_session_free_ffi`), so the crate graph carries no
// allocator lang item. Instruments: `scripts/z6_langitem_check.sh` must
// report GRAPH-CLEAN and `probes/noalloc/build.sh` must link the sign paths
// against a C main with NO allocator. The declaration below remains only for
// the alloc-fallback face and the test modules in this file.
#[cfg(any(feature = "alloc-fallback", test))]
extern crate alloc;

/// catch_unwind shim: actually catches panics under std; direct call under no_std (panic=abort)
#[cfg(feature = "std")]
macro_rules! ffi_catch_unwind {
    ($body:expr) => {
        std::panic::catch_unwind($body)
    };
}
#[cfg(not(feature = "std"))]
macro_rules! ffi_catch_unwind {
    ($body:expr) => {{
        let r: ::core::result::Result<_, ::core::convert::Infallible> =
            ::core::result::Result::Ok($body());
        r
    }};
}

use crate::business;
use crate::business::ki_store::KiStoreMergeError;
use crate::derivation::path::DerivationPath;
use crate::entropy::mnemonic::{Mnemonic, WordCount};
use crate::error::{ShlosiloError, ShlosiloErrorCode, ShlosiloErrorKind};
use crate::ffi::error_code::{
    to_ffi_code, ERR_BUFFER_TOO_SMALL, ERR_NULL_POINTER, ERR_PANIC, ERR_UNKNOWN, OK,
};
use crate::network::Network;
use crate::types::SecretBytes;
use core::ffi::{c_char, c_int, c_uint};
use core::slice;

fn err(kind: ShlosiloErrorKind) -> ShlosiloError {
    ShlosiloError::new(kind)
}

// --- P2-03: FFI entry resource caps (external payload budgets) ---
/// passphrase cap: BIP-39 has no protocol limit, BIP-32 practice is ≤ 256B; overlong input is treated as invalid
const PASSPHRASE_MAX_LEN: usize = 256;
/// dice rolls cap: 24 words = 256 bit entropy, a 6-sided die needs ≥ 99 rolls; 1024 already exceeds the margin
const ROLLS_MAX_COUNT: usize = 1024;
/// Audit #5 P0-03: output-side budget — signature output ≤ payload + 512 overhead (unified at the 16KiB scale)
/// Caller-buffer budget for a signed artifact. Deliberately NOT tied to the
/// (inbound) reassembly cap: the outbound direction is bounded by our own fragment
/// choice, see `types::caps::SIGN_OUTPUT_BUF_MAX_LEN`.
/// export_readonly output upper bound (a CryptoHDKey UR is ≈ 500B; unified with sign output to guard against over-declared capacity)
const EXPORT_OUTPUT_BUF_MAX_LEN: usize = crate::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN + 512;
/// mnemonic output buffer (create_account: 24 words × 2B)
const MNEMONIC_BUF_MAX_LEN: usize = crate::entropy::mnemonic::MAX_MNEMONIC_WORDS * 2;
/// DerivationPath element count cap (path.rs MAX_DEPTH)
const PATH_ELEMS_MAX: usize = crate::derivation::path::MAX_DEPTH;

/// Writes the actual length back to the out-param; null pointer allowed (the caller may only query status)
///
/// # Safety
///
/// A non-null `ptr` must be writable for one `c_uint` (or `(NULL, …)` = "caller does not
/// want the length"). Null is tolerated because the out-param is genuinely optional here.
pub(crate) unsafe fn write_actual_len(ptr: *mut c_uint, len: usize) {
    if !ptr.is_null() {
        unsafe {
            *ptr = len as c_uint;
        }
    }
}

/// Audit #5 P0-03: unified safe construction of FFI pointer/length pairs — **all validation happens before the single unsafe block**.
///
/// Validation order (all steps mandatory):
/// 1. `(NULL, 0)` / `(NULL, len>0)` combination rules (optional allows the former and forbids the latter; required rejects both)
/// 2. `len <= max_len` (business budget — each entry's MAX constant)
/// 3. `len <= isize::MAX / size_of::<T>()`（Rust `from_raw_parts` safety contract——
///    on 32-bit Thumb, `u32::MAX` for `u16` elements already exceeds the address space; undetectable on a 64-bit host, UB on real hardware)
///
/// Only when all conditions pass do we enter unsafe construction. Callers must not "validate later in business code" to patch up the proof.
///
/// # Safety
///
/// Everything this function *checks* is a length/null/address-space question. It cannot
/// check the rest of the `from_raw_parts` contract — the caller must also guarantee:
///
/// - `p` is valid for reads of `len` elements for the whole lifetime `'a` (here: until the
///   entry returns, or until the handle carrying the borrow is freed);
/// - the memory is initialized as `T`;
/// - `p` is properly aligned for `T`;
/// - no other reference (alias) mutates or observes the same memory during `'a`.
///
/// External audit 2026-11-19 A2-04: this was a safe `fn`, so any safe code in the crate
/// could take a raw pointer and mint a `&[T]`/`&mut [T]` of a lifetime it picks. Length
/// checks do not prove liveness, alignment, initialization or exclusivity, so the
/// obligation has to live at the call site — which for the C ABI is the entry's `# Safety`.
pub(crate) unsafe fn checked_slice<'a, T>(
    p: *const T,
    len: usize,
    max_len: usize,
    optional: bool,
) -> Option<&'a [T]> {
    if p.is_null() {
        return if optional && len == 0 {
            Some(&[]) // (NULL,0): semantics "caller has no such parameter"
        } else {
            None // required always rejects; (NULL,len>0) always rejects
        };
    }
    if len == 0 {
        // non-null zero length: no deref, return an empty slice directly (legal: the C side may pass a valid pointer + 0)
        return Some(&[]);
    }
    if len > max_len {
        return None; // business budget exceeded
    }
    // from_raw_parts safety contract: total byte count must not exceed isize::MAX
    if len > (isize::MAX as usize) / core::mem::size_of::<T>() {
        return None; // address space overflow — a real risk on 32-bit Thumb
    }
    // SAFETY: p is non-null; len*size_of::<T>() ≤ isize::MAX and ≤ max_len*SIZE (verified);
    // pointer validity is the C ABI contract (L3 guarantees the passed buffer is reachable and the length is truthful)
    Some(unsafe { slice::from_raw_parts(p, len) })
}

/// Audit #5 P0-03: mutable-output version of `checked_slice` (output_buf / frame_buf etc.).
/// Extra out-param requirement: len (buffer capacity) is likewise bound by the business cap, preventing a caller from
/// declaring a huge capacity and causing an out-of-bounds write on the Rust side.
/// # Safety
///
/// Same obligations as [`checked_slice`], plus exclusive access: `p` must be the only
/// handle to that memory for `'a` (the mutable version hands out a `&mut`, so a caller
/// that also keeps a live `&` to the same bytes creates aliasing UB).
pub(crate) unsafe fn checked_slice_mut<'a, T>(
    p: *mut T,
    len: usize,
    max_len: usize,
) -> Option<&'a mut [T]> {
    if p.is_null() {
        return None; // output buffer must be provided
    }
    if len == 0 {
        return Some(&mut []);
    }
    if len > max_len {
        return None;
    }
    if len > (isize::MAX as usize) / core::mem::size_of::<T>() {
        return None;
    }
    // SAFETY: same as checked_slice; the mut version is for output writes
    Some(unsafe { slice::from_raw_parts_mut(p, len) })
}

/// P0-02: optional inputs (passphrase / entropy) — `(NULL,0)` allowed, everything else goes through `checked_slice`.
/// Budget is passed by the caller (passphrase=PASSPHRASE_MAX_LEN / entropy=the corresponding cap); no longer relies on comments as a backstop.
///
/// # Safety
///
/// `(p, len)` must satisfy the [`checked_slice`] contract for `'static` — for the legacy
/// entries that is "readable for the duration of the call".
unsafe fn optional_bytes_in(p: *const u8, len: usize, max_len: usize) -> Option<&'static [u8]> {
    unsafe { checked_slice(p, len, max_len, true) }
}

/// P0-02: required inputs — null / over-budget / beyond address space are all rejected.
///
/// # Safety
///
/// Same as [`optional_bytes_in`], except `(NULL, …)` is always rejected rather than
/// meaning "no such parameter".
unsafe fn required_bytes_in(p: *const u8, len: usize, max_len: usize) -> Option<&'static [u8]> {
    unsafe { checked_slice(p, len, max_len, false) }
}

/// P0-02: safe read of c_int count parameters — negatives are always rejected, never zero-extended via `as usize`.
/// Returns None → the caller returns InvalidMnemonic (word-count domain error).
fn mnemonic_count_usize(count: c_int) -> Option<usize> {
    usize::try_from(count).ok()
}

/// Z3.3b: sign workspace capacity query (C-ABI workspace contract v1 — the
/// capacity stays a RUNTIME query, never frozen into the ABI).
///
/// Pure: no RNG consumption, no secret derivation, no output side effects.
/// The value comes from `SignWsLayout::compute()` — the SAME computation the
/// workspace carve uses (contract 3: one layout source of truth).
#[no_mangle]
pub extern "C" fn shlosilo_sign_ws_len() -> c_uint {
    crate::business::sign::SignWsLayout::compute().total as c_uint
}

/// Alignment the caller-provided scratch region must satisfy.
pub const SHLOSILO_SIGN_SCRATCH_ALIGN: usize = 8;

/// Bytes of caller-provided scratch a signing entry may ask for.
///
/// A signing call accepts an optional region of this size for the temporary
/// working memory of the algorithms it runs (currently the BP+ multiexp
/// tables). Supplying it lets the carrier place that memory where it is fast
/// (internal SRAM) instead of where the workspace lives (bulk external RAM).
/// Passing NULL keeps the old behaviour: the signer carves the same capacity
/// out of its own workspace — slower tier, identical output.
///
/// Pure probe: no RNG consumption, no derivation, no output side effects.
#[no_mangle]
pub extern "C" fn shlosilo_sign_scratch_len() -> c_uint {
    crate::types::caps::SIGN_SCRATCH_BYTES as c_uint
}

/// Validate the caller's scratch arguments and hand back a slice.
///
/// `NULL` means "carve it out of my workspace" (`(NULL, 0)` only — a NULL with
/// a non-zero length is a caller bug). A non-NULL region must be aligned to
/// [`SHLOSILO_SIGN_SCRATCH_ALIGN`] and hold `shlosilo_sign_scratch_len()`
/// bytes; both failures are rejected before any work starts, with no partial
/// output.
///
/// # Safety
/// `scratch` must point to `scratch_len` writable bytes that stay live and
/// unaliased for the whole call.
pub(crate) unsafe fn resolve_scratch(
    scratch: *mut u8,
    scratch_len: c_uint,
    actual_len: *mut c_uint,
) -> Result<Option<&'static mut [u8]>, ShlosiloError> {
    if scratch.is_null() {
        if scratch_len != 0 {
            return Err(ShlosiloError::new(ShlosiloErrorKind::BufferKindMismatch));
        }
        return Ok(None);
    }
    if !(scratch as usize).is_multiple_of(SHLOSILO_SIGN_SCRATCH_ALIGN) {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferKindMismatch));
    }
    let need = shlosilo_sign_scratch_len() as usize;
    if (scratch_len as usize) < need {
        // Documented exception to the zero-on-failure rule: the caller needs
        // the number to resize (same discipline as the ws capacity check).
        unsafe { write_actual_len(actual_len, need) };
        return Err(ShlosiloError::with_context(
            ShlosiloErrorKind::BufferTooSmall,
            crate::error::ErrorContext::RequiredLength(need),
        ));
    }
    // SAFETY: the caller guarantees `scratch_len >= need` writable, aligned
    // bytes that stay live and unaliased for the call.
    Ok(Some(unsafe {
        core::slice::from_raw_parts_mut(scratch, need)
    }))
}

/// Z3.3c: encode-handle workspace capacity query (C-ABI workspace contract v1 —
/// runtime query, never frozen into the ABI). Pure: no state, no side effects.
#[no_mangle]
pub extern "C" fn shlosilo_ur_encode_ws_len() -> c_uint {
    crate::ur::ur_multipart::ur_encode_ws_len() as c_uint
}

/// Identity of the platform resource profile this library was built with.
///
/// A C platform layer generated from the same profile carries the same value in
/// `shlosilo_limits.h`; comparing them at startup catches the one failure that is
/// otherwise silent - a Rust staticlib and a C translation unit built from different
/// profiles, i.e. two different ideas of how large an FFI buffer has to be. Not a
/// security boundary (an attacker does not need to forge it), just a build-mistake
/// detector.
#[no_mangle]
pub extern "C" fn shlosilo_limits_fingerprint() -> u64 {
    crate::limits::LIMITS_FINGERPRINT
}

/// The chain set this library ACTUALLY compiled, as a bitmask.
///
/// `btc = 1`, `eth = 2`, `xmr = 4` (canonical order; a build may carry any non-empty
/// subset). The build script wrote the same number into `SHLOSILO_BUILD_CHAIN_MASK` in
/// the generated `shlosilo_build_identity.h`, so a C carrier can assert
/// "the chains I compiled against" == "the chains inside the library I linked" with one
/// comparison - the failure that is otherwise silent, because a superset library still
/// answers every call the header promises (it just carries parsers and crypto the
/// firmware never declared).
///
/// Pure: no state, no side effects. The value is a build fact, not a runtime switch -
/// turning a chain OFF happens at build time, never here (chain axis design note §9.3).
#[no_mangle]
pub extern "C" fn shlosilo_build_chain_mask_ffi() -> c_uint {
    crate::limits::BUILD_CHAIN_MASK
}

/// `BUILD_FINGERPRINT` - the identity of this build, as the first 8 bytes of its
/// SHA-256 (big-endian).
///
/// Why 64 bits over the ABI and the full 256-bit value only in the header/constant: the
/// C comparison is a build-consistency tripwire, not an attestation (chain axis note,
/// L6 - no signature infrastructure exists or is implied), and 64 bits keep it in the
/// same shape as [`shlosilo_limits_fingerprint`] (`uint64_t` vs `0x...ULL`), so no new
/// buffer/out-param contract is introduced. A consumer that needs the whole digest can
/// read the compile-time constant `BUILD_FINGERPRINT_SHA256` (Rust) or
/// `SHLOSILO_BUILD_FINGERPRINT_SHA256` (C header).
///
/// What it commits to (versioned canonical encoding, `schema_version = 4`): the
/// normalized limits content; the ACTUAL chain and primitive sets; the capabilities
/// SHA-256; the QR profile name and profile-file SHA-256; the target triple; `HEAD`;
/// the working-tree state; `Cargo.lock`'s digest; the rustc version; the build role;
/// and the digests of `build.rs` and the declared-build wrapper.
/// It does NOT contain the FNV limits fingerprint.
#[no_mangle]
pub extern "C" fn shlosilo_build_fingerprint_ffi() -> u64 {
    crate::limits::BUILD_FINGERPRINT
}

/// Z3.3c: decode-handle workspace capacity query (pools + handle, alignment
/// slop included). Pure: no state, no side effects. Same layout source as the
/// placement carve (contract 3).
#[no_mangle]
pub extern "C" fn shlosilo_ur_decode_ws_len() -> c_uint {
    crate::ur::ur_multipart::ur_decode_ws_len() as c_uint
}

/// Task 5a (2026-10-07): seed-QR scan-flow probe — classify a scanned payload
/// WITHOUT producing any key material (v2 §4.1: zero key output).
///
/// Wraps `entropy::seed_qr::classify` — the pure classifier that mirrors
/// `seed_qr::decode`'s recognition order (`ur:` guard first, then the disjoint
/// compact / digit length domains) but runs NO decode. The 12/24 word-count
/// split the C scan flow routes on is recovered from those disjoint domains
/// (16/32 raw bytes vs. 48/96 ASCII digits) — no second parsing pass.
///
/// Return codes (non-negative = class):
/// - `0` NotSeed — not a steel-plate payload (wrong length / charset / empty)
/// - `1` Standard12 — SeedQR standard, 12 words (48 `%04d` digits)
/// - `2` Standard24 — SeedQR standard, 24 words (96 digits)
/// - `3` Compact12 — CompactSeedQR, 12 words (16 raw entropy bytes)
/// - `4` Compact24 — CompactSeedQR, 24 words (32 raw entropy bytes)
/// - `5` UrUnsupported — `ur:` transport (`ur:crypto-seed` is a v2 concern;
///   it is REJECTED, never silently misread as plate data)
/// - negative = error: `ERR_NULL_POINTER` (-2) for a NULL buffer,
///   `EncodingError` (-21) when `data_len` exceeds the scan budget.
///
/// **Zero-key invariant**: the probe only reads the payload to classify it —
/// no decode, no mnemonic, no session, no seed value in the signature or the
/// result. Safe to call before user confirmation; the full validation (word
/// index range + BIP-39 checksum) stays in `seed_qr::decode` and runs at
/// session-open time (the keysource QR glue).
///
/// # Safety
///
/// - `data` must point to `data_len` readable bytes (scanned payload; budget-checked on entry).
#[no_mangle]
pub unsafe extern "C" fn shlosilo_seed_qr_probe_ffi(data: *const u8, data_len: c_uint) -> c_int {
    use crate::entropy::seed_qr::{classify, SeedQrClass};
    if data.is_null() {
        return ERR_NULL_POINTER;
    }
    // Scan-payload budget: larger than any QR symbol can deliver (a QR code
    // tops out around 3 KiB) and far above the biggest plate payload (96
    // digits). Over-budget = invalid scan input, same policy as every other
    // FFI entry's over-cap input (EncodingError).
    const SCAN_PAYLOAD_MAX_LEN: usize = 4096;
    let payload =
        match unsafe { checked_slice(data, data_len as usize, SCAN_PAYLOAD_MAX_LEN, false) } {
            Some(s) => s,
            None => return to_ffi_code(&err(ShlosiloErrorKind::EncodingInvalidFormat)),
        };
    match classify(payload) {
        SeedQrClass::NotSeed => 0,
        // classify only answers Standard for 48|96 bytes and Compact for
        // 16|32 bytes (disjoint domains), so the length alone carries the
        // word count.
        SeedQrClass::Standard => {
            if payload.len() == 48 {
                1
            } else {
                2
            }
        }
        SeedQrClass::Compact => {
            if payload.len() == 16 {
                3
            } else {
                4
            }
        }
        SeedQrClass::UrTransport => 5,
    }
}

/// Plate-export modes for [`shlosilo_seed_qr_encode_ffi`] (the C contract).
pub const SEED_QR_MODE_STANDARD: c_int = 1;
pub const SEED_QR_MODE_COMPACT: c_int = 2;

/// shlosilo_seed_qr_encode_ffi — wallet entropy → steel-plate QR payload
/// (Phase 4 acceptance ②: shlosilo builds a wallet, exports SeedQR, an
/// external SeedSigner scans it back to the same wallet).
///
/// The EXPORT face of the seed-QR codecs (interface-detail §2: export is a
/// deliberately separate face from the KeySource import trait — nothing here
/// can open a session). Input is the raw BIP-39 entropy (16 = 12 words /
/// 32 = 24 words); output is the exact bytes a SeedQR QR symbol must carry:
/// - `SEED_QR_MODE_STANDARD` (1): `%04d` word-index digits, 48/96 ASCII
///   bytes (SeedSigner `SeedQrEncoder`),
/// - `SEED_QR_MODE_COMPACT` (2): raw entropy bytes, 16/32
///   (SeedSigner `CompactSeedQrEncoder`).
///
/// Encoder: the stack-buffer forms `seed_qr::encode_standard_into` /
/// `encode_compact_into` — no-alloc device-safe (the `alloc-fallback`-gated
/// `encode_standard`/`encode_compact` are unavailable on the zero-heap Z6
/// face and would break the no-heap picture). Payload is pinned byte-exact
/// against the SeedSigner oracle goldens (tests/seed_qr_oracle.rs).
///
/// Contract:
/// - `out_buf` receives the payload; `actual_len` receives the written
///   length (zeroed first on every path — R2: never a stale value).
/// - entropy length must be 16 or 32 (the 12/24 steel-plate family) —
///   anything else `MnemonicInvalidEntropyLength`.
/// - `out_buf_len` budget: `seed_qr::STANDARD_MAX_LEN` (96) bytes.
/// - negative = error: `ERR_NULL_POINTER` (-2), `BufferTooSmall` (-20),
///   `EncodingInvalidFormat` (-21) for format-class failures, and
///   `MnemonicInvalidEntropyLength` (-31, `InvalidMnemonic`) for
///   entropy-length violations — the two classes are distinct codes —
///   or the mapped validation error.
///
/// **Secret hygiene (the plate IS the wallet)**: `out_buf` leaves this call
/// holding the plaintext-equivalent seed material — the caller MUST wipe it
/// after rendering (volatile walk, same as the scan flow's plate wipe), and
/// showing it on screen is a deliberate secret-exposure surface (steel-plate
/// threat model: anyone who photographs the plate owns the wallet).
///
/// # Safety
///
/// - `entropy` must point to `entropy_len` readable bytes.
/// - `out_buf` must point to `out_buf_len` writable bytes; it must not overlap `entropy`.
/// - `actual_len` must be writable and must not overlap any other argument.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_seed_qr_encode_ffi(
    mode: c_int,
    entropy: *const u8,
    entropy_len: c_uint,
    out_buf: *mut u8,
    out_buf_len: c_uint,
    actual_len: *mut c_uint,
) -> c_int {
    use crate::entropy::seed_qr::{encode_compact_into, encode_standard_into, STANDARD_MAX_LEN};
    unsafe { write_actual_len(actual_len, 0) }; // Gate4 #2: out-param zeroed up front
    if entropy.is_null() || out_buf.is_null() {
        return ERR_NULL_POINTER;
    }
    let result = ffi_catch_unwind!(|| -> Result<usize, ShlosiloError> {
        // Entropy budget: 32 bytes is the 24-word plate cap; the steel-plate
        // family is EXACTLY 16/32 (BIP-39 proper also has 15/18/21 words —
        // those have no plate representation and are refused here).
        let ent = (unsafe { checked_slice(entropy, entropy_len as usize, 32, false) }).ok_or(
            ShlosiloError::new(ShlosiloErrorKind::MnemonicInvalidEntropyLength),
        )?;
        if ent.len() != 16 && ent.len() != 32 {
            return Err(ShlosiloError::new(
                ShlosiloErrorKind::MnemonicInvalidEntropyLength,
            ));
        }
        let out = unsafe { checked_slice_mut(out_buf, out_buf_len as usize, STANDARD_MAX_LEN) }
            .ok_or(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
        // Full validation on the way out too (BIP-39 checksum included):
        // a plate export always carries a scan-importable wallet.
        let m = Mnemonic::from_entropy(ent)?;
        match mode {
            SEED_QR_MODE_STANDARD => encode_standard_into(&m, out),
            SEED_QR_MODE_COMPACT => encode_compact_into(&m, out),
            _ => Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)),
        }
    });
    match result {
        Ok(Ok(length)) => {
            unsafe { write_actual_len(actual_len, length) };
            OK
        }
        Ok(Err(e)) => {
            unsafe { write_actual_len(actual_len, 0) };
            to_ffi_code(&e)
        }
        Err(_) => {
            unsafe { write_actual_len(actual_len, 0) };
            ERR_PANIC
        }
    }
}

/// shlosilo_export_readonly_ffi — mnemonic + path → read-only credential UR
///
/// **P1-04 (2026-08-29)**: seed no longer crosses the FFI. The entry takes mnemonic indices + passphrase,
/// restores the BIP-39 seed on the spot inside the library (stack buffer, `SecretBytes::take` takes over zeroing), discarded once export completes.
///
/// paths is a flat u32 array (hardened bit = 0x8000_0000),
/// `path_elem_count` is the element count of this one path (v1: single path).
///
/// # Safety
///
/// - `mnemonic_indices` must point to `mnemonic_count` readable `u16` word indices.
/// - `passphrase` must be either `(NULL, 0)` or a non-NULL pointer to `passphrase_len` readable bytes.
/// - `path_elems` must point to `path_elem_count` readable `u32` path elements (hardened bit set in the value).
/// - `output_buf` must point to `output_buf_len` writable bytes.
/// - `actual_len` must be writable and must not overlap any other argument.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_export_readonly_ffi(
    mnemonic_indices: *const u16,
    mnemonic_count: c_int,
    passphrase: *const u8,
    passphrase_len: c_uint,
    network: c_uint,
    path_elems: *const u32,
    path_elem_count: c_uint,
    protocol: c_uint, // ExportProtocol as u32
    output_buf: *mut u8,
    output_buf_len: c_uint,
    actual_len: *mut c_uint,
) -> c_int {
    unsafe { write_actual_len(actual_len, 0) }; // P0-02 #4: prologue zeroes the out-param
    if mnemonic_indices.is_null() || path_elems.is_null() || output_buf.is_null() {
        return ERR_NULL_POINTER;
    }
    // P0-02 #1 (the main P0 finding of this item): count domain validation precedes any unsafe construction —
    // a negative mnemonic_count used to be zero-extended via `as usize` into usize::MAX and fed to from_raw_parts = UB
    let word_count = match mnemonic_count_usize(mnemonic_count).and_then(WordCount::try_from_count)
    {
        Some(wc) => wc,
        None => return ShlosiloErrorCode::InvalidMnemonic as c_int,
    };
    let result = ffi_catch_unwind!(|| -> Result<usize, ShlosiloError> {
        // P0-03: mnemonic goes through checked_slice
        let mnem_slice = unsafe { checked_slice(mnemonic_indices, word_count as usize, 24, false) }
            .ok_or(ShlosiloError::new(ShlosiloErrorKind::BufferKindMismatch))?;
        // P0-03: path_elems goes through checked_slice (u32 elements, budget MAX_DEPTH=16 — the direct path of the audit finding)
        let elem_slice =
            unsafe { checked_slice(path_elems, path_elem_count as usize, PATH_ELEMS_MAX, false) }
                .ok_or(ShlosiloError::new(
                ShlosiloErrorKind::DerivationPathInvalidSyntax,
            ))?;
        let path = DerivationPath::from_flat(elem_slice.iter().copied())
            .map_err(|_| err(ShlosiloErrorKind::DerivationPathInvalidSyntax))?;

        // P0-03: output buffer goes through checked_slice_mut (budget EXPORT_OUTPUT_BUF_MAX_LEN)
        let out_slice = unsafe {
            checked_slice_mut(
                output_buf,
                output_buf_len as usize,
                EXPORT_OUTPUT_BUF_MAX_LEN,
            )
        }
        .ok_or(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
        // P0-02 #2: (NULL, len>0) rejected
        let pass_slice =
            unsafe { optional_bytes_in(passphrase, passphrase_len as usize, PASSPHRASE_MAX_LEN) }
                .ok_or(ShlosiloError::new(ShlosiloErrorKind::BufferKindMismatch))?;
        if pass_slice.len() > PASSPHRASE_MAX_LEN {
            return Err(err(ShlosiloErrorKind::EncodingInvalidFormat));
        }

        // P0-02 #3: network narrowing wraparound replaced by full-value validation via u8::try_from
        let n8 = u8::try_from(network).map_err(|_| err(ShlosiloErrorKind::NetworkUnrecognized))?;
        let network =
            Network::try_from_u8(n8).ok_or_else(|| err(ShlosiloErrorKind::NetworkUnrecognized))?;

        let protocol = match protocol {
            0 => business::export_readonly::ExportProtocol::CryptoHdKey,
            1 => business::export_readonly::ExportProtocol::CryptoAccount,
            2 => business::export_readonly::ExportProtocol::JsonMoneroViewkey,
            3 => business::export_readonly::ExportProtocol::ArweaveCryptoAccount,
            _ => return Err(err(ShlosiloErrorKind::ExportProtocolUnimplemented)),
        };

        // on-the-spot seed restore: stack buffer → SecretBytes takes over (original copy zeroed) → export → ZeroizeOnDrop at scope end
        // P0-02: word_count already passed the whitelist in the prologue (this spot originally did a second `mnemonic_count as usize`)
        let wc = word_count;
        let mnemonic = Mnemonic::from_indices(mnem_slice, wc)
            .map_err(|_| err(ShlosiloErrorKind::MnemonicInvalidWord))?;
        let mut seed_buf = [0u8; 64];
        business::restore_seed::restore_seed(&mnemonic, pass_slice, &mut seed_buf)?;
        let seed = SecretBytes::take(&mut seed_buf);

        business::export_readonly::export_readonly(
            protocol,
            seed.expose(),
            network,
            &[path],
            out_slice,
        )
    });

    match result {
        Ok(Ok(length)) => {
            unsafe { write_actual_len(actual_len, length) };
            OK
        }
        Ok(Err(e)) => {
            // R2: failure path zeroes actual_len — the caller must never read a stale value
            unsafe { write_actual_len(actual_len, 0) };
            to_ffi_code(&e)
        }
        Err(_) => {
            unsafe { write_actual_len(actual_len, 0) };
            ERR_PANIC
        }
    }
}

/// shlosilo_create_account_ffi — dice entropy → mnemonic (u16 LE index pairs)
///
/// **P1-04 (2026-08-29)**: `seed_out` removed — seed does not cross the FFI (v2 security model).
/// dice → mnemonic is the sole output; later signing/export takes mnemonic directly (seed restored on the spot inside the library).
/// passphrase kept (metadata to be written into device storage on a future offline create); currently only length-cap validated.
///
/// # Safety
///
/// - `rolls` must point to `rolls_count` readable dice-roll bytes.
/// - `passphrase` must be either `(NULL, 0)` or a non-NULL pointer to `passphrase_len` readable bytes.
/// - `mnemonic_buf` must point to `mnemonic_buf_len` writable bytes; it must not overlap `rolls`.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_create_account_ffi(
    word_count: c_uint, // 12 / 15 / 18 / 21 / 24
    sides: c_uint,
    rolls: *const u8,
    rolls_count: c_uint,
    passphrase: *const u8,
    passphrase_len: c_uint,
    mnemonic_buf: *mut u8, // word_count × 2 bytes (u16 LE indices)
    mnemonic_buf_len: c_uint,
) -> c_int {
    if rolls.is_null() || mnemonic_buf.is_null() {
        return ERR_NULL_POINTER;
    }
    let result = ffi_catch_unwind!(|| -> Result<(), ShlosiloError> {
        if rolls_count as usize > ROLLS_MAX_COUNT {
            return Err(err(ShlosiloErrorKind::DiceRollsInvalidCount));
        }
        // P0-03: rolls go through checked_slice (budget ROLLS_MAX_COUNT)
        let rolls_slice =
            unsafe { checked_slice(rolls, rolls_count as usize, ROLLS_MAX_COUNT, false) }
                .ok_or(ShlosiloError::new(ShlosiloErrorKind::DiceRollsInvalidCount))?;
        // SAFETY: mnemonic_buf is non-null (excluded in the prologue)
        // P0-03: mnemonic output goes through checked_slice_mut (budget 48B)
        let mnemonic_slice = unsafe {
            checked_slice_mut(
                mnemonic_buf,
                mnemonic_buf_len as usize,
                MNEMONIC_BUF_MAX_LEN,
            )
        }
        .ok_or(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
        // P0-02 #2: (NULL, len>0) rejected
        let pass_slice =
            unsafe { optional_bytes_in(passphrase, passphrase_len as usize, PASSPHRASE_MAX_LEN) }
                .ok_or(ShlosiloError::new(ShlosiloErrorKind::BufferKindMismatch))?;
        if pass_slice.len() > PASSPHRASE_MAX_LEN {
            return Err(err(ShlosiloErrorKind::EncodingInvalidFormat));
        }

        let wc = WordCount::try_from_count(word_count as usize)
            .ok_or_else(|| err(ShlosiloErrorKind::MnemonicInvalidWordCount))?;

        // P0-02 #3: sides `as u8` narrowing wraparound (262→6) replaced by full-value validation via u8::try_from
        let sides8 = u8::try_from(sides).map_err(|_| err(ShlosiloErrorKind::InvalidDiceConfig))?;

        business::create_account::create_account(
            wc,
            sides8,
            rolls_slice,
            pass_slice,
            mnemonic_slice,
        )
    });

    match result {
        Ok(Ok(())) => OK,
        Ok(Err(e)) => to_ffi_code(&e), // create_account has no actual_len out-param
        Err(_) => ERR_PANIC,
    }
}

// P1-04 (2026-08-29): shlosilo_restore_seed_ffi has been removed — once seed no longer crosses the FFI this entry
// has no reason to exist. Mnemonic validity checking is inlined in the sign/export entries.

/// List of supported Network u8 values (for UI dispatch at L3 startup)
///
/// # Safety
///
/// - `output_buf` must point to `output_buf_len` writable bytes.
/// - `actual_len` must be writable and must not overlap `output_buf`.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_supported_networks_ffi(
    output_buf: *mut u8,
    output_buf_len: c_uint,
    actual_len: *mut c_uint,
) -> c_int {
    unsafe { write_actual_len(actual_len, 0) }; // Gate4 #2: out-param zeroed up front
    if output_buf.is_null() {
        return ERR_NULL_POINTER;
    }
    let result = ffi_catch_unwind!(|| -> Result<usize, ShlosiloError> {
        let out_slice = unsafe { checked_slice_mut(output_buf, output_buf_len as usize, 256) }
            .ok_or(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
        // Gate4 #1: the real matrix — this discovery list advertises the frozen
        // UI defaults: BTC mainnet; ETH mainnet/sepolia/goerli; XMR mainnet.
        // Capability classification derives the effective BTC/ETH network from
        // the request, so testnet/signet/stagenet are simply not claimed here.
        const SUPPORTED: [u8; 5] = [
            0,  // BitcoinMainnet
            10, // EthereumMainnet
            11, // EthereumSepolia
            12, // EthereumGoerli
            90, // MoneroMainnet
        ];
        if out_slice.len() < SUPPORTED.len() {
            return Err(err(ShlosiloErrorKind::BufferTooSmall));
        }
        out_slice[..SUPPORTED.len()].copy_from_slice(&SUPPORTED);
        Ok(SUPPORTED.len())
    });

    match result {
        Ok(Ok(n)) => {
            unsafe { write_actual_len(actual_len, n) };
            OK
        }
        Ok(Err(e)) => to_ffi_code(&e),
        Err(_) => ERR_PANIC,
    }
}

/// List of supported ExportProtocol u8 values
///
/// # Safety
///
/// - `output_buf` must point to `output_buf_len` writable bytes.
/// - `actual_len` must be writable and must not overlap `output_buf`.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_supported_protocols_ffi(
    output_buf: *mut u8,
    output_buf_len: c_uint,
    actual_len: *mut c_uint,
) -> c_int {
    unsafe { write_actual_len(actual_len, 0) }; // Gate4 #2: out-param zeroed up front
    if output_buf.is_null() {
        return ERR_NULL_POINTER;
    }
    let result = ffi_catch_unwind!(|| -> Result<usize, ShlosiloError> {
        let out_slice = unsafe { checked_slice_mut(output_buf, output_buf_len as usize, 256) }
            .ok_or(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall))?;
        // Gate4 #1 (re-reviewed 2026-09-01): capability may only claim items the business entries can actually complete.
        // export_readonly only implements CryptoHdKey (and mainnet only),
        // all other arms return ExportProtocolUnimplemented — they must not enter the capability list.
        let protocols = [0u8]; // CryptoHdKey
        if out_slice.len() < protocols.len() {
            return Err(err(ShlosiloErrorKind::BufferTooSmall));
        }
        out_slice[..protocols.len()].copy_from_slice(&protocols);
        Ok(protocols.len())
    });

    match result {
        Ok(Ok(n)) => {
            unsafe { write_actual_len(actual_len, n) };
            OK
        }
        Ok(Err(e)) => to_ffi_code(&e),
        Err(_) => ERR_PANIC,
    }
}

// Keep the constant referenced to avoid an unused warning
const _: c_int = ERR_NULL_POINTER;
const _: c_int = ERR_BUFFER_TOO_SMALL;

// --- R3 typed multipart FFI (2026-08-31) ---------------------------------
pub mod r3 {
    use super::*;
    use crate::types::key_session::KeySession;
    use crate::ur::ur_multipart::{
        UrMultipartDecoder, UrMultipartEncoder, MULTIPART_FRAME_MAX_LEN,
    };

    // --- R3: typed multipart FFI (finalized 2026-08-31 — replaces legacy first-byte type guessing) ---
    //
    // Dual-channel architecture (aligned with the keystone gui_model.c pattern):
    //   single large QR frame = ur_encode::encode (payload ≤ profile-derived inbound cap)
    //   animated multipart     = this group of three functions (payload ≤ profile-derived inbound cap, frame stream `ur:<type>/<seq>-<count>/<bw>`)
    //
    // Handle contract:
    //   - encode_begin / decode_new place the handle in CALLER workspace (Z3.3c;
    //     constructed in place over the ws buffer, non-null = success) — never Box::into_raw
    //   - reusing the same handle / double-free is an L3 bug — debug_assert plus an error-code fallback
    //   - encode_free / decode_free release them; other functions return ERR_NULL_POINTER for a null handle

    /// Write cap for a single-frame string (L3 buffer; 200B fragment → frame ≈ 420 chars, 1024 suffices)
    const FRAME_BUF_MAX_LEN: usize = 1024;

    /// R3: create a multipart encoder. Returns a handle (non-null) on success, null on failure.
    /// type_name: ASCII alphanumeric + '-' (e.g. "xmr-txunsigned")
    /// L3 must call shlosilo_ur_encode_free when done.
    ///
    /// # Safety
    ///
    /// - `type_name` must be a NUL-terminated ASCII string with the NUL inside 65 readable bytes.
    /// - `payload` must point to `payload_len` readable bytes (required; `(NULL, 0)` is rejected) and
    ///   must stay readable AND unmodified until `shlosilo_ur_encode_free`: the encoder stores the
    ///   borrow and re-reads the payload on every later frame call, so a caller that frees or
    ///   reuses the buffer after this call gets a handle that emits garbage. (External audit
    ///   2026-11-19 A2-02: the contract only described `ws` up to free, while `payload` is
    ///   borrowed just as long.)
    /// - `ws` must point to `ws_len` writable bytes (`ws_len >= shlosilo_ur_encode_ws_len()`) and must stay at a stable address until `shlosilo_ur_encode_free`; it must not overlap `payload`.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_encode_begin(
        type_name: *const c_char,
        payload: *const u8,
        payload_len: c_uint,
        max_fragment_len: c_uint,
        ws: *mut u8,
        ws_len: c_uint,
    ) -> *mut UrMultipartEncoder<'static> {
        let result = ffi_catch_unwind!(|| -> Option<*mut UrMultipartEncoder> {
            // Z3.3c: caller-workspace contract — the capacity is queried via
            // shlosilo_ur_encode_ws_len (the pure probe); NULL ws or
            // under-capacity fails before any state is created.
            if ws.is_null() || (ws_len as usize) < crate::ur::ur_multipart::ur_encode_ws_len() {
                return None;
            }
            if type_name.is_null() || payload.is_null() {
                return None;
            }
            // type_name: C string → &str (scan to \0, cap 64)
            let mut tlen = 0usize;
            unsafe {
                while *type_name.add(tlen) != 0 {
                    tlen += 1;
                    if tlen > 64 {
                        return None;
                    }
                }
            }
            let tslice = (unsafe { checked_slice(type_name.cast::<u8>(), tlen, 64, false) })?;
            let tname = core::str::from_utf8(tslice).ok()?;
            // P0-02 #2: payload is required — null is always rejected (even (NULL,0) is not allowed; encoding an empty payload is meaningless)
            let pslice = (unsafe {
                required_bytes_in(
                    payload,
                    payload_len as usize,
                    crate::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN,
                )
            })?;
            let enc = UrMultipartEncoder::new(tname, pslice, max_fragment_len as usize).ok()?;
            // SAFETY: ws_len >= ur_encode_ws_len() checked above; the workspace
            // stays at a stable address until shlosilo_ur_encode_free.
            let ws_slice = unsafe {
                core::slice::from_raw_parts_mut(ws, crate::ur::ur_multipart::ur_encode_ws_len())
            };
            crate::ur::ur_multipart::ur_encode_place(ws_slice, enc)
        });
        match result {
            Ok(Some(h)) => h,
            _ => core::ptr::null_mut(),
        }
    }

    /// R3: get the next frame URI string (written to frame_buf, NUL-terminated).
    /// Returns 0 = Ok; negative = error code. Repeated calls produce the fountain redundancy frame stream.
    ///
    /// frame_buf_len must be at least 1024 (FRAME_BUF_MAX_LEN); shorter buffers are
    /// rejected with BufferTooSmall even though a 200-byte-fragment frame is ~460 chars.
    ///
    /// # Safety
    ///
    /// - `handle` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
    /// - `frame_buf` must point to `frame_buf_len` writable bytes (at least `FRAME_BUF_MAX_LEN`).
    /// - `actual_len` must be writable and must not overlap `frame_buf`.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_encode_next(
        handle: *mut UrMultipartEncoder<'static>,
        frame_buf: *mut u8,
        frame_buf_len: c_uint,
        actual_len: *mut c_uint,
    ) -> c_int {
        unsafe { write_actual_len(actual_len, 0) }; // Gate4 #2: out-param zeroed up front

        if handle.is_null() || frame_buf.is_null() {
            return ERR_NULL_POINTER;
        }
        if frame_buf_len < FRAME_BUF_MAX_LEN as c_uint {
            // L3 must supply a large-enough buffer
            unsafe { write_actual_len(actual_len, 0) };
            return ERR_BUFFER_TOO_SMALL;
        }
        let result = ffi_catch_unwind!(|| -> Result<usize, ShlosiloError> {
            let enc = unsafe { &mut *handle };
            // Z2.4c: build the frame directly into the caller buffer (was String + copy)
            let mut scratch = [0u8; 1024]; // part CBOR intermediate (A-class; oversized parts error explicitly)
                                           // F-1: the caller's capacity claim is clamped to the frame budget before
                                           // any slice is built, so a bogus `frame_buf_len` cannot violate the
                                           // `from_raw_parts` contract (a `c_uint` length exceeds isize::MAX on 32-bit).
            let cap = (frame_buf_len as usize).min(FRAME_BUF_MAX_LEN);
            let out = unsafe { checked_slice_mut(frame_buf, cap, FRAME_BUF_MAX_LEN) }
                .ok_or_else(|| err(ShlosiloErrorKind::BufferTooSmall))?;
            let n = enc.next_frame_into(&mut scratch, &mut out[..cap - 1])?;
            out[n] = 0;
            Ok(n)
        });
        match result {
            Ok(Ok(n)) => {
                unsafe { write_actual_len(actual_len, n) };
                OK
            }
            Ok(Err(e)) => {
                unsafe { write_actual_len(actual_len, 0) };
                to_ffi_code(&e)
            }
            Err(_) => {
                unsafe { write_actual_len(actual_len, 0) };
                ERR_PANIC
            }
        }
    }

    /// R3: how many distinct fragments this encoder will emit (the cyclic stream repeats
    /// them). The on-screen "frame n/M" must come from here: re-deriving it in the carrier
    /// as ceil(payload_len / fragment) disagrees with the real count by the CBOR byte-string
    /// shell and the fountain padding, and then the label lies about the animation.
    /// Returns 0 for a null handle.
    ///
    /// # Safety
    ///
    /// - `handle` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_encode_fragment_count(
        handle: *mut UrMultipartEncoder<'static>,
    ) -> c_uint {
        if handle.is_null() {
            return 0;
        }
        let result = ffi_catch_unwind!(|| -> c_uint {
            // SAFETY: a non-null handle comes from shlosilo_ur_encode_begin and stays valid
            // until shlosilo_ur_encode_free (L3 contract); no aliasing mutable borrow here.
            let enc = unsafe { &*handle };
            enc.fragment_count() as c_uint
        });
        result.unwrap_or_default()
    }

    /// R3: XMR cyclic catch-up frames (seq wraps back to 1 at the top, looping forever so software wallets can catch up)
    ///
    /// frame_buf_len must be at least 1024 (FRAME_BUF_MAX_LEN); shorter buffers are
    /// rejected with BufferTooSmall even though a 200-byte-fragment frame is ~460 chars.
    ///
    /// # Safety
    ///
    /// - `handle` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
    /// - `frame_buf` must point to `frame_buf_len` writable bytes (at least `FRAME_BUF_MAX_LEN`).
    /// - `actual_len` must be writable and must not overlap `frame_buf`.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_encode_next_cyclic(
        handle: *mut UrMultipartEncoder<'static>,
        frame_buf: *mut u8,
        frame_buf_len: c_uint,
        actual_len: *mut c_uint,
    ) -> c_int {
        unsafe { write_actual_len(actual_len, 0) }; // Gate4 #2: out-param zeroed up front

        if handle.is_null() || frame_buf.is_null() {
            return ERR_NULL_POINTER;
        }
        if frame_buf_len < FRAME_BUF_MAX_LEN as c_uint {
            unsafe { write_actual_len(actual_len, 0) };
            return ERR_BUFFER_TOO_SMALL;
        }
        let result = ffi_catch_unwind!(|| -> Result<usize, ShlosiloError> {
            let enc = unsafe { &mut *handle };
            // Z2.4c: build the frame directly into the caller buffer (was String + copy)
            let mut scratch = [0u8; 1024]; // part CBOR intermediate (A-class; oversized parts error explicitly)
                                           // F-1: same clamp as `shlosilo_ur_encode_next`.
            let cap = (frame_buf_len as usize).min(FRAME_BUF_MAX_LEN);
            let out = unsafe { checked_slice_mut(frame_buf, cap, FRAME_BUF_MAX_LEN) }
                .ok_or_else(|| err(ShlosiloErrorKind::BufferTooSmall))?;
            let n = enc.next_cyclic_frame_into(&mut scratch, &mut out[..cap - 1])?;
            out[n] = 0;
            Ok(n)
        });
        match result {
            Ok(Ok(n)) => {
                unsafe { write_actual_len(actual_len, n) };
                OK
            }
            Ok(Err(e)) => {
                unsafe { write_actual_len(actual_len, 0) };
                to_ffi_code(&e)
            }
            Err(_) => {
                unsafe { write_actual_len(actual_len, 0) };
                ERR_PANIC
            }
        }
    }

    /// R3: release the encoder handle. Null-safe (idempotent).
    ///
    /// # Safety
    ///
    /// - `handle` must be NULL or a handle previously returned by `shlosilo_ur_encode_begin` in caller workspace, freed exactly once, with no call on it in flight (including from interrupt context).
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_encode_free(handle: *mut UrMultipartEncoder) {
        // Z3.3c: the handle lives in caller workspace — free only drops the
        // value in place (no deallocation; the memory returns to the caller).
        // Single-owner free contract unchanged: exactly one free per handle.
        if !handle.is_null() {
            unsafe { core::ptr::drop_in_place(handle) };
        }
    }

    // Z3.3a LEDGER CORRECTION (2026-09-25): the "ffi staging 4 sites" count from the
    // Z2.5 ledger conflated test conveniences with production staging. Production
    // heap at this seam is exactly the two opaque handle Boxes below (encode handle
    // + decode handle, paired with their _free) plus the decoder's leak-staging
    // pools inside `UrMultipartDecoder::new()`. The Vec<String>/indices.to_vec
    // sites are #[cfg(test)] fixtures. Handle memory moves to caller buffers at
    // Z3.3c (Z6 no-allocator pressure); the sign shell moves with the C-ABI
    // workspace at Z3.3b (proposed C shape in the Z3 design doc).
    /// R3: create a multipart decoder. Returns a handle on success, null on failure.
    ///
    /// # Safety
    ///
    /// - `ws` must point to `ws_len` writable bytes (`ws_len >= shlosilo_ur_decode_ws_len()`) and must stay at a stable address until `shlosilo_ur_decode_free`.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_decode_new(
        ws: *mut u8,
        ws_len: c_uint,
    ) -> *mut UrMultipartDecoder<'static> {
        let result = ffi_catch_unwind!(|| -> *mut UrMultipartDecoder {
            // Z3.3c: caller-workspace contract — capacity via
            // shlosilo_ur_decode_ws_len (the pure probe); NULL ws or
            // under-capacity returns null before anything is created.
            if ws.is_null() {
                return core::ptr::null_mut();
            }
            let need = crate::ur::ur_multipart::ur_decode_ws_len();
            if (ws_len as usize) < need {
                return core::ptr::null_mut();
            }
            let ws_slice = unsafe { core::slice::from_raw_parts_mut(ws, need) };
            crate::ur::ur_multipart::ur_decode_ws_place(ws_slice).unwrap_or(core::ptr::null_mut())
        });
        match result {
            Ok(h) => h,
            Err(_) => core::ptr::null_mut(),
        }
    }

    /// R3: feed one frame URI (NUL-terminated C string).
    /// Returns 0 = Ok (accepted status written to *accepted_out: 1 = new information, 0 = duplicate frame)
    ///
    /// # Safety
    ///
    /// - `handle` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
    /// - `frame` must be a NUL-terminated frame URI string with the NUL inside the frame budget + 1 readable bytes.
    /// - `accepted_out` must be NULL or writable and must not overlap `frame`.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_decode_feed(
        handle: *mut UrMultipartDecoder<'static>,
        frame: *const c_char,
        accepted_out: *mut c_uint,
    ) -> c_int {
        if handle.is_null() || frame.is_null() {
            return ERR_NULL_POINTER;
        }
        // Gate4 #2: out-param zeroed up front — the C side reads a deterministic 0 on any later failure path
        if !accepted_out.is_null() {
            unsafe { *accepted_out = 0 };
        }
        let result = ffi_catch_unwind!(|| -> Result<bool, ShlosiloError> {
            let mut flen = 0usize;
            unsafe {
                while *frame.add(flen) != 0 {
                    flen += 1;
                    if flen > MULTIPART_FRAME_MAX_LEN {
                        return Err(err(ShlosiloErrorKind::EncodingInvalidFormat));
                    }
                }
            }
            let fslice = unsafe {
                checked_slice(
                    frame.cast::<u8>(),
                    flen,
                    crate::ur::ur_multipart::MULTIPART_FRAME_MAX_LEN,
                    false,
                )
            }
            .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
            let fstr = core::str::from_utf8(fslice)
                .map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))?;
            let dec = unsafe { &mut *handle };
            dec.receive_frame(fstr)
        });
        match result {
            Ok(Ok(accepted)) => {
                if !accepted_out.is_null() {
                    unsafe { *accepted_out = accepted as c_uint };
                }
                OK
            }
            Ok(Err(e)) => to_ffi_code(&e),
            Err(_) => ERR_PANIC,
        }
    }

    /// R3: decode progress 0..=99 (100 is expressed via complete)
    ///
    /// # Safety
    ///
    /// - `handle` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_decode_progress(handle: *mut UrMultipartDecoder) -> c_int {
        if handle.is_null() {
            return ERR_NULL_POINTER;
        }
        let result = ffi_catch_unwind!(|| -> u8 { unsafe { &*handle }.progress() });
        match result {
            Ok(p) => p as c_int,
            Err(_) => ERR_PANIC,
        }
    }

    /// R3: fragment length the current session fixed on its first accepted part (0 before
    /// that). Exists so the carrier can report what a *peer* actually sends (pool #71):
    /// the profile's arena slot has to cover it, and a guess that is too small fails a
    /// whole session.
    ///
    /// # Safety
    ///
    /// - `handle` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_decode_fragment_len(
        handle: *mut UrMultipartDecoder,
    ) -> c_uint {
        if handle.is_null() {
            return 0;
        }
        let result =
            ffi_catch_unwind!(|| -> c_uint { unsafe { &*handle }.fragment_length() as c_uint });
        result.unwrap_or_default()
    }

    /// R3: whether decoding is complete
    ///
    /// # Safety
    ///
    /// - `handle` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_decode_complete(handle: *mut UrMultipartDecoder) -> c_int {
        if handle.is_null() {
            return ERR_NULL_POINTER;
        }
        let result = ffi_catch_unwind!(|| -> bool { unsafe { &*handle }.complete() });
        match result {
            Ok(c) => c as c_int,
            Err(_) => ERR_PANIC,
        }
    }

    /// R3: get the complete payload (written to payload_buf; actual length written to actual_len).
    /// Payload semantics (2026-10-12): any complete CBOR byte-string shell is
    /// stripped from the reassembled message (bare messages pass through), so
    /// the delivered bytes are the container itself.
    /// Calling before completion → ERR_UNKNOWN; buffer smaller than the reassembled
    /// capacity (`fragment_length × sequence_count`, padding INCLUDED - not the
    /// delivered payload length) → ERR_BUFFER_TOO_SMALL with actual_len set to that
    /// capacity for the retry allocation. On success actual_len is the delivered
    /// payload length (padding excluded, CBOR shell stripped).
    ///
    /// # Safety
    ///
    /// - `handle` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
    /// - `payload_buf` must point to `payload_buf_len` writable bytes (at least the reassembled capacity reported through `actual_len` on a `BufferTooSmall` return).
    /// - `actual_len` must be writable and must not overlap `payload_buf`.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_decode_payload(
        handle: *mut UrMultipartDecoder<'static>,
        payload_buf: *mut u8,
        payload_buf_len: c_uint,
        actual_len: *mut c_uint,
    ) -> c_int {
        unsafe { write_actual_len(actual_len, 0) }; // Gate4 #2: out-param zeroed up front

        if handle.is_null() || payload_buf.is_null() {
            return ERR_NULL_POINTER;
        }
        let result = ffi_catch_unwind!(|| -> Result<Option<usize>, ShlosiloError> {
            let dec = unsafe { &*handle };
            // v1: payload goes straight into the caller buffer (no Vec).
            // F-1: clamp the claimed capacity to the reassembly budget before
            // building the slice (see `checked_slice_mut`).
            let cap =
                (payload_buf_len as usize).min(crate::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN);
            let out = unsafe {
                checked_slice_mut(
                    payload_buf,
                    cap,
                    crate::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN,
                )
            }
            .ok_or_else(|| err(ShlosiloErrorKind::BufferTooSmall))?;
            // A2-15 (2026-11-19 audit): "not complete yet" is a PUBLISHED state of this entry
            // (ERR_UNKNOWN per the contract above), not a format error. It used to be funnelled
            // through err_unknown() -> EncodingInvalidFormat -> -21, so a caller could not tell the
            // documented state from a malformed input.
            dec.payload_into(out)
        });
        // BufferTooSmall special case: actual_len gets the **required value** (L3 retries the allocation accordingly),
        // all other failure paths keep the R2 zeroing discipline.
        let required: usize = match &result {
            Ok(Err(e)) if e.kind == ShlosiloErrorKind::BufferTooSmall => {
                ffi_catch_unwind!(|| -> Option<usize> {
                    unsafe { &*handle }.payload_len().ok().flatten()
                })
                .ok()
                .flatten()
                .unwrap_or(0)
            }
            _ => 0,
        };
        match result {
            Ok(Ok(Some(n))) => {
                unsafe { write_actual_len(actual_len, n) };
                OK
            }
            // documented not-complete state: -1, out-param stays zeroed
            Ok(Ok(None)) => ERR_UNKNOWN,
            Ok(Err(e)) => {
                unsafe { write_actual_len(actual_len, required) };
                to_ffi_code(&e)
            }
            Err(_) => {
                unsafe { write_actual_len(actual_len, 0) };
                ERR_PANIC
            }
        }
    }

    fn err_type_name() -> ShlosiloError {
        ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
    }

    fn err_unknown() -> ShlosiloError {
        ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat)
    }

    /// R3/P0-C (2026-09-01): get the decoded UR type (written to type_buf as NUL-terminated ASCII).
    /// Before completion or with no frames → EncodingInvalidFormat; buffer too small → BufferTooSmall (actual_len gets the required value, including NUL).
    ///
    /// # Safety
    ///
    /// - `handle` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
    /// - `type_buf` must point to `type_buf_len` writable bytes.
    /// - `actual_len` must be writable and must not overlap `type_buf`.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_decode_type(
        handle: *mut UrMultipartDecoder<'static>,
        type_buf: *mut u8,
        type_buf_len: c_uint,
        actual_len: *mut c_uint,
    ) -> c_int {
        unsafe { write_actual_len(actual_len, 0) }; // Gate4 #2: out-param zeroed up front

        if handle.is_null() || type_buf.is_null() {
            return ERR_NULL_POINTER;
        }
        let result = ffi_catch_unwind!(|| -> Result<usize, ShlosiloError> {
            let dec = unsafe { &*handle };
            let t = dec.ur_type().ok_or_else(err_unknown)?;
            // +1 for NUL
            if t.len() + 1 > type_buf_len as usize {
                return Err(err(ShlosiloErrorKind::BufferTooSmall));
            }
            unsafe {
                core::ptr::copy_nonoverlapping(t.as_ptr(), type_buf, t.len());
                *type_buf.add(t.len()) = 0;
            }
            Ok(t.len() + 1)
        });
        // BufferTooSmall special case: actual_len gets the required value (including NUL); other failures zero it
        let required: usize = match &result {
            Ok(Err(e)) if e.kind == ShlosiloErrorKind::BufferTooSmall => {
                ffi_catch_unwind!(|| -> Option<usize> {
                    Some(unsafe { &*handle }.ur_type()?.len() + 1)
                })
                .ok()
                .flatten()
                .unwrap_or(0)
            }
            _ => 0,
        };
        match result {
            Ok(Ok(n)) => {
                unsafe { write_actual_len(actual_len, n) };
                OK
            }
            Ok(Err(e)) => {
                unsafe { write_actual_len(actual_len, required) };
                to_ffi_code(&e)
            }
            Err(_) => {
                unsafe { write_actual_len(actual_len, 0) };
                ERR_PANIC
            }
        }
    }

    /// Task 5b (2026-10-08): decode ONE single-fragment UR (`ur:<type>/<body>`)
    /// into the typed face's input pair — no key material anywhere in this
    /// entry (the payload is an unsigned request).
    ///
    /// Why a separate entry: the prepared-sign face is typed-only, and the
    /// R3 fountain decoder deliberately rejects single
    /// frames ("single frames go through ur_decode::decode"). The C scan flow
    /// hits exactly that gap when a keysource QR session is live and a
    /// single-frame sign request is scanned — multipart frames keep using the
    /// fountain decoder entries.
    ///
    /// - `uri`: NUL-terminated `ur:<type>/<body>`; multipart shapes
    ///   (`ur:<type>/<seq>-<count>/<body>`) are REJECTED here (-21).
    /// - `type_buf` / `type_buf_len`: receive the NUL-terminated type name.
    /// - `payload` / `payload_len`: receive the payload bytes (2026-10-12
    ///   semantics: any complete CBOR byte-string shell is stripped — bare
    ///   messages pass through — so the delivered bytes are the container);
    ///   `actual_len` receives the delivered length on success and the
    ///   required payload length on `ERR_BUFFER_TOO_SMALL` (-20).
    ///
    /// Returns 0 = Ok, negative = error code (-2 NULL argument, -20 buffer
    /// too small, -21 malformed / multipart URI).
    ///
    /// # Safety
    ///
    /// - `uri` must be a NUL-terminated string with the NUL inside the frame budget + 1 readable bytes.
    /// - `type_buf` must point to `type_buf_len` writable bytes.
    /// - `payload` must point to `payload_len` writable bytes.
    /// - `actual_len` must be writable; none of `type_buf`, `payload` and `actual_len` may overlap each other or the `uri` buffer.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_decode_uri_ffi(
        uri: *const c_char,
        type_buf: *mut u8,
        type_buf_len: c_uint,
        payload: *mut u8,
        payload_len: c_uint,
        actual_len: *mut c_uint,
    ) -> c_int {
        unsafe { write_actual_len(actual_len, 0) }; // Gate4 #2: out-param zeroed up front
        if uri.is_null() || type_buf.is_null() || payload.is_null() {
            return ERR_NULL_POINTER;
        }
        let result = ffi_catch_unwind!(|| -> Result<usize, ShlosiloError> {
            let mut ulen = 0usize;
            unsafe {
                while *uri.add(ulen) != 0 {
                    ulen += 1;
                    if ulen > MULTIPART_FRAME_MAX_LEN {
                        return Err(err_type_name());
                    }
                }
            }
            let uslice =
                unsafe { checked_slice(uri.cast::<u8>(), ulen, MULTIPART_FRAME_MAX_LEN, false) }
                    .ok_or_else(err_type_name)?;
            let ustr = core::str::from_utf8(uslice).map_err(|_| err_type_name())?;
            // Same recognition order as `ur_decode::decode` (which this wraps),
            // with the type name extracted for the caller.
            //
            // The prefix check is CASE-INSENSITIVE on purpose: QR alphanumeric mode
            // has no lowercase, so wallets emit `UR:CRYPTO-PSBT/...` and the whole
            // string arrives uppercase. `strip_prefix("ur:")` refused exactly that
            // shape - a single-part uppercase UR came back as "code not recognized"
            // on the device (2026-11-11: the ETH fixture QR) while the multipart path,
            // which folds case, was fine.
            let rest = match ustr.get(..3) {
                Some(p) if p.eq_ignore_ascii_case("ur:") => &ustr[3..],
                _ => return Err(err_type_name()),
            };
            let (type_name, body) = rest.split_once('/').ok_or_else(err_type_name)?;
            if type_name.is_empty()
                || !type_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-')
                || body.contains('/')
            {
                return Err(err_type_name());
            }
            if type_name.len() + 1 > type_buf_len as usize {
                return Err(err(ShlosiloErrorKind::BufferTooSmall));
            }
            let decoded = crate::ur::ur_decode::decode(ustr)?;
            let bytes = decoded.as_ref();
            if bytes.len() > payload_len as usize {
                unsafe { write_actual_len(actual_len, bytes.len()) }; // required value for the retry
                return Err(err(ShlosiloErrorKind::BufferTooSmall));
            }
            unsafe {
                core::ptr::copy_nonoverlapping(type_name.as_ptr(), type_buf, type_name.len());
                *type_buf.add(type_name.len()) = 0;
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), payload, bytes.len());
            }
            Ok(bytes.len())
        });
        match result {
            Ok(Ok(n)) => {
                unsafe { write_actual_len(actual_len, n) };
                OK
            }
            Ok(Err(e)) => to_ffi_code(&e),
            Err(_) => ERR_PANIC,
        }
    }

    /// Task 3 (2026-10-07): session reclaim — the handle lifecycle contract.
    ///
    /// `session` is a POINTER TO the caller's handle slot (C: `KeySession **`).
    /// **Handle storage is the caller's** (R3/Z3.3c caller-workspace contract):
    /// the session was constructed in place in caller memory (Rust glue
    /// `ptr::write` into a static slot / caller workspace; tests use
    /// `MaybeUninit` + `ptr::write` — never `Box::into_raw`), so this call
    /// drops the value IN PLACE (`core::ptr::drop_in_place`) and the storage
    /// returns to the caller — no allocator is involved anywhere in the handle
    /// lifecycle (Z6 zero-heap face).
    /// Contract:
    /// - success: the session is dropped in place — `KeySession: ZeroizeOnDrop`
    ///   wipes the seed/spend/view key bytes — and the caller's slot is set to
    ///   NULL;
    /// - a second free of the SAME slot sees the NULLed handle and returns
    ///   ERR_NULL_POINTER — the zeroizing drop runs exactly once, never UB;
    /// - a NULL slot pointer or a NULL handle is likewise ERR_NULL_POINTER.
    ///
    /// **Lifetime rule**: never call this while a sign call on the same handle
    /// is in flight (including from an interrupt or another thread) — the
    /// in-flight sign would read freed/zeroed key material. Free only after
    /// every sign call has returned.
    ///
    /// The slot is NULLed before the reclaim drop, so no exit path can leave
    /// the caller holding a stale handle.
    ///
    /// **Two-model boundary (Task 5a)**: this entry closes sessions from the
    /// CALLER-placement model only. A session obtained from the flux-side QR
    /// glue (`shlosilo_keysource_qr_open_ffi`, flux/keysource) is owned by its
    /// workspace slot through a live handle and MUST be closed by
    /// `shlosilo_keysource_qr_close_ffi` instead — freeing it here would drop
    /// the slot-owned session behind the handle's back and turn the glue's
    /// next close into a double drop.
    ///
    /// # Safety
    ///
    /// - `session` must point to a writable handle slot owned by the caller; the slot must hold either NULL or a `KeySession` this library constructed in caller memory.
    /// - The slot must not be used concurrently: no sign call on the same handle may be in flight (including from interrupt context).
    /// - A session produced by the flux-side QR/SE glue must be closed through the matching `shlosilo_keysource_*_close_ffi` entry instead — freeing it here would drop the slot-owned session behind the glue's back and turn the glue's next close into a double drop.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_session_free_ffi(session: *mut *mut KeySession) -> c_int {
        if session.is_null() {
            return ERR_NULL_POINTER;
        }
        let handle = unsafe { *session };
        if handle.is_null() {
            return ERR_NULL_POINTER;
        }
        // SAFETY: single-owner handle contract (same as the R3 encoder/decoder
        // handles, Z3.3c caller-workspace): the handle points at a `KeySession`
        // the caller constructed in place in their own storage (static slot /
        // caller workspace; tests: MaybeUninit + ptr::write). This call drops
        // it IN PLACE — no `Box`, no allocator: the memory goes back to the
        // caller — and `KeySession`'s ZeroizeOnDrop wipes the seed/spend/view
        // key bytes on the way out. The slot is NULLed first, so a second call
        // (or re-entry) errors out instead of double-dropping.
        unsafe {
            *session = core::ptr::null_mut();
            core::ptr::drop_in_place(handle);
        }
        OK
    }

    /// Pairing retention store merge (pool §53 extraction, 2026-10-21): the
    /// fix37 store policy as a thin C-ABI pass-through to
    /// [`crate::business::ki_store::merge_pairing_records`]. The policy
    /// (I1 any-live-record wallet-change clear / I2 (fp,idx) overwrite / I3
    /// append-or-drop / I3b post-validation batch truncation / I4 whole-batch
    /// fingerprint and index validation) is host-tested in forms; the forgebox
    /// glue owns only the storage arrays — no merge semantics live in C anymore.
    ///
    /// Contract:
    /// - `store` / `store_cap`: caller array of repr(C) `WalletKiRecord`
    ///   (L3-owned storage, zero-alloc discipline). `store == NULL` is valid
    ///   only with `store_cap == 0`.
    /// - `len`: in/out record count; `*len <= store_cap` on entry.
    /// - `incoming` / `incoming_len`: the pairing-leg batch; `incoming == NULL`
    ///   valid only with `incoming_len == 0`. An empty batch is a no-op (it
    ///   never triggers the I1 wallet-change clear).
    ///
    /// Returns 0 = Ok; negative = error code (`ERR_NULL_POINTER` on a null
    /// argument, mixed incoming fingerprints, or duplicate incoming indices;
    /// `ERR_BUFFER_TOO_SMALL` on `*len > store_cap`). `*len` is written only on
    /// success; every rejection leaves both the store bytes and `*len` unchanged.
    ///
    /// # Safety
    ///
    /// - `store` must be NULL only with `store_cap == 0`; otherwise it must point to `store_cap` writable `WalletKiRecord` slots.
    /// - `incoming` must be NULL only with `incoming_len == 0`; otherwise it must point to `incoming_len` readable `WalletKiRecord` values that do **not overlap** `store` (both are borrowed at the same time, mutably and immutably respectively).
    /// - `len` must point to an initialised `c_uint` holding the current record count (`*len <= store_cap`) and must not overlap `store` or `incoming`.
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ki_store_merge_ffi(
        store: *mut crate::business::sign::WalletKiRecord,
        store_cap: c_uint,
        len: *mut c_uint,
        incoming: *const crate::business::sign::WalletKiRecord,
        incoming_len: c_uint,
    ) -> c_int {
        if len.is_null()
            || (store.is_null() && store_cap > 0)
            || (incoming.is_null() && incoming_len > 0)
        {
            return ERR_NULL_POINTER;
        }
        // SAFETY: non-null where dereferenced (checked above); the caller
        // guarantees `store_cap` / `incoming_len` valid repr(C) slots.
        // F-1: both record counts are clamped through `checked_slice(_mut)` before any
        // slice exists; `SIGN_WS_KI` is the cap the sign path can actually consume, so
        // a larger claim is a caller bug rather than a supported capacity.
        if store_cap as usize > crate::types::caps::SIGN_WS_KI
            || incoming_len as usize > crate::types::caps::SIGN_WS_KI
        {
            return ERR_BUFFER_TOO_SMALL;
        }
        let store_slice: &mut [crate::business::sign::WalletKiRecord] = if store_cap == 0 {
            &mut []
        } else {
            match unsafe {
                checked_slice_mut(store, store_cap as usize, crate::types::caps::SIGN_WS_KI)
            } {
                Some(s) => s,
                None => return ERR_BUFFER_TOO_SMALL,
            }
        };
        let inc_slice: &[crate::business::sign::WalletKiRecord] = if incoming_len == 0 {
            &[]
        } else {
            match unsafe {
                checked_slice(
                    incoming,
                    incoming_len as usize,
                    crate::types::caps::SIGN_WS_KI,
                    false,
                )
            } {
                Some(s) => s,
                None => return ERR_BUFFER_TOO_SMALL,
            }
        };
        let mut len_v = unsafe { *len } as usize;
        if len_v > store_slice.len() {
            return ERR_BUFFER_TOO_SMALL;
        }
        match crate::business::ki_store::merge_pairing_records(store_slice, &mut len_v, inc_slice) {
            Ok(_) => {}
            Err(KiStoreMergeError::InvalidLength) => return ERR_BUFFER_TOO_SMALL,
            Err(KiStoreMergeError::MixedFingerprint | KiStoreMergeError::DuplicateIndex) => {
                return ERR_NULL_POINTER;
            }
        }
        unsafe { *len = len_v as c_uint };
        OK
    }

    /// R3: release the decoder handle. Null-safe (idempotent).
    ///
    /// # Safety
    ///
    /// - `handle` must be NULL or a handle previously placed by `shlosilo_ur_decode_new` in caller workspace, freed exactly once, with no call on it in flight (including from interrupt context).
    #[no_mangle]
    pub unsafe extern "C" fn shlosilo_ur_decode_free(handle: *mut UrMultipartDecoder<'static>) {
        // Z3.3c: caller-workspace handle — free drops the value in place (the
        // pools and handle memory return to the caller). Single-owner contract.
        // v1 contract 5: sensitive spans (decoded parts, buffers, received
        // bitsets, frame scratch) are zeroed before the drop.
        if !handle.is_null() {
            unsafe {
                crate::ur::ur_multipart::ur_decode_ws_zeroize((*handle).ws_base as *mut u8);
                core::ptr::drop_in_place(handle);
            }
        }
    }

    /// Fixed failure-vocabulary lookups (split-code red line, pool #57): return the
    /// static NUL-terminated display text for a C-ABI error code. Pure value
    /// in, `'static` pointer out — no allocation, no caller buffer.
    ///
    /// Contract: the pointer is a Rust static (`c"..."` literal in
    /// `crate::failure_text`) valid for the program lifetime; the caller must
    /// NOT free it. Unmapped codes return the generic "unknown code" class
    /// entry (class only, never internal detail).
    #[no_mangle]
    pub extern "C" fn shlosilo_sign_failure_text(code: c_int) -> *const c_char {
        crate::failure_text::sign_failure_text(code).as_ptr()
    }

    /// Pairing failure reason line (fixed vocabulary). Same contract as
    /// `shlosilo_sign_failure_text`.
    #[no_mangle]
    pub extern "C" fn shlosilo_pairing_failure_reason(code: c_int) -> *const c_char {
        crate::failure_text::pairing_failure_reason(code).as_ptr()
    }

    /// Pairing failure hint line (fixed vocabulary, per-class next step).
    /// Same contract.
    #[no_mangle]
    pub extern "C" fn shlosilo_pairing_failure_hint(code: c_int) -> *const c_char {
        crate::failure_text::pairing_failure_hint(code).as_ptr()
    }

    #[cfg(test)]
    mod r3_tests {
        use super::*;
        use alloc::string::String;
        use alloc::vec::Vec;

        /// R3 FFI end-to-end: encode_begin → next ×N → decode_new → feed → payload matches
        #[test]
        fn ffi_multipart_roundtrip() {
            let payload: alloc::vec::Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
            let tname = c"xmr-txunsigned".as_ptr();

            let mut enc_ws = alloc::vec![0u8; shlosilo_ur_encode_ws_len() as usize];
            let enc = unsafe {
                shlosilo_ur_encode_begin(
                    tname,
                    payload.as_ptr(),
                    payload.len() as c_uint,
                    200,
                    enc_ws.as_mut_ptr(),
                    shlosilo_ur_encode_ws_len(),
                )
            };
            assert!(!enc.is_null());

            let mut frame_buf = [0u8; FRAME_BUF_MAX_LEN];
            let mut actual: c_uint = 0;
            let mut frames: Vec<String> = Vec::new();
            loop {
                let rc = unsafe {
                    shlosilo_ur_encode_next(
                        enc,
                        frame_buf.as_mut_ptr(),
                        frame_buf.len() as c_uint,
                        &mut actual,
                    )
                };
                assert_eq!(rc, OK, "rc={rc}");
                let f = core::str::from_utf8(&frame_buf[..actual as usize]).unwrap();
                let done = f.contains("/11-"); // 1024/200 → 6 fragments; guard below
                frames.push(String::from(f));
                if frames.len() >= 6 {
                    break;
                }
                let _ = done;
            }
            // fragment count = div_ceil(1024,200)=6, fragment_len=171 (fragment_length formula)
            assert_eq!(frames.len(), 6);
            assert!(frames[0].starts_with("ur:xmr-txunsigned/1-6/"));

            let mut dec_ws = alloc::vec![0u8; shlosilo_ur_decode_ws_len() as usize];
            let dec =
                unsafe { shlosilo_ur_decode_new(dec_ws.as_mut_ptr(), shlosilo_ur_decode_ws_len()) };
            assert!(!dec.is_null());
            for f in &frames {
                let cf = alloc::ffi::CString::new(f.as_str()).unwrap();
                let mut accepted: c_uint = 0;
                let rc = unsafe { shlosilo_ur_decode_feed(dec, cf.as_ptr(), &mut accepted) };
                assert_eq!(rc, OK);
            }
            assert_eq!(unsafe { shlosilo_ur_decode_complete(dec) }, 1);

            let mut out = [0u8; 2048];
            let rc = unsafe {
                shlosilo_ur_decode_payload(dec, out.as_mut_ptr(), out.len() as c_uint, &mut actual)
            };
            assert_eq!(rc, OK);
            assert_eq!(actual as usize, payload.len());
            assert_eq!(&out[..payload.len()], &payload[..]);

            // cyclic frame: seq wraps back to 1
            let rc = unsafe {
                shlosilo_ur_encode_next_cyclic(
                    enc,
                    frame_buf.as_mut_ptr(),
                    frame_buf.len() as c_uint,
                    &mut actual,
                )
            };
            assert_eq!(rc, OK);
            let f = core::str::from_utf8(&frame_buf[..actual as usize]).unwrap();
            assert!(f.starts_with("ur:xmr-txunsigned/1-6/"), "cyclic={f}");

            unsafe { shlosilo_ur_encode_free(enc) };
            unsafe { shlosilo_ur_decode_free(dec) };
            // post-free double-free protection is guaranteed by the L3 contract (C side nulls it); the Rust side is null-safe
            unsafe { shlosilo_ur_encode_free(core::ptr::null_mut()) };
            unsafe { shlosilo_ur_decode_free(core::ptr::null_mut()) };
        }

        /// P0-C E2E: multipart (real Sparrow signet PSBT ~12KB) → decode_type
        /// → payload equals the raw PSBT. Handle-backed signing is pinned by
        /// `ffi_ws_path_matches_public_capability_path` below.
        #[cfg(feature = "chain-btc")]
        #[test]
        fn p0c_multipart_vertical_slice() {
            use alloc::ffi::CString;
            const PSBT: &[u8] = include_bytes!("../../tests/fixtures/sparrow_signet_12k.psbt");
            let ur_payload = alloc::vec::Vec::from(PSBT);
            assert!(
                ur_payload.len() > 4096,
                "fixture must exceed single-frame legacy budget"
            );

            let tname = c"crypto-psbt".as_ptr();
            let mut enc_ws = alloc::vec![0u8; shlosilo_ur_encode_ws_len() as usize];
            let enc = unsafe {
                shlosilo_ur_encode_begin(
                    tname,
                    ur_payload.as_ptr(),
                    ur_payload.len() as c_uint,
                    200,
                    enc_ws.as_mut_ptr(),
                    shlosilo_ur_encode_ws_len(),
                )
            };
            assert!(!enc.is_null());
            let frag_count = ur_payload.len().div_ceil(200);
            let mut frame_buf = [0u8; FRAME_BUF_MAX_LEN];
            let mut flen: c_uint = 0;
            let mut dec_ws = alloc::vec![0u8; shlosilo_ur_decode_ws_len() as usize];
            let dec =
                unsafe { shlosilo_ur_decode_new(dec_ws.as_mut_ptr(), shlosilo_ur_decode_ws_len()) };
            for _ in 0..frag_count {
                let rc = unsafe {
                    shlosilo_ur_encode_next(
                        enc,
                        frame_buf.as_mut_ptr(),
                        frame_buf.len() as c_uint,
                        &mut flen,
                    )
                };
                assert_eq!(rc, OK);
                let cf = CString::new(&frame_buf[..flen as usize]).unwrap();
                let mut accepted: c_uint = 0;
                let rc = unsafe { shlosilo_ur_decode_feed(dec, cf.as_ptr(), &mut accepted) };
                assert_eq!(rc, OK, "feed rc={rc}");
            }
            assert_eq!(unsafe { shlosilo_ur_decode_complete(dec) }, 1);

            let mut tbuf = [0u8; 64];
            let mut tlen: c_uint = 0;
            let rc = unsafe {
                shlosilo_ur_decode_type(dec, tbuf.as_mut_ptr(), tbuf.len() as c_uint, &mut tlen)
            };
            assert_eq!(rc, OK);
            assert_eq!(&tbuf[..tlen as usize - 1], b"crypto-psbt");

            let mut pbuf = [0u8; 16384];
            let mut plen: c_uint = 0;
            let rc = unsafe {
                shlosilo_ur_decode_payload(dec, pbuf.as_mut_ptr(), pbuf.len() as c_uint, &mut plen)
            };
            assert_eq!(rc, OK);
            assert_eq!(plen as usize, PSBT.len());
            assert_eq!(&pbuf[..plen as usize], PSBT);

            unsafe { shlosilo_ur_encode_free(enc) };
            unsafe { shlosilo_ur_decode_free(dec) };
        }

        /// P0-C: type buffer too small → BufferTooSmall with the required value
        #[test]
        fn p0c_type_buffer_too_small() {
            use alloc::ffi::CString;
            let payload = [7u8; 8];
            let mut enc_ws = alloc::vec![0u8; shlosilo_ur_encode_ws_len() as usize];
            let mut dec_ws = alloc::vec![0u8; shlosilo_ur_decode_ws_len() as usize];
            let enc = unsafe {
                shlosilo_ur_encode_begin(
                    c"crypto-psbt".as_ptr(),
                    payload.as_ptr(),
                    8,
                    8,
                    enc_ws.as_mut_ptr(),
                    shlosilo_ur_encode_ws_len(),
                )
            };
            let dec =
                unsafe { shlosilo_ur_decode_new(dec_ws.as_mut_ptr(), shlosilo_ur_decode_ws_len()) };
            let mut frame_buf = [0u8; FRAME_BUF_MAX_LEN];
            let mut flen: c_uint = 0;
            let rc = unsafe {
                shlosilo_ur_encode_next(
                    enc,
                    frame_buf.as_mut_ptr(),
                    frame_buf.len() as c_uint,
                    &mut flen,
                )
            };
            assert_eq!(rc, OK);
            let cf = CString::new(&frame_buf[..flen as usize]).unwrap();
            let rc = unsafe { shlosilo_ur_decode_feed(dec, cf.as_ptr(), core::ptr::null_mut()) };
            assert_eq!(rc, OK);

            let mut tbuf = [0u8; 4];
            let mut tlen: c_uint = 0;
            let rc = unsafe {
                shlosilo_ur_decode_type(dec, tbuf.as_mut_ptr(), tbuf.len() as c_uint, &mut tlen)
            };
            assert_eq!(rc, to_ffi_code(&err(ShlosiloErrorKind::BufferTooSmall)));
            assert!(tlen as usize > "crypto-psbt".len());
            unsafe { shlosilo_ur_encode_free(enc) };
            unsafe { shlosilo_ur_decode_free(dec) };
        }
        /// Z3.3c contract: free() drops the handle IN PLACE — the caller's
        /// workspace is reusable immediately (no deallocation involved).
        #[test]
        fn ffi_handle_ws_reusable_after_free() {
            let mut dec_ws = alloc::vec![0u8; shlosilo_ur_decode_ws_len() as usize];
            let d1 =
                unsafe { shlosilo_ur_decode_new(dec_ws.as_mut_ptr(), shlosilo_ur_decode_ws_len()) };
            assert!(!d1.is_null());
            unsafe { shlosilo_ur_decode_free(d1) };
            // same workspace, second life
            let d2 =
                unsafe { shlosilo_ur_decode_new(dec_ws.as_mut_ptr(), shlosilo_ur_decode_ws_len()) };
            assert!(!d2.is_null(), "workspace must be reusable after free");
            unsafe { shlosilo_ur_decode_free(d2) };
            // under-capacity: the whole-shape failure contract
            let tiny = shlosilo_ur_decode_ws_len() as usize - 1;
            let mut small = alloc::vec![0u8; tiny];
            assert!(
                unsafe { shlosilo_ur_decode_new(small.as_mut_ptr(), tiny as c_uint) }.is_null()
            );
        }

        /// null handle/pointer guards
        #[test]
        fn ffi_multipart_null_guards() {
            let mut enc_ws = alloc::vec![0u8; shlosilo_ur_encode_ws_len() as usize];
            let mut dec_ws = alloc::vec![0u8; shlosilo_ur_decode_ws_len() as usize];
            assert!(unsafe {
                shlosilo_ur_encode_begin(
                    core::ptr::null(),
                    core::ptr::null(),
                    0,
                    200,
                    enc_ws.as_mut_ptr(),
                    shlosilo_ur_encode_ws_len(),
                )
            }
            .is_null());
            assert!(!unsafe {
                shlosilo_ur_decode_new(dec_ws.as_mut_ptr(), shlosilo_ur_decode_ws_len())
            }
            .is_null());
            let dec =
                unsafe { shlosilo_ur_decode_new(dec_ws.as_mut_ptr(), shlosilo_ur_decode_ws_len()) };
            assert_eq!(
                unsafe {
                    shlosilo_ur_decode_feed(
                        core::ptr::null_mut(),
                        c"x".as_ptr(),
                        core::ptr::null_mut(),
                    )
                },
                ERR_NULL_POINTER
            );
            assert_eq!(
                unsafe { shlosilo_ur_decode_progress(core::ptr::null_mut()) },
                ERR_NULL_POINTER
            );
            assert_eq!(unsafe { shlosilo_ur_decode_complete(dec) }, 0);
            unsafe { shlosilo_ur_decode_free(dec) };
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Z5.2b: C-side decompressed generator table storage provisioning.
//
// Four ABI invariants (each pinned by a dedicated regression test in
// tests/ffi_gencache_provide.rs):
//
// INV-1 (pure probe): `shlosilo_gencache_table_sizes` has no side effects —
//       no RNG consumption, no secret derivation, no state change, repeatable;
//       its values come from the SAME source of truth the fill actually uses.
// INV-2 (capacity): any insufficiency fails BEFORE the first write/build and
//       reports the required lengths through the size out-params.
// INV-3 (topology): partial-NULL, misaligned, or overlapping buffers are
//       explicitly rejected (ERR_NULL_POINTER = invalid argument); the
//       used regions (first `required` bytes of each buffer) must be
//       pairwise disjoint.
// INV-4 (atomicity): a successful provide atomically moves the slot to
//       CONSUMED (terminal; later provides fail with ERR_SLOT_CONSUMED);
//       any failure leaves the state unchanged and the caller may retry
//       with corrected buffers.
//
// Buffer contract: `g`/`h` hold `ED25519` generator points of
// SHLOSILO_GENPOINT_SIZE bytes each (8-aligned); `blob` is the raw-blob
// scratch. Over-capacity is accepted (only the required prefix is used).
// The buffers must outlive every generator use — they are written ONCE at
// first generator use and read thereafter; free/unmap them only at
// end-of-life. Sizes: capacity in, required length out on ERR_BUFFER_TOO_SMALL.
// ─────────────────────────────────────────────────────────────────────────────

/// Curve25519-EdwardsPoint repr pin: the C buffer element size must track the
/// vendored dalek representation exactly (build breaks on divergence). The
/// C-side alignment contract is a UNIFORM 8 bytes on every target — stricter
/// than some targets need (thumbv7em's natural u64 alignment is 4, caught by
/// this pin when it asserted `== 8`), which keeps the ABI stable while the
/// in-Rust requirement (`align_of`) stays a subset of it.
// Primitive axis (S9 batch B): the pin is about the dalek representation, so it can only
// exist where that crate is compiled in. `SHLOSILO_GENPOINT_SIZE` itself stays unconditional
// (it is an ABI constant the C side sizes buffers from in every combination).
#[cfg(feature = "prim-ed25519")]
const _: () = assert!(
    core::mem::size_of::<curve25519_dalek::EdwardsPoint>()
        == crate::types::caps::SHLOSILO_GENPOINT_SIZE
);
#[cfg(feature = "prim-ed25519")]
const _: () = assert!(core::mem::align_of::<curve25519_dalek::EdwardsPoint>() <= 8);

#[cfg(feature = "chain-xmr")]
fn genset_from_c(set: i32) -> Option<monero_bulletproofs::GeneratorSet> {
    match set {
        0 => Some(monero_bulletproofs::GeneratorSet::Bulletproof),
        1 => Some(monero_bulletproofs::GeneratorSet::BulletproofPlus),
        _ => None,
    }
}

/// INV-1: pure probe — reports the required buffer sizes for a generator set.
/// No side effects: does not touch the registry slot, consumes no RNG, derives
/// no secrets. Values == what `shlosilo_gencache_provide_table` requires.
///
/// # Safety
/// All three out-pointers must be valid for writes of `u32` and non-aliased.
///
/// Chain axis (batch 3): the generator tables are the XMR Bulletproofs+ backend,
/// so the whole face follows `chain-xmr` — a chain-off build does not carry
/// `monero-bulletproofs` and therefore cannot answer these entries. Same rule the
/// pairing entries already follow (batch 1): the entry ceases to exist rather
/// than existing and failing.
#[cfg(feature = "chain-xmr")]
#[no_mangle]
pub unsafe extern "C" fn shlosilo_gencache_table_sizes(
    set: i32,
    g_bytes: *mut u32,
    h_bytes: *mut u32,
    blob_bytes: *mut u32,
) -> i32 {
    if g_bytes.is_null() || h_bytes.is_null() || blob_bytes.is_null() {
        return ERR_NULL_POINTER;
    }
    let Some(set) = genset_from_c(set) else {
        return ERR_NULL_POINTER;
    };
    let (g, h, b) = monero_bulletproofs::generator_table_sizes(set);
    // SAFETY: the caller's `# Safety` contract makes all three out-pointers
    // valid for a `u32` write and non-aliasing (checked non-NULL above).
    unsafe {
        *g_bytes = g as u32;
        *h_bytes = h as u32;
        *blob_bytes = b as u32;
    }
    OK
}

/// INV-2/3/4: provide the decompressed-table storage for one generator set.
/// All validation happens before any state change or write; success commits
/// the slot atomically (CONSUMED); failure leaves state unchanged (retry OK).
///
/// # Safety
/// `g`/`h` must be 8-aligned and point to at least `*g_bytes`/`*h_bytes`
/// writable bytes; `blob` to at least `*blob_bytes`. The used regions must be
/// pairwise disjoint (enforced). The buffers must outlive every generator
/// use — they are written ONCE at first generator use and read thereafter.
/// Size out-pointers must be valid for read/write and non-aliased.
#[cfg(feature = "chain-xmr")]
#[no_mangle]
pub unsafe extern "C" fn shlosilo_gencache_provide_table(
    set: i32,
    g: *mut u8,
    g_bytes: *mut u32,
    h: *mut u8,
    h_bytes: *mut u32,
    blob: *mut u8,
    blob_bytes: *mut u32,
) -> i32 {
    // INV-3: partial-NULL topology (buffers AND size out-params) = invalid.
    if g.is_null()
        || h.is_null()
        || blob.is_null()
        || g_bytes.is_null()
        || h_bytes.is_null()
        || blob_bytes.is_null()
    {
        return ERR_NULL_POINTER;
    }
    let Some(set) = genset_from_c(set) else {
        return ERR_NULL_POINTER;
    };
    let (req_g, req_h, req_b) = monero_bulletproofs::generator_table_sizes(set);

    // INV-2: capacity checked before anything else; required reported on fail.
    // SAFETY: the size out-pointers are non-NULL (checked above) and valid for
    // reads/writes of `u32` per the caller's `# Safety` contract.
    let (cap_g, cap_h, cap_b) = unsafe { (*g_bytes, *h_bytes, *blob_bytes) };
    if cap_g < req_g as u32 || cap_h < req_h as u32 || cap_b < req_b as u32 {
        // SAFETY: same out-pointers, now written with the required sizes.
        unsafe {
            *g_bytes = req_g as u32;
            *h_bytes = req_h as u32;
            *blob_bytes = req_b as u32;
        }
        return ERR_BUFFER_TOO_SMALL;
    }

    // INV-3: alignment of the point tables.
    let align = core::mem::align_of::<curve25519_dalek::EdwardsPoint>();
    if !(g as usize).is_multiple_of(align) || !(h as usize).is_multiple_of(align) {
        return ERR_NULL_POINTER;
    }
    // INV-3: pairwise-disjoint used regions (first `required` bytes each).
    let regions = [
        (g as usize, req_g),
        (h as usize, req_h),
        (blob as usize, req_b),
    ];
    for i in 0..regions.len() {
        for j in (i + 1)..regions.len() {
            let (a, al) = regions[i];
            let (b, bl) = regions[j];
            if a < b.saturating_add(bl) && b < a.saturating_add(al) {
                return ERR_NULL_POINTER;
            }
        }
    }

    // Build the slices only after every check passed (INV-2: no write/build on
    // failure paths). Caller contract: buffers outlive every generator use.
    let pts_g = req_g / core::mem::size_of::<curve25519_dalek::EdwardsPoint>();
    let pts_h = req_h / core::mem::size_of::<curve25519_dalek::EdwardsPoint>();
    // SAFETY: every check above already passed (capacity, 8-byte alignment,
    // pairwise-disjoint used regions); the buffers stay alive for the whole
    // program by the caller's contract, which is what the `'static` promises.
    let (g_slice, h_slice, blob_slice): (
        &'static mut [curve25519_dalek::EdwardsPoint],
        &'static mut [curve25519_dalek::EdwardsPoint],
        &'static mut [u8],
    ) = unsafe {
        (
            core::slice::from_raw_parts_mut(g as *mut curve25519_dalek::EdwardsPoint, pts_g),
            core::slice::from_raw_parts_mut(h as *mut curve25519_dalek::EdwardsPoint, pts_h),
            core::slice::from_raw_parts_mut(blob, req_b),
        )
    };

    // INV-4: the registry commit is atomic (validate-then-insert, one lock).
    let ok = monero_bulletproofs::provide_generator_table_storage(
        set,
        monero_bulletproofs::GeneratorTableStorage {
            g: g_slice,
            h: h_slice,
            blob: blob_slice,
        },
    );
    if !ok {
        // slot already provided/consumed (terminal)
        return crate::ffi::error_code::ERR_SLOT_CONSUMED;
    }
    OK
}

/// Master fingerprint of a live key session (BIP-32 fingerprint of the master
/// public key, 4 bytes).
///
/// The review gate uses it to recognise the change output; without it every
/// output renders as a payment and the operator cannot tell spend from change
/// (first real-device review, 2026-11-05: both outputs labelled `to:`).
///
/// Contract: `session` is a flux-constructed handle; `out_len` must be >= 4.
///
/// # Safety
///
/// - `session` must be a handle this library placed in caller memory, valid for the whole call: not freed, never used concurrently (threads or interrupt context), and released exactly once through the matching free entry.
/// - `out` must point to at least 4 writable bytes; `out_len` must be the real capacity.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_key_session_fingerprint(
    session: *const crate::types::key_session::KeySession,
    out: *mut u8,
    out_len: c_uint,
) -> c_int {
    if session.is_null() || out.is_null() {
        return ERR_NULL_POINTER;
    }
    if (out_len as usize) < 4 {
        return ERR_BUFFER_TOO_SMALL;
    }
    let result = ffi_catch_unwind!(|| -> Result<[u8; 4], ShlosiloError> {
        let s = unsafe { &*session };
        crate::derivation::bip32_secp256k1::master_fingerprint_from_seed(&s.seed().expose()[..])
    });
    match result {
        Ok(Ok(fp)) => {
            unsafe { core::ptr::copy_nonoverlapping(fp.as_ptr(), out, 4) };
            OK
        }
        Ok(Err(e)) => to_ffi_code(&e),
        Err(_) => ERR_PANIC,
    }
}

/// Review workspace: the PSBT map pools the review parse writes into.
/// The review gate re-parses the request into its own pools, so they must cover what the
/// sign path accepts - otherwise a request scans completely, signs fine in principle, and
/// is refused here with `request too large` (2026-11-17: the flat 16 KiB / 128 refused the
/// real 61 KB / 43-input request).
pub const REVIEW_WS_ARENA: usize = crate::limits::PSBT_ARENA_BYTES;
pub const REVIEW_WS_RECS: usize = crate::limits::PSBT_RECS_MAX;
/// E-3: the review page re-parses the request into the same zero-heap containers the
/// signing path uses, so the review workspace carries one EIP-712 pool region and the
/// scratch the page formats atom values into (EIP-55 addresses, decimal uints). Only the
/// sum is on the ABI surface (`shlosilo_review_handle_ws_len`); the parts stay
/// crate-internal so the header does not grow a second place to keep in sync.
/// Chain axis: the typed-data container is an ETH artefact — with `chain-eth` off the
/// review page has no EIP-712 arm, so the region (and the scratch it formats into)
/// leaves the workspace entirely instead of reserving dead bytes.
#[cfg(feature = "chain-eth")]
pub(crate) const REVIEW_WS_EIP712: usize = crate::chain::eth::eip712_pool::WS_BYTES;
#[cfg(feature = "chain-eth")]
pub(crate) const REVIEW_WS_EIP712_DISPLAY: usize = crate::limits::EIP712_DISPLAY_BYTES;
/// NUL-separated line blob: the platform's row budget x (line + separator).
pub const REVIEW_LINES_BUF: usize =
    crate::limits::REVIEW_LINES_MAX * (crate::business::review::REVIEW_LINE_MAX + 1) + 1;

/// Required review workspace size (PSBT arena + records + the typed-data container and its
/// formatter scratch + alignment slack).
///
/// Kept as a plain fn so the budget report can call the same arithmetic without going
/// through the C ABI.
pub fn review_ws_len() -> usize {
    // `+ 8` is the base-alignment slack for the PSBT pool (the records span needs
    // `align_of::<KvRec>()`); a build without that pool still reports it, because the
    // figure is an upper bound the C side allocates once.
    #[allow(unused_mut)]
    let mut n = 8usize;
    #[cfg(feature = "chain-btc")]
    {
        n += REVIEW_WS_ARENA
            + REVIEW_WS_RECS * core::mem::size_of::<crate::chain::btc::psbt::KvRec>();
    }
    #[cfg(feature = "chain-eth")]
    {
        n += REVIEW_WS_EIP712 + REVIEW_WS_EIP712_DISPLAY;
    }
    n
}

pub(crate) fn review_session_ws_len_for(type_name: &str) -> usize {
    if crate::ur::type_table::review_needs_key(type_name) {
        shlosilo_sign_ws_len() as usize
    } else {
        review_ws_len()
    }
}

/// Bounded C type-name parser shared by the handle-backed review entries.
///
/// # Safety
/// `type_name` must point to a NUL-terminated string with the NUL inside 65
/// readable bytes.
pub(crate) unsafe fn review_type_str<'a>(
    type_name: *const c_char,
) -> core::result::Result<&'a str, ShlosiloError> {
    let mut tlen = 0usize;
    unsafe {
        while *type_name.add(tlen) != 0 {
            tlen += 1;
            if tlen > 64 {
                return Err(err(ShlosiloErrorKind::EncodingInvalidFormat));
            }
        }
    }
    let t_slice = unsafe { checked_slice(type_name.cast::<u8>(), tlen, 64, false) }
        .ok_or_else(|| err(ShlosiloErrorKind::EncodingInvalidFormat))?;
    core::str::from_utf8(t_slice).map_err(|_| err(ShlosiloErrorKind::EncodingInvalidFormat))
}

/// Carve the keyless review workspace. The caller must already have checked
/// `ws_len >= review_ws_len()`.
///
/// # Safety
/// `ws` must point to at least [`review_ws_len`] writable bytes that stay live and
/// unaliased for the returned borrow.
pub(crate) unsafe fn carve_review_workspace<'a>(
    ws: *mut u8,
) -> core::result::Result<business::review::ReviewWorkspace<'a>, ShlosiloError> {
    // The records span needs `align_of::<KvRec>()` alignment, and the caller's
    // buffer may start at any address, so the base is aligned up at runtime (the
    // `+8` slack in `review_ws_len()` is exactly this shift allowance).
    #[cfg(feature = "chain-btc")]
    let rec_align = core::mem::align_of::<crate::chain::btc::psbt::KvRec>();
    #[cfg(not(feature = "chain-btc"))]
    let rec_align = core::mem::align_of::<u8>();
    let raw_base = ws as usize;
    let aligned_base = (raw_base + rec_align - 1) & !(rec_align - 1);
    let shift = aligned_base - raw_base;
    if shift > 8 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    let base = aligned_base as *mut u8;
    #[cfg(feature = "chain-btc")]
    let (arena, recs, tail_ptr) = unsafe {
        let arena: &mut [u8] = core::slice::from_raw_parts_mut(base, REVIEW_WS_ARENA);
        let recs_ptr = base.add(REVIEW_WS_ARENA);
        debug_assert!((recs_ptr as usize).is_multiple_of(rec_align));
        let recs: &mut [crate::chain::btc::psbt::KvRec] =
            core::slice::from_raw_parts_mut(recs_ptr.cast(), REVIEW_WS_RECS);
        let tail_ptr =
            recs_ptr.add(REVIEW_WS_RECS * core::mem::size_of::<crate::chain::btc::psbt::KvRec>());
        (arena, recs, tail_ptr)
    };
    #[cfg(not(feature = "chain-btc"))]
    let (arena, recs, tail_ptr): (&mut [u8], business::review::PsbtRecs<'_>, *mut u8) =
        (&mut [], &mut [], base);
    let _ = tail_ptr;
    #[cfg(feature = "chain-eth")]
    let typed_data: &mut [u8] = unsafe {
        core::slice::from_raw_parts_mut(tail_ptr, REVIEW_WS_EIP712 + REVIEW_WS_EIP712_DISPLAY)
    };
    #[cfg(not(feature = "chain-eth"))]
    let typed_data: &mut [u8] = &mut [];
    Ok(business::review::ReviewWorkspace {
        arena,
        recs,
        typed_data,
        sign_ws: &mut [],
    })
}

pub(crate) struct PackedReview {
    pub(crate) used: usize,
    pub(crate) count: usize,
    pub(crate) flags: u16,
    pub(crate) ins: u8,
    pub(crate) outs: u8,
    pub(crate) break_mask: u64,
}

/// Pack a rendered review into the C line blob.
///
/// # Safety
/// `out_lines` must point to `out_lines_len` writable bytes and must not alias
/// any other live borrow for the call.
pub(crate) unsafe fn pack_review_view(
    view: &business::review::ReviewView,
    out_lines: *mut u8,
    out_lines_len: c_uint,
) -> Result<PackedReview, ShlosiloError> {
    let out = unsafe { checked_slice_mut(out_lines, out_lines_len as usize, REVIEW_LINES_BUF) }
        .ok_or_else(|| err(ShlosiloErrorKind::BufferTooSmall))?;
    let mut used = 0usize;
    let mut count = 0usize;
    for line in view.lines() {
        let bytes = line.as_str().as_bytes();
        if used + bytes.len() + 1 > out.len() {
            return Err(err(ShlosiloErrorKind::BufferTooSmall));
        }
        out[used..used + bytes.len()].copy_from_slice(bytes);
        used += bytes.len();
        out[used] = 0;
        used += 1;
        count += 1;
    }
    Ok(PackedReview {
        used,
        count,
        flags: view.flags,
        ins: view.input_count,
        outs: view.output_count,
        break_mask: view.break_mask(),
    })
}

/// How many pages the operator will page through for a rendered review.
///
/// Pure: no workspace, no state — `count` and `break_mask` are what
/// [`shlosilo_review_open_ffi`] just reported, `page_lines` is the carrier's own layout
/// (how many rows its confirm screen shows). The geometry lives in
/// `business::review` so it is host-tested; the carrier must not re-derive it.
#[no_mangle]
pub extern "C" fn shlosilo_review_page_count(
    count: c_uint,
    break_mask: u64,
    page_lines: c_uint,
) -> c_uint {
    business::review::page_count(count as usize, break_mask, page_lines as usize) as c_uint
}

/// `(first, len)` of `page`: the line range to render. Out-of-range pages are empty.
///
/// # Safety
///
/// `out_first` and `out_len` must each be writable and must not overlap.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_review_page_span(
    count: c_uint,
    break_mask: u64,
    page_lines: c_uint,
    page: c_uint,
    out_first: *mut c_uint,
    out_len: *mut c_uint,
) -> c_int {
    if out_first.is_null() || out_len.is_null() {
        return ERR_NULL_POINTER;
    }
    let (first, len) = business::review::page_span(
        count as usize,
        break_mask,
        page_lines as usize,
        page as usize,
    );
    unsafe { core::ptr::write(out_first, first as c_uint) };
    unsafe { core::ptr::write(out_len, len as c_uint) };
    OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use core::ptr::null;

    /// Z3.3b contract 1: `ws == NULL` is a pure capacity probe. Garbage in
    /// every other parameter proves the probe precedes handle validation and
    /// signing; the 0xAA sentinel proves the output buffer is untouched.
    #[test]
    fn ffi_ws_probe_is_pure() {
        let mut out = [0xAAu8; 64];
        let mut actual: c_uint = 0xDEAD_BEEF;
        let rc = unsafe {
            crate::ffi::rng_source::shlosilo_sign_prepared_ffi(
                core::ptr::null_mut(),
                core::ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len() as c_uint,
                &mut actual,
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            )
        };
        assert_eq!(
            rc, OK,
            "probe returns OK regardless of the other parameters"
        );
        assert_eq!(
            actual,
            shlosilo_sign_ws_len(),
            "probe reports the required length"
        );
        assert!(
            out.iter().all(|&b| b == 0xAA),
            "probe must not touch output_buf"
        );
    }

    /// Z3.3b contract 2: capacity is validated BEFORE execution;
    /// under-capacity reports the required length and never runs the flow.
    #[test]
    fn ffi_ws_under_capacity_reports_required() {
        let mut out = [0xAAu8; 64];
        let mut actual: c_uint = 0xDEAD_BEEF;
        let need = shlosilo_sign_ws_len();
        let mut ws_buf = alloc::vec![0u8; need as usize - 1];
        let rc = unsafe {
            crate::ffi::rng_source::shlosilo_sign_prepared_ffi(
                core::ptr::null_mut(),
                core::ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len() as c_uint,
                &mut actual,
                ws_buf.as_mut_ptr(),
                need - 1,
                core::ptr::null_mut(),
                0,
            )
        };
        assert_eq!(rc, ERR_BUFFER_TOO_SMALL, "under-capacity must fail");
        assert_eq!(actual, need, "required length must be reported");
        assert!(
            out.iter().all(|&b| b == 0xAA),
            "under-capacity must not touch output_buf"
        );
    }

    /// Z3.3b contract 3: the carve's requirement and the query's report come
    /// from one layout source of truth — carve(total) must succeed with exactly
    /// the declared capacities, and carve(total-1) must fail as a whole (never
    /// a partial workspace).
    #[test]
    fn sign_ws_layout_consistency() {
        use crate::business::sign::{carve_sign_ws, SignWsLayout};
        use crate::types::caps as c;
        let l = SignWsLayout::compute();
        assert_eq!(
            l.total as c_uint,
            shlosilo_sign_ws_len(),
            "query == layout (contract 3)"
        );
        let mut buf = alloc::vec![0u8; l.total];
        let ws = carve_sign_ws(&mut buf).expect("carve at exactly total must succeed");
        // Chain axis: the per-chain regions exist only where their switch is on, so each
        // capacity pin rides the same feature as the field it measures.
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.plain.len(), c::SIGN_WS_PLAIN);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.txes.len(), c::SIGN_WS_TXES);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.sources.len(), c::SIGN_WS_SOURCES);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.splitted_dsts.len(), c::SIGN_WS_SPLITS);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.selected_transfers.len(), c::SIGN_WS_SEL);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.extra.len(), c::SIGN_WS_EXTRA);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.dests.len(), c::SIGN_WS_DESTS);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.subaddr_indices.len(), c::SIGN_WS_SUBIDX);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.ptx.len(), c::SIGN_WS_PTX);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.tx_bytes.len(), c::SIGN_WS_TX_BYTES);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.ki.len(), c::SIGN_WS_KI);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.tki.len(), c::SIGN_WS_TKI);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.sel.len(), c::SIGN_WS_SEL_OUT);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.kstr.len(), c::SIGN_WS_KSTR);
        #[cfg(feature = "chain-xmr")]
        assert_eq!(ws.record_dests.len(), c::SIGN_WS_RECORD_DESTS);
        #[cfg(feature = "chain-eth")]
        assert_eq!(
            ws.eip712.len(),
            crate::chain::eth::eip712_pool::WS_BYTES,
            "the typed-data container region is the pool's reserve, not a second guess"
        );
        let mut small = alloc::vec![0u8; l.total - 1];
        assert!(
            carve_sign_ws(&mut small).is_none(),
            "carve(total-1) must fail as a whole"
        );
    }

    /// E-3: the review workspace must keep room for one typed-data container after the
    /// PSBT slabs. The review page rebuilds the pool to walk the value tree, so a tail that
    /// does not cover it would refuse a request the signing path accepts - the exact
    /// "review cannot display what sign would sign" split the review gate exists to prevent.
    #[test]
    #[cfg(all(feature = "chain-btc", feature = "chain-eth"))]
    fn review_workspace_covers_the_typed_data_container() {
        let psbt_slabs = REVIEW_WS_ARENA
            + REVIEW_WS_RECS * core::mem::size_of::<crate::chain::btc::psbt::KvRec>();
        let tail = review_ws_len() - psbt_slabs;
        assert!(
            tail >= crate::chain::eth::eip712_pool::WS_BYTES + REVIEW_WS_EIP712_DISPLAY,
            "review tail {tail} B must cover the pool ({} B) plus the formatter scratch ({} B)",
            crate::chain::eth::eip712_pool::WS_BYTES,
            REVIEW_WS_EIP712_DISPLAY
        );
    }

    /// End-to-end through the handle-backed workspace path: review → prepare
    /// → sign must produce byte-identical output to the public capability path
    /// for the same BTC PSBT, seed, review digest, session, and nonce.
    #[test]
    #[cfg(feature = "alloc-fallback")]
    #[cfg(feature = "chain-btc")]
    #[cfg(feature = "prim-scalar-reduce")]
    fn ffi_ws_path_matches_public_capability_path() {
        use crate::business::review::{self, ReviewKeys, ReviewWorkspace};
        use crate::business::sign::{
            carve_sign_ws, review_and_classify, sign_prepared, SignInput, SigningRequestContext,
        };
        use crate::canonical::TailView;
        use crate::ffi::rng_source::{
            shlosilo_attempt_prepare_ffi, shlosilo_attempt_ws_len, shlosilo_review_handle_ws_len,
            shlosilo_review_open_ffi, shlosilo_sign_prepared_ffi, ShlosiloSigningRequestContext,
        };
        use crate::network::Network;
        use crate::rng::identity::{registry, SessionIdentity};
        use crate::rng::request::{EntropyRequirement, PreparedAttempt};
        use crate::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
        use crate::types::key_session::KeySession;

        const PSBT: &[u8] = include_bytes!("../../tests/fixtures/sparrow_signet_12k.psbt");
        let payload = crate::encoding::cbor::encode_bytes(PSBT);
        let ent: [u8; 16] = [
            0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2,
            0x29, 0x16,
        ];
        let session = KeySession::from_entropy(&ent, b"").unwrap();

        let type_name = c"crypto-psbt";
        let network = Network::BitcoinMainnet;
        let tail = TailView::CAKE;
        let context = ShlosiloSigningRequestContext {
            type_tag: type_name.as_ptr().cast::<u8>(),
            type_tag_len: b"crypto-psbt".len() as u32,
            network_fallback: network as u8,
            tail_view: 255,
            key_source_id: registry::KEY_SOURCE_SESSION,
            account_id: core::ptr::null(),
        };
        let session_id = SessionIdentity([0x36; 32]);

        let review_need = unsafe { shlosilo_review_handle_ws_len(type_name.as_ptr()) } as usize;
        let mut review_ws = alloc::vec![0u64; review_need.div_ceil(8)];
        let mut lines = alloc::vec![0u8; REVIEW_LINES_BUF];
        let mut review = core::ptr::null_mut();
        let mut used = 0;
        let mut count = 0;
        let mut flags = 0;
        let mut in_out = 0;
        let mut break_mask = 0;
        let review_rc = unsafe {
            shlosilo_review_open_ffi(
                &session,
                payload.as_ptr(),
                payload.len() as u32,
                &context,
                session_id.0.as_ptr(),
                0,
                review_ws.as_mut_ptr().cast::<u8>(),
                review_need as u32,
                lines.as_mut_ptr(),
                lines.len() as u32,
                &mut used,
                &mut count,
                &mut flags,
                &mut in_out,
                &mut break_mask,
                &mut review,
            )
        };
        assert_eq!(review_rc, OK, "handle review must succeed (rc={review_rc})");
        assert!(used > 0, "review must publish lines");

        let attempt_need = shlosilo_attempt_ws_len() as usize;
        let mut attempt_ws = alloc::vec![0u64; attempt_need.div_ceil(8)];
        let mut attempt = core::ptr::null_mut();
        let prepare_rc = unsafe {
            shlosilo_attempt_prepare_ffi(
                review,
                core::ptr::null_mut(),
                attempt_ws.as_mut_ptr().cast::<u8>(),
                attempt_need as u32,
                &mut attempt,
            )
        };
        assert_eq!(
            prepare_rc, OK,
            "handle prepare must succeed (rc={prepare_rc})"
        );

        let mut out_ws = [0u8; SIGN_OUTPUT_BUF_MAX_LEN];
        let mut a1: c_uint = 0;
        let sign_need = shlosilo_sign_ws_len() as usize;
        let mut sign_ws = alloc::vec![0u64; sign_need.div_ceil(8)];
        let sign_rc = unsafe {
            shlosilo_sign_prepared_ffi(
                attempt,
                core::ptr::null(),
                0,
                out_ws.as_mut_ptr(),
                out_ws.len() as c_uint,
                &mut a1,
                sign_ws.as_mut_ptr().cast::<u8>(),
                sign_need as u32,
                core::ptr::null_mut(),
                0,
            )
        };
        assert_eq!(sign_rc, OK, "handle sign must succeed (rc={sign_rc})");

        // Public capability oracle. Build the same Legacy review view and
        // digest that build_review_handle computes, then classify/prepare/sign
        // directly through the public business API.
        let mut oracle_review_arena = alloc::vec![0u8; REVIEW_WS_ARENA];
        let mut oracle_review_recs =
            alloc::vec![crate::chain::btc::psbt::KvRec::EMPTY; REVIEW_WS_RECS];
        let master_fingerprint = crate::derivation::bip32_secp256k1::master_fingerprint_from_seed(
            session.seed().expose(),
        )
        .unwrap();
        let oracle_view = review::build_request(
            ReviewKeys::Session(&session),
            crate::ur::ur_encode::UrTypeTag::CryptoPsbt,
            &payload,
            network,
            Some(master_fingerprint),
            ReviewWorkspace {
                arena: &mut oracle_review_arena,
                recs: &mut oracle_review_recs,
                typed_data: &mut [],
                sign_ws: &mut [],
            },
        )
        .unwrap();
        let review_digest = review::review_digest(&oracle_view);
        drop(oracle_view);

        let mut oracle_backing = alloc::vec![0u8; sign_need];
        let mut oracle_sign_ws = carve_sign_ws(&mut oracle_backing).unwrap();
        let oracle_context = SigningRequestContext {
            type_tag: crate::ur::ur_encode::UrTypeTag::CryptoPsbt,
            type_tag_bytes: b"crypto-psbt",
            network,
            tail,
            key_source_id: registry::KEY_SOURCE_SESSION,
            account_id: None,
        };
        let (reviewed, requirement) = review_and_classify(
            &payload,
            oracle_context,
            SignInput::Seed {
                seed: session.seed().expose(),
            },
            review_digest,
            session_id,
            0,
            SIGN_OUTPUT_BUF_MAX_LEN,
            Some(&mut oracle_sign_ws.psbt_arena),
            Some(&mut oracle_sign_ws.psbt_recs),
        )
        .unwrap();
        assert_eq!(requirement, EntropyRequirement::None);
        let oracle_attempt = PreparedAttempt::prepare(reviewed, requirement, None).unwrap();

        let mut out_capability = [0u8; SIGN_OUTPUT_BUF_MAX_LEN];
        let n2 = sign_prepared(
            oracle_attempt,
            &[],
            Some(&mut oracle_sign_ws),
            None,
            &mut out_capability,
        )
        .unwrap();

        assert_eq!(a1 as usize, n2);
        assert_eq!(
            &out_ws[..a1 as usize],
            &out_capability[..n2],
            "handle workspace path == public capability path"
        );
    }

    /// §53 contract pin: the frozen C-ABI signature of the store-merge entry.
    #[test]
    fn ffi_ki_store_merge_signature_pin() {
        const _: unsafe extern "C" fn(
            *mut crate::business::sign::WalletKiRecord,
            c_uint,
            *mut c_uint,
            *const crate::business::sign::WalletKiRecord,
            c_uint,
        ) -> c_int = r3::shlosilo_ki_store_merge_ffi;
    }

    /// Pool #57 contract pin: frozen signatures of the failure-vocabulary
    /// lookups (pure code in, `'static` CStr pointer out).
    #[test]
    fn ffi_failure_text_signature_pins() {
        const _: unsafe extern "C" fn(c_int) -> *const c_char = r3::shlosilo_sign_failure_text;
        const _: unsafe extern "C" fn(c_int) -> *const c_char = r3::shlosilo_pairing_failure_reason;
        const _: unsafe extern "C" fn(c_int) -> *const c_char = r3::shlosilo_pairing_failure_hint;
    }

    /// Chain axis batch 2 (L5): the frozen C shapes of the build-identity queries.
    ///
    /// Both are pure `fn() -> <integer>`, so the C side compares them against the
    /// compile-time macros in `shlosilo_build_identity.h` with no buffer contract. A
    /// changed return width is CABI-breaking like every other pin in this module: bump
    /// `SHLOSILO_CABI_VERSION_MINOR` and regenerate `shlosilo.h` in the same commit.
    #[test]
    fn ffi_build_identity_signature_pins() {
        const _: extern "C" fn() -> u64 = shlosilo_build_fingerprint_ffi;
        const _: extern "C" fn() -> c_uint = shlosilo_build_chain_mask_ffi;
    }

    /// The identity queries must report what THIS build compiled, and the projected
    /// constants must agree with the compiler's own view of the feature set.
    ///
    /// The expected mask is derived from `cfg!`, not from the same constants the entry
    /// returns: a build.rs projection that drifted from the feature set has to be red
    /// here, not silently self-consistent.
    #[test]
    fn ffi_build_identity_reports_this_build() {
        let expected_mask = u32::from(cfg!(feature = "chain-btc"))
            | (u32::from(cfg!(feature = "chain-eth")) << 1)
            | (u32::from(cfg!(feature = "chain-xmr")) << 2);
        assert_eq!(
            shlosilo_build_chain_mask_ffi(),
            expected_mask,
            "chain mask must equal the compiled chain features"
        );
        assert_eq!(crate::limits::BUILD_CHAIN_MASK, expected_mask);
        assert_eq!(crate::limits::CHAIN_BTC, cfg!(feature = "chain-btc"));
        assert_eq!(crate::limits::CHAIN_ETH, cfg!(feature = "chain-eth"));
        assert_eq!(crate::limits::CHAIN_XMR, cfg!(feature = "chain-xmr"));
        // The 64-bit ABI projection is the first 8 bytes of the full digest (big-endian),
        // so the two published forms can never describe different builds.
        assert_eq!(
            format!("{:016x}", shlosilo_build_fingerprint_ffi()),
            crate::limits::BUILD_FINGERPRINT_SHA256[..16],
            "the u64 projection must be the big-endian prefix of the SHA-256"
        );
        assert_eq!(
            shlosilo_build_fingerprint_ffi(),
            crate::limits::BUILD_FINGERPRINT
        );
        assert_eq!(crate::limits::BUILD_FINGERPRINT_SHA256.len(), 64);
    }

    /// §53 behavior pin through the C-ABI (the 1021 real-device scenario
    /// shape): same-wallet batch merges, a plate swap voids the store (I1),
    /// an empty batch is a no-op, and the null/len guards hold.
    #[test]
    fn ffi_ki_store_merge_matches_forms_semantics() {
        use crate::business::sign::WalletKiRecord;
        let mk = |fp: u8, idx: u32, ki: u8| WalletKiRecord {
            transfer_idx: idx,
            wallet_fp: [fp; 8],
            key_image: [ki; 32],
            out_pub: [ki; 32],
            subaddress_major: idx,
            subaddress_minor: u32::from(ki),
        };
        let assert_store_eq = |actual: &[WalletKiRecord; 4], expected: &[WalletKiRecord; 4]| {
            for (index, (actual, expected)) in actual.iter().zip(expected).enumerate() {
                assert_eq!(
                    actual.transfer_idx, expected.transfer_idx,
                    "record {index} idx"
                );
                assert_eq!(actual.wallet_fp, expected.wallet_fp, "record {index} fp");
                assert_eq!(actual.key_image, expected.key_image, "record {index} ki");
                assert_eq!(actual.out_pub, expected.out_pub, "record {index} out_pub");
                assert_eq!(
                    actual.subaddress_major, expected.subaddress_major,
                    "record {index} major"
                );
                assert_eq!(
                    actual.subaddress_minor, expected.subaddress_minor,
                    "record {index} minor"
                );
            }
        };
        let mut store = [mk(0xEE, 0xFFFF_FFFF, 0xEE); 4];
        let mut len: c_uint = 0;

        // batch A (wallet A): two records append into the empty store.
        let a = [mk(0xA0, 0, 0x01), mk(0xA0, 1, 0x02)];
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(store.as_mut_ptr(), 4, &mut len, a.as_ptr(), 2)
        };
        assert_eq!(rc, OK);
        assert_eq!(len, 2);

        // batch B (wallet B — plate swap without a power cycle) → I1 clear.
        let b = [mk(0xB0, 0, 0xB1)];
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(store.as_mut_ptr(), 4, &mut len, b.as_ptr(), 1)
        };
        assert_eq!(rc, OK);
        assert_eq!(len, 1);
        assert_eq!(store[0].key_image, [0xB1; 32]);
        assert_eq!(store[0].subaddress_major, 0);
        assert_eq!(store[0].subaddress_minor, 0xB1);
        // I1 drops `len` but does not scrub slots: the stale byte pattern is
        // outside the logical store and must never be read back.
        assert_eq!(store[1].key_image, [0x02; 32]);

        // empty batch = no-op (never clears).
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(store.as_mut_ptr(), 4, &mut len, core::ptr::null(), 0)
        };
        assert_eq!(rc, OK);
        assert_eq!(len, 1);

        // Mixed fingerprints and duplicate indices are rejected before any write.
        let before = store;
        let before_len = len;
        let mixed = [mk(0xB0, 8, 0xB8), mk(0xA0, 9, 0xA9)];
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(store.as_mut_ptr(), 4, &mut len, mixed.as_ptr(), 2)
        };
        assert_eq!(rc, ERR_NULL_POINTER, "mixed fingerprint rc");
        assert_eq!(len, before_len, "mixed fingerprint len");
        assert_store_eq(&store, &before);

        let duplicate = [mk(0xB0, 8, 0xB8), mk(0xB0, 8, 0xB9)];
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(
                store.as_mut_ptr(),
                4,
                &mut len,
                duplicate.as_ptr(),
                duplicate.len() as c_uint,
            )
        };
        assert_eq!(rc, ERR_NULL_POINTER, "duplicate index rc");
        assert_eq!(len, before_len, "duplicate index len");
        assert_store_eq(&store, &before);

        // Validation covers incoming records beyond the store capacity too.
        let mixed_tail = [
            mk(0xB0, 10, 0x10),
            mk(0xB0, 11, 0x11),
            mk(0xB0, 12, 0x12),
            mk(0xB0, 13, 0x13),
            mk(0xA0, 14, 0x14),
        ];
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(
                store.as_mut_ptr(),
                4,
                &mut len,
                mixed_tail.as_ptr(),
                mixed_tail.len() as c_uint,
            )
        };
        assert_eq!(rc, ERR_NULL_POINTER, "beyond-capacity mixed tail rc");
        assert_eq!(len, before_len, "beyond-capacity mixed tail len");
        assert_store_eq(&store, &before);

        let duplicate_tail = [
            mk(0xB0, 10, 0x10),
            mk(0xB0, 11, 0x11),
            mk(0xB0, 12, 0x12),
            mk(0xB0, 13, 0x13),
            mk(0xB0, 13, 0x14),
        ];
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(
                store.as_mut_ptr(),
                4,
                &mut len,
                duplicate_tail.as_ptr(),
                duplicate_tail.len() as c_uint,
            )
        };
        assert_eq!(rc, ERR_NULL_POINTER, "beyond-capacity duplicate tail rc");
        assert_eq!(len, before_len, "beyond-capacity duplicate tail len");
        assert_store_eq(&store, &before);

        // A foreign record after store[0] still forces a whole-store clear.
        store[0] = mk(0xB0, 0, 0xB0);
        store[1] = mk(0xA0, 1, 0xA1);
        len = 2;
        let legacy_mixed = mk(0xB0, 2, 0xB2);
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(store.as_mut_ptr(), 4, &mut len, &legacy_mixed, 1)
        };
        assert_eq!(rc, OK);
        assert_eq!(len, 1);
        assert_eq!(store[0].key_image, [0xB2; 32]);
        assert_eq!(
            store[1].key_image, [0xA1; 32],
            "clear does not scrub stale slots"
        );

        // guards
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(core::ptr::null_mut(), 4, &mut len, a.as_ptr(), 1)
        };
        assert_eq!(rc, ERR_NULL_POINTER);
        let mut bad_len: c_uint = 9;
        let before_bad_len = store;
        let rc = unsafe {
            r3::shlosilo_ki_store_merge_ffi(store.as_mut_ptr(), 4, &mut bad_len, a.as_ptr(), 1)
        };
        assert_eq!(rc, ERR_BUFFER_TOO_SMALL);
        assert_eq!(bad_len, 9, "invalid length must remain untouched");
        assert_store_eq(&store, &before_bad_len);
    }

    #[test]
    fn ffi_export_signature_exists() {
        // P1-04：seed → mnemonic indices + passphrase
        const _: unsafe extern "C" fn(
            *const u16,
            c_int,
            *const u8,
            c_uint,
            c_uint,
            *const u32,
            c_uint,
            c_uint,
            *mut u8,
            c_uint,
            *mut c_uint,
        ) -> c_int = shlosilo_export_readonly_ffi;
    }

    #[test]
    fn ffi_create_signature_exists() {
        // P1-04: seed_out parameter removed
        const _: unsafe extern "C" fn(
            c_uint,
            c_uint,
            *const u8,
            c_uint,
            *const u8,
            c_uint,
            *mut u8,
            c_uint,
        ) -> c_int = shlosilo_create_account_ffi;
    }

    /// Real call: create_account via FFI yields mnemonic + seed
    #[test]
    fn ffi_create_account_smoke() {
        let rolls: [u8; 64] = {
            let mut r = [0u8; 64];
            for (i, v) in r.iter_mut().enumerate() {
                *v = (i % 6) as u8 + 1;
            }
            r
        };
        let mut mnemonic_buf = [0u8; 24];
        let rc = unsafe {
            shlosilo_create_account_ffi(
                12,
                6,
                rolls.as_ptr(),
                rolls.len() as c_uint,
                null(),
                0,
                mnemonic_buf.as_mut_ptr(),
                mnemonic_buf.len() as c_uint,
            )
        };
        assert_eq!(rc, OK, "rc={rc}");
        // The first word index should be a valid BIP-39 index
        let first = u16::from_le_bytes([mnemonic_buf[0], mnemonic_buf[1]]);
        assert!(first < 2048);
    }

    /// Real call: export_readonly(CryptoHdKey) yields ur:crypto-hdkey/
    #[test]
    fn ffi_export_hdkey_smoke() {
        // P1-04: the entry takes a mnemonic (official vector abandon×11 + about); seed restored inside the library
        let idx: [u16; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3];
        // m/44'/0'/0'/0/0 flat: hardened bit 0x80000000
        let elems: [u32; 5] = [44 | 0x8000_0000, 0x8000_0000, 0x8000_0000, 0, 0];
        let mut buf = [0u8; 1024];
        let mut actual: c_uint = 0;
        let rc = unsafe {
            shlosilo_export_readonly_ffi(
                idx.as_ptr(),
                idx.len() as c_int,
                null(), // passphrase
                0,
                0, // BitcoinMainnet
                elems.as_ptr(),
                elems.len() as c_uint,
                0, // CryptoHdKey
                buf.as_mut_ptr(),
                buf.len() as c_uint,
                &mut actual,
            )
        };
        assert_eq!(rc, OK, "rc={rc}");
        let uri = core::str::from_utf8(&buf[..actual as usize]).unwrap();
        assert!(uri.starts_with("ur:crypto-hdkey/"));
    }

    /// supported_networks / supported_protocols out-param
    #[test]
    fn ffi_supported_lists() {
        let mut net_buf = [0u8; 200];
        let mut n: c_uint = 0;
        let rc = unsafe {
            shlosilo_supported_networks_ffi(net_buf.as_mut_ptr(), net_buf.len() as c_uint, &mut n)
        };
        assert_eq!(rc, OK);
        // Gate4 #1: real matrix = BTC mainnet / ETH mainnet+sepolia+goerli / XMR mainnet
        assert_eq!(n, 5);
        assert_eq!(&net_buf[..5], &[0u8, 10, 11, 12, 90]);

        let mut proto_buf = [0u8; 16];
        let mut p: c_uint = 0;
        let rc = unsafe {
            shlosilo_supported_protocols_ffi(
                proto_buf.as_mut_ptr(),
                proto_buf.len() as c_uint,
                &mut p,
            )
        };
        assert_eq!(rc, OK);
        assert_eq!(p, 1); // CryptoHdKey only (all other export arms are Unimplemented)
        assert_eq!(proto_buf[0], 0);

        // BufferTooSmall must also hold: 2 slots cannot fit 5
        let mut tiny = [0u8; 2];
        let mut t: c_uint = 0;
        let rc = unsafe { shlosilo_supported_networks_ffi(tiny.as_mut_ptr(), 2, &mut t) };
        assert_eq!(rc, ERR_BUFFER_TOO_SMALL);
    }

    // -- P2-03: FFI entry resource caps --

    /// passphrase over cap (>256B) → EncodingInvalidFormat
    #[test]
    fn ffi_passphrase_over_limit_rejected() {
        // P1-04: restore_seed_ffi removed — the passphrase cap is now verified via export_readonly_ffi
        let idx: [u16; 12] = [0; 12];
        let long_pass = [0x41u8; 257]; // 257 > 256
        let elems: [u32; 1] = [44 | 0x8000_0000];
        let mut buf = [0u8; 64];
        let mut actual: c_uint = 0;
        let rc = unsafe {
            shlosilo_export_readonly_ffi(
                idx.as_ptr(),
                idx.len() as c_int,
                long_pass.as_ptr(),
                long_pass.len() as c_uint,
                0, // network
                elems.as_ptr(),
                elems.len() as c_uint,
                0, // protocol
                buf.as_mut_ptr(),
                buf.len() as c_uint,
                &mut actual,
            )
        };
        // Audit #5 P0-03: a 257B over-budget is rejected at the helper layer (before unsafe construction) → InvalidArgument(-2),
        // no longer a business-layer EncodingError(-21) — moving budget validation earlier is exactly the remediation goal
        assert_eq!(rc, crate::error::ShlosiloErrorCode::InvalidArgument as i32);
        // 256 = within the cap → passes the passphrase check (the BIP-39 checksum later rejects the all-zero word set; not EncodingInvalidFormat)
        let ok_pass = [0x41u8; 256];
        let rc = unsafe {
            shlosilo_export_readonly_ffi(
                idx.as_ptr(),
                idx.len() as c_int,
                ok_pass.as_ptr(),
                ok_pass.len() as c_uint,
                0,
                elems.as_ptr(),
                elems.len() as c_uint,
                0,
                buf.as_mut_ptr(),
                buf.len() as c_uint,
                &mut actual,
            )
        };
        // all-zero word set has an invalid checksum → MnemonicInvalidChecksum (P1-05 behavior, not a passphrase cap error)
        assert_eq!(
            rc,
            crate::error::ShlosiloErrorCode::InvalidMnemonic as i32,
            "256B passphrase passes the limit check, rc={rc}"
        );
    }

    /// dice rolls over cap (>1024) → DiceRollsInvalidCount
    #[test]
    fn ffi_rolls_over_limit_rejected() {
        let rolls = [1u8; 1025];
        let mut mnemonic_buf = [0u8; 24];
        let rc = unsafe {
            shlosilo_create_account_ffi(
                12,
                6,
                rolls.as_ptr(),
                rolls.len() as c_uint,
                null(),
                0,
                mnemonic_buf.as_mut_ptr(),
                mnemonic_buf.len() as c_uint,
            )
        };
        assert_eq!(rc, crate::error::ShlosiloErrorCode::InvalidDiceRolls as i32);
    }

    #[test]
    fn ffi_version_strings_not_null() {
        use super::super::version::*;
        assert!(!shlosilo_version().is_null());
        assert!(!shlosilo_cabi_version().is_null());
    }
}
