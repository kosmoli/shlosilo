//! Handle-backed Phase 2 entropy, review, prepare, sign, and pairing C-ABI.
//!
//! Every opaque pointer is a `#[repr(C)]` marker stored as the first field of a
//! caller-workspace payload. Raw validation therefore casts the marker to the
//! frozen [`ShlosiloHandle`] without relying on a Rust reference living across
//! the C boundary. Payloads hold no destructor-dependent secret state: request
//! entropy is inline zeroizing, review/sign inputs borrow the caller's live
//! session, and raw close/consume volatile-wipes the vacated bytes.

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::mem::align_of;
use core::ptr;
use zeroize::Zeroizing;

use crate::business::review::{self, ReviewKeys, ReviewWorkspace};
use crate::business::sign::{review_and_classify, sign_prepared, SignInput, SigningRequestContext};
#[cfg(feature = "chain-xmr")]
use crate::business::xmr_pairing::{self, PairingEntropyError};
use crate::canonical::TailView;
use crate::error::{ShlosiloError, ShlosiloErrorKind};
use crate::ffi::c_abi;
use crate::ffi::error_code::{
    to_ffi_code, ERR_ATTEMPT_MISMATCH, ERR_BUFFER_TOO_SMALL, ERR_ENTROPY_REQUIREMENT,
    ERR_ENTROPY_UNAVAILABLE, ERR_ENTROPY_UNHEALTHY, ERR_HANDLE_CONSUMED, ERR_HANDLE_GENERATION,
    ERR_HANDLE_INVALID, ERR_HANDLE_REENTRY, ERR_NULL_POINTER, ERR_OUTPUT_POLICY,
    ERR_REQUEST_IDENTITY, OK,
};
use crate::ffi::rng_handle::{
    clear_handle_busy_raw, close_handle_capability_raw, close_handle_capability_slot,
    discard_handle_capability_raw, set_handle_busy_raw, take_handle_capability_raw,
    validate_handle_raw, HandleError, HandleKind, HandleWorkspace, ShlosiloHandle,
};
use crate::network::Network;
use crate::rng::identity::{AttemptId, SessionIdentity};
use crate::rng::request::{
    EntropyRequirement, PreparedAttempt, RequestEntropy, ReviewError, ReviewedRequest,
};
use crate::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use crate::types::key_session::KeySession;
use crate::types::SecretBytes;
use crate::ur::ur_encode::UrTypeTag;

const TYPE_TAG_MAX: usize = 64;
const REQUIREMENT_NONE: u8 = 0;
const REQUIREMENT_ONCE: u8 = 1;

type EntropyFill = extern "C" fn(*mut u8, c_uint, *mut c_void) -> c_int;

/// Opaque C entropy-source handle alias. The pointer refers to readable
/// handle-value storage; the validated handle identifies the canonical workspace.
pub struct ShlosiloEntropySource;

/// Opaque C request-entropy handle alias. The pointer refers to readable
/// handle-value storage; the validated handle identifies the canonical workspace.
pub struct ShlosiloRequestEntropy;

/// Opaque C reviewed-request handle alias. The pointer refers to readable
/// handle-value storage; the validated handle identifies the canonical workspace.
pub struct ShlosiloReviewedRequest;

/// Opaque C prepared-attempt handle alias. The pointer refers to readable
/// handle-value storage; the validated handle identifies the canonical workspace.
pub struct ShlosiloPreparedAttempt;

#[repr(C)]
struct SourcePayload {
    handle: ShlosiloHandle,
    fill: Option<EntropyFill>,
    ctx: *mut c_void,
}

#[repr(C)]
struct RequestEntropyPayload {
    handle: ShlosiloHandle,
    entropy: RequestEntropy,
}

#[repr(C)]
struct ReviewPayload<'a> {
    handle: ShlosiloHandle,
    reviewed: ReviewedRequest<'a>,
    requirement: u8,
    session_id: SessionIdentity,
    attempt_nonce: u64,
    workspace_len: u32,
    type_tag_len: u32,
}

#[repr(C)]
struct AttemptPayload<'a> {
    handle: ShlosiloHandle,
    attempt: PreparedAttempt<'a>,
    session_id: SessionIdentity,
    attempt_nonce: u64,
    type_tag_len: u32,
}

/// Carrier-staged presentation and key-source facts for one signing request.
#[repr(C)]
pub struct ShlosiloSigningRequestContext {
    /// Raw UR type-name bytes, valid only during `shlosilo_review_open_ffi`.
    pub type_tag: *const u8,
    /// Byte length of `type_tag` (maximum 64).
    pub type_tag_len: c_uint,
    /// Existing [`Network`] discriminant used only as a same-chain fallback.
    pub network_fallback: u8,
    /// `0` indexed, `1` keyed, `255` not applicable.
    pub tail_view: u8,
    /// Key-source registry discriminant committed by the request identity.
    pub key_source_id: u8,
    /// Optional 32-byte stable account commitment; NULL derives it from the session seed.
    pub account_id: *const u8,
}

fn source_ws_len() -> usize {
    HandleWorkspace::<SourcePayload>::layout().total
}

fn request_entropy_ws_len() -> usize {
    HandleWorkspace::<RequestEntropyPayload>::layout().total
}

fn review_ws_len_for(type_name: &str) -> Option<usize> {
    let tag = UrTypeTag::from_name(type_name);
    let supported = (matches!(tag, UrTypeTag::CryptoPsbt | UrTypeTag::Psbt)
        && cfg!(feature = "chain-btc"))
        || (tag == UrTypeTag::EthSignRequest && cfg!(feature = "chain-eth"))
        || (matches!(tag, UrTypeTag::XmrTxUnsigned | UrTypeTag::CryptoMoneroTx)
            && cfg!(feature = "chain-xmr"));
    if !supported {
        return None;
    }
    let payload = HandleWorkspace::<ReviewPayload<'_>>::layout().total;
    let scratch = c_abi::review_session_ws_len_for(type_name);
    Some(payload + TYPE_TAG_MAX + scratch)
}

fn attempt_ws_len() -> usize {
    HandleWorkspace::<AttemptPayload<'_>>::layout().total + TYPE_TAG_MAX
}

fn handle_error_code(error: HandleError) -> c_int {
    match error {
        HandleError::GenerationMismatch => ERR_HANDLE_GENERATION,
        HandleError::Consumed | HandleError::Closed => ERR_HANDLE_CONSUMED,
        HandleError::Reentry => ERR_HANDLE_REENTRY,
        _ => ERR_HANDLE_INVALID,
    }
}

fn open_error_code(error: HandleError) -> c_int {
    match error {
        HandleError::Capacity => ERR_BUFFER_TOO_SMALL,
        HandleError::Alignment => ERR_NULL_POINTER,
        HandleError::Reentry => ERR_HANDLE_REENTRY,
        _ => ERR_HANDLE_INVALID,
    }
}

fn business_error_code(error: &ShlosiloError) -> c_int {
    to_ffi_code(error)
}

fn handle_business_error(error: HandleError) -> ShlosiloError {
    let kind = match error {
        HandleError::Capacity => ShlosiloErrorKind::BufferTooSmall,
        HandleError::Alignment => ShlosiloErrorKind::BufferKindMismatch,
        _ => ShlosiloErrorKind::InvariantViolation,
    };
    ShlosiloError::new(kind)
}

fn review_payload_total() -> usize {
    HandleWorkspace::<ReviewPayload<'_>>::layout().total
}

fn read_inline_handle(handle: *const ShlosiloHandle) -> Result<ShlosiloHandle, HandleError> {
    if handle.is_null() || !(handle as usize).is_multiple_of(align_of::<ShlosiloHandle>()) {
        return Err(HandleError::NullWorkspace);
    }
    // SAFETY: null/alignment were checked and the caller guarantees liveness.
    Ok(unsafe { ptr::read(handle) })
}

fn validate_reviewed_identity(
    reviewed: &ReviewedRequest<'_>,
    canonical_tag: *const u8,
    stored_tag_len: usize,
) -> Result<(), HandleError> {
    let identity = reviewed.identity();
    if identity.type_tag.as_ptr() != canonical_tag || identity.type_tag.len() != stored_tag_len {
        return Err(HandleError::BadMagic);
    }
    let request = reviewed.request();
    if identity.payload.as_ptr() != request.as_ptr() || identity.payload.len() != request.len() {
        return Err(HandleError::BadMagic);
    }
    Ok(())
}

fn validate_review_handle_value(handle: ShlosiloHandle) -> Result<usize, HandleError> {
    let workspace = handle.workspace_ptr();
    let payload_total = review_payload_total();
    // SAFETY: the caller guarantees the workspace allocation is live.
    unsafe {
        validate_handle_raw::<ReviewPayload<'_>>(
            workspace,
            payload_total,
            HandleKind::ReviewedRequest,
            handle.generation(),
        )?
    };
    let layout = HandleWorkspace::<ReviewPayload<'_>>::layout();
    // SAFETY: payload validation established the exact ReviewPayload layout.
    // The workspace is opaque after open. These checks validate canonical
    // borrow metadata for well-formed payloads; arbitrary forged null/dangling
    // references remain outside the C caller contract.
    let payload = unsafe {
        &*(workspace
            .add(layout.payload_offset)
            .cast::<ReviewPayload<'_>>())
    };
    let stored_len = payload.workspace_len as usize;
    let type_tag_len = payload.type_tag_len as usize;
    let tag_region_end = payload_total
        .checked_add(TYPE_TAG_MAX)
        .ok_or(HandleError::Capacity)?;
    let max_scratch = c_abi::review_ws_len().max(c_abi::shlosilo_sign_ws_len() as usize);
    if stored_len < tag_region_end
        || stored_len
            > tag_region_end
                .checked_add(max_scratch)
                .ok_or(HandleError::Capacity)?
        || type_tag_len == 0
        || type_tag_len > TYPE_TAG_MAX
    {
        return Err(HandleError::Capacity);
    }
    // SAFETY: the stored length passed sanity bounds and the caller guarantees
    // the allocation covers the validated workspace.
    unsafe {
        validate_handle_raw::<ReviewPayload<'_>>(
            workspace,
            stored_len,
            HandleKind::ReviewedRequest,
            handle.generation(),
        )?
    };
    validate_reviewed_identity(
        &payload.reviewed,
        // SAFETY: full stored-length validation above establishes the tag region.
        unsafe { workspace.add(payload_total) },
        type_tag_len,
    )?;
    // SAFETY: the tag lies inside the validated stored workspace length.
    let type_tag =
        unsafe { core::slice::from_raw_parts(workspace.add(payload_total), type_tag_len) };
    let type_text = core::str::from_utf8(type_tag).map_err(|_| HandleError::BadMagic)?;
    let required_len = review_ws_len_for(type_text).ok_or(HandleError::BadMagic)?;
    if stored_len != required_len {
        return Err(HandleError::Capacity);
    }
    Ok(stored_len)
}

fn validate_review_handle_raw(
    reviewed: *const ShlosiloReviewedRequest,
) -> Result<(ShlosiloHandle, usize), HandleError> {
    let handle = read_inline_handle(reviewed.cast::<ShlosiloHandle>())?;
    let workspace_len = validate_review_handle_value(handle)?;
    Ok((handle, workspace_len))
}

fn close_review_handle_slot(reviewed: *mut *mut ShlosiloReviewedRequest) -> c_int {
    if reviewed.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: the caller guarantees a writable, non-overlapping out-slot.
    let handle_ptr = unsafe { *reviewed };
    unsafe { *reviewed = ptr::null_mut() };
    if handle_ptr.is_null() {
        return ERR_HANDLE_INVALID;
    }
    let handle = match read_inline_handle(handle_ptr.cast::<ShlosiloHandle>()) {
        Ok(handle) => handle,
        Err(error) => return handle_error_code(error),
    };
    let workspace_len = match validate_review_handle_value(handle) {
        Ok(len) => len,
        Err(error) => return handle_error_code(error),
    };
    // SAFETY: validation established the full review workspace layout.
    match unsafe {
        close_handle_capability_raw::<ReviewPayload<'_>>(
            handle.workspace_ptr(),
            workspace_len,
            HandleKind::ReviewedRequest,
            handle.generation(),
        )
    } {
        Ok(()) => OK,
        Err(error) => handle_error_code(error),
    }
}

fn zeroize_region(out: *mut u8, len: usize) {
    if out.is_null() {
        return;
    }
    let mut cursor = out;
    for _ in 0..len {
        // SAFETY: callers pass the original writable output pointer and a
        // length no greater than the capacity checked at entry.
        unsafe { ptr::write_volatile(cursor, 0) };
        // SAFETY: the cursor remains inside the caller's output allocation.
        unsafe { cursor = cursor.add(1) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn zeroize_output(out: *mut u8, len: usize) {
    zeroize_region(out, len.min(SIGN_OUTPUT_BUF_MAX_LEN));
}

fn zeroize_slice(slice: &mut [u8]) {
    for byte in slice {
        // SAFETY: the mutable slice is live and uniquely borrowed for this call.
        unsafe { ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg(feature = "chain-xmr")]
fn zeroize_ki_records(records: &mut [crate::business::sign::WalletKiRecord]) {
    for record in records {
        // SAFETY: each field is within the live caller-provided record slice.
        unsafe {
            ptr::write_volatile(&mut record.transfer_idx, 0);
            ptr::write_volatile(&mut record.wallet_fp, [0; 8]);
            ptr::write_volatile(&mut record.key_image, [0; 32]);
            ptr::write_volatile(&mut record.out_pub, [0; 32]);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Required caller-workspace bytes for one entropy source.
#[no_mangle]
pub extern "C" fn shlosilo_entropy_source_ws_len() -> c_uint {
    source_ws_len() as c_uint
}

/// Required caller-workspace bytes for one request-entropy handle.
#[no_mangle]
pub extern "C" fn shlosilo_request_entropy_ws_len() -> c_uint {
    request_entropy_ws_len() as c_uint
}

/// Required review-handle workspace bytes for a known signing type.
///
/// Returns zero for an unknown type or a chain disabled in this build.
///
/// # Safety
///
/// `type_name` must be NUL-terminated with the NUL inside 65 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_review_handle_ws_len(type_name: *const c_char) -> c_uint {
    if type_name.is_null() {
        return 0;
    }
    match unsafe { c_abi::review_type_str(type_name) } {
        Ok(name) => review_ws_len_for(name).unwrap_or(0) as c_uint,
        Err(_) => 0,
    }
}

/// Required caller-workspace bytes for one prepared attempt.
#[no_mangle]
pub extern "C" fn shlosilo_attempt_ws_len() -> c_uint {
    attempt_ws_len() as c_uint
}

/// Required caller-buffer bytes for the packed review-line blob.
///
/// Pure, unconditional profile-derived capacity query: it does not acquire
/// entropy, access handles or keys, parse requests, or depend on the chain axis.
#[no_mangle]
pub extern "C" fn shlosilo_review_lines_cap_ffi() -> c_uint {
    c_abi::REVIEW_LINES_BUF as c_uint
}

/// Required caller-buffer bytes for one signed output artifact.
///
/// Pure, unconditional profile-derived capacity query: it does not acquire
/// entropy, access handles or keys, parse requests, or depend on the chain axis.
#[no_mangle]
pub extern "C" fn shlosilo_sign_output_cap_ffi() -> c_uint {
    SIGN_OUTPUT_BUF_MAX_LEN as c_uint
}

/// Open a retryable entropy source without invoking its callback.
///
/// # Safety
///
/// `ws` must be zero-initialized before first use, contain `ws_len` writable
/// bytes, and remain live and unaliased until close. Successful calls require
/// 8-byte alignment; a misaligned `ws` is rejected with InvalidArgument before
/// any workspace access. After first use its bytes are opaque and may only be
/// reused through the handle API. `out_source` must be writable and
/// non-overlapping with `ws`.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_entropy_source_open_ffi(
    ws: *mut u8,
    ws_len: c_uint,
    fill: Option<extern "C" fn(*mut u8, c_uint, *mut c_void) -> c_int>,
    ctx: *mut c_void,
    out_source: *mut *mut ShlosiloEntropySource,
) -> c_int {
    if out_source.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: the caller guarantees a writable, non-overlapping out-slot.
    unsafe { *out_source = ptr::null_mut() };
    if ws.is_null() || fill.is_none() {
        return ERR_NULL_POINTER;
    }
    let need = source_ws_len();
    if (ws_len as usize) < need {
        return ERR_BUFFER_TOO_SMALL;
    }
    if !(ws as usize).is_multiple_of(crate::ffi::rng_handle::SHLOSILO_RNG_HANDLE_ALIGN) {
        return ERR_NULL_POINTER;
    }
    // SAFETY: null, alignment, and capacity were checked; the caller guarantees
    // the allocation stays live and unaliased for the handle lifetime.
    let ws_slice = unsafe { core::slice::from_raw_parts_mut(ws, ws_len as usize) };
    let mut guard = match HandleWorkspace::<SourcePayload>::open(ws_slice, HandleKind::Source) {
        Ok(guard) => guard,
        Err(error) => return open_error_code(error),
    };
    let handle = guard.handle();
    if guard
        .payload_write(SourcePayload { handle, fill, ctx })
        .is_err()
    {
        // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
        let _ = unsafe { guard.fail_capability(need) };
        return ERR_HANDLE_INVALID;
    }
    // SAFETY: payload_write initialized the active, non-busy payload.
    let payload = guard.payload_ptr();
    if payload.is_null() {
        // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
        let _ = unsafe { guard.fail_capability(need) };
        return ERR_HANDLE_INVALID;
    }
    let source = payload.cast::<ShlosiloHandle>() as *mut ShlosiloEntropySource;
    drop(guard);
    // SAFETY: the out-slot is writable and the workspace remains live.
    unsafe { *out_source = source };
    OK
}

/// Close an entropy source and clear the caller's handle slot first.
///
/// # Safety
///
/// `source` must be a writable handle slot that does not overlap the source
/// workspace. A non-NULL incoming slot must contain a readable live handle
/// value; copied handle aliases are allowed. Close targets the workspace stored
/// in that validated handle.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_entropy_source_close_ffi(
    source: *mut *mut ShlosiloEntropySource,
) -> c_int {
    if source.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: the incoming handle is caller-owned; SourcePayload has no
    // destructor-dependent state and raw close volatile-wipes it.
    match unsafe {
        close_handle_capability_slot::<SourcePayload>(
            source.cast::<*mut ShlosiloHandle>(),
            source_ws_len(),
            HandleKind::Source,
        )
    } {
        Ok(()) => OK,
        Err(error) => handle_error_code(error),
    }
}

/// Acquire one 32-byte request-bound entropy capability.
///
/// The callback is invoked exactly once. Source failure leaves the source
/// retryable; request entropy is one-shot.
///
/// # Safety
///
/// `source` must supply a readable live source handle value; copied handle
/// aliases are allowed. A misaligned source handle is rejected with
/// ERR_HANDLE_INVALID before dereference. Payload access is derived from the
/// workspace stored in that validated handle. `attempt_id` must be 32 readable
/// bytes, and `ws` must contain `ws_len` writable bytes. Successful calls
/// require 8-byte alignment; a misaligned `ws` is rejected with InvalidArgument
/// before any workspace access. `ws` must be zero-initialized before first use
/// and remain live and unaliased until close; after first use its bytes are
/// opaque and may only be reused through the handle API.
/// `out_entropy` must be writable and non-overlapping with `ws`, `attempt_id`,
/// the source workspace, and the storage holding the caller-visible `source`
/// handle value. The source workspace must remain live and immutable while its
/// handle lives.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_request_entropy_acquire_ffi(
    source: *mut ShlosiloEntropySource,
    attempt_id: *const u8,
    ws: *mut u8,
    ws_len: c_uint,
    out_entropy: *mut *mut ShlosiloRequestEntropy,
) -> c_int {
    if out_entropy.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: the caller guarantees a writable, non-overlapping out-slot.
    unsafe { *out_entropy = ptr::null_mut() };
    if source.is_null() || attempt_id.is_null() || ws.is_null() {
        return if source.is_null() {
            ERR_HANDLE_INVALID
        } else {
            ERR_NULL_POINTER
        };
    }
    let need = request_entropy_ws_len();
    if (ws_len as usize) < need {
        return ERR_BUFFER_TOO_SMALL;
    }
    if !(ws as usize).is_multiple_of(crate::ffi::rng_handle::SHLOSILO_RNG_HANDLE_ALIGN) {
        return ERR_NULL_POINTER;
    }
    // SAFETY: the caller guarantees the source handle and workspace are live.
    let handle = match read_inline_handle(source.cast::<ShlosiloHandle>()) {
        Ok(handle) => handle,
        Err(error) => return handle_error_code(error),
    };
    let workspace = handle.workspace_ptr();
    // SAFETY: raw validation binds the source payload layout before the cast.
    if let Err(error) = unsafe {
        validate_handle_raw::<SourcePayload>(
            workspace,
            source_ws_len(),
            HandleKind::Source,
            handle.generation(),
        )
    } {
        return handle_error_code(error);
    }
    // SAFETY: the caller pointer supplies only a readable handle value. Raw
    // validation established the stored workspace; derive the payload from it
    // so copied aliases in separate storage are never cast as payloads.
    let source_layout = HandleWorkspace::<SourcePayload>::layout();
    let (fill, ctx) = unsafe {
        let payload = &*(workspace
            .add(source_layout.payload_offset)
            .cast::<SourcePayload>());
        (payload.fill, payload.ctx)
    };
    let Some(fill) = fill else {
        return ERR_HANDLE_INVALID;
    };
    // SAFETY: validation above established the source identity and layout.
    if let Err(error) = unsafe {
        set_handle_busy_raw::<SourcePayload>(
            workspace,
            source_ws_len(),
            HandleKind::Source,
            handle.generation(),
        )
    } {
        return handle_error_code(error);
    }
    let mut root = Zeroizing::new([0u8; 32]);
    // SAFETY: the callback contract supplies exactly 32 writable bytes and a
    // live context pointer for this call.
    let callback_rc = fill(root.as_mut_ptr(), 32, ctx);
    // SAFETY: the source workspace remains live; clear only the busy bit.
    let clear_rc = unsafe {
        clear_handle_busy_raw::<SourcePayload>(
            workspace,
            source_ws_len(),
            HandleKind::Source,
            handle.generation(),
        )
    };
    if let Err(error) = clear_rc {
        return handle_error_code(error);
    }
    if callback_rc == ERR_ENTROPY_UNAVAILABLE || callback_rc == ERR_ENTROPY_UNHEALTHY {
        return callback_rc;
    }
    if callback_rc < 0 {
        return ERR_ENTROPY_UNAVAILABLE;
    }
    if callback_rc != 0 {
        return ERR_ENTROPY_UNAVAILABLE;
    }
    if root.iter().all(|byte| *byte == 0) {
        return ERR_ENTROPY_UNHEALTHY;
    }
    let id = unsafe { ptr::read(attempt_id.cast::<[u8; 32]>()) };
    // SAFETY: output workspace null/alignment/capacity were checked above.
    let ws_slice = unsafe { core::slice::from_raw_parts_mut(ws, ws_len as usize) };
    let mut guard = match HandleWorkspace::<RequestEntropyPayload>::open(
        ws_slice,
        HandleKind::RequestEntropy,
    ) {
        Ok(guard) => guard,
        Err(error) => return open_error_code(error),
    };
    let output_handle = guard.handle();
    if guard
        .payload_write(RequestEntropyPayload {
            handle: output_handle,
            entropy: RequestEntropy::from_platform(SecretBytes::take(&mut root), AttemptId(id)),
        })
        .is_err()
    {
        // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
        let _ = unsafe { guard.fail_capability(need) };
        return ERR_HANDLE_INVALID;
    }
    // SAFETY: payload_write initialized the active, non-busy payload.
    let payload = guard.payload_ptr();
    if payload.is_null() {
        // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
        let _ = unsafe { guard.fail_capability(need) };
        return ERR_HANDLE_INVALID;
    }
    let entropy = payload.cast::<ShlosiloHandle>() as *mut ShlosiloRequestEntropy;
    drop(guard);
    // SAFETY: the out-slot is writable and the workspace remains live.
    unsafe { *out_entropy = entropy };
    OK
}

/// Close a one-shot request-entropy handle and clear the caller's slot first.
///
/// # Safety
///
/// `entropy` must be a writable handle slot that does not overlap the
/// request-entropy workspace. A non-NULL incoming slot must contain a readable
/// live handle value; copied handle aliases are allowed. Close targets the
/// workspace stored in that validated handle.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_request_entropy_close_ffi(
    entropy: *mut *mut ShlosiloRequestEntropy,
) -> c_int {
    if entropy.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: RequestEntropy is inline zeroizing; raw close wipes the vacated
    // bytes without needing its destructor for zeroization.
    match unsafe {
        close_handle_capability_slot::<RequestEntropyPayload>(
            entropy.cast::<*mut ShlosiloHandle>(),
            request_entropy_ws_len(),
            HandleKind::RequestEntropy,
        )
    } {
        Ok(()) => OK,
        Err(error) => handle_error_code(error),
    }
}

fn parse_network(value: u8) -> Option<Network> {
    Network::from_u8(value)
}

fn parse_tail(value: u8, tag: UrTypeTag) -> Option<TailView> {
    match value {
        0 => Some(TailView::CAKE),
        1 => Some(TailView::KEYED),
        255 if !matches!(
            tag,
            UrTypeTag::XmrTxUnsigned | UrTypeTag::CryptoMoneroTx | UrTypeTag::XmrTxSigned
        ) =>
        {
            Some(TailView::CAKE)
        }
        _ => None,
    }
}

/// Build and store a review plus its exact packed view in one call.
///
/// # Safety
///
/// All pointer/length pairs must satisfy their documented read/write ranges.
/// `request` and `session` must remain live and immutable until the review or
/// prepared attempt is consumed/closed. The workspace must remain live and
/// unaliased for the handle lifetime.
#[allow(clippy::too_many_arguments)] // internal mirror of the frozen review inputs
unsafe fn build_review_handle<'a>(
    ws: &'a mut [u8],
    request: &'a [u8],
    session: &'a KeySession,
    type_name: &[u8],
    network_fallback: u8,
    tail_view: u8,
    key_source_id: u8,
    account_id: Option<[u8; 32]>,
    session_id: SessionIdentity,
    attempt_nonce: u64,
    out_lines: *mut u8,
    out_lines_len: c_uint,
) -> core::result::Result<(*mut ShlosiloReviewedRequest, c_abi::PackedReview), ShlosiloError> {
    let type_text = core::str::from_utf8(type_name)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::UrPayloadUnknownType))?;
    let tag = UrTypeTag::from_name(type_text);
    if matches!(tag, UrTypeTag::Unknown) {
        return Err(ShlosiloError::new(ShlosiloErrorKind::UrPayloadUnknownType));
    }
    let network = parse_network(network_fallback)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::NetworkUnrecognized))?;
    let tail = parse_tail(tail_view, tag)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::InvariantViolation))?;
    // A2-06: a session bound at pairing time must never review or sign the
    // other dialect's tail. Enforce it before opening the workspace so a
    // mismatched request cannot publish review lines or advance to entropy.
    if let Some(bound) = crate::profile::profile_current(session) {
        let expected = crate::profile::tail_view(bound)?;
        if expected != tail {
            return Err(ShlosiloError::new(ShlosiloErrorKind::BufferKindMismatch));
        }
    }
    let required_len = review_ws_len_for(type_text)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::UrPayloadUnknownType))?;
    if ws.len() < required_len {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    let payload_layout = HandleWorkspace::<ReviewPayload<'a>>::layout();
    let tag_offset = payload_layout.total;
    let scratch_offset = tag_offset + TYPE_TAG_MAX;
    let scratch_len = required_len
        .checked_sub(scratch_offset)
        .ok_or_else(|| ShlosiloError::new(ShlosiloErrorKind::InvariantViolation))?;
    let mut guard = HandleWorkspace::<ReviewPayload<'a>>::open(ws, HandleKind::ReviewedRequest)
        .map_err(handle_business_error)?;
    let result: core::result::Result<
        (*mut ShlosiloReviewedRequest, c_abi::PackedReview),
        ShlosiloError,
    > = (|| {
        let base = guard.workspace_ptr_raw();
        // SAFETY: tag_offset/TYPE_TAG_MAX and scratch_offset/scratch_len are
        // disjoint regions inside the validated caller workspace.
        unsafe {
            ptr::copy_nonoverlapping(type_name.as_ptr(), base.add(tag_offset), type_name.len());
        }
        // SAFETY: the copied type tag lives in the caller workspace for the review
        // and attempt lifetime. The C caller keeps that workspace live.
        let type_tag =
            unsafe { core::slice::from_raw_parts(base.add(tag_offset), type_name.len()) };
        // SAFETY: scratch is the disjoint tail of the same live workspace.
        let scratch =
            unsafe { core::slice::from_raw_parts_mut(base.add(scratch_offset), scratch_len) };
        let needs_key = crate::ur::type_table::review_needs_key(type_text);
        // Keyed forms review owns BTC master-fingerprint derivation after it
        // parses and validates the request; the FFI must not derive it early.
        let view = if needs_key {
            let mut arena = [];
            let mut recs = [];
            let mut typed_data = [];
            review::build_request(
                ReviewKeys::Session(session),
                tag,
                request,
                network,
                None,
                ReviewWorkspace {
                    arena: &mut arena,
                    recs: &mut recs,
                    typed_data: &mut typed_data,
                    sign_ws: scratch,
                },
            )?
        } else {
            // SAFETY: scratch has the type-dependent review capacity and remains
            // live and unaliased for the returned view's construction.
            let review_ws = unsafe { c_abi::carve_review_workspace(scratch.as_mut_ptr())? };
            review::build_request(
                ReviewKeys::Session(session),
                tag,
                request,
                network,
                None,
                review_ws,
            )?
        };
        let digest = review::review_digest(&view);
        let context = SigningRequestContext {
            type_tag: tag,
            type_tag_bytes: type_tag,
            network,
            tail,
            key_source_id,
            account_id,
        };
        let sign_input = SignInput::Session(session);
        let (reviewed, requirement) = if needs_key {
            review_and_classify(
                request,
                context,
                sign_input,
                digest,
                session_id,
                attempt_nonce,
                SIGN_OUTPUT_BUF_MAX_LEN,
                None,
                None,
            )?
        } else {
            // SAFETY: the first review parse is complete; re-carve the same
            // disjoint scratch for classification without retaining view borrows.
            let review_ws = unsafe { c_abi::carve_review_workspace(scratch.as_mut_ptr())? };
            review_and_classify(
                request,
                context,
                sign_input,
                digest,
                session_id,
                attempt_nonce,
                SIGN_OUTPUT_BUF_MAX_LEN,
                Some(review_ws.arena),
                Some(review_ws.recs),
            )?
        };
        let handle = guard.handle();
        guard
            .payload_write(ReviewPayload {
                handle,
                reviewed,
                requirement: match requirement {
                    EntropyRequirement::None => REQUIREMENT_NONE,
                    EntropyRequirement::Once => REQUIREMENT_ONCE,
                },
                session_id,
                attempt_nonce,
                workspace_len: required_len as u32,
                type_tag_len: type_name.len() as u32,
            })
            .map_err(handle_business_error)?;
        // SAFETY: out_lines is caller-owned and non-overlapping; the handle
        // owns the canonical request digest.
        let packed = match unsafe { c_abi::pack_review_view(&view, out_lines, out_lines_len) } {
            Ok(packed) => packed,
            Err(error) => {
                zeroize_region(out_lines, out_lines_len as usize);
                return Err(error);
            }
        };
        // SAFETY: payload_write initialized the active, non-busy payload.
        let payload = guard.payload_ptr();
        if payload.is_null() {
            return Err(handle_business_error(HandleError::UninitializedPayload));
        }
        let reviewed = payload.cast::<ShlosiloHandle>() as *mut ShlosiloReviewedRequest;
        Ok((reviewed, packed))
    })();
    if result.is_err() {
        // SAFETY: ReviewPayload starts with ShlosiloHandle and required_len covers its tag/scratch tail.
        let _ = unsafe { guard.fail_capability(required_len) };
    }
    drop(guard);
    result
}

/// Open a reviewed request and publish its exact review lines/flags atomically.
///
/// # Safety
///
/// `session`, `request`, `context`, `session_id`, `ws`, `out_lines`, and all
/// non-NULL out-params must be live for their stated ranges. `ws` must be
/// zero-initialized before first use, contain `ws_len` writable bytes, and
/// remain live and unaliased until consume/close; successful calls require
/// 8-byte alignment, while a misaligned `ws` is rejected with InvalidArgument
/// before any workspace access. After first use its bytes are opaque and may
/// only be reused through the handle API. Request, session, and workspace bytes
/// must stay live and immutable for the handle lifetime. `context.type_tag` is
/// copied during this call and need not outlive it. All pointer/out-param ranges
/// must be non-overlapping, especially `out_lines` versus `ws`, `context`, and
/// `request`.
#[no_mangle]
#[allow(clippy::too_many_arguments)] // frozen C-ABI projection
pub unsafe extern "C" fn shlosilo_review_open_ffi(
    session: *const KeySession,
    request: *const u8,
    request_len: c_uint,
    context: *const ShlosiloSigningRequestContext,
    session_id: *const u8,
    attempt_nonce: u64,
    ws: *mut u8,
    ws_len: c_uint,
    out_lines: *mut u8,
    out_lines_len: c_uint,
    out_used: *mut c_uint,
    out_line_count: *mut c_uint,
    out_flags: *mut c_uint,
    out_in_out: *mut c_uint,
    out_break_mask: *mut u64,
    out_review: *mut *mut ShlosiloReviewedRequest,
) -> c_int {
    if out_review.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: the caller guarantees a writable, non-overlapping out-slot.
    unsafe { *out_review = ptr::null_mut() };
    unsafe { c_abi::write_actual_len(out_used, 0) };
    unsafe { c_abi::write_actual_len(out_line_count, 0) };
    unsafe { c_abi::write_actual_len(out_flags, 0) };
    unsafe { c_abi::write_actual_len(out_in_out, 0) };
    if !out_break_mask.is_null() {
        // SAFETY: the caller guarantees a writable optional out-param.
        unsafe { ptr::write(out_break_mask, 0) };
    }
    if session.is_null()
        || request.is_null()
        || context.is_null()
        || session_id.is_null()
        || ws.is_null()
        || out_lines.is_null()
        || out_used.is_null()
        || out_line_count.is_null()
        || out_flags.is_null()
        || out_in_out.is_null()
    {
        return ERR_NULL_POINTER;
    }
    // SAFETY: context is a live caller-provided repr(C) value.
    let ctx = unsafe { &*context };
    if ctx.type_tag.is_null() || ctx.type_tag_len == 0 || ctx.type_tag_len as usize > TYPE_TAG_MAX {
        return ERR_NULL_POINTER;
    }
    if (request_len as usize) > crate::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN {
        return business_error_code(&ShlosiloError::new(ShlosiloErrorKind::UrPayloadTooLarge));
    }
    // SAFETY: type_tag_len was bounded above and the caller guarantees the range.
    let type_name = unsafe { core::slice::from_raw_parts(ctx.type_tag, ctx.type_tag_len as usize) };
    let type_text = match core::str::from_utf8(type_name) {
        Ok(text) => text,
        Err(_) => {
            return business_error_code(&ShlosiloError::new(
                ShlosiloErrorKind::UrPayloadUnknownType,
            ))
        }
    };
    let Some(need) = review_ws_len_for(type_text) else {
        return business_error_code(&ShlosiloError::new(ShlosiloErrorKind::UrPayloadUnknownType));
    };
    if (ws_len as usize) < need {
        // SAFETY: out_used is writable and also carries the review capacity probe.
        unsafe { c_abi::write_actual_len(out_used, need) };
        return ERR_BUFFER_TOO_SMALL;
    }
    if !(ws as usize).is_multiple_of(crate::ffi::rng_handle::SHLOSILO_RNG_HANDLE_ALIGN) {
        return ERR_NULL_POINTER;
    }
    let account_id = if ctx.account_id.is_null() {
        None
    } else {
        // SAFETY: the caller guarantees 32 readable account-id bytes.
        Some(unsafe { ptr::read(ctx.account_id.cast::<[u8; 32]>()) })
    };
    // SAFETY: the caller guarantees request/session/workspace liveness for the
    // handle lifetime. One explicit `'a` ties the stored borrows to `ws`.
    let ws_slice = unsafe { core::slice::from_raw_parts_mut(ws, ws_len as usize) };
    let request_slice = unsafe { core::slice::from_raw_parts(request, request_len as usize) };
    let session_ref = unsafe { &*session };
    let sid = SessionIdentity(unsafe { ptr::read(session_id.cast::<[u8; 32]>()) });
    let result = unsafe {
        build_review_handle(
            ws_slice,
            request_slice,
            session_ref,
            type_name,
            ctx.network_fallback,
            ctx.tail_view,
            ctx.key_source_id,
            account_id,
            sid,
            attempt_nonce,
            out_lines,
            out_lines_len,
        )
    };
    match result {
        Ok((reviewed, packed)) => {
            // SAFETY: all out-params are writable and non-overlapping.
            unsafe {
                *out_review = reviewed;
                c_abi::write_actual_len(out_used, packed.used);
                c_abi::write_actual_len(out_line_count, packed.count);
                c_abi::write_actual_len(out_flags, packed.flags as usize);
                c_abi::write_actual_len(
                    out_in_out,
                    ((packed.ins as usize) << 16) | packed.outs as usize,
                );
                if !out_break_mask.is_null() {
                    ptr::write(out_break_mask, packed.break_mask);
                }
            }
            OK
        }
        Err(error) => business_error_code(&error),
    }
}

/// Close a reviewed-request handle and clear the caller's slot first.
///
/// # Safety
///
/// `reviewed` must be a writable handle slot that does not overlap the review
/// workspace. A non-NULL incoming slot must contain a readable live handle
/// value; copied handle aliases are allowed. Close targets the workspace stored
/// in that validated handle.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_review_close_ffi(
    reviewed: *mut *mut ShlosiloReviewedRequest,
) -> c_int {
    close_review_handle_slot(reviewed)
}

/// Return the reviewed request's entropy requirement: 0 None, 1 Once.
///
/// # Safety
///
/// `reviewed` must supply a readable live reviewed-request handle value or
/// NULL; copied handle aliases are allowed. A misaligned `reviewed` handle is
/// rejected with ERR_HANDLE_INVALID before dereference. Payload access is
/// derived from the workspace stored in that validated handle.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_review_entropy_requirement_ffi(
    reviewed: *const ShlosiloReviewedRequest,
) -> c_int {
    if reviewed.is_null() {
        return ERR_HANDLE_INVALID;
    }
    let (handle, _workspace_len) = match validate_review_handle_raw(reviewed) {
        Ok(validated) => validated,
        Err(error) => return handle_error_code(error),
    };
    // SAFETY: the caller pointer supplies only a readable handle value. Raw
    // validation established the stored workspace; derive the payload from it
    // so copied aliases in separate storage are never cast as payloads.
    let review_layout = HandleWorkspace::<ReviewPayload<'_>>::layout();
    let payload = unsafe {
        &*(handle
            .workspace_ptr()
            .add(review_layout.payload_offset)
            .cast::<ReviewPayload<'_>>())
    };
    match payload.requirement {
        REQUIREMENT_NONE => 0,
        REQUIREMENT_ONCE => 1,
        _ => ERR_HANDLE_INVALID,
    }
}

/// Copy the signing attempt id stored in a live reviewed-request handle.
///
/// This pure query does not acquire entropy, parse the request, access keys, or
/// consume the review. Repeated queries are allowed. The output is zeroed before
/// handle validation.
///
/// # Safety
///
/// `reviewed` must supply a readable live reviewed-request handle value or
/// NULL; copied handle aliases are allowed. A misaligned `reviewed` handle is
/// rejected with ERR_HANDLE_INVALID before dereference. Payload access is
/// derived from the workspace stored in that validated handle. `out_attempt_id`
/// must point to 32 writable bytes that do not overlap either the review
/// workspace or the storage holding the caller-visible `reviewed` handle value.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_review_attempt_id_ffi(
    reviewed: *const ShlosiloReviewedRequest,
    out_attempt_id: *mut u8,
) -> c_int {
    if out_attempt_id.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: the caller guarantees 32 writable, non-overlapping output bytes.
    zeroize_region(out_attempt_id, 32);
    let (handle, _workspace_len) = match validate_review_handle_raw(reviewed) {
        Ok(validated) => validated,
        Err(error) => return handle_error_code(error),
    };
    // SAFETY: the caller pointer supplies only a readable handle value. Raw
    // validation established the stored workspace; derive the payload from it
    // so copied aliases in separate storage are never cast as payloads.
    let review_layout = HandleWorkspace::<ReviewPayload<'_>>::layout();
    let payload = unsafe {
        &*(handle
            .workspace_ptr()
            .add(review_layout.payload_offset)
            .cast::<ReviewPayload<'_>>())
    };
    let attempt_id = payload.reviewed.attempt_id();
    // SAFETY: the caller guarantees 32 writable, non-overlapping output bytes.
    unsafe { ptr::copy_nonoverlapping(attempt_id.0.as_ptr(), out_attempt_id, 32) };
    OK
}

/// Rebind a reviewed request stored in a C workspace to a type-tag region that
/// outlives the workspace take. The original slot is untouched on every error.
///
/// Seed and Session inputs preserve their variant; Mnemonic remains rejected.
fn rebind_reviewed_slot<'a>(
    slot: *mut ReviewedRequest<'a>,
    type_tag: &'a [u8],
    session_id: SessionIdentity,
    attempt_nonce: u64,
) -> core::result::Result<(), ReviewError> {
    // SAFETY: the caller validated the containing payload and keeps it live and
    // uniquely borrowed. Shared inspection cannot move or drop the slot value.
    let current = unsafe { &*slot };
    let identity = current.identity();
    let request_digest = current.request_digest();
    let attempt_id = current.attempt_id();
    let rebound = current.rebind_type_tag(type_tag, session_id, attempt_nonce)?;
    if rebound.request_digest() != request_digest || rebound.attempt_id() != attempt_id {
        return Err(ReviewError::Identity(
            crate::rng::identity::IdentityError::UnknownChainId(identity.chain_id),
        ));
    }
    // SAFETY: all shared borrows above ended; the fully rebound value owns the
    // same affine state and the original slot has not been modified on error.
    unsafe { ptr::write(slot, rebound) };
    Ok(())
}

fn rebind_attempt_slot<'a>(
    slot: *mut PreparedAttempt<'a>,
    type_tag: &'a [u8],
    session_id: SessionIdentity,
    attempt_nonce: u64,
) -> core::result::Result<(), ReviewError> {
    // SAFETY: the caller validated the containing AttemptPayload and keeps it
    // live and uniquely borrowed for this call.
    match unsafe { &mut *slot } {
        PreparedAttempt::Deterministic(reviewed) | PreparedAttempt::Randomized { reviewed, .. } => {
            rebind_reviewed_slot(reviewed, type_tag, session_id, attempt_nonce)
        }
    }
}

/// Consume a review and optional entropy into a one-shot prepared attempt.
///
/// # Safety
///
/// Handles must be live; misaligned reviewed/entropy handles are rejected with
/// ERR_HANDLE_INVALID before dereference. `ws` must contain `ws_len` writable
/// bytes. Successful calls require 8-byte alignment; a misaligned `ws` is
/// rejected with InvalidArgument before any workspace access. `ws` must be
/// zero-initialized before first use and remain live and unaliased until
/// sign/close; after first use its bytes are opaque and may only be reused
/// through the handle API. `out_attempt` must be writable and non-overlapping
/// with `ws` or either input workspace. After successful preparation the
/// review/entropy workspaces may be freed; request/session and the attempt
/// workspace must remain live and immutable until sign/close. All
/// pointer/out-param ranges must be non-overlapping.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_attempt_prepare_ffi(
    reviewed: *mut ShlosiloReviewedRequest,
    entropy: *mut ShlosiloRequestEntropy,
    ws: *mut u8,
    ws_len: c_uint,
    out_attempt: *mut *mut ShlosiloPreparedAttempt,
) -> c_int {
    if out_attempt.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: the caller guarantees a writable, non-overlapping out-slot.
    unsafe { *out_attempt = ptr::null_mut() };
    if ws.is_null() {
        return ERR_NULL_POINTER;
    }
    let need = attempt_ws_len();
    if (ws_len as usize) < need {
        return ERR_BUFFER_TOO_SMALL;
    }
    if !(ws as usize).is_multiple_of(crate::ffi::rng_handle::SHLOSILO_RNG_HANDLE_ALIGN) {
        return ERR_NULL_POINTER;
    }
    // SAFETY: workspace null/alignment/capacity were checked; the caller
    // guarantees the allocation stays live and unaliased.
    let ws_slice = unsafe { core::slice::from_raw_parts_mut(ws, ws_len as usize) };
    let mut guard =
        match HandleWorkspace::<AttemptPayload<'_>>::open(ws_slice, HandleKind::PreparedAttempt) {
            Ok(guard) => guard,
            Err(error) => return open_error_code(error),
        };
    if reviewed.is_null() {
        // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
        let _ = unsafe { guard.fail_capability(need) };
        return ERR_HANDLE_INVALID;
    }
    // SAFETY: the caller guarantees the review handle and workspace are live.
    let (review_handle, review_workspace_len) = match validate_review_handle_raw(reviewed) {
        Ok(validated) => validated,
        Err(error) => {
            // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
            let _ = unsafe { guard.fail_capability(need) };
            return handle_error_code(error);
        }
    };
    let review_workspace = review_handle.workspace_ptr();
    let entropy_handle = if entropy.is_null() {
        None
    } else {
        // SAFETY: the caller guarantees the entropy handle and workspace are live.
        let handle = match read_inline_handle(entropy.cast::<ShlosiloHandle>()) {
            Ok(handle) => handle,
            Err(error) => {
                // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
                let _ = unsafe { guard.fail_capability(need) };
                return handle_error_code(error);
            }
        };
        if let Err(error) = unsafe {
            validate_handle_raw::<RequestEntropyPayload>(
                handle.workspace_ptr(),
                request_entropy_ws_len(),
                HandleKind::RequestEntropy,
                handle.generation(),
            )
        } {
            // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
            let _ = unsafe { guard.fail_capability(need) };
            return handle_error_code(error);
        }
        Some(handle)
    };
    // Output workspace validation is complete. Copy the review type tag before
    // consuming the review workspace, because consume wipes the full tail.
    let base = guard.workspace_ptr_raw();
    let tag_offset = HandleWorkspace::<AttemptPayload<'_>>::layout().total;
    let review_payload_offset = HandleWorkspace::<ReviewPayload<'_>>::layout().payload_offset;
    // SAFETY: review validation established the payload layout and full tail.
    let review_payload_ref = unsafe {
        &*(review_workspace
            .add(review_payload_offset)
            .cast::<ReviewPayload<'_>>())
    };
    let type_tag_len = review_payload_ref.type_tag_len as usize;
    // SAFETY: both tag regions are inside their validated workspaces.
    unsafe {
        ptr::copy_nonoverlapping(
            review_payload_ref.reviewed.identity().type_tag.as_ptr(),
            base.add(tag_offset),
            type_tag_len,
        );
    }
    // SAFETY: the copied tag lives in the attempt workspace for its lifetime.
    let type_tag = unsafe { core::slice::from_raw_parts(base.add(tag_offset), type_tag_len) };
    let review_payload_ptr = unsafe {
        review_workspace
            .add(review_payload_offset)
            .cast::<ReviewPayload<'_>>()
    };
    // Rebind while the review tag is still live. The subsequent full-tail take
    // wipes the review workspace, so the moved payload must not borrow it.
    if rebind_reviewed_slot(
        unsafe { ptr::addr_of_mut!((*review_payload_ptr).reviewed) },
        type_tag,
        review_payload_ref.session_id,
        review_payload_ref.attempt_nonce,
    )
    .is_err()
    {
        // Output validation is complete: this semantic failure consumes both
        // inputs, matching the frozen prepare lifecycle.
        let _ = unsafe {
            discard_handle_capability_raw::<ReviewPayload<'_>>(
                review_workspace,
                review_workspace_len,
                HandleKind::ReviewedRequest,
                review_handle.generation(),
            )
        };
        if let Some(handle) = entropy_handle {
            let _ = unsafe {
                discard_handle_capability_raw::<RequestEntropyPayload>(
                    handle.workspace_ptr(),
                    request_entropy_ws_len(),
                    HandleKind::RequestEntropy,
                    handle.generation(),
                )
            };
        }
        // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
        let _ = unsafe { guard.fail_capability(need) };
        return ERR_REQUEST_IDENTITY;
    }
    // SAFETY: validation above established the full review workspace layout.
    let review_payload = match unsafe {
        take_handle_capability_raw::<ReviewPayload<'_>>(
            review_workspace,
            review_workspace_len,
            HandleKind::ReviewedRequest,
            review_handle.generation(),
        )
    } {
        Ok(payload) => payload,
        Err(error) => {
            // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
            let _ = unsafe { guard.fail_capability(need) };
            return handle_error_code(error);
        }
    };
    let entropy_value = match entropy_handle {
        Some(handle) => {
            // SAFETY: validation above established the entropy payload layout.
            let payload = match unsafe {
                take_handle_capability_raw::<RequestEntropyPayload>(
                    handle.workspace_ptr(),
                    request_entropy_ws_len(),
                    HandleKind::RequestEntropy,
                    handle.generation(),
                )
            } {
                Ok(payload) => payload,
                Err(error) => {
                    // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
                    let _ = unsafe { guard.fail_capability(need) };
                    return handle_error_code(error);
                }
            };
            Some(payload.entropy)
        }
        None => None,
    };
    let requirement = match review_payload.requirement {
        REQUIREMENT_NONE => EntropyRequirement::None,
        REQUIREMENT_ONCE => EntropyRequirement::Once,
        _ => {
            // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
            let _ = unsafe { guard.fail_capability(need) };
            return ERR_HANDLE_INVALID;
        }
    };
    let attempt =
        match PreparedAttempt::prepare(review_payload.reviewed, requirement, entropy_value) {
            Ok(attempt) => attempt,
            Err(error) => {
                // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
                let _ = unsafe { guard.fail_capability(need) };
                return match error {
                    crate::rng::request::PrepareError::AttemptMismatch { .. } => {
                        ERR_ATTEMPT_MISMATCH
                    }
                    crate::rng::request::PrepareError::MissingEntropy
                    | crate::rng::request::PrepareError::UnexpectedEntropy => {
                        ERR_ENTROPY_REQUIREMENT
                    }
                };
            }
        };
    let handle = guard.handle();
    if guard
        .payload_write(AttemptPayload {
            handle,
            attempt,
            session_id: review_payload.session_id,
            attempt_nonce: review_payload.attempt_nonce,
            type_tag_len: type_tag_len as u32,
        })
        .is_err()
    {
        // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
        let _ = unsafe { guard.fail_capability(need) };
        return ERR_HANDLE_INVALID;
    }
    // SAFETY: payload_write initialized the active, non-busy payload.
    let payload = guard.payload_ptr();
    if payload.is_null() {
        // SAFETY: this capability payload starts with ShlosiloHandle and `need` covers its full workspace.
        let _ = unsafe { guard.fail_capability(need) };
        return ERR_HANDLE_INVALID;
    }
    let attempt = payload.cast::<ShlosiloHandle>() as *mut ShlosiloPreparedAttempt;
    drop(guard);
    // SAFETY: the out-slot is writable and the workspace remains live.
    unsafe { *out_attempt = attempt };
    OK
}

/// Close a prepared-attempt handle and clear the caller's slot first.
///
/// # Safety
///
/// `attempt` must be a writable handle slot that does not overlap the attempt
/// workspace. A non-NULL incoming slot must contain a readable live handle
/// value; copied handle aliases are allowed. Close targets the workspace stored
/// in that validated handle.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_attempt_close_ffi(
    attempt: *mut *mut ShlosiloPreparedAttempt,
) -> c_int {
    if attempt.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: PreparedAttempt contains inline zeroizing entropy and borrowed
    // Seed input; raw close volatile-wipes all handle-owned bytes.
    match unsafe {
        close_handle_capability_slot::<AttemptPayload<'_>>(
            attempt.cast::<*mut ShlosiloHandle>(),
            attempt_ws_len(),
            HandleKind::PreparedAttempt,
        )
    } {
        Ok(()) => OK,
        Err(error) => handle_error_code(error),
    }
}

/// Sign one prepared attempt, consuming it on every actual signing outcome.
///
/// `ws == NULL` is a pure capacity probe. Workspace under-capacity and output
/// policy failures leave the attempt retryable; actual signing consumes it.
///
/// # Safety
///
/// `attempt` must be live unless probing; a misaligned attempt handle is
/// rejected with ERR_HANDLE_INVALID before dereference. Its caller-owned
/// workspace must be 8-byte-aligned, live, unaliased, and immutable for this
/// call; after first use its bytes are opaque and may only be reused through
/// the handle API. The
/// request and session borrowed by the attempt must remain live and immutable
/// until sign/close. `out_len` is required and caller-writable; `out`, `ws`,
/// `scratch`, and the optional KI record range must be valid for their stated
/// capacities. `ws` must be zero-initialized before first use and remain live
/// and unaliased for the call. Every pointer and out-param range must be
/// non-overlapping, including read-only KI records versus `out`, `ws`, and
/// `scratch`, and the attempt/request/session ranges versus all writable ranges.
#[no_mangle]
#[allow(clippy::too_many_arguments)] // frozen C-ABI projection
pub unsafe extern "C" fn shlosilo_sign_prepared_ffi(
    attempt: *mut ShlosiloPreparedAttempt,
    ki_records: *const crate::business::sign::WalletKiRecord,
    ki_records_len: c_uint,
    out: *mut u8,
    out_cap: c_uint,
    out_len: *mut c_uint,
    ws: *mut u8,
    ws_len: c_uint,
    scratch: *mut u8,
    scratch_len: c_uint,
) -> c_int {
    if out_len.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: out_len is required and caller-writable.
    unsafe { c_abi::write_actual_len(out_len, 0) };
    let sign_need = c_abi::shlosilo_sign_ws_len() as usize;
    if ws.is_null() {
        // SAFETY: out_len is required and caller-writable.
        unsafe { c_abi::write_actual_len(out_len, sign_need) };
        return OK;
    }
    if (ws_len as usize) < sign_need {
        // SAFETY: out_len is required and caller-writable.
        unsafe { c_abi::write_actual_len(out_len, sign_need) };
        return ERR_BUFFER_TOO_SMALL;
    }
    if out.is_null() {
        return ERR_NULL_POINTER;
    }
    if (out_cap as usize) < SIGN_OUTPUT_BUF_MAX_LEN {
        zeroize_output(out, out_cap as usize);
        return ERR_OUTPUT_POLICY;
    }
    if ki_records.is_null() && ki_records_len != 0 {
        return ERR_NULL_POINTER;
    }
    if (ki_records_len as usize) > crate::types::caps::SIGN_WS_KI {
        return ERR_NULL_POINTER;
    }
    if attempt.is_null() {
        return ERR_HANDLE_INVALID;
    }
    // SAFETY: the caller guarantees the output range is writable for out_cap.
    let out_slice = match unsafe {
        c_abi::checked_slice_mut(out, out_cap as usize, out_cap as usize)
    } {
        Some(slice) => slice,
        None => {
            zeroize_output(out, out_cap as usize);
            return business_error_code(&ShlosiloError::new(ShlosiloErrorKind::BufferKindMismatch));
        }
    };
    let out_slice = &mut out_slice[..SIGN_OUTPUT_BUF_MAX_LEN];
    let ki_slice = if ki_records_len == 0 {
        &[]
    } else {
        // SAFETY: null/count were checked and the caller guarantees the range.
        unsafe { core::slice::from_raw_parts(ki_records, ki_records_len as usize) }
    };
    // SAFETY: scratch arguments satisfy resolve_scratch's caller contract.
    let scratch_slice = match unsafe { c_abi::resolve_scratch(scratch, scratch_len, out_len) } {
        Ok(scratch) => scratch,
        Err(error) => return business_error_code(&error),
    };
    // SAFETY: ws capacity was checked and the caller guarantees the allocation.
    let ws_slice = unsafe { core::slice::from_raw_parts_mut(ws, sign_need) };
    let mut sign_ws = match crate::business::sign::carve_sign_ws(ws_slice) {
        Some(ws) => ws,
        None => {
            // SAFETY: out_len is required and caller-writable.
            unsafe { c_abi::write_actual_len(out_len, sign_need) };
            return ERR_BUFFER_TOO_SMALL;
        }
    };
    // SAFETY: the caller guarantees the attempt handle and workspace are live.
    let handle = match read_inline_handle(attempt.cast::<ShlosiloHandle>()) {
        Ok(handle) => handle,
        Err(error) => return handle_error_code(error),
    };
    let attempt_workspace = handle.workspace_ptr();
    // SAFETY: validation binds the full AttemptPayload + tag workspace before
    // reading the borrowed type-tag slice length.
    if let Err(error) = unsafe {
        validate_handle_raw::<AttemptPayload<'_>>(
            attempt_workspace,
            attempt_ws_len(),
            HandleKind::PreparedAttempt,
            handle.generation(),
        )
    } {
        return handle_error_code(error);
    }
    let attempt_layout = HandleWorkspace::<AttemptPayload<'_>>::layout();
    // SAFETY: validation established the AttemptPayload layout.
    // The workspace is opaque after open; the canonical-borrow checks below
    // cover well-formed payloads with redirected/resized references, not
    // arbitrary forged null/dangling references outside the C caller contract.
    let payload_ref = unsafe {
        &*(attempt_workspace
            .add(attempt_layout.payload_offset)
            .cast::<AttemptPayload<'_>>())
    };
    let type_tag_len = payload_ref.type_tag_len as usize;
    if type_tag_len == 0 || type_tag_len > TYPE_TAG_MAX {
        return ERR_HANDLE_INVALID;
    }
    if validate_reviewed_identity(
        payload_ref.attempt.reviewed(),
        // SAFETY: full attempt-workspace validation established the tag region.
        unsafe { attempt_workspace.add(attempt_layout.total) },
        type_tag_len,
    )
    .is_err()
    {
        return ERR_HANDLE_INVALID;
    }
    let mut type_tag_copy = [0u8; TYPE_TAG_MAX];
    // SAFETY: the tag lies inside the validated attempt workspace tail.
    unsafe {
        ptr::copy_nonoverlapping(
            attempt_workspace.add(attempt_layout.total),
            type_tag_copy.as_mut_ptr(),
            type_tag_len,
        );
    }
    let attempt_payload_ptr = unsafe {
        attempt_workspace
            .add(attempt_layout.payload_offset)
            .cast::<AttemptPayload<'_>>()
    };
    // The frozen request-mutation guard runs before consumption, but a mismatch
    // must still consume the attempt. Check before rebinding because rebinding
    // reconstructs the reviewed request and would otherwise reject earlier.
    let reviewed = payload_ref.attempt.reviewed();
    match reviewed.identity().request_digest() {
        Ok(current) if current == reviewed.request_digest() => {}
        _ => {
            let _ = unsafe {
                discard_handle_capability_raw::<AttemptPayload<'_>>(
                    attempt_workspace,
                    attempt_ws_len(),
                    HandleKind::PreparedAttempt,
                    handle.generation(),
                )
            };
            zeroize_slice(out_slice);
            return ERR_REQUEST_IDENTITY;
        }
    }
    // Rebind before the full-tail take invalidates the workspace tag. The stack
    // copy remains live through signing and contains no workspace borrow.
    if rebind_attempt_slot(
        unsafe { ptr::addr_of_mut!((*attempt_payload_ptr).attempt) },
        &type_tag_copy[..type_tag_len],
        payload_ref.session_id,
        payload_ref.attempt_nonce,
    )
    .is_err()
    {
        // Rebind failure is past the actual-signing boundary. The slot helper
        // left the original payload untouched, so discard it before returning -46.
        let consumed = unsafe {
            discard_handle_capability_raw::<AttemptPayload<'_>>(
                attempt_workspace,
                attempt_ws_len(),
                HandleKind::PreparedAttempt,
                handle.generation(),
            )
        };
        zeroize_slice(out_slice);
        return match consumed {
            Ok(_) => ERR_REQUEST_IDENTITY,
            Err(error) => handle_error_code(error),
        };
    }
    // Actual signing begins with the take. Every outcome below consumes it.
    // SAFETY: raw validation binds the full AttemptPayload + tag workspace.
    let payload = match unsafe {
        take_handle_capability_raw::<AttemptPayload<'_>>(
            attempt_workspace,
            attempt_ws_len(),
            HandleKind::PreparedAttempt,
            handle.generation(),
        )
    } {
        Ok(payload) => payload,
        Err(error) => return handle_error_code(error),
    };
    let reviewed = payload.attempt.reviewed();
    match reviewed.identity().request_digest() {
        Ok(current) if current == reviewed.request_digest() => {}
        _ => {
            zeroize_slice(out_slice);
            return ERR_REQUEST_IDENTITY;
        }
    }
    match sign_prepared(
        payload.attempt,
        ki_slice,
        Some(&mut sign_ws),
        scratch_slice,
        out_slice,
    ) {
        Ok(written) => {
            // SAFETY: out_len is required and caller-writable.
            unsafe { c_abi::write_actual_len(out_len, written) };
            OK
        }
        Err(error) => {
            zeroize_slice(out_slice);
            business_error_code(&error)
        }
    }
}

/// Derive the canonical pairing attempt ID without consuming entropy.
///
/// # Safety
///
/// `payload`, `session_id`, and `out_attempt_id` must be valid for their stated
/// ranges. Every pointer range must be non-overlapping; in particular,
/// `out_attempt_id` must be disjoint from both `payload` and `session_id`.
#[no_mangle]
pub unsafe extern "C" fn shlosilo_pairing_attempt_id_ffi(
    payload: *const u8,
    payload_len: c_uint,
    session_id: *const u8,
    attempt_nonce: u64,
    out_attempt_id: *mut u8,
) -> c_int {
    if payload.is_null() || session_id.is_null() || out_attempt_id.is_null() {
        return ERR_NULL_POINTER;
    }
    if (payload_len as usize) > crate::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN {
        return business_error_code(&ShlosiloError::new(ShlosiloErrorKind::UrPayloadTooLarge));
    }
    // SAFETY: the caller guarantees the payload/session ranges.
    let payload_slice = unsafe { core::slice::from_raw_parts(payload, payload_len as usize) };
    let sid = SessionIdentity(unsafe { ptr::read(session_id.cast::<[u8; 32]>()) });
    let id = AttemptId::derive_pairing(payload_slice, sid, attempt_nonce);
    // SAFETY: the caller guarantees 32 writable output bytes.
    unsafe { ptr::copy_nonoverlapping(id.0.as_ptr(), out_attempt_id, 32) };
    OK
}

/// Consume request entropy and perform the session-bound XMR pairing receive leg.
///
/// # Safety
///
/// All pointer/length pairs must be valid for their stated ranges. `out_len`
/// and `ki_records_actual` are required and caller-writable. The entropy handle
/// pointer must supply a readable live handle value; a misaligned entropy
/// handle is rejected with ERR_HANDLE_INVALID before dereference. Copied handle
/// aliases are allowed, and payload access is derived from its validated
/// workspace. The entropy workspace must be live, 8-byte-aligned, unaliased,
/// and immutable for this call. `ws` must be zero-initialized before first use and
/// remain live and unaliased for the call; after first use its bytes are opaque
/// and may only be reused through the handle API. Every pointer and out-param
/// range must be non-overlapping, including read-only `payload`, `session_id`,
/// `expected_attempt_id`, and `session` versus `out`, `ki_records_out`, `ws`, and
/// the entropy workspace, as well as all writable ranges versus each other.
/// `ws == NULL` is a pure probe. Request entropy is consumed on every actual
/// pairing outcome.
#[cfg(feature = "chain-xmr")]
#[no_mangle]
#[allow(clippy::too_many_arguments)] // frozen C-ABI projection
pub unsafe extern "C" fn shlosilo_xmr_pairing_prepared_ffi(
    session: *const KeySession,
    payload: *const u8,
    payload_len: c_uint,
    session_id: *const u8,
    attempt_nonce: u64,
    expected_attempt_id: *const u8,
    entropy: *mut ShlosiloRequestEntropy,
    out: *mut u8,
    out_cap: c_uint,
    out_len: *mut c_uint,
    ws: *mut u8,
    ws_len: c_uint,
    ki_records_out: *mut crate::business::sign::WalletKiRecord,
    ki_records_cap: c_uint,
    ki_records_actual: *mut c_uint,
) -> c_int {
    if out_len.is_null() || ki_records_actual.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: both length out-params are required and caller-writable.
    unsafe {
        c_abi::write_actual_len(out_len, 0);
        c_abi::write_actual_len(ki_records_actual, 0);
    }
    let ws_need = xmr_pairing::pairing_ws_len();
    if ws.is_null() {
        // SAFETY: out_len is required and caller-writable.
        unsafe { c_abi::write_actual_len(out_len, ws_need) };
        return OK;
    }
    if (ws_len as usize) < ws_need {
        // SAFETY: out_len is required and caller-writable.
        unsafe { c_abi::write_actual_len(out_len, ws_need) };
        return ERR_BUFFER_TOO_SMALL;
    }
    if session.is_null()
        || payload.is_null()
        || session_id.is_null()
        || expected_attempt_id.is_null()
        || out.is_null()
    {
        return ERR_NULL_POINTER;
    }
    if entropy.is_null() {
        return ERR_HANDLE_INVALID;
    }
    if (out_cap as usize) < SIGN_OUTPUT_BUF_MAX_LEN {
        zeroize_output(out, out_cap as usize);
        return ERR_OUTPUT_POLICY;
    }
    if ki_records_out.is_null() && ki_records_cap != 0 {
        return ERR_NULL_POINTER;
    }
    if (ki_records_cap as usize) > xmr_pairing::PAIRING_DETAILS_MAX {
        return ERR_NULL_POINTER;
    }
    if (payload_len as usize) > crate::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN {
        return business_error_code(&ShlosiloError::new(ShlosiloErrorKind::UrPayloadTooLarge));
    }
    // SAFETY: the caller guarantees the entropy handle and workspace are live.
    let handle = match read_inline_handle(entropy.cast::<ShlosiloHandle>()) {
        Ok(handle) => handle,
        Err(error) => return handle_error_code(error),
    };
    if let Err(error) = unsafe {
        validate_handle_raw::<RequestEntropyPayload>(
            handle.workspace_ptr(),
            request_entropy_ws_len(),
            HandleKind::RequestEntropy,
            handle.generation(),
        )
    } {
        return handle_error_code(error);
    }
    let ki_slice: &mut [crate::business::sign::WalletKiRecord] = if ki_records_cap == 0 {
        &mut []
    } else {
        // SAFETY: null/count were checked and the caller guarantees the range.
        unsafe { core::slice::from_raw_parts_mut(ki_records_out, ki_records_cap as usize) }
    };
    // SAFETY: output and KI ranges are caller-writable for their capacities.
    let out_slice = match unsafe {
        c_abi::checked_slice_mut(out, out_cap as usize, out_cap as usize)
    } {
        Some(slice) => slice,
        None => {
            zeroize_output(out, out_cap as usize);
            zeroize_ki_records(ki_slice);
            return business_error_code(&ShlosiloError::new(ShlosiloErrorKind::BufferKindMismatch));
        }
    };
    let out_slice = &mut out_slice[..SIGN_OUTPUT_BUF_MAX_LEN];
    // SAFETY: ws capacity was checked and the caller guarantees the allocation.
    let ws_slice = unsafe { core::slice::from_raw_parts_mut(ws, ws_need) };
    let mut pairing_ws = match xmr_pairing::carve_pairing_ws(ws_slice) {
        Some(ws) => ws,
        None => {
            // SAFETY: out_len is required and caller-writable.
            unsafe { c_abi::write_actual_len(out_len, ws_need) };
            return ERR_BUFFER_TOO_SMALL;
        }
    };
    // SAFETY: the caller guarantees the payload/session/expected ranges.
    let payload_slice = unsafe { core::slice::from_raw_parts(payload, payload_len as usize) };
    let sid = SessionIdentity(unsafe { ptr::read(session_id.cast::<[u8; 32]>()) });
    let expected = AttemptId(unsafe { ptr::read(expected_attempt_id.cast::<[u8; 32]>()) });
    let session_ref = unsafe { &*session };
    let derived = AttemptId::derive_pairing(payload_slice, sid, attempt_nonce);
    // SAFETY: the caller pointer supplies only a readable handle value. Raw
    // validation established the stored workspace; derive the payload from it
    // so copied aliases in separate storage are never cast as payloads.
    let entropy_layout = HandleWorkspace::<RequestEntropyPayload>::layout();
    let bound_attempt_id = unsafe {
        (&*(handle
            .workspace_ptr()
            .add(entropy_layout.payload_offset)
            .cast::<RequestEntropyPayload>()))
            .entropy
            .attempt_id()
    };
    if derived != expected || bound_attempt_id != expected {
        // Mismatch is a terminal actual-pairing outcome: consume the entropy
        // exactly once without entering the pairing business path.
        // SAFETY: validation above established the RequestEntropyPayload layout.
        match unsafe {
            take_handle_capability_raw::<RequestEntropyPayload>(
                handle.workspace_ptr(),
                request_entropy_ws_len(),
                HandleKind::RequestEntropy,
                handle.generation(),
            )
        } {
            Ok(payload) => drop(payload.entropy),
            Err(error) => return handle_error_code(error),
        }
        zeroize_slice(out_slice);
        zeroize_ki_records(ki_slice);
        return ERR_ATTEMPT_MISMATCH;
    }
    // Actual pairing begins with the take. Every outcome below consumes it.
    // SAFETY: validation above established the RequestEntropyPayload layout.
    let entropy_payload = match unsafe {
        take_handle_capability_raw::<RequestEntropyPayload>(
            handle.workspace_ptr(),
            request_entropy_ws_len(),
            HandleKind::RequestEntropy,
            handle.generation(),
        )
    } {
        Ok(payload) => payload,
        Err(error) => return handle_error_code(error),
    };
    let mut ki_written = 0usize;
    let result = xmr_pairing::process_output_export_with_entropy(
        session_ref,
        payload_slice,
        sid,
        attempt_nonce,
        expected,
        entropy_payload.entropy,
        &mut pairing_ws,
        out_slice,
        ki_slice,
        &mut ki_written,
        None,
    );
    match result {
        Ok(outcome) => {
            // SAFETY: both length out-params are required and caller-writable.
            unsafe {
                c_abi::write_actual_len(out_len, outcome.written);
                c_abi::write_actual_len(ki_records_actual, ki_written);
            }
            OK
        }
        Err(PairingEntropyError::AttemptMismatch { .. }) => {
            zeroize_slice(out_slice);
            zeroize_ki_records(ki_slice);
            ERR_ATTEMPT_MISMATCH
        }
        Err(PairingEntropyError::Business(error)) => {
            zeroize_slice(out_slice);
            zeroize_ki_records(ki_slice);
            business_error_code(&error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::identity::{registry, RequestIdentity, ReviewDigest};
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::mem::{align_of, offset_of, size_of};

    fn rust_code_only(source: &str) -> String {
        let bytes = source.as_bytes();
        let mut masked = bytes.to_vec();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i..].starts_with(b"//") {
                while i < bytes.len() && bytes[i] != b'\n' {
                    masked[i] = b' ';
                    i += 1;
                }
            } else if bytes[i..].starts_with(b"/*") {
                let mut depth = 1usize;
                masked[i] = b' ';
                masked[i + 1] = b' ';
                i += 2;
                while i < bytes.len() && depth != 0 {
                    if bytes[i..].starts_with(b"/*") {
                        masked[i] = b' ';
                        masked[i + 1] = b' ';
                        depth += 1;
                        i += 2;
                    } else if bytes[i..].starts_with(b"*/") {
                        masked[i] = b' ';
                        masked[i + 1] = b' ';
                        depth -= 1;
                        i += 2;
                    } else {
                        if bytes[i] != b'\n' {
                            masked[i] = b' ';
                        }
                        i += 1;
                    }
                }
            } else if bytes[i] == b'r' {
                let mut quote = i + 1;
                while bytes.get(quote) == Some(&b'#') {
                    quote += 1;
                }
                if bytes.get(quote) == Some(&b'"') {
                    let hashes = quote - i - 1;
                    while i <= quote {
                        masked[i] = b' ';
                        i += 1;
                    }
                    while i < bytes.len() {
                        if bytes[i] == b'"' {
                            let mut end = i + 1;
                            let mut found = 0usize;
                            while found < hashes && bytes.get(end) == Some(&b'#') {
                                end += 1;
                                found += 1;
                            }
                            if found == hashes {
                                while i < end {
                                    masked[i] = b' ';
                                    i += 1;
                                }
                                break;
                            }
                        }
                        if bytes[i] != b'\n' {
                            masked[i] = b' ';
                        }
                        i += 1;
                    }
                } else {
                    i += 1;
                }
            } else if bytes[i] == b'"' {
                masked[i] = b' ';
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        masked[i] = b' ';
                        i += 1;
                        if i < bytes.len() {
                            if bytes[i] != b'\n' {
                                masked[i] = b' ';
                            }
                            i += 1;
                        }
                    } else if bytes[i] == b'"' {
                        masked[i] = b' ';
                        i += 1;
                        break;
                    } else {
                        if bytes[i] != b'\n' {
                            masked[i] = b' ';
                        }
                        i += 1;
                    }
                }
            } else if bytes[i] == b'\''
                && ((bytes.get(i + 1) == Some(&b'\\')) || bytes.get(i + 2) == Some(&b'\''))
            {
                masked[i] = b' ';
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        masked[i] = b' ';
                        i += 1;
                        if i < bytes.len() {
                            masked[i] = b' ';
                            i += 1;
                        }
                    } else if bytes[i] == b'\'' {
                        masked[i] = b' ';
                        i += 1;
                        break;
                    } else {
                        masked[i] = b' ';
                        i += 1;
                    }
                }
            } else {
                i += 1;
            }
        }
        String::from_utf8(masked).expect("source masking preserves UTF-8")
    }

    fn top_level_arguments(arguments: &str) -> Vec<&str> {
        let mut depth = 0usize;
        let mut start = 0usize;
        let mut result = Vec::new();
        for (index, byte) in arguments.bytes().enumerate() {
            match byte {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    result.push(&arguments[start..index]);
                    start = index + 1;
                }
                _ => {}
            }
        }
        if !arguments[start..].trim().is_empty() {
            result.push(&arguments[start..]);
        }
        result
    }

    #[test]
    fn review_ffi_defers_fingerprint_derivation_to_keyed_review() {
        let source = rust_code_only(include_str!("rng_source.rs"));
        let function = source
            .find("unsafe fn build_review_handle")
            .expect("review FFI builder exists");
        let body_start = source[function..].find('{').expect("function body") + function + 1;
        let mut depth = 1usize;
        let mut body_end = source.len();
        for (relative, byte) in source[body_start..].bytes().enumerate() {
            match byte {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        body_end = body_start + relative;
                        break;
                    }
                }
                _ => {}
            }
        }
        assert_eq!(depth, 0, "review FFI builder body must be closed");
        let body = &source[body_start..body_end];
        assert!(
            !body.contains("master_fingerprint_from_seed"),
            "the FFI must not derive a BTC fingerprint before review validation"
        );

        let mut rest = body;
        let mut calls = 0usize;
        while let Some(call) = rest.find("review::build_request") {
            let open = rest[call..].find('(').expect("review call arguments") + call + 1;
            let mut depth = 1usize;
            let mut close = source.len();
            for (relative, byte) in rest[open..].bytes().enumerate() {
                match byte {
                    b'(' => depth += 1,
                    b')' => {
                        depth -= 1;
                        if depth == 0 {
                            close = open + relative;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            assert!(close < rest.len(), "review call must be closed");
            let arguments = top_level_arguments(&rest[open..close]);
            assert_eq!(
                arguments.len(),
                6,
                "review call keeps its frozen argument shape: {arguments:?}"
            );
            assert_eq!(arguments[0].trim(), "ReviewKeys::Session(session)");
            assert_eq!(
                arguments[4].trim(),
                "None",
                "keyed forms review owns post-validation fingerprint derivation"
            );
            calls += 1;
            rest = &rest[close + 1..];
        }
        assert_eq!(
            calls, 2,
            "both review workspace paths must defer derivation"
        );
    }

    fn simple_reviewed<'a>(
        request: &'a [u8],
        type_tag: &'a [u8],
        seed: &'a [u8; 64],
    ) -> ReviewedRequest<'a> {
        let mut account = crate::encoding::keccak256::KeccakSink::new();
        account.absorb(b"shlosilo/account/v1");
        account.absorb(&[registry::KEY_SOURCE_SEED]);
        account.absorb(seed);
        let identity = RequestIdentity {
            chain_id: 0,
            network_id: 1,
            evm_chain_id: 0,
            algorithm_id: 2,
            tail_view: 255,
            key_source_id: registry::KEY_SOURCE_SEED,
            account_id: Some(account.finalize()),
            derivation_path: &[],
            type_tag,
            payload: request,
        };
        ReviewedRequest::review_with_digest(
            request,
            identity,
            SignInput::Seed { seed },
            TailView::CAKE,
            ReviewDigest([0x33; 32]),
            SessionIdentity([0x44; 32]),
            7,
        )
        .unwrap()
    }

    #[test]
    fn attempt_workspace_length_includes_copied_type_tag() {
        assert_eq!(
            attempt_ws_len(),
            HandleWorkspace::<AttemptPayload<'_>>::layout().total + TYPE_TAG_MAX
        );
    }

    #[test]
    fn inline_handle_read_rejects_misaligned_before_dereference() {
        let need = source_ws_len();
        let mut storage = vec![0u128; need.div_ceil(16)];
        let ws = storage.as_mut_ptr().cast::<u8>();
        let handle = {
            let slice = unsafe { core::slice::from_raw_parts_mut(ws, need) };
            let mut guard =
                HandleWorkspace::<SourcePayload>::open(slice, HandleKind::Source).unwrap();
            let handle = guard.handle();
            guard
                .payload_write(SourcePayload {
                    handle,
                    fill: None,
                    ctx: ptr::null_mut(),
                })
                .unwrap();
            let payload = guard.payload_ptr();
            drop(guard);
            payload
        };
        let misaligned = handle.cast::<u8>().wrapping_add(1).cast::<ShlosiloHandle>();
        assert_eq!(
            read_inline_handle(misaligned),
            Err(HandleError::NullWorkspace)
        );
    }

    #[cfg(feature = "chain-btc")]
    #[test]
    fn miri_review_full_length_validation_and_tail_wipe() {
        let request = b"request";
        let seed = [0x11u8; 64];
        let type_name = b"crypto-psbt";
        let need = review_ws_len_for("crypto-psbt").unwrap();
        let mut storage = vec![0u128; need.div_ceil(16)];
        let ws = storage.as_mut_ptr().cast::<u8>();
        let handle = {
            let slice = unsafe { core::slice::from_raw_parts_mut(ws, need) };
            let mut guard =
                HandleWorkspace::<ReviewPayload<'_>>::open(slice, HandleKind::ReviewedRequest)
                    .unwrap();
            let base = guard.workspace_ptr_raw();
            let tag_offset = review_payload_total();
            unsafe {
                ptr::copy_nonoverlapping(type_name.as_ptr(), base.add(tag_offset), type_name.len());
            }
            let type_tag =
                unsafe { core::slice::from_raw_parts(base.add(tag_offset), type_name.len()) };
            let reviewed = simple_reviewed(request, type_tag, &seed);
            let handle = guard.handle();
            guard
                .payload_write(ReviewPayload {
                    handle,
                    reviewed,
                    requirement: REQUIREMENT_ONCE,
                    session_id: SessionIdentity([0x44; 32]),
                    attempt_nonce: 7,
                    workspace_len: need as u32,
                    type_tag_len: type_name.len() as u32,
                })
                .unwrap();
            handle
        };
        assert_eq!(validate_review_handle_value(handle).unwrap(), need);
        let layout = HandleWorkspace::<ReviewPayload<'_>>::layout();
        // SAFETY: the handle validated the payload layout. Re-derive the raw
        // pointer after each validation so no typed reference survives a retag.
        unsafe {
            (*(handle
                .workspace_ptr()
                .add(layout.payload_offset)
                .cast::<ReviewPayload<'_>>()))
            .workspace_len = (layout.total + TYPE_TAG_MAX) as u32;
        }
        assert_eq!(
            validate_review_handle_value(handle),
            Err(HandleError::Capacity)
        );
        unsafe {
            (*(handle
                .workspace_ptr()
                .add(layout.payload_offset)
                .cast::<ReviewPayload<'_>>()))
            .workspace_len = need as u32;
        }
        unsafe {
            close_handle_capability_raw::<ReviewPayload<'_>>(
                handle.workspace_ptr(),
                need,
                HandleKind::ReviewedRequest,
                handle.generation(),
            )
        }
        .unwrap();
        let tail_start = layout.total;
        // SAFETY: the tail lies inside the live workspace allocation.
        unsafe {
            for index in tail_start..need {
                assert_eq!(*handle.workspace_ptr().add(index), 0);
            }
        }
    }

    #[test]
    fn miri_attempt_rebind_and_full_length_take() {
        let request = b"request";
        let seed = [0x22u8; 64];
        let type_name = b"crypto-psbt";
        let need = attempt_ws_len();
        let mut storage = vec![0u128; need.div_ceil(16)];
        let ws = storage.as_mut_ptr().cast::<u8>();
        let handle = {
            let slice = unsafe { core::slice::from_raw_parts_mut(ws, need) };
            let mut guard =
                HandleWorkspace::<AttemptPayload<'_>>::open(slice, HandleKind::PreparedAttempt)
                    .unwrap();
            let base = guard.workspace_ptr_raw();
            let tag_offset = HandleWorkspace::<AttemptPayload<'_>>::layout().total;
            unsafe {
                ptr::copy_nonoverlapping(type_name.as_ptr(), base.add(tag_offset), type_name.len());
            }
            let type_tag =
                unsafe { core::slice::from_raw_parts(base.add(tag_offset), type_name.len()) };
            let reviewed = simple_reviewed(request, type_tag, &seed);
            let handle = guard.handle();
            guard
                .payload_write(AttemptPayload {
                    handle,
                    attempt: PreparedAttempt::Deterministic(reviewed),
                    session_id: SessionIdentity([0x44; 32]),
                    attempt_nonce: 7,
                    type_tag_len: type_name.len() as u32,
                })
                .unwrap();
            handle
        };
        unsafe {
            validate_handle_raw::<AttemptPayload<'_>>(
                handle.workspace_ptr(),
                need,
                HandleKind::PreparedAttempt,
                handle.generation(),
            )
        }
        .unwrap();
        let tag_offset = HandleWorkspace::<AttemptPayload<'_>>::layout().total;
        let mut type_tag_copy = [0u8; TYPE_TAG_MAX];
        unsafe {
            ptr::copy_nonoverlapping(
                handle.workspace_ptr().add(tag_offset),
                type_tag_copy.as_mut_ptr(),
                type_name.len(),
            );
        }
        let payload_ptr = unsafe {
            handle
                .workspace_ptr()
                .add(HandleWorkspace::<AttemptPayload<'_>>::layout().payload_offset)
                .cast::<AttemptPayload<'_>>()
        };
        rebind_attempt_slot(
            unsafe { ptr::addr_of_mut!((*payload_ptr).attempt) },
            &type_tag_copy[..type_name.len()],
            SessionIdentity([0x44; 32]),
            7,
        )
        .unwrap();
        // SAFETY: the payload is live and the slot helper restored/rebound it.
        let rebound_tag = unsafe {
            (*payload_ptr)
                .attempt
                .reviewed()
                .identity()
                .type_tag
                .as_ptr()
        };
        assert_ne!(
            rebound_tag as usize,
            unsafe { handle.workspace_ptr().add(tag_offset) } as usize,
            "rebound type tag must not alias the consumed workspace"
        );
        let payload = unsafe {
            take_handle_capability_raw::<AttemptPayload<'_>>(
                handle.workspace_ptr(),
                need,
                HandleKind::PreparedAttempt,
                handle.generation(),
            )
        }
        .unwrap();
        assert_eq!(
            payload.attempt.reviewed().attempt_id(),
            simple_reviewed(request, type_name, &seed).attempt_id()
        );
        let tail_start = tag_offset + type_name.len();
        // SAFETY: the tail lies inside the live workspace allocation.
        unsafe {
            for index in tail_start..need {
                assert_eq!(*handle.workspace_ptr().add(index), 0);
            }
        }
    }

    #[test]
    fn opaque_payload_handles_are_first_fields() {
        assert_eq!(offset_of!(SourcePayload, handle), 0);
        assert_eq!(offset_of!(RequestEntropyPayload, handle), 0);
        assert_eq!(offset_of!(ReviewPayload<'_>, handle), 0);
        assert_eq!(offset_of!(AttemptPayload<'_>, handle), 0);
        assert_eq!(size_of::<ShlosiloEntropySource>(), 0);
        assert_eq!(size_of::<ShlosiloRequestEntropy>(), 0);
        assert_eq!(size_of::<ShlosiloReviewedRequest>(), 0);
        assert_eq!(size_of::<ShlosiloPreparedAttempt>(), 0);
    }

    #[cfg(feature = "chain-btc")]
    #[cfg(feature = "prim-scalar-reduce")]
    #[test]
    fn corrupted_review_workspace_length_is_rejected_before_tail_access() {
        let session = KeySession::from_entropy(&[0x11u8; 16], b"").unwrap();
        let request = include_bytes!("../../tests/fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");
        let type_name = b"crypto-psbt\0";
        let context = ShlosiloSigningRequestContext {
            type_tag: type_name.as_ptr(),
            type_tag_len: 11,
            network_fallback: 1,
            tail_view: 255,
            key_source_id: 1,
            account_id: ptr::null(),
        };
        let session_id = [0x33u8; 32];
        let need = unsafe { shlosilo_review_handle_ws_len(type_name.as_ptr().cast()) } as usize;
        let mut storage = vec![0u128; need.div_ceil(16)];
        let ws = storage.as_mut_ptr().cast::<u8>();
        let mut lines = vec![0u8; c_abi::REVIEW_LINES_BUF];
        let mut reviewed = ptr::null_mut();
        let mut used = 0;
        let mut count = 0;
        let mut flags = 0;
        let mut in_out = 0;
        let mut break_mask = 0;
        let rc = unsafe {
            shlosilo_review_open_ffi(
                &session,
                request.as_ptr(),
                request.len() as u32,
                &context,
                session_id.as_ptr(),
                16,
                ws,
                need as u32,
                lines.as_mut_ptr(),
                lines.len() as u32,
                &mut used,
                &mut count,
                &mut flags,
                &mut in_out,
                &mut break_mask,
                &mut reviewed,
            )
        };
        assert_eq!(rc, 0);
        assert!(!reviewed.is_null());
        let layout = HandleWorkspace::<ReviewPayload<'_>>::layout();
        // SAFETY: the review handle validated the payload layout.
        let payload = unsafe { &mut *(ws.add(layout.payload_offset).cast::<ReviewPayload<'_>>()) };
        let valid_len = payload.workspace_len;
        payload.workspace_len = (layout.total + TYPE_TAG_MAX) as u32;
        assert_eq!(
            unsafe { shlosilo_review_entropy_requirement_ffi(reviewed) },
            ERR_HANDLE_INVALID
        );
        payload.workspace_len = valid_len;
        assert_eq!(
            unsafe { shlosilo_review_entropy_requirement_ffi(reviewed) },
            1
        );
        payload.workspace_len = u32::MAX;
        assert_eq!(
            unsafe { shlosilo_review_entropy_requirement_ffi(reviewed) },
            ERR_HANDLE_INVALID
        );
        payload.workspace_len = valid_len;
        assert_eq!(unsafe { shlosilo_review_close_ffi(&mut reviewed) }, 0);
    }

    #[cfg(feature = "chain-btc")]
    fn direct_review_handle<'a>(
        request: &'a [u8],
        seed: &'a [u8; 64],
        stored_session_id: SessionIdentity,
    ) -> (Vec<u128>, *mut ShlosiloReviewedRequest) {
        let type_name = b"crypto-psbt";
        let need = review_ws_len_for("crypto-psbt").unwrap();
        let mut storage = vec![0u128; need.div_ceil(16)];
        let ws = storage.as_mut_ptr().cast::<u8>();
        let handle = {
            let slice = unsafe { core::slice::from_raw_parts_mut(ws, need) };
            let mut guard =
                HandleWorkspace::<ReviewPayload<'_>>::open(slice, HandleKind::ReviewedRequest)
                    .unwrap();
            let base = guard.workspace_ptr_raw();
            let tag_offset = review_payload_total();
            unsafe {
                ptr::copy_nonoverlapping(type_name.as_ptr(), base.add(tag_offset), type_name.len());
            }
            let type_tag =
                unsafe { core::slice::from_raw_parts(base.add(tag_offset), type_name.len()) };
            let reviewed = simple_reviewed(request, type_tag, seed);
            let handle = guard.handle();
            guard
                .payload_write(ReviewPayload {
                    handle,
                    reviewed,
                    requirement: REQUIREMENT_NONE,
                    session_id: stored_session_id,
                    attempt_nonce: 7,
                    workspace_len: need as u32,
                    type_tag_len: type_name.len() as u32,
                })
                .unwrap();
            handle
        };
        let payload = unsafe {
            ws.add(HandleWorkspace::<ReviewPayload<'_>>::layout().payload_offset)
                .cast::<ShlosiloReviewedRequest>()
        };
        let _ = handle;
        (storage, payload)
    }

    #[cfg(feature = "chain-btc")]
    fn direct_attempt_handle<'a>(
        request: &'a [u8],
        seed: &'a [u8; 64],
        stored_session_id: SessionIdentity,
    ) -> (Vec<u128>, *mut ShlosiloPreparedAttempt) {
        let type_name = b"crypto-psbt";
        let need = attempt_ws_len();
        let mut storage = vec![0u128; need.div_ceil(16)];
        let ws = storage.as_mut_ptr().cast::<u8>();
        let handle = {
            let slice = unsafe { core::slice::from_raw_parts_mut(ws, need) };
            let mut guard =
                HandleWorkspace::<AttemptPayload<'_>>::open(slice, HandleKind::PreparedAttempt)
                    .unwrap();
            let base = guard.workspace_ptr_raw();
            let tag_offset = HandleWorkspace::<AttemptPayload<'_>>::layout().total;
            unsafe {
                ptr::copy_nonoverlapping(type_name.as_ptr(), base.add(tag_offset), type_name.len());
            }
            let type_tag =
                unsafe { core::slice::from_raw_parts(base.add(tag_offset), type_name.len()) };
            let reviewed = simple_reviewed(request, type_tag, seed);
            let handle = guard.handle();
            guard
                .payload_write(AttemptPayload {
                    handle,
                    attempt: PreparedAttempt::Deterministic(reviewed),
                    session_id: stored_session_id,
                    attempt_nonce: 7,
                    type_tag_len: type_name.len() as u32,
                })
                .unwrap();
            handle
        };
        let payload = unsafe {
            ws.add(HandleWorkspace::<AttemptPayload<'_>>::layout().payload_offset)
                .cast::<ShlosiloPreparedAttempt>()
        };
        let _ = handle;
        (storage, payload)
    }

    #[cfg(feature = "chain-btc")]
    fn direct_attempt_handle_randomized<'a>(
        request: &'a [u8],
        seed: &'a [u8; 64],
        stored_session_id: SessionIdentity,
        root: [u8; 32],
    ) -> (Vec<u128>, *mut ShlosiloPreparedAttempt) {
        let (storage, attempt) = direct_attempt_handle(request, seed, stored_session_id);
        let payload_ptr = direct_attempt_payload_mut(attempt);
        let mut payload = unsafe { ptr::read(payload_ptr) };
        let handle = payload.handle;
        let tag_offset = HandleWorkspace::<AttemptPayload<'_>>::layout().total;
        let type_tag = unsafe {
            core::slice::from_raw_parts(
                handle.workspace_ptr().add(tag_offset),
                b"crypto-psbt".len(),
            )
        };
        let reviewed = simple_reviewed(request, type_tag, seed);
        let entropy = RequestEntropy::from_platform(SecretBytes::new(root), reviewed.attempt_id());
        payload.attempt =
            PreparedAttempt::prepare(reviewed, EntropyRequirement::Once, Some(entropy))
                .expect("P2TR request prepares with request entropy");
        unsafe { ptr::write(payload_ptr, payload) };
        (storage, attempt)
    }

    #[cfg(feature = "chain-btc")]
    fn direct_sign(attempt: *mut ShlosiloPreparedAttempt) -> (c_int, Vec<u8>, c_uint) {
        let sign_need = c_abi::shlosilo_sign_ws_len() as usize;
        let mut sign_storage = vec![0u128; sign_need.div_ceil(16)];
        let mut out = vec![0xaau8; SIGN_OUTPUT_BUF_MAX_LEN];
        let mut out_len = 0xdead_beef;
        let rc = unsafe {
            shlosilo_sign_prepared_ffi(
                attempt,
                ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len() as u32,
                &mut out_len,
                sign_storage.as_mut_ptr().cast::<u8>(),
                sign_need as u32,
                ptr::null_mut(),
                0,
            )
        };
        (rc, out, out_len)
    }

    #[cfg(feature = "chain-btc")]
    fn assert_no_sign_artifact(out: &[u8], out_len: c_uint) {
        assert_eq!(out_len, 0, "failure must publish no artifact length");
        assert!(
            out.iter().all(|byte| *byte == 0),
            "failure must sanitize the complete output"
        );
    }

    #[cfg(feature = "chain-btc")]
    fn direct_attempt_payload_mut<'a>(
        attempt: *mut ShlosiloPreparedAttempt,
    ) -> *mut AttemptPayload<'a> {
        let handle = unsafe { ptr::read(attempt.cast::<ShlosiloHandle>()) };
        unsafe {
            handle
                .workspace_ptr()
                .add(HandleWorkspace::<AttemptPayload<'_>>::layout().payload_offset)
                .cast::<AttemptPayload<'_>>()
        }
    }

    #[cfg(feature = "chain-btc")]
    #[test]
    fn randomized_attempt_helper_preserves_workspace_handle() {
        let request = include_bytes!("../../tests/fixtures/keystone_p2tr_keypath_288b.psbt");
        let seed = [0u8; 64];
        let (_storage, attempt) = direct_attempt_handle_randomized(
            request,
            &seed,
            SessionIdentity([0x44; 32]),
            [0x42; 32],
        );
        assert!(!attempt.is_null());
        let handle = unsafe { ptr::read(attempt.cast::<ShlosiloHandle>()) };
        assert_eq!(handle.generation(), 1);
    }

    #[cfg(feature = "chain-btc")]
    #[test]
    fn miri_final_quality_request_digest_mismatch_discards_before_tail_wipe() {
        let seed_hex = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";
        let mut seed = [0u8; 64];
        for (index, byte) in seed.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&seed_hex[index * 2..index * 2 + 2], 16)
                .expect("fixture seed hex");
        }
        let request = include_bytes!("../../tests/fixtures/keystone_p2tr_keypath_288b.psbt");
        let (_control_storage, control_attempt) = direct_attempt_handle_randomized(
            request,
            &seed,
            SessionIdentity([0x44; 32]),
            [0x42; 32],
        );
        let (control_rc, _, _) = direct_sign(control_attempt);
        assert_eq!(control_rc, 0, "the real P2TR control request must sign");
        let (_storage, attempt) = direct_attempt_handle_randomized(
            request,
            &seed,
            SessionIdentity([0x44; 32]),
            [0x42; 32],
        );
        let payload_ptr = direct_attempt_payload_mut(attempt);
        let mut payload = unsafe { ptr::read(payload_ptr) };
        let reviewed = match &mut payload.attempt {
            PreparedAttempt::Deterministic(reviewed)
            | PreparedAttempt::Randomized { reviewed, .. } => reviewed,
        };
        // The frozen C contract forbids mutating the borrowed request while the
        // handle lives. Corrupt the stored digest to enter the identical
        // request-mutation rejection branch without violating that borrow.
        reviewed.request_digest_mut().0[0] ^= 0xff;
        unsafe { ptr::write(payload_ptr, payload) };

        let (rc, out, out_len) = direct_sign(attempt);
        assert_eq!(rc, ERR_REQUEST_IDENTITY);
        assert_no_sign_artifact(&out, out_len);
        let (retry_rc, _, retry_len) = direct_sign(attempt);
        assert_eq!(retry_rc, ERR_HANDLE_CONSUMED);
        assert_eq!(retry_len, 0);
    }

    #[cfg(feature = "chain-btc")]
    #[test]
    fn miri_final_quality_sign_rebind_failure_discards_before_tail_wipe() {
        let request = b"request";
        let seed = [0x52u8; 64];
        let (_storage, attempt) =
            direct_attempt_handle(request, &seed, SessionIdentity([0xee; 32]));

        let (rc, out, out_len) = direct_sign(attempt);
        assert_eq!(rc, ERR_REQUEST_IDENTITY);
        assert_no_sign_artifact(&out, out_len);
        let (retry_rc, _, retry_len) = direct_sign(attempt);
        assert_eq!(retry_rc, ERR_HANDLE_CONSUMED);
        assert_eq!(retry_len, 0);
    }

    #[cfg(feature = "chain-btc")]
    #[test]
    fn miri_final_quality_review_prepare_rebind_failure_discards_before_tail_wipe() {
        let request = b"request";
        let seed = [0x53u8; 64];
        let (_review_storage, review) =
            direct_review_handle(request, &seed, SessionIdentity([0xee; 32]));
        let need = attempt_ws_len();
        let mut attempt_storage = vec![0u128; need.div_ceil(16)];
        let mut attempt = ptr::dangling_mut::<ShlosiloPreparedAttempt>();
        let rc = unsafe {
            shlosilo_attempt_prepare_ffi(
                review,
                ptr::null_mut(),
                attempt_storage.as_mut_ptr().cast::<u8>(),
                need as u32,
                &mut attempt,
            )
        };
        assert_eq!(rc, ERR_REQUEST_IDENTITY);
        assert!(attempt.is_null(), "failed prepare must publish no artifact");
        assert_eq!(
            unsafe { shlosilo_review_entropy_requirement_ffi(review) },
            ERR_HANDLE_CONSUMED
        );
        let attempt_ws = attempt_storage.as_mut_ptr().cast::<u8>();
        let tail_start = HandleWorkspace::<AttemptPayload<'_>>::layout().payload_offset
            + size_of::<ShlosiloHandle>();
        // SAFETY: the failed output workspace tail lies inside this allocation.
        let tail =
            unsafe { core::slice::from_raw_parts(attempt_ws.add(tail_start), need - tail_start) };
        assert!(tail.iter().all(|byte| *byte == 0));
    }

    #[cfg(feature = "chain-btc")]
    #[test]
    fn review_validation_rejects_corrupted_tag_pointer_and_length() {
        let request = b"request";
        let seed = [0x54u8; 64];
        let (_storage, review) = direct_review_handle(request, &seed, SessionIdentity([0x44; 32]));
        let payload_ptr = review.cast::<ReviewPayload<'_>>();
        let handle = unsafe { ptr::read(review.cast::<ShlosiloHandle>()) };
        let canonical = unsafe { handle.workspace_ptr().add(review_payload_total()) };
        let len = b"crypto-psbt".len();

        let mut payload = unsafe { ptr::read(payload_ptr) };
        payload.reviewed.identity_mut().type_tag =
            unsafe { core::slice::from_raw_parts(canonical.add(1), len) };
        unsafe { ptr::write(payload_ptr, payload) };
        assert_eq!(
            unsafe { shlosilo_review_entropy_requirement_ffi(review) },
            ERR_HANDLE_INVALID
        );

        let mut payload = unsafe { ptr::read(payload_ptr) };
        payload.reviewed.identity_mut().type_tag =
            unsafe { core::slice::from_raw_parts(canonical, len + 1) };
        unsafe { ptr::write(payload_ptr, payload) };
        assert_eq!(
            unsafe { shlosilo_review_entropy_requirement_ffi(review) },
            ERR_HANDLE_INVALID
        );

        let mut payload = unsafe { ptr::read(payload_ptr) };
        payload.reviewed.identity_mut().type_tag =
            unsafe { core::slice::from_raw_parts(canonical, len) };
        payload.reviewed.identity_mut().payload = b"other!!";
        assert_ne!(
            payload.reviewed.identity().payload.as_ptr(),
            payload.reviewed.request().as_ptr()
        );
        assert_eq!(payload.reviewed.identity().payload.len(), 7);
        assert_eq!(payload.reviewed.request().len(), 7);
        let identity_check = validate_reviewed_identity(&payload.reviewed, canonical, len);
        assert!(
            identity_check.is_err(),
            "payload pointer equality={} lengths={}/{} check={:?}",
            payload.reviewed.identity().payload.as_ptr() == payload.reviewed.request().as_ptr(),
            payload.reviewed.identity().payload.len(),
            payload.reviewed.request().len(),
            identity_check,
        );
        unsafe { ptr::write(payload_ptr, payload) };
        assert_eq!(
            unsafe { shlosilo_review_entropy_requirement_ffi(review) },
            ERR_HANDLE_INVALID
        );
    }

    #[cfg(feature = "chain-btc")]
    #[test]
    fn attempt_sign_rejects_corrupted_tag_pointer_and_length_before_copy() {
        let request = b"request";
        let seed = [0x55u8; 64];
        let (_storage, attempt) =
            direct_attempt_handle(request, &seed, SessionIdentity([0x44; 32]));
        let payload_ptr = direct_attempt_payload_mut(attempt);
        let handle = unsafe { ptr::read(attempt.cast::<ShlosiloHandle>()) };
        let canonical = unsafe {
            handle
                .workspace_ptr()
                .add(HandleWorkspace::<AttemptPayload<'_>>::layout().total)
        };
        let len = b"crypto-psbt".len();

        let mut payload = unsafe { ptr::read(payload_ptr) };
        let reviewed = match &mut payload.attempt {
            PreparedAttempt::Deterministic(reviewed)
            | PreparedAttempt::Randomized { reviewed, .. } => reviewed,
        };
        reviewed.identity_mut().type_tag =
            unsafe { core::slice::from_raw_parts(canonical.add(1), len) };
        unsafe { ptr::write(payload_ptr, payload) };
        let (rc, _out, out_len) = direct_sign(attempt);
        assert_eq!(rc, ERR_HANDLE_INVALID);
        assert_eq!(out_len, 0);

        let mut payload = unsafe { ptr::read(payload_ptr) };
        let reviewed = match &mut payload.attempt {
            PreparedAttempt::Deterministic(reviewed)
            | PreparedAttempt::Randomized { reviewed, .. } => reviewed,
        };
        reviewed.identity_mut().type_tag =
            unsafe { core::slice::from_raw_parts(canonical, len + 1) };
        unsafe { ptr::write(payload_ptr, payload) };
        let (rc, _out, out_len) = direct_sign(attempt);
        assert_eq!(rc, ERR_HANDLE_INVALID);
        assert_eq!(out_len, 0);
    }

    #[cfg(feature = "chain-xmr")]
    #[test]
    fn rebind_preserves_session_input() {
        let request = b"request";
        let type_tag = b"crypto-psbt";
        let session = KeySession::from_entropy(&[0x55u8; 16], b"").expect("session");
        let identity = RequestIdentity {
            chain_id: 0,
            network_id: 1,
            evm_chain_id: 0,
            algorithm_id: 2,
            tail_view: 255,
            key_source_id: 255,
            account_id: None,
            derivation_path: &[],
            type_tag,
            payload: request,
        };
        let mut reviewed = ReviewedRequest::review_with_digest(
            request,
            identity,
            SignInput::Session(&session),
            TailView::CAKE,
            ReviewDigest([0x44; 32]),
            SessionIdentity([0x44; 32]),
            7,
        )
        .expect("review");
        rebind_reviewed_slot(&mut reviewed, type_tag, SessionIdentity([0x44; 32]), 7)
            .expect("rebind");
        match reviewed.into_sign_input() {
            SignInput::Session(rebound) => {
                assert!(
                    core::ptr::eq(rebound, &session),
                    "rebind replaced the live session"
                );
                assert_eq!(rebound.seed().expose(), session.seed().expose());
            }
            _ => panic!("rebind downgraded the session input to Seed"),
        }
    }

    #[test]
    fn rebind_rejects_mnemonic_without_touching_slot() {
        let request = b"request";
        let type_tag = b"crypto-psbt";
        let mnemonic = crate::entropy::mnemonic::Mnemonic::from_entropy(&[0x66u8; 16]).unwrap();
        let identity = RequestIdentity {
            chain_id: 0,
            network_id: 1,
            evm_chain_id: 0,
            algorithm_id: 2,
            tail_view: 255,
            key_source_id: 255,
            account_id: None,
            derivation_path: &[],
            type_tag,
            payload: request,
        };
        let mut reviewed = ReviewedRequest::review_with_digest(
            request,
            identity,
            SignInput::Mnemonic {
                mnemonic,
                passphrase: b"",
            },
            TailView::CAKE,
            ReviewDigest([0x44; 32]),
            SessionIdentity([0x44; 32]),
            7,
        )
        .unwrap();
        let attempt_id = reviewed.attempt_id();
        assert!(reviewed.seed().is_none());
        assert!(
            rebind_reviewed_slot(&mut reviewed, type_tag, SessionIdentity([0x44; 32]), 7,).is_err()
        );
        assert_eq!(reviewed.attempt_id(), attempt_id);
        assert!(reviewed.seed().is_none());
    }

    #[test]
    fn signing_context_has_frozen_c_layout() {
        #[repr(C)]
        struct Mirror {
            type_tag: *const u8,
            type_tag_len: c_uint,
            network_fallback: u8,
            tail_view: u8,
            key_source_id: u8,
            account_id: *const u8,
        }
        assert_eq!(
            size_of::<ShlosiloSigningRequestContext>(),
            size_of::<Mirror>()
        );
        assert_eq!(
            align_of::<ShlosiloSigningRequestContext>(),
            align_of::<Mirror>()
        );
        assert_eq!(
            offset_of!(ShlosiloSigningRequestContext, network_fallback),
            offset_of!(Mirror, network_fallback)
        );
        assert_eq!(
            offset_of!(ShlosiloSigningRequestContext, account_id),
            offset_of!(Mirror, account_id)
        );
    }
}
