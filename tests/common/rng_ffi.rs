//! Shared host-side RAII helpers for the handle-backed RNG FFI.
//!
//! The wrappers own every workspace and keep callback contexts stable for the
//! source lifetime. Review and attempt handles borrow the request and key
//! session whose immutability/lifetime the C ABI requires.

#![allow(dead_code)]

use core::ffi::{c_int, c_uint, c_void};
use core::mem::{align_of, offset_of, size_of};
use core::ptr;
use std::cell::Cell;
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
#[cfg(feature = "chain-xmr")]
use std::fmt;
use std::slice;

use shlosilo::business::sign::WalletKiRecord;
use shlosilo::ffi::c_abi;
use shlosilo::ffi::rng_handle::{HandleState, ShlosiloHandle};
use shlosilo::ffi::rng_source::{
    shlosilo_attempt_close_ffi, shlosilo_attempt_prepare_ffi, shlosilo_attempt_ws_len,
    shlosilo_entropy_source_close_ffi, shlosilo_entropy_source_open_ffi,
    shlosilo_entropy_source_ws_len, shlosilo_request_entropy_acquire_ffi,
    shlosilo_request_entropy_close_ffi, shlosilo_request_entropy_ws_len, shlosilo_review_close_ffi,
    shlosilo_review_entropy_requirement_ffi, shlosilo_review_handle_ws_len,
    shlosilo_review_open_ffi, shlosilo_sign_prepared_ffi, ShlosiloEntropySource,
    ShlosiloPreparedAttempt, ShlosiloRequestEntropy, ShlosiloReviewedRequest,
    ShlosiloSigningRequestContext,
};
use shlosilo::rng::identity::SessionIdentity;
use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
use shlosilo::types::key_session::KeySession;

#[cfg(feature = "chain-xmr")]
use shlosilo::business::xmr_pairing::pairing_ws_len;
#[cfg(feature = "chain-xmr")]
use shlosilo::ffi::rng_source::{
    shlosilo_pairing_attempt_id_ffi, shlosilo_xmr_pairing_prepared_ffi,
};

pub const ERR_NULL_POINTER: i32 = -2;
pub const ERR_BUFFER_TOO_SMALL: i32 = -20;
pub const ERR_ENTROPY_UNAVAILABLE: i32 = -41;
pub const ERR_ENTROPY_UNHEALTHY: i32 = -42;
pub const ERR_HANDLE_INVALID: i32 = -43;
pub const ERR_HANDLE_CONSUMED: i32 = -44;
pub const ERR_HANDLE_GENERATION: i32 = -45;
pub const ERR_REQUEST_IDENTITY: i32 = -46;
pub const ERR_ATTEMPT_MISMATCH: i32 = -47;
pub const ERR_ENTROPY_REQUIREMENT: i32 = -48;
pub const ERR_OUTPUT_POLICY: i32 = -49;
pub const ERR_HANDLE_REENTRY: i32 = -50;

const WORKSPACE_ALIGN: usize = 16;

#[repr(align(16))]
struct AlignedBlock([u8; WORKSPACE_ALIGN]);

/// Zero-initialized host storage with at least 16-byte alignment.
pub struct AlignedWorkspace {
    blocks: Vec<AlignedBlock>,
    len: usize,
}

impl AlignedWorkspace {
    pub fn new(len: usize) -> Self {
        Self {
            blocks: (0..len.div_ceil(WORKSPACE_ALIGN))
                .map(|_| AlignedBlock([0; WORKSPACE_ALIGN]))
                .collect(),
            len,
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: the allocation contains `len` bytes, is 16-byte aligned, and
        // the mutable borrow excludes aliases for the returned slice's life.
        unsafe { slice::from_raw_parts_mut(self.blocks.as_mut_ptr().cast::<u8>(), self.len) }
    }

    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.blocks.as_mut_ptr().cast::<u8>()
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the allocation contains `len` bytes and is 16-byte aligned;
        // the shared borrow keeps it live and immutable for the slice's life.
        unsafe { slice::from_raw_parts(self.blocks.as_ptr().cast::<u8>(), self.len) }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Ordered scripted results for one entropy source.
#[derive(Debug)]
pub struct EntropyScript {
    results: VecDeque<Result<[u8; 32], i32>>,
    calls: Cell<usize>,
}

impl EntropyScript {
    pub fn from_roots(roots: impl IntoIterator<Item = [u8; 32]>) -> Self {
        Self::from_results(roots.into_iter().map(Ok))
    }

    pub fn from_results(results: impl IntoIterator<Item = Result<[u8; 32], i32>>) -> Self {
        Self {
            results: results.into_iter().collect(),
            calls: Cell::new(0),
        }
    }

    pub fn calls(&self) -> usize {
        self.calls.get()
    }
}

extern "C" fn entropy_fill(out: *mut u8, out_len: c_uint, ctx: *mut c_void) -> c_int {
    if ctx.is_null() {
        return ERR_NULL_POINTER;
    }
    // SAFETY: SourceHandle keeps the boxed EntropyScript at this stable address
    // until close, and the FFI invokes the callback synchronously.
    let script = unsafe { &mut *ctx.cast::<EntropyScript>() };
    script.calls.set(script.calls.get() + 1);
    if out.is_null() {
        return ERR_NULL_POINTER;
    }
    if out_len as usize != 32 {
        return ERR_ENTROPY_UNAVAILABLE;
    }
    let Some(result) = script.results.pop_front() else {
        return ERR_ENTROPY_UNAVAILABLE;
    };
    match result {
        Ok(root) => {
            // SAFETY: the callback contract supplies exactly 32 writable bytes,
            // and the owned root is live for this copy.
            unsafe { ptr::copy_nonoverlapping(root.as_ptr(), out, root.len()) };
            0
        }
        Err(code) => code,
    }
}

/// Reusable entropy source owning its workspace and stable callback context.
pub struct SourceHandle {
    _workspace: AlignedWorkspace,
    script: Box<EntropyScript>,
    source: *mut ShlosiloEntropySource,
}

impl SourceHandle {
    pub fn open(script: EntropyScript) -> Result<Self, i32> {
        let need = shlosilo_entropy_source_ws_len() as usize;
        let mut workspace = AlignedWorkspace::new(need);
        let mut script = Box::new(script);
        let mut source = ptr::null_mut();
        // SAFETY: the zeroed workspace is live and 16-byte aligned; the boxed
        // script remains at a stable address until this source is closed.
        let rc = unsafe {
            shlosilo_entropy_source_open_ffi(
                workspace.as_mut_ptr(),
                need as c_uint,
                Some(entropy_fill),
                (&mut *script as *mut EntropyScript).cast::<c_void>(),
                &mut source,
            )
        };
        if rc == 0 && !source.is_null() {
            Ok(Self {
                _workspace: workspace,
                script,
                source,
            })
        } else {
            Err(if rc == 0 { ERR_HANDLE_INVALID } else { rc })
        }
    }

    pub fn script(&self) -> &EntropyScript {
        &self.script
    }

    pub fn acquire(&mut self, attempt_id: &[u8; 32]) -> Result<EntropyHandle, i32> {
        if self.source.is_null() {
            return Err(ERR_HANDLE_INVALID);
        }
        let need = shlosilo_request_entropy_ws_len() as usize;
        let mut workspace = AlignedWorkspace::new(need);
        let mut entropy = ptr::null_mut();
        // SAFETY: the source and zeroed request workspace are live, aligned,
        // non-overlapping, and uniquely borrowed for this call.
        let rc = unsafe {
            shlosilo_request_entropy_acquire_ffi(
                self.source,
                attempt_id.as_ptr(),
                workspace.as_mut_ptr(),
                need as c_uint,
                &mut entropy,
            )
        };
        if rc == 0 && !entropy.is_null() {
            Ok(EntropyHandle {
                _workspace: workspace,
                entropy,
            })
        } else {
            Err(if rc == 0 { ERR_HANDLE_INVALID } else { rc })
        }
    }

    pub fn close(&mut self) -> i32 {
        if self.source.is_null() {
            return ERR_HANDLE_INVALID;
        }
        // SAFETY: this wrapper owns the live source slot and workspace.
        let rc = unsafe { shlosilo_entropy_source_close_ffi(&mut self.source) };
        self.source = ptr::null_mut();
        rc
    }
}

impl Drop for SourceHandle {
    fn drop(&mut self) {
        if !self.source.is_null() {
            let _ = self.close();
        }
    }
}

/// One-shot request entropy owning its opaque handle workspace.
pub struct EntropyHandle {
    _workspace: AlignedWorkspace,
    entropy: *mut ShlosiloRequestEntropy,
}

impl EntropyHandle {
    pub fn as_ptr(&self) -> *mut ShlosiloRequestEntropy {
        self.entropy
    }

    pub fn close(&mut self) -> i32 {
        if self.entropy.is_null() {
            return ERR_HANDLE_INVALID;
        }
        // SAFETY: this wrapper owns the live entropy slot and workspace.
        let rc = unsafe { shlosilo_request_entropy_close_ffi(&mut self.entropy) };
        self.entropy = ptr::null_mut();
        rc
    }

    fn mark_consumed(&mut self) {
        self.entropy = ptr::null_mut();
    }

    fn mark_if_consumed(&mut self) {
        if handle_is_consumed(self.entropy.cast::<ShlosiloHandle>()) {
            self.mark_consumed();
        }
    }
}

impl Drop for EntropyHandle {
    fn drop(&mut self) {
        if !self.entropy.is_null() {
            let _ = self.close();
        }
    }
}

/// Owned identity/presentation inputs for one review call.
#[derive(Clone, Debug)]
pub struct ReviewContext {
    type_name: CString,
    pub network_fallback: u8,
    pub tail_view: u8,
    pub key_source_id: u8,
    pub account_id: Option<[u8; 32]>,
}

impl ReviewContext {
    pub fn new(
        type_name: &str,
        network_fallback: u8,
        tail_view: u8,
        key_source_id: u8,
        account_id: Option<[u8; 32]>,
    ) -> Self {
        Self {
            type_name: CString::new(type_name).expect("review type name must not contain NUL"),
            network_fallback,
            tail_view,
            key_source_id,
            account_id,
        }
    }

    pub fn type_name(&self) -> &CStr {
        &self.type_name
    }

    fn as_ffi(&self) -> ShlosiloSigningRequestContext {
        ShlosiloSigningRequestContext {
            type_tag: self.type_name.as_ptr().cast::<u8>(),
            type_tag_len: self.type_name.as_bytes().len() as c_uint,
            network_fallback: self.network_fallback,
            tail_view: self.tail_view,
            key_source_id: self.key_source_id,
            account_id: self
                .account_id
                .as_ref()
                .map(|id| id.as_ptr())
                .unwrap_or(ptr::null()),
        }
    }
}

/// Reviewed request plus its exact packed line buffer and metadata.
pub struct ReviewHandle<'a> {
    _workspace: AlignedWorkspace,
    lines: Vec<u8>,
    review: *mut ShlosiloReviewedRequest,
    used: u32,
    count: u32,
    flags: u32,
    in_out: u32,
    break_mask: u64,
    _session: &'a KeySession,
    _request: &'a [u8],
}

impl<'a> ReviewHandle<'a> {
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        session: &'a KeySession,
        request: &'a [u8],
        context: &ReviewContext,
        session_id: SessionIdentity,
        attempt_nonce: u64,
    ) -> Result<Self, i32> {
        // SAFETY: ReviewContext owns the NUL-terminated type name for this query.
        let need = unsafe { shlosilo_review_handle_ws_len(context.type_name().as_ptr()) } as usize;
        let mut workspace = AlignedWorkspace::new(need);
        let mut lines = vec![0u8; c_abi::REVIEW_LINES_BUF];
        let mut review = ptr::null_mut();
        let mut used = 0;
        let mut count = 0;
        let mut flags = 0;
        let mut in_out = 0;
        let mut break_mask = 0;
        let ffi_context = context.as_ffi();
        // SAFETY: session/request/context/session-id and all output ranges are
        // live and non-overlapping; the zeroed workspace is aligned and owned.
        let rc = unsafe {
            shlosilo_review_open_ffi(
                session,
                request.as_ptr(),
                request.len() as c_uint,
                &ffi_context,
                session_id.0.as_ptr(),
                attempt_nonce,
                workspace.as_mut_ptr(),
                need as c_uint,
                lines.as_mut_ptr(),
                lines.len() as c_uint,
                &mut used,
                &mut count,
                &mut flags,
                &mut in_out,
                &mut break_mask,
                &mut review,
            )
        };
        if rc == 0 && !review.is_null() {
            Ok(Self {
                _workspace: workspace,
                lines,
                review,
                used,
                count,
                flags,
                in_out,
                break_mask,
                _session: session,
                _request: request,
            })
        } else {
            Err(if rc == 0 { ERR_HANDLE_INVALID } else { rc })
        }
    }

    pub fn as_ptr(&self) -> *mut ShlosiloReviewedRequest {
        self.review
    }

    pub fn lines(&self) -> &[u8] {
        &self.lines[..self.used as usize]
    }

    pub fn line_strings(&self) -> Vec<String> {
        self.lines()
            .split(|byte| *byte == 0)
            .filter(|line| !line.is_empty())
            .map(|line| String::from_utf8_lossy(line).into_owned())
            .collect()
    }

    pub const fn used(&self) -> u32 {
        self.used
    }

    pub const fn count(&self) -> u32 {
        self.count
    }

    pub const fn flags(&self) -> u32 {
        self.flags
    }

    pub const fn in_out(&self) -> u32 {
        self.in_out
    }

    pub const fn break_mask(&self) -> u64 {
        self.break_mask
    }

    pub fn requirement(&self) -> i32 {
        // SAFETY: the pointer is either NULL or this wrapper's live review handle.
        unsafe { shlosilo_review_entropy_requirement_ffi(self.review) }
    }

    pub fn close(&mut self) -> i32 {
        if self.review.is_null() {
            return ERR_HANDLE_INVALID;
        }
        // SAFETY: this wrapper owns the live review slot and workspace.
        let rc = unsafe { shlosilo_review_close_ffi(&mut self.review) };
        self.review = ptr::null_mut();
        rc
    }

    fn mark_consumed(&mut self) {
        self.review = ptr::null_mut();
    }

    fn mark_if_consumed(&mut self) {
        if handle_is_consumed(self.review.cast::<ShlosiloHandle>()) {
            self.mark_consumed();
        }
    }
}

impl Drop for ReviewHandle<'_> {
    fn drop(&mut self) {
        if !self.review.is_null() {
            let _ = self.close();
        }
    }
}

/// One-shot prepared attempt. The borrowed request/session remain live even if
/// the consumed ReviewHandle is dropped first.
pub struct AttemptHandle<'a> {
    _workspace: AlignedWorkspace,
    attempt: *mut ShlosiloPreparedAttempt,
    _session: &'a KeySession,
    _request: &'a [u8],
}

impl<'a> AttemptHandle<'a> {
    pub fn prepare(
        review: &mut ReviewHandle<'a>,
        entropy: Option<&mut EntropyHandle>,
    ) -> Result<Self, i32> {
        if entropy
            .as_ref()
            .is_some_and(|handle| handle.entropy.is_null())
        {
            return Err(ERR_HANDLE_INVALID);
        }
        let need = shlosilo_attempt_ws_len() as usize;
        let mut workspace = AlignedWorkspace::new(need);
        let mut attempt = ptr::null_mut();
        // SAFETY: the input handles and zeroed output workspace are live,
        // aligned, non-overlapping, and uniquely borrowed for this call.
        let rc = unsafe {
            shlosilo_attempt_prepare_ffi(
                review.review,
                entropy
                    .as_ref()
                    .map_or(ptr::null_mut(), |handle| handle.entropy),
                workspace.as_mut_ptr(),
                need as c_uint,
                &mut attempt,
            )
        };
        if rc == 0 && !attempt.is_null() {
            let prepared = Self {
                _workspace: workspace,
                attempt,
                _session: review._session,
                _request: review._request,
            };
            review.mark_consumed();
            if let Some(handle) = entropy {
                handle.mark_consumed();
            }
            return Ok(prepared);
        }
        if matches!(rc, ERR_ATTEMPT_MISMATCH | ERR_ENTROPY_REQUIREMENT) {
            review.mark_consumed();
            if let Some(handle) = entropy {
                handle.mark_consumed();
            }
        } else {
            // The frozen prepare path also consumes both inputs on -46 rebind
            // failure. Inspect the terminal header state so Drop never closes
            // an already-consumed alias while genuine preflight errors stay
            // retryable.
            review.mark_if_consumed();
            if let Some(handle) = entropy {
                handle.mark_if_consumed();
            }
        }
        Err(if rc == 0 { ERR_HANDLE_INVALID } else { rc })
    }

    pub fn as_ptr(&self) -> *mut ShlosiloPreparedAttempt {
        self.attempt
    }

    pub fn close(&mut self) -> i32 {
        if self.attempt.is_null() {
            return ERR_HANDLE_INVALID;
        }
        // SAFETY: this wrapper owns the live attempt slot and workspace.
        let rc = unsafe { shlosilo_attempt_close_ffi(&mut self.attempt) };
        self.attempt = ptr::null_mut();
        rc
    }

    fn mark_if_consumed(&mut self) {
        if handle_is_consumed(self.attempt.cast::<ShlosiloHandle>()) {
            self.attempt = ptr::null_mut();
        }
    }
}

impl Drop for AttemptHandle<'_> {
    fn drop(&mut self) {
        if !self.attempt.is_null() {
            let _ = self.close();
        }
    }
}

/// Result of one prepared signing call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignOutput {
    pub rc: i32,
    pub len: u32,
    pub bytes: Vec<u8>,
}

/// Call the prepared-sign FFI with caller-provided buffers.
///
/// `sign_ws = None` is the FFI's pure capacity probe. The out-length is always
/// the FFI value, including required workspace capacity on probe/capacity
/// errors. Actual signing outcomes consume the attempt; preflight failures do
/// not.
#[allow(clippy::too_many_arguments)]
pub fn sign_prepared_with_buffers(
    attempt: &mut AttemptHandle<'_>,
    ki_records: &[WalletKiRecord],
    out: &mut [u8],
    out_len: &mut u32,
    sign_ws: Option<&mut [u8]>,
    scratch: Option<&mut [u8]>,
) -> i32 {
    let (ws, ws_len) = optional_slice_parts(sign_ws);
    let (scratch, scratch_len) = optional_slice_parts(scratch);
    // SAFETY: all slices/out-params are live and non-overlapping; the attempt
    // wrapper keeps its borrowed request/session and workspace alive.
    let rc = unsafe {
        shlosilo_sign_prepared_ffi(
            attempt.attempt,
            ki_records.as_ptr(),
            ki_records.len() as c_uint,
            out.as_mut_ptr(),
            out.len() as c_uint,
            out_len,
            ws,
            ws_len,
            scratch,
            scratch_len,
        )
    };
    attempt.mark_if_consumed();
    rc
}

/// Sign with freshly allocated output, workspace, and scratch buffers.
pub fn sign_prepared(attempt: &mut AttemptHandle<'_>, ki_records: &[WalletKiRecord]) -> SignOutput {
    let mut out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0;
    let mut sign_ws = AlignedWorkspace::new(c_abi::shlosilo_sign_ws_len() as usize);
    let mut scratch = AlignedWorkspace::new(c_abi::shlosilo_sign_scratch_len() as usize);
    let rc = sign_prepared_with_buffers(
        attempt,
        ki_records,
        &mut out,
        &mut out_len,
        Some(sign_ws.as_mut_slice()),
        Some(scratch.as_mut_slice()),
    );
    if rc == 0 {
        out.truncate(out_len as usize);
    } else {
        out.clear();
    }
    SignOutput {
        rc,
        len: out_len,
        bytes: out,
    }
}

/// Result of one prepared XMR pairing call.
#[cfg(feature = "chain-xmr")]
#[derive(Clone)]
pub struct PairOutput {
    pub rc: i32,
    pub len: u32,
    pub bytes: Vec<u8>,
    pub records: Vec<WalletKiRecord>,
}

#[cfg(feature = "chain-xmr")]
impl fmt::Debug for PairOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairOutput")
            .field("rc", &self.rc)
            .field("len", &self.len)
            .field("bytes", &self.bytes.len())
            .field("records", &self.records.len())
            .finish()
    }
}

/// Derive the canonical pairing attempt ID without consuming entropy.
#[cfg(feature = "chain-xmr")]
pub fn pairing_attempt_id(payload: &[u8], session_id: SessionIdentity, nonce: u64) -> [u8; 32] {
    let mut out = [0u8; 32];
    // SAFETY: payload/session-id/output are live, correctly sized, and disjoint.
    let rc = unsafe {
        shlosilo_pairing_attempt_id_ffi(
            payload.as_ptr(),
            payload.len() as c_uint,
            session_id.0.as_ptr(),
            nonce,
            out.as_mut_ptr(),
        )
    };
    assert_eq!(rc, 0, "pairing attempt-id derivation failed: {rc}");
    out
}

/// Call the prepared pairing FFI with caller-provided buffers.
///
/// `pairing_ws = None` is a pure probe. Every actual pairing outcome consumes
/// the request entropy; probe/preflight failures leave it retryable.
#[cfg(feature = "chain-xmr")]
#[allow(clippy::too_many_arguments)]
pub fn pair_prepared_with_buffers(
    session: &KeySession,
    payload: &[u8],
    session_id: SessionIdentity,
    nonce: u64,
    expected: [u8; 32],
    entropy: &mut EntropyHandle,
    out: &mut [u8],
    out_len: &mut u32,
    pairing_ws: Option<&mut [u8]>,
    ki_records: &mut [WalletKiRecord],
    ki_records_len: &mut u32,
) -> i32 {
    let (ws, ws_len) = optional_slice_parts(pairing_ws);
    // SAFETY: all slices/out-params are live and non-overlapping; the entropy
    // wrapper keeps its handle workspace alive for the call.
    let rc = unsafe {
        shlosilo_xmr_pairing_prepared_ffi(
            session,
            payload.as_ptr(),
            payload.len() as c_uint,
            session_id.0.as_ptr(),
            nonce,
            expected.as_ptr(),
            entropy.entropy,
            out.as_mut_ptr(),
            out.len() as c_uint,
            out_len,
            ws,
            ws_len,
            ki_records.as_mut_ptr(),
            ki_records.len() as c_uint,
            ki_records_len,
        )
    };
    entropy.mark_if_consumed();
    rc
}

/// Pair with freshly allocated output, pairing workspace, and KI storage.
#[cfg(feature = "chain-xmr")]
#[allow(clippy::too_many_arguments)]
pub fn pair_prepared(
    session: &KeySession,
    payload: &[u8],
    session_id: SessionIdentity,
    nonce: u64,
    expected: [u8; 32],
    entropy: &mut EntropyHandle,
) -> PairOutput {
    let mut out = vec![0u8; SIGN_OUTPUT_BUF_MAX_LEN];
    let mut out_len = 0;
    let mut workspace = AlignedWorkspace::new(pairing_ws_len());
    let mut records = vec![
        WalletKiRecord {
            transfer_idx: 0,
            wallet_fp: [0; 8],
            key_image: [0; 32],
            out_pub: [0; 32],
            subaddress_major: 0,
            subaddress_minor: 0,
        };
        shlosilo::limits::PAIRING_RECORDS_MAX
    ];
    let mut records_len = 0;
    let rc = pair_prepared_with_buffers(
        session,
        payload,
        session_id,
        nonce,
        expected,
        entropy,
        &mut out,
        &mut out_len,
        Some(workspace.as_mut_slice()),
        &mut records,
        &mut records_len,
    );
    if rc == 0 {
        out.truncate(out_len as usize);
        records.truncate(records_len as usize);
    } else {
        out.clear();
        records.clear();
    }
    PairOutput {
        rc,
        len: out_len,
        bytes: out,
        records,
    }
}

fn optional_slice_parts(buffer: Option<&mut [u8]>) -> (*mut u8, c_uint) {
    match buffer {
        Some(slice) => (slice.as_mut_ptr(), slice.len() as c_uint),
        None => (ptr::null_mut(), 0),
    }
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct HandleHeaderMirror {
    magic: u32,
    state: u8,
    kind: u8,
    reserved: u16,
    generation: u64,
    payload_len: u32,
    reserved2: u32,
}

const _: () = {
    assert!(size_of::<HandleHeaderMirror>() == 24);
    assert!(align_of::<HandleHeaderMirror>() == 8);
    assert!(offset_of!(HandleHeaderMirror, magic) == 0);
    assert!(offset_of!(HandleHeaderMirror, state) == 4);
    assert!(offset_of!(HandleHeaderMirror, kind) == 5);
    assert!(offset_of!(HandleHeaderMirror, reserved) == 6);
    assert!(offset_of!(HandleHeaderMirror, generation) == 8);
    assert!(offset_of!(HandleHeaderMirror, payload_len) == 16);
    assert!(offset_of!(HandleHeaderMirror, reserved2) == 20);
};

fn handle_is_consumed(handle: *const ShlosiloHandle) -> bool {
    if handle.is_null() {
        return false;
    }
    // SAFETY: non-NULL handles are FFI-published inline ShlosiloHandle values
    // in wrapper-owned live workspaces. The mirror matches the frozen header
    // layout and is only read to avoid closing an already-consumed alias.
    let inline = unsafe { ptr::read_unaligned(handle) };
    let workspace = inline.workspace_ptr();
    if workspace.is_null() {
        return false;
    }
    // SAFETY: the inline handle's workspace pointer was validated by the FFI
    // and remains live for this wrapper's lifetime.
    let header = unsafe { ptr::read_unaligned(workspace.cast::<HandleHeaderMirror>()) };
    header.state == HandleState::Consumed as u8
}
