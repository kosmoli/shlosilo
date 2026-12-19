//! Generic, ABA-safe, one-handle-per-workspace RNG handle storage.
//!
//! The caller zero-initializes and 8-byte-aligns the workspace before first use.
//! After first use, workspace bytes are opaque: callers must not zero, reinterpret,
//! or edit them, and must reuse the workspace only through [`HandleWorkspace::open`].
//! Each workspace starts with the frozen 24-byte [`HandleHeader`]. A handle value
//! contains only the workspace pointer and the generation issued by [`HandleWorkspace::open`].
//! Copying a handle copies an alias; it never creates a second capability.
//!
//! `reserved2` bit 0 is the busy/re-entry flag. [`HandleWorkspace::mark_busy`] sets
//! it before a callback and [`HandleWorkspace::clear_busy`] must be called on every
//! callback exit. Dropping a guard also clears the bit as a backstop. All other
//! `reserved2` bits remain reserved.
//!
//! The safe [`HandleWorkspace<'_, T>`] guard owns the mutable workspace borrow, so
//! safe Rust cannot open a second guard or type-confuse the payload. Raw-pointer
//! helpers are `unsafe`: pointer liveness, allocation length, and exclusivity are
//! caller preconditions that runtime header checks cannot prove.
//!
//! This module uses `core` only: no allocation, global state, `static mut`, or C
//! entry points.

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::marker::PhantomData;
use core::mem::{align_of, size_of};
use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

/// Required alignment for every RNG handle workspace.
pub const SHLOSILO_RNG_HANDLE_ALIGN: usize = 8;

const MAGIC: u32 = 0x5348_4c53;
const BUSY_FLAG: u32 = 1;

const HEADER_SIZE: usize = 24;

const _: () = assert!(size_of::<HandleHeader>() == HEADER_SIZE);
const _: () = assert!(align_of::<HandleHeader>() == SHLOSILO_RNG_HANDLE_ALIGN);

/// The four handle-backed Phase 2 capability kinds.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleKind {
    Source = 1,
    RequestEntropy = 2,
    ReviewedRequest = 3,
    PreparedAttempt = 4,
}

/// Workspace lifecycle states.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleState {
    Empty = 0,
    Occupied = 1,
    Consumed = 2,
    Closed = 3,
    Failed = 4,
    Poisoned = 5,
}

/// Validation and lifecycle failures for generic handle workspaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleError {
    NullWorkspace,
    Alignment,
    Capacity,
    BadMagic,
    KindMismatch,
    Occupied,
    Consumed,
    Closed,
    Failed,
    Poisoned,
    GenerationMismatch,
    Reentry,
    /// The typed payload has not been initialized with `payload_write`.
    UninitializedPayload,
}

/// Runtime storage requirement for a typed handle payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkspaceLayout {
    pub total: usize,
    pub payload_offset: usize,
}

/// A copyable handle alias: workspace identity plus its issued generation.
///
/// Fields are private. The only constructor is [`HandleWorkspace::handle`].
///
/// ```compile_fail
/// use shlosilo::ffi::rng_handle::ShlosiloHandle;
/// let _ = ShlosiloHandle { workspace: core::ptr::null_mut(), generation: 1 };
/// ```
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShlosiloHandle {
    workspace: *mut c_void,
    generation: u64,
}

impl ShlosiloHandle {
    /// Workspace pointer stored in this handle value.
    pub const fn workspace_ptr(self) -> *mut u8 {
        self.workspace.cast::<u8>()
    }

    /// Generation issued to this handle value.
    pub const fn generation(self) -> u64 {
        self.generation
    }
}

/// Frozen internal header. `reserved2` bit 0 is the busy/re-entry flag.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy)]
struct HandleHeader {
    magic: u32,
    state: u8,
    kind: u8,
    reserved: u16,
    generation: u64,
    payload_len: u32,
    reserved2: u32,
}

/// Exclusive typed borrow of one caller-owned handle workspace.
///
/// Dropping this guard does not close the workspace or drop an initialized
/// payload. Call a terminal operation first when the payload owns resources.
pub struct HandleWorkspace<'a, T> {
    ws: &'a UnsafeCell<[u8]>,
    len: usize,
    kind: HandleKind,
    generation: u64,
    payload_initialized: bool,
    _payload: PhantomData<&'a mut T>,
}

/// Unwind-safe cleanup for a payload destructor. Its `Drop` performs only
/// volatile byte writes and a header state transition, so it cannot panic.
struct PayloadDropGuard<'a, 'b, T> {
    ws: &'b mut HandleWorkspace<'a, T>,
    state: HandleState,
    armed: bool,
}

impl<'a, 'b, T> PayloadDropGuard<'a, 'b, T> {
    fn new(ws: &'b mut HandleWorkspace<'a, T>, state: HandleState) -> Self {
        Self {
            ws,
            state,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<T> Drop for PayloadDropGuard<'_, '_, T> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let layout = HandleWorkspace::<T>::layout();
        let workspace = self.ws.workspace_ptr();
        // SAFETY: the guard is created only after workspace identity, capacity,
        // and alignment validation. This raw wipe cannot panic or call user code.
        unsafe { zeroize_payload_raw(workspace, layout) };
        // SAFETY: the same validated header pointer remains live and unaliased.
        let mut header = unsafe { ptr::read(workspace.cast::<HandleHeader>()) };
        header.reserved2 = 0;
        header.state = self.state as u8;
        unsafe { ptr::write_volatile(workspace.cast::<HandleHeader>(), header) };
        self.ws.payload_initialized = false;
    }
}

/// Unwind-safe full-tail cleanup for a failed capability workspace.
///
/// The guard never calls user code. It wipes every byte after the inline
/// `ShlosiloHandle`, restores that non-secret handle from the guard's own
/// workspace identity/generation, and transitions the header to `Failed`.
struct CapabilityFailureGuard<'a, 'b, T> {
    ws: &'b mut HandleWorkspace<'a, T>,
    ws_len: usize,
}

impl<'a, 'b, T> CapabilityFailureGuard<'a, 'b, T> {
    fn new(ws: &'b mut HandleWorkspace<'a, T>, ws_len: usize) -> Self {
        Self { ws, ws_len }
    }
}

impl<T> Drop for CapabilityFailureGuard<'_, '_, T> {
    fn drop(&mut self) {
        let layout = HandleWorkspace::<T>::layout();
        let workspace = self.ws.workspace_ptr();
        // SAFETY: fail_capability validated the full workspace length and
        // alignment before constructing this guard.
        unsafe { zeroize_payload_after_handle_raw(workspace, layout, self.ws_len) };
        let handle = ShlosiloHandle {
            workspace: workspace.cast::<c_void>(),
            generation: self.ws.generation,
        };
        // SAFETY: validation established the inline-handle slot and alignment.
        unsafe {
            ptr::write_volatile(
                workspace
                    .add(layout.payload_offset)
                    .cast::<ShlosiloHandle>(),
                handle,
            )
        };
        // SAFETY: the validated header remains live and unaliased.
        let mut header = unsafe { ptr::read(workspace.cast::<HandleHeader>()) };
        header.reserved2 = 0;
        header.state = HandleState::Failed as u8;
        unsafe { ptr::write_volatile(workspace.cast::<HandleHeader>(), header) };
        self.ws.payload_initialized = false;
    }
}

/// Unwind-safe full-tail cleanup after a capability payload has been dropped.
///
/// The guard never calls user code. It preserves the non-secret inline handle,
/// volatile-wipes every later byte through the validated workspace length, and
/// transitions the header to `Consumed`.
struct CapabilityConsumeGuard {
    workspace: *mut u8,
    layout: WorkspaceLayout,
    ws_len: usize,
    generation: u64,
}

impl CapabilityConsumeGuard {
    fn new(workspace: *mut u8, layout: WorkspaceLayout, ws_len: usize, generation: u64) -> Self {
        Self {
            workspace,
            layout,
            ws_len,
            generation,
        }
    }
}

impl Drop for CapabilityConsumeGuard {
    fn drop(&mut self) {
        // SAFETY: the guard is constructed only after full typed validation.
        unsafe { zeroize_payload_after_handle_raw(self.workspace, self.layout, self.ws_len) };
        let handle = ShlosiloHandle {
            workspace: self.workspace.cast::<c_void>(),
            generation: self.generation,
        };
        // SAFETY: validation established the inline-handle slot and alignment.
        unsafe {
            ptr::write_volatile(
                self.workspace
                    .add(self.layout.payload_offset)
                    .cast::<ShlosiloHandle>(),
                handle,
            )
        };
        // SAFETY: the validated header remains live and unaliased.
        let mut header = unsafe { ptr::read(self.workspace.cast::<HandleHeader>()) };
        header.reserved2 = 0;
        header.state = HandleState::Consumed as u8;
        unsafe { ptr::write_volatile(self.workspace.cast::<HandleHeader>(), header) };
    }
}

impl<'a, T> HandleWorkspace<'a, T> {
    /// Return the total workspace size and typed payload offset.
    pub fn layout() -> WorkspaceLayout {
        let align = align_of::<T>();
        let payload_offset = align_up(HEADER_SIZE, align);
        WorkspaceLayout {
            total: payload_offset.saturating_add(size_of::<T>()),
            payload_offset,
        }
    }

    /// Open a zero workspace at generation 1, or reuse a terminal workspace at
    /// the next generation. Occupied, wrong-kind, bad-magic, and poisoned
    /// workspaces are rejected without issuing a handle.
    ///
    /// Workspace bytes are opaque after first use; only this method may reuse them.
    ///
    /// ```compile_fail
    /// use shlosilo::ffi::rng_handle::{HandleKind, HandleWorkspace};
    /// #[repr(align(8))]
    /// struct Workspace([u8; 64]);
    /// let mut ws = Workspace([0; 64]);
    /// let _first = HandleWorkspace::<u8>::open(&mut ws.0, HandleKind::Source).unwrap();
    /// let _second = HandleWorkspace::<u8>::open(&mut ws.0, HandleKind::Source);
    /// ```
    pub fn open(ws: &'a mut [u8], kind: HandleKind) -> Result<Self, HandleError> {
        let len = ws.len();
        let ws_cell = UnsafeCell::from_mut(ws);
        let workspace = ws_cell.get() as *mut u8;
        if workspace.is_null() {
            return Err(HandleError::NullWorkspace);
        }
        if !(workspace as usize).is_multiple_of(SHLOSILO_RNG_HANDLE_ALIGN) {
            return Err(HandleError::Alignment);
        }

        let layout = Self::layout();
        validate_layout_capacity(len, layout)?;
        if !(workspace as usize)
            .checked_add(layout.payload_offset)
            .is_some_and(|payload| payload.is_multiple_of(align_of::<T>()))
        {
            return Err(HandleError::Alignment);
        }
        let payload_len = u32::try_from(size_of::<T>()).map_err(|_| HandleError::Capacity)?;

        // SAFETY: null, alignment, and minimum length were checked above. The
        // UnsafeCell borrow keeps this allocation exclusively owned for `'a`.
        let header = unsafe { ptr::read(workspace.cast::<HandleHeader>()) };
        let generation = if is_zero_header(&header) {
            1
        } else {
            if header.magic != MAGIC {
                return Err(HandleError::BadMagic);
            }
            if header.generation == 0 {
                return Err(HandleError::GenerationMismatch);
            }
            match header.state {
                state if state == HandleState::Occupied as u8 => {
                    if header.reserved2 & BUSY_FLAG != 0 {
                        return Err(HandleError::Reentry);
                    }
                    return Err(HandleError::Occupied);
                }
                state if state == HandleState::Poisoned as u8 => {
                    return Err(HandleError::Poisoned);
                }
                state
                    if state == HandleState::Closed as u8
                        || state == HandleState::Consumed as u8
                        || state == HandleState::Failed as u8 =>
                {
                    if header.kind != kind as u8 {
                        return Err(HandleError::KindMismatch);
                    }
                    let next = header.generation.checked_add(1);
                    match next {
                        Some(next) if next < u64::MAX => next,
                        _ => {
                            // SAFETY: capacity and alignment were checked above.
                            unsafe { zeroize_payload_raw(workspace, layout) };
                            let mut poisoned_header = header;
                            poisoned_header.generation = u64::MAX;
                            poisoned_header.reserved2 = 0;
                            poisoned_header.state = HandleState::Poisoned as u8;
                            // SAFETY: the workspace is aligned and large enough.
                            unsafe {
                                ptr::write_volatile(
                                    workspace.cast::<HandleHeader>(),
                                    poisoned_header,
                                )
                            };
                            return Err(HandleError::Poisoned);
                        }
                    }
                }
                _ => return Err(HandleError::BadMagic),
            }
        };

        // Old terminal payloads were already wiped by their transition. Wipe
        // again here so reuse never exposes residual bytes to the new payload.
        // SAFETY: capacity and alignment were checked above.
        unsafe { zeroize_payload_raw(workspace, layout) };
        let new_header = HandleHeader {
            magic: MAGIC,
            state: HandleState::Occupied as u8,
            kind: kind as u8,
            reserved: 0,
            generation,
            payload_len,
            reserved2: 0,
        };
        // SAFETY: the workspace is aligned and large enough for the header.
        unsafe { ptr::write_volatile(workspace.cast::<HandleHeader>(), new_header) };

        Ok(Self {
            ws: ws_cell,
            len,
            kind,
            generation,
            payload_initialized: false,
            _payload: PhantomData,
        })
    }

    /// Copy this workspace's capability. Validation happens when the alias is used.
    pub fn handle(&mut self) -> ShlosiloHandle {
        ShlosiloHandle {
            workspace: self.workspace_ptr().cast::<c_void>(),
            generation: self.generation,
        }
    }

    /// Stable raw workspace pointer for disjoint regions carved by the C-ABI.
    ///
    /// The pointer comes from the guard's `UnsafeCell`; callers must preserve
    /// the workspace's liveness, alignment, and exclusivity preconditions.
    pub(crate) fn workspace_ptr_raw(&self) -> *mut u8 {
        self.workspace_ptr()
    }

    /// Validate an alias against this guard and the requested capability kind.
    ///
    /// A foreign workspace pointer is rejected without dereferencing it; safe
    /// code cannot prove that a foreign pointer's allocation is live or long enough.
    pub fn validate(&self, handle: ShlosiloHandle, kind: HandleKind) -> Result<(), HandleError> {
        if !ptr::eq(handle.workspace.cast::<u8>(), self.workspace_ptr())
            || handle.generation != self.generation
        {
            return Err(HandleError::GenerationMismatch);
        }
        self.validate_active(kind)
    }

    /// Return the typed payload pointer, or NULL when the workspace is not an
    /// active, non-busy handle of this guard's kind and generation.
    ///
    /// The returned pointer may refer to uninitialized storage. Reading or writing
    /// through it is unsafe and requires an initialized payload and exclusive access.
    pub fn payload_ptr(&mut self) -> *mut T {
        if self.validate_active(self.kind).is_err() {
            return ptr::null_mut();
        }
        self.payload_ptr_unchecked()
    }

    /// Borrow the initialized typed payload.
    ///
    /// # Safety
    ///
    /// The caller must not access or retain any raw payload pointer while the
    /// returned borrow is live. The guard checks workspace state, generation,
    /// capacity, alignment, busy flag, and payload initialization.
    pub unsafe fn payload_mut(&mut self) -> Result<&mut T, HandleError> {
        self.validate_active(self.kind)?;
        if !self.payload_initialized {
            return Err(HandleError::UninitializedPayload);
        }
        // SAFETY: validation established an aligned, live, uniquely borrowed,
        // initialized payload for the lifetime of this mutable guard borrow.
        unsafe { Ok(&mut *self.payload_ptr_unchecked()) }
    }

    /// Initialize or replace the typed payload, dropping a previous value first.
    /// If the previous destructor panics, the workspace becomes `Failed` and the
    /// replacement is not written.
    pub fn payload_write(&mut self, value: T) -> Result<(), HandleError> {
        self.validate_active(self.kind)?;
        if let Some(old) = self.take_payload() {
            let mut guard = PayloadDropGuard::new(self, HandleState::Failed);
            drop(old);
            guard.disarm();
        }
        let payload = self.payload_ptr_unchecked();
        // SAFETY: validation established an aligned, live, uniquely borrowed slot.
        unsafe { ptr::write(payload, value) };
        self.payload_initialized = true;
        Ok(())
    }

    /// Mark the workspace busy before entering a callback.
    pub fn mark_busy(&mut self) -> Result<(), HandleError> {
        self.validate_active(self.kind)?;
        let mut header = self.read_header();
        header.reserved2 |= BUSY_FLAG;
        self.write_header(header);
        Ok(())
    }

    /// Clear the busy/re-entry flag on callback exit. [`Self::poison`] is also
    /// allowed while busy when the callback must fail closed.
    pub fn clear_busy(&mut self) {
        if let Some(mut header) = self.header_if_identity() {
            header.reserved2 &= !BUSY_FLAG;
            self.write_header(header);
        }
    }

    /// Zeroize the payload and transition to `Consumed`.
    pub fn consume(&mut self) -> Result<(), HandleError> {
        self.finish(HandleState::Consumed)
    }

    /// Zeroize the payload and transition to `Closed`.
    pub fn close(&mut self) -> Result<(), HandleError> {
        self.finish(HandleState::Closed)
    }

    /// Zeroize the payload and transition to `Failed`.
    pub fn fail(&mut self) -> Result<(), HandleError> {
        self.finish(HandleState::Failed)
    }

    /// Fail a capability workspace and volatile-wipe its full validated tail.
    ///
    /// The initialized payload, if any, is moved out and dropped before the
    /// wipe. Cleanup is unwind-safe: a panicking destructor still leaves the
    /// header `Failed` and every byte after the inline handle zeroed. The
    /// non-secret inline handle is restored from this guard's workspace and
    /// generation so aliases continue to diagnose `Failed` rather than a null
    /// workspace. An uninitialized payload is never read or dropped.
    ///
    /// `ws_len` must cover the complete capability workspace, including any
    /// copied tag or scratch tail, and must not exceed the allocation length
    /// originally borrowed by this guard.
    ///
    /// # Safety
    ///
    /// `T` must be a capability payload type with an aligned `ShlosiloHandle`
    /// at offset 0. The payload may be uninitialized; if it is initialized,
    /// this method moves and drops it exactly once before wiping. The caller
    /// must guarantee the full workspace length, liveness, and exclusivity.
    /// This method may write the preserved inline handle and volatile-wipe
    /// the full workspace tail.
    ///
    /// ```compile_fail
    /// use shlosilo::ffi::rng_handle::{HandleKind, HandleWorkspace};
    /// let mut ws = [0u8; 128];
    /// let mut guard = HandleWorkspace::<u8>::open(&mut ws, HandleKind::Source).unwrap();
    /// let _ = guard.fail_capability(128);
    /// ```
    pub unsafe fn fail_capability(&mut self, ws_len: usize) -> Result<(), HandleError> {
        self.validate_active(self.kind)?;
        let layout = Self::layout();
        let handle_end = layout
            .payload_offset
            .checked_add(size_of::<ShlosiloHandle>())
            .ok_or(HandleError::Capacity)?;
        if ws_len < layout.total || ws_len < handle_end || ws_len > self.len {
            return Err(HandleError::Capacity);
        }
        let workspace = self.workspace_ptr();
        if !(workspace as usize)
            .checked_add(layout.payload_offset)
            .is_some_and(|payload| payload.is_multiple_of(align_of::<ShlosiloHandle>()))
        {
            return Err(HandleError::Alignment);
        }
        let old = self.take_payload();
        let _guard = CapabilityFailureGuard::new(self, ws_len);
        if let Some(old) = old {
            drop(old);
        }
        Ok(())
    }

    /// Zeroize the payload and make the workspace terminally poisoned. This is
    /// allowed while busy so a callback can fail closed.
    pub fn poison(&mut self) {
        let layout = Self::layout();
        if self.len < layout.total || self.header_if_identity().is_none() {
            return;
        }
        let old = self.take_payload();
        let _guard = PayloadDropGuard::new(self, HandleState::Poisoned);
        if let Some(old) = old {
            drop(old);
        }
    }

    fn validate_active(&self, kind: HandleKind) -> Result<(), HandleError> {
        if kind != self.kind {
            return Err(HandleError::KindMismatch);
        }
        let workspace = self.workspace_ptr();
        if workspace.is_null() {
            return Err(HandleError::NullWorkspace);
        }
        if !(workspace as usize).is_multiple_of(SHLOSILO_RNG_HANDLE_ALIGN) {
            return Err(HandleError::Alignment);
        }
        let layout = Self::layout();
        validate_layout_capacity(self.len, layout)?;
        if !(workspace as usize)
            .checked_add(layout.payload_offset)
            .is_some_and(|payload| payload.is_multiple_of(align_of::<T>()))
        {
            return Err(HandleError::Alignment);
        }

        let header = self.read_header();
        if header.magic != MAGIC {
            return Err(HandleError::BadMagic);
        }
        if header.kind != self.kind as u8 {
            return Err(HandleError::KindMismatch);
        }
        validate_occupied_state(header.state)?;
        if header.generation == u64::MAX {
            return Err(HandleError::Poisoned);
        }
        if header.generation != self.generation {
            return Err(HandleError::GenerationMismatch);
        }
        if header.reserved2 & BUSY_FLAG != 0 {
            return Err(HandleError::Reentry);
        }
        if header.payload_len as usize != size_of::<T>() {
            return Err(HandleError::BadMagic);
        }
        Ok(())
    }

    fn payload_ptr_unchecked(&mut self) -> *mut T {
        let offset = Self::layout().payload_offset;
        // SAFETY: callers establish capacity and alignment; the mutable guard owns the cell.
        unsafe { self.workspace_ptr().add(offset) as *mut T }
    }

    fn take_payload(&mut self) -> Option<T> {
        if !self.payload_initialized {
            return None;
        }
        let payload = self.payload_ptr_unchecked();
        // Clear ownership before any destructor can run. A panicking destructor
        // therefore cannot leave a live-looking flag that causes a double drop.
        self.payload_initialized = false;
        // SAFETY: the guard tracks a live T in this aligned, owned slot.
        Some(unsafe { ptr::read(payload) })
    }

    fn finish(&mut self, state: HandleState) -> Result<(), HandleError> {
        self.validate_active(self.kind)?;
        let old = self.take_payload();
        let _guard = PayloadDropGuard::new(self, state);
        if let Some(old) = old {
            drop(old);
        }
        Ok(())
    }

    fn workspace_ptr(&self) -> *mut u8 {
        self.ws.get() as *mut u8
    }

    fn read_header(&self) -> HandleHeader {
        // SAFETY: the guard retains an aligned allocation of at least HEADER_SIZE.
        unsafe { ptr::read(self.workspace_ptr().cast::<HandleHeader>()) }
    }

    fn write_header(&self, header: HandleHeader) {
        // SAFETY: the guard retains an aligned allocation of at least HEADER_SIZE.
        unsafe { ptr::write_volatile(self.workspace_ptr().cast::<HandleHeader>(), header) };
    }

    fn header_if_identity(&self) -> Option<HandleHeader> {
        if self.len < HEADER_SIZE {
            return None;
        }
        let header = self.read_header();
        if header.magic == MAGIC
            && header.kind == self.kind as u8
            && header.generation == self.generation
        {
            Some(header)
        } else {
            None
        }
    }
}

impl<T> Drop for HandleWorkspace<'_, T> {
    fn drop(&mut self) {
        self.clear_busy();
    }
}

/// Validate a raw handle workspace against the expected payload type `T`
/// without constructing a typed guard.
///
/// Validation binds the header to `size_of::<T>()`, `align_of::<T>()`, and the
/// full [`HandleWorkspace::<T>::layout`] capacity so a raw C-ABI caller cannot
/// validate one payload layout and then cast the workspace to another.
///
/// # Safety
///
/// `workspace` must point to a live, uniquely borrowed allocation of at least
/// `ws_len` bytes for the duration of the call. The caller must not mutate the
/// workspace concurrently. These checks establish header and typed-layout
/// validity, not pointer liveness.
pub unsafe fn validate_handle_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
) -> Result<(), HandleError> {
    unsafe {
        validate_handle_identity_raw::<T>(workspace, ws_len, kind, generation, false).map(|_| ())
    }
}

/// Validate typed handle identity while optionally permitting the busy bit.
///
/// Returns the frozen header value so busy helpers can update only `reserved2`
/// bit 0 without forming a reference into caller-owned workspace memory.
unsafe fn validate_handle_identity_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
    allow_busy: bool,
) -> Result<HandleHeader, HandleError> {
    if workspace.is_null() {
        return Err(HandleError::NullWorkspace);
    }
    if !(workspace as usize).is_multiple_of(SHLOSILO_RNG_HANDLE_ALIGN) {
        return Err(HandleError::Alignment);
    }
    if ws_len < HEADER_SIZE {
        return Err(HandleError::Capacity);
    }

    // SAFETY: the caller's safety contract establishes liveness and exclusivity;
    // null, alignment, and minimum length were checked above.
    let header = unsafe { ptr::read(workspace.cast::<HandleHeader>()) };
    if header.magic != MAGIC {
        return Err(HandleError::BadMagic);
    }
    if header.kind != kind as u8 {
        return Err(HandleError::KindMismatch);
    }
    validate_occupied_state(header.state)?;
    if header.generation == 0 {
        return Err(HandleError::GenerationMismatch);
    }
    if header.generation == u64::MAX {
        return Err(HandleError::Poisoned);
    }
    if header.generation != generation {
        return Err(HandleError::GenerationMismatch);
    }
    if !allow_busy && header.reserved2 & BUSY_FLAG != 0 {
        return Err(HandleError::Reentry);
    }
    let layout = HandleWorkspace::<T>::layout();
    validate_layout_capacity(ws_len, layout)?;
    if !(workspace as usize)
        .checked_add(layout.payload_offset)
        .is_some_and(|payload| payload.is_multiple_of(align_of::<T>()))
    {
        return Err(HandleError::Alignment);
    }
    if header.payload_len as usize != size_of::<T>() {
        return Err(HandleError::BadMagic);
    }
    Ok(header)
}

/// Set the busy/re-entry bit after typed raw validation.
///
/// Only `reserved2` bit 0 changes; every other header field and the payload are
/// preserved. A second set is rejected as [`HandleError::Reentry`].
///
/// # Safety
///
/// `workspace` must be live, uniquely borrowed, aligned, and at least `ws_len`
/// bytes for the whole call. `T` must match the initialized payload layout.
pub unsafe fn set_handle_busy_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
) -> Result<(), HandleError> {
    // SAFETY: the caller guarantees the raw workspace contract.
    let mut header =
        unsafe { validate_handle_identity_raw::<T>(workspace, ws_len, kind, generation, true)? };
    if header.reserved2 & BUSY_FLAG != 0 {
        return Err(HandleError::Reentry);
    }
    header.reserved2 |= BUSY_FLAG;
    // SAFETY: typed validation established alignment, capacity, and identity.
    unsafe { ptr::write_volatile(workspace.cast::<HandleHeader>(), header) };
    Ok(())
}

/// Clear the busy/re-entry bit after typed raw validation.
///
/// Only `reserved2` bit 0 changes; every other header field and the payload are
/// preserved. Clearing an already-clear bit is idempotent.
///
/// # Safety
///
/// `workspace` must be live, uniquely borrowed, aligned, and at least `ws_len`
/// bytes for the whole call. `T` must match the initialized payload layout.
pub unsafe fn clear_handle_busy_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
) -> Result<(), HandleError> {
    // SAFETY: the caller guarantees the raw workspace contract.
    let mut header =
        unsafe { validate_handle_identity_raw::<T>(workspace, ws_len, kind, generation, true)? };
    header.reserved2 &= !BUSY_FLAG;
    // SAFETY: typed validation established alignment, capacity, and identity.
    unsafe { ptr::write_volatile(workspace.cast::<HandleHeader>(), header) };
    Ok(())
}

/// Move a typed payload out of a raw handle workspace.
///
/// The payload is moved with `ptr::read`, the vacated bytes are volatile-wiped,
/// and the header transitions to [`HandleState::Consumed`]. The moved value is
/// not dropped. Every alias is rejected after the transition.
///
/// # Safety
///
/// `workspace` must be live, uniquely borrowed, aligned, and at least `ws_len`
/// bytes for the whole call. `T` must match the initialized payload layout and
/// the caller must not drop or otherwise access the vacated value.
pub unsafe fn take_handle_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
) -> Result<T, HandleError> {
    // SAFETY: the caller guarantees the raw workspace contract.
    unsafe { validate_handle_raw::<T>(workspace, ws_len, kind, generation)? };
    let layout = HandleWorkspace::<T>::layout();
    let payload = unsafe { workspace.add(layout.payload_offset).cast::<T>() };
    // SAFETY: validation established an aligned, live, initialized T slot and
    // the caller guarantees exclusive access for the whole operation.
    let moved = unsafe { ptr::read(payload) };
    // SAFETY: the slot remains live and is no longer owned by the workspace.
    unsafe { zeroize_payload_raw(workspace, layout) };
    // SAFETY: validation established header identity, alignment, and capacity.
    let mut header = unsafe { ptr::read(workspace.cast::<HandleHeader>()) };
    header.reserved2 = 0;
    header.state = HandleState::Consumed as u8;
    // SAFETY: the workspace remains live and uniquely borrowed.
    unsafe { ptr::write_volatile(workspace.cast::<HandleHeader>(), header) };
    Ok(moved)
}

/// Consume a raw handle workspace and drop its moved payload exactly once.
///
/// The header is transitioned before the destructor runs, so a panicking
/// destructor cannot make a retry double-drop the payload.
///
/// # Safety
///
/// `workspace` must be live, uniquely borrowed, aligned, and at least `ws_len`
/// bytes for the whole call. `T` must match the initialized payload layout.
pub unsafe fn consume_handle_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
) -> Result<(), HandleError> {
    // SAFETY: the caller guarantees the raw workspace contract; take performs
    // validation and transitions to Consumed before returning ownership.
    let moved = unsafe { take_handle_raw::<T>(workspace, ws_len, kind, generation)? };
    drop(moved);
    Ok(())
}

/// Close a pointer-to-handle out-slot, then validate and close its incoming handle.
///
/// The slot is set to NULL before any incoming-handle validation. On success the
/// payload is volatile-wiped and the workspace transitions to `Closed`.
///
/// # Safety
///
/// `slot` must be a writable pointer-to-pointer that does not overlap the
/// workspace. A non-NULL incoming handle must contain a live workspace pointer
/// valid for `ws_len` bytes, and `T` must match the stored payload layout. The
/// caller must ensure no live `T` requiring drop glue remains in the workspace;
/// this raw helper deliberately wipes bytes without running a payload destructor.
pub unsafe fn close_handle_slot<T>(
    slot: *mut *mut ShlosiloHandle,
    ws_len: usize,
    kind: HandleKind,
) -> Result<(), HandleError> {
    if slot.is_null() {
        return Err(HandleError::NullWorkspace);
    }
    // SAFETY: the caller guarantees a writable, non-overlapping slot.
    let handle_ptr = unsafe { *slot };
    // Clear first: even a stale, malformed, or NULL incoming handle must not
    // leave a non-NULL out-slot behind.
    unsafe { *slot = ptr::null_mut() };
    if handle_ptr.is_null() {
        return Err(HandleError::NullWorkspace);
    }
    if !(handle_ptr as usize).is_multiple_of(align_of::<ShlosiloHandle>()) {
        return Err(HandleError::NullWorkspace);
    }
    // SAFETY: the caller guarantees that the incoming handle pointer is live,
    // aligned, and uniquely borrowed for this call.
    let handle = unsafe { *handle_ptr };

    let workspace = handle.workspace.cast::<u8>();
    if workspace.is_null() {
        return Err(HandleError::NullWorkspace);
    }
    // SAFETY: the caller guarantees the incoming workspace allocation is live
    // and uniquely borrowed for this call; `T` binds the expected payload layout.
    unsafe { validate_handle_raw::<T>(workspace, ws_len, kind, handle.generation)? };

    let layout = HandleWorkspace::<T>::layout();
    // SAFETY: typed validation established capacity and alignment, and the
    // caller guarantees the allocation remains live and unaliased while wiped.
    unsafe { zeroize_payload_raw(workspace, layout) };
    // SAFETY: validation established the header identity and capacity.
    let mut header = unsafe { ptr::read(workspace.cast::<HandleHeader>()) };
    header.reserved2 = 0;
    header.state = HandleState::Closed as u8;
    unsafe { ptr::write_volatile(workspace.cast::<HandleHeader>(), header) };
    Ok(())
}

/// Close a C capability payload while preserving its inline handle value.
///
/// C opaque handles point at a `ShlosiloHandle` stored as the first field of a
/// `#[repr(C)]` payload. Preserving that non-secret value lets stale/consumed
/// aliases still validate the workspace header and report `Consumed`/`Closed`
/// instead of degenerating into a null-handle error. All bytes after the handle
/// through `ws_len` are volatile-wiped; no destructor is run.
///
/// # Safety
///
/// `slot` must be writable and non-overlapping. A non-NULL incoming handle must
/// be live and point into a workspace whose payload `T` starts with a
/// `ShlosiloHandle` field. `T` must not require a destructor for zeroization.
pub unsafe fn close_handle_capability_slot<T>(
    slot: *mut *mut ShlosiloHandle,
    ws_len: usize,
    kind: HandleKind,
) -> Result<(), HandleError> {
    if slot.is_null() {
        return Err(HandleError::NullWorkspace);
    }
    // SAFETY: the caller guarantees a writable, non-overlapping slot.
    let handle_ptr = unsafe { *slot };
    // Clear first: stale, malformed, and NULL incoming handles all leave NULL.
    unsafe { *slot = ptr::null_mut() };
    if handle_ptr.is_null() {
        return Err(HandleError::NullWorkspace);
    }
    if !(handle_ptr as usize).is_multiple_of(align_of::<ShlosiloHandle>()) {
        return Err(HandleError::NullWorkspace);
    }
    // SAFETY: the caller guarantees the incoming handle pointer is live.
    let handle = unsafe { *handle_ptr };
    // SAFETY: the caller guarantees the workspace allocation is live and `T`
    // matches the capability payload layout.
    unsafe {
        close_handle_capability_raw::<T>(
            handle.workspace.cast::<u8>(),
            ws_len,
            kind,
            handle.generation(),
        )
    }
}

/// Validate and close a capability workspace without touching an out-slot.
///
/// The inline handle value is preserved for alias diagnostics; every byte after
/// it through `ws_len` is volatile-wiped and the header becomes `Closed`.
///
/// # Safety
///
/// `workspace` must be live, uniquely borrowed, aligned, and at least `ws_len`
/// bytes. Payload `T` must start with a `ShlosiloHandle` field and be initialized.
pub unsafe fn close_handle_capability_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
) -> Result<(), HandleError> {
    // SAFETY: the caller guarantees the raw workspace contract.
    unsafe { validate_handle_raw::<T>(workspace, ws_len, kind, generation)? };
    let layout = HandleWorkspace::<T>::layout();
    // SAFETY: validation established capacity/alignment; wipe the full tail.
    unsafe { zeroize_payload_after_handle_raw(workspace, layout, ws_len) };
    // SAFETY: validation established header identity and capacity.
    let mut header = unsafe { ptr::read(workspace.cast::<HandleHeader>()) };
    header.reserved2 = 0;
    header.state = HandleState::Closed as u8;
    // SAFETY: the workspace remains live and uniquely borrowed.
    unsafe { ptr::write_volatile(workspace.cast::<HandleHeader>(), header) };
    Ok(())
}

/// Move a C capability payload out while preserving its inline handle value.
///
/// This is the capability-payload counterpart to [`take_handle_raw`]: the moved
/// value is not dropped, bytes after the first `ShlosiloHandle` are volatile-
/// wiped, and the workspace becomes `Consumed`. The preserved handle lets
/// aliases report the frozen consumed/stale-generation errors.
///
/// # Safety
///
/// `workspace` must be live, uniquely borrowed, aligned, and at least `ws_len`
/// bytes. Payload `T` must start with a `ShlosiloHandle` field and be initialized.
/// `T` must not borrow any byte in the workspace tail that this call wipes. If it
/// does, first rebind the payload to stable storage outside that tail; otherwise
/// the returned value would contain invalidated references. The caller must not
/// drop or otherwise access the vacated value.
pub unsafe fn take_handle_capability_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
) -> Result<T, HandleError> {
    // SAFETY: the caller guarantees the raw workspace contract.
    unsafe { validate_handle_raw::<T>(workspace, ws_len, kind, generation)? };
    let layout = HandleWorkspace::<T>::layout();
    let payload = unsafe { workspace.add(layout.payload_offset).cast::<T>() };
    // SAFETY: validation established an aligned, live, initialized T slot. The
    // capability contract pins a ShlosiloHandle as T's first field.
    let preserved_handle = unsafe { ptr::read(payload.cast::<ShlosiloHandle>()) };
    // SAFETY: the caller guarantees exclusive access for the whole operation.
    let moved = unsafe { ptr::read(payload) };
    // SAFETY: the slot remains live; wipe every byte after the inline handle.
    unsafe { zeroize_payload_after_handle_raw(workspace, layout, ws_len) };
    // SAFETY: the payload starts with an aligned ShlosiloHandle field.
    unsafe { ptr::write_volatile(payload.cast::<ShlosiloHandle>(), preserved_handle) };
    // SAFETY: validation established header identity, alignment, and capacity.
    let mut header = unsafe { ptr::read(workspace.cast::<HandleHeader>()) };
    header.reserved2 = 0;
    header.state = HandleState::Consumed as u8;
    unsafe { ptr::write_volatile(workspace.cast::<HandleHeader>(), header) };
    Ok(moved)
}

/// Discard a C capability payload, dropping it before the full-tail wipe.
///
/// This is the failure-path counterpart to [`take_handle_capability_raw`]. The
/// initialized payload is moved with `ptr::read` and dropped while every borrow
/// it contains is still valid. Only then does an unwind-safe guard preserve the
/// inline handle, volatile-wipe the complete validated tail, and transition the
/// header to [`HandleState::Consumed`]. No payload value is returned, so a
/// destructor can safely observe borrows into the workspace during destruction.
///
/// # Safety
///
/// `workspace` must be live, uniquely borrowed, aligned, and at least `ws_len`
/// bytes. Payload `T` must start with a `ShlosiloHandle` field and be initialized.
/// The caller must guarantee that no alias is used concurrently. A panicking
/// destructor still leaves the workspace consumed and fully wiped.
pub unsafe fn discard_handle_capability_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
) -> Result<(), HandleError> {
    // SAFETY: the caller guarantees the raw workspace contract.
    unsafe { validate_handle_raw::<T>(workspace, ws_len, kind, generation)? };
    let layout = HandleWorkspace::<T>::layout();
    let payload = unsafe { workspace.add(layout.payload_offset).cast::<T>() };
    // SAFETY: validation established an aligned, live, initialized T slot. The
    // capability contract pins a ShlosiloHandle as T's first field.
    let moved = unsafe { ptr::read(payload) };
    let _guard = CapabilityConsumeGuard::new(workspace, layout, ws_len, generation);
    drop(moved);
    Ok(())
}

/// Consume a C capability payload and drop its moved value exactly once.
///
/// The payload is dropped before the full-tail wipe, so payloads that borrow the
/// tail remain valid through destruction. The header is transitioned by an
/// unwind-safe guard after the destructor starts.
///
/// # Safety
///
/// Same workspace/payload contract as [`discard_handle_capability_raw`].
pub unsafe fn consume_handle_capability_raw<T>(
    workspace: *mut u8,
    ws_len: usize,
    kind: HandleKind,
    generation: u64,
) -> Result<(), HandleError> {
    // SAFETY: the caller guarantees the capability payload contract; discard
    // drops before wiping and guards cleanup against destructor panic.
    unsafe { discard_handle_capability_raw::<T>(workspace, ws_len, kind, generation) }
}

fn align_up(value: usize, align: usize) -> usize {
    let padded = value.saturating_add(align - 1);
    padded & !(align - 1)
}

fn validate_layout_capacity(ws_len: usize, layout: WorkspaceLayout) -> Result<(), HandleError> {
    if layout.payload_offset > ws_len || layout.total > ws_len {
        Err(HandleError::Capacity)
    } else {
        Ok(())
    }
}

fn is_zero_header(header: &HandleHeader) -> bool {
    header.magic == 0
        && header.state == HandleState::Empty as u8
        && header.kind == 0
        && header.reserved == 0
        && header.generation == 0
        && header.payload_len == 0
        && header.reserved2 == 0
}

fn validate_occupied_state(state: u8) -> Result<(), HandleError> {
    match state {
        state if state == HandleState::Occupied as u8 => Ok(()),
        state if state == HandleState::Consumed as u8 => Err(HandleError::Consumed),
        state if state == HandleState::Closed as u8 => Err(HandleError::Closed),
        state if state == HandleState::Failed as u8 => Err(HandleError::Failed),
        state if state == HandleState::Poisoned as u8 => Err(HandleError::Poisoned),
        _ => Err(HandleError::BadMagic),
    }
}

unsafe fn zeroize_payload_raw(workspace: *mut u8, layout: WorkspaceLayout) {
    let len = layout.total - layout.payload_offset;
    let mut cursor = unsafe { workspace.add(layout.payload_offset) };
    for _ in 0..len {
        // SAFETY: the caller validated the allocation, alignment, and layout.
        unsafe { ptr::write_volatile(cursor, 0) };
        cursor = unsafe { cursor.add(1) };
    }
    compiler_fence(Ordering::SeqCst);
}

unsafe fn zeroize_payload_after_handle_raw(
    workspace: *mut u8,
    layout: WorkspaceLayout,
    ws_len: usize,
) {
    let start = layout
        .payload_offset
        .saturating_add(size_of::<ShlosiloHandle>());
    let len = ws_len.saturating_sub(start);
    let mut cursor = unsafe { workspace.add(start) };
    for _ in 0..len {
        // SAFETY: the caller validated the allocation, alignment, and layout.
        unsafe { ptr::write_volatile(cursor, 0) };
        cursor = unsafe { cursor.add(1) };
    }
    compiler_fence(Ordering::SeqCst);
}
