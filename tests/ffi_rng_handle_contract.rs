//! Contract tests for the generic, ABA-safe RNG handle workspace.

use core::mem::{align_of, size_of};
use shlosilo::ffi::rng_handle::{
    close_handle_slot, validate_handle_raw, HandleError, HandleKind, HandleState, HandleWorkspace,
    ShlosiloHandle, WorkspaceLayout, SHLOSILO_RNG_HANDLE_ALIGN,
};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};

const MAGIC: u32 = 0x5348_4c53;
const BUSY: u32 = 1;
const WORKSPACE_LEN: usize = 128;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TestPayload {
    bytes: [u8; 32],
    marker: u64,
}

#[repr(C, align(16))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Aligned16Payload([u8; 32]);

#[repr(align(16))]
struct Aligned16Workspace([u8; WORKSPACE_LEN]);

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TestHeader {
    magic: u32,
    state: u8,
    kind: u8,
    reserved: u16,
    generation: u64,
    payload_len: u32,
    reserved2: u32,
}

#[repr(C)]
struct TestHandle {
    workspace: *mut u8,
    generation: u64,
}

static CLOSE_PANIC_DROPS: AtomicUsize = AtomicUsize::new(0);
static WRITE_PANIC_DROPS: AtomicUsize = AtomicUsize::new(0);
static WRITE_REPLACEMENT_DROPS: AtomicUsize = AtomicUsize::new(0);
static POISON_PANIC_DROPS: AtomicUsize = AtomicUsize::new(0);

struct PanicPayload {
    allocation: Option<Box<[u8; 32]>>,
    drops: &'static AtomicUsize,
    panic_on_drop: bool,
    marker: u64,
}

impl PanicPayload {
    fn new(drops: &'static AtomicUsize, panic_on_drop: bool, marker: u64) -> Self {
        Self {
            allocation: Some(Box::new([0x5a; 32])),
            drops,
            panic_on_drop,
            marker,
        }
    }
}

impl Drop for PanicPayload {
    fn drop(&mut self) {
        let _ = self.marker;
        self.drops.fetch_add(1, Ordering::SeqCst);
        drop(self.allocation.take());
        if self.panic_on_drop {
            panic!("intentional payload destructor panic");
        }
    }
}

#[repr(align(8))]
struct Workspace([u8; WORKSPACE_LEN]);

impl Workspace {
    fn zeroed() -> Self {
        Self([0; WORKSPACE_LEN])
    }
}

fn layout() -> WorkspaceLayout {
    HandleWorkspace::<TestPayload>::layout()
}

fn open(ws: &mut [u8]) -> HandleWorkspace<'_, TestPayload> {
    HandleWorkspace::open(ws, HandleKind::Source).expect("valid source workspace")
}

fn payload_bytes_for<T>(ws: &[u8]) -> &[u8] {
    let layout = HandleWorkspace::<T>::layout();
    &ws[layout.payload_offset..layout.payload_offset + size_of::<T>()]
}

fn payload_bytes(ws: &[u8]) -> &[u8] {
    payload_bytes_for::<TestPayload>(ws)
}

fn payload_bytes_mut_for<T>(ws: &mut [u8]) -> &mut [u8] {
    let layout = HandleWorkspace::<T>::layout();
    &mut ws[layout.payload_offset..layout.payload_offset + size_of::<T>()]
}

fn assert_payload_nonzero(ws: &mut HandleWorkspace<'_, TestPayload>) {
    // SAFETY: each caller initializes the payload with payload_write first.
    let payload = unsafe { ws.payload_mut().unwrap() };
    assert!(payload.bytes.iter().any(|byte| *byte != 0) || payload.marker != 0);
}

unsafe fn read_header(ws: &[u8]) -> TestHeader {
    assert!(ws.len() >= size_of::<TestHeader>());
    // SAFETY: the caller keeps the workspace live for this read. Unaligned access
    // also makes this test helper safe for the rejection fixtures.
    unsafe { core::ptr::read_unaligned(ws.as_ptr().cast::<TestHeader>()) }
}

unsafe fn write_header(ws: &mut [u8], header: TestHeader) {
    assert!(ws.len() >= size_of::<TestHeader>());
    // SAFETY: the caller keeps the workspace live and uniquely borrowed here.
    unsafe { core::ptr::write_unaligned(ws.as_mut_ptr().cast::<TestHeader>(), header) }
}

fn assert_reopen_stales_alias(terminal: HandleState, expected_after_transition: HandleError) {
    let mut storage = Workspace::zeroed();
    let old = {
        let mut ws = open(&mut storage.0);
        let handle = ws.handle();
        match terminal {
            HandleState::Closed => ws.close().unwrap(),
            HandleState::Consumed => ws.consume().unwrap(),
            HandleState::Failed => ws.fail().unwrap(),
            other => panic!("unexpected terminal fixture state: {other:?}"),
        }
        assert_eq!(
            ws.validate(handle, HandleKind::Source),
            Err(expected_after_transition)
        );
        handle
    };

    let mut ws = open(&mut storage.0);
    let fresh = ws.handle();
    assert_eq!(fresh.generation(), 2);
    assert_eq!(
        ws.validate(old, HandleKind::Source),
        Err(HandleError::GenerationMismatch)
    );
    drop(ws);
    assert_eq!(unsafe { read_header(&storage.0) }.generation, 2);
}

#[test]
fn header_layout_is_24_bytes_and_payload_is_aligned() {
    let header = unsafe { read_header(&Workspace::zeroed().0) };
    assert_eq!(size_of::<TestHeader>(), 24);
    assert_eq!(align_of::<TestHeader>(), SHLOSILO_RNG_HANDLE_ALIGN);
    assert_eq!(header.magic, 0);
    assert_eq!(header.state, HandleState::Empty as u8);

    let layout = layout();
    assert_eq!(align_of::<TestPayload>(), 8);
    assert_eq!(layout.payload_offset, 24);
    assert_eq!(layout.payload_offset % align_of::<TestPayload>(), 0);
    assert_eq!(
        layout.total,
        layout.payload_offset + size_of::<TestPayload>()
    );
}

#[test]
fn handle_value_has_frozen_c_layout() {
    assert_eq!(size_of::<ShlosiloHandle>(), size_of::<TestHandle>());
    assert_eq!(align_of::<ShlosiloHandle>(), align_of::<TestHandle>());
}

#[test]
fn zero_workspace_opens_at_generation_one_with_handle_inside() {
    let mut storage = Workspace::zeroed();
    let start = storage.0.as_ptr() as usize;
    let end = start + storage.0.len();
    let mut ws = open(&mut storage.0);
    let handle = ws.handle();
    assert_eq!(handle.generation(), 1);
    assert!((start..end).contains(&(handle.workspace_ptr() as usize)));
    assert_eq!(ws.validate(handle, HandleKind::Source), Ok(()));
    drop(ws);

    let header = unsafe { read_header(&storage.0) };
    assert_eq!(header.magic, MAGIC);
    assert_eq!(header.state, HandleState::Occupied as u8);
    assert_eq!(header.kind, HandleKind::Source as u8);
    assert_eq!(header.generation, 1);
    assert_eq!(header.payload_len as usize, size_of::<TestPayload>());
    assert_eq!(header.reserved2, 0);
}

#[test]
fn safe_validation_rejects_handle_from_another_workspace() {
    let mut storage_a = Workspace::zeroed();
    let mut storage_b = Workspace::zeroed();
    let mut guard_a = open(&mut storage_a.0);
    let mut guard_b = open(&mut storage_b.0);
    let handle_a = guard_a.handle();
    let handle_b = guard_b.handle();
    assert_eq!(handle_a.generation(), 1);
    assert_eq!(handle_b.generation(), 1);
    assert_eq!(
        guard_a.validate(handle_b, HandleKind::Source),
        Err(HandleError::GenerationMismatch)
    );
}

#[test]
fn copied_handle_alias_rejects_after_consume() {
    let mut storage = Workspace::zeroed();
    let mut ws = open(&mut storage.0);
    let first = ws.handle();
    let alias = first;
    assert_eq!(ws.validate(alias, HandleKind::Source), Ok(()));
    ws.consume().unwrap();
    assert_eq!(
        ws.validate(first, HandleKind::Source),
        Err(HandleError::Consumed)
    );
    assert_eq!(
        ws.validate(alias, HandleKind::Source),
        Err(HandleError::Consumed)
    );
    assert_eq!(ws.consume(), Err(HandleError::Consumed));
}

#[test]
fn closed_workspace_reuse_increments_generation_and_stales_alias() {
    assert_reopen_stales_alias(HandleState::Closed, HandleError::Closed);
}

#[test]
fn consumed_workspace_reuse_increments_generation_and_stales_alias() {
    assert_reopen_stales_alias(HandleState::Consumed, HandleError::Consumed);
}

#[test]
fn failed_workspace_reuse_increments_generation_and_stales_alias() {
    assert_reopen_stales_alias(HandleState::Failed, HandleError::Failed);
}

#[test]
fn occupied_workspace_rejects_second_open() {
    let mut storage = Workspace::zeroed();
    let handle = {
        let mut ws = open(&mut storage.0);
        ws.handle()
    };
    assert_eq!(
        HandleWorkspace::<TestPayload>::open(&mut storage.0, HandleKind::Source).err(),
        Some(HandleError::Occupied)
    );
    assert_eq!(
        unsafe { read_header(&storage.0) }.generation,
        handle.generation()
    );
}

#[test]
fn kind_mismatch_rejects_validation_and_reopen() {
    let mut storage = Workspace::zeroed();
    let old = {
        let mut ws = open(&mut storage.0);
        let handle = ws.handle();
        assert_eq!(
            ws.validate(handle, HandleKind::RequestEntropy),
            Err(HandleError::KindMismatch)
        );
        ws.close().unwrap();
        handle
    };
    assert_eq!(
        HandleWorkspace::<TestPayload>::open(&mut storage.0, HandleKind::RequestEntropy).err(),
        Some(HandleError::KindMismatch)
    );
    assert_eq!(
        unsafe { read_header(&storage.0) }.generation,
        old.generation()
    );
}

#[test]
fn generation_overflow_poisons_without_wrap() {
    let mut storage = Workspace::zeroed();
    {
        let mut ws = open(&mut storage.0);
        ws.close().unwrap();
    }
    let mut header = unsafe { read_header(&storage.0) };
    header.generation = u64::MAX;
    unsafe { write_header(&mut storage.0, header) };
    payload_bytes_mut_for::<TestPayload>(&mut storage.0).fill(0xa5);
    assert!(payload_bytes(&storage.0).iter().any(|byte| *byte != 0));

    assert_eq!(
        HandleWorkspace::<TestPayload>::open(&mut storage.0, HandleKind::Source).err(),
        Some(HandleError::Poisoned)
    );
    let poisoned = unsafe { read_header(&storage.0) };
    assert_eq!(poisoned.generation, u64::MAX);
    assert_eq!(poisoned.state, HandleState::Poisoned as u8);
    assert!(payload_bytes(&storage.0).iter().all(|byte| *byte == 0));
    assert_eq!(
        HandleWorkspace::<TestPayload>::open(&mut storage.0, HandleKind::Source).err(),
        Some(HandleError::Poisoned)
    );
}

#[test]
fn generation_max_is_terminal_and_never_issued() {
    let mut storage = Workspace::zeroed();
    {
        let mut ws = open(&mut storage.0);
        ws.close().unwrap();
    }
    let mut header = unsafe { read_header(&storage.0) };
    header.generation = u64::MAX - 1;
    unsafe { write_header(&mut storage.0, header) };
    payload_bytes_mut_for::<TestPayload>(&mut storage.0).fill(0x3c);
    assert!(payload_bytes(&storage.0).iter().any(|byte| *byte != 0));

    assert_eq!(
        HandleWorkspace::<TestPayload>::open(&mut storage.0, HandleKind::Source).err(),
        Some(HandleError::Poisoned)
    );
    let poisoned = unsafe { read_header(&storage.0) };
    assert_eq!(poisoned.generation, u64::MAX);
    assert_eq!(poisoned.state, HandleState::Poisoned as u8);
    assert!(payload_bytes(&storage.0).iter().all(|byte| *byte == 0));
}

#[test]
fn nonzero_header_with_zero_generation_is_rejected() {
    let mut storage = Workspace::zeroed();
    {
        let mut ws = open(&mut storage.0);
        ws.close().unwrap();
    }
    let mut header = unsafe { read_header(&storage.0) };
    header.generation = 0;
    unsafe { write_header(&mut storage.0, header) };

    assert_eq!(
        HandleWorkspace::<TestPayload>::open(&mut storage.0, HandleKind::Source).err(),
        Some(HandleError::GenerationMismatch)
    );
    let unchanged = unsafe { read_header(&storage.0) };
    assert_eq!(unchanged.generation, 0);
    assert_eq!(unchanged.state, HandleState::Closed as u8);
}

#[test]
fn safe_open_rejects_misaligned_over_aligned_payload() {
    let mut storage = Aligned16Workspace([0; WORKSPACE_LEN]);
    let ws = &mut storage.0[8..];
    let layout = HandleWorkspace::<Aligned16Payload>::layout();
    assert_eq!(ws.as_ptr() as usize % SHLOSILO_RNG_HANDLE_ALIGN, 0);
    assert_eq!(
        (ws.as_ptr() as usize + layout.payload_offset) % align_of::<Aligned16Payload>(),
        8
    );
    assert_eq!(
        HandleWorkspace::<Aligned16Payload>::open(ws, HandleKind::Source).err(),
        Some(HandleError::Alignment)
    );
}

#[test]
fn misaligned_workspace_rejects() {
    let mut storage = Workspace::zeroed();
    let layout = layout();
    // SAFETY: the sub-slice stays inside the live allocation and is uniquely borrowed.
    let misaligned = unsafe { storage.0.as_mut_ptr().add(1) };
    assert_eq!(misaligned as usize % SHLOSILO_RNG_HANDLE_ALIGN, 1);
    let ws = unsafe { core::slice::from_raw_parts_mut(misaligned, layout.total) };
    assert_eq!(
        HandleWorkspace::<TestPayload>::open(ws, HandleKind::Source).err(),
        Some(HandleError::Alignment)
    );
}

#[test]
fn short_workspace_rejects() {
    let mut storage = Workspace::zeroed();
    let layout = layout();
    assert!(layout.total > size_of::<TestHeader>());
    assert_eq!(
        HandleWorkspace::<TestPayload>::open(
            &mut storage.0[..layout.total - 1],
            HandleKind::Source
        )
        .err(),
        Some(HandleError::Capacity)
    );
}

#[test]
fn bad_magic_rejects() {
    let mut storage = Workspace([0xa5; WORKSPACE_LEN]);
    assert_eq!(
        HandleWorkspace::<TestPayload>::open(&mut storage.0, HandleKind::Source).err(),
        Some(HandleError::BadMagic)
    );
}

#[test]
fn busy_flag_blocks_reentry_and_clears() {
    let mut storage = Workspace::zeroed();
    let mut ws = open(&mut storage.0);
    let handle = ws.handle();
    ws.mark_busy().unwrap();
    assert_eq!(ws.mark_busy(), Err(HandleError::Reentry));
    assert_eq!(
        ws.validate(handle, HandleKind::Source),
        Err(HandleError::Reentry)
    );
    assert!(ws.payload_ptr().is_null());
    assert_eq!(ws.consume(), Err(HandleError::Reentry));
    ws.clear_busy();
    assert_eq!(ws.validate(handle, HandleKind::Source), Ok(()));
    ws.mark_busy().unwrap();
    ws.clear_busy();
    ws.consume().unwrap();
    drop(ws);
    assert_eq!(unsafe { read_header(&storage.0) }.reserved2 & BUSY, 0);
}

#[test]
fn dropping_busy_guard_clears_busy_flag() {
    let mut storage = Workspace::zeroed();
    {
        let mut ws = open(&mut storage.0);
        ws.mark_busy().unwrap();
    }
    assert_eq!(unsafe { read_header(&storage.0) }.reserved2 & BUSY, 0);
}

#[test]
fn raw_busy_reentry_rejects_and_preserves_payload() {
    let mut storage = Workspace::zeroed();
    let ws_len = storage.0.len();
    let mut ws = open(&mut storage.0);
    ws.payload_write(TestPayload {
        bytes: [0x7b; 32],
        marker: 0x0bad_c0de_1234_5678,
    })
    .unwrap();
    let payload_ptr = ws.payload_ptr();
    // SAFETY: payload_write initialized this slot and the guard is not busy yet.
    let sentinel =
        unsafe { core::slice::from_raw_parts(payload_ptr.cast::<u8>(), size_of::<TestPayload>()) }
            .to_vec();
    ws.mark_busy().unwrap();
    let mut handle = ws.handle();

    // SAFETY: the handle points at the live, busy workspace.
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(
                handle.workspace_ptr(),
                ws_len,
                HandleKind::Source,
                handle.generation(),
            )
        },
        Err(HandleError::Reentry)
    );
    let mut slot: *mut ShlosiloHandle = &mut handle;
    assert!(!slot.is_null());
    // SAFETY: close rejects before writing; slot and workspace are live.
    assert_eq!(
        unsafe { close_handle_slot::<TestPayload>(&mut slot, ws_len, HandleKind::Source) },
        Err(HandleError::Reentry)
    );
    assert!(slot.is_null(), "busy close must clear the out-slot");
    // SAFETY: the rejected close did not mutate the payload; read it through
    // the same interior-mutable workspace pointer.
    let preserved = unsafe {
        core::slice::from_raw_parts(
            handle.workspace_ptr().add(layout().payload_offset),
            size_of::<TestPayload>(),
        )
    };
    assert_eq!(preserved, sentinel.as_slice());

    ws.clear_busy();
    drop(ws);
    let mut retry_slot: *mut ShlosiloHandle = &mut handle;
    assert!(!retry_slot.is_null());
    // SAFETY: busy is cleared and the workspace is live and unaliased.
    unsafe {
        close_handle_slot::<TestPayload>(&mut retry_slot, storage.0.len(), HandleKind::Source)
            .unwrap();
    }
    assert!(retry_slot.is_null());
    assert!(payload_bytes(&storage.0).iter().all(|byte| *byte == 0));
}

#[test]
fn close_zeroizes_payload_before_closed_state() {
    let mut storage = Workspace::zeroed();
    let mut ws = open(&mut storage.0);
    ws.payload_write(TestPayload {
        bytes: [0xa5; 32],
        marker: 0x1122_3344_5566_7788,
    })
    .unwrap();
    assert_payload_nonzero(&mut ws);
    let handle = ws.handle();
    ws.close().unwrap();
    assert_eq!(
        ws.validate(handle, HandleKind::Source),
        Err(HandleError::Closed)
    );
    drop(ws);
    assert!(payload_bytes(&storage.0).iter().all(|byte| *byte == 0));
    assert_eq!(
        unsafe { read_header(&storage.0) }.state,
        HandleState::Closed as u8
    );
}

#[test]
fn consume_zeroizes_payload_before_consumed_state() {
    let mut storage = Workspace::zeroed();
    let mut ws = open(&mut storage.0);
    ws.payload_write(TestPayload {
        bytes: [0x5a; 32],
        marker: 0x8877_6655_4433_2211,
    })
    .unwrap();
    assert_payload_nonzero(&mut ws);
    let handle = ws.handle();
    ws.consume().unwrap();
    assert_eq!(
        ws.validate(handle, HandleKind::Source),
        Err(HandleError::Consumed)
    );
    drop(ws);
    assert!(payload_bytes(&storage.0).iter().all(|byte| *byte == 0));
    assert_eq!(
        unsafe { read_header(&storage.0) }.state,
        HandleState::Consumed as u8
    );
}

#[test]
fn fail_zeroizes_payload_before_failed_state() {
    let mut storage = Workspace::zeroed();
    let mut ws = open(&mut storage.0);
    ws.payload_write(TestPayload {
        bytes: [0x3c; 32],
        marker: 0x00ff_00ff_00ff_00ff,
    })
    .unwrap();
    assert_payload_nonzero(&mut ws);
    let handle = ws.handle();
    ws.fail().unwrap();
    assert_eq!(
        ws.validate(handle, HandleKind::Source),
        Err(HandleError::Failed)
    );
    drop(ws);
    assert!(payload_bytes(&storage.0).iter().all(|byte| *byte == 0));
    assert_eq!(
        unsafe { read_header(&storage.0) }.state,
        HandleState::Failed as u8
    );
}

#[test]
fn poison_zeroizes_payload_and_is_terminal() {
    let mut storage = Workspace::zeroed();
    let mut ws = open(&mut storage.0);
    ws.payload_write(TestPayload {
        bytes: [0xc3; 32],
        marker: 0xaaaa_bbbb_cccc_dddd,
    })
    .unwrap();
    assert_payload_nonzero(&mut ws);
    let handle = ws.handle();
    ws.mark_busy().unwrap();
    ws.poison();
    assert_eq!(
        ws.validate(handle, HandleKind::Source),
        Err(HandleError::Poisoned)
    );
    drop(ws);
    assert!(payload_bytes(&storage.0).iter().all(|byte| *byte == 0));
    let header = unsafe { read_header(&storage.0) };
    assert_eq!(header.state, HandleState::Poisoned as u8);
    assert_eq!(header.generation, 1);
    assert_eq!(header.reserved2 & BUSY, 0);
    assert_eq!(
        HandleWorkspace::<TestPayload>::open(&mut storage.0, HandleKind::Source).err(),
        Some(HandleError::Poisoned)
    );
}

#[test]
fn payload_requires_initialization_and_write_roundtrips() {
    let mut storage = Workspace::zeroed();
    let mut ws = open(&mut storage.0);
    assert_eq!(
        unsafe { ws.payload_mut() }.unwrap_err(),
        HandleError::UninitializedPayload
    );
    ws.payload_write(TestPayload {
        bytes: [0x11; 32],
        marker: 0x2222_3333_4444_5555,
    })
    .unwrap();
    let ptr = ws.payload_ptr();
    assert!(!ptr.is_null());
    assert_eq!(ptr as usize % align_of::<TestPayload>(), 0);
    // SAFETY: payload_write initialized this slot and the guard uniquely owns it.
    let payload = unsafe { ws.payload_mut().unwrap() };
    assert_eq!(payload.bytes, [0x11; 32]);
    assert_eq!(payload.marker, 0x2222_3333_4444_5555);
    payload.marker = 0x9999_8888_7777_6666;
    ws.consume().unwrap();
    assert_eq!(
        ws.payload_write(TestPayload {
            bytes: [0; 32],
            marker: 0,
        }),
        Err(HandleError::Consumed)
    );
}

#[test]
fn close_panicking_destructor_is_terminal_and_wiped() {
    let mut storage = Workspace::zeroed();
    let mut ws = HandleWorkspace::<PanicPayload>::open(&mut storage.0, HandleKind::Source).unwrap();
    ws.payload_write(PanicPayload::new(&CLOSE_PANIC_DROPS, true, 0x1111))
        .unwrap();
    let handle = ws.handle();

    assert!(catch_unwind(AssertUnwindSafe(|| ws.close())).is_err());
    assert_eq!(CLOSE_PANIC_DROPS.load(Ordering::SeqCst), 1);
    assert_eq!(
        ws.validate(handle, HandleKind::Source),
        Err(HandleError::Closed)
    );
    assert_eq!(ws.close(), Err(HandleError::Closed));
    assert_eq!(CLOSE_PANIC_DROPS.load(Ordering::SeqCst), 1);
    drop(ws);
    assert!(payload_bytes_for::<PanicPayload>(&storage.0)
        .iter()
        .all(|byte| *byte == 0));
    assert_eq!(
        unsafe { read_header(&storage.0) }.state,
        HandleState::Closed as u8
    );
}

#[test]
fn payload_write_panicking_replacement_is_failed_and_wiped() {
    let mut storage = Workspace::zeroed();
    let mut ws = HandleWorkspace::<PanicPayload>::open(&mut storage.0, HandleKind::Source).unwrap();
    ws.payload_write(PanicPayload::new(&WRITE_PANIC_DROPS, true, 0x2222))
        .unwrap();
    let handle = ws.handle();
    let replacement = PanicPayload::new(&WRITE_REPLACEMENT_DROPS, false, 0x3333);

    assert!(catch_unwind(AssertUnwindSafe(|| ws.payload_write(replacement))).is_err());
    assert_eq!(WRITE_PANIC_DROPS.load(Ordering::SeqCst), 1);
    assert_eq!(
        ws.validate(handle, HandleKind::Source),
        Err(HandleError::Failed)
    );
    assert_eq!(
        ws.payload_write(PanicPayload::new(&WRITE_REPLACEMENT_DROPS, false, 0x4444)),
        Err(HandleError::Failed)
    );
    assert_eq!(WRITE_PANIC_DROPS.load(Ordering::SeqCst), 1);
    assert_eq!(WRITE_REPLACEMENT_DROPS.load(Ordering::SeqCst), 2);
    drop(ws);
    assert!(payload_bytes_for::<PanicPayload>(&storage.0)
        .iter()
        .all(|byte| *byte == 0));
    assert_eq!(
        unsafe { read_header(&storage.0) }.state,
        HandleState::Failed as u8
    );
}

#[test]
fn poison_panicking_destructor_is_terminal_and_wiped() {
    let mut storage = Workspace::zeroed();
    let mut ws = HandleWorkspace::<PanicPayload>::open(&mut storage.0, HandleKind::Source).unwrap();
    ws.payload_write(PanicPayload::new(&POISON_PANIC_DROPS, true, 0x5555))
        .unwrap();
    let handle = ws.handle();

    assert!(catch_unwind(AssertUnwindSafe(|| ws.poison())).is_err());
    assert_eq!(POISON_PANIC_DROPS.load(Ordering::SeqCst), 1);
    assert_eq!(
        ws.validate(handle, HandleKind::Source),
        Err(HandleError::Poisoned)
    );
    ws.poison();
    assert_eq!(POISON_PANIC_DROPS.load(Ordering::SeqCst), 1);
    drop(ws);
    assert!(payload_bytes_for::<PanicPayload>(&storage.0)
        .iter()
        .all(|byte| *byte == 0));
    assert_eq!(
        unsafe { read_header(&storage.0) }.state,
        HandleState::Poisoned as u8
    );
}

#[test]
fn raw_validation_rejects_kind_mismatch() {
    let mut storage = Workspace::zeroed();
    let handle = {
        let mut ws = open(&mut storage.0);
        ws.handle()
    };
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(
                handle.workspace_ptr(),
                storage.0.len(),
                HandleKind::RequestEntropy,
                handle.generation(),
            )
        },
        Err(HandleError::KindMismatch)
    );
}

#[test]
fn raw_validation_rejects_generation_zero() {
    let mut storage = Workspace::zeroed();
    let handle = {
        let mut ws = open(&mut storage.0);
        ws.handle()
    };
    let mut header = unsafe { read_header(&storage.0) };
    header.generation = 0;
    unsafe { write_header(&mut storage.0, header) };
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(
                handle.workspace_ptr(),
                storage.0.len(),
                HandleKind::Source,
                0,
            )
        },
        Err(HandleError::GenerationMismatch)
    );
}

#[test]
fn raw_validation_rejects_stale_generation() {
    let mut storage = Workspace::zeroed();
    let handle = {
        let mut ws = open(&mut storage.0);
        ws.handle()
    };
    let mut header = unsafe { read_header(&storage.0) };
    header.generation = 2;
    unsafe { write_header(&mut storage.0, header) };

    // SAFETY: the workspace is live, aligned, and uniquely borrowed for this call.
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(
                handle.workspace_ptr(),
                storage.0.len(),
                HandleKind::Source,
                handle.generation(),
            )
        },
        Err(HandleError::GenerationMismatch)
    );
}

#[test]
fn raw_validation_rejects_max_generation() {
    let mut storage = Workspace::zeroed();
    let handle = {
        let mut ws = open(&mut storage.0);
        ws.handle()
    };
    let mut header = unsafe { read_header(&storage.0) };
    header.generation = u64::MAX;
    unsafe { write_header(&mut storage.0, header) };

    // SAFETY: the workspace is live, aligned, and uniquely borrowed for this call.
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(
                handle.workspace_ptr(),
                storage.0.len(),
                HandleKind::Source,
                u64::MAX,
            )
        },
        Err(HandleError::Poisoned)
    );
}

#[test]
fn safe_validation_rejects_max_generation() {
    let mut storage = Workspace::zeroed();
    let mut ws = open(&mut storage.0);
    let handle = ws.handle();
    // Deliberate unsafe corruption fixture: no payload borrow is live, and the
    // write targets only the header generation field.
    unsafe {
        handle
            .workspace_ptr()
            .add(core::mem::offset_of!(TestHeader, generation))
            .cast::<u64>()
            .write_volatile(u64::MAX);
    }
    assert_eq!(
        ws.validate(handle, HandleKind::Source),
        Err(HandleError::Poisoned)
    );
}

#[test]
fn close_helper_clears_non_null_slot_on_max_generation() {
    let mut storage = Workspace::zeroed();
    let mut handle = {
        let mut ws = open(&mut storage.0);
        ws.handle()
    };
    let mut header = unsafe { read_header(&storage.0) };
    header.generation = u64::MAX;
    unsafe { write_header(&mut storage.0, header) };

    let mut slot: *mut ShlosiloHandle = &mut handle;
    assert!(!slot.is_null());
    // SAFETY: slot and the workspace are live; the header generation is terminal.
    assert_eq!(
        unsafe { close_handle_slot::<TestPayload>(&mut slot, storage.0.len(), HandleKind::Source) },
        Err(HandleError::Poisoned)
    );
    assert!(
        slot.is_null(),
        "max-generation close must clear the out-slot"
    );
}

#[test]
fn raw_validation_rejects_null_misaligned_and_short_workspaces() {
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(
                core::ptr::null_mut(),
                WORKSPACE_LEN,
                HandleKind::Source,
                1,
            )
        },
        Err(HandleError::NullWorkspace)
    );

    let mut storage = Workspace::zeroed();
    let misaligned = unsafe { storage.0.as_mut_ptr().add(1) };
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(misaligned, WORKSPACE_LEN - 1, HandleKind::Source, 1)
        },
        Err(HandleError::Alignment)
    );
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(
                storage.0.as_mut_ptr(),
                size_of::<TestHeader>() - 1,
                HandleKind::Source,
                1,
            )
        },
        Err(HandleError::Capacity)
    );
}

#[test]
fn raw_validation_rejects_typed_layout_capacity() {
    let mut storage = Workspace::zeroed();
    let handle = {
        let mut ws = open(&mut storage.0);
        ws.payload_write(TestPayload {
            bytes: [0x4d; 32],
            marker: 0x1357_9bdf_2468_ace0,
        })
        .unwrap();
        ws.handle()
    };
    let sentinel = payload_bytes(&storage.0).to_vec();
    let short_len = layout().total - 1;
    assert!(short_len >= size_of::<TestHeader>());
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(
                handle.workspace_ptr(),
                short_len,
                HandleKind::Source,
                handle.generation(),
            )
        },
        Err(HandleError::Capacity)
    );
    assert_eq!(payload_bytes(&storage.0), sentinel.as_slice());
}

#[test]
fn close_helper_rejects_typed_layout_capacity_and_preserves_payload() {
    let mut storage = Workspace::zeroed();
    let mut handle = {
        let mut ws = open(&mut storage.0);
        ws.payload_write(TestPayload {
            bytes: [0x6b; 32],
            marker: 0x0f1e_2d3c_4b5a_6978,
        })
        .unwrap();
        ws.handle()
    };
    let sentinel = payload_bytes(&storage.0).to_vec();
    let short_len = layout().total - 1;
    assert!(short_len >= size_of::<TestHeader>());
    let mut slot: *mut ShlosiloHandle = &mut handle;
    assert!(!slot.is_null());
    // SAFETY: slot and the workspace are live; ws_len intentionally covers only
    // the header plus all but one byte of the typed payload layout.
    assert_eq!(
        unsafe { close_handle_slot::<TestPayload>(&mut slot, short_len, HandleKind::Source) },
        Err(HandleError::Capacity)
    );
    assert!(slot.is_null(), "capacity rejection must clear the out-slot");
    assert_eq!(payload_bytes(&storage.0), sentinel.as_slice());
}

#[test]
fn raw_validation_rejects_wrong_payload_length() {
    let mut storage = Workspace::zeroed();
    let handle = {
        let mut ws = open(&mut storage.0);
        ws.handle()
    };
    let mut header = unsafe { read_header(&storage.0) };
    header.payload_len += 1;
    unsafe { write_header(&mut storage.0, header) };

    // SAFETY: the workspace is live, aligned, and uniquely borrowed for this call.
    assert_eq!(
        unsafe {
            validate_handle_raw::<TestPayload>(
                handle.workspace_ptr(),
                storage.0.len(),
                HandleKind::Source,
                handle.generation(),
            )
        },
        Err(HandleError::BadMagic)
    );
}

#[test]
fn raw_validation_rejects_misaligned_payload() {
    let mut storage = Aligned16Workspace([0; WORKSPACE_LEN]);
    // An 8-byte-aligned base at offset 8 is 8 mod 16, so the align-16 payload
    // remains misaligned even though the generic handle header is validly aligned.
    let workspace = unsafe { storage.0.as_mut_ptr().add(8) };
    assert_eq!(workspace as usize % SHLOSILO_RNG_HANDLE_ALIGN, 0);
    assert_eq!(workspace as usize % align_of::<Aligned16Payload>(), 8);
    let header = TestHeader {
        magic: MAGIC,
        state: HandleState::Occupied as u8,
        kind: HandleKind::Source as u8,
        reserved: 0,
        generation: 1,
        payload_len: size_of::<Aligned16Payload>() as u32,
        reserved2: 0,
    };
    unsafe { write_header(&mut storage.0[8..], header) };

    // SAFETY: the sub-allocation is live, 8-byte aligned, and uniquely borrowed.
    assert_eq!(
        unsafe {
            validate_handle_raw::<Aligned16Payload>(
                workspace,
                WORKSPACE_LEN - 8,
                HandleKind::Source,
                1,
            )
        },
        Err(HandleError::Alignment)
    );
}

#[test]
fn close_helper_clears_non_null_slot_before_bad_magic_rejection() {
    let mut storage = Workspace::zeroed();
    let mut handle = {
        let mut ws = open(&mut storage.0);
        ws.payload_write(TestPayload {
            bytes: [0x6d; 32],
            marker: 0x1234_5678_9abc_def0,
        })
        .unwrap();
        ws.handle()
    };
    assert!(payload_bytes(&storage.0).iter().any(|byte| *byte != 0));
    let sentinel = payload_bytes(&storage.0).to_vec();
    let mut header = unsafe { read_header(&storage.0) };
    header.magic = 0;
    unsafe { write_header(&mut storage.0, header) };

    let mut slot: *mut ShlosiloHandle = &mut handle;
    assert!(!slot.is_null());
    // SAFETY: slot points to a live handle pointer and the workspace allocation is live.
    assert_eq!(
        unsafe { close_handle_slot::<TestPayload>(&mut slot, storage.0.len(), HandleKind::Source) },
        Err(HandleError::BadMagic)
    );
    assert!(
        slot.is_null(),
        "close must clear the out-slot before validation"
    );
    assert_eq!(payload_bytes(&storage.0), sentinel.as_slice());
}

#[test]
fn close_helper_clears_non_null_slot_and_closes_valid_handle() {
    let mut storage = Workspace::zeroed();
    let mut handle = {
        let mut ws = open(&mut storage.0);
        ws.payload_write(TestPayload {
            bytes: [0x7e; 32],
            marker: 0x0fed_cba9_8765_4321,
        })
        .unwrap();
        ws.handle()
    };
    assert!(payload_bytes(&storage.0).iter().any(|byte| *byte != 0));
    let mut slot: *mut ShlosiloHandle = &mut handle;
    assert!(!slot.is_null());
    // SAFETY: slot points to a live handle pointer, the workspace allocation is
    // live, and TestPayload has no drop glue.
    unsafe {
        close_handle_slot::<TestPayload>(&mut slot, storage.0.len(), HandleKind::Source).unwrap();
    }
    assert!(slot.is_null());
    assert!(payload_bytes(&storage.0).iter().all(|byte| *byte == 0));
    let header = unsafe { read_header(&storage.0) };
    assert_eq!(header.state, HandleState::Closed as u8);
    assert_eq!(header.generation, 1);
}

#[test]
fn close_helper_clears_non_null_slot_on_stale_generation() {
    let mut storage = Workspace::zeroed();
    let mut stale = {
        let mut ws = open(&mut storage.0);
        ws.payload_write(TestPayload {
            bytes: [0x11; 32],
            marker: 0xaaaa_0001,
        })
        .unwrap();
        let handle = ws.handle();
        ws.close().unwrap();
        handle
    };
    let mut fresh = {
        let mut ws = open(&mut storage.0);
        ws.payload_write(TestPayload {
            bytes: [0x22; 32],
            marker: 0xbbbb_0002,
        })
        .unwrap();
        let handle = ws.handle();
        assert_eq!(handle.generation(), 2);
        handle
    };
    let sentinel_b = payload_bytes(&storage.0).to_vec();
    assert!(sentinel_b.iter().any(|byte| *byte != 0));

    let mut slot: *mut ShlosiloHandle = &mut stale;
    assert!(!slot.is_null());
    // SAFETY: slot and the workspace are live; the incoming generation is stale.
    assert_eq!(
        unsafe { close_handle_slot::<TestPayload>(&mut slot, storage.0.len(), HandleKind::Source) },
        Err(HandleError::GenerationMismatch)
    );
    assert!(slot.is_null(), "stale close must clear the out-slot");
    assert_eq!(payload_bytes(&storage.0), sentinel_b.as_slice());

    let mut fresh_slot: *mut ShlosiloHandle = &mut fresh;
    assert!(!fresh_slot.is_null());
    // SAFETY: the fresh handle matches generation 2 and TestPayload has no drop glue.
    unsafe {
        close_handle_slot::<TestPayload>(&mut fresh_slot, storage.0.len(), HandleKind::Source)
            .unwrap();
    }
    assert!(fresh_slot.is_null());
    assert!(payload_bytes(&storage.0).iter().all(|byte| *byte == 0));
    assert_eq!(
        unsafe { read_header(&storage.0) }.state,
        HandleState::Closed as u8
    );
}

#[test]
fn close_helper_clears_non_null_slot_on_consumed_handle() {
    let mut storage = Workspace::zeroed();
    let mut handle = {
        let mut ws = open(&mut storage.0);
        let handle = ws.handle();
        ws.consume().unwrap();
        handle
    };
    let mut slot: *mut ShlosiloHandle = &mut handle;
    assert!(!slot.is_null());
    // SAFETY: slot and the workspace are live; the incoming handle is consumed.
    assert_eq!(
        unsafe { close_handle_slot::<TestPayload>(&mut slot, storage.0.len(), HandleKind::Source) },
        Err(HandleError::Consumed)
    );
    assert!(slot.is_null(), "consumed close must clear the out-slot");
}
