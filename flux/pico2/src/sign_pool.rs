//! #73 / A4-04: the XMR sign workspace is a carrier-owned STATIC region, not heap.
//!
//! The audit's point was that "forms takes a caller slice" does not mean "the device sign path
//! allocates nothing": the console used to build the workspace out of ~20 `Vec`s per sign (128 KiB
//! `tx_bytes` alone, ~169 KiB live measured), i.e. every signature went through the allocator.
//!
//! This module reserves the front of PSRAM as a fixed pool and nothing else ever allocates from it:
//!
//! ```text
//! 0x1100_0000  +-----------------------------+  <- SIGN arena (carved per sign, reused)
//!              | SIGN_ARENA_BYTES (3 MiB)    |
//!              +-----------------------------+  <- pending payload slot
//!              | PENDING_BYTES (61,440)      |
//!              +-----------------------------+  <- __psram pool end; the LLFF heap starts here
//!              | PSRAM heap (rest of 8 MiB)  |
//! ```
//!
//! Sizing is not a guess: `SignWsLayout::compute().total` plus
//! `SIGN_OUTPUT_BUF_MAX_LEN` is the combined sign requirement for this profile
//! (`bash scripts/limits_report.sh pico2` reports the workspace measurement), and
//! `note_capacity()` asserts at bring-up that the combined requirement still fits
//! the arena and that the pending slot covers the profile's inbound payload cap
//! (`limits/*.toml` `ur_payload_max`). The workspace carve is shared with the FFI
//! path, so the console and forgebox cannot drift: one layout, two consumers.
//!
//! Ownership: `take_sign` / `take_pending` hand out `&'static mut` slices over the reserved
//! region under an exclusive flag, and the guard clears the flag on drop. Aliasing is therefore
//! structurally impossible even though the memory is raw — the same discipline as the C-ABI
//! workspace contract (one workspace, one execution context).

use core::sync::atomic::{AtomicBool, Ordering};

use crate::sign_capability::{VolatileScrub, copy_output, sign_with_workspace};

/// The carve-based sign workspace arena. 3 MiB covers the measured workspace
/// plus max-cap output staging for this profile; `note_capacity` fails loudly
/// if the combined requirement ever outgrows it.
pub const SIGN_ARENA_BYTES: usize = 3 * 1024 * 1024;

/// Inbound UR payload staging (the XMR request is copied here when a multipart/single-frame
/// decode completes, and read back by the sign flow). Sized from the profile's payload cap.
pub const PENDING_BYTES: usize = shlosilo::ur::ur_multipart::MULTIPART_PAYLOAD_MAX_LEN;

/// Total bytes the sign path owns out of PSRAM; the heap starts after this.
pub const POOL_BYTES: usize = SIGN_ARENA_BYTES + PENDING_BYTES;

const _: () = assert!(
    PENDING_BYTES <= SIGN_ARENA_BYTES,
    "the pending slot is a fraction of the sign arena; a bigger one means the profile changed"
);

/// Set once at PSRAM bring-up: the profile's layout and payload cap fit the reserved regions.
/// A build whose profile outgrew the pool refuses the sign path instead of overflowing.
static CAPACITY_OK: AtomicBool = AtomicBool::new(false);

static SIGN_TAKEN: AtomicBool = AtomicBool::new(false);
static PENDING_TAKEN: AtomicBool = AtomicBool::new(false);
/// Length of the staged payload (0 = nothing staged).
static PENDING_LEN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Exclusive handle over the sign arena. Dropping it releases the arena for the next sign.
pub struct SignArena {
    buf: &'static mut [u8],
}

impl Drop for SignArena {
    fn drop(&mut self) {
        drop(VolatileScrub::new(&mut *self.buf));
        SIGN_TAKEN.store(false, Ordering::Release);
    }
}

impl SignArena {
    pub fn as_mut(&mut self) -> &mut [u8] {
        self.buf
    }
}

/// Exclusive handle over the staged payload.
pub struct PendingSlot {
    buf: &'static mut [u8],
}

impl Drop for PendingSlot {
    fn drop(&mut self) {
        // One-shot semantics, same as the Vec take this replaces: the request is consumed by the
        // attempt, so a failed sign needs a fresh scan. The staged bytes are not secret (a
        // wallet's sign request is public data) but nothing is kept alive past the flow either.
        PENDING_LEN.store(0, Ordering::Release);
        PENDING_TAKEN.store(false, Ordering::Release);
    }
}

impl PendingSlot {
    pub fn as_slice(&self) -> &[u8] {
        &self.buf[..PENDING_LEN.load(Ordering::Acquire)]
    }
}

impl AsRef<[u8]> for PendingSlot {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

/// The reserved region base, or `None` when PSRAM never came up (SRAM-only boot) or the
/// bring-up capacity check failed.
fn pool_base() -> Option<usize> {
    if !CAPACITY_OK.load(Ordering::Acquire) {
        return None;
    }
    let (base, size) = crate::psram_region()?;
    if size < POOL_BYTES {
        return None;
    }
    Some(base)
}

/// Take the sign arena exclusively. `None` = PSRAM unavailable or the arena is already taken
/// (a second sign while one is running; the console serialises them anyway).
pub fn take_sign() -> Option<SignArena> {
    let base = pool_base()?;
    if SIGN_TAKEN.swap(true, Ordering::AcqRel) {
        return None;
    }
    // SAFETY: `base .. base + SIGN_ARENA_BYTES` is memory-mapped PSRAM that the LLFF heap was
    // never given (the heap starts at `base + POOL_BYTES`), and the flag above makes this the
    // only outstanding `&mut` over it.
    let buf = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, SIGN_ARENA_BYTES) };
    Some(SignArena { buf })
}

/// BP+ multiexp tables live in internal SRAM, not in the workspace arena.
///
/// The tables are re-read 64 times per term, so this is a memory-tier question
/// before it is an arithmetic one: the same loop and term count measured
/// 7.75 ms/term with the tables in SRAM against 12.1 ms/term in the PSRAM
/// workspace tier (pico2, `perfbench` CT multiexp). 33,856 B at this profile's
/// 12-term chunk, reserved at build time in `.bss` - never allocated, never seen
/// by the heap.
#[repr(align(32))]
struct BpScratchBuf([u8; shlosilo::types::caps::SIGN_SCRATCH_BYTES]);
static mut BP_SCRATCH: BpScratchBuf = BpScratchBuf([0; shlosilo::types::caps::SIGN_SCRATCH_BYTES]);
static BP_SCRATCH_TAKEN: AtomicBool = AtomicBool::new(false);

/// Exclusive handle over [`BP_SCRATCH`]; the flag clears on drop, so two signs
/// can never hold it at once (same discipline as the arena, separate flag
/// because the scratch is legitimately held *together with* the arena).
pub struct BpScratch {
    buf: &'static mut [u8],
}

impl Drop for BpScratch {
    fn drop(&mut self) {
        drop(VolatileScrub::new(&mut *self.buf));
        BP_SCRATCH_TAKEN.store(false, Ordering::Release);
    }
}

impl BpScratch {
    pub fn as_mut(&mut self) -> &mut [u8] {
        self.buf
    }
}

/// Take the BP table scratch exclusively. `None` = already taken.
pub fn take_bp_scratch() -> Option<BpScratch> {
    if BP_SCRATCH_TAKEN.swap(true, Ordering::AcqRel) {
        return None;
    }
    // SAFETY: `BP_SCRATCH` is a static no allocator ever sees, and the flag
    // above makes this the only outstanding `&mut` over it. The region is
    // 32-byte aligned by the wrapper, above the 8 bytes the signer asks for.
    let buf = unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(BP_SCRATCH.0) as *mut u8,
            shlosilo::types::caps::SIGN_SCRATCH_BYTES,
        )
    };
    Some(BpScratch { buf })
}

/// Exclusive handle over the UR decode workspace, which OVERLAYS the sign arena.
///
/// The overlay is sound because the two lifespans provably never meet: a decode session is alive
/// only while frames are arriving, the console drops it in the very step that copies the finished
/// message into the staging sub-region (which sits outside the arena), and the sign job takes the
/// arena afterwards. The `SIGN_TAKEN` flag is shared with [`take_sign`], so the two can never be
/// outstanding together - that is the machine-checkable half of the argument.
pub struct UrWs {
    buf: &'static mut [u8],
}

impl Drop for UrWs {
    fn drop(&mut self) {
        SIGN_TAKEN.store(false, Ordering::Release);
    }
}

impl UrWs {
    pub fn as_mut(&mut self) -> &mut [u8] {
        self.buf
    }
}

/// Bytes the UR decode workspace needs on this profile.
pub fn ur_ws_len() -> usize {
    shlosilo::ur::ur_multipart::ur_decode_ws_len()
}

/// Take the arena as a UR decode workspace. `None` = PSRAM down, arena busy, or the profile's
/// decode workspace does not fit the arena (checked here, so a limits change cannot silently
/// overflow it).
pub fn take_ur_ws() -> Option<UrWs> {
    let base = pool_base()?;
    if ur_ws_len() > SIGN_ARENA_BYTES {
        return None;
    }
    if SIGN_TAKEN.swap(true, Ordering::AcqRel) {
        return None;
    }
    // SAFETY: same argument as `take_sign` - the region is reserved PSRAM the heap never got, and
    // the flag above makes this the only outstanding `&mut` over it.
    let buf = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, ur_ws_len()) };
    Some(UrWs { buf })
}

/// Copy `payload` into the reserved staging slot. `false` = too big, slot busy, or PSRAM down.
///
/// Deliberately NOT built on [`take_pending`]: that guard clears the staged request when it drops
/// (one-shot reader semantics), and staging takes the slot only for the duration of the copy - the
/// bytes have to survive until the sign job reads them. Hardware run 2026-11-22 found the opposite
/// version staging and then erasing the request in the same call (`[ur] complete` followed by
/// `[err] xmr: no pending request`).
pub fn stage_pending(payload: &[u8]) -> bool {
    if payload.len() > PENDING_BYTES {
        return false;
    }
    let Some(base) = pool_base() else {
        return false;
    };
    if PENDING_TAKEN.swap(true, Ordering::AcqRel) {
        return false;
    }
    // SAFETY: as in `take_pending` - the staging sub-region is reserved (never part of the heap)
    // and the flag above makes this the only writer for the duration of the copy.
    let dst = unsafe {
        core::slice::from_raw_parts_mut((base + SIGN_ARENA_BYTES) as *mut u8, payload.len())
    };
    dst.copy_from_slice(payload);
    PENDING_LEN.store(payload.len(), Ordering::Release);
    PENDING_TAKEN.store(false, Ordering::Release);
    true
}

/// Take the staged payload exclusively.
pub fn take_pending() -> Option<PendingSlot> {
    let base = pool_base()?;
    if PENDING_TAKEN.swap(true, Ordering::AcqRel) {
        return None;
    }
    // SAFETY: as in `take_sign`, over the staging sub-region; exclusive via the flag.
    let buf = unsafe {
        core::slice::from_raw_parts_mut((base + SIGN_ARENA_BYTES) as *mut u8, PENDING_BYTES)
    };
    Some(PendingSlot { buf })
}

/// True when something is staged (the console's "a request is waiting for signing" flag).
pub fn has_pending() -> bool {
    PENDING_LEN.load(Ordering::Acquire) != 0
}

/// Combined workspace-plus-staging requirement for this profile.
fn combined_requirement() -> usize {
    shlosilo::business::sign::SignWsLayout::compute()
        .total
        .saturating_add(shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN)
}

fn capacity_fits(arena_bytes: usize) -> bool {
    combined_requirement() <= arena_bytes
}

/// Bring-up check + latch: the profile's combined sign requirement must fit the
/// reserved arena and the region must be big enough for the whole pool. Called
/// once from `psram_mark_rw_ok`; the latch is what `take_sign` consults, so a
/// profile that outgrew the pool refuses the sign path instead of overflowing
/// it. Returns the check result for the bring-up log line.
pub fn note_capacity() -> bool {
    let ok = capacity_fits(SIGN_ARENA_BYTES)
        && crate::psram_region().is_some_and(|(_, size)| size >= POOL_BYTES);
    CAPACITY_OK.store(ok, Ordering::Release);
    ok
}

/// Bytes the sign path needs on this profile (workspace plus output staging).
pub fn layout_bytes() -> usize {
    combined_requirement()
}

/// Where this lives: the pool module, NOT the console shell. The sign path must exist in every
/// flavor that carries it - including the heap-free one, which has no console module at all - so
/// its home cannot be the console. The console is one caller.
/// The measured sign stretch: carve the carrier's static arena and run the flow.
///
/// `#[inline(never)]` is deliberate. The allocation gate
/// (`scripts/pico2_sign_noalloc_check.sh`) measures THIS symbol's reachable call set on the
/// production image; with the body inlined into the console task's poll there is no entry point
/// to measure at all, and "no allocation sites found" becomes indistinguishable from "the
/// instrument is looking at nothing" (the A4-15 blindness class).
///
/// Pool failures map to `BufferTooSmall` (the workspace is unavailable), the same code the FFI
/// carve path uses when the caller's buffer is short.
#[cfg(test)]
pub(crate) static LAST_SIGN_INPUT_SESSION: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
pub(crate) static LAST_SIGN_INPUT_CACHE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[inline(never)]
pub(crate) fn sign_stretch(
    input: shlosilo::business::sign::SignInput<'_>,
    tag: shlosilo::ur::ur_encode::UrTypeTag,
    network: shlosilo::network::Network,
    payload: &[u8],
    entropy: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize, shlosilo::error::ShlosiloError> {
    #[cfg(test)]
    {
        let is_session = matches!(&input, shlosilo::business::sign::SignInput::Session(_));
        let has_cache = match &input {
            shlosilo::business::sign::SignInput::Session(session) => session.has_subaddress_cache(),
            _ => false,
        };
        LAST_SIGN_INPUT_SESSION.store(is_session, core::sync::atomic::Ordering::Release);
        LAST_SIGN_INPUT_CACHE.store(has_cache, core::sync::atomic::Ordering::Release);
    }
    let err =
        || shlosilo::error::ShlosiloError::new(shlosilo::error::ShlosiloErrorKind::BufferTooSmall);
    let Some(mut arena) = take_sign() else {
        return Err(err());
    };
    let arena_len = arena.as_mut().len();
    if !capacity_fits(arena_len) {
        return Err(err());
    }
    let workspace_len = shlosilo::business::sign::SignWsLayout::compute().total;
    let (workspace_buf, staging_buf) = arena.as_mut().split_at_mut(workspace_len);
    let staging = &mut staging_buf[..shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let Some(mut ws) = shlosilo::business::sign::carve_sign_ws(workspace_buf) else {
        return Err(err());
    };
    // The BP tables go to internal SRAM, not into the arena: same math, same
    // output, ~1.5x cheaper per term (see `BpScratchBuf`). Unavailable scratch
    // is not an error - the signer carves the same capacity out of the arena.
    let mut bp_scratch = take_bp_scratch();
    let written = sign_with_workspace(
        input,
        tag,
        network,
        payload,
        entropy,
        &mut ws,
        bp_scratch.as_mut().map(|s| s.as_mut()),
        staging,
    )?;
    copy_output(staging, written, out)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    // PSRAM-backed arena/scratch wipe tests live in the direct-source harness,
    // which supplies the static PSRAM stub required by take_sign/take_bp_scratch.

    #[test]
    fn combined_capacity_guard_includes_staging() {
        let workspace = shlosilo::business::sign::SignWsLayout::compute().total;
        let combined = workspace
            .checked_add(shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN)
            .expect("combined capacity");
        assert!(capacity_fits(combined));
        assert!(!capacity_fits(combined - 1));
        assert_eq!(layout_bytes(), combined);
        std::println!(
            "CAPACITY workspace={workspace} staging={} combined={combined} arena={} slack={}",
            shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN,
            SIGN_ARENA_BYTES,
            SIGN_ARENA_BYTES - combined
        );
    }
}
