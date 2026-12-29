//! shlosilo flux/pico2 - RP2350 + Embassy.
//!
//! This appearance consumes the `forms` core (the workspace root crate)
//! directly as a Rust library: no FFI, no C host. It owns its runtime -
//! embedded-alloc (global allocator), fault.rs (panic + hard-fault capture
//! with console reporting) - and uses embassy-rp's critical-section impl.
//!
//! Current scope: heartbeat LED + a bidirectional USB CDC-ACM console. The
//! console carries the version string, the on-device signing-smoke report,
//! and a command channel (test fixtures in over serial, results out - see
//! console.rs): the entropy-injecting and TRNG-diagnostic commands are
//! compiled in only for bench builds (`bench` feature, audit #17).
//! defmt/RTT stays attached in parallel for probe debugging.

#![no_std]
#![no_main]

mod bitbang;
#[cfg(feature = "bench")]
mod camera;
#[cfg(feature = "console")]
mod console;
#[cfg(feature = "console")]
mod console_log;
mod console_session;
mod fault;
mod font;
mod lcd;
mod panel;
#[cfg(feature = "perf-timing")]
mod perf_timing;
#[cfg(feature = "bench")]
mod qr;
mod sd;
mod sign_capability;
mod sign_pool;
mod sign_smoke;
mod touch;
mod trng;
mod ui;
#[cfg(feature = "console")]
mod xmr_job;

use core::alloc::{GlobalAlloc, Layout};
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use defmt::info;
use defmt_rtt as _;
use embassy_executor::Spawner;
use embassy_futures::join::join;
use embassy_rp::bind_interrupts;
use embassy_rp::gpio::{Level, Output};
use embassy_rp::peripherals::USB;
use embassy_rp::usb::{Driver, InterruptHandler};
use embassy_time::Timer;
use embassy_usb::Builder;
use embassy_usb::class::cdc_acm::{CdcAcmClass, State};
use embassy_usb_logger::ReceiverHandler as _;
use embedded_alloc::LlffHeap;
use static_cell::StaticCell;

/// Internal-SRAM heap: small working sets (BTC/ETH/console flows) and every
/// allocation below `PSRAM_THRESHOLD`. The XMR signing path was MEASURED to
/// demand more than the original 128 KiB: a crash recorder run showed 93088
/// bytes live plus a 49536-byte request routed here - 142624 total, which is
/// 11552 bytes over the old capacity (allocation failure -> panic). Grown to
/// 224 KiB: the measured demand plus ~81 KiB of slack, while leaving ~270 KiB
/// of the 512 KiB SRAM for stack (embassy tasks run on the main stack).
/// 160 KiB: the measured demand through a full UR-feed + signature is 3,453 B
/// peak, so this still leaves ~47x headroom. It used to be 224 KiB, which was
/// stack the sign path could not spare (measured margin: 224 B); the difference
/// funds both the BP table scratch (33,856 B) and a real margin.
const SRAM_HEAP_SIZE: usize = 160 * 1024;
static mut SRAM_HEAP_MEM: [MaybeUninit<u8>; SRAM_HEAP_SIZE] =
    [MaybeUninit::uninit(); SRAM_HEAP_SIZE];

/// Allocations at or above this size route to PSRAM (QSPI, slower); smaller
/// ones stay in internal SRAM. Routing is by layout size ONLY, on both alloc
/// and dealloc - a fallback to the other region would make free-time routing
/// ambiguous.
///
/// Lowered 64 KiB -> 16 KiB (measured): the XMR path's mid-size working set
/// (tens of buffers in the 16-64 KiB class, 169 KiB live at last crash)
/// cannot live in the 512 KiB internal SRAM alongside the stack; the 8 MiB
/// PSRAM heap is its home. Only genuinely small allocations stay in SRAM.
const PSRAM_THRESHOLD: usize = 16 * 1024;

/// Stack high-water diagnostic (bench builds only).
///
/// The SRAM stack is whatever the statics leave above `__ebss` (~around
/// 200 KiB on this carrier) and nothing in the build measures how deep the
/// sign path actually reaches. That number became load-bearing when the CT
/// Straus inline path started putting its per-term lookup tables (1,280 B
/// each) on the stack: the frame grows with the term cap, so "does it fit"
/// has to be an observation, not an assumption.
///
/// Paint the free region below the current stack pointer at boot, then scan
/// upward from the bottom on demand (`stack` command) for the first byte that
/// is no longer the marker: that address is the deepest the stack has been.
#[cfg(feature = "bench")]
pub mod stack_paint {
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const MARK: u8 = 0xA5;
    static LOW: AtomicUsize = AtomicUsize::new(0);
    static HIGH: AtomicUsize = AtomicUsize::new(0);
    static FLOOR_OK: AtomicBool = AtomicBool::new(false);

    unsafe extern "C" {
        static __ebss: u8;
    }

    fn stack_pointer() -> usize {
        let sp: usize;
        // SAFETY: reading the stack pointer has no side effects.
        unsafe { core::arch::asm!("mrs {}, msp", out(reg) sp) };
        sp
    }

    /// Paint every byte between the end of the statics and just below the
    /// live frame. Call once, early, before the deep call chains run.
    pub fn paint() {
        let sp = stack_pointer();
        // The FREE region starts after ALL statics, and `.bss` is not the last
        // of them: the linker places `.uninit` (the fault record, crash ring and
        // allocation trace - written at boot and on every allocation) right at
        // `__ebss`. Painting from `__ebss` therefore covered live statics and
        // the scan reported them as "deepest stack", pinning the reported margin
        // to a constant ~224 B regardless of the actual peak. Skip a full 2 KiB
        // (`.uninit` is 1,440 B today) and verify the marker survived, so a
        // future static that outgrows the guard turns up as a warning instead of
        // a plausible-looking number.
        const STATIC_TAIL_GUARD: usize = 2048;
        let bottom = core::ptr::addr_of!(__ebss) as usize + STATIC_TAIL_GUARD;
        // Leave the live frames above this point alone.
        let top = (sp - 1024) & !0x7usize;
        if top <= bottom {
            return;
        }
        // SAFETY: this region is unused stack space; nothing can observe it
        // until the stack actually grows into it.
        unsafe { core::ptr::write_bytes(bottom as *mut u8, MARK, top - bottom) };
        LOW.store(bottom, Ordering::Relaxed);
        HIGH.store(top, Ordering::Relaxed);
        let floor_is_ours =
            // SAFETY: inside the region just painted.
            unsafe { core::ptr::read_volatile(bottom as *const u8) } == MARK;
        FLOOR_OK.store(floor_is_ours, Ordering::Relaxed);
    }

    /// Report the deepest stack use seen since `paint()`.
    pub fn report() {
        let bottom = LOW.load(Ordering::Relaxed);
        let top = HIGH.load(Ordering::Relaxed);
        if top == 0 {
            log::info!("[stack] not painted");
            return;
        }
        let mut deepest = top;
        let mut p = bottom;
        while p < top {
            let len = core::cmp::min(32, top - p);
            // SAFETY: inside the painted range.
            let chunk = unsafe { core::slice::from_raw_parts(p as *const u8, len) };
            if chunk.iter().any(|b| *b != MARK) {
                deepest = p;
                break;
            }
            p += 32;
        }
        log::info!(
            "[stack] {bottom:#x}..{top:#x} painted; deepest {deepest:#x}; used {} B; margin {} B{}",
            top - deepest,
            deepest - bottom,
            if FLOOR_OK.load(Ordering::Relaxed) {
                ""
            } else {
                " (WARNING: the paint floor overlapped a live static: margin understated)"
            }
        );
    }
}

// BP+ multiexp chunk terms live in the platform profile
// (`limits/pico2.toml: sign_bp_chunk_terms`), not in this file: it is a
// resource knob that follows the SRAM table budget, and it must not be
// registered process-wide at boot. The sign path reads it per call
// (`caps::SIGN_BP_CHUNK_TERMS`) and records it on its own straus scratch.

/// Global allocator: two embedded-alloc LLFF heaps plus live/peak counters.
///
/// - internal SRAM heap: SRAM_HEAP_SIZE, low-latency;
/// - PSRAM heap: the whole QMI CS1 memory-mapped region (8 MiB on this
///   board), initialised after the PSRAM driver brings the device up.
///
/// The peak counter answers the sizing question with measured numbers:
/// `used()` only shows the current level, so a flow that allocates and
/// frees within one call (every signing flow does) would otherwise look
/// like it needs nothing. PSRAM heap counters are separate so the `heap`
/// command can report both regions.
struct DualHeap {
    sram: LlffHeap,
    psram: LlffHeap,
    live: AtomicUsize,
    peak: AtomicUsize,
    psram_live: AtomicUsize,
    psram_peak: AtomicUsize,
}

/// Diagnostics for the crash recorder (set by the allocator itself, read by
/// the panic/hard-fault handlers): the layout of the last FAILED allocation
/// and the size of the last successful PSRAM-routed one. Without these a
/// "memory allocation failed" panic is anonymous - which allocation, which
/// region, how big.
static ALLOC_FAIL_SIZE: AtomicUsize = AtomicUsize::new(0);
static ALLOC_FAIL_ALIGN: AtomicUsize = AtomicUsize::new(0);
static ALLOC_FAIL_REGION: AtomicUsize = AtomicUsize::new(0);
static LAST_BIG_ALLOC: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn alloc_fail_size() -> usize {
    ALLOC_FAIL_SIZE.load(Ordering::Relaxed)
}
pub(crate) fn alloc_fail_align() -> usize {
    ALLOC_FAIL_ALIGN.load(Ordering::Relaxed)
}
/// 0 = SRAM heap, 1 = PSRAM heap.
pub(crate) fn alloc_fail_region() -> usize {
    ALLOC_FAIL_REGION.load(Ordering::Relaxed)
}
pub(crate) fn last_big_alloc() -> usize {
    LAST_BIG_ALLOC.load(Ordering::Relaxed)
}

/// Allocation trace ring: the last TRACE_N traced allocations (>= TRACE_MIN
/// bytes, plus every FAILED one), with size and region. Lives in .uninit so
/// it SURVIVES a crash reset - after a panic+reboot, `alloctrace` prints
/// exactly what the failing path requested, in order.
///
/// Diagnostics contract: this ring is read through `trace_len`/`trace_entry`
/// only.
const TRACE_N: usize = 24;
const TRACE_MIN: usize = 4096;
#[unsafe(link_section = ".uninit.trace")]
static TRACE_CURSOR: AtomicUsize = AtomicUsize::new(0);
#[unsafe(link_section = ".uninit.trace")]
static TRACE_SIZE: [core::sync::atomic::AtomicU32; TRACE_N] =
    [const { core::sync::atomic::AtomicU32::new(0) }; TRACE_N];
#[unsafe(link_section = ".uninit.trace")]
static TRACE_FLAGS: [core::sync::atomic::AtomicU32; TRACE_N] =
    [const { core::sync::atomic::AtomicU32::new(0) }; TRACE_N];

/// Record one traced allocation (bit 31 of flags = failed; bit 0 = region).
fn trace_alloc(size: usize, to_psram: bool, failed: bool) {
    if size < TRACE_MIN && !failed {
        return;
    }
    let n = TRACE_CURSOR.fetch_add(1, Ordering::Relaxed);
    let i = n % TRACE_N;
    let mut flags = to_psram as u32;
    if failed {
        flags |= 1 << 31;
    }
    TRACE_SIZE[i].store(size as u32, Ordering::Relaxed);
    TRACE_FLAGS[i].store(flags, Ordering::Relaxed);
}

/// Number of live ring entries (<= TRACE_N).
pub(crate) fn trace_len() -> usize {
    TRACE_CURSOR.load(Ordering::Relaxed).min(TRACE_N)
}

/// The k-th oldest live entry: (size, flags). flags bit31 = failed,
/// bit0 = region (0 sram, 1 psram).
pub(crate) fn trace_entry(k: usize) -> (u32, u32) {
    let total = TRACE_CURSOR.load(Ordering::Relaxed);
    let start = total - total.min(TRACE_N);
    let idx = (start + k) % TRACE_N;
    (
        TRACE_SIZE[idx].load(Ordering::Relaxed),
        TRACE_FLAGS[idx].load(Ordering::Relaxed),
    )
}

impl DualHeap {
    const fn empty() -> Self {
        Self {
            sram: LlffHeap::empty(),
            psram: LlffHeap::empty(),
            live: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
            psram_live: AtomicUsize::new(0),
            psram_peak: AtomicUsize::new(0),
        }
    }

    fn bump_peak(counter: &AtomicUsize, live: usize) {
        // CAS loop instead of load-then-store: an interrupt can allocate
        // between the load and the store, and a plain max-store could lose
        // that update.
        let mut peak = counter.load(Ordering::Relaxed);
        while live > peak {
            match counter.compare_exchange_weak(peak, live, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(seen) => peak = seen,
            }
        }
    }
}

unsafe impl GlobalAlloc for DualHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let to_psram = layout.size() >= PSRAM_THRESHOLD;
        let ptr = if to_psram {
            unsafe { self.psram.alloc(layout) }
        } else {
            unsafe { self.sram.alloc(layout) }
        };
        if ptr.is_null() {
            // Record the failed layout for the crash recorder: this is what
            // makes an "allocation failed" panic diagnosable.
            ALLOC_FAIL_SIZE.store(layout.size(), Ordering::Relaxed);
            ALLOC_FAIL_ALIGN.store(layout.align(), Ordering::Relaxed);
            ALLOC_FAIL_REGION.store(to_psram as usize, Ordering::Relaxed);
            trace_alloc(layout.size(), to_psram, true);
        } else {
            if to_psram {
                LAST_BIG_ALLOC.store(layout.size(), Ordering::Relaxed);
            }
            trace_alloc(layout.size(), to_psram, false);
            let (live_c, peak_c) = if to_psram {
                (&self.psram_live, &self.psram_peak)
            } else {
                (&self.live, &self.peak)
            };
            let live = live_c.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            Self::bump_peak(peak_c, live);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() >= PSRAM_THRESHOLD {
            self.psram_live.fetch_sub(layout.size(), Ordering::Relaxed);
            unsafe { self.psram.dealloc(ptr, layout) }
        } else {
            self.live.fetch_sub(layout.size(), Ordering::Relaxed);
            unsafe { self.sram.dealloc(ptr, layout) }
        }
    }
}

/// The single heap object. Registered as the global allocator ONLY in flavors that carry the
/// console shell (A4-05): a `console`-less flavor links with no allocator at all, so any stray
/// `alloc::` use anywhere in the tree becomes a link error instead of an invisible 224 KiB
/// static heap in the image. The stats accessors below keep reading this object either way, so
/// `fault.rs` and the crash record compile unchanged in both flavors.
#[cfg_attr(feature = "console", global_allocator)]
static HEAP: DualHeap = DualHeap::empty();

/// (sram_used, sram_free, sram_peak) allocator snapshot.
pub(crate) fn heap_stats() -> (usize, usize, usize) {
    (
        HEAP.sram.used(),
        HEAP.sram.free(),
        HEAP.peak.load(Ordering::Relaxed),
    )
}

/// (psram_used, psram_free, psram_peak).
///
/// A4 (2026-11-21, measured on hardware): the PSRAM heap reports the size of the region it was
/// DECLARED with, even before `psramtest` maps it - `alloctest free` printed
/// `psram used=0 free=8388608` while `alloctest <size>` on the same heap printed
/// "psram heap not mapped". Any "it fits in PSRAM" conclusion drawn from those numbers is unsound,
/// so the counters now report zero until the heap is actually mapped; callers print `unmapped`.
pub(crate) fn psram_heap_mapped() -> bool {
    PSRAM_HEAP_READY.load(Ordering::Relaxed)
}

pub(crate) fn psram_stats() -> (usize, usize, usize) {
    if !psram_heap_mapped() {
        return (0, 0, 0);
    }
    (
        HEAP.psram.used(),
        HEAP.psram.free(),
        HEAP.psram_peak.load(Ordering::Relaxed),
    )
}

/// Re-arm the peak watermarks at the current live levels (one-op measurement).
pub(crate) fn heap_peak_reset() {
    HEAP.peak
        .store(HEAP.live.load(Ordering::Relaxed), Ordering::Relaxed);
    HEAP.psram_peak
        .store(HEAP.psram_live.load(Ordering::Relaxed), Ordering::Relaxed);
}

/// PSRAM status for the console report. The bring-up result used to be a
/// boot-time log line only - emitted before USB enumerates, i.e. invisible
/// to any host that attaches later. That made a psram bring-up failure
/// indistinguishable from a hang on the bench; the status now lives in
/// statics and is reported every cycle.
///
/// 0 = not tried; 1 = ready (heap not yet mapped, r/w untested);
/// 2 = r/w verified, heap mapped; 3 = bring-up failed (code in STATUS_LOW);
/// 4 = r/w test failed (first bad offset in PSRAM_RW_BAD_OFF).
static PSRAM_STATUS: AtomicUsize = AtomicUsize::new(0);
#[allow(dead_code)] // part of the status contract; read via render
static PSRAM_STATUS_LOW: AtomicUsize = AtomicUsize::new(0);
static PSRAM_RW_BAD_OFF: AtomicUsize = AtomicUsize::new(0);
static PSRAM_BASE: AtomicUsize = AtomicUsize::new(0);
static PSRAM_SIZE: AtomicUsize = AtomicUsize::new(0);
static PSRAM_HEAP_READY: AtomicBool = AtomicBool::new(false);

pub(crate) const PSRAM_STATUS_NOT_TRIED: usize = 0;
pub(crate) const PSRAM_STATUS_READY: usize = 1;
pub(crate) const PSRAM_STATUS_RW_OK: usize = 2;
pub(crate) const PSRAM_STATUS_FAILED: usize = 3;
pub(crate) const PSRAM_STATUS_RW_FAIL: usize = 4;

/// The mapped PSRAM region (base, size), if bring-up succeeded.
pub(crate) fn psram_region() -> Option<(usize, usize)> {
    let base = PSRAM_BASE.load(Ordering::Relaxed);
    if base == 0 {
        return None;
    }
    Some((base, PSRAM_SIZE.load(Ordering::Relaxed)))
}

/// Record a successful bring-up (region mapped; r/w still untested).
pub(crate) fn psram_mark_ready(base: usize, size: usize) {
    PSRAM_BASE.store(base, Ordering::Relaxed);
    PSRAM_SIZE.store(size, Ordering::Relaxed);
    PSRAM_STATUS.store(PSRAM_STATUS_READY, Ordering::Relaxed);
}

/// Record a bring-up failure (code: 0 DeviceNotFound, 1 InvalidConfig,
/// 2 SizeMismatch - see embassy_rp::psram::Error).
pub(crate) fn psram_mark_failed(code: usize) {
    PSRAM_STATUS_LOW.store(code, Ordering::Relaxed);
    PSRAM_STATUS.store(PSRAM_STATUS_FAILED, Ordering::Relaxed);
}

/// Record the r/w test outcome; on success also map the heap (only verified
/// memory is ever handed to the allocator). Idempotent: calling it again
/// after the heap is already mapped just re-affirms the status (the
/// underlying init() must run exactly once).
pub(crate) fn psram_mark_rw_ok() -> bool {
    let Some((base, size)) = psram_region() else {
        return false;
    };
    // The front of the region is the sign path's static pool (sign_pool::POOL_BYTES) and is
    // NEVER handed to the allocator (A4-04: the sign workspace is caller-owned, not heap).
    if size <= sign_pool::POOL_BYTES {
        return false;
    }
    if !PSRAM_HEAP_READY.load(Ordering::Relaxed) {
        // SAFETY: the region is memory-mapped and the r/w test just wrote and
        // read it back; the reserved pool prefix is excluded from the heap span.
        unsafe {
            HEAP.psram
                .init(base + sign_pool::POOL_BYTES, size - sign_pool::POOL_BYTES)
        };
        PSRAM_HEAP_READY.store(true, Ordering::Relaxed);
    }
    PSRAM_STATUS.store(PSRAM_STATUS_RW_OK, Ordering::Relaxed);
    // A4-04: the reserved sign pool is only usable if this profile's layout fits it; latch the
    // answer now so the sign path can refuse instead of overflowing later.
    if !sign_pool::note_capacity() {
        info!(
            "sign pool: profile layout {} B does not fit the reserved {} B arena",
            sign_pool::layout_bytes(),
            sign_pool::SIGN_ARENA_BYTES
        );
    }
    true
}

/// Record an r/w test failure at the given offset.
pub(crate) fn psram_mark_rw_fail(off: usize) {
    PSRAM_RW_BAD_OFF.store(off, Ordering::Relaxed);
    PSRAM_STATUS.store(PSRAM_STATUS_RW_FAIL, Ordering::Relaxed);
}

/// Is the PSRAM heap mapped (r/w verified)?
pub(crate) fn psram_heap_ready() -> bool {
    PSRAM_HEAP_READY.load(Ordering::Relaxed)
}

/// Render the one-line PSRAM status for the console report.
pub(crate) fn psram_status_line(w: &mut impl core::fmt::Write) {
    match PSRAM_STATUS.load(Ordering::Relaxed) {
        PSRAM_STATUS_NOT_TRIED => {
            let _ = write!(w, "[psram] not initialised");
        }
        PSRAM_STATUS_READY | PSRAM_STATUS_RW_OK => {
            let base = PSRAM_BASE.load(Ordering::Relaxed);
            let size = PSRAM_SIZE.load(Ordering::Relaxed);
            let rw = if PSRAM_STATUS.load(Ordering::Relaxed) == PSRAM_STATUS_RW_OK {
                "rw=ok"
            } else {
                "rw=untested (psramtest)"
            };
            let _ = write!(w, "[psram] ready {} MiB at {:#x} {rw}", size >> 20, base);
        }
        PSRAM_STATUS_FAILED => {
            let code = PSRAM_STATUS_LOW.load(Ordering::Relaxed);
            let name = match code {
                0 => "DeviceNotFound",
                1 => "InvalidConfig",
                _ => "SizeMismatch",
            };
            let _ = write!(w, "[psram] bring-up failed: {name} (SRAM-only)");
        }
        _ => {
            let off = PSRAM_RW_BAD_OFF.load(Ordering::Relaxed);
            let _ = write!(w, "[psram] r/w test FAILED at offset {off:#x} (SRAM-only)");
        }
    }
}

/// Boot-time PSRAM r/w verification: write/read-back distinct word patterns
/// at five offsets; only a full pass maps the heap (see `psram_mark_rw_ok`).
fn boot_psram_check(base: usize, size: usize) {
    let offsets: [usize; 5] = [0, 2 << 20, 4 << 20, 6 << 20, size - 0x1000];
    for &off in &offsets {
        let p = (base + off) as *mut u32;
        let seed = 0xA5A5_0000u32 ^ (off as u32).wrapping_mul(0x9E37_79B9);
        unsafe {
            for i in 0..16u32 {
                core::ptr::write_volatile(p.add(i as usize), seed ^ i.wrapping_mul(0x0101_0101));
            }
            for i in 0..16u32 {
                let want = seed ^ i.wrapping_mul(0x0101_0101);
                if core::ptr::read_volatile(p.add(i as usize)) != want {
                    psram_mark_rw_fail(off);
                    info!(
                        "psram: boot r/w check FAILED at {=usize:#x} (SRAM-only)",
                        off
                    );
                    return;
                }
            }
        }
    }
    if psram_mark_rw_ok() {
        info!(
            "psram: boot r/w check ok; heap mapped ({=usize} bytes)",
            size
        );
    }
}

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<USB>;
});

#[cfg(feature = "bench")]
bind_interrupts!(struct TrngIrqs {
    TRNG_IRQ => embassy_rp::trng::InterruptHandler<embassy_rp::peripherals::TRNG>;
});

/// The upstream embassy TRNG driver, kept side by side with our own reader
/// for cross-checking on the bench: if the authoritative driver behaves
/// differently on the same silicon, the fault is in our reader (or in the
/// state our bring-up leaves the block in); if it behaves the same, the
/// fault is in the hardware/configuration understanding.
///
/// **Bench-only, and deliberately outside the trng::instance() discipline**:
/// it initialises and configures the same peripheral with its own writable
/// config, so it must not run concurrently with singleton consumers. The
/// bench serializes console commands, which is the only thing that uses
/// this; production images do not compile it (audit #17).
#[cfg(feature = "bench")]
static EMB_TRNG: embassy_sync::blocking_mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    core::cell::RefCell<Option<embassy_rp::trng::Trng<'static, embassy_rp::peripherals::TRNG>>>,
> = embassy_sync::blocking_mutex::Mutex::new(core::cell::RefCell::new(None));

/// The stashed temperature-path driver: blocking ADC + temp channel.
#[cfg(feature = "bench")]
type TempAdc = (
    embassy_rp::adc::Adc<'static, embassy_rp::adc::Blocking>,
    embassy_rp::adc::Channel<'static>,
);

/// Bench-only die-temperature path: a blocking ADC driver plus the temp
/// sensor channel, stashed at boot. Read via `read_die_temp_c`.
#[cfg(feature = "bench")]
static TEMP_ADC: embassy_sync::blocking_mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    core::cell::RefCell<Option<TempAdc>>,
> = embassy_sync::blocking_mutex::Mutex::new(core::cell::RefCell::new(None));

/// On-die temperature in Celsius (RP2350 TS: Vbe = 0.706 V at 27 C,
/// -1.721 mV/C; see datasheet 12.4.6). Bench builds only.
#[cfg(feature = "bench")]
pub(crate) fn read_die_temp_c() -> Option<f32> {
    TEMP_ADC.lock(|cell| {
        let mut b = cell.borrow_mut();
        let (adc, ch) = b.as_mut()?;
        let raw = adc.blocking_read(ch).ok()?;
        let v = f32::from(raw) * 3.3 / 4096.0;
        Some(27.0 - (v - 0.706) / 0.001721)
    })
}

/// Read `dest.len()` bytes via the upstream embassy driver (blocking).
/// Panics inside embassy's wait path kill the firmware (panic = abort) -
/// which is itself a test result for the bench session.
#[cfg(feature = "bench")]
pub(crate) fn emb_trng_fill(dest: &mut [u8]) {
    EMB_TRNG.lock(|cell| {
        if let Some(t) = cell.borrow_mut().as_mut() {
            t.blocking_fill_bytes(dest);
        }
    });
}

/// Is the upstream driver initialised (its `new` was called)?
#[cfg(feature = "bench")]
pub(crate) fn emb_trng_ready() -> bool {
    EMB_TRNG.lock(|cell| cell.borrow().is_some())
}

/// PSRAM bring-up (QMI CS1, GPIO19 on this board - the pin the vendor's Linux bootloader
/// uses): 8 MiB memory-mapped at 0x11000000. A verification failure is recorded and the
/// firmware continues SRAM-only.
///
/// Extracted from the boot path so both carrier entries (console shell / heap-free) run the
/// same sequence - the heap-free flavor needs the mapped region for the static sign pool.
fn psram_bringup(
    qmi: embassy_rp::Peri<'_, embassy_rp::peripherals::QMI_CS1>,
    pin: embassy_rp::Peri<'_, embassy_rp::peripherals::PIN_19>,
) {
    // PSRAM bring-up (QMI CS1, GPIO19 on this board - the pin the vendor's
    // Linux bootloader uses): 8 MiB memory-mapped at 0x11000000, used for
    // the large XMR allocations. A verification failure is logged and the
    // firmware continues SRAM-only (BTC/ETH/console do not need PSRAM).
    match embassy_rp::psram::Psram::new(
        embassy_rp::qmi_cs1::QmiCs1::new(qmi, pin),
        // clock_hz drives the QSPI divisor computation; report the actual
        // system clock.
        embassy_rp::psram::Config::custom(
            embassy_rp::clocks::clk_sys_freq(),
            133_000_000,
            8,
            18,
            1,
            embassy_rp::psram::PageBreak::_1024,
            10,
            Some(0x35),
            0xEB,
            Some(0x38),
            24,
            embassy_rp::psram::FormatConfig {
                prefix_width: embassy_rp::psram::Width::Quad,
                addr_width: embassy_rp::psram::Width::Quad,
                suffix_width: embassy_rp::psram::Width::Quad,
                dummy_width: embassy_rp::psram::Width::Quad,
                data_width: embassy_rp::psram::Width::Quad,
                prefix_len: true,
                suffix_len: false,
            },
            Some(embassy_rp::psram::FormatConfig {
                prefix_width: embassy_rp::psram::Width::Quad,
                addr_width: embassy_rp::psram::Width::Quad,
                suffix_width: embassy_rp::psram::Width::Quad,
                dummy_width: embassy_rp::psram::Width::Quad,
                data_width: embassy_rp::psram::Width::Quad,
                prefix_len: true,
                suffix_len: false,
            }),
            8 * 1024 * 1024,
            embassy_rp::psram::VerificationType::Aps6404l,
            true,
        ),
    ) {
        Ok(psram) => {
            let base = psram.base_address() as usize;
            let size = psram.size();
            psram_mark_ready(base, size);
            // Boot r/w verification, immediately - before any task runs, so
            // no allocation can ever see an unverified heap. Silent on
            // success (the [psram] status line reports it); a failure marks
            // SRAM-only and the heartbeat line carries the reason.
            boot_psram_check(base, size);
            info!(
                "psram: {} MiB at {=usize:#x} (boot check done)",
                size >> 20,
                base
            );
        }
        Err(e) => {
            let code = match e {
                embassy_rp::psram::Error::DeviceNotFound => 0,
                embassy_rp::psram::Error::InvalidConfig => 1,
                _ => 2,
            };
            psram_mark_failed(code);
            info!("psram: bring-up failed ({:?}); continuing SRAM-only", e);
        }
    }
}

/// USB console task: enumerates as a CDC-ACM serial port. `log!` records go
/// out over serial; `console::CommandHandler` processes incoming lines (the
/// bench command channel).
#[cfg(feature = "console")]
#[embassy_executor::task]
async fn usb_console_task(driver: Driver<'static, USB>) {
    // The version constant is NUL-terminated for C consumers; trim it for the
    // USB string descriptors.
    let version = shlosilo::ffi::version::SHLOSILO_VERSION_STRING.trim_end_matches('\0');

    let mut config = embassy_usb::Config::new(0x1209, 0x5353);
    config.manufacturer = Some("shlosilo");
    config.product = Some("shlosilo-pico2 console");
    config.serial_number = Some(version);
    config.max_power = 100;
    config.max_packet_size_0 = 64;

    // Descriptor and control buffers must outlive the device ('static).
    static CONFIG_DESCRIPTOR: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS_DESCRIPTOR: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL_BUF: StaticCell<[u8; 64]> = StaticCell::new();
    static CDC_STATE: StaticCell<State<'static>> = StaticCell::new();

    let mut builder = Builder::new(
        driver,
        config,
        CONFIG_DESCRIPTOR.init([0; 256]),
        BOS_DESCRIPTOR.init([0; 256]),
        &mut [], // no MS OS descriptors
        CONTROL_BUF.init([0; 64]),
    );
    let class = CdcAcmClass::new(&mut builder, CDC_STATE.init(State::new()), 64);
    let mut device = builder.build();

    // Install the global `log` sink (the USB serial port) and the receive
    // handler before the first record: `with_class!` also sets the crate's
    // global logger.
    let logs = embassy_usb_logger::with_class!(
        1024,
        log::LevelFilter::Info,
        class,
        crate::console::CommandHandler
    );

    log::info!(
        "shlosilo-pico2 alive; {version} (build={})",
        crate::console::BUILD_FLAVOR
    );

    // On-device signing smoke (fixture parity with flux/host-sim/sim_l3.c):
    // compute once, store the report; `console_report_task` serves it on a
    // cycle. Nothing is logged inline here - boot-time output is not
    // reliably delivered to a host that attaches later.
    //
    // Bench-only (A4-02, external audit 2026-11-19): the report carries the fixture
    // mnemonic's word indices. The fixture key comes from public fixed dice rolls, so
    // nothing secret leaked — but the fixture surface has no business in a production image.
    #[cfg(feature = "bench")]
    let _ = sign_smoke::run(heap_stats);

    // Both futures are divergent; the task only ends if the device were to
    // stop for good.
    let _ = join(device.run(), logs).await;
}

/// Console cadence task: an `[hb]` line every 5 s (liveness + version string)
/// and the stored smoke report every 4th tick (20 s), so a reader attaching
/// at any time sees the full report within one cycle.
#[cfg(feature = "console")]
#[embassy_executor::task]
async fn console_report_task() {
    let version = shlosilo::ffi::version::SHLOSILO_VERSION_STRING.trim_end_matches('\0');
    // A running report task is the clean-boot milestone: re-arm the crash
    // reset budget (see fault.rs).
    fault::boot_ok();
    let mut tick: u32 = 0;
    loop {
        Timer::after_secs(5).await;
        tick = tick.wrapping_add(1);
        // Reset cause, once per boot - and from inside the loop, not from task start: the first
        // log of the task fires before the UART is up, so a line printed there is simply lost
        // (measured 2026-11-22: the line was in the binary and never appeared on the console).
        // `tick` was already incremented above, so the first iteration is 1.
        if tick == 1 {
            // Reset cause, once per boot: the crash record only covers panics and hard faults (fault.rs
            // stores those and resets deliberately), so a reset with no record has to be attributed from
            // here - watchdog vs power-on vs brownout.
            {
                use embassy_rp::pac::POWMAN;
                let cr = POWMAN.chip_reset().read();
                log::info!(
                    "[rst] por={} bor={} run_low={} wdt(powman={} async={} rsm={} swcore={}) glitch={} rescue={} swcore_pd={}",
                    cr.had_por(),
                    cr.had_bor(),
                    cr.had_run_low(),
                    cr.had_watchdog_reset_powman(),
                    cr.had_watchdog_reset_powman_async(),
                    cr.had_watchdog_reset_rsm(),
                    cr.had_watchdog_reset_swcore(),
                    cr.had_glitch_detect(),
                    cr.had_rescue(),
                    cr.had_swcore_pd()
                );
            }
        }
        log::info!(
            "[hb] shlosilo-pico2; {version} (build={})",
            crate::console::BUILD_FLAVOR
        );
        {
            let mut buf = [0u8; 160];
            let mut w = sign_smoke::BufWriter::new(&mut buf);
            psram_status_line(&mut w);
            log::info!("{}", w.as_str());
        }
        {
            let mut buf = [0u8; 128];
            let mut w = sign_smoke::BufWriter::new(&mut buf);
            panel::status_line(&mut w);
            log::info!("{}", w.as_str());
        }
        if let Some(line) = fault::report() {
            log::info!("{line}");
        }
        #[cfg(feature = "bench")]
        if tick.is_multiple_of(4) {
            match sign_smoke::report() {
                Some(r) => log::info!("{r}"),
                None => log::info!("[smoke] report not ready yet"),
            }
        }
    }
}

/// Heap-free carrier entry (`--no-default-features`): no allocator, no USB console, no heap.
///
/// This flavor exists to make A4-05 checkable rather than asserted: the image links with NO
/// `#[global_allocator]` (any `alloc::` use anywhere becomes a link error), it still contains the
/// sign path and its static pool, and it reports over defmt RTT - which needs no heap either.
/// It is also the skeleton a carrier without an OS shell starts from: bring-up, then wait for the
/// flow to be added. PSRAM is deliberately not brought up here: with no input surface there is no
/// request to sign, and the pool's capacity latch belongs to the flow that uses it.
#[cfg(not(feature = "console"))]
#[embassy_executor::main]
async fn main(_spawner: Spawner) -> ! {
    let p = embassy_rp::init(Default::default());
    psram_bringup(p.QMI_CS1, p.PIN_19);
    // Latch the same capacity check the console flavor runs, so a profile that outgrew the static
    // pool is visible in this flavor too (it is the flavor a product carrier starts from).
    let pool_ok = sign_pool::note_capacity();
    defmt::info!(
        "pico2 heap-free flavor: no allocator registered; sign arena {} B, layout {} B, pool ok = {}",
        sign_pool::SIGN_ARENA_BYTES,
        sign_pool::layout_bytes(),
        pool_ok
    );
    // Keep the sign stretch in the image. Nothing calls it yet - there is no input surface in this
    // flavor - but the point of the artifact is that the sign path is LINKED WITHOUT an allocator,
    // and without a reference the linker would collect it (a 19 KiB image that proves nothing).
    // Same idiom as the C-host keep table: a `#[used]` address reference.
    #[used]
    static KEEP_SIGN_STRETCH: fn(
        shlosilo::business::sign::SignInput<'_>,
        shlosilo::ur::ur_encode::UrTypeTag,
        shlosilo::network::Network,
        &[u8],
        Option<&[u8]>,
        &mut [u8],
    ) -> Result<usize, shlosilo::error::ShlosiloError> = crate::sign_pool::sign_stretch;
    let _ = &KEEP_SIGN_STRETCH;
    loop {
        Timer::after_secs(60).await;
    }
}

/// Console-carrier entry (default flavor): heap + USB console + the on-device smoke report.
#[cfg(feature = "console")]
#[embassy_executor::main]
async fn main(spawner: Spawner) {
    console_carrier_main(spawner).await
}

#[cfg(feature = "console")]
async fn console_carrier_main(spawner: Spawner) {
    // Crash record from the previous run (if the last boot died): render it
    // before anything else, so the console report can show it.
    fault::init();

    // Stack high-water baseline (bench builds): paint before any deep call
    // chain runs, so `stack` can report the deepest use since boot.
    #[cfg(feature = "bench")]
    stack_paint::paint();

    // SAFETY: runs once at startup, before any allocation happens.
    unsafe {
        HEAP.sram.init(
            core::ptr::addr_of_mut!(SRAM_HEAP_MEM) as usize,
            SRAM_HEAP_SIZE,
        )
    }

    let p = embassy_rp::init(Default::default());

    psram_bringup(p.QMI_CS1, p.PIN_19);

    // Bring up the hardware TRNG through its singleton owner (see trng.rs;
    // all register access is serialized through this instance).
    trng::instance().lock().await.init();

    // XMR perf-timing probes (diagnostic builds): hand this host's
    // millisecond clock to the shlosilo timing hooks (tx-phase / BP+ prove
    // / CryptoNight) so phase decomposition runs are possible on-device.
    #[cfg(feature = "perf-timing")]
    perf_timing::register();

    // Side-by-side upstream driver for bench cross-checks (see EMB_TRNG).
    // Bench builds only: it bypasses the trng::instance() single-owner
    // discipline, so production images do not contain it (audit #17).
    #[cfg(feature = "bench")]
    EMB_TRNG.lock(|cell| {
        *cell.borrow_mut() = Some(embassy_rp::trng::Trng::new(
            p.TRNG,
            TrngIrqs,
            embassy_rp::trng::Config::default(),
        ));
    });

    // Bench temperature path (see TEMP_ADC).
    #[cfg(feature = "bench")]
    TEMP_ADC.lock(|cell| {
        let adc = embassy_rp::adc::Adc::new_blocking(p.ADC, embassy_rp::adc::Config::default());
        let ch = embassy_rp::adc::Channel::new_temp_sensor(p.ADC_TEMP_SENSOR);
        *cell.borrow_mut() = Some((adc, ch));
    });

    // ---- panel bring-up (P0/P1): LCD + touch ----
    // ST7796S on SPI1 (vendor init sequence port; see lcd.rs) and FT6236
    // touch on I2C1 (auto-detected; see touch.rs), with one shared
    // reset line (GP16). Boot runs the full bring-up so a fresh flash
    // shows the test pattern with no console interaction; the `panel`
    // command re-runs it. Pin map: docs/pico2-hardware-pinmap.md.
    panel::install(panel::Panel {
        lcd: lcd::St7796::new(
            embassy_rp::spi::Spi::new_blocking_txonly(
                p.SPI1,
                p.PIN_14,
                p.PIN_15,
                lcd::spi_config(),
            ),
            Output::new(p.PIN_12, Level::Low),  // D/C
            Output::new(p.PIN_13, Level::High), // CS (idle high)
            Output::new(p.PIN_18, Level::High), // backlight on
        ),
        // The touch transport is bit-banged (see touch.rs for why the
        // I2C controller path was abandoned: unbounded waits hang the
        // firmware on bus states it does not like).
        touch: touch::Touch::new(),
        rst: Output::new(p.PIN_16, Level::High),
    });
    panel::reinit();

    let driver = Driver::new(p.USB, Irqs);
    // Each task pool holds one slot, so these first spawns cannot fail.
    spawner.spawn(usb_console_task(driver).unwrap());
    spawner.spawn(console_report_task().unwrap());

    info!(
        "pico2 alive; shlosilo {}",
        shlosilo::ffi::version::SHLOSILO_VERSION_STRING.trim_end_matches('\0')
    );

    // ---- camera bring-up (P3; bench-only until the scan flow lands) ----
    // Runs after the console tasks are up, so the ~0.6 s of vendor-table
    // delays cannot delay the first console bytes.
    #[cfg(feature = "bench")]
    {
        let cam = camera::init(camera::Pins {
            d0: p.PIN_0,
            d1: p.PIN_1,
            d2: p.PIN_2,
            d3: p.PIN_3,
            d4: p.PIN_4,
            d5: p.PIN_5,
            d6: p.PIN_6,
            d7: p.PIN_7,
            vsync: p.PIN_8,
            href: p.PIN_9,
            pclk: p.PIN_10,
            xclk: p.PIN_11,
            xclk_slice: p.PWM_SLICE5,
            pwdn: p.PIN_24,
            sda: p.PIN_28,
            scl: p.PIN_29,
            pio: p.PIO0,
            i2c: p.I2C0,
            dma: p.DMA_CH0,
        })
        .await;
        camera::install(cam);
    }

    // Pico 2 (non-wireless): LED on GPIO25.
    let mut led = Output::new(p.PIN_25, Level::Low);
    loop {
        led.toggle();
        Timer::after_millis(500).await;
    }
}
