//! SSD1327 128x128 panel: 4-wire SPI0 through the kernel's `spidev` ioctl ABI, DC and
//! RST through `/sys/class/gpio`.
//!
//! # Why the raw ioctl ABI
//!
//! `spidev` has no sysfs write path and this carrier takes no third-party crates, so a
//! transfer is `SPI_IOC_MESSAGE(1)` plus the kernel's 32-byte `struct spi_ioc_transfer`.
//! Both are frozen ABI (`include/uapi/linux/spi/spidev.h`); the four request numbers are
//! `_IOW('k', n, T)` encodings, which means they depend on `T`'s *size* — hence the
//! compile-time size assertion on the struct instead of a comment saying "32 bytes".
//!
//! This is the same path the bring-up receipt took (`board/ssd1327.py` wraps the identical
//! ioctls), so the request numbers, the init sequence, the reset pulse and the 1 KiB
//! chunking below are measured on this panel, not derived from a datasheet.
//!
//! # Panel facts the code depends on
//!
//! * 128x128, 4 bits per pixel, 16 grey levels => **8192 B per frame**, 64 B per row,
//!   2 pixels per byte.
//! * GDDRAM nibble order: **even column = low nibble, odd column = high nibble**.
//! * The panel is drawn light-on-dark ("positive polarity"): a lit pixel is a *high*
//!   nibble. QR and image frames stay positive-polarity; a selected text row inverts only
//!   its glyphs over a filled bar.
//! * Column address is in byte units (`0x15`), row address in rows (`0x75`).
//! * 4-wire SPI, mode 0, 8 bits per word, CS is the controller's hardware CS0 — nothing in
//!   this file touches CS, DC and RST are the only pins the CPU drives.
//!
//! # The outer pixel ring
//!
//! Row 0, row 127, column 0 and column 127 are kept dark by every text page: the ring is
//! this carrier's own "the layout still fits the glass" invariant. [`Panel::edge_touch`]
//! scans for a violation and [`Panel::draw_text_page`] answers with an error instead of
//! showing an overflowing page as if it were fine. Image screens (the panel test) are
//! allowed to light it — that is how the ring gets proven addressable at all.

#[cfg(test)]
use std::cell::{Cell, RefCell};
use std::fs::OpenOptions;
use std::io;
use std::os::raw::{c_int, c_ulong, c_void};
use std::os::unix::io::AsRawFd;
use std::thread;
use std::time::Duration;
#[cfg(feature = "render-bench")]
use std::time::Instant;

use crate::font::FONT_6X8;
use crate::gpio::{Direction, SysfsGpio};

/// Panel width in pixels.
pub const WIDTH: usize = 128;
/// Panel height in pixels (rows == GDDRAM rows, no offset).
pub const HEIGHT: usize = 128;
/// Bytes in one GDDRAM row: 128 pixels at 4 bpp.
pub const ROW_BYTES: usize = WIDTH / 2;
/// Bytes in one whole frame: 64 B x 128 rows.
pub const FRAME_BYTES: usize = ROW_BYTES * HEIGHT;

/// The SPI bus the panel sits on (SPI0_M0, hardware CS0). See the README for the wiring.
const SPI_DEVICE: &str = "/dev/spidev0.0";
/// Data/command select, plain GPIO.
const DC_PIN: u16 = 52;
/// Reset, plain GPIO, active low (idles high).
const RST_PIN: u16 = 53;
/// Panel clock. 8 MHz is what the bring-up measured (a full frame in ~96 ms including the
/// 1bpp->4bpp conversion on the Python side).
const SPI_SPEED_HZ: u32 = 8_000_000;
/// The panel is 4-wire SPI and its serial word is a byte.
const SPI_BITS_PER_WORD: u8 = 8;
/// SPI mode 0: clock idles low, data is sampled on the rising edge.
const SPI_MODE: u8 = 0;
/// Bytes per `SPI_IOC_MESSAGE` call.
///
/// 8192 B in one ioctl is what a small kernel transfer buffer refuses, and the bring-up
/// chunked at exactly this size; keeping the number keeps the proven behaviour.
const TRANSFER_MAX: usize = 1024;
/// Reset pulse width (each half). The bring-up receipt uses 50 ms.
const RESET_PULSE: Duration = Duration::from_millis(50);

// ---- include/uapi/linux/spi/spidev.h ---------------------------------------------
// _IOW('k', 1, __u8), _IOW('k', 3, __u8), _IOW('k', 4, __u32) and
// _IOW('k', 0, char[32]) — sizes encoded, hence the assertion below.
const SPI_IOC_WR_MODE: c_ulong = 0x4001_6B01;
const SPI_IOC_WR_BITS_PER_WORD: c_ulong = 0x4001_6B03;
const SPI_IOC_WR_MAX_SPEED_HZ: c_ulong = 0x4004_6B04;
const SPI_IOC_MESSAGE_1: c_ulong = 0x4020_6B00;

extern "C" {
    /// `int ioctl(int fd, unsigned long request, ...)`.
    ///
    /// Declared here rather than pulled from a crate: both glibc and musl (the two faces
    /// this carrier is built for) export the symbol, and the request number itself carries
    /// the argument's direction and size, so the variadic tail is exactly how the ABI is
    /// spoken.
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

/// `struct spi_ioc_transfer` with a full-duplex-less (write-only) transfer.
///
/// Layout is the kernel's, field for field: two 64-bit user pointers, the length, the
/// per-transfer speed, the inter-transfer delay, the word size, the chip-select-change
/// flag and 4 bytes of padding. `u64` fields keep their 8-byte alignment on the 32-bit ARM
/// target, which is what makes the Rust layout identical to the C one there too.
///
/// Nothing here is serialised: the struct is handed to the kernel by pointer, so it is
/// interpreted in native layout — both targets this carrier builds for are little-endian
/// ARM, which is the same interpretation the kernel uses.
#[repr(C)]
#[derive(Debug, Default)]
struct SpiIocTransfer {
    tx_buf: u64,
    rx_buf: u64,
    len: u32,
    speed_hz: u32,
    delay_usecs: u16,
    bits_per_word: u8,
    cs_change: u8,
    pad: u32,
}

// The size is not a preference: `SPI_IOC_MESSAGE(1)` is `_IOW('k', 0, char[32])`, so a
// struct of any other size would be a different ioctl number than the one above.
const _: () = assert!(std::mem::size_of::<SpiIocTransfer>() == 32);

/// The luma.oled SSD1327 init sequence, verbatim — known good on this panel.
///
/// One slice per command so the register/data split stays visible: the first byte is the
/// command, the rest are its arguments. `0xAE` (display off) first, `0xAF` (display on)
/// last, so nothing is shown while the panel is being configured.
const INIT_SEQUENCE: &[&[u8]] = &[
    &[0xAE],                                                 // display off
    &[0xA0, 0x53],                                           // remap
    &[0xA1, 0x00],                                           // start line
    &[0xA2, 0x00],                                           // offset
    &[0xA4],                                                 // normal display
    &[0xA8, 0x7F],                                           // multiplex 1/128
    &[0xB8, 0x01, 0x11, 0x22, 0x32, 0x43, 0x54, 0x65, 0x76], // greyscale table
    &[0xB3, 0x00],                                           // clock divider
    &[0xAB, 0x01],                                           // internal VDD
    &[0xB1, 0xF1],                                           // phase periods
    &[0xBC, 0x08],                                           // pre-charge voltage
    &[0xBE, 0x07],                                           // VCOMH
    &[0xD5, 0x62],                                           // 2nd pre-charge
    &[0xB6, 0x0F],                                           // 2nd pre-charge period
    &[0xAF],                                                 // display on
];

/// Width of one character cell at scale 1, in pixels (5 glyph columns + 1 spacing).
pub const CELL_W: i32 = 6;
/// Height of one character cell at scale 1, in pixels.
pub const CELL_H: i32 = 8;
/// Columns of a cell that carry glyph pixels; column 5 is the spacing column.
const GLYPH_COLS: usize = 5;

/// Characters one text row holds at `scale` without lighting the outer ring.
///
/// The count is derived from the glass, not chosen: the last lit pixel of the last cell
/// must stay left of column 127, i.e.
/// `TEXT_MARGIN + (n-1)*CELL_W*scale + (GLYPH_COLS-1)*scale <= WIDTH-2`. At 1x that is
/// **21** characters (the 22nd cell's only pixel inside the glass would be its spacing
/// column, which is never drawn, so 21 is the honest maximum); at 2x it is **10**.
///
/// This is the number a review row is wrapped at, which is why it lives next to the
/// ring invariant instead of in the caller.
pub const fn row_cols(scale: usize) -> usize {
    let s = if scale == 0 { 1 } else { scale } as i32;
    let budget = WIDTH as i32 - 2 - TEXT_MARGIN - (GLYPH_COLS as i32 - 1) * s;
    if budget < 0 {
        return 0;
    }
    (budget / (CELL_W * s)) as usize + 1
}

/// Margin a text page keeps from the glass edge, in pixels.
///
/// 2 px, not 1: the font's leftmost glyph column can be lit (`!`, `|`, the box-drawing
/// characters), so a 1 px margin would make the ring invariant depend on which characters
/// a page happens to contain.
pub const TEXT_MARGIN: i32 = 2;

/// The panel plus its frame buffer.
pub struct Panel {
    spi: std::fs::File,
    dc: SysfsGpio,
    rst: SysfsGpio,
    /// 128 rows x 64 B. Nibble order per [`Panel::set_pixel`].
    fb: [u8; FRAME_BYTES],
    #[cfg(test)]
    show_ok: bool,
    #[cfg(test)]
    show_attempts: Cell<usize>,
    #[cfg(test)]
    show_fail_at: Option<usize>,
    #[cfg(test)]
    show_history: RefCell<Vec<[u8; FRAME_BYTES]>>,
}

impl Panel {
    /// Open the bus, claim DC and RST, reset the panel, run the init sequence and show a
    /// dark frame.
    ///
    /// Every step that a board can get wrong (missing `/dev/spidev0.0` — the stock image
    /// ships SPI0 disabled, see the README — an unexportable pin, a refused ioctl) comes
    /// back as an `io::Error` whose message is one ASCII line. Nothing panics.
    pub fn open() -> io::Result<Panel> {
        let spi = OpenOptions::new()
            .read(true)
            .write(true)
            .open(SPI_DEVICE)
            .map_err(|e| io::Error::new(e.kind(), format!("{SPI_DEVICE}: cannot open: {e}")))?;
        let fd = spi.as_raw_fd();
        configure_spi(fd)?;

        // RST idles high, DC idles low (command mode) — the levels the proven sequence
        // starts from.
        let dc = SysfsGpio::claim(DC_PIN, Direction::OutLow)?;
        let rst = SysfsGpio::claim(RST_PIN, Direction::OutHigh)?;
        let mut panel = Panel {
            spi,
            dc,
            rst,
            fb: [0u8; FRAME_BYTES],
            #[cfg(test)]
            show_ok: false,
            #[cfg(test)]
            show_attempts: Cell::new(0),
            #[cfg(test)]
            show_fail_at: None,
            #[cfg(test)]
            show_history: RefCell::new(Vec::new()),
        };
        panel.reset()?;
        for command in INIT_SEQUENCE {
            panel.command(command)?;
        }
        // Power-on GDDRAM contents are undefined; a dark frame is the only safe start.
        panel.clear();
        panel.show()?;
        Ok(panel)
    }

    /// A panel with no hardware behind it, for host tests of the drawing code: the frame
    /// buffer is the only state it touches. Test builds only.
    #[cfg(test)]
    pub fn detached() -> Panel {
        Panel {
            spi: OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")
                .expect("/dev/null"),
            dc: SysfsGpio::detached(DC_PIN),
            rst: SysfsGpio::detached(RST_PIN),
            fb: [0u8; FRAME_BYTES],
            show_ok: false,
            show_attempts: Cell::new(0),
            show_fail_at: None,
            show_history: RefCell::new(Vec::new()),
        }
    }

    /// A detached panel whose `show` succeeds without touching hardware.
    #[cfg(test)]
    pub fn detached_ok() -> Panel {
        let mut panel = Panel::detached();
        panel.show_ok = true;
        panel
    }

    /// A detached panel that fails the 1-based `index`-th successful-path show.
    #[cfg(test)]
    pub fn detached_with_show_fail_at(index: usize) -> Panel {
        let mut panel = Panel::detached_ok();
        panel.show_fail_at = Some(index);
        panel
    }

    /// Framebuffers recorded by successful detached shows. Test builds only.
    #[cfg(test)]
    pub fn show_history(&self) -> Vec<[u8; FRAME_BYTES]> {
        self.show_history.borrow().clone()
    }

    /// RST low for [`RESET_PULSE`], then high for the same, then a moment for the
    /// controller's charge pump to settle.
    fn reset(&self) -> io::Result<()> {
        self.rst.drive(true)?;
        thread::sleep(RESET_PULSE);
        self.rst.drive(false)?;
        thread::sleep(RESET_PULSE);
        self.rst.drive(true)?;
        thread::sleep(RESET_PULSE);
        Ok(())
    }

    /// Send command bytes (DC low).
    pub fn command(&self, bytes: &[u8]) -> io::Result<()> {
        self.dc.drive(false)?;
        self.transfer(bytes)
    }

    /// One `SPI_IOC_MESSAGE(1)` write-only transfer.
    fn transfer(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > u32::MAX as usize {
            // Unreachable (callers chunk at TRANSFER_MAX); refused rather than truncated.
            return Err(io::Error::other(format!(
                "{SPI_DEVICE}: transfer of {} B is longer than u32::MAX",
                bytes.len()
            )));
        }
        let mut transfer = SpiIocTransfer {
            // SAFETY-adjacent note: these two are plain integer fields of the ABI struct;
            // the pointer is only meaningful for the duration of the ioctl below.
            tx_buf: bytes.as_ptr() as u64,
            rx_buf: 0,
            len: bytes.len() as u32,
            // 0 = "use the speed / word size already set on the device".
            speed_hz: 0,
            delay_usecs: 0,
            bits_per_word: 0,
            cs_change: 0,
            pad: 0,
        };
        // SAFETY: `ioctl` is the C library's variadic entry point (declared above). The
        // ABI relied on is `include/uapi/linux/spi/spidev.h`: `SPI_IOC_MESSAGE(1)` is
        // `_IOW('k', 0, char[32])`, i.e. the third argument must be a pointer to exactly
        // one 32-byte `struct spi_ioc_transfer` — asserted above — and the kernel copies
        // that struct in before it looks at the buffers. `tx_buf` points at `bytes`, which
        // is borrowed for the whole call and is not written to (this is a write-only
        // transfer: `rx_buf` is 0, so the kernel reads the tx buffer only). The mutable
        // pointer is how the ABI hands the struct over; nothing in Rust mutates it.
        let rc = unsafe {
            ioctl(
                self.spi.as_raw_fd(),
                SPI_IOC_MESSAGE_1,
                &mut transfer as *mut SpiIocTransfer as *mut c_void,
            )
        };
        if rc < 0 {
            let error = io::Error::last_os_error();
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "{SPI_DEVICE}: transfer of {} B failed: {error}",
                    bytes.len()
                ),
            ));
        }
        if (rc as usize) < bytes.len() {
            return Err(io::Error::other(format!(
                "{SPI_DEVICE}: short transfer ({} of {} B)",
                rc,
                bytes.len()
            )));
        }
        Ok(())
    }

    /// Send the whole frame buffer: window the full panel, then stream the 8192 B in
    /// [`TRANSFER_MAX`] chunks with DC held high.
    ///
    /// `&self` on purpose — the frame buffer is read, not changed, and the only mutable
    /// thing involved is the local transfer struct.
    pub fn show(&self) -> io::Result<()> {
        self.show_chunks(TRANSFER_MAX)
    }

    /// Send the whole frame buffer with a caller-selected SPI chunk size.
    ///
    /// The command bytes, DC transitions and frame bytes are identical to [`Panel::show`];
    /// only the boundaries between `SPI_IOC_MESSAGE(1)` calls change.
    fn show_chunks(&self, chunk_size: usize) -> io::Result<()> {
        if chunk_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "panel: SPI chunk size must be greater than zero",
            ));
        }
        #[cfg(test)]
        if self.show_ok {
            let attempt = self.show_attempts.get() + 1;
            self.show_attempts.set(attempt);
            if self.show_fail_at == Some(attempt) {
                return Err(io::Error::other(format!(
                    "panel: injected show failure at {attempt}"
                )));
            }
            self.show_history.borrow_mut().push(self.fb);
            return Ok(());
        }
        // Column address in byte units, row address in rows: start at (0,0), end at
        // (0x7F, 0x7F). The controller wraps within the window, which is why the full
        // 0..=0x7F range is sent even though the panel is 64 byte-columns wide — the
        // bring-up used exactly these bytes on this panel.
        self.command(&[0x15, 0x00, 0x7F])?;
        self.command(&[0x75, 0x00, 0x7F])?;
        self.dc.drive(true)?;
        for chunk in self.fb.chunks(chunk_size) {
            self.transfer(chunk)?;
        }
        Ok(())
    }

    /// Run the benchmark loop against an injected writer. Zero iterations performs warm-ups
    /// only; the public panel entry point rejects zero before calling here.
    #[cfg(feature = "render-bench")]
    fn bench_show_chunks_with<F>(sizes: &[usize], iterations: usize, mut write: F) -> io::Result<()>
    where
        F: FnMut(usize) -> io::Result<()>,
    {
        for &size in sizes {
            if let Err(error) = write(size) {
                println!("bench spi chunk={size} error=\"{error}\"");
                continue;
            }
            if iterations == 0 {
                continue;
            }
            let mut total = Duration::ZERO;
            let mut min = Duration::MAX;
            let mut max = Duration::ZERO;
            let mut failed = false;
            for _ in 0..iterations {
                let started = Instant::now();
                if let Err(error) = write(size) {
                    println!("bench spi chunk={size} error=\"{error}\"");
                    failed = true;
                    break;
                }
                let elapsed = started.elapsed();
                total += elapsed;
                min = min.min(elapsed);
                max = max.max(elapsed);
            }
            if failed {
                continue;
            }
            println!(
                "bench spi chunk={size} avg_us={} min_us={} max_us={}",
                total.as_micros() / iterations as u128,
                min.as_micros(),
                max.as_micros()
            );
        }
        Ok(())
    }

    /// Warm up and time full-frame writes at each SPI chunk size.
    ///
    /// Each size gets one unmeasured warm-up followed by `iterations` individually timed
    /// writes. The machine-parsable result reports integer microseconds per complete frame.
    #[cfg(feature = "render-bench")]
    pub fn bench_show_chunks(&self, sizes: &[usize], iterations: usize) -> io::Result<()> {
        if iterations == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "panel: benchmark iterations must be greater than zero",
            ));
        }
        Self::bench_show_chunks_with(sizes, iterations, |size| self.show_chunks(size))
    }

    /// Fill the whole frame buffer: `on` = every pixel lit (white), else all dark.
    pub fn fill(&mut self, on: bool) {
        self.fb.fill(if on { 0xFF } else { 0x00 });
    }

    /// Clear the frame buffer to black (the display keeps the previous frame until
    /// [`Panel::show`]).
    pub fn clear(&mut self) {
        self.fill(false);
    }

    /// Alternating `block` x `block` squares — proves individual pixels address, which a
    /// uniform fill does not.
    pub fn checkerboard(&mut self, block: i32) {
        let block = block.max(1);
        for y in 0..HEIGHT as i32 {
            for x in 0..WIDTH as i32 {
                let on = ((x / block) + (y / block)) % 2 == 0;
                self.set_pixel(x, y, on);
            }
        }
    }

    /// A `thickness`-pixel rectangle around the whole panel — the one image that lights
    /// the outer ring on purpose (column 0/127 and row 0/127 are the last pixels the
    /// windowing can get wrong).
    pub fn border(&mut self, thickness: i32) {
        let t = thickness.max(1);
        for y in 0..HEIGHT as i32 {
            for x in 0..WIDTH as i32 {
                let on = x < t || y < t || x >= WIDTH as i32 - t || y >= HEIGHT as i32 - t;
                self.set_pixel(x, y, on);
            }
        }
    }

    /// Set one pixel. Coordinates outside the glass are dropped, so a caller can draw a
    /// line that overhangs and still get the part that fits (no panic, no wrap-around).
    pub fn set_pixel(&mut self, x: i32, y: i32, on: bool) {
        if x < 0 || y < 0 || x >= WIDTH as i32 || y >= HEIGHT as i32 {
            return;
        }
        let (x, y) = (x as usize, y as usize);
        let index = y * ROW_BYTES + x / 2;
        // Even column -> low nibble, odd column -> high nibble.
        let shift = if x % 2 == 0 { 0 } else { 4 };
        let mask = 0x0F_u8 << shift;
        if on {
            self.fb[index] |= mask;
        } else {
            self.fb[index] &= !mask;
        }
    }

    /// Read one pixel; out-of-range coordinates read as dark.
    pub fn pixel(&self, x: i32, y: i32) -> bool {
        if x < 0 || y < 0 || x >= WIDTH as i32 || y >= HEIGHT as i32 {
            return false;
        }
        let (x, y) = (x as usize, y as usize);
        let shift = if x % 2 == 0 { 0 } else { 4 };
        (self.fb[y * ROW_BYTES + x / 2] >> shift) & 0x0F != 0
    }

    /// The raw 8192 B frame.
    ///
    /// Test-only on purpose: nothing on the board needs to read the buffer back (the panel
    /// gets it through [`Panel::show`]), and the host tests want the bytes rather than a
    /// pixel loop when they are proving the nibble order.
    #[cfg(test)]
    pub fn frame(&self) -> &[u8; FRAME_BYTES] {
        &self.fb
    }

    /// Which part of the outer ring is lit, if any: `Some("row 0")`, `Some("column 127")`
    /// and so on. `None` means the ring is dark.
    pub fn edge_touch(&self) -> Option<&'static str> {
        for (y, name) in [(0_usize, "row 0"), (HEIGHT - 1, "row 127")] {
            let row = &self.fb[y * ROW_BYTES..(y + 1) * ROW_BYTES];
            if row.iter().any(|byte| *byte != 0) {
                return Some(name);
            }
        }
        if (0..HEIGHT as i32).any(|y| self.pixel(0, y)) {
            return Some("column 0");
        }
        if (0..HEIGHT as i32).any(|y| self.pixel(WIDTH as i32 - 1, y)) {
            return Some("column 127");
        }
        None
    }

    /// Fill a rectangle in the frame buffer, clipping it to the glass.
    pub fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, on: bool) {
        if w <= 0 || h <= 0 {
            return;
        }
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = x.saturating_add(w).min(WIDTH as i32);
        let y1 = y.saturating_add(h).min(HEIGHT as i32);
        for py in y0..y1 {
            for px in x0..x1 {
                self.set_pixel(px, py, on);
            }
        }
    }

    /// Draw one string at `(x, y)` (top-left of the first cell) at `scale`.
    ///
    /// ASCII only, 1x or 2x: a character outside `0x20..=0x7E` is *blank* — it still
    /// advances by one cell, so a line with an unprintable byte keeps the columns of the
    /// characters after it in place. Nothing here ever panics on a bad character.
    ///
    /// `scale` is clamped to at least 1 (0 would draw nothing and silently lose text).
    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, scale: usize) {
        self.draw_text_polarity(x, y, text, scale, true);
    }

    /// Draw text with the opposite polarity, for a selected row's filled background.
    pub fn draw_text_inverse(&mut self, x: i32, y: i32, text: &str, scale: usize) {
        self.draw_text_polarity(x, y, text, scale, false);
    }

    /// Shared glyph rasterizer; `on` selects normal or inverse text polarity.
    fn draw_text_polarity(&mut self, x: i32, y: i32, text: &str, scale: usize, on: bool) {
        let scale = scale.max(1) as i32;
        let mut pen = x;
        for ch in text.chars() {
            if pen >= WIDTH as i32 {
                // Everything further right is off the glass; stop instead of spinning.
                break;
            }
            if let Some(rows) = glyph(ch) {
                for (row, bits) in rows.iter().enumerate() {
                    for col in 0..GLYPH_COLS {
                        // MSB = leftmost pixel, and column 5 is spacing: never drawn.
                        if bits & (0x80_u8 >> col) == 0 {
                            continue;
                        }
                        for dy in 0..scale {
                            for dx in 0..scale {
                                self.set_pixel(
                                    pen + col as i32 * scale + dx,
                                    y + row as i32 * scale + dy,
                                    on,
                                );
                            }
                        }
                    }
                }
            }
            // Advances for blank *and* unknown characters: the cell grid is the contract.
            pen += CELL_W * scale;
        }
    }

    /// Draw a block of lines from the top-left corner ([`TEXT_MARGIN`], [`TEXT_MARGIN`]).
    pub fn draw_lines(&mut self, lines: &[&str], scale: usize) {
        self.draw_lines_at(TEXT_MARGIN, TEXT_MARGIN, lines, scale);
    }

    /// Draw lines from `(x, y)`, one cell each, no wrapping.
    pub fn draw_lines_at(&mut self, x: i32, y: i32, lines: &[&str], scale: usize) {
        let step = CELL_H * scale.max(1) as i32;
        for (index, line) in lines.iter().enumerate() {
            self.draw_text(x, y + index as i32 * step, line, scale);
        }
    }

    /// Draw a block vertically centred on the glass, each line horizontally centred too.
    ///
    /// Used by the identity page, where the point is "the panel is alive and here is what
    /// it is"; the review pages are top-aligned because their lines have an order that
    /// matters.
    pub fn draw_block_centred(&mut self, lines: &[&str], scale: usize) {
        let scale = scale.max(1);
        let step = CELL_H * scale as i32;
        let block = step * lines.len() as i32;
        let top = (HEIGHT as i32 - block) / 2;
        for (index, line) in lines.iter().enumerate() {
            let width = text_width(line, scale);
            let x = (WIDTH as i32 - width) / 2;
            self.draw_text(x, top + index as i32 * step, line, scale);
        }
    }
}

/// Pixels one line of `text` occupies at `scale` (6 per character at 1x).
pub fn text_width(text: &str, scale: usize) -> i32 {
    text.chars().count() as i32 * CELL_W * scale.max(1) as i32
}

/// How many characters fit in `width_px` pixels at `scale`.
pub fn chars_fit(width_px: i32, scale: usize) -> usize {
    let cell = CELL_W * scale.max(1) as i32;
    (width_px.max(0) / cell) as usize
}

/// `text` cut to `max_chars` characters, never inside a UTF-8 sequence.
///
/// Truncation is the carrier's answer for a line wider than the glass: wrapping would be a
/// second paginator (the shell owns where a page ends), and a silent clip past column 126
/// is what [`Panel::edge_touch`] exists to catch.
pub fn clip_chars(text: &str, max_chars: usize) -> &str {
    match text.char_indices().nth(max_chars) {
        Some((index, _)) => &text[..index],
        None => text,
    }
}

/// The 8 rows of one ASCII character, or `None` for anything outside `0x20..=0x7E`.
fn glyph(ch: char) -> Option<&'static [u8; 8]> {
    let code = ch as u32;
    if !(0x20..=0x7E).contains(&code) {
        return None;
    }
    FONT_6X8.get((code - 0x20) as usize)
}

/// SPI mode, word size and clock, through the three `_IOW` ioctls the driver expects.
fn configure_spi(fd: c_int) -> io::Result<()> {
    let mut mode = SPI_MODE;
    let mut bits = SPI_BITS_PER_WORD;
    let mut speed = SPI_SPEED_HZ;
    set_ioctl(fd, SPI_IOC_WR_MODE, "SPI_IOC_WR_MODE", &mut mode)?;
    set_ioctl(
        fd,
        SPI_IOC_WR_BITS_PER_WORD,
        "SPI_IOC_WR_BITS_PER_WORD",
        &mut bits,
    )?;
    set_ioctl(
        fd,
        SPI_IOC_WR_MAX_SPEED_HZ,
        "SPI_IOC_WR_MAX_SPEED_HZ",
        &mut speed,
    )?;
    Ok(())
}

/// One `_IOW` ioctl that hands the kernel a pointer to a single value.
fn set_ioctl<T>(fd: c_int, request: c_ulong, name: &str, value: &mut T) -> io::Result<()> {
    // SAFETY: `ioctl` is the C library's variadic entry point. The ABI relied on is
    // `include/uapi/linux/spi/spidev.h`: `SPI_IOC_WR_MODE` / `_WR_BITS_PER_WORD` are
    // `_IOW('k', 1|3, __u8)` and `_WR_MAX_SPEED_HZ` is `_IOW('k', 4, __u32)`, so the third
    // argument must be a pointer to a single `u8` / `u32` respectively — which is what
    // `value` is, chosen by the caller. The kernel reads (does not write) that many bytes
    // and copies nothing back, so `&mut` is only how Rust lends the local variable's
    // address; the reference outlives the call.
    let rc = unsafe { ioctl(fd, request, value as *mut T as *mut c_void) };
    if rc < 0 {
        let error = io::Error::last_os_error();
        return Err(io::Error::new(
            error.kind(),
            format!("{SPI_DEVICE}: ioctl {name} failed: {error}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A panel with no hardware behind it: the frame buffer is the only state the drawing
    /// code touches, so the pure half of this module is testable on a host.
    ///
    /// `Panel::open` is deliberately not used here — these tests must not need
    /// `/dev/spidev0.0` or an exportable pin, and the two GPIO handles are never exercised
    /// by drawing code.
    fn dark() -> Panel {
        Panel {
            spi: OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")
                .expect("/dev/null"),
            dc: SysfsGpio::detached(DC_PIN),
            rst: SysfsGpio::detached(RST_PIN),
            fb: [0u8; FRAME_BYTES],
            show_ok: false,
            show_attempts: Cell::new(0),
            show_fail_at: None,
            show_history: RefCell::new(Vec::new()),
        }
    }

    #[test]
    fn show_chunks_rejects_zero_before_touching_hardware() {
        let error = dark()
            .show_chunks(0)
            .expect_err("zero-sized chunks must be refused");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn detached_show_history_records_success_and_injects_failure() {
        let mut panel = Panel::detached_ok();
        panel.fill(true);
        panel.show().expect("the first detached show succeeds");
        panel.fill(false);
        panel.show().expect("the second detached show succeeds");
        let history = panel.show_history();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0], [0xFF; FRAME_BYTES]);
        assert_eq!(history[1], [0x00; FRAME_BYTES]);

        let panel = Panel::detached_with_show_fail_at(2);
        panel
            .show()
            .expect("the first show before injection succeeds");
        let error = panel
            .show()
            .expect_err("the second show must fail at the injected index");
        assert!(error.to_string().contains("injected show failure at 2"));
        assert_eq!(
            panel.show_history().len(),
            1,
            "failed shows are not recorded"
        );
    }

    #[cfg(feature = "render-bench")]
    #[test]
    fn bench_show_chunks_continues_after_a_size_error() {
        let mut calls = Vec::new();
        let result = Panel::bench_show_chunks_with(&[0, 1024], 0, |size| {
            calls.push(size);
            if size == 0 {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "synthetic zero-size failure",
                ))
            } else {
                Ok(())
            }
        });
        assert!(result.is_ok());
        assert_eq!(calls, [0, 1024]);
    }

    #[test]
    fn nibble_order_matches_the_panel() {
        let mut panel = dark();
        assert!(!panel.pixel(0, 0));
        panel.set_pixel(0, 0, true);
        // Even column -> low nibble.
        assert_eq!(panel.frame()[0], 0x0F);
        panel.set_pixel(1, 0, true);
        // Odd column -> high nibble.
        assert_eq!(panel.frame()[0], 0xFF);
        panel.set_pixel(0, 0, false);
        assert_eq!(panel.frame()[0], 0xF0);
        // Clearing the high nibble leaves the low one alone.
        panel.set_pixel(1, 0, false);
        assert_eq!(panel.frame()[0], 0x00);
    }

    #[test]
    fn a_frame_is_8192_bytes_of_64_byte_rows() {
        assert_eq!(FRAME_BYTES, 8192);
        assert_eq!(ROW_BYTES, 64);
        let panel = dark();
        assert_eq!(panel.frame().len(), FRAME_BYTES);
    }

    #[test]
    fn unknown_characters_are_blank_but_advance() {
        let mut panel = dark();
        panel.draw_text(0, 0, "\u{4e2d}", 1);
        assert!(panel.frame().iter().all(|byte| *byte == 0));
        panel.draw_text(0, 0, "A\u{4e2d}B", 1);
        // "B" must sit two cells to the right of "A", not one.
        let b_lit = (0..HEIGHT as i32).any(|y| (12..18).any(|x| panel.pixel(x, y)));
        assert!(b_lit, "the cell after the unknown character must carry 'B'");
    }

    #[test]
    fn a_normal_text_page_keeps_the_outer_ring_dark() {
        let mut panel = dark();
        panel.draw_lines_at(
            TEXT_MARGIN,
            TEXT_MARGIN,
            &["SHLOSILO", "luckyfox", "128x128 ssd1327"],
            1,
        );
        assert_eq!(panel.edge_touch(), None);
    }

    #[test]
    fn inverse_row_fills_the_background_and_keeps_glyphs_dark() {
        let mut panel = dark();
        panel.fill_rect(
            TEXT_MARGIN,
            TEXT_MARGIN,
            WIDTH as i32 - 2 * TEXT_MARGIN,
            CELL_H,
            true,
        );
        panel.draw_text_inverse(TEXT_MARGIN, TEXT_MARGIN, "!", 1);

        assert!(
            panel.pixel(TEXT_MARGIN + CELL_W - 1, TEXT_MARGIN),
            "the spacing cell inside the row is background"
        );
        assert!(
            !panel.pixel(TEXT_MARGIN, TEXT_MARGIN + 1),
            "the glyph's leftmost pixel is dark"
        );
        assert_eq!(panel.edge_touch(), None);
    }

    #[test]
    fn a_page_that_touches_the_edge_is_reported() {
        let mut panel = dark();
        // Column 0 on purpose: the leftmost glyph column of `!` is lit (0xF8 row), so a page
        // drawn at x=0 lights the ring and `edge_touch` must say which part.
        panel.draw_text(0, 0, "!", 1);
        assert_eq!(panel.edge_touch(), Some("column 0"));
        // The ring is what is checked, not the whole frame: the same page inside the margin
        // is clean even though it drew pixels.
        let mut panel = dark();
        panel.draw_text(TEXT_MARGIN, TEXT_MARGIN, "!", 1);
        assert_eq!(panel.edge_touch(), None);
        assert!(panel.frame().iter().any(|byte| *byte != 0));
    }

    #[test]
    fn a_row_is_twenty_one_characters_wide_and_a_title_ten() {
        // The wrap width is derived from the glass, not chosen: the last lit pixel of the
        // last cell must stay left of column 127.
        assert_eq!(row_cols(1), 21);
        assert_eq!(row_cols(2), 10);
        let mut panel = dark();
        let row = "x".repeat(row_cols(1));
        panel.draw_text(TEXT_MARGIN, TEXT_MARGIN, &row, 1);
        assert_eq!(panel.edge_touch(), None, "21 characters must fit at 1x");
        // The 22nd cell would start at column 128, i.e. past the glass: `draw_text` stops
        // there, which is exactly why the wrap width is 21 and not 22 characters.
        assert!(TEXT_MARGIN + row_cols(1) as i32 * CELL_W >= WIDTH as i32);
        let mut panel = dark();
        let row = "x".repeat(row_cols(1) + 1);
        panel.draw_text(TEXT_MARGIN, TEXT_MARGIN, &row, 1);
        assert_eq!(panel.edge_touch(), None);
        assert!(!panel.pixel(WIDTH as i32 - 1, TEXT_MARGIN));
    }

    #[test]
    fn clipping_never_splits_a_character() {
        assert_eq!(clip_chars("abcdef", 3), "abc");
        assert_eq!(clip_chars("abc", 3), "abc");
        assert_eq!(clip_chars("a\u{4e2d}b", 2), "a\u{4e2d}");
        assert_eq!(chars_fit(124, 1), 20);
        assert_eq!(chars_fit(124, 2), 10);
    }
}
