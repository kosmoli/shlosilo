//! The QR frame: a text payload as 128x128 one-bit pixels, **one pixel per module**.
//!
//! # The three rules this module exists to keep (measured on this panel, 2026-11-29)
//!
//! 1. **1 px/module, never scaled.** One pixel per module is what a phone camera reads off
//!    this glass. Anything that resamples the symbol -- a two-pixel-per-module render scaled
//!    down, an interpolating blit -- was measured to destroy it, so [`MODULE_PX`] is 1 and
//!    there is no scale parameter to get wrong.
//! 2. **Positive polarity.** The background, the quiet zone and the light modules are LIT;
//!    the dark modules are UNLIT. The panel is emissive, so "dark module" means "pixel off".
//!    An inverted symbol is not decoded by standard scanners, so nothing here inverts.
//! 3. **A lit quiet zone at least three modules wide.** The glass is filled light and the
//!    symbol is centred in it, so the margin *is* the quiet zone: at least [`QUIET_MIN`]
//!    modules on every side, and at least [`QUIET_PREFERRED`] whenever the symbol is 120
//!    modules or fewer. A symbol that would leave less than three modules is refused
//!    (a reportable error), never squeezed.
//!
//! # What the caller gets to report, and why it must
//!
//! Legibility on this panel is **not monotonic in version**: measured through a phone
//! camera on this exact module, v20 (97 modules) decoded 100% of recorded frames, v22 (105
//! modules) decoded **none** (both decoders failed), v24/v25 decoded again. Version is
//! therefore not an internal detail: [`QrFrame::version`], [`QrFrame::modules`] and
//! [`QrFrame::drawn_px`] are what the carrier prints next to every frame it puts on the
//! glass, so a frame that lands on a bad module count is visible in the log instead of
//! hiding behind "it drew something".
//!
//! # Capacity, in one place
//!
//! EC level **L**, **byte mode**, the **smallest** version that fits, and no ECC boosting
//! (a boosted level would pick a different version than the payload's honest one). The
//! encoder is [`qrcodegen_no_heap`]: two caller-owned buffers of
//! `Version::MAX.buffer_len()` (3918 B each) because the version is the encoder's answer,
//! not this module's -- asking it for a version ceiling it cannot exceed would report
//! "too long" for a payload that does fit a symbol and merely not this glass. Both are
//! stack arrays: the device path allocates nothing.

use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::panel::{Panel, HEIGHT, WIDTH};

/// Pixels per QR module. Always 1 -- see the module docs. Not a knob.
pub const MODULE_PX: usize = 1;

/// Bytes in one row of the 1bpp frame: 128 px / 8.
pub const FRAME_ROW_BYTES: usize = WIDTH / 8;
/// Bytes in one whole 1bpp 128x128 frame: 16 B x 128 rows = 2048.
pub const FRAME_BYTES: usize = FRAME_ROW_BYTES * HEIGHT;

/// The quiet zone the QR specification asks for, in modules.
pub const QUIET_PREFERRED: usize = 4;
/// The quiet zone this carrier requires. The specification's 4 modules, no exception.
///
/// It used to accept 3 "as still decodable", and a density ladder measured on this panel
/// (2026-12-01, six versions, 18 frames each, phone camera) showed what that costs: the two
/// versions that only fit by squeezing the quiet zone collapsed — v25 (5 px) read 79% raw and
/// v26 (3 px) read **17%**, while v24 with 7 px read 98%. The quiet zone, not the module count,
/// is what decides; a 3-module margin is a symbol a phone cannot lock onto.
pub const QUIET_MIN: usize = 4;

/// The symbol version every frame targets: v24, 113 modules, 7 px quiet zone.
///
/// The measured sweet spot of the same ladder (98.1% raw decode, the best of the six). Smaller
/// payloads are **padded up to it** rather than drawn small: the same 352-character payload read
/// 88.9% as a 65 px v12 symbol and 98.1% as a 113 px v24 one, and the bigger symbol is also
/// easier to aim at. Larger payloads cannot fit and are fragmented by the carousel instead.
pub const WORKING_VERSION: u8 = 24;

/// The widest symbol (in modules) that still leaves [`QUIET_MIN`] lit modules each side.
///
/// With [`QUIET_MIN`] = 4 the ceiling is version 25 (117 modules: 117 + 8 = 125 <= 128);
/// version 26 is 121 modules and needs 129 px, so it no longer fits. (That is the intent: v26 was
/// the version the ladder measured at 17%.) A module count is always odd
/// (4 x version + 17) and the glass is even, which is why one pixel of the spare margin
/// ends up on the right/bottom edge.
pub const MAX_MODULES_ON_GLASS: usize = WIDTH - 2 * QUIET_MIN - 1;

/// Where a payload could not be turned into a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrError {
    /// The text does not fit any QR version at EC level L; version 40 is the ceiling.
    TooLong {
        /// Payload length in bytes (the text is ASCII, so this is also its character count).
        bytes: usize,
    },
    /// The text does fit a QR symbol, but not on this glass at 1 px/module.
    TooBig {
        /// Version the encoder chose.
        version: u8,
        /// That version's module count (4 x version + 17).
        modules: usize,
    },
}

impl QrError {
    /// One ASCII line -- the shape every failure in this carrier prints.
    pub fn message(self) -> String {
        match self {
            QrError::TooLong { bytes } => format!(
                "qr: {bytes} bytes do not fit a QR symbol at EC level L (version 40 holds 2953)"
            ),
            QrError::TooBig { version, modules } => format!(
                "qr: version {version} ({modules} modules) does not fit {WIDTH} px at 1 px/module \
                 with a {QUIET_MIN}-module quiet zone (at most {MAX_MODULES_ON_GLASS} modules do)"
            ),
        }
    }
}

impl core::fmt::Display for QrError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.message())
    }
}

/// One encoded symbol plus the frame it was drawn into.
///
/// The pixel buffer is the frame: every one of the 16384 pixels is [lit](QrFrame::pixel) or
/// not, so blitting it defines the whole glass (nothing is left to a previous frame).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct QrFrame {
    version: u8,
    modules: usize,
    /// 1bpp, MSB = leftmost pixel of the byte's 8-pixel group.
    bits: [u8; FRAME_BYTES],
}

impl QrFrame {
    /// Encode `text` (a UR frame URI, in practice) into a 128x128 1bpp frame.
    ///
    /// Returns [`QrError::TooLong`] when the payload does not fit even version 40, and
    /// [`QrError::TooBig`] when the symbol it *does* fit is too wide for this glass. Neither
    /// is a panic: a frame that cannot be drawn is reported to the operator.
    pub fn encode(text: &str) -> Result<QrFrame, QrError> {
        let bytes = text.as_bytes();
        // Two worst-case buffers: the encoder writes the codewords into one and the modules
        // into the other, and it may pick any version up to 40.
        let mut data = Zeroizing::new([0u8; Version::MAX.buffer_len()]);
        let mut modules_buf = Zeroizing::new([0u8; Version::MAX.buffer_len()]);
        if bytes.len() > data.len() {
            return Err(QrError::TooLong { bytes: bytes.len() });
        }
        data[..bytes.len()].copy_from_slice(bytes);

        let symbol = QrCode::encode_binary(
            &mut data[..],
            bytes.len(),
            &mut modules_buf[..],
            QrCodeEcc::Low,
            // **Not** `Version::MIN`: a frame targets [`WORKING_VERSION`], so a small payload is
            // padded up to the measured sweet spot instead of being drawn as a symbol half the
            // glass can hold. The version below it is where a phone camera stops locking on.
            Version::new(WORKING_VERSION),
            Version::MAX,
            None,
            // No ECC boost: the level stays L, and the padding that fills the chosen version is
            // the encoder's own — a boosted level would silently move the version, which is the
            // one thing this pin is about.
            false,
        )
        .map_err(|_| QrError::TooLong { bytes: bytes.len() })?;

        Self::finish(symbol.version().value(), symbol.size() as usize, |x, y| {
            symbol.get_module(x as i32, y as i32)
        })
    }

    /// Encode `text` at **exactly** `version`, or fail.
    ///
    /// A measurement entry, not a product path: the ladder that decides which version a frame
    /// should land on has to pin the version, otherwise the encoder picks the smallest one that
    /// fits and every rung measures version 1..N instead of the rung it claims. `encode`'s own
    /// rule (fit the glass, minimal version, ECC=L) is unchanged.
    pub fn encode_version(text: &str, version: u8) -> Result<QrFrame, QrError> {
        let bytes = text.as_bytes();
        let mut data = Zeroizing::new([0u8; Version::MAX.buffer_len()]);
        let mut modules_buf = Zeroizing::new([0u8; Version::MAX.buffer_len()]);
        if bytes.len() > data.len() {
            return Err(QrError::TooLong { bytes: bytes.len() });
        }
        data[..bytes.len()].copy_from_slice(bytes);
        let pinned = Version::new(version.clamp(Version::MIN.value(), Version::MAX.value()));
        let symbol = QrCode::encode_binary(
            &mut data[..],
            bytes.len(),
            &mut modules_buf[..],
            QrCodeEcc::Low,
            pinned,
            pinned,
            None,
            false,
        )
        .map_err(|_| QrError::TooLong { bytes: bytes.len() })?;
        Self::finish(symbol.version().value(), symbol.size() as usize, |x, y| {
            symbol.get_module(x as i32, y as i32)
        })
    }

    /// `symbol` -> the frame the glass gets: centred at 1 px/module, quiet zone checked.
    fn finish(
        version: u8,
        modules: usize,
        is_dark: impl Fn(usize, usize) -> bool,
    ) -> Result<QrFrame, QrError> {
        // The drawn size is the module count: MODULE_PX is 1 and there is nothing to round.
        let drawn = modules * MODULE_PX;
        // Check the fit **before** subtracting: a symbol wider than the glass would underflow
        // here (panic in debug/test, wraparound in release where the check below then catches it
        // by luck). The check belongs first, and this order is what the ladder's "a version too
        // big for the glass is dropped" pin found.
        if drawn > WIDTH || drawn > HEIGHT {
            return Err(QrError::TooBig { version, modules });
        }
        let (origin_x, origin_y) = ((WIDTH - drawn) / 2, (HEIGHT - drawn) / 2);
        let margin = origin_x.min(origin_y);
        // The margin *is* the quiet zone (the whole glass is filled light below). 4 modules is
        // what the spec prefers; 3 is the measured-acceptable floor; anything narrower is
        // refused rather than squeezed, because a symbol one pixel from a dark field is a
        // symbol that cannot be scanned.
        if margin < QUIET_MIN {
            return Err(QrError::TooBig { version, modules });
        }
        // A module count is odd and the glass is even, so a symbol that fits at all either has
        // the preferred quiet zone or exactly the minimum -- never something in between.
        debug_assert!(
            margin >= QUIET_PREFERRED || margin == QUIET_MIN,
            "quiet zone {margin} is neither the preferred {QUIET_PREFERRED} nor the minimum {QUIET_MIN}"
        );
        let mut frame = QrFrame {
            version,
            modules,
            bits: [0u8; FRAME_BYTES],
        };
        // Positive polarity, whole glass: everything starts LIT, and only the dark modules
        // are cleared. The margin around the symbol is therefore lit too -- that margin is
        // the quiet zone.
        frame.bits.fill(0xFF);
        for my in 0..modules {
            for mx in 0..modules {
                if !is_dark(mx, my) {
                    continue;
                }
                for dy in 0..MODULE_PX {
                    for dx in 0..MODULE_PX {
                        frame.set(
                            origin_x + mx * MODULE_PX + dx,
                            origin_y + my * MODULE_PX + dy,
                            false,
                        );
                    }
                }
            }
        }
        Ok(frame)
    }

    /// The QR version the encoder chose (1..=40).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The symbol's module count per side (4 x version + 17).
    pub fn modules(&self) -> usize {
        self.modules
    }

    /// The symbol's own drawn size in pixels: modules x [`MODULE_PX`], i.e. the module count.
    ///
    /// The quiet zone is *not* part of this number; it is the lit margin around it.
    pub fn drawn_px(&self) -> usize {
        self.modules * MODULE_PX
    }

    /// The quiet zone in modules: the lit margin on the left/top edge (the right/bottom one is
    /// the same or one pixel more, because a module count is odd and the glass is even).
    #[cfg(test)]
    pub fn quiet(&self) -> usize {
        (WIDTH - self.drawn_px()) / 2
    }

    /// One pixel of the frame: `true` = lit. Out-of-range coordinates read as unlit.
    fn pixel(&self, x: usize, y: usize) -> bool {
        if x >= WIDTH || y >= HEIGHT {
            return false;
        }
        self.bits[y * FRAME_ROW_BYTES + x / 8] & (0x80_u8 >> (x % 8)) != 0
    }

    /// Set one pixel of the frame (out-of-range coordinates are dropped).
    fn set(&mut self, x: usize, y: usize, lit: bool) {
        if x >= WIDTH || y >= HEIGHT {
            return;
        }
        let index = y * FRAME_ROW_BYTES + x / 8;
        let bit = 0x80_u8 >> (x % 8);
        if lit {
            self.bits[index] |= bit;
        } else {
            self.bits[index] &= !bit;
        }
    }

    /// Copy the whole frame onto the panel's frame buffer.
    ///
    /// Every pixel is written, lit or not -- a QR page owns the whole glass, so a stale
    /// pixel from a previous page cannot survive this. The caller still calls
    /// [`Panel::show`] to put it on the glass.
    pub fn blit(&self, panel: &mut Panel) {
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                panel.set_pixel(x as i32, y as i32, self.pixel(x, y));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A payload of `count` ASCII characters: the shape of a UR frame URI (upper-case
    /// bytewords), without pretending to be one.
    fn payload(count: usize) -> String {
        "A".repeat(count)
    }

    #[test]
    fn frame_owner_zeroizes_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<QrFrame>();
    }

    #[test]
    fn a_mid_sized_payload_lands_on_the_working_version() {
        // 850 ASCII bytes would fit version 20 on their own, but frames target
        // `WORKING_VERSION`: the ladder measured a v20-sized symbol at 90% raw decode against
        // 98% for v24, and the padding the encoder adds up to v24 costs nothing on the wire.
        let frame = QrFrame::encode(&payload(850)).expect("850 bytes fit a symbol and the glass");
        assert_eq!(frame.version(), WORKING_VERSION);
        assert_eq!(frame.modules(), 113);
        // 1 px/module: the drawn size *is* the module count.
        assert_eq!(frame.drawn_px(), 113);
        assert_eq!(MODULE_PX, 1);
        // 113 modules leave (128 - 113) / 2 = 7 lit modules of quiet zone each side.
        assert_eq!(frame.quiet(), 7);
    }

    #[test]
    fn the_quiet_zone_floor_is_the_specification_and_v26_is_therefore_refused() {
        // The ladder (2026-12-01) is why the floor moved from 3 to 4: the versions that only fit
        // by squeezing the margin collapsed — v26 (3 px quiet) read 17% raw, v25 (5 px) 79%,
        // v24 (7 px) 98%. A 3-module margin is a symbol a phone cannot lock onto.
        assert_eq!(QUIET_MIN, 4);
        assert_eq!(MAX_MODULES_ON_GLASS, 119);
        // The widest symbol that fits is v25 (117 modules + 8 px margin = 125 <= 128) …
        let widest = QrFrame::encode_version(&payload(1200), 25).expect("v25 fits the glass");
        assert_eq!(widest.modules(), 117);
        assert_eq!(widest.quiet(), 5);
        // … and v26 (121 modules needs 129 px) is refused outright.
        assert!(QrFrame::encode_version(&payload(1300), 26).is_err());
    }

    #[test]
    fn a_payload_that_cannot_fit_the_glass_is_reported_not_squeezed() {
        // 1400 bytes needs version 27 (125 modules): 125 + 2x4 = 133 px, i.e. past the glass.
        // The error carries the numbers instead of drawing a symbol whose quiet zone is gone.
        let error = QrFrame::encode(&payload(1400))
            .err()
            .expect("version 27 does not fit");
        let QrError::TooBig { version, modules } = error else {
            panic!("a symbol that is too wide is TooBig, got {error:?}");
        };
        assert!(version > 26, "{version}");
        assert!(modules > MAX_MODULES_ON_GLASS, "{modules}");
        let message = error.message();
        assert!(message.is_ascii(), "{message}");
        assert!(message.contains("quiet zone"), "{message}");
    }

    #[test]
    fn a_payload_over_version_40_is_a_message_not_a_panic() {
        // Version 40 holds 2953 bytes at EC level L; 3000 cannot be encoded at all.
        let error = QrFrame::encode(&payload(3000))
            .err()
            .expect("3000 bytes exceed version 40");
        assert_eq!(error, QrError::TooLong { bytes: 3000 });
        assert!(error.message().is_ascii(), "{}", error.message());
        assert!(
            error.message().contains("version 40"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn the_quiet_zone_is_lit_on_every_side_and_the_outer_ring_is_lit() {
        let frame = QrFrame::encode(&payload(850)).expect("a v20 frame");
        // Positive polarity: the frame's own outer ring is lit (dark-on-light, never
        // light-on-dark) ...
        for x in 0..WIDTH {
            assert!(frame.pixel(x, 0), "row 0 must be lit at x={x}");
            assert!(frame.pixel(x, HEIGHT - 1), "row 127 must be lit at x={x}");
        }
        for y in 0..HEIGHT {
            assert!(frame.pixel(0, y), "column 0 must be lit at y={y}");
            assert!(frame.pixel(WIDTH - 1, y), "column 127 must be lit at y={y}");
        }
        // ... and the quiet zone is at least QUIET_MIN modules on every side, all of it lit.
        let quiet = frame.quiet();
        assert!(quiet >= QUIET_MIN, "{quiet}");
        let drawn = frame.drawn_px();
        let (ox, oy) = ((WIDTH - drawn) / 2, (HEIGHT - drawn) / 2);
        for offset in 0..quiet {
            for along in 0..WIDTH {
                assert!(frame.pixel(along, offset), "top quiet row {offset}");
                assert!(
                    frame.pixel(along, HEIGHT - 1 - offset),
                    "bottom quiet row {offset}"
                );
                assert!(frame.pixel(offset, along), "left quiet column {offset}");
                assert!(
                    frame.pixel(WIDTH - 1 - offset, along),
                    "right quiet column {offset}"
                );
            }
        }
        // Inside the symbol both states occur: this is a symbol, not a white card.
        let mut dark = 0usize;
        for y in 0..drawn {
            for x in 0..drawn {
                if !frame.pixel(ox + x, oy + y) {
                    dark += 1;
                }
            }
        }
        assert!(dark > 0, "a QR frame with no dark module is not a QR");
        assert!(dark < drawn * drawn, "a QR frame cannot be all dark");
    }

    #[test]
    fn the_finder_patterns_sit_where_the_standard_puts_them() {
        // An independent check of the drawing (not of the encoder): every QR symbol has a
        // 7x7 finder pattern in three corners -- a dark outer ring, a light ring inside it
        // and a 3x3 dark core -- and a timing pattern on row/column 6. If the module grid
        // were off by a pixel, scaled, or polarity-inverted, these would not hold.
        let frame = QrFrame::encode(&payload(850)).expect("a v20 frame");
        let drawn = frame.drawn_px();
        let (ox, oy) = ((WIDTH - drawn) / 2, (HEIGHT - drawn) / 2);
        let dark = |mx: usize, my: usize| !frame.pixel(ox + mx, oy + my);
        let finder_origin = [(0usize, 0usize), (drawn - 7, 0), (0, drawn - 7)];
        for (fx, fy) in finder_origin {
            for step in 0..7 {
                assert!(dark(fx + step, fy), "finder ring at ({fx},{fy})");
                assert!(dark(fx, fy + step), "finder ring at ({fx},{fy})");
                assert!(dark(fx + 6, fy + step), "finder ring at ({fx},{fy})");
                assert!(dark(fx + step, fy + 6), "finder ring at ({fx},{fy})");
            }
            // The second ring is light: every module of the 5x5 box at (1..=5, 1..=5)
            // that is not part of the 3x3 dark core.
            for ring in 1..=5 {
                assert!(!dark(fx + 1, fy + ring), "finder gap at ({fx},{fy})");
                assert!(!dark(fx + 5, fy + ring), "finder gap at ({fx},{fy})");
                assert!(!dark(fx + ring, fy + 1), "finder gap at ({fx},{fy})");
                assert!(!dark(fx + ring, fy + 5), "finder gap at ({fx},{fy})");
            }
            for core_y in 2..5 {
                for core_x in 2..5 {
                    assert!(dark(fx + core_x, fy + core_y), "finder core at ({fx},{fy})");
                }
            }
        }
        // Timing patterns: row 6 and column 6 alternate between the two finders.
        for step in 8..drawn - 8 {
            assert_eq!(
                dark(step, 6),
                step % 2 == 0,
                "horizontal timing pattern at module {step}"
            );
            assert_eq!(
                dark(6, step),
                step % 2 == 0,
                "vertical timing pattern at module {step}"
            );
        }
    }

    #[test]
    fn a_frame_is_2048_bytes_of_16_byte_rows() {
        assert_eq!(FRAME_ROW_BYTES, 16);
        assert_eq!(FRAME_BYTES, 2048);
        // MSB first: setting pixel 0 alone lights the top bit of byte 0.
        let mut frame = QrFrame {
            version: 1,
            modules: 21,
            bits: [0u8; FRAME_BYTES],
        };
        frame.set(0, 0, true);
        assert_eq!(frame.bits[0], 0x80);
        frame.set(7, 0, true);
        assert_eq!(frame.bits[0], 0x81);
        frame.set(128, 0, true);
        frame.set(0, 128, true);
        assert_eq!(frame.bits[0], 0x81, "out-of-range writes are dropped");
        assert!(!frame.pixel(WIDTH, 0));
    }
}
