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

use crate::panel::{Panel, HEIGHT, WIDTH};

/// Pixels per QR module. Always 1 -- see the module docs. Not a knob.
pub const MODULE_PX: usize = 1;

/// Bytes in one row of the 1bpp frame: 128 px / 8.
pub const FRAME_ROW_BYTES: usize = WIDTH / 8;
/// Bytes in one whole 1bpp 128x128 frame: 16 B x 128 rows = 2048.
pub const FRAME_BYTES: usize = FRAME_ROW_BYTES * HEIGHT;

/// The quiet zone the QR specification asks for, in modules.
pub const QUIET_PREFERRED: usize = 4;
/// The quiet zone this carrier accepts when 4 does not fit, in modules.
///
/// 3 is ~75% of the recommended width and was measured as still decodable on this panel;
/// anything narrower is refused, because a symbol whose quiet zone is one pixel of a
/// neighbouring dark field is a symbol that cannot be scanned.
pub const QUIET_MIN: usize = 3;

/// The widest symbol (in modules) that still leaves [`QUIET_MIN`] lit modules each side.
///
/// Version 26 is 121 modules: 121 + 2x3 = 127 <= 128, so it fits. Version 27 is 125
/// modules: 125 + 6 = 131 > 128, so it does not. A module count is always odd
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
        let mut data = [0u8; Version::MAX.buffer_len()];
        let mut modules_buf = [0u8; Version::MAX.buffer_len()];
        if bytes.len() > data.len() {
            return Err(QrError::TooLong { bytes: bytes.len() });
        }
        data[..bytes.len()].copy_from_slice(bytes);

        let symbol = QrCode::encode_binary(
            &mut data,
            bytes.len(),
            &mut modules_buf,
            QrCodeEcc::Low,
            Version::MIN,
            Version::MAX,
            None,
            // No ECC boost: the honest version for this payload is the smallest one that
            // fits at L, and a boosted level would silently move it.
            false,
        )
        .map_err(|_| QrError::TooLong { bytes: bytes.len() })?;

        let version = symbol.version().value();
        let modules = symbol.size() as usize;
        // The drawn size is the module count: MODULE_PX is 1 and there is nothing to round.
        let drawn = modules * MODULE_PX;
        let (origin_x, origin_y) = ((WIDTH - drawn) / 2, (HEIGHT - drawn) / 2);
        let margin = origin_x.min(origin_y);
        // The margin *is* the quiet zone (the whole glass is filled light below). 4 modules is
        // what the spec prefers; 3 is the measured-acceptable floor; anything narrower is
        // refused rather than squeezed, because a symbol one pixel from a dark field is a
        // symbol that cannot be scanned.
        if drawn > WIDTH || drawn > HEIGHT || margin < QUIET_MIN {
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
                if !symbol.get_module(mx as i32, my as i32) {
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
    fn a_v20_payload_reports_97_modules_and_a_97_pixel_drawing() {
        // 850 ASCII bytes is inside version 20's byte capacity at EC level L (858) and past
        // version 19's (842), so the smallest version that fits is 20 -- the same version a
        // ~830-character UR frame landed on in the panel measurement.
        let frame = QrFrame::encode(&payload(850)).expect("850 bytes fit a symbol and the glass");
        assert_eq!(frame.version(), 20);
        assert_eq!(frame.modules(), 97);
        // 1 px/module: the drawn size *is* the module count.
        assert_eq!(frame.drawn_px(), 97);
        assert_eq!(MODULE_PX, 1);
        // 97 modules leave (128 - 97) / 2 = 15 lit modules of quiet zone each side, so the
        // preferred 4 is satisfied with room to spare.
        assert!(frame.quiet() >= QUIET_PREFERRED, "{}", frame.quiet());
    }

    #[test]
    fn a_wider_symbol_reports_its_own_numbers_and_three_modules_are_enough() {
        // Version 26 (121 modules) is the widest symbol that still leaves 3 lit modules per
        // side on a 128 px glass; 127 of the 128 pixels are used.
        let frame = QrFrame::encode(&payload(1300)).expect("version 26 fits the glass");
        assert_eq!(frame.modules(), 121);
        assert_eq!(frame.version(), 26);
        assert_eq!(frame.drawn_px(), 121);
        assert_eq!(frame.quiet(), 3);
        assert_eq!(MAX_MODULES_ON_GLASS, 121);
        // The bottom right corner is lit (the margin) and the symbol stays off the edge.
        assert!(frame.pixel(WIDTH - 1, HEIGHT - 1));
    }

    #[test]
    fn a_payload_that_cannot_fit_the_glass_is_reported_not_squeezed() {
        // 1400 bytes needs version 27 (125 modules): 125 + 2x3 = 131 px, i.e. past the
        // glass. The error carries the numbers instead of drawing a symbol with a
        // one-pixel quiet zone.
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
