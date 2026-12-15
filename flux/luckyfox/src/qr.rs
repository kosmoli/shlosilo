//! The QR frame: text as a 128x128 one-bit image, with legacy 1 px modules and
//! product tiers that draw native square module blocks.
//!
//! # Scope of the 1 px/module rule
//!
//! [`QrFrame::encode`] and [`QrFrame::encode_version`] are the legacy/diagnostic
//! path: they always use [`MODULE_PX`] and retain the original four-module quiet
//! zone. The product path uses [`QrFrame::encode_scaled`] at an exact version and
//! an integer native scale; it never interpolates or resamples. Its quiet-zone
//! floor is [`QUIET_MIN_PX`] pixels, which permits the approved D2 geometry
//! whose quiet zone is narrower than four modules.
//!
//! # Invariants shared by both paths
//!
//! * **Positive polarity.** The background, quiet zone and light modules are lit;
//!   dark modules are unlit. Nothing here inverts the symbol.
//! * **The margin is the quiet zone.** The symbol is centred in a fully lit frame,
//!   and a geometry that cannot leave the required margin is refused, never
//!   squeezed.
//! * **No heap.** The encoder writes into two caller-owned worst-case buffers;
//!   drawing writes directly into the fixed frame buffer.
//!
//! # Capacity and version selection
//!
//! EC level is **L** with no ECC boost. Legacy `encode` keeps its historical
//! minimum of [`WORKING_VERSION`] and 1 px/module behavior; `encode_version` is the
//! exact-version diagnostic entry point. Product `encode_scaled` pins the requested
//! version exactly and rejects overflow instead of silently choosing another one.
//! It passes text unchanged to `QrCode::encode_text`, which selects numeric,
//! alphanumeric or byte mode from the actual characters.

use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::panel::{Panel, HEIGHT, WIDTH};

/// Pixels per QR module on the legacy/diagnostic path. Product tiers use
/// [`QrFrame::encode_scaled`] instead.
pub const MODULE_PX: usize = 1;

/// Minimum lit quiet-zone margin, in pixels, for the scaled product path.
pub const QUIET_MIN_PX: usize = 5;

/// Bytes in one row of the 1bpp frame: 128 px / 8.
pub const FRAME_ROW_BYTES: usize = WIDTH / 8;
/// Bytes in one whole 1bpp 128x128 frame: 16 B x 128 rows = 2048.
pub const FRAME_BYTES: usize = FRAME_ROW_BYTES * HEIGHT;

/// The quiet zone the QR specification asks for, in modules.
pub const QUIET_PREFERRED: usize = 4;
/// The quiet zone the legacy/diagnostic path requires, in modules.
///
/// The product scaled path uses [`QUIET_MIN_PX`] instead, which permits the approved D2
/// geometry whose margin is below four modules.
///
/// It used to accept 3 "as still decodable", and a density ladder measured on this panel
/// (2026-12-01, six versions, 18 frames each, phone camera) showed what that costs: the two
/// versions that only fit by squeezing the quiet zone collapsed — v25 (5 px) read 79% raw and
/// v26 (3 px) read **17%**, while v24 with 7 px read 98%. The quiet zone, not the module count,
/// is what decides; a 3-module margin is a symbol a phone cannot lock onto.
pub const QUIET_MIN: usize = 4;

/// The symbol version every legacy/diagnostic frame targets: v24, 113 modules, 7 px quiet zone.
///
/// This constant does not apply to product tiers, which pin the generated D2/D3 versions through
/// [`crate::qr_controls::density_spec`].
///
/// The measured sweet spot of the same ladder (98.1% raw decode, the best of the six). Smaller
/// payloads are **padded up to it** rather than drawn small: the same 352-character payload read
/// 88.9% as a 65 px v12 symbol and 98.1% as a 113 px v24 one, and the bigger symbol is also
/// easier to aim at. Larger payloads cannot fit and are fragmented by the carousel instead.
pub const WORKING_VERSION: u8 = 24;

/// The widest symbol (in modules) that still leaves [`QUIET_MIN`] lit modules each side on
/// the legacy/diagnostic path.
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
    /// The requested exact QR version is outside the encoder's 1..=40 domain.
    InvalidVersion,
    /// A native module scale must be greater than zero.
    InvalidScale,
    /// The text does not fit any QR version at EC level L; version 40 is the ceiling.
    TooLong {
        /// Payload length in bytes (the text is ASCII, so this is also its character count).
        bytes: usize,
    },
    /// The text does not fit the requested exact QR version at EC level L.
    TooLongAtVersion {
        /// Exact version requested by the caller.
        version: u8,
        /// Payload length in bytes.
        bytes: usize,
    },
    /// The requested native module scale overflows the frame geometry arithmetic.
    ScaleOverflow,
    /// The legacy 1 px/module symbol does not fit the glass with its four-module quiet zone.
    TooBig {
        /// Version the encoder chose.
        version: u8,
        /// That version's module count (4 x version + 17).
        modules: usize,
    },
    /// A scaled product symbol does not fit the glass with its pixel quiet-zone floor.
    TooBigScaled {
        /// Exact version requested by the product tier.
        version: u8,
        /// That version's module count (4 x version + 17).
        modules: usize,
        /// Native pixels per module requested by the product tier.
        module_px: usize,
        /// Minimum lit quiet-zone margin in pixels.
        quiet_min_px: usize,
    },
}

impl QrError {
    /// One ASCII line -- the shape every failure in this carrier prints.
    pub fn message(self) -> String {
        match self {
            QrError::InvalidVersion => String::from("qr: version must be in 1..=40"),
            QrError::InvalidScale => String::from("qr: module scale must be greater than zero"),
            QrError::TooLong { bytes } => format!(
                "qr: {bytes} bytes do not fit a QR symbol at EC level L (version 40 holds 2953)"
            ),
            QrError::TooLongAtVersion { version, bytes } => format!(
                "qr: {bytes} bytes do not fit the requested exact version {version} at EC level L"
            ),
            QrError::ScaleOverflow => String::from("qr: module scale overflows the frame geometry"),
            QrError::TooBig { version, modules } => format!(
                "qr: version {version} ({modules} modules) does not fit {WIDTH} px at 1 px/module \
                 with a {QUIET_MIN}-module quiet zone (at most {MAX_MODULES_ON_GLASS} modules do)"
            ),
            QrError::TooBigScaled {
                version,
                modules,
                module_px,
                quiet_min_px,
            } => format!(
                "qr: version {version} ({modules} modules) at {module_px} px/module does not fit \
                 {WIDTH} px with a {quiet_min_px} px quiet zone"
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
    /// Native pixels per module for this frame.
    module_px: usize,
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

        Self::finish(
            symbol.version().value(),
            symbol.size() as usize,
            MODULE_PX,
            QUIET_MIN,
            |x, y| symbol.get_module(x as i32, y as i32),
        )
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
        Self::finish(
            symbol.version().value(),
            symbol.size() as usize,
            MODULE_PX,
            QUIET_MIN,
            |x, y| symbol.get_module(x as i32, y as i32),
        )
    }

    /// Encode `text` at exactly `version`, drawing native `module_px` square blocks.
    ///
    /// This is the product path. The version is never clamped or promoted: a payload
    /// that does not fit the requested version is refused with [`QrError::TooLongAtVersion`].
    /// A zero scale, an overflowing scale and a version outside 1..=40 are refused with
    /// fixed ASCII messages. The scaled path requires a lit quiet-zone margin of at least
    /// [`QUIET_MIN_PX`] pixels on every side.
    ///
    /// Text is passed unchanged to [`QrCode::encode_text`], which selects numeric,
    /// alphanumeric or byte mode from the actual characters. Product static-text exports
    /// use this same scaled entry point after requested-to-higher density fallback.
    pub fn encode_scaled(text: &str, version: u8, module_px: usize) -> Result<QrFrame, QrError> {
        if !(Version::MIN.value()..=Version::MAX.value()).contains(&version) {
            return Err(QrError::InvalidVersion);
        }
        if module_px == 0 {
            return Err(QrError::InvalidScale);
        }

        let bytes = text.as_bytes();
        let mut temp_buf = Zeroizing::new([0u8; Version::MAX.buffer_len()]);
        let mut modules_buf = Zeroizing::new([0u8; Version::MAX.buffer_len()]);
        if bytes.len() > temp_buf.len() {
            return Err(QrError::TooLongAtVersion {
                version,
                bytes: bytes.len(),
            });
        }
        let pinned = Version::new(version);
        let symbol = QrCode::encode_text(
            text,
            &mut temp_buf[..],
            &mut modules_buf[..],
            QrCodeEcc::Low,
            pinned,
            pinned,
            None,
            false,
        )
        .map_err(|_| QrError::TooLongAtVersion {
            version,
            bytes: bytes.len(),
        })?;
        Self::finish(
            symbol.version().value(),
            symbol.size() as usize,
            module_px,
            QUIET_MIN_PX,
            |x, y| symbol.get_module(x as i32, y as i32),
        )
    }

    /// `symbol` -> the frame the glass gets: centred native blocks, quiet zone checked.
    fn finish(
        version: u8,
        modules: usize,
        module_px: usize,
        quiet_min_px: usize,
        is_dark: impl Fn(usize, usize) -> bool,
    ) -> Result<QrFrame, QrError> {
        let drawn = modules
            .checked_mul(module_px)
            .ok_or(QrError::ScaleOverflow)?;
        let too_big = || {
            if module_px == MODULE_PX && quiet_min_px == QUIET_MIN {
                QrError::TooBig { version, modules }
            } else {
                QrError::TooBigScaled {
                    version,
                    modules,
                    module_px,
                    quiet_min_px,
                }
            }
        };
        // Check the fit before subtracting: a symbol wider than the glass would underflow
        // here (panic in debug/test, wraparound in release where the check below then catches it
        // by luck). The check belongs first, and this order is what the ladder's "a version too
        // big for the glass is dropped" pin found.
        if drawn > WIDTH || drawn > HEIGHT {
            return Err(too_big());
        }
        let (origin_x, origin_y) = ((WIDTH - drawn) / 2, (HEIGHT - drawn) / 2);
        let margin = origin_x.min(origin_y);
        if margin < quiet_min_px {
            return Err(too_big());
        }
        if module_px == MODULE_PX && quiet_min_px == QUIET_MIN {
            debug_assert!(
                margin >= QUIET_PREFERRED || margin == QUIET_MIN,
                "quiet zone {margin} is neither the preferred {QUIET_PREFERRED} nor the minimum {QUIET_MIN}"
            );
        }
        let mut frame = QrFrame {
            version,
            modules,
            module_px,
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
                for dy in 0..module_px {
                    for dx in 0..module_px {
                        frame.set(
                            origin_x + mx * module_px + dx,
                            origin_y + my * module_px + dy,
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

    /// Native pixels per module used to draw this frame.
    pub fn module_px(&self) -> usize {
        self.module_px
    }

    /// The symbol's own drawn size in pixels: `modules * module_px`.
    ///
    /// The quiet zone is *not* part of this number; it is the lit margin around it.
    pub fn drawn_px(&self) -> usize {
        self.modules * self.module_px
    }

    /// The legacy quiet zone in modules (the legacy path is 1 px/module).
    #[cfg(test)]
    pub fn quiet(&self) -> usize {
        (WIDTH - self.drawn_px()) / 2
    }

    /// The lit quiet-zone margin in pixels on the left/top edge.
    #[cfg(test)]
    pub fn quiet_px(&self) -> usize {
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
    use crate::qr_controls::{density_spec, DensityLevel};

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
    fn legacy_too_big_message_is_byte_exact() {
        let error = QrFrame::encode(&payload(1400))
            .err()
            .expect("version 27 does not fit the legacy glass");
        assert_eq!(
            error,
            QrError::TooBig {
                version: 27,
                modules: 125,
            }
        );
        assert_eq!(
            error.message(),
            "qr: version 27 (125 modules) does not fit 128 px at 1 px/module with a 4-module quiet zone (at most 119 modules do)"
        );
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
    fn scaled_product_tiers_have_exact_version_scale_and_quiet_zone() {
        for level in [DensityLevel::L2, DensityLevel::L3] {
            let spec = density_spec(level);
            let frame = QrFrame::encode_scaled(&payload(32), spec.version, spec.module_px)
                .expect("the generated product tier fits the glass");
            assert_eq!(frame.version(), spec.version, "{level:?}");
            assert_eq!(frame.modules(), 4 * spec.version as usize + 17, "{level:?}");
            assert_eq!(frame.module_px(), spec.module_px, "{level:?}");
            assert_eq!(
                frame.drawn_px(),
                frame.modules() * spec.module_px,
                "{level:?}"
            );
            assert!(
                frame.quiet_px() >= QUIET_MIN_PX,
                "{level:?} quiet zone {} px is below {QUIET_MIN_PX} px",
                frame.quiet_px()
            );
            assert_eq!(
                frame.quiet_px(),
                (WIDTH - frame.drawn_px()) / 2,
                "{level:?}"
            );
        }
    }

    #[test]
    fn scaled_encoding_rejects_invalid_version_and_scale_with_fixed_messages() {
        for version in [0, 41, 255] {
            let error = QrFrame::encode_scaled("A", version, 1)
                .err()
                .expect("an invalid exact version is refused");
            assert_eq!(error, QrError::InvalidVersion);
            assert_eq!(error.message(), "qr: version must be in 1..=40");
            assert!(error.message().is_ascii());
        }
        let d2_version = density_spec(DensityLevel::L2).version;
        let error = QrFrame::encode_scaled("A", d2_version, 0)
            .err()
            .expect("a zero module scale is refused");
        assert_eq!(error, QrError::InvalidScale);
        assert_eq!(
            error.message(),
            "qr: module scale must be greater than zero"
        );
        assert!(error.message().is_ascii());

        let overflow = QrFrame::encode_scaled("A", d2_version, usize::MAX)
            .err()
            .expect("an overflowing module scale is refused");
        assert_eq!(overflow, QrError::ScaleOverflow);
        assert_eq!(
            overflow.message(),
            "qr: module scale overflows the frame geometry"
        );
        assert!(overflow.message().is_ascii());
    }

    #[test]
    fn scaled_text_uses_alphanumeric_mode_only_for_uppercase_text() {
        let spec = density_spec(DensityLevel::L2);
        let upper = "A".repeat(300);
        let frame = QrFrame::encode_scaled(&upper, spec.version, spec.module_px)
            .expect("uppercase text uses QR alphanumeric mode and fits the generated D2 version");
        assert_eq!(frame.version(), spec.version);

        let lower = "a".repeat(300);
        let error = QrFrame::encode_scaled(&lower, spec.version, spec.module_px)
            .err()
            .expect("lowercase text stays in byte mode and exceeds the generated D2 version");
        assert_eq!(
            error,
            QrError::TooLongAtVersion {
                version: spec.version,
                bytes: 300
            }
        );
        assert_eq!(
            error.message(),
            format!(
                "qr: 300 bytes do not fit the requested exact version {} at EC level L",
                spec.version
            )
        );
    }

    #[test]
    fn scaled_encoding_refuses_exact_version_overflow_and_quiet_zone_violations() {
        let d2 = density_spec(DensityLevel::L2);
        let too_long = QrFrame::encode_scaled(&payload(400), d2.version, d2.module_px)
            .err()
            .expect("400 bytes do not fit the generated D2 version");
        assert_eq!(
            too_long,
            QrError::TooLongAtVersion {
                version: d2.version,
                bytes: 400
            }
        );

        let too_wide = QrFrame::encode_scaled(&payload(1300), 26, 1)
            .err()
            .expect("version 26 leaves only 3 px of quiet zone");
        assert_eq!(
            too_wide,
            QrError::TooBigScaled {
                version: 26,
                modules: 121,
                module_px: 1,
                quiet_min_px: 5,
            }
        );
        assert_eq!(
            too_wide.message(),
            "qr: version 26 (121 modules) at 1 px/module does not fit 128 px with a 5 px quiet zone"
        );

        let too_scaled = QrFrame::encode_scaled(&payload(32), 25, 2)
            .err()
            .expect("a 2 px/module version 25 does not fit");
        assert_eq!(
            too_scaled,
            QrError::TooBigScaled {
                version: 25,
                modules: 117,
                module_px: 2,
                quiet_min_px: 5,
            }
        );
        assert_eq!(
            too_scaled.message(),
            "qr: version 25 (117 modules) at 2 px/module does not fit 128 px with a 5 px quiet zone"
        );
    }

    #[test]
    fn legacy_encode_version_too_long_message_is_byte_exact() {
        let error = QrFrame::encode_version(&payload(200), 5)
            .err()
            .expect("200 bytes do not fit legacy exact version 5");
        assert_eq!(error, QrError::TooLong { bytes: 200 });
        assert_eq!(
            error.message(),
            "qr: 200 bytes do not fit a QR symbol at EC level L (version 40 holds 2953)"
        );
    }

    #[test]
    fn scaled_modules_are_native_square_blocks_without_resampling() {
        for level in [DensityLevel::L2, DensityLevel::L3] {
            let spec = density_spec(level);
            let frame = QrFrame::encode_scaled(&payload(32), spec.version, spec.module_px)
                .expect("the generated product tier fits the glass");
            let drawn = frame.drawn_px();
            let (origin_x, origin_y) = ((WIDTH - drawn) / 2, (HEIGHT - drawn) / 2);

            for my in 0..frame.modules() {
                for mx in 0..frame.modules() {
                    let first = frame.pixel(
                        origin_x + mx * spec.module_px,
                        origin_y + my * spec.module_px,
                    );
                    for dy in 0..spec.module_px {
                        for dx in 0..spec.module_px {
                            assert_eq!(
                                frame.pixel(
                                    origin_x + mx * spec.module_px + dx,
                                    origin_y + my * spec.module_px + dy,
                                ),
                                first,
                                "{level:?} module ({mx},{my}) is not a native {} px block",
                                spec.module_px,
                            );
                        }
                    }
                }
            }

            let dark = |mx: usize, my: usize| {
                !frame.pixel(
                    origin_x + mx * spec.module_px,
                    origin_y + my * spec.module_px,
                )
            };
            for (finder_x, finder_y) in [
                (0usize, 0usize),
                (frame.modules() - 7, 0),
                (0, frame.modules() - 7),
            ] {
                for step in 0..7 {
                    assert!(dark(finder_x + step, finder_y));
                    assert!(dark(finder_x, finder_y + step));
                    assert!(dark(finder_x + 6, finder_y + step));
                    assert!(dark(finder_x + step, finder_y + 6));
                }
                for ring in 1..=5 {
                    assert!(!dark(finder_x + 1, finder_y + ring));
                    assert!(!dark(finder_x + 5, finder_y + ring));
                    assert!(!dark(finder_x + ring, finder_y + 1));
                    assert!(!dark(finder_x + ring, finder_y + 5));
                }
                for core_y in 2..5 {
                    for core_x in 2..5 {
                        assert!(dark(finder_x + core_x, finder_y + core_y));
                    }
                }
            }
        }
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
            module_px: MODULE_PX,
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
