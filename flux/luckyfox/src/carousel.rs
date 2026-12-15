//! The outbound leg: signed artifact bytes -> UR frame texts -> a QR carousel on the glass.
//!
//! # Why forms frames it and this file only walks the frames
//!
//! A signed artifact leaves a wallet as a BC-UR stream: `ur:<type>/<seq>-<count>/<bytewords>`,
//! one frame per QR. The framing is forms' (`shlosilo::ur::ur_multipart::UrMultipartEncoder`
//! over its fountain codec, bytewords, and the CBOR part wrapper), because the peer that
//! scans it is decoding *that* codec -- a second implementation here would be a second
//! protocol. What this module owns is the carrier half: how many frames there are, in which
//! order they are shown, and how long each one stays on the glass.
//!
//! # Zero heap on the device path
//!
//! Two caller-owned buffers, both fields of [`Carousel`]:
//!
//! * `scratch` -- the part-CBOR staging area (`MAX_FRAGMENT_LEN + PART_CBOR_SLACK` bytes), and
//! * `text` -- the frame text (`2 x MAX_FRAGMENT_LEN + the URI wrapper` bytes, since bytewords
//!   is two characters per payload byte),
//!
//! handed to `next_frame_into(scratch, out)`, which is forms' no-allocation entry point.
//! [`MAX_FRAGMENT_LEN`] is the larger of the profile cap and the generated product D3
//! fragment, so host/tiny profiles still have enough scratch and text for product D3. The
//! legacy fragment length is [`LEGACY_FRAGMENT_LEN`]: the profile cap clamped to 570 B, so it is
//! 570 B on `limits/luckyfox.toml` and 200 B on the host profile. Product carousels instead use
//! the generated D2/D3 mapping in [`crate::qr_controls`], including each tier's exact QR version
//! and native module scale. The build-time profile also selects product text mode: byte mode
//! keeps forms' lowercase `ur:<type>/` text, while alphanumeric mode ASCII-uppercases only the
//! completed carrier-owned frame buffer so `encode_text` can select QR alphanumeric mode.
//! Legacy carousels are always byte mode. Forms' wire output and reassembled payload are
//! unchanged in either profile.
//!
//! # Single frame, or a set? The non-product rule and its product exception
//!
//! [`Carousel::new`] keeps the non-product/legacy rule. BC-UR has two shapes for the same
//! artifact: `ur:<type>/<body>` when it fits one frame, and `ur:<type>/<seq>-<count>/<body>`
//! (fountain, one part per frame) when it does not. The split here is decided by the glass, not
//! by a constant: an artifact whose single-frame text still encodes at 1 px/module goes out as
//! one symbol (the largest symbol the panel can show, and the shape `flux/desktop` emits for the
//! same bytes), and anything that cannot be drawn as one symbol is fragmented. Drawing it whole
//! matters because the phone camera samples the panel at a fixed resolution: fewer pixels of
//! symbol means fewer sensor samples per module, which is why a 551 B artifact as one 113 px
//! symbol measured better than the same bytes split into two 85 px ones.
//!
//! [`Carousel::new_product`] is the product exception: it always uses the multipart shape,
//! even when there is only one fragment, so a small artifact still goes out as
//! `ur:<type>/1-1/<body>`. Cake's scan page only recognizes fountain progress; the single-frame
//! shape leaves its `estimatedPercentComplete` at 0. Product output defaults to the profile's
//! [`default_density`]; callers that need another tier use
//! [`Carousel::new_product_with_density`] or change a live set with [`Carousel::set_density`].
//! The legacy constructor keeps its 1 px/module behavior.
//!
//! # One pass = one full set, every pass
//!
//! A fountain encoder asked for more frames than it has fragments keeps going with
//! *redundancy* parts (that is the point of a fountain code). A carousel that reuses one
//! encoder across cycles would therefore show different text on cycle 2 than on cycle 1 --
//! harder to compare on the glass, and useless to the log. [`Carousel`] rebuilds the encoder
//! at the start of every pass instead, so cycle 2 shows exactly the frames cycle 1 showed.
//!
//! # What the caller gets to report
//!
//! [`Carousel::frames`] (the frame count), [`Carousel::next_frame`] (the current frame's text
//! and its [`Drawn`] numbers, for a headless dump) and [`Carousel::draw`] (the same frame on
//! the glass, with the version and module count it landed on). Legibility on this panel is not
//! monotonic in version, so the numbers [`Drawn`] carries are what the carrier prints next to
//! every frame it shows.

use shlosilo::error::{ShlosiloError, ShlosiloErrorCode, ShlosiloErrorKind};
use shlosilo::failure_text;
use shlosilo::limits::UR_ENCODE_FRAGMENT_LEN;
use shlosilo::ur::ur_encode::{self, UrTypeTag};
use shlosilo::ur::ur_multipart::UrMultipartEncoder;
use zeroize::Zeroizing;

use crate::panel::Panel;
use crate::qr::{QrError, QrFrame};
use crate::qr_controls::{
    default_density, density_spec, product_text_mode, DensityLevel, QrTextMode, D3_FRAGMENT_LEN,
};

/// Slack added to the fragment-sized part-CBOR scratch, for the CBOR wrapper of one part
/// (array header, four small integers, a byte-string header). Generous on purpose, and the
/// same number `flux/desktop` uses: a too-small scratch fails deep inside the codec.
const PART_CBOR_SLACK: usize = 512;

/// Legacy byte-mode fragments stay at the historical 570 B ceiling when the profile cap is
/// higher. Product D3 still uses its generated fragment from `qr_controls`.
const LEGACY_FRAGMENT_LEN: usize = if UR_ENCODE_FRAGMENT_LEN > 570 {
    570
} else {
    UR_ENCODE_FRAGMENT_LEN
};

/// Buffers must fit the larger of the profile fragment and the generated product D3 fragment.
const MAX_FRAGMENT_LEN: usize = if UR_ENCODE_FRAGMENT_LEN > D3_FRAGMENT_LEN {
    UR_ENCODE_FRAGMENT_LEN
} else {
    D3_FRAGMENT_LEN
};

/// Conservative fragment-frame probe: bytewords plus wrapper/CBOR overhead. The measured
/// widest legal frame is 1228 chars, so the 96-char slack keeps this bound above it.
const FRAGMENT_FRAME: usize = 2 * MAX_FRAGMENT_LEN + 96;
const _: () = assert!(FRAGMENT_FRAME >= 1228);

/// The longest frame text this carrier will ever build.
///
/// This is a conservative probe upper bound, not a claim that every buffered string is
/// drawable. It covers fragment frames with wrapper/CBOR overhead and the legacy single-frame
/// probe; actual drawability is decided by [`QrFrame::encode`] (or `encode_scaled` for product
/// tiers), which can reject a symbol that does not fit the glass and quiet zone.
const FRAME_TEXT_MAX: usize = {
    const SINGLE_FRAME: usize = 1408;
    if FRAGMENT_FRAME > SINGLE_FRAME {
        FRAGMENT_FRAME
    } else {
        SINGLE_FRAME
    }
};

/// The part-CBOR scratch one frame needs.
const SCRATCH_LEN: usize = MAX_FRAGMENT_LEN + PART_CBOR_SLACK;

/// Why the artifact could not be put on the glass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarouselError {
    /// forms refused to frame the artifact: payload over the UR ceiling, a type name that is
    /// not ASCII alphanumeric/hyphen.
    Encode(ShlosiloErrorKind),
    /// The frame text fits a UR frame but not a QR on this glass (see [`QrError`]).
    Glass(QrError),
    /// The encoder wrote bytes that are not UTF-8 (never: bytewords is ASCII, and this is
    /// refused rather than guessed).
    Text,
    /// A product-only operation was requested on a legacy carousel.
    InvariantViolation,
}

impl CarouselError {
    /// One ASCII line -- the shape every failure in this carrier prints.
    pub fn message(self) -> String {
        match self {
            // forms' fixed words, the same vocabulary the review pages use: a transport or
            // framing failure never prints a code or a payload byte.
            CarouselError::Encode(kind) => {
                let code = ShlosiloErrorCode::from_shlosilo_error(ShlosiloError::new(kind));
                failure_text::sign_failure_text(code)
                    .to_str()
                    .unwrap_or("sign failed")
                    .to_owned()
            }
            CarouselError::Glass(error) => error.message(),
            CarouselError::Text => String::from("ur: the frame text is not valid UTF-8"),
            CarouselError::InvariantViolation => {
                String::from("carousel: density controls require a product carousel")
            }
        }
    }
}

impl core::fmt::Display for CarouselError {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(&self.message())
    }
}

/// What one frame took to the glass: the numbers the carrier's log line reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Drawn {
    /// 1-based index of the frame within its pass.
    pub index: usize,
    /// Frames in one pass.
    pub frames: usize,
    /// Characters in the frame text (= bytes: a UR URI is ASCII).
    pub chars: usize,
    /// QR version the encoder chose for this frame's text.
    pub version: u8,
    /// That version's module count (4 x version + 17).
    pub modules: usize,
    /// Native pixels per module used for this frame.
    pub module_px: usize,
    /// The symbol's drawn size in pixels.
    pub px: usize,
}

/// One artifact's frame set: the encoder, its buffers, and where the current pass is.
pub struct Carousel<'a> {
    /// Borrowed from the shell's output span: valid for the whole `emit` call.
    payload: &'a [u8],
    type_name: &'a str,
    /// Frames in one pass, i.e. forms' fragment count for this payload.
    frames: usize,
    fragment_len: usize,
    /// Product density, or `None` for the legacy single-frame-first path.
    density: Option<DensityLevel>,
    /// Product text mode from the build-time profile; legacy is always byte mode.
    text_mode: QrTextMode,
    /// The artifact fits one fragment: frame it single-frame (`ur:<type>/<body>`), not as a
    /// one-part fountain set. See the module docs on which shape a wallet expects.
    single: bool,
    /// The encoder for the current pass (rebuilt by [`Carousel::restart`]).
    encoder: UrMultipartEncoder<'a>,
    /// Frames produced in the current pass.
    produced: usize,
    scratch: Zeroizing<[u8; SCRATCH_LEN]>,
    text: Zeroizing<[u8; FRAME_TEXT_MAX]>,
    text_len: usize,
}

impl<'a> Carousel<'a> {
    /// Frame `payload` under `type_name` with the legacy fragment cap.
    ///
    /// This is the non-product/legacy shape: a drawable artifact may go out as a single frame.
    /// The fragment length is [`LEGACY_FRAGMENT_LEN`], independent of the higher product D3 cap.
    /// Fails without framing anything when forms refuses the artifact (over
    /// `UR_PAYLOAD_MAX`, or a type name the UR grammar does not allow).
    pub fn new(type_name: &'a str, payload: &'a [u8]) -> Result<Carousel<'a>, CarouselError> {
        Self::new_with(type_name, payload, None)
    }

    /// Frame a product artifact as multipart even when it fits in one fragment.
    ///
    /// Product scan progress is driven by the UR set's declared frame count, so a one-part
    /// fountain set must still use `ur:<type>/1-1/<body>` rather than the single-frame shape.
    /// Product output defaults to the generated profile density.
    pub fn new_product(
        type_name: &'a str,
        payload: &'a [u8],
    ) -> Result<Carousel<'a>, CarouselError> {
        Self::new_product_with_density(type_name, payload, default_density())
    }

    /// Frame a product artifact at one generated density level.
    ///
    /// Every frame in the set, including the tail, uses the density's exact QR version and
    /// native module scale. The fragment length comes from the same mapping.
    pub fn new_product_with_density(
        type_name: &'a str,
        payload: &'a [u8],
        density: DensityLevel,
    ) -> Result<Carousel<'a>, CarouselError> {
        Self::new_with(type_name, payload, Some(density))
    }

    fn new_with(
        type_name: &'a str,
        payload: &'a [u8],
        density: Option<DensityLevel>,
    ) -> Result<Carousel<'a>, CarouselError> {
        let fragment_len = density.map_or(LEGACY_FRAGMENT_LEN, |level| {
            density_spec(level).fragment_len
        });
        let encoder = UrMultipartEncoder::new(type_name, payload, fragment_len)
            .map_err(|error| CarouselError::Encode(error.kind))?;
        // Which shape? For non-product/legacy callers, ask the glass. An artifact whose
        // single-frame text still encodes at 1 px/module goes out as ONE symbol: it is the
        // largest symbol the panel can show (best sampling through a phone camera -- a
        // fragmented 551 B artifact would shrink to 85 px where the single frame is 113 px), it
        // is the shape `flux/desktop` emits for the same bytes, and there is nothing for the
        // wallet to reassemble. Only an artifact that cannot be drawn as one symbol is
        // fragmented. Product callers skip this probe so even one fragment uses
        // `ur:<type>/1-1/<body>`, which Cake's fountain-progress scan requires.
        let single = if density.is_none() {
            let mut probe = Zeroizing::new([0u8; FRAME_TEXT_MAX]);
            match ur_encode::encode_into(UrTypeTag::from_name(type_name), payload, &mut probe[..]) {
                Ok(len) => core::str::from_utf8(&probe[..len])
                    .map(|text| QrFrame::encode(text).is_ok())
                    .unwrap_or(false),
                Err(_) => false,
            }
        } else {
            false
        };
        // A single-frame artifact is one frame whatever the fragment length would have split it
        // into: the fountain count only describes the fragmented shape.
        let frames = if single { 1 } else { encoder.fragment_count() };
        Ok(Carousel {
            payload,
            type_name,
            frames,
            fragment_len,
            density,
            text_mode: if density.is_some() {
                product_text_mode()
            } else {
                QrTextMode::Byte
            },
            single,
            encoder,
            produced: 0,
            scratch: Zeroizing::new([0u8; SCRATCH_LEN]),
            text: Zeroizing::new([0u8; FRAME_TEXT_MAX]),
            text_len: 0,
        })
    }

    /// Frames in one pass (forms' fragment count for this payload).
    pub fn frames(&self) -> usize {
        self.frames
    }

    /// Payload bytes per frame: the product density's fragment length, or the independent
    /// [`LEGACY_FRAGMENT_LEN`] cap on the legacy path.
    pub fn fragment_len(&self) -> usize {
        self.fragment_len
    }

    /// The product density, or `None` for a legacy carousel.
    #[allow(dead_code)] // Regression tests assert the selected tier through this accessor.
    pub fn density(&self) -> Option<DensityLevel> {
        self.density
    }

    /// Change a product carousel's density and restart it at frame one.
    ///
    /// Rebuilds the fountain encoder and frame count from the same payload. Every call,
    /// including one that selects the current density, restarts the set at frame one.
    /// Legacy carousels refuse the operation with [`CarouselError::InvariantViolation`]
    /// and remain usable.
    pub fn set_density(&mut self, level: DensityLevel) -> Result<(), CarouselError> {
        if self.density.is_none() {
            return Err(CarouselError::InvariantViolation);
        }
        let spec = density_spec(level);
        let encoder = UrMultipartEncoder::new(self.type_name, self.payload, spec.fragment_len)
            .map_err(|error| CarouselError::Encode(error.kind))?;
        let frames = encoder.fragment_count();
        self.encoder = encoder;
        self.frames = frames;
        self.fragment_len = spec.fragment_len;
        self.density = Some(level);
        self.produced = 0;
        self.text_len = 0;
        Ok(())
    }

    /// Produce the next frame -- text and the symbol it becomes -- without a panel.
    ///
    /// This is the headless half of the carousel: the text is what a `--dump-frames` stream
    /// carries, and [`Drawn`] is what the frame would look like on the glass (version, module
    /// count, drawn size). Encoding here rather than in the caller means a dumped frame is
    /// known to be drawable: a frame that would not fit is an error in the dump too, not a
    /// surprise on the board.
    ///
    /// The text borrows this carousel's own buffer: it lives until the next call, which is
    /// exactly as long as a dump needs to print it.
    pub fn next_frame(&mut self) -> Result<(&str, Drawn), CarouselError> {
        self.advance()?;
        let (_, drawn) = self.encode_current()?;
        Ok((self.current_text()?, drawn))
    }

    /// Render the next frame onto the panel's frame buffer, wrapping to a new pass after the
    /// last frame of the set.
    ///
    /// The caller still calls [`Panel::show`]: a carousel dwells on a frame by showing it,
    /// waiting, and showing the next one.
    pub fn draw(&mut self, panel: &mut Panel) -> Result<Drawn, CarouselError> {
        self.advance()?;
        let (frame, drawn) = self.encode_current()?;
        frame.blit(panel);
        Ok(drawn)
    }

    /// Ask the encoder for the next frame text, starting a new pass at the end of a set.
    fn advance(&mut self) -> Result<(), CarouselError> {
        if self.produced == self.frames {
            self.restart()?;
        }
        let written = if self.single {
            // forms' single-frame encoder into this carousel's own buffer: no heap, and the
            // bytes are the ones `ur_encode::encode` would build (asserted in the tests).
            ur_encode::encode_into(
                UrTypeTag::from_name(self.type_name),
                self.payload,
                &mut self.text[..],
            )
            .map_err(|error| CarouselError::Encode(error.kind))?
        } else {
            self.encoder
                .next_frame_into(&mut self.scratch[..], &mut self.text[..])
                .map_err(|error| CarouselError::Encode(error.kind))?
        };
        // Only the alphanumeric profile folds the carrier-owned completed frame. Byte-mode
        // products and every legacy frame keep forms' canonical lowercase scheme/type bytes.
        if self.text_mode == QrTextMode::Alphanumeric {
            for byte in &mut self.text[..written] {
                byte.make_ascii_uppercase();
            }
        }
        self.text_len = written;
        self.produced += 1;
        Ok(())
    }

    /// Encode the current frame text for the glass, and say what it became.
    fn encode_current(&self) -> Result<(QrFrame, Drawn), CarouselError> {
        let text = self.current_text()?;
        let frame = match self.density {
            Some(level) => {
                let spec = density_spec(level);
                QrFrame::encode_scaled(text, spec.version, spec.module_px)
            }
            None => QrFrame::encode(text),
        }
        .map_err(CarouselError::Glass)?;
        let drawn = Drawn {
            index: self.produced,
            frames: self.frames,
            chars: text.chars().count(),
            version: frame.version(),
            modules: frame.modules(),
            module_px: frame.module_px(),
            px: frame.drawn_px(),
        };
        Ok((frame, drawn))
    }

    /// The frame produced last, as text.
    ///
    /// The encoder writes ASCII bytewords into a byte buffer, so this conversion cannot fail in
    /// practice -- but a carrier may not *assume* that about bytes it is about to put on a
    /// screen, so a non-UTF-8 frame is an error and not a `from_utf8_unchecked`.
    fn current_text(&self) -> Result<&str, CarouselError> {
        core::str::from_utf8(&self.text[..self.text_len]).map_err(|_| CarouselError::Text)
    }

    /// Start a new pass: a fresh encoder over the same payload, so the frames are the ones
    /// cycle 1 showed (see the module docs on redundancy parts).
    fn restart(&mut self) -> Result<(), CarouselError> {
        self.encoder = UrMultipartEncoder::new(self.type_name, self.payload, self.fragment_len)
            .map_err(|error| CarouselError::Encode(error.kind))?;
        self.produced = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::qr::QUIET_MIN_PX;
    use crate::qr_controls::{default_density, density_spec, product_text_mode, DensityLevel};
    use crate::qr_generated;
    use shlosilo::limits::{UR_FRAME_CHARS, UR_FRAME_WRAPPER_CHARS, UR_INBOUND_FRAGMENT_MAX};
    use shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN;
    use shlosilo::ur::ur_decode;
    use shlosilo::ur::ur_multipart::UrMultipartDecoder;

    /// The scratch one received frame needs: forms' part-CBOR staging (fragment cap + 64).
    const DECODE_SCRATCH: usize = 2048 + 64;

    /// A payload with bytes from the whole range, so a codec that truncates or sign-extends
    /// shows up in the round trip.
    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    fn product_prefix(type_name: &str) -> String {
        if product_text_mode() == crate::qr_controls::QrTextMode::Alphanumeric {
            format!("UR:{}/", type_name.to_ascii_uppercase())
        } else {
            format!("ur:{type_name}/")
        }
    }

    /// A payload that cannot be drawn as one symbol, so the carousel has to fragment it. Sized
    /// from the carrier's own frame buffer rather than from a literal: whatever `FRAME_TEXT_MAX`
    /// is, a payload that long is past what one QR on this glass can hold.
    ///
    /// `None` on a profile whose transport is too small to carry such an artifact at all
    /// (tiny-test: 8 decoded slots at 64 B fragments is 512 B, under what one symbol holds),
    /// because then the fountain path is unreachable in that profile and a test that asserted
    /// nothing would be worse than a test that says so.
    fn un_drawable_payload() -> Option<Vec<u8>> {
        let len = FRAME_TEXT_MAX.min(shlosilo::limits::UR_PAYLOAD_MAX);
        let frames = (len + 9).div_ceil(LEGACY_FRAGMENT_LEN);
        (frames <= shlosilo::limits::UR_WS_DECODED_SLOTS).then(|| payload(len))
    }

    #[test]
    fn the_frame_count_is_consistent_with_the_fragment_length_and_payload_size() {
        let fragment = LEGACY_FRAGMENT_LEN;
        // The message forms fragments is the payload plus a CBOR byte-string shell of at most
        // 9 bytes (0x5b + 8 length bytes), and fragments are whole: ceil(message / frag).
        // That formula describes the FRAGMENTED shape; a single-symbol artifact is one frame
        // however far it exceeds one fragment, which is why the count is only checked below
        // when there is more than one frame.
        for len in [
            1usize,
            fragment / 2,
            fragment,
            fragment * 3,
            fragment * 3 + 1,
        ] {
            let bytes = payload(len);
            let carousel = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
            let frames = carousel.frames();
            assert!(frames >= 1);
            if frames > 1 {
                assert!(
                    frames * fragment >= len,
                    "{len} B needs more than {frames} x {fragment} B"
                );
                assert!(
                    (frames - 1) * fragment < len + 9,
                    "{len} B needs fewer than {frames} x {fragment} B"
                );
            }
        }
        // More payload, more frames -- never fewer, across two fragmented sizes.
        if let Some(small) = un_drawable_payload() {
            let large = payload(small.len() * 2);
            let small_frames = Carousel::new("crypto-psbt", &small)
                .expect("framable")
                .frames();
            if let Ok(carousel) = Carousel::new("crypto-psbt", &large) {
                assert!(
                    carousel.frames() > small_frames,
                    "{} B in {} frames vs {} B in {} frames",
                    large.len(),
                    carousel.frames(),
                    small.len(),
                    small_frames
                );
            }
        }
    }

    #[test]
    fn a_frame_text_round_trips_through_forms_decoder() {
        // Too big for one symbol, so this exercises the fountain set (the single-frame shape
        // has its own test below).
        let Some(bytes) = un_drawable_payload() else {
            return;
        };
        let mut carousel = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
        let frames = carousel.frames();
        assert!(
            frames >= 2,
            "this test is about a fountain set, got {frames} frame(s)"
        );
        let mut texts = Vec::with_capacity(frames);
        for _ in 0..frames {
            let (text, drawn) = carousel.next_frame().expect("a frame");
            // Every frame of the set is drawable on the glass at 1 px/module.
            assert_eq!(drawn.px, drawn.modules);
            texts.push(text.to_owned());
        }
        // The frame shape forms documents, and ASCII only (bytewords has no other choice).
        for text in &texts {
            assert!(text.starts_with("ur:crypto-psbt/"), "{text}");
            assert!(text.is_ascii(), "{text}");
            assert!(text.len() <= FRAME_TEXT_MAX);
        }
        // Feed them back through forms' zero-heap decoder: the payload must come out
        // byte-identical, under its own type name.
        let mut decoder = UrMultipartDecoder::new();
        let mut scratch = vec![0u8; DECODE_SCRATCH];
        for text in &texts {
            decoder
                .receive_frame_with(text, &mut scratch)
                .expect("a frame this carrier produced decodes");
        }
        assert!(decoder.complete());
        assert_eq!(decoder.ur_type(), Some("crypto-psbt"));
        let mut out = vec![0u8; bytes.len() + 32];
        let written = decoder
            .payload_into(&mut out)
            .expect("the payload is readable")
            .expect("the session is complete");
        assert_eq!(&out[..written], &bytes[..]);
    }

    #[test]
    fn no_frame_lands_on_the_version_that_measured_unreadable() {
        // The one version constraint the panel imposes (see limits/luckyfox.toml): at 1 px per
        // module a frame's character count picks the QR version, and v22 (105 modules, ~910-991
        // chars) decoded 0% of frames through a phone camera with both decoders dead, while the
        // versions around it read fine. The carousel emits source parts only -- no redundancy
        // frames -- so a version nobody can read is a part the wallet never receives: this has
        // to be a build-time failure, not a mystery on the glass.
        //
        // The historical 1 px/module ladder had a hole at v22. Product tiers now pin exact
        // versions; this legacy pin remains to ensure the diagnostic path never lands there.
        let len = 12_544.min(shlosilo::limits::UR_PAYLOAD_MAX);
        let bytes: Vec<u8> = (0..len).map(|index| (index % 251) as u8).collect();
        let mut carousel = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
        let frames = carousel.frames();
        assert!(frames >= 2, "{len} B in {frames} frame(s)");
        for index in 0..frames {
            let (text, drawn) = carousel.next_frame().expect("a frame fits the glass");
            assert!(
                drawn.version != 22,
                "frame {} of {} is {} chars -> v22 ({} modules), the version that measured 0%",
                index + 1,
                frames,
                text.len(),
                drawn.modules
            );
            assert!(
                drawn.px <= crate::panel::WIDTH,
                "frame {} drew {} px on a {} px glass",
                index + 1,
                drawn.px,
                crate::panel::WIDTH
            );
        }
    }

    #[test]
    fn a_full_fragment_frame_still_fits_the_glass() {
        // The ceiling that actually matters on this carrier: a frame carrying a whole legacy
        // fragment (the widest a legacy frame can ever be) must still be drawable at 1 px/module.
        // If the legacy cap rises past what the panel can show, this is where it shows up --
        // not as a truncated symbol on the board.
        let full_fragment_text_floor = if UR_ENCODE_FRAGMENT_LEN > LEGACY_FRAGMENT_LEN {
            2 * LEGACY_FRAGMENT_LEN + UR_FRAME_WRAPPER_CHARS
        } else {
            // The fixed wrapper budget is conservative for short host fragments; bytewords for
            // the whole payload plus its CBOR head are enough to distinguish a full part.
            2 * LEGACY_FRAGMENT_LEN + 2
        };
        let (bytes, expected_full_frames) = if UR_ENCODE_FRAGMENT_LEN > LEGACY_FRAGMENT_LEN {
            (payload(LEGACY_FRAGMENT_LEN * 2 - 3), Some(2usize))
        } else {
            // On host/tiny, two legacy fragments can still fit one single-frame QR. Use a
            // larger fragmented artifact there and require at least one whole fragment.
            (
                un_drawable_payload().expect("host legacy fountain path is reachable"),
                None,
            )
        };
        let mut carousel = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
        if let Some(expected) = expected_full_frames {
            assert_eq!(carousel.frames(), expected, "two full legacy fragments");
        }
        let mut widest = 0usize;
        let mut full_frames = 0usize;
        for _ in 0..carousel.frames() {
            let (text, drawn) = carousel.next_frame().expect("a frame fits the glass");
            if text.len() > full_fragment_text_floor {
                full_frames += 1;
            }
            widest = widest.max(text.len());
            assert!(
                drawn.px <= crate::panel::WIDTH,
                "frame of {} chars drew {} px on a {} px glass",
                text.len(),
                drawn.px,
                crate::panel::WIDTH
            );
            assert_eq!(drawn.px, drawn.modules, "1 px/module, never scaled");
        }
        if let Some(expected) = expected_full_frames {
            assert_eq!(
                full_frames, expected,
                "every frame carries a full legacy fragment"
            );
        } else {
            assert!(full_frames > 0, "no whole legacy fragment was exercised");
        }
        assert!(
            widest > full_fragment_text_floor,
            "widest frame {widest} chars did not carry a full fragment (floor {full_fragment_text_floor})"
        );
        assert!(
            widest <= FRAME_TEXT_MAX,
            "widest frame {widest} chars over the buffer"
        );
    }

    #[test]
    fn product_ur_always_uses_multipart_shape() {
        let bytes = payload(8);
        let mut product = Carousel::new_product("crypto-psbt", &bytes)
            .expect("a small product artifact is framable");
        assert_eq!(product.frames(), 1, "one fragment is still one frame");
        assert_eq!(product.density(), Some(default_density()));
        let spec = density_spec(default_density());
        let (text, drawn) = product.next_frame().expect("a product frame");
        assert!(text.starts_with(&product_prefix("crypto-psbt")), "{text}");
        assert_eq!(drawn.frames, 1);
        assert_eq!(drawn.version, spec.version);
        assert_eq!(drawn.modules, 4 * spec.version as usize + 17);
        assert_eq!(drawn.module_px, spec.module_px);
        assert_eq!(drawn.px, drawn.modules * spec.module_px);

        let single = ur_encode::encode(UrTypeTag::CryptoPsbt, &bytes).expect("forms encodes it");
        assert_ne!(
            text,
            single.as_str(),
            "product UR must not use the single-frame shape"
        );

        let mut legacy =
            Carousel::new("crypto-psbt", &bytes).expect("a legacy artifact is framable");
        assert_eq!(legacy.frames(), 1);
        assert_eq!(legacy.density(), None);
        let (legacy_text, legacy_drawn) = legacy.next_frame().expect("a legacy frame");
        assert_eq!(legacy_text, single.as_str());
        assert_eq!(legacy_drawn.module_px, 1);
        assert_eq!(legacy_drawn.px, legacy_drawn.modules);
        assert!(
            !legacy_text.contains("/1-1/"),
            "single-frame form: {legacy_text}"
        );
    }

    #[test]
    fn an_artifact_that_fits_one_fragment_goes_out_single_frame() {
        // The shape a wallet scans without reassembling anything: no `/seq-count/` segment,
        // and byte-for-byte what forms' own single-frame encoder produces (that is the byte
        // sequence `flux/desktop` writes for the same artifact).
        let bytes = payload(LEGACY_FRAGMENT_LEN / 2);
        let mut carousel = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
        assert_eq!(carousel.frames(), 1, "one fragment is one frame");
        let (text, drawn) = carousel.next_frame().expect("a frame");
        let text = text.to_owned();
        assert!(text.starts_with("ur:crypto-psbt/"), "{text}");
        assert!(!text.contains("/1-1/"), "single-frame form: {text}");
        // Exactly one frame -- the count must not come from the fountain split.
        let mut again = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
        assert_eq!(again.frames(), 1);
        assert!(again.next_frame().is_ok());
        let expected = ur_encode::encode(UrTypeTag::CryptoPsbt, &bytes).expect("forms encodes it");
        assert_eq!(text, expected.as_str());
        // And it decodes back to the payload through forms' single-frame decoder.
        let decoded = ur_decode::decode(&text).expect("a single-frame URI decodes");
        assert_eq!(decoded.as_ref(), &bytes[..]);
        assert_eq!(drawn.px, drawn.modules, "1 px/module");
    }

    #[test]
    fn product_density_matrix_pins_every_frame_for_all_outbound_types() {
        let type_names = [
            "psbt",
            "crypto-psbt",
            "eth-signature",
            "xmr-txsigned",
            "xmr-keyimage",
            "xmr-output",
            "crypto-hdkey",
            "crypto-account",
        ];
        let bytes = payload(12_544.min(shlosilo::limits::UR_PAYLOAD_MAX));
        for level in [DensityLevel::L3, DensityLevel::L2] {
            for type_name in type_names {
                let spec = density_spec(level);
                let mut carousel = Carousel::new_product_with_density(type_name, &bytes, level)
                    .expect("the product artifact is framable at every generated density");
                assert_eq!(carousel.density(), Some(level), "{type_name} {level:?}");
                assert_eq!(carousel.fragment_len(), spec.fragment_len);
                let frames = carousel.frames();
                assert!(frames >= 2, "{type_name} {level:?}: {frames} frame(s)");
                let expected_prefix = product_prefix(type_name);
                for index in 0..frames {
                    let (text, drawn) = carousel.next_frame().unwrap_or_else(|error| {
                        panic!(
                            "{type_name} {level:?} frame {} of {frames}: {error:?}",
                            index + 1
                        )
                    });
                    assert_eq!(drawn.index, index + 1);
                    assert_eq!(drawn.frames, frames);
                    assert_eq!(drawn.version, spec.version, "{type_name} {level:?}");
                    assert_eq!(drawn.modules, 4 * spec.version as usize + 17);
                    assert_eq!(drawn.module_px, spec.module_px);
                    assert_eq!(drawn.px, drawn.modules * spec.module_px);
                    assert_ne!(drawn.version, 22, "{type_name} {level:?}");
                    assert!(drawn.px <= crate::panel::WIDTH);
                    assert!(
                        (crate::panel::WIDTH - drawn.px) / 2 >= QUIET_MIN_PX,
                        "{type_name} {level:?} frame {} has too little quiet zone",
                        index + 1
                    );
                    assert_eq!(drawn.chars, text.len());
                    assert!(text.starts_with(&expected_prefix), "{text}");
                    assert!(text.len() <= FRAME_TEXT_MAX, "frame text overflow");
                    assert!(text.len() <= UR_FRAME_CHARS, "profile frame text overflow");
                }
            }
        }
    }

    #[test]
    fn product_frames_reassemble_through_forms_in_both_text_modes() {
        let type_names = [
            "psbt",
            "crypto-psbt",
            "eth-signature",
            "xmr-txsigned",
            "xmr-keyimage",
            "xmr-output",
            "crypto-hdkey",
            "crypto-account",
        ];
        let bytes = payload(1_024.min(shlosilo::limits::UR_PAYLOAD_MAX));
        for level in [DensityLevel::L2, DensityLevel::L3] {
            let spec = density_spec(level);
            // The host/tiny decoder arenas intentionally stay narrower than LuckyFox. Their
            // product QR geometry is covered above; only round-trip tiers their decoder accepts.
            if spec.fragment_len > UR_INBOUND_FRAGMENT_MAX {
                continue;
            }
            for type_name in type_names {
                let mut carousel = Carousel::new_product_with_density(type_name, &bytes, level)
                    .expect("the product artifact is framable");
                let frames = carousel.frames();
                assert!(frames >= 2, "{type_name} {level:?}: {frames} frame(s)");
                let expected_prefix = product_prefix(type_name);
                let mut texts = Vec::with_capacity(frames);
                for _ in 0..frames {
                    let (text, _) = carousel.next_frame().expect("a product frame");
                    assert!(text.starts_with(&expected_prefix), "{text}");
                    texts.push(text.to_owned());
                }
                let mut decoder = UrMultipartDecoder::new();
                let mut scratch = vec![0u8; DECODE_SCRATCH];
                for text in &texts {
                    decoder
                        .receive_frame_with(text, &mut scratch)
                        .expect("product frames decode through forms");
                }
                assert!(decoder.complete(), "{type_name} {level:?}");
                assert_eq!(decoder.ur_type(), Some(type_name));
                let mut out = vec![0u8; frames * spec.fragment_len + 64];
                let written = decoder
                    .payload_into(&mut out)
                    .expect("the product payload is readable")
                    .expect("the product session is complete");
                assert_eq!(&out[..written], &bytes[..], "{type_name} {level:?}");
            }
        }
    }

    #[test]
    fn changing_product_density_rebuilds_the_set_and_restarts_at_frame_one() {
        let bytes = payload(2_000.min(shlosilo::limits::UR_PAYLOAD_MAX));
        let mut carousel =
            Carousel::new_product("crypto-psbt", &bytes).expect("a product artifact is framable");
        let old_fragment_len = carousel.fragment_len();
        let old_frames = carousel.frames();
        for expected in 1..=2 {
            let (_, drawn) = carousel.next_frame().expect("a default product frame");
            assert_eq!(drawn.index, expected);
        }

        let next_level = match default_density() {
            DensityLevel::L2 => DensityLevel::L3,
            DensityLevel::L3 => DensityLevel::L2,
        };
        let spec = density_spec(next_level);
        carousel
            .set_density(next_level)
            .expect("product density changes are supported");
        assert_eq!(carousel.density(), Some(next_level));
        assert_eq!(carousel.fragment_len(), spec.fragment_len);
        assert_ne!(carousel.fragment_len(), old_fragment_len);
        assert_ne!(carousel.frames(), old_frames);
        let frames = carousel.frames();
        let (text, drawn) = carousel.next_frame().expect("the rebuilt first frame");
        assert_eq!(drawn.index, 1);
        assert_eq!(drawn.frames, frames);
        assert_eq!(drawn.version, spec.version);
        assert_eq!(drawn.module_px, spec.module_px);
        assert!(text.starts_with(&format!("{}1-{frames}/", product_prefix("crypto-psbt"))));

        carousel
            .set_density(next_level)
            .expect("setting the same density rebuilds the set");
        let (_, drawn) = carousel
            .next_frame()
            .expect("the first frame after the same-density rebuild");
        assert_eq!(
            drawn.index, 1,
            "same-density set must also restart the pass"
        );
    }

    #[test]
    fn legacy_carousels_refuse_density_changes_without_panicking() {
        let bytes = payload(8);
        let mut carousel = Carousel::new("crypto-psbt", &bytes).expect("a legacy carousel");
        let error = carousel
            .set_density(DensityLevel::L2)
            .expect_err("legacy density changes are refused");
        assert_eq!(error, CarouselError::InvariantViolation);
        assert_eq!(
            error.message(),
            "carousel: density controls require a product carousel"
        );
        assert!(error.message().is_ascii());
        assert_eq!(carousel.density(), None);
        let (_, drawn) = carousel.next_frame().expect("legacy still produces frames");
        assert_eq!(drawn.index, 1);
        assert_eq!(drawn.module_px, 1);
    }

    #[test]
    fn d3_boundary_payloads_fit_the_profile_buffer_and_exact_version() {
        let type_names = [
            "psbt",
            "crypto-psbt",
            "eth-signature",
            "xmr-txsigned",
            "xmr-keyimage",
            "xmr-output",
            "crypto-hdkey",
            "crypto-account",
        ];
        let spec = density_spec(DensityLevel::L3);
        let fragment = spec.fragment_len;
        assert_eq!(fragment, qr_generated::QR_D3_FRAGMENT_LEN);
        assert_eq!(spec.version, qr_generated::QR_D3_VERSION);
        assert_eq!(spec.module_px, qr_generated::QR_D3_MODULE_PX);
        assert!(UR_INBOUND_FRAGMENT_MAX >= fragment);
        let mut widest = 0usize;
        for payload_len in [65_533usize, SIGN_OUTPUT_BUF_MAX_LEN] {
            let bytes = payload(payload_len);
            for type_name in type_names {
                let mut carousel =
                    Carousel::new_product_with_density(type_name, &bytes, DensityLevel::L3)
                        .expect("the boundary payload is framable");
                let expected_prefix = product_prefix(type_name);
                for _ in 0..carousel.frames() {
                    let (text, drawn) = carousel
                        .next_frame()
                        .expect("every D3 boundary frame fits the exact generated version");
                    assert!(text.starts_with(&expected_prefix), "{text}");
                    assert_eq!(drawn.version, spec.version, "{type_name} {payload_len}");
                    assert_eq!(drawn.modules, 4 * spec.version as usize + 17);
                    assert_eq!(drawn.module_px, spec.module_px);
                    assert_eq!(drawn.px, drawn.modules * spec.module_px);
                    assert!(text.len() <= FRAME_TEXT_MAX, "{type_name} {payload_len}");
                    assert!(text.len() <= UR_FRAME_CHARS, "{type_name} {payload_len}");
                    widest = widest.max(text.len());
                }
            }
        }
        assert!(
            widest >= 2 * fragment + UR_FRAME_WRAPPER_CHARS,
            "measured widest frame was {widest}"
        );
    }

    #[test]
    fn legacy_boundary_payloads_stay_within_the_drawable_byte_mode_ceiling() {
        let type_names = [
            "psbt",
            "crypto-psbt",
            "eth-signature",
            "xmr-txsigned",
            "xmr-keyimage",
            "xmr-output",
            "crypto-hdkey",
            "crypto-account",
        ];
        let mut widest = 0usize;
        for payload_len in [65_533usize, SIGN_OUTPUT_BUF_MAX_LEN] {
            let bytes = payload(payload_len);
            for type_name in type_names {
                let mut carousel =
                    Carousel::new(type_name, &bytes).expect("the legacy payload is framable");
                assert_eq!(
                    carousel.fragment_len(),
                    LEGACY_FRAGMENT_LEN,
                    "{type_name} {payload_len}"
                );
                for _ in 0..carousel.frames() {
                    let (text, drawn) = carousel
                        .next_frame()
                        .unwrap_or_else(|error| panic!("{type_name} {payload_len}: {error:?}"));
                    assert!(
                        drawn.version <= 25,
                        "{type_name} {payload_len}: {} chars landed on v{}",
                        text.len(),
                        drawn.version
                    );
                    assert!(text.len() <= FRAME_TEXT_MAX, "{type_name} {payload_len}");
                    widest = widest.max(text.len());
                }
            }
        }
        assert!(widest > 0, "the boundary matrix produced no frames");
    }

    #[test]
    fn a_second_pass_shows_the_frames_of_the_first_one() {
        // Reusing a fountain encoder would hand out redundancy parts on cycle 2; the
        // carousel rebuilds it instead, so every cycle is the same set in the same order.
        // Fragmented, so the `/seq-count/` segments are the fountain ones.
        let Some(bytes) = un_drawable_payload() else {
            return;
        };
        let mut carousel = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
        let frames = carousel.frames();
        let mut first = Vec::new();
        for _ in 0..frames {
            first.push(carousel.next_frame().expect("a frame").0.to_owned());
        }
        let mut second = Vec::new();
        for _ in 0..frames {
            second.push(carousel.next_frame().expect("a frame").0.to_owned());
        }
        assert_eq!(first, second);
        // The first frame of a pass is sequence 1 of `frames`, and the last is `frames`.
        assert!(first[0].starts_with(&format!("ur:crypto-psbt/1-{frames}/")));
        assert!(first[frames - 1].starts_with(&format!("ur:crypto-psbt/{frames}-{frames}/")));
    }

    #[test]
    fn one_draw_is_one_frame_and_the_set_runs_in_order() {
        // The carrier's loop draws once per frame, so `draw` must advance exactly once. It
        // used to be paired with a `next_frame()` call in the same iteration, which advanced
        // twice: every other frame was skipped and the set came out as 2, 1, 3 on the glass.
        let Some(bytes) = un_drawable_payload() else {
            return;
        };
        let mut carousel = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
        let frames = carousel.frames();
        let mut panel = Panel::detached();
        let mut seen = Vec::new();
        for _ in 0..frames {
            let drawn = carousel.draw(&mut panel).expect("a frame fits the glass");
            seen.push(drawn.index);
        }
        assert_eq!(seen, (1..=frames).collect::<Vec<_>>());
    }

    #[test]
    fn drawing_a_frame_reports_the_numbers_the_log_prints() {
        // Fragmented, so drawing after a `next_frame` advances within the pass instead of
        // wrapping to the next one.
        let Some(bytes) = un_drawable_payload() else {
            return;
        };
        let mut carousel = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
        assert_eq!(carousel.fragment_len(), LEGACY_FRAGMENT_LEN);
        let (text, planned) = carousel.next_frame().expect("a frame");
        let chars = text.len();
        // The carousel wraps at the end of a pass, so this is still frame 1 of the set.
        assert_eq!(planned.index, 1);
        assert_eq!(planned.frames, carousel.frames());
        assert_eq!(planned.chars, chars);
        let mut panel = Panel::detached();
        let drawn = carousel.draw(&mut panel).expect("a frame fits the glass");
        assert_eq!(drawn.index, 2, "draw advances the carousel by one frame");
        assert_eq!(drawn.frames, carousel.frames());
        // 1 px/module: the drawn size is the module count, and the module count is the
        // version's own number.
        assert_eq!(drawn.px, drawn.modules);
        assert_eq!(drawn.modules, drawn.version as usize * 4 + 17);
        // The frame reached the panel's buffer, and it owns the whole glass (positive
        // polarity: the outer ring is lit).
        assert!(panel.pixel(0, 0) && panel.pixel(127, 127));
    }

    #[test]
    fn a_payload_forms_cannot_frame_is_a_report_not_a_panic() {
        // A type name outside the UR grammar: forms refuses it at construction.
        let error = Carousel::new("crypto psbt", &payload(8))
            .err()
            .expect("a type name with a space is not a UR type");
        assert!(matches!(error, CarouselError::Encode(_)), "{error:?}");
        let message = error.message();
        assert!(message.is_ascii(), "{message}");
        assert!(!message.is_empty());
    }
}
