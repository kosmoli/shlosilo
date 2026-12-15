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
//! * `scratch` -- the part-CBOR staging area (`fragment + PART_CBOR_SLACK` bytes), and
//! * `text` -- the frame text (`2 x fragment + the URI wrapper` bytes, since bytewords is
//!   two characters per payload byte),
//!
//! handed to `next_frame_into(scratch, out)`, which is forms' no-allocation entry point. The
//! fragment length is **not** a number here: it is
//! [`shlosilo::limits::UR_ENCODE_FRAGMENT_LEN`], the ceiling the platform profile compiles in
//! (570 B on `limits/luckyfox.toml`, 200 B on the host profile), so a frame can never be
//! wider than the panel's frame buffer without a build-time error saying so.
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
//! shape leaves its `estimatedPercentComplete` at 0.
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

/// Slack added to the fragment-sized part-CBOR scratch, for the CBOR wrapper of one part
/// (array header, four small integers, a byte-string header). Generous on purpose, and the
/// same number `flux/desktop` uses: a too-small scratch fails deep inside the codec.
const PART_CBOR_SLACK: usize = 512;

/// The longest frame text this carrier will ever build.
///
/// Two shapes compete for it: a fragment frame (`2 x fragment` chars plus the wrapper) and a
/// single-frame artifact, which is the *larger* one -- at 1 px/module a 1367-character frame is
/// still a v26 symbol (121 modules, 3-module quiet zone = the most 128 px can show), so that is
/// the widest text worth holding. Sized for the bigger of the two.
const FRAME_TEXT_MAX: usize = {
    const FRAGMENT_FRAME: usize = 2 * UR_ENCODE_FRAGMENT_LEN + 64;
    const SINGLE_FRAME: usize = 1408;
    if FRAGMENT_FRAME > SINGLE_FRAME {
        FRAGMENT_FRAME
    } else {
        SINGLE_FRAME
    }
};

/// The part-CBOR scratch one frame needs.
const SCRATCH_LEN: usize = UR_ENCODE_FRAGMENT_LEN + PART_CBOR_SLACK;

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
    /// The symbol's drawn size in pixels, at 1 px/module.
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
    /// Frame `payload` under `type_name` with the platform profile's fragment length.
    ///
    /// This is the non-product/legacy shape: a drawable artifact may go out as a single frame.
    /// Fails without framing anything when forms refuses the artifact (over
    /// `UR_PAYLOAD_MAX`, or a type name the UR grammar does not allow).
    pub fn new(type_name: &'a str, payload: &'a [u8]) -> Result<Carousel<'a>, CarouselError> {
        Self::new_with(type_name, payload, false)
    }

    /// Frame a product artifact as multipart even when it fits in one fragment.
    ///
    /// Product scan progress is driven by the UR set's declared frame count, so a one-part
    /// fountain set must still use `ur:<type>/1-1/<body>` rather than the single-frame shape.
    pub fn new_product(
        type_name: &'a str,
        payload: &'a [u8],
    ) -> Result<Carousel<'a>, CarouselError> {
        Self::new_with(type_name, payload, true)
    }

    fn new_with(
        type_name: &'a str,
        payload: &'a [u8],
        force_multipart: bool,
    ) -> Result<Carousel<'a>, CarouselError> {
        let encoder = UrMultipartEncoder::new(type_name, payload, UR_ENCODE_FRAGMENT_LEN)
            .map_err(|error| CarouselError::Encode(error.kind))?;
        // Which shape? For non-product/legacy callers, ask the glass. An artifact whose
        // single-frame text still encodes at 1 px/module goes out as ONE symbol: it is the
        // largest symbol the panel can show (best sampling through a phone camera -- a
        // fragmented 551 B artifact would shrink to 85 px where the single frame is 113 px), it
        // is the shape `flux/desktop` emits for the same bytes, and there is nothing for the
        // wallet to reassemble. Only an artifact that cannot be drawn as one symbol is
        // fragmented. `force_multipart` is the product exception: it skips this probe so even
        // one fragment uses `ur:<type>/1-1/<body>`, which Cake's fountain-progress scan requires.
        let single = if force_multipart {
            false
        } else {
            let mut probe = Zeroizing::new([0u8; FRAME_TEXT_MAX]);
            match ur_encode::encode_into(UrTypeTag::from_name(type_name), payload, &mut probe[..]) {
                Ok(len) => core::str::from_utf8(&probe[..len])
                    .map(|text| QrFrame::encode(text).is_ok())
                    .unwrap_or(false),
                Err(_) => false,
            }
        };
        // A single-frame artifact is one frame whatever the fragment length would have split it
        // into: the fountain count only describes the fragmented shape.
        let frames = if single { 1 } else { encoder.fragment_count() };
        Ok(Carousel {
            payload,
            type_name,
            frames,
            fragment_len: UR_ENCODE_FRAGMENT_LEN,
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

    /// Payload bytes per frame: the platform profile's `UR_ENCODE_FRAGMENT_LEN`.
    pub fn fragment_len(&self) -> usize {
        self.fragment_len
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
        self.text_len = written;
        self.produced += 1;
        Ok(())
    }

    /// Encode the current frame text for the glass, and say what it became.
    fn encode_current(&self) -> Result<(QrFrame, Drawn), CarouselError> {
        let text = self.current_text()?;
        let frame = QrFrame::encode(text).map_err(CarouselError::Glass)?;
        let drawn = Drawn {
            index: self.produced,
            frames: self.frames,
            chars: text.chars().count(),
            version: frame.version(),
            modules: frame.modules(),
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
    use shlosilo::ur::ur_decode;
    use shlosilo::ur::ur_multipart::UrMultipartDecoder;

    /// The scratch one received frame needs: forms' part-CBOR staging (fragment cap + 64).
    const DECODE_SCRATCH: usize = 2048 + 64;

    /// A payload with bytes from the whole range, so a codec that truncates or sign-extends
    /// shows up in the round trip.
    fn payload(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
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
        let frames = (len + 9).div_ceil(UR_ENCODE_FRAGMENT_LEN);
        (frames <= shlosilo::limits::UR_WS_DECODED_SLOTS).then(|| payload(len))
    }

    #[test]
    fn the_frame_count_is_consistent_with_the_fragment_length_and_payload_size() {
        let fragment = UR_ENCODE_FRAGMENT_LEN;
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
        // Which side of the hole to sit on is a product call and stays open (v20 at a 380 B
        // fragment, v24 at 570); what is not open is landing on v22.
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
        // The ceiling that actually matters on this carrier: a frame carrying a whole fragment
        // (the widest a frame can ever be) must still be drawable at 1 px/module. If a profile
        // raises `ur_encode_fragment_len` past what the panel can show, this is where it shows
        // up -- not as a truncated symbol on the board.
        let bytes = payload(UR_ENCODE_FRAGMENT_LEN * 2 + 9);
        let mut carousel = Carousel::new("crypto-psbt", &bytes).expect("a framable payload");
        let mut widest = 0usize;
        for _ in 0..carousel.frames() {
            let (text, drawn) = carousel.next_frame().expect("a frame fits the glass");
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
        let (text, drawn) = product.next_frame().expect("a product frame");
        assert!(text.starts_with("ur:crypto-psbt/1-1/"), "{text}");
        assert_eq!(drawn.frames, 1);

        let single = ur_encode::encode(UrTypeTag::CryptoPsbt, &bytes).expect("forms encodes it");
        assert_ne!(
            text,
            single.as_str(),
            "product UR must not use the single-frame shape"
        );

        let mut legacy =
            Carousel::new("crypto-psbt", &bytes).expect("a legacy artifact is framable");
        assert_eq!(legacy.frames(), 1);
        let (legacy_text, _) = legacy.next_frame().expect("a legacy frame");
        assert_eq!(legacy_text, single.as_str());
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
        let bytes = payload(UR_ENCODE_FRAGMENT_LEN / 2);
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
        assert_eq!(carousel.fragment_len(), UR_ENCODE_FRAGMENT_LEN);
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
