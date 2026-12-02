//! Pure LuckyFox product-flow controller.
//!
//! The controller owns page selection, scan intent and fixed notices. It does not open the
//! camera, draw pixels or own a [`KeySession`]; the carrier supplies those resources and calls
//! these transitions as the product loop advances.

use core::ffi::CStr;

use shlosilo::business::export_format;
use shlosilo::entropy::bip39_words;
use shlosilo::entropy::seed_qr::{self, SeedQrClass};
use shlosilo::failure_text;
use shlosilo::types::key_session::KeySession;
use zeroize::Zeroizing;

use crate::keys::{Input, KeyEdge, KeyId};
use crate::scan::TextAction;

/// The product pages the carrier can present.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProductPage {
    #[default]
    Main,
    Scan,
    Review,
    SignDone,
    SignedTx,
    ExportList,
    ExportEmit,
    Error,
}

/// Why the scan page is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScanIntent {
    #[default]
    Sign,
    Export,
}

/// A semantic product action decoded from the two-key gesture vocabulary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProductInput {
    Export,
    Camera,
    Prev,
    Next,
    Select,
    Home,
    None,
}

/// Carrier-owned product state. No key material lives here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProductUiState {
    pub page: ProductPage,
    pub intent: ScanIntent,
    pub export_pending: bool,
    pub export_index: usize,
    pub notice: Option<&'static str>,
    /// The XMR output -> key-image exchange completed; only an unsigned transaction may follow.
    pub xmr_paired: bool,
}

impl ProductUiState {
    /// Boot directly into the main page, ready to scan for signing.
    pub const fn new() -> Self {
        Self {
            page: ProductPage::Main,
            intent: ScanIntent::Sign,
            export_pending: false,
            export_index: 0,
            notice: None,
            xmr_paired: false,
        }
    }

    pub fn main(&mut self) {
        self.page = ProductPage::Main;
        self.export_pending = false;
        self.export_index = 0;
        self.xmr_paired = false;
        self.clear_notice();
    }

    pub fn camera(&mut self) {
        self.page = ProductPage::Scan;
        self.intent = ScanIntent::Sign;
        self.export_pending = false;
        self.xmr_paired = false;
        self.clear_notice();
    }

    pub fn export_without_session(&mut self) {
        self.page = ProductPage::Scan;
        self.intent = ScanIntent::Export;
        self.export_pending = true;
        self.export_index = 0;
        self.xmr_paired = false;
        self.clear_notice();
    }

    pub fn export_with_session(&mut self) {
        self.page = ProductPage::ExportList;
        self.intent = ScanIntent::Export;
        self.export_pending = false;
        self.export_index = 0;
        self.xmr_paired = false;
        self.clear_notice();
    }

    pub fn export_prev(&mut self) {
        let last = export_format::format_count().saturating_sub(1);
        self.export_index = self.export_index.saturating_sub(1).min(last);
        self.clear_notice();
    }

    pub fn export_next(&mut self) {
        let last = export_format::format_count().saturating_sub(1);
        self.export_index = self.export_index.saturating_add(1).min(last);
        self.clear_notice();
    }

    pub fn review(&mut self) {
        self.page = ProductPage::Review;
        self.intent = ScanIntent::Sign;
        self.clear_notice();
    }

    pub fn sign_finished(&mut self) {
        self.page = ProductPage::SignDone;
        self.xmr_paired = false;
        self.clear_notice();
    }

    pub fn pairing_finished(&mut self) {
        self.page = ProductPage::Scan;
        self.intent = ScanIntent::Sign;
        self.export_pending = false;
        // The only exchange leg today is XMR output -> key-image. Its follow-up
        // must be the unsigned transaction, never a stale output carousel.
        self.xmr_paired = true;
        self.clear_notice();
    }

    pub fn signed_tx(&mut self) {
        self.page = ProductPage::SignedTx;
        self.xmr_paired = false;
        self.clear_notice();
    }

    pub fn signed_tx_finished(&mut self) {
        self.main();
    }

    pub fn export_finished(&mut self) {
        self.main();
    }

    pub fn export_emit(&mut self) {
        self.page = ProductPage::ExportEmit;
        self.xmr_paired = false;
        self.clear_notice();
    }

    pub fn error(&mut self) {
        self.page = ProductPage::Error;
        self.xmr_paired = false;
        self.clear_notice();
    }

    pub fn plate_imported(&mut self) {
        self.page = if self.export_pending {
            self.export_index = 0;
            ProductPage::ExportList
        } else {
            ProductPage::Scan
        };
        self.export_pending = false;
        self.xmr_paired = false;
        self.clear_notice();
    }

    pub fn not_plate(&mut self) -> &'static str {
        let words = fixed_words(failure_text::seed_scan_not_plate());
        self.notice = Some(words);
        words
    }

    pub fn unreadable(&mut self) -> &'static str {
        let words = fixed_words(failure_text::seed_scan_unreadable());
        self.notice = Some(words);
        words
    }

    pub fn rejected(&mut self) -> &'static str {
        let words = fixed_words(failure_text::seed_scan_rejected());
        self.notice = Some(words);
        words
    }

    pub fn need_session(&mut self) -> &'static str {
        let words = fixed_words(failure_text::seed_scan_need_session());
        self.notice = Some(words);
        words
    }

    pub fn need_unsigned(&mut self) -> &'static str {
        let words = fixed_words(failure_text::seed_scan_need_unsigned());
        self.notice = Some(words);
        words
    }

    pub fn clear_notice(&mut self) {
        self.notice = None;
    }
}

/// Convert forms' fixed scan vocabulary into the carrier's static notice strings.
fn fixed_words(words: &'static CStr) -> &'static str {
    words.to_str().expect("forms scan notice is UTF-8")
}

/// Map one key gesture to the action available on `page`.
pub fn map_product_input(page: ProductPage, input: Input) -> ProductInput {
    match (page, input) {
        (ProductPage::Main, Input::Edge(event)) => match (event.key, event.edge) {
            (KeyId::K1, KeyEdge::Released) => ProductInput::Export,
            (KeyId::K2, KeyEdge::Released) => ProductInput::Camera,
            _ => ProductInput::None,
        },
        (ProductPage::ExportList, Input::Edge(event)) => match (event.key, event.edge) {
            (KeyId::K1, KeyEdge::Released) => ProductInput::Prev,
            (KeyId::K2, KeyEdge::Released) => ProductInput::Next,
            _ => ProductInput::None,
        },
        (ProductPage::ExportList, Input::Chord { .. }) => ProductInput::Select,
        (ProductPage::ExportList, Input::K1Hold { .. }) => ProductInput::Home,
        (ProductPage::Error, Input::Edge(event)) if event.edge == KeyEdge::Released => {
            ProductInput::Home
        }
        (ProductPage::Error, Input::Chord { .. } | Input::K1Hold { .. }) => ProductInput::Home,
        _ => ProductInput::None,
    }
}

/// Mnemonic word indices are secret-equivalent and must be wiped with the entropy.
type PlateIndices = Zeroizing<[u16; 24]>;

/// Decode the 12/24-word BIP-39 plate family accepted by the product scanner.
///
/// The checksum is verified by rebuilding the mnemonic from the recovered entropy with forms'
/// canonical encoder. Both the entropy and the mnemonic-equivalent word indices stay in
/// zeroizing owners for the whole decode.
fn decode_bip39_plate(text: &[u8]) -> Option<(Zeroizing<[u8; 32]>, usize)> {
    // This legacy phrase form is ASCII-only. CompactSeedQR's arbitrary bytes fail here without
    // any charset guessing and continue to the byte-oriented SeedQR classifier below.
    if !text.is_ascii() {
        return None;
    }
    let mut indices = PlateIndices::new([0u16; 24]);
    let mut count = 0usize;
    for word in text
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|word| !word.is_empty())
    {
        if count == indices.len() {
            return None;
        }
        indices[count] = bip39_words::BIP39_WORDLIST
            .iter()
            .position(|candidate| candidate.as_bytes() == word)
            .map(|index| index as u16)?;
        count += 1;
    }
    let entropy_len = match count {
        12 => 16,
        24 => 32,
        _ => return None,
    };

    let mut entropy = Zeroizing::new([0u8; 32]);
    let mut bit = 0usize;
    for &index in &indices[..count] {
        for shift in (0..11).rev() {
            if bit < entropy_len * 8 && index & (1 << shift) != 0 {
                entropy[bit / 8] |= 1 << (7 - bit % 8);
            }
            bit += 1;
        }
    }
    let mnemonic =
        shlosilo::entropy::mnemonic::Mnemonic::from_entropy(&entropy[..entropy_len]).ok()?;
    if mnemonic.indices()[..count] != indices[..count] {
        return None;
    }
    Some((entropy, entropy_len))
}

/// Whether a decoded UR names `expected`, case-insensitively, without decoding its payload.
fn ur_type_eq(bytes: &[u8], expected: &str) -> bool {
    if bytes.len() < 4 || !bytes[..3].eq_ignore_ascii_case(b"ur:") {
        return false;
    }
    let rest = &bytes[3..];
    let Some(end) = rest.iter().position(|byte| *byte == b'/') else {
        return false;
    };
    rest[..end].eq_ignore_ascii_case(expected.as_bytes())
}

/// Classify one decoded QR payload before normal UR assembly.
///
/// A valid plate creates or replaces the caller's session and stops the current scan. Invalid
/// plates leave the old session untouched. UR text is passed through only when a session exists.
/// After XMR pairing, only `xmr-txunsigned` may enter the assembler: a stale output carousel must
/// not latch the session's type and total before the operator switches screens.
pub fn handle_text(
    bytes: &[u8],
    session: &mut Option<KeySession>,
    state: &mut ProductUiState,
) -> TextAction {
    state.clear_notice();
    if let Some((entropy, entropy_len)) = decode_bip39_plate(bytes) {
        let next = match KeySession::from_entropy(&entropy[..entropy_len], b"") {
            Ok(next) => next,
            Err(_) => return TextAction::ConsumedWith(state.rejected()),
        };
        drop(entropy);
        drop(session.replace(next));
        state.plate_imported();
        return TextAction::Stop;
    }
    match seed_qr::classify(bytes) {
        SeedQrClass::Standard | SeedQrClass::Compact => {
            let entropy = match seed_qr::decode(bytes) {
                Ok(entropy) => entropy,
                Err(_) => return TextAction::ConsumedWith(state.unreadable()),
            };
            let next = match KeySession::from_entropy(entropy.expose(), b"") {
                Ok(next) => next,
                Err(_) => return TextAction::ConsumedWith(state.rejected()),
            };
            drop(entropy);
            drop(session.replace(next));
            state.plate_imported();
            TextAction::Stop
        }
        SeedQrClass::UrTransport => {
            if session.is_some() {
                if state.xmr_paired && !ur_type_eq(bytes, "xmr-txunsigned") {
                    return TextAction::ConsumedWith(state.need_unsigned());
                }
                TextAction::Pass
            } else {
                TextAction::ConsumedWith(state.need_session())
            }
        }
        SeedQrClass::NotSeed => TextAction::ConsumedWith(state.not_plate()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::KeyEvent;
    use shlosilo::business::export_format;
    use shlosilo::entropy::mnemonic::Mnemonic;
    use zeroize::ZeroizeOnDrop;

    /// Keep the existing string fixtures readable while production consumes raw QR bytes.
    fn handle_text(
        text: &str,
        session: &mut Option<KeySession>,
        state: &mut ProductUiState,
    ) -> TextAction {
        super::handle_text(text.as_bytes(), session, state)
    }

    #[test]
    fn plate_indices_use_a_zeroizing_owner() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<PlateIndices>();
    }

    const PLATE_A: &str = "0123456789abcdef";
    const PLATE_B: &str = "fedcba9876543210";

    fn tap(key: KeyId) -> Input {
        Input::Edge(KeyEvent {
            key,
            edge: KeyEdge::Released,
            hold_ms: Some(400),
        })
    }

    fn press(key: KeyId) -> Input {
        Input::Edge(KeyEvent {
            key,
            edge: KeyEdge::Pressed,
            hold_ms: None,
        })
    }

    fn chord() -> Input {
        Input::Chord { spread_ms: 31 }
    }

    fn hold() -> Input {
        Input::K1Hold { ms: 2000 }
    }

    fn expected_session(plate: &str) -> KeySession {
        KeySession::from_entropy(plate.as_bytes(), b"").expect("fixture session")
    }

    fn assert_session(session: &Option<KeySession>, plate: &str) {
        let expected = expected_session(plate);
        let actual = session.as_ref().expect("live session");
        assert_eq!(actual.seed().expose(), expected.seed().expose());
    }

    #[test]
    fn main_key_mapping_opens_export_and_camera_only_on_taps() {
        assert_eq!(ProductPage::default(), ProductPage::Main);
        assert_eq!(ScanIntent::default(), ScanIntent::Sign);
        assert_eq!(ProductUiState::new().page, ProductPage::Main);

        assert_eq!(
            map_product_input(ProductPage::Main, tap(KeyId::K1)),
            ProductInput::Export
        );
        assert_eq!(
            map_product_input(ProductPage::Main, tap(KeyId::K2)),
            ProductInput::Camera
        );
        for input in [press(KeyId::K1), press(KeyId::K2), chord(), hold()] {
            assert_eq!(
                map_product_input(ProductPage::Main, input),
                ProductInput::None
            );
        }
    }

    #[test]
    fn export_list_key_mapping_navigates_selects_and_goes_home() {
        assert_eq!(
            map_product_input(ProductPage::ExportList, tap(KeyId::K1)),
            ProductInput::Prev
        );
        assert_eq!(
            map_product_input(ProductPage::ExportList, tap(KeyId::K2)),
            ProductInput::Next
        );
        assert_eq!(
            map_product_input(ProductPage::ExportList, chord()),
            ProductInput::Select
        );
        assert_eq!(
            map_product_input(ProductPage::ExportList, hold()),
            ProductInput::Home
        );
        for input in [press(KeyId::K1), press(KeyId::K2)] {
            assert_eq!(
                map_product_input(ProductPage::ExportList, input),
                ProductInput::None
            );
        }
    }

    #[test]
    fn error_key_mapping_goes_home_on_any_key() {
        for input in [tap(KeyId::K1), tap(KeyId::K2), chord(), hold()] {
            assert_eq!(
                map_product_input(ProductPage::Error, input),
                ProductInput::Home
            );
        }
        for input in [press(KeyId::K1), press(KeyId::K2)] {
            assert_eq!(
                map_product_input(ProductPage::Error, input),
                ProductInput::None
            );
        }
    }

    #[test]
    fn other_pages_ignore_product_keys() {
        for page in [
            ProductPage::Scan,
            ProductPage::Review,
            ProductPage::SignDone,
            ProductPage::SignedTx,
            ProductPage::ExportEmit,
        ] {
            for input in [
                press(KeyId::K1),
                press(KeyId::K2),
                tap(KeyId::K1),
                tap(KeyId::K2),
                chord(),
                hold(),
            ] {
                assert_eq!(
                    map_product_input(page, input),
                    ProductInput::None,
                    "{page:?}"
                );
            }
        }
    }

    #[test]
    fn page_transitions_cover_the_product_flow() {
        let mut state = ProductUiState::new();

        state.camera();
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.intent, ScanIntent::Sign);
        assert!(!state.export_pending);

        state.export_without_session();
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.intent, ScanIntent::Export);
        assert!(state.export_pending);

        state.export_with_session();
        assert_eq!(state.page, ProductPage::ExportList);
        assert_eq!(state.intent, ScanIntent::Export);
        assert!(!state.export_pending);

        state.review();
        assert_eq!(state.page, ProductPage::Review);
        assert_eq!(state.intent, ScanIntent::Sign);

        state.sign_finished();
        assert_eq!(state.page, ProductPage::SignDone);

        state.pairing_finished();
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.intent, ScanIntent::Sign);

        state.signed_tx_finished();
        assert_eq!(state.page, ProductPage::Main);
        assert!(!state.export_pending);
        assert_eq!(state.notice, None);

        state.export_pending = true;
        state.not_plate();
        state.export_finished();
        assert_eq!(state.page, ProductPage::Main);
        assert!(!state.export_pending);
        assert_eq!(state.notice, None);

        state.error();
        assert_eq!(state.page, ProductPage::Error);
    }

    #[test]
    fn export_selection_clamps_and_resets_on_entry() {
        let mut state = ProductUiState::new();
        let count = export_format::format_count();
        let last = count - 1;
        assert_eq!(state.export_index, 0);

        state.export_with_session();
        for _ in 1..count {
            state.export_next();
        }
        assert_eq!(state.export_index, last);
        state.export_next();
        assert_eq!(state.export_index, last, "next clamps at the last format");

        for _ in 1..count {
            state.export_prev();
        }
        assert_eq!(state.export_index, 0);
        state.export_prev();
        assert_eq!(state.export_index, 0, "prev clamps at the first format");

        state.export_index = last;
        state.main();
        assert_eq!(state.export_index, 0, "main resets the selection");

        state.export_index = last;
        state.export_with_session();
        assert_eq!(state.export_index, 0, "export entry resets the selection");

        state.export_index = last;
        state.export_without_session();
        assert_eq!(
            state.export_index, 0,
            "export scan entry resets the selection"
        );
    }

    #[test]
    fn emit_transitions_select_the_export_and_signed_pages() {
        let mut state = ProductUiState::new();

        state.export_with_session();
        state.export_emit();
        assert_eq!(state.page, ProductPage::ExportEmit);
        state.export_finished();
        assert_eq!(state.page, ProductPage::Main);

        state.signed_tx();
        assert_eq!(state.page, ProductPage::SignedTx);
        state.signed_tx_finished();
        assert_eq!(state.page, ProductPage::Main);
    }

    #[test]
    fn signed_path_marks_sign_done_then_signed_tx_then_main() {
        let mut state = ProductUiState::new();
        state.review();
        state.not_plate();

        state.sign_finished();
        assert_eq!(state.page, ProductPage::SignDone);
        assert_eq!(state.notice, None);

        state.signed_tx();
        assert_eq!(state.page, ProductPage::SignedTx);
        assert_eq!(state.notice, None);

        state.signed_tx_finished();
        assert_eq!(state.page, ProductPage::Main);
        assert_eq!(state.notice, None);
    }

    #[test]
    fn ordinary_page_transitions_clear_notice() {
        let transitions: [fn(&mut ProductUiState); 14] = [
            ProductUiState::main,
            ProductUiState::camera,
            ProductUiState::export_without_session,
            ProductUiState::export_with_session,
            ProductUiState::export_prev,
            ProductUiState::export_next,
            ProductUiState::export_emit,
            ProductUiState::review,
            ProductUiState::sign_finished,
            ProductUiState::signed_tx,
            ProductUiState::pairing_finished,
            ProductUiState::signed_tx_finished,
            ProductUiState::export_finished,
            ProductUiState::error,
        ];

        for transition in transitions {
            let mut state = ProductUiState::new();
            state.not_plate();
            assert!(state.notice.is_some());

            transition(&mut state);

            assert_eq!(state.notice, None);
        }
    }

    #[test]
    fn compact_plate_creates_session_and_stays_on_scan() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;

        assert_eq!(
            handle_text(PLATE_A, &mut session, &mut state),
            TextAction::Stop
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.intent, ScanIntent::Sign);
        assert!(!state.export_pending);
        assert_eq!(state.notice, None);
    }

    #[test]
    fn bip39_plate_creates_and_replaces_a_session() {
        const BIP39: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;

        assert_eq!(
            handle_text(BIP39, &mut session, &mut state),
            TextAction::Stop
        );
        let expected = KeySession::from_entropy(&[0u8; 16], b"").expect("zero entropy session");
        assert_eq!(
            session.as_ref().expect("live session").seed().expose(),
            expected.seed().expose()
        );
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, None);

        assert_eq!(
            handle_text(BIP39, &mut session, &mut state),
            TextAction::Stop
        );
        assert!(session.is_some());
    }

    #[test]
    fn bip39_plate_with_a_bad_checksum_keeps_the_old_session() {
        const BAD_BIP39: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = Some(KeySession::from_entropy(PLATE_A.as_bytes(), b"").unwrap());

        assert_eq!(
            handle_text(BAD_BIP39, &mut session, &mut state),
            TextAction::ConsumedWith(state.not_plate())
        );
        assert_session(&session, PLATE_A);
    }

    #[test]
    fn standard_plate_creates_session() {
        let mnemonic = Mnemonic::from_entropy(PLATE_A.as_bytes()).unwrap();
        let mut encoded = [0u8; seed_qr::STANDARD_MAX_LEN];
        let len = seed_qr::encode_standard_into(&mnemonic, &mut encoded).unwrap();
        let text = core::str::from_utf8(&encoded[..len]).unwrap();
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;

        assert_eq!(
            handle_text(text, &mut session, &mut state),
            TextAction::Stop
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
    }

    #[test]
    fn compact_plate_replaces_existing_session() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(PLATE_B, &mut session, &mut state),
            TextAction::Stop
        );
        assert_session(&session, PLATE_B);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, None);
    }

    #[test]
    fn invalid_standard_plate_preserves_old_session() {
        let invalid = "9999".repeat(12);
        assert_eq!(invalid.len(), 48);
        assert_eq!(seed_qr::classify(invalid.as_bytes()), SeedQrClass::Standard);

        let mut state = ProductUiState::new();
        state.camera();
        let mut session = Some(expected_session(PLATE_A));
        let words = failure_text::seed_scan_unreadable().to_str().unwrap();

        assert_eq!(
            handle_text(&invalid, &mut session, &mut state),
            TextAction::ConsumedWith(words)
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some(words));
    }

    #[test]
    fn ur_without_session_requests_a_plate() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;
        let words = failure_text::seed_scan_need_session().to_str().unwrap();

        assert_eq!(
            handle_text("ur:crypto-psbt/not-a-frame", &mut session, &mut state),
            TextAction::ConsumedWith(words)
        );
        assert!(session.is_none());
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some(words));
    }

    #[test]
    fn ur_with_session_passes_and_clears_the_prior_notice() {
        let mut state = ProductUiState::new();
        state.camera();
        state.not_plate();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text("ur:crypto-psbt/not-a-frame", &mut session, &mut state),
            TextAction::Pass
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, None);
    }

    #[test]
    fn output_frames_cannot_poison_the_post_pairing_unsigned_scan() {
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(
                "ur:xmr-output/1-22/stale-output-frame",
                &mut session,
                &mut state
            ),
            TextAction::ConsumedWith("scan unsigned tx")
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some("scan unsigned tx"));
    }

    #[test]
    fn keyimage_frames_cannot_poison_the_post_pairing_unsigned_scan() {
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(
                "ur:xmr-keyimage/1-22/stale-keyimage-frame",
                &mut session,
                &mut state
            ),
            TextAction::ConsumedWith("scan unsigned tx")
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.notice, Some("scan unsigned tx"));
    }

    #[test]
    fn unsigned_frames_pass_after_pairing_even_when_upper_case() {
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(
                "UR:XMR-TXUNSIGNED/1-18/unsigned-frame",
                &mut session,
                &mut state
            ),
            TextAction::Pass
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.notice, None);
    }

    #[test]
    fn a_valid_unsigned_frame_clears_the_wrong_leg_notice() {
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(
                "ur:xmr-output/1-22/stale-output-frame",
                &mut session,
                &mut state
            ),
            TextAction::ConsumedWith("scan unsigned tx")
        );
        assert_eq!(
            handle_text(
                "ur:xmr-txunsigned/1-18/unsigned-frame",
                &mut session,
                &mut state
            ),
            TextAction::Pass
        );
        assert_eq!(state.notice, None);
    }

    #[test]
    fn home_and_camera_reset_the_post_pairing_filter() {
        let mut state = ProductUiState::new();
        state.pairing_finished();
        state.main();
        assert!(!state.xmr_paired);

        state.pairing_finished();
        state.camera();
        assert!(!state.xmr_paired);
    }

    #[test]
    fn replacing_the_plate_resets_the_post_pairing_filter() {
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(PLATE_B, &mut session, &mut state),
            TextAction::Stop
        );
        assert_session(&session, PLATE_B);
        assert_eq!(
            handle_text(
                "ur:xmr-output/1-22/new-session-output",
                &mut session,
                &mut state
            ),
            TextAction::Pass
        );
    }

    #[test]
    fn non_plate_uses_fixed_words() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;
        let words = failure_text::seed_scan_not_plate().to_str().unwrap();

        assert_eq!(
            handle_text("https://example.com/not-a-seed", &mut session, &mut state),
            TextAction::ConsumedWith(words)
        );
        assert!(session.is_none());
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some(words));
    }

    #[test]
    fn export_without_session_plate_returns_to_export_list() {
        let mut state = ProductUiState::new();
        state.export_without_session();
        state.export_index = export_format::format_count() - 1;
        let mut session = None;

        assert_eq!(
            handle_text(PLATE_A, &mut session, &mut state),
            TextAction::Stop
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::ExportList);
        assert_eq!(state.intent, ScanIntent::Export);
        assert!(!state.export_pending);
        assert_eq!(state.export_index, 0);
        assert_eq!(state.notice, None);
    }

    #[test]
    fn home_clears_export_pending_and_notice() {
        let mut state = ProductUiState::new();
        state.export_without_session();
        state.not_plate();

        state.main();

        assert_eq!(state.page, ProductPage::Main);
        assert!(!state.export_pending);
        assert_eq!(state.notice, None);
    }
}
