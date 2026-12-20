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
use shlosilo_flux_shell::WireView;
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
    ToggleWireView,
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
    pub wire_view: WireView,
    pub intent: ScanIntent,
    pub export_pending: bool,
    pub export_index: usize,
    pub notice: Option<&'static str>,
    /// Preserve a successful plate notice across the stop/restart scan boundary.
    /// This is not an identity lock: before XMR pairing, a different decoded plate
    /// still replaces the session immediately; after pairing, plate input is rejected.
    pub plate_latched: bool,
    /// The XMR output -> key-image exchange completed; only an unsigned transaction may follow.
    pub xmr_paired: bool,
    /// Exact bytes of the first assembler-accepted UR type in the current scan.
    active_type: [u8; 64],
    active_type_len: usize,
}

impl ProductUiState {
    /// Boot directly into the main page, ready to scan for signing.
    pub const fn new() -> Self {
        Self {
            page: ProductPage::Main,
            wire_view: WireView::Indexed,
            intent: ScanIntent::Sign,
            export_pending: false,
            export_index: 0,
            notice: None,
            plate_latched: false,
            xmr_paired: false,
            active_type: [0; 64],
            active_type_len: 0,
        }
    }

    pub fn toggle_wire_view(&mut self) {
        self.wire_view = match self.wire_view {
            WireView::Indexed => WireView::Keyed,
            WireView::Keyed => WireView::Indexed,
        };
    }

    pub fn main(&mut self) {
        self.page = ProductPage::Main;
        self.export_pending = false;
        self.export_index = 0;
        self.xmr_paired = false;
        self.clear_active_type();
        self.clear_notice();
    }

    pub fn camera(&mut self) {
        self.page = ProductPage::Scan;
        self.intent = ScanIntent::Sign;
        self.export_pending = false;
        self.xmr_paired = false;
        self.clear_active_type();
        self.clear_notice();
    }

    pub fn export_without_session(&mut self) {
        self.page = ProductPage::Scan;
        self.intent = ScanIntent::Export;
        self.export_pending = true;
        self.export_index = 0;
        self.xmr_paired = false;
        self.clear_active_type();
        self.clear_notice();
    }

    pub fn export_with_session(&mut self) {
        self.page = ProductPage::ExportList;
        self.intent = ScanIntent::Export;
        self.export_pending = false;
        self.export_index = 0;
        self.xmr_paired = false;
        self.clear_active_type();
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
        self.clear_active_type();
        self.clear_notice();
    }

    pub fn pairing_finished(&mut self) {
        self.page = ProductPage::Scan;
        self.intent = ScanIntent::Sign;
        self.export_pending = false;
        // The only exchange leg today is XMR output -> key-image. Its follow-up
        // must be the unsigned transaction, never a stale output carousel.
        self.xmr_paired = true;
        self.clear_active_type();
        self.clear_notice();
    }

    pub fn signed_tx(&mut self) {
        self.page = ProductPage::SignedTx;
        self.xmr_paired = false;
        self.clear_active_type();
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
        self.clear_active_type();
        self.clear_notice();
    }

    pub fn error(&mut self) {
        self.page = ProductPage::Error;
        self.xmr_paired = false;
        self.clear_active_type();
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
        self.clear_active_type();
        self.clear_notice();
    }

    /// Forget the UR type latched by the current assembler session.
    pub fn clear_active_type(&mut self) {
        self.active_type_len = 0;
    }

    /// Start a fresh camera scan, retaining only a latched successful plate notice.
    pub fn begin_scan(&mut self) {
        self.clear_active_type();
        if !self.plate_latched {
            self.clear_notice();
        }
    }

    /// Latch the first assembler-accepted type exactly as it arrived.
    pub fn accept_type(&mut self, type_name: &str) {
        if self.active_type_len != 0 || type_name.len() > self.active_type.len() {
            return;
        }
        let len = type_name.len();
        self.active_type[..len].copy_from_slice(type_name.as_bytes());
        self.active_type_len = len;
    }

    /// Whether a type may join the active set; an empty active type accepts every type.
    pub fn type_matches_active(&self, type_name: &str) -> bool {
        self.active_type_len == 0
            || self.active_type[..self.active_type_len].eq_ignore_ascii_case(type_name.as_bytes())
    }

    pub fn key_loaded(&self) -> &'static str {
        fixed_words(failure_text::seed_scan_key_loaded())
    }

    pub fn key_replaced(&self) -> &'static str {
        fixed_words(failure_text::seed_scan_key_replaced())
    }

    pub fn wrong_qr(&mut self) -> &'static str {
        let words = fixed_words(failure_text::seed_scan_wrong_qr());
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

    pub fn wrong_plate(&mut self) -> &'static str {
        let words = fixed_words(failure_text::seed_scan_wrong_plate());
        self.notice = Some(words);
        words
    }

    pub fn wrong_unsigned(&mut self) -> &'static str {
        let words = fixed_words(failure_text::seed_scan_wrong_unsigned());
        self.notice = Some(words);
        words
    }

    /// Keep a successful plate notice across the scan stop/restart boundary.
    pub fn latch_plate(&mut self, words: &'static str) {
        self.notice = Some(words);
        self.plate_latched = true;
    }

    /// Clear a transient scan notice and its stop/restart preservation latch.
    pub fn clear_notice(&mut self) {
        self.notice = None;
        self.plate_latched = false;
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
        (ProductPage::Main, Input::Chord { .. }) => ProductInput::ToggleWireView,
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
        (_, Input::K2Hold { .. }) => ProductInput::None,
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

/// Extract the UR type token before the first payload slash without decoding the payload.
fn ur_type_name(bytes: &[u8]) -> Option<&str> {
    if bytes.len() < 4 || !bytes[..3].eq_ignore_ascii_case(b"ur:") {
        return None;
    }
    let rest = &bytes[3..];
    let end = rest.iter().position(|byte| *byte == b'/')?;
    core::str::from_utf8(&rest[..end]).ok()
}

/// Whether bytes carry the requested UR type, compared ASCII case-insensitively.
fn bytes_has_ur_type(bytes: &[u8], expected: &str) -> bool {
    ur_type_name(bytes).is_some_and(|type_name| type_name.eq_ignore_ascii_case(expected))
}

/// Whether a UR type may enter assembly at the current product stage.
pub(crate) fn request_type_allowed(type_name: &str, xmr_paired: bool) -> bool {
    if type_name.is_empty() || type_name.len() > 64 {
        return false;
    }
    if xmr_paired {
        return type_name.eq_ignore_ascii_case("xmr-txunsigned");
    }
    let info = shlosilo::ur::type_table::info(type_name);
    info != shlosilo::ur::type_table::UNKNOWN && !info.unsupported
}

/// Import one decoded plate, preserving an identical live seed and reporting replacements.
fn import_plate(
    opened: Result<KeySession, shlosilo::error::ShlosiloError>,
    session: &mut Option<KeySession>,
    state: &mut ProductUiState,
) -> TextAction {
    let mut next = match opened {
        Ok(next) => next,
        Err(_) => {
            state.clear_notice();
            return TextAction::ConsumedWith(state.rejected());
        }
    };
    if session
        .as_ref()
        .is_some_and(|live| live.seed().expose() == next.seed().expose())
    {
        drop(next);
        if !state.plate_latched {
            let words = state.key_loaded();
            state.latch_plate(words);
        }
        return TextAction::ConsumedWith(state.notice.unwrap_or_else(|| state.key_loaded()));
    }
    if shlosilo::business::sign::prepare_session_signing_cache(&mut next).is_err() {
        state.clear_notice();
        return TextAction::ConsumedWith(state.rejected());
    }

    let replaced = session.is_some();
    drop(session.replace(next));
    state.plate_imported();
    let words = if replaced {
        state.key_replaced()
    } else {
        state.key_loaded()
    };
    if state.page == ProductPage::Scan {
        state.latch_plate(words);
    } else {
        state.notice = Some(words);
    }
    TextAction::Stop
}

/// Classify one decoded QR payload before normal UR assembly.
///
/// A valid plate creates or replaces the caller's session and stops the current scan. An
/// identical plate leaves the session untouched and is consumed without stopping. Invalid plates
/// leave the old session untouched. UR text is passed through only when a session exists and its
/// type is known and supported. After XMR pairing, only `xmr-txunsigned` may enter the assembler:
/// a stale output carousel must not latch the session's type and total before the operator
/// switches screens.
pub fn handle_text(
    bytes: &[u8],
    session: &mut Option<KeySession>,
    state: &mut ProductUiState,
) -> TextAction {
    if state.xmr_paired && !bytes_has_ur_type(bytes, "xmr-txunsigned") {
        state.clear_notice();
        return TextAction::ConsumedWith(state.wrong_unsigned());
    }
    if let Some((entropy, entropy_len)) = decode_bip39_plate(bytes) {
        let opened = KeySession::from_entropy(&entropy[..entropy_len], b"");
        drop(entropy);
        return import_plate(opened, session, state);
    }
    match seed_qr::classify(bytes) {
        SeedQrClass::Standard | SeedQrClass::Compact => {
            let entropy = match seed_qr::decode(bytes) {
                Ok(entropy) => entropy,
                Err(_) => {
                    state.clear_notice();
                    return TextAction::ConsumedWith(state.unreadable());
                }
            };
            let opened = KeySession::from_entropy(entropy.expose(), b"");
            drop(entropy);
            import_plate(opened, session, state)
        }
        SeedQrClass::UrTransport => {
            state.clear_notice();
            if session.is_none() {
                return TextAction::ConsumedWith(state.wrong_plate());
            }
            let type_name = ur_type_name(bytes).unwrap_or_default();
            if !request_type_allowed(type_name, state.xmr_paired) {
                return TextAction::ConsumedWith(if state.xmr_paired {
                    state.wrong_unsigned()
                } else {
                    state.wrong_qr()
                });
            }
            if !state.type_matches_active(type_name) {
                return TextAction::ConsumedWith(state.wrong_qr());
            }
            TextAction::Pass
        }
        SeedQrClass::NotSeed => {
            state.clear_notice();
            if session.is_some() {
                TextAction::ConsumedWith(state.wrong_qr())
            } else {
                TextAction::ConsumedWith(state.wrong_plate())
            }
        }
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
    fn ur_type_name_extracts_the_ascii_folded_prefix_and_type_token() {
        assert_eq!(
            ur_type_name(b"ur:crypto-psbt/1-2/payload"),
            Some("crypto-psbt")
        );
        assert_eq!(
            ur_type_name(b"UR:XMR-TXUNSIGNED/1-18/payload"),
            Some("XMR-TXUNSIGNED")
        );
        assert_eq!(ur_type_name(b"ur:xmr-output/payload"), Some("xmr-output"));
        assert_eq!(ur_type_name(b"ur:crypto-psbt"), None);
        assert_eq!(ur_type_name(b"https://example.com/not-a-ur"), None);
        assert_eq!(ur_type_name(b"ur:\xff/payload"), None);
    }

    #[test]
    fn request_type_allowed_distinguishes_stage_and_known_types() {
        for type_name in [
            "crypto-psbt",
            "xmr-txunsigned",
            "crypto-monero-tx",
            "eth-sign-request",
            "psbt",
            "xmr-output",
            "xmr-keyimage",
            "xmr-txsigned",
            "XMR-OUTPUT",
        ] {
            assert!(request_type_allowed(type_name, false), "{type_name}");
        }
        for type_name in ["unknown-type", "eth-batch-sign-request"] {
            assert!(!request_type_allowed(type_name, false), "{type_name}");
        }

        assert!(request_type_allowed("xmr-txunsigned", true));
        assert!(request_type_allowed("XMR-TXUNSIGNED", true));
        for type_name in [
            "crypto-psbt",
            "crypto-monero-tx",
            "xmr-output",
            "xmr-keyimage",
            "xmr-txsigned",
            "unknown-type",
            "eth-batch-sign-request",
        ] {
            assert!(!request_type_allowed(type_name, true), "{type_name}");
        }
    }

    #[test]
    fn request_type_allowed_rejects_empty_and_overlong_type_names() {
        let overlong = "x".repeat(65);
        for xmr_paired in [false, true] {
            assert!(!request_type_allowed("", xmr_paired));
            assert!(!request_type_allowed(&overlong, xmr_paired));
        }
    }

    #[test]
    fn active_type_keeps_the_first_accepted_bytes_and_compares_case_insensitively() {
        let mut state = ProductUiState::new();
        assert!(state.type_matches_active("xmr-output"));

        state.accept_type("XMR-OUTPUT");
        assert_eq!(&state.active_type[..state.active_type_len], b"XMR-OUTPUT");
        assert!(state.type_matches_active("xmr-output"));
        assert!(state.type_matches_active("Xmr-Output"));
        assert!(!state.type_matches_active("xmr-output-extra"));
        assert!(!state.type_matches_active("xmr-txunsigned"));

        state.accept_type("xmr-txunsigned");
        assert_eq!(&state.active_type[..state.active_type_len], b"XMR-OUTPUT");
        assert!(!state.type_matches_active("xmr-txunsigned"));
    }

    #[test]
    fn new_scan_and_invalidating_transitions_clear_the_active_type() {
        let transitions: [fn(&mut ProductUiState); 10] = [
            ProductUiState::main,
            ProductUiState::camera,
            ProductUiState::export_without_session,
            ProductUiState::export_with_session,
            ProductUiState::sign_finished,
            ProductUiState::pairing_finished,
            ProductUiState::signed_tx,
            ProductUiState::export_emit,
            ProductUiState::error,
            ProductUiState::plate_imported,
        ];

        for transition in transitions {
            let mut state = ProductUiState::new();
            state.accept_type("xmr-output");
            assert!(!state.type_matches_active("xmr-txunsigned"));

            transition(&mut state);

            assert!(state.type_matches_active("xmr-txunsigned"));
        }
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

    fn k2_hold() -> Input {
        Input::K2Hold { ms: 2000 }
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
        assert_eq!(
            map_product_input(ProductPage::Main, chord()),
            ProductInput::ToggleWireView
        );
        for input in [press(KeyId::K1), press(KeyId::K2), hold(), k2_hold()] {
            assert_eq!(
                map_product_input(ProductPage::Main, input),
                ProductInput::None
            );
        }
    }

    #[test]
    fn wire_view_toggle_flips_only_the_selected_view() {
        let mut state = ProductUiState::new();
        assert_eq!(state.wire_view, WireView::Indexed);

        state.export_with_session();
        state.export_pending = true;
        state.export_index = 2;
        state.wrong_qr();
        state.latch_plate("KEY LOADED");
        state.xmr_paired = true;
        state.accept_type("xmr-output");
        let before = state;

        state.toggle_wire_view();

        assert_eq!(
            state,
            ProductUiState {
                wire_view: WireView::Keyed,
                ..before
            }
        );

        state.toggle_wire_view();

        assert_eq!(state, before);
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
        for input in [press(KeyId::K1), press(KeyId::K2), k2_hold()] {
            assert_eq!(
                map_product_input(ProductPage::ExportList, input),
                ProductInput::None
            );
        }
    }

    #[test]
    fn error_key_mapping_goes_home_on_supported_keys() {
        for input in [tap(KeyId::K1), tap(KeyId::K2), chord(), hold()] {
            assert_eq!(
                map_product_input(ProductPage::Error, input),
                ProductInput::Home
            );
        }
        for input in [press(KeyId::K1), press(KeyId::K2), k2_hold()] {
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
                k2_hold(),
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
        state.wrong_qr();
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
        state.wrong_qr();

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
            state.wrong_qr();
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
        assert_eq!(state.notice, Some("KEY LOADED"));
        assert!(state.plate_latched);
    }

    #[test]
    fn export_without_session_import_keeps_notice_unlatched() {
        let mut state = ProductUiState::new();
        state.export_without_session();
        let mut session = None;

        assert_eq!(
            handle_text(PLATE_A, &mut session, &mut state),
            TextAction::Stop
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::ExportList);
        assert_eq!(state.notice, Some("KEY LOADED"));
        assert!(!state.plate_latched);
    }

    #[test]
    fn bip39_plate_creates_and_replaces_a_session() {
        const BIP39: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const REPLACEMENT: &str =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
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
        assert_eq!(state.notice, Some("KEY LOADED"));
        let old_seed = session
            .as_ref()
            .expect("live session")
            .seed()
            .expose()
            .to_vec();
        let expected = KeySession::from_entropy(&[0x7f; 16], b"").expect("replacement entropy");

        assert_eq!(
            handle_text(REPLACEMENT, &mut session, &mut state),
            TextAction::Stop
        );
        let new_seed = session.as_ref().expect("live session").seed().expose();
        assert_ne!(
            new_seed,
            old_seed.as_slice(),
            "the replacement changes the seed"
        );
        assert_eq!(new_seed, expected.seed().expose());
    }

    #[test]
    fn bip39_plate_with_a_bad_checksum_keeps_the_old_session() {
        const BAD_BIP39: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = Some(KeySession::from_entropy(PLATE_A.as_bytes(), b"").unwrap());

        assert_eq!(
            handle_text(BAD_BIP39, &mut session, &mut state),
            TextAction::ConsumedWith(state.wrong_qr())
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
        assert_eq!(state.notice, Some("KEY LOADED"));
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
        assert_eq!(state.notice, Some("KEY REPLACED"));
    }

    #[test]
    fn same_plate_reports_loaded_without_replacing_session() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;

        assert_eq!(
            handle_text(PLATE_A, &mut session, &mut state),
            TextAction::Stop
        );
        assert_session(&session, PLATE_A);
        let first_notice = state.notice;
        let original_seed = session
            .as_ref()
            .expect("live session")
            .seed()
            .expose()
            .to_vec();

        assert_eq!(
            handle_text(PLATE_A, &mut session, &mut state),
            TextAction::ConsumedWith("KEY LOADED")
        );
        assert_eq!(first_notice, Some("KEY LOADED"));
        assert_eq!(state.notice, Some("KEY LOADED"));
        assert!(state.plate_latched);
        assert_eq!(
            session.as_ref().expect("live session").seed().expose(),
            original_seed.as_slice()
        );
    }

    #[test]
    fn different_plate_replaces_even_while_notice_is_active() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;

        assert_eq!(
            handle_text(PLATE_A, &mut session, &mut state),
            TextAction::Stop
        );
        assert_session(&session, PLATE_A);
        let first_notice = state.notice;

        assert_eq!(
            handle_text(PLATE_B, &mut session, &mut state),
            TextAction::Stop
        );
        assert_session(&session, PLATE_B);
        assert_eq!(first_notice, Some("KEY LOADED"));
        assert_eq!(state.notice, Some("KEY REPLACED"));
        assert!(state.plate_latched);
    }

    #[test]
    fn non_plate_symbol_clears_plate_latch() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;
        assert_eq!(
            handle_text(PLATE_A, &mut session, &mut state),
            TextAction::Stop
        );
        assert!(state.plate_latched);

        assert_eq!(
            handle_text("https://example.com/not-a-seed", &mut session, &mut state),
            TextAction::ConsumedWith("WRONG QR")
        );
        assert!(!state.plate_latched);
        assert_eq!(state.notice, Some("WRONG QR"));
        assert_session(&session, PLATE_A);
    }

    #[test]
    fn begin_scan_preserves_latched_notice_but_clears_active_type() {
        let mut state = ProductUiState::new();
        state.camera();
        state.accept_type("crypto-psbt");
        state.latch_plate("KEY LOADED");

        state.begin_scan();

        assert_eq!(state.notice, Some("KEY LOADED"));
        assert!(state.plate_latched);
        assert!(state.type_matches_active("xmr-output"));
    }

    #[test]
    fn clear_notice_clears_plate_latch() {
        let mut state = ProductUiState::new();
        state.latch_plate("KEY REPLACED");

        state.clear_notice();

        assert_eq!(state.notice, None);
        assert!(!state.plate_latched);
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
    fn ur_without_session_uses_wrong_plate() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;
        let words = failure_text::seed_scan_wrong_plate().to_str().unwrap();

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
        state.wrong_qr();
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
    fn a_different_known_type_is_consumed_without_changing_the_active_set() {
        let unsigned = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::XmrTxUnsigned,
            b"unsigned transaction",
        )
        .unwrap();
        let mut state = ProductUiState::new();
        state.camera();
        state.accept_type("xmr-output");
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(unsigned.as_str(), &mut session, &mut state),
            TextAction::ConsumedWith("WRONG QR")
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some("WRONG QR"));
        assert!(state.type_matches_active("xmr-output"));
        assert!(!state.type_matches_active("xmr-txunsigned"));
        assert!(request_type_allowed("xmr-output", false));
    }

    #[test]
    fn the_active_type_itself_passes_and_clears_the_prior_notice() {
        let output = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::XmrOutput,
            b"output export",
        )
        .unwrap();
        let mut state = ProductUiState::new();
        state.camera();
        state.accept_type("XMR-OUTPUT");
        state.wrong_qr();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(output.as_str(), &mut session, &mut state),
            TextAction::Pass
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.notice, None);
        assert!(state.type_matches_active("xmr-output"));
    }

    #[test]
    fn clearing_the_active_type_re_allows_a_different_known_type() {
        let unsigned = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::XmrTxUnsigned,
            b"unsigned transaction",
        )
        .unwrap();
        let mut state = ProductUiState::new();
        state.camera();
        state.accept_type("xmr-output");
        state.clear_active_type();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(unsigned.as_str(), &mut session, &mut state),
            TextAction::Pass
        );
        assert_session(&session, PLATE_A);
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
            TextAction::ConsumedWith("WRONG QR: UNSIGNED TX")
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some("WRONG QR: UNSIGNED TX"));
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
            TextAction::ConsumedWith("WRONG QR: UNSIGNED TX")
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.notice, Some("WRONG QR: UNSIGNED TX"));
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
            TextAction::ConsumedWith("WRONG QR: UNSIGNED TX")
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
    fn paired_stage_rejects_same_plate_without_changing_session() {
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        state.accept_type("xmr-output");
        state.latch_plate("KEY LOADED");
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(PLATE_A, &mut session, &mut state),
            TextAction::ConsumedWith("WRONG QR: UNSIGNED TX")
        );
        assert_session(&session, PLATE_A);
        assert!(state.xmr_paired);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some("WRONG QR: UNSIGNED TX"));
        assert!(!state.plate_latched);
        assert!(state.type_matches_active("xmr-output"));
        assert!(!state.type_matches_active("xmr-txunsigned"));
    }

    #[test]
    fn paired_stage_rejects_different_plate_without_replacing_session() {
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        state.accept_type("xmr-output");
        state.wrong_qr();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(PLATE_B, &mut session, &mut state),
            TextAction::ConsumedWith("WRONG QR: UNSIGNED TX")
        );
        assert_session(&session, PLATE_A);
        assert!(state.xmr_paired);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some("WRONG QR: UNSIGNED TX"));
        assert!(!state.plate_latched);
        assert!(state.type_matches_active("xmr-output"));
        assert!(!state.type_matches_active("xmr-txunsigned"));
    }

    #[test]
    fn paired_stage_rejects_malformed_plate_without_changing_stage() {
        let malformed = "9999".repeat(12);
        assert_eq!(
            seed_qr::classify(malformed.as_bytes()),
            SeedQrClass::Standard
        );
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        state.accept_type("xmr-output");
        state.wrong_qr();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(&malformed, &mut session, &mut state),
            TextAction::ConsumedWith("WRONG QR: UNSIGNED TX")
        );
        assert_session(&session, PLATE_A);
        assert!(state.xmr_paired);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some("WRONG QR: UNSIGNED TX"));
        assert!(!state.plate_latched);
        assert!(state.type_matches_active("xmr-output"));
        assert!(!state.type_matches_active("xmr-txunsigned"));
    }

    #[test]
    fn paired_stage_rejects_pairing_ur_without_staging() {
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        state.latch_plate("KEY LOADED");
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text("ur:xmr-output/1-1/bad", &mut session, &mut state),
            TextAction::ConsumedWith("WRONG QR: UNSIGNED TX")
        );
        assert_session(&session, PLATE_A);
        assert!(state.xmr_paired);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some("WRONG QR: UNSIGNED TX"));
        assert!(!state.plate_latched);
        assert_eq!(state.active_type_len, 0);
    }

    #[test]
    fn paired_stage_accepts_unsigned_after_rejected_plate() {
        let mut state = ProductUiState::new();
        state.camera();
        state.pairing_finished();
        state.wrong_qr();
        let mut session = Some(expected_session(PLATE_A));

        assert_eq!(
            handle_text(PLATE_B, &mut session, &mut state),
            TextAction::ConsumedWith("WRONG QR: UNSIGNED TX")
        );
        assert_eq!(
            handle_text("UR:XMR-TXUNSIGNED/1-1/bad", &mut session, &mut state),
            TextAction::Pass
        );
        assert_session(&session, PLATE_A);
        assert!(state.xmr_paired);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, None);
        assert!(!state.plate_latched);
        assert_eq!(state.active_type_len, 0);
    }

    #[test]
    fn unrelated_qr_without_session_uses_wrong_plate() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = None;
        let words = failure_text::seed_scan_wrong_plate().to_str().unwrap();

        assert_eq!(
            handle_text("https://example.com/not-a-seed", &mut session, &mut state),
            TextAction::ConsumedWith(words)
        );
        assert!(session.is_none());
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some(words));
    }

    #[test]
    fn unrelated_qr_with_session_uses_wrong_qr() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = Some(expected_session(PLATE_A));
        let words = failure_text::seed_scan_wrong_qr().to_str().unwrap();

        assert_eq!(
            handle_text("https://example.com/not-a-seed", &mut session, &mut state),
            TextAction::ConsumedWith(words)
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some(words));
    }

    #[test]
    fn unknown_ur_with_session_uses_wrong_qr() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = Some(expected_session(PLATE_A));
        let words = failure_text::seed_scan_wrong_qr().to_str().unwrap();

        assert_eq!(
            handle_text("ur:unknown-type/1-1/not-a-frame", &mut session, &mut state),
            TextAction::ConsumedWith(words)
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some(words));
    }

    #[test]
    fn unsupported_ur_with_session_uses_wrong_qr() {
        let mut state = ProductUiState::new();
        state.camera();
        let mut session = Some(expected_session(PLATE_A));
        let words = failure_text::seed_scan_wrong_qr().to_str().unwrap();

        assert_eq!(
            handle_text(
                "ur:eth-batch-sign-request/1-1/not-a-frame",
                &mut session,
                &mut state
            ),
            TextAction::ConsumedWith(words)
        );
        assert_session(&session, PLATE_A);
        assert_eq!(state.page, ProductPage::Scan);
        assert_eq!(state.notice, Some(words));
    }

    #[test]
    fn known_pairing_ur_still_passes() {
        for text in [
            "ur:xmr-output/1-22/output-frame",
            "ur:xmr-keyimage/1-22/keyimage-frame",
            "ur:xmr-txsigned/1-1/signed-frame",
        ] {
            let mut state = ProductUiState::new();
            state.camera();
            state.notice = Some("old notice");
            let mut session = Some(expected_session(PLATE_A));

            assert_eq!(
                handle_text(text, &mut session, &mut state),
                TextAction::Pass,
                "{text}"
            );
            assert_session(&session, PLATE_A);
            assert_eq!(state.page, ProductPage::Scan);
            assert_eq!(state.notice, None);
        }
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
        assert_eq!(state.notice, Some("KEY LOADED"));
    }

    #[test]
    fn home_clears_export_pending_and_notice() {
        let mut state = ProductUiState::new();
        state.export_without_session();
        state.wrong_qr();

        state.main();

        assert_eq!(state.page, ProductPage::Main);
        assert!(!state.export_pending);
        assert_eq!(state.notice, None);
    }
}
