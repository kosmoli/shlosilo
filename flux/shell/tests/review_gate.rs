//! Review-gate regression tests using the published Bitcoin Core PSBT fixture.

use std::collections::VecDeque;

use shlosilo::business::review::{self, ReviewStyle};
use shlosilo::chain::btc::psbt::KvRec;
use shlosilo::network::Network;
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_encode::UrTypeTag;
use shlosilo_flux_shell::{
    run_once, Action, Carrier, OutPiece, Page, Request, ShellConfig, ShellError, ShellKeys,
    WireView, Workspaces,
};

const UNSIGNED_PSBT: &[u8] =
    include_bytes!("../../../tests/fixtures/core_regtest_p2sh_p2wpkh_331b.psbt");
#[cfg(feature = "profile-keystone")]
const NEVER_PAIRED: &[u8] = include_bytes!("../../../tests/fixtures/xmr_leg3_never_paired.bin");

/// The fixture wallet's published BIP-39 seed (tests/fixtures/README.md).
const SEED_HEX: &str = "d25e113e8f7be9936d67de81eb4d4bb94788b48b39f815f48f79dc029feddc918d07f5ac8ffbfb86514c4a0824ad187c5f6fc8b7c43b29356380aaeabc0267dc";

fn seed() -> [u8; 64] {
    let mut out = [0u8; 64];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&SEED_HEX[index * 2..index * 2 + 2], 16)
            .expect("fixture seed is hex");
    }
    out
}

#[derive(Default)]
struct ScriptedCarrier {
    taken: bool,
    type_name: &'static str,
    payload: &'static [u8],
    actions: VecDeque<Action>,
    last_page: Option<(usize, usize)>,
    pages: Vec<(usize, usize)>,
    drawn_lines: Vec<Vec<String>>,
    action_calls: usize,
    emitted: Vec<(String, Vec<u8>)>,
}

impl ScriptedCarrier {
    fn new(actions: impl IntoIterator<Item = Action>) -> Self {
        Self {
            type_name: "crypto-psbt",
            payload: UNSIGNED_PSBT,
            actions: actions.into_iter().collect(),
            ..Self::default()
        }
    }

    #[cfg(feature = "profile-keystone")]
    fn for_request(type_name: &'static str, payload: &'static [u8]) -> Self {
        Self {
            type_name,
            payload,
            ..Self::default()
        }
    }
}

impl Carrier for ScriptedCarrier {
    fn next_request(&mut self) -> Option<Request<'_>> {
        if self.taken {
            return None;
        }
        self.taken = true;
        Some(Request {
            type_name: self.type_name,
            payload: self.payload,
        })
    }

    fn draw(&mut self, page: &Page<'_>) {
        self.last_page = Some((page.page, page.pages));
        self.pages.push((page.page, page.pages));
        self.drawn_lines
            .push(page.lines.iter().map(|line| (*line).to_owned()).collect());
    }

    fn action(&mut self) -> Action {
        self.action_calls += 1;
        if let Some(action) = self.actions.pop_front() {
            return action;
        }
        // After the scripted actions, walk to the last page and confirm it. This keeps the
        // regression independent of the fixture's exact review-line count.
        match self.last_page {
            Some((page, pages)) if page == pages => Action::Confirm,
            _ => Action::Next,
        }
    }

    fn emit(&mut self, out: &OutPiece<'_>) {
        self.emitted
            .push((out.type_name.to_owned(), out.bytes.to_vec()));
    }
}

fn run(actions: impl IntoIterator<Item = Action>) -> (Result<(), ShellError>, ScriptedCarrier) {
    let seed = seed();
    let config = ShellConfig {
        keys: ShellKeys::Seed(&seed),
        network: Network::BitcoinTestnet,
        review_style: ReviewStyle::Legacy,
        master_fingerprint: None,
        rows_per_page: 1,
        entropy: &[],
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    };
    let mut carrier = ScriptedCarrier::new(actions);
    let mut workspaces = Workspaces::owned();
    let outcome = run_once(&mut carrier, &config, &mut workspaces.borrow());
    (outcome, carrier)
}

#[test]
fn explicit_legacy_style_draws_the_original_review_lines() {
    let seed = seed();
    let config = ShellConfig {
        keys: ShellKeys::Seed(&seed),
        network: Network::BitcoinTestnet,
        review_style: ReviewStyle::Legacy,
        master_fingerprint: None,
        rows_per_page: review::REVIEW_LINES_MAX,
        entropy: &[],
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    };
    let mut carrier = ScriptedCarrier::new([Action::Cancel]);
    let mut workspaces = Workspaces::owned();

    assert_eq!(
        run_once(&mut carrier, &config, &mut workspaces.borrow()),
        Err(ShellError::Cancelled)
    );
    assert!(carrier.emitted.is_empty(), "Cancel must not sign");

    let mut arena = [0u8; shlosilo::limits::PSBT_ARENA_BYTES];
    let mut recs = [KvRec::EMPTY; shlosilo::limits::PSBT_RECS_MAX];
    let expected = review::build(
        UrTypeTag::CryptoPsbt,
        UNSIGNED_PSBT,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        &mut vec![0u8; shlosilo::ffi::c_abi::review_ws_len()],
    )
    .expect("the original BTC review builds");
    let expected_lines: Vec<String> = expected
        .lines()
        .iter()
        .map(|line| line.as_str().to_owned())
        .collect();
    assert_eq!(carrier.drawn_lines, vec![expected_lines]);
}

#[test]
fn unified_style_rejects_non_six_row_pagination_before_side_effects() {
    let seed = seed();
    let config = ShellConfig {
        keys: ShellKeys::Seed(&seed),
        network: Network::BitcoinTestnet,
        review_style: ReviewStyle::Unified,
        master_fingerprint: None,
        rows_per_page: 5,
        entropy: &[],
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    };
    let mut carrier = ScriptedCarrier::new([Action::Confirm]);
    let mut workspaces = Workspaces::owned();

    assert_eq!(
        run_once(&mut carrier, &config, &mut workspaces.borrow()),
        Err(ShellError::Misconfigured)
    );
    assert!(!carrier.taken, "validation must precede request staging");
    assert!(
        carrier.pages.is_empty(),
        "validation must precede carrier draw"
    );
    assert_eq!(
        carrier.action_calls, 0,
        "validation must precede review input"
    );
    assert!(
        carrier.emitted.is_empty(),
        "validation must precede signing"
    );
}

#[test]
fn seed_keys_expose_the_borrowed_seed() {
    let seed = seed();
    let keys = ShellKeys::Seed(&seed);

    assert_eq!(keys.seed(), &seed, "the borrowed seed is exposed unchanged");
}

#[test]
fn session_keys_expose_the_underlying_seed() {
    // Published Cake Wallet lab fixture entropy (tests/fixtures/README.md).
    let session = KeySession::from_entropy(&[0x22u8; 32], b"").expect("the fixture session");
    let keys = ShellKeys::Session(&session);

    assert_eq!(
        keys.seed(),
        session.seed().expose(),
        "the session variant exposes the KeySession's seed bytes"
    );
}

#[test]
fn wire_view_defaults_to_indexed() {
    assert_eq!(WireView::default(), WireView::Indexed);
}

#[cfg(not(feature = "profile-keystone"))]
#[test]
fn keyed_wire_view_is_unavailable_without_the_keystone_profile() {
    let error = WireView::Keyed
        .tail_view()
        .expect_err("the default shell build remains Cake-only");

    assert_eq!(
        error.kind,
        shlosilo::error::ShlosiloErrorKind::FeatureNotImplemented
    );
}

#[cfg(feature = "profile-keystone")]
#[test]
fn keyed_wire_view_signs_never_paired_without_pairing_records() {
    use shlosilo::chain::xmr::signed_txset::{
        decrypt_signed_txset, deserialize_signed_plain, PendingTx, SignedTxSetPools,
        TxKeyImageEntry,
    };
    use shlosilo::chain::xmr::unsigned_txset::TxDestinationEntry;

    let session = KeySession::from_entropy(&[0x22u8; 32], b"").expect("the public lab session");
    let entropy = [0x22u8; 32];
    let config = ShellConfig {
        keys: ShellKeys::Session(&session),
        network: Network::MoneroMainnet,
        review_style: ReviewStyle::Legacy,
        master_fingerprint: None,
        rows_per_page: 1,
        entropy: &entropy,
        dedupe_exchange: false,
        wire_view: WireView::Keyed,
    };
    let mut carrier = ScriptedCarrier::for_request("xmr-txunsigned", NEVER_PAIRED);
    let mut workspaces = Workspaces::owned();

    run_once(&mut carrier, &config, &mut workspaces.borrow())
        .expect("keyed signing must not require pairing retention");
    assert!(
        carrier.action_calls > 0,
        "the request must pass through review"
    );
    assert_eq!(
        carrier.emitted.len(),
        1,
        "one request emits one signed artifact"
    );
    let (out_type, signed) = &carrier.emitted[0];
    assert_eq!(out_type, "xmr-txsigned");

    let plain = decrypt_signed_txset(signed, session.monero().view_sk.expose())
        .expect("decrypt the shell's signed artifact");
    let mut ptx = core::array::from_fn::<Option<PendingTx<'_>>, 2, _>(|_| None);
    let mut sel = [0u8; 256];
    let mut ki_str = [0u8; 4096];
    let mut dests = core::array::from_fn::<_, 16, _>(|_| TxDestinationEntry::default());
    let mut sources = core::array::from_fn::<_, 32, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 64, _>(|_| TxDestinationEntry::default());
    let mut cons_sel = [0usize; 256];
    let mut extra = [0u8; 8192];
    let mut cons_dests = core::array::from_fn::<_, 64, _>(|_| TxDestinationEntry::default());
    let mut subidx = [0u32; 256];
    let mut key_images = [[0u8; 32]; 128];
    let mut tx_key_images =
        core::array::from_fn::<TxKeyImageEntry, 320, _>(|_| TxKeyImageEntry::default());
    let set = deserialize_signed_plain(
        &plain,
        &mut SignedTxSetPools {
            ptx: &mut ptx,
            sel: &mut sel,
            ki_str: &mut ki_str,
            dests: &mut dests,
            sources: &mut sources,
            splitted: &mut splitted,
            cons_sel: &mut cons_sel,
            extra: &mut extra,
            cons_dests: &mut cons_dests,
            subidx: &mut subidx,
            key_images: &mut key_images,
            tx_key_images: &mut tx_key_images,
        },
    )
    .expect("parse the shell's signed plaintext");

    assert!(
        set.key_images.is_empty(),
        "keyed view keeps the positional key_images array empty"
    );
    assert_eq!(
        set.tx_key_images.len(),
        16,
        "all sixteen keyed entries ship"
    );
}

#[test]
fn confirm_on_non_final_page_waits_for_final_page_and_signs_once() {
    let (outcome, carrier) = run([Action::Confirm]);

    assert_eq!(outcome, Ok(()));
    let (_, pages) = carrier
        .last_page
        .expect("the review drew at least one page");
    assert!(pages > 1, "the fixture must produce a multi-page review");
    assert_eq!(
        carrier.pages.len(),
        pages + 1,
        "Confirm on page 1 must redraw it, then walk to the final page: {:?}",
        carrier.pages
    );
    assert_eq!(
        &carrier.pages[..2],
        &[(1, pages), (1, pages)],
        "Confirm before the last page must not advance or sign: {:?}",
        carrier.pages
    );
    assert_eq!(
        carrier.pages.last(),
        Some(&(pages, pages)),
        "the final Confirm must happen on the last review page: {:?}",
        carrier.pages
    );
    assert_eq!(
        carrier.emitted.len(),
        1,
        "the final page must sign exactly once: {} artifacts",
        carrier.emitted.len()
    );
    let (out_type, signed) = &carrier.emitted[0];
    assert_eq!(out_type, "crypto-psbt");
    assert!(signed.len() > UNSIGNED_PSBT.len(), "the artifact is signed");
}

#[test]
fn cancel_emits_nothing() {
    let (outcome, carrier) = run([Action::Cancel]);

    assert_eq!(outcome, Err(ShellError::Cancelled));
    assert_eq!(carrier.pages.len(), 1, "Cancel abandons the first page");
    assert_eq!(
        carrier.pages[0].0, 1,
        "the first page was drawn before Cancel"
    );
    assert!(
        carrier.emitted.is_empty(),
        "Cancel must not emit a signed artifact"
    );
}

#[cfg(feature = "profile-keystone")]
#[test]
fn keystone_bound_session_with_indexed_view_refuses_xmr_before_review_or_sign() {
    use shlosilo::profile::{profile_bind, ProfileId};

    // Published Cake Wallet lab fixture entropy (tests/fixtures/README.md).
    let mut session = KeySession::from_entropy(&[0x22u8; 32], b"").expect("the fixture session");
    profile_bind(&mut session, ProfileId::Keystone).expect("bind Keystone");
    let config = ShellConfig {
        keys: ShellKeys::Session(&session),
        network: Network::MoneroMainnet,
        review_style: ReviewStyle::Legacy,
        master_fingerprint: None,
        rows_per_page: 1,
        entropy: &[],
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    };
    // Deliberately not an XMR txset: the profile refusal must precede parsing,
    // view-key derivation, review drawing and signing.
    let mut carrier = ScriptedCarrier::for_request("xmr-txunsigned", &[0x00]);
    let mut workspaces = Workspaces::owned();
    let outcome = run_once(&mut carrier, &config, &mut workspaces.borrow());

    assert_eq!(outcome, Err(ShellError::Refused));
    assert!(
        carrier.emitted.is_empty(),
        "no Cake-shaped artifact may escape"
    );
    assert_eq!(
        carrier.action_calls, 0,
        "no review page may request an action"
    );
    assert_eq!(
        carrier.pages,
        vec![(1, 1)],
        "only the fixed refusal page may be drawn, never a review page"
    );
    assert_eq!(
        carrier.drawn_lines,
        vec![vec![
            "SIGN FAILED".to_owned(),
            "REQUEST NOT ACCEPTED".to_owned(),
            "RE-CREATE THE PAYMENT AND RETRY".to_owned(),
        ]],
        "the profile mismatch must be refused before malformed XMR parsing"
    );
}

#[cfg(feature = "profile-keystone")]
#[test]
fn cake_bound_session_with_keyed_view_refuses_xmr_before_review_or_sign() {
    use shlosilo::profile::{profile_bind, ProfileId};

    let mut session = KeySession::from_entropy(&[0x22u8; 32], b"").expect("the fixture session");
    profile_bind(&mut session, ProfileId::CakeCupcake).expect("bind Cake");
    let config = ShellConfig {
        keys: ShellKeys::Session(&session),
        network: Network::MoneroMainnet,
        review_style: ReviewStyle::Legacy,
        master_fingerprint: None,
        rows_per_page: 1,
        entropy: &[],
        dedupe_exchange: false,
        wire_view: WireView::Keyed,
    };
    // Deliberately not an XMR txset: the profile mismatch must precede parsing,
    // view-key derivation, review drawing and signing.
    let mut carrier = ScriptedCarrier::for_request("xmr-txunsigned", &[0x00]);
    let mut workspaces = Workspaces::owned();
    let outcome = run_once(&mut carrier, &config, &mut workspaces.borrow());

    assert_eq!(outcome, Err(ShellError::Refused));
    assert!(
        carrier.emitted.is_empty(),
        "no keyed artifact may escape a Cake-bound session"
    );
    assert_eq!(
        carrier.action_calls, 0,
        "no review page may request an action"
    );
    assert_eq!(
        carrier.pages,
        vec![(1, 1)],
        "only the fixed refusal page may be drawn, never a review page"
    );
    assert_eq!(
        carrier.drawn_lines,
        vec![vec![
            "SIGN FAILED".to_owned(),
            "REQUEST NOT ACCEPTED".to_owned(),
            "RE-CREATE THE PAYMENT AND RETRY".to_owned(),
        ]],
        "the profile mismatch must be refused before malformed XMR parsing"
    );
}

#[cfg(feature = "profile-keystone")]
#[test]
fn keystone_bound_session_refuses_pairing_before_parse_or_derive() {
    use shlosilo::profile::{profile_bind, ProfileId};

    // Published Cake Wallet lab fixture entropy (tests/fixtures/README.md).
    let mut session = KeySession::from_entropy(&[0x22u8; 32], b"").expect("the fixture session");
    profile_bind(&mut session, ProfileId::Keystone).expect("bind Keystone");
    let entropy = [0x22u8; 32];
    let config = ShellConfig {
        keys: ShellKeys::Session(&session),
        network: Network::MoneroMainnet,
        review_style: ReviewStyle::Legacy,
        master_fingerprint: None,
        rows_per_page: 1,
        entropy: &entropy,
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    };
    // Deliberately not an XMR output export: the profile refusal must precede
    // workspace carving, key derivation and payload parsing.
    let mut carrier = ScriptedCarrier::for_request("xmr-output", &[0x00]);
    let mut workspaces = Workspaces::owned();
    let outcome = run_once(&mut carrier, &config, &mut workspaces.borrow());

    assert_eq!(outcome, Err(ShellError::Refused));
    assert!(
        carrier.emitted.is_empty(),
        "no Cake-shaped pairing artifact may escape"
    );
    assert_eq!(
        carrier.action_calls, 0,
        "no review page may request an action"
    );
    assert_eq!(
        carrier.pages,
        vec![(1, 1)],
        "only the fixed refusal page may be drawn, never a review page"
    );
    assert_eq!(
        carrier.drawn_lines,
        vec![vec![
            "SIGN FAILED".to_owned(),
            "REQUEST NOT ACCEPTED".to_owned(),
            "RE-CREATE THE PAYMENT AND RETRY".to_owned(),
        ]],
        "the profile mismatch must be refused before malformed pairing parsing"
    );
}
