//! Review-gate regression tests using the published Bitcoin Core PSBT fixture.

use std::collections::VecDeque;

use shlosilo::network::Network;
use shlosilo::types::key_session::KeySession;
use shlosilo_flux_shell::{
    run_once, Action, Carrier, OutPiece, Page, Request, ShellConfig, ShellError, ShellKeys,
    Workspaces,
};

const UNSIGNED_PSBT: &[u8] =
    include_bytes!("../../../tests/fixtures/core_regtest_p2sh_p2wpkh_331b.psbt");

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
        master_fingerprint: None,
        rows_per_page: 1,
        entropy: &[],
        dedupe_exchange: false,
    };
    let mut carrier = ScriptedCarrier::new(actions);
    let mut workspaces = Workspaces::owned();
    let outcome = run_once(&mut carrier, &config, &mut workspaces.borrow());
    (outcome, carrier)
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
fn keystone_bound_session_refuses_xmr_before_review_or_sign() {
    use shlosilo::profile::{profile_bind, ProfileId};

    // Published Cake Wallet lab fixture entropy (tests/fixtures/README.md).
    let mut session = KeySession::from_entropy(&[0x22u8; 32], b"").expect("the fixture session");
    profile_bind(&mut session, ProfileId::Keystone).expect("bind Keystone");
    let config = ShellConfig {
        keys: ShellKeys::Session(&session),
        network: Network::MoneroMainnet,
        master_fingerprint: None,
        rows_per_page: 1,
        entropy: &[],
        dedupe_exchange: false,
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
}

#[cfg(feature = "profile-keystone")]
#[test]
fn keystone_bound_session_refuses_pairing_before_parse_or_derive() {
    use shlosilo::profile::{profile_bind, ProfileId};

    // Published Cake Wallet lab fixture entropy (tests/fixtures/README.md).
    let mut session = KeySession::from_entropy(&[0x22u8; 32], b"").expect("the fixture session");
    profile_bind(&mut session, ProfileId::Keystone).expect("bind Keystone");
    let config = ShellConfig {
        keys: ShellKeys::Session(&session),
        network: Network::MoneroMainnet,
        master_fingerprint: None,
        rows_per_page: 1,
        entropy: &[],
        dedupe_exchange: false,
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
}
