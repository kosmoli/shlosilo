//! One-request shell entry points: retained pairing state and pre-emit teardown.

use std::collections::VecDeque;

use shlosilo::business::review::ReviewStyle;
use shlosilo::network::Network;
use shlosilo::rng::identity::SessionIdentity;
use shlosilo::types::key_session::KeySession;
use shlosilo_flux_shell::{
    run_once_single, Action, Carrier, OutPiece, Page, Request, ShellConfig, ShellError, ShellKeys,
    SingleOutcome, WireView, Workspaces,
};

fn seed() -> [u8; 64] {
    const HEX: &str = "d25e113e8f7be9936d67de81eb4d4bb94788b48b39f815f48f79dc029feddc918d07f5ac8ffbfb86514c4a0824ad187c5f6fc8b7c43b29356380aaeabc0267dc";
    let mut out = [0u8; 64];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&HEX[index * 2..index * 2 + 2], 16).unwrap();
    }
    out
}

#[derive(Default)]
struct ScriptedCarrier {
    requests: VecDeque<(&'static str, &'static [u8])>,
    actions: VecDeque<Action>,
    emitted: Vec<(String, Vec<u8>)>,
    events: Vec<&'static str>,
    last_page: Option<(usize, usize)>,
}

impl Carrier for ScriptedCarrier {
    fn next_request(&mut self) -> Option<Request<'_>> {
        let (type_name, payload) = self.requests.pop_front()?;
        Some(Request { type_name, payload })
    }

    fn draw(&mut self, page: &Page<'_>) {
        self.events.push("draw");
        self.last_page = Some((page.page, page.pages));
    }

    fn action(&mut self) -> Action {
        self.events.push("action");
        self.actions.pop_front().unwrap_or(match self.last_page {
            Some((page, pages)) if page == pages => Action::Confirm,
            _ => Action::Next,
        })
    }

    fn emit(&mut self, out: &OutPiece<'_>) {
        self.events.push("emit");
        self.emitted
            .push((out.type_name.to_owned(), out.bytes.to_vec()));
    }

    fn sign_finished(&mut self) {
        self.events.push("sign_finished");
    }

    fn fill_entropy(&mut self) -> Option<[u8; 32]> {
        Some([0x22; 32])
    }
}

fn config<'a>(keys: ShellKeys<'a>) -> ShellConfig<'a> {
    ShellConfig {
        keys,
        network: Network::BitcoinTestnet,
        review_style: ReviewStyle::Legacy,
        master_fingerprint: None,
        rows_per_page: 6,
        review_layout: None,
        session_id: SessionIdentity([0x15; 32]),
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    }
}

/// How many times one event landed on the carrier's event log.
///
/// `contains` / `position` answer "did it happen" and "where first"; neither can tell
/// "exactly once" from "at least once". A teardown hook that fires twice would drop a
/// caller's key session a second time — or, if the order ever changed, drop it after the
/// artifact is already visible — and both existing assertions would still pass. Counting
/// is what turns the structural argument (one call site) into an executable constraint.
fn occurrences(events: &[&'static str], name: &str) -> usize {
    events.iter().filter(|event| **event == name).count()
}

#[test]
fn single_sign_finishes_before_emit_and_reads_only_one_request() {
    let unsigned = include_bytes!("../../../tests/fixtures/core_regtest_p2sh_p2wpkh_331b.psbt");
    let mut carrier = ScriptedCarrier {
        requests: [
            ("crypto-psbt", unsigned.as_slice()),
            ("crypto-psbt", unsigned.as_slice()),
        ]
        .into(),
        ..ScriptedCarrier::default()
    };
    let seed = seed();
    let mut ws = Workspaces::owned();
    let mut ki_count = 3;
    let outcome = run_once_single(
        &mut carrier,
        &config(ShellKeys::Seed(&seed)),
        &mut ws.borrow(),
        &mut ki_count,
    )
    .unwrap();
    assert_eq!(outcome, SingleOutcome::Signed);
    assert_eq!(carrier.emitted.len(), 1);
    assert_eq!(carrier.requests.len(), 1, "the second request stays unread");
    assert_eq!(
        ki_count, 3,
        "an unrelated sign must not erase pairing state"
    );
    let finished = carrier
        .events
        .iter()
        .position(|e| *e == "sign_finished")
        .unwrap();
    let emitted = carrier.events.iter().position(|e| *e == "emit").unwrap();
    assert!(finished < emitted, "{:?}", carrier.events);
    assert_eq!(
        occurrences(&carrier.events, "sign_finished"),
        1,
        "a successful sign finishes exactly once: {:?}",
        carrier.events
    );
    assert_eq!(
        occurrences(&carrier.events, "emit"),
        1,
        "one signature leaves exactly one artifact: {:?}",
        carrier.events
    );
}

#[test]
fn a_cancel_never_calls_sign_finished() {
    let unsigned = include_bytes!("../../../tests/fixtures/core_regtest_p2sh_p2wpkh_331b.psbt");
    let mut carrier = ScriptedCarrier {
        requests: [("crypto-psbt", unsigned.as_slice())].into(),
        actions: [Action::Cancel].into(),
        ..ScriptedCarrier::default()
    };
    let seed = seed();
    let mut ws = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(ShellKeys::Seed(&seed)),
            &mut ws.borrow(),
            &mut ki_count,
        ),
        Err(ShellError::Cancelled)
    );
    assert!(carrier.emitted.is_empty());
    assert_eq!(
        occurrences(&carrier.events, "sign_finished"),
        0,
        "a review cancelled before signing never finishes: {:?}",
        carrier.events
    );
}

#[test]
fn a_sign_failure_still_finishes_before_refusal_and_never_emits() {
    // A real Taproot request passes review and preflight with any seed, then the
    // signer refuses ownership. This keeps the failure after entropy/acquisition.
    let unsigned = include_bytes!("../../../tests/fixtures/keystone_p2tr_keypath_288b.psbt");
    let mut carrier = ScriptedCarrier {
        requests: [("crypto-psbt", unsigned.as_slice())].into(),
        ..ScriptedCarrier::default()
    };
    let seed = [0u8; 64];
    let mut owned = Workspaces::owned();
    let mut spans = owned.borrow();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(ShellKeys::Seed(&seed)),
            &mut spans,
            &mut ki_count,
        ),
        Err(ShellError::Refused)
    );
    assert!(carrier.emitted.is_empty());
    assert_eq!(
        occurrences(&carrier.events, "sign_finished"),
        1,
        "a refused signature still finishes exactly once: {:?}",
        carrier.events
    );
    assert_eq!(
        occurrences(&carrier.events, "emit"),
        0,
        "a refused signature emits nothing: {:?}",
        carrier.events
    );
}

#[test]
fn an_empty_transport_is_distinct_from_an_exchange_reply() {
    let mut carrier = ScriptedCarrier::default();
    let seed = seed();
    let mut ws = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(ShellKeys::Seed(&seed)),
            &mut ws.borrow(),
            &mut ki_count,
        ),
        Ok(SingleOutcome::NoRequest)
    );
    assert_eq!(
        occurrences(&carrier.events, "sign_finished"),
        0,
        "an empty transport never reaches signing: {:?}",
        carrier.events
    );
}

#[test]
fn a_session_key_can_be_used_by_the_single_entry_point() {
    let unsigned = include_bytes!("../../../tests/fixtures/core_regtest_p2sh_p2wpkh_331b.psbt");
    let session = KeySession::from_entropy(
        &[
            0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2,
            0x29, 0x16,
        ],
        b"",
    )
    .unwrap();
    assert_eq!(session.seed().expose(), &seed());
    let mut carrier = ScriptedCarrier {
        requests: [("crypto-psbt", unsigned.as_slice())].into(),
        ..ScriptedCarrier::default()
    };
    let mut ws = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(ShellKeys::Session(&session)),
            &mut ws.borrow(),
            &mut ki_count,
        ),
        Ok(SingleOutcome::Signed)
    );
}
