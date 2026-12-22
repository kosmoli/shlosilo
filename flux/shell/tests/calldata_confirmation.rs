//! Independent confirmation for blind Ethereum calldata in the Rust shell.

use std::collections::VecDeque;

use shlosilo::business::review::ReviewStyle;
use shlosilo::network::Network;
use shlosilo::rng::identity::SessionIdentity;
use shlosilo_flux_shell::{
    run_once, Action, Carrier, OutPiece, Page, Request, ShellConfig, ShellError, ShellKeys,
    WireView, Workspaces, CALLDATA_CONFIRM_TITLE,
};

#[allow(dead_code)]
#[path = "../../../tests/common/eth_lab.rs"]
mod eth_lab;

use eth_lab::fee_market_request;

const DESTINATION: [u8; 20] = [0x11u8; 20];

#[derive(Debug)]
struct DrawnPage {
    title: Option<String>,
    lines: Vec<String>,
    page: usize,
    pages: usize,
}

#[derive(Debug)]
struct ScriptedCarrier {
    payload: Vec<u8>,
    taken: bool,
    actions: VecDeque<Action>,
    pages: Vec<DrawnPage>,
    events: Vec<String>,
    emitted: usize,
    fail_confirmation_draw: bool,
}

impl ScriptedCarrier {
    fn new(calldata: &[u8], actions: impl IntoIterator<Item = Action>) -> Self {
        Self {
            payload: fee_market_request(
                1,
                Some(DESTINATION),
                1,
                60_000,
                2_000_000_000,
                1_000_000_000,
                calldata,
            ),
            taken: false,
            actions: actions.into_iter().collect(),
            pages: Vec::new(),
            events: Vec::new(),
            emitted: 0,
            fail_confirmation_draw: false,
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
            type_name: "eth-sign-request",
            payload: &self.payload,
        })
    }

    fn draw(&mut self, page: &Page<'_>) {
        self.events.push("draw".to_owned());
        self.pages.push(DrawnPage {
            title: page.title.map(str::to_owned),
            lines: page.lines.iter().map(|line| (*line).to_owned()).collect(),
            page: page.page,
            pages: page.pages,
        });
    }

    fn draw_checked(&mut self, page: &Page<'_>) -> Result<(), ShellError> {
        if self.fail_confirmation_draw && page.title == Some(CALLDATA_CONFIRM_TITLE) {
            self.events.push("draw_failed".to_owned());
            return Err(ShellError::RenderFailed);
        }
        self.draw(page);
        Ok(())
    }

    fn action(&mut self) -> Action {
        let action = self
            .actions
            .pop_front()
            .expect("test action script must cover every confirmation");
        self.events.push(format!("action:{action:?}"));
        action
    }

    fn emit(&mut self, _out: &OutPiece<'_>) {
        self.events.push("emit".to_owned());
        self.emitted += 1;
    }

    fn sign_finished(&mut self) {
        self.events.push("sign_finished".to_owned());
    }

    fn fill_entropy(&mut self) -> Option<[u8; 32]> {
        self.events.push("entropy".to_owned());
        Some([0x22; 32])
    }
}

fn run(
    calldata: &[u8],
    actions: impl IntoIterator<Item = Action>,
) -> (Result<(), ShellError>, ScriptedCarrier) {
    run_carrier(ScriptedCarrier::new(calldata, actions))
}

fn run_carrier(mut carrier: ScriptedCarrier) -> (Result<(), ShellError>, ScriptedCarrier) {
    let seed = [0x22u8; 64];
    let config = ShellConfig {
        keys: ShellKeys::Seed(&seed),
        network: Network::EthereumMainnet,
        review_style: ReviewStyle::Legacy,
        master_fingerprint: None,
        rows_per_page: 64,
        review_layout: None,
        session_id: SessionIdentity([0x31; 32]),
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    };
    let mut workspaces = Workspaces::owned();
    let result = run_once(&mut carrier, &config, &mut workspaces.borrow());
    (result, carrier)
}

fn confirmation_pages(carrier: &ScriptedCarrier) -> Vec<&DrawnPage> {
    carrier
        .pages
        .iter()
        .filter(|page| page.title.as_deref() == Some("CONFIRM"))
        .collect()
}

#[test]
fn blind_calldata_draws_a_dedicated_confirmation_page_before_signing() {
    let (result, carrier) = run(
        &[0xde, 0xad, 0xbe, 0xef, 0x00],
        [Action::Confirm, Action::Confirm],
    );
    assert_eq!(result, Ok(()));
    assert_eq!(carrier.emitted, 1);

    let confirmations = confirmation_pages(&carrier);
    assert_eq!(confirmations.len(), 1, "{:?}", carrier.pages);
    let page = confirmations[0];
    assert_eq!((page.page, page.pages), (1, 1));
    assert_eq!(page.lines.len(), 2);
    assert_eq!(page.lines[0], "CONFIRM CALLDATA");
    assert!(page.lines[1].starts_with("CALLDATA KECCAK256 "));

    assert_eq!(
        carrier.events,
        vec![
            "draw",
            "action:Confirm",
            "draw",
            "action:Confirm",
            "sign_finished",
            "emit",
        ]
    );
}

#[test]
fn next_on_confirmation_waits_and_a_later_confirm_signs() {
    let (result, carrier) = run(
        &[0xde, 0xad, 0xbe, 0xef, 0x00],
        [Action::Confirm, Action::Next, Action::Confirm],
    );
    assert_eq!(result, Ok(()));
    assert_eq!(carrier.emitted, 1);
    assert_eq!(confirmation_pages(&carrier).len(), 2);
    assert_eq!(
        carrier.events,
        vec![
            "draw",
            "action:Confirm",
            "draw",
            "action:Next",
            "draw",
            "action:Confirm",
            "sign_finished",
            "emit",
        ]
    );
}

#[test]
fn cancel_on_confirmation_emits_nothing_and_returns_cancelled() {
    let (result, carrier) = run(
        &[0xde, 0xad, 0xbe, 0xef, 0x00],
        [Action::Confirm, Action::Cancel],
    );
    assert_eq!(result, Err(ShellError::Cancelled));
    assert_eq!(carrier.emitted, 0);
    assert_eq!(confirmation_pages(&carrier).len(), 1);
    assert_eq!(
        carrier.events,
        vec!["draw", "action:Confirm", "draw", "action:Cancel"]
    );
}

#[test]
fn confirmation_render_failure_stops_before_action_or_signing() {
    let mut carrier = ScriptedCarrier::new(
        &[0xde, 0xad, 0xbe, 0xef, 0x00],
        [Action::Confirm, Action::Confirm],
    );
    carrier.fail_confirmation_draw = true;
    let (result, carrier) = run_carrier(carrier);
    assert_eq!(result, Err(ShellError::RenderFailed));
    assert_eq!(carrier.emitted, 0);
    assert!(!carrier.events.iter().any(|event| event == "sign_finished"));
    assert!(!carrier.events.iter().any(|event| event == "entropy"));
    assert_eq!(
        carrier.events,
        vec!["draw", "action:Confirm", "draw_failed"]
    );
}

#[test]
fn fully_decoded_calldata_does_not_draw_the_dedicated_page() {
    let transfer = hex_decode(concat!(
        "a9059cbb",
        "0000000000000000000000005df9b87991262f6ba471f09758cde1c0fc1de734",
        "0000000000000000000000000000000000000000000000000000000000000064"
    ));
    let (result, carrier) = run(&transfer, [Action::Confirm]);
    assert_eq!(result, Ok(()));
    assert_eq!(carrier.emitted, 1);
    assert!(confirmation_pages(&carrier).is_empty());
    assert_eq!(carrier.pages.len(), 1);
    assert_eq!(carrier.pages[0].title, None);
    assert_eq!(
        carrier.events,
        vec!["draw", "action:Confirm", "sign_finished", "emit"]
    );
}

fn hex_decode(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
        .collect()
}
