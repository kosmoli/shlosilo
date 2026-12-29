//! Per-request entropy lifecycle through the production shell entry points.

use std::collections::VecDeque;

use shlosilo::business::review::ReviewStyle;
use shlosilo::business::xmr_pairing::{
    carve_pairing_ws, pairing_ws_len, process_output_export_with_entropy_keys,
};
use shlosilo::chain::btc::psbt;
use shlosilo::curve_primitive::ed25519::scalar_to_secret_bytes;
use shlosilo::derivation::monero_reduce_scalar::{derive as derive_monero, MoneroPath};
use shlosilo::network::Network;
use shlosilo::rng::identity::{AttemptId, SessionIdentity};
use shlosilo::rng::request::RequestEntropy;
use shlosilo::types::key_session::KeySession;
use shlosilo::types::SecretBytes;
use shlosilo::ur::ur_multipart::UrMultipartDecoder;
use shlosilo_flux_shell::{
    run_once_single, run_once_single_with_history, Action, Carrier, ExchangeHistory, OutPiece,
    Page, Request, ShellConfig, ShellError, ShellKeys, SingleOutcome, WireView, Workspaces,
};

const BTC_ECDSA: &[u8] =
    include_bytes!("../../../tests/fixtures/core_regtest_p2sh_p2wpkh_331b.psbt");
const BTC_TAPROOT: &[u8] =
    include_bytes!("../../../tests/fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");
const XMR_UNSIGNED: &[u8] = include_bytes!("../../../tests/fixtures/xmr_stagenet_lab_unsigned.bin");
const CAKE_FRAMES: &str = include_str!("../../../tests/fixtures/cake_real_frames.txt");
const SESSION_A: SessionIdentity = SessionIdentity([0xa1; 32]);
const SESSION_B: SessionIdentity = SessionIdentity([0xb2; 32]);

#[derive(Default)]
struct LifecycleCarrier {
    requests: VecDeque<(String, Vec<u8>)>,
    current: Option<(String, Vec<u8>)>,
    current_served: bool,
    actions: VecDeque<Action>,
    entropy: VecDeque<Option<[u8; 32]>>,
    entropy_reads: Vec<[u8; 32]>,
    fill_calls: usize,
    emitted: Vec<(String, Vec<u8>)>,
    events: Vec<&'static str>,
    last_page: Option<(usize, usize)>,
}

impl LifecycleCarrier {
    fn request(
        type_name: &str,
        payload: &[u8],
        entropy: impl IntoIterator<Item = Option<[u8; 32]>>,
    ) -> Self {
        Self {
            requests: [(type_name.to_owned(), payload.to_vec())].into(),
            entropy: entropy.into_iter().collect(),
            ..Self::default()
        }
    }

    fn xmr(entropy: impl IntoIterator<Item = Option<[u8; 32]>>) -> Self {
        Self::request("xmr-txunsigned", XMR_UNSIGNED, entropy)
    }
}

impl Carrier for LifecycleCarrier {
    fn next_request(&mut self) -> Option<Request<'_>> {
        if self.current_served {
            self.current = None;
            self.current_served = false;
        }
        if self.current.is_none() {
            self.current = self.requests.pop_front();
        }
        self.current_served = true;
        let (type_name, payload) = self.current.as_ref()?;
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

    fn fill_entropy(&mut self) -> Option<[u8; 32]> {
        self.events.push("fill_entropy");
        self.fill_calls += 1;
        let value = self.entropy.pop_front().flatten()?;
        self.entropy_reads.push(value);
        Some(value)
    }

    fn emit(&mut self, out: &OutPiece<'_>) {
        self.events.push("emit");
        self.emitted
            .push((out.type_name.to_owned(), out.bytes.to_vec()));
    }

    fn sign_finished(&mut self) {
        self.events.push("sign_finished");
    }
}

fn btc_seed() -> [u8; 64] {
    const HEX: &str = "d25e113e8f7be9936d67de81eb4d4bb94788b48b39f815f48f79dc029feddc918d07f5ac8ffbfb86514c4a0824ad187c5f6fc8b7c43b29356380aaeabc0267dc";
    let mut out = [0u8; 64];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&HEX[index * 2..index * 2 + 2], 16).unwrap();
    }
    out
}

fn taproot_with_unspecified_fingerprint(bytes: &[u8]) -> Vec<u8> {
    let mut arena = vec![0u8; shlosilo::limits::PSBT_ARENA_BYTES];
    let mut recs = vec![psbt::KvRec::EMPTY; shlosilo::limits::PSBT_RECS_MAX];
    let mut parsed = psbt::parse_psbt_any(bytes, Some(&mut arena), Some(&mut recs))
        .expect("Taproot PSBT parses");
    let mut records = 0usize;
    for input in 0..parsed.unsigned_tx.inputs.len() {
        let entries: Vec<(Vec<u8>, Vec<u8>)> = parsed
            .input_map(input)
            .iter()
            .filter(|kv| kv.key.first() == Some(&0x16))
            .map(|kv| (kv.key.to_vec(), kv.value.to_vec()))
            .collect();
        for (key, mut value) in entries {
            assert_eq!(value[0], 0, "keypath record has no leaf hashes");
            value[1..5].copy_from_slice(&[0; 4]);
            parsed
                .set_input_kv(input, &key, &value)
                .expect("zero fingerprint hint");
            records += 1;
        }
    }
    assert!(records > 0, "fixture must carry Taproot derivation records");
    psbt::serialize_psbt(&parsed).expect("serialize unspecified-fingerprint Taproot fixture")
}

fn cake_seed() -> [u8; 64] {
    *KeySession::from_entropy(&[0x22; 32], b"")
        .expect("public lab session")
        .seed()
        .expose()
}

fn pairing_keys(seed: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
    let keys = derive_monero(seed, &MoneroPath::mainnet(0)).expect("derive lab wallet keys");
    (
        *scalar_to_secret_bytes(keys.view_priv()).expose(),
        *scalar_to_secret_bytes(keys.spend_priv()).expose(),
    )
}

fn config<'a>(
    keys: ShellKeys<'a>,
    network: Network,
    session_id: SessionIdentity,
) -> ShellConfig<'a> {
    ShellConfig {
        keys,
        network,
        review_style: ReviewStyle::Legacy,
        master_fingerprint: None,
        rows_per_page: 6,
        review_layout: None,
        session_id,
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    }
}

fn count(events: &[&'static str], name: &'static str) -> usize {
    events.iter().filter(|event| **event == name).count()
}

#[test]
fn cancel_before_acquire_reads_no_entropy_and_never_signs() {
    let seed = cake_seed();
    let mut carrier = LifecycleCarrier::xmr([Some([0x55; 32])]);
    carrier.actions.push_back(Action::Cancel);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;
    let result = run_once_single(
        &mut carrier,
        &config(ShellKeys::Seed(&seed), Network::MoneroStagenet, SESSION_A),
        &mut workspaces.borrow(),
        &mut ki_count,
    );
    assert_eq!(result, Err(ShellError::Cancelled));
    assert_eq!(carrier.fill_calls, 0);
    assert!(carrier.entropy_reads.is_empty());
    assert_eq!(count(&carrier.events, "sign_finished"), 0);
    assert_eq!(count(&carrier.events, "emit"), 0);
}

#[test]
fn deterministic_ecdsa_signs_without_reading_entropy() {
    let seed = btc_seed();
    let mut carrier = LifecycleCarrier::request("crypto-psbt", BTC_ECDSA, [Some([0x55; 32])]);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;
    let result = run_once_single(
        &mut carrier,
        &config(ShellKeys::Seed(&seed), Network::BitcoinTestnet, SESSION_A),
        &mut workspaces.borrow(),
        &mut ki_count,
    );
    assert_eq!(result, Ok(SingleOutcome::Signed));
    assert_eq!(carrier.fill_calls, 0);
    assert_eq!(carrier.entropy.len(), 1, "scripted entropy stays untouched");
    assert_eq!(count(&carrier.events, "sign_finished"), 1);
    assert_eq!(count(&carrier.events, "emit"), 1);
    let (out_type, signed) = &carrier.emitted[0];
    assert_eq!(out_type, "crypto-psbt");
    assert!(signed.len() > BTC_ECDSA.len());
    assert!(
        carrier
            .events
            .iter()
            .position(|e| *e == "sign_finished")
            .unwrap()
            < carrier.events.iter().position(|e| *e == "emit").unwrap()
    );
}

#[test]
fn randomized_xmr_reads_entropy_once_binds_the_attempt_and_signs() {
    let seed = cake_seed();
    let mut carrier = LifecycleCarrier::xmr([Some([0x55; 32]), Some([0x66; 32])]);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;
    let result = run_once_single(
        &mut carrier,
        &config(ShellKeys::Seed(&seed), Network::MoneroStagenet, SESSION_A),
        &mut workspaces.borrow(),
        &mut ki_count,
    );
    assert_eq!(result, Ok(SingleOutcome::Signed));
    assert_eq!(
        carrier.fill_calls, 1,
        "exactly one read for the randomized leg"
    );
    assert_eq!(carrier.entropy_reads, vec![[0x55; 32]]);
    assert_eq!(carrier.entropy.len(), 1, "a second read was not consumed");
    assert_eq!(count(&carrier.events, "sign_finished"), 1);
    assert_eq!(count(&carrier.events, "emit"), 1);
    let (out_type, signed) = &carrier.emitted[0];
    assert_eq!(out_type, "xmr-txsigned");
    assert!(!signed.is_empty());
    let session = KeySession::from_entropy(&[0x22; 32], b"").unwrap();
    shlosilo::chain::xmr::signed_txset::decrypt_signed_txset(
        signed,
        session.monero().view_sk.expose(),
    )
    .expect("the emitted artifact is a real signed txset for the reviewed session");
}

#[test]
fn source_failure_fails_closed_and_retry_acquires_fresh_entropy() {
    let seed = cake_seed();
    let config = config(ShellKeys::Seed(&seed), Network::MoneroStagenet, SESSION_A);

    let mut failed = LifecycleCarrier::xmr([None]);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut failed,
            &config,
            &mut workspaces.borrow(),
            &mut ki_count
        ),
        Err(ShellError::EntropyUnavailable)
    );
    assert_eq!(failed.fill_calls, 1);
    assert_eq!(count(&failed.events, "sign_finished"), 0);
    assert_eq!(count(&failed.events, "emit"), 0);
    assert!(failed.entropy_reads.is_empty());

    let mut retry = LifecycleCarrier::xmr([Some([0x66; 32])]);
    let mut retry_ws = Workspaces::owned();
    assert_eq!(
        run_once_single(&mut retry, &config, &mut retry_ws.borrow(), &mut ki_count),
        Ok(SingleOutcome::Signed)
    );
    assert_eq!(retry.fill_calls, 1);
    assert_eq!(retry.entropy_reads, vec![[0x66; 32]]);
    assert_eq!(count(&retry.events, "sign_finished"), 1);
    assert_eq!(count(&retry.events, "emit"), 1);
}

fn real_cake_payload() -> Vec<u8> {
    let mut decoder = UrMultipartDecoder::new();
    for frame in CAKE_FRAMES
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        decoder.receive_frame(frame).expect("real Cake frame");
    }
    assert!(
        decoder.complete(),
        "the real two-frame capture must reassemble"
    );
    let mut payload = vec![0u8; 4096];
    let len = decoder
        .payload_into(&mut payload)
        .unwrap()
        .expect("complete payload");
    payload.truncate(len);
    assert!(!payload.is_empty());
    payload
}

#[test]
fn duplicate_exchange_deduplicates_before_entropy_and_emits_once() {
    let payload = real_cake_payload();
    let seed = cake_seed();
    let mut config = config(ShellKeys::Seed(&seed), Network::MoneroMainnet, SESSION_A);
    config.dedupe_exchange = true;
    let mut carrier = LifecycleCarrier::request("xmr-output", &payload, [Some([0x77; 32])]);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;
    let mut history = ExchangeHistory::default();

    assert_eq!(
        run_once_single_with_history(
            &mut carrier,
            &config,
            &mut workspaces.borrow(),
            &mut ki_count,
            Some(&mut history),
        ),
        Ok(SingleOutcome::Exchange)
    );
    assert_eq!(carrier.fill_calls, 1);
    assert_eq!(count(&carrier.events, "emit"), 1);
    assert!(ki_count > 0, "the real export retained key images");

    carrier
        .requests
        .push_back(("xmr-output".to_owned(), payload));
    assert_eq!(
        run_once_single_with_history(
            &mut carrier,
            &config,
            &mut workspaces.borrow(),
            &mut ki_count,
            Some(&mut history),
        ),
        Ok(SingleOutcome::NoRequest)
    );
    assert_eq!(
        carrier.fill_calls, 1,
        "duplicate exchange reads no second token"
    );
    assert_eq!(carrier.entropy_reads, vec![[0x77; 32]]);
    assert_eq!(
        count(&carrier.events, "emit"),
        1,
        "duplicate exchange emits nothing"
    );
    assert_eq!(count(&carrier.events, "sign_finished"), 0);
}

#[test]
fn pairing_reads_entropy_once_and_matches_forms_keys_consumer() {
    let payload = real_cake_payload();
    let seed = cake_seed();
    let root = [0x77; 32];
    let mut carrier =
        LifecycleCarrier::request("xmr-output", &payload, [Some(root), Some([0x88; 32])]);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(ShellKeys::Seed(&seed), Network::MoneroMainnet, SESSION_A),
            &mut workspaces.borrow(),
            &mut ki_count,
        ),
        Ok(SingleOutcome::Exchange)
    );
    assert_eq!(
        carrier.fill_calls, 1,
        "one pairing attempt reads entropy once"
    );
    assert_eq!(carrier.entropy_reads, vec![root]);
    assert_eq!(
        carrier.entropy.len(),
        1,
        "the second scripted root stays untouched"
    );
    assert_eq!(count(&carrier.events, "emit"), 1);
    assert_eq!(count(&carrier.events, "sign_finished"), 0);

    let attempt_id = AttemptId::derive_pairing(&payload, SESSION_A, 0);
    let (view_sk, spend_sk) = pairing_keys(&seed);
    let mut ws_raw = vec![0u8; pairing_ws_len()];
    let mut ws = carve_pairing_ws(&mut ws_raw).expect("direct forms workspace");
    let mut expected_out = vec![0u8; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let mut expected_ki_written = 0;
    let expected = process_output_export_with_entropy_keys(
        &view_sk,
        &spend_sk,
        &payload,
        SESSION_A,
        0,
        attempt_id,
        RequestEntropy::from_platform(SecretBytes::new(root), attempt_id),
        &mut ws,
        &mut expected_out,
        &mut [],
        &mut expected_ki_written,
        None,
    )
    .expect("direct forms keys consumer");
    assert_eq!(expected_ki_written, 0);
    assert_eq!(expected.output_count, ki_count);
    let (out_type, emitted) = &carrier.emitted[0];
    assert_eq!(out_type, "xmr-keyimage");
    assert_eq!(emitted.len(), expected.written);
    assert_eq!(
        emitted.as_slice(),
        &expected_out[..expected.written],
        "shell output is byte-identical to the request-entropy keys consumer"
    );
}

#[test]
fn pairing_source_failure_fails_closed_and_retry_reads_fresh_entropy_once() {
    let payload = real_cake_payload();
    let seed = cake_seed();
    let config = config(ShellKeys::Seed(&seed), Network::MoneroMainnet, SESSION_A);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;

    let mut failed = LifecycleCarrier::request("xmr-output", &payload, [None]);
    assert_eq!(
        run_once_single(
            &mut failed,
            &config,
            &mut workspaces.borrow(),
            &mut ki_count,
        ),
        Err(ShellError::EntropyUnavailable)
    );
    assert_eq!(failed.fill_calls, 1);
    assert!(failed.entropy_reads.is_empty());
    assert_eq!(count(&failed.events, "emit"), 0);
    assert_eq!(count(&failed.events, "sign_finished"), 0);

    let fresh_root = [0x88; 32];
    let mut retry = LifecycleCarrier::request("xmr-output", &payload, [Some(fresh_root)]);
    assert_eq!(
        run_once_single(&mut retry, &config, &mut workspaces.borrow(), &mut ki_count,),
        Ok(SingleOutcome::Exchange)
    );
    assert_eq!(retry.fill_calls, 1);
    assert_eq!(retry.entropy_reads, vec![fresh_root]);
    assert_eq!(count(&retry.events, "emit"), 1);
    assert_eq!(count(&retry.events, "sign_finished"), 0);
}

#[test]
fn undersized_pairing_workspace_refuses_before_entropy_or_emit() {
    let payload = real_cake_payload();
    let seed = cake_seed();
    let mut carrier = LifecycleCarrier::request("xmr-output", &payload, [Some([0x77; 32])]);
    let mut owned = Workspaces::owned();
    let mut short_sign_ws = vec![0u8; pairing_ws_len() - 1];
    let mut spans = owned.borrow();
    spans.sign_ws = &mut short_sign_ws;
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(ShellKeys::Seed(&seed), Network::MoneroMainnet, SESSION_A),
            &mut spans,
            &mut ki_count,
        ),
        Err(ShellError::Refused)
    );
    assert_eq!(
        carrier.fill_calls, 0,
        "workspace refusal precedes acquisition"
    );
    assert!(carrier.entropy_reads.is_empty());
    assert_eq!(count(&carrier.events, "emit"), 0);
    assert_eq!(count(&carrier.events, "sign_finished"), 0);
}

#[cfg(feature = "profile-keystone")]
#[test]
fn pairing_profile_mismatch_refuses_before_entropy_or_emit() {
    let payload = real_cake_payload();
    let mut session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab session");
    shlosilo::profile::profile_bind(&mut session, shlosilo::profile::ProfileId::Keystone)
        .expect("bind Keystone profile");
    let mut carrier = LifecycleCarrier::request("xmr-output", &payload, [Some([0x77; 32])]);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(
                ShellKeys::Session(&session),
                Network::MoneroMainnet,
                SESSION_A
            ),
            &mut workspaces.borrow(),
            &mut ki_count,
        ),
        Err(ShellError::Refused)
    );
    assert_eq!(
        carrier.fill_calls, 0,
        "profile refusal precedes acquisition"
    );
    assert!(carrier.entropy_reads.is_empty());
    assert_eq!(count(&carrier.events, "emit"), 0);
    assert_eq!(count(&carrier.events, "sign_finished"), 0);
}

#[test]
fn malformed_pairing_payload_parses_after_entropy_without_emit() {
    let seed = cake_seed();
    let root = [0x77; 32];
    let mut carrier =
        LifecycleCarrier::request("xmr-output", b"not-an-xmr-output-export", [Some(root)]);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(ShellKeys::Seed(&seed), Network::MoneroMainnet, SESSION_A),
            &mut workspaces.borrow(),
            &mut ki_count,
        ),
        Err(ShellError::Refused)
    );
    assert_eq!(carrier.fill_calls, 1, "forms parses only after acquisition");
    assert_eq!(carrier.entropy_reads, vec![root]);
    assert_eq!(count(&carrier.events, "emit"), 0);
    assert_eq!(count(&carrier.events, "sign_finished"), 0);
}

#[test]
fn duplicate_sign_in_a_new_session_uses_new_session_and_fresh_entropy() {
    assert_ne!(SESSION_A, SESSION_B);
    let seed = cake_seed();
    let mut first = LifecycleCarrier::xmr([Some([0x55; 32])]);
    let mut first_ws = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut first,
            &config(ShellKeys::Seed(&seed), Network::MoneroStagenet, SESSION_A),
            &mut first_ws.borrow(),
            &mut ki_count,
        ),
        Ok(SingleOutcome::Signed)
    );

    let mut second = LifecycleCarrier::xmr([Some([0x66; 32])]);
    let mut second_ws = Workspaces::owned();
    assert_eq!(
        run_once_single(
            &mut second,
            &config(ShellKeys::Seed(&seed), Network::MoneroStagenet, SESSION_B),
            &mut second_ws.borrow(),
            &mut ki_count,
        ),
        Ok(SingleOutcome::Signed)
    );
    assert_eq!(first.fill_calls, 1);
    assert_eq!(second.fill_calls, 1);
    assert_eq!(first.entropy_reads, vec![[0x55; 32]]);
    assert_eq!(second.entropy_reads, vec![[0x66; 32]]);
    assert_ne!(
        first.emitted[0].1, second.emitted[0].1,
        "fresh entropy feeds the new attempt"
    );
}

#[test]
fn malformed_btc_fails_classification_before_entropy_or_signing() {
    let seed = btc_seed();
    let mut carrier = LifecycleCarrier::request("crypto-psbt", b"not-a-psbt", [Some([0x55; 32])]);
    let mut workspaces = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(ShellKeys::Seed(&seed), Network::BitcoinTestnet, SESSION_A),
            &mut workspaces.borrow(),
            &mut ki_count,
        ),
        Err(ShellError::Refused)
    );
    assert_eq!(
        carrier.fill_calls, 0,
        "malformed input must fail before acquisition"
    );
    assert_eq!(count(&carrier.events, "sign_finished"), 0);
    assert_eq!(count(&carrier.events, "emit"), 0);
}

#[test]
fn undersized_output_fails_classification_before_entropy_or_signing() {
    let seed = btc_seed();
    let mut carrier = LifecycleCarrier::request("crypto-psbt", BTC_ECDSA, [Some([0x55; 32])]);
    let mut owned = Workspaces::owned();
    let mut spans = owned.borrow();
    spans.out = &mut [];
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut carrier,
            &config(ShellKeys::Seed(&seed), Network::BitcoinTestnet, SESSION_A),
            &mut spans,
            &mut ki_count,
        ),
        Err(ShellError::Refused)
    );
    assert_eq!(
        carrier.fill_calls, 0,
        "output policy must fail before acquisition"
    );
    assert_eq!(count(&carrier.events, "sign_finished"), 0);
    assert_eq!(count(&carrier.events, "emit"), 0);
}

#[test]
fn ownership_refusal_before_entropy_emits_nothing_and_retry_reads_again() {
    let stale_root = [0x55; 32];
    let fresh_root = [0x66; 32];
    let wrong_seed = [0u8; 64];
    let wrong_seed_fixture = taproot_with_unspecified_fingerprint(BTC_TAPROOT);
    let mut failed =
        LifecycleCarrier::request("crypto-psbt", &wrong_seed_fixture, [Some(stale_root)]);
    let mut failed_ws = Workspaces::owned();
    let mut ki_count = 0;
    assert_eq!(
        run_once_single(
            &mut failed,
            &config(
                ShellKeys::Seed(&wrong_seed),
                Network::BitcoinTestnet,
                SESSION_A
            ),
            &mut failed_ws.borrow(),
            &mut ki_count,
        ),
        Err(ShellError::Refused)
    );
    assert_eq!(
        failed.fill_calls, 0,
        "ownership refusal must precede entropy acquisition"
    );
    assert!(failed.entropy_reads.is_empty());
    assert_eq!(count(&failed.events, "sign_finished"), 0);
    assert_eq!(count(&failed.events, "emit"), 0);
    assert!(failed.emitted.is_empty());

    let seed = btc_seed();
    let mut retry = LifecycleCarrier::request("crypto-psbt", BTC_TAPROOT, [Some(fresh_root)]);
    let mut retry_ws = Workspaces::owned();
    assert_eq!(
        run_once_single(
            &mut retry,
            &config(ShellKeys::Seed(&seed), Network::BitcoinTestnet, SESSION_A),
            &mut retry_ws.borrow(),
            &mut ki_count,
        ),
        Ok(SingleOutcome::Signed)
    );
    assert_eq!(retry.fill_calls, 1);
    assert_eq!(retry.entropy_reads, vec![fresh_root]);
    assert_eq!(count(&retry.events, "sign_finished"), 1);
    assert_eq!(count(&retry.events, "emit"), 1);

    let mut fresh_control =
        LifecycleCarrier::request("crypto-psbt", BTC_TAPROOT, [Some(fresh_root)]);
    let mut fresh_control_ws = Workspaces::owned();
    assert_eq!(
        run_once_single(
            &mut fresh_control,
            &config(ShellKeys::Seed(&seed), Network::BitcoinTestnet, SESSION_A),
            &mut fresh_control_ws.borrow(),
            &mut ki_count,
        ),
        Ok(SingleOutcome::Signed)
    );
    assert_eq!(fresh_control.fill_calls, 1);
    assert_eq!(fresh_control.entropy_reads, vec![fresh_root]);
    assert_eq!(count(&fresh_control.events, "emit"), 1);

    let mut stale_control =
        LifecycleCarrier::request("crypto-psbt", BTC_TAPROOT, [Some(stale_root)]);
    let mut stale_control_ws = Workspaces::owned();
    assert_eq!(
        run_once_single(
            &mut stale_control,
            &config(ShellKeys::Seed(&seed), Network::BitcoinTestnet, SESSION_A),
            &mut stale_control_ws.borrow(),
            &mut ki_count,
        ),
        Ok(SingleOutcome::Signed)
    );
    assert_eq!(stale_control.fill_calls, 1);
    assert_eq!(stale_control.entropy_reads, vec![stale_root]);
    assert_eq!(count(&stale_control.events, "emit"), 1);

    let retry_artifact = &retry.emitted[0].1;
    let fresh_artifact = &fresh_control.emitted[0].1;
    let stale_artifact = &stale_control.emitted[0].1;
    assert_ne!(
        fresh_artifact, stale_artifact,
        "the two roots must produce distinguishable control artifacts"
    );
    assert_eq!(
        retry_artifact, fresh_artifact,
        "retry must consume fresh root B, not reuse stale root A"
    );
    assert_ne!(
        retry_artifact, stale_artifact,
        "retry must not reproduce the stale-root-A artifact"
    );
}
