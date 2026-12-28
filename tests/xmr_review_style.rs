//! Unified Monero review style: real lab fixture plus synthetic fact boundaries.

#![cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]

mod common;

use common::xmr_lab::{lab_seed, lab_unsigned_for_style, lab_view_sk, review_span, LAB_ADDRESS};
use shlosilo::business::review::{self, ReviewKeys, ReviewStyle, ReviewWorkspace};
use shlosilo::chain::xmr::review_facts::{self, XmrDestFact, XmrReviewFacts, XmrTxReviewFacts};
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::ur::ur_encode::UrTypeTag;

fn lines(view: &review::ReviewView) -> Vec<&str> {
    view.lines().iter().map(|line| line.as_str()).collect()
}

fn assert_no_details_pointers(rendered: &[&str]) {
    assert!(
        !rendered.iter().any(|line| line.starts_with("AND ")),
        "XMR review must itemize every accepted recipient, never fold a tail: {rendered:?}"
    );
    assert!(
        !rendered.contains(&"DETAILS ON PAGE 2"),
        "Unified must rely on pagination, not a page-two pointer: {rendered:?}"
    );
    assert!(
        !rendered.contains(&"DETAILS FOLLOW"),
        "Unified must rely on pagination, not a follow pointer: {rendered:?}"
    );
    assert!(
        !rendered.iter().any(|line| line.contains("MORE IN DETAILS")),
        "Unified must not point additional destinations to details: {rendered:?}"
    );
}

#[test]
fn xmr_renderer_has_no_fold_row() {
    let source = include_str!("../forms/business/review.rs");
    let marker = "// ─── XMR unsigned txset";
    let xmr = source
        .split_once(marker)
        .unwrap_or_else(|| panic!("missing XMR review section marker"))
        .1;
    assert!(
        !xmr.contains("AND {} MORE"),
        "XMR review must not restore the AND N MORE fold row"
    );
}

fn direct_result(style: ReviewStyle, payload: &[u8]) -> Result<review::ReviewView, ShlosiloError> {
    let mut ws = review_span();
    review::build_xmr_request_with_style(
        &lab_view_sk(),
        payload,
        Network::MoneroStagenet,
        &mut ws,
        style,
    )
}

fn direct(style: ReviewStyle, payload: &[u8]) -> review::ReviewView {
    direct_result(style, payload).expect("the lab container reviews directly")
}

fn dispatch(
    style: Option<ReviewStyle>,
    seed: &[u8; 64],
    payload: &[u8],
) -> Result<review::ReviewView, ShlosiloError> {
    let mut sign_ws = review_span();
    let workspace = ReviewWorkspace {
        arena: &mut [],
        recs: &mut [],
        typed_data: &mut [],
        sign_ws: &mut sign_ws,
    };
    match style {
        Some(style) => review::build_request_with_style(
            ReviewKeys::Seed(seed),
            UrTypeTag::XmrTxUnsigned,
            payload,
            Network::MoneroStagenet,
            style,
            None,
            workspace,
        ),
        None => review::build_request(
            ReviewKeys::Seed(seed),
            UrTypeTag::XmrTxUnsigned,
            payload,
            Network::MoneroStagenet,
            None,
            workspace,
        ),
    }
}

fn assert_same_view(actual: &review::ReviewView, expected: &review::ReviewView) {
    assert_eq!(lines(actual), lines(expected));
    assert_eq!(actual.break_mask(), expected.break_mask());
    assert_eq!(actual.flags, expected.flags);
    assert_eq!(actual.input_count, expected.input_count);
    assert_eq!(actual.output_count, expected.output_count);
}

fn error_kind(
    result: Result<review::ReviewView, ShlosiloError>,
) -> shlosilo::error::ShlosiloErrorKind {
    match result {
        Ok(view) => panic!(
            "refused request produced {} rows: {:?}",
            view.lines().len(),
            lines(&view)
        ),
        Err(error) => error.kind,
    }
}

fn facts_with_dests(
    dest_count: usize,
    out_count: u16,
    fee: Option<u64>,
    change: u64,
) -> (XmrReviewFacts, Vec<u8>, Vec<String>) {
    let dest_count = dest_count.min(review_facts::XMR_REVIEW_DESTS_MAX);
    let mut facts = XmrReviewFacts {
        tx_count: 1,
        txs: [XmrTxReviewFacts::default(); review_facts::XMR_REVIEW_TXES_MAX],
        in_count: 1,
        in_total: 0,
        out_count,
        send_total: 0,
        change,
        fee,
        payment_id: None,
        dests: [XmrDestFact::default(); review_facts::XMR_REVIEW_DESTS_MAX],
        dests_listed: dest_count as u16,
    };
    let mut addr_text = Vec::new();
    let mut texts = Vec::new();
    for index in 0..dest_count {
        let text = format!("Destination-{index}-MiXeD");
        let amount = (index as u64 + 1) * 1_000_000;
        facts.dests[index] = XmrDestFact {
            amount,
            text_len: text.len() as u16,
            is_subaddress: false,
        };
        facts.send_total = facts.send_total.checked_add(amount).expect("small total");
        addr_text.extend_from_slice(text.as_bytes());
        texts.push(text);
    }
    facts.in_total = facts
        .send_total
        .checked_add(change)
        .and_then(|total| total.checked_add(fee.unwrap_or(0)))
        .expect("small total");
    (facts, addr_text, texts)
}

fn synthetic_multi_tx_facts() -> XmrReviewFacts {
    let mut facts = XmrReviewFacts {
        tx_count: 2,
        txs: [XmrTxReviewFacts::default(); review_facts::XMR_REVIEW_TXES_MAX],
        in_count: 3,
        in_total: 362,
        out_count: 2,
        send_total: 300,
        change: 50,
        fee: Some(12),
        payment_id: None,
        dests: [XmrDestFact::default(); review_facts::XMR_REVIEW_DESTS_MAX],
        dests_listed: 0,
    };
    facts.txs[0] = XmrTxReviewFacts {
        in_count: 1,
        out_count: 1,
        send_total: 100,
        change: 20,
        fee: 5,
        first_dest: 0,
    };
    facts.txs[1] = XmrTxReviewFacts {
        in_count: 2,
        out_count: 1,
        send_total: 200,
        change: 30,
        fee: 7,
        first_dest: 1,
    };
    if review_facts::XMR_REVIEW_DESTS_MAX >= 2 {
        facts.dests[0] = XmrDestFact {
            amount: 100,
            text_len: 1,
            is_subaddress: false,
        };
        facts.dests[1] = XmrDestFact {
            amount: 200,
            text_len: 1,
            is_subaddress: false,
        };
        facts.dests_listed = 2;
    }
    facts
}

#[test]
fn unified_multi_tx_uses_per_transaction_summary_order() {
    if review_facts::XMR_REVIEW_DESTS_MAX < 2 {
        return;
    }
    let facts = synthetic_multi_tx_facts();
    let view = review::build_xmr_with_style(&facts, b"AB", ReviewStyle::Unified)
        .expect("two short-address transactions fit the Unified profile");
    assert_eq!(
        lines(&view),
        [
            "MONERO",
            "IN 3 / OUT 2",
            "TX 1/2",
            "IN 1 / OUT 1",
            "SEND 0.0000000001 XMR",
            "FEE 0.000000000005 XMR",
            "TO: A",
            "CHANGE 0.00000000002 XMR",
            "TO: A",
            "AMOUNT 0.0000000001 XMR",
            "TX 2/2",
            "IN 2 / OUT 1",
            "SEND 0.0000000002 XMR",
            "FEE 0.000000000007 XMR",
            "TO: B",
            "CHANGE 0.00000000003 XMR",
            "TO: B",
            "AMOUNT 0.0000000002 XMR",
        ]
    );
    assert_no_details_pointers(&lines(&view));
}

#[test]
fn unified_multi_tx_tiny_profile_refuses_instead_of_truncating() {
    let facts = synthetic_multi_tx_facts();
    let result = review::build_xmr_with_style(&facts, b"AB", ReviewStyle::Unified);
    if review_facts::XMR_REVIEW_DESTS_MAX < 2 || shlosilo::limits::REVIEW_LINES_MAX < 18 {
        assert_eq!(
            error_kind(result),
            ShlosiloErrorKind::BufferTooSmall,
            "tiny profiles must refuse the complete multi-tx view"
        );
    } else {
        let view = result.expect("the profile budget fits the complete multi-tx view");
        assert_eq!(view.lines().len(), 18);
    }
}

#[test]
fn unified_lab_fixture_matches_through_both_entries() {
    let payload = lab_unsigned_for_style();
    if review_facts::XMR_REVIEW_DESTS_MAX == 0 {
        assert_eq!(
            error_kind(direct_result(ReviewStyle::Unified, &payload)),
            ShlosiloErrorKind::BufferTooSmall,
            "zero-capacity profiles must refuse the one-destination lab fixture directly"
        );
        assert_eq!(
            error_kind(dispatch(Some(ReviewStyle::Unified), &lab_seed(), &payload)),
            ShlosiloErrorKind::BufferTooSmall,
            "zero-capacity profiles must refuse the one-destination lab fixture through dispatch"
        );
        return;
    }
    let unified = direct(ReviewStyle::Unified, &payload);
    let dispatched = dispatch(Some(ReviewStyle::Unified), &lab_seed(), &payload)
        .expect("the lab container reviews through the Unified dispatcher");
    assert_same_view(&unified, &dispatched);

    let rendered = lines(&unified);
    assert_no_details_pointers(&rendered);
    assert!(!rendered.iter().any(|line| line.starts_with("UNLOCK ")));
    assert_eq!(unified.flags, 0);
    assert_eq!(unified.input_count, 1);
    assert_eq!(unified.output_count, 1);

    let destination = format!("TO: {LAB_ADDRESS}");
    let details_start = rendered
        .iter()
        .position(|line| *line == "CHANGE 0.09896958 XMR")
        .unwrap_or_else(|| panic!("missing semantic details anchor: {rendered:?}"));
    assert_eq!(
        &rendered[..details_start],
        [
            "MONERO",
            "IN 1 / OUT 1",
            "SEND 0.001 XMR",
            "FEE 0.00003042 XMR",
            destination.as_str(),
        ],
        "Unified summary order: {rendered:?}"
    );
    assert_eq!(
        &rendered[details_start..],
        [
            "CHANGE 0.09896958 XMR",
            destination.as_str(),
            "AMOUNT 0.001 XMR"
        ],
        "Unified details repeat the full first destination and carry change: {rendered:?}"
    );
    let detail_destination = rendered
        .iter()
        .rposition(|line| *line == destination.as_str())
        .unwrap_or_else(|| panic!("missing detail destination: {rendered:?}"));
    let amount_bit = 1u64 << (detail_destination + 1);
    assert_ne!(
        unified.break_mask() & amount_bit,
        0,
        "the detail amount stays glued to its destination"
    );
}

#[test]
fn legacy_wrappers_and_explicit_style_match() {
    let payload = lab_unsigned_for_style();
    if review_facts::XMR_REVIEW_DESTS_MAX == 0 {
        let mut ws = review_span();
        assert_eq!(
            error_kind(review::build_xmr_request(
                &lab_view_sk(),
                &payload,
                Network::MoneroStagenet,
                &mut ws,
            )),
            ShlosiloErrorKind::BufferTooSmall,
            "zero-capacity profiles must refuse the one-destination lab fixture through Legacy"
        );
        assert_eq!(
            error_kind(direct_result(ReviewStyle::Legacy, &payload)),
            ShlosiloErrorKind::BufferTooSmall,
            "zero-capacity profiles must refuse the one-destination lab fixture directly"
        );
        let seed = lab_seed();
        assert_eq!(
            error_kind(dispatch(None, &seed, &payload)),
            ShlosiloErrorKind::BufferTooSmall,
            "zero-capacity profiles must refuse the one-destination lab fixture through dispatch"
        );
        assert_eq!(
            error_kind(dispatch(Some(ReviewStyle::Legacy), &seed, &payload)),
            ShlosiloErrorKind::BufferTooSmall,
            "zero-capacity profiles must refuse explicit Legacy through dispatch"
        );
        return;
    }
    let mut ws = review_span();
    let wrapped =
        review::build_xmr_request(&lab_view_sk(), &payload, Network::MoneroStagenet, &mut ws)
            .expect("the Legacy XMR wrapper reviews");
    let explicit = direct(ReviewStyle::Legacy, &payload);
    assert_same_view(&explicit, &wrapped);
    assert_eq!(lines(&wrapped)[0], "XMR SEND");
    let destination = format!("TO: {LAB_ADDRESS}");
    let rendered = lines(&wrapped);
    assert_eq!(
        rendered,
        [
            "XMR SEND",
            "IN 1 / OUT 1",
            "SEND 0.001 XMR",
            "CHANGE 0.09896958 XMR",
            "FEE 0.00003042 XMR",
            destination.as_str(),
            "AMOUNT 0.001 XMR",
        ],
        "Legacy preserves the no-PID row shape: {rendered:?}"
    );

    let seed = lab_seed();
    let dispatched_wrapper =
        dispatch(None, &seed, &payload).expect("the Legacy dispatcher reviews");
    let dispatched_explicit = dispatch(Some(ReviewStyle::Legacy), &seed, &payload)
        .expect("the explicit Legacy dispatcher reviews");
    assert_same_view(&dispatched_explicit, &dispatched_wrapper);
}

#[test]
fn unified_refusals_match_legacy() {
    let payload = lab_unsigned_for_style();
    let wrong = [0x11u8; 32];
    let mut legacy_ws = review_span();
    let legacy_wrong =
        review::build_xmr_request(&wrong, &payload, Network::MoneroStagenet, &mut legacy_ws);
    let mut unified_ws = review_span();
    let unified_wrong = review::build_xmr_request_with_style(
        &wrong,
        &payload,
        Network::MoneroStagenet,
        &mut unified_ws,
        ReviewStyle::Unified,
    );
    let legacy_wrong_kind = error_kind(legacy_wrong);
    assert_eq!(error_kind(unified_wrong), legacy_wrong_kind);

    let mut tampered = payload.to_vec();
    let last = tampered.len() - 100;
    tampered[last] ^= 0x01;
    let mut legacy_ws = review_span();
    let legacy_tampered = review::build_xmr_request(
        &lab_view_sk(),
        &tampered,
        Network::MoneroStagenet,
        &mut legacy_ws,
    );
    let mut unified_ws = review_span();
    let unified_tampered = review::build_xmr_request_with_style(
        &lab_view_sk(),
        &tampered,
        Network::MoneroStagenet,
        &mut unified_ws,
        ReviewStyle::Unified,
    );
    assert_eq!(error_kind(unified_tampered), error_kind(legacy_tampered));

    let wrong_seed = [0x11u8; 64];
    assert_eq!(
        error_kind(dispatch(Some(ReviewStyle::Unified), &wrong_seed, &payload)),
        legacy_wrong_kind
    );
}

#[test]
fn unified_marks_subaddresses_and_preserves_address_case() {
    if review_facts::XMR_REVIEW_DESTS_MAX < 1 {
        // This pin needs one listed destination; zero-capacity profiles refuse the lab fixture.
        return;
    }
    let (mut facts, addr_text, texts) = facts_with_dests(1, 1, Some(0), 0);
    facts.dests[0].is_subaddress = true;
    let view = review::build_xmr_with_style(&facts, &addr_text, ReviewStyle::Unified)
        .expect("subaddress facts render");
    let rendered = lines(&view);
    assert_no_details_pointers(&rendered);
    assert!(rendered.contains(&format!("TO: {}", texts[0]).as_str()));
    assert!(rendered.contains(&"AMOUNT 0.000001 XMR SUB"));
    assert!(!rendered.contains(&"TO: ADDRESS UNAVAILABLE"));
}

#[test]
fn unified_details_itemize_every_listed_destination_without_a_fold() {
    let max = review_facts::XMR_REVIEW_DESTS_MAX;
    let dest_count = max.min(3);
    let (facts, addr_text, texts) =
        facts_with_dests(dest_count, dest_count as u16, Some(10), 2_000_000);
    let view = review::build_xmr_with_style(&facts, &addr_text, ReviewStyle::Unified)
        .expect("multi-destination facts render");
    let rendered = lines(&view);
    assert_no_details_pointers(&rendered);
    if dest_count == 0 {
        assert!(!rendered.iter().any(|line| line.starts_with("TO: ")));
        return;
    }
    let details_start = rendered
        .iter()
        .position(|line| *line == "CHANGE 0.000002 XMR")
        .unwrap_or_else(|| panic!("missing semantic details anchor: {rendered:?}"));
    if dest_count > 1 {
        assert!(!rendered[..details_start]
            .iter()
            .any(|line| line.contains(&texts[1])));
    }
    if dest_count > 2 {
        assert!(!rendered[..details_start]
            .iter()
            .any(|line| line.contains(&texts[2])));
    }

    let details = &rendered[details_start..];
    assert!(details.contains(&"CHANGE 0.000002 XMR"));
    assert!(!details.iter().any(|line| line.starts_with("UNLOCK ")));
    for (index, text) in texts.iter().enumerate() {
        assert!(details.contains(&format!("TO: {text}").as_str()));
        let amount = ["0.000001", "0.000002", "0.000003"][index];
        assert!(details.contains(&format!("AMOUNT {amount} XMR").as_str()));
    }
    assert_eq!(
        details
            .iter()
            .filter(|line| line.starts_with("TO: "))
            .count(),
        dest_count,
        "every listed destination must be itemized: {details:?}"
    );
}

#[test]
fn unified_without_fee_has_no_details_pointer() {
    if review_facts::XMR_REVIEW_DESTS_MAX < 1 {
        // This pin needs one destination to exercise the fee-less summary.
        return;
    }
    let (facts, addr_text, texts) = facts_with_dests(1, 1, None, 0);
    let view = review::build_xmr_with_style(&facts, &addr_text, ReviewStyle::Unified)
        .expect("fee-less facts render");
    let rendered = lines(&view);
    assert_no_details_pointers(&rendered);
    assert!(!rendered.iter().any(|line| line.starts_with("FEE ")));
    let destination = format!("TO: {}", texts[0]);
    let details_start = rendered
        .iter()
        .rposition(|line| *line == destination.as_str())
        .unwrap_or_else(|| panic!("missing detail destination: {rendered:?}"));
    assert_eq!(
        &rendered[..details_start],
        [
            "MONERO",
            "IN 1 / OUT 1",
            "SEND 0.000001 XMR",
            destination.as_str(),
        ],
        "a fee-less summary must retain its facts without a pointer: {rendered:?}"
    );
    assert_eq!(
        &rendered[details_start..],
        [destination.as_str(), "AMOUNT 0.000001 XMR"],
        "destination and amount details must remain glued: {rendered:?}"
    );
}

#[test]
fn unified_without_destination_does_not_invent_to() {
    let facts = XmrReviewFacts::default();
    let view = review::build_xmr_with_style(&facts, &[], ReviewStyle::Unified)
        .expect("empty facts render");
    let rendered = lines(&view);
    assert_no_details_pointers(&rendered);
    assert_eq!(
        rendered,
        ["MONERO", "IN 0 / OUT 0", "SEND 0 XMR", "FEE 0 XMR",]
    );
}

#[test]
fn unified_worst_case_fits_the_profile_line_budget() {
    let max = review_facts::XMR_REVIEW_DESTS_MAX;
    let (mut facts, addr_text, _) = facts_with_dests(max, max as u16, Some(0), 1);
    facts.payment_id = Some(review_facts::XmrPaymentIdFact { bytes: [0; 8] });
    let view = review::build_xmr_with_style(&facts, &addr_text, ReviewStyle::Unified)
        .expect("worst-case Unified facts fit the profile");
    assert_no_details_pointers(&lines(&view));
    let expected = if max == 0 { 6 } else { 7 + 2 * max };
    assert_eq!(view.lines().len(), expected);
}
