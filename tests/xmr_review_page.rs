//! XMR review page pins (design 2026-11-30 §9).
//!
//! The page is what an operator approves before an `xmr-txunsigned` container is signed, so
//! every number on it is pinned against a real wallet's own figures: the lab fixture
//! (`tests/fixtures/xmr_stagenet_lab_unsigned.bin`, stagenet, entropy `0x22×32`) is a
//! watch-only `transfer 0.001 XMR` back to the same wallet, and the wallet's own
//! `describe_transfer` reported `in 0.1 / pay self 0.001 / change 0.09896958 / fee 0.00003042`
//! (`~/works/xmr-stagenet-lab/README.md`). If our page disagrees with that record, the parse or
//! the field choice is wrong — the numbers below are NOT adjusted to make a test pass.
//!
//! Copy discipline (the module's UI red line, restated for this page): every row is either a
//! fixed word with a number re-rendered from the parsed model, or a piece of the destination
//! address the operator must verify. No payload byte, no container type name, no internal code.

// The page is the XMR chain's; without that switch neither the parser nor the renderer exists.
#![cfg(feature = "chain-xmr")]

use shlosilo::business::review;
use shlosilo::business::sign::SignWsLayout;
use shlosilo::chain::xmr::review_facts::{self, XmrDestFact, XmrReviewFacts};
use shlosilo::derivation::monero_reduce_scalar::{derive, MoneroPath};
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::ur::ur_encode::UrTypeTag;

/// The stagenet lab wallet's BIP-39 seed (public test material: the fixture is encrypted under
/// a key anybody can re-derive, and the wallet never held real funds).
const LAB_SEED_HEX: &str = "70917bed4c059d5cefa8511eb432b7a39cfb96ef6687e72e68f61abb5d038e94c3c8251a7aef75ae2e641c9d6500ab3ac0bcb9e26abfa06a2c62ef77fb1fcb5f";
/// The same wallet's stagenet address — the fixture pays this address (a self-transfer).
const LAB_ADDRESS: &str = "59XTb28LSyCW8V1vMQZcfLFNuVUTTm8rp23NRiULyUbdQ8eWa4kNygGdCMjuTF8yHW7kySrSq7qbQLfkaPAycvEBDdVAWtX";
const LAB_UNSIGNED: &[u8] = include_bytes!("fixtures/xmr_stagenet_lab_unsigned.bin");

fn lab_seed() -> [u8; 64] {
    let mut seed = [0u8; 64];
    for (index, byte) in seed.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&LAB_SEED_HEX[index * 2..index * 2 + 2], 16).expect("hex seed");
    }
    seed
}

/// The wallet's Monero view key, derived exactly the way the product shell derives it
/// (`derivation::monero_reduce_scalar` over the seed, account 0). Pinning the path here means a
/// review that used some other key would fail rather than silently show another wallet's page.
fn lab_view_sk() -> [u8; 32] {
    let kp = derive(&lab_seed(), &MoneroPath::mainnet(0)).expect("monero derivation");
    shlosilo::curve_primitive::ed25519::scalar_to_bytes(kp.view_priv())
}

/// A workspace the size of the span the session lends the review (the sign workspace).
fn review_span() -> Vec<u8> {
    vec![0u8; SignWsLayout::compute().total]
}

fn lab_page() -> review::ReviewView {
    let view_sk = lab_view_sk();
    let mut ws = review_span();
    review::build_xmr_request(&view_sk, LAB_UNSIGNED, &mut ws).expect("the lab container reviews")
}

fn lines(view: &review::ReviewView) -> Vec<String> {
    view.lines()
        .iter()
        .map(|line| line.as_str().to_string())
        .collect()
}

/// §9 pin 2 — the page's numbers are the wallet's numbers, to the piconero.
///
/// `send 0.001 xmr` (the one destination), `change 0.09896958 xmr`, `fee 0.00003042 xmr`, from
/// `in 1 / out 1`. Everything carries its unit; nothing is a bare number.
#[test]
fn the_lab_fixture_page_carries_the_wallets_own_figures() {
    let view = lab_page();
    let shown = lines(&view);
    let summary = &shown[..5];
    assert_eq!(
        summary,
        [
            "XMR SEND",
            "IN 1 / OUT 1",
            "SEND 0.001 XMR",
            "CHANGE 0.09896958 XMR",
            "FEE 0.00003042 XMR",
        ],
        "the summary rows must be the wallet's own figures (page was {shown:#?})"
    );
    assert_eq!(view.input_count, 1);
    assert_eq!(view.output_count, 1);
    // The amount row closes the destination block, glued to the address above it.
    assert_eq!(shown.last().map(String::as_str), Some("AMOUNT 0.001 XMR"));
    // The address now fits one semantic line, so the destination block is two rows: the
    // `to: <address>` row and the amount row glued under it. Only the amount row is barred from
    // opening a page — the `to:` row is the block's first row and may start one.
    assert_eq!(
        shown.len(),
        7,
        "five summary rows, the whole address on one row, and the amount"
    );
    assert_eq!(
        view.break_mask(),
        0b100_0000,
        "the amount row must not open a page away from the address it belongs to"
    );
}

/// §9: the address is shown in full — never abbreviated to a "first 6 / last 4" stub.
///
/// It is **one** semantic line now (`REVIEW_LINE_MAX` holds an address), and the glass wraps it
/// to its own 21 columns at draw time (`flux/luckyfox`'s `wrap_line`, pinned there). So the pin
/// here is the page's half: the whole string, in order, with the label on the same row.
#[test]
fn the_destination_address_is_shown_whole() {
    let view = lab_page();
    let shown = lines(&view);
    let to_row = shown
        .iter()
        .find(|line| line.starts_with("TO: "))
        .expect("a `to: ` row");
    assert_eq!(
        to_row,
        &format!("TO: {LAB_ADDRESS}"),
        "the row must carry the whole address, not a prefix"
    );
    assert!(
        !shown.iter().any(|line| line.contains("..")),
        "nothing on the page may be abbreviated: {shown:#?}"
    );
}

/// §9 pin 1 — no payload-derived type name or container byte reaches a row.
///
/// Two directions, because either one alone would be weak: every row is either a fixed word
/// with a re-rendered number, or a piece of the address; and no row mentions the container at
/// all. A future renderer that echoed a decoded field (a `bp_version`, an `unlock_time` of a
/// folded tx, a hex blob) fails here unless it is added to the fixed vocabulary on purpose.
#[test]
fn no_row_carries_payload_bytes_or_a_container_name() {
    let view = lab_page();
    for line in lines(&view) {
        assert!(
            line.is_ascii() && line.bytes().all(|b| (0x20..0x7f).contains(&b)),
            "row {line:?} is not printable ASCII"
        );
        let fixed = line == "XMR SEND"
            || line.starts_with("IN ")
            || line.starts_with("SEND ")
            || line.starts_with("CHANGE ")
            || line.starts_with("FEE ")
            || line.starts_with("UNLOCK ")
            || line.starts_with("AMOUNT ")
            || line.starts_with("AND ")
            || line == "TO: ADDRESS UNAVAILABLE";
        let address_piece = line
            .strip_prefix("TO: ")
            .map(|rest| LAB_ADDRESS.contains(rest))
            .unwrap_or(false)
            || (line.bytes().all(|b| LAB_ADDRESS.as_bytes().contains(&b)));
        assert!(
            fixed || address_piece,
            "row {line:?} is neither a fixed word nor a piece of the reviewed address"
        );
        let lowered = line.to_ascii_lowercase();
        for banned in [
            "monero",
            "unsigned",
            "tx set",
            "xmr-txunsigned",
            "xmr-txsigned",
            "crypto-monero-tx",
            "4046",
            "rct",
            "bp_version",
        ] {
            assert!(
                !lowered.contains(banned),
                "row {line:?} leaks {banned:?} (the page must never describe the container)"
            );
        }
    }
}

/// §9 pin 4 — a wrong view key refuses, in forms' own words, and no page exists to confirm.
#[test]
fn a_wrong_view_key_refuses_and_draws_no_page() {
    let wrong = [0x11u8; 32];
    let mut ws = review_span();
    let refused = review::build_xmr_request(&wrong, LAB_UNSIGNED, &mut ws);
    match refused {
        Err(error) => assert_eq!(
            error.kind,
            ShlosiloErrorKind::EncodingInvalidFormat,
            "a container this wallet cannot decrypt is an invalid request, not a capacity problem"
        ),
        Ok(view) => panic!(
            "a wrong view key produced a {} row page: {:?}",
            view.lines().len(),
            lines(&view)
        ),
    }
    // The control: the right key still builds a page in a span of the same size.
    let mut ws = review_span();
    review::build_xmr_request(&lab_view_sk(), LAB_UNSIGNED, &mut ws).expect("control page");
}

/// §9 pin 4b — a single flipped ciphertext byte is refused by the same parser the signer uses.
#[test]
fn a_tampered_container_is_refused() {
    let mut tampered = LAB_UNSIGNED.to_vec();
    let last = tampered.len() - 100; // inside the ciphertext, outside the trailing signature
    tampered[last] ^= 0x01;
    let mut ws = review_span();
    assert!(
        review::build_xmr_request(&lab_view_sk(), &tampered, &mut ws).is_err(),
        "the Schnorr check the signing path runs must also gate the page"
    );
}

/// §9 pin 3 — the `change` row appears exactly when there is change, and the `fee` row exactly
/// when the fee can be computed. Facts-only: this is a rendering rule, and a real no-change
/// container is not something this wallet can fabricate on demand.
#[test]
fn change_and_fee_rows_are_absent_when_they_cannot_be_shown() {
    let mut facts = XmrReviewFacts {
        tx_count: 1,
        in_count: 1,
        in_total: 1_000_000,
        out_count: 1,
        send_total: 1_000_000,
        change: 0,
        fee: Some(0),
        unlock_time: 0,
        dests: [XmrDestFact {
            amount: 1_000_000,
            text_len: 0,
            is_subaddress: false,
        }; review_facts::XMR_REVIEW_DESTS_MAX],
        dests_listed: 1,
    };
    let no_change = lines(&review::build_xmr(&facts, &[]).expect("page"));
    assert!(
        !no_change.iter().any(|line| line.starts_with("CHANGE ")),
        "a zero change must not draw a change row ({no_change:#?})"
    );
    assert!(
        no_change.iter().any(|line| line == "FEE 0 XMR"),
        "a fee that really is zero is a number, and is shown ({no_change:#?})"
    );
    // No address text: fixed words, never a payload byte and never a truncated stub.
    assert!(
        no_change
            .iter()
            .any(|line| line == "TO: ADDRESS UNAVAILABLE"),
        "a destination without displayable text says so ({no_change:#?})"
    );

    // Change present, fee not computable (Σ out + change exceeds Σ in): the change row appears
    // and the fee row must NOT — a wrong fee is worse than no fee.
    facts.change = 500_000;
    facts.fee = None;
    let with_change = lines(&review::build_xmr(&facts, &[]).expect("page"));
    assert!(
        with_change
            .iter()
            .any(|line| line == "CHANGE 0.0000005 XMR"),
        "a non-zero change is drawn, exact and unit-bearing ({with_change:#?})"
    );
    assert!(
        !with_change.iter().any(|line| line.starts_with("FEE ")),
        "an incomputable fee must not be guessed ({with_change:#?})"
    );
}

/// A subaddress destination is marked, and more destinations than the page itemizes are folded
/// with their count — never silently dropped.
#[test]
fn subaddresses_are_marked_and_the_tail_is_counted() {
    let mut facts = XmrReviewFacts {
        tx_count: 1,
        in_count: 1,
        in_total: 3_000_000_000,
        out_count: 10,
        send_total: 10_000,
        change: 0,
        fee: Some(3_000_000_000 - 10_000),
        unlock_time: 0,
        dests: [XmrDestFact {
            amount: 1_000,
            text_len: 4,
            is_subaddress: false,
        }; review_facts::XMR_REVIEW_DESTS_MAX],
        dests_listed: review_facts::XMR_REVIEW_DESTS_MAX as u16,
    };
    facts.dests[0].is_subaddress = true;
    let addr = b"addr".repeat(review_facts::XMR_REVIEW_DESTS_MAX);
    let shown = lines(&review::build_xmr(&facts, &addr).expect("page"));
    assert!(shown
        .iter()
        .any(|line| line == "AMOUNT 0.000000001 XMR SUB"));
    assert!(
        shown.iter().any(|line| line == "AND 2 MORE"),
        "the two destinations the page does not itemize are counted ({shown:#?})"
    );
    assert_eq!(
        shown.iter().filter(|line| line.starts_with("TO: ")).count(),
        review_facts::XMR_REVIEW_DESTS_MAX
    );
}

/// Design §9's memory question, answered by measurement rather than by the note.
///
/// The note assumed the review pools fit the PSBT review arena. They do not: the model pools
/// alone are larger than `limits::PSBT_ARENA_BYTES`, and the decryption additionally needs the
/// algorithm-defined 2 MiB CryptoNight scratchpad. So the review is carved from the span that
/// already holds these pools on the signing leg (`SignWsLayout`), which this test also proves
/// must be big enough for the largest container the UR layer can deliver.
#[test]
fn the_review_does_not_fit_the_psbt_review_arena() {
    let pools = review_facts::pools_bytes();
    let arena = shlosilo::limits::PSBT_ARENA_BYTES;
    println!("pools_bytes() = {pools}, PSBT_ARENA_BYTES = {arena}");
    assert!(
        pools > arena,
        "measurement changed: pools {pools} vs arena {arena} — re-read design §9's memory \
         attribution before resurrecting the arena carve"
    );
    // Behavioural form of the same fact: a span of exactly the arena size cannot be carved.
    let mut arena_sized = vec![0u8; arena];
    assert!(
        review_facts::carve(&mut arena_sized, LAB_UNSIGNED.len()).is_none(),
        "the review must not silently fit an undersized span"
    );
    // The largest container the UR layer accepts still fits the span the session lends.
    let biggest = shlosilo::limits::UR_PAYLOAD_MAX;
    let need = review_facts::ws_bytes(biggest);
    let sign_ws = SignWsLayout::compute().total;
    println!("ws_bytes(UR_PAYLOAD_MAX = {biggest}) = {need}, SignWsLayout::total = {sign_ws}");
    assert!(
        need <= sign_ws,
        "the review needs {need} B but the sign workspace is {sign_ws} B"
    );
}

/// The keyless entry stays keyless: `review::build` cannot render XMR, and says so with the
/// refusal it always gave. This is what keeps the view key out of `review::build`'s signature.
///
/// Pinned only where the keyless entry exists: its rec span is BTC's (`KvRec`), because the
/// only pages that entry can build are PSBT ones. In a build without `chain-btc` the type is
/// not there to name, and the refusals it asserts are already covered by the eth/xmr arms.
#[cfg(feature = "chain-btc")]
#[test]
fn the_keyless_build_entry_still_refuses_xmr() {
    let mut arena = vec![0u8; shlosilo::limits::PSBT_ARENA_BYTES];
    let mut recs: Vec<shlosilo::chain::btc::psbt::KvRec> = Vec::new();
    let mut typed = vec![0u8; shlosilo::ffi::c_abi::review_ws_len()];
    for tag in [UrTypeTag::XmrTxUnsigned, UrTypeTag::CryptoMoneroTx] {
        assert!(review::needs_view_key(tag), "{tag:?} needs the view key");
        let built = review::build(
            tag,
            LAB_UNSIGNED,
            shlosilo::network::Network::BitcoinMainnet,
            None,
            &mut arena,
            &mut recs[..],
            &mut typed,
        );
        let error = match built {
            Err(error) => error,
            Ok(view) => panic!(
                "no key, no page: {tag:?} produced {} rows",
                view.lines().len()
            ),
        };
        assert_eq!(error.kind, ShlosiloErrorKind::ChainKindUnsupported);
    }
    // ...and the chains that never needed a key still do not ask for one.
    for tag in [
        UrTypeTag::CryptoPsbt,
        UrTypeTag::Psbt,
        UrTypeTag::EthSignRequest,
    ] {
        assert!(
            !review::needs_view_key(tag),
            "{tag:?} must not need a view key"
        );
    }
}
