//! Data-layer pins for the sign-request review view.
//!
//! Covers BTC PSBT (real Sparrow fixture: fee / input and output counts / recipient
//! address rendering / unknown-script degradation / fee-unknown branch when UTXO data
//! is missing) and EVM (real eth-sign-request fixture: chain / destination (EIP-55) /
//! value, plus fixed word-table degradation of typed data).
//!
//! Copy discipline: every asserted line is either a fixed word-table entry or an
//! address/amount re-encoded from the decoded structure -- never raw payload text.

// Chain axis: this file drives the btc surface; without that switch the
// API it uses does not exist.
#![cfg(feature = "chain-btc")]

mod common;

#[cfg(feature = "chain-eth")]
use common::ETH_SIGN_REQUEST_URI;
use common::SPARROW_MFP;
use shlosilo::business::review::{self, flag};
use shlosilo::chain::btc::psbt::KvRec;
use shlosilo::error::ShlosiloErrorKind;
use shlosilo::network::Network;
use shlosilo::ur::ur_encode::UrTypeTag;

/// A review workspace sized the way the C-ABI carves one (`shlosilo_review_ws_len()`),
/// handed to `review::build` as its typed-data tail. The page's own geometry stays inside
/// the crate; a caller only has to provide "at least one review workspace".
fn typed_data_ws() -> Vec<u8> {
    vec![0u8; shlosilo::ffi::c_abi::review_ws_len()]
}

const SPARROW_PSBT: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");
/// A real Sparrow taproot PSBT from the B-3 round trip: 2 P2TR inputs, 2 P2TR
/// outputs. The output-side derivations are under 0x07
/// (`PSBT_OUT_TAP_BIP32_DERIVATION`) - `m/86'/1'/0'/0/3` on the 500 sat output and
/// `m/86'/1'/0'/1/0` on the 398 sat one - and both inputs carry ONLY the
/// input-side 0x16. This is the PSBT whose review showed two `send` lines.
const SPARROW_P2TR_2IN2OUT: &[u8] = include_bytes!("fixtures/sparrow_signet_b3_p2tr_2in2out.psbt");

/// The real Cake legacy request (163 B), reassembled from the two photographed
/// `ur:psbt` frames by the test below — see tests/cake_legacy_p2pkh_real.rs and
/// fixtures/cake_legacy_frames.txt. Its input carries a zero-length
/// NON_WITNESS_UTXO, which is what triggers the `prevout not supplied` warning.
const CAKE_LEGACY_PSBT: &[u8] = &[
    0x70, 0x73, 0x62, 0x74, 0xff, 0x01, 0x00, 0x52, 0x02, 0x00, 0x00, 0x00, 0x01, 0xcc, 0xb8, 0xf0,
    0xa7, 0xd6, 0x9e, 0x63, 0x59, 0xaf, 0xad, 0xbc, 0x0c, 0x01, 0xb6, 0xd9, 0xcc, 0x26, 0xd4, 0xc1,
    0xc8, 0x0f, 0xb4, 0x1d, 0x88, 0xea, 0xed, 0x19, 0x9e, 0x48, 0x03, 0x50, 0xec, 0x01, 0x00, 0x00,
    0x00, 0x00, 0xfd, 0xff, 0xff, 0xff, 0x01, 0xe0, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x16,
    0x00, 0x14, 0xb5, 0xae, 0xa8, 0x03, 0xc4, 0xfc, 0x01, 0xce, 0xed, 0x12, 0xeb, 0x1b, 0x7b, 0x0a,
    0xdf, 0x53, 0xfc, 0xff, 0x90, 0x35, 0x51, 0xe3, 0x0e, 0x00, 0x01, 0xfb, 0x04, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x22, 0x06, 0x02, 0x94, 0xb2, 0x10, 0x02, 0x5b, 0x91, 0x94, 0x62,
    0x44, 0x76, 0x2f, 0x23, 0x2d, 0x2d, 0xa9, 0x23, 0xe1, 0x10, 0xc4, 0x90, 0x2e, 0xcb, 0x73, 0x4a,
    0xb2, 0x81, 0xf4, 0xe0, 0x1c, 0x9e, 0xf8, 0x9f, 0x18, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00,
    0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00,
];

/// B-9: a legacy (P2PKH) PSBT as Bitcoin Core builds it — the spent output is a
/// P2PKH script and the input carries the whole previous transaction (0x00), not a
/// witness UTXO. The operator must still see the fee and the fee rate for these.
const LEGACY_P2PKH_1IN1OUT: &[u8] = include_bytes!("fixtures/core_regtest_p2pkh_1in1out.psbt");

const ARENA: usize = 16 * 1024;
const RECS: usize = 128;

fn lines(view: &review::ReviewView) -> Vec<String> {
    view.lines()
        .iter()
        .map(|l| l.as_str().to_string())
        .collect()
}

#[test]
fn btc_psbt_review_summarizes_real_sparrow_fixture() {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build(
        UrTypeTag::CryptoPsbt,
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("review builds for the Sparrow fixture");

    let l = lines(&view);
    assert_eq!(l[0], "IN 1 / OUT 2", "lines = {l:?}");
    // Fixture oracle (comment in tests/p63_btc_psbt.rs): 1 input of 651157 sat,
    // outputs 1000 + 650087 sat -> fee 70 sat
    //
    // BTC-1 follow-up (external audit 2026-11-19): this input's amount comes from WITNESS_UTXO,
    // which BIP-174 makes the coordinator's declaration - nothing binds it to the outpoint, so the
    // true input total can only be LARGER and the fee can only be higher. The line says so (`>=`)
    // and the risk bit records it, instead of printing an exact-looking number.
    assert_eq!(l[1], "FEE >= 70 SATS", "lines = {l:?}");
    assert_ne!(
        view.flags & review::flag::FEE_UNVERIFIED,
        0,
        "a fee built from declared amounts must set FEE_UNVERIFIED"
    );
    // Layout constraints from the first on-device run (2026-11-05): every line must
    // be self-explanatory -- amounts carry units, the whole view fits on one page, and
    // no bare numbers or header lines duplicating the page title are allowed.
    // Page cap is 12 lines (device layout), and risk lines must precede the body.
    assert!(l.len() <= 12, "must fit on one page (<=12 lines): {l:?}");
    // RBF is an operational property, not a risk: show the state, no warn (fee
    // bumping is normal in modern wallets).
    // Fee rate is an ESTIMATE (an unsigned tx has no witness yet) and carries the
    // `~` so it cannot be read as exact. 1 P2WPKH input + 2 P2WPKH outputs =
    // 44 + 272 + 124 + 124 = 564 WU = 141 vB; 70 sat over that is 0.5 sat/vB.
    assert!(
        l.iter().any(|s| s == "FEE RATE ~0.50 SAT/VB"),
        "estimated fee rate line missing: {l:?}"
    );
    assert!(
        l.iter().any(|s| s == "REPLACEABLE YES"),
        "RBF state must be shown as-is (info line): {l:?}"
    );
    assert!(
        !l.iter().any(|s| s.starts_with("WARN: REPLACEABLE")),
        "RBF must not be a warn (it dilutes real risk warnings): {l:?}"
    );
    assert!(
        !l.iter().any(|s| s == "WARN: HIGH FEE"),
        "a 70 sat fee must not be reported as high: {l:?}"
    );
    // When a value cannot be judged, show it as-is: locktime must appear as an info
    // line with its domain labelled, never swallowed.
    let lt = l
        .iter()
        .find(|s| s.starts_with("LOCKTIME "))
        .unwrap_or_else(|| panic!("locktime value must be shown (operator decides): {l:?}"));
    assert!(
        lt.ends_with(" HEIGHT") || lt.ends_with(" HEIGHT IGNORED"),
        "fixture is a height-type locktime, domain label should be height: {lt}"
    );
    // Risk lines precede the body and must not be pushed below the fold.
    let first_send = l.iter().position(|s| s.starts_with("SEND ")).unwrap();
    if let Some(first_warn) = l.iter().position(|s| s.starts_with("WARN:")) {
        assert!(
            first_warn < first_send,
            "risk lines must precede amount lines: {l:?}"
        );
    }
    assert!(l.iter().any(|s| s == "SEND 1000 SATS"), "lines = {l:?}");
    // Output addresses follow Bitcoin Core encoding rules (P2WPKH on tb1).
    // Shape: a `send <amount> sats` line followed by the address line (long addresses wrap).
    let send_rows: Vec<usize> = l
        .iter()
        .enumerate()
        .filter(|(_, s)| s.starts_with("SEND "))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        send_rows.len(),
        2,
        "both outputs should be external payments: {l:?}"
    );
    for i in send_rows {
        let addr = &l[i + 1];
        assert!(
            addr.starts_with("tb1q") && addr.len() >= 42,
            "recipient address was not rendered: {addr}"
        );
    }
    // Amount and unit share one line (no bare-number lines).
    assert!(
        l.iter().all(|s| s.trim().parse::<u64>().is_err()),
        "no unit-less bare amount lines allowed: {l:?}"
    );

    // The fixture's input nSequence signals RBF (Sparrow enables it by default).
    assert!(
        view.flags & flag::RBF != 0,
        "RBF not flagged, flags = {:#x}",
        view.flags
    );
    // Fee known -> no FEE_UNKNOWN; 70 sat is far below the threshold -> no HIGH_FEE.
    assert_eq!(view.flags & flag::FEE_UNKNOWN, 0);
    assert_eq!(view.flags & flag::HIGH_FEE, 0);
    assert_eq!(view.flags & flag::UNKNOWN_SCRIPT, 0);
    assert_eq!(view.input_count, 1);
    assert_eq!(view.output_count, 2);
}

/// Unknown scripts must degrade to fixed words; script bytes must never be shown as
/// an address.
#[test]
fn btc_unknown_output_script_degrades_to_fixed_words() {
    let mut psbt = SPARROW_PSBT.to_vec();
    // Replace the first output script in place with an equal-length OP_RETURN
    // (6a14 + 20 bytes = 22 bytes): the length is unchanged, so the PSBT stays
    // structurally intact.
    let needle = [0x00u8, 0x14]; // P2WPKH script head
    let pos = psbt
        .windows(2)
        .position(|w| w == needle)
        .expect("P2WPKH script head present");
    psbt[pos] = 0x6a;
    psbt[pos + 1] = 0x14;

    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build(
        UrTypeTag::CryptoPsbt,
        &psbt,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("review still builds");

    let l = lines(&view);
    assert!(
        l.iter().any(|s| s == "ADDRESS UNKNOWN"),
        "OP_RETURN output should degrade to a fixed word: {l:?}"
    );
    assert!(
        view.flags & flag::UNKNOWN_SCRIPT != 0,
        "UNKNOWN_SCRIPT not flagged"
    );
}

/// Without witness_utxo the fee is only a lower bound -- it must say unknown
/// explicitly instead of printing some number.
#[test]
fn btc_missing_utxo_makes_the_review_refuse() {
    // A request whose input carries no prevout cannot be signed, so the review
    // must not present it for confirmation (product rule: never ask the operator
    // to authorise the impossible). It refuses with the dedicated code, which the
    // platform renders as "request input data missing".
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let err = review::build(
        UrTypeTag::CryptoPsbt,
        CAKE_LEGACY_PSBT,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .err()
    .expect("review must refuse a request it cannot sign");
    assert_eq!(err.kind, ShlosiloErrorKind::PrevoutMissing);
}

#[cfg(feature = "chain-eth")]
#[test]
fn eth_transaction_review_renders_eip55_destination() {
    let ur = shlosilo::ur::ur_decode::decode(ETH_SIGN_REQUEST_URI).expect("ur decode");
    let payload = ur.as_ref();
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build(
        UrTypeTag::EthSignRequest,
        payload,
        Network::EthereumMainnet,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("eth review builds");

    // T1-07 (2026-11-19 audit, closed 2026-11-20): this used to assert only `0x` + length 42, so a
    // completely different destination - or even non-hex characters - passed. The whole rendered view is
    // pinned now, item by item.
    //
    // Scope note, stated so nobody over-reads this pin: the fixture's destination is 20 x 0x22, which has
    // no hex letters, so this test cannot exercise the EIP-55 CASING. That is covered by
    // tests/eth_address_and_chain_pins.rs against the four official EIP-55 vectors plus an independent
    // recomputation; what this test adds is that the address, chain, value and gas limit reaching the
    // screen are the ones in the transaction.
    let l = lines(&view);
    assert_eq!(
        l,
        vec![
            "ETH SEND REQUEST".to_string(),
            "CHAIN 1 ethereum mainnet".to_string(),
            "TO:".to_string(),
            "0x2222222222222222222222222222222222222222".to_string(),
            // Every amount line states its unit — a bare number next to a `wei` line
            // is the mixed-unit screen that gets misread.
            "VALUE 999 WEI".to_string(),
            "GAS LIMIT 21000".to_string(),
            // EIP-1559 dual fee: the operator authorizes a maximum, so it is on the
            // screen (wei, unconverted).
            "MAX FEE 2000000000 WEI".to_string(),
            "PRIORITY FEE 1000000000 WEI".to_string(),
            // …and the ceiling that follows from them: gas_limit × max_fee + value.
            "MAX COST 42000000000999 WEI".to_string(),
            "DATA: NONE".to_string(),
        ],
        "rendered ETH review view changed: {l:?}"
    );
}

/// Non-review types (XMR / unknown) must be rejected rather than yielding an empty
/// view to confirm blindly.
#[test]
fn unsupported_types_are_rejected() {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    for tag in [
        UrTypeTag::XmrTxUnsigned,
        UrTypeTag::XmrOutput,
        UrTypeTag::Unknown,
    ] {
        let r = review::build(
            tag,
            &[0u8; 8],
            Network::BitcoinMainnet,
            None,
            &mut arena,
            &mut recs,
            &mut typed_data_ws(),
        );
        assert!(r.is_err(), "{tag:?} must not have a review view");
    }
}

// --------------------- FFI surface (the path the platform layer actually calls) ---------------------

/// The pagination contract the carrier depends on, pinned through the FFI (that is
/// what the C host calls, not the Rust API):
///  - `shlosilo_review_open_ffi` reports a glue mask (line `i` must not open a page),
///  - `shlosilo_review_page_count` / `_page_span` turn (count, mask, rows) into the
///    page geometry,
///  - and no page ever *starts* on a glued line.
///
/// The real-device defect this exists for (2026-11-25): page 1 ended on `spender` and
/// its address was the first line of page 2, so the operator could confirm an amount
/// they had never seen next to its label.
///
/// `chain-eth`-gated: the fixture is the EVM request (the view with label/value pairs
/// to glue); a build without that switch has no EVM review surface to page.
#[cfg(feature = "chain-eth")]
#[test]
fn review_ffi_reports_a_glue_mask_and_pages_with_it() {
    use common::rng_ffi::{ReviewContext, ReviewHandle};
    use core::ffi::c_uint;
    use shlosilo::ffi::c_abi;
    use shlosilo::ffi::rng_source::shlosilo_review_handle_ws_len;
    use shlosilo::rng::identity::SessionIdentity;
    use shlosilo::types::key_session::KeySession;

    let decoded = shlosilo::ur::ur_decode::decode(ETH_SIGN_REQUEST_URI).expect("ur decode");
    let payload = decoded.as_ref().to_vec();
    let session = KeySession::from_entropy(&[0x11; 16], b"").expect("real review KeySession");
    let context = ReviewContext::new("eth-sign-request", 1, 255, 1, None);
    let need = unsafe { shlosilo_review_handle_ws_len(context.type_name().as_ptr()) };
    assert!(need > 0, "ETH review must have a handle workspace");
    // ReviewHandle allocates zeroed, 16-byte-aligned storage from the same
    // runtime query and keeps the session/request/workspace live until close.
    let mut review =
        ReviewHandle::open(&session, &payload, &context, SessionIdentity([0x41; 32]), 0)
            .expect("review open must build");
    let count = review.count();
    let mask = review.break_mask();
    assert!(count > 0);
    assert_ne!(mask, 0, "the ETH view has label/value pairs to glue");

    // Walk the pages the way the host does and assert nothing glued opens a page.
    let page_lines: c_uint = 12;
    let pages = c_abi::shlosilo_review_page_count(count, mask, page_lines);
    assert!(pages >= 1);
    let mut covered = 0u32;
    for page in 0..pages {
        let mut first: c_uint = 0;
        let mut len: c_uint = 0;
        let rc = unsafe {
            c_abi::shlosilo_review_page_span(count, mask, page_lines, page, &mut first, &mut len)
        };
        assert_eq!(rc, 0);
        assert!(len > 0, "page {page} must not be empty");
        if first > 0 {
            assert_eq!(
                (mask >> first) & 1,
                0,
                "page {page} starts on line {first}, which is glued to the line above"
            );
        }
        covered += len;
    }
    assert_eq!(
        covered, count,
        "the pages must cover every line exactly once"
    );
    assert_eq!(review.close(), 0, "review handle closes");
}

#[test]
fn review_ffi_packs_lines_and_meta() {
    use common::rng_ffi::{AlignedWorkspace, ReviewContext, ReviewHandle};
    use core::ffi::c_uint;
    use shlosilo::ffi::rng_source::{
        shlosilo_review_close_ffi, shlosilo_review_handle_ws_len, shlosilo_review_open_ffi,
        ShlosiloSigningRequestContext,
    };
    use shlosilo::rng::identity::SessionIdentity;
    use shlosilo::types::key_session::KeySession;

    let session = KeySession::from_entropy(&[0x11; 16], b"").expect("real review KeySession");
    let context = ReviewContext::new("crypto-psbt", 1, 255, 1, None);
    let need = unsafe { shlosilo_review_handle_ws_len(context.type_name().as_ptr()) } as usize;
    assert!(
        need >= 16 * 1024,
        "ws budget should include the 16KiB arena"
    );

    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let expected = review::build(
        UrTypeTag::CryptoPsbt,
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("the Rust BTC review builds");
    // ReviewHandle uses the runtime handle-workspace query, zero-initialized
    // 16-byte-aligned storage, and keeps all borrowed inputs live until close.
    let mut review = ReviewHandle::open(
        &session,
        SPARROW_PSBT,
        &context,
        SessionIdentity([0x42; 32]),
        0,
    )
    .expect("review open must build");

    // NUL-separated blob: the number of split entries must equal count.
    let blob = review.lines();
    let parts: Vec<&[u8]> = blob.split(|b| *b == 0).filter(|s| !s.is_empty()).collect();
    assert_eq!(
        parts.len(),
        review.count() as usize,
        "line count does not match the blob"
    );
    let actual: Vec<String> = parts
        .iter()
        .map(|part| String::from_utf8((*part).to_vec()).expect("FFI lines are UTF-8"))
        .collect();
    assert_eq!(
        actual,
        lines(&expected),
        "FFI lines must match the Rust view"
    );
    let expected_used: usize = expected
        .lines()
        .iter()
        .map(|line| line.as_str().len() + 1)
        .sum();
    assert_eq!(
        review.used() as usize,
        expected_used,
        "used must equal the exact NUL-separated line length"
    );
    assert_eq!(review.count() as usize, expected.lines().len());
    assert_eq!(review.flags() as u16, expected.flags);
    assert_eq!(
        review.in_out(),
        ((u32::from(expected.input_count) << 16) | u32::from(expected.output_count))
    );
    assert_eq!(review.break_mask(), expected.break_mask());
    assert_eq!(&parts[0], b"IN 1 / OUT 2");
    assert_eq!(review.in_out() >> 16, 1, "input count");
    assert_eq!(review.in_out() & 0xffff, 2, "output count");
    assert!(
        review.flags() & u32::from(flag::RBF) != 0,
        "flags should carry RBF"
    );

    // Reuse the successful metadata as the refusal sentinel, then prove the
    // entry zeroes all four outputs and publishes no partial line bytes.
    let mut used = review.used();
    let mut count = review.count();
    let mut flags = review.flags();
    let mut in_out = review.in_out();
    assert_eq!(review.close(), 0, "review handle closes");

    let ffi_context = ShlosiloSigningRequestContext {
        type_tag: context.type_name().as_ptr().cast::<u8>(),
        type_tag_len: context.type_name().to_bytes().len() as c_uint,
        network_fallback: context.network_fallback,
        tail_view: context.tail_view,
        key_source_id: context.key_source_id,
        account_id: core::ptr::null(),
    };
    let mut workspace = AlignedWorkspace::new(need);
    assert_eq!(
        workspace.as_slice().as_ptr() as usize % 8,
        0,
        "review workspace must satisfy the handle alignment contract"
    );
    let mut small = [0u8; 8];
    let mut review_slot = core::ptr::null_mut();
    let session_id = SessionIdentity([0x42; 32]);
    let rc = unsafe {
        shlosilo_review_open_ffi(
            &session,
            SPARROW_PSBT.as_ptr(),
            SPARROW_PSBT.len() as c_uint,
            &ffi_context,
            session_id.0.as_ptr(),
            0,
            workspace.as_mut_slice().as_mut_ptr(),
            need as c_uint,
            small.as_mut_ptr(),
            small.len() as c_uint,
            &mut used,
            &mut count,
            &mut flags,
            &mut in_out,
            core::ptr::null_mut(),
            &mut review_slot,
        )
    };
    if !review_slot.is_null() {
        // Close an unexpected success before asserting the refusal contract.
        let _ = unsafe { shlosilo_review_close_ffi(&mut review_slot) };
    }
    assert!(
        review_slot.is_null(),
        "refused open must not publish a handle"
    );
    // T1-06 (2026-11-19 audit, closed 2026-11-20): the failing call reused the out-params from the
    // successful one, which is the best possible setup for catching a stale value - and then nothing was
    // read. The entry zeroes all four up front (write_actual_len(.., 0) in the prologue), so a refusal
    // must come back with the capacity code and four zeros.
    assert_eq!(
        rc,
        shlosilo::error::ShlosiloErrorCode::BufferTooSmall as i32,
        "insufficient line buffer must fail with the capacity code"
    );
    assert_eq!(used, 0, "used must be zero after a refused call");
    assert_eq!(count, 0, "count must be zero after a refused call");
    assert_eq!(flags, 0, "flags must be zero after a refused call");
    assert_eq!(in_out, 0, "in_out must be zero after a refused call");
    assert!(
        small.iter().all(|&b| b == 0),
        "a refused call must not write partial line bytes"
    );
}

#[test]
fn review_ffi_rejects_xmr_types() {
    use core::ffi::c_uint;
    use shlosilo::ffi::c_abi;
    use std::ffi::CString;

    let ws_need = c_abi::shlosilo_review_ws_len() as usize;
    let mut ws = vec![0u8; ws_need];
    let mut lines = [0u8; c_abi::REVIEW_LINES_BUF];
    let (mut used, mut count, mut flags, mut in_out): (c_uint, c_uint, c_uint, c_uint) =
        (0, 0, 0, 0);
    for name in ["xmr-txunsigned", "xmr-output"] {
        let ty = CString::new(name).unwrap();
        let rc = unsafe {
            c_abi::shlosilo_review_ffi(
                ty.as_ptr(),
                [0u8; 8].as_ptr(),
                8,
                0,
                core::ptr::null(),
                ws.as_mut_ptr(),
                ws.len() as c_uint,
                lines.as_mut_ptr(),
                lines.len() as c_uint,
                &mut used,
                &mut count,
                &mut flags,
                &mut in_out,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        assert_ne!(
            rc, 0,
            "{name} must not have a review view (XMR uses the original flow)"
        );
    }
}

/// The network comes from the PSBT's own derived coin type: even when the caller says
/// mainnet, the signet fixture's recipient address must render as tb1… (otherwise an
/// operator checking against mainnet prefixes would misjudge it).
#[test]
fn network_follows_the_psbt_coin_type_not_the_caller() {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build(
        UrTypeTag::CryptoPsbt,
        SPARROW_PSBT,
        Network::BitcoinMainnet, // deliberately wrong
        None,
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("review builds");
    let l = lines(&view);
    let addr = l
        .iter()
        .find(|s| s.starts_with("tb1") || s.starts_with("bc1"))
        .expect("address line");
    assert!(
        addr.starts_with("tb1q"),
        "coin type 1 should override the caller's mainnet: {addr}"
    );
}

/// Change detection: with our fingerprint supplied (fixture master fingerprint =
/// f3b9960b, see the BIP32_DERIVATION comment in tests/p63_btc_psbt.rs), an output
/// returning to our own wallet must be labelled `change`, not `send` like a payment.
/// This pins the semantic defect seen on the first on-device run (both outputs showed
/// `to:`).
#[test]
fn change_output_is_labelled_when_our_fingerprint_is_known() {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build(
        UrTypeTag::CryptoPsbt,
        SPARROW_PSBT,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("review builds");
    let l = lines(&view);
    assert!(
        l.iter().any(|s| s.starts_with("CHANGE ")),
        "change must be labelled when our fingerprint is known: {l:?}"
    );
    assert!(
        l.iter().any(|s| s.starts_with("SEND ")),
        "payment output should still be labelled send: {l:?}"
    );
}

/// Taproot outputs record their derivation under 0x07 (`PSBT_OUT_TAP_BIP32_
/// DERIVATION`), not under the segwit 0x02 and not under the input-side 0x16. A
/// review that only reads 0x02 shows both outputs of this real PSBT as payments.
#[test]
fn taproot_outputs_are_labelled_from_the_output_tap_derivation() {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build(
        UrTypeTag::CryptoPsbt,
        SPARROW_P2TR_2IN2OUT,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("review builds for the real taproot fixture");
    let l = lines(&view);

    // m/86'/1'/0'/1/0 - chain index 1 = change
    assert!(
        l.iter().any(|s| s == "CHANGE 398 SATS"),
        "taproot change must be labelled change: {l:?}"
    );
    // m/86'/1'/0'/0/3 - chain index 0, our own receive address: a self-payment,
    // which is neither a payment to a stranger nor change
    assert!(
        l.iter().any(|s| s == "TO YOU 500 SATS"),
        "our own receive output must read to you: {l:?}"
    );
    assert!(
        !l.iter().any(|s| s.starts_with("SEND ")),
        "nothing in this PSBT leaves the wallet: {l:?}"
    );
    // both outputs are P2TR, so both addresses are bech32m
    assert_eq!(
        l.iter().filter(|s| s.starts_with("tb1p")).count(),
        2,
        "both outputs must render as bech32m: {l:?}"
    );
}

/// Taproot's 0x00 sighash byte is SIGHASH_DEFAULT, i.e. ALL. Flagging it would put
/// `warn: sighash not all` on every taproot PSBT - a false alarm that costs the
/// operator's attention for nothing.
#[test]
fn taproot_default_sighash_is_not_a_warning() {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build(
        UrTypeTag::CryptoPsbt,
        SPARROW_P2TR_2IN2OUT,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("review builds");
    let l = lines(&view);
    assert!(
        !l.iter().any(|s| s.contains("SIGHASH")),
        "SIGHASH_DEFAULT must not be flagged: {l:?}"
    );

    // ... but a genuine non-ALL sighash still warns: flip both inputs' 0x03 record
    // to SIGHASH_NONE (0x02) in a copy of the same real fixture.
    let mut patched = SPARROW_P2TR_2IN2OUT.to_vec();
    let mut hits = 0;
    for i in 0..patched.len().saturating_sub(6) {
        if patched[i..i + 4] == [0x03, 0x04, 0x00, 0x00] && patched[i + 4..i + 6] == [0x00, 0x00] {
            patched[i + 2] = 0x02; // value = 0x02 = SIGHASH_NONE
            hits += 1;
        }
    }
    assert_eq!(hits, 2, "expected to patch both inputs' sighash records");
    let mut arena2 = [0u8; ARENA];
    let mut recs2 = [KvRec::EMPTY; RECS];
    let view2 = review::build(
        UrTypeTag::CryptoPsbt,
        &patched,
        Network::BitcoinTestnet,
        Some(&SPARROW_MFP),
        &mut arena2,
        &mut recs2,
        &mut typed_data_ws(),
    )
    .expect("review builds for the patched copy");
    assert!(
        lines(&view2).iter().any(|s| s.contains("SIGHASH")),
        "SIGHASH_NONE must still be flagged: {:?}",
        lines(&view2)
    );
}

/// A taproot-only PSBT puts its derivation paths under 0x16, so network inference
/// must read them: with the caller saying mainnet and the PSBT's coin type saying
/// 1, the addresses still have to render as signet.
#[test]
fn taproot_psbt_network_comes_from_the_tap_derivation() {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build(
        UrTypeTag::CryptoPsbt,
        SPARROW_P2TR_2IN2OUT,
        Network::BitcoinMainnet, // deliberately wrong: the PSBT is signet
        None,
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("review builds");
    let l = lines(&view);
    assert!(
        l.iter().any(|s| s.starts_with("tb1p")),
        "P2TR address must follow the PSBT coin type, not the caller: {l:?}"
    );
    assert!(
        !l.iter().any(|s| s.starts_with("bc1")),
        "no mainnet prefix may leak into a signet PSBT: {l:?}"
    );
}

/// The fee rate is shown with one decimal always. Three real transactions calibrate
/// it: the signet 2-in/2-out P2TR spend (105 sat / 860 WU), the mainnet 1-in/1-out
/// P2TR spend (55 / 446) and the mainnet 1-in/2-out P2SH-P2WPKH spend (218 / 664).
/// The last one printed "~1" before this pin existed: 1.317 sat/vB truncated to an
/// integer reads as a fifth of the real rate.
#[test]
fn fee_rate_is_reported_with_two_decimals_and_matches_on_chain_values() {
    // (fee sats, estimated weight units, expected text). Weights use the model's
    // base overhead of 42 WU (10.5 vB: 10 base bytes + segwit marker/flag), so the
    // numbers are what the review page would print for those real transactions.
    // (fee, estimated weight units, expected text). Weights follow the model:
    // base 42 WU, P2TR input 230, P2SH-P2WPKH input 363, P2WPKH output 124, P2SH
    // output 128, P2WPKH input 271. ECDSA is modelled at 71 bytes (low-S), which is
    // what makes the last two rows agree with Sparrow's post-signing numbers.
    let cases: [(u64, u32, &str); 6] = [
        (105, 846, "0.50"), // signet 2-in/2-out P2TR (chain 0.495)
        (55, 444, "0.50"),  // mainnet 1-in/1-out P2TR (chain 0.495)
        (218, 657, "1.33"), // mainnet 1-in/2-out P2SH-P2WPKH (chain 1.317)
        (192, 657, "1.17"), // operator run: Sparrow 1.17
        (287, 657, "1.75"), // operator run: Sparrow 1.75 (33 WU = 287*400/4.75…)
        // Real mainnet legacy spend, 2026-11-14 (B-9 acceptance):
        // txid 3c780516…941d98, 1 P2PKH input (592 WU) + 1 P2WPKH output (124 WU),
        // no witness section anywhere → base 40 WU; chain weight = 756, vsize = 189,
        // fee 752 → 752/189 = 3.9788. The single case that pins "no marker/flag for
        // an all-legacy spend" and "a legacy signature byte costs 4 WU".
        (752, 756, "3.98"),
    ];
    for (fee, wu, expected) in cases {
        let hundredths = review::fee_rate_hundredths(fee, wu);
        let text = std::format!("{}.{:02}", hundredths / 100, hundredths % 100);
        assert_eq!(text, expected, "fee {fee} over {wu} WU");
    }
    // a zero-weight estimate must not divide by zero
    assert_eq!(review::fee_rate_hundredths(100, 0), 0);
}

/// locktime domain split (500M threshold).
///
/// Product rule (2026-11-05): values that cannot be judged are shown to the operator
/// as-is; never filter them on the operator's behalf. Height type (the usual
/// anti-sniping case) versus timestamp type only decides **which domain to label**,
/// not whether the line is displayed.
#[test]
fn locktime_domain_splits_at_the_consensus_threshold() {
    use review::LocktimeDomain;
    assert_eq!(review::locktime_domain(870_123), LocktimeDomain::Height);
    assert_eq!(review::locktime_domain(499_999_999), LocktimeDomain::Height);
    assert_eq!(review::locktime_domain(500_000_000), LocktimeDomain::Time);
    assert_eq!(review::locktime_domain(1_900_000_000), LocktimeDomain::Time);
}

/// B-9: a legacy P2PKH spend reviews like any other BTC request — fee, recipient
/// and fee rate all come from the NON_WITNESS_UTXO (0x00) field.
#[test]
fn btc_legacy_p2pkh_review_shows_fee_and_rate() {
    let mut arena = [0u8; ARENA];
    let mut recs = [KvRec::EMPTY; RECS];
    let view = review::build(
        UrTypeTag::CryptoPsbt,
        LEGACY_P2PKH_1IN1OUT,
        Network::BitcoinTestnet,
        None,
        &mut arena,
        &mut recs,
        &mut typed_data_ws(),
    )
    .expect("review builds for a legacy P2PKH PSBT");

    let l = lines(&view);
    assert_eq!(l[0], "IN 1 / OUT 1", "lines = {l:?}");
    // regtest fixture: 50,000,000 sat in, 49,990,000 sat out -> fee 10,000 sat
    //
    // Control for the line above: this input carries NON_WITNESS_UTXO, whose transaction is hashed
    // against the outpoint, so the amount is VERIFIED and the fee stays an exact figure with no
    // risk bit. Without this pair, "always print >=" would pass the test above unnoticed.
    assert_eq!(l[1], "FEE 10000 SATS", "lines = {l:?}");
    assert_eq!(
        view.flags & review::flag::FEE_UNVERIFIED,
        0,
        "a fee built from outpoint-verified amounts must not be marked unverified"
    );
    // Recipient is the P2PKH address of m/84'/1'/0'/0/1 (base58check, testnet
    // version byte) — the script type we could not sign before B-9.
    let joined = l.join("\n");
    assert!(
        joined.contains("mutD9G5aGKvbLXTPmrPEAK72LUhcwP6hiM"),
        "recipient address must render: {l:?}"
    );
    // A priced input lets the estimated fee rate appear; without the 0x00 read the
    // line would silently disappear.
    // Exact line: the regtest fixture is 1 P2PKH in (592 WU) + 1 P2PKH out (136 WU)
    // over a base of 40 WU (no witness section) = 768 WU; 400*10000/768 = 5208
    // hundredths. A marker/flag charge or a 588-WU input would move this line.
    assert!(
        l.iter().any(|line| line == "FEE RATE ~52.08 SAT/VB"),
        "legacy fee rate must price the legacy weights: {l:?}"
    );
}
