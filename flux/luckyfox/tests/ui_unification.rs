//! Real carrier-path receipts for LuckyFox's Unified review pages.
//!
//! These tests drive `shlosilo-flux-luckyfox --dump-pages`; they do not call a forms
//! review builder. The BTC request is the real Sparrow fixture, framed through the
//! production UR multipart encoder, and the ETH request is the shared smoke fixture.

#[allow(unexpected_cfgs)] // The shared root module is feature-gated by the root crate.
#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/common/eth_lab.rs"]
#[allow(dead_code, clippy::duplicate_mod)]
mod eth_lab;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use common::SPARROW_FOREIGN_ADDRESS;
use eth_lab::{
    typed_data_permit_doc, typed_data_physical_boundary_doc,
    typed_data_physical_boundary_doc_with_value_len, typed_data_request, typed_data_two_field_doc,
    ETH_SIGN_REQUEST_URI,
};
use shlosilo::ur::ur_multipart::UrMultipartEncoder;

const ROWS_PER_PAGE: usize = 6;
const BODY_ROWS_MAX: usize = 11;
const UNIFIED_REVIEW_ROWS_ERROR: &str = "misconfigured: Unified review requires --rows 6";
const SPARROW_PSBT: &[u8] = include_bytes!("../../../tests/fixtures/sparrow_signet_12k.psbt");
/// BIP-39 seed for entropy `f284fb6c…b22916`, empty passphrase; master fingerprint `f3b9960b`.
const SPARROW_SEED_HEX: &str = "d25e113e8f7be9936d67de81eb4d4bb94788b48b39f815f48f79dc029feddc918d07f5ac8ffbfb86514c4a0824ad187c5f6fc8b7c43b29356380aaeabc0267dc";

/// Destination in the shared `ETH_SIGN_REQUEST_URI` EIP-1559 transfer fixture.
const ETH_DESTINATION: &str = "0x2222222222222222222222222222222222222222";

struct TempRequest {
    path: PathBuf,
}

impl TempRequest {
    fn new(label: &str, contents: String) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "shlosilo-luckyfox-ui-unification-{label}-{}-{nonce}.txt",
            std::process::id()
        ));
        fs::write(&path, contents).expect("write the temporary request");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRequest {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Debug)]
struct DumpPage {
    number: usize,
    total: usize,
    rows: Vec<String>,
    foot1: String,
    foot2: String,
}

fn btc_request() -> TempRequest {
    assert_eq!(
        SPARROW_PSBT.len(),
        12_437,
        "the documented Sparrow fixture must not be replaced silently"
    );
    let mut encoder =
        UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
            "crypto-psbt",
            SPARROW_PSBT,
            200,
        )
        .expect("crypto-psbt encoder");
    let fragments = encoder.fragment_count();
    assert!(
        fragments > 1,
        "the 12 KiB PSBT must exercise multipart framing"
    );
    let mut text = String::new();
    for _ in 0..fragments {
        let frame = encoder.next_frame().expect("crypto-psbt frame");
        assert!(frame.starts_with("ur:crypto-psbt/"));
        text.push_str(&frame);
        text.push('\n');
    }
    TempRequest::new("btc", text)
}

fn eth_request() -> TempRequest {
    TempRequest::new("eth", format!("{ETH_SIGN_REQUEST_URI}\n"))
}

fn typed_data_request_fixture(label: &str, json: &str) -> TempRequest {
    let payload = typed_data_request(json);
    let mut encoder =
        UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
            "eth-sign-request",
            &payload,
            200,
        )
        .expect("eth-sign-request encoder");
    let fragments = encoder.fragment_count();
    assert!(
        fragments > 1,
        "the typed-data fixture must exercise multipart framing"
    );
    let mut text = String::new();
    for _ in 0..fragments {
        let frame = encoder.next_frame().expect("eth-sign-request frame");
        assert!(frame.starts_with("ur:eth-sign-request/"));
        text.push_str(&frame);
        text.push('\n');
    }
    TempRequest::new(label, text)
}

fn run_dump_pages_with_rows(
    request: &Path,
    network: &str,
    mfp: Option<&str>,
    rows: usize,
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_shlosilo-flux-luckyfox"));
    command
        .arg("--dump-pages")
        .arg("--in")
        .arg(request)
        .arg("--rows")
        .arg(rows.to_string())
        .arg("--network")
        .arg(network)
        .arg("--seed-hex")
        .arg(SPARROW_SEED_HEX);
    if let Some(mfp) = mfp {
        command.arg("--mfp").arg(mfp);
    }
    command.output().expect("run the real LuckyFox binary")
}

fn run_dump_pages(request: &Path, network: &str, mfp: Option<&str>) -> Output {
    run_dump_pages_with_rows(request, network, mfp, ROWS_PER_PAGE)
}

fn successful_pages(output: &Output) -> Vec<DumpPage> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "--dump-pages failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("page overflow") && !stderr.contains("page overflow"),
        "the review overflowed the carrier body\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains("dump-pages: done"),
        "the dump did not reach its successful end marker\nstderr:\n{stderr}"
    );
    parse_pages(&stdout)
}

fn parse_pages(stdout: &str) -> Vec<DumpPage> {
    let mut pages = Vec::new();
    for block in stdout.trim_end().split("\n\n") {
        let mut lines = block.lines();
        let header = lines.next().expect("page header");
        let header = header.strip_prefix("PAGE ").expect("PAGE header");
        let (numbers, rows_suffix) = header
            .split_once(" (rows=")
            .expect("page header names its row budget");
        assert_eq!(rows_suffix, "6)", "unexpected row budget: {header}");
        let (number, total) = numbers.split_once('/').expect("page n/m");
        let number = number.parse::<usize>().expect("page number");
        let total = total.parse::<usize>().expect("page total");

        let mut rows = Vec::new();
        let mut foot1 = None;
        let mut foot2 = None;
        for line in lines {
            if let Some(text) = line.strip_prefix("FOOT1|") {
                assert!(foot1.is_none(), "duplicate FOOT1");
                assert!(foot2.is_none(), "FOOT1 must precede FOOT2");
                foot1 = Some(text.to_owned());
            } else if let Some(text) = line.strip_prefix("FOOT2|") {
                assert!(foot2.is_none(), "duplicate FOOT2");
                assert!(foot1.is_some(), "FOOT2 must follow FOOT1");
                foot2 = Some(text.to_owned());
            } else if let Some((prefix, text)) = line.split_once('|') {
                assert!(foot1.is_none(), "body row after FOOT1: {line:?}");
                assert_eq!(prefix.len(), 3, "unexpected row prefix: {line:?}");
                assert!(
                    prefix.bytes().all(|byte| byte.is_ascii_digit()),
                    "unexpected row prefix: {line:?}"
                );
                let row_number = prefix.parse::<usize>().expect("numeric row prefix");
                assert_eq!(
                    row_number,
                    rows.len(),
                    "body row numbers must be contiguous from 000: {line:?}"
                );
                rows.push(text.to_owned());
            } else {
                panic!("unexpected dump line: {line:?}");
            }
        }
        pages.push(DumpPage {
            number,
            total,
            rows,
            foot1: foot1.expect("FOOT1 row"),
            foot2: foot2.expect("FOOT2 row"),
        });
    }

    assert!(!pages.is_empty(), "no pages were printed:\n{stdout}");
    for (index, page) in pages.iter().enumerate() {
        assert_eq!(page.number, index + 1, "page order: {pages:#?}");
        assert_eq!(page.total, pages.len(), "page total: {pages:#?}");
    }
    pages
}

fn assert_two_footer_layout(pages: &[DumpPage]) {
    for page in pages {
        assert!(
            page.rows.len() <= BODY_ROWS_MAX,
            "page {} used {} body rows:\n{page:#?}",
            page.number,
            page.rows.len()
        );
        if page.total == 1 {
            assert_eq!(page.foot1, "                  1/1");
            assert_eq!(page.foot2, "HOLD K1 HOME");
            continue;
        }
        let expected_status = if page.number == page.total {
            "K1 BACK BOTH SIGN"
        } else {
            "K1 BACK K2 NEXT"
        };
        assert_eq!(
            page.foot1, expected_status,
            "page {} footer action: {page:#?}",
            page.number
        );
        let expected_foot2 = format!("HOLD K1 HOME      {}/{}", page.number, page.total);
        assert_eq!(
            page.foot2, expected_foot2,
            "page {} footer status: {page:#?}",
            page.number
        );
        assert_eq!(page.foot2.chars().count(), 21);
    }
}

fn assert_unified_page_receipt(pages: &[DumpPage], title: &str, body_rows: &[usize]) {
    assert_eq!(
        pages.len(),
        body_rows.len(),
        "Unified receipt page count drifted: {pages:#?}"
    );
    for (page, expected_rows) in pages.iter().zip(body_rows) {
        assert_eq!(page.rows[0], title, "page {} title: {page:#?}", page.number);
        assert_eq!(
            page.rows.len() - 1,
            *expected_rows,
            "page {} body rows: {page:#?}",
            page.number
        );
        assert!(
            page.rows.iter().all(|row| {
                row.as_str() != "DETAILS ON PAGE 2"
                    && row.as_str() != "DETAILS FOLLOW"
                    && !row.contains("MORE IN DETAILS")
            }),
            "Unified relies on the footer, not a details pointer: {page:#?}"
        );
    }
}

fn first_page_body(pages: &[DumpPage]) -> Vec<String> {
    pages[0].rows[1..].to_vec()
}

/// Consume exactly the wrapped rows that reconstruct `expected`, without using the
/// production view to compute the expectation.
fn take_wrapped_value(rows: &[String], expected: &str) -> usize {
    let mut value = String::new();
    for (index, row) in rows.iter().enumerate() {
        value.push_str(row);
        assert!(
            expected.starts_with(&value),
            "wrapped value diverged from the fixture oracle: expected {expected:?}, got {value:?}"
        );
        if value == expected {
            return index + 1;
        }
    }
    panic!("the dump ended before the complete destination {expected:?}: {rows:#?}")
}

#[test]
fn luckyfox_shell_config_constructors_all_select_unified() {
    // Source-face tripwire: runtime page tests cannot see a constructor that a future
    // mode adds but never exercises. There are four production constructors today:
    // review, retained-session product review, dump-pages, and dump-frames.
    let source = include_str!("../src/main.rs");
    let constructors = source.matches("ShellConfig {").count();
    let review_styles = source.matches("review_style:").count();
    let unified = source.matches("review_style: ReviewStyle::Unified").count();
    assert_eq!(
        constructors, 4,
        "LuckyFox ShellConfig constructor count changed"
    );
    assert_eq!(
        review_styles, constructors,
        "a ShellConfig has no review style"
    );
    assert_eq!(
        unified, constructors,
        "a LuckyFox ShellConfig is not Unified"
    );
}

#[test]
fn luckyfox_dump_pages_rejects_non_six_unified_row_budgets_before_review() {
    let request = eth_request();
    for rows in [5, BODY_ROWS_MAX] {
        let output = run_dump_pages_with_rows(request.path(), "mainnet", None, rows);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(1),
            "--rows {rows} must exit 1\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert_eq!(
            stderr.lines().collect::<Vec<_>>(),
            [UNIFIED_REVIEW_ROWS_ERROR],
            "--rows {rows} must fail before review setup\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.is_empty(),
            "--rows {rows} printed a review page before refusing the row budget:\n{stdout}"
        );
        assert!(
            !stderr.contains("artifact"),
            "--rows {rows} reached signing before refusing the row budget:\n{stderr}"
        );
    }
}

#[test]
fn luckyfox_dump_pages_uses_unified_btc_review_and_two_footers() {
    let request = btc_request();
    let output = run_dump_pages(request.path(), "testnet", Some("f3b9960b"));
    let pages = successful_pages(&output);
    assert_two_footer_layout(&pages);
    assert_unified_page_receipt(&pages, "BITCOIN", &[8, 9, 5]);

    let summary = first_page_body(&pages);
    assert_eq!(
        &summary[..8],
        [
            "IN 1 / OUT 2",
            "INPUTS INTERNAL 1",
            "EXTERNAL 0",
            "UNVERIFIED 0",
            "PRESIGNED 0",
            "ACCOUNT M/84'/1'/0'",
            "SEND 1000 SATS",
            "FEE 70 SATS",
        ],
        "summary: {summary:#?}"
    );
    let destination_page = &pages[1].rows[1..];
    assert_eq!(destination_page[0], "TO:", "summary: {destination_page:#?}");
    let destination_rows = take_wrapped_value(&destination_page[1..], SPARROW_FOREIGN_ADDRESS);
    let after_destination = &destination_page[1 + destination_rows..];
    assert_eq!(
        after_destination[0], "CHANGE 650087 SATS",
        "summary: {destination_page:#?}"
    );
}

#[test]
fn luckyfox_dump_pages_uses_unified_eth_review_and_two_footers() {
    let request = eth_request();
    let output = run_dump_pages(request.path(), "mainnet", None);
    let pages = successful_pages(&output);
    assert_two_footer_layout(&pages);
    let summary = first_page_body(&pages);
    assert_eq!(
        summary.get(2).map(String::as_str),
        Some("NONCE 0"),
        "LuckyFox must render the real fixture nonce immediately after CHAIN: {summary:#?}"
    );
    assert_unified_page_receipt(&pages, "ETHEREUM", &[10, 6]);
    assert_eq!(summary[0], "CHAIN 1 ETHEREUM", "summary: {summary:#?}");
    assert_eq!(summary[1], "MAINNET", "summary: {summary:#?}");
    assert_eq!(summary[3], "CALL 1", "summary: {summary:#?}");
    assert_eq!(summary[4], "VALUE 999 WEI", "summary: {summary:#?}");
    assert_eq!(summary[5], "MAX COST", "summary: {summary:#?}");
    assert_eq!(summary[6], "42000000000999 WEI", "summary: {summary:#?}");
    assert_eq!(summary[7], "TO:", "summary: {summary:#?}");
    let destination_rows = take_wrapped_value(&summary[8..], ETH_DESTINATION);
    assert_eq!(
        summary.len(),
        8 + destination_rows,
        "the added nonce must move details to page two without splitting the destination: {summary:#?}"
    );
    assert_eq!(
        pages[1].rows[1], "GAS LIMIT 21000",
        "details must begin on page two: {:#?}",
        pages[1]
    );
}

fn assert_typed_data_dump_pages(output: &Output) {
    let pages = successful_pages(output);
    assert_two_footer_layout(&pages);
    for page in &pages {
        assert_eq!(
            page.rows[0], "ETHEREUM",
            "typed-data title must repeat on page {}: {page:#?}",
            page.number
        );
        assert!(
            page.rows.len() <= BODY_ROWS_MAX,
            "the typed-data review exceeded the carrier body: {page:#?}"
        );
    }
    assert_eq!(pages[0].rows[0], "ETHEREUM", "typed-data title: {pages:#?}");
    let rows = pages
        .iter()
        .flat_map(|page| page.rows.iter())
        .collect::<Vec<_>>();
    assert!(
        rows.iter()
            .any(|row| row.as_str() == "TYPE" || row.starts_with("TYPE ")),
        "the typed-data review must retain its TYPE label: {pages:#?}"
    );
    assert!(
        rows.iter().any(|row| row.as_str() == "DOMAIN"),
        "the typed-data review must retain its DOMAIN header: {pages:#?}"
    );
    assert!(
        !rows.iter().any(|row| row.as_str() == "SIGN TYPED DATA"),
        "the typed-data review must not add SIGN TYPED DATA: {pages:#?}"
    );
    assert!(
        !rows
            .iter()
            .any(|row| { row.as_str() == "DETAILS ON PAGE 2" || row.as_str() == "DETAILS FOLLOW" }),
        "EIP-712 must rely on pagination without a details pointer: {pages:#?}"
    );
}

#[test]
fn luckyfox_dump_pages_typed_data_boundary_without_domain_details_fits() {
    let request = typed_data_request_fixture(
        "eth-typed-data-boundary-no-domain-details",
        &typed_data_physical_boundary_doc(32, 1),
    );
    let output = run_dump_pages(request.path(), "mainnet", None);
    assert_typed_data_dump_pages(&output);
}

#[test]
fn luckyfox_dump_pages_typed_data_boundary_with_domain_details_60_bytes_fits() {
    let request = typed_data_request_fixture(
        "eth-typed-data-boundary-domain-details-60",
        &typed_data_physical_boundary_doc_with_value_len(32, 1, Some("D"), 60),
    );
    let output = run_dump_pages(request.path(), "mainnet", None);
    assert_typed_data_dump_pages(&output);
}

#[test]
fn luckyfox_dump_pages_typed_data_boundary_with_domain_details_80_bytes_fits() {
    let request = typed_data_request_fixture(
        "eth-typed-data-boundary-domain-details-80",
        &typed_data_physical_boundary_doc_with_value_len(32, 1, Some("D"), 80),
    );
    let output = run_dump_pages(request.path(), "mainnet", None);
    assert_typed_data_dump_pages(&output);
}

#[test]
fn luckyfox_dump_pages_typed_data_two_field_20_90_bytes_fits() {
    let request = typed_data_request_fixture(
        "eth-typed-data-two-field-20-90",
        &typed_data_two_field_doc(),
    );
    let output = run_dump_pages(request.path(), "mainnet", None);
    assert_typed_data_dump_pages(&output);
}

#[test]
fn luckyfox_dump_pages_typed_data_permit_fits() {
    let request = typed_data_request_fixture("eth-typed-data-permit", &typed_data_permit_doc());
    let output = run_dump_pages(request.path(), "mainnet", None);
    assert_typed_data_dump_pages(&output);
}
