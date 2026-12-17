//! Physical-capacity and fail-closed review tests through the real headless entry points.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use shlosilo::business::review::{self, ReviewStyle};
use shlosilo::encoding::cbor;
use shlosilo::entropy::bip39_words::get_word_by_index;
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::network::Network;
use shlosilo::rng::identity::SessionIdentity;
use shlosilo::ur::ur_encode::{encode, UrTypeTag};
use shlosilo_flux_shell::flow::ReviewLayout;
use shlosilo_flux_shell::{
    run_once, Action, Carrier, OutPiece, Page, Request, ShellConfig, ShellError, ShellKeys,
    WireView, Workspaces,
};

#[allow(unexpected_cfgs)]
#[path = "../../../tests/common/mod.rs"]
mod common;
#[path = "../../../tests/common/eth_lab.rs"]
#[allow(dead_code)]
mod eth_lab;

use common::{ETH_SIGN_REQUEST_URI, USDC};
use eth_lab::{
    typed_data_permit_doc, typed_data_physical_boundary_doc,
    typed_data_physical_boundary_doc_with_value_len, typed_data_request, typed_data_two_field_doc,
};

const SIGNATURE_RECEIPT: &str = "emit: eth-signature 89 bytes sha256=af199334e4fb2639";
const PRODUCT_SIGNATURE_RECEIPT: &str = "emit: eth-signature 89 bytes sha256=669ee569276a22e6";
const STANDARD_PERMIT: &[u8] =
    include_bytes!("../../../tests/fixtures/eip712_standard_permit.cbor");
const POINTERS: [&str; 3] = ["DETAILS ON PAGE 2", "DETAILS FOLLOW", "MORE IN DETAILS"];

fn temporary_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "shlosilo-luckyfox-capacity-{label}-{}-{nonce}.txt",
        std::process::id()
    ))
}

fn request_path_from_payload(label: &str, payload: &[u8]) -> PathBuf {
    let ur = encode(UrTypeTag::EthSignRequest, payload).expect("encode the ETH request");
    let path = temporary_path(label);
    fs::write(&path, ur.as_str()).expect("write the ETH request");
    path
}

fn typed_data_path(label: &str, json: &str) -> PathBuf {
    request_path_from_payload(label, &typed_data_request(json))
}

fn large_value_request_path() -> PathBuf {
    let value = "A".repeat(600);
    let typed_data = format!(
        r#"{{"types":{{"EIP712Domain":[{{"name":"name","type":"string"}},{{"name":"version","type":"string"}},{{"name":"chainId","type":"uint256"}},{{"name":"verifyingContract","type":"address"}}],"Message":[{{"name":"value","type":"string"}}]}},"primaryType":"Message","domain":{{"name":"Overflow regression","version":"1","chainId":1,"verifyingContract":"0x2222222222222222222222222222222222222222"}},"message":{{"value":"{value}"}}}}"#
    );
    let request_id = [0x42u8; 16];
    let pairs = vec![
        (
            cbor::encode_uint(1),
            cbor::encode_tag(37, &cbor::encode_bytes(&request_id)),
        ),
        (
            cbor::encode_uint(2),
            cbor::encode_bytes(typed_data.as_bytes()),
        ),
        (cbor::encode_uint(3), cbor::encode_uint(2)),
        (cbor::encode_uint(4), cbor::encode_uint(1)),
    ];
    request_path_from_payload("large-value", &cbor::encode_map(&pairs))
}

fn plate() -> String {
    Mnemonic::from_entropy(&[7u8; 32])
        .expect("test entropy")
        .indices()
        .iter()
        .map(|&index| get_word_by_index(index).expect("BIP-39 word"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn run_headless(mode: &str, request: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_shlosilo-flux-luckyfox"))
        .arg(mode)
        .arg("--in")
        .arg(request)
        .arg("--seed-hex")
        .arg("07".repeat(64))
        .output()
        .expect("run the headless carrier")
}

fn run_product_dry_run(request: &Path) -> Output {
    let script_path = temporary_path("script");
    fs::write(
        &script_path,
        format!(
            "input camera\nscan plate {}\nscan request {}\n",
            plate(),
            request.display()
        ),
    )
    .expect("write the product dry-run script");
    let output = Command::new(env!("CARGO_BIN_EXE_shlosilo-flux-luckyfox"))
        .arg("--product-dry-run")
        .arg(&script_path)
        .output()
        .expect("run the product dry-run");
    fs::remove_file(&script_path).expect("remove the temporary script");
    output
}

#[derive(Debug)]
struct DumpPage {
    number: usize,
    total: usize,
    rows: Vec<String>,
}

fn parse_review_pages(stdout: &str) -> Vec<DumpPage> {
    let mut pages = Vec::new();
    for block in stdout.trim_end().split("\n\n") {
        if !block.contains("000|ETHEREUM") {
            continue;
        }
        let mut lines = block.lines();
        let header = lines.next().expect("review page header");
        let header = header.strip_prefix("PAGE ").expect("PAGE header");
        let (numbers, rows_suffix) = header
            .split_once(" (rows=")
            .expect("page header names its profile selector");
        assert_eq!(rows_suffix, "6)", "unexpected row profile: {header}");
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
                panic!("unexpected review line: {line:?}");
            }
        }
        if total == 1 {
            assert_eq!(foot1.as_deref(), Some("                  1/1"));
            assert_eq!(foot2.as_deref(), Some("HOLD K1 HOME"));
        } else {
            let expected_foot1 = if number == total {
                "K1 BACK BOTH SIGN"
            } else {
                "K1 BACK K2 NEXT"
            };
            let expected_foot2 = format!("HOLD K1 HOME      {number}/{total}");
            assert_eq!(foot1.as_deref(), Some(expected_foot1));
            assert_eq!(foot2.as_deref(), Some(expected_foot2.as_str()));
            assert_eq!(expected_foot2.chars().count(), 21);
        }
        pages.push(DumpPage {
            number,
            total,
            rows,
        });
    }

    assert!(!pages.is_empty(), "no ETHEREUM review pages:\n{stdout}");
    for (index, page) in pages.iter().enumerate() {
        assert_eq!(page.number, index + 1, "page order: {pages:#?}");
        assert_eq!(page.total, pages.len(), "page total: {pages:#?}");
    }
    pages
}

fn assert_unified_pages(pages: &[DumpPage], expected_body_rows: &[usize]) {
    assert_eq!(
        pages.len(),
        expected_body_rows.len(),
        "review page count: {pages:#?}"
    );
    for (page, expected_rows) in pages.iter().zip(expected_body_rows) {
        assert_eq!(page.rows.first().map(String::as_str), Some("ETHEREUM"));
        assert_eq!(
            page.rows.len() - 1,
            *expected_rows,
            "page {} body rows: {page:#?}",
            page.number
        );
        assert!(*expected_rows <= 10, "body budget exceeded: {page:#?}");
        assert!(
            page.rows
                .iter()
                .all(|row| !POINTERS.iter().any(|pointer| row.contains(pointer))),
            "Unified must not print a details pointer: {page:#?}"
        );
    }
}

fn successful_dump_pages(output: &Output, expected_body_rows: &[usize]) -> Vec<DumpPage> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "--dump-pages failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains("dump-pages: done"),
        "the dump did not reach its successful end marker:\n{stderr}"
    );
    assert!(
        !stdout.contains("page overflow") && !stderr.contains("page overflow"),
        "the review overflowed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.to_ascii_lowercase().contains("cancelled")
            && !stderr.to_ascii_lowercase().contains("cancelled"),
        "the dump reached a cancellation path:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let pages = parse_review_pages(&stdout);
    assert_unified_pages(&pages, expected_body_rows);
    pages
}

fn assert_folded_large_value(pages: &[DumpPage]) {
    let mut value = String::new();
    let mut in_value = false;
    let mut value_labels = 0;
    let mut continuation_markers = 0;
    for page in pages {
        for row in &page.rows[1..] {
            if row.eq_ignore_ascii_case("value") {
                value_labels += 1;
                in_value = true;
                continue;
            }
            if in_value {
                if let Some(prefix) = row.strip_suffix(" ..") {
                    value.push_str(prefix);
                    continuation_markers += 1;
                } else {
                    value.push_str(row);
                }
            }
        }
    }
    assert_eq!(value_labels, 1, "the folded value label drifted");
    assert_eq!(continuation_markers, 1, "the folded value marker drifted");
    assert_eq!(value, "A".repeat(309), "the folded value rows drifted");
}

fn assert_no_large_value_in_stderr(stderr: &str) {
    assert!(
        !stderr.contains("AAAAAAAA"),
        "payload-derived review rows leaked to stderr: {stderr:?}"
    );
}

#[test]
fn former_eip712_capacity_counterexamples_use_measured_physical_pages() {
    let cases: Vec<(&str, PathBuf, &[usize])> = vec![
        (
            "standard-permit",
            request_path_from_payload("standard-permit", STANDARD_PERMIT),
            &[9, 9],
        ),
        (
            "compact-permit",
            typed_data_path("compact-permit", &typed_data_permit_doc()),
            &[10, 6],
        ),
        (
            "boundary-40",
            typed_data_path("boundary-40", &typed_data_physical_boundary_doc(32, 1)),
            &[10],
        ),
        (
            "boundary-60",
            typed_data_path(
                "boundary-60",
                &typed_data_physical_boundary_doc_with_value_len(32, 1, Some("D"), 60),
            ),
            &[9, 3],
        ),
        (
            "boundary-80",
            typed_data_path(
                "boundary-80",
                &typed_data_physical_boundary_doc_with_value_len(32, 1, Some("D"), 80),
            ),
            &[9, 4],
        ),
        (
            "two-field-20-90",
            typed_data_path("two-field-20-90", &typed_data_two_field_doc()),
            &[10, 5],
        ),
    ];

    for (label, request, expected_rows) in cases {
        let output = run_headless("--dump-pages", &request);
        fs::remove_file(&request).expect("remove the temporary request");
        let pages = successful_dump_pages(&output, expected_rows);
        assert_eq!(
            pages.len(),
            expected_rows.len(),
            "{label} page count: {pages:#?}"
        );
    }
}

#[test]
fn dump_pages_large_value_uses_three_complete_physical_pages() {
    let request = large_value_request_path();
    let output = run_headless("--dump-pages", &request);
    fs::remove_file(&request).expect("remove the temporary request");

    let pages = successful_dump_pages(&output, &[10, 6, 10]);
    assert_folded_large_value(&pages);
    assert_no_large_value_in_stderr(&String::from_utf8_lossy(&output.stderr));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("emit:") && !stdout.contains("ur:"),
        "--dump-pages must stop before signing: {stdout:?}"
    );
}

#[test]
fn dump_frames_large_value_signs_once_after_complete_review() {
    let request = large_value_request_path();
    let output = run_headless("--dump-frames", &request);
    fs::remove_file(&request).expect("remove the temporary request");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "--dump-frames failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        stderr
            .lines()
            .filter(|line| *line == SIGNATURE_RECEIPT)
            .count(),
        1,
        "the signed artifact receipt must be exact and unique:\n{stderr}"
    );
    assert!(
        !stderr.contains("page overflow") && !stderr.to_ascii_lowercase().contains("cancelled"),
        "the review did not complete:\n{stderr}"
    );
    assert_no_large_value_in_stderr(&stderr);
    assert_eq!(
        stdout
            .lines()
            .filter(|line| line.starts_with("ur:eth-signature/"))
            .count(),
        1,
        "the signed UR frame must be emitted exactly once:\n{stdout}"
    );
    assert_eq!(
        stdout.lines().filter(|line| *line == "frames: 1").count(),
        1
    );
}

#[test]
fn product_dry_run_large_value_uses_three_complete_physical_pages() {
    let request = large_value_request_path();
    let output = run_product_dry_run(&request);
    fs::remove_file(&request).expect("remove the temporary request");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("page overflow") && !stderr.to_ascii_lowercase().contains("cancelled"),
        "the review did not complete:\n{stderr}"
    );
    assert_no_large_value_in_stderr(&stderr);
    let pages = parse_review_pages(&stdout);
    assert_unified_pages(&pages, &[10, 6, 10]);
    assert_folded_large_value(&pages);
    assert_eq!(
        stdout
            .lines()
            .filter(|line| *line == PRODUCT_SIGNATURE_RECEIPT)
            .count(),
        1,
        "the product loop must emit exactly one signed artifact:\n{stdout}"
    );
    // Both QR profiles are valid: cake-d2d3 emits lowercase byte-mode UR,
    // while alphanumeric-d2d3 emits uppercase alphanumeric-mode UR.
    assert_eq!(
        stdout
            .lines()
            .filter(|line| line.to_ascii_uppercase().starts_with("UR:ETH-SIGNATURE/"))
            .count(),
        1,
        "the product loop must print exactly one signed UR frame:\n{stdout}"
    );
    assert_eq!(
        stdout.lines().filter(|line| *line == "frames: 1").count(),
        1
    );
}

fn over_budget_row_cost(_line: &str) -> usize {
    // Forms caps a semantic review line at 104 characters, so valid EIP-712 lines cannot
    // exceed ten physical rows. Inject an 11-row cost to keep the fail-closed carrier
    // contract covered without changing production limits or renderers.
    11
}

fn normal_row_cost(line: &str) -> usize {
    line.chars().count().div_ceil(21).max(1)
}

struct OverflowCarrier {
    row_cost: fn(&str) -> usize,
    taken: bool,
    drawn: usize,
    emitted: usize,
    sign_finished: usize,
    overflow: bool,
    last_page: Option<(usize, usize)>,
}

impl OverflowCarrier {
    fn new(row_cost: fn(&str) -> usize) -> Self {
        Self {
            row_cost,
            taken: false,
            drawn: 0,
            emitted: 0,
            sign_finished: 0,
            overflow: false,
            last_page: None,
        }
    }
}

impl Carrier for OverflowCarrier {
    fn next_request(&mut self) -> Option<Request<'_>> {
        if self.taken {
            return None;
        }
        self.taken = true;
        Some(Request {
            type_name: "eth-sign-request",
            payload: STANDARD_PERMIT,
        })
    }

    fn draw(&mut self, page: &Page<'_>) {
        self.drawn += 1;
        assert_eq!(page.title, Some("ETHEREUM"));
        self.last_page = Some((page.page, page.pages));
        let rows = page
            .lines
            .iter()
            .map(|line| (self.row_cost)(line))
            .sum::<usize>();
        self.overflow |= rows > 10;
    }

    fn action(&mut self) -> Action {
        if self.overflow {
            Action::Cancel
        } else if self.last_page.is_some_and(|(page, pages)| page == pages) {
            // A multi-page in-budget review must advance before the final confirmation.
            Action::Confirm
        } else {
            Action::Next
        }
    }

    fn emit(&mut self, _out: &OutPiece<'_>) {
        self.emitted += 1;
    }

    fn sign_finished(&mut self) {
        self.sign_finished += 1;
    }
}

#[test]
fn over_budget_review_cancels_without_signing_or_emitting() {
    let seed = [7u8; 64];
    let config = ShellConfig {
        keys: ShellKeys::Seed(&seed),
        network: Network::EthereumMainnet,
        review_style: ReviewStyle::Unified,
        master_fingerprint: None,
        rows_per_page: 6,
        review_layout: Some(ReviewLayout {
            body_rows: 10,
            row_cost: over_budget_row_cost,
        }),
        session_id: SessionIdentity([0x15; 32]),
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    };
    let mut carrier = OverflowCarrier::new(over_budget_row_cost);
    let mut workspaces = Workspaces::owned();

    assert_eq!(
        run_once(&mut carrier, &config, &mut workspaces.borrow()),
        Err(ShellError::Cancelled)
    );
    assert_eq!(
        carrier.drawn, 1,
        "the over-budget page must reach the carrier"
    );
    assert!(carrier.overflow, "the over-budget page must set overflow");
    assert_eq!(carrier.emitted, 0, "an overflowing review must not emit");
    assert_eq!(
        carrier.sign_finished, 0,
        "an overflowing review must not reach signing"
    );
}

#[test]
fn in_budget_review_signs_once_with_the_same_carrier() {
    let seed = [7u8; 64];
    let config = ShellConfig {
        keys: ShellKeys::Seed(&seed),
        network: Network::EthereumMainnet,
        review_style: ReviewStyle::Unified,
        master_fingerprint: None,
        rows_per_page: 6,
        review_layout: Some(ReviewLayout {
            body_rows: 10,
            row_cost: normal_row_cost,
        }),
        session_id: SessionIdentity([0x15; 32]),
        dedupe_exchange: false,
        wire_view: WireView::Indexed,
    };
    let mut carrier = OverflowCarrier::new(normal_row_cost);
    let mut workspaces = Workspaces::owned();

    assert_eq!(
        run_once(&mut carrier, &config, &mut workspaces.borrow()),
        Ok(())
    );
    assert!(
        !carrier.overflow,
        "the in-budget review must stay non-overflowing"
    );
    assert_eq!(
        carrier.drawn, 2,
        "the in-budget review must walk both pages"
    );
    assert_eq!(carrier.emitted, 1, "the in-budget review must emit once");
    assert_eq!(
        carrier.sign_finished, 1,
        "the in-budget review must reach signing once"
    );
}

#[test]
fn physical_paginator_leaves_an_over_budget_line_visible_for_fail_closed_draw() {
    let lines = ["x"];
    assert_eq!(
        review::page_count_with_cost(&lines, 0, 10, over_budget_row_cost),
        1
    );
    assert_eq!(
        review::page_span_with_cost(&lines, 0, 10, over_budget_row_cost, 0),
        (0, 1)
    );
    assert!(over_budget_row_cost(lines[0]) > 10);
}
