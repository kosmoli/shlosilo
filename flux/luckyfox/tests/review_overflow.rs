//! Overflowing review pages must fail closed through the real headless entry points.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use shlosilo::encoding::cbor;
use shlosilo::entropy::bip39_words::get_word_by_index;
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::ur::ur_encode::{encode, UrTypeTag};

const OVERFLOW_DIAGNOSTIC: &str = "page overflow: cancelled";

fn temporary_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "shlosilo-luckyfox-overflow-{label}-{}-{nonce}.txt",
        std::process::id()
    ))
}

fn overflowing_request_path() -> PathBuf {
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
    let request = cbor::encode_map(&pairs);
    let ur = encode(UrTypeTag::EthSignRequest, &request).expect("encode the overflowing request");
    let path = temporary_path("request");
    fs::write(&path, ur.as_str()).expect("write the overflowing request");
    path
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

fn run_headless(mode: &str, request: &std::path::Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_shlosilo-flux-luckyfox"))
        .arg(mode)
        .arg("--in")
        .arg(request)
        .arg("--seed-hex")
        .arg("07".repeat(64))
        .output()
        .expect("run the headless carrier")
}

fn run_product_dry_run(request: &std::path::Path) -> Output {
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

fn assert_fixed_diagnostic(output: &Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(OVERFLOW_DIAGNOSTIC),
        "missing fixed overflow diagnostic; status={:?}, stderr={stderr:?}",
        output.status.code()
    );
}

#[test]
fn dump_pages_overflow_cancels_without_printing_review_rows() {
    let request = overflowing_request_path();
    let output = run_headless("--dump-pages", &request);
    fs::remove_file(&request).expect("remove the temporary request");

    assert_fixed_diagnostic(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let page_one_total = stdout
        .lines()
        .find_map(|line| {
            let rest = line.strip_prefix("PAGE 1/")?;
            rest.split_whitespace().next()?.parse::<usize>().ok()
        })
        .unwrap_or_else(|| panic!("missing parseable PAGE 1/N header; stdout={stdout:?}"));
    assert_eq!(
        page_one_total, 2,
        "the Unified ETH fixture must use exactly two pages with the final layout; stdout={stdout:?}"
    );
    assert!(
        !stdout.contains("PAGE 2/"),
        "an overflowing page must not be printed; stdout={stdout:?}"
    );
    assert!(
        !stdout.contains("AAAAAAAA"),
        "payload-derived rows must not leak to stdout; stdout={stdout:?}"
    );
}

#[test]
fn dump_frames_overflow_cancels_without_emitting_an_artifact() {
    let request = overflowing_request_path();
    let output = run_headless("--dump-frames", &request);
    fs::remove_file(&request).expect("remove the temporary request");

    assert_fixed_diagnostic(&output);
    assert_eq!(
        output.status.code(),
        Some(3),
        "an overflowing dump-frames review must take the cancelled path"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("frames:") && !stdout.contains("ur:"),
        "an overflowing review must not emit an artifact; stdout={stdout:?}"
    );
}

#[test]
fn product_dry_run_overflow_cancels_without_emitting_an_artifact() {
    let request = overflowing_request_path();
    let output = run_product_dry_run(&request);
    fs::remove_file(&request).expect("remove the temporary request");

    assert_fixed_diagnostic(&output);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("frames:") && !stdout.contains("ur:eth-signature"),
        "an overflowing dry-run review must not emit an artifact; stdout={stdout:?}"
    );
    assert!(
        !stdout.contains("AAAAAAAA"),
        "an overflowing dry-run must not print truncated payload rows; stdout={stdout:?}"
    );
}
