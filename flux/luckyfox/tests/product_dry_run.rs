//! Drive the real product loop, signing and UR rendering without opening hardware.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use shlosilo::entropy::bip39_words::get_word_by_index;
use shlosilo::entropy::mnemonic::Mnemonic;

const ABANDON_PLATE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// The Sparrow fixture belongs to the project test wallet, not the all-zero BIP-39 wallet.
/// Build its public test plate from the fixture entropy documented in tests/fixtures/README.md.
fn fixture_plate() -> String {
    let entropy = [
        0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29,
        0x16,
    ];
    Mnemonic::from_entropy(&entropy)
        .expect("fixture entropy")
        .indices()
        .iter()
        .map(|&index| get_word_by_index(index).expect("BIP-39 word"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn request_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/sparrow_frames.txt")
        .canonicalize()
        .expect("the Sparrow fixture exists")
}

fn pairing_request_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/ki1020_req_frames.txt")
        .canonicalize()
        .expect("the KI pairing fixture exists")
}

fn unsigned_request_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/xmr_txunsigned_frames.txt")
        .canonicalize()
        .expect("the XMR unsigned fixture exists")
}

/// Public owner entropy for the real KI-pairing capture in golden_ki_pairing_1020.rs.
fn ki_fixture_plate() -> String {
    Mnemonic::from_entropy(&[0x22u8; 32])
        .expect("KI fixture entropy")
        .indices()
        .iter()
        .map(|&index| get_word_by_index(index).expect("BIP-39 word"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn rejected_request_path() -> std::path::PathBuf {
    let fixture = fs::read_to_string(request_path()).expect("read the Sparrow fixture");
    let rejected = fixture
        .to_ascii_uppercase()
        .replace("UR:CRYPTO-PSBT", "UR:ETH-BATCH-SIGN-REQUEST");
    assert!(
        rejected.contains("UR:ETH-BATCH-SIGN-REQUEST/"),
        "the rejected request must retain the fixture payload under a rejected type"
    );
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "shlosilo-luckyfox-rejected-request-{}-{nonce}.txt",
        std::process::id()
    ));
    fs::write(&path, rejected).expect("write the rejected request fixture");
    path
}

fn run_dry_run(script: &str) -> std::process::Output {
    run_dry_run_with_options(script, None, "testnet")
}

fn run_dry_run_with_options(
    script: &str,
    rows: Option<&str>,
    network: &str,
) -> std::process::Output {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let script_path = std::env::temp_dir().join(format!(
        "shlosilo-luckyfox-product-dry-run-{}-{nonce}.txt",
        std::process::id()
    ));
    fs::write(&script_path, script).expect("write the dry-run script");
    let mut command = Command::new(env!("CARGO_BIN_EXE_shlosilo-flux-luckyfox"));
    command.arg("--product-dry-run").arg(&script_path);
    if let Some(rows) = rows {
        command.arg("--rows").arg(rows);
    }
    let output = command
        .arg("--network")
        .arg(network)
        .output()
        .expect("run the product dry-run");
    fs::remove_file(&script_path).expect("remove the temporary script");
    output
}

fn scan_receipts(stdout: &str) -> Vec<&str> {
    stdout
        .split("PAGE ")
        .filter(|block| block.contains("000|SCAN QR"))
        .collect()
}

#[test]
fn product_dry_run_runs_the_shared_loop_through_signing_and_export() {
    let request = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/sparrow_frames.txt")
        .canonicalize()
        .expect("the Sparrow fixture exists");
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let script_path = std::env::temp_dir().join(format!(
        "shlosilo-luckyfox-product-dry-run-{}-{nonce}.txt",
        std::process::id()
    ));
    let fixture_plate = fixture_plate();
    let script = format!(
        "input camera\nscan plate {ABANDON_PLATE}\nscan plate {fixture_plate}\nscan request {}\ninput export\nscan plate {ABANDON_PLATE}\ninput select\n",
        request.display()
    );
    fs::write(&script_path, script).expect("write the dry-run script");

    let output = Command::new(env!("CARGO_BIN_EXE_shlosilo-flux-luckyfox"))
        .arg("--product-dry-run")
        .arg(&script_path)
        .arg("--network")
        .arg("testnet")
        .output()
        .expect("run the product dry-run");
    fs::remove_file(&script_path).expect("remove the temporary script");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstderr:\n{stderr}"
    );
    for wanted in [
        "PAGE ",
        "FOOT|",
        "SHLOSILI",
        "001|READY",
        "K1 EXPORT K2 CAMERA",
        "ur:crypto-psbt",
        "ur:crypto-account",
        "frames:",
    ] {
        assert!(
            stdout.contains(wanted),
            "stdout is missing {wanted:?}\nstderr:\n{stderr}"
        );
    }
    let scan_blocks: Vec<&str> = stdout
        .split("PAGE ")
        .filter(|block| block.contains("000|SCAN QR"))
        .collect();
    assert_eq!(
        scan_blocks.len(),
        4,
        "three plates and one request print scan receipts"
    );
    for block in &scan_blocks {
        for row in 0..5 {
            assert!(
                block.contains(&format!("{row:03}|")),
                "scan receipt is missing fixed row {row}:\n{block}"
            );
        }
        assert!(
            block.contains("FOOT|HOLD K1=HOME"),
            "scan receipt lost its footer:\n{block}"
        );
    }
    for index in [0, 1, 3] {
        let block = scan_blocks[index];
        assert!(
            block.contains("004|KEY SESSION ALIVE"),
            "accepted plate receipt must show actual-session liveness:\n{block}"
        );
    }
    for (index, expected) in [0, 1, 3]
        .into_iter()
        .zip(["KEY LOADED", "KEY REPLACED", "KEY LOADED"])
    {
        let block = scan_blocks[index];
        assert!(
            block.contains(&format!("001|{expected}")),
            "plate receipt {index} must show {expected}; all receipts:\n{}",
            scan_blocks.join("\n---\n")
        );
    }
    assert_eq!(
        scan_blocks
            .iter()
            .filter(|block| block.contains("001|COMPUTING"))
            .count(),
        1,
        "the completed request receipt shows computing"
    );
    // Three plates are consumed: the first is replaced by the fixture owner, and the third is
    // requested only because signing dropped the live session. The marker proves the post-sign
    // export path observed no session; KeySession's zeroizing drop owns the byte-level wipe.
    assert_eq!(
        stdout.matches("DRY-SCAN plate").count(),
        3,
        "all three scripted plates, including the post-sign export plate, must be consumed"
    );
    assert!(
        !stdout.contains(ABANDON_PLATE)
            && !stderr.contains(ABANDON_PLATE)
            && !stdout.contains(&fixture_plate)
            && !stderr.contains(&fixture_plate),
        "the dry-run leaked plate text"
    );
    assert!(
        !stdout.to_ascii_lowercase().contains("cancelled")
            && !stderr.to_ascii_lowercase().contains("cancel"),
        "the dry-run reached a cancellation path\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("/dev/hwrng"),
        "dry-run must not probe the TRNG\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains("/dev/urandom"),
        "dry-run must name its host entropy source\nstderr:\n{stderr}"
    );
}

#[test]
fn product_dry_run_one_plate_request_reports_real_progress_and_keeps_the_session() {
    let request = request_path();
    let script = format!(
        "input camera\nscan plate {}\nscan request {}\n",
        fixture_plate(),
        request.display()
    );
    let output = run_dry_run(&script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstderr:\n{stderr}"
    );

    let receipts = scan_receipts(&stdout);
    assert_eq!(receipts.len(), 2, "one plate and one request are consumed");
    assert!(
        receipts[0].contains("001|KEY LOADED") && receipts[0].contains("004|KEY SESSION ALIVE"),
        "the plate must establish the session before the request:\n{}",
        receipts[0]
    );
    for wanted in [
        "001|COMPUTING",
        "002|FRAMES 2/2",
        "003|DECODED 2 DUP 0",
        "004|KEY SESSION ALIVE",
    ] {
        assert!(
            receipts[1].contains(wanted),
            "request receipt is missing {wanted:?}:\n{}",
            receipts[1]
        );
    }
    assert_eq!(stdout.matches("DRY-SCAN plate").count(), 1);
    assert!(
        stdout.contains("ur:crypto-psbt"),
        "the request must reach signing after one plate import"
    );
    assert!(
        !stderr.contains("misconfigured")
            && !stderr.contains("a request arrived without a scanned key session"),
        "the imported session was lost before the request:\n{stderr}"
    );
}

#[test]
fn product_dry_run_marks_psbt_change_from_the_live_key_session() {
    let request = request_path();
    let script = format!(
        "input camera\nscan plate {}\nscan request {}\n",
        fixture_plate(),
        request.display()
    );
    let output = run_dry_run(&script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstderr:\n{stderr}"
    );

    assert!(
        stdout.contains("002|CHANGE 649017 SATS"),
        "the product review must label the signing key's change output using the live session fingerprint\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("006|TO YOU 500 SATS"),
        "the signing key's own receive output must remain to you:\n{stdout}"
    );
    assert!(
        !stdout.contains("SEND "),
        "no output in this self-payment may be labelled send:\n{stdout}"
    );
}

#[test]
fn product_dry_run_invalid_plate_is_consumed_and_the_request_keeps_the_session() {
    let request = request_path();
    let invalid_plate = "9999".repeat(12);
    let script = format!(
        "input camera\nscan plate {}\nscan plate {invalid_plate}\nscan request {}\n",
        fixture_plate(),
        request.display()
    );
    let output = run_dry_run(&script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstderr:\n{stderr}"
    );

    let receipts = scan_receipts(&stdout);
    assert_eq!(
        receipts.len(),
        3,
        "valid plate, invalid plate and request must all be consumed:\n{stdout}"
    );
    assert!(
        receipts[0].contains("001|KEY LOADED")
            && receipts[1].contains("001|SEED PLATE UNREADABLE")
            && receipts[1].contains("004|KEY SESSION ALIVE"),
        "the valid plate must load, then the invalid plate must preserve the session and show its notice:\n{}",
        receipts[1]
    );
    assert!(
        receipts[2].contains("001|COMPUTING") && receipts[2].contains("004|KEY SESSION ALIVE"),
        "the request after the invalid plate must retain the session:\n{}",
        receipts[2]
    );
    assert_eq!(stdout.matches("DRY-SCAN plate").count(), 2);
    assert!(
        stdout.contains("ur:crypto-psbt"),
        "the request after the invalid plate must reach signing"
    );
    assert!(
        !stdout.to_ascii_lowercase().contains("cancelled")
            && !stderr.to_ascii_lowercase().contains("cancel"),
        "the invalid plate must not tear down the product loop"
    );
}

#[test]
fn product_dry_run_request_without_session_is_consumed_before_the_next_plate() {
    let request = request_path();
    let script = format!(
        "input camera\nscan request {}\nscan plate {}\n",
        request.display(),
        fixture_plate()
    );
    let output = run_dry_run(&script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstderr:\n{stderr}"
    );

    let receipts = scan_receipts(&stdout);
    assert_eq!(
        receipts.len(),
        2,
        "the sessionless request and the following plate must both be consumed:\n{stdout}"
    );
    assert!(
        receipts[0].contains("001|WRONG QR: SEED PLATE")
            && receipts[0].contains("004|")
            && !receipts[0].contains("KEY SESSION ALIVE")
            && !receipts[0].contains("COMPUTING"),
        "the sessionless request must print the board's wrong-plate receipt:\n{}",
        receipts[0]
    );
    assert!(
        receipts[1].contains("001|KEY LOADED") && receipts[1].contains("004|KEY SESSION ALIVE"),
        "the plate after the sessionless request must still import:\n{}",
        receipts[1]
    );
    assert_eq!(stdout.matches("DRY-SCAN plate").count(), 1);
    assert!(
        !stdout.contains("ur:crypto-psbt") && !stdout.contains("emit:"),
        "the sessionless request must never be staged or signed"
    );
    assert!(
        !stderr.contains("misconfigured")
            && !stderr.contains("a request arrived without a scanned key session"),
        "the sessionless request must not reach the misconfiguration path:\n{stderr}"
    );
}

#[test]
fn product_dry_run_repeated_plate_reports_loaded_without_replacing_session() {
    let plate = fixture_plate();
    let script = format!("input camera\nscan plate {plate}\nscan plate {plate}\n");
    let output = run_dry_run(&script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstderr:\n{stderr}"
    );

    let receipts = scan_receipts(&stdout);
    assert_eq!(receipts.len(), 2, "both plate captures must be consumed");
    for receipt in receipts {
        assert!(
            receipt.contains("001|KEY LOADED") && receipt.contains("004|KEY SESSION ALIVE"),
            "the repeated plate must keep the loaded-session notice:\n{receipt}"
        );
    }
    assert_eq!(stdout.matches("DRY-SCAN plate").count(), 2);
    assert!(
        !stdout.to_ascii_lowercase().contains("cancelled")
            && !stderr.to_ascii_lowercase().contains("cancel"),
        "the repeated plate must not tear down the product loop"
    );
}

#[test]
fn product_dry_run_rejected_request_clears_plate_notice_before_repeat() {
    let plate = fixture_plate();
    let request = rejected_request_path();
    let script = format!(
        "input camera\nscan plate {plate}\nscan request {}\nscan plate {plate}\n",
        request.display()
    );
    let output = run_dry_run(&script);
    fs::remove_file(&request).expect("remove the rejected request fixture");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstderr:\n{stderr}"
    );

    let receipts = scan_receipts(&stdout);
    assert_eq!(
        receipts.len(),
        3,
        "plate, rejected request and repeated plate must all be consumed:\n{stdout}"
    );
    for (receipt, expected) in receipts
        .iter()
        .zip(["KEY LOADED", "WRONG QR", "KEY LOADED"])
    {
        assert!(
            receipt.contains(&format!("001|{expected}")),
            "scan receipt must show {expected}:\n{receipt}"
        );
    }
    assert_eq!(stdout.matches("DRY-SCAN plate").count(), 2);
    assert!(
        !stdout.to_ascii_lowercase().contains("cancelled")
            && !stderr.to_ascii_lowercase().contains("cancel"),
        "the rejected request must not tear down the product loop"
    );
}

#[test]
fn product_dry_run_paired_stage_rejects_plate_and_repeated_pairing() {
    let plate = ki_fixture_plate();
    let request = pairing_request_path();
    let script = format!(
        "input camera\nscan plate {plate}\nscan request {}\nscan plate {ABANDON_PLATE}\nscan request {}\n",
        request.display(),
        request.display()
    );
    let output = run_dry_run_with_options(&script, Some("6"), "mainnet");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let receipts = scan_receipts(&stdout);
    assert_eq!(
        receipts.len(),
        4,
        "plate, pairing request, rejected plate and repeated pairing request must print four scan receipts\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        receipts[0].contains("001|KEY LOADED") && receipts[0].contains("004|KEY SESSION ALIVE"),
        "the KI owner plate must establish the live session before pairing:\n{}\nstderr:\n{stderr}",
        receipts[0]
    );
    assert!(
        receipts[1].contains("001|COMPUTING") && receipts[1].contains("004|KEY SESSION ALIVE"),
        "the real KI request must reach pairing with the owner session alive:\n{}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        receipts[1]
    );
    for (index, receipt) in receipts.iter().enumerate().skip(2) {
        assert!(
            receipt.contains("001|WRONG QR: UNSIGNED TX")
                && receipt.contains("004|KEY SESSION ALIVE"),
            "paired-stage rejection {index} must preserve the live session:\n{receipt}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
    assert_eq!(
        stdout.matches("DRY-SCAN plate").count(),
        2,
        "both scripted plates must be consumed exactly once\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        stdout
            .lines()
            .filter(|line| line.starts_with("emit: xmr-keyimage "))
            .count(),
        1,
        "the positive pairing leg must emit exactly one xmr-keyimage line\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("KEY REPLACED") && !stderr.contains("KEY REPLACED"),
        "paired-stage plate rejection must not replace the owner session\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains(&plate)
            && !stderr.contains(&plate)
            && !stdout.contains(ABANDON_PLATE)
            && !stderr.contains(ABANDON_PLATE),
        "the dry-run leaked plate text"
    );
    assert!(
        !stdout.to_ascii_lowercase().contains("cancel")
            && !stderr.to_ascii_lowercase().contains("cancel"),
        "the paired-stage regression must not reach a cancellation path\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("/dev/hwrng"),
        "dry-run must not probe the TRNG\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains("/dev/urandom"),
        "dry-run must name its host entropy source\nstderr:\n{stderr}"
    );
}

#[test]
fn product_dry_run_wrong_seed_pairing_reports_seed_mismatch() {
    let request = pairing_request_path();
    let script = format!(
        "input camera\nscan plate {ABANDON_PLATE}\nscan request {}\n",
        request.display()
    );
    let output = run_dry_run_with_options(&script, Some("6"), "mainnet");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstderr:\n{stderr}"
    );
    for wanted in [
        "000|PAIRING FAILED",
        "001|SEED DOES NOT MATCH",
        "002|SCAN THE MATCHING",
        "003|SEED PLATE",
    ] {
        assert!(
            stdout.contains(wanted),
            "stdout is missing {wanted:?}\n{stdout}"
        );
    }
    assert!(!stdout.contains("DEVICE COULD NOT"), "{stdout}");
    assert!(stderr.contains("error=SeedMismatch code=-36"), "{stderr}");
}

#[test]
fn product_dry_run_wrong_seed_unsigned_reports_seed_mismatch() {
    let request = unsigned_request_path();
    let script = format!(
        "input camera\nscan plate {ABANDON_PLATE}\nscan request {}\n",
        request.display()
    );
    let output = run_dry_run_with_options(&script, Some("6"), "mainnet");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstderr:\n{stderr}"
    );
    for wanted in [
        "000|SIGN FAILED",
        "001|SEED DOES NOT MATCH",
        "002|SCAN THE MATCHING",
        "003|SEED PLATE",
    ] {
        assert!(
            stdout.contains(wanted),
            "stdout is missing {wanted:?}\n{stdout}"
        );
    }
    assert!(!stdout.contains("REQUEST DATA NOT"), "{stdout}");
    assert!(stderr.contains("error=SeedMismatch code=-36"), "{stderr}");
}
