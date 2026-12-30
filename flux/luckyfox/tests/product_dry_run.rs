//! Drive the real product loop, signing and UR rendering without opening hardware.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use shlosilo::business::export_format::{self, ExportFormat, ExportLabels};
use shlosilo::chain::xmr::key_image_export::{
    decrypt_export_payload, KEY_IMAGE_EXPORT_MAGIC, OUTPUT_EXPORT_MAGIC,
};
use shlosilo::chain::xmr::output_export::{deserialize_key_images_into, KEY_IMAGE_RECORD_LEN};
use shlosilo::chain::xmr::signed_txset::{
    decrypt_signed_txset, deserialize_signed_plain, PendingTx, SignedTxSetPools, TxKeyImageEntry,
};
use shlosilo::chain::xmr::unsigned_txset::{TxDestinationEntry, TxSourceEntry};
use shlosilo::entropy::bip39_words::get_word_by_index;
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::entropy::seed_qr;
use shlosilo::network::Network;
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_multipart::{ur_decode_ws_place, UrDecodeWsLayout};

fn standard_plate(entropy: &[u8]) -> String {
    let mnemonic = Mnemonic::from_entropy(entropy).expect("fixture entropy");
    let mut encoded = [0u8; seed_qr::STANDARD_MAX_LEN];
    let len = seed_qr::encode_standard_into(&mnemonic, &mut encoded).expect("encode SeedQR");
    String::from_utf8(encoded[..len].to_vec()).expect("SeedQR is ASCII")
}

fn plaintext_mnemonic(entropy: &[u8]) -> String {
    Mnemonic::from_entropy(entropy)
        .expect("fixture entropy")
        .indices()
        .iter()
        .map(|&index| get_word_by_index(index).expect("BIP-39 word"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn abandon_plate() -> String {
    standard_plate(&[0u8; 16])
}

/// Golden key images for the public 1020 pairing capture (tests/golden_ki_pairing_1020.rs).
const GOLDEN_KI_1020: [[u8; 32]; 4] = [
    [
        0xac, 0xe0, 0x3c, 0x04, 0x5b, 0xa3, 0xd0, 0x15, 0x51, 0x45, 0xe0, 0x37, 0xee, 0x6f, 0x1c,
        0x9e, 0xde, 0xae, 0x97, 0x6e, 0x65, 0x43, 0xfc, 0x2d, 0x11, 0xc5, 0x22, 0xc2, 0x86, 0x3e,
        0xbf, 0x46,
    ],
    [
        0xca, 0x88, 0x21, 0x5e, 0x8c, 0x33, 0x4e, 0xc2, 0x9b, 0x6d, 0x6e, 0xce, 0x9a, 0xaa, 0x03,
        0x2a, 0x3c, 0xc6, 0x11, 0xf6, 0x22, 0x65, 0x5c, 0x9b, 0xd9, 0x39, 0x5b, 0x70, 0x2a, 0xf2,
        0xc8, 0x38,
    ],
    [
        0xe3, 0xcb, 0x83, 0xa4, 0x0e, 0xae, 0x0d, 0x06, 0x2a, 0x36, 0x60, 0x64, 0xba, 0xbb, 0x6d,
        0x0c, 0xa2, 0x5b, 0x3c, 0x71, 0x22, 0x7f, 0x58, 0x8e, 0x37, 0x5c, 0xbb, 0x99, 0xbf, 0xd8,
        0xa9, 0x95,
    ],
    [
        0xeb, 0x12, 0x73, 0xb7, 0x51, 0x75, 0xed, 0xd7, 0x26, 0xf4, 0x4d, 0x8b, 0x0a, 0x49, 0xca,
        0x9e, 0xcd, 0xf2, 0x15, 0x1e, 0xc8, 0x96, 0xe8, 0xb1, 0x7e, 0x55, 0xea, 0xe1, 0x99, 0xe8,
        0xb9, 0x75,
    ],
];

/// The Sparrow fixture belongs to the project test wallet, not the all-zero BIP-39 wallet.
/// Build its standard SeedQR from the fixture entropy documented in tests/fixtures/README.md.
fn fixture_plate() -> String {
    let entropy = [
        0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29,
        0x16,
    ];
    standard_plate(&entropy)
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

fn leg3_never_paired_request_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/xmr_leg3_never_paired_frames.txt")
        .canonicalize()
        .expect("the real never-paired leg-3 UR fixture exists")
}

/// Public owner entropy for the real KI-pairing capture in golden_ki_pairing_1020.rs.
fn ki_fixture_plate() -> String {
    standard_plate(&[0x22u8; 32])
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

fn host_entropy_reads(stderr: &str) -> usize {
    stderr
        .lines()
        .filter(|line| *line == "entropy: /dev/urandom (host-only mode)")
        .count()
}

/// Decode one newline-separated UR frame set into its payload bytes.
fn decode_ur_frames(frames: &str) -> Vec<u8> {
    let layout = UrDecodeWsLayout::compute();
    let mut workspace = vec![0u8; layout.total];
    let handle = ur_decode_ws_place(&mut workspace).expect("place UR decode workspace");
    let decoder = unsafe { &mut *handle };
    let frames: Vec<&str> = frames
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.get(..3)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ur:"))
        })
        .collect();
    for frame in &frames {
        decoder.receive_frame(frame).expect("receive UR frame");
    }
    assert!(
        decoder.complete(),
        "the UR frame set must complete ({} frames): {}",
        frames.len(),
        frames.join("\n")
    );
    let needed = decoder
        .payload_len()
        .expect("payload length")
        .expect("completed payload");
    let mut payload = vec![0u8; needed];
    let len = decoder
        .payload_into(&mut payload)
        .expect("copy payload")
        .expect("completed payload");
    payload.truncate(len);
    payload
}

fn stdout_ur_frames(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.get(..3)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ur:"))
        })
        .collect()
}

fn scan_receipts(stdout: &str) -> Vec<&str> {
    stdout
        .split("PAGE ")
        .filter(|block| block.contains("000|SCAN QR"))
        .collect()
}

fn review_rows(block: &str) -> Vec<&str> {
    block
        .lines()
        .filter_map(|line| {
            let (prefix, text) = line.split_once('|')?;
            (prefix.len() == 3 && prefix.bytes().all(|byte| byte.is_ascii_digit())).then_some(text)
        })
        .collect()
}

/// Independently build the static text the product export must print byte-for-byte.
fn static_export_expected_text(format: ExportFormat) -> String {
    let session = KeySession::from_entropy(&[0u8; 16], b"").expect("zero-entropy export session");
    let network = match format {
        ExportFormat::BitcoinXpubUri => Network::BitcoinMainnet,
        ExportFormat::MoneroViewOnlyJsonUnlabelled | ExportFormat::MoneroViewOnlyJsonLabelled => {
            Network::MoneroMainnet
        }
        _ => panic!("{format:?} is not a static text export"),
    };
    let labels = ExportLabels {
        label: Some("shlosilo"),
        key_name: Some("shlosilo"),
        device: Some("shlosilo"),
        device_id: Some("shlosilo"),
        device_version: Some("shlosilo"),
        restore_height: 0,
    };
    let mut bytes = vec![0u8; export_format::max_len()];
    let len = export_format::payload(
        format,
        session.seed().expose(),
        network,
        &labels,
        &mut bytes,
    )
    .unwrap_or_else(|error| panic!("{format:?} expected payload failed: {error:?}"));
    String::from_utf8(bytes[..len].to_vec()).expect("static export text is UTF-8")
}

fn assert_static_export_exact(format: ExportFormat, network: &str) {
    let expected = static_export_expected_text(format);
    let index = ExportFormat::ALL
        .iter()
        .position(|candidate| *candidate == format)
        .expect("static format is in the product list");
    let script = format!(
        "input export\nscan plate {}\n{}input select\n",
        abandon_plate(),
        "input next\n".repeat(index)
    );
    let output = run_dry_run_with_options(&script, None, network);
    let stdout = String::from_utf8(output.stdout).expect("product dry-run stdout is UTF-8");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{format:?} static export dry-run failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let exact_lines = stdout
        .split('\n')
        .filter(|line| *line == expected.as_str())
        .count();
    assert_eq!(
        exact_lines, 1,
        "{format:?} must print the original static text exactly once\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(
        stdout
            .split('\n')
            .filter(|line| *line == "frames: 1")
            .count(),
        1,
        "{format:?} static export must report one frame\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

#[test]
fn product_dry_run_bitcoin_xpub_static_text_is_byte_exact() {
    assert_static_export_exact(ExportFormat::BitcoinXpubUri, "mainnet");
}

#[test]
fn product_dry_run_monero_unlabelled_static_text_is_byte_exact() {
    assert_static_export_exact(ExportFormat::MoneroViewOnlyJsonUnlabelled, "monero-mainnet");
}

#[test]
fn product_dry_run_monero_labelled_static_text_is_byte_exact() {
    assert_static_export_exact(ExportFormat::MoneroViewOnlyJsonLabelled, "monero-mainnet");
}

#[test]
fn export_success_clears_the_session_before_the_next_export() {
    let script = format!(
        "input export\nscan plate {}\ninput select\ninput export\nscan cancel\n",
        abandon_plate()
    );
    let output = run_dry_run_with_options(&script, None, "monero-mainnet");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "export dry-run failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let export_frames: Vec<&str> = stdout
        .lines()
        .filter(|line| line.to_ascii_uppercase().starts_with("UR:CRYPTO-ACCOUNT/"))
        .collect();
    assert!(
        !export_frames.is_empty(),
        "the first export must produce its UR artifact:\n{stdout}"
    );
    assert!(
        export_frames[0]
            .to_ascii_uppercase()
            .starts_with("UR:CRYPTO-ACCOUNT/1-"),
        "the first export must start with a multipart UR frame:\n{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|line| line == format!("frames: {}", export_frames.len())),
        "the export frame count must match the multipart stream:\n{stdout}"
    );
    let scans = scan_receipts(&stdout);
    assert_eq!(
        scans.len(),
        2,
        "plate import and the second export entry:\n{stdout}"
    );
    assert!(
        scans[0].contains("004|KEY SESSION ALIVE"),
        "the plate import must create a session:\n{}",
        scans[0]
    );
    assert!(
        !scans[1].contains("KEY SESSION ALIVE"),
        "the second export entry must observe no session:\n{}",
        scans[1]
    );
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
    let abandon_plate = abandon_plate();
    let script = format!(
        "input camera\nscan plate {abandon_plate}\nscan plate {fixture_plate}\nscan request {}\ninput export\nscan plate {abandon_plate}\ninput select\n",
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
        "FOOT1|",
        "FOOT2|",
        "SHLOSILI",
        "001|READY",
        "K1 EXPORT K2 CAMERA",
        "UR:CRYPTO-PSBT",
        "UR:CRYPTO-ACCOUNT",
        "frames:",
    ] {
        assert!(
            stdout
                .to_ascii_lowercase()
                .contains(&wanted.to_ascii_lowercase()),
            "stdout is missing {wanted:?}\nstderr:\n{stderr}"
        );
    }
    let main_blocks: Vec<&str> = stdout
        .split("PAGE ")
        .filter(|block| block.contains("000|SHLOSILI"))
        .collect();
    assert!(
        !main_blocks.is_empty(),
        "the product loop must print MAIN pages:\n{stdout}"
    );
    for block in &main_blocks {
        assert!(
            block.contains("FOOT1|K1 EXPORT K2 CAMERA\n"),
            "MAIN must keep its contextual action row:\n{block}"
        );
        let main_footer2 = block
            .lines()
            .find_map(|line| line.strip_prefix("FOOT2|"))
            .expect("MAIN has a second footer row");
        assert_eq!(main_footer2, "", "MAIN must not repeat a home hint");
    }

    let export_blocks: Vec<&str> = stdout
        .split("PAGE ")
        .filter(|block| block.contains("000|EXPORT"))
        .collect();
    assert_eq!(
        export_blocks.len(),
        1,
        "the export list must print exactly one page:\n{stdout}"
    );
    let export_block = export_blocks[0];
    assert!(
        export_block.starts_with("1/1 (rows=6)"),
        "the export list must be PAGE 1/1:\n{export_block}"
    );
    let export_rows = export_block
        .lines()
        .filter_map(|line| line.split_once('|'))
        .filter(|(prefix, _)| *prefix == "SEL" || prefix.parse::<usize>().is_ok())
        .map(|(_, text)| text)
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        export_rows,
        [
            "EXPORT",
            "UR:CRYPTO-ACCOUNT",
            "BITCOIN XPUB (CAKE)",
            "UR:CRYPTO-HDKEY",
            "JSON: MONERO (FEATHER)",
            "JSON: MONERO (CAKE)",
        ]
        .join(" ")
    );
    assert_eq!(
        export_block.matches("SEL|").count(),
        1,
        "the default export selection must be marked exactly once:\n{export_block}"
    );
    assert!(
        export_block.contains("SEL|UR:CRYPTO-ACCOUNT"),
        "the default export selection must be visible:\n{export_block}"
    );
    let export_footer1 = export_block
        .lines()
        .find_map(|line| line.strip_prefix("FOOT1|"))
        .expect("the export list has a contextual footer");
    assert_eq!(export_footer1, "K1/K2 MOVE  BOTH OK");
    let export_footer2 = export_block
        .lines()
        .find_map(|line| line.strip_prefix("FOOT2|"))
        .expect("the export list has a home footer");
    assert_eq!(export_footer2, "HOLD K1 HOME");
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
        let scan_footers = block
            .lines()
            .filter(|line| line.starts_with("FOOT|"))
            .collect::<Vec<_>>();
        assert_eq!(
            scan_footers.len(),
            1,
            "scan receipt must have exactly one FOOT| row:\n{block}"
        );
        assert!(
            matches!(
                scan_footers[0],
                "FOOT|HOLD K1=HOME      1/1" | "FOOT|ANY KEY=HOME      1/1"
            ),
            "scan receipt has an unexpected footer row:\n{block}"
        );
        assert!(
            !block.contains("FOOT1|") && !block.contains("FOOT2|"),
            "scan receipts must keep their historical single-footer format:\n{block}"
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
        !stdout.contains(&abandon_plate)
            && !stderr.contains(&abandon_plate)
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
    assert_eq!(
        host_entropy_reads(&stderr),
        0,
        "deterministic ECDSA dry-run must perform zero entropy reads\nstderr:\n{stderr}"
    );
}

#[test]
fn product_dry_run_marks_the_next_export_selection_before_select() {
    let script = format!(
        "input export\nscan plate {}\ninput next\ninput select\n",
        abandon_plate()
    );
    let output = run_dry_run_with_options(&script, None, "monero-mainnet");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "export selection dry-run failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let selected = stdout
        .lines()
        .filter_map(|line| line.strip_prefix("SEL|"))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        ["UR:CRYPTO-ACCOUNT", "BITCOIN XPUB (CAKE)"],
        "the default and Next selections must be printed in order:\n{stdout}"
    );
}

fn selected_rows_after_export_nexts(next_count: usize) -> Vec<String> {
    let script = format!(
        "input export\nscan plate {}\n{}input select\n",
        abandon_plate(),
        "input next\n".repeat(next_count)
    );
    let output = run_dry_run_with_options(&script, None, "monero-mainnet");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "export selection dry-run failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let export_blocks = stdout
        .split("PAGE ")
        .filter(|block| block.contains("000|EXPORT"))
        .collect::<Vec<_>>();
    let export_block = export_blocks
        .last()
        .copied()
        .expect("the final export selection page is printed");
    export_block
        .lines()
        .filter_map(|line| line.strip_prefix("SEL|"))
        .map(str::to_owned)
        .collect()
}

#[test]
fn product_dry_run_marks_both_wrapped_feather_rows_as_selected() {
    assert_eq!(
        selected_rows_after_export_nexts(3),
        ["JSON: MONERO", "(FEATHER)"],
        "selecting Feather must mark every wrapped row of its input line"
    );
}

#[test]
fn product_dry_run_marks_cake_after_a_wrapped_export_row() {
    assert_eq!(
        selected_rows_after_export_nexts(4),
        ["JSON: MONERO (CAKE)"],
        "selecting Cake after wrapped Feather must not highlight Feather's continuation"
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
        stdout.to_ascii_lowercase().contains("ur:crypto-psbt"),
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

    let review_pages: Vec<&str> = stdout
        .split("\n\n")
        .filter(|block| block.starts_with("PAGE ") && block.contains("000|BITCOIN"))
        .collect();
    assert_eq!(
        review_pages.len(),
        2,
        "the Bitcoin review must print exactly two pages:\n{stdout}"
    );
    assert!(review_pages[0].starts_with("PAGE 1/2 (rows=6)\n"));
    assert!(review_pages[1].starts_with("PAGE 2/2 (rows=6)\n"));
    assert_eq!(
        review_rows(review_pages[0]),
        [
            "BITCOIN",
            "IN 1 / OUT 2",
            "INPUTS INTERNAL 1",
            "EXTERNAL 0",
            "UNVERIFIED 0",
            "PRESIGNED 0",
            "ACCOUNT M/84'/1'/0'",
            "FEE >= 70 SATS",
            "CHANGE 649017 SATS",
            "TO YOU 500 SATS",
            "FEE RATE ~0.50 SAT/VB",
        ],
        "page one physical rows drifted:\n{}",
        review_pages[0]
    );
    assert_eq!(
        review_rows(review_pages[1]),
        [
            "BITCOIN",
            "LOCKTIME 329315",
            "HEIGHT",
            "REPLACEABLE YES",
            "TO YOU 500 SATS",
            "tb1qmtkx2x9h9aujew23n",
            "ck578g83z7cpuk06rwktc",
            "CHANGE 649017 SATS",
            "tb1qn6g3u4cp7zsxf22cd",
            "z3f8fmrtxgf4xuuanaped",
        ],
        "page two physical rows drifted:\n{}",
        review_pages[1]
    );
    assert!(
        review_pages[0].ends_with("FOOT1|K1 BACK K2 NEXT\nFOOT2|HOLD K1 HOME      1/2")
            && review_pages[1].ends_with("FOOT1|K1 BACK BOTH SIGN\nFOOT2|HOLD K1 HOME      2/2"),
        "the review footers drifted:\n{stdout}"
    );
    assert!(
        !stdout.contains("DETAILS ON PAGE 2")
            && !stdout.contains("DETAILS FOLLOW")
            && !stdout.contains("MORE IN DETAILS"),
        "Unified must rely on pagination without a details pointer:\n{stdout}"
    );
    assert!(
        !stdout.contains("SEND "),
        "no output in this self-payment may be labelled send:\n{stdout}"
    );
    assert_eq!(
        stdout
            .lines()
            .filter_map(|line| line.strip_prefix("emit: "))
            .collect::<Vec<_>>(),
        ["crypto-psbt 551 bytes sha256=ec4f4329b2369b91"],
        "the signed artifact receipt must remain byte-for-byte stable:\n{stdout}"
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
        stdout.to_ascii_lowercase().contains("ur:crypto-psbt"),
        "the request after the invalid plate must reach signing"
    );
    assert!(
        !stdout.to_ascii_lowercase().contains("cancelled")
            && !stderr.to_ascii_lowercase().contains("cancel"),
        "the invalid plate must not tear down the product loop"
    );
}

#[test]
fn product_dry_run_plaintext_mnemonics_are_rejected_before_and_after_seed_qr_import() {
    let plaintext_12 = plaintext_mnemonic(&[0u8; 16]);
    let seed_qr = fixture_plate();
    let plaintext_24 = plaintext_mnemonic(&[0x7fu8; 32]);
    let script = format!(
        "input camera\nscan plate {plaintext_12}\nscan plate {seed_qr}\nscan plate {plaintext_24}\n"
    );
    let output = run_dry_run(&script);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let receipts = scan_receipts(&stdout);
    assert_eq!(
        receipts.len(),
        3,
        "both plaintext mnemonics and the SeedQR must be consumed:\n{stdout}"
    );
    assert!(
        receipts[0].contains("001|WRONG QR: SEED PLATE")
            && !receipts[0].contains("KEY SESSION ALIVE"),
        "a plaintext mnemonic must not create a session:\n{}",
        receipts[0]
    );
    assert!(
        receipts[1].contains("001|KEY LOADED") && receipts[1].contains("004|KEY SESSION ALIVE"),
        "the standard SeedQR must still import the fixture session:\n{}",
        receipts[1]
    );
    assert!(
        receipts[2].contains("001|WRONG QR") && receipts[2].contains("004|KEY SESSION ALIVE"),
        "a plaintext mnemonic must preserve the imported session:\n{}",
        receipts[2]
    );
    assert_eq!(stdout.matches("DRY-SCAN plate").count(), 3);
    assert!(
        !stdout.contains("emit:") && !stdout.to_ascii_lowercase().contains("cancelled"),
        "rejected plaintext must not sign or tear down the product loop:\n{stdout}"
    );
    assert!(
        !stdout.contains(&plaintext_12)
            && !stdout.contains(&plaintext_24)
            && !stderr.contains(&plaintext_12)
            && !stderr.contains(&plaintext_24),
        "the dry-run leaked plaintext mnemonic text"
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
        !stdout.to_ascii_lowercase().contains("ur:crypto-psbt") && !stdout.contains("emit:"),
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
    let abandon_plate = abandon_plate();
    let request = pairing_request_path();
    let script = format!(
        "input camera\nscan plate {plate}\nscan request {}\nscan plate {abandon_plate}\nscan request {}\n",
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

    let frames = stdout_ur_frames(&stdout);
    assert!(
        !frames.is_empty()
            && frames
                .iter()
                .all(|frame| frame.to_ascii_lowercase().starts_with("ur:xmr-keyimage/")),
        "stdout must carry the pairing UR frame set\nstdout:\n{stdout}"
    );
    let response = decode_ur_frames(&frames.join("\n"));
    let request_payload =
        decode_ur_frames(&fs::read_to_string(&request).expect("read the pairing request fixture"));
    let session = KeySession::from_entropy(&[0x22u8; 32], b"").expect("public KI fixture session");
    let view_sk = session.monero().view_sk.expose();
    let (request_pk1, request_pk2, _) =
        decrypt_export_payload(&request_payload, OUTPUT_EXPORT_MAGIC, view_sk)
            .expect("decrypt the pairing request");
    let (response_pk1, response_pk2, plain) =
        decrypt_export_payload(&response, KEY_IMAGE_EXPORT_MAGIC, view_sk)
            .expect("decrypt the pairing response");
    assert_eq!(
        response_pk1, request_pk1,
        "response spend pubkey must match request"
    );
    assert_eq!(
        response_pk2, request_pk2,
        "response view pubkey must match request"
    );

    let mut records = [([0u8; 32], [0u8; 64]); 4];
    let count = deserialize_key_images_into(&plain, &mut records).expect("parse key-image records");
    assert_eq!(
        count, 4,
        "the 1020 capture must return four key-image records"
    );
    assert_eq!(plain.len(), count * KEY_IMAGE_RECORD_LEN, "record geometry");
    for (record, golden) in records.iter().zip(GOLDEN_KI_1020.iter()) {
        assert_eq!(record.0, *golden, "key image must match the 1020 golden");
    }

    assert!(
        !stdout.contains("KEY REPLACED") && !stderr.contains("KEY REPLACED"),
        "paired-stage plate rejection must not replace the owner session\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains(&plate)
            && !stderr.contains(&plate)
            && !stdout.contains(&abandon_plate)
            && !stderr.contains(&abandon_plate),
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
    assert_eq!(
        host_entropy_reads(&stderr),
        1,
        "the rejected plate and repeated pairing must perform one entropy read and one emit\nstderr:\n{stderr}"
    );
}

#[test]
fn product_dry_run_two_distinct_randomized_requests_read_entropy_twice() {
    let plate = ki_fixture_plate();
    let pairing = pairing_request_path();
    let unsigned = leg3_never_paired_request_path();
    let script = format!(
        "input wire\ninput camera\nscan plate {plate}\nscan request {}\nscan cancel\ninput camera\nscan plate {plate}\nscan request {}\n",
        pairing.display(),
        unsigned.display()
    );
    let output = run_dry_run_with_options(&script, Some("6"), "monero-stagenet");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for type_name in ["xmr-keyimage", "xmr-txsigned"] {
        assert_eq!(
            stdout
                .lines()
                .filter(|line| line.starts_with(&format!("emit: {type_name} ")))
                .count(),
            1,
            "{type_name} must emit exactly once\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
    assert_eq!(
        host_entropy_reads(&stderr),
        2,
        "pairing and signing are distinct randomized requests and must each read entropy once\nstderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("/dev/hwrng") && !stderr.contains("entropy unavailable"),
        "host dry-run must use only host entropy and must not fail closed\nstderr:\n{stderr}"
    );
}

#[test]
fn product_dry_run_wrong_seed_pairing_reports_seed_mismatch() {
    let request = pairing_request_path();
    let script = format!(
        "input camera\nscan plate {}\nscan request {}\n",
        abandon_plate(),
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
        "input camera\nscan plate {}\nscan request {}\n",
        abandon_plate(),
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

#[test]
fn product_dry_run_keyed_view_signs_real_leg3_without_pairing() {
    let request = leg3_never_paired_request_path();
    let plate = ki_fixture_plate();
    let script = format!(
        "input wire\ninput camera\nscan plate {plate}\nscan request {}\n",
        request.display()
    );
    let output = run_dry_run_with_options(&script, None, "monero-stagenet");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "product dry-run failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let indexed = stdout.find("WIRE INDEXED").expect("MAIN starts indexed");
    let keyed = stdout
        .find("WIRE KEYED")
        .expect("input wire repaints MAIN keyed");
    assert!(
        indexed < keyed,
        "the initial indexed page must precede the toggled keyed page\nstdout:\n{stdout}"
    );
    assert_eq!(
        stdout
            .lines()
            .filter(|line| line.starts_with("emit: xmr-txsigned "))
            .count(),
        1,
        "the keyed request must emit exactly one signed artifact\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.to_ascii_lowercase().contains("ur:xmr-keyimage"),
        "the no-pairing keyed flow must not emit a key-image leg\nstdout:\n{stdout}"
    );
    assert_eq!(
        host_entropy_reads(&stderr),
        1,
        "one randomized keyed request must read entropy exactly once\nstderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("/dev/hwrng"),
        "dry-run must not probe the TRNG\nstderr:\n{stderr}"
    );

    let frames: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.get(..3)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("ur:"))
        })
        .collect();
    assert!(
        !frames.is_empty()
            && frames
                .iter()
                .all(|frame| frame.to_ascii_lowercase().starts_with("ur:xmr-txsigned/")),
        "stdout must carry the signed UR frame set\nstdout:\n{stdout}"
    );

    // The decoder arena must accept the selected profile's actual product D3 fragment,
    // not merely the larger resource ceiling shared by every LuckyFox profile.
    let profile_d3_fragment_len: usize = env!("SHLOSILO_QR_D3_FRAGMENT_LEN")
        .parse()
        .expect("generated QR D3 fragment length is an integer");
    if shlosilo::limits::UR_INBOUND_FRAGMENT_MAX < profile_d3_fragment_len {
        return;
    }

    let layout = UrDecodeWsLayout::compute();
    let mut workspace = vec![0u8; layout.total];
    let handle = ur_decode_ws_place(&mut workspace).expect("place UR decode workspace");
    let decoder = unsafe { &mut *handle };
    for frame in &frames {
        decoder
            .receive_frame(frame)
            .expect("receive signed UR frame");
    }
    assert!(decoder.complete(), "the signed UR frame set must complete");
    let needed = decoder
        .payload_len()
        .expect("signed payload length")
        .expect("completed signed payload");
    let mut signed = vec![0u8; needed];
    let len = decoder
        .payload_into(&mut signed)
        .expect("copy signed payload")
        .expect("completed signed payload");
    signed.truncate(len);

    let session = KeySession::from_entropy(&[0x22u8; 32], b"").expect("public lab session");
    let plain = decrypt_signed_txset(&signed, session.monero().view_sk.expose())
        .expect("decrypt the signed leg-3 artifact");

    let mut ptx = core::array::from_fn::<Option<PendingTx<'_>>, 2, _>(|_| None);
    let mut selected = [0u8; 256];
    let mut key_images_str = [0u8; 4096];
    let mut dests = core::array::from_fn::<_, 16, _>(|_| TxDestinationEntry::default());
    let mut sources = core::array::from_fn::<Option<TxSourceEntry>, 32, _>(|_| None);
    let mut splitted = core::array::from_fn::<_, 64, _>(|_| TxDestinationEntry::default());
    let mut construction_selected = [0usize; 256];
    let mut extra = [0u8; 8192];
    let mut construction_dests =
        core::array::from_fn::<_, 64, _>(|_| TxDestinationEntry::default());
    let mut subaddr_indices = [0u32; 256];
    let mut key_images = [[0u8; 32]; 128];
    let mut tx_key_images =
        core::array::from_fn::<TxKeyImageEntry, 320, _>(|_| TxKeyImageEntry::default());
    let parsed = deserialize_signed_plain(
        &plain,
        &mut SignedTxSetPools {
            ptx: &mut ptx,
            sel: &mut selected,
            ki_str: &mut key_images_str,
            dests: &mut dests,
            sources: &mut sources,
            splitted: &mut splitted,
            cons_sel: &mut construction_selected,
            extra: &mut extra,
            cons_dests: &mut construction_dests,
            subidx: &mut subaddr_indices,
            key_images: &mut key_images,
            tx_key_images: &mut tx_key_images,
        },
    )
    .expect("parse signed plaintext");

    assert!(
        parsed.key_images.is_empty(),
        "keyed view must keep positional key_images empty"
    );
    assert_eq!(
        parsed.tx_key_images.len(),
        16,
        "keyed view must carry all 14 leg-3 transfers plus 2 new outputs"
    );
}
