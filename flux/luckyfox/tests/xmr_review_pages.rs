//! The XMR review page as the carrier actually prints it (`--dump-pages`).
//!
//! This is the product surface (design 2026-11-30 §9): the rows here are the rows the glass
//! paints, produced through the same `layout::compose` the board uses, by the same session
//! (`run_once`) with the same forms builders. A pin at the data layer alone would not catch a
//! carrier that printed the wrong page, and a pin on the artifact alone would not catch a
//! review that never happened — so this file drives the binary and reads its stdout.
//!
//! Two things must hold, and they pull in opposite directions:
//!
//! * the wallet's own figures appear (`0.001` / `0.09896958` / `0.00003042`, from the lab
//!   fixture's `describe_transfer` record), with their unit;
//! * nothing derived from the container ever appears — no type name, no magic, no hex. The
//!   page may only draw fixed words, re-rendered numbers, and the destination address.
//!
//! The fixture is the stagenet lab container (watch-only `transfer 0.001 XMR` to the same
//! wallet), public test material: it is encrypted under a key derived from entropy `0x22×32`.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The stagenet lab wallet's BIP-39 seed — the `--seed-hex` the device would be told to use.
const LAB_SEED_HEX: &str = "70917bed4c059d5cefa8511eb432b7a39cfb96ef6687e72e68f61abb5d038e94c3c8251a7aef75ae2e641c9d6500ab3ac0bcb9e26abfa06a2c62ef77fb1fcb5f";
/// The same wallet's stagenet address: what the fixture pays (a self-transfer).
const LAB_ADDRESS: &str = "59XTb28LSyCW8V1vMQZcfLFNuVUTTm8rp23NRiULyUbdQ8eWa4kNygGdCMjuTF8yHW7kySrSq7qbQLfkaPAycvEBDdVAWtX";
const LAB_UNSIGNED: &[u8] = include_bytes!("../../../tests/fixtures/xmr_stagenet_lab_unsigned.bin");
/// Rows per page the acceptance run uses (the glass holds 12; 6 keeps a page readable).
const ROWS: usize = 6;

/// A recorded frame set for the lab container, written where `--in` can read it.
///
/// Two fountain rounds of source parts, which is what `~/works/xmr-stagenet-lab/make_ur.sh`
/// produced for the same container: one round is exactly enough, the second covers a dropped
/// frame the way a re-scanned carousel would.
fn frames_file(name: &str) -> PathBuf {
    use shlosilo::ur::ur_multipart::UrMultipartEncoder;
    let mut encoder =
        UrMultipartEncoder::new("xmr-txunsigned", LAB_UNSIGNED, 200).expect("encoder");
    let fragments = encoder.fragment_count();
    let mut text = String::new();
    for _ in 0..(2 * fragments + 2) {
        text.push_str(&encoder.next_frame().expect("frame"));
        text.push('\n');
    }
    let path = std::env::temp_dir().join(format!(
        "shlosilo-luckyfox-xmr-review-{}-{name}.txt",
        std::process::id()
    ));
    std::fs::write(&path, text).expect("write the frame set");
    path
}

/// Run the carrier binary in `--dump-pages` mode and hand back `(exit ok, stdout, stderr)`.
fn dump_pages(frames: &Path, seed_hex: &str) -> (bool, String, String) {
    let binary = env!("CARGO_BIN_EXE_shlosilo-flux-luckyfox");
    let output = Command::new(binary)
        .arg("--dump-pages")
        .arg("--in")
        .arg(frames)
        .arg("--rows")
        .arg(ROWS.to_string())
        .arg("--seed-hex")
        .arg(seed_hex)
        .arg("--network")
        .arg("monero-stagenet")
        .output()
        .expect("run the carrier");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The text of every printed row, in order, with the `NNN|` / `PAGE` / `FOOT` framing removed.
fn row_texts(stdout: &str) -> Vec<String> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let Some((prefix, text)) = line.split_once('|') else {
            continue;
        };
        if prefix.len() == 3 && prefix.bytes().all(|b| b.is_ascii_digit()) {
            rows.push(text.to_string());
        }
    }
    rows
}

/// §9 pins 1 + 2 — the page is printed, carries the wallet's figures, and leaks nothing.
#[test]
fn dump_pages_prints_the_lab_review_page() {
    let frames = frames_file("lab");
    let (ok, stdout, stderr) = dump_pages(&frames, LAB_SEED_HEX);
    assert!(
        ok,
        "--dump-pages failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let rows = row_texts(&stdout);
    for wanted in [
        "XMR SEND",
        "IN 1 / OUT 1",
        "SEND 0.001 XMR",
        "CHANGE 0.09896958 XMR",
        "FEE 0.00003042 XMR",
        "AMOUNT 0.001 XMR",
    ] {
        assert!(
            rows.iter().any(|row| row == wanted),
            "the page is missing the row {wanted:?}\nrows: {rows:#?}"
        );
    }
    assert_eq!(
        stdout
            .lines()
            .filter(|line| line.starts_with("PAGE "))
            .count(),
        2,
        "the destination block does not fit page one, so the review is two pages\n{stdout}"
    );

    // The address is drawn whole: the rows that hold it are the rows that have no space in
    // them (every other row is words), and concatenated they ARE the address.
    let mut shown = String::new();
    for row in &rows {
        if let Some(rest) = row.strip_prefix("TO: ") {
            shown.push_str(rest);
        } else if !row.contains(' ') && row.bytes().all(|b| LAB_ADDRESS.as_bytes().contains(&b)) {
            shown.push_str(row);
        }
    }
    assert_eq!(
        shown, LAB_ADDRESS,
        "the printed rows must contain the whole destination address, in order"
    );

    // And nothing of the container: no type name, no magic, no hex blob.
    let everything = format!("{stdout}{stderr}");
    let lowered = everything.to_ascii_lowercase();
    for banned in [
        "xmr-txunsigned",
        "crypto-monero-tx",
        "monero unsigned",
        "monero",
        "unsigned",
        "4046",
        "bp_version",
    ] {
        assert!(
            !lowered.contains(banned),
            "the dump mentions {banned:?}, which is not a thing this page may show:\n{everything}"
        );
    }
    let _ = std::fs::remove_file(&frames);
}

/// §9 pin 4 — a wrong view key (here: the wrong seed) refuses in forms' fixed words, and no
/// review row is printed at all.
#[test]
fn a_wrong_seed_refuses_without_printing_a_review() {
    let frames = frames_file("wrong-seed");
    let wrong_seed = "11".repeat(64);
    let (ok, stdout, stderr) = dump_pages(&frames, &wrong_seed);
    assert!(
        !ok,
        "a container this seed cannot decrypt must not end in success\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let rows = row_texts(&stdout);
    assert!(
        !rows.iter().any(|row| row == "XMR SEND"),
        "no review page may exist for a refused request\nrows: {rows:#?}"
    );
    assert!(
        !rows.iter().any(|row| row.starts_with("SEND ")),
        "no amount row may exist for a refused request\nrows: {rows:#?}"
    );
    // forms' word table for seed mismatch, verbatim — never a code, never the payload.
    // Reassembled from the rows because the glass wraps at 21 columns.
    let words = rows.join(" ");
    assert!(
        words.contains("SIGN FAILED"),
        "the refusal must print forms' fixed words\nrows: {rows:#?}"
    );
    assert!(
        words.contains("SEED DOES NOT MATCH") && words.contains("SCAN THE MATCHING SEED PLATE"),
        "the seed-mismatch phrase and its recovery action, not a diagnostic\nrows: {rows:#?}"
    );
    assert!(
        !stdout.contains(LAB_ADDRESS),
        "a refusal must not show the request's destination\nstdout:\n{stdout}"
    );
    let _ = std::fs::remove_file(&frames);
}
