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
        "k1 export k2 camera",
        "ur:crypto-psbt",
        "ur:crypto-account",
        "frames:",
    ] {
        assert!(
            stdout.contains(wanted),
            "stdout is missing {wanted:?}\nstderr:\n{stderr}"
        );
    }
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
