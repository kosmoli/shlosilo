//! Linux stdout-failure regression for the real desktop binary.
//!
//! The shared ETH URI is decoded and its request origin/chain id are retained while
//! the transaction body is replaced with a valid EIP-1559 call carrying blind
//! calldata. The positive control proves the fixture reaches the independent
//! calldata confirmation page; `/dev/full` then proves a failed render cannot be
//! followed by signing or artifact emission.

#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[allow(dead_code)]
#[path = "../../../tests/common/eth_consts.rs"]
mod eth_consts;

use shlosilo::chain::eth::rlp;
use shlosilo::encoding::cbor;
use shlosilo::ur::ur_decode;
use shlosilo::ur::ur_encode::{self, UrTypeTag};

const SEED_HEX: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

fn blind_eth_request_from_shared() -> String {
    let shared =
        ur_decode::decode(eth_consts::ETH_SIGN_REQUEST_URI).expect("shared ETH UR decodes");
    let request = cbor::decode(shared.as_ref()).expect("shared ETH request is CBOR");
    let origin = request
        .map_get_uint(1)
        .expect("shared request origin lookup")
        .expect("shared request has an origin");
    let origin = match origin {
        cbor::Cbor::Tag(tag, raw) => cbor::encode_tag(tag, raw),
        other => panic!("shared request origin is not tagged: {other:?}"),
    };
    let chain_id = request
        .map_get_uint(4)
        .expect("shared chain-id lookup")
        .expect("shared request has a chain id")
        .as_uint()
        .expect("shared chain id is a uint");
    assert_eq!(chain_id, 1, "shared ETH fixture is mainnet");

    let calldata = [0xde, 0xad, 0xbe, 0xef, 0x00];
    let mut body = vec![0x02u8];
    body.extend_from_slice(&rlp::encode_list(&[
        rlp::encode_uint(1),
        rlp::encode_uint(7),
        rlp::encode_uint(1_000_000_000),
        rlp::encode_uint(2_000_000_000),
        rlp::encode_uint(60_000),
        rlp::encode_bytes(&[0x11u8; 20]),
        rlp::encode_uint(1),
        rlp::encode_bytes(&calldata),
        rlp::encode_list(&[]),
    ]));
    let payload = cbor::encode_map(&[
        (cbor::encode_uint(1), origin),
        (cbor::encode_uint(2), cbor::encode_bytes(&body)),
        (cbor::encode_uint(3), cbor::encode_uint(4)),
        (cbor::encode_uint(4), cbor::encode_uint(chain_id)),
    ]);
    ur_encode::encode(UrTypeTag::EthSignRequest, &payload)
        .expect("blind ETH request encodes")
        .as_str()
        .to_owned()
}

fn scratch_dir(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "shlosilo-desktop-render-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

fn run(request: &Path, out: &Path, stdout: Stdio) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_shlosilo-flux-desktop"))
        .arg("--in")
        .arg(request)
        .arg("--out")
        .arg(out)
        .args([
            "--seed-hex",
            SEED_HEX,
            "--rows",
            "64",
            "--network",
            "mainnet",
        ])
        .stdin(Stdio::piped())
        .stdout(stdout)
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn desktop binary");
    child
        .stdin
        .take()
        .expect("desktop stdin")
        .write_all(b"y\ny\n")
        .expect("write two confirmations");
    child.wait_with_output().expect("desktop exits")
}

#[test]
fn dev_full_render_failure_exits_seven_without_artifact_or_panic() {
    let dir = scratch_dir("dev-full");
    let request_path = dir.join("request.ur");
    let out_path = dir.join("reply.ur");
    fs::write(&request_path, blind_eth_request_from_shared()).expect("write blind request");

    let control = run(&request_path, &out_path, Stdio::piped());
    let control_stdout = String::from_utf8_lossy(&control.stdout);
    let control_stderr = String::from_utf8_lossy(&control.stderr);
    assert!(
        control.status.success(),
        "positive control must sign: status={:?} stderr={control_stderr}",
        control.status
    );
    assert!(
        control_stdout.contains("CONFIRM CALLDATA")
            && control_stdout.contains("CALLDATA KECCAK256"),
        "positive control must reach blind confirmation: {control_stdout}"
    );
    assert_eq!(
        control_stderr.matches("action [").count(),
        2,
        "positive control must consume exactly two confirmations: {control_stderr}"
    );
    assert!(out_path.exists(), "positive control must emit an artifact");
    fs::remove_file(&out_path).expect("remove positive-control artifact");

    let full = File::options()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    let failed = run(&request_path, &out_path, Stdio::from(full));
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert_eq!(
        failed.status.code(),
        Some(7),
        "render failure must exit 7; artifact_exists={} stderr={stderr}",
        out_path.exists()
    );
    assert!(
        !out_path.exists(),
        "render failure must not emit an artifact"
    );
    assert!(stderr.contains("render failed"), "stderr={stderr}");
    assert!(!stderr.contains("panicked"), "stderr={stderr}");

    fs::remove_dir_all(&dir).ok();
}
