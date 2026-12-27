//! Real-process restart coverage for request-bound XMR signing entropy.
//!
//! Each child execs this test binary, opens a fresh source, acquires once, and
//! signs the same real request/session. The parent compares the artifacts and
//! callback receipts across three independent processes.

#![cfg(all(feature = "chain-xmr", feature = "alloc-fallback"))]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use common::rng_ffi::{
    sign_prepared, AttemptHandle, EntropyScript, ReviewContext, ReviewHandle, SourceHandle,
};
use common::xmr_lab::LAB_UNSIGNED;
use shlosilo::ffi::rng_source::shlosilo_review_attempt_id_ffi;
use shlosilo::network::Network;
use shlosilo::rng::identity::SessionIdentity;
use shlosilo::types::key_session::KeySession;

const CHILD: &str = "SHLOSILO_RNG_PROCESS_RESTART_CHILD";
const TEST_NAME: &str = "process_restart_uses_fresh_entropy_and_reproduces_the_first_artifact";
const SESSION_ID: SessionIdentity = SessionIdentity([0x36; 32]);
const ATTEMPT_NONCE: u64 = 12;
const ROOT_A: [u8; 32] = [0x5a; 32];
const ROOT_B: [u8; 32] = [0xa5; 32];

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "shlosilo-rng-process-restart-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&path).expect("create isolated child-output directory");
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ChildReceipt {
    pid: u32,
    calls: usize,
}

fn parse_receipt(bytes: &[u8]) -> ChildReceipt {
    let text = std::str::from_utf8(bytes).expect("child receipt is UTF-8");
    let mut pid = None;
    let mut calls = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("pid=") {
            pid = Some(value.parse::<u32>().expect("child pid"));
        } else if let Some(value) = line.strip_prefix("calls=") {
            calls = Some(value.parse::<usize>().expect("callback count"));
        }
    }
    ChildReceipt {
        pid: pid.expect("child pid receipt"),
        calls: calls.expect("callback-count receipt"),
    }
}

fn run_child(label: &str, artifact_path: &Path, receipt_path: &Path) {
    let root = match label {
        "a" => ROOT_A,
        "b" => ROOT_B,
        other => panic!("unknown child root label {other}"),
    };
    let session = KeySession::from_entropy(&[0x22; 32], b"").expect("public lab KeySession");
    let context = ReviewContext::new("xmr-txunsigned", Network::MoneroStagenet as u8, 0, 1, None);
    let mut review =
        ReviewHandle::open(&session, LAB_UNSIGNED, &context, SESSION_ID, ATTEMPT_NONCE)
            .expect("real XMR request reviews");
    assert_eq!(
        review.requirement(),
        1,
        "XMR signing requires request entropy"
    );

    let mut attempt_id = [0u8; 32];
    let rc = unsafe { shlosilo_review_attempt_id_ffi(review.as_ptr(), attempt_id.as_mut_ptr()) };
    assert_eq!(rc, 0, "review attempt-id query succeeds: {rc}");

    // The second scripted root is a sentinel: a duplicate callback is observable
    // in the receipt instead of failing early for an exhausted script.
    let mut source =
        SourceHandle::open(EntropyScript::from_roots([root, root])).expect("entropy source opens");
    let mut entropy = source
        .acquire(&attempt_id)
        .expect("request entropy acquires for this process");
    assert_eq!(
        source.script().calls(),
        1,
        "acquire calls entropy exactly once"
    );
    assert_eq!(source.close(), 0, "source closes after acquisition");

    let mut attempt = AttemptHandle::prepare(&mut review, Some(&mut entropy))
        .expect("fresh process prepares the reviewed attempt");
    assert!(review.as_ptr().is_null(), "prepare consumes the review");
    assert!(
        entropy.as_ptr().is_null(),
        "prepare consumes request entropy"
    );
    let signed = sign_prepared(&mut attempt, &[]);
    assert_eq!(signed.rc, 0, "prepared XMR sign succeeds: {}", signed.rc);
    assert!(!signed.bytes.is_empty(), "signed artifact is non-empty");
    assert!(attempt.as_ptr().is_null(), "signing consumes the attempt");
    shlosilo::chain::xmr::signed_txset::decrypt_signed_txset(
        &signed.bytes,
        session.monero().view_sk.expose(),
    )
    .expect("emitted bytes decrypt as a real signed txset for the reviewed session");

    fs::write(artifact_path, &signed.bytes).expect("write child artifact");
    fs::write(
        receipt_path,
        format!(
            "pid={}\ncalls={}\n",
            std::process::id(),
            source.script().calls()
        ),
    )
    .expect("write child receipt");
}

fn run_child_process(dir: &TempDir, label: &str) -> (ChildReceipt, Vec<u8>) {
    let artifact_path = dir.join(&format!("{label}.artifact"));
    let receipt_path = dir.join(&format!("{label}.receipt"));
    let output = Command::new(std::env::current_exe().expect("current test executable"))
        .args(["--exact", TEST_NAME])
        .env(CHILD, label)
        .env("SHLOSILO_RNG_PROCESS_RESTART_ARTIFACT", &artifact_path)
        .env("SHLOSILO_RNG_PROCESS_RESTART_RECEIPT", &receipt_path)
        .output()
        .expect("spawn independent test process");
    assert!(
        output.status.success(),
        "child {label} failed: stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let receipt = parse_receipt(&fs::read(receipt_path).expect("read child receipt"));
    let artifact = fs::read(artifact_path).expect("read child artifact");
    (receipt, artifact)
}

#[test]
fn process_restart_uses_fresh_entropy_and_reproduces_the_first_artifact() {
    if let Ok(label) = std::env::var(CHILD) {
        let artifact =
            std::env::var("SHLOSILO_RNG_PROCESS_RESTART_ARTIFACT").expect("child artifact path");
        let receipt =
            std::env::var("SHLOSILO_RNG_PROCESS_RESTART_RECEIPT").expect("child receipt path");
        run_child(&label, Path::new(&artifact), Path::new(&receipt));
        return;
    }

    let dir = TempDir::new();
    let (first, first_artifact) = run_child_process(&dir, "a");
    let (second, second_artifact) = run_child_process(&dir, "b");
    let (third, third_artifact) = run_child_process(&dir, "a");

    assert_eq!(first.calls, 1, "first process calls entropy exactly once");
    assert_eq!(second.calls, 1, "second process calls entropy exactly once");
    assert_eq!(third.calls, 1, "third process calls entropy exactly once");
    assert_ne!(first.pid, second.pid, "children are independent processes");
    assert_ne!(first.pid, third.pid, "restart uses another process");
    assert_ne!(second.pid, third.pid, "restart uses another process");

    // The request, session, context, and attempt id are identical in every
    // process. A token/source inherited from root A could not produce root B's
    // artifact; the third process proves root A is reproducible, not cached.
    assert_ne!(
        first_artifact, second_artifact,
        "different process-local roots produce different signed artifacts"
    );
    assert_eq!(
        first_artifact, third_artifact,
        "the first root reproduces its artifact after two process restarts"
    );
}
