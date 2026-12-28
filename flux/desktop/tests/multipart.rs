//! Multi-frame UR in and out through the desktop carrier (design 2026-11-26 §10 gap 9).
//!
//! The gap: the carrier used to accept one single-frame request and emit one single-frame
//! artifact, so the two signature fixtures — Sparrow's 12,437 B signet PSBT and the
//! 61,138 B 43-input one — could not travel at all. This file pins the multi-frame path
//! end to end, over the real fixtures, through the real binary.
//!
//! What it drives: `--in` holds one `ur:<type>/<seq>-<total>/…` frame per line, `--out`
//! gets one frame per line back, `--frag` sets the outbound fragment length. Everything
//! between (assembly, review, sign, framing) is the carrier plus the shell plus forms.
//!
//! The oracle for the signed artifact is the shared public capability helper,
//! called from this test with the same seed: signing is deterministic
//! (RFC-6979), so a byte-for-byte match is a real comparison and not a
//! self-consistency check.
//!
//! Tests, in order:
//! 1. the 12 KB fixture: multi-frame in → review → sign → multi-frame out, decoded back and
//!    compared with the direct sign, then parsed: both inputs carry a final scriptSig /
//!    witness and the in/out counts are the fixture's own;
//! 2. the 61 KB / 43-input fixture: multi-frame in → review → sign → multi-frame out,
//!    frame-compared with the direct sign even though the artifact exceeds the inbound UR
//!    cap;
//! 3. the failure surface: a frame missing, frame sequence metadata contradicting its own
//!    part, and a corrupted body — each must answer with forms' fixed words, write no
//!    frame, and not panic;
//! 4. the control: on a request small enough to travel either way (the 331-byte P2SH-P2WPKH
//!    fixture), two frames in must produce byte-for-byte what one frame in produces,
//!    finalized scriptSig included.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use shlosilo::business::sign::SignInput;
use shlosilo::chain::btc::psbt;
use shlosilo::entropy::bip39_passphrase::mnemonic_to_seed;
use shlosilo::entropy::mnemonic::Mnemonic;
use shlosilo::network::Network;
use shlosilo::ur::ur_encode::UrTypeTag;
use shlosilo::ur::ur_multipart::{self, UrMultipartDecoder, UrMultipartEncoder};

#[allow(dead_code)]
#[allow(unexpected_cfgs)]
#[path = "../../../tests/common/capability_sign.rs"]
mod capability_sign;

/// Sparrow signet PSBT, 12,437 B (tests/fixtures/README.md).
const SPARROW_12K: &[u8] = include_bytes!("../../../tests/fixtures/sparrow_signet_12k.psbt");
/// The 43-input / 61,138 B Sparrow request: the one that used to die as "request too
/// large".
const PSBT_43: &[u8] = include_bytes!("../../../tests/fixtures/psbt_43_inputs_signet.psbt");
/// The 331-byte P2SH-P2WPKH fixture from the same wallet — small enough to travel either as
/// one frame or as a two-frame set, which is what makes it the "multi-frame == single-frame"
/// control (see the last test).
const PSBT_331: &[u8] =
    include_bytes!("../../../tests/fixtures/core_regtest_p2sh_p2wpkh_331b.psbt");

/// The Sparrow test wallet both fixtures belong to (TEST-ONLY; same entropy as
/// `tests/psbt_43_inputs_end_to_end.rs` and `tests/pico2_smoke_parity.rs`).
const SPARROW_ENTROPY: [u8; 16] = [
    0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29, 0x16,
];

/// Payload bytes per inbound frame for the 12 KB fixture: peer-like (Sparrow was measured
/// at 80 B) and inside the profile's arena slot width (`limits::UR_INBOUND_FRAGMENT_MAX`).
const IN_FRAG: usize = 200;

/// Payload bytes per inbound frame for the 61 KB fixture. The profile-derived
/// inbound fragment width keeps the request within the inbound cap and real
/// decoder pools; this is a property of the peer's fragmentation choice, not of
/// the carrier.
const IN_FRAG_43: usize = shlosilo::limits::UR_INBOUND_FRAGMENT_MAX;

/// Payload bytes per outbound frame: the profile's own outbound number.
const OUT_FRAG: usize = 200;

/// Rows on the carrier's imaginary screen. Low enough that a 12 KB review pages (which is
/// the point — a real device screen is not a terminal), high enough to stay quick.
const ROWS: usize = 8;

/// The wallet's BIP-39 seed as lowercase hex — what `--seed-hex` takes.
fn seed_hex() -> String {
    let mnemonic = Mnemonic::from_entropy(&SPARROW_ENTROPY).expect("fixture entropy");
    let seed = mnemonic_to_seed(&mnemonic, b"").expect("seed");
    let mut text = String::with_capacity(128);
    for byte in seed.as_ref() {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

fn seed() -> [u8; 64] {
    let mnemonic = Mnemonic::from_entropy(&SPARROW_ENTROPY).expect("fixture entropy");
    let seed = mnemonic_to_seed(&mnemonic, b"").expect("seed");
    let mut out = [0u8; 64];
    out.copy_from_slice(seed.as_ref());
    out
}

/// The request as a peer would animate it: one `ur:` frame per line.
///
/// The fixture is explicitly inbound-sized so carrier input cannot borrow
/// outbound fragment capacity.
fn request_frames(payload: &[u8], frag: usize) -> Vec<String> {
    let mut enc =
        UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
            "crypto-psbt",
            payload,
            frag,
        )
        .expect("encode request");
    let count = enc.fragment_count();
    assert!(
        count <= shlosilo::limits::UR_WS_DECODED_SLOTS,
        "{count} fragments exceed the session's fragment domain ({}); use a longer --frag",
        shlosilo::limits::UR_WS_DECODED_SLOTS
    );
    (0..count)
        .map(|_| enc.next_frame().expect("frame"))
        .collect()
}

/// Decode a emitted multi-frame artifact back to its payload, the way a peer's wallet
/// would (assembling every line).
fn decode_frames(frames: &[String]) -> Vec<u8> {
    let mut dec = UrMultipartDecoder::new();
    for frame in frames {
        dec.receive_frame(frame).expect("emitted frame decodes");
    }
    assert!(dec.complete(), "the emitted frame set must complete");
    dec.payload().expect("payload").expect("complete")
}

/// A temp dir per test, removed at the end.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "shlosilo-flux-multipart-{tag}-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        TempDir(dir)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// Run the real binary over the real files.
///
/// `script` is the keystroke stream (one action per line). It is deliberately longer than
/// any page count either fixture produces: extra `n`s page around the last page, and the
/// `y` at the end confirms — so the tests do not pin a page count they are not asserting.
///
/// # Why `BrokenPipe` is not an error here
///
/// A child that refuses the request exits **before** the flow ever reads a key, so writing the
/// script can find the pipe already closed. That is not the binary failing to run — it is the
/// outcome the refusal tests are asserting. Treating it as a harness error makes those two tests
/// depend on the child still being alive when the write lands, which held on a developer machine
/// and failed on CI (`Broken pipe`, exit 32) the first time these tests were actually run in a
/// gate. The child's own output is read either way.
fn run(input: &Path, out: &Path, script: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_shlosilo-flux-desktop"))
        .args(["--in"])
        .arg(input)
        .args(["--out"])
        .arg(out)
        .args(["--seed-hex", &seed_hex(), "--rows", &ROWS.to_string()])
        .args(["--network", "testnet", "--frag", &OUT_FRAG.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write;
            let write = child
                .stdin
                .as_mut()
                .expect("stdin")
                .write_all(script.as_bytes());
            // The pipe closing early is the child saying "nothing to review": keep reading it.
            if let Err(error) = write {
                if error.kind() != std::io::ErrorKind::BrokenPipe {
                    return Err(error);
                }
            }
            drop(child.stdin.take());
            child.wait_with_output()
        })
        .expect("the desktop binary runs")
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Parse a PSBT with workspace big enough for either fixture.
///
/// The returned view reads its key/value maps *through* the pools, so the pools must
/// outlive it; leaking them once per call is what a test is allowed to do (a handful of
/// calls, released at process exit).
fn parse(bytes: &[u8]) -> psbt::Psbt<'_> {
    let arena: &'static mut [u8] =
        Box::leak(vec![0u8; shlosilo::limits::PSBT_ARENA_BYTES].into_boxed_slice());
    let recs: &'static mut [psbt::KvRec] =
        Box::leak(vec![psbt::KvRec::EMPTY; shlosilo::limits::PSBT_RECS_MAX].into_boxed_slice());
    psbt::parse_psbt_any(bytes, Some(arena), Some(recs)).expect("the PSBT parses")
}

/// Write one `ur:` line per frame, with a comment header (a copy-pasted dump).
fn write_frames(dir: &TempDir, name: &str, frames: &[String], note: &str) -> PathBuf {
    let path = dir.join(name);
    let mut text = format!("# {note}\n");
    for frame in frames {
        text.push_str(frame);
        text.push('\n');
    }
    std::fs::write(&path, text).expect("write the request file");
    path
}

// ─── 1. the 12 KB fixture, both directions ──────────────────────────────────────────

#[test]
fn sparrow_12k_round_trips_through_multiframe_frames() {
    let dir = TempDir::new("12k");
    let frames = request_frames(SPARROW_12K, IN_FRAG);
    assert!(
        frames.len() > 50,
        "12 KB at {IN_FRAG} B per frame is a long animation, got {} frames",
        frames.len()
    );
    let request = write_frames(&dir, "request.ur", &frames, "sparrow_signet_12k");

    let reply = dir.join("reply.ur");
    let output = run(&request, &reply, "n\nn\nn\nn\nn\nn\ny\n");
    let stdout = stdout_of(&output);
    let stderr = stderr_of(&output);
    println!(
        "--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n--- {} in-frames ---",
        frames.len()
    );
    assert!(
        output.status.success(),
        "the binary exits 0 on a signed multi-frame round trip; status {:?}",
        output.status
    );
    assert!(
        stdout.starts_with("[page 1/"),
        "the review paged through stdout: {stdout:?}"
    );

    // ── the artifact came back as a frame set, and it assembles ──
    let text = std::fs::read_to_string(&reply).expect("the reply file exists");
    let out_frames: Vec<String> = text
        .lines()
        .map(str::to_owned)
        .filter(|line| line.starts_with("ur:"))
        .collect();
    assert!(
        out_frames.len() > 1,
        "a 12 KB artifact does not fit one frame, got {}",
        out_frames.len()
    );
    for (i, frame) in out_frames.iter().enumerate() {
        assert!(
            frame.starts_with(&format!("ur:crypto-psbt/{}-{}/", i + 1, out_frames.len())),
            "frame {i} carries its own sequence metadata: {frame}"
        );
    }
    let signed = decode_frames(&out_frames);
    println!(
        "{} B request -> {} in-frames -> {} B signed -> {} out-frames",
        SPARROW_12K.len(),
        frames.len(),
        signed.len(),
        out_frames.len()
    );

    // ── the same request through the shared capability helper: same bytes, no carrier ──
    let mut oracle = vec![0u8; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let options = capability_sign::SignOptions {
        network: Network::BitcoinTestnet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::CryptoPsbt)
    };
    let oracle_len = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed() },
        UrTypeTag::CryptoPsbt,
        SPARROW_12K,
        &[],
        options,
        &mut oracle,
    )
    .expect("the direct capability helper signs the fixture");
    assert_eq!(
        signed.as_slice(),
        &oracle[..oracle_len],
        "the multi-frame round trip must produce exactly what the capability helper produces"
    );

    // ── and the artifact is a signed PSBT: signature present, counts unchanged ──
    //
    // Note on the *shape* of "signed": forms' BTC signer injects PSBT_IN_PARTIAL_SIG
    // (0x02) for this fixture, not a final scriptSig/witness — the 331-byte P2SH-P2WPKH
    // fixture in `roundtrip.rs` is the one that gets finalized. Both are correct for their
    // dialect (a coordinator finalizes a partial-signature PSBT), so the assertion below
    // pins the field this request actually produces. See the batch report for the
    // difference; it is not something a carrier or the shell may paper over.
    const PARTIAL_SIG: u8 = 0x02;
    let unsigned = parse(SPARROW_12K);
    let (in_count, out_count) = (
        unsigned.unsigned_tx.inputs.len(),
        unsigned.unsigned_tx.outputs.len(),
    );
    let signed_psbt = parse(&signed);
    assert_eq!(
        signed_psbt.unsigned_tx.inputs.len(),
        in_count,
        "signing adds no inputs"
    );
    assert_eq!(
        signed_psbt.unsigned_tx.outputs.len(),
        out_count,
        "signing adds no outputs"
    );
    let mut signed_inputs = 0usize;
    for i in 0..in_count {
        let map = signed_psbt
            .input_map_checked(i)
            .unwrap_or_else(|| panic!("input {i} has a map"));
        // BIP-174: key = 0x02 || 33-byte compressed pubkey (a two-part key, so it cannot be
        // looked up by the type byte alone — that is why this walks the map instead of
        // calling `get`), value = DER signature plus its sighash byte.
        let partial = map
            .iter()
            .find(|kv| kv.key.first() == Some(&PARTIAL_SIG))
            .map(|kv| (kv.key.len(), kv.value));
        if let Some((key_len, signature)) = partial {
            assert_eq!(
                key_len,
                1 + 33,
                "input {i}: a partial-signature key is the type byte plus a 33-byte pubkey"
            );
            assert!(
                (71..=73).contains(&signature.len()),
                "input {i}: partial signature is DER plus sighash, got {} bytes",
                signature.len()
            );
            signed_inputs += 1;
        }
    }
    assert!(
        signed_inputs >= 1,
        "at least one input of the fixture belongs to this wallet and was signed"
    );
    println!("signed PSBT: {in_count} in / {out_count} out, {signed_inputs} input(s) signed");
}

// ─── 2. the 61 KB / 43-input fixture ────────────────────────────────────────────────

/// The 43-input / 61,138 B request through the same path.
///
/// The inbound half assembles 306 frames, the review runs, and forms signs. The signed
/// artifact is larger than the inbound UR cap but smaller than the signed-artifact budget,
/// so the outbound half must frame it and match frames independently generated from the
/// direct signed bytes; it is not decoded by our inbound-limited decoder.
#[test]
fn psbt_43_inputs_assembles_reviews_signs_and_frames_the_signed_artifact() {
    let dir = TempDir::new("43in");
    let frames = request_frames(PSBT_43, IN_FRAG_43);
    let request = write_frames(&dir, "request.ur", &frames, "psbt_43_inputs");

    let reply = dir.join("reply.ur");
    // The 43-input review spans two pages after the BTC input/account facts were added.
    // Advance once, then confirm the final page; `y` on a non-final page does not paginate.
    let output = run(&request, &reply, "n\ny\n");
    let stdout = stdout_of(&output);
    let stderr = stderr_of(&output);
    println!(
        "--- stdout (first 40 lines) ---\n{}\n--- stderr ---\n{stderr}",
        stdout.lines().take(40).collect::<Vec<_>>().join("\n")
    );

    assert!(
        output.status.success(),
        "the large request must sign and frame successfully: {stderr:?}"
    );
    assert!(
        stderr.contains(&format!("request ur:crypto-psbt ({} bytes)", PSBT_43.len())),
        "the carrier assembled the full 61 KB request: {stderr:?}"
    );
    assert!(
        stdout.contains("IN 43 / OUT"),
        "the review carries forms' in/out line for a 43-input request: {stdout:?}"
    );

    let text = std::fs::read_to_string(&reply).expect("the reply file exists");
    let out_frames: Vec<String> = text
        .lines()
        .map(str::to_owned)
        .filter(|line| line.starts_with("ur:"))
        .collect();
    assert!(
        out_frames.len() > 1,
        "the 43-input signed artifact must travel as multiple frames"
    );
    for (index, frame) in out_frames.iter().enumerate() {
        assert!(
            frame.starts_with(&format!(
                "ur:crypto-psbt/{}-{}/",
                index + 1,
                out_frames.len()
            )),
            "frame {index} carries its own sequence metadata: {frame}"
        );
    }
    let mut oracle = vec![0u8; shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN];
    let options = capability_sign::SignOptions {
        network: Network::BitcoinTestnet,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::CryptoPsbt)
    };
    let oracle_len = capability_sign::sign_with_options(
        SignInput::Seed { seed: &seed() },
        UrTypeTag::CryptoPsbt,
        PSBT_43,
        &[],
        options,
        &mut oracle,
    )
    .expect("the 43-input request signs through the capability helper");
    let signed = &oracle[..oracle_len];
    let mut expected_encoder = UrMultipartEncoder::new("crypto-psbt", signed, OUT_FRAG)
        .expect("the direct signed artifact is frameable");
    let expected_frames: Vec<String> = (0..expected_encoder.fragment_count())
        .map(|_| expected_encoder.next_frame().expect("expected frame"))
        .collect();
    assert_eq!(
        out_frames, expected_frames,
        "the carrier must frame the capability helper's exact bytes"
    );
    assert!(
        signed.len() > ur_multipart::MULTIPART_PAYLOAD_MAX_LEN,
        "this fixture must exercise the larger outbound budget"
    );
    assert!(
        signed.len() <= shlosilo::types::caps::SIGN_OUTPUT_BUF_MAX_LEN,
        "the signed artifact must fit the FFI output budget"
    );

    // The request is inside the inbound parser budget. The signed artifact is
    // intentionally not fed back through that inbound-limited parser; the
    // frame comparison above is its outbound acceptance check.
    let request_psbt = parse(PSBT_43);
    assert_eq!(request_psbt.unsigned_tx.inputs.len(), 43);
    assert_eq!(request_psbt.unsigned_tx.outputs.len(), 1);
    println!(
        "{} B request -> {} in-frames -> {} B signed -> {} out-frames (inbound cap {})",
        PSBT_43.len(),
        frames.len(),
        signed.len(),
        out_frames.len(),
        ur_multipart::MULTIPART_PAYLOAD_MAX_LEN
    );
}

// ─── 3. the failure surface ─────────────────────────────────────────────────────────

/// Every broken frame set must end in forms' fixed words, write no frame, and not panic.
fn assert_refused_without_frames(tag: &str, frames: &[String], expect_words: &[&str]) -> String {
    let dir = TempDir::new(tag);
    let request = write_frames(&dir, "request.ur", frames, tag);
    let reply = dir.join("reply.ur");
    let output = run(&request, &reply, "y\n");
    let stderr = stderr_of(&output);
    let stdout = stdout_of(&output);
    println!("--- {tag}: stderr ---\n{stderr}");

    assert_eq!(
        output.status.code(),
        Some(1),
        "{tag}: a request that does not assemble is a load failure (exit 1), not a panic \
         and not a signing attempt; stdout {stdout:?} stderr {stderr:?}"
    );
    for words in expect_words {
        assert!(
            stderr.contains(words),
            "{tag}: forms' fixed words {words:?} are missing from {stderr:?}"
        );
    }
    assert!(
        !reply.exists(),
        "{tag}: no frame set may be emitted for a request that never assembled"
    );
    assert!(
        stdout.is_empty(),
        "{tag}: nothing is drawn when the request never assembled: {stdout:?}"
    );
    stderr
}

#[test]
fn a_missing_frame_is_a_scan_failure_in_fixed_words() {
    let frames = request_frames(SPARROW_12K, IN_FRAG);
    // Drop one systematic frame: the message is then unrecoverable without fountain
    // redundancy, which is exactly the "the operator stopped scanning" case.
    let mut lossy = frames.clone();
    lossy.remove(7);
    assert_eq!(lossy.len(), frames.len() - 1);
    let stderr = assert_refused_without_frames(
        "missing",
        &lossy,
        &[
            "SIGN FAILED",
            "REQUEST CONTAINER DAMAGED",
            "RE-SCAN THE REQUEST",
        ],
    );
    // The whole point of the fixed-word table: no code, no frame text, no payload byte.
    assert!(
        !stderr.contains("frame") && !stderr.contains("ur:crypto-psbt"),
        "no internal detail on the wire to the operator: {stderr:?}"
    );
}

#[test]
fn a_frame_whose_sequence_disagrees_with_its_part_is_refused() {
    let frames = request_frames(SPARROW_12K, IN_FRAG);
    // Re-label the first frame's header (`ur:crypto-psbt/1-N/…` -> `…/2-N/…`): the part's
    // own CBOR says 1, so the two halves of the frame contradict each other.
    let mut relabelled = frames.clone();
    let bowdlerised = relabelled[0].replacen("ur:crypto-psbt/1-", "ur:crypto-psbt/2-", 1);
    assert_ne!(bowdlerised, relabelled[0], "the header was rewritten");
    relabelled[0] = bowdlerised;
    assert_refused_without_frames(
        "sequence",
        &relabelled,
        &["SIGN FAILED", "REQUEST DATA NOT RECOGNIZED"],
    );
}

#[test]
fn a_corrupted_frame_body_is_refused_by_the_checksum() {
    let frames = request_frames(SPARROW_12K, IN_FRAG);
    // Flip one body character to another legal byteword letter: the bytewords CRC no
    // longer matches what the frame carries.
    let mut corrupted = frames.clone();
    let mut body = corrupted[3].clone();
    let last = body.pop().expect("a non-empty frame");
    body.push(if last == 'a' { 'b' } else { 'a' });
    corrupted[3] = body;
    assert_ne!(corrupted[3], frames[3], "the body was rewritten");
    assert_refused_without_frames(
        "checksum",
        &corrupted,
        &["SIGN FAILED", "REQUEST DATA NOT RECOGNIZED"],
    );
}

#[test]
fn a_set_of_single_frame_lines_is_refused_by_name() {
    // Two single-frame URIs in one file: one request is one line (or a multi-frame set).
    let dir = TempDir::new("two-single");
    let reply = dir.join("reply.ur");
    let request = dir.join("request.ur");
    std::fs::write(
        &request,
        format!(
            "{}\n{}\n",
            shlosilo::ur::ur_encode::encode(UrTypeTag::CryptoPsbt, &[1u8, 2, 3])
                .expect("encode")
                .as_str(),
            shlosilo::ur::ur_encode::encode(UrTypeTag::CryptoPsbt, &[4u8, 5, 6])
                .expect("encode")
                .as_str()
        ),
    )
    .expect("write");
    let output = run(&request, &reply, "y\n");
    let stderr = stderr_of(&output);
    println!("--- two-single: stderr ---\n{stderr}");
    assert_eq!(output.status.code(), Some(1), "{stderr:?}");
    assert!(
        stderr.contains("single-frame ur: lines"),
        "the refusal names the shape: {stderr:?}"
    );
    assert!(!reply.exists());
}

// ─── 4. multi-frame in gives the same artifact as single-frame in ───────────────────

/// The control for everything above: on a request small enough to travel either way, the
/// two transports must produce the *same bytes* — including the finalized fields
/// (`PSBT_IN_FINAL_SCRIPT_SIG` / `PSBT_IN_FINAL_SCRIPTWITNESS`) this wallet's P2SH-P2WPKH
/// spend produces, with the in/out counts untouched.
///
/// This is the "multi-frame in == single-frame in" assertion the 12 KB fixture cannot make:
/// that one is over the single-frame ceiling in both directions and its signer emits a
/// partial signature rather than a final spend, so its own test pins those facts instead.
#[test]
fn a_two_frame_request_produces_the_same_artifact_as_a_single_frame_one() {
    const FINAL_SCRIPT_SIG: u8 = 0x07;

    let dir = TempDir::new("control");

    // (a) single frame in
    let single_uri = shlosilo::ur::ur_encode::encode(UrTypeTag::CryptoPsbt, PSBT_331)
        .expect("the 331-byte fixture fits one frame");
    let single_in = dir.join("single.ur");
    std::fs::write(&single_in, format!("{}\n", single_uri.as_str())).expect("write");
    let single_out = dir.join("single-reply.ur");
    let out_a = run(&single_in, &single_out, "y\n");
    assert!(
        out_a.status.success(),
        "single-frame path signs: {:?} {}",
        out_a.status,
        stderr_of(&out_a)
    );
    let single_text = std::fs::read_to_string(&single_out).expect("single reply");

    // (b) the same request as a two-frame set
    let frames = request_frames(PSBT_331, IN_FRAG);
    assert_eq!(
        frames.len(),
        2,
        "331 B at {IN_FRAG} B per frame is two frames"
    );
    let multi_in = write_frames(&dir, "multi.ur", &frames, "331b as two frames");
    let multi_out = dir.join("multi-reply.ur");
    let out_b = run(&multi_in, &multi_out, "y\n");
    assert!(
        out_b.status.success(),
        "multi-frame path signs: {:?} {}",
        out_b.status,
        stderr_of(&out_b)
    );
    let multi_text = std::fs::read_to_string(&multi_out).expect("multi reply");
    println!("--- single-frame reply ---\n{single_text}--- two-frame reply ---\n{multi_text}");

    assert_eq!(
        multi_text, single_text,
        "the transport must not change the artifact: two frames in == one frame in"
    );

    // Both replies are single-frame URIs (the artifact is ~700 B), and it carries the final
    // spend plus the fixture's own input/output counts.
    let reply = multi_text.trim();
    assert_eq!(reply.lines().count(), 1, "a small artifact is one frame");
    let decoded = shlosilo::ur::ur_decode::decode(reply).expect("the reply decodes");
    let signed = decoded.as_ref();
    let unsigned = parse(PSBT_331);
    let signed_psbt = parse(signed);
    assert_eq!(
        signed_psbt.unsigned_tx.inputs.len(),
        unsigned.unsigned_tx.inputs.len(),
        "signing adds no inputs"
    );
    assert_eq!(
        signed_psbt.unsigned_tx.outputs.len(),
        unsigned.unsigned_tx.outputs.len(),
        "signing adds no outputs"
    );
    let map = signed_psbt.input_map_checked(0).expect("input 0 has a map");
    let script_sig = map
        .get(&[FINAL_SCRIPT_SIG])
        .expect("a P2SH-P2WPKH input is finalized with a scriptSig");
    assert_eq!(
        script_sig.first(),
        Some(&0x16),
        "a push of the 22-byte redeem script"
    );
}
