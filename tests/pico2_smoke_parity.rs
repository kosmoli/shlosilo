//! pico2 signing-smoke parity: the fixture sequences that the pico2 firmware
//! runs on the board (flux/pico2/src/{sign_smoke,console}.rs), executed here
//! on the host through the same direct Rust path.
//!
//! Two flows:
//! - the boot smoke (dice rolls → export → eth-sign-request fixture), values
//!   shared with flux/host-sim/sim_l3.c (the C-ABI oracle);
//! - the bench channel's real-size path: the 12.4 KiB Sparrow signet PSBT as
//!   a `crypto-psbt` multipart UR, decoded fragment by fragment and signed.
//!
//! On-device console output must match these values; this test catches drift
//! on the host side before any flashing.
//!
//! `gen_bench_channel_files` (ignored, run manually) writes the fixture files
//! the channel bench script feeds to the board.
#![cfg(feature = "alloc-fallback")]

use shlosilo::business;
use shlosilo::canonical::TailView;
use shlosilo::derivation::path::DerivationPath;
#[cfg(feature = "chain-btc")]
use shlosilo::encoding::cbor;
use shlosilo::encoding::sha256;
use shlosilo::entropy::mnemonic::{Mnemonic, WordCount};
use shlosilo::network::Network;
#[cfg(feature = "chain-eth")]
use shlosilo::ur::ur_decode;
use shlosilo::ur::ur_encode::UrTypeTag;
#[cfg(feature = "chain-btc")]
use shlosilo::ur::ur_multipart::UrMultipartDecoder;
use shlosilo::ur::ur_multipart::UrMultipartEncoder;

#[allow(dead_code)]
#[path = "common/capability_sign.rs"]
mod capability_sign;

/// Fixed dice-roll fixture (matches flux/host-sim/sim_l3.c and the pico2 smoke).
fn fixture_rolls() -> [u8; 64] {
    let mut rolls = [0u8; 64];
    for (i, r) in rolls.iter_mut().enumerate() {
        *r = (i % 6 + 1) as u8;
    }
    rolls
}

/// ETH sign-request fixture UR (matches flux/host-sim/sim_l3.c and the pico2 smoke).
/// `chain-eth`-only: `eth_signed_output` is its single consumer.
#[cfg(feature = "chain-eth")]
const ETH_SIGN_REQUEST_URI: &str = "ur:eth-sign-request/oxadtpdagdndcawmgtfrkigrpmndutdnbtkgfssbjnaohddmaowpadlalrfrnysgaelrktecmwaelfgmaymwcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcpcplfaxvdlartlalalaaxaaaaadylgymome";

/// The crypto-hdkey UR the host-sim prints for the fixture mnemonic at
/// m/44'/0'/0'/0/0 (mainnet). 2026-10-12 outbound convention: the message
/// carries the CBOR byte-string shell (`0x58` + len) before bytewords, so the
/// body gains the `hd` prefix and a new CRC tail versus the pre-shell vector.
///
/// Regenerated 2026-11-06: the CBOR byte-string shell was removed from the
/// map-type messages (`crypto-hdkey` / `crypto-account`), because BCR-2020-007
/// defines their message as the CBOR map itself; the previous golden encoded
/// the shell. See `tests/ur_message_shell_shape.rs` and `tools/sdk-gate`.
/// Regenerated 2026-11-03: crypto-hdkey gained the registry-required fields
/// (origin keypath `source_fingerprint`, `use_info` tag 305, `children` on
/// account-level paths). This pin fixes the "same fixed entropy → same bytes"
/// parity property; the bytes evolve with the shape and are re-emitted by
/// `regenerate_export_ur` (`#[ignore]`) — do not hand-edit.
const EXPECTED_EXPORT_UR: &str = "ur:crypto-hdkey/onaxhdclaxisyagdbdhsvarersbykegssnhesonthdetkokklomsprldoseymnpansbnwynyioaahdcxaorptnpmcmdibgcevegaetftloemsfhphdcflkswfsgmdyidchkndyprswsnfewpahtaadehoeadaeaoaeamtaaddyotadlecsdwykaeykaeykaewkaewkaocytkcyltbzaxahaycysssefxgwhsvlcwox";

/// The `ur:eth-signature` CBOR container the host-sim prints (89 bytes).
///
/// E-1 (2026-11-24): the sign exit returns the container, not a signed tx —
/// map {1: tag(37) UUID request_id echoed from the request, 2: r‖s‖v (65 B,
/// v = yParity for EIP-1559)}. This fixture carries no `origin`, so the map has
/// two entries: `a2 01 d82550 <16 B id> 02 5841 <65 B sig>`.
/// `chain-eth`-only: asserted by the ETH-smoke half of `pico2_smoke_fixture_parity`.
#[cfg(feature = "chain-eth")]
const EXPECTED_SIGNED_HEX: &str = "a201d825509b1deb4d3b7d4bad9bdd2b0d7b3dcb6d025841231db6acdbb8e2b9ce1c7c38f0eaea8520dd327b4c7b9f24627459d57a4548a9444004dd6f14355354be998067ad1cc1d467bb9e3d73175c5b2b1215eeba1a7200";

/// The Sparrow signet PSBT fixture (12,437 bytes; see tests/fixtures/README).
const SPARROW_PSBT: &[u8] = include_bytes!("fixtures/sparrow_signet_12k.psbt");

/// The test wallet entropy the Sparrow PSBT belongs to (same origin as
/// tests/p63_btc_sign.rs).
const SPARROW_ENTROPY: [u8; 16] = [
    0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2, 0x29, 0x16,
];

/// Fragment length for the multipart UR fed to the board (bytes of payload
/// per frame; each frame is ~2x that in bytewords).
const SPARROW_FRAGMENT_LEN: usize = 256;

/// Signed Sparrow PSBT: length and SHA-256, pinned from the host run
/// (deterministic: RFC-6979 + fixed fixture). The board must print the same.
///
/// F-14 (external audit 2026-11-19): these numbers moved from 12447 /
/// `e840183d…` when `write_psbt` stopped dropping global records. The +97 bytes are
/// exactly the fixture's global xpub entry — key type 0x01, 79-byte key, 16-byte value plus
/// two compact-size prefixes (1 + 79 + 1 + 16 = 97). The old pin was measuring data loss.
/// Both hosts run the same writer, so board and host stay byte-identical; the on-device
/// re-measurement is the usual hardware pass, not a separate expectation.
/// `chain-btc`: pinned by `pico2_sparrow_multipart_parity` (the `crypto-psbt` half).
#[cfg(feature = "chain-btc")]
const SPARROW_SIGNED_LEN: usize = 12544;
#[cfg(feature = "chain-btc")]
const SPARROW_SIGNED_SHA256: &str =
    "c38a970073dc6c26bc4f1d6eafe9f8a2c45e28cd04fa42b89dc73ac3238bc3cc";

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Run the dice-fixture ETH signing flow (steps 1-3 of the smoke) and return
/// the signed output.
///
/// `chain-eth`-gated: on a `chain-btc`-only face the signer answers
/// `ChainKindUnsupported`, which is the correct product behaviour and not a test
/// failure. The Sparrow PSBT test below is the chain-independent half.
#[cfg(feature = "chain-eth")]
fn eth_signed_output() -> Vec<u8> {
    let rolls = fixture_rolls();
    let mut mnemonic_buf = [0u8; 24];
    business::create_account::create_account(WordCount::Words12, 6, &rolls, b"", &mut mnemonic_buf)
        .expect("create_account");
    let mut indices = [0u16; 12];
    for (i, idx) in indices.iter_mut().enumerate() {
        *idx = u16::from_le_bytes([mnemonic_buf[i * 2], mnemonic_buf[i * 2 + 1]]);
    }
    let mnemonic = Mnemonic::from_indices(&indices, WordCount::Words12).expect("mnemonic");
    let decoded = ur_decode::decode(ETH_SIGN_REQUEST_URI).expect("ur decode");
    let input = business::sign::SignInput::Mnemonic {
        mnemonic,
        passphrase: b"",
    };
    let mut out = [0u8; 512];
    let options = capability_sign::SignOptions {
        network: Network::EthereumMainnet,
        tail: TailView::CAKE,
        ki_records: &[],
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(decoded.type_tag())
    };
    let n = capability_sign::sign_with_options(
        input,
        decoded.type_tag(),
        decoded.as_ref(),
        &[],
        options,
        &mut out,
    )
    .expect("sign");
    out[..n].to_vec()
}

/// Sparrow fixture: the `crypto-psbt` reassembled message and its systematic
/// multipart frames (the exact strings the console channel feeds to the
/// board). The message is the CBOR bytes item wrapping the PSBT — the shape
/// the peer emits; the decode exit strips the shell since 2026-10-12.
fn sparrow_frames() -> (Vec<u8>, Vec<String>) {
    // The multipart encoder owns the CBOR shell (2026-10-12) -- feed the RAW
    // PSBT; a manual pre-wrap here double-shells the message.
    let payload = Vec::from(SPARROW_PSBT);
    let mut enc =
        UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
            "crypto-psbt",
            &payload,
            SPARROW_FRAGMENT_LEN,
        )
        .expect("encoder");
    let n = enc.fragment_count();
    let mut frames = Vec::with_capacity(n);
    for _ in 0..n {
        frames.push(enc.next_frame().expect("frame"));
    }
    (payload, frames)
}

/// Sign the Sparrow payload with the fixture wallet (what the board does on
/// completion of the multipart decode).
fn sparrow_signed_output(payload: &[u8]) -> Vec<u8> {
    let mnemonic = Mnemonic::from_entropy(&SPARROW_ENTROPY).expect("mnemonic");
    let input = business::sign::SignInput::Mnemonic {
        mnemonic,
        passphrase: b"",
    };
    let mut out = [0u8; 16384 + 512];
    let options = capability_sign::SignOptions {
        network: Network::BitcoinTestnet,
        tail: TailView::CAKE,
        ki_records: &[],
        session_id: capability_sign::DEFAULT_SESSION_ID,
        attempt_nonce: 0,
        ..capability_sign::SignOptions::for_tag(UrTypeTag::CryptoPsbt)
    };
    let n = capability_sign::sign_with_options(
        input,
        UrTypeTag::CryptoPsbt,
        payload,
        &[],
        options,
        &mut out,
    )
    .expect("sign");
    out[..n].to_vec()
}

#[test]
fn pico2_smoke_fixture_parity() {
    // ── Step 1: create_account ──
    let rolls = fixture_rolls();
    let mut mnemonic_buf = [0u8; 24];
    business::create_account::create_account(WordCount::Words12, 6, &rolls, b"", &mut mnemonic_buf)
        .expect("create_account");

    let mut indices = [0u16; 12];
    for (i, idx) in indices.iter_mut().enumerate() {
        *idx = u16::from_le_bytes([mnemonic_buf[i * 2], mnemonic_buf[i * 2 + 1]]);
    }
    println!("indices = {:?}", indices);
    assert_eq!(indices[0], 1565, "host-sim oracle: word0 index");

    // ── Step 2: export_readonly ──
    let mnemonic = Mnemonic::from_indices(&indices, WordCount::Words12).expect("mnemonic");
    let mut seed = [0u8; 64];
    business::restore_seed::restore_seed(&mnemonic, b"", &mut seed).expect("restore_seed");
    let path = DerivationPath::from_flat([44u32 | 0x8000_0000, 0x8000_0000, 0x8000_0000, 0, 0])
        .expect("path");
    let mut export_out = [0u8; 2048];
    let export_len = business::export_readonly::export_readonly(
        business::export_readonly::ExportProtocol::CryptoHdKey,
        &seed,
        Network::BitcoinMainnet,
        core::slice::from_ref(&path),
        &mut export_out,
    )
    .expect("export_readonly");
    let uri = core::str::from_utf8(&export_out[..export_len]).expect("utf8");
    assert_eq!(uri, EXPECTED_EXPORT_UR, "host-sim oracle: export UR");

    // ── Step 3: sign (same flow the board's boot smoke and console run) ──
    // Steps 1-2 (derive, export) are chain-independent; only the ETH signature needs
    // `chain-eth` compiled in.
    #[cfg(feature = "chain-eth")]
    {
        let signed = eth_signed_output();
        assert_eq!(
            signed.len(),
            89,
            "host-sim oracle: ur:eth-signature container length"
        );
        assert_eq!(
            to_hex(&signed),
            EXPECTED_SIGNED_HEX,
            "host-sim oracle: signed hex"
        );
    }
}

#[cfg(feature = "chain-btc")]
#[test]
fn pico2_sparrow_multipart_parity() {
    let (psbt_payload, frames) = sparrow_frames();
    // The multipart message on the wire is the CBOR bytes item wrapping the
    // PSBT (12437 B > 255 → `0x59` + 2-byte length head 0x30 0x95). The
    // encoder owns the shell (2026-10-12), so the wire message is the
    // reference CBOR bytes item of the raw PSBT the frames were cut from.
    let message = cbor::encode_bytes(&psbt_payload);
    assert_eq!(message.len(), SPARROW_PSBT.len() + 3);
    assert_eq!(&message[..3], &[0x59, 0x30, 0x95]);
    assert!(frames.len() > 1, "fixture must exercise the multipart path");

    let mut dec = UrMultipartDecoder::new();
    for f in &frames {
        dec.receive_frame(f).expect("frame accepted");
    }
    assert!(
        dec.complete(),
        "systematic frames must complete the session"
    );
    assert_eq!(dec.ur_type(), Some("crypto-psbt"));
    let decoded = dec.payload().expect("payload ok").expect("complete");
    // 2026-10-12 payload semantics: the reassembled message is the CBOR bytes
    // item; the decode exit strips the shell, so the delivered payload is the
    // RAW PSBT (what the sign face consumes either way — sign_btc dual-accepts).
    assert_eq!(
        decoded, SPARROW_PSBT,
        "multipart roundtrip must reproduce the payload"
    );

    let signed = sparrow_signed_output(&decoded);
    let digest = sha256::hash(&signed).expect("sha256");
    println!(
        "sparrow: signed {} bytes, sha256={}",
        signed.len(),
        to_hex(&digest)
    );
    assert_eq!(signed.len(), SPARROW_SIGNED_LEN, "pinned signed length");
    assert_eq!(
        to_hex(&digest),
        SPARROW_SIGNED_SHA256,
        "pinned signed sha256"
    );
}

/// Write the bench-channel fixture files to /tmp (the multipart frames the
/// console feeds to the board, plus the expected values to check replies
/// against). Run manually: `cargo test --release --test pico2_smoke_parity
/// -- --ignored --nocapture`.
#[test]
#[ignore = "writes bench-channel fixture files to /tmp (manual run)"]
fn gen_bench_channel_files() {
    let (payload, frames) = sparrow_frames();
    let frag_path = "/tmp/shlosilo_sparrow_fragments.txt";
    std::fs::write(frag_path, frames.join("\n") + "\n").expect("write fragments");

    // On a chain subset without ETH there is no ETH signature to record; the file keeps
    // the key with an empty value so its shape stays stable for the driver.
    #[cfg(feature = "chain-eth")]
    let (eth, eth_sha) = {
        let eth = eth_signed_output();
        let sha = sha256::hash(&eth).expect("sha256 eth");
        (to_hex(&eth), to_hex(&sha))
    };
    #[cfg(not(feature = "chain-eth"))]
    let (eth, eth_sha) = (String::new(), String::new());

    let signed = sparrow_signed_output(&payload);
    let sp_sha = sha256::hash(&signed).expect("sha256 sparrow");

    let expected = format!(
        "eth_hex {}\neth_sha256 {}\nsparrow_len {}\nsparrow_sha256 {}\nfragments {}\nfragment_count {}\npayload_len {}\n",
        eth,
        eth_sha,
        signed.len(),
        to_hex(&sp_sha),
        frag_path,
        frames.len(),
        payload.len(),
    );
    std::fs::write("/tmp/shlosilo_bench_expected.txt", &expected).expect("write expected");
    println!("{expected}");
}

/// Golden regenerator (kept permanently, `#[ignore]`): prints the crypto-hdkey
/// UR the current implementation produces for this fixture mnemonic at
/// `m/44'/0'/0'/0/0`.
///
/// Usage:
/// `cargo test --offline --test pico2_smoke_parity -- --ignored --nocapture regenerate_export_ur`
///
/// Why it was regenerated (2026-11-03): the crypto-hdkey shape gained the
/// registry-required fields — origin keypath `source_fingerprint` (field 2; the
/// keystone SDK `parseHDKey` throws outright without it), `use_info` (tag 305),
/// `children` (tag 304, emitted on account-level paths only). The old anchor is
/// the pre-fill shape and is void; what this pin holds constant is the "same
/// fixed entropy → same bytes" parity property, not that old byte string.
#[test]
#[ignore]
fn regenerate_export_ur() {
    let rolls = fixture_rolls();
    let mut mnemonic_buf = [0u8; 24];
    business::create_account::create_account(WordCount::Words12, 6, &rolls, b"", &mut mnemonic_buf)
        .expect("create_account");
    let mut indices = [0u16; 12];
    for (i, idx) in indices.iter_mut().enumerate() {
        *idx = u16::from_le_bytes([mnemonic_buf[i * 2], mnemonic_buf[i * 2 + 1]]);
    }
    let mnemonic = Mnemonic::from_indices(&indices, WordCount::Words12).expect("mnemonic");
    let mut seed = [0u8; 64];
    business::restore_seed::restore_seed(&mnemonic, b"", &mut seed).expect("restore_seed");
    let path = DerivationPath::from_flat([44u32 | 0x8000_0000, 0x8000_0000, 0x8000_0000, 0, 0])
        .expect("path");
    let mut export_out = [0u8; 2048];
    let export_len = business::export_readonly::export_readonly(
        business::export_readonly::ExportProtocol::CryptoHdKey,
        &seed,
        Network::BitcoinMainnet,
        core::slice::from_ref(&path),
        &mut export_out,
    )
    .expect("export_readonly");
    let uri = core::str::from_utf8(&export_out[..export_len]).expect("utf8");
    println!("EXPECTED_EXPORT_UR = \"{uri}\"");
}
