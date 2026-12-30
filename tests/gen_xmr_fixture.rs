//! Generates the `ur:xmr-txunsigned` frame fixture from the real Cake container.
//!
//! Run: cargo test --offline --test gen_xmr_fixture -- --ignored --nocapture
//! Output: tests/fixtures/xmr_txunsigned_frames.txt (one UR line per frame)
//!
//! Why the real container and not a synthetic one: the acceptance this fixture feeds is
//! "does a request exactly as Cake builds it sign on this device", and a constructed
//! container answers a question nobody asked. `tx2_cake_real_unsigned.bin` is the Cake-built
//! unsigned set the wallet2 gold comparisons already use (8 transfers, subaddress change) —
//! the same bytes the four-leg stagenet run produced.
//!
//! Wire shape: the multipart encoder owns the CBOR byte-string shell (`ur_encode`'s rule since
//! 2026-10-12), so the frames carry the container wrapped and the decode exit strips it back.
//! The fragment length is the profile's own number (`UR_ENCODE_FRAGMENT_LEN`), which is what a
//! sender with our limits would pick; the encoder capacity is explicitly inbound-sized so this
//! request fixture cannot borrow outbound room.

#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

use shlosilo::ur::ur_multipart::UrMultipartEncoder;

/// The real container, as Cake built it.
const CONTAINER: &[u8] = include_bytes!("fixtures/tx2_cake_real_unsigned.bin");

#[test]
#[ignore = "fixture generator: writes tests/fixtures/xmr_txunsigned_frames.txt"]
fn gen_xmr_txunsigned_frames() {
    let mut encoder =
        UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
            "xmr-txunsigned",
            CONTAINER,
            shlosilo::limits::UR_ENCODE_FRAGMENT_LEN,
        )
        .expect("the container fits one message");
    let mut frames = Vec::new();
    for _ in 0..encoder.fragment_count() {
        frames.push(encoder.next_frame().expect("a frame").to_owned());
    }
    assert!(
        frames.iter().all(|f| f.starts_with("ur:xmr-txunsigned/")),
        "every frame names the type"
    );
    let out = frames.join("\n") + "\n";
    std::fs::write("tests/fixtures/xmr_txunsigned_frames.txt", &out).expect("write the fixture");
    println!(
        "wrote tests/fixtures/xmr_txunsigned_frames.txt: {} frames, {} bytes of container, \
         fragment {} B",
        frames.len(),
        CONTAINER.len(),
        shlosilo::limits::UR_ENCODE_FRAGMENT_LEN
    );
}
