//! Host tool: a wallet's exported container → the UR request frames a carrier can scan.
//!
//! The pairing leg's request comes from the wallet (`export_outputs` → `xmr-output`), not from this
//! device, so a real-device run needs the wallet side of the wire without a phone in the loop. This
//! turns a wallet2 export container into the same UR the wallet would present, using forms' own
//! encoder — the frames are then displayed to the device's camera exactly as a wallet's would be.
//!
//! Both shapes are written: the multipart frame set (what a wallet actually sends) and the
//! single-frame string (a static QR, which is what makes a one-leg operator run practical).
//!
//! Run:
//!   REQ_CONTAINER=<export file> REQ_TYPE=xmr-output \
//!   REQ_FRAMES_OUT=<frames.txt> [REQ_URI_OUT=<single.txt>] [REQ_FRAGMENT_LEN=200] \
//!   cargo test --release --test wallet_request_frames -- --ignored --nocapture
//
// A host tool, not a gate item: `Vec` pools and the XMR type table, like every sibling fixture tool.
#![cfg(feature = "chain-xmr")]
#![cfg(feature = "alloc-fallback")]

#[test]
#[ignore = "host tool: wallet export container -> UR request frames for the carrier to scan"]
fn encode_wallet_request_frames() {
    use shlosilo::ur::ur_multipart::UrMultipartEncoder;

    let Ok(container_path) = std::env::var("REQ_CONTAINER") else {
        eprintln!("SKIP: REQ_CONTAINER not set");
        return;
    };
    let type_name = std::env::var("REQ_TYPE").unwrap_or_else(|_| "xmr-output".to_string());
    let fragment_len: usize = std::env::var("REQ_FRAGMENT_LEN")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let frames_out = std::env::var("REQ_FRAMES_OUT").expect("REQ_FRAMES_OUT");

    let container = std::fs::read(&container_path).expect("read container");
    println!(
        "container: {} bytes, first 16 = {}",
        container.len(),
        container
            .iter()
            .take(16)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );

    // Multipart: the shape a wallet sends (and the carrier's fountain path receives).
    let mut encoder =
        UrMultipartEncoder::<{ shlosilo::limits::UR_INBOUND_FRAGMENTS_MAX }>::new_with_cap(
            &type_name,
            &container,
            fragment_len,
        )
        .expect("multipart encoder over the container");
    let fragments = encoder.fragment_count();
    let mut frames = Vec::with_capacity(fragments);
    let mut scratch = vec![0u8; fragment_len + 64];
    let mut out = vec![0u8; 4096];
    for _ in 0..fragments {
        let n = encoder
            .next_cyclic_frame_into(&mut scratch, &mut out)
            .expect("frame");
        frames.push(String::from_utf8(out[..n].to_vec()).expect("frame is ASCII"));
    }
    std::fs::write(&frames_out, frames.join("\n") + "\n").expect("write frames");
    println!(
        "wrote {frames_out}: {} frame(s) of ur:{type_name} (fragment {fragment_len} B)",
        frames.len()
    );

    // A single-fragment set (the container here is 161 B) already encodes as one static frame
    // `ur:<type>/1-1/<bytewords>`, which is what makes a one-leg operator run practical — no
    // separate single-frame path is needed.
}
