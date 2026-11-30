//! Probe: can the decoder path the board would actually use read the frames the
//! camera actually delivered?
//!
//! Host-side verdicts came from cv2 and zbar. The board's path is *our* 8x8
//! block-adaptive binarizer feeding rqrr. This feeds two real 2304x1296 captures
//! (Cake's v15 keyimage frame) through both of rqrr's entry points and prints what
//! each does. Recorded answer, 2026-11-30: 0 grids / no decode on both frames,
//! while zxing-cpp reads one of them -- which is why the carrier is moving to the
//! pure-Rust zxing port (rxing) instead of rqrr.
//!
//! Why `#[ignore]`: the captures are 3 MB raw sensor dumps that belong next to the
//! acceptance receipt, not in the repo, so a plain `cargo test` has nothing to
//! read. This probe used to `println!("skip")` and pass in that case, which made it
//! a test that could never fail -- a silently green gate entry. It is now opt-in
//! and fails loudly when asked to run without usable fixtures.
//!
//! Run:
//!   SHLOSILO_LUCKYFOX_SHOTS=~/works/shlosilo-acceptance/luckyfox-m3b-2026-11-30/m3b2-scan/shots \
//!     cargo test --release --test decoder_probe -- --ignored --nocapture
//!
//! The assertions pin the negative result: if rqrr ever starts reading these
//! frames, this goes red on purpose -- the decoder conclusion in the M3b close-out
//! needs revisiting, not this test relaxing.

use std::fs;
use std::path::Path;

const W: usize = 2304;
const H: usize = 1296;

fn binarize_adaptive(w: usize, h: usize, gray: &[u8]) -> Vec<bool> {
    const BS: usize = 8;
    let bw = w.div_ceil(BS);
    let bh = h.div_ceil(BS);
    let mut means = vec![0u32; bw * bh];
    for by in 0..bh {
        for bx in 0..bw {
            let mut acc = 0u32;
            let mut n = 0u32;
            for y in by * BS..((by + 1) * BS).min(h) {
                for x in bx * BS..((bx + 1) * BS).min(w) {
                    acc += gray[y * w + x] as u32;
                    n += 1;
                }
            }
            means[by * bw + bx] = acc / n.max(1);
        }
    }
    let mut smoothed = vec![0u32; bw * bh];
    for by in 0..bh {
        for bx in 0..bw {
            let mut acc = 0u32;
            let mut n = 0u32;
            for dy in -2i32..=2 {
                for dx in -2i32..=2 {
                    let yy = by as i32 + dy;
                    let xx = bx as i32 + dx;
                    if yy >= 0 && xx >= 0 && (yy as usize) < bh && (xx as usize) < bw {
                        acc += means[yy as usize * bw + xx as usize];
                        n += 1;
                    }
                }
            }
            smoothed[by * bw + bx] = acc / n.max(1);
        }
    }
    let mut out = vec![false; w * h];
    for y in 0..h {
        for x in 0..w {
            let t = smoothed[(y / BS) * bw + x / BS];
            out[y * w + x] = (gray[y * w + x] as u32) < t;
        }
    }
    out
}

#[test]
#[ignore = "needs the board's raw captures; set SHLOSILO_LUCKYFOX_SHOTS to the receipt shots dir"]
fn probe_real_captures() {
    let dir = std::env::var("SHLOSILO_LUCKYFOX_SHOTS").expect(
        "set SHLOSILO_LUCKYFOX_SHOTS to the directory holding hd2.raw and hd_shot.raw \
         (…/shlosilo-acceptance/luckyfox-m3b-2026-11-30/m3b2-scan/shots)",
    );
    let cases = [
        ("hd2.raw", "v15 / complete in frame / sharpness 55"),
        ("hd_shot.raw", "v15 / overflowed edges / sharpness 52"),
    ];

    for (name, note) in cases {
        let path = Path::new(&dir).join(name);
        let gray = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(
            gray.len(),
            W * H,
            "{}: expected {} grey bytes for {W}x{H}",
            path.display(),
            W * H
        );
        println!("\n=== {}  [{note}] ===", path.display());

        // 1) our binarizer -> rqrr bitmap
        let bits = binarize_adaptive(W, H, &gray);
        let mut img = rqrr::PreparedImage::prepare_from_bitmap(W, H, |x, y| bits[y * W + x]);
        let grids = img.detect_grids();
        let mut ours = None;
        for g in &grids {
            if let Ok((_meta, content)) = g.decode() {
                ours = Some(content);
                break;
            }
        }
        println!(
            "  our binarizer + rqrr : {} grid(s) -> {}",
            grids.len(),
            match &ours {
                Some(c) => format!("{} chars: {}...", c.len(), &c[..40.min(c.len())]),
                None => "no decode".to_string(),
            }
        );

        // 2) rqrr's own greyscale threshold
        let mut img2 = rqrr::PreparedImage::prepare_from_greyscale(W, H, |x, y| gray[y * W + x]);
        let grids2 = img2.detect_grids();
        let mut native = None;
        for g in &grids2 {
            if let Ok((_meta, content)) = g.decode() {
                native = Some(content);
                break;
            }
        }
        println!(
            "  rqrr native greyscale: {} grid(s) -> {}",
            grids2.len(),
            match &native {
                Some(c) => format!("{} chars", c.len()),
                None => "no decode".to_string(),
            }
        );

        assert!(
            ours.is_none() && native.is_none(),
            "{}: rqrr now reads a frame it did not read on 2026-11-30 -- revisit the \
             decoder conclusion in the M3b close-out rather than relaxing this pin",
            path.display()
        );

        // 3) quircs lives in `vendor/` but is excluded from the workspace, and
        // making it a dev-dependency here made `cargo fmt --all` start checking
        // it -- which put FMT and BASELINE (vendor must stay byte-identical to
        // its baseline) in direct conflict. rqrr's two paths already answer the
        // question this probe exists for; quircs is pico2's backup and is
        // measured where it actually lives.
        println!("  quircs               : not linked here (would break FMT vs BASELINE)");
    }
}
