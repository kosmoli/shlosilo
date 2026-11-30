//! Probe (temporary): can the decoder path the board would actually use read the
//! frames the camera actually delivered?
//!
//! The host-side verdicts so far came from cv2 and zbar. The board's path is
//! *our* 8x8 block-adaptive binarizer feeding rqrr, with quircs as the backup.
//! This feeds two real 2304x1296 captures (Cake's v15 keyimage frame) through
//! all three of those paths and prints what each does.
//!
//! Run: cargo test --test capacity_probe -- --nocapture

use std::fs;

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
fn probe_real_captures() {
    let cases = [
        ("/tmp/hd2.raw", "v15 / complete in frame / sharpness 55"),
        ("/tmp/hd_shot.raw", "v15 / overflowed edges / sharpness 52"),
    ];
    let (w, h) = (2304usize, 1296usize);
    for (path, note) in cases {
        let gray = match fs::read(path) {
            Ok(g) => g,
            Err(e) => {
                println!("skip {path}: {e}");
                continue;
            }
        };
        if gray.len() != w * h {
            println!("skip {path}: {} bytes, expected {}", gray.len(), w * h);
            continue;
        }
        println!("\n=== {path}  [{note}] ===");

        // 1) our binarizer -> rqrr bitmap
        let bits = binarize_adaptive(w, h, &gray);
        let mut img = rqrr::PreparedImage::prepare_from_bitmap(w, h, |x, y| bits[y * w + x]);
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
        let mut img2 = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| gray[y * w + x]);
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

        // 3) quircs (quirc port) - pico2's backup decoder, straight on greyscale
        let mut q = quircs::Quirc::default();
        let codes = q.identify(w, h, &gray);
        let mut quircs_out = None;
        let mut quircs_note = String::from("no grid");
        let mut grid_count = 0usize;
        for code in codes {
            grid_count += 1;
            match code {
                Ok(c) => match c.decode() {
                    Ok(d) => {
                        quircs_out = Some(String::from_utf8_lossy(&d.payload).into_owned());
                        break;
                    }
                    Err(e) => quircs_note = format!("{e}"),
                },
                Err(e) => quircs_note = format!("{e}"),
            }
        }
        println!(
            "  quircs               : {} grid(s) -> {}",
            grid_count,
            match &quircs_out {
                Some(c) => format!("{} chars: {}...", c.len(), &c[..40.min(c.len())]),
                None => format!("no decode ({quircs_note})"),
            }
        );
    }
}
