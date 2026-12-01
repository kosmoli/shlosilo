//! The QR density ladder: which symbol versions this glass can show, held long enough to measure.
//!
//! Why it lives in the carrier and not in a host script: the symbols have to be the ones **this
//! panel's encoder** produces. Host encoders disagree with `qrcodegen_no_heap` about which
//! version a payload gets — the same 1131-character frame is v24 here and v25 under OpenCV's
//! encoder — so a ladder rendered anywhere else measures a different device.
//!
//! The measurement discipline (from the bring-up receipts) is baked in:
//!
//! * **every rung names its own version inside the payload**, so a decoded frame is attributed
//!   by its own bytes rather than by where it sat in the cycle;
//! * a rung is the **largest payload that still fits that version at ECC=L**, found by asking the
//!   encoder itself rather than from a capacity table (a table drifts, the encoder cannot);
//! * px/module stays 1 (`qr::MODULE_PX`), so the one variable is the version — the glass decides
//!   how big the symbol is, which is the question being measured.

use crate::qr::QrFrame;

/// One rung: a symbol version, the module count it lands on, and the payload that fills it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rung {
    pub version: u8,
    pub modules: usize,
    pub chars: usize,
}

/// The payload a rung carries: a UR-shaped head that names its version, padded to `chars`.
///
/// UR-shaped so a wallet-side decoder that insists on the envelope still reads it; the head's
/// `V##` tag is what the report indexes by (`V26P1`), and the padding is ordinary bytewords
/// alphabet so nothing on the wire looks like a different type.
fn text_for(version: u8, chars: usize) -> String {
    let mut text = String::with_capacity(chars);
    text.push_str("ur:crypto-psbt/1-1/");
    text.push_str(&format!("V{version:02}P1-"));
    while text.len() < chars {
        text.push('a');
    }
    text.truncate(chars);
    text
}

/// Plan the rungs: for each requested version, the largest payload that still fits it.
///
/// A version that cannot hold even the head (or that the glass cannot draw) is dropped, so a
/// typo in `--rungs` shortens the ladder instead of aborting the run.
pub fn plan(versions: &[u8]) -> Vec<Rung> {
    const MAX_CHARS: usize = 1600;
    let mut rungs = Vec::new();
    for &version in versions {
        let head = text_for(version, 0).len();
        let mut lo = head;
        let mut hi = MAX_CHARS;
        let mut best: Option<usize> = None;
        while lo <= hi {
            let mid = (lo + hi) / 2;
            match QrFrame::encode_version(&text_for(version, mid), version) {
                Ok(_) => {
                    best = Some(mid);
                    lo = mid + 1;
                }
                Err(_) => {
                    if mid == 0 {
                        break;
                    }
                    hi = mid - 1;
                }
            }
        }
        if let Some(chars) = best {
            if let Ok(frame) = QrFrame::encode_version(&text_for(version, chars), version) {
                rungs.push(Rung {
                    version: frame.version(),
                    modules: frame.modules(),
                    chars,
                });
            }
        }
    }
    rungs
}

/// The frame for one rung.
pub fn frame(rung: &Rung) -> QrFrame {
    QrFrame::encode_version(&text_for(rung.version, rung.chars), rung.version)
        .expect("a planned rung re-encodes")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every rung lands on the version it claims, at 1 px/module, and fits the glass.
    ///
    /// This is the whole point of the ladder: a rung that silently encodes at a *different*
    /// version would have the report attribute a decode rate to the wrong density — and the
    /// number would look perfectly reasonable.
    #[test]
    fn every_rung_lands_on_the_version_it_claims_and_fits_the_glass() {
        let rungs = plan(&[12, 20, 22, 24, 25]);
        assert_eq!(rungs.len(), 5, "five versions fit this glass: {rungs:?}");
        // v26 is not among them: 121 modules need 129 px of glass once the quiet zone is the
        // specification's 4 modules — and the ladder measured that version at 17% anyway.
        assert!(plan(&[26]).is_empty(), "v26 must not be plannable");
        let rungs = rungs;
        for rung in &rungs {
            let frame = frame(rung);
            assert_eq!(frame.version(), rung.version, "rung {rung:?}");
            assert_eq!(frame.modules(), 4 * usize::from(rung.version) + 17);
            assert!(
                frame.drawn_px() <= 128,
                "v{} draws {} px",
                rung.version,
                frame.drawn_px()
            );
        }
    }

    /// The payload carries its own version tag, and the rung is the *largest* that fits.
    ///
    /// Both halves matter: attribution needs the tag, and a rung that left capacity unused would
    /// measure a smaller symbol than the version implies.
    #[test]
    fn a_rung_names_its_version_and_fills_it() {
        let rungs = plan(&[25]);
        let rung = rungs[0];
        let text = text_for(rung.version, rung.chars);
        assert!(text.starts_with("ur:crypto-psbt/1-1/V25P1-"), "{text}");
        assert_eq!(text.len(), rung.chars);
        // One character more must overflow v25 at ECC=L: this is what "fills it" means.
        assert!(QrFrame::encode_version(&text_for(25, rung.chars + 1), 25).is_err());
    }

    /// Versions the glass cannot draw are dropped rather than panicking the run.
    #[test]
    fn a_version_too_big_for_the_glass_is_dropped() {
        let rungs = plan(&[24, 30]);
        assert_eq!(rungs.len(), 1, "{rungs:?}");
        assert_eq!(rungs[0].version, 24);
    }
}
