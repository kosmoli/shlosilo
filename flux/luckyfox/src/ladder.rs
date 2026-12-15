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
//! * the legacy [`plan`] keeps px/module at 1 (`qr::MODULE_PX`), so its only variable is the
//!   version. [`density_rungs`] instead uses the production D2/D3 geometry and
//!   [`QrFrame::encode_scaled`] for the controls demo.

use qrcodegen_no_heap::Version;

use crate::qr::QrFrame;
use crate::qr_controls::{density_label, density_spec, DensityLevel};

/// One rung: a symbol version, the module count it lands on, and the payload that fills it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rung {
    pub version: u8,
    pub modules: usize,
    pub chars: usize,
}

/// One product density rung: the generated D2/D3 geometry plus the text that fills it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DensityRung {
    pub level: DensityLevel,
    pub version: u8,
    pub modules: usize,
    pub module_px: usize,
    pub chars: usize,
}

impl DensityRung {
    /// The labelled, capacity-filling payload carried by this rung.
    pub fn text(&self) -> String {
        density_text(self.level, self.version, self.chars)
    }

    /// Re-encode this rung through the production scaled path.
    pub fn frame(&self) -> QrFrame {
        QrFrame::encode_scaled(&self.text(), self.version, self.module_px)
            .expect("a planned density rung re-encodes")
    }
}

/// The payload head that makes a decoded controls-demo frame self-identifying.
fn density_head(level: DensityLevel, version: u8) -> String {
    let rung_id = match level {
        DensityLevel::L2 => 2,
        DensityLevel::L3 => 3,
    };
    format!(
        "ur:crypto-psbt/1-1/{}V{version:02}-{rung_id}/",
        density_label(level)
    )
}

/// The payload a density rung carries: a UR-shaped head padded with bytewords alphabet.
fn density_text(level: DensityLevel, version: u8, chars: usize) -> String {
    let mut text = density_head(level, version);
    while text.len() < chars {
        text.push('a');
    }
    text.truncate(chars);
    text
}

/// Plan the production D2/D3 geometry at its exact encoder-derived capacity.
///
/// The geometry comes from `qr_controls::density_spec`; the capacity comes from binary-searching
/// `QrFrame::encode_scaled`. The search ceiling is the encoder's own maximum text buffer, not a
/// hand-maintained per-version capacity table. Both required rungs are pushed or the function
/// fails closed; a density is never silently dropped.
pub fn density_rungs() -> Vec<DensityRung> {
    let max_chars = Version::MAX.buffer_len();
    let mut rungs = Vec::with_capacity(2);
    for level in [DensityLevel::L2, DensityLevel::L3] {
        let spec = density_spec(level);
        let head = density_head(level, spec.version).len();
        let mut lo = head;
        let mut hi = max_chars;
        let mut best: Option<usize> = None;
        while lo <= hi {
            let mid = (lo + hi) / 2;
            match QrFrame::encode_scaled(
                &density_text(level, spec.version, mid),
                spec.version,
                spec.module_px,
            ) {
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
        let chars = best.unwrap_or_else(|| {
            panic!(
                "{} density rung does not fit the generated geometry",
                density_label(level)
            )
        });
        let frame = QrFrame::encode_scaled(
            &density_text(level, spec.version, chars),
            spec.version,
            spec.module_px,
        )
        .unwrap_or_else(|error| {
            panic!(
                "{} density rung failed to re-encode: {error}",
                density_label(level)
            )
        });
        rungs.push(DensityRung {
            level,
            version: frame.version(),
            modules: frame.modules(),
            module_px: frame.module_px(),
            chars,
        });
    }
    rungs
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

    /// The product geometry is owned by `qr_controls::density_spec`; the ladder only
    /// asks the production scaled encoder to fill each exact version.
    #[test]
    fn density_rungs_match_the_production_geometry() {
        use crate::qr_controls::{density_spec, DensityLevel};

        let rungs = density_rungs();
        let expected = [
            (
                DensityLevel::L2,
                crate::qr_generated::QR_D2_VERSION,
                crate::qr_generated::QR_D2_MODULE_PX,
            ),
            (
                DensityLevel::L3,
                crate::qr_generated::QR_D3_VERSION,
                crate::qr_generated::QR_D3_MODULE_PX,
            ),
        ];
        assert_eq!(rungs.len(), 2, "exactly two product densities: {rungs:?}");
        for (rung, (level, version, module_px)) in rungs.iter().zip(expected) {
            let spec = density_spec(level);
            assert_eq!(rung.level, level);
            assert_eq!(rung.version, version, "{rung:?}");
            assert_eq!(rung.version, spec.version, "{rung:?}");
            assert_eq!(rung.module_px, module_px, "{rung:?}");
            assert_eq!(rung.module_px, spec.module_px, "{rung:?}");
            assert_eq!(rung.modules, 4 * usize::from(version) + 17);

            let frame = rung.frame();
            assert_eq!(frame.version(), rung.version);
            assert_eq!(frame.modules(), rung.modules);
            assert_eq!(frame.module_px(), rung.module_px);
            assert!(frame.drawn_px() <= 128, "{rung:?}");
        }
    }

    /// Capacity is measured through `QrFrame::encode_scaled`, not copied from a
    /// hand-maintained table: the planned text fits and one more character does not.
    #[test]
    fn density_rungs_fill_the_exact_encoder_capacity() {
        for rung in density_rungs() {
            let text = rung.text();
            assert_eq!(text.len(), rung.chars);
            assert!(QrFrame::encode_scaled(&text, rung.version, rung.module_px).is_ok());

            let mut longer = text;
            longer.push('a');
            assert!(
                QrFrame::encode_scaled(&longer, rung.version, rung.module_px).is_err(),
                "{} V{:02} must be full",
                crate::qr_controls::density_label(rung.level),
                rung.version
            );
        }
    }

    /// A decoded frame identifies its own density rung, exact version and stable numeric id.
    #[test]
    fn density_rungs_name_their_density_version_and_numeric_id() {
        let expected = [
            format!("D2V{:02}-2", crate::qr_generated::QR_D2_VERSION),
            format!("D3V{:02}-3", crate::qr_generated::QR_D3_VERSION),
        ];
        for (rung, tag) in density_rungs().iter().zip(expected) {
            let text = rung.text();
            assert!(text.starts_with("ur:crypto-psbt/1-1/"), "{text}");
            let start = text
                .find(&tag)
                .unwrap_or_else(|| panic!("missing {tag}: {text}"));
            assert_eq!(text.as_bytes()[start - 1], b'/', "{text}");
            assert_eq!(text.as_bytes()[start + tag.len()], b'/', "{text}");
            assert_eq!(text.len(), rung.chars);
        }
    }

    /// Keep payload lengths distinct as a secondary attribution anchor; the skill analyzer
    /// primarily cuts scenes and groups decodes by the slash-delimited tag.
    #[test]
    fn density_rungs_have_distinct_payload_lengths_as_secondary_anchor() {
        let rungs = density_rungs();
        let lengths: Vec<_> = rungs.iter().map(|rung| rung.chars).collect();
        assert_eq!(lengths.len(), 2, "{rungs:?}");
        for (index, left) in lengths.iter().enumerate() {
            for right in &lengths[index + 1..] {
                assert_ne!(left, right, "payload lengths must be distinct: {lengths:?}");
            }
        }
    }

    /// Versions the glass cannot draw are dropped rather than panicking the run.
    #[test]
    fn a_version_too_big_for_the_glass_is_dropped() {
        let rungs = plan(&[24, 30]);
        assert_eq!(rungs.len(), 1, "{rungs:?}");
        assert_eq!(rungs[0].version, 24);
    }
}
