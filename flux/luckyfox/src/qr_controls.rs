//! Pure LuckyFox QR profile, density and speed mappings.
//!
//! This module adapts the board's physical key events to the shared shell control
//! policy and maps the selected levels to renderer and timing constants generated
//! from the build-time QR profile. Rendering and transient feedback stay in the
//! carrier; QR pages have no persistent key hints.

use crate::keys::{Input, KeyEdge, KeyId, CANCEL_HOLD_MS};
use crate::qr_generated;

pub use shlosilo_flux_shell::qr_controls::{
    DensityLevel, QrControlEvent, QrControlInput, QrControls, QrScreenKind, SpeedLevel,
};

/// Map one physical key event to a QR control input.
///
/// Short actions are recognized only on a released key below the hold threshold.
/// The key state machine owns and swallows releases after a chord or hold, so one
/// physical gesture cannot produce both a tap and a mode/exit action.
pub fn map_input(input: Input) -> Option<QrControlInput> {
    match input {
        Input::Edge(event) => match (event.key, event.edge, event.hold_ms) {
            (KeyId::K1, KeyEdge::Released, Some(ms)) if ms < CANCEL_HOLD_MS => {
                Some(QrControlInput::Decrease)
            }
            (KeyId::K2, KeyEdge::Released, Some(ms)) if ms < CANCEL_HOLD_MS => {
                Some(QrControlInput::Increase)
            }
            _ => None,
        },
        Input::Chord { .. } => Some(QrControlInput::ToggleMode),
        Input::K1Hold { .. } => Some(QrControlInput::Home),
        Input::K2Hold { .. } => Some(QrControlInput::Continue),
    }
}

/// Text mode selected by the build-time QR profile for product UR frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrTextMode {
    Byte,
    Alphanumeric,
}

/// Product UR text mode selected by the generated profile.
pub const fn product_text_mode() -> QrTextMode {
    if qr_generated::QR_TEXT_MODE_ALPHANUMERIC {
        QrTextMode::Alphanumeric
    } else {
        QrTextMode::Byte
    }
}

/// Product density default selected by the generated profile.
pub const fn default_density() -> DensityLevel {
    match qr_generated::QR_DEFAULT_DENSITY {
        2 => DensityLevel::L2,
        3 => DensityLevel::L3,
        _ => panic!("invalid generated default density"),
    }
}

/// Product speed default selected by the generated profile.
pub const fn default_speed() -> SpeedLevel {
    match qr_generated::QR_DEFAULT_SPEED {
        1 => SpeedLevel::L1,
        2 => SpeedLevel::L2,
        3 => SpeedLevel::L3,
        _ => panic!("invalid generated default speed"),
    }
}

/// Product controls initialized from the generated profile defaults.
pub const fn default_controls() -> QrControls {
    QrControls::with_defaults(default_density(), default_speed())
}

/// Generated LuckyFox product geometry for one density level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DensitySpec {
    /// Payload bytes offered to each outbound UR fragment.
    pub fragment_len: usize,
    /// Exact QR version used for every frame in the set.
    pub version: u8,
    /// Native pixels per QR module; frames are never resampled.
    pub module_px: usize,
}

/// Generated product D3 payload fragment length in bytes.
pub const D3_FRAGMENT_LEN: usize = qr_generated::QR_D3_FRAGMENT_LEN;

/// Return the generated LuckyFox density mapping for `level`.
pub fn density_spec(level: DensityLevel) -> DensitySpec {
    match level {
        DensityLevel::L2 => DensitySpec {
            fragment_len: qr_generated::QR_D2_FRAGMENT_LEN,
            version: qr_generated::QR_D2_VERSION,
            module_px: qr_generated::QR_D2_MODULE_PX,
        },
        DensityLevel::L3 => DensitySpec {
            fragment_len: D3_FRAGMENT_LEN,
            version: qr_generated::QR_D3_VERSION,
            module_px: qr_generated::QR_D3_MODULE_PX,
        },
    }
}

/// Return the product dwell time in milliseconds for `level`.
pub fn speed_dwell_ms(level: SpeedLevel) -> u64 {
    match level {
        SpeedLevel::L1 => qr_generated::QR_S1_DWELL_MS,
        SpeedLevel::L2 => qr_generated::QR_S2_DWELL_MS,
        SpeedLevel::L3 => qr_generated::QR_S3_DWELL_MS,
    }
}

/// Return the fixed density label for `level`.
pub const fn density_label(level: DensityLevel) -> &'static str {
    match level {
        DensityLevel::L2 => "D2",
        DensityLevel::L3 => "D3",
    }
}

/// Return the fixed speed label for `level`.
pub const fn speed_label(level: SpeedLevel) -> &'static str {
    match level {
        SpeedLevel::L1 => "S1",
        SpeedLevel::L2 => "S2",
        SpeedLevel::L3 => "S3",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn density_specs_match_the_generated_profile_tiers() {
        let cases = [
            (
                DensityLevel::L2,
                DensitySpec {
                    fragment_len: crate::qr_generated::QR_D2_FRAGMENT_LEN,
                    version: crate::qr_generated::QR_D2_VERSION,
                    module_px: crate::qr_generated::QR_D2_MODULE_PX,
                },
            ),
            (
                DensityLevel::L3,
                DensitySpec {
                    fragment_len: D3_FRAGMENT_LEN,
                    version: crate::qr_generated::QR_D3_VERSION,
                    module_px: crate::qr_generated::QR_D3_MODULE_PX,
                },
            ),
        ];
        for (level, expected) in cases {
            assert_eq!(density_spec(level), expected, "{level:?}");
        }
        assert_eq!(
            density_spec(DensityLevel::L3).fragment_len,
            crate::qr_generated::QR_D3_FRAGMENT_LEN
        );
    }

    #[test]
    fn text_mode_and_defaults_match_the_generated_profile() {
        let expected_mode = if crate::qr_generated::QR_TEXT_MODE_ALPHANUMERIC {
            QrTextMode::Alphanumeric
        } else {
            QrTextMode::Byte
        };
        assert_eq!(product_text_mode(), expected_mode);
        assert_eq!(
            default_density(),
            match crate::qr_generated::QR_DEFAULT_DENSITY {
                2 => DensityLevel::L2,
                3 => DensityLevel::L3,
                other => panic!("invalid generated default density {other}"),
            }
        );
        assert_eq!(
            default_speed(),
            match crate::qr_generated::QR_DEFAULT_SPEED {
                1 => SpeedLevel::L1,
                2 => SpeedLevel::L2,
                3 => SpeedLevel::L3,
                other => panic!("invalid generated default speed {other}"),
            }
        );
        let controls = default_controls();
        assert_eq!(controls.density(), default_density());
        assert_eq!(controls.speed(), default_speed());
    }

    #[test]
    fn density_and_speed_labels_match_the_frozen_names() {
        for (level, expected) in [(DensityLevel::L2, "D2"), (DensityLevel::L3, "D3")] {
            assert_eq!(density_label(level), expected, "{level:?}");
        }
        for (level, expected) in [
            (SpeedLevel::L1, "S1"),
            (SpeedLevel::L2, "S2"),
            (SpeedLevel::L3, "S3"),
        ] {
            assert_eq!(speed_label(level), expected, "{level:?}");
        }
    }

    #[test]
    fn speed_levels_map_to_the_generated_dwell_times() {
        for (level, expected) in [
            (SpeedLevel::L1, crate::qr_generated::QR_S1_DWELL_MS),
            (SpeedLevel::L2, crate::qr_generated::QR_S2_DWELL_MS),
            (SpeedLevel::L3, crate::qr_generated::QR_S3_DWELL_MS),
        ] {
            assert_eq!(speed_dwell_ms(level), expected, "{level:?}");
        }
    }

    #[test]
    fn physical_input_mapping_uses_only_short_releases_for_density_taps() {
        use crate::keys::{Input, KeyEdge, KeyEvent, KeyId, CANCEL_HOLD_MS};
        use shlosilo_flux_shell::qr_controls::QrControlInput;

        for (key, expected) in [
            (KeyId::K1, QrControlInput::Decrease),
            (KeyId::K2, QrControlInput::Increase),
        ] {
            assert_eq!(
                map_input(Input::Edge(KeyEvent {
                    key,
                    edge: KeyEdge::Pressed,
                    hold_ms: None,
                })),
                None,
                "a press edge must never adjust a level"
            );
            assert_eq!(
                map_input(Input::Edge(KeyEvent {
                    key,
                    edge: KeyEdge::Released,
                    hold_ms: Some(CANCEL_HOLD_MS - 1),
                })),
                Some(expected),
                "a short release is the tap"
            );
            assert_eq!(
                map_input(Input::Edge(KeyEvent {
                    key,
                    edge: KeyEdge::Released,
                    hold_ms: Some(CANCEL_HOLD_MS),
                })),
                None,
                "the hold threshold is not a tap"
            );
            assert_eq!(
                map_input(Input::Edge(KeyEvent {
                    key,
                    edge: KeyEdge::Released,
                    hold_ms: None,
                })),
                None,
                "a release without a duration is not a tap"
            );
        }
    }

    #[test]
    fn physical_input_mapping_covers_chord_and_both_holds() {
        use crate::keys::Input;
        use shlosilo_flux_shell::qr_controls::QrControlInput;

        assert_eq!(
            map_input(Input::Chord { spread_ms: 31 }),
            Some(QrControlInput::ToggleMode)
        );
        assert_eq!(
            map_input(Input::K1Hold { ms: 2000 }),
            Some(QrControlInput::Home)
        );
        assert_eq!(
            map_input(Input::K2Hold { ms: 2000 }),
            Some(QrControlInput::Continue)
        );
    }

    #[test]
    fn real_key_hold_never_produces_a_tap_before_home() {
        use crate::keys::{Input, KeyState, Keys, CANCEL_HOLD_MS};
        use shlosilo_flux_shell::qr_controls::{QrControlEvent, QrScreenKind};

        let k1 = KeyState {
            k1_down: true,
            ..KeyState::default()
        };
        let mut keys = Keys::detached_scripted(vec![k1, k1, KeyState::default()]);
        keys.sample().expect("the first K1 sample");
        assert_eq!(map_input(keys.pending().expect("the press edge")), None);

        std::thread::sleep(std::time::Duration::from_millis(CANCEL_HOLD_MS as u64 + 20));
        keys.sample().expect("the held K1 sample");
        let hold = keys.pending().expect("the hold event");
        assert!(matches!(hold, Input::K1Hold { .. }), "{hold:?}");
        let mut controls = QrControls::default();
        assert_eq!(
            controls.apply(
                QrScreenKind::SignedTx,
                map_input(hold).expect("the hold maps to Home")
            ),
            QrControlEvent::Home
        );
        assert_eq!(
            controls.density(),
            DensityLevel::L3,
            "a hold must not tap first"
        );

        keys.sample().expect("the release sample");
        assert!(keys.pending().is_none(), "the hold owns the release");
        assert_eq!(controls.density(), DensityLevel::L3);
    }
}
