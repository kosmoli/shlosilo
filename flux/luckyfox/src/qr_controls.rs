//! Pure LuckyFox QR density and speed mappings.
//!
//! Physical input adaptation belongs to the carrier's control-policy task; this
//! module only maps the shared shell levels to renderer and timing constants.

pub use shlosilo_flux_shell::qr_controls::{DensityLevel, SpeedLevel};

/// Frozen LuckyFox product geometry for one density level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DensitySpec {
    /// Payload bytes offered to each outbound UR fragment.
    pub fragment_len: usize,
    /// Exact QR version used for every frame in the set.
    pub version: u8,
    /// Native pixels per QR module; frames are never resampled.
    pub module_px: usize,
}

/// Frozen product D3 payload fragment length in bytes.
pub const D3_FRAGMENT_LEN: usize = 580;

/// Return the frozen LuckyFox density mapping for `level`.
pub fn density_spec(level: DensityLevel) -> DensitySpec {
    match level {
        DensityLevel::L1 => DensitySpec {
            fragment_len: 22,
            version: 5,
            module_px: 3,
        },
        DensityLevel::L2 => DensitySpec {
            fragment_len: 107,
            version: 10,
            module_px: 2,
        },
        DensityLevel::L3 => DensitySpec {
            fragment_len: D3_FRAGMENT_LEN,
            version: 25,
            module_px: 1,
        },
    }
}

/// Return the product dwell time in milliseconds for `level`.
#[allow(dead_code)] // Task 5 wires this pure mapping into the carrier controls.
pub fn speed_dwell_ms(level: SpeedLevel) -> u64 {
    match level {
        SpeedLevel::L1 => 400,
        SpeedLevel::L2 => 120,
        SpeedLevel::L3 => 80,
    }
}

/// Return the fixed density label for `level`.
#[allow(dead_code)] // Task 5 wires this pure mapping into the carrier controls.
pub fn density_label(level: DensityLevel) -> &'static str {
    match level {
        DensityLevel::L1 => "D1",
        DensityLevel::L2 => "D2",
        DensityLevel::L3 => "D3",
    }
}

/// Return the fixed speed label for `level`.
#[allow(dead_code)] // Task 5 wires this pure mapping into the carrier controls.
pub fn speed_label(level: SpeedLevel) -> &'static str {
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
    fn density_specs_match_the_frozen_product_tiers() {
        let cases = [
            (
                DensityLevel::L1,
                DensitySpec {
                    fragment_len: 22,
                    version: 5,
                    module_px: 3,
                },
            ),
            (
                DensityLevel::L2,
                DensitySpec {
                    fragment_len: 107,
                    version: 10,
                    module_px: 2,
                },
            ),
            (
                DensityLevel::L3,
                DensitySpec {
                    fragment_len: D3_FRAGMENT_LEN,
                    version: 25,
                    module_px: 1,
                },
            ),
        ];
        for (level, expected) in cases {
            assert_eq!(density_spec(level), expected, "{level:?}");
        }
    }

    #[test]
    fn density_and_speed_labels_match_the_frozen_names() {
        for (level, expected) in [
            (DensityLevel::L1, "D1"),
            (DensityLevel::L2, "D2"),
            (DensityLevel::L3, "D3"),
        ] {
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
    fn speed_levels_map_to_the_frozen_dwell_times() {
        for (level, expected) in [
            (SpeedLevel::L1, 400),
            (SpeedLevel::L2, 120),
            (SpeedLevel::L3, 80),
        ] {
            assert_eq!(speed_dwell_ms(level), expected, "{level:?}");
        }
    }
}
