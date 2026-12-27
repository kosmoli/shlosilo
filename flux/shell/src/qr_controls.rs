//! Pure control policy for QR screens.
//!
//! The carrier owns rendering and transient feedback; QR pages have no
//! persistent key hints. This module only keeps the selected levels and turns
//! abstract inputs into state-change events.
//!
//! On [`QrScreenKind::ExportText`], [`QrControlInput::ToggleMode`] is ignored and
//! [`QrControlInput::Decrease`] / [`QrControlInput::Increase`] always adjust
//! density without changing the stored mode or speed.
//!
//! [`QrControlInput::Home`] always returns home. [`QrControlInput::Continue`]
//! continues only on [`QrScreenKind::KeyImages`]; on final screens it also returns home.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DensityLevel {
    L2,
    L3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpeedLevel {
    L1,
    L2,
    L3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdjustMode {
    Density,
    Speed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrScreenKind {
    SignedTx,
    KeyImages,
    ExportUr,
    ExportText,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrControlInput {
    Decrease,
    Increase,
    ToggleMode,
    Continue,
    Home,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QrControlEvent {
    None,
    DensityChanged(DensityLevel),
    SpeedChanged(SpeedLevel),
    ModeChanged(AdjustMode),
    Continue,
    Home,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QrControls {
    density: DensityLevel,
    speed: SpeedLevel,
    mode: AdjustMode,
}

impl Default for QrControls {
    fn default() -> Self {
        Self {
            density: DensityLevel::L3,
            speed: SpeedLevel::L2,
            mode: AdjustMode::Density,
        }
    }
}

impl QrControls {
    /// Build controls with carrier/profile-supplied defaults and density adjustment selected.
    pub const fn with_defaults(density: DensityLevel, speed: SpeedLevel) -> Self {
        Self {
            density,
            speed,
            mode: AdjustMode::Density,
        }
    }

    pub fn density(&self) -> DensityLevel {
        self.density
    }

    pub fn speed(&self) -> SpeedLevel {
        self.speed
    }

    pub fn mode(&self) -> AdjustMode {
        self.mode
    }

    pub fn apply(&mut self, kind: QrScreenKind, input: QrControlInput) -> QrControlEvent {
        match input {
            QrControlInput::Decrease => self.adjust(kind, false),
            QrControlInput::Increase => self.adjust(kind, true),
            QrControlInput::ToggleMode => {
                if kind == QrScreenKind::ExportText {
                    return QrControlEvent::None;
                }
                self.mode = match self.mode {
                    AdjustMode::Density => AdjustMode::Speed,
                    AdjustMode::Speed => AdjustMode::Density,
                };
                QrControlEvent::ModeChanged(self.mode)
            }
            QrControlInput::Continue => match kind {
                QrScreenKind::KeyImages => QrControlEvent::Continue,
                QrScreenKind::SignedTx | QrScreenKind::ExportUr | QrScreenKind::ExportText => {
                    QrControlEvent::Home
                }
            },
            QrControlInput::Home => QrControlEvent::Home,
        }
    }

    fn adjust(&mut self, kind: QrScreenKind, increase: bool) -> QrControlEvent {
        if kind == QrScreenKind::ExportText || self.mode == AdjustMode::Density {
            self.adjust_density(increase)
        } else {
            self.adjust_speed(increase)
        }
    }

    fn adjust_density(&mut self, increase: bool) -> QrControlEvent {
        let next = match (self.density, increase) {
            (DensityLevel::L2, false) | (DensityLevel::L3, true) => {
                return QrControlEvent::None;
            }
            (DensityLevel::L2, true) => DensityLevel::L3,
            (DensityLevel::L3, false) => DensityLevel::L2,
        };
        self.density = next;
        QrControlEvent::DensityChanged(next)
    }

    fn adjust_speed(&mut self, increase: bool) -> QrControlEvent {
        let next = match (self.speed, increase) {
            (SpeedLevel::L1, false) | (SpeedLevel::L3, true) => {
                return QrControlEvent::None;
            }
            (SpeedLevel::L1, true) => SpeedLevel::L2,
            (SpeedLevel::L2, false) => SpeedLevel::L1,
            (SpeedLevel::L2, true) => SpeedLevel::L3,
            (SpeedLevel::L3, false) => SpeedLevel::L2,
        };
        self.speed = next;
        QrControlEvent::SpeedChanged(next)
    }
}
