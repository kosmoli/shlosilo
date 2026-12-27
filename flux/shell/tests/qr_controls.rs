use shlosilo_flux_shell::qr_controls::{
    AdjustMode, DensityLevel, QrControlEvent, QrControlInput, QrControls, QrScreenKind, SpeedLevel,
};

const ALL_SCREENS: [QrScreenKind; 4] = [
    QrScreenKind::SignedTx,
    QrScreenKind::KeyImages,
    QrScreenKind::ExportUr,
    QrScreenKind::ExportText,
];

const ADJUSTABLE_SCREENS: [QrScreenKind; 3] = [
    QrScreenKind::SignedTx,
    QrScreenKind::KeyImages,
    QrScreenKind::ExportUr,
];

fn assert_public_traits<T: Clone + Copy + std::fmt::Debug + PartialEq + Eq>() {}

#[test]
fn public_types_derive_the_frozen_traits() {
    assert_public_traits::<DensityLevel>();
    assert_public_traits::<SpeedLevel>();
    assert_public_traits::<AdjustMode>();
    assert_public_traits::<QrScreenKind>();
    assert_public_traits::<QrControlInput>();
    assert_public_traits::<QrControlEvent>();
    assert_public_traits::<QrControls>();
}

#[test]
fn defaults_are_density_l3_speed_l2_and_density_mode() {
    let controls = QrControls::default();

    assert_eq!(controls.density(), DensityLevel::L3);
    assert_eq!(controls.speed(), SpeedLevel::L2);
    assert_eq!(controls.mode(), AdjustMode::Density);
}

#[test]
fn configured_defaults_preserve_the_requested_density_and_speed() {
    for (density, speed) in [
        (DensityLevel::L2, SpeedLevel::L1),
        (DensityLevel::L2, SpeedLevel::L3),
        (DensityLevel::L3, SpeedLevel::L1),
        (DensityLevel::L3, SpeedLevel::L2),
    ] {
        let controls = QrControls::with_defaults(density, speed);
        assert_eq!(controls.density(), density);
        assert_eq!(controls.speed(), speed);
        assert_eq!(controls.mode(), AdjustMode::Density);
    }
}

#[test]
fn density_changes_toggle_l2_and_l3_and_report_exact_levels_on_every_screen() {
    for kind in ALL_SCREENS {
        let mut controls = QrControls::default();

        assert_eq!(
            controls.apply(kind, QrControlInput::Decrease),
            QrControlEvent::DensityChanged(DensityLevel::L2)
        );
        assert_eq!(controls.density(), DensityLevel::L2);
        assert_eq!(
            controls.apply(kind, QrControlInput::Decrease),
            QrControlEvent::None
        );
        assert_eq!(controls.density(), DensityLevel::L2);

        assert_eq!(
            controls.apply(kind, QrControlInput::Increase),
            QrControlEvent::DensityChanged(DensityLevel::L3)
        );
        assert_eq!(controls.density(), DensityLevel::L3);
        assert_eq!(
            controls.apply(kind, QrControlInput::Increase),
            QrControlEvent::None
        );
        assert_eq!(controls.density(), DensityLevel::L3);
        assert_eq!(controls.speed(), SpeedLevel::L2);
        assert_eq!(controls.mode(), AdjustMode::Density);
    }
}

#[test]
fn speed_changes_clamp_and_report_exact_levels_on_adjustable_screens() {
    for kind in ADJUSTABLE_SCREENS {
        let mut controls = QrControls::default();
        assert_eq!(
            controls.apply(kind, QrControlInput::ToggleMode),
            QrControlEvent::ModeChanged(AdjustMode::Speed)
        );

        assert_eq!(
            controls.apply(kind, QrControlInput::Increase),
            QrControlEvent::SpeedChanged(SpeedLevel::L3)
        );
        assert_eq!(controls.speed(), SpeedLevel::L3);
        assert_eq!(
            controls.apply(kind, QrControlInput::Increase),
            QrControlEvent::None
        );
        assert_eq!(controls.speed(), SpeedLevel::L3);

        assert_eq!(
            controls.apply(kind, QrControlInput::Decrease),
            QrControlEvent::SpeedChanged(SpeedLevel::L2)
        );
        assert_eq!(controls.speed(), SpeedLevel::L2);
        assert_eq!(
            controls.apply(kind, QrControlInput::Decrease),
            QrControlEvent::SpeedChanged(SpeedLevel::L1)
        );
        assert_eq!(controls.speed(), SpeedLevel::L1);
        assert_eq!(
            controls.apply(kind, QrControlInput::Decrease),
            QrControlEvent::None
        );
        assert_eq!(controls.speed(), SpeedLevel::L1);
        assert_eq!(
            controls.apply(kind, QrControlInput::Increase),
            QrControlEvent::SpeedChanged(SpeedLevel::L2)
        );
        assert_eq!(controls.speed(), SpeedLevel::L2);
        assert_eq!(
            controls.apply(kind, QrControlInput::Increase),
            QrControlEvent::SpeedChanged(SpeedLevel::L3)
        );
        assert_eq!(controls.speed(), SpeedLevel::L3);
        assert_eq!(controls.density(), DensityLevel::L3);
        assert_eq!(controls.mode(), AdjustMode::Speed);
    }
}

#[test]
fn toggle_mode_switches_density_and_speed_on_adjustable_screens() {
    for kind in ADJUSTABLE_SCREENS {
        let mut controls = QrControls::default();

        assert_eq!(
            controls.apply(kind, QrControlInput::ToggleMode),
            QrControlEvent::ModeChanged(AdjustMode::Speed)
        );
        assert_eq!(controls.mode(), AdjustMode::Speed);
        assert_eq!(controls.density(), DensityLevel::L3);
        assert_eq!(controls.speed(), SpeedLevel::L2);

        assert_eq!(
            controls.apply(kind, QrControlInput::ToggleMode),
            QrControlEvent::ModeChanged(AdjustMode::Density)
        );
        assert_eq!(controls.mode(), AdjustMode::Density);
        assert_eq!(controls.density(), DensityLevel::L3);
        assert_eq!(controls.speed(), SpeedLevel::L2);
    }
}

#[test]
fn export_text_ignores_toggle_mode_without_changing_state() {
    let mut controls = QrControls::default();
    assert_eq!(
        controls.apply(QrScreenKind::SignedTx, QrControlInput::ToggleMode),
        QrControlEvent::ModeChanged(AdjustMode::Speed)
    );

    assert_eq!(
        controls.apply(QrScreenKind::ExportText, QrControlInput::ToggleMode),
        QrControlEvent::None
    );
    assert_eq!(controls.mode(), AdjustMode::Speed);
    assert_eq!(controls.density(), DensityLevel::L3);
    assert_eq!(controls.speed(), SpeedLevel::L2);
}

#[test]
fn export_text_always_adjusts_density_while_speed_mode_is_selected() {
    let mut controls = QrControls::default();
    assert_eq!(
        controls.apply(QrScreenKind::SignedTx, QrControlInput::ToggleMode),
        QrControlEvent::ModeChanged(AdjustMode::Speed)
    );
    assert_eq!(
        controls.apply(QrScreenKind::SignedTx, QrControlInput::Decrease),
        QrControlEvent::SpeedChanged(SpeedLevel::L1)
    );

    assert_eq!(
        controls.apply(QrScreenKind::ExportText, QrControlInput::Decrease),
        QrControlEvent::DensityChanged(DensityLevel::L2)
    );
    assert_eq!(controls.density(), DensityLevel::L2);
    assert_eq!(controls.speed(), SpeedLevel::L1);
    assert_eq!(controls.mode(), AdjustMode::Speed);

    assert_eq!(
        controls.apply(QrScreenKind::ExportText, QrControlInput::Increase),
        QrControlEvent::DensityChanged(DensityLevel::L3)
    );
    assert_eq!(controls.density(), DensityLevel::L3);
    assert_eq!(controls.speed(), SpeedLevel::L1);
    assert_eq!(controls.mode(), AdjustMode::Speed);
}

#[test]
fn export_text_density_boundary_is_noop_without_touching_speed() {
    let mut controls = QrControls::default();
    assert_eq!(
        controls.apply(QrScreenKind::SignedTx, QrControlInput::ToggleMode),
        QrControlEvent::ModeChanged(AdjustMode::Speed)
    );
    assert_eq!(
        controls.apply(QrScreenKind::SignedTx, QrControlInput::Increase),
        QrControlEvent::SpeedChanged(SpeedLevel::L3)
    );
    assert_eq!(
        controls.apply(QrScreenKind::ExportText, QrControlInput::Decrease),
        QrControlEvent::DensityChanged(DensityLevel::L2)
    );
    assert_eq!(
        controls.apply(QrScreenKind::ExportText, QrControlInput::Decrease),
        QrControlEvent::None
    );
    assert_eq!(controls.density(), DensityLevel::L2);
    assert_eq!(controls.speed(), SpeedLevel::L3);
    assert_eq!(controls.mode(), AdjustMode::Speed);
}

#[test]
fn continue_is_home_on_final_screens_and_continue_on_key_images() {
    for kind in ALL_SCREENS {
        let mut controls = QrControls::default();
        let expected = if kind == QrScreenKind::KeyImages {
            QrControlEvent::Continue
        } else {
            QrControlEvent::Home
        };

        assert_eq!(controls.apply(kind, QrControlInput::Continue), expected);
    }
}

#[test]
fn home_is_emitted_on_every_screen() {
    for kind in ALL_SCREENS {
        let mut controls = QrControls::default();

        assert_eq!(
            controls.apply(kind, QrControlInput::Home),
            QrControlEvent::Home
        );
    }
}
