//! Fixed, input-independent labels for pico2 console RX instrumentation.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RxLogKind {
    SecretCommand,
    Ur,
    Export,
    Input,
}

impl RxLogKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::SecretCommand => "secret command",
            Self::Ur => "ur",
            Self::Export => "export",
            Self::Input => "input",
        }
    }
}

/// Classify an RX line without decoding or retaining any of its payload.
/// Secret commands take precedence, then UR input, then export commands.
pub(crate) fn classify_rx(line: &[u8], cmd: &[u8]) -> RxLogKind {
    if matches!(cmd, b"entropy" | b"xmrseed") {
        RxLogKind::SecretCommand
    } else if line.starts_with(b"ur:") {
        RxLogKind::Ur
    } else if matches!(cmd, b"ui" | b"xmrout") {
        RxLogKind::Export
    } else {
        RxLogKind::Input
    }
}
