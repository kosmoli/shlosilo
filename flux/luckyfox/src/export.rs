//! Pure account-export payload construction for the LuckyFox product flow.
//!
//! UR shapes stay as raw CBOR here: the carousel owns their framing. Text shapes
//! are already the bytes a static QR needs.

use shlosilo::business::export_format::{self, ExportFormat, ExportLabels};
use shlosilo::error::{ShlosiloError, ShlosiloErrorKind};
use shlosilo::network::Network;
use shlosilo::types::key_session::KeySession;
use shlosilo::ur::ur_encode::UrTypeTag;
use zeroize::Zeroizing;

/// One export shape, ready for the renderer chosen by its UR type.
pub struct ExportPayload {
    ur_type: Option<UrTypeTag>,
    bytes: Zeroizing<Vec<u8>>,
}

impl ExportPayload {
    /// Borrow the payload bytes exactly as forms produced them.
    pub fn bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// The BC-UR type name, or `None` for a plain-text shape.
    pub fn ur_type_name(&self) -> Option<&'static str> {
        self.ur_type.map(|tag| tag.type_name())
    }

    /// Borrow a plain-text export as UTF-8.
    ///
    /// Returns `None` for UR payloads (CBOR) and for invalid UTF-8; neither is a
    /// text export and neither is a panic.
    pub fn text(&self) -> Option<&str> {
        if self.ur_type.is_some() {
            return None;
        }
        core::str::from_utf8(&self.bytes).ok()
    }
}

/// Build the selected shape with neutral LuckyFox product metadata.
///
/// Each export format fixes its own chain: Bitcoin shapes use Bitcoin mainnet
/// and Monero JSON shapes use Monero mainnet.
pub fn build_export(
    session: &KeySession,
    format: ExportFormat,
) -> Result<ExportPayload, ShlosiloError> {
    let network = match format {
        ExportFormat::UrCryptoAccount
        | ExportFormat::BitcoinXpubUri
        | ExportFormat::UrCryptoHdKey => Network::BitcoinMainnet,
        ExportFormat::MoneroViewOnlyJsonUnlabelled | ExportFormat::MoneroViewOnlyJsonLabelled => {
            Network::MoneroMainnet
        }
    };
    let labels = ExportLabels {
        label: Some("shlosilo"),
        key_name: Some("shlosilo"),
        device: Some("shlosilo"),
        device_id: Some("shlosilo"),
        device_version: Some("shlosilo"),
        restore_height: 0,
    };
    let mut bytes = Zeroizing::new(vec![0u8; export_format::max_len()]);
    let len = export_format::payload(
        format,
        session.seed().expose(),
        network,
        &labels,
        bytes.as_mut_slice(),
    )?;
    finish_export(format, bytes, len)
}

fn finish_export(
    format: ExportFormat,
    mut bytes: Zeroizing<Vec<u8>>,
    len: usize,
) -> Result<ExportPayload, ShlosiloError> {
    if len == 0 {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    if len > bytes.len() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall));
    }
    bytes.truncate(len);
    Ok(ExportPayload {
        ur_type: export_format::ur_type(format),
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use shlosilo::business::export_format::{self, ExportFormat, ExportLabels};
    use shlosilo::error::ShlosiloErrorKind;
    use shlosilo::network::Network;
    use shlosilo::types::key_session::KeySession;
    use zeroize::Zeroizing;

    const ENTROPY: [u8; 16] = [0x11u8; 16];

    fn session() -> KeySession {
        KeySession::from_entropy(&ENTROPY, b"").expect("fixture session")
    }

    fn labels() -> ExportLabels<'static> {
        ExportLabels {
            label: Some("shlosilo"),
            key_name: Some("shlosilo"),
            device: Some("shlosilo"),
            device_id: Some("shlosilo"),
            device_version: Some("shlosilo"),
            restore_height: 0,
        }
    }

    fn json_string_field<'a>(text: &'a str, field: &str) -> &'a str {
        let marker = format!("\"{field}\":\"");
        let rest = text
            .split_once(marker.as_str())
            .expect("JSON field marker")
            .1;
        let end = rest.find('"').expect("JSON string terminator");
        &rest[..end]
    }

    #[test]
    fn export_list_matches_forms_labels_and_count() {
        let expected = [
            "UR:CRYPTO-ACCOUNT",
            "BITCOIN:?XPUB=&LABEL=",
            "UR:CRYPTO-HDKEY",
            "JSON: MONERO (FEATHER)",
            "JSON: MONERO (CAKE)",
        ];
        assert_eq!(export_format::format_count(), expected.len());
        for (index, label) in expected.iter().enumerate() {
            assert_eq!(export_format::format_label(index), Some(*label));
            assert_eq!(
                export_format::format_at(index),
                Some(ExportFormat::ALL[index])
            );
        }
        assert_eq!(export_format::format_at(expected.len()), None);
    }

    #[test]
    fn every_format_matches_the_direct_payload_oracle() {
        let session = session();
        for format in ExportFormat::ALL {
            let network = match format {
                ExportFormat::UrCryptoAccount
                | ExportFormat::BitcoinXpubUri
                | ExportFormat::UrCryptoHdKey => Network::BitcoinMainnet,
                ExportFormat::MoneroViewOnlyJsonUnlabelled
                | ExportFormat::MoneroViewOnlyJsonLabelled => Network::MoneroMainnet,
            };
            let built = build_export(&session, format)
                .unwrap_or_else(|error| panic!("{format:?} failed: {error:?}"));
            let mut oracle = vec![0u8; export_format::max_len()];
            let len = export_format::payload(
                format,
                session.seed().expose(),
                network,
                &labels(),
                &mut oracle,
            )
            .unwrap_or_else(|error| panic!("{format:?} oracle failed: {error:?}"));

            assert_eq!(built.bytes().len(), len, "{format:?} buffer length");
            assert_eq!(built.bytes(), &oracle[..len], "{format:?} payload bytes");
            match format {
                ExportFormat::BitcoinXpubUri => {
                    let text = built.text().expect("Bitcoin export is text");
                    let xpub = text
                        .strip_prefix("bitcoin:?xpub=")
                        .and_then(|rest| rest.strip_suffix("&label=shlosilo"))
                        .expect("Bitcoin URI prefix and label");
                    assert!(xpub.starts_with("xpub"), "mainnet extended public key");
                }
                ExportFormat::MoneroViewOnlyJsonUnlabelled
                | ExportFormat::MoneroViewOnlyJsonLabelled => {
                    let text = built.text().expect("Monero export is text");
                    let address = json_string_field(text, "primaryAddress");
                    let view_key = json_string_field(text, "privateViewKey");
                    assert!(address.starts_with('4'), "Monero primary address");
                    assert_eq!(address.len(), 95, "Monero primary address length");
                    assert_eq!(view_key.len(), 64, "private view key length");
                    assert!(view_key.bytes().all(|byte| byte.is_ascii_hexdigit()));
                    match format {
                        ExportFormat::MoneroViewOnlyJsonUnlabelled => {
                            assert!(text.starts_with("{\"encrypted\":false,\"primaryAddress\":\""));
                            assert!(text.contains("\"source\":\"Keystone\""));
                            assert!(text.ends_with("\"version\":0}"));
                            assert!(!text.contains("\"label\""));
                        }
                        ExportFormat::MoneroViewOnlyJsonLabelled => {
                            assert!(
                                text.starts_with("{\"label\":\"shlosilo\",\"primaryAddress\":\"")
                            );
                            assert!(text.contains("\"restoreHeight\":0"));
                            assert!(text.ends_with("\"version\":0}"));
                            assert!(!text.contains("\"encrypted\""));
                            assert!(!text.contains("\"source\""));
                        }
                        _ => unreachable!(),
                    }
                }
                ExportFormat::UrCryptoAccount | ExportFormat::UrCryptoHdKey => {
                    assert_eq!(built.text(), None, "{format:?} is CBOR, not text");
                }
            }
        }
    }

    #[test]
    fn btc_export_formats_do_not_inherit_the_monero_product_network() {
        let session = session();
        for format in [
            ExportFormat::UrCryptoAccount,
            ExportFormat::BitcoinXpubUri,
            ExportFormat::UrCryptoHdKey,
        ] {
            let built = build_export(&session, format)
                .unwrap_or_else(|error| panic!("{format:?} failed: {error:?}"));
            assert!(
                !built.bytes().is_empty(),
                "{format:?} produced an empty export"
            );
        }
    }

    #[test]
    fn ur_type_mapping_and_text_helpers_match_the_shapes() {
        let session = session();
        let expected = [
            Some("crypto-account"),
            None,
            Some("crypto-hdkey"),
            None,
            None,
        ];
        for (format, type_name) in ExportFormat::ALL.into_iter().zip(expected) {
            let built = build_export(&session, format)
                .unwrap_or_else(|error| panic!("{format:?} failed: {error:?}"));
            assert_eq!(built.ur_type_name(), type_name, "{format:?} UR type name");
            match type_name {
                Some(_) => {
                    assert!(!built.bytes().is_empty(), "{format:?} CBOR payload");
                    assert_eq!(
                        built.text(),
                        None,
                        "{format:?} must not expose CBOR as text"
                    );
                }
                None => {
                    let text = built.text().expect("text export is UTF-8");
                    assert_eq!(text.as_bytes(), built.bytes());
                    assert!(core::str::from_utf8(text.as_bytes()).is_ok());
                }
            }
        }
    }

    #[test]
    fn invalid_utf8_text_payload_returns_none_without_panicking() {
        let built = finish_export(
            ExportFormat::BitcoinXpubUri,
            Zeroizing::new(vec![0xff, 0xfe]),
            2,
        )
        .expect("non-empty payload");
        assert_eq!(built.bytes(), &[0xff, 0xfe]);
        assert_eq!(built.text(), None);
    }

    #[test]
    fn monero_label_changes_only_the_envelope_not_the_account_material() {
        let session = session();
        let unlabelled = build_export(&session, ExportFormat::MoneroViewOnlyJsonUnlabelled)
            .expect("unlabelled Monero export");
        let labelled = build_export(&session, ExportFormat::MoneroViewOnlyJsonLabelled)
            .expect("labelled Monero export");
        let unlabelled_text = unlabelled.text().expect("unlabelled JSON");
        let labelled_text = labelled.text().expect("labelled JSON");
        for field in ["primaryAddress", "privateViewKey"] {
            assert_eq!(
                json_string_field(unlabelled_text, field),
                json_string_field(labelled_text, field),
                "{field} must survive the envelope change"
            );
        }
        assert_ne!(unlabelled_text, labelled_text, "the envelopes differ");
    }

    #[test]
    fn zero_length_payload_is_rejected() {
        let error = match finish_export(ExportFormat::BitcoinXpubUri, Zeroizing::new(Vec::new()), 0)
        {
            Err(error) => error,
            Ok(_) => panic!("an empty export must be refused"),
        };
        assert_eq!(error.kind, ShlosiloErrorKind::EncodingInvalidFormat);
    }
}
