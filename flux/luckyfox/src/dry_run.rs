//! Hardware-free product dry-run: parse a scripted session and drive the real product loop.

use std::collections::VecDeque;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use zeroize::Zeroizing;

use crate::carrier::{LuckyFoxCarrier, Playback};
use crate::product::ProductInput;

use super::Options;

/// One scripted scan. Standard SeedQR text stays inside its zeroizing owner for its whole lifetime.
pub(crate) enum ScriptedScan {
    Plate(Zeroizing<String>),
    Request(PathBuf),
    Cancel,
}

/// The two independent FIFO queues described by a dry-run script.
pub(crate) struct DryRunScript {
    inputs: VecDeque<ProductInput>,
    scans: VecDeque<ScriptedScan>,
}

impl DryRunScript {
    /// Parse the line-oriented ASCII script without echoing any rejected source text.
    pub(crate) fn parse(text: &str) -> Result<DryRunScript, String> {
        let mut inputs = VecDeque::new();
        let mut scans = VecDeque::new();
        for (index, raw) in text.lines().enumerate() {
            let line_number = index + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if !raw.is_ascii() {
                return Err(format!("line {line_number}: script commands must be ASCII"));
            }
            let (command, rest) = match line.find(char::is_whitespace) {
                Some(split) => (&line[..split], line[split..].trim_start()),
                None => (line, ""),
            };
            match command {
                "input" => {
                    let input = match rest {
                        "camera" => ProductInput::Camera,
                        "export" => ProductInput::Export,
                        "wire" => ProductInput::ToggleWireView,
                        "prev" => ProductInput::Prev,
                        "next" => ProductInput::Next,
                        "select" => ProductInput::Select,
                        "home" => ProductInput::Home,
                        "" => return Err(format!("line {line_number}: input expects one action")),
                        _ => return Err(format!("line {line_number}: input expects one action")),
                    };
                    inputs.push_back(input);
                }
                "scan" => {
                    let (kind, argument) = match rest.find(char::is_whitespace) {
                        Some(split) => (&rest[..split], rest[split..].trim_start()),
                        None => (rest, ""),
                    };
                    match kind {
                        "plate" if !argument.is_empty() => scans
                            .push_back(ScriptedScan::Plate(Zeroizing::new(argument.to_owned()))),
                        "plate" => {
                            return Err(format!("line {line_number}: plate text is required"))
                        }
                        "request" if !argument.is_empty() => {
                            scans.push_back(ScriptedScan::Request(PathBuf::from(argument)))
                        }
                        "request" => {
                            return Err(format!("line {line_number}: request path is required"))
                        }
                        "cancel" if argument.is_empty() => scans.push_back(ScriptedScan::Cancel),
                        "cancel" => {
                            return Err(format!("line {line_number}: cancel takes no value"))
                        }
                        _ => {
                            return Err(format!(
                                "line {line_number}: scan expects plate, request, or cancel"
                            ))
                        }
                    }
                }
                _ => return Err(format!("line {line_number}: unknown command")),
            }
        }
        Ok(DryRunScript { inputs, scans })
    }
}

/// Read a script and run the same shared product state machine as the board carrier.
pub(crate) fn run(options: &Options) -> Result<ExitCode, String> {
    let path = options
        .product_script
        .as_ref()
        .ok_or_else(|| String::from("--product-dry-run needs a script path"))?;
    let text = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|error| format!("product-dry-run: {}: {error}", path.display()))?,
    );
    let (inputs, scans) = {
        let script = DryRunScript::parse(text.as_str())?;
        (script.inputs, script.scans)
    };
    // The parsed queues own their plate strings. Drop the source buffer before signing so
    // consumed plate plaintext does not remain resident in the original script.
    drop(text);
    let carrier =
        LuckyFoxCarrier::product_dry_run(options.rows, inputs, scans).with_playback(Playback {
            dwell_ms: options.dwell_ms,
            cycles: 0,
        });
    crate::run_product_loop(options, carrier)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::path::PathBuf;

    use super::*;
    use crate::product::ProductInput;
    use shlosilo::entropy::mnemonic::Mnemonic;
    use shlosilo::entropy::seed_qr;

    fn standard_plate(entropy: &[u8]) -> String {
        let mnemonic = Mnemonic::from_entropy(entropy).expect("fixture entropy");
        let mut encoded = [0u8; seed_qr::STANDARD_MAX_LEN];
        let len = seed_qr::encode_standard_into(&mnemonic, &mut encoded).expect("encode SeedQR");
        String::from_utf8(encoded[..len].to_vec()).expect("SeedQR is ASCII")
    }

    #[test]
    fn parser_separates_fifo_queues_and_keeps_text_remainders() {
        let plate = standard_plate(&[0u8; 16]);
        let script = DryRunScript::parse(&format!(
            "  # comment\n\ninput camera\nscan plate {plate}\ninput export\nscan request path with spaces.ur\nscan cancel\n"
        ))
        .expect("script parses");

        assert_eq!(
            script.inputs,
            VecDeque::from([ProductInput::Camera, ProductInput::Export])
        );
        assert_eq!(script.scans.len(), 3);
        match &script.scans[0] {
            ScriptedScan::Plate(text) => assert_eq!(&**text, &plate),
            _ => panic!("the first scan is a plate"),
        }
        match &script.scans[1] {
            ScriptedScan::Request(path) => assert_eq!(path, &PathBuf::from("path with spaces.ur")),
            _ => panic!("the second scan is a request"),
        }
        assert!(matches!(&script.scans[2], ScriptedScan::Cancel));
    }

    #[test]
    fn parser_accepts_every_input_action() {
        let script = DryRunScript::parse(
            "input camera\ninput export\ninput wire\ninput prev\ninput next\ninput select\ninput home\n",
        )
        .expect("all input actions parse");
        assert_eq!(
            script.inputs,
            VecDeque::from([
                ProductInput::Camera,
                ProductInput::Export,
                ProductInput::ToggleWireView,
                ProductInput::Prev,
                ProductInput::Next,
                ProductInput::Select,
                ProductInput::Home,
            ])
        );
        assert!(script.scans.is_empty());
    }

    #[test]
    fn parser_ignores_comments_before_enforcing_ascii_commands() {
        let script = DryRunScript::parse("# 注释\n \t# café\ninput camera\n")
            .expect("comment lines are ignored regardless of their text");
        assert_eq!(script.inputs, VecDeque::from([ProductInput::Camera]));
        assert!(script.scans.is_empty());
    }

    #[test]
    fn parser_errors_name_only_the_line_and_a_generic_reason() {
        for (source, expected) in [
            (
                "\nscan plate secret words\ninput camera extra",
                "line 3: input expects one action",
            ),
            ("scan plate", "line 1: plate text is required"),
            ("scan request", "line 1: request path is required"),
            (
                "scan other value",
                "line 1: scan expects plate, request, or cancel",
            ),
            ("scan cancel extra", "line 1: cancel takes no value"),
            ("input", "line 1: input expects one action"),
            ("unknown secret words", "line 1: unknown command"),
            ("scan plate sécrit", "line 1: script commands must be ASCII"),
        ] {
            let error = DryRunScript::parse(source)
                .err()
                .expect("script is refused");
            assert_eq!(error, expected);
            assert!(!error.contains("secret words"), "{error}");
            assert!(!error.contains("sécrit"), "{error}");
        }
    }

    #[test]
    fn plate_events_keep_the_complete_standard_seed_qr() {
        let plate = standard_plate(&[0u8; 16]);
        let script = DryRunScript::parse(&format!("scan plate {plate}\n"))
            .expect("a standard SeedQR parses");
        match &script.scans[0] {
            ScriptedScan::Plate(text) => assert_eq!(&**text, &plate),
            _ => panic!("the scan is a plate"),
        }
    }
}
