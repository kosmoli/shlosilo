//! Task 3.3: pico2 console RX logging must disclose length and a fixed label only.

#[path = "../flux/pico2/src/console_log.rs"]
mod console_log;

use console_log::{classify_rx, RxLogKind};

const CONSOLE_SOURCE: &str = include_str!("../flux/pico2/src/console.rs");
const MAIN_SOURCE: &str = include_str!("../flux/pico2/src/main.rs");
const ALLOWED_PROCESS_LOG_CALLS: [&str; 6] = [
    r#"log::info!("[rx] {}B [redacted {}]", line.len(), kind.label())"#,
    r#"log::info!("[temp] {v:.1} C")"#,
    r#"log::info!("[temp] unavailable")"#,
    r#"log::info!("[ur] session dropped; decode workspace released")"#,
    r#"log::info!("[bootsel] resetting into the USB bootloader")"#,
    r#"log::info!("[err] unknown command (try: help)")"#,
];

const BTC_ADDRESS: &[u8] = b"bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const XPUB: &[u8] = b"xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKpKEGKqM4K4S2J2u7u4u3d1fM9q2x";

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_case(
    line: &[u8],
    cmd: &[u8],
    expected_kind: RxLogKind,
    expected_label: &str,
    payloads: &[&[u8]],
) {
    let kind = classify_rx(line, cmd);
    assert_eq!(
        kind, expected_kind,
        "wrong RX classification for {line:02x?}"
    );
    assert_eq!(kind.label(), expected_label, "RX label must be fixed");
    for payload in payloads {
        assert!(
            !contains_bytes(kind.label().as_bytes(), payload),
            "RX label leaked fixture payload {payload:02x?}"
        );
    }
}

#[test]
fn secret_commands_have_only_the_fixed_secret_label() {
    let entropy = b"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let xmrseed = b"ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";
    for (cmd, payload) in [
        (b"entropy".as_slice(), entropy),
        (b"xmrseed".as_slice(), xmrseed),
    ] {
        let line = [cmd, b" ", payload].concat();
        assert_case(
            &line,
            cmd,
            RxLogKind::SecretCommand,
            "secret command",
            &[payload, &line],
        );
    }
}

#[test]
fn ur_payloads_have_only_the_fixed_ur_label() {
    let line = b"ur:bytes-1/eyJ0eXBlIjoieG1yLXR4dW5zaWduZWQifQ";
    let payload = b"eyJ0eXBlIjoieG1yLXR4dW5zaWduZWQifQ";
    assert_case(line, line, RxLogKind::Ur, "ur", &[payload, line]);
}

#[test]
fn export_commands_have_only_the_fixed_export_label() {
    let ui_hex = b"a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let ui_ur = [b"ui ur ".as_slice(), ui_hex].concat();
    assert_case(
        &ui_ur,
        b"ui",
        RxLogKind::Export,
        "export",
        &[ui_hex, &ui_ur],
    );

    let ui_qr = [b"ui qr ".as_slice(), BTC_ADDRESS].concat();
    assert_case(
        &ui_qr,
        b"ui",
        RxLogKind::Export,
        "export",
        &[BTC_ADDRESS, &ui_qr],
    );

    let xmrout = b"xmrout 0 20";
    assert_case(
        xmrout,
        b"xmrout",
        RxLogKind::Export,
        "export",
        &[b"0 20".as_slice(), xmrout],
    );
}

#[test]
fn unknown_address_xpub_help_and_non_utf8_inputs_use_the_fixed_input_label() {
    let unknown = b"not-a-command payload-that-must-not-be-logged";
    assert_case(
        unknown,
        b"not-a-command",
        RxLogKind::Input,
        "input",
        &[b"payload-that-must-not-be-logged".as_slice(), unknown],
    );
    assert_case(
        BTC_ADDRESS,
        BTC_ADDRESS,
        RxLogKind::Input,
        "input",
        &[BTC_ADDRESS],
    );
    assert_case(XPUB, XPUB, RxLogKind::Input, "input", &[XPUB]);
    assert_case(b"help", b"help", RxLogKind::Input, "input", &[]);

    let non_utf8 = [b"unknown ".as_slice(), b"\xff\xfe\x80payload"].concat();
    assert_case(
        &non_utf8,
        b"unknown",
        RxLogKind::Input,
        "input",
        &[b"\xff\xfe\x80payload".as_slice(), &non_utf8],
    );
}

#[test]
fn classifier_labels_are_exact_for_every_kind() {
    for (kind, label) in [
        (RxLogKind::SecretCommand, "secret command"),
        (RxLogKind::Ur, "ur"),
        (RxLogKind::Export, "export"),
        (RxLogKind::Input, "input"),
    ] {
        assert_eq!(kind.label(), label);
    }
}

/// Mask comments and literals while preserving byte offsets and newlines so
/// structural source pins cannot be satisfied by prose or string spoofing.
fn mask_source(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            assert!(i > start);
        } else if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let mut depth = 0usize;
            while i < bytes.len() {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    depth += 1;
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    depth -= 1;
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    if bytes[i] != b'\n' && bytes[i] != b'\r' {
                        out[i] = b' ';
                    }
                    i += 1;
                }
            }
            assert_eq!(depth, 0, "unterminated block comment in fixture");
        } else if bytes[i] == b'"' {
            out[i] = b' ';
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    if bytes[i] != b'\n' && bytes[i] != b'\r' {
                        out[i] = b' ';
                    }
                    i += 1;
                    if i < bytes.len() {
                        if bytes[i] != b'\n' && bytes[i] != b'\r' {
                            out[i] = b' ';
                        }
                        i += 1;
                    }
                } else if bytes[i] == b'"' {
                    out[i] = b' ';
                    i += 1;
                    break;
                } else {
                    if bytes[i] != b'\n' && bytes[i] != b'\r' {
                        out[i] = b' ';
                    }
                    i += 1;
                }
            }
        } else if bytes[i] == b'\'' {
            let mut end = i + 1;
            if bytes.get(end) == Some(&b'\\') {
                end += 2;
                if bytes.get(end) == Some(&b'u') {
                    end += 1;
                    while end < bytes.len() && bytes[end] != b'\'' {
                        end += 1;
                    }
                }
            } else {
                end += 1;
            }
            if bytes.get(end) == Some(&b'\'') {
                for slot in &mut out[i..=end] {
                    *slot = b' ';
                }
                i = end + 1;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    String::from_utf8(out).expect("masking ASCII syntax preserves UTF-8 source")
}

fn function_body<'a>(masked: &'a str, needle: &str) -> &'a str {
    let matches: Vec<_> = masked.match_indices(needle).collect();
    assert_eq!(matches.len(), 1, "expected one {needle} definition");
    let start = matches[0].0;
    let open = masked[start..]
        .find('{')
        .unwrap_or_else(|| panic!("missing body brace after {needle}"));
    let open = start + open;
    let bytes = masked.as_bytes();
    let mut depth = 0usize;
    for (offset, byte) in bytes.iter().enumerate().take(bytes.len()).skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &masked[start..=offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated body after {needle}");
}

fn compact(source: &str) -> String {
    source.chars().filter(|c| !c.is_whitespace()).collect()
}

fn is_rust_keyword(segment: &str) -> bool {
    matches!(
        segment,
        "as" | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "abstract"
            | "become"
            | "box"
            | "do"
            | "final"
            | "macro"
            | "override"
            | "priv"
            | "typeof"
            | "union"
            | "unsized"
            | "virtual"
            | "yield"
            | "try"
            | "gen"
            | "raw"
            | "safe"
    )
}

fn macro_call_texts<'a>(masked: &'a str, raw: &'a str) -> Vec<&'a str> {
    assert_eq!(masked.len(), raw.len(), "masked and raw sources must align");
    let bytes = masked.as_bytes();
    let mut calls = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'!' {
            let mut delimiter = i + 1;
            while delimiter < bytes.len() && bytes[delimiter].is_ascii_whitespace() {
                delimiter += 1;
            }
            if delimiter < bytes.len() && matches!(bytes[delimiter], b'(' | b'[' | b'{') {
                let mut path_end = i;
                while path_end > 0 && bytes[path_end - 1].is_ascii_whitespace() {
                    path_end -= 1;
                }
                let mut start = path_end;
                while start > 0 {
                    let byte = bytes[start - 1];
                    if byte == b'#' && start >= 2 && bytes[start - 2] == b'r' {
                        start -= 2;
                    } else if byte.is_ascii_alphanumeric() || byte == b'_' || byte == b':' {
                        start -= 1;
                    } else {
                        break;
                    }
                }
                let path = &masked[start..path_end];
                let last_segment = path.rsplit("::").next().unwrap_or_default();
                let has_identifier = bytes[start..path_end]
                    .iter()
                    .any(|byte| byte.is_ascii_alphanumeric() || *byte == b'_');
                if has_identifier && !is_rust_keyword(last_segment) {
                    let mut stack = vec![match bytes[delimiter] {
                        b'(' => b')',
                        b'[' => b']',
                        b'{' => b'}',
                        _ => unreachable!(),
                    }];
                    let mut end = None;
                    for (offset, byte) in bytes.iter().enumerate().skip(delimiter + 1) {
                        match byte {
                            b'(' => stack.push(b')'),
                            b'[' => stack.push(b']'),
                            b'{' => stack.push(b'}'),
                            b')' | b']' | b'}' => {
                                assert_eq!(
                                    stack.last(),
                                    Some(byte),
                                    "mismatched macro delimiter at byte {offset}"
                                );
                                stack.pop();
                                if stack.is_empty() {
                                    end = Some(offset + 1);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    let end = end.expect("unterminated macro call");
                    calls.push(&raw[start..end]);
                }
            }
        }
        i += 1;
    }
    calls
}

#[test]
fn macro_call_texts_extract_real_calls_with_aligned_spans() {
    let raw = r#"
// log::info!("comment");
let s = "log::info!(\"string\")";
log::log!(log::Level::Info, "raw={:?}", line);
info!(outer([1, 2], { 3 }), "x");
println!("raw={:?}", line);
r#struct!("raw");
r#if!("raw");
r#try!("raw");
vec![1];
assert!{true};
let unary = !(a);
if !(a) {}
while !(a) {}
return !(a);
match !(a) { _ => {} }
console_log::classify_rx(line, cmd);
line != cmd;
"#;
    let masked = mask_source(raw);
    let calls = macro_call_texts(&masked, raw);
    assert_eq!(
        calls,
        vec![
            r#"log::log!(log::Level::Info, "raw={:?}", line)"#,
            r#"info!(outer([1, 2], { 3 }), "x")"#,
            r#"println!("raw={:?}", line)"#,
            r#"r#struct!("raw")"#,
            r#"r#if!("raw")"#,
            r#"r#try!("raw")"#,
            "vec![1]",
            "assert!{true}",
        ]
    );
}

#[test]
fn macro_call_texts_accepts_space_and_comments_after_bang() {
    let raw = r#"log::info ! ("raw={:?}", line); log::info!/*comment*/("raw={:?}", line);"#;
    let masked = mask_source(raw);
    let calls = macro_call_texts(&masked, raw);
    assert_eq!(
        calls,
        vec![
            r#"log::info ! ("raw={:?}", line)"#,
            r#"log::info!/*comment*/("raw={:?}", line)"#,
        ]
    );
}

#[test]
fn source_mask_rejects_comment_and_string_body_spoofs() {
    let sample = "// fn process( { fake }\nfn process() { let s = \"}\"; /* } fn fake */ real(); }";
    let masked = mask_source(sample);
    assert!(
        !masked.contains("fake"),
        "comments and strings must be masked"
    );
    let body = function_body(&masked, "fn process(");
    assert!(
        body.contains("real()"),
        "real body code must remain visible"
    );
    assert!(
        body.contains("let s ="),
        "masking must preserve offsets and code"
    );
}

#[test]
fn production_process_calls_classifier_and_logs_only_length_and_fixed_label() {
    let masked = mask_source(CONSOLE_SOURCE);
    let process = function_body(&masked, "fn process(");
    let process_start = masked.find("fn process(").expect("process exists");
    let raw_process = &CONSOLE_SOURCE[process_start..process_start + process.len()];
    let code = compact(process);

    assert!(
        !raw_process.contains("\"[rx] {}B {:?}\""),
        "process must not restore raw [rx] {{:?}} echo"
    );
    assert!(
        !code.contains("from_utf8"),
        "process RX instrumentation must not decode input"
    );
    assert_eq!(
        code.matches("console_log::classify_rx(line,cmd)").count(),
        1,
        "process must classify RX exactly once with (line, cmd)"
    );
    assert!(
        code.contains("letkind=console_log::classify_rx(line,cmd);"),
        "process must bind the classifier result before logging"
    );
    assert!(
        code.contains("log::info!(,line.len(),kind.label());"),
        "RX log arguments must be only line length and the fixed label"
    );
    assert_eq!(
        raw_process.matches("\"[rx] {}B [redacted {}]\"").count(),
        1,
        "RX log literal must be the approved fixed format"
    );
    assert_eq!(
        CONSOLE_SOURCE.matches("[rx]").count(),
        1,
        "console must have no second raw RX logging site"
    );
    let calls = macro_call_texts(process, raw_process);
    assert_eq!(
        calls.len(),
        6,
        "process body must contain exactly the 6 approved macro calls"
    );
    for allowed in ALLOWED_PROCESS_LOG_CALLS {
        assert_eq!(
            calls.iter().filter(|call| **call == allowed).count(),
            1,
            "approved process call must appear exactly once: {allowed}"
        );
    }
}

#[test]
fn production_unknown_command_is_the_fixed_diagnostic() {
    let masked = mask_source(CONSOLE_SOURCE);
    let raw_process = function_body(CONSOLE_SOURCE, "fn process(");
    let process = function_body(&masked, "fn process(");
    let code = compact(process);

    assert!(
        !raw_process.contains("unknown command: {echo}"),
        "unknown command branch must not restore the raw echo"
    );
    assert_eq!(
        raw_process
            .matches("\"[err] unknown command (try: help)\"")
            .count(),
        1,
        "unknown command diagnostic must be the approved fixed literal"
    );
    let unknown = code
        .rfind("_=>")
        .expect("process must retain the unknown command match arm");
    assert!(
        code[unknown..].starts_with("_=>log::info!(),"),
        "unknown command arm must contain only the fixed log call"
    );
}

#[test]
fn production_overflow_diagnostic_is_unchanged() {
    let masked = mask_source(CONSOLE_SOURCE);
    let raw_feed = function_body(CONSOLE_SOURCE, "fn feed(");
    let feed = compact(function_body(&masked, "fn feed("));
    assert_eq!(
        raw_feed
            .matches("\"[err] input line too long (>{LINE_CAP} bytes); dropped\"")
            .count(),
        1,
        "overflow diagnostic literal must remain unchanged"
    );
    let overflow = feed
        .find("ifself.line_overflow{")
        .expect("overflow branch must remain in feed");
    let rest = &feed[overflow..];
    let branch_end = rest
        .find("}elseifself.line_len>0{")
        .expect("overflow branch end");
    let branch = &rest[..branch_end];
    assert_eq!(
        branch.matches("log::info!(").count(),
        1,
        "overflow branch must not gain another log call"
    );
    assert!(
        branch.contains("log::info!();"),
        "overflow branch must retain one fixed diagnostic with no raw input"
    );
}

#[test]
fn production_main_registers_console_log_with_the_console_feature() {
    assert!(
        MAIN_SOURCE.contains("#[cfg(feature = \"console\")]\nmod console_log;"),
        "main.rs must register console_log only for console builds"
    );
}
