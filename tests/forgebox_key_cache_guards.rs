//! Source guards for ForgeBox key-open workspace sizing and watchdog coverage.
//!
//! The workspace is checked against the runtime query before every open; the
//! long key-derivation/signing window keeps the same watchdog feed as signing.

use std::fs;

/// Remove comments and string/character literals while preserving offsets so a
/// token inside prose can never satisfy a structural assertion.
fn c_code_only(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            out.push(b' ');
            out.push(b' ');
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    out.push(b' ');
                    out.push(b' ');
                    i += 2;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            out.push(b' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    out.push(b' ');
                    i += 1;
                    if i < bytes.len() {
                        out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                        i += 1;
                    }
                    continue;
                }
                if bytes[i] == quote {
                    out.push(b' ');
                    i += 1;
                    break;
                }
                out.push(if bytes[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("masking preserves UTF-8")
}

fn key_open_call_positions(code: &str) -> Vec<usize> {
    let mut positions = Vec::new();
    for name in [
        "shlosilo_keysource_qr_open_ffi",
        "shlosilo_keysource_se_open_ffi",
    ] {
        let mut from = 0;
        while let Some(relative) = code[from..].find(name) {
            let at = from + relative;
            let after = &code[at + name.len()..];
            if after.starts_with('(') {
                positions.push(at);
            }
            from = at + name.len();
        }
    }
    positions.sort_unstable();
    positions
}

#[test]
fn forgebox_key_workspace_matches_measured_budget() {
    let source = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/flux/forgebox/src/tasks/product_task.c"
    ))
    .expect("read product_task.c");
    let code = c_code_only(&source);
    let define = code
        .lines()
        .find_map(|line| {
            line.strip_prefix("#define")
                .and_then(|rest| rest.trim().strip_prefix("KEY_WS_MAX"))
                .and_then(|rest| rest.trim().split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|value| value.parse::<usize>().ok())
        })
        .expect("KEY_WS_MAX numeric definition");
    assert_eq!(
        define, 256,
        "KEY_WS_MAX must match the post-cache 256-byte budget (target query 171); got {define}"
    );
}

#[test]
fn every_forgebox_key_open_build_keeps_the_watchdog_fed() {
    let source = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/flux/forgebox/src/tasks/product_task.c"
    ))
    .expect("read product_task.c");
    let code = c_code_only(&source);
    let calls = key_open_call_positions(&code);
    assert_eq!(calls.len(), 4, "expected four QR/SE key-open calls");

    for call in calls {
        let window_start = call.saturating_sub(400);
        let before = &code[window_start..call];
        let set = before
            .rfind("g_sign_busy = 1;")
            .unwrap_or_else(|| panic!("key open at byte {call} has no preceding g_sign_busy = 1"));
        assert!(
            !before[set..].contains("g_sign_busy = 0;"),
            "key open at byte {call} starts after the previous busy window was cleared"
        );

        let after = &code[call..call + 600.min(code.len() - call)];
        let clear = after
            .find("g_sign_busy = 0;")
            .unwrap_or_else(|| panic!("key open at byte {call} has no following g_sign_busy = 0"));
        let between = &after[..clear];
        assert!(
            key_open_call_positions(between)
                .into_iter()
                .all(|position| position == 0),
            "key open at byte {call} reaches another key open before clearing busy"
        );
    }
}
