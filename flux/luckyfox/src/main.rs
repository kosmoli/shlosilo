//! LuckyFox carrier — skeleton (M1).
//!
//! The first real-hardware carrier of `flux/shell`: Luckfox Pico Mini B (RV1103, Linux,
//! armv7l), a 128x128 SSD1327 panel on SPI0 and two keys. See `Cargo.toml` for the design
//! notes and `README.md` (this directory) for the carrier contract, the wiring and what is
//! deliberately not implemented yet.
//!
//! # Modes
//!
//! ```text
//! shlosilo-flux-luckyfox                 # identity page (same as --identity)
//! shlosilo-flux-luckyfox --identity      # 2x "SHLOSILO" + version, panel and carrier names
//! shlosilo-flux-luckyfox --panel-test    # white / black / checkerboard / border, 1 s each
//! shlosilo-flux-luckyfox --keys          # live K1/K2 page + every key event with hold time
//! shlosilo-flux-luckyfox --carrier-demo  # one synthetic Page through the Carrier seam
//! ```
//!
//! Every mode leaves its result on the glass after it exits, because the screen is the
//! evidence: a run that scrolled away in an `adb shell` session proves nothing about the
//! panel.
//!
//! # Exit codes
//!
//! | code | meaning |
//! |------|---------|
//! | 0 | the mode did what it says |
//! | 1 | a device was unavailable (no `/dev/spidev0.0`, an unexportable GPIO, a refused ioctl) |
//! | 2 | unknown argument |
//!
//! Failures print exactly one ASCII line on stderr and never panic: the two ways a board
//! bites here (SPI0 disabled in the device tree, a pin the kernel will not export) are
//! messages, not crashes.

mod carrier;
mod font;
mod gpio;
mod keys;
mod panel;

use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use crate::carrier::{LuckyFoxCarrier, ROWS_PER_PAGE};
use crate::keys::{KeyId, KeyState, Keys};
use crate::panel::{chars_fit, clip_chars, text_width, Panel, CELL_H, HEIGHT, TEXT_MARGIN, WIDTH};
// The seam's methods are trait methods; `as _` brings them into scope for method syntax
// without importing the name.
use shlosilo_flux_shell::Carrier as _;

/// One line, printed for `--help` and for anything unrecognised.
const USAGE: &str = "usage: shlosilo-flux-luckyfox [--identity|--panel-test|--keys|--carrier-demo]";

/// What the operator asked for.
enum Mode {
    /// Identity page: what this build is, on the glass. The default.
    Identity,
    /// Four full-screen images, one second each.
    PanelTest,
    /// Live key page plus a printed event log, until Ctrl-C.
    Keys,
    /// One synthetic page through the shell's `Carrier` seam.
    CarrierDemo,
}

fn main() -> ExitCode {
    let mode = match parse(std::env::args().skip(1)) {
        Ok(mode) => mode,
        Err(ParseError::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(ParseError::Unknown(argument)) => {
            eprintln!("unknown argument {argument:?}; {USAGE}");
            return ExitCode::from(2);
        }
        Err(ParseError::TooMany(argument)) => {
            eprintln!("only one mode per run, but {argument:?} came second; {USAGE}");
            return ExitCode::from(2);
        }
    };

    let result = match mode {
        Mode::Identity => identity(),
        Mode::PanelTest => panel_test(),
        Mode::Keys => keys_mode(),
        Mode::CarrierDemo => carrier_demo(),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}

/// Why the command line could not be turned into a mode.
enum ParseError {
    /// `-h` / `--help`.
    Help,
    /// Anything this carrier does not implement.
    Unknown(String),
    /// A second mode argument: one run is one mode.
    TooMany(String),
}

/// Hand-rolled argument parsing: one mode, no clusters, no `--flag=value`.
///
/// No crate for four flags. A second mode argument is refused instead of ignored, so a typo
/// cannot silently run a different mode than the one intended.
fn parse<I: Iterator<Item = String>>(argv: I) -> Result<Mode, ParseError> {
    let mut mode: Option<Mode> = None;
    for argument in argv {
        let parsed = match argument.as_str() {
            "--identity" => Mode::Identity,
            "--panel-test" => Mode::PanelTest,
            "--keys" => Mode::Keys,
            "--carrier-demo" => Mode::CarrierDemo,
            // Printing the usage never destroys anything, so a help request wins even after
            // a mode argument.
            "-h" | "--help" => return Err(ParseError::Help),
            other => return Err(ParseError::Unknown(other.to_owned())),
        };
        if mode.is_some() {
            return Err(ParseError::TooMany(argument));
        }
        mode = Some(parsed);
    }
    // No argument at all is the identity page: plugging the board in and getting the
    // identity is the most useful default this skeleton has.
    Ok(mode.unwrap_or(Mode::Identity))
}

/// The identity page: a 2x name over the version string and the three facts worth knowing.
fn identity() -> Result<(), String> {
    let mut panel = Panel::open().map_err(|e| format!("panel: {e}"))?;

    let version = shlosilo::ffi::version::SHLOSILO_VERSION_STRING.trim_end_matches('\0');
    let body = [version, "luckyfox", "128x128 ssd1327", "panel ok"];

    // Clip every line the way the carrier does: the version string carries a git hash, and
    // a longer build identity must not be allowed to reach the glass edge.
    let mut clipped: [&str; 4] = [""; 4];
    for (slot, line) in clipped.iter_mut().zip(body.iter()) {
        *slot = clip_chars(line, chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1));
    }

    const TITLE: &str = "SHLOSILO";
    const TITLE_SCALE: usize = 2;
    let title_height = CELL_H * TITLE_SCALE as i32;
    let gap = 6;
    let block = title_height + gap + CELL_H * clipped.len() as i32;
    let top = (HEIGHT as i32 - block) / 2;

    panel.clear();
    panel.draw_text(
        (WIDTH as i32 - text_width(TITLE, TITLE_SCALE)) / 2,
        top,
        TITLE,
        TITLE_SCALE,
    );
    let body_top = top + title_height + gap;
    for (index, line) in clipped.iter().enumerate() {
        let x = (WIDTH as i32 - text_width(line, 1)) / 2;
        panel.draw_text(x, body_top + index as i32 * CELL_H, line, 1);
    }
    // A text page that lights the outer ring is a layout bug, not a page: report it.
    if let Some(edge) = panel.edge_touch() {
        return Err(format!(
            "panel: identity page lit the panel's {edge} (outer ring must stay dark)"
        ));
    }
    panel.show().map_err(|e| format!("panel: {e}"))?;
    println!("identity: {version} luckyfox 128x128 ssd1327 panel ok");
    Ok(())
}

/// What one step of the panel test does to the frame buffer.
type Paint = fn(&mut Panel);

/// Four images, one second each, one pass.
///
/// The order is the diagnostic: white proves every pixel can be lit, black proves the frame
/// clears, the checkerboard proves single pixels (not rows) are addressed, and the border
/// lights the outer ring — the one screen where column 0/127 and row 0/127 being reachable
/// is the point rather than a bug.
fn panel_test() -> Result<(), String> {
    let mut panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    let steps: [(&str, Paint); 4] = [
        ("white", |panel: &mut Panel| panel.fill(true)),
        ("black", |panel: &mut Panel| panel.fill(false)),
        ("checkerboard 8x8", |panel: &mut Panel| {
            panel.checkerboard(8)
        }),
        ("border 2px", |panel: &mut Panel| panel.border(2)),
    ];
    for (name, paint) in steps {
        paint(&mut panel);
        panel.show().map_err(|e| format!("panel: {e}"))?;
        println!("panel-test: {name}");
        thread::sleep(Duration::from_secs(1));
    }
    println!("panel-test: done (one pass)");
    Ok(())
}

/// Live key page plus a printed event log, until Ctrl-C kills the process.
///
/// No signal handler on purpose: the default SIGINT action ends the process, which is
/// exactly what "stop reading keys" means here. The screen keeps the last state it drew.
///
/// The screen is optional: a board whose panel is not up yet still has working keys, and
/// separating those two failures is half the reason this mode exists.
fn keys_mode() -> Result<(), String> {
    let mut keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
    let mut panel = match Panel::open() {
        Ok(panel) => Some(panel),
        Err(error) => {
            eprintln!("panel: {error} (keys only)");
            None
        }
    };
    println!(
        "keys: sampling {}={} {}={} every ~1 ms (active low, idle reads 1); ctrl-c stops",
        KeyId::K1.label(),
        KeyId::K1.pin(),
        KeyId::K2.label(),
        KeyId::K2.pin()
    );

    let mut drawn: Option<KeyState> = None;
    loop {
        keys.sample().map_err(|e| format!("keys: {e}"))?;
        // Print every gesture the sampler recognised, with its measured timing.
        while let Some(input) = keys.pending() {
            println!("keys: {}", input.describe());
        }
        let state = keys.state();
        if drawn != Some(state) {
            if let Some(panel) = panel.as_mut() {
                draw_key_page(panel, state);
                panel.show().map_err(|e| format!("panel: {e}"))?;
            }
            drawn = Some(state);
        }
        // 5 ms is a display refresh, not the sampler's period: the gesture rules are
        // timestamp-based, so a coarse outer loop cannot change what they decide.
        thread::sleep(Duration::from_millis(5));
    }
}

/// The live key page: the two states on the glass, the gesture legend underneath.
fn draw_key_page(panel: &mut Panel, state: KeyState) {
    panel.clear();
    panel.draw_lines(&["KEYS"], 2);
    let word = |down: bool| if down { "down" } else { "up" };
    let rows = [
        format!("{} {}", KeyId::K1.label(), word(state.k1_down)),
        format!("{} {}", KeyId::K2.label(), word(state.k2_down)),
        String::from("both=confirm"),
        String::from("K1 hold=cancel"),
        format!("pins {}/{}", KeyId::K1.pin(), KeyId::K2.pin()),
    ];
    for (index, row) in rows.iter().enumerate() {
        let text = clip_chars(row, chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1));
        panel.draw_text(
            TEXT_MARGIN,
            TEXT_MARGIN + CELL_H * 2 + 6 + index as i32 * CELL_H,
            text,
            1,
        );
    }
    // The bottom line repeats both states in one string: the summary is what a photograph
    // of the screen shows without the operator having to read two rows in the right order.
    let summary = state.describe();
    let text = clip_chars(&summary, chars_fit(WIDTH as i32 - 2 * TEXT_MARGIN, 1));
    panel.draw_text(TEXT_MARGIN, HEIGHT as i32 - CELL_H - TEXT_MARGIN, text, 1);
}

/// One synthetic page through the shell's `Carrier` seam, then one action poll.
///
/// The page is fabricated on purpose — no request is scanned (M2 owns the camera) — so this
/// mode proves exactly one thing: the seam compiles against this carrier and the operator's
/// key press reaches the shell as a semantic `Action`.
fn carrier_demo() -> Result<(), String> {
    let panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    let keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
    let mut carrier = LuckyFoxCarrier::new(panel, keys);

    let lines = [
        "demo page",
        "amount 0.00100000 BTC",
        "fee    0.00001000 BTC",
    ];
    let page = shlosilo_flux_shell::Page {
        lines: &lines,
        page: 1,
        pages: 1,
        status: Some("K2=next"),
    };
    carrier.draw(&page);
    println!(
        "carrier-demo: drew a synthetic page ({}/{}) on a {ROWS_PER_PAGE}-row screen; polling one action",
        page.page, page.pages
    );

    let action = shlosilo_flux_shell::Carrier::action(&mut carrier);
    println!("carrier-demo: operator did {action:?}");
    Ok(())
}
