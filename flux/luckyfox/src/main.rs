//! LuckyFox carrier — M2: the review flow on a fixture request.
//!
//! The first real-hardware carrier of `flux/shell`: Luckfox Pico Mini B (RV1103, Linux,
//! armv7l), a 128x128 SSD1327 panel on SPI0 and two keys. See `Cargo.toml` for the design
//! notes and `README.md` (this directory) for the carrier contract, the wiring, the review
//! layout and what is deliberately not implemented yet.
//!
//! # Modes
//!
//! ```text
//! shlosilo-flux-luckyfox                       # identity page (same as --identity)
//! shlosilo-flux-luckyfox --identity            # 2x "SHLOSILO" + version, panel and carrier names
//! shlosilo-flux-luckyfox --panel-test          # white / black / checkerboard / border, 1 s each
//! shlosilo-flux-luckyfox --keys                # live K1/K2 page + every key event with hold time
//! shlosilo-flux-luckyfox --carrier-demo        # one synthetic Page through the Carrier seam
//!
//! shlosilo-flux-luckyfox --review --in F --seed-hex H [--rows N] [--network X] [--mfp M]
//! shlosilo-flux-luckyfox --dump-pages --in F --rows N [--seed-hex H] [--network X] [--mfp M]
//! ```
//!
//! * `--review` runs the whole M2 flow on the board: decode the request in `--in`, show its
//!   review pages (K2 = next, K1 = previous, both = confirm, K1 held = cancel), sign on
//!   confirm, then report the artifact in [`carrier::LuckyFoxCarrier::emit`] and hold a
//!   two-line "signed" page on the glass.
//! * `--dump-pages` builds *the same pages* and prints them instead of drawing them, with no
//!   panel, no keys and no `/dev/spidev0.0` — how the review text this carrier would show is
//!   compared against `flux/desktop` on one fixture. It pages through every page and then
//!   stops before signing, so it needs no seed (a zero seed is lent to the flow, which never
//!   confirms).
//!
//! `--rows` is `rows_per_page` for the shell's paginator: review *lines* per page, default 6,
//! at most 12 (16 px title + 12x8 px body + 8 px footer is what the 128 px glass holds).
//! `--network` and `--mfp` are what the shell hands forms' review renderer.
//!
//! Every mode leaves its result on the glass after it exits, because the screen is the
//! evidence: a run that scrolled away in an `adb shell` session proves nothing about the
//! panel.
//!
//! # Exit codes
//!
//! | code | meaning |
//! |------|---------|
//! | 0 | the mode did what it says (for `--dump-pages`: the pages were printed) |
//! | 1 | bad arguments, or a device was unavailable (no `/dev/spidev0.0`, an unexportable GPIO, a refused ioctl) |
//! | 2 | unknown argument, or a second mode |
//! | 3 | cancelled (K1 held, a dead key device) |
//! | 4 | forms refused the request (the fixed failure words were drawn as the page) |
//! | 5 | the flow finished but nothing was signed |
//!
//! Failures print exactly one ASCII line on stderr and never panic: the ways a board bites
//! here (SPI0 disabled in the device tree, a pin the kernel will not export, a request file
//! that does not assemble) are messages, not crashes.

mod carrier;
mod font;
mod gpio;
mod keys;
mod layout;
mod memory;
mod panel;
mod request;

use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use shlosilo::network::Network;
use shlosilo_flux_shell::{run_once, Carrier as _, ShellConfig, ShellError};

use crate::carrier::LuckyFoxCarrier;
use crate::keys::{KeyId, KeyState, Keys};
use crate::layout::ROWS_MAX;
use crate::memory::ShellMemory;
use crate::panel::{chars_fit, clip_chars, text_width, Panel, CELL_H, HEIGHT, TEXT_MARGIN, WIDTH};
use crate::request::RequestSource;

/// One line, printed for `--help` and for anything unrecognised.
const USAGE: &str = "usage: shlosilo-flux-luckyfox [--identity|--panel-test|--keys|--carrier-demo]
       shlosilo-flux-luckyfox --review --in F --seed-hex H [--rows N] [--network X] [--mfp M]
       shlosilo-flux-luckyfox --dump-pages --in F [--rows N] [--seed-hex H] [--network X] [--mfp M]";

/// What the operator asked for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// Identity page: what this build is, on the glass. The default.
    Identity,
    /// Four full-screen images, one second each.
    PanelTest,
    /// Live key page plus a printed event log, until Ctrl-C.
    Keys,
    /// One synthetic page through the shell's `Carrier` seam.
    CarrierDemo,
    /// The whole review flow on the board, from a fixture request.
    Review,
    /// The same pages, printed instead of drawn; no hardware, no signing.
    DumpPages,
}

impl Mode {
    /// The argument that selects this mode, and its description for the usage line.
    fn from_flag(flag: &str) -> Option<Mode> {
        Some(match flag {
            "--identity" => Mode::Identity,
            "--panel-test" => Mode::PanelTest,
            "--keys" => Mode::Keys,
            "--carrier-demo" => Mode::CarrierDemo,
            "--review" => Mode::Review,
            "--dump-pages" => Mode::DumpPages,
            _ => return None,
        })
    }
}

/// A parsed command line: one mode plus the review-flow inputs.
///
/// No derived `Debug`: this struct holds the seed. The hand-written implementation below
/// redacts it, so a stray `{:?}` in a future diagnostic cannot print key material (the same
/// rule `forms::entropy::mnemonic` follows).
struct Options {
    mode: Mode,
    /// `--in`: the request file (one `ur:` frame per line).
    input: Option<PathBuf>,
    /// `--seed-hex`: the BIP-39 seed to sign with, 64 bytes as hex.
    seed: Option<[u8; 64]>,
    /// `--rows`: review lines per page.
    rows: usize,
    /// `--network`: wallet network for the review renderer.
    network: Network,
    /// `--mfp`: wallet master fingerprint, for change-output marking.
    master_fingerprint: Option<[u8; 4]>,
}

impl core::fmt::Debug for Options {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Options")
            .field("mode", &self.mode)
            .field("input", &self.input)
            .field("seed", &self.seed.map(|_| "<64 bytes redacted>"))
            .field("rows", &self.rows)
            .field("network", &self.network)
            .field("master_fingerprint", &self.master_fingerprint)
            .finish()
    }
}

/// Why the command line could not be turned into a run.
#[derive(Debug)]
enum ParseError {
    /// `-h` / `--help`.
    Help,
    /// The command line does not name a run this carrier has: an unknown argument, a second
    /// mode.
    Usage(String),
    /// A named flag whose value is wrong, or a flow mode missing its input.
    Message(String),
}

fn main() -> ExitCode {
    let options = match parse(std::env::args().skip(1)) {
        Ok(options) => options,
        Err(ParseError::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(ParseError::Usage(message)) => {
            eprintln!("{message}\n\n{USAGE}");
            return ExitCode::from(2);
        }
        Err(ParseError::Message(message)) => {
            eprintln!("{message}\n\n{USAGE}");
            return ExitCode::from(1);
        }
    };

    let result = match options.mode {
        Mode::Identity => identity(),
        Mode::PanelTest => panel_test(),
        Mode::Keys => keys_mode(),
        Mode::CarrierDemo => carrier_demo(),
        Mode::Review => review(&options),
        Mode::DumpPages => dump_pages(&options),
    };
    match result {
        Ok(code) => code,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::from(1)
        }
    }
}

/// Hand-rolled argument parsing: one mode, no clusters, no `--flag=value`.
///
/// No crate for five flags. A second mode argument is refused instead of ignored, so a typo
/// cannot silently run a different mode than the one intended.
fn parse<I: Iterator<Item = String>>(argv: I) -> Result<Options, ParseError> {
    let mut mode: Option<Mode> = None;
    let mut input: Option<PathBuf> = None;
    let mut seed: Option<[u8; 64]> = None;
    let mut rows = layout::DEFAULT_ROWS;
    let mut network = Network::BitcoinTestnet;
    let mut master_fingerprint: Option<[u8; 4]> = None;

    let mut arguments = argv.peekable();
    while let Some(argument) = arguments.next() {
        // Printing the usage never destroys anything, so a help request wins even after a
        // mode argument.
        if argument == "-h" || argument == "--help" {
            return Err(ParseError::Help);
        }
        if let Some(parsed) = Mode::from_flag(&argument) {
            if mode.is_some_and(|already| already != parsed) {
                return Err(ParseError::Usage(format!(
                    "only one mode per run, but {argument:?} came second"
                )));
            }
            mode = Some(parsed);
            continue;
        }
        match argument.as_str() {
            "--in" => input = Some(PathBuf::from(value(&mut arguments, "--in")?)),
            "--seed-hex" => {
                seed = Some(parse_fixed_hex::<64>(&value(
                    &mut arguments,
                    "--seed-hex",
                )?)?)
            }
            "--rows" => {
                let raw = value(&mut arguments, "--rows")?;
                let count = raw
                    .parse::<usize>()
                    .map_err(|_| ParseError::Message(format!("--rows: {raw:?} is not a count")))?;
                if count == 0 || count > ROWS_MAX {
                    return Err(ParseError::Message(format!(
                        "--rows: {count} is outside 1..={ROWS_MAX}; the 128 px glass holds \
                         {ROWS_MAX} review rows under the 2x title row and above the footer row"
                    )));
                }
                rows = count;
            }
            "--network" => {
                let raw = value(&mut arguments, "--network")?;
                network = match raw.as_str() {
                    "mainnet" => Network::BitcoinMainnet,
                    "testnet" => Network::BitcoinTestnet,
                    "regtest" => Network::BitcoinRegtest,
                    other => {
                        return Err(ParseError::Message(format!(
                            "--network: {other:?} (testnet|mainnet|regtest)"
                        )))
                    }
                };
            }
            "--mfp" => {
                master_fingerprint = Some(parse_fixed_hex::<4>(&value(&mut arguments, "--mfp")?)?)
            }
            other => return Err(ParseError::Usage(format!("unknown argument {other:?}"))),
        }
    }

    let mode = mode.unwrap_or(Mode::Identity);
    // The flow modes are the only ones that read a request, and `--review` is the only one
    // that signs, so the requirements are per mode rather than global: the bring-up pages
    // must keep working with no arguments at all.
    if matches!(mode, Mode::Review | Mode::DumpPages) && input.is_none() {
        return Err(ParseError::Message(format!(
            "--in is required with {}",
            match mode {
                Mode::Review => "--review",
                _ => "--dump-pages",
            }
        )));
    }
    if mode == Mode::Review && seed.is_none() {
        // No default on purpose: a carrier that ships a built-in seed is a carrier that signs
        // with it.
        return Err(ParseError::Message(String::from(
            "--seed-hex is required with --review",
        )));
    }

    Ok(Options {
        mode,
        input,
        seed,
        rows,
        network,
        master_fingerprint,
    })
}

/// Take the value that follows a flag.
fn value<I: Iterator<Item = String>>(argv: &mut I, name: &str) -> Result<String, ParseError> {
    argv.next()
        .ok_or_else(|| ParseError::Message(format!("{name} needs a value")))
}

/// Fixed-width hex (the only hex shapes this carrier takes: a 64-byte seed, a 4-byte
/// fingerprint). Rejects a wrong length instead of padding or truncating a secret.
fn parse_fixed_hex<const N: usize>(text: &str) -> Result<[u8; N], ParseError> {
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return Err(ParseError::Message(format!(
            "expected {} hex digits, got {}",
            N * 2,
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let pair = text
            .get(index * 2..index * 2 + 2)
            .ok_or_else(|| ParseError::Message(String::from("short hex")))?;
        *slot = u8::from_str_radix(pair, 16)
            .map_err(|_| ParseError::Message(format!("{pair:?} is not hex")))?;
    }
    Ok(out)
}

/// The identity page: a 2x name over the version string and the three facts worth knowing.
fn identity() -> Result<ExitCode, String> {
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
    Ok(ExitCode::SUCCESS)
}

/// What one step of the panel test does to the frame buffer.
type Paint = fn(&mut Panel);

/// Four images, one second each, one pass.
///
/// The order is the diagnostic: white proves every pixel can be lit, black proves the frame
/// clears, the checkerboard proves single pixels (not rows) are addressed, and the border
/// lights the outer ring — the one screen where column 0/127 and row 0/127 being reachable
/// is the point rather than a bug.
fn panel_test() -> Result<ExitCode, String> {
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
    Ok(ExitCode::SUCCESS)
}

/// Live key page plus a printed event log, until Ctrl-C kills the process.
///
/// No signal handler on purpose: the default SIGINT action ends the process, which is
/// exactly what "stop reading keys" means here. The screen keeps the last state it drew.
///
/// The screen is optional: a board whose panel is not up yet still has working keys, and
/// separating those two failures is half the reason this mode exists.
fn keys_mode() -> Result<ExitCode, String> {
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
/// The page is fabricated on purpose — no request is decoded, no transport is open — so this
/// mode proves exactly one thing: the seam compiles against this carrier and the operator's
/// key press reaches the shell as a semantic `Action`. The real flow is `--review`.
fn carrier_demo() -> Result<ExitCode, String> {
    let panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    let keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
    let mut carrier = LuckyFoxCarrier::new(panel, keys, RequestSource::none());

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
        "carrier-demo: drew a synthetic page ({}/{}) on a {ROWS_MAX}-row screen; polling one action",
        page.page, page.pages
    );

    let action = shlosilo_flux_shell::Carrier::action(&mut carrier);
    println!("carrier-demo: operator did {action:?}");
    Ok(ExitCode::SUCCESS)
}

/// The M2 flow on the board: decode `--in`, review it, sign on confirm, say what left.
fn review(options: &Options) -> Result<ExitCode, String> {
    let input = options
        .input
        .clone()
        .ok_or_else(|| String::from("--in is required with --review"))?;
    let seed = options
        .seed
        .ok_or_else(|| String::from("--seed-hex is required with --review"))?;

    let source = RequestSource::file(input.clone());
    // The spans the flow borrows, allocated once: the carrier's memory, not the shell's.
    let mut memory = ShellMemory::new();
    // The run line comes before the panel is opened, so a host without
    // /dev/spidev0.0 still sees what this run would have cost.
    eprintln!(
        "review: {} ({} rows/page; ur pools {} B, shell workspace {} B incl. sign ws {} B)",
        input.display(),
        options.rows,
        source.pool_bytes(),
        memory.total_bytes(),
        memory.sign_ws_len()
    );

    let panel = Panel::open().map_err(|e| format!("panel: {e}"))?;
    let keys = Keys::open().map_err(|e| format!("keys: {e}"))?;
    let mut carrier = LuckyFoxCarrier::new(panel, keys, source);
    let config = ShellConfig {
        seed: &seed,
        network: options.network,
        master_fingerprint: options.master_fingerprint,
        rows_per_page: options.rows,
    };
    let result = run_once(&mut carrier, &config, &mut memory.borrow());
    Ok(flow_exit_code(&result, carrier.emitted()))
}

/// The same pages, printed instead of drawn: the review text of this carrier, on a host.
///
/// Every page goes through [`layout::compose`], which is what the panel paints, so the rows
/// printed here are the rows that would be drawn. The mode pages forward and stops before
/// signing — the seam's `Confirm` is never reached — which is why `--seed-hex` is optional:
/// forms is never asked to sign, and a zero seed is lent only because [`ShellConfig`] has no
/// absent-seed shape.
fn dump_pages(options: &Options) -> Result<ExitCode, String> {
    let input = options
        .input
        .clone()
        .ok_or_else(|| String::from("--in is required with --dump-pages"))?;
    let seed = options.seed.unwrap_or([0u8; 64]);

    let mut carrier = LuckyFoxCarrier::dump(options.rows, RequestSource::file(input.clone()));
    let mut memory = ShellMemory::new();
    eprintln!(
        "dump-pages: {} ({} rows/page, {} ur-pool bytes, no panel opened)",
        input.display(),
        options.rows,
        carrier.request_pool_bytes()
    );
    let config = ShellConfig {
        seed: &seed,
        network: options.network,
        master_fingerprint: options.master_fingerprint,
        rows_per_page: options.rows,
    };
    match run_once(&mut carrier, &config, &mut memory.borrow()) {
        // By construction: the dump turns every page and then cancels, so this is how a
        // successful dump ends. Nothing was signed, and that is the point.
        Err(ShellError::Cancelled) => {
            eprintln!("dump-pages: done (stopped after the last page; nothing was signed)");
            Ok(ExitCode::SUCCESS)
        }
        other => Ok(flow_exit_code(&other, carrier.emitted())),
    }
}

/// Map the flow's ending onto this carrier's documented exit codes.
fn flow_exit_code(result: &Result<(), ShellError>, emitted: Option<&carrier::Emitted>) -> ExitCode {
    match result {
        Ok(()) => match emitted {
            Some(_) => ExitCode::SUCCESS,
            None => {
                eprintln!("the flow finished without handing an artifact over");
                ExitCode::from(5)
            }
        },
        Err(ShellError::NoRequest) => {
            eprintln!("no request");
            ExitCode::from(1)
        }
        Err(ShellError::Cancelled) => {
            eprintln!("cancelled");
            ExitCode::from(3)
        }
        Err(ShellError::Refused) => {
            // The page above already carries forms' fixed words; printing a code here would
            // be the split-code leak the word table exists to prevent.
            eprintln!("refused");
            ExitCode::from(4)
        }
        Err(ShellError::Misconfigured) => {
            eprintln!("misconfigured: --rows must be at least 1");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a command line the way `main` does.
    fn parse_args(args: &[&str]) -> Result<Options, ParseError> {
        parse(args.iter().map(|arg| arg.to_string()))
    }

    #[test]
    fn rows_above_the_glass_is_rejected_by_name() {
        let error = parse_args(&["--dump-pages", "--in", "x.ur", "--rows", "13"])
            .expect_err("13 rows do not fit");
        let ParseError::Message(message) = error else {
            panic!("a bad --rows is a message, not a help request")
        };
        assert!(message.contains("--rows"), "{message}");
        assert!(message.contains("13"), "{message}");
        assert!(message.contains("1..=12"), "{message}");
        // The default still parses, and zero is refused too (the shell refuses it as well;
        // this carrier refuses it earlier and by name).
        assert_eq!(
            parse_args(&["--dump-pages", "--in", "x.ur"]).unwrap().rows,
            6
        );
        assert!(parse_args(&["--dump-pages", "--in", "x.ur", "--rows", "0"]).is_err());
        assert_eq!(
            parse_args(&["--dump-pages", "--in", "x.ur", "--rows", "12"])
                .unwrap()
                .rows,
            12
        );
    }

    #[test]
    fn the_flow_modes_require_their_inputs() {
        let seed = "11".repeat(64);
        assert!(parse_args(&["--review", "--seed-hex", seed.as_str()]).is_err());
        assert!(parse_args(&["--review", "--in", "x.ur"]).is_err());
        assert!(parse_args(&["--dump-pages"]).is_err());
        // `--dump-pages` needs no seed: it never signs.
        let dump = parse_args(&["--dump-pages", "--in", "x.ur"]).expect("dump needs only --in");
        assert_eq!(dump.mode, Mode::DumpPages);
        assert!(dump.seed.is_none());
        let review = parse_args(&["--review", "--in", "x.ur", "--seed-hex", seed.as_str()])
            .expect("review needs --in and --seed-hex");
        assert_eq!(review.mode, Mode::Review);
        assert_eq!(review.rows, layout::DEFAULT_ROWS);
        assert_eq!(review.network, Network::BitcoinTestnet);
        // 128 hex digits exactly: a seed is not padded, not truncated.
        assert!(parse_args(&["--review", "--in", "x.ur", "--seed-hex", "0011"]).is_err());
    }

    #[test]
    fn the_bring_up_modes_still_work_with_no_arguments() {
        assert_eq!(parse_args(&[]).unwrap().mode, Mode::Identity);
        for flag in ["--identity", "--panel-test", "--keys", "--carrier-demo"] {
            assert_eq!(parse_args(&[flag]).unwrap().mode, flag_mode(flag));
        }
        // Two different modes in one run is refused; the same one twice is harmless.
        assert!(parse_args(&["--keys", "--panel-test"]).is_err());
        assert_eq!(parse_args(&["--keys", "--keys"]).unwrap().mode, Mode::Keys);
        // An argument that names nothing is refused rather than ignored.
        assert!(parse_args(&["--kys"]).is_err());
    }

    /// The mode a flag selects, for the table above.
    fn flag_mode(flag: &str) -> Mode {
        Mode::from_flag(flag).expect("a mode flag")
    }

    #[test]
    fn the_network_and_fingerprint_flags_reach_the_shell_config() {
        let options = parse_args(&[
            "--dump-pages",
            "--in",
            "x.ur",
            "--network",
            "regtest",
            "--mfp",
            "0b1e2d3c",
            "--rows",
            "9",
        ])
        .expect("a full command line");
        assert_eq!(options.network, Network::BitcoinRegtest);
        assert_eq!(options.master_fingerprint, Some([0x0b, 0x1e, 0x2d, 0x3c]));
        assert_eq!(options.rows, 9);
        assert!(parse_args(&["--dump-pages", "--in", "x.ur", "--network", "signet"]).is_err());
        assert!(parse_args(&["--dump-pages", "--in", "x.ur", "--mfp", "0b1e2d"]).is_err());
    }
}
