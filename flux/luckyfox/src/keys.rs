//! Two keys, read through `/sys/class/gpio`: raw edges, hold durations, and the design's
//! gestures.
//!
//! # The electrical facts this module is built on
//!
//! * K1 = GPIO 54, K2 = GPIO 55, the module's common pin (KCOM) is wired to **GND**.
//! * The device tree configures both pins with an internal **pull-up**, so the idle level
//!   is 1 and a pressed key reads **0**: both keys are active low. (The bring-up receipt
//!   measured 648/660 idle samples at 100 % high with `pinconf` showing `input bias pull
//!   up`; an earlier experiment without the pull-up read a stable 0 and saw nothing.)
//! * sysfs cannot request a bias, which is fine here — the bias comes from the device
//!   tree, so this module only reads levels.
//!
//! # Sampling
//!
//! Both pins are read once per [`SAMPLE_SLEEP`] (500 us, i.e. ~1 ms per two-pin sample as
//! the design asks for). Sleeping between samples rather than spinning is the difference
//! between a key reader and a core-burning loop on a 1.2 GHz RV1103; the timing rules below
//! are timestamp-based, so the sampling period never has to be exact.
//!
//! # Gesture rules (design 2026-11-29)
//!
//! | what the operator does | what comes out |
//! |---|---|
//! | K1 down, then up | [`Input::Edge`] `K1 Released` with the hold duration |
//! | K2 down, then up | [`Input::Edge`] `K2 Released` with the hold duration |
//! | both keys down within [`CHORD_WINDOW_MS`] | [`Input::Chord`] (measured spread in ms) |
//! | K1 held for [`CANCEL_HOLD_MS`] | [`Input::K1Hold`], reported *while still held* |
//!
//! The press edge is reported too ([`KeyEdge::Pressed`], no duration yet) because a
//! diagnostic page wants to see the press the moment it happens. A press that a chord or a
//! cancel hold already accounted for does **not** also report a release: otherwise one
//! deliberate two-key press would end up as "confirm, then a page turn" as soon as the
//! carrier asked for the next action.
//!
//! Nothing here decides what a gesture *means*. `Prev`/`Next`/`Confirm`/`Cancel` is
//! [`crate::carrier`]'s mapping — this module knows key identity and time, no semantics.

use std::collections::VecDeque;
use std::io;
use std::thread;
use std::time::{Duration, Instant};

use crate::gpio::{Direction, SysfsGpio};

/// K1 (module marking `K1`): the "back / hold to cancel" key.
pub const K1_PIN: u16 = 54;
/// K2 (module marking `K2`): the "forward / confirm" key.
pub const K2_PIN: u16 = 55;

/// How long between two samples of both pins (~1 ms per sample, as the design asks).
const SAMPLE_SLEEP: Duration = Duration::from_micros(500);

/// A chord is "both keys down at once" if the two presses are at most this far apart.
///
/// 80 ms is the design's number and it was chosen from a measurement: a human pressing
/// both keys landed them 31 ms apart (`logs/keys_pullup.log`, hold ~1065 ms). Widening it
/// would start swallowing two quick single presses; narrowing it would make the gesture
/// something only a machine can do.
pub const CHORD_WINDOW_MS: u32 = 80;

/// How long K1 must be held to mean home/cancel, in milliseconds.
///
/// 2000 ms is the product's deliberate long-press threshold, beyond the measured taps
/// (K1 433-447 ms, K2 434-587 ms) and the earlier 1288-1717 ms holds.
pub const CANCEL_HOLD_MS: u32 = 2000;

/// Which key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyId {
    K1,
    K2,
}

impl KeyId {
    /// The module's marking, for the operator-facing text this carrier prints.
    pub fn label(self) -> &'static str {
        match self {
            KeyId::K1 => "K1",
            KeyId::K2 => "K2",
        }
    }

    /// The GPIO number this key is wired to.
    pub fn pin(self) -> u16 {
        match self {
            KeyId::K1 => K1_PIN,
            KeyId::K2 => K2_PIN,
        }
    }
}

/// Which way the key moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyEdge {
    Pressed,
    Released,
}

/// One key transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    /// Which key.
    pub key: KeyId,
    /// Which way it moved.
    pub edge: KeyEdge,
    /// How long the key had been down when this transition happened, in ms.
    ///
    /// `Some` on [`KeyEdge::Released`] (the press's duration); `None` on
    /// [`KeyEdge::Pressed`], where the duration is not yet a fact.
    pub hold_ms: Option<u32>,
}

impl KeyEvent {
    /// A one-line description, the shape both `--keys` and the diagnostic page use.
    pub fn describe(&self) -> String {
        match (self.edge, self.hold_ms) {
            (KeyEdge::Pressed, _) => format!("{} pressed", self.key.label()),
            (KeyEdge::Released, Some(ms)) => {
                format!("{} released after {ms} ms", self.key.label())
            }
            (KeyEdge::Released, None) => format!("{} released", self.key.label()),
        }
    }
}

/// Anything the two keys can say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    /// One key transition (see [`KeyEvent`]).
    Edge(KeyEvent),
    /// Both keys went down within [`CHORD_WINDOW_MS`] of each other.
    Chord {
        /// How far apart the two presses were, in ms (0 = same sample).
        spread_ms: u32,
    },
    /// K1 has been held for at least [`CANCEL_HOLD_MS`], reported before it is released.
    K1Hold {
        /// How long it had been held when the threshold was crossed, in ms.
        ms: u32,
    },
}

impl Input {
    /// A one-line description of the input, for the console side of `--keys`.
    pub fn describe(&self) -> String {
        match self {
            Input::Edge(event) => event.describe(),
            Input::Chord { spread_ms } => {
                format!("both keys down within {spread_ms} ms (chord)")
            }
            Input::K1Hold { ms } => format!("K1 held {ms} ms (cancel hold)"),
        }
    }
}

/// The levels of both keys at one instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct KeyState {
    /// K1 is down (the pin reads 0: active low).
    pub k1_down: bool,
    /// K2 is down (the pin reads 0: active low).
    pub k2_down: bool,
}

impl KeyState {
    /// A short operator-facing description (`K1 down, K2 up`) — the live key page's bottom
    /// line, and what a `--keys` log line reads like.
    pub fn describe(self) -> String {
        let word = |down: bool| if down { "down" } else { "up" };
        format!("K1 {}, K2 {}", word(self.k1_down), word(self.k2_down))
    }
}

/// The design's timing rules as a pure state machine over `(KeyState, Instant)` samples.
///
/// Kept separate from the pin I/O so the 80 ms / 2000 ms rules can be tested on a host: they
/// are exactly the part a board makes expensive to check by hand, and exactly the part a
/// constant change would silently break.
#[derive(Debug, Default)]
struct Gestures {
    k1_down_since: Option<Instant>,
    k2_down_since: Option<Instant>,
    /// A chord has been reported for the presses currently down; their releases are
    /// swallowed (and no tap or hold is reported for them).
    chord_fired: bool,
    /// K1's current press was already reported as a cancel hold; its release is swallowed.
    k1_hold_fired: bool,
    /// Inputs produced by this sample, in the order they happened.
    pending: VecDeque<Input>,
}

impl Gestures {
    /// Fold one sample in, queuing whatever it produced.
    fn update(&mut self, state: KeyState, now: Instant) {
        let k1_was = self.k1_down_since.is_some();
        let k2_was = self.k2_down_since.is_some();

        // 1. Presses.
        if state.k1_down && !k1_was {
            self.k1_down_since = Some(now);
            self.queue_edge(KeyId::K1, KeyEdge::Pressed, None);
        }
        if state.k2_down && !k2_was {
            self.k2_down_since = Some(now);
            self.queue_edge(KeyId::K2, KeyEdge::Pressed, None);
        }

        // 2. Chord: both down, and the two presses close enough together in time. Checked
        //    before the hold rule, so a chord is never mistaken for a cancel.
        if !self.chord_fired {
            if let (Some(first), Some(second)) = (self.k1_down_since, self.k2_down_since) {
                let spread = if first >= second {
                    first.duration_since(second)
                } else {
                    second.duration_since(first)
                };
                if spread <= Duration::from_millis(CHORD_WINDOW_MS as u64) {
                    self.chord_fired = true;
                    self.pending.push_back(Input::Chord {
                        spread_ms: spread.as_millis() as u32,
                    });
                }
            }
        }

        // 3. Cancel hold: reported the moment the threshold is crossed, not on release, so
        //    an operator who holds K1 and waits sees the screen react.
        if !self.chord_fired && !self.k1_hold_fired {
            if let Some(since) = self.k1_down_since {
                let held = now.saturating_duration_since(since);
                if held >= Duration::from_millis(CANCEL_HOLD_MS as u64) {
                    self.k1_hold_fired = true;
                    self.pending.push_back(Input::K1Hold {
                        ms: held.as_millis() as u32,
                    });
                }
            }
        }

        // 4. Releases. A release that a chord or a cancel hold owns says nothing.
        if !state.k1_down {
            if let Some(since) = self.k1_down_since.take() {
                if !self.chord_fired && !self.k1_hold_fired {
                    let held = now.saturating_duration_since(since);
                    self.queue_edge(KeyId::K1, KeyEdge::Released, Some(held.as_millis() as u32));
                }
            }
        }
        if !state.k2_down {
            if let Some(since) = self.k2_down_since.take() {
                if !self.chord_fired {
                    let held = now.saturating_duration_since(since);
                    self.queue_edge(KeyId::K2, KeyEdge::Released, Some(held.as_millis() as u32));
                }
            }
        }

        // 5. Both up again: the next press starts a fresh gesture.
        if !state.k1_down && !state.k2_down {
            self.chord_fired = false;
            self.k1_hold_fired = false;
        }
    }

    fn queue_edge(&mut self, key: KeyId, edge: KeyEdge, hold_ms: Option<u32>) {
        self.pending
            .push_back(Input::Edge(KeyEvent { key, edge, hold_ms }));
    }

    fn pop(&mut self) -> Option<Input> {
        self.pending.pop_front()
    }
}

/// The two keys, claimed and sampled.
pub struct Keys {
    k1: SysfsGpio,
    k2: SysfsGpio,
    state: KeyState,
    gestures: Gestures,
    #[cfg(test)]
    scripted_samples: Option<VecDeque<KeyState>>,
}

impl Keys {
    /// Claim both key pins as inputs.
    ///
    /// The pull-up is *not* configured here: sysfs cannot, and the device tree already does
    /// (see the module docs). A pin that cannot be exported is an error, not a silent
    /// "no keys" — a carrier with a dead input device must stop, not sit on a page forever.
    pub fn open() -> io::Result<Keys> {
        let k1 = SysfsGpio::claim(K1_PIN, Direction::In)?;
        let k2 = SysfsGpio::claim(K2_PIN, Direction::In)?;
        Ok(Keys {
            k1,
            k2,
            state: KeyState::default(),
            gestures: Gestures::default(),
            #[cfg(test)]
            scripted_samples: None,
        })
    }

    /// A key reader with no hardware behind it, for host tests that need a `Keys` value
    /// but never sample it. Test builds only.
    #[cfg(test)]
    pub fn detached() -> Keys {
        Keys {
            k1: SysfsGpio::detached(K1_PIN),
            k2: SysfsGpio::detached(K2_PIN),
            state: KeyState::default(),
            gestures: Gestures::default(),
            scripted_samples: None,
        }
    }

    /// A detached key reader that replays samples through the real gesture state machine.
    #[cfg(test)]
    pub fn detached_scripted(samples: Vec<KeyState>) -> Keys {
        let mut keys = Keys::detached();
        keys.scripted_samples = Some(samples.into());
        keys
    }

    /// The levels from the most recent sample — no I/O, never blocks.
    pub fn state(&self) -> KeyState {
        self.state
    }

    /// Samples still queued in a scripted reader. Test builds only.
    #[cfg(test)]
    pub fn scripted_remaining(&self) -> usize {
        self.scripted_samples.as_ref().map_or(0, VecDeque::len)
    }

    /// Read both pins once (no sleep) and fold the sample into the gesture rules.
    ///
    /// This is the non-blocking half of the reader: a display loop can call it, redraw if
    /// [`Keys::state`] changed, drain [`Keys::pending`], and sleep for as long as it likes
    /// — the timing rules are timestamp-based, so a coarse loop still produces correct
    /// gestures as long as it samples well inside the chord window.
    pub fn sample(&mut self) -> io::Result<KeyState> {
        #[cfg(test)]
        if let Some(samples) = self.scripted_samples.as_mut() {
            let state = samples.pop_front().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "scripted key samples exhausted",
                )
            })?;
            self.state = state;
            self.gestures.update(state, Instant::now());
            return Ok(state);
        }

        // Active low: a pressed key pulls the pin to 0.
        let state = KeyState {
            k1_down: !self.k1.level()?,
            k2_down: !self.k2.level()?,
        };
        self.state = state;
        self.gestures.update(state, Instant::now());
        Ok(state)
    }

    /// Whatever the samples taken so far produced, oldest first. No I/O, never blocks.
    pub fn pending(&mut self) -> Option<Input> {
        self.gestures.pop()
    }

    /// Block until the keys say something, sampling every [`SAMPLE_SLEEP`].
    ///
    /// The sleep is what keeps this from burning a core: a poll loop without it is the
    /// usual way a two-key reader turns a 1.2 GHz SoC into a heater.
    pub fn next(&mut self) -> io::Result<Input> {
        loop {
            if let Some(input) = self.gestures.pop() {
                return Ok(input);
            }
            self.sample()?;
            if let Some(input) = self.gestures.pop() {
                return Ok(input);
            }
            thread::sleep(SAMPLE_SLEEP);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Drive the state machine with synthetic samples, in milliseconds since an origin.
    struct Driver {
        gestures: Gestures,
        origin: Instant,
    }

    impl Driver {
        fn new() -> Self {
            Driver {
                gestures: Gestures::default(),
                origin: Instant::now(),
            }
        }

        /// One sample at `ms`, returning whatever it produced.
        fn sample(&mut self, ms: u64, k1_down: bool, k2_down: bool) -> Vec<Input> {
            let now = self.origin + Duration::from_millis(ms);
            self.gestures.update(KeyState { k1_down, k2_down }, now);
            let mut out = Vec::new();
            while let Some(input) = self.gestures.pop() {
                out.push(input);
            }
            out
        }
    }

    fn edges(inputs: &[Input]) -> Vec<(KeyId, KeyEdge, Option<u32>)> {
        inputs
            .iter()
            .filter_map(|input| match input {
                Input::Edge(event) => Some((event.key, event.edge, event.hold_ms)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_short_k1_tap_is_a_prev_gesture_with_its_duration() {
        let mut driver = Driver::new();
        assert!(edges(&driver.sample(0, false, false)).is_empty());
        assert_eq!(
            edges(&driver.sample(10, true, false)),
            vec![(KeyId::K1, KeyEdge::Pressed, None)]
        );
        // 450 ms is inside the measured tap range (433-447 ms) and below the hold.
        let produced = driver.sample(450, false, false);
        assert_eq!(
            edges(&produced),
            vec![(KeyId::K1, KeyEdge::Released, Some(440))]
        );
        assert!(!produced
            .iter()
            .any(|input| matches!(input, Input::Chord { .. } | Input::K1Hold { .. })));
    }

    #[test]
    fn a_chord_is_reported_and_its_releases_are_swallowed() {
        let mut driver = Driver::new();
        driver.sample(0, true, false);
        // The measured human spread: 31 ms between the two presses.
        let produced = driver.sample(31, true, true);
        assert!(produced
            .iter()
            .any(|input| matches!(input, Input::Chord { spread_ms } if *spread_ms == 31)));
        // Both released after a long hold: the chord owns the presses, so no taps and no
        // cancel, however long it was held.
        let produced = driver.sample(1200, false, false);
        assert!(edges(&produced).is_empty(), "{produced:?}");
        assert!(!produced
            .iter()
            .any(|input| matches!(input, Input::K1Hold { .. })));
    }

    #[test]
    fn presses_further_apart_than_the_window_are_two_taps_not_a_chord() {
        let mut driver = Driver::new();
        driver.sample(0, true, false);
        let produced = driver.sample(100, true, true);
        assert!(!produced
            .iter()
            .any(|input| matches!(input, Input::Chord { .. })));
        let produced = driver.sample(200, true, false);
        assert_eq!(
            edges(&produced),
            vec![(KeyId::K2, KeyEdge::Released, Some(100))]
        );
        let produced = driver.sample(300, false, false);
        assert_eq!(
            edges(&produced),
            vec![(KeyId::K1, KeyEdge::Released, Some(300))]
        );
    }

    #[test]
    fn k1_held_past_the_threshold_reports_cancel_before_the_release() {
        let mut driver = Driver::new();
        driver.sample(0, true, false);
        // Nothing at 1900 ms (still a tap), the hold at 2100 ms.
        assert!(driver.sample(1900, true, false).is_empty());
        let produced = driver.sample(2100, true, false);
        assert!(produced
            .iter()
            .any(|input| matches!(input, Input::K1Hold { ms } if *ms >= CANCEL_HOLD_MS)));
        // The release is swallowed: cancel must not also turn a page.
        let produced = driver.sample(2600, false, false);
        assert!(edges(&produced).is_empty(), "{produced:?}");
    }

    #[test]
    fn a_held_k2_stays_a_tap_and_a_new_press_starts_a_new_gesture() {
        let mut driver = Driver::new();
        driver.sample(0, false, true);
        let produced = driver.sample(1500, false, false);
        assert_eq!(
            edges(&produced),
            vec![(KeyId::K2, KeyEdge::Released, Some(1500))]
        );
        // After both keys were up, a fresh K1 tap must not inherit the old chord flag.
        assert!(edges(&driver.sample(2000, true, false)).contains(&(
            KeyId::K1,
            KeyEdge::Pressed,
            None
        )));
        assert_eq!(
            edges(&driver.sample(2100, false, false)),
            vec![(KeyId::K1, KeyEdge::Released, Some(100))]
        );
    }

    #[test]
    fn scripted_key_reader_fails_closed_when_samples_run_out() {
        let mut keys = Keys::detached_scripted(vec![KeyState::default()]);
        assert_eq!(keys.scripted_remaining(), 1);
        assert!(keys.sample().is_ok());
        assert_eq!(keys.scripted_remaining(), 0);

        let error = keys
            .sample()
            .expect_err("an exhausted script must not fall back to GPIO");
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(error.to_string().contains("scripted"), "{error}");
    }

    #[test]
    fn active_low_and_the_pin_numbers_are_the_documented_ones() {
        assert_eq!(KeyId::K1.pin(), 54);
        assert_eq!(KeyId::K2.pin(), 55);
        // Registered meaning, not detected here: the mapping lives in the carrier.
        assert_eq!(KeyId::K1.label(), "K1");
        assert_eq!(CHORD_WINDOW_MS, 80);
        assert_eq!(CANCEL_HOLD_MS, 2000);
    }
}
