//! `/sys/class/gpio`, and nothing else.
//!
//! The Luckfox image exposes the SoC pins through the sysfs GPIO class, so that is the
//! interface this carrier uses for all four plain GPIOs it needs (DC 52, RST 53, K1 54,
//! K2 55). No edge interrupts and no runtime bias requests are needed — the device tree
//! already configures the key pull-ups — so `libgpiod`/`gpio-cdev` would be a dependency
//! for no capability.
//!
//! Two details come straight from the bring-up receipts (`board/ssd1327.py`), not from
//! taste, because both are ways this interface bites:
//!
//! 1. **The node appears asynchronously after `export`.** The rootfs has no udev, so
//!    `/sys/class/gpio/gpioN/` materialises some milliseconds after the number is written.
//!    [`SysfsGpio::claim`] therefore waits for it, bounded, instead of racing it.
//! 2. **An input's `value` file can be read repeatedly from one open descriptor** by
//!    seeking back to 0 first (that is how the bring-up sampled two keys at 1 kHz). So a
//!    claimed input keeps its descriptor open; an output opens per write instead, which
//!    is what makes a `&self` write possible.
//!
//! Failures are `io::Error` values whose message is one ASCII line naming the pin, the
//! operation and the kernel's own words — a carrier prints that line and stops; there is
//! no panic path for a missing export, a permission problem or a vanished pin.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

/// Where the kernel takes export requests and exposes the exported pins.
const GPIO_ROOT: &str = "/sys/class/gpio";

/// How long to wait for `gpioN/` to appear after an export write, and how often to look.
///
/// 200 x 5 ms = 1 s: the receipt's number for a udev-less rootfs. A pin that is still
/// missing after that is reported, never silently assumed.
const EXPORT_POLLS: u32 = 200;
const EXPORT_POLL_INTERVAL: Duration = Duration::from_millis(5);

/// What a pin is claimed as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Input, read by [`SysfsGpio::level`].
    ///
    /// No bias is requested here: sysfs cannot, and the key pins get their pull-up from
    /// the device tree (KCOM to GND, pin side pulled up => a pressed key reads 0).
    In,
    /// Output, driven low the moment it is claimed.
    OutLow,
    /// Output, driven high the moment it is claimed.
    OutHigh,
}

/// One claimed GPIO pin.
#[derive(Debug)]
pub struct SysfsGpio {
    pin: u16,
    value_path: PathBuf,
    /// Kept open for inputs only; `None` for outputs, which open per write.
    input: Option<File>,
}

impl SysfsGpio {
    /// Export `pin` if the kernel has not already done so, set its `direction`, and drive
    /// an output to the level the `direction` names.
    ///
    /// Exporting an already-exported pin is not an error: two runs of the binary (or a
    /// pin the device tree exported for us) must not make the second run fail. The
    /// direction is set unconditionally, so re-claiming a pin leaves it in the state this
    /// caller asked for.
    pub fn claim(pin: u16, direction: Direction) -> io::Result<Self> {
        let root = PathBuf::from(format!("{GPIO_ROOT}/gpio{pin}"));
        let value_path = root.join("value");
        if !root.is_dir() {
            export(pin)?;
        }
        write_file(
            &root.join("direction"),
            match direction {
                Direction::In => "in",
                Direction::OutLow | Direction::OutHigh => "out",
            },
        )
        .map_err(|e| failed(pin, "set direction of", &root.join("direction"), e))?;

        let mut gpio = SysfsGpio {
            pin,
            value_path,
            input: None,
        };
        match direction {
            Direction::In => {
                let file = File::open(&gpio.value_path)
                    .map_err(|e| failed(pin, "open", &gpio.value_path, e))?;
                gpio.input = Some(file);
            }
            Direction::OutLow => gpio.drive(false)?,
            Direction::OutHigh => gpio.drive(true)?,
        }
        Ok(gpio)
    }

    /// Drive an output pin.
    ///
    /// Takes `&self`: the pin is claimed for output, so writing it is not a mutation of
    /// this handle's state — which is what lets [`crate::panel::Panel::show`] take `&self`
    /// (the panel's data command line is toggled by a `&self` method).
    pub fn drive(&self, high: bool) -> io::Result<()> {
        // Reject an output write on an input pin by name instead of writing to a value
        // file the kernel would ignore or reject with a confusing errno.
        if self.input.is_some() {
            return Err(io::Error::other(format!(
                "gpio {}: claimed as input, cannot drive it",
                self.pin
            )));
        }
        write_file(&self.value_path, if high { "1" } else { "0" })
            .map_err(|e| failed(self.pin, "drive", &self.value_path, e))
    }

    /// Read an input pin's level: `true` = high (1), `false` = low (0).
    ///
    /// Seeks back to the start of the (already open) `value` file, which is how a sysfs
    /// attribute is re-read — a second `read` on the same descriptor would otherwise see
    /// EOF.
    pub fn level(&mut self) -> io::Result<bool> {
        let file = self.input.as_mut().ok_or_else(|| {
            io::Error::other(format!("gpio {}: claimed as output, cannot read", self.pin))
        })?;
        file.seek(SeekFrom::Start(0))
            .map_err(|e| failed(self.pin, "seek", &self.value_path, e))?;
        let mut byte = [0u8; 1];
        file.read_exact(&mut byte)
            .map_err(|e| failed(self.pin, "read", &self.value_path, e))?;
        Ok(byte[0] == b'1')
    }

    /// A handle that performs no I/O: for the host tests of the code that only keeps a pin
    /// around (the panel's drawing tests never touch DC or RST). Test builds only.
    #[cfg(test)]
    pub fn detached(pin: u16) -> Self {
        SysfsGpio {
            pin,
            value_path: PathBuf::from(format!("{GPIO_ROOT}/gpio{pin}/value")),
            input: None,
        }
    }
}

/// Write the pin number to `/sys/class/gpio/export` and wait (bounded) for the node.
fn export(pin: u16) -> io::Result<()> {
    let control = Path::new(GPIO_ROOT).join("export");
    let root = Path::new(GPIO_ROOT).join(format!("gpio{pin}"));
    // EBUSY/EINVAL is what the kernel answers for a pin it has already exported (EINVAL)
    // or one a driver owns (EBUSY). If the node is there afterwards, the pin is usable and
    // the write error is not the caller's problem; if it is not, the error is reported.
    if let Err(e) = write_file(&control, &pin.to_string()) {
        if !root.is_dir() {
            return Err(failed(pin, "export", &control, e));
        }
    }
    for _ in 0..EXPORT_POLLS {
        if root.is_dir() {
            return Ok(());
        }
        thread::sleep(EXPORT_POLL_INTERVAL);
    }
    Err(io::Error::other(format!(
        "gpio {pin}: exported but {} never appeared (is the pin muxed to this function?)",
        root.display()
    )))
}

/// `write` on a sysfs attribute: one open, one write, closed again.
fn write_file(path: &Path, text: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.write_all(text.as_bytes())
}

/// The carrier's error shape: one ASCII line, pin first, path once.
///
/// `io::Error::new` with the source's kind keeps the classification (`NotFound`,
/// `PermissionDenied`) while making the message name the pin and the file — sysfs errors are
/// otherwise indistinguishable across four pins. This is the only place a path is added, so
/// a message never names the same file twice.
fn failed(pin: u16, action: &str, path: &Path, source: io::Error) -> io::Error {
    io::Error::new(
        source.kind(),
        format!("gpio {pin}: cannot {action} {}: {source}", path.display()),
    )
}
