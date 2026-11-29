# `shlosilo-flux-luckyfox` — the LuckyFox carrier

The first real-hardware carrier of `flux/shell`: a Luckfox Pico Mini B (RV1103, Linux,
armv7l), a 128x128 SSD1327 OLED on SPI0, two keys. **Status: M1 skeleton** — pixels and
keys are real; the camera and the UR transport are not (see the last section).

## Who owns what

The carrier seam is four calls (`flux/shell/src/surface.rs`): `next_request`, `draw`,
`action`, `emit`.

| layer | owns | never does |
|---|---|---|
| **forms** (`shlosilo`) | what a request *means*: UR codecs, PSBT / EIP-712 parsing, the review policy, the failure vocabulary | pixels, keys, framing |
| **shell** (`flux/shell`) | *order*: take a request, ask forms for the review, hand pages to the carrier, take an action, ask forms to sign, hand the artifact back | parse a request, paginate geometry, decide a security rule |
| **this carrier** | *its own I/O*: the SPI panel, the two keys, the frame buffer, the text/greyscale rendering, (later) camera frames and QR framing | review text, page breaks, signing, UR text |

Concretely, `carrier.rs` chooses the *geometry* (a title at 2x, twelve body rows at 1x,
`n/m` and the status slot on the bottom row) because the glass is its hardware; which rows
appear on which page is forms' `review::page_count` / `page_span`, and this carrier only
reports how many rows fit (`carrier::ROWS_PER_PAGE`, 13).

## Panel facts (SSD1327, measured on this module)

- 128x128, **4 bits per pixel** => one frame is **8192 B**, 64 B per row, 2 px per byte.
- GDDRAM nibble order: **even column = low nibble, odd column = high nibble**.
- Column address is in **byte** units (`0x15`), row address in rows (`0x75`).
- Drawn **light on dark** ("positive polarity"): a lit pixel is a high nibble. An inverted
  frame is a QR no standard scanner reads, so nothing in this carrier inverts.
- 4-wire SPI, mode 0, 8 bits/word, **8 MHz**. CS is the controller's hardware CS0; DC and
  RST are the only CPU-driven pins. Frame transfer is chunked at 1024 B per ioctl.
- QR is blitted **1 pixel per module, no scaling and no interpolation**: the bring-up
  measured a v25 (117 module) frame at 1 px/module decoding 100 % of 48 recorded frames,
  while resampling a 2 px/module frame destroyed it. Anything that smooths or scales a QR
  is a bug.
- Text is the bundled 6x8 face (`src/font.rs`) at 1x and 2x only; non-ASCII characters
  render as a blank cell. Row 0/127 and column 0/127 are kept dark on every text page and
  a page that lights them is reported, not drawn.

## Key mapping

K1 and K2 are plain buttons; the mapping is `carrier.rs::action`.

| gesture | action | why |
|---|---|---|
| K1 tap | `Prev` | back |
| K2 tap | `Next` | forward |
| both keys down within **80 ms** | `Confirm` | confirming must not be reachable by one stray press; a human two-finger press measured 31 ms apart |
| K1 held **>= 800 ms** | `Cancel` | between the measured tap (433–447 ms) and long press (1288–1717 ms); reported at the threshold, not on release |

A press already owned by a chord or a cancel hold reports no release, so one gesture can
never produce two actions.

## Board facts (wiring, from the bring-up receipts)

| signal | board pin | kernel path |
|---|---|---|
| SPI0 MOSI/CLK/CS0 | GPIO1_C2 / C1 / C0 | `/dev/spidev0.0` (hardware CS0) |
| DC (data/command) | GPIO1_C4 | `/sys/class/gpio/gpio52` |
| RST (reset, active low, idles high) | GPIO1_C5 | `/sys/class/gpio/gpio53` |
| K1 | GPIO1_C6 | `/sys/class/gpio/gpio54` |
| K2 | GPIO1_C7 | `/sys/class/gpio/gpio55` |
| KCOM (both keys) | GND | — |

Keys are **active low**: the device tree enables an internal pull-up, KCOM goes to GND, so
idle reads 1 and a pressed key reads 0. The pull-up is *not* set by this carrier — sysfs
cannot — which is why the device tree must have it. `/sys/class/gpio` needs root.

## Running it on the board

The stock image ships SPI0 **disabled** in its device tree (no `/dev/spidev0.0`); a patched
`boot.img` enables it. With that in place:

```bash
# build a static ARM binary on the host (no board toolchain needed)
RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" cargo build --offline --release \
  -p shlosilo-flux-luckyfox --target armv7-unknown-linux-musleabihf

adb push target/armv7-unknown-linux-musleabihf/release/shlosilo-flux-luckyfox /root/luckyfox
adb shell "chmod 755 /root/luckyfox"
adb shell "/root/luckyfox"                  # identity page (also: --identity)
adb shell "/root/luckyfox --panel-test"     # white / black / checkerboard / border, 1 s each
adb shell "/root/luckyfox --keys"           # live K1/K2 page + an event per key press (Ctrl-C)
adb shell "/root/luckyfox --carrier-demo"   # one synthetic Page through the Carrier seam
```

Exit codes: 0 ok, 1 a device was unavailable, 2 unknown argument. Failures print one ASCII
line on stderr (`panel: /dev/spidev0.0: cannot open: No such file or directory`) — no panic
path exists for a missing bus or an unexportable pin, because both are normal on a board.

## Not implemented yet

- **Camera transport (M2)**: `next_request` returns `None` on purpose. No `/dev/video11`
  capture, no QR decode, no UR fountain assembly.
- **UR framing (M3)**: `emit` prints `ur:<type> <n> bytes`; no QR matrix, no carousel.
- **Persistence**: nothing is written to flash; no wallet, no settings store.
- **Entropy**: no TRNG source is read, so nothing can be generated (only reviewed/signed).
- **SETTINGS / the state machine**: SCAN → REVIEW → SIGN → RESULT → EXPORT is not driven;
  `--carrier-demo` pushes a synthetic page through `draw`/`action` to prove the seam only.
- Spinner/collection progress, sticky failure status, and multi-page key scrolling of long
  lines are absent; the shell's own follow-up list stands (`flux/shell/src/lib.rs`).
