# `shlosilo-flux-luckyfox` — the LuckyFox carrier

The first real-hardware carrier of `flux/shell`: a Luckfox Pico Mini B (RV1103, Linux,
armv7l), a 128x128 SSD1327 OLED on SPI0, two keys. **Status: M2** — pixels, keys and the
whole review flow on a fixture request are real; the camera transport and QR framing are not
(see the last section).

## Who owns what

The carrier seam is four calls (`flux/shell/src/surface.rs`): `next_request`, `draw`,
`action`, `emit`.

| layer | owns | never does |
|---|---|---|
| **forms** (`shlosilo`) | what a request *means*: UR codecs, PSBT / EIP-712 parsing, the review policy, the failure vocabulary | pixels, keys, framing |
| **shell** (`flux/shell`) | *order*: take a request, ask forms for the review, hand pages to the carrier, take an action, ask forms to sign, hand the artifact back | parse a request, paginate geometry, decide a security rule |
| **this carrier** | *its own I/O*: the SPI panel, the two keys, the frame buffer, the text rendering, the request transport (`--in` until the camera), (later) QR framing | review text, page breaks, signing, UR text |

Concretely, `layout.rs` chooses the *vertical geometry* (one 2x title row, up to twelve 1x
body rows, `n/m` on the footer row) because the glass is its hardware; which review *lines*
appear on which page is forms' `review::page_count` / `page_span`, driven by the
`rows_per_page` this carrier reports through `ShellConfig`. What this carrier adds on top is
*row* wrapping — one review line may need several rows — which `layout.rs` owns precisely
because it is a pixel fact, not a pagination decision.

## The review flow (M2)

```text
--in (one ur: frame per line)  ->  forms' fountain decoder over this carrier's pools
                               ->  Request { type_name, payload }
   shell: forms review::build  ->  page_count / page_span (rows_per_page)
   carrier: layout::compose    ->  wrapped rows + footer, fitted to the 12-row glass
   draw (panel) or --dump-pages (stdout)      K2 = next, K1 = prev, both = confirm, K1 held = cancel
   confirm -> forms sign_reviewed_ws -> carrier emit: receipt line + 2x "signed" page
```

Two commands drive it:

```bash
# on the board: decode, review, sign on the key chord, hold a "signed" page
./luckyfox --review --in /root/request.ur --seed-hex <128 hex digits> \
           [--rows 6] [--network testnet|mainnet|regtest] [--mfp <8 hex>]

# on any host, no panel and no keys: print exactly the rows the glass would get
cargo run --offline -p shlosilo-flux-luckyfox -- \
           --dump-pages --in tests/fixtures/sparrow_frames.txt --rows 6
```

`--dump-pages` needs no `/dev/spidev0.0`, opens no key device, pages through every page and
stops before signing — so it takes no seed (a zero seed is lent to the shell because
`ShellConfig` has no absent-seed shape, and nothing is ever signed with it). Its stdout is
only the pages; every diagnostic goes to stderr.

### Fixture format

Exactly what `flux/desktop` reads: a text file with one `ur:` frame per line. Blank lines and
non-`ur:` lines are ignored, either shape is accepted, case does not matter (QR alphanumeric
mode has no lowercase, so peer wallets upper-case the whole URI — the Sparrow fixture below
is upper-case):

- one single-frame URI, `ur:<type>/<body>` (decoded by `ur_decode::decode`);
- a whole multi-frame set, `ur:<type>/<seq>-<total>/<body>`, any order and with duplicates
  allowed (a fountain codec is order-free), decoded by `ur_multipart`'s zero-heap decoder.

A set that never completes, a frame that does not decode and a file with mixed shapes are all
refused with forms' fixed words on stderr, one ASCII line, and the flow then reports "no
request" — no payload byte and no error code is ever printed.

### `--dump-pages` output format

One block per page, in draw order, `NNN|` = the wrapped row's exact text, `FOOT|` = the footer
row (the `n/m` indicator right-aligned on the cell grid, so the leading spaces are real):

```text
PAGE 1/2 (rows=6)
000|in 1 / out 2
001|fee >= 70 sats
002|fee rate ~0.50 sat/vB
003|locktime 329315 heigh
004|t
005|replaceable yes
006|send 500 sats
FOOT|                  1/2

PAGE 2/2 (rows=6)
000|tb1qmtkx2x9h9aujew23n
001|ck578g83z7cpuk06rwktc
002|send 649017 sats
003|tb1qn6g3u4cp7zsxf22cd
004|z3f8fmrtxgf4xuuanaped
FOOT|                  2/2
```

Those rows are what the panel paints: both go through `layout::compose`, so a dump cannot
drift from the glass. On `tests/fixtures/sparrow_frames.txt` the concatenation of the dump's
rows for each page is character-for-character what `flux/desktop` prints for the same page at
the same `--rows` (6 lines on page 1, 3 on page 2; wrapping adds rows, it never drops or
invents a character).

### The wrapping rule

A review line may be a few hundred characters; one 1x row holds **21**. A line is cut into
`ceil(len / 21)` rows at exactly 21 characters — no truncation, no filtering, no indent on
continuation rows (an indent would spend characters the operator needs for a `bc1q…`
address). The rows of a line, concatenated, are the line.

21 is derived, not chosen: `panel::row_cols` computes it from the glass so that the last lit
pixel of the last cell stays left of column 127 (the ring invariant). The 22nd cell would
start at column 128, i.e. past the glass.

### Vertical budget and the `--rows` ceiling

```text
row   2   title row, 2x                                       16 px
row  22   body rows, 1x, up to 12 (ROWS_MAX)                  96 px
row 118   footer row, 1x: `n/m` (and the status slot)          8 px
row 126   last lit pixel row; row 127 stays dark
```

`--rows` is the shell's `rows_per_page` — review *lines* per page, default **6**, maximum
**12**; `--rows 13` is refused by name (`--rows: 13 is outside 1..=12; the 128 px glass holds
12 review rows under the 2x title row and above the footer row`). Because `--rows` counts
lines and wrapping multiplies rows, a page can still need more rows than the glass holds: the
carrier then prints one ASCII line to stderr and draws only the rows that fit —

```text
page 2/3: 60 wrapped rows exceed the 12 the glass holds; drawing the first 12
```

— which is the *only* permitted degradation. Nothing is silently clipped.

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

## Memory

Two owners, both allocated once at start-up and both this carrier's:

- `request::Pools` — the UR fountain decoder's pools (decoded/buffer/queue/received slots,
  the two fragment arenas, the sampler scratch, the frame CBOR scratch). Their sizes are read
  from `ur_multipart::UrDecodeWsLayout`, the layout forms publishes for its own placement, so
  a profile change moves both carves together.
- `memory::ShellMemory` — the six spans `run_once` borrows (`request`, `review_arena`,
  `review_recs`, `review_typed`, `sign_ws`, `out`), sized from `WorkspaceSizes::compute()`.
  It lives *next to* the carrier, not inside it: `run_once` borrows the carrier and the
  workspace at the same time.

`--review` prints both numbers plus the sign-workspace length on its stderr run line, so a
size mismatch is visible on the board instead of deep inside a carve.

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
RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" SHLOSILO_LIMITS=luckyfox \
  cargo build --offline --release -p shlosilo-flux-luckyfox \
  --target armv7-unknown-linux-musleabihf

adb push target/armv7-unknown-linux-musleabihf/release/shlosilo-flux-luckyfox /root/luckyfox
adb shell "chmod 755 /root/luckyfox"
adb shell "/root/luckyfox"                  # identity page (also: --identity)
adb shell "/root/luckyfox --panel-test"     # white / black / checkerboard / border, 1 s each
adb shell "/root/luckyfox --keys"           # live K1/K2 page + an event per key press (Ctrl-C)
adb shell "/root/luckyfox --carrier-demo"   # one synthetic Page through the Carrier seam
adb push tests/fixtures/sparrow_frames.txt /root/request.ur
adb shell "/root/luckyfox --review --in /root/request.ur --seed-hex <128 hex digits> --rows 6"
```

Exit codes: 0 ok, 1 a device was unavailable or an argument value was wrong, 2 unknown
argument or a second mode, 3 cancelled, 4 forms refused (its fixed words were drawn as the
page), 5 the flow finished without an artifact. Failures print one ASCII line on stderr
(`panel: /dev/spidev0.0: cannot open: No such file or directory`) — no panic path exists for a
missing bus or an unexportable pin, because both are normal on a board.

## Not implemented yet

- **Camera transport (M3)**: there is no `/dev/video11` capture and no QR decode. `--in`
  stands in for the camera, so a request can be reviewed and signed end to end, but nothing
  can be scanned yet.
- **QR framing (M3)**: `emit` prints `emit: <type> <n> bytes sha256=<first 16 hex>` and paints
  a two-line "signed" page. There is no UR text output, no fountain frame carousel, no module
  blitting — the artifact leaves as a receipt and a digest, not as something a wallet can scan.
- **Persistence**: nothing is written to flash; no wallet, no settings store. The seed comes
  from `--seed-hex` every run.
- **Entropy**: no TRNG source is read, so nothing can be generated (only reviewed/signed), and
  forms' entropy argument to the signer is empty. This is why an XMR request would stop at the
  review step: forms gates it off and there is no entropy seam yet.
- **SETTINGS / the state machine**: SCAN → REVIEW → SIGN → RESULT → EXPORT is not driven as a
  loop; one run handles one request (`next_request` answers `None` on its second call).
  `--carrier-demo` still pushes a synthetic page through `draw`/`action` to prove the seam.
- Spinner/collection progress during a scan and a sticky failure status slot are absent; the
  shell's own follow-up list stands (`flux/shell/src/lib.rs`).
