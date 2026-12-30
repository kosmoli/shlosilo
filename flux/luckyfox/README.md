# `shlosilo-flux-luckyfox` — the LuckyFox carrier

The first real-hardware carrier of `flux/shell`: a Luckfox Pico Mini B (RV1103, Linux,
armv7l), a 128x128 SSD1327 OLED on SPI0, two keys. **Status: product flow** — pixels,
keys, camera QR decode, the product loop, real account exports, the per-request entropy source,
the whole review flow on a fixture request, and the outbound leg (UR framing + a QR carousel on the
glass) are real. The product exposure owner is the official rkaiq 3A daemon; the supported entrypoint is
`scripts/start_product.sh`, with `scripts/rollback_self.sh` reserved for diagnostics and
emergency recovery. With no arguments the carrier itself runs the product loop.

## Who owns what

The carrier seam is six calls (`flux/shell/src/surface.rs`): `next_request`, `draw`,
`action`, `fill_entropy`, `sign_finished`, `emit`.

| layer | owns | never does |
|---|---|---|
| **forms** (`shlosilo`) | what a request *means*: UR codecs, PSBT / EIP-712 parsing, the review policy, the failure vocabulary | pixels, keys, framing |
| **shell** (`flux/shell`) | *order*: take a request, ask forms for the review, hand pages to the carrier, take an action, ask forms to sign, hand the artifact back | parse a request, paginate geometry, decide a security rule |
| **this carrier** | *its own I/O*: the SPI panel, the two keys, the frame buffer, the text rendering, the request transport (`--in`, `--scan`, or a scanned product plate), per-request platform entropy, the QR carousel (dwell, order, module blitting) | review text, page breaks, signing, UR framing |

Concretely, `layout.rs` chooses the *vertical geometry*: `ROWS_MAX = 11` total wrapped row
slots above two 1x footer rows (contextual status/`n/m` and the home hint). Unified review
extracts the chain title from the first forms line and repeats it as an explicit 2x title on
**every page**. The title consumes one slot, so forms paginates the remaining body with
`review::page_count_with_cost` / `page_span_with_cost`, LuckyFox's `review_row_cost`, and a
budget of **ten wrapped body rows**. `--rows 6` remains the required Unified profile selector;
it is not the physical line budget. Legacy review keeps the full forms line sequence, the old
`page_count` / `page_span` behavior, and `title = None`. What this carrier adds on top is
*row* wrapping — one review line may need several rows — which `layout.rs` owns precisely
because it is a pixel fact, not a pagination decision.

## The default product loop

The carrier defaults to `--ae rkaiq` for Product, Preview and `--review --scan`. On the board,
start it through the supervised product entrypoint rather than launching the carrier directly:

```bash
# on the board: supported product entrypoint (foreground supervisor)
/root/luckyfox-scripts/start_product.sh

# underlying carrier CLI, for diagnostics after preflight or with --ae self
/root/shlosilo-flux-luckyfox [--product] [--device /dev/video11] [--sensor /dev/v4l-subdev2] \
          [--width 2304 --height 1296] [--decode-every 1] [--rows 6] \
          [--network testnet|mainnet|regtest|monero-mainnet|monero-stagenet|monero-testnet] \
          [--mfp <8 hex>] [--dwell-ms 120] [--ae rkaiq] [--wire-view indexed|keyed]
```

`start_product.sh` launches the carrier with `--product --network monero-mainnet`; rkaiq is
the binary default, so the wrapper does not need to pass `--ae rkaiq`. `--ae self` is a
diagnostic/emergency fallback, not the normal product path. See
[Running it on the board](#running-it-on-the-board) for deployment, inspection and rollback
commands, and [Product exposure control](#product-exposure-control-rkaiq-by-default) for the
daemon preflight and lifecycle contract.

`--decode-every` defaults to 1. Every capture is eligible for the asynchronous decoder; the
worker's single-buffer backpressure sets the actual decode rate. Fixed cadences such as 5 can
sample a sequential UR carousel on a rational subset (200 ms against Feather's 80 ms frame period
reached only 24 of 60 frames), so the default does not subsample captures.

No arguments means the product MAIN page, not the diagnostic identity page. MAIN shows
`SHLOSILI / READY` with `K1 EXPORT K2 CAMERA`: K1 opens export and K2 scans a request for
signing. With no live session, K1 first scans a SeedSigner SeedQR or CompactSeedQR; plaintext
BIP-39 mnemonics are rejected. Otherwise export uses the retained session. `--seed-hex` and
`--in` are usage errors in this mode. `--identity` remains available for the diagnostic page.

`--wire-view indexed|keyed` selects the initial XMR signed-artifact tail; **indexed is the
default** and preserves wallet2's existing positional key-image shape. On MAIN, the two-key
chord toggles the selection and immediately repaints `WIRE INDEXED` or `WIRE KEYED`, with
`BOTH=WIRE` on the page. The choice is **runtime-only**: it is not auto-detected from a request
and is not persisted, so a restart returns to the CLI value (or indexed when omitted). BTC/ETH
signing and the Cake-shaped XMR pairing legs are unchanged.

Keyed mode uses the Keystone dialect: the positional `key_images` array stays empty and
`tx_key_images` carries new outputs plus wallet2 leg-3 `new_transfers` (and any retained,
fingerprint-matched records). The host product dry-run exercises this request path with the real
never-paired stagenet fixture, including UR decrypt/parse assertions; this is not a claim of
on-device or wallet acceptance.

The panel, keys, camera and sensor open once. The shell workspace is allocated per retained
session. The carrier owns a reusable entropy handle, but no root is cached: each randomized
Taproot, XMR signing or XMR pairing request performs one fresh read after review/classification
and exchange deduplication. Board builds read only `/dev/hwrng`; host builds read only
`/dev/urandom` and print one receipt per successful read. Deterministic ECDSA performs zero entropy reads.
A failed read fails closed for that request and does not latch the source, so a later request can
retry. Exchange legs keep their key session, retained key images, pairing count and deduplication
history while the operator scans the next request. A signed artifact is deferred until the session
has been dropped, then presented on an operator-paced carousel (`cycles = 0`).

The product scan page keeps the live camera view, carrying the same 70% short-side corner aim
frame as `--preview`, and uses six fixed rows: `SCAN QR`, context status, `FRAMES`,
`DECODED`/`DUP`, actual-session liveness, and the footer. The context row shows a transient fixed
notice when present, otherwise `SCAN SEED PLATE FIRST` while no session exists, otherwise
`POINT CAMERA AT QR` while the live session is idle, and `SCANNING` once a symbol has been
decoded. Before XMR pairing, a SeedQR or CompactSeedQR that creates a session shows `KEY LOADED`;
a different plate that replaces a live session shows `KEY REPLACED`. Re-scanning the same seed keeps the
session and its latched plate notice without restarting the scan, while a different seed still
replaces immediately. After XMR pairing, plate input is not classified at all: it is rejected as
`WRONG QR: UNSIGNED TX` before plate decoding, so it cannot replace the session or reset the
paired stage. The plate notice survives the required stop/restart boundary. Any decoded non-plate
clears that latch before stage validation; paired-stage plate rejection also clears it through the
early guard. Two consecutive decoded captures with no symbol clear a transient notice and return
an active page to `POINT CAMERA AT QR`; captures with no completed decode do not count. After
the request set completes it shows `COMPUTING` while review is prepared. A request or unrelated QR
before a seed plate shows `WRONG QR: SEED PLATE`; an unrelated or unknown QR with a live
pre-pairing session shows `WRONG QR`. The `FRAMES` line has no total until the first usable
UR header arrives (`FRAMES 3/23`), and a single-frame message shows `FRAMES 1/1`. Its numerator
is the decoder's solved-source-fragment count, so it reaches the total exactly when assembly is
complete. `accepted` counts distinct fountain equations, not reconstructed fragments, and may
exceed `total`; it is diagnostic only. `DECODED <accepted + duplicates> DUP <duplicates>`
(`DECODED 7 DUP 2`) counts valid UR frames fed to the assembler, including repeats, matching
forgebox's `fr`/`dup` semantics.

The first assembler-accepted frame latches its exact UR type for the active set. A later frame
with a different known type is consumed as `WRONG QR` before assembly, preserving both the set
and the key session; matching types pass case-insensitively. After the XMR output -> key-image
exchange, only `xmr-txunsigned` is accepted at the top of `handle_text`: plates, stale output or
key-image requests, unknown text, and malformed input are all consumed with the fixed
`WRONG QR: UNSIGNED TX` notice before plate decoding or assembly. The live session, paired stage,
and retained key images remain unchanged. A valid complete single-frame request supersedes an
incomplete multipart set instead of failing the scan as a mixed-shape session.
`KEY SESSION ALIVE` remains visible for as long as the caller's actual `Option<KeySession>` is
populated. While scanning, the footer is `HOLD K1=HOME`. If the scan fails, the fixed failure
words replace the running block and the footer becomes `ANY KEY=HOME`; either key returns to
MAIN after the session has been torn down.

K1 opens export. With a live session it goes straight to the five-format list; otherwise the
camera first scans a seed plate. K1/K2 move the clamped selection, the key chord selects, and
holding K1 returns home. Selecting a format builds the real forms payload, then drops the seed,
key images, count and history before presentation. `crypto-account` and `crypto-hdkey` use the
UR carousel; the Bitcoin xpub URI and the two Monero JSON shapes use one static QR. UR exports
use the product controls below: short keys adjust the selected density/speed level, the chord
switches mode, and long K1 or K2 returns home. Key-image replies are the sole intermediate QR:
long K2 continues scanning and long K1 cancels. Static text exports use density-only controls:
short K1/K2 adjust density, chord is a no-op, and long K1 or K2 returns home.

## Host product dry-run (T7)

```bash
# on any host: no panel, keys, camera, sensor, or /dev/hwrng
./luckyfox --product-dry-run /path/to/session.txt --network testnet
```

`--product-dry-run SCRIPT` reads a line-oriented ASCII script and drives the **same shared
product loop** as board Product: plate import, request assembly, forms review and signing,
session teardown, deferred signed-artifact flush, export selection, and the real UR/text QR
payload generation. It does not open the panel, keys, camera, sensor, or `/dev/hwrng`. Randomized
legs read `/dev/urandom` once per request and print one `entropy: /dev/urandom (host-only mode)`
receipt per successful read on stderr; deterministic legs perform zero entropy reads. Review actions advance
non-final pages and confirm only the final page; exhausting either scripted queue ends the run
successfully. `--seed-hex`, `--in` and `--scan` are rejected in this mode.

The script grammar is:

```text
input camera|export|wire|prev|next|select|home
scan plate TEXT
scan request PATH
scan cancel
```

Blank lines and lines whose first non-space character is `#` are ignored. `TEXT` is the rest of
the line and must be a standard SeedQR digit stream (48 or 96 ASCII digits); the dry-run's ASCII
script cannot carry arbitrary CompactSeedQR bytes. Plaintext BIP-39 mnemonics are rejected.
`PATH` is likewise the rest of the line. Inputs and scans form **independent FIFO queues**, each
preserving its own order. `input wire` is the scripted equivalent of the MAIN two-key chord: it
toggles indexed/keyed and repaints MAIN before the next queued action. The product loop decides
when it asks for an input and when it asks for a scan, so a camera session can consume a plate
followed by a request without another `input camera`.

A minimal signing-and-export session looks like this (the plate must own the request; a valid
SeedQR for a different wallet is refused by forms):

```text
input camera
scan plate <standard SeedQR digit stream>
scan request /absolute/path/to/request.ur
input export
scan plate <the same SeedQR digit stream>
input select
```

Stdout is the host receipt stream: every drawn composed page uses the same `PAGE n/m (rows=N)`,
`NNN|row`, `FOOT1|context`, and `FOOT2|home` blocks as `--dump-pages`; artifacts add an `emit:`
receipt; UR artifacts print their real `ur:` frames followed by `frames: N`; static text prints
its real QR payload followed by `frames: 1`. Each consumed plate prints one fixed
`DRY-SCAN plate` marker (no plate text, index, or other data), which lets a receipt prove that a
post-sign export plate was actually requested. Scripted scan receipts keep their historical
single `FOOT|` row and use the board's fixed six-row composer: `SCAN QR`, context status, frames,
decoded/duplicates, actual-session liveness, and the footer. On the panel that single scan footer
stays at the bottom `FOOTER2_TOP` (118); the composed page's two-row footer does not change scan
geometry. The fixed words include `KEY SESSION ALIVE` and `COMPUTING`, never plate text.
Diagnostics and errors go to stderr.

This exercises the real product state machine, signing and rendering code without hardware. It
is not a claim of real-wallet acceptance, radio/camera behaviour, or on-device timing.

## The review flow (M2)

```text
--in (one ur: frame per line)  ->  forms' fountain decoder over this carrier's pools
  or --scan (QR frames off the camera)                                    ->  Request { type_name, payload }
   shell: forms review::build  ->  Unified: extract title + page_count_with_cost / page_span_with_cost
                                   (10 body rows, carrier row_cost; Legacy: old six-line spans)
  carrier: layout::compose    ->  repeated 2x title + wrapped body rows + two footer rows
   draw (panel) or --dump-pages (stdout)      K2 = next, K1 = prev, both = confirm, K1 held = cancel
   confirm -> forms sign_prepared -> carrier emit: receipt line
                                    -> carousel: product density tier or legacy 1 px QR
```

### Direct diagnostic safety prerequisite

> Stop the foreground supervisor with Ctrl-C and wait for `CLEANED_PRODUCT=1` before any direct
> carrier diagnostic. A reused rkaiq daemon can survive supervisor shutdown. Before any direct
> `--ae self` diagnostic, stop any remaining daemon with the identity-checked command:
>
> ```bash
> adb shell 'start-stop-daemon --stop --pidfile /root/rkaiq_3A_server.pid --exec /oem/usr/bin/rkaiq_3A_server --oknodo'
> ```
>
> Verify no rkaiq daemon remains before direct self-mode camera access; otherwise self sensor
> writes can contend with rkaiq. Direct External diagnostics require the healthy-daemon preflight
> and must not run concurrently with the supervisor.

Two commands drive it:

```bash
# on the board: Sparrow signet UR:CRYPTO-PSBT fixture; review/sign, then QR carousel
adb shell "/root/shlosilo-flux-luckyfox --review --in /root/request.ur --seed-hex '<128 hex digits>' \
           --rows 6 --network testnet --mfp '<8 hex>' \
           --dwell-ms 120 --cycles 3"

# on the board with a healthy rkaiq daemon: XMR mainnet request off the camera,
# then review and sign (External is the default)
adb shell "/root/shlosilo-flux-luckyfox --review --scan --seed-hex '<128 hex digits>' \
           --device /dev/video11 --sensor /dev/v4l-subdev2 \
           --width 2304 --height 1296 --rows 6 --network monero-mainnet \
           --dwell-ms 120 --cycles 3"

# on any host, no panel and no keys: print exactly the rows the glass would get
SHLOSILO_LIMITS=luckyfox cargo run --offline -p shlosilo-flux-luckyfox -- \
           --dump-pages --in tests/fixtures/sparrow_frames.txt --rows 6

# on any host, no panel and no keys: sign the fixture and print the UR frames it would show
SHLOSILO_LIMITS=luckyfox cargo run --offline -p shlosilo-flux-luckyfox -- \
           --dump-frames --in tests/fixtures/sparrow_frames.txt --seed-hex <128 hex digits> --rows 6
```

`--review` takes exactly one transport: `--in FILE` or `--scan`. Both end in the same assembler
(`scan::assemble`), so a recorded frame set and a camera session cannot disagree about which
frames form one message or which words a failure gets. `--review`, `--dump-pages` and
`--dump-frames` also accept `--wire-view indexed|keyed` and pass it to the shell; Product starts
from the same CLI value and can then change it with the MAIN chord.

### `--scan`: the camera as the inbound leg (M3b)

```text
SCAN REQUEST          the prompt row
FRAMES 3/23            reconstructed source fragments / declared source fragments
HOME: CANCEL          the one gesture this page has
```

Its live view uses the same 70% short-side aim frame as `--preview` and the product scan page.
Before a usable header arrives the count is just `FRAMES 3`; a single-frame message reports
`FRAMES 1/1`. The numerator is the decoder's solved-fragment count, so it reaches the total
exactly when assembly completes. Redundant fountain equations may make the diagnostic
`accepted`/`DECODED` count larger, but they never push the progress numerator past the total.

Nothing decoded reaches the glass — no QR text, no UR type name, no payload byte, no error code,
because a QR the camera is pointed at carries whatever its author chose. A session that fails
replaces the count row with forms' fixed failure words and keeps them there.

Every capture leaves one line on stderr; the board has no console, so redirect it to a file under
`/root` and the run is readable afterwards. Decode runs on an asynchronous worker with at most one
in-flight decode; the carrier never waits for a decode, so decoding never blocks painting or key
polling. The line schema below is a placeholder, not device output:

```text
scan <captures>: t=<t_ms> <decode_ms|-> ms qr=<ok|none|skip> src=<frame|-> accepted=<n> solved=<n> duplicate=<n> ignored=<n> seen=<n> total=<n|->
```

`captures` counts every carrier frame, including captures with no symbol and captures with no
completed decode. `t` is session time in milliseconds. The bare number before `ms` is the last
completed full decode-path time observed by this turn (downsample when used plus rxing), or `-`
when no decode completed this turn. `qr` is `ok`, `none`, or `skip`; `qr=skip` means no decode
completed this turn, not merely that the submission cadence skipped the capture. `src` identifies
the source capture ordinal of the completing frame, or `-` when no decode completed this turn; an
asynchronous completion may come from an earlier capture.

`accepted` counts distinct fountain equations that entered the message, `solved` counts the
original source fragments reconstructed by the decoder (the progress-bar numerator), `duplicate`
counts frames the set already held, `ignored` counts payloads that were not usable text or could
not be used by the session, and `seen` counts every decoded QR payload handed to the assembler,
including non-UR payloads. `total` is the size declared by the first usable UR header, `-` before
that header is available, and `1` for a single-frame message.

Decoding uses Hybrid's local threshold binarizer with `TryHarder`, QR only. Large even-sized
frames are box-downsampled 2x over the full field before thresholding; odd dimensions stay at
full resolution. These choices were measured against this camera's own frames in the M3b receipt.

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

An incomplete multipart set ends with "no request". An undecodable tail is refused with forms'
fixed words on stderr, one ASCII line — no payload byte and no error code is ever printed.
Recoverable malformed or contradictory frames do not poison an active set. A valid complete
single-frame request that is allowed at the current stage and matches the active UR type
supersedes an incomplete multipart set; a shape change alone is not container damage.

### `--dump-pages` output format

One block per page, in draw order. `PAGE n/m (rows=6)` carries the page number and the
required Unified profile selector; the physical Unified body budget is ten wrapped rows.
`000|` is the repeated 2x chain title, followed by the body rows. `FOOT1|` keeps the full
contextual action. `FOOT2|` combines `HOLD K1 HOME` with the right-aligned `n/m`, padded
to 21 columns. Single-page and non-review footers keep their existing shape, except the
dedicated `CONFIRM CALLDATA` product/dump page: its `FOOT1` is `BOTH SIGN` and `FOOT2` keeps
`HOLD K1 HOME` plus `1/1`.

The example below is the real stdout of the host binary for
`tests/fixtures/sparrow_frames.txt`, generated with:

```bash
SHLOSILO_LIMITS=luckyfox cargo build --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox
seed=$(printf '07%.0s' $(seq 1 64))
SHLOSILO_LIMITS=luckyfox ./target/debug/shlosilo-flux-luckyfox \
  --dump-pages --in tests/fixtures/sparrow_frames.txt --rows 6 \
  --network testnet --mfp f3b9960b --seed-hex "$seed"
```

```text
PAGE 1/2 (rows=6)
000|BITCOIN
001|IN 1 / OUT 2
002|FEE >= 70 SATS
003|CHANGE 649017 SATS
004|TO YOU 500 SATS
005|FEE RATE ~0.50 SAT/VB
006|LOCKTIME 329315
007|HEIGHT
008|REPLACEABLE YES
009|TO YOU 500 SATS
FOOT1|K1 BACK K2 NEXT
FOOT2|HOLD K1 HOME      1/2

PAGE 2/2 (rows=6)
000|BITCOIN
001|tb1qmtkx2x9h9aujew23n
002|ck578g83z7cpuk06rwktc
003|CHANGE 649017 SATS
004|tb1qn6g3u4cp7zsxf22cd
005|z3f8fmrtxgf4xuuanaped
FOOT1|K1 BACK BOTH SIGN
FOOT2|HOLD K1 HOME      2/2

```

Those rows are what the panel paints: both go through `layout::compose`, so a dump cannot
drift from the glass. The `PAGE n/m` header remains the page identity; on multi-page review
the footer repeats `n/m` beside the home hint so the continuation cue is visible on the
physical footer row. The dedicated calldata confirmation page uses the same two-row footer
shape even though it is single-page.

### The wrapping rule

A review line may be a few hundred characters; one 1x row holds **21**. Wrapping breaks
between words when the next word fits on a row of its own; a word wider than 21 characters
(the common `bc1q…` / Monero-address case) is hard-split at the column boundary. No text is
truncated or filtered, and continuation rows have no indent. The rows of a line, concatenated
with only the consumed separator spaces removed, are the line.

21 is derived, not chosen: `panel::row_cols` computes it from the glass so that the last lit
pixel of the last cell stays left of column 127 (the ring invariant). The 22nd cell would
start at column 128, i.e. past the glass.

### Vertical budget and the `--rows` profile selector

```text
row   2   optional title slot, 2x                              16 px
row  22   1x row slots begin                                  (BODY_TOP)
...       11 total wrapped row slots; 10 after a 2x title     (ROWS_MAX)
row 110   footer row 1, 1x: contextual actions                  8 px
row 118   footer row 2, 1x: home hint                          8 px
row 126   last lit pixel row; row 127 stays dark
```

Unified review repeats the chain title on every page. That explicit 2x title consumes one
of the 11 slots, leaving **ten wrapped body rows** per page. Non-review pages keep the
optional page-1 short-title heuristic, and Legacy review keeps its unchanged line sequence
and pagination.

`--rows` is a profile selector, not the Unified physical budget. LuckyFox Unified review
requires exactly **6** (the default); any other accepted value exits 1 before request parsing
or signing with `misconfigured: Unified review requires --rows 6`. The full **1..=11** range
remains available to non-review modes; `--rows 12` is refused by name
(`--rows: 12 is outside 1..=11; the 128 px glass holds 11 total wrapped row slots, including an
optional 2x title, above the two footer rows`). Unified page breaks use the ten-row body
budget and the carrier's row-cost callback. If a page still exceeds the glass, the carrier
prints one fixed ASCII line to stderr and draws no truncated review —

```text
page overflow: cancelled
```

— which is the *only* permitted degradation. Nothing is silently clipped.

## The outbound leg (M3a): UR frames as a QR carousel

Before M3a the artifact left as a receipt line and a two-line "signed" page — nothing a wallet
could scan. It now leaves as a QR carousel. Product output always uses the multipart UR shape,
including `ur:<type>/1-1/<body>` for a one-fragment artifact, and renders at the selected density
tier. Legacy/diagnostic carousels keep their single-frame-first behavior and 1 px/module renderer.

Three pieces, each in its own file:

| file | owns | never does |
|---|---|---|
| `src/carousel.rs` | how many frames there are, their order, how long each is shown | the UR wire format (forms frames it) |
| `src/qr.rs` | text -> 128x128 pixels: exact version, native module blocks, quiet zone, polarity | the QR algorithm (Nayuki's `qrcodegen-no-heap` encodes it) |
| `carrier.rs::emit` | running the carousel (dwell, cycles, the log line) | anything about framing or pixels |

**Framing** is `shlosilo::ur::ur_multipart::UrMultipartEncoder::new(type_name, bytes,
fragment_len)` + `next_frame_into(scratch, out)`: forms' own encoder, bytewords, CBOR part
wrapper and fountain codec, so the peer decodes exactly the stream it was written to decode.
Legacy carousels use `LEGACY_FRAGMENT_LEN = min(UR_ENCODE_FRAGMENT_LEN, 570)` (**570 B** on
`limits/luckyfox.toml`), keeping their 1 px/module byte-mode QR at v25 or below. LuckyFox
builds always require `SHLOSILO_LIMITS=luckyfox`; the host/tiny limits profiles are for
root/shell tests, not for this carrier. Product carousels use the generated D2/D3 mapping
below. Both buffers are caller-owned fields of `Carousel`: the device path allocates
nothing. Scratch and text are sized from
`MAX_FRAGMENT_LEN = max(UR_ENCODE_FRAGMENT_LEN, D3_FRAGMENT_LEN)`, where `D3_FRAGMENT_LEN`
is generated from the selected profile.

**One frame or a set?** For legacy/diagnostic carousels the glass decides. An artifact whose
single-frame text still encodes at 1 px/module goes out as one symbol (`ur:<type>/<body>`), and
only an artifact that cannot be drawn whole is fragmented into a fountain set. Drawing it whole
is worth it because the phone camera samples the panel at a fixed resolution: fewer pixels of
symbol means fewer sensor samples per module, so the 551-byte fixture as one 113 px symbol (v24)
measured better than the same bytes split into two 85 px ones (v17) — and the frame stream for it
is then character-identical to `flux/desktop`'s, which is how the two carriers are compared.

Product carousels always take the other branch: multipart even for one fragment, so a small
artifact is `ur:<type>/1-1/<body>`. Cake's scan page only recognizes fountain progress; the
single-frame shape leaves its `estimatedPercentComplete` at 0. Product density defaults to the
profile default (D3 in both approved profiles), and every frame in a set uses that tier's exact
QR version and native module scale.

A carousel has to be **repeatable**: a fountain encoder asked for more frames than it has
fragments keeps going with *redundancy* parts, so cycle 2 would show different text than cycle
1. `Carousel` rebuilds the encoder at the start of every pass instead, which is why the log's
frame texts match across cycles.

### QR profiles and product density tiers

QR policy is a build-time axis, separate from `SHLOSILO_LIMITS`. `qr/<name>.toml` is parsed by
the LuckyFox build script, which generates `crate::qr_generated`; runtime controls only select
among the declared D2/D3 densities and S1/S2/S3 speeds. Bare LuckyFox builds default to
`cake-d2d3` but still require `SHLOSILO_LIMITS=luckyfox`.

| profile | text mode | scheme/type case | D2 fragment | D3 fragment | defaults |
|---|---|---|---|---|---|
| `cake-d2d3` | byte | lowercase `ur:<type>/` | 99 B | 570 B | D3 / S2 |
| `alphanumeric-d2d3` | alphanumeric | uppercase `UR:<TYPE>/` | 107 B | 580 B | D3 / S2 |

Product UR carousels use `qr_controls::density_spec` and `QrFrame::encode_scaled`. The version is
exact for every frame, including the tail; there is no clamp, promotion, interpolation or
resampling.

| density | label | cake fragment | alphanumeric fragment | exact QR | px/module | modules | drawn | quiet |
|---|---|---|---|---|---|---|---|---|
| L2 | D2 | 99 B | 107 B | v10 | 2 | 57 | 114 px | 7 px |
| L3 | D3 (default) | 570 B | 580 B | v25 | 1 | 117 | 117 px | 5 px |

`product_text_mode()` controls only the finished product-frame buffer. `cake-d2d3` keeps forms'
canonical lowercase `ur:` and type text, so `encode_text` uses byte mode. `alphanumeric-d2d3`
ASCII-uppercases the completed carrier-owned frame in place, allowing QR alphanumeric mode at
the larger generated fragment sizes. Forms' wire output and reassembled payload are unchanged,
and the forms decoder round-trips both profiles byte-for-byte. Cake's pinned `bc-ur-dart` decoder
accepts uppercase `/1-1/` and multipart frames, but Cake's scan-page prefilter requires lowercase
`ur:`; that is why the Cake-targeted profile remains byte mode. Legacy carousels are always byte
mode. `next_frame` and the product dump path return the same text that is placed on the glass.

Static text exports use `encode_static_text` / `QrFrame::encode_scaled`. The helper tries the
requested density first, then only the higher tier (**D2→D3**); the first success is the effective
density, and D3 failure is returned. Text bytes are passed through unchanged: no uppercase,
no UR wrapper, and stdout remains the original text followed by `frames: 1`. Logs and fallback
feedback report the effective tier and actual QR geometry. `ProductDryRun` prints these bytes
through the headless path; board `Product` renders the same unchanged text and fallback.

The scaled product path requires at least **5 px** of lit quiet zone on every side. D2 leaves
7 px, which is less than four *modules* at 2 px/module; that is the approved product exception,
not a change to the legacy rule. `set_density` rebuilds a product carousel's encoder and frame
count on every call, including the current density, and restarts it at frame 1. Legacy carousels
reject density changes without panicking.

Speed levels map to generated dwell times: S1 = 400 ms, S2 = 120 ms, S3 = 80 ms. The product
carousel reads the selected speed for each dwell; `--dwell-ms` remains the legacy/diagnostic
and static-text timing knob.

### Product QR controls

The approved profiles start at **D3 / S2 / Density**; the carrier initializes this shared
runtime selection from the generated profile defaults. Short actions are recognized on
`Released` below the 700 ms hold threshold, never on `Pressed`; chord/hold events own and
swallow their releases. QR pages have no persistent key hints; control changes briefly
replace the QR with a full-screen transient text page.

| product screen | short K1 | short K2 | chord | long K1 | long K2 |
|---|---|---|---|---|---|
| `SignedTx` (deferred signed artifact and other product emits) | decrease | increase | Density/Speed | Home | Home |
| `ExportUr` (`crypto-account`, `crypto-hdkey`) | decrease | increase | Density/Speed | Home | Home |
| `KeyImages` (`xmr-keyimage`) | decrease | increase | Density/Speed | Home | Continue |
| `ExportText` (xpub URI / Monero JSON) | density down | density up | no-op | Home | Home |

A density change rebuilds the product carousel with `Carousel::new_product_with_density` /
`Carousel::set_density` semantics and redraws frame 1. A speed change does not rebuild the
carousel; it affects only later dwells. A mode change only selects what the short keys adjust.
For `ExportText`, a density change redraws the single static frame through the same fallback
helper; speed and mode are no-ops on the static page. Product board playback never uses the
legacy `AnyKey` or chord-dismissal exit: long K1 or K2 returns `CarouselExit::Cancel` on final
QR pages; long K2 on `KeyImages` returns `CarouselExit::Next` so the product loop keeps the
session/KI/history and scans the next leg. Product carousels settle both keys before drawing,
draining stale single-key releases and holds with a 1200 ms deadline (`CANCEL_HOLD_MS` 700 ms +
`SETTLE_KEYS_MS` 500 ms); an unsettled start returns presentation failure before any frame is
drawn. `present_export_ur` therefore reports `false`, `flush_deferred_emit` returns `None`, and
the product loop enters its error path with zero frames and an untouched panel. After a product
exit, queued events are drained without waiting for release; hold/chord releases are already
owned by the gesture state machine, so the next page cannot spend the same gesture twice. The
semantic exit is preserved and `Next` is never downgraded to `Cancel`. Legacy `settle_keys` is
unchanged. Density/speed/mode changes log the live levels and frame count.
Frame geometry is written to stdout only on the initial pass; density restarts do not repeat it.

### Transient QR feedback

After a density, speed or mode change, the panel is cleared and a fixed ASCII text page is
shown for **400 ms**; the QR is not overlaid. Density feedback is two lines, `D2`/`D3`
plus `RESCAN`; speed feedback is `S1`/`S2`/`S3`; mode feedback is `DENSITY` or `SPEED`.
`ExportText` fallback feedback reports the **effective** density that actually fit, not the
requested tier. After the feedback dwell, UR density changes redraw frame 1 of the rebuilt
set, while speed/mode changes force the next QR frame to repaint (a one-frame set repaints
the same frame). `ExportText` redraws its static QR. `None`, Home and Continue show no
feedback. The 400 ms feedback page is a **modal lockout**: the dwell does not sample keys while
feedback is displayed, and key sampling resumes only after the QR is restored. Feedback never
writes stdout or changes payload bytes.

Legacy/diagnostic carousels keep their existing `CarouselPolicy` mapping unchanged:
`xmr-keyimage` uses `Pairing`, other signed artifacts use `AnyKey`, and non-product board
static text keeps the chord-only policy. `DryRun` and `DumpFrames` remain headless and
non-interactive.

### `--qr-controls-demo`: product density geometry

`--qr-ladder` remains the legacy 1 px/module version probe. `--qr-controls-demo` is the
D2/D3 product-geometry probe for a phone recording:

```bash
adb shell "/root/shlosilo-flux-luckyfox --qr-controls-demo --wait-key"
```

It reuses `--wait-key`, `--hold-ms`, `--gap-ms` and `--cycles`. Defaults are **4000 ms** per
rung, **600 ms** of blank glass between rungs, and **2 cycles**; `--cycles 0` selects the same
two-pass diagnostic default. Start recording before pressing the key when `--wait-key` is
used. The mode prints the rung table, then one `shown: ... t_ms=...` line for every displayed
rung frame; blank cuts emit no `shown` line. Blank cuts make rung boundaries unambiguous, and
the final frame stays on the glass. It reads no request or seed and ends with
`nothing was signed`.

The payloads are capacity-filling synthetic UR-shaped labels:
`ur:crypto-psbt/1-1/D2V10-2/...` and `ur:crypto-psbt/1-1/D3V25-3/...`. Their lowercase scheme
and padding make `encode_text` select **byte mode** in both profiles. Geometry comes from the
production `qr_controls::density_spec`; maximum text length is found with
`QrFrame::encode_scaled`, not a hand-maintained capacity table. Both required rungs are emitted
or planning fails closed; a density is never silently dropped. The LuckFox skill analyzer at
`~/.hermes/skills/embedded/luckfox-pico-dev/scripts/analyze_qr_video.py` cuts the video into
scenes from frame-to-frame changes and attributes decodes by the slash-delimited tag matched by
`/([A-Z0-9]{3,12}-\d{1,3})/`. The two payload lengths remain distinct only as a second
attribution anchor. This demo validates **synthetic byte-mode density geometry and readability
only**. Product UR frames use the selected profile's text mode: `cake-d2d3` stays lowercase byte
mode, while `alphanumeric-d2d3` uppercases the finished frame and uses **alphanumeric mode**. A
passing demo therefore does not prove that the product's maximum-payload frames are readable.
Speed is a separate product-page check: operate the real QR page keys and read the S1/S2/S3 dwell
logs (400/120/80 ms); the demo's `--hold-ms` is a camera-measurement interval, not a product speed
setting.

### Legacy/diagnostic 1 px/module rule

`QrFrame::encode` and `QrFrame::encode_version` retain the original **1 px/module** behavior and
four-module quiet-zone floor. The bring-up measured a v25 (117-module) frame at 1 px/module
decoding 100% of 48 recorded frames (though only zbar could, cv2 0/48), while the same symbol
rendered at 2 px/module and resampled down decoded nothing. That historical rule is why the
legacy entry points have no scale parameter; it does not describe the product tiers above.

Positive polarity is shared by both paths. The glass is an emissive monochrome panel, so "a dark
module" means "that pixel is off": the background, the quiet zone and the light modules are
*lit*, only the dark modules are cleared. An inverted symbol is not decoded by standard scanners
— which is also why the frame fills the whole 128x128 glass with light instead of drawing a dark
card with a light square on it.

### The version is printed because legibility is not monotonic in it

The historical 1 px/module ladder was measured through a phone camera, one clip per version
(receipts: `~/works/shlosilo-acceptance/luckyfox-bringup-2026-11-29`, README 2.2.5):

| version | modules | chars | raw decode | decoder split |
|---|---|---|---|---|
| v20 | 97 | 779 | 67% | cv2 38 / zbar 3 — **both read it** |
| v22 | 105 | 910 | **0%** | both dead |
| v24 | 113 | 1062 | 64% | cv2 9 / zbar 30 |
| v25 | 117 | 1164 | 100% | zbar 48 / cv2 0 — **one decoder only** |

Product tiers avoid inferred versions altogether: D2/D3 are pinned to the generated v10/v25
geometries, and the carousel matrix rejects v22 for every frame of every outbound UR type. The
frame log still reports `version=`, `modules=` and `px=` so the actual geometry remains visible.

### Fragment cap history

The current product D3 cap is profile-defined: **570 B** for `cake-d2d3` and **580 B** for
`alphanumeric-d2d3`. The earlier 380 B and 570 B values were historical 1 px/module experiments,
not a single product density contract:

| historical fragment | frames/pass | widest frame | version |
|---|---|---|---|
| 300 B | 42 | 659 chars | v18 |
| 360 B | 35 | 779 chars | v19 |
| **380 B** | **34** | **801 chars** | **v20** |
| 400 B | 32 | 847 chars | v20 |
| 480 B | 27 | 991 chars | **v22 — the dead version** |
| 570 B | 23 | 1149 chars | v24 |

Those numbers explain why v22 is forbidden, but product fragment sizes now come from the
selected generated profile rather than from this ladder. The measured widest legal alphanumeric
D3 frame is **1228 chars** at a 65,533 B payload; `ur_frame_chars = 1248` leaves 20 chars of
headroom. Boundary tests exercise both profiles at 65,533 B and `SIGN_OUTPUT_BUF_MAX_LEN`, check
the actual frame text mode and exact generated geometry, and require the widest frame to carry a
full D3 fragment. `ur_inbound_fragment_max = 580` keeps the inbound arena at least as wide as the
largest outbound profile fragment.

### `--dump-frames`: the same artifact, headless

```bash
SHLOSILO_LIMITS=luckyfox SHLOSILO_QR_PROFILE=cake-d2d3 \
  cargo run --offline -p shlosilo-flux-luckyfox -- --dump-frames \
  --in tests/fixtures/sparrow_frames.txt --seed-hex <128 hex digits> --rows 6
```

It walks request -> review -> sign exactly like `--review` (auto-confirm, because its subject is
the artifact and not the pages), opens **no panel and no key device**, and prints the frame
texts one per line, then `frames: N`. Nothing else reaches stdout — the receipt and per-frame
geometry lines go to stderr — so the stream can be diffed against another carrier's frames on
the same request and the same seed.

`--dump-frames` is a legacy/diagnostic path: a small artifact may still use the single-frame
`ur:<type>/<body>` shape and the legacy 1 px/module renderer. The product dry-run uses
`Carousel::new_product` (the profile default density). The board product path uses
`Carousel::new_product_with_density` with `controls.density()`, the runtime selection shared by
the three product QR screens and initialized from the profile defaults. The same small artifact
is therefore emitted as `ur:<type>/1-1/<body>` and rendered at the selected product density and
text mode. Both paths print the real `version=`, `modules=` and `px=` values produced by the
renderer; this document does not maintain a hand-written copy of those measurements.

### `--dwell-ms` and `--cycles`

| flag | default | meaning |
|---|---|---|
| `--dwell-ms MS` | 120 | legacy/diagnostic and static-text frame dwell. 0 is refused (a frame no camera can catch); the ceiling is 60000. Product UR carousels use the selected S1/S2/S3 dwell instead |
| `--cycles N` | 0 | passes over the frame set. **Mode-dependent zero:** diagnostic `--qr-ladder` / `--qr-controls-demo` use their two-pass default; product/review carousels repeat until an exit gesture. Legacy uses its policy's dismissing key; product UR uses long K1/K2 Home, plus long K2 Continue on `KeyImages`. A fixed count completes without interaction |

The last frame stays on the glass when the run ends, so what the operator is left looking at is
the artifact itself rather than a status page. Legacy/diagnostic carousels print every frame line
once per pass, so a three-cycle run prints three times "frame 1/3 ... frame 3/3". Product UR
carousels print frame geometry only on their initial pass; density restarts do not repeat it.

### Memory

The carousel is a stack-resident struct in `emit`: two fixed buffers (`fragment + 512` bytes of
part-CBOR scratch and a 1408-byte frame-text buffer — 1092 B + 1408 B on the luckyfox profile)
plus, per frame, `qr::QrFrame`'s 2048-byte 1bpp frame and the encoder's two
`Version::MAX.buffer_len()` scratch arrays (3918 B each). Nothing is allocated on the heap: the
whole outbound leg runs inside the `emit` call.

## Panel facts (SSD1327, measured on this module)

- 128x128, **4 bits per pixel** => one frame is **8192 B**, 64 B per row, 2 px per byte.
- GDDRAM nibble order: **even column = low nibble, odd column = high nibble**.
- Column address is in **byte** units (`0x15`), row address in rows (`0x75`).
- Drawn **light on dark** ("positive polarity"): a lit pixel is a high nibble. An inverted
  frame is a QR no standard scanner reads, so nothing in this carrier inverts.
- 4-wire SPI, mode 0, 8 bits/word, **8 MHz**. CS is the controller's hardware CS0; DC and
  RST are the only CPU-driven pins. Frame transfer is chunked at 1024 B per ioctl.
- QR modules are blitted as **native square blocks with no interpolation**. Legacy/diagnostic
  frames use 1 px/module; product D2/D3 use 2/1 px/module at exact v10/v25. The bring-up
  measured a v25 frame at 1 px/module decoding 100% of 48 recorded frames, while resampling a
  2 px/module frame destroyed it. Anything that smooths or resamples a QR is a bug.
- Text is the bundled 6x8 face (`src/font.rs`) at 1x and 2x only; non-ASCII characters
  render as a blank cell. Row 0/127 and column 0/127 are kept dark on every text page and
  a page that lights them is reported, not drawn.

## Key mapping

K1 and K2 are plain buttons; the general page mapping is `carrier.rs::action`. The three
product UR screens use the control table above instead.

| gesture | action | why |
|---|---|---|
| K1 tap | `Prev` | back |
| K2 tap | `Next` | forward |
| both keys down within **80 ms** | `Confirm` | confirming must not be reachable by one stray press; a human two-finger press measured 31 ms apart |
| K1 held **>= 700 ms** | `Cancel` | above the measured taps (K1 433–447 ms, K2 434–587 ms) with about 110 ms margin; the earlier 1288–1717 ms deliberate holds now trigger hold; reported at the threshold, not on release |
| K2 held **>= 700 ms** | `KeyImages` QR Continue; Home on final QR pages | `K2Hold` is reported and owns the release |

A chord, K1Hold, or K2Hold owns its release, so one gesture can never produce two actions.
A chord keeps ownership through partial releases and re-presses until both keys are up.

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
`boot.img` enables it. With that in place, build a static ARM binary on the host (no board
toolchain needed):

```bash
RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" SHLOSILO_LIMITS=luckyfox \
  SHLOSILO_QR_PROFILE=cake-d2d3 \
  cargo build --offline --release -p shlosilo-flux-luckyfox \
  --target armv7-unknown-linux-musleabihf
```

Use `SHLOSILO_QR_PROFILE=alphanumeric-d2d3` only for a target whose scan page accepts uppercase
`UR:`; Cake remains on `cake-d2d3`. Declared builds select the profile by name in
`builds/<name>.toml`, and `scripts/build_declared.sh` exports it to Cargo.

### Deploy and start the normal rkaiq product

Keep the deployed binary versioned and expose it through one stable symlink. The supervisor
resolves that symlink at launch and records the resolved path, so retargeting it for a later
release does not change the identity of an already-running carrier. Stop any running supervisor
with Ctrl-C and wait for its cleanup markers before deploying a new release.

```bash
# Run from the repository root. Replace RELEASE with the release identifier.
RELEASE=20261209-rkaiq
adb shell 'mkdir -p /root/luckyfox-versions /root/luckyfox-scripts'
adb push target/armv7-unknown-linux-musleabihf/release/shlosilo-flux-luckyfox \
  "/root/luckyfox-versions/shlosilo-flux-luckyfox.$RELEASE"
adb push flux/luckyfox/scripts/product_launch.sh \
  flux/luckyfox/scripts/start_product.sh \
  flux/luckyfox/scripts/rollback_self.sh /root/luckyfox-scripts/
adb shell "chmod 755 /root/luckyfox-versions/shlosilo-flux-luckyfox.$RELEASE /root/luckyfox-scripts/*.sh"
adb shell "ln -sfn /root/luckyfox-versions/shlosilo-flux-luckyfox.$RELEASE /root/shlosilo-flux-luckyfox"
adb shell 'readlink -f /root/shlosilo-flux-luckyfox'

# Foreground supervisor: leave this adb shell running while using the product.
adb shell /root/luckyfox-scripts/start_product.sh
```

The supervisor prints startup markers to its terminal: `DAEMON_REUSED`, `DAEMON_STARTED`,
`DAEMON_PID`, `PRODUCT_PID`, `PRODUCT_EXE`, `PRODUCT_SHA` and `PRODUCT_ARGS`. On shutdown it
prints `CLEANED_PRODUCT` and `CLEANED_DAEMON`. `DAEMON_STARTED=1` means this supervisor owns
the daemon and will stop it on exit; `DAEMON_REUSED=1` means it leaves that daemon running.

In a second board shell, inspect the live identities and the append-only logs:

```bash
adb shell 'printf "product pid: "; cat /root/luckyfox-product.pid; \
  printf "product exe sidecar: "; cat /root/luckyfox-product.pid.exe; \
  pid=$(cat /root/luckyfox-product.pid); \
  printf "running product exe: "; readlink -f /proc/$pid/exe; \
  printf "running product args: "; tr "\0" " " </proc/$pid/cmdline; echo'
adb shell 'pid=$(cat /root/rkaiq_3A_server.pid); \
  printf "running rkaiq exe: "; readlink -f /proc/$pid/exe; \
  printf "running rkaiq args: "; tr "\0" " " </proc/$pid/cmdline; echo'
adb shell 'tail -n 80 /root/luckyfox-product.log'
adb shell 'tail -n 80 /root/rkaiq_3A_server.log'
```

Stop the supervisor with Ctrl-C in its adb shell and wait for the cleanup markers. A second
launcher fails immediately while `/root/luckyfox-product.lock` is held; do not bypass the lock
or kill processes by name.

### Emergency self fallback and restore

After stopping the normal supervisor, switch to the self-controlled diagnostic/emergency path:

```bash
adb shell /root/luckyfox-scripts/rollback_self.sh
```

`rollback_self.sh` stops any discovered rkaiq daemon before starting the carrier with
`--product --network monero-mainnet --ae self`. Verify the live arguments and then open the
camera scan page so the carrier logs its selected exposure owner:

```bash
adb shell 'pid=$(cat /root/luckyfox-product.pid); \
  printf "self product args: "; tr "\0" " " </proc/$pid/cmdline; echo; \
  tail -n 80 /root/luckyfox-product.log'
```

The args must contain `--ae self`, and the scan startup line must contain `ae SelfControlled`.
A stale `/root/rkaiq_3A_server.pid` may remain after rollback because the wrapper did not own
that daemon; it is harmless, and the next rkaiq launch validates or replaces it through `/proc`
discovery. To return to the normal rkaiq product path, stop the rollback supervisor with Ctrl-C,
wait for `CLEANED_PRODUCT=1`, and run:

```bash
adb shell /root/luckyfox-scripts/start_product.sh
```

### Diagnostic carrier modes

These direct invocations use the stable symlink. They are diagnostics, not the supported
product service entrypoint. First apply the
[direct diagnostic safety prerequisite](#direct-diagnostic-safety-prerequisite):

```bash
adb shell "/root/shlosilo-flux-luckyfox --identity"       # diagnostic identity page
adb shell "/root/shlosilo-flux-luckyfox --panel-test"     # white / black / checkerboard / border, 1 s each
adb shell "/root/shlosilo-flux-luckyfox --keys"           # live K1/K2 page + an event per key press (Ctrl-C)
adb shell "/root/shlosilo-flux-luckyfox --carrier-demo"   # one synthetic Page through the Carrier seam
adb push tests/fixtures/sparrow_frames.txt /root/request.ur
adb shell "/root/shlosilo-flux-luckyfox --review --in /root/request.ur --seed-hex '<128 hex digits>' --rows 6"
# aiming aid with the self controller; no rkaiq preflight in this diagnostic mode
adb shell "/root/shlosilo-flux-luckyfox --preview --ae self"
```

Exit codes: 0 ok, 1 a device was unavailable or an argument value was wrong, 2 unknown
argument or a second mode, 3 cancelled, 4 forms refused (its fixed words were drawn as the
page), 5 the flow finished without an artifact, 6 entropy was unavailable for a randomized
signing or pairing leg, 7 a review or confirmation page could not be rendered in full.
Failures print a fixed ASCII diagnostic on stderr and never panic; a carrier may emit a
preceding diagnostic before the final flow status
(`panel: /dev/spidev0.0: cannot open: No such file or directory`) — no panic path exists for a
missing bus or an unexportable pin, because both are normal on a board.

### `--preview`: aiming the camera

`--preview` is a diagnostic mode and defaults to External like Product. The command below
selects the self controller so this aiming aid can run without an rkaiq daemon; omit
`--ae self` only when the daemon preflight already passes. Apply the
[direct diagnostic safety prerequisite](#direct-diagnostic-safety-prerequisite) before running it.

```bash
adb shell "/root/shlosilo-flux-luckyfox --preview --ae self [--device /dev/video11] [--sensor /dev/v4l-subdev2] [--shots DIR]"
```

One frame per pass: the **whole** 1920x1080 frame box-averaged down to 128x72 — the same 16:9 as
the capture, 15:1 on both axes, so the picture is the field — thresholded per 8x8 block, and drawn
**centred** on the glass (rows 28..99) with a **70 % aim frame** over it and
`F{focus} Y{mean} c{clip}%` written white into its own black rows below the picture.

Three numbers here are board measurements, and each one replaced a wrong one:

* **The capture keeps the sensor's native 16:9.** Asking the ISP for a square 1296x1296 frame did
  not crop it — it *stretched* it, and the operator's first look said "the picture is stretched
  vertically": a fake viewfinder and a square QR arriving as a tall rectangle, at once. It is the
  second time this carrier has been caught by that mechanism (a 640x480 request once stretched a
  frame 1.33x vertically), so the aspect ratio is fixed and the **resolution** is the knob.
* **1920x1080 is what a square symbol needs.** A square QR is capped by the frame's short side:
  960x540 capped it at 540 px = 4.32 px/module over a v25 symbol's 125 modules, *under* the
  measured 4.4 px/module floor, i.e. unscannable however the operator aimed. 1920x1080 keeps 16:9
  and lifts the ceiling to 1080 px = 8.6 px/module, at 23.4 fps and a 2.07 MB Y plane (960x540:
  25.1 fps, 518 KB; the stretched square: 24.6 fps).
* **A cropped view lies about proportions.** The first view took the 540x540 centre square and
  fitted it to 128x112, so a QR covering 47 % of the frame's width covered 83 % of the glass —
  1.78x magnification — and two board runs went into an operator believing the symbol was big
  enough when it was not. Whole frame, one factor per axis, nothing cropped and nothing stretched.

**The aim frame**: four L-shaped corner marks (12 px arms, 1 px wide) on a centred square of 70 %
of the view's *short* side — 50 px, i.e. (39, 11) to (89, 61) in view pixels, rows 39..88 on the
glass — drawn in **inverse** (each mark pixel is flipped relative to the picture under it) so one
line is visible over a lit phone screen and over the symbol's dark modules alike. Bring the symbol
inside the frame, slight overflow allowed, and the sampler's **>= 4.4 px/module** floor is met with
margin: 50 view px is 750 capture px, and 750 over the 125 modules of a v25 symbol plus its quiet
zones is 6.0 px/module. The margin is deliberate — the sweep showed a *larger* symbol can still
fail (575, 625 and 750 px failed while 550, 600 and 650 passed), because which size samples cleanly
is a matter of phase, not of size. One rectangle instead of four corners would draw a line across
the modules the operator aims with, which is why it is corners.

The status line has rows of its own: 28 rows of black, the 72-row picture, two rows, then 8 rows of
`F…` starting at row 102. It used to be an opaque band *over* the bottom of a full-height picture,
which cost the field its last 6 %; the picture is 72 rows now, so nothing is drawn over it and the
aim frame has no band to dodge.

**The focus score is the line's first field**, and it is there because geometry is not the only way
to fail: a shutter frame measured at 8 px/module — nearly twice the 4.4 px/module floor — decoded with
**neither** zbar nor cv2, `detect()` finding no quad at all, because the lens was not focused on the
screen. The Laplacian variance of that frame was 36.7 against 151.8 for the decodable frames of the
same scene, and the 128x72 view cannot show that difference: an out-of-focus symbol still looks like
a symbol, only softer. So every frame carries a number for it —

* the mean absolute first-order gradient (`|gx| + |gy|`, forward differences) of the **raw** Y
  plane,
* over the **centre** `width/4 × height/4` — 480x270 of 1920x1080, inside the aim frame's own
  footprint, and clear of the frame's edges where the lens's barrel distortion and the screen's
  bezel live,
* sampled at a **step of 2** on both axes: 240 × 135 = 32 400 samples, integer arithmetic only.

Move the board towards and away and watch `F` peak; that distance is the focus. It is a **relative**
number and nothing else may be read into it: its baseline is the scene's own contrast (a blank wall
is ~0, a lit symbol is tens), it rises with exposure, and no threshold on it means "sharp" — only the
change *within one scene* carries information.

The line is `F{focus} Y{mean} c{clip}%`, most useful first, and it is cut from the end when the 20
cells run out: `c` goes first, then `Y`, and **`F` is never dropped** — not at any width, because a
line without it cannot answer the question the run exists for. Exposure, gain and the settle counter
left the glass: the loop owns them and an operator cannot act on them, so they live on stderr, where
a host reads them every frame.

The exposure loop moves `V4L2_CID_EXPOSURE` (1..=1624) and `V4L2_CID_ANALOGUE_GAIN`
(128..=99614) on the sub-device node. Its rules are the second design, and every one of them
comes from the first board run:

* **One error.** The mean is compared against an aim of 110 ±12; the clipped share does not issue
  commands of its own, it *lowers the aim* — 4 points per point of clipping past 8 %, floored at
  70. Two independent triggers (mean says brighten, clip says cut) is what made the first version
  fight itself.
* **Settle window.** After a write the sensor needs one to two frames to show it, so the next two
  frames are measured and drawn but **not judged**. Without that, every command was computed from
  a frame that still carried the previous one: `mean 126 → 1063`, `mean 92 → 1624`, round and
  round.
* **Knob priority.** Darken: gain first, down to 1x, then exposure. Brighten: exposure first, up
  to 1624, then gain. Gain is pure noise amplification, so it is always the knob to give up first
  and the last one to spend — the first version never lowered it and ended at `exposure=4,
  gain=60389`.
* **Step.** `knob × aim / mean`, capped at ±50 % of the current value per frame, at least one
  unit, halved when a correction reverses direction.

One line per frame goes to stderr
(`preview 0: mean=112 clip=3% aim=110 exposure=1600 gain=60000 settle=0 focus=37`) — `aim` is what
the mean was compared against, `settle` is how many frames the controller is still skipping, and
`focus` is the number the glass shows, so "settled" and "waiting for the sensor" are
distinguishable in a log and a distance sweep can be plotted off it afterwards (walk the board in
and out, watch `focus` — its peak is the focused distance).

#### Product exposure control: rkaiq by default

`--ae rkaiq` is the product default for Product, Preview and `--review --scan`. It keeps
capture, QR decode and rendering unchanged, but the carrier **never writes exposure or gain
controls from this process**; the official `/oem/usr/bin/rkaiq_3A_server` owns them. `--ae self`
selects the measured controller above and is supported only for diagnostics or emergency
rollback.

The supported product entrypoint is `flux/luckyfox/scripts/start_product.sh`. The emergency
entrypoint is `flux/luckyfox/scripts/rollback_self.sh`. Both use `product_launch.sh`, which owns
the supervised lifecycle:

- A non-blocking `flock` on `/root/luckyfox-product.lock` admits one supervisor at a time.
- Existing carrier and rkaiq processes are discovered through `/proc/<pid>/exe`, not by broad
  name kills. A live, identity-matching rkaiq daemon is reused; otherwise the wrapper starts
  `/oem/usr/bin/rkaiq_3A_server --silent` with the board library path and verifies its identity
  before launching the carrier.
- The carrier starts as `--product --network monero-mainnet` with rkaiq as the binary default.
  On exit or a handled signal, the wrapper stops the carrier and stops the rkaiq daemon only if
  it started that daemon. `rollback_self.sh` instead stops discovered rkaiq daemons before
  starting `--ae self`.
- Cleanup is bound to the launch-time resolved executable and process start time. A recycled
  PID or a retargeted `/root/shlosilo-flux-luckyfox` symlink therefore cannot redirect a stop
  to a different process.
- `/root/luckyfox-product.pid` and `/root/rkaiq_3A_server.pid` contain numeric PIDs.
  `/root/luckyfox-product.pid.exe` records the carrier's resolved executable path. The product
  pidfile and sidecar are removed after normal carrier exit or successful cleanup, and retained
  on failed cleanup. The daemon pidfile is removed only when this wrapper started and owns that
  daemon; rollback may leave a stale daemon pidfile, which the next rkaiq launch validates or
  replaces through `/proc` discovery. `/root/luckyfox-product.log` and
  `/root/rkaiq_3A_server.log` are append-only across launches.

External mode fails closed. Before opening the camera in External Product, Preview or
`--review --scan`, the carrier reads `/root/rkaiq_3A_server.pid` and requires the matching
`/proc/<pid>/exe` to resolve to `/oem/usr/bin/rkaiq_3A_server`. A missing or malformed pidfile,
a dead/stale PID, or a live PID running the wrong executable is a startup error (`rkaiq: ...`
on stderr, exit 1); the carrier does not continue with the last sensor settings. `--ae self`
bypasses this rkaiq preflight. Direct carrier invocation in External mode is diagnostic and is
safe only after that preflight passes; use the wrapper for normal product operation.

The real-target QR A/B on 2026-12-09 decoded the same 506-byte `ur:xmr-output` with the
product's own `rxing` reader. The self-controlled frame at `exposure=1624 / gain=459` did
**not** decode; manual `gain=128` decoded at four exposure settings; rkaiq converged to
`exposure=408 / gain=374` and decoded. The QR was fully visible at an 8–10 degree tilt, so the
limiting factor was the self-controlled gain/highlight handling, not the angle. In the
product-mode follow-up, with the operator holding the same position and angle, the first
`qr=ok` arrived **158 ms** after scan start and the decode took **104 ms**. The screen then
showed `wrong qr`, the product stage's semantic rejection of the UR type rather than a decode
failure. The self-controlled build could not decode this target at the same angle.

The accepted mainnet flow followed on 2026-12-09: the known public TEST2 test seed (no seed
material is reproduced here) produced a 13-frame unsigned request, review completed, and the
carrier emitted a **6730 B signed artifact in 12 frames**. Feather broadcast it; the transaction
was accepted in **block 3823593** with **6 confirmations at observation** and a **0.0306 XMR**
fee. Txid:
`49e3cb32083ff0a819e4411aa714cc60da173fe59a3b9914ce894d74546e9f1a`.

#### The shutter: a short press saves the frame on the glass

| gesture | what happens | why |
|---|---|---|
| **K1 or K2 tap** (under 700 ms) | diagnostic `--preview` writes the current frame's **bare Y plane** to the next slot and shows `shot N ok` for two seconds | the measured 433–587 ms taps remain shots with about 110 ms margin |
| **K1 held >= 700 ms** | diagnostic `--preview` ends (exit 0) | unified with product and review pages; the earlier 1288–1717 ms deliberate holds now trigger hold |
| **K2 held >= 700 ms** | complete no-op: `K2Hold` is ignored and its release is swallowed | diagnostic preview deliberately ignores it; product QR pages use it for `KeyImages` Continue or final-page Home |
| **both keys within 80 ms** | diagnostic `--preview` ends (exit 0) | a two-finger press is what it takes to reach the chord window, so a stray touch cannot |

This shutter table belongs only to diagnostic `--preview`. Product's scan preview has no
short-press action; its footer is only `HOLD K1=HOME`, so the 700 ms change does not introduce a
short-press/stall interaction there.

The diagnostic shutter still has a real boundary risk: writing the 2.07 MB Y plane plus flush has
stalled the preview loop by about 300 ms. A physical 433–587 ms tap can therefore be sampled as
733–887 ms, crossing the unified 700 ms threshold. K1 can exit, and K2's shot can be swallowed by
`K2Hold`. The host boundary regression records this case; it does **not** eliminate the risk.
Real-device A/B verification is still required.

The files are a ring of eight under `--shots` (default `/root/lfx-bringup/shots`, created if it is
missing): `shutter_0000.raw` … `shutter_0007.raw`, each exactly `width * height` bytes — 2,073,600
at the default 1920x1080 capture — with **no header and no chroma plane**, so a host can `dd` or
`ffmpeg` one straight off the board (`ffmpeg -f rawvideo -pix_fmt gray -s 1920x1080 -i
shutter_0003.raw shot.png`). The ninth press overwrites slot 0: a ring on the rootfs rather than an
archive, and deliberately not `/tmp`, whose 16 MiB tmpfs is 99 % filled by these eight files alone.
The name carries no geometry — the byte count is on the receipt line:

```text
shutter: 3 -> /root/lfx-bringup/shots/shutter_0003.raw (2073600 B)
shutter: 3 failed: No space left on device (os error 28)
```

Both feedbacks are required. The glass shows `shot N ok` / `shot N err` in the status line's own
rows for two seconds (the picture is never covered), and stderr gets one line per press with the
full path and the real byte count. **A failure is visible and changes nothing else**: the slot
number does not advance, the file that slot already held is left alone, and the next press retries
the same slot — because the write goes through `<name>.raw.part` and is renamed into place only
after every byte and the flush are in. The one behaviour an operator must never get is a receipt
for a frame that was not saved.

The picture is a **contrast** view: a frame with nothing in it (lens cap, blank wall) marks
nothing and shows a blank lit screen. That is the binarizer working, not a dead camera — the `Y`
number on the glass is what says how bright the frame actually is.

## Current limitations

Camera QR decode, fountain reassembly, the default product loop and real account exports exist.
The carrier's per-request entropy source is wired: board builds read only `/dev/hwrng`, host builds
read only `/dev/urandom`, and no root is cached across requests. What remains open is:

- **Fountain redundancy in the carousel**: `frames()` is `encoder.fragment_count()`, i.e. the
  source fragments only, and each pass rebuilds the encoder. A frame the peer misses costs a
  wait for the next pass; a frame that is *systematically* unreadable is not recoverable at all.
  Redundancy parts are the fix (reuse one encoder across passes instead of rebuilding it), and
  that is a deliberate open decision rather than an oversight.
- **Peer acknowledgement and scan progress**: the carousel runs a fixed number of passes and
  then stops (`--cycles`, or its dismissal gesture when it is 0). There is no per-frame retry,
  no progress display and no "the peer has the artifact" acknowledgement — the protocol for
  that is the peer's.
- **Persistence**: no wallet, settings store or seed is kept on flash. The product session is
  in memory and the seed comes from a scanned plate (or `--seed-hex` in diagnostic review mode).
  The carrier writes no files in Product mode; `--preview` writes the ring of eight shutter
  frames (`--shots`), and `--capture-frame` appends raw frames. The product supervisor separately
  owns the append-only logs, numeric pidfiles and product executable sidecar described above.
- **Diagnostic one-shot modes**: `--review` handles one request and `--dump-pages` /
  `--dump-frames` handle one recording; they do not run the interactive product loop. The
  default no-argument mode is that loop, and `--carrier-demo` remains a synthetic seam check.
