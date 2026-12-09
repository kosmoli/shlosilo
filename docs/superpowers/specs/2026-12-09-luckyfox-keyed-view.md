# LuckyFox explicit keyed XMR view

Status: approved direction; interface frozen for implementation

## Problem

`flux/shell` calls `sign_reviewed_ws`, which delegates to `sign_with_entropy_ws` and hard-codes `TailView::CAKE`. LuckyFox therefore has only the indexed XMR exit. Scanning a wallet2 unsigned container that relies on leg-3 `new_transfers` without first pairing refuses with `KeyImageRecordMissing`, even though forms now fills the keyed tail from leg-3.

ForgeBox already has an explicit `g_wire_view` selector. LuckyFox needs the same product capability without importing ForgeBox's C state machine.

## Decisions

### D1 — neutral shell selector

`flux/shell` owns a neutral selector; carriers do not construct `TailView` themselves.

```rust
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WireView {
    #[default]
    Indexed,
    Keyed,
}

impl WireView {
    pub fn tail_view(self) -> Result<TailView, ShlosiloError>;
}
```

`Indexed` maps through `profile::tail_view(ProfileId::CakeCupcake)`; `Keyed` maps through `ProfileId::Keystone`. The latter returns `FeatureNotImplemented` when forms is built without `profile-keystone`. LuckyFox enables that feature; the shell's default build remains Cake-only.

### D2 — reviewed signing accepts an explicit view

Forms adds:

```rust
pub fn sign_reviewed_ws_views(
    tail: TailView,
    sign_input: SignInput<'_>,
    type_tag: UrTypeTag,
    ur_payload: &[u8],
    reviewed: ReviewedDigest,
    ki_records: &[WalletKiRecord],
    entropy: &[u8],
    ws: Option<&mut SignWs<'_>>,
    scratch: Option<&mut [u8]>,
    output_buf: &mut [u8],
) -> Result<usize>
```

It verifies the reviewed digest first, then calls `sign_with_entropy_ws_views` unchanged. `sign_reviewed_ws` remains the compatibility entry and delegates with `TailView::CAKE`.

### D3 — shell config carries the selector

`ShellConfig` gains `pub wire_view: WireView`. Every constructor defaults to `WireView::Indexed`, preserving existing behavior.

For XMR review-gated requests the shell resolves the selected tail and validates any bound session profile before parsing or drawing review. Seed keys and unbound sessions may use either view. BTC/ETH ignore the selector and continue through the same signing path.

Pairing legs remain Cake-shaped. They continue to validate `TailView::CAKE`; keyed mode does not forbid pairing, and retained records remain valid input to the keyed union.

### D4 — LuckyFox CLI and product UI

LuckyFox enables `shlosilo/profile-keystone`.

`--wire-view indexed|keyed` sets the initial selector for product, review, dump-pages and dump-frames modes. Default is `indexed`.

The product MAIN page shows the current selector and the toggle gesture:

- Indexed: `WIRE INDEXED`
- Keyed: `WIRE KEYED`
- Both lines are followed by `BOTH=WIRE`

The two-key chord on MAIN toggles the selector. K1 export, K2 camera, K1 hold and every scan/review/carousel mapping stay unchanged. The selection is runtime-only; reboot returns to the CLI/default value. There is no auto-detection from UR type or fragment shape.

The product dry-run grammar gains `input wire`, mapped to the same toggle action, so the production loop can be tested without hardware.

### D5 — evidence layers

A board `--dump-frames --wire-view keyed` run proves the production signing path on real hardware, but not camera/key/UI product flow. Full acceptance still requires the operator to scan the seed plate and request, confirm review, copy the signed QR, and obtain wallet acceptance/txid on each carrier.

## Non-goals

- No persistent setting across reboot.
- No automatic wallet/dialect detection.
- No change to ForgeBox's selector or C ABI.
- No change to review page semantics or forms' keyed fill policy.
- No new third-party crate in flux.

## Acceptance

- Forms reviewed+view tests prove digest-before-workspace ordering and keyed output.
- Shell tests prove keyed no-pairing signing, bound-profile mismatch refusal, and indexed default behavior.
- LuckyFox tests prove CLI parsing, MAIN chord mapping, exact page text, dry-run toggle parsing, and a production dry-run keyed sign.
- Existing 47-gate batch remains green.
- Clean LuckyFox artifact contains the keyed path and passes real-board headless and product-flow acceptance.
