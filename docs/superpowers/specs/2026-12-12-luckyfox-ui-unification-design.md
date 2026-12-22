# LuckyFox UI unification design (#117)

- Date: 2026-12-12
- Status: implemented and accepted (2026-12-14); fast-forwarded to main at `e76e0756`
- Scope: LuckyFox product UI only
- Related: pool #117, QR plan #122, shell plan #121

> **Revision 2026-12-14:** Unified review now uses physical-row pagination, repeats the chain
> title on every page, and prints no details pointer. Sections 3.2–3.4 and 4.1 supersede the
> earlier six-line/pointer/title-only-on-page-1 rules. Frozen interfaces:
> `2026-12-14-luckyfox-review-pagination-interface.md`.
>
> **Completion 2026-12-14:** #117 is implemented and accepted on LuckyFox. Final implementation
> commit `e76e07561075c703494d280a1815684f6ec011ee` was fast-forwarded into `main` and pushed.
> Local gates passed 49/49, four-package tests passed 2066, the clean armv7/host build passed,
> and BTC/ETH/XMR visual acceptance passed. The branch push did not trigger CI; main integration
> started CI run `49302345853` for `e76e0756`. The Task 11 documentation closure is a separate
> docs-only commit.

## 1. Goal

Unify LuckyFox's product pages without changing signing, review semantics, zeroization, or QR payload bytes:

1. EXPORT lists every supported format on one page with an inverse-video selection row.
2. BTC, XMR, and ETH review pages share one summary-first information architecture.
3. Page titles are the chain names `BITCOIN`, `MONERO`, and `ETHEREUM`, repeated on every review page.
4. Fixed UI text is uppercase; case-sensitive values such as addresses keep their exact case.
5. Key hints live in a shared bottom footer.

## 2. Non-goals

- QR density/speed controls and the new EXPORT QR keymap belong to #122.
- The shell / OS / hardware extraction belongs to #121.
- ForgeBox and pico2 visual redesign are out of scope.
- No change to transaction construction, signing, review flags, session lifetime, or zeroization.
- No restoration of the removed `crypto-multi-accounts` format. The current catalogue has five entries.

## 3. Approved visual direction

### 3.1 EXPORT list

One page, five full labels, selected row inverted:

```text
EXPORT
UR:CRYPTO-ACCOUNT
BITCOIN XPUB (CAKE)
UR:CRYPTO-HDKEY
JSON: MONERO (FEATHER)
JSON: MONERO (CAKE)
```

Footer:

```text
K1/K2 MOVE  BOTH OK
HOLD K1 HOME
```

`BITCOIN XPUB (CAKE)` replaces `BITCOIN:?XPUB=&LABEL=`. The underlying payload remains
`bitcoin:?xpub=<BIP-84 account xpub>&label=<name>`. This exact QR URI is a Cake/Cupcake
restore convention; `xpub` is not a standard BIP-21/BIP-321 query key. No second wallet
implementation was found, so the consumer name stays explicit.

### 3.2 Review summary page

All chains use the same reading order:

1. chain title;
2. chain/network or transaction scale;
3. amount and fee/max-cost;
4. destination;
5. continuation is communicated only by the footer's `n/m`; no pointer line is printed.

Approved examples:

```text
BITCOIN
IN 1 / OUT 2
SEND 1000 SATS
FEE >= 70 SATS
TO:
tb1q0s9...v6kr9fm
CHANGE 650087 SATS
```

LuckyFox Unified paginates by actual wrapped rows. The repeated 2x chain title consumes one of the eleven vertical slots, leaving ten body rows per page. The shell extracts the title from the Unified view, paginates only the body lines with the carrier's row-cost function, and preserves the view's glue mask. `--rows 6` remains the supported LuckyFox Unified profile selector; it is not the physical row budget.

```text
MONERO
IN 1 / OUT 1
SEND 0.001 XMR
FEE 0.00003042 XMR
TO:
86C7b6M59hbWd5HAd
rSXidGFnJFi4ECq55z
...
```

```text
ETHEREUM
CHAIN 1 ETHEREUM MAINNET
CALL 1
VALUE 999 WEI
MAX COST
42000000000999 WEI
TO:
0x2222222222222222
22222222222222222222
```

Rules:

- Title is exactly the chain name, never `ETH SEND`, `XMR SEND`, or `ETH SEND REQUEST`.
- ETH chain names are uppercase. Unknown chain ids remain numeric and are not guessed.
- BTC/XMR keep their existing `IN n / OUT n` scale line.
- BTC summary aggregates foreign outputs into `SEND`, shows the first foreign destination after `TO:`, and leaves additional destinations to the details pages. The `IN n / OUT n` scale line preserves the complete output count. Change is aggregated as `CHANGE`; own-receive and unclassified outputs remain explicit rather than being silently folded into either total.
- Unified and Legacy details itemize every accepted output, up to the global two-output cap. Requests with more than two outputs are refused with `BufferTooSmall` before rendering; P0 adds no pagination, and `MANY_OUTPUTS` is legacy reserved rather than emitted.
- ETH sends use `CALL 1` for one top-level transaction call; contract creation uses `DEPLOY 1`.
- ETH value uses `VALUE`; the authorized ceiling uses `MAX COST`.
- EIP-712 keeps Legacy's semantic line order and count. Unified starts with `ETHEREUM`,
  `TYPE <primary>`, `DOMAIN`, then the domain slots in canonical order (`NAME`, `VERSION`,
  `CHAIN`, `VERIFYING CONTRACT`, `SALT`) and the message fields. `TYPE` has the same width as
  Legacy's `SIGN`; `ETHEREUM` is shorter than `ETH TYPED DATA`; fixed labels are uppercase and
  payload-controlled type/field/value case is preserved. No EIP-712 pointer is added; the shared
  footer's `n/m` is the only continuation cue.
- Addresses are rendered canonically and preserve their case.
- Unified prints no `DETAILS ON PAGE 2`, `DETAILS FOLLOW`, or `+N MORE IN DETAILS` line. The footer's `n/m` is the only continuation cue; `IN n / OUT n` retains the output count. EIP-712 likewise adds no pointer.

### 3.3 Details pages

The summary page carries only the facts needed for the first confirmation. Every page repeats the same chain title; chain-specific detail moves to following pages:

- BTC: fee rate, locktime domain/value, RBF state, per-output breakdown, risk lines.
- XMR: subaddress/account facts and any additional transfer details that do not fit the summary.
- ETH: gas limit, max fee, priority fee, calldata size, decoded call, selector, typed-data fields.

EIP-712 keeps its domain slots in Legacy order before the message fields; physical-row pagination, not a pointer or a reordered details tail, separates the first confirmation from later pages.

The standard four-domain-slot ERC-2612 permit now fits LuckyFox Unified in two pages with body row counts `[9, 9]`; the old fixed-six-line `[7, 12]` shared limit is superseded. The compact-domain permit remains a green carrier fixture with body rows `[10, 6]`. Capacity tests must pin the new physical-row contract and re-mevaluate every former overflow fixture; a document that still exceeds ten body rows on a page must fail closed.

Risk lines remain ahead of amount/destination content. No risk flag may be dropped.

### 3.4 Footer

LuckyFox product pages use a two-row footer:

- row 1: contextual actions (`K1 BACK K2 NEXT`, `K1 BACK BOTH SIGN`, `K1/K2 MOVE BOTH OK`,
  `K1 EXPORT K2 CAMERA`);
- row 2: `HOLD K1 HOME` where long-press K1 is valid.

For multi-page Unified review, row 1 keeps the full contextual action text and row 2 combines
`HOLD K1 HOME` with the right-aligned `n/m` indicator. Single-page and non-review pages keep
their existing footer layout. An empty Unified review view is rejected before pagination,
drawing, or signing.

The total wrapped-row budget is 11. Unified review uses an explicit 2x title on every page, leaving ten body rows; non-review pages without an explicit title keep the existing optional-title behavior. Later review pages never promote a short body label such as `TO:` or `DATA: NONE` into a title. Layout and pagination tests must prove that long addresses and existing review fixtures fit without overlap or clipped text.

The current EXPORT QR dismissal behavior remains unchanged in #117: two-key chord dismisses,
single key is ignored, long K1 cancels. #122 replaces this keymap later.

## 4. Architecture decisions

### 4.1 Review style is a forms presentation option

`forms::business::review` remains the only owner of review semantics. Add a presentation
style selector with two variants:

- `Legacy`: current byte-for-byte output, used by the C ABI and ForgeBox;
- `Unified`: the summary-first LuckyFox layout.

LuckyFox calls `Unified`; ForgeBox and existing C ABI callers keep `Legacy`. No C ABI signature changes are required. The style selector may choose labels/order but may not change parsed values or refusal behavior. `UNKNOWN_SCRIPT`, `SIGHASH_UNSAFE`, and `MANY_OUTPUTS` are legacy reserved and are not emitted: unsupported output scripts and input sighash declarations fail closed with `EncodingInvalidFormat`, and requests above the two-output review cap fail with `BufferTooSmall`, before either style renders. Glue relationships are presentation-specific but must keep each label/value pair together. Unified EIP-712 preserves Legacy's exact semantic line order and count; only the title, fixed-label case, and the `TYPE` label change. `TYPE` has the same width as Legacy's `SIGN`, and `ETHEREUM` is shorter than `ETH TYPED DATA`. Legacy output remains byte-identical. LuckyFox Unified then paginates the preserved body sequence by actual wrapped rows with a repeated explicit title, so page boundaries may differ from Legacy and short-line documents use the glass more fully. Unified retains the `DOMAIN` header and adds no pointer; the footer's `n/m` supplies navigation. Normal-size documents keep the itemized layout; no compact field renderer is needed.

### 4.2 Export label is shared

`ExportFormat::screen_label` and `screen_label_cstr` change the Bitcoin row to
`BITCOIN XPUB (CAKE)`. This is a shared screen label, so ForgeBox inherits the clearer text;
the wire payload is unchanged.

### 4.3 Footer belongs to LuckyFox layout

Add a small pure footer model in `flux/luckyfox` and teach `layout::compose` to reserve two
footer rows. The model owns contextual action text and home-hint visibility. Drawing remains
in the carrier; no panel-specific logic enters forms.

## 5. Acceptance criteria

1. EXPORT shows all five labels on one page; the selected row is inverse video; K1/K2 clamp at
   the ends according to the existing selection policy; BOTH selects; long K1 returns home.
2. BTC/XMR/ETH review summaries match the approved order and titles; every review page repeats the chain title.
3. Fixed labels, units, and chain names are uppercase; addresses and other case-sensitive values are unchanged.
4. Details pagination preserves every existing review fact and risk flag; Unified prints no details pointer.
5. Two-row footer does not overlap body text; long-address fixtures paginate correctly.
6. Legacy review output remains byte-for-byte unchanged for C ABI / ForgeBox.
7. EXPORT payload bytes, signing output, session lifetime, and zeroization are unchanged.
8. The real BTC/ETH/XMR fixtures render in two pages each under Unified physical-row pagination; the standard four-domain permit renders in two pages with body rows `[9, 9]`; genuine over-budget pages still fail closed.
9. Host tests, product dry-run snapshots, full gate batch, CI, and LuckyFox visual regression pass.
