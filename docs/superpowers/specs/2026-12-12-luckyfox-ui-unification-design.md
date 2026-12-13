# LuckyFox UI unification design (#117)

- Date: 2026-12-12
- Status: approved; implementation in progress (Tasks 0–9 and 9.5 complete, Task 9.6 active)
- Scope: LuckyFox product UI only
- Related: pool #117, QR plan #122, shell plan #121

## 1. Goal

Unify LuckyFox's product pages without changing signing, review semantics, zeroization, or QR payload bytes:

1. EXPORT lists every supported format on one page with an inverse-video selection row.
2. BTC, XMR, and ETH review pages share one summary-first information architecture.
3. Page titles are the chain names `BITCOIN`, `MONERO`, and `ETHEREUM`.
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
5. a pointer to chain-specific details when more than one page is required.

Approved examples:

```text
BITCOIN
IN 1 / OUT 2
SEND 1000 SATS
FEE >= 70 SATS
TO:
tb1q0s9...v6kr9fm
CHANGE 650087 SATS
DETAILS FOLLOW
```

LuckyFox currently paginates at six review lines per page. `DETAILS ON PAGE 2` is reserved for summaries of exactly six semantic lines that also fit the eleven physical rows, under the supported LuckyFox Unified contract `rows_per_page == 6`; the shell rejects Unified with any other row budget. Shorter summaries use `DETAILS FOLLOW` because details would otherwise begin on page one.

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
DETAILS FOLLOW
```

Rules:

- Title is exactly the chain name, never `ETH SEND`, `XMR SEND`, or `ETH SEND REQUEST`.
- ETH chain names are uppercase. Unknown chain ids remain numeric and are not guessed.
- BTC/XMR keep their existing `IN n / OUT n` scale line.
- BTC summary aggregates foreign outputs into `SEND`, shows the first foreign destination after `TO:`, and points any additional destinations to the details page. Change is aggregated as `CHANGE`; own-receive and unclassified outputs remain explicit rather than being silently folded into either total.
- Unified details itemize up to four outputs. Legacy keeps its historical two-output/four-line detail window; outputs beyond four remain covered by `WARN: OUTPUTS NOT LISTED`. The `+N MORE IN DETAILS` count includes only additional foreign outputs actually itemized in that four-output window.
- ETH sends use `CALL 1` for one top-level transaction call; contract creation uses `DEPLOY 1`.
- ETH value uses `VALUE`; the authorized ceiling uses `MAX COST`.
- EIP-712 keeps its specialized semantic fields. Its first page is `ETHEREUM`,
  `SIGN TYPED DATA`, `CHAIN`, `VERIFYING CONTRACT`, `TYPE`, followed by the top-level
  fields; remaining fields move to details pages. Domain name/version/salt move to details
  under uppercase slot labels `NAME`/`VERSION`/`SALT`, matching Legacy's byte lengths
  so line-width refusals stay identical. It uses the same uppercase fixed labels and shared footer.
- Addresses are rendered canonically and preserve their case.
- Canonical single-page summaries use `DETAILS ON PAGE 2` only when the pointer-free summary has five semantic lines and the pointer fits the eleven-row physical budget. Shorter pointer-free summaries use `DETAILS FOLLOW`. A six-line pointer-free summary already fills the page and needs no pointer; longer EIP-712 field summaries also omit it because pagination itself continues. The UI must not print a false page number.

### 3.3 Details pages

The summary page carries only the facts needed for the first confirmation. Chain-specific
detail moves to following pages:

- BTC: fee rate, locktime domain/value, RBF state, per-output breakdown, risk lines.
- XMR: subaddress/account facts and any additional transfer details that do not fit the summary.
- ETH: gas limit, max fee, priority fee, calldata size, decoded call, selector, typed-data fields.

Risk lines remain ahead of amount/destination content. No risk flag may be dropped.

### 3.4 Footer

LuckyFox product pages use a two-row footer:

- row 1: contextual actions (`K1 BACK K2 NEXT`, `K1 BACK BOTH SIGN`, `K1/K2 MOVE BOTH OK`,
  `K1 EXPORT K2 CAMERA`);
- row 2: `HOLD K1 HOME` where long-press K1 is valid.

The total wrapped-row budget becomes 11, including the optional 2x title row. Layout and pagination tests must prove that long addresses and existing review fixtures still fit without overlap or clipped text.

The current EXPORT QR dismissal behavior remains unchanged in #117: two-key chord dismisses,
single key is ignored, long K1 cancels. #122 replaces this keymap later.

## 4. Architecture decisions

### 4.1 Review style is a forms presentation option

`forms::business::review` remains the only owner of review semantics. Add a presentation
style selector with two variants:

- `Legacy`: current byte-for-byte output, used by the C ABI and ForgeBox;
- `Unified`: the summary-first LuckyFox layout.

LuckyFox calls `Unified`; ForgeBox and existing C ABI callers keep `Legacy`. No C ABI signature
changes are required. The style selector may choose labels/order and may add summary-only flags
such as `UNKNOWN_SCRIPT`; it may not change parsed values or refusal behavior. Glue relationships
are presentation-specific but must keep each label/value pair together. Unified EIP-712 keeps the
`SIGN TYPED DATA` action line and omits only the redundant `DOMAIN` details header. It labels the
primary type `TYPE`, exactly the same width as Legacy's `SIGN`, so that line wraps identically.
The removed `DOMAIN` line balances the added `SIGN TYPED DATA` line; the shared field/detail
rendering and identical primary-line width preserve per-page semantic and physical row parity
with Legacy. Multi-page summaries omit the pointer. Single-page summaries may add a pointer only
under the exact-six / short-summary rule and must still fit the page budget. Normal-size documents
keep the itemized layout; no compact field renderer is needed.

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
2. BTC/XMR/ETH review summaries match the approved order and titles.
3. Fixed labels, units, and chain names are uppercase; addresses and other case-sensitive values
   are unchanged.
4. Details pagination preserves every existing review fact and risk flag.
5. Two-row footer does not overlap body text; long-address fixtures paginate correctly.
6. Legacy review output remains byte-for-byte unchanged for C ABI / ForgeBox.
7. EXPORT payload bytes, signing output, session lifetime, and zeroization are unchanged.
8. Host tests, product dry-run snapshots, full gate batch, CI, and LuckyFox visual regression pass.
