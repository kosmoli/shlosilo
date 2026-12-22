# LuckyFox UI unification implementation plan (#117)

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** Implement the approved LuckyFox product UI: one-page EXPORT selection, summary-first BTC/XMR/ETH review pages, per-page chain-name titles, uppercase fixed text, a shared two-row footer, and physical-row Unified pagination without details pointers, without changing signing or QR payload bytes.

**Architecture:** Keep review semantics in `forms`; add a `Legacy`/`Unified` presentation style and have LuckyFox select `Unified` through `ShellConfig`. Unified extracts the chain title into `Page.title`, paginates body lines with a carrier-supplied `ReviewLayout` row-cost function, and reserves ten body rows under the repeated title. Legacy keeps the existing line pagination and byte output. Keep the export catalogue in forms, add a LuckyFox-only selection renderer, and reserve two footer rows in LuckyFox layout. ForgeBox and the C ABI stay on `Legacy`.

**Tech Stack:** Rust `no_std`, heapless buffers, existing `flux/shell` page model, LuckyFox SSD1327 panel driver, cargo tests, product dry-run, full gate batch, CI, and manual LuckyFox visual regression.

**Design source:** `docs/superpowers/specs/2026-12-12-luckyfox-ui-unification-design.md`

**Frozen interfaces:** `docs/superpowers/specs/2026-12-14-luckyfox-review-pagination-interface.md`

> **Revision 2026-12-14:** Task 10.5 adds physical-row Unified pagination, repeats the chain title on every page, and removes Unified details pointers. It supersedes the pointer and fixed-six-line rules in Tasks 6–8 and the old standard-permit overflow expectation.
>
> **Completion 2026-12-14:** Tasks 0–11 are closed. Final implementation commit
> `e76e07561075c703494d280a1815684f6ec011ee` was fast-forwarded into `main` and pushed.
> Gate HEAD remains `e76e0756`; the Task 11 repository documentation update is a separate
> docs-only commit. Local gates passed 49/49, four-package tests passed 2066, the clean
> armv7/host build passed, and BTC/ETH/XMR visual acceptance passed. The branch push did not
> trigger CI; main integration started run `49302345853` for `e76e0756`. Final CI result and
> docs HEAD are recorded in the vault implementation record.

---

## Task 0: Create an isolated implementation worktree

**Objective:** Start from the approved design commit without inheriting the noisy main tree.

**Files:** none in the repository; worktree metadata only.

**Step 1: Create the worktree**

```bash
cd ~/works/shlosilo-poc4
git fetch origin main
git worktree add -b feat/luckyfox-ui-unification-117 \
  ~/works/shlosilo-poc4-ui-117-20261212 1e029ad
```

**Step 2: Verify the base**

```bash
cd ~/works/shlosilo-poc4-ui-117-20261212
git rev-parse HEAD
git status --short
```

Expected: HEAD is `1e029adc6758e9bd6a2a4ed6f7e084deb4467e4b`; status is empty.

**Step 3: Copy the approved spec into the worktree plan set**

The plan is committed on `main`; no copy is needed. Record the worktree path in the active vault plan.

---

## Task 1: Rename the Cake Bitcoin export label

**Objective:** Replace the raw URI label with the approved readable label while leaving payload bytes unchanged.

**Files:**
- Modify: `forms/ur/codec/account_text.rs:222-245`
- Modify: `forms/business/export_format.rs:454-461`
- Modify: `flux/luckyfox/src/export.rs:131-149`
- Test: `forms/ur/codec/account_text.rs:249-310`
- Test: `forms/business/export_format.rs:454-461`
- Test: `flux/luckyfox/src/export.rs:131-149`

**Step 1: Write the failing test**

Add to `label_tests`:

```rust
#[test]
fn bitcoin_xpub_label_names_the_cake_restore_shape() {
    assert_eq!(
        ExportFormat::BitcoinXpubUri.screen_label(),
        "BITCOIN XPUB (CAKE)"
    );
    assert_eq!(
        ExportFormat::BitcoinXpubUri
            .screen_label_cstr()
            .to_str()
            .expect("ascii"),
        "BITCOIN XPUB (CAKE)"
    );
}
```

Change the existing listing assertion from `BITCOIN:?XPUB=&LABEL=` to `BITCOIN XPUB (CAKE)`. Update the same old expectation in `forms/business/export_format.rs::five_labels_in_listing_order` and `flux/luckyfox/src/export.rs::export_list_matches_forms_labels_and_count`.

**Step 2: Run the test and verify failure**

```bash
cargo test --offline --release -p shlosilo ur::codec::account_text::label_tests
```

Expected: FAIL on the old label.

**Step 3: Implement the minimal change**

Change both `screen_label` and `screen_label_cstr` for `BitcoinXpubUri` to `BITCOIN XPUB (CAKE)`. Do not touch `btc_xpub_uri`.

**Step 4: Run the label, listing, and payload tests**

```bash
cargo test --offline --release -p shlosilo ur::codec::account_text --lib
cargo test --offline --release -p shlosilo --lib five_labels_in_listing_order
cargo test --offline --release -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox export_list_matches_forms_labels_and_count
```

Expected: PASS, including `uppercase_screen_labels_do_not_change_export_payload_bytes`. The two listing tests must be run explicitly because they pin the shared label outside `account_text.rs`.

**Step 5: Commit**

```bash
git add forms/ur/codec/account_text.rs forms/business/export_format.rs \
  flux/luckyfox/src/export.rs
git commit -m "fix(export): name the Cake Bitcoin restore row"
```

---

## Task 2: Put every export format on one page

**Objective:** Build the EXPORT body from the full five-entry catalogue and keep the cursor as selection state, not pagination.

**Files:**
- Modify: `flux/luckyfox/src/main.rs:1674-1703`
- Test: `flux/luckyfox/src/main.rs` UI unit tests
- Test: `flux/luckyfox/tests/product_dry_run.rs`

**Step 1: Write the failing test**

Add a unit test near the existing export tests:

```rust
#[test]
fn export_list_shows_all_five_formats_on_one_page() {
    let page = export_list_page(0).expect("valid export selection");
    assert_eq!(page.page().page, 1);
    assert_eq!(page.page().pages, 1);
    assert_eq!(
        page.page().lines,
        &[
            "EXPORT",
            "UR:CRYPTO-ACCOUNT",
            "BITCOIN XPUB (CAKE)",
            "UR:CRYPTO-HDKEY",
            "JSON: MONERO (FEATHER)",
            "JSON: MONERO (CAKE)",
        ]
    );
}
```

Add a product dry-run assertion that the EXPORT receipt contains one `PAGE 1/1` block and all five labels.

**Step 2: Run the test and verify failure**

```bash
cargo test --offline --release -p shlosilo-flux-luckyfox export_list_shows_all_five_formats_on_one_page
```

Expected: FAIL because the current page has four lines and five pages.

**Step 3: Implement the minimal change**

Replace the four-line array with a six-line page:

```rust
struct ExportListPage {
    lines: [&'static str; 6],
    index: usize,
}

impl ExportListPage {
    /// Borrow the full catalogue as one shell page; `index` is selection only.
    fn page(&self) -> Page<'_> {
        Page {
            lines: &self.lines,
            page: 1,
            pages: 1,
            status: Some("K1/K2 MOVE  BOTH OK"),
        }
    }
}

fn export_list_page(index: usize) -> Option<ExportListPage> {
    Some(ExportListPage {
        lines: [
            "EXPORT",
            export_format::format_label(0)?,
            export_format::format_label(1)?,
            export_format::format_label(2)?,
            export_format::format_label(3)?,
            export_format::format_label(4)?,
        ],
        index,
    })
}
```

Keep `move_export_selection` unchanged: it already clamps and updates only `export_index`.

**Step 4: Run the export tests**

```bash
cargo test --offline --release -p shlosilo-flux-luckyfox export
cargo test --offline --release -p shlosilo-flux-luckyfox --test product_dry_run
```

Expected: PASS. The dry-run golden changes only where the old one-format-per-page receipt is asserted.

**Step 5: Commit**

```bash
git add flux/luckyfox/src/main.rs flux/luckyfox/tests/product_dry_run.rs
git commit -m "feat(luckyfox): list every export format on one page"
```

---

## Task 3: Render the selected export row in inverse video

**Objective:** Add a carrier-only selection style without changing the shell `Page` contract.

**Files:**
- Modify: `flux/luckyfox/src/layout.rs:62-98,208-236`
- Modify: `flux/luckyfox/src/panel.rs:519-556`
- Modify: `flux/luckyfox/src/carrier.rs:2030-2081,2447-2455`
- Modify: `flux/luckyfox/src/main.rs:1740-1762`
- Test: `flux/luckyfox/src/layout.rs`
- Test: `flux/luckyfox/src/panel.rs`
- Test: `flux/luckyfox/tests/product_dry_run.rs`

**Step 1: Write the failing geometry test**

```rust
#[test]
fn compose_can_mark_one_body_row_as_selected() {
    let page = Page {
        lines: &["EXPORT", "UR:CRYPTO-ACCOUNT", "JSON: MONERO (CAKE)"],
        page: 1,
        pages: 1,
        status: Some("K1/K2 MOVE  BOTH OK"),
    };
    let composed = compose_with_selection(&page, Some(1));
    assert_eq!(composed.rows.len(), 3);
    assert!(!composed.rows[0].selected);
    assert!(composed.rows[1].selected);
    assert!(!composed.rows[2].selected);
}

#[test]
fn compose_marks_every_wrapped_row_of_the_selected_line() {
    let page = Page {
        lines: &["EXPORT", "JSON: MONERO (FEATHER)", "JSON: MONERO (CAKE)"],
        page: 1,
        pages: 1,
        status: Some("K1/K2 MOVE  BOTH OK"),
    };
    let composed = compose_with_selection(&page, Some(1));
    assert!(composed.rows.len() > 3, "the Feather label must wrap");
    assert!(!composed.rows[0].selected);
    assert!(composed.rows[1].selected);
    assert!(composed.rows[2].selected);
    assert!(!composed.rows[3].selected);
}
```

Add a panel test that an inverse row has a lit background and dark glyph pixels, while the outer ring stays dark.

**Step 2: Run the test and verify failure**

```bash
cargo test --offline --release -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox compose_can_mark_one_body_row_as_selected
```

Expected: FAIL because `Row` has no `selected` field and `compose_with_selection` does not exist.

**Step 3: Implement the minimal change**

Add `pub selected: bool` to `layout::Row`. Add:

```rust
pub fn compose(page: &Page<'_>) -> Composed<'_> {
    compose_with_selection(page, None)
}

pub fn compose_with_selection(
    page: &Page<'_>,
    selected_line: Option<usize>,
) -> Composed<'_> {
    // Existing wrapping; every row generated from the selected input line is marked.
}
```

In `panel.rs`, add a rectangular fill helper and an inverse text helper:

```rust
pub fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, on: bool);
pub fn draw_text_inverse(&mut self, x: i32, y: i32, text: &str, scale: usize);
```

Implement both through a shared private `draw_text_polarity`; normal `draw_text` keeps `on = true`, inverse keeps `on = false`. Add `LuckyFoxCarrier::draw_with_selection(&Page<'_>, Option<usize>)`; `draw` delegates with `None`. The option is an input-line index, not a wrapped-row index, so a label that wraps is highlighted as one selection. For each selected row, fill the full body-width bar from `TEXT_MARGIN` to `WIDTH - TEXT_MARGIN`, then draw the text in inverse. `draw_product_page` calls `draw_with_selection(&selection.page(), Some(export_index + 1))` for `ExportList` because line 0 is the title.

Update `--dump-pages` printing so selected rows use `SEL|` and other rows keep `NNN|`; update the documented format and the product dry-run parser/assertions in the same commit. The default export selection must print `SEL|UR:CRYPTO-ACCOUNT`. Add coverage for selecting the wrapping Feather entry (both wrapped rows marked) and the following Cake entry (only Cake marked), proving the selection is line-based rather than wrapped-row-based.

**Step 4: Run the carrier tests**

```bash
cargo test --offline --release -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox layout::
cargo test --offline --release -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox panel::
cargo test --offline --release -p shlosilo-flux-luckyfox --test product_dry_run
```

Expected: PASS; selected row is visible in dry-run output and inverse rendering preserves the outer-ring invariant.

**Step 5: Commit**

```bash
git add flux/luckyfox/src/{layout.rs,panel.rs,carrier.rs,main.rs} \
  flux/luckyfox/tests/product_dry_run.rs
git commit -m "feat(luckyfox): highlight the selected export row"
```

---

## Task 4: Reserve a shared two-row footer

**Objective:** Move contextual actions and the home hint into a fixed two-row footer and reduce the LuckyFox total wrapped-row budget to 11, including the optional title row.

**Files:**
- Modify: `flux/luckyfox/src/layout.rs:1-60,87-98,179-236`
- Modify: `flux/luckyfox/src/carrier.rs:2030-2081,2392-2398`
- Modify: `flux/luckyfox/src/main.rs:1717-1762`
- Modify: `flux/luckyfox/README.md`
- Test: `flux/luckyfox/src/layout.rs`
- Test: `flux/luckyfox/tests/review_overflow.rs`
- Test: `flux/luckyfox/tests/product_dry_run.rs`

**Step 1: Write the failing tests**

```rust
#[test]
fn footer_has_context_and_home_rows() {
    let page = Page {
        lines: &["BITCOIN"],
        page: 1,
        pages: 2,
        status: Some("K1 BACK K2 NEXT"),
    };
    let composed = compose(&page);
    assert_eq!(composed.footer[0], footer_text(&page));
    assert_eq!(composed.footer[1], "HOLD K1 HOME");
    assert_eq!(ROWS_MAX, 11);
}
```

Add an overflow test with twelve body rows: it must fail closed with `capacity: 11`. Add a product-scan geometry test proving `SCAN_STATUS_ROWS == 4` after reserving the prompt row and that the prompt plus four status rows end at or above `FOOTER2_TOP`, where the scan footer is drawn. Lock the scan receipt's complete `FOOT|` line, not only its prefix.

**Step 2: Run the tests and verify failure**

```bash
cargo test --offline --release -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox footer_has_context_and_home_rows
```

Expected: FAIL because `Composed` has one footer and `ROWS_MAX` is 12.

**Step 3: Implement the minimal change**

- Change `Composed.footer` from `String` to `[String; 2]`.
- Keep `footer_text(page)` as row 0. Add `home_footer_text(page) -> &'static str`: `HOLD K1 HOME` except for `ANY=HOME` and `K1 EXPORT K2 CAMERA`, which return an empty string. Pin this mapping with a table test.
- Add `FOOTER2_TOP = HEIGHT as i32 - CELL_H - TEXT_MARGIN` and set `FOOTER_TOP = FOOTER2_TOP - CELL_H`; `ROWS_MAX` then computes to 11 total wrapped rows (title included when present) without changing `DEFAULT_ROWS` (the shell's review-lines-per-page setting).
- Update `contextual_status` handling to assign `composed.footer[0]`, leaving the home row intact.
- Draw both composed-page footer rows. Scan pages keep their existing single footer at `FOOTER2_TOP`; compute `SCAN_STATUS_ROWS` as `((FOOTER2_TOP - SCAN_STATUS_TOP) / CELL_H) - 1` to reserve the prompt row, and assert `SCAN_STATUS_TOP + (1 + SCAN_STATUS_ROWS) * CELL_H <= FOOTER2_TOP`.
- Print `FOOT1|` and `FOOT2|` in composed-page dump output; scan receipts keep their existing `FOOT|` format.
- Ensure `HOLD K1 HOME` is not duplicated in `ExportListPage.lines`; it lives only in footer row 2.
- Keep Error's `ANY KEY HOME` body text; its second footer row is empty.
- Update the layout module's vertical-budget diagram, `main.rs` module docs, and `flux/luckyfox/README.md` to describe 11 total wrapped rows (optional title included) plus two footer rows, including the `FOOT1|`/`FOOT2|` dump format and the scan page's retained bottom-row `FOOT|`.

**Step 4: Run layout and dry-run tests**

```bash
cargo test --offline --release -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox layout::
cargo test --offline --release -p shlosilo-flux-luckyfox --test review_overflow
cargo test --offline --release -p shlosilo-flux-luckyfox --test product_dry_run
```

Expected: PASS. Update dry-run goldens for `FOOT1|`/`FOOT2|` and any repagination caused by 11 rows.

**Step 5: Commit**

```bash
git add flux/luckyfox/src/{layout.rs,carrier.rs,main.rs} \
  flux/luckyfox/tests/{review_overflow.rs,product_dry_run.rs} \
  flux/luckyfox/README.md
git commit -m "feat(luckyfox): use a shared two-row product footer"
```

---

## Task 5: Add `ReviewStyle` and thread it through the shell

**Objective:** Introduce a presentation-only style selector while preserving every existing caller's legacy output.

**Files:**
- Modify: `forms/business/review.rs:441-537`
- Modify: `flux/shell/src/flow.rs:145-195,510-535`
- Modify: all `ShellConfig { ... }` constructors under `flux/`
- Test: `tests/review_style.rs` (new)
- Test: `flux/shell/tests/review_gate.rs`

**Step 1: Write the failing API test**

Create `tests/review_style.rs`. Duplicate the existing BTC fixture setup from `tests/review_view.rs`, then call the existing `build` API and `build_with_style(..., ReviewStyle::Legacy, ...)` on the same fixture. Assert equal `lines` and `break_mask`. Add a shell test that constructs `ShellConfig` with `review_style: ReviewStyle::Legacy` and proves the scripted carrier receives the same lines as before.

**Step 2: Run the test and verify failure**

```bash
cargo test --offline --release -p shlosilo --test review_style
```

Expected: FAIL to compile because `ReviewStyle` and `build_request_with_style` do not exist.

**Step 3: Implement the minimal API**

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewStyle {
    Legacy,
    Unified,
}
```

Keep the existing public signatures as legacy wrappers:

```rust
pub fn build_request(
    keys: ReviewKeys<'_>,
    type_tag: UrTypeTag,
    payload: &[u8],
    network: Network,
    master_fingerprint: Option<[u8; 4]>,
    ws: ReviewWorkspace<'_>,
) -> Result<ReviewView> {
    build_request_with_style(
        keys,
        type_tag,
        payload,
        network,
        ReviewStyle::Legacy,
        master_fingerprint,
        ws,
    )
}
```

Add `build_request_with_style` with the same body plus a `style` argument. Add `ShellConfig::review_style` and pass it to `build_request_with_style`. Update every `ShellConfig` constructor in the same task: LuckyFox will use `Unified`; desktop and shell tests use `Legacy`.

**Step 4: Run the shell and forms tests**

```bash
cargo test --offline --release -p shlosilo --test review_style
cargo test --offline --release -p shlosilo-flux-shell --test review_gate
cargo test --offline --release -p shlosilo-flux-luckyfox --no-run
```

Expected: PASS. `cargo check` must find zero missed `ShellConfig` constructors.

**Step 5: Commit**

```bash
git status --short
git add -u
git commit -m "feat(review): add a presentation style selector"
```

---

## Task 6: Implement the Unified Bitcoin review

**Objective:** Make Bitcoin the reference summary-first review while preserving Legacy output.

**Files:**
- Modify: `forms/business/review.rs` BTC builder
- Test: `tests/review_style.rs`
- Test: `tests/review_view.rs`
- Test: `flux/luckyfox/tests/product_dry_run.rs` (BTC self-payment receipt)
- Test: `flux/shell/tests/review_gate.rs` (Unified row-budget contract)

**Step 1: Write the failing test**

Use the existing BTC fixture and assert the first Unified page contains, in order:

```text
BITCOIN
IN 1 / OUT 2
SEND 1000 SATS
FEE >= 70 SATS
TO:
<wrapped destination>
CHANGE 650087 SATS
DETAILS FOLLOW
```

LuckyFox currently paginates at six review lines per page. `DETAILS ON PAGE 2` is reserved for summaries of exactly six semantic lines that also fit the eleven physical rows, under the supported LuckyFox Unified contract `rows_per_page == 6`; the shell rejects Unified with any other row budget. Shorter summaries use `DETAILS FOLLOW` because details would otherwise begin on page one.

Assert the detail lines (`FEE RATE`, `LOCKTIME`, `REPLACEABLE`, per-output amounts/addresses) appear after the pointer, and that Legacy still matches the old golden byte-for-byte.

**Step 2: Run the test and verify failure**

```bash
cargo test --offline --release -p shlosilo --test review_style bitcoin_unified
```

Expected: FAIL because `Unified` currently falls back to Legacy ordering.

**Step 3: Implement the minimal change**

Add `build_btc_with_style(..., style)`; keep `build_btc` as the Legacy wrapper. For `Unified`, emit the summary lines first, then a details pointer, then the existing detail/risk lines. The summary aggregates foreign outputs as `SEND`, shows the first foreign address after `TO:`, points additional destinations to details, and aggregates change; own-receive/unclassified outputs stay explicit. Omit `SEND` entirely when there are no foreign outputs. Unified details itemize every accepted output, up to the global two-output cap; Legacy uses the same cap. Requests with more than two outputs are refused with `BufferTooSmall` before either style renders; P0 adds no pagination and `MANY_OUTPUTS` is legacy reserved and is not emitted. The `+N MORE IN DETAILS` count includes only additional foreign outputs actually itemized within that cap. Use `DETAILS ON PAGE 2` only when the summary has exactly six semantic lines (LuckyFox's supported `rows_per_page == 6` Unified contract) and at most eleven wrapped rows; otherwise emit `DETAILS FOLLOW` rather than a false page number and cover both cases with regression tests. The shell must reject `ReviewStyle::Unified` with any other row budget before review/sign. Preserve `Line::no_break_before` glue around labels and values. Do not change parsed values; the legacy reserved BTC flags named above are not emitted.

**Step 4: Run the review tests**

```bash
cargo test --offline --release -p shlosilo --test review_style
cargo test --offline --release -p shlosilo --test review_view
cargo test --offline --release -p shlosilo-flux-luckyfox --test product_dry_run
cargo test --offline --release -p shlosilo-flux-shell --test review_gate
```

Expected: PASS; Legacy golden unchanged; Unified summary order exact; the self-payment receipt contains no `SEND` row and keeps the same signed-artifact hash.

**Step 5: Commit**

```bash
git add forms/business/review.rs tests/review_style.rs tests/review_view.rs flux/luckyfox/tests/product_dry_run.rs flux/shell/tests/review_gate.rs
git commit -m "feat(review): add the unified Bitcoin summary"
```

---

## Task 7: Implement the Unified Monero review

**Objective:** Apply the same summary-first architecture to XMR without changing transfer facts, risk lines, or key-image semantics.

**Files:**
- Modify: `forms/business/review.rs` XMR request builder
- Modify: `forms/chain/xmr/review_facts.rs` Unified line-budget assert
- Modify: `build.rs` XMR destination-cap derivation (preserve existing profile values)
- Test: `tests/xmr_review_style.rs` (new)
- Test: `tests/xmr_leg3_transfers.rs`
- Test: `tests/xmr_review_page.rs` (shared-fixture import only; Legacy pins unchanged)
- Test: `flux/luckyfox/tests/xmr_review_pages.rs`
- Test fixture: `tests/common/xmr_lab.rs` (new) and `tests/common/mod.rs`
- Gate: `scripts/check_xmr_review_profiles.sh` (run both XMR review test targets)
- Gate doc: `scripts/gates_run.sh` (comment only)

**Step 1: Write the failing test**

Use the published XMR fixture in the new `tests/xmr_review_style.rs` and assert the Unified first page order:

```text
MONERO
IN 1 / OUT 1
SEND 0.001 XMR
FEE 0.00003042 XMR
TO:
<95-character address wrapped in place>
```

Assert every existing risk line and transfer fact still appears somewhere in the Unified view, and Legacy remains byte-identical. Also pin the real carrier page split, wrong-key/tampered refusals, subaddress suffixes, multiple destinations plus `AND N MORE`, and the short-summary `DETAILS FOLLOW` fallback. Keep the new style tests profile-robust: the real lab test must assert the zero-capacity folded view on `tiny-test`, and destination-specific synthetic tests skip explicitly when the profile cap is too small. Omit the details pointer when no details exist. Move the lab seed/address/fixture helpers into `tests/common/xmr_lab.rs` so no test parses another test's private constants.

**Step 2: Run the test and verify failure**

```bash
cargo test --offline --release -p shlosilo --test xmr_review_style monero_unified
```

Expected: FAIL on old ordering/title.

**Step 3: Implement the minimal change**

Add `build_xmr_request_with_style(..., style)` and `build_xmr_with_style(facts, addr_text, style)`; keep the existing functions as Legacy wrappers. For `Unified`, emit `MONERO`, scale, send, fee, first destination, then a truthful details pointer; details carry change, unlock, every listed destination address/amount, subaddress markers, and `AND N MORE`. Reuse the shared wrapped-row/six-line summary predicate introduced for BTC. Keep the existing address wrapping behavior, all refusal paths, and Legacy bytes. Update the XMR line-budget assert to cover the Unified worst case, derive `XMR_REVIEW_DESTS_MAX` in `build.rs` from the nine-row Unified fixed cost while preserving zero-capacity `tiny-test`, and verify all existing profile values plus `scripts/check_xmr_review_profiles.sh`.

**Step 4: Run the XMR review tests**

```bash
cargo test --offline --release -p shlosilo --test xmr_review_style
cargo test --offline --release -p shlosilo --test xmr_review_page
cargo test --offline --release -p shlosilo --test xmr_leg3_transfers
cargo test --offline --release -p shlosilo-flux-luckyfox --test xmr_review_pages
scripts/check_xmr_review_profiles.sh
```

Expected: PASS; no transfer or key-image assertion changes.

**Step 5: Commit**

```bash
git add build.rs forms/business/review.rs forms/chain/xmr/review_facts.rs \
  tests/xmr_review_style.rs tests/xmr_review_page.rs tests/xmr_leg3_transfers.rs \
  tests/common/mod.rs tests/common/xmr_lab.rs flux/luckyfox/tests/xmr_review_pages.rs \
  scripts/check_xmr_review_profiles.sh scripts/gates_run.sh
git commit -m "feat(review): add the unified Monero summary"
```

---

## Task 8: Implement the Unified Ethereum review

**Objective:** Give ETH sends, contract calls, contract creation, personal messages, and EIP-712 the same chain title, case, summary, details, and footer rules.

**Files:**
- Modify: `forms/business/review.rs` ETH request builder and shared warning helpers
- Test: `tests/eth_review_style.rs` (new)
- Test fixture: `tests/common/eth_lab.rs` (new) and `tests/common/mod.rs`
- Test: `tests/eip712_review_page.rs` (shared-fixture import only; fold/sign pins unchanged)
- Test: `flux/luckyfox/tests/review_overflow.rs` (page-count expectation only)
- Test: existing ETH review tests discovered by `cargo test -p shlosilo eth`

**Step 1: Write the failing tests**

For a value transfer, assert:

```text
ETHEREUM
CHAIN 1 ETHEREUM MAINNET
CALL 1
VALUE 999 WEI
MAX COST
42000000000999 WEI
TO:
<wrapped address>
DETAILS FOLLOW
```

For contract creation, assert `DEPLOY 1` and a details-level `CONTRACT DEPLOY`, including the empty-calldata boundary; Legacy keeps its historical empty-calldata output unchanged. For a personal message, assert `ETHEREUM`, `SIGN MESSAGE`, the true byte length, and the unchanged sanitized message. For EIP-712, assert the first page starts with `ETHEREUM`, `TYPE <primary>`, `DOMAIN`, then the domain slots in Legacy order and the top-level fields; fixed labels are uppercase, payload case is preserved, and no EIP-712 pointer is added. Assert an unknown chain id stays numeric, unknown calldata emits `WARN: UNKNOWN CALL` before amounts, short summaries use `DETAILS FOLLOW`, and Legacy remains byte-identical. Add a capacity regression using eight `uint256[]` fields (the spec-review fixture), a scalar-heavy nested-struct document that Legacy renders at exactly `REVIEW_LINES_MAX`, a long-name `string[3]` document that Legacy renders at exactly `REVIEW_LINES_MAX`, and a boundary document Legacy renders at exactly `REVIEW_LINES_MAX`; Unified must render all four with exactly Legacy's semantic-line sequence and count. Task 9.6 pins per-page physical parity at LuckyFox's 21-column width. Move shared typed-data request/workspace/permit helpers into `tests/common/eth_lab.rs`; do not copy another test's private constants.

**Step 2: Run the tests and verify failure**

```bash
cargo test --offline --release -p shlosilo --test eth_review_style eth_unified
```

Expected: FAIL on old `ETH SEND` title, lowercase chain name, or old field order.

**Step 3: Implement the minimal change**

Add `build_eth_with_style(payload, ws, style)`; keep `build_eth` as the Legacy wrapper. Parse and validate each request once into shared transaction/typed-data facts, then render Legacy or Unified. Legacy keeps its exact title, order, labels, chain-name case, calldata wording, and refusals. Unified uses `ETHEREUM`, uppercase fixed labels and known chain names, `CALL 1`/`DEPLOY 1`, `VALUE`, `MAX COST`, destination, then a truthful pointer; gas and calldata move to details. Render `WARN: UNKNOWN CALL` before amount/destination when set. For EIP-712, keep the existing fold gate and digest computation; make `walk_typed_data` style-aware while preserving Legacy's exact line order and count. Unified changes only the title (`ETHEREUM`), fixed-label case, and `SIGN` -> `TYPE`; it retains `DOMAIN` and the canonical domain-slot order before message fields. Personal messages use `ETHEREUM`/`SIGN MESSAGE` with unchanged bytes. Reuse the shared exact-six/wrapped-row pointer predicate. For EIP-712, use uppercase `NAME`/`VERSION`/`SALT` slot labels with the same byte lengths as Legacy so `td_labeled` crosses the 104-column boundary at the same point. `TYPE` has the same width as Legacy's `SIGN`, and `ETHEREUM` is shorter than `ETH TYPED DATA`, so every corresponding line occupies no more physical rows. Add no EIP-712 pointer; the shared footer's `n/m` supplies navigation without changing pagination. Do not add a compact field renderer. Update `build_with_style` so `style` is unused only when neither BTC nor ETH is compiled.

**Step 4: Run ETH and review tests**

```bash
cargo test --offline --release -p shlosilo --test eth_review_style
cargo test --offline --release -p shlosilo --test eip712_review_page
cargo test --offline --release -p shlosilo --test review_view
cargo test --offline --release -p shlosilo-flux-luckyfox --test review_overflow
cargo test --offline --release -p shlosilo eth
```

Expected: PASS; no EIP-712 hashing, fold-gate, or signing test changes. Also run BTC-only, ETH-only, and no-chain `cargo check` faces to prove the shared warning/style cfg gates.

**Step 5: Commit**

```bash
git add forms/business/review.rs tests/eth_review_style.rs \
  tests/common/mod.rs tests/common/eth_lab.rs tests/eip712_review_page.rs \
  flux/luckyfox/tests/review_overflow.rs
git commit -m "feat(review): add the unified Ethereum summary"
```

---

## Task 9: Wire LuckyFox to Unified and refresh dry-run receipts

**Objective:** Make the real LuckyFox product path use the new review style and prove the rendered pages match the approved design.

**Files:**
- Verify: `flux/luckyfox/src/main.rs` all `ShellConfig` constructors already select `ReviewStyle::Unified`
- Verify: `flux/luckyfox/tests/product_dry_run.rs` already pins the one-page EXPORT list, inverse selection, and two footers; do not duplicate those assertions
- Test: `flux/luckyfox/tests/ui_unification.rs` (new)
- Test fixture de-duplication: `tests/common/mod.rs` and `tests/review_style.rs` (move the Sparrow foreign-address baseline constant into the shared module; no behavior change)
- Verify/update only if stale: `flux/luckyfox/README.md` layout/footer documentation

**Step 1: Write the failing integration tests**

Add `ui_unification.rs` with real carrier-path tests:

```rust
#[test]
fn luckyfox_product_dump_uses_unified_btc_review_and_two_footers() {
    // Encode tests/fixtures/sparrow_signet_12k.psbt as crypto-psbt multipart UR frames.
    // Run --dump-pages --rows 6 --network testnet --mfp f3b9960b.
    // Assert PAGE 1 starts with BITCOIN and contains IN 1 / OUT 2, SEND 1000 SATS,
    // FEE >= 70 SATS, TO:, the real destination, CHANGE 650087 SATS, DETAILS FOLLOW.
    // Assert every composed body uses at most 11 wrapped rows.
    // Assert FOOT1|K1 BACK K2 NEXT and FOOT2|HOLD K1 HOME are present.
}
```

Add an ETH real-URI test asserting `ETHEREUM`, `CALL 1`, `VALUE 999 WEI`, `MAX COST`,
`TO:`, the real destination, `DETAILS FOLLOW`, and the same two footers. The existing
`xmr_review_pages.rs` already covers `MONERO`; do not duplicate it. EXPORT selection and
one-page coverage remain in `product_dry_run.rs`.

**Step 2: Run the tests and verify failure**

```bash
cargo test --offline --release -p shlosilo-flux-luckyfox --test ui_unification
```

Expected: the new file must execute real tests (passed count > 0). Task 5 already wired LuckyFox to Unified, so a first-run pass is valid characterization evidence; do not change production merely to manufacture a red. Report any actual mismatch.

**Step 3: Implement the minimal change**

Verify every LuckyFox `ShellConfig` constructor already selects `ReviewStyle::Unified`, including `--dump-pages`, `--dump-frames`, product, and retained-session paths. Keep desktop and ForgeBox on Legacy. Update README only if its layout description still differs from the implemented eleven body rows/two footer rows.

**Step 4: Run all LuckyFox host tests**

```bash
cargo test --offline --release -p shlosilo-flux-luckyfox
cargo test --offline --release -p shlosilo-flux-shell
```

Expected: PASS. Review exact dry-run text, not only exit codes.

**Step 5: Commit**

```bash
git add flux/luckyfox/src/main.rs flux/luckyfox/tests \
  flux/luckyfox/README.md
git commit -m "feat(luckyfox): render unified product review pages"
```

---

## Task 9.5: Close final integration review findings

**Objective:** Fix the two Important and two Minor findings from the Task 0–9 integration review before Task 10 starts.

1. **BTC exact summary totals** — `BtcReviewFacts` currently saturates `foreign` / `change` /
   `own_receive` at `u64::MAX`, so two large foreign outputs can print a false total. Keep Legacy
   behavior unchanged, widen the Unified aggregates to `u128`, record overflow explicitly, and
   fail closed in Unified rather than printing a saturated amount. Pin `u64::MAX + 1` and
   `2 × u64::MAX` as exact successful sums; a true `u128` overflow is fail-closed and covered by
   an internal facts-level regression.
2. **ETH fixed selector names** — `KnownSelector` / `ShapeMismatch` names use
   `push_str_preserve_case`, so Unified can print lowercase registry text. Pass `ReviewStyle` into
   the decoded-calldata renderer, uppercase fixed names only in Unified, and pin both styles.
3. **LuckyFox row-budget preflight** — Unified review requires `rows_per_page == 6`, but the CLI
   accepts 1..=11 and the runtime error says only “at least 1”. Add an early, accurate LuckyFox
   validation for review modes, update the README, and test `--rows 5` / `--rows 11`.
4. **Legacy reserved flags** — `UNKNOWN_SCRIPT`, `SIGHASH_UNSAFE`, and
   `MANY_OUTPUTS` are no longer emitted. Unsupported scripts/sighash declarations
   fail closed with `EncodingInvalidFormat`, and more than two outputs fail with
   `BufferTooSmall`, before either presentation style renders.

**Files:** `forms/business/review.rs`, `tests/review_style.rs`, `tests/eth_review_style.rs`,
`flux/luckyfox/src/main.rs`, `flux/luckyfox/README.md`, `flux/luckyfox/tests/ui_unification.rs`,
and the design spec/vault mirror.

**Acceptance:** targeted red/green tests, four-package all-targets, host/LuckyFox Clippy with
`-D warnings`, fmt/diff-check, then fresh spec, quality, and integration reviews.

---

## Task 9.6: Restore EIP-712 per-page physical-row parity

**Objective:** For the same typed-data document and six semantic lines per page, every Unified
page must fit LuckyFox's eleven physical rows whenever Legacy does.

**Round-1/2 findings:** Removing `SIGN TYPED DATA` fixed one boundary but pulled domain details
and permit fields onto overflowing first pages. Restoring it and changing `PRIMARY TYPE` to
`TYPE` fixed the original fixtures, but Unified still moved domain details after all message
fields. Legal 60/80-byte fields and two-field 20/90-byte documents then packed different lines
onto page one and overflowed. Total line count and label width alone do not preserve page
distribution.

**Fix:** Make `walk_typed_data` style-aware while preserving Legacy's exact semantic line order
and count. Unified changes only the title (`ETHEREUM`), fixed-label case, and `SIGN` -> `TYPE`;
it retains `DOMAIN` and the canonical domain-slot order before message fields. Add no EIP-712
pointer: the shared footer's `n/m` supplies navigation without changing pagination. Legacy stays
byte-identical.

**Invariant:** Identical semantic line sequence plus corresponding line widths no greater than
Legacy guarantees the same lines on every page and no greater physical row usage. Prove the
sequence line-by-line across a document matrix and prove physical fit through the real LuckyFox
carrier for the review counterexamples.

**Files:** `forms/business/review.rs`, `tests/common/eth_lab.rs`, `tests/eth_review_style.rs`,
`flux/luckyfox/tests/ui_unification.rs`, and the design spec/vault mirror.

**Acceptance:** real `--dump-pages` fixtures are red before the fix and green afterward for
no-details 40-byte, domain-detail 60/80-byte, two-field 20/90-byte, and compact-domain permit
documents (`dump-pages: done`, no `page overflow`, every page <= 11 rows); a root normalized
line-sequence parity matrix covers primary lengths, domain shapes, known/unknown chains, and
value lengths; the standard four-domain-slot permit is pinned as a shared Legacy/Unified
`[7, 12]` physical-row limit; EIP-712 emits no pointer; Legacy baselines remain byte-identical;
four-package all-targets, Clippy, fmt, and diff-check pass before fresh spec, quality, and
integration reviews.

---

## Task 10: Full gates, CI, and real-device visual regression

**Objective:** Prove the change is green beyond unit tests and visually correct on the actual LuckyFox panel.

**Files:** no source changes unless a gate or visual acceptance finds a defect.

**Step 1: Run the complete gate batch in the merged main tree**

After the parent reviews and merges the task commits:

```bash
cd ~/works/shlosilo-poc4
unset SHLOSILO_LIMITS CARGO_TARGET_DIR
scripts/gates_run.sh
```

Expected: all gates pass. Record the actual count; do not freeze the current 49 as a permanent acceptance number.

**Step 2: Confirm CI**

```bash
gh run list --branch main --limit 3 \
  --json databaseId,headSha,status,conclusion,url
```

Expected: the merge commit's CI concludes `success`.

**Step 3: Build the LuckyFox product binary**

```bash
RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" SHLOSILO_LIMITS=luckyfox \
  cargo build --offline --release -p shlosilo-flux-luckyfox \
  --target armv7-unknown-linux-musleabihf
```

Record binary path, size, and SHA-256.

**Step 4: Prepare the visual-regression pack**

Include the binary, the BTC/XMR/ETH review fixtures, and the export-list dry-run receipt. Kosmo operates the board; Kleo does not flash or restart the gateway from Telegram.

**Step 5: Visual acceptance**

Kosmo verifies on the real panel:

1. EXPORT shows all five labels on one page, selected row inverse, footer does not overlap.
2. BTC summary/details match the approved order and uppercase fixed text.
3. XMR long address wraps in place and remains complete.
4. ETH title is `ETHEREUM` on every review page; `TO:` and `DATA: NONE` remain body rows, and `CHAIN 1 ETHEREUM MAINNET` / address case are preserved.
5. K1/K2/BOTH/long-K1 behavior is unchanged except for the new footer text.

Record photos and exact screen text. Any mismatch returns to the responsible task; do not patch around it in Task 10.

**Step 5a: Fix defects found during visual acceptance**

Add a failing regression at the real composition boundary, fix the root cause, rerun the full gate batch and CI, rebuild, and repeat the affected visual acceptance. The 2026-12-14 ETH case (`TO:` / `DATA: NONE` promoted to 2x titles) is pinned by `layout::tests::later_review_pages_never_promote_a_short_body_line_to_title`.

---

## Task 10.5: Physical-row Unified pagination, per-page title, and pointer removal

**Objective:** Implement the approved 2026-12-14 revision without changing Legacy output, signing, review flags, session lifetime, zeroization, or QR payload bytes.

**Base:** `ef6c73d1` on `feat/luckyfox-review-density-117`.

**Frozen interface:** `docs/superpowers/specs/2026-12-14-luckyfox-review-pagination-interface.md`.

**Measured evidence:** `~/works/shlosilo-acceptance/ui-117-task10-device/review-pagination-probe-permits.log` and `review_pagination_probe_with_permits.rs`.

**Constructor inventory verified at base:**

- Shell `Page` literals: 27 across `flux/shell/src/flow.rs` (2), `flux/luckyfox/src/main.rs` (3), `flux/luckyfox/src/carrier.rs` (15), and `flux/luckyfox/src/layout.rs` (7). Do not touch `flux/pico2/src/ui.rs`; its `Page` is a different enum.
- `ShellConfig` literals: 16 across `flux/desktop/src/main.rs` (1), `flux/desktop/tests/roundtrip.rs` (1), `flux/luckyfox/src/main.rs` (4), `flux/luckyfox/src/carrier.rs` (2), `flux/shell/tests/review_gate.rs` (7), and `flux/shell/tests/single_request.rs` (1). The `ui_unification.rs` match is a string tripwire, not a constructor.

### Task 10.5.1: Add forms row-cost pagination

**Objective:** Add allocation-free pagination by actual row cost while keeping the existing line-count API unchanged.

**Files:**
- Modify: `forms/business/review.rs` near `next_page_end` / `page_count` / `page_span`
- Test: `forms/business/review.rs` unit tests and `tests/review_view.rs`

**Step 1: Write failing tests.**

Pin exact spans for a three-line page with costs `[2, 3, 1]` and budget 5: page 1 holds the first two lines, page 2 holds the third. Pin glue: a line with `no_break_before` cannot open a page, so the break moves back. Pin a single over-budget line: pagination advances one line and the carrier remains responsible for fail-closed overflow. Pin empty input as count 1 / span `(0,0)`, and zero-budget non-empty input as one non-empty line per page with contiguous coverage through `lines.len()` regardless of whether `row_cost` returns zero. Pin `page_count_with_cost` and `page_span_with_cost` agree for every page.

**Step 2: Run and verify failure.**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo --lib business::review::tests
```

Expected: the new functions do not exist yet.

**Step 3: Implement the frozen API.**

```rust
pub fn page_count_with_cost(
    lines: &[&str],
    break_mask: u64,
    row_budget: usize,
    row_cost: fn(&str) -> usize,
) -> usize;

pub fn page_span_with_cost(
    lines: &[&str],
    break_mask: u64,
    row_budget: usize,
    row_cost: fn(&str) -> usize,
    page: usize,
) -> (usize, usize);
```

Use a private `next_page_end_with_cost`: accumulate `row_cost(line)` until the next line would exceed `row_budget`; if none fits, advance one line; then walk the end backward while the break is glued and more than one line remains. Keep `page_count` / `page_span` and Legacy behavior unchanged.

**Step 4: Verify green and commit.**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo --lib business::review::tests
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo --test review_view
```

Expected: nonzero passed counts, zero failures. Commit only the forms API and its tests.

### Task 10.5.2: Remove Unified details pointers

**Objective:** Remove `DETAILS ON PAGE 2`, `DETAILS FOLLOW`, and `+N MORE IN DETAILS` from Unified only; keep `IN n / OUT n` and all detail facts.

**Files:**
- Modify: `forms/business/review.rs` (`render_btc_summary`, `render_eth_tx_summary`, `render_xmr_summary`, `render_*_unified`)
- Test: `tests/review_style.rs`, `tests/eth_review_style.rs`, `tests/xmr_review_style.rs`
- Remove: `unified_summary_fits`, `unified_summary_rows_upper_bound`, `unified_wrapped_rows_upper_bound`, and their pointer-choice tests when no production caller remains

**Step 1: Update tests to the approved output.**

Assert Unified contains none of the three pointer strings. Assert BTC still prints `IN 1 / OUT 2`, the first destination, change, and every detail fact. Assert ETH still prints `CALL 1` / `DEPLOY 1`, value/max cost, gas/fees/calldata. Assert XMR still prints the first destination, change, and every detail destination/amount. Legacy golden assertions stay unchanged.

**Step 2: Run and verify red.**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo --features alloc-fallback --test review_style --test eth_review_style --test xmr_review_style
```

Expected: Unified pointer-absence assertions fail on the base implementation.

**Step 3: Remove pointer construction and selection.**

Delete the `+N MORE IN DETAILS` block, the final pointer pushes, and the `page_two` / `follow` summary selection. Each Unified renderer now builds one summary and appends the same details as before. Do not alter Legacy functions, flags, amounts, addresses, refusals, or output caps.

**Step 4: Verify green and commit.**

Run the same three test targets plus `cargo fmt --all -- --check`. Expected: zero failures; Legacy baselines unchanged.

### Task 10.5.3: Integrate shell and LuckyFox physical layout

**Objective:** Extend the shell seam and implement the real LuckyFox row-cost/title composer in one independently green task.

**Files:**
- Modify: `flux/shell/src/surface.rs`, `flux/shell/src/flow.rs`
- Modify/Test: `flux/shell/tests/review_gate.rs`, `flux/shell/tests/single_request.rs`
- Modify: `flux/luckyfox/src/layout.rs`, `flux/luckyfox/src/carrier.rs`, `flux/luckyfox/src/main.rs`
- Test: `flux/luckyfox/src/layout.rs`, `flux/luckyfox/tests/ui_unification.rs`, `flux/luckyfox/tests/xmr_review_pages.rs`
- Constructor sweep: every `Page` and `ShellConfig` literal listed in the inventory

**Step 1: Write failing shell and layout tests.**

Shell: add a scripted Unified request whose body lines have known row costs. Assert every drawn page has `title = Some("BITCOIN")`, `lines` excludes the title, the break mask is shifted by one, and pages use the physical budget. Add a Legacy request asserting `title = None`, the title remains in `lines`, and old six-line spans are unchanged. Assert Unified without `ReviewLayout` is `Misconfigured` before draw/sign.

LuckyFox: assert `review_row_cost(line) == wrap_line(line, BODY_COLS).len()` for empty lines, word boundaries, overlong tokens, non-ASCII input, and every real fixture line. Assert `REVIEW_BODY_ROWS == 10`. Compose `title = Some("ETHEREUM")` with body `["TO:", "DATA: NONE"]`: both body rows are 1x at `BODY_TOP`; the title is the only 2x row. Assert title plus ten body rows fits and title plus eleven overflows fail-closed. Assert pages without `title` keep the existing optional-title behavior. Update the real BTC/ETH/XMR carrier receipts to two pages each, title on every page, no pointer, and measured body rows BTC `[10,7]`, ETH `[10,5]`, XMR `[9,6]`. The earlier `[10,6]` / `[10,7]` estimates came from a simplified probe on different fixture/mfp/network inputs; XMR page one stops at nine rows because the next semantic line is a five-row destination group that cannot fit the remaining row.

**Step 2: Run and verify red.**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-shell --test review_gate --test single_request
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox layout::tests
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --test ui_unification --test xmr_review_pages
```

Expected: missing fields / row-cost API / explicit-title behavior.

**Step 3: Implement the frozen structs, shell wiring, and carrier composer.**

```rust
pub struct ReviewLayout {
    pub body_rows: usize,
    pub row_cost: fn(&str) -> usize,
}
// ShellConfig field:
pub review_layout: Option<ReviewLayout>,
// Page field:
pub title: Option<&'a str>,
```

For Unified, require `review_layout`, extract `view.lines()[0]` as title, stage `&view.lines()[1..]` into a fixed `[&str; REVIEW_LINES_MAX]` stack array (no allocation and no forms API change to accept `Line`), paginate that body slice with `view.break_mask() >> 1` and the new forms functions, and set `Page.title` on every page. Legacy keeps full `view.lines()`, old pagination, and `title = None`.

Add `REVIEW_BODY_ROWS = ROWS_MAX - 1` and `review_row_cost` in LuckyFox layout. `compose_with_selection` pushes `page.title` as the first 2x row when present; only use the old short-first-line heuristic when `page.title.is_none()`. Overflow remains measured against `ROWS_MAX`.

Update all 27 shell `Page` literals and 16 `ShellConfig` literals in this task. Legacy constructors use `review_layout: None`; all six LuckyFox Unified constructors use `Some(ReviewLayout { body_rows: REVIEW_BODY_ROWS, row_cost: review_row_cost })`; shell Unified tests use a deterministic module-level `fn` row-cost with `body_rows = 10`. Desktop and `single_request.rs` stay Legacy/None. Do not touch the `ui_unification.rs` string tripwire or the unrelated pico2/FFI `Page` types.

**Step 4: Verify green and commit.**

Run all three commands above, `cargo test --offline -p shlosilo-flux-desktop`, `cargo clippy --offline -p shlosilo-flux-shell -p shlosilo-flux-luckyfox -p shlosilo-flux-desktop --all-targets --no-deps -- -D warnings`, and `cargo fmt --all -- --check`. Expected: zero failures; no constructor omitted; Legacy shell/desktop tests unchanged.

---

### Task 10.5.4: Migrate capacity fixtures, overflow tests, and snapshots

**Objective:** Pin the approved capacity limits and migrate overflow/dry-run/README snapshots; real BTC/ETH/XMR page receipts are owned by Task 10.5.3.

**Files:**
- Modify: `flux/luckyfox/tests/review_overflow.rs`
- Modify: `flux/luckyfox/tests/product_dry_run.rs`
- Modify: `flux/luckyfox/src/layout.rs` standard-permit test only
- Modify: `flux/luckyfox/README.md`
- Test fixtures: existing EIP-712 fixtures and the real BTC/ETH/XMR fixtures migrated in Task 10.5.3

**Step 1: Add exact capacity and snapshot assertions.**

The standard four-domain permit renders two pages with body rows `[9, 9]`; the compact-domain permit remains `[10, 6]`. Re-run every former EIP-712 capacity counterexample and record its new body-row pages. Overflow tests must still prove no truncated review, no payload leakage, and no sign/emit on overflow. Product dry-run snapshots must show repeated titles, no pointers, and the new page counts. Keep `dump-pages: done` and no `page overflow` on successful dumps.

**Step 2: Run and verify red.**

```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox layout::tests
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --test review_overflow --test product_dry_run
```

Expected: old page counts / pointer expectations fail.

**Step 3: Migrate snapshots and capacity pins.**

Replace the old standard-permit overflow pin with the new green physical-layout pin. Re-run every former EIP-712 capacity counterexample; keep fail-closed only for documents whose new body page exceeds ten rows. Update overflow tests to behavior assertions plus the new exact page counts. Regenerate README examples from actual `--dump-pages` output; do not hand-edit measured output.

**Step 4: Verify green and commit.**

Run the commands above, the full LuckyFox package tests, and fmt. Expected: zero failures; every former overflow fixture is explicitly green or red with measured row counts.

### Task 10.5.4a: Migrate the XMR profile capacity pin

**Objective:** Update the XMR profile capacity regression to the pointer-free Unified line count. No production behavior changes.

**Evidence:** The first full gate batch at `b330514d` reported `XMRREVIEWPROFILES=1`, `TEST=101`, `TESTALL=101`, and `CHAINAXES=1`. All four failures trace to `tests/xmr_review_page.rs::configured_destination_capacity_fits_the_profile_review_budget`: the old formula expects `9 + MAX * 2` Unified lines (25 for `MAX=8`), while pointer removal produces `8 + MAX * 2` (24).

**Files:**
- Modify: `tests/xmr_review_page.rs`

**Step 1: Update the pin and its doc comment.**
- Change the Unified zero-capacity expectation from 8 to 7 lines.
- Change the non-empty expectation from `9 + MAX * DEST_LINES` to `8 + MAX * DEST_LINES`.
- Update the comment that describes the old six-row summary/pointer contract.
- Keep the Legacy formula and all capacity/refusal assertions unchanged.

**Step 2: Verify.**
```bash
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo --test xmr_review_page configured_destination_capacity_fits_the_profile_review_budget -- --exact
bash scripts/check_xmr_review_profiles.sh
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo --test xmr_review_page
```
Expected: all green; the exact test count is nonzero. Re-run the full gate batch after the fix lands.

### Task 10.5.5a: Restore footer page indicators and reject empty Unified views

**Objective:** Close the two final-integration findings without changing review content, Legacy output, or key behavior.

**Evidence:** Final integration review at `18b33685` found that `carrier.rs` replaces the entire first footer row with the contextual action, discarding `layout::footer_text`'s `n/m`; it also found that an empty Unified view is not explicitly rejected before pagination.

**Files:**
- Modify: `flux/luckyfox/src/layout.rs`, `flux/luckyfox/src/carrier.rs`
- Modify/Test: `flux/luckyfox/tests/review_overflow.rs`, `flux/luckyfox/tests/ui_unification.rs`, `flux/luckyfox/tests/product_dry_run.rs`
- Modify: `flux/luckyfox/README.md`
- Modify/Test: `flux/shell/src/flow.rs`

**Step 1: Add failing tests.**
- Multi-page Unified review: `FOOT1` keeps the full `K1 BACK K2 NEXT` / `K1 BACK BOTH SIGN`; `FOOT2` is `HOLD K1 HOME` left-aligned with `n/m` right-aligned and padded to 21 columns.
- Empty Unified view: the production title-extraction helper returns `Misconfigured` before pagination/draw/sign; non-empty view still returns its first line.

**Step 2: Implement.**
- Add a pure footer helper that combines a status/home hint with the right-aligned page indicator; reuse it from `footer_text`.
- In the carrier's multi-page review path, keep `FOOT1` as the contextual action and set `FOOT2` to the home-hint + `n/m` helper. Do not alter single-page or non-review footers.
- Add an explicit empty-view guard before Unified title extraction, with a unit test through the production helper.
- Migrate exact footer assertions and regenerate the README example from real `--dump-pages` output.

**Step 3: Verify.**
```bash
SHLOSILO_LIMITS=host cargo test --offline -p shlosilo-flux-shell --lib --test review_gate --test single_request
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --bin shlosilo-flux-luckyfox layout::tests
SHLOSILO_LIMITS=luckyfox cargo test --offline -p shlosilo-flux-luckyfox --test ui_unification --test xmr_review_pages --test review_overflow --test product_dry_run
SHLOSILO_LIMITS=host cargo clippy --offline -p shlosilo-flux-shell -p shlosilo-flux-luckyfox -p shlosilo-flux-desktop --all-targets --no-deps -- -D warnings
cargo fmt --all -- --check
git diff --check
```
Expected: all green; exact README/output match; final integration review re-run; full gate batch re-run before CI.

### Task 10.5.5: Full verification and device regression

**Objective:** Prove the integrated change on host, CI, and the real panel.

**Steps:**

1. Run the four-package all-targets tests separately by package; record suites/passed/failed/ignored from the logs.
2. Run host and LuckyFox clippy with `-D warnings`, feature checks, fmt, diff-check, header/keep checks, and the complete gate batch in a clean integration worktree.
3. Push the branch, confirm CI success on the final SHA, then build the LuckyFox armv7 binary from the clean committed tree and record sha/size/profile/target.
4. Deploy without retargeting the product symlink until identity is verified; run BTC/XMR/ETH `--review` fixtures detached; Kosmo verifies two pages per chain, repeated title, no pointer, no overflow, and unchanged key behavior.
5. Restore the product wrapper and record product/daemon PID/exe/sha.

**Acceptance:** all gates and CI green; real device shows BTC/ETH/XMR two pages each with repeated chain titles and no pointer; standard permit is reviewable; Legacy golden unchanged; no signing/zeroization/QR behavior change.

> **Execution note 2026-12-14:** The branch push did not trigger CI. Kosmo explicitly approved deployment based on the local 49/49 gates and 2066 passing tests. The subsequent fast-forward to `main` triggered CI run `49302345853` for `e76e0756`; the final run result is recorded in the vault implementation record.

---

## Task 11: Close the documentation loop

**Objective:** Leave the pool, plan, design, and project entry pointing at the implemented state.

**Files:**
- Modify: `shlosilo/todo/shlosilo-待决与待验池.md` (#117)
- Modify: `shlosilo/todo/README.md`
- Modify: `shlosilo/README.md`
- Modify: `shlosilo/todo/shlosilo-设计-LuckyFox-UI统一-2026-12-12.md`
- Modify: `shlosilo/todo/shlosilo-计划-LuckyFox-UI统一-2026-12-12.md`
- Create: `shlosilo/实现记录/shlosilo-LuckyFox-UI统一-2026-12-12.md`

**Step 1: Record evidence**

Write commit range, CI run id, gate count, binary SHA-256, dry-run receipt paths, and photo paths.

**Step 2: Update the live pool**

Mark #117 completed with a link to the implementation record, then remove it from the live pool; the pool stores only open work.

**Step 3: Update indexes**

Remove the active plan/design rows from `todo/README.md` after archiving, update the project README's current state, and mark the design/plan implemented.

**Step 4: Verify vault integrity**

```bash
obsidian outline path="shlosilo/实现记录/shlosilo-LuckyFox-UI统一-2026-12-12.md" format=md
obsidian backlinks path="shlosilo/实现记录/shlosilo-LuckyFox-UI统一-2026-12-12.md"
obsidian sync:status
```

Expected: valid YAML/outline, expected backlinks, `status: synced`.

**Step 5: Commit repository docs**

```bash
git add docs/superpowers/specs/2026-12-12-luckyfox-ui-unification-design.md \
  docs/superpowers/plans/2026-12-12-luckyfox-ui-unification.md \
  flux/luckyfox/README.md
git commit -m "docs(luckyfox): close the UI unification record"
```

---

## Execution discipline

- One task per fresh subagent; spec-compliance review first, code-quality review second.
- No task may change signing, zeroization, QR payloads, or #122 keymap.
- Every task must be independently green; update all shared-struct constructors in the same task.
- Real-device visual acceptance is manual and evidence-backed; host green is not device acceptance.
- Do not merge the diagnostic QR worktree or the noisy main-tree changes into this branch.
