# LuckyFox 审阅物理分页与每页标题 — 接口细节决定

- Date: 2026-12-14
- Status: 已批准方向；接口冻结稿
- Scope: LuckyFox `ReviewStyle::Unified` only
- Related: `2026-12-12-luckyfox-ui-unification-design.md`, pool #117

## 1. 背景与已批准目标

旧实现按固定 6 个 semantic lines 分页，短行多的 BTC/ETH 会留下大量空白；ETH 的
`DATA: NONE` 甚至单独占一页。用户于 2026-12-14 批准：

1. Unified 不再输出 `DETAILS ON PAGE 2` / `DETAILS FOLLOW` / `+N MORE IN DETAILS`；
2. 链名标题作为显式 per-page header，在每一页重复；
3. 按实际 wrapped rows 装页，标题占 1 槽，正文预算 10 行；
4. Legacy/ForgeBox 输出保持逐字节不变。

真实 fixture 探针结果（正文行数，不含重复标题）：

| Fixture | 最终 Unified 分页 |
| --- | --- |
| BTC Sparrow signet fixture (`mfp=f3b9960b`) | 2 页，body rows `[10,7]` |
| ETH mainnet call | 2 页，body rows `[10,5]` |
| XMR stagenet lab unsigned | 2 页，body rows `[9,6]` |
| ETH standard four-domain permit | 2 页，body rows `[9,9]`，待 Task 10.5.4 复测 |
| ETH compact-domain permit | 2 页，body rows `[10,6]`，待 Task 10.5.4 复测 |

2026-12-14 实测修订：早期 BTC `[10,6]` / XMR `[10,7]` 是简化 row-cost 探针在不同 fixture、mfp 与 network 下的估计。最终 carrier 测试使用生产 `review_row_cost` 与上表真实夹具，实测 BTC `[10,7]`、ETH `[10,5]`、XMR `[9,6]`。XMR 第 1 页的下一行是 5 行地址组，剩余 1 行无法合法装入，因此第 1 页 9 行、第 2 页 6 行；这是 glue 约束下的正确分页，不是留白浪费。标准/compact permit 的 `[9,9]` / `[10,6]` 仍由 Task 10.5.4 复测。

旧 `[7,12]` 共享上限与 pointer 规则作废。新的容量边界由真实 carrier 与物理行探针重新钉死。

## 2. 冻结类型与签名

### 2.1 `Page` 增加显式标题

```rust
// flux/shell/src/surface.rs
pub struct Page<'a> {
    pub lines: &'a [&'a str],
    pub page: usize,
    pub pages: usize,
    pub status: Option<&'a str>,
    pub title: Option<&'a str>,
}
```

- `title = Some(...)`：carrier 在每页顶部绘制 2x 标题，`lines` 只含正文。
- `title = None`：保留旧行为；LuckyFox 仍可用既有的 page-1 短首行标题启发式，
  供 EXPORT/identity/scan 等非审阅页使用。
- Legacy 审阅继续 `title = None`，标题仍留在 `lines[0]`，分页与输出不变。

### 2.2 `ShellConfig` 增加载体物理布局

```rust
// flux/shell/src/flow.rs
pub struct ReviewLayout {
    pub body_rows: usize,
    pub row_cost: fn(&str) -> usize,
}

// ShellConfig field
pub review_layout: Option<ReviewLayout>,
```

- `ReviewLayout::None`：Legacy 路径，忽略该配置。
- LuckyFox Unified：`Some(ReviewLayout { body_rows: 10, row_cost: review_row_cost })`。
- `rows_per_page == 6` 继续作为 LuckyFox Unified 的受支持 profile 选择；实际分页使用
  `ReviewLayout.body_rows`，不再把 6 当物理行数。

### 2.3 forms 增加按行成本分页

```rust
// forms/business/review.rs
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

旧 `page_count` / `page_span` 保留，Legacy 与既有调用点不变。

### 2.4 LuckyFox 提供无分配 row cost

```rust
// flux/luckyfox/src/layout.rs
pub const REVIEW_BODY_ROWS: usize = ROWS_MAX - 1; // 10
pub fn review_row_cost(line: &str) -> usize;
```

`review_row_cost` 必须与 `wrap_line(line, BODY_COLS).len()` 一致；用 fixture 行、空行、
单词边界、超长 token 与非 ASCII 回归对拍。正文预算恒为 `ROWS_MAX - 1`，标题存在时
carrier 仍以 `rows.len() > ROWS_MAX` fail-closed。

## 3. Shell 接线规则

Unified 审阅：

1. 取 `view.lines()[0]` 为 title；空 view 拒绝，不能签空审阅。
2. 正文为 `&view.lines()[1..]`。
3. `body_mask = view.break_mask() >> 1`，保留 label/value 与地址 glue。
4. 用 `page_count_with_cost` / `page_span_with_cost` 与 `ReviewLayout` 分页。
5. 每页构造 `Page { lines: body_span, page, pages, status: None, title: Some(title) }`。
6. `Action::Confirm` 仍只在最后一页授权；`Next`/`Prev`/overflow/cancel 语义不变。

Legacy 审阅继续传完整 `view.lines()`、旧分页函数、`title: None`。

## 4. 分页算法与失败语义

从 `start` 开始累加 `row_cost(line)`，不超过 `row_budget` 时纳入本页。若下一个断点
因 glue 不合法，向前回退到最近合法断点；group 比一页更长时至少推进一行，由 carrier
的 compose overflow fail-closed，禁止截断或静默丢行。

- 单行成本 `> body_rows`：允许分页推进一行，但该页必须 overflow/cancel。
- `row_budget == 0` 且 `lines` 非空：无论 `row_cost` 是否返回 0，都逐行推进；`page_count == lines.len()`，每页 span 为 `(i, 1)`，不得产生空页。空输入仍为 count 1 / span `(0, 0)`。
- 任意正文页 `> 10` 行：不得绘制可确认页。
- 不新增 compact renderer，不抬高共享 `REVIEW_LINES_MAX`。
- 所有 risk flags、金额、地址、签名与 zeroization 语义不变。

## 5. 构造点与文档同步清单

- 更新全部 `Page { ... }` 构造点：新增 `title` 字段。
- 更新全部 `ShellConfig { ... }` 构造点：新增 `review_layout` 字段；Legacy 为 `None`，
  LuckyFox Unified 为 `Some(...)`。
- 删除 Unified summary pointer 与 `unified_summary_fits` / pointer 选择死代码。
- 旧 pointer 精确断言改为“Unified 不包含 pointer”；Legacy golden 不变。
- 旧 standard permit 溢出夹具改为新物理分页的绿色夹具；重新测量并钉死真溢出集合。
- 同步 repo 设计/计划、LuckyFox README 与 vault 镜像。
