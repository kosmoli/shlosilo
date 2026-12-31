# vendor 基线台账（T-12，2026-09-25 固化）

> Z5 动刀前置。统一规范：**可回放真 diff 为主**（`patches/baseline/*.diff`，`patch -p1` 干净应用、
> 回放 == 树，逐树已验证），in-tree 注释 + 版本锚点为辅。
> 排除项（构建产物/锁文件，非树内容）：`target/`、`Cargo.lock`、`.cargo-checksum.json`、`.cargo-ok`。
> 校验：`bash scripts/vendor_baseline_check.sh`（重放全部 13 树并断言零余量）。

| 树 | Provenance（锚点） | 基线 diff（回放 ✓） | 修改簇 | 退出条件（状态/计划） |
|---|---|---|---|---|
| quircs 0.10.2 | crates.io tarball | `quircs-vs-crates-io-0.10.2.diff` | no_std 化（thiserror→手写 Display、libm::round 等）——`patches/quircs-no-std.patch` 散文档全 | **观察哨**（计划）：dignifiedquire/quircs 出现 no_std feature/PR 即撤 |
| rqrr 0.11.0 | crates.io tarball | `rqrr-vs-crates-io-0.11.0.diff` | no_std 化 + g2p 消费调整——`patches/rqrr-g2p-no-std.patch` 散文档 | **观察哨**（计划）：上游 no_std 化即撤 |
| g2p 1.2.2 | crates.io tarball | `g2p-vs-crates-io-1.2.2.diff` | no_std 化（std-only 面删除、libm）——同上联合 patch 散文档 | 同 rqrr |
| g2poly 1.2.2 | crates.io tarball | `g2poly-vs-crates-io-1.2.2.diff` | no_std 化——同上联合 patch 散文档 | 同 rqrr |
| curve25519-dalek 4.1.3 | crates.io tarball | `curve25519-dalek-vs-crates-io-4.1.3.diff` | ①generator-cache（`patches/curve25519-dalek-generator-cache.patch` 散文档）②perf-bench 入口（src/perf_bench.rs +196，in-tree 标注）③straus-compact-codegen 属性 ×6（in-tree 标注；T-11 A/B）④非源裁剪 benches/CHANGELOG/Makefile 等 ⑤**Z5.3 刀5 straus 双径**（AVX2+serial 两实现：≤4 项走内联表/数字数组零分配（覆盖 CLSAG 3 项 + next_G_H 2-3 项热径），大项数保留 Vec；同表同数字同循环仅换存储，密钥数字 Zeroizing 两径一致——2026-09-26） | **观察哨**（计划）：上游出等价 generator-cache API 即撤；升级时按 patch 头 reapply 流程 |
| cryptonight 0.1.0 | **git 子树**：Cuprate/cuprate `cryptonight/` @ `cf3137b7579b`（2026-02-10；入树 2026-08-28 前该目录最后上游提交） | `cryptonight-vs-upstream-cf3137b7579b.diff` | 下游特化（深度修改 CryptoNight 共识逻辑——Kosmo 判据允许：协议冻结 + 官方测试向量钉正确性）+ cn_timing_hook（shlosilo 新增） | **观察哨**（T-13 A2 已定）：上游 no_std 化即撤（watch `cryptonight/`） |
| monero-bulletproofs 0.1.0 | **crates.io tarball**（VENDOR.md 为准；入树 2026-09-03。树内 `.cargo_vcs_info.json` 记上游 commit） | `monero-bulletproofs-vs-crates-io-0.1.0.diff` | ①build.rs 去栈大数组（VENDOR.md 文档）②generator_cache_hook（新增）③prove/phase 计时探针（PhaseProbe）④tests 面调整 ⑤**Z5.1 API 边缘借用化**（prove/prove_plus/witness 收 `&[Commitment]`，wipe 责任移交调用方 forms Zeroizing owner——2026-09-25，纯内存管理，BP+ wire 字节钉未动）⑥**Z5.2 生成器表出堆**（`Generators` 借用型 + `provide_generator_table_storage` 调用方点表缓冲 + `init_tables` 就地填充/`leak_vec` 过渡回退 + 生成模板存储分支——2026-09-26，表内容逐点=参考表钉死）⑦**Z5.2b**（`generator_table_sizes` 尺寸真源 + 表长常量注入生成模板 + `alloc-fallback` 特性门：无存储回退可拔，设备构建拔除后须供池——2026-09-26）⑧**T-06**（`Bulletproof::serialized_len`/`serialize_into`：调用方缓冲序列化 + 长度单一真源，显式溢出 Err——2026-09-26）⑨**Z5.3 刀1-2**（`multiexp_terms`/`multiexp_vartime` 双 Vec 暂存删除——dalek 收 Borrow 迭代器直读 pair 切片，纯浪费存储，字节钉未动——2026-09-26）⑩**pin3 非 2 幂 scratch 范围修复**（2026-10-21：Z5.3 重构把 witness/A-terms 尺寸错按未 padding 的 mn 定、a_r 尾误留 0、z-shift 截断——3 vout 越界 panic；恢复 dc04277 上游语义：全 padded 范围 a_r=a_l-1（尾=-1）+ z-shift + A-terms=(padded×2)+1；`tests/bp_plus_npow2_verify.rs` 8 计数 prove+verify 钉，pow2 字节钉零漂移）⑪**test-infra 修复**（2026-10-21：①Cargo.toml 加 [patch.crates-io] 指向兄弟 vendor 树 + alloc-fallback 补 std-shims/alloc 接线——standalone `cargo test` 可跑且非根 manifest 的 patch 不影响产品图；②lib.rs 3 处 Write 实现补 cfg(std) flush（std 形=std::io::Write 需要，shim 形无此项）；③point_vector/tests 的 Z5.3 旧签名调用点全部对齐 scratch API；④WIP prove 的 n≥2 偶长限制还原上游 n=1 语义（原版 while len>1 支持零轮证明，Z5.3 重写误杀）——m=1..16 prove+verify 参考 oracle 全绿入 CI） | **计划**（无真链接）：上游合等价修复 + 发版（>0.1.0）+ 回归过后撤——见 VENDOR.md |
| monero-clsag 0.1.0 | **crates.io tarball**（VENDOR.md 为准；入树 2026-09-26。upstream monero-oxide/monero-oxide，kayabaNerve，2026-07-31 仍活跃） | `monero-clsag-vs-crates-io-0.1.0.diff` | ①VENDOR.md/Cargo.toml.orig+heapless dep ②**T-06**（`Clsag::serialize_into` 调用方缓冲序列化，显式溢出 Err——2026-09-26）③**clsag 方案 A 手术 ✅（2026-09-26）**：decoys.rs/lib.rs ~10 分配点语义零动去堆——Decoys/Clsag.s/scratch 全 heapless 定容（RING_MAX=16）、sign 借入+MaybeUninit 出口、verify/Decoys::new 收切片、serialize_into/read 定容解码、超容全显式 Err（InvalidRing/TooManyInputs/io::Error）、Zeroize 手工化（heapless 字段）；wire 逐字节钉+keystone oracle 40 段全绿；上游 PR 双轨待发；④**#129 scratch verifier + fallible challenge**：`verify_with_scratch` 走 caller-owned `StrausScratch` + vartime MSM，`core`/生产 sign 传播 `InvalidChallenge`，正常签名字节不变 | **计划**：上游合等价改动 + 发版（>0.1.0）+ 回归过后撤——见 VENDOR.md |
| monero-ed25519 0.1.0 | **crates.io tarball**（`scripts/vendor_baseline_check.sh` 锚点） | `monero-ed25519-vs-crates-io-0.1.0.diff` | ①no_std 化（移除 `alloc` feature 与 `std_shims::prelude`）②**#126**：`Scalar::random` 64B wide reduce 后拒绝 zero 并从同一 purpose stream 重试（BP+/CLSAG 共用）③**#129**：`Scalar::try_hash` 对零 challenge 返回 `None`，生产路径映射为 `InvalidChallenge` | **观察哨**（计划）：上游提供等价 nonzero scalar sampling / fallible hash-to-scalar 后撤 |

> 完整校验清单以 `scripts/vendor_baseline_check.sh` 为准（当前 13 树）；本表保留主要修改簇。

## 结论

- **13/13 树回放验证通过**：`diff -ruN a b` 产物经 `patch -p1` 应用于干净基准后 == 当前树（零余量）。
- 全部修改簇均有归属：3 份散文 patch 文档 + in-tree 标注 + shlosilo commit 链；**未发现无归属漂移**。
- 曾误用 git 子树做 monero-bulletproofs 基准（差分混入上游发布差异）——按 VENDOR.md 的
  crates.io provenance 重打后归位（教训：**先读树内 provenance 记录再选基准**）。
- 退出条件诚实状态：6 树为「观察哨」（计划性，无 PR/issue 真链接）；monero-bulletproofs 为
  「计划」（VENDOR.md 条件完整但无链接）。按 T-12 规范：无链接 = 计划而非状态，不冒充。

## Z5 手术目标位（供动刀引用）

- monero-bulletproofs：`Vec<Commitment>` 生成器边缘 5 站点（rct_sig prove_plus / clsag ring 组装）——
  patch 不碰密码学语义 + oracle 互验（keystone monero 源）。
- curve25519-dalek：generator-cache 簇升级/撤除随上游；perf-bench/straus 簇随 T-11 裁定。
- cryptonight：深度特化保持（T-13 定案）。

## 变更登记

### 2026-12-31 — CLSAG 零堆 verifier 与 fallible challenge

- `monero-clsag` 新增 caller-owned scratch 验证模式，公开数据使用 vartime MSM；`core` 与生产签名路径传播 `InvalidChallenge`，不再对零 challenge panic。
- 正常签名字节由固定 RNG 回归钉住不变；零 challenge 从 panic 改为 error。multisig 兼容 wrapper 保留既有 panic 合同。
- `monero-ed25519` 新增 `Scalar::try_hash` / `try_hash_from_bytes`，零标量返回 `None`。
- baseline diff 已重生成并回放：monero-clsag SHA-256 `1765fff19b59c42f9544538371febfe771542b698060474554684e3b2bb820da`；monero-ed25519 SHA-256 `cb5526dc89043d6d7bc5e8937fc439660602214a7dd30a65f99fa52e42c16a04`。
- 退出条件：上游提供等价 scratch verifier / fallible hash-to-scalar 并通过回归后撤。

### 2026-12-28 — monero-ed25519：随机标量零值拒绝

- `Scalar::random` 原先执行一次 64B wide reduction 后直接返回，BP+/CLSAG 可能拿到 zero scalar。
- 改为 loop：zero reduction 丢弃并从同一 RNG stream 重试；raw 64B buffer 与归约标量均由 `Zeroizing` 持有。
- baseline diff 已重生成（SHA-256 `67d45ba5b77e4bd73b210f28416a842affd99b0cd997dcb1005a84008bcb5783`）；产品侧 CLSAG sign/verify 与 BP+ sampler 均以 zero-first scripted RNG 回归。
- 退出条件：上游提供等价 nonzero scalar sampling 后撤。

### 2026-10-24 — monero-bulletproofs：BP+ 线阅读器复位 + 特征补全

- `Bulletproof::read_plus` 此前是**永不编译的死代码**（`#[cfg(feature = "alloc")]`，
  而本 crate 无 `alloc` 特性）。为支持「设备签名输出 vs 外部参照验证器」的
  证明对拍诊断（2026-10-24 输入排序取证），改为 `alloc-fallback` 门控（零堆产品
  构建不带该特性 → 产品面 bit-identical）。
- 复活后发现其字段序陈旧（L/R 在前），与 `serialize_into` 的
  在线序（A, A1(wip.A), B(wip.B), r_answer, s_answer, delta_answer, L[], R[]）
  相反——按写侧对齐（写侧的正确性由主网接受背书）。
- `alloc-fallback` 特性补 `monero-io/alloc`：阅读器依赖 `monero_io::read_vec`
  （该函数由 monero-io 的 `alloc` 特性门控），独立 `cargo test` 构建此前解析不到。
- 基线 diff 已重生成并回放（`scripts/vendor_baseline_check.sh` 全树 replay==tree）。

