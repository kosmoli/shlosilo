---
title: 'shlosilo 实施计划 — #129 CLSAG 零堆 verifier'
created: 2026-12-31
updated: 2026-12-31
type: 实施计划
status: 'Task 0–11.1 已完成；生产接线与最终门禁完成，不设性能 cap；已推送 origin/feat/clsag-zero-heap-verify-129，CI 未触发（仅 main/PR）；#130 统一真机回归待执行'
related:
  - '[[shlosilo-接口细节决定-129-CLSAG零堆verifier-2026-12-31]]'
  - '[[shlosilo-待决与待验池]]'
  - '[[shlosilo-交接-2026-12-20-RNG与XMR缓存]]'
---

# shlosilo 实施计划 — #129 CLSAG 零堆 verifier

> **For Hermes:** Use subagent-driven-development skill to implement this plan task-by-task.

**Goal:** 实现并测量一个不分配堆内存的 CLSAG verifier，绑定 expected key image，消除零 challenge panic；在性能实测前不接入生产签名径。

**Architecture:** vendor `monero-clsag` 新增 `verify_with_scratch`，复用现有定容 ring/transcript 与 curve25519-dalek `StrausScratch`；forms 提供字节切片 verifier 与 `sign_and_verify` checked wrapper。现有 alloc verifier 保留为 host 参考臂。

**Tech Stack:** Rust、monero-clsag/monero-ed25519/curve25519-dalek vendored crates、heapless、zeroize、Trezor CLSAG KAT、host counting allocator、thumbv7em/armv7 target、LuckyFox headless benchmark。

**Spec:** `~/Documents/Obsidian Vault/shlosilo/todo/shlosilo-接口细节决定-129-CLSAG零堆verifier-2026-12-31.md`

**Base:** `origin/main=8684f1423119fcb993001fdde9d5aaeb4a116753`

**Execution discipline:** 子代理不 commit、不跑全量门禁、不刷机、不改 vendor baseline；父级冻结接口、审阅、复跑、提交。本计划禁止 push，禁止修改 `forms/chain/xmr/tx_signer.rs` 的生产调用点。

---

## Task 0：干净工作树与证据目录

**Status:** ✅ 完成（worktree `~/works/shlosilo-poc4-clsag-verify-129`；计划提交 `c82cb51a`；基线 CLSAG 16/16）。

**Objective:** 从批准基线建立独立工作树，复制本计划，保留主仓既有噪音不动。

**Files:**
- Create: `~/works/shlosilo-poc4-clsag-verify-129`
- Create: `~/works/shlosilo-acceptance/clsag-verify-129-20261231/`
- Create: `docs/superpowers/plans/2026-12-31-clsag-zero-heap-verifier-129.md`

**Step 1:** 确认基线与主仓状态。

```sh
git -C ~/works/shlosilo-poc4 fetch origin main
git -C ~/works/shlosilo-poc4 rev-parse origin/main
git -C ~/works/shlosilo-poc4 status --short
```

Expected: `origin/main=8684f1423119fcb993001fdde9d5aaeb4a116753`；主仓 status 与任务开始前一致。

**Step 2:** 创建 worktree 和证据目录。

```sh
git -C ~/works/shlosilo-poc4 worktree add -b feat/clsag-zero-heap-verify-129 \
  ~/works/shlosilo-poc4-clsag-verify-129 origin/main
mkdir -p ~/works/shlosilo-acceptance/clsag-verify-129-20261231
```

**Step 3:** 复制本计划到 worktree 并提交计划文档。

```sh
cp "$HOME/Documents/Obsidian Vault/shlosilo/todo/shlosilo-计划-129-CLSAG零堆verifier-2026-12-31.md" \
  ~/works/shlosilo-poc4-clsag-verify-129/docs/superpowers/plans/2026-12-31-clsag-zero-heap-verifier-129.md
git -C ~/works/shlosilo-poc4-clsag-verify-129 add docs/superpowers/plans/2026-12-31-clsag-zero-heap-verifier-129.md
git -C ~/works/shlosilo-poc4-clsag-verify-129 commit -m "docs: plan CLSAG zero-heap verifier"
```

**Step 4:** 记录 worktree HEAD、status 与证据目录。

Expected: worktree clean；主仓 `main=d315aa18` 与既有噪音不变。

---

## Task 1：monero-ed25519 fallible hash-to-scalar

**Status:** ✅ 完成（`a7a0adf3`；2 passed；规格/质量 PASS；patch SHA `9676da94…`）。

**Objective:** 新增 `Scalar::try_hash`，让零 challenge 返回 `None`；现有 `hash` 行为保留。

**Files:**
- Modify: `vendor/monero-ed25519/src/scalar.rs:111-136`
- Test: `vendor/monero-ed25519/src/scalar.rs` 内 `#[cfg(test)] mod tests`

**Step 1:** 写失败测试。

```rust
#[test]
fn try_hash_rejects_zero_scalar() {
    // Zero is a canonical scalar and therefore exercises the explicit reject.
    assert!(Scalar::try_hash_from_bytes([0; 32]).is_none());
}

#[test]
fn try_hash_matches_hash_for_nonzero_input() {
    let input = b"shlosilo clsag try_hash";
    assert_eq!(Scalar::try_hash(input), Some(Scalar::hash(input)));
}
```

`try_hash_from_bytes` 必须是 crate 内真实实现，不是测试专用恒返函数。

**Step 2:** 运行测试确认红。

```sh
cargo test --offline -p monero-ed25519 --lib try_hash -- --nocapture
```

Expected: FAIL — `try_hash` / `try_hash_from_bytes` 不存在。

**Step 3:** 最小实现。

```rust
pub fn try_hash(data: impl AsRef<[u8]>) -> Option<Self> {
    Self::try_hash_from_bytes(Keccak256::digest(data.as_ref()).into())
}

pub(crate) fn try_hash_from_bytes(bytes: [u8; 32]) -> Option<Self> {
    let scalar = curve25519_dalek::Scalar::from_bytes_mod_order(bytes);
    if scalar == curve25519_dalek::Scalar::ZERO { None } else { Some(Self::from(scalar)) }
}

pub fn hash(data: impl AsRef<[u8]>) -> Self {
    Self::try_hash(data).expect("zero CLSAG challenge")
}
```

**Step 4:** 运行测试确认绿。

```sh
cargo test --offline -p monero-ed25519 --lib try_hash -- --nocapture
```

Expected: 2 passed / 0 failed。

**Step 5:** 提交。

```sh
git add vendor/monero-ed25519/src/scalar.rs
git commit -m "fix(ed25519): make hash-to-scalar fallible"
```

---

## Task 2：monero-clsag core 改为 fallible 并拆分验证模式

**Status:** ✅ 完成（与 Task 3 合并提交 `cda15bc3`；18 CLSAG tests；规格/质量 PASS）。

**Objective:** 保留签名语义，新增 `Mode::VerifyAlloc` / `Mode::VerifyScratch`，所有 hash-to-scalar 传播 `InvalidChallenge`。

**Files:**
- Modify: `vendor/monero-clsag/src/lib.rs:83-108,145-305,321-399`

**Step 1:** 写签名字节不变测试。

- 在 forms 的 CLSAG roundtrip 测试中固定 RNG seed，记录旧 `sign` 输出 SHA-256。
- 新测试名：`clsag_sign_bytes_unchanged_after_fallible_core`。

**Step 2:** 运行测试建立基线。

```sh
cargo test --offline --release -p shlosilo --lib clsag_sign_bytes_unchanged_after_fallible_core -- --nocapture
```

Expected: 1 passed；记录 proof/key-image/pseudo-out SHA。

**Step 3:** 修改 `ClsagError` 与 `Mode`。

```rust
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum ClsagError {
    #[error("invalid ring")]
    InvalidRing,
    #[error("too many inputs for the sign batch/output capacity")]
    TooManyInputs,
    #[error("invalid commitment")]
    InvalidKey,
    #[error("invalid commitment")]
    InvalidCommitment,
    #[error("invalid key image")]
    InvalidImage,
    #[error("invalid D")]
    InvalidD,
    #[error("invalid s")]
    InvalidS,
    #[error("invalid c1")]
    InvalidC1,
    #[error("scratch too small")]
    ScratchTooSmall,
    #[error("unsupported backend")]
    UnsupportedBackend,
    #[error("invalid challenge")]
    InvalidChallenge,
}

enum Mode {
    Sign { signer_index: u8, A: EdwardsPoint, AH: EdwardsPoint },
    VerifyAlloc { c1: DScalar, D_serialized: CompressedPoint },
    VerifyScratch { c1: DScalar, D_serialized: CompressedPoint },
}
```

**Step 4:** 将 `core` 返回类型改为 `Result<((EdwardsPoint, DScalar, DScalar), DScalar), ClsagError>`。

- `Scalar::hash(&to_hash)` 全部替换为 `Scalar::try_hash(&to_hash).ok_or(ClsagError::InvalidChallenge)?`。
- `sign_core` 与 `Clsag::sign` 传播 `?`。
- `Mode::VerifyAlloc` 保持现有 precomp 路径。
- `Mode::VerifyScratch` 禁止构造 `images_precomp`。
- 删除 no-alloc `Mode::Verify` 的 panic 分支。

**Step 5:** 复跑签名字节测试与现有 CLSAG roundtrip。

```sh
cargo test --offline --release -p shlosilo --lib clsag -- --nocapture
```

Expected: 所有 CLSAG 单测通过；固定熵 proof SHA 与 Step 2 一致。

**Step 6:** 提交。

```sh
git add vendor/monero-clsag/src/lib.rs
git commit -m "refactor(clsag): separate alloc and scratch verify modes"
```

---

## Task 3：vendor `Clsag::verify_with_scratch`

**Status:** ✅ 完成（与 Task 2 合并提交 `cda15bc3`；scratch roundtrip 1/1、CLSAG 18/18、thumbv7em RC=0；规格/质量 PASS）。

**Feature note:** `multisig` 调用点已迁移；root `--features monero-clsag/multisig` 检查仍被既有 `monero-bulletproofs` 三个 `flush` 缺失阻断，`monero-clsag` 本身无错误。

**Objective:** 新增零堆 verifier，ring 直接解压进定容 buffer，L/R 顺序复用 3-term scratch。

**Files:**
- Modify: `vendor/monero-clsag/src/lib.rs:511-566`

**Step 1:** 写失败测试。

在 forms 集成测试中调用：

```rust
let result = clsag.verify_with_scratch(
    &ring,
    &image,
    &pseudo_out,
    &msg_hash,
    &mut scratch,
);
assert!(result.is_ok());
```

测试先放 `tests/xmr_clsag_verify_noalloc.rs`，ring 使用 Task 6 提取的 Trezor KAT。

**Step 2:** 运行测试确认红。

```sh
cargo test --offline --release -p shlosilo --test xmr_clsag_verify_noalloc verifies -- --nocapture
```

Expected: FAIL — 方法不存在。

**Step 3:** 实现方法。

```rust
pub fn verify_with_scratch(
    &self,
    ring: &[(CompressedPoint, CompressedPoint)],
    I: &CompressedPoint,
    pseudo_out: &CompressedPoint,
    msg_hash: &[u8; 32],
    scratch: &mut curve25519_dalek::scratch::StrausScratch,
) -> Result<(), ClsagError> {
    if ring.is_empty() { return Err(ClsagError::InvalidRing); }
    if ring.len() != self.s.len() { return Err(ClsagError::InvalidS); }
    if ring.len() > RING_MAX { return Err(ClsagError::InvalidRing); }
    if scratch.terms_cap() < 3 { return Err(ClsagError::ScratchTooSmall); }

    let I = I.decompress().ok_or(ClsagError::InvalidImage)?;
    let I = I.key_image().ok_or(ClsagError::InvalidImage)?;
    let pseudo_out = pseudo_out.decompress().ok_or(ClsagError::InvalidCommitment)?;
    let D = self.D.decompress().ok_or(ClsagError::InvalidD)?;
    let D_torsion_free = D.into().mul_by_cofactor();
    if D_torsion_free.is_identity() { return Err(ClsagError::InvalidD); }

    let mut decompressed = HVec::<[Point; 2], RING_MAX>::new();
    for (dest, commitment) in ring {
        decompressed.push([
            dest.decompress().ok_or(ClsagError::InvalidRing)?,
            commitment.decompress().ok_or(ClsagError::InvalidRing)?,
        ]).map_err(|_| ClsagError::InvalidRing)?;
    }

    let (_, c1) = core(
        &decompressed,
        &I,
        &pseudo_out.into(),
        msg_hash,
        &D_torsion_free,
        &self.s,
        &Mode::VerifyScratch { c1: self.c1.into(), D_serialized: self.D },
        Some(scratch),
    )?;
    if c1 != self.c1.into() { return Err(ClsagError::InvalidC1); }
    Ok(())
}
```

`core` 的 `VerifyScratch` 分支使用：

```rust
curve25519_dalek::scratch::straus_optional_multiscalar_mul_scratch(
    [s[i].into(), c_p, c_c],
    [Some(ED25519_BASEPOINT_POINT), Some(P[i]), Some(C[i])],
    scratch,
)
```

R 分支使用 `[c_p, c_c, s[i].into()]` 与 `[Some(*I), Some(*D_torsion_free), Some(PH)]`。`None` 映射 `InvalidRing`；`ScratchError::TooSmall` 映射 `ScratchTooSmall`；`UnsupportedBackend` 原样映射。

**Step 4:** 运行测试确认绿。

```sh
cargo test --offline --release -p shlosilo --test xmr_clsag_verify_noalloc verifies -- --nocapture
```

Expected: 1 passed / 0 failed。

**Step 5:** 提交。

```sh
git add vendor/monero-clsag/src/lib.rs tests/xmr_clsag_verify_noalloc.rs
git commit -m "feat(clsag): add scratch-backed zero-heap verifier"
```

---

## Task 4：forms 字节切片 verifier 与分配型错误路径预防

**Status:** ✅ 完成（`600d13b7`；default/no-default 各 6 passed；规格/质量 PASS）。

**Objective:** 提供 `verify_with_scratch(..., proof_record: &[u8], ...)`，精确长度、前缀、canonical scalar 与 trailing byte 全部在分配前拒绝。

**Files:**
- Modify: `forms/chain/xmr/clsag.rs:273-326`
- Test: `tests/xmr_clsag_verify_noalloc.rs`

**Step 1:** 写失败测试。

- `record_length_mismatch_rejected`
- `record_prefix_mismatch_rejected`
- `noncanonical_scalar_rejected`
- `trailing_byte_rejected`
- `valid_record_verifies`

**Step 2:** 运行测试确认红。

```sh
cargo test --offline --release -p shlosilo --test xmr_clsag_verify_noalloc -- --nocapture
```

Expected: FAIL — `verify_with_scratch` 不存在。

**Step 3:** 实现 wrapper。

```rust
pub fn verify_with_scratch(
    ring: &[(CompressedPoint, CompressedPoint)],
    key_image: &[u8; KEY_IMAGE_LEN],
    pseudo_out: &[u8; 32],
    msg_hash: &[u8; 32],
    proof_record: &[u8],
    scratch: &mut StrausScratch,
) -> Result<()> {
    if ring.is_empty() || ring.len() > crate::types::caps::RING_MAX {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let expected_len = 32 + ring.len() * 32 + 64;
    if proof_record.len() != expected_len {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    if &proof_record[..32] != pseudo_out {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    let scalar_end = 32 + (ring.len() + 1) * 32;
    for chunk in proof_record[32..scalar_end].chunks_exact(32) {
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(chunk);
        if DScalar::from_canonical_bytes(bytes).is_none() {
            return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
        }
    }
    let mut body = &proof_record[32..];
    let clsag = Clsag::read(ring.len(), &mut body)
        .map_err(|_| ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat))?;
    if !body.is_empty() {
        return Err(ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat));
    }
    clsag.verify_with_scratch(
        ring,
        &CompressedPoint::from(*key_image),
        &CompressedPoint::from(*pseudo_out),
        msg_hash,
        scratch,
    ).map_err(|error| match error {
        ClsagError::ScratchTooSmall => ShlosiloError::new(ShlosiloErrorKind::BufferTooSmall),
        ClsagError::UnsupportedBackend => ShlosiloError::new(ShlosiloErrorKind::FeatureNotImplemented),
        _ => ShlosiloError::new(ShlosiloErrorKind::EncodingInvalidFormat),
    })
}
```

**Step 4:** 运行测试确认绿。

```sh
cargo test --offline --release -p shlosilo --test xmr_clsag_verify_noalloc -- --nocapture
```

Expected: 5 passed / 0 failed。

**Step 5:** 提交。

```sh
git add forms/chain/xmr/clsag.rs tests/xmr_clsag_verify_noalloc.rs
git commit -m "feat(xmr): add borrowed CLSAG verifier entry"
```

---

## Task 5：forms `sign_and_verify` 与 expected key image

**Status:** ✅ 完成（`fa1ce994`；23 CLSAG tests；expected-KI 与公开 verifier 接线两组 mutation；规格/质量 PASS）。

**Objective:** 签名后立即验证，绑定交易前缀 key image；失败返回 `CryptoEd25519SignFailed`，不返回部分 proof。

**Files:**
- Modify: `forms/chain/xmr/clsag.rs:116-241`
- Test: `forms/chain/xmr/clsag.rs` 内测试模块

**Step 1:** 写失败测试。

- `sign_and_verify_accepts_matching_key_image`
- `sign_and_verify_rejects_wrong_key_image`
- `sign_and_verify_verify_failure_returns_sign_failed`
- `sign_and_verify_preserves_sign_bytes`

**Step 2:** 运行测试确认红。

```sh
cargo test --offline --release -p shlosilo --lib sign_and_verify -- --nocapture
```

Expected: FAIL — 函数不存在。

**Step 3:** 实现 checked wrapper。

```rust
#[allow(clippy::too_many_arguments)] // same protocol shape as sign, plus checked resources
pub fn sign_and_verify<R: RngCore + CryptoRng>(
    input_skey: &[u8; 32],
    ring: &[(CompressedPoint, CompressedPoint)],
    real_index: u8,
    real_mask: &[u8; 32],
    amount: u64,
    pseudo_mask: &[u8; 32],
    msg_hash: &[u8; 32],
    expected_key_image: &[u8; KEY_IMAGE_LEN],
    scratch: &mut StrausScratch,
    rng: &mut R,
) -> Result<(ClsagProof, KeyImage, [u8; 32])> {
    sign_and_verify_with(
        input_skey, ring, real_index, real_mask, amount, pseudo_mask, msg_hash,
        expected_key_image, scratch, rng, |ring, ki, pseudo, msg, proof, scratch| {
            verify_with_scratch(ring, ki, pseudo, msg, proof, scratch)
        },
    )
}
```

私有 `sign_and_verify_with` 接收 monomorphized verifier closure，供故障注入；生产 wrapper 与测试共用。closure 失败且错误 kind 为 `EncodingInvalidFormat` 时映射 `CryptoEd25519SignFailed`，scratch/backend 错误保留原 kind。

**Step 4:** 运行测试确认绿。

```sh
cargo test --offline --release -p shlosilo --lib sign_and_verify -- --nocapture
```

Expected: 4 passed / 0 failed；固定熵 proof 与 raw `sign` 逐字节一致。

**Step 5:** 删除 expected-key-image guard 做 mutation，确认测试变红；恢复后复跑。

**Step 6:** 提交。

```sh
git add forms/chain/xmr/clsag.rs
git commit -m "feat(xmr): check CLSAG signatures before returning proofs"
```

---

## Task 6：提取 CLSAG KAT 并覆盖 alloc/scratch 一致性与 mutation

**Status:** ✅ 完成（`2dbddbbc`；KAT 3/3、noalloc 13/13、CLSAG 23/23；规格/质量 PASS）。Task 4 lint follow-up 独立提交 `41870335`。

**Objective:** 让外部 KAT、standalone verifier、alloc/scratch 对拍和错误路径测试共享同一组权威向量。

**Files:**
- Create: `tests/support/clsag_kat.rs`
- Modify: `tests/xmr_trezor_kat.rs`
- Modify: `tests/xmr_clsag_verify_noalloc.rs`

**Step 1:** 把 `CLSAG_01_*` / `CLSAG_02_*` 常量与 `clsag_ring` / `clsag_record` 构建器移到 `tests/support/clsag_kat.rs`。

**Step 2:** 更新 `xmr_trezor_kat.rs` 使用共享模块，保持现有 3 个 CLSAG 测试不变。

**Step 3:** 新增对拍与 mutation 测试：

- `alloc_and_scratch_verifiers_agree_on_valid_vectors`
- `alloc_and_scratch_verifiers_reject_same_mutations`
- 每个字段至少一次：`s[i]`、`c1`、`D`、key image、pseudo-out、message、ring dest、ring commitment。
- 额外形状：空 ring、ring 17、短 record、长 record、noncanonical scalar、identity/torsion point。

**Step 4:** 运行测试。

```sh
cargo test --offline --release -p shlosilo --test xmr_trezor_kat trezor_clsag -- --nocapture
cargo test --offline --release -p shlosilo --test xmr_clsag_verify_noalloc -- --nocapture
```

Expected: KAT 3 passed；noalloc/对拍文件所有测试通过，0 failed。

**Step 5:** 提交。

```sh
git add tests/support/clsag_kat.rs tests/xmr_trezor_kat.rs tests/xmr_clsag_verify_noalloc.rs
git commit -m "test(xmr): share CLSAG KAT across verifier faces"
```

---

## Task 7：host valid/invalid 零分配与独立 noalloc probe

**Status:** ✅ 完成（`6ec81075`；host 23/23、no-default 16/16；allocator 四类自检与六条零分配路径；verifier probe 93 functions reachable / 0 alloc sites；规格/质量 PASS）。

**Objective:** 同时证明 runtime alloc=0 与静态 reachable allocator sites=0。

**Files:**
- Modify: `tests/xmr_clsag_verify_noalloc.rs`
- Modify: `probes/noalloc/probe.rs`
- Modify: `probes/noalloc/build.sh`

**Step 1:** 在 `xmr_clsag_verify_noalloc.rs` 加入 thread-scoped counting allocator（复用 `tests/noalloc_runtime.rs` 模式），测量：

- valid `verify_with_scratch`
- noncanonical scalar rejection
- short record rejection
- trailing byte rejection
- wrong key image rejection

Expected: 每个 measured window 的 alloc/alloc_zeroed/realloc 均为 0。

**Step 2:** 运行 host runtime 测试。

```sh
cargo test --offline --release -p shlosilo --test xmr_clsag_verify_noalloc zero_alloc -- --nocapture
```

Expected: 5 passed / 0 failed。

**Step 3:** 在 `probes/noalloc/probe.rs` 新增独立 entry：

```rust
#[no_mangle]
pub extern "C" fn z6_clsag_verify_probe_run() {
    // Link reachability only; never executed.
}
```

entry 内构造定容 ring/proof/scratch 并调用 `shlosilo::chain::xmr::clsag::verify_with_scratch`。不得依赖生产 `tx_signer` 接线。

**Step 4:** 更新 `probes/noalloc/build.sh`，对 `z6_clsag_verify_probe_run` 生成独立 JSON：

```sh
python3 measure.py z6_probe.elf --entry z6_clsag_verify_probe_run --json z6_clsag_verify_report.json
```

**Step 5:** 运行静态探针。

```sh
bash probes/noalloc/build.sh
```

Expected: `z6_clsag_verify_report.json` 的 reachable allocator sites=0，reachable function count>0；sensitivity control 仍能看见已知分配。

**Step 6:** 提交。

```sh
git add tests/xmr_clsag_verify_noalloc.rs probes/noalloc/probe.rs probes/noalloc/build.sh
git commit -m "test(xmr): prove CLSAG verifier allocation-free"
```

---

## Task 8：device target、noalloc 门禁与 vendor baseline

**Status:** ✅ 完成（`f9cb7f4d`；pico2/forgebox noalloc PASS；vendor 13/13 replay==tree；规格/质量 PASS）。

**Objective:** 证明设备面可编译、无分配器可达，并保持 vendor 基线可回放。

**Files:**
- Modify: `patches/baseline/monero-clsag-vs-crates-io-0.1.0.diff`
- Modify: `patches/baseline/monero-ed25519-vs-crates-io-0.1.0.diff`
- Modify: `vendor/BASELINE.md`
- Regenerate: `probes/noalloc/pico2_sign_report.json`, `probes/noalloc/forgebox_report.json`

**Step 1:** 运行设备编译与 noalloc 门禁。

```sh
SHLOSILO_LIMITS=pico2 cargo check --offline --lib --no-default-features \
  --features chain-btc,chain-eth,chain-xmr --target thumbv7em-none-eabihf
bash scripts/pico2_sign_noalloc_check.sh
bash scripts/forgebox_noalloc_check.sh
```

Expected: RC=0；不得新增 allocator site；既有 frozen debt 不扩大。

**Step 2:** 重生两个 baseline diff。

- 复制 `scripts/arch/regen_baseline2.py` 到证据目录。
- 用 patch 将 `ROOT` 改为 `~/works/shlosilo-poc4-clsag-verify-129`。
- 将 `CHANGED` 缩为 `monero-clsag` 与 `monero-ed25519`。
- 运行复制版脚本。

**Step 3:** 更新 `vendor/BASELINE.md`：

- monero-clsag 修改簇增加“scratch verifier + fallible challenge”。
- monero-ed25519 修改簇增加“try_hash”。
- 变更登记写明正常签名字节不变、零 challenge 从 panic 变 error。

**Step 4:** 回放验证。

```sh
bash scripts/vendor_baseline_check.sh
git diff --name-only
```

Expected: baseline 全树 replay==tree；diff 只包含本任务批准文件。

**Step 5:** 提交。

```sh
git add patches/baseline/monero-clsag-vs-crates-io-0.1.0.diff \
  patches/baseline/monero-ed25519-vs-crates-io-0.1.0.diff vendor/BASELINE.md
git commit -m "docs: refresh CLSAG verifier vendor baselines"
```

---

## Task 9：host + LuckyFox verifier benchmark

**Status:** ✅ 完成（`5284bac1`；host/ARM 各 9 格 RC=0；规格/质量 PASS）。报告：`~/works/shlosilo-acceptance/clsag-verify-129-20261231/bench/REPORT.md`。Stack HWM：host 37,504 B，LuckyFox armv7 33,728 B。

**Objective:** 测量 ring 2/8/16 × input 1/2/4 的 verify-only 与 sign+verify 成本，不预设性能 cap。

**Files:**
- Create: `tests/clsag_verify_bench.rs`
- Create: `~/works/shlosilo-acceptance/clsag-verify-129-20261231/bench/`

**Step 1:** 实现 `#[ignore = "manual benchmark"]` 测试。

- 固定 seed 生成 deterministic primitive fixtures。
- 每个 fixture 先经 alloc verifier 与 Trezor KAT 分层背书。
- 支持 `CLSAG_BENCH_RING`、`CLSAG_BENCH_INPUTS`、`CLSAG_BENCH_SAMPLES`、`CLSAG_BENCH_OUT` 环境变量，避免 libtest 自定义参数解析。
- `Instant` + `black_box`；warm-up ≥3；正式 n ≥30。
- 输出 JSON/CSV：median、p95、min/max、stdev、proof len、fixture SHA、artifact SHA。

**Step 2:** 运行 host benchmark。

```sh
CLSAG_BENCH_RING=2 CLSAG_BENCH_INPUTS=1 CLSAG_BENCH_SAMPLES=30 \
  cargo test --offline --release -p shlosilo --test clsag_verify_bench -- --ignored --nocapture
```

对 9 个单元逐一运行并归档 stdout/RC。

**Step 3:** 交叉编译 armv7 musl 测试二进制。

```sh
env -u SHLOSILO_CHAINS -u SHLOSILO_BUILD_ROLE -u CARGO_ENCODED_RUSTFLAGS -u CARGO_TARGET_DIR \
  SHLOSILO_LIMITS=luckyfox RUSTFLAGS="-C linker=rust-lld -C link-self-contained=yes" \
  CARGO_TARGET_DIR="$HOME/works/shlosilo-acceptance/clsag-verify-129-20261231/bench/target-armv7" \
  cargo test --offline --release --target armv7-unknown-linux-musleabihf \
  -p shlosilo --test clsag_verify_bench --no-run
```

**Step 4:** 在 LuckyFox 停止产品/相机竞争后运行 9 个单元，测后恢复产品进程并核 PID/exe/args/network。只运行 headless benchmark，不刷机。

**Step 5:** 记录 stack HWM、text 增量、scratch query/used。若 B 成本不理想，启用同夹具无 scratch 内联 vartime 比较臂。

**Step 6:** 提交 bench 测试与报告生成器；报告与原始日志留在证据目录。

```sh
git add tests/clsag_verify_bench.rs
git commit -m "test(xmr): add CLSAG verifier benchmark matrix"
```

---

## Task 10：真实夹具 smoke、全量门禁与收口

**Status:** ✅ 完成（门禁 HEAD `6be01f6d`；真实夹具 3/3；全量门禁 55/55 RC=0；证据 manifest 已封存并校验通过）。

**Objective:** 用真实 1/2/4-input 夹具验证 checked wrapper，不把 primitive benchmark 当产品验收。

**Files:**
- Test: `tests/xmr_clsag_verify_noalloc.rs`
- Evidence: `~/works/shlosilo-acceptance/clsag-verify-129-20261231/`

**Step 1:** 增加真实夹具 smoke：

- `unsigned_txset_1in_fresh.bin`
- `unsigned_txset_2in_dev.bin` / `unsigned_txset_2in.bin`
- `xmr_construction_unsorted_1023.bin`（4 input）

对每条 construction 走现有签名 helper，验证：

- `sign_and_verify` 成功；
- 固定熵 proof 与 raw `sign` 一致；
- expected key image 使用 construction 派生值；
- 不修改 `tx_signer.rs`。

**Step 2:** 运行定向测试。

```sh
cargo test --offline --release -p shlosilo --test xmr_clsag_verify_noalloc real_fixture -- --nocapture
```

Expected: 3 passed / 0 failed。

**Step 3:** 运行全量门禁。

```sh
bash scripts/gates_run.sh
```

Expected: 全量 RC=0；记录实际 gate 数量与失败项。若 `scripts/gates_run.sh` 硬编码主仓路径，复制到证据目录后只改 `cd` 与日志路径，运行时 `unset SHLOSILO_LIMITS CARGO_TARGET_DIR`。

**Step 4:** 生成证据 manifest。

```sh
cd ~/works/shlosilo-acceptance/clsag-verify-129-20261231
find . -type f ! -name MANIFEST.sha256 -print0 | sort -z | xargs -0 sha256sum > MANIFEST.sha256
sha256sum -c MANIFEST.sha256
```

**Step 5:** 更新 vault 决定稿、池、交接与 todo 索引：记录实现提交、门禁、benchmark 原始数据与“待用户决定生产接线”。

**Step 6:** 提交收口文档。

```sh
git add docs/superpowers/plans/2026-12-31-clsag-zero-heap-verifier-129.md
git commit -m "docs: record CLSAG verifier implementation evidence"
```

**Stop condition:** 不修改 `tx_signer.rs`，不 push，不刷机。向用户报告 benchmark 与资源增量，等待生产接线批准；生产接线与 #130 统一真机回归另开执行批次。

---

## Task 11：checked wrapper 接入生产 tx_signer（用户已批准，2026-12-31）

**Status:** ✅ 完成（生产接线 `954ffe19`，source-face 加固 `7db01c52`；三类 wiring mutation 通过；最终门禁 adapted-run 55/55 RC=0；不设性能 cap）。

**Objective:** 将 `clsag_mod::sign_and_verify` 接入唯一生产 CLSAG 调用点，复用 BP+ prove 刚结束的 `straus`，绑定 canonical vin 顺序的 expected key image；不设性能 cap。

**Files:**
- Modify: `forms/chain/xmr/tx_signer.rs`
- Test: `forms/chain/xmr/tx_signer.rs` 内 `#[cfg(test)] mod clsag_wiring_tests`
- Docs: 本计划与 Vault 决定稿/实现记录/池/交接/索引

**Step 1:** 先加 source-face 回归 `production_clsag_loop_uses_checked_wrapper`：截取 `// ---- 9. CLSAG per input` 到 `// Audit #6 re-review` 之间的生产代码，遮蔽注释与字符串并保留 offset，提取真实 `clsag_mod::sign_and_verify(...)` 调用；断言唯一调用、raw `clsag_mod::sign(` 缺席，并按顺序断言 10 个实参（`&msg_hash` 在 `&tx_inputs[i].key_image` 前，`straus` 在 expected KI 后）。当前树必须运行期红。

**Step 2:** 将生产调用从 `clsag_mod::sign` 切换为 `clsag_mod::sign_and_verify`，参数依次传 `input_sk_bytes`、`ring`、`real_output`、`real_mask_bytes`、`src.amount`、`pseudo_mask_bytes`、`&msg_hash`、`&tx_inputs[i].key_image`、`straus`、`clsag_rng`。保持其余复制与发布顺序不变。

**Step 3:** 复跑同名测试到绿，并跑既有固定熵/复用 scratch 回归，确认签名字节不变。

**Step 4:** 做 wiring mutation：①对调 `&msg_hash` 与 `&tx_inputs[i].key_image`，要求 source-face 测试在有序实参断言处运行期红；②把真实调用换回 raw `sign` 并在注释中伪造 checked 调用，要求测试在唯一调用/raw-sign 断言处运行期红。变异必须可编译；恢复后 SHA 一致并复绿。

**Step 5:** 运行完整门禁与 no-panic/clippy 检查，记录实际 HEAD、step 数与任何非零项。

**Step 6:** 更新 Vault 与 repo 文档：生产接线完成、无性能 cap、已推送分支；CI 因 workflow 仅监听 `main`/PR 而未触发；#130 统一真机回归仍待执行。

**Stop condition:** 分支已推送；不刷机；生产固件验收归 #130。

---

## Task 11.1：最终整合复审返工（2026-12-31）

**Status:** ✅ 完成（`7db01c52`；raw-string/char-literal/空白变异、文档证据一致性与 Vault 校验均通过；最终门禁 55/55 RC=0）。

**Objective:** 关闭最终整合复审的两条 Important：source-face 对 raw string/空白变体仍可假绿；文档与证据残留接线前状态。

**Files:**
- Modify: `forms/chain/xmr/tx_signer.rs` 内 `clsag_wiring_tests`
- Docs/Evidence: repo 计划、Vault 实现记录/决定稿、`production-wiring/` 证据与 `validate_vault_129.py`

**Step 1:** 加固 source-face：mask Rust raw string（任意 `#` 宽度）与 char literal；对 masked 源码移除空白后再统计 `clsag_mod::sign_and_verify(` 与 `clsag_mod::sign(`，提取真实调用并保持 10 个有序实参断言。

**Step 2:** 新增第三个可编译 mutation：真实调用改为 `clsag_mod::sign (`（空白变体），并加入含精确 10 参的 raw-string 伪造 checked 调用；测试必须在唯一调用/raw-sign 断言处运行期红。恢复后 SHA 一致并复绿。

**Step 3:** 修正文档与证据：实现记录结论改为已接生产；全量门禁与证据入口改指 `task11-gates/SUMMARY.md`；repo/Vault 计划 frontmatter、决定稿状态同步；刷新 `task11-final.sha256`/summary 或明确标历史并指向 harden 最终件。

**Step 4:** 强化 `validate_vault_129.py`：扫描实现记录当前章节（排除已作废节）中的旧状态，断言 task11 门禁路径存在，并核对 draft/Vault frontmatter 与正文。

**Step 5:** 重跑规格、质量、最终整合三审；最终源码变化后重跑完整门禁。

**Stop condition:** 不 push，不刷机；#130 仍待执行。
