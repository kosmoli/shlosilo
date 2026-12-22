# PSBT 支持范围(审计 #4 工程项 3)

> 审计要求:"capability/设计文档明确当前只接受的 script type、是否允许
> non-witness UTXO、是否允许多 derivation/multisig、mixed input 的整体拒绝
> 策略。对未支持类型应在解析早期稳定拒绝,不能依赖后续偶然失败。"

## 现状(v0.5.0-poc4,审计 #4 整改后)

### 已支持的输入类型

| Script type | 签名入口 | 状态 |
|---|---|---|
| P2WPKH(native segwit v0) | `sign_psbt_p2wpkh` | ✅ 完整(BIP-174 + BIP-143) |
| P2PKH(legacy) | `sign_psbt_p2pkh` | ✅ 完整 |
| P2SH-P2WPKH(nested segwit) | `sign_psbt_p2sh_p2wpkh` | ✅ 完整 |
| P2TR keypath(BIP-86/341) | `sign_psbt_p2tr_keypath` | ✅ 完整(BIP-371) |
| P2TR scriptpath | `sign_psbt_p2tr_scriptpath` | ✅ 完整(BIP-371) |

### UTXO 来源策略

共享 resolver 在 review 与签名边界同时使用，不按“witness 优先”回退：

- **WITNESS_UTXO(0x01)**：仅解析协调器声明的 CTxOut；单独存在时记为
  `DeclaredWitness`，金额可信度保持未验证。
- **NON_WITNESS_UTXO(0x00)**：解析 full tx，按 BIP-174 网络序列化规则
  跳过 marker/flag 与 witness stacks，以无 witness 的 txid preimage 计算
  `dsha256`，校验 `txid` 与 OutPoint 绑定，并按 vout 取 CTxOut；成功绑定后
  记为 `VerifiedNonWitness`。
- **两者同时存在**：两者都必须成功解析，且 amount 与 scriptPubKey 逐字节
  一致才升级为 `VerifiedNonWitness`；任一 malformed 或不一致均为
  `Conflict`，返回 `EncodingInvalidFormat`，不回退到 witness 声明。
- **两者皆缺或唯一字段不可用**：记为 `Missing`，返回 `PrevoutMissing`。
- **方言策略**：tagged legacy `psbt` 要求 `VerifiedNonWitness`，仅有
  `DeclaredWitness` 时在秘密派生前返回 `PrevoutMissing`；兼容
  `crypto-psbt` 可接受 `DeclaredWitness`，但 fee 必须保留
  `FEE_UNVERIFIED` 与下界语义，不得把声明金额当成已证明的 inputs>outputs。
- **序列化格式边界**：接受 BIP-144 marker/flag 与 witness stacks，但 txid
  preimage 必须剔除 witness 数据；截断、畸形或无法精确消费的序列化稳定拒绝。

### 所有权绑定(P1-B,已关闭)

- P2WPKH:输入的 `BIP32_DERIVATION` pubkey 必须等于本机派生公钥,
  否则 `PsbtOwnershipMismatch` 拒绝签名(P1-B 整改,tests/p63 锁定)。
- fingerprint 比对:`parse_derivation_value` 返回 master fingerprint,
  上层比对本机 fingerprint,防错链签名。

### 明确不支持(解析后稳定拒绝)

- **P2WSH / P2SH-multisig 输入签名**:无对应入口;错误输入在 script
  type 判定/ownership 绑定处稳定报错,不会静默通过。
- **Taproot 多签(MuSig2 PSBT 协作字段 0x16-0x1B)**:MuSig2 密码学层
  已实现(BIP-327),PSBT 协作字段未接。
- **PSBT v2(BIP-370)**:不支持。仅 BIP-174 v0。
- **PSBT_GLOBAL_XPUB(0x01 global)**:忽略(不报错)。
- **PSBT combine / finalize / extract**:未实现(签名器角色只产出
  PARTIAL_SIG / TAP_KEY_SIG,finalizer 是 coordinator 的事)。

### Parser totality(P0-01,已关闭)

- 全部 wire CompactSize 经 `PSBT_WIRE_MAX_LEN`(64 KiB)预算 +
  非规范编码拒绝;字节域经 `take_bytes` checked_add。
- `with_capacity` 前计数钳制——任意恶意字节序列不 panic/OOM
  (tests/p001_psbt_totality.rs 12 个边界测试锁定)。

## 已知限制(非拒绝路径)

- 单 P2TR input 的 scriptpath 通过共享 UTXO resolver 获取 UTXO；strict
  `psbt` 方言保证 `VerifiedNonWitness`，兼容 `crypto-psbt` 也可能只有
  `DeclaredWitness`，此时金额保持未验证。不再使用 witness-first fallback。
- 多 derivation per key(BIP-174 允许同一 key 多路径)取第一个;
  不做全路径枚举。
- mixed input 类型(一个 PSBT 里同时有 P2WPKH 和 P2TR 输入):
  每个 input 独立签名,按各自 script type 走对应入口;签名器一次
  调用签一个 input(`input_index`),不隐式批量。
