# tests/fixtures

测试 fixture 清单(审计 #4 P1-04 要求:来源、网络、SHA-256、用途)

## sparrow_signet_12k.psbt
- **来源**: Sparrow wallet 导出的真实 signet PSBT(P6.3 BTC 互验 fixture,原路径
  `~/testTX/test.psbt`,2026-08-26 signet 广播验证通过)
- **网络**: Bitcoin signet(单输入 P2WPKH,651,157 sat)
- **大小**: 12,437 bytes
- **SHA-256**: `2ff4898ffa9c2ac922e634e48ecfe72a38c2afb51fd748aece94d0fb4c54a934`
- **用途**:
  - `tests/p63_btc_sign.rs` — BTC PSBT 签名端到端(signet 广播已裁决合法)
  - `tests/p63_btc_psbt.rs` — 解析/派生路径/UTXO 类型判定
  - `forms/ffi/c_abi.rs` — P0-C typed sign 12.4 KiB E2E(单帧超限 → multipart 路径)
- **隐私**: 测试网隔离密钥,无真实资金;可公开提交

## sparrow_signet_b3_p2tr_2in2out.psbt

- **来源**: Sparrow wallet 在真机上为 B-3 往返导出的真实 PSBT(操作员 2026-11-10 实测,
  设备固件 `bbe3bbf`;原件留在 `~/works/TMP/B-3.psbt`,这里逐字节拷贝)
- **网络**: Bitcoin signet(2 输入 / 2 输出全 P2TR,inputs seq=0xfffffffd(RBF),
  locktime 330263;in 501+502 sat → out 500 + 398 sat,fee 105 sat)
- **大小**: 774 bytes
- **SHA-256**: `739ffc0263b5acbe61353f813e3ac77d00ed33fcd686c2252b507a616d566317`
- **价值**: 第一个**真实钱包**产出的 taproot PSBT fixture。两处只有真钱包才会给的细节:
  - 输出侧 taproot 派生记在 **0x07**(`PSBT_OUT_TAP_BIP32_DERIVATION`),不是输入侧的 0x16;
    两个输出的路径分别是 `m/86'/1'/0'/0/3`(收款链)和 `m/86'/1'/0'/1/0`(**找零链**)
  - 输入侧**只带 0x16**(`PSBT_IN_TAP_BIP32_DERIVATION`),没有 segwit 的 0x06 ——
    所以币种推断也必须读 0x16,否则 signet 地址会渲染成 `bc1…`
- **用途**: `tests/review_view.rs` — taproot 找零标签 + 币种推断 + fee rate 的钉子
- **隐私**: 测试网隔离密钥(f3b9960b),无真实资金;可公开提交

## keystone_p2tr_keypath_288b.psbt / keystone_p2tr_keypath_signed_golden.psbt

- **来源**: keystone3-firmware `rust/apps/bitcoin/src/transactions/psbt/wrapped_psbt.rs`
  `test_taproot_sign` 的 PSBT 字面量(未签名件)与其 `assert_eq!` 期望输出(签名件),
  逐字节导出;该 PSBT 由 rust-bitcoin 0.32 生成并签名(BIP-371 形状)
- **网络**: Bitcoin testnet/signet(coin type 1;路径 m/86'/1'/0'/0/2;
  单输入 P2TR keypath,spent 6,588 sat → out 6,400 sat,含 TAP_MERKLE_ROOT)
- **大小**: 288 bytes(未签名)/ 355 bytes(参考签名产物)
- **SHA-256**: `6529cc6290f595195a09b1ead8fcd687d7430dc5f8ab19b93eea6367d81c07c0`(unsigned)
  / `1c725af4c1d72e329c312dd0a931348c9a8035144f5b5bb5366f819be84a7e53`(reference signed)
- **用途**: `tests/p2tr_device_path.rs` — P2TR keypath 设备签名路径(B-3/G5):
  设备入口签名 + 与参考实现逐字节比对 + 归属/prevout/sighash 类型拒绝面
- **隐私**: 上游仓库公开测试向量(测试网、无私钥),可公开提交

## core_regtest_p2sh_p2wpkh_331b.psbt

- **来源**: Bitcoin Core **v31.0.0** 原生 `walletcreatefundedpsbt` 未签名产物(本地隔离
  regtest 实例:datadir `~/works/btc-fixture-gen/regtest-data`,rpcport 18543、p2p port 18544;
  与主网生产节点完全隔离)。钱包 `fixture` 为 watch-only 描述符钱包,导入
  `sh(wpkh([f3b9960b/49'/1'/0'/0/0]026c59ed538e8f38787d7f80411423c87aa3ecf6207801bace9e8992ac465027e5))`
- **网络**: Bitcoin regtest(地址/派生按 testnet 口径:coin type 1、P2SH 版本字节 0xc4、WIF 0xef)
- **输入**: `780fe93a21fd4c0679ad508b7b2de3bb942b9a1d1ab8827e12bae6b20b6bf0a7:0`,
  100,000 sat,P2SH-P2WPKH(`a9143bd0ce93a9ba0f29e6ceadeceb702cd215e052f287`)
- **输出**: 99,867 sat → `bcrt1qf5a34hukrsp4uefsr2j5cfuze6gdw6kdegc52r`(同一测试种子
  m/84'/1'/0'/0/0 的原生 P2WPKH;fee 133 sat,无找零)
- **大小**: 331 bytes
- **SHA-256**: `30263d2a8e8a75194ae540468f951220764ba06d292be803bc73c815ba5fa0c5`
- **内容**: 4 条 input-map 记录 — NON_WITNESS_UTXO(0x00)/ WITNESS_UTXO(0x01)/
  REDEEM_SCRIPT(0x04, `001464e4dbff0202485fd4d8217cc34a8d666fece529`)/ BIP32_DERIVATION(0x06);
  output map 为空;sequence `0xfffffffd`(RBF)、locktime 0
- **用途**: P2SH-P2WPKH(BIP49)设备签名路径的输入夹具(`sign_psbt_p2sh_p2wpkh` / BIP-143
  scriptCode = redeemScript 路径);设备面 `parse_psbt` 已验证可解析、`get_witness_utxo`
  读出 100,000 sat + `a914…87`
- **隐私**: regtest 隔离链上的测试种子(entropy `f284fb6c…`、空 passphrase)派生密钥,
  coin type 1,**无真实资金**;可公开提交

## unsigned_txset_2in.bin

- **来源**: 本地 monero-wallet-cli watch-only 转账生成(`sh_p2in_view` 钱包 →
  `transfer` → `unsigned_monero_tx`;任务 4 多输入 fixture)
- **网络**: Monero mainnet(单笔 0.0007 XMR;**2 输入** / 2 输出;fee 44,440,000 原子单位)
- **大小**: 3,529 bytes
- **SHA-256**: `f63e774cfd8f5730262744209fe4f8845126139b077fbd5c2ebc035315bf6542`
- **用途**: `tests/p64_xmr_multi_input.rs` — 2-input 解密/解析/签名(host 侧多输入
  回归基线;设备密钥版 fixture 另行生成)
- **隐私**: 主网小额测试钱包(多输入回归原料),无真实资金

## unsigned_txset_2in_dev.bin

- **来源**: 同上流程,但钱包 = **设备确定性钱包**(entropy → Keystone Monero 路径
  m/44'/128'/0'/0/0 → spend/view;地址 4844Nk4X…;`sh_dev_correct` watch-only)
- **网络**: Monero mainnet(2 输入 × 0.00035 / 2 输出;fee 44,380,000 原子单位)
- **大小**: 3,450 bytes
- **SHA-256**: `8c25c47fd3e6dc1d4c6144d7b96c41f71c24c7b20540c496cd4806864e374791`
- **用途**: 设备端 2-input 签名回归输入(`entropy <dev entropy>` + multipart UR
  分帧喂料 + `xmrseed 77×32` A/B;驱动 `flux/pico2/bench/xmr_2in_bringup.py`)
- **隐私**: 主网小额测试钱包,无真实资金(加密于测试钱包 view key 之下)
- **✅ 已广播上链(2026-09-15 主网)**: 设备签名(2-input, 19.27 s, blob 6119 B,
  与 host A/B 逐字节一致 `d504cf77…`）→ 解密提取 raw tx(2219 B, 与 host 测量一致)
  → monerod `send_raw_transaction` **全项验证通过**(double_spend/invalid_input/
  overspend/sanity/low_mixin 全 false)→ 打包 **h=3763087**, tx
  `ebc663d6314c0814dec471b334d5cb4e494aabaad3ab3f6d8cc08806f8c9b6d1`
  (收款侧 p2in 0.00065 已确认)。广播脚本 `flux/pico2/bench/xmr_broadcast.py`。
- **✅ 互操作缺口已修复（2026-09-15）**: 根因 = `tx_destination_entry.amount` 在 monero 里是
  **VARINT**（`VARINT_FIELD(amount)`；与 `tx_source_entry.amount` 的固定 8B 不对称——经典坑）。
  旧 writer 写成固定 u64 → 每个 destination entry 后错位 7 字节 → monero 拒绝整份文件。
  修复后（commit `e0fe4d1`）**两侧均验证**：
  - host 签的文件 → `submit_transfer` 全流程接受（解析 → 确认 → key images → 提交）；
  - **设备（fce3d9d 固件）签的文件** → 同样全流程接受（blob 6098 B，
    sha256 `cf724941…`，与 host 参考逐字节一致；设备输出格式 = 修复后格式）。
  - 固定熵下 txid `ebc663d6…` 与 raw-tx 路径广播的同一交易（修复只改容器不改语义）。

## unsigned_txset_1in_fresh.bin / signed_txset_1in_fresh.bin

- **来源**: 全新收官链（2026-09-15 深夜）——A' 充值 0.0009 → watch-only（key images 校正后）
  `transfer 0.0006 → p2in` 生成 unsigned；设备（fce3d9d）签名产出 signed。
- **unsigned**: 1,970 B；sha256 `f97b60ac…`；**单输入**（0.0009）/ 2 输出（0.0006 + 找零 0.00026942；
  fee 30,580）。
- **signed（历史外部 oracle）**: 3,986 B；sha256
  `c89ba0fcbf2aae1c2b7e40d0b262776a517358f70b6374b2a0eafd9024b7316b`；固定熵（0x77×32）A/B
  —— **设备输出与 host 参考逐字节一致**。
- **链上记录**: `submit_transfer` 提交 → 打包 **h=3763123**，tx
  `2d2c40d1c22d9a4cb140d46b46fd5114f389a864f1767d872e1a862f55ce5ca3`（收款方 p2in 0.0006 已确认；
  发送方输入 spent=True、找零入账）。
- **用途**: unsigned 是单输入回归 vector；signed 保留为 wallet2/设备**外部协议、vin 与 key-image
  oracle**（解密明文中前 78B 的 framing + ring offsets + key image 必须与当前 signer 逐字节一致）。
  **2026-12-17 完整 construction digest RNG 绑定修复后，它不再是当前 signer 的全字节期望输出**；
  当前全容器固定熵金标见 `ours_signed_dev_1in_fresh_rngctx.bin`。
- **隐私**: 主网小额测试钱包数据，无真实资金。

## ours_signed_dev_1in_fresh_rngctx.bin

- **来源**: 2026-12-28 由 `golden_wallet2_bytes::dump_ours_signed_dev_1in_fresh_rngctx_gold`
  从**真实当前 signer** 重生成；wallet 熵 `DEV_WALLET_ENTROPY`、签名固定熵 `0x77×32`、与
  `golden_resign_dev_1in_fresh_matches_signed_gold` 相同的 0..4 gap-record 形状。#126 RNG contract v2
  将 TxKey/BP+/CLSAG 流绑定到 RequestDigest + tx ordinal + canonical construction context，
  signed bytes 有意改变；旧件 `f154568a…` 已归档到
  `~/works/shlosilo-acceptance/rng-contract-126-20261217/phase3/task3-4/archived-goldens/`。
- **网络**: Monero mainnet
- **大小**: 4,082 bytes
- **SHA-256**: `69d0a88ee402e365f0691f2ad16f8f9a32eaf8f357acc5e46fd20d39639e666c`
- **用途**: `tests/golden_wallet2_bytes.rs` —— DEV 单输入固定熵 re-sign 的**当前全容器逐字节金标**。
  2026-12-17 RNG-context 安全修复让 TxKey/BP+/CLSAG 流绑定完整 canonical construction digest；
  2026-12-28 #126 进一步绑定 RequestDigest/tx ordinal 并重录。两输出零 encrypted PID 不显示审阅行，
  也不进入 recipient-ECDH 分支；三输出及以上零 encrypted PID 仍是真实 PID。外部 `signed_txset_1in_fresh.bin`
  保持只读协议/vin/key-image oracle 职责。
- **隐私**: 主网小额测试钱包数据，无真实资金；加密于公开 DEV fixture view key 下。
- **⚠️ 入库**: `.gitignore` 的 `*.bin` 会吞掉新 fixture，必须 `git add -f` 后用
  `git ls-files` 核实真在索引里。

## tx2_cake_real_unsigned.bin

- **来源**: 真实 Cake Wallet 构造的 unsigned 容器（tx2 案：add-keys funding tx 的 change
  input；2026-10-17 归档，d0cd00c 取证探针同批）
- **网络**: Monero stagenet (reproduction of the mainnet tx2 shape)
- **大小**: 2,068 bytes
- **SHA-256**: `5a20f5288bd024d0150518dc30ea94b416b4a252b0d9f1731da517e1c212aa1a`
- **用途**: `tests/tx2_whitebox_tools.rs` 两个 CI pin 的唯一输入——
  `sign_real_cake_unsigned_addkeys_change_input`（**2026-10-21 已翻绿**：真实 Cake 容器
  按原样签名通过，现为正向回归断言）+ `control_sign_real_cake_unsigned_addkeys_stripped_signs`
  （剥 add-keys 的对照组）。⚠️ 本行此前写的是「MUST-RED、签名路拒收」，那是 `cc777c5`
  修复前的状态，已过时；同一批过时说明在 `pin_signed_key_images_wallet_indexed.rs` /
  `pin_import_key_images_pollution.rs` 的 strip 注释里，2026-11-30 一并清掉。
- **隐私**: 加密于 `TX2_LAB_VIEW_SK`（lab 测试钱包 view key，密钥本身已内嵌
  `tests/tx2_whitebox_tools.rs` 公开）；容器不含任何 spend secret。按「公开 fixture
  密钥可内嵌进仓换覆盖」政策入库——pin 须 enforced 进 CI，不留 env 门禁。
- **⚠️ 入库教训**: `.gitignore` 的 `*.bin` 规则会静默吞掉新 fixture（本文件曾因此缺席，
  clean-checkout CI 39365890921 编译挂）——新增 fixture 后必须 `git add -f` 并
  `git ls-files` 核实真在索引里。

## xmr_cake_mainnet_empty_original.bin

- **来源**: 2026-12-05 真实 Cake Wallet 主网 TEST2 扫码录像 `IMG_0295.MP4` 重组出的
  `ur:xmr-txunsigned` 容器；原件与取证脚本在
  `~/works/shlosilo-acceptance/xmr-review-semantic-gate/unsigned-phone-img0295/`
- **网络**: Monero mainnet（1 输入 / 1 funded 收款输出 + 1 个零金额 privacy dummy；链上 2 vouts）
- **大小**: 1,772 bytes
- **SHA-256**: `5b35bf6aa6dae4510df69b772dd61e5df26a505617e4ebe2bb4eeb8a69ef4eba`
- **用途**: `tests/xmr_review_real_cake.rs` —— 真实钱包输入的回归钉子。Cake 的
  `tx_destination_entry.original` 为空，wallet2 按输出公钥 + 主网子地址前缀 `0x2a`
  派生规范地址；审阅门必须复现同一语义，不得拒签或显示 `ADDRESS UNAVAILABLE`。
- **零金额 dummy**: `splitted_dsts` 含 `amount=0` 且匹配零 change 地址的 wallet2 privacy
  dummy。review 只显示 funded recipient group（`OUT 1`），签名器必须保留真 vout，按 change
  地址排除 additional-key 计数，并使用实际 output index 派生。`tests/xmr_zero_dummy_output.rs`
  同时钉住真实 wallet2 signed 形状、direct signer、capability cold-map 与真实 PID 解密。
  `Wallet2Owned` 只收钱包自有输出：真实 Cake 的随机外地 dummy 应排除；测试另用 wallet-owned
  零 dummy 验证 `change_owned` 不会被零金额门丢弃，并复算真实 receiver KI。planner 去重历史
  必须排除 change destination；`same_key_zero_dummy_first/last_pid_is_receiver_decryptable`
  钉住同 key pair 的 mixed-kind duplicate 不会把 `TxPub` 错退为 `rG`。
- **隐私**: 加密于公开测试钱包 TEST2 的 view key；seed 已内嵌测试文件，无真实资金。

## xmr_cake_mainnet_zero_dummy_wallet2_signed.bin

- **来源**: monero-wallet-cli v0.18.5.1 对 `xmr_cake_mainnet_empty_original.bin` 执行
  `sign_transfer` 的真实输出；CLI 明确报告 `1 dummy output(s), no change, dummy encrypted
  payment ID`。证据：`~/works/shlosilo-acceptance/xmr-edge-cases-20261226/reports/wallet2-sign-cli/`。
- **网络**: Monero mainnet
- **大小**: 8,043 bytes
- **SHA-256**: `0d69b45ec5a83344679492409e18a6170cb69a5cffde74fd37e45077962b2888`
- **用途**: `tests/xmr_zero_dummy_output.rs` 的独立 wallet2 oracle。wallet2 在签名前
  `std::shuffle` destinations，因此只断言“1 recipient + 1 dummy、无 additional keys、有 dummy
  PID、两者可按各自 ECDH 复算”，不把随机输出顺序当索引契约。
- **隐私**: 加密于公开测试钱包 TEST2 的 view key；无真实资金，未广播。

## test2_outputs_all.bin

- **来源**: 2026-12-21 从 TEST2 主网 watch-only 钱包的只读快照经 Cake `libmonero_wallet2_api_c` 执行 `exportOutputs(all=true)` 导出；快照源为 `~/works/shlosilo-acceptance/luckyfox-xmr-double-spend-2f918288-20261207/wallet-snapshot-current/`，导出脚本与日志在 `~/works/shlosilo-acceptance/retained-indices-20261221/test2-export/`
- **网络 / 钱包**: Monero mainnet / TEST2（公开测试钱包）
- **大小**: 8,836 bytes
- **SHA-256**: `5296d23347f167085ae7ffd9377bb6bf495a4482e1c563608c034a6c77a58b08`
- **用途**: `tests/f1_cabi_sign_smoke.rs` 的真实 output-export 表；每条 retention record 的 `out_pub` 与 `(major,minor)` 来自同一条 detail，前 13 条 key image 与历史 `KI_HEX` 金标对拍。key image 按 wallet2 候选顺序派生（main tx key，随后 indexed/sole additional key）；真实 export 覆盖全部 owned destination，完整候选保持 12120 B / `fc16c3c8…` 旧金标。单索引变异对照只隔离一个 TKI omission，见 `golden-isolation-ab.log`。
- **隐私**: 加密于公开 TEST2 view key；不含 spend secret。`.gitignore` 的 `*.bin` 规则要求 `git add -f` 入库。

## test0830_outputs_all.bin / test0830_cli_ki_all.bin

- **来源**: monero-wallet-cli（test0830 主网测试钱包，曾收 0.001 XMR 实验金）：
  `export_outputs all`（output export 请求容器）+ `export_key_images all`
  （CLI 自算 key image **金标**容器）。2026-10-08 watch-only 对拍实验产出，
  原存 `/tmp/test0830_*`（real_fixture.rs 的 ignored 材料），2026-10-20 入库。
- **网络**: Monero mainnet
- **大小**: 240 / 260 bytes
- **SHA-256**: `2f3e238ae3de63452521d8311a6cdf6fb2dc52e429847bab668f2ebc3d9f59ee` /
  `504395b804b72160668caecd755f058ab4d7474ed9a319c56ddbc1d48b3a68cb`
- **用途**: `tests/golden_wallet2_bytes.rs` —
  output export 金标（容器 magic 版本字节 `\x04` + 明文 epee 解析字段逐项钉值）；
  key image export 金标（**我方计算的 key image == CLI 自算金标 32B 逐字节**；
  容器版本字节 `\x03`；record wire parse→re-serialize 恒等；64B 伴随签名/信封
  含随机 nonce，只验签不比字节）。
- **隐私**: 主网测试钱包（dust 级）；spend/view 密钥内嵌
  `tests/golden_wallet2_bytes.rs`（`TEST0830_*_SK_HEX`），按「公开 fixture 密钥
  可内嵌进仓换覆盖」政策（tx2 先例）。⚠️ 含 spend secret——若 Kosmo 不接受，
  撤下密钥改 env 门禁即可（测试代码已集中两个常量）。

## unsigned_fc_addkeys3.bin

- **来源**: `~/works/xmr-stagenet-lab/watchonly_probe/signed_rt/fc/unsigned_monero_tx`
  —— monero-wallet-cli v0.18.5.1 `--stagenet` watch-only `transfer` 产出（真链
  add-keys 形状：注资 tx 付两个 own subaddress → extra 带 **3 条 additional tx
  keys**；SIGNED_TX_PARSE_FAIL_REPORT.md §9.2）。
- **网络**: Monero stagenet
- **大小**: 2,752 bytes
- **SHA-256**: `78f5528192e2e9de49b5f7cd2270d450b77623808495b10f0b0d19a5defbe58f`
- **用途**: `tests/golden_wallet2_bytes.rs` — 池 §40「additional_tx_keys 非空真链
  情形」的 parse→re-serialize 逐字节对拍（fixture guard 断言 add_keys==3）。
- **隐私**: stagenet 实验钱包；lab 密钥由公开 fixture 熵 `[0x22;32]` 派生（已在
  `tests/xmr_subaddr_sign_roundtrip.rs` 公开），无真实资金。

## unsigned_fa_subaddr.bin / unsigned_fb_change.bin

- **来源**: 同批 `signed_rt/{fa,fb}/unsigned_monero_tx`（wallet2 CLI watch-only
  `transfer`）：F_A = subaddress-input 形状（spend from index 1）、F_B =
  change-input 形状（change 回 own address，主 tx key 派生）。
- **网络**: Monero stagenet
- **大小**: 1,970 / 1,974 bytes
- **SHA-256**: `6fa318d3a5a3ada2b6adc29b882e4affcbbc07e59938aa1256e05df6f65e7e8f` /
  `f0ba89f6db649899b0410508fc764d7db2e491dfcbf001799bb0f2dff4faf251`
- **用途**: `tests/golden_wallet2_bytes.rs` — 两种真链 source 形状的
  parse→re-serialize 对拍；fa 另作固定熵 re-sign 金标的输入。
- **隐私**: 同 fc。

## gold_signed_fa.bin

- **来源**: `signed_rt/fa/gold_signed.bin` —— **monero-wallet-cli v0.18.5.1
  `sign_transfer` 自签金标**（2026-10-16 三重对拍轮，SIGNED_TX_PARSE_FAIL_REPORT §3）。
- **网络**: Monero stagenet
- **大小**: 4,110 bytes
- **SHA-256**: `a07804aeef14c995fa86859e85441b806a8bdd6dca09dc4e05fb7816d702d462`
- **用途**: `tests/golden_wallet2_bytes.rs` — **跨实现**确定性区段逐字节对拍：
  我方签名明文前 78B（ring 偏移 + key image）== wallet2 金标明文前 78B；
  78B 后按设计分歧（vout output key 含随机 r），首个分歧点=78 被钉死。
- **隐私**: 同 fc（加密于 lab view key 下；key 由公开 fixture 熵派生）。

## ours_signed_fa.bin

- **来源**: `signed_rt/fa/ours_signed.bin` 一脉的我方产出，当前由
  `golden_wallet2_bytes::dump_ours_signed_fa_gold` 同产品签名径生成
  （`capability_sign::sign_with_options`，wallet 熵 `[0x22;32]`、签名固定熵
  `0x77×32`、0..8 gap records）。**2026-12-28 重生成**：#126 RNG contract v2 将
  TxKey/BP+/CLSAG 流绑定到 RequestDigest + tx ordinal + canonical construction context，
  signed bytes 有意改变。旧件 `7e0e6735…` 已归档到
  `~/works/shlosilo-acceptance/rng-contract-126-20261217/phase3/task3-4/archived-goldens/`。
- **网络**: Monero stagenet
- **大小**: 4,078 bytes
- **SHA-256**: `9d2ff1fe5a03b73d61532f56d130fe7763ef021cfe435712f5fd515200298d76`
- **用途**: `tests/golden_wallet2_bytes.rs` — 固定熵 re-sign 确定性金标：
  **整容器逐字节恒等**（信封 + tx_bytes（vout keys + CLSAG）+ construction
  data（含 `extra`）+ key_images 尾部）。跨实现对拍的「我方」一侧亦取此件。
- **隐私**: 同 fc。

## st1019_signed_container.bin / st1019_signed_plain.bin

- **来源**: 2026-10-19 手机双花案取证（池 §47）：`~/works/1019-st/` 30 帧 QR 照片
  → fountain 重组出真机容器（原 `/tmp/st1019_blob_full.bin`）+ 其解密明文
  （原 `/tmp/st1019_plain_full.bin`，/tmp 会被清理故入库）。
- **网络**: Monero mainnet（tx2 案真链流程）
- **大小**: 5,865 / 5,772 bytes
- **SHA-256**: `fbe7ef83da221037fe666497f8ea77d798e760dc18779ebee248f67e84cde55f` /
  `99416f22dfe9fb3dca07763ea86d6eb052623ddc8bb63434f7c4f151f6a2d087`
- **用途**: `tests/golden_wallet2_bytes.rs` — 真机流程容器
  **decrypt == 金标明文逐字节**（信封验签 + ChaCha keystream 全链恒等）。
  signed 明文无 parser → parse→re-serialize 面为缺口（见任务报告）。
- **隐私**: 主网 tx2 lab 钱包产物；容器不含 spend secret；解密 view key 由公开
  fixture 熵 `[0x22;32]` 派生（已随 `TX2_LAB_VIEW_SK` 公开）。

## oracle_unsigned.bin

- **来源**: wallet2 `monero-wallet-rpc` `transfer` JSON-RPC 响应截留
  （2026-10-07，`/tmp/unsigned_resp.json` → `take_oracle.py` 抽出
  `unsigned_txset`；amount 150000000 / fee 30580000，单输入）。
- **网络**: Monero mainnet（DEV 钱包 A'）
- **大小**: 2,045 bytes
- **SHA-256**: `17ac0c377378ac3738fc55d041599cb2db7f4ac21df2e2aad4df5070369c7c97`
- **用途**: `tests/golden_wallet2_bytes.rs` — wallet2 **RPC 路径**产出的 unsigned
  容器 parse→re-serialize 对拍（与 CLI 路径互补）。
- **隐私**: 主网测试钱包 A'（DEV，dust 级）；密钥 = 公开 fixture 熵
  （`DEV_WALLET_ENTROPY`，等价于已公开的 `DEV_SPEND_SK`）。

## core_regtest_p2pkh_{1in1out,2in1out,abhash_1in1out}.psbt (B-9)

- **来源**: 隔离 regtest 实例现造（Bitcoin Core v31.0.0，datadir
  `~/works/shlosilo-acceptance/b9-legacy-p2pkh/regtest`，RPC 18543；**未触碰**生产主网节点
  与 signet 节点）。资助交易付款给项目测试种子 `m/84'/1'/0'/0/{0,11}` 的 **P2PKH** 地址
  （`mnZK8WZnbLaGEyk625peoLc3vyvSiSi9WM` / `mfzHzLLrD6WcPJjya2aVvTnrMThXRYGQfD`），
  花费交易由 Core 自己 `signrawtransactionwithkey` 签名 → 该签名即金标。
  造件脚本：`build_fixtures.sh` / `build_fixture_c.sh` / `build_psbt_fixtures.py`（同目录，
  与本文件同级归档在 `~/works/shlosilo-acceptance/b9-legacy-p2pkh/`）。
- **网络**: Bitcoin regtest；花费版本 2、locktime 0、输入 sequence `0xfffffffd`。
- **大小 / SHA-256**:
  - `1in1out`: 387 B `0f9b76dca5e40d6e7b0b6f75bcd6b18d7437da5909714c526233549d79dc37c1`
  - `2in1out`: 332 B `1604033447c0d0d3a881f675254b4e69bc648246212fb8b470d6604dff63a7e7`
  - `abhash_1in1out`: 387 B `2e36c8ec6d1b51204ed04ae2ed39ea3662f3d94074423a5355eb317936249191`
- **形状（故意各不相同，覆盖钱包真实给法）**:
  - `1in1out` — 输入带 **NON_WITNESS_UTXO (0x00)**，内含完整的 **segwit 序列化**资助交易
    （marker/flag + witness 段排在 outputs 之后）；legacy 输入的 BIP-174 正规形状。
  - `2in1out` — 同一把键的两个 UTXO，输入带 **WITNESS_UTXO (0x01)**；legacy preimage 无
    `hashPrevouts`，BIP-143 形状的实现在这一条与单输入那条之间必有一条过不去。
  - `abhash_1in1out` — spent pubkey hash = `052babcd1f24c1d0aaf940396efcc40f333a80c4`
    （**含 0xab**）。这是唯一能分辨「opcode 级删 OP_CODESEPARATOR」与「按字节删」的形状：
    按字节删会把 push 内的 0xab 一起吃掉，签出不同 digest，节点必拒。
- **金标（Core 的签名交易，逐字节对照）**: 见 `tests/btc_legacy_p2pkh_core_gold.rs` 里的
  `GOLD_1IN1OUT` / `GOLD_2IN1OUT` / `GOLD_ABHASH` 常量（Core 用 RFC 6979 确定性 nonce，
  与我方 `ecdsa_secp256k1` 同法，所以断言是**逐字节相等**而非仅验签）。
  金标 txid: `def876c2…5494f98` / `b3c5ecba…7cf…` / 见常量。
- **用途**: `tests/btc_legacy_p2pkh_core_gold.rs` — B-9 legacy P2PKH 零堆签名的共识 oracle；
  `forms/chain/btc/psbt.rs` 的 `non_witness_utxo_walker_binds_txid` — 0x00 走查器（txid 绑定 /
  vout 越界 / 篡改拒绝）。
- **隐私**: regtest 隔离密钥（项目测试种子，同 `f3b9960b`），无真实资金；可公开提交。

## cake_legacy_frames.txt (B-9 真机取证)

- **来源**: 2026-11-14 用户实机测试的 Cake Wallet `ur:psbt` 两帧屏幕照片，
  经 `zbarimg --raw` 解出（`~/works/shlosilo-acceptance/b9-legacy-p2pkh/` 留有
  逐帧文本与 PSBT 走查脚本）。设备当时固件 `0733482`（B-9 之前）拒签，报
  `sign failed / request not from this wallet / code fff1`（rc = -15 = `PsbtOwnershipRejected`）。
- **请求形状（真实钱包的非标准两处）**:
  - `BIP32_DERIVATION` 声明 `m/44'/0'/0'/0/0` + 指纹 `00000000`，但该记录里的
    **公钥 `0294b210…9ef89f` 其实是测试种子 `m/84'/0'/0'/0/0` 的键** —— Cake 的
    watch-only 钱包只持有我们导出的 BIP-84 账户键，却按自己的用途层级写路径标签。
  - `NON_WITNESS_UTXO (0x00)` **存在但值为 0 字节**（BIP-174 要求整笔前序交易），
    所以请求本身不含任何 prevout 信息。
- **大小 / SHA-256**: 422 bytes / `fe24d773586a187b85b29f7ac9e222134bed9fbc3d7481dabdafae2de183c849`
  （两帧文本，payload 重组后 163 bytes）
- **用途**: `tests/cake_legacy_p2pkh_real.rs` — ①Cake 方言必须签得出来（265 B，含
  `FINAL_SCRIPT_SIG` 0x07、无 0x08、scriptSig 携带记录里那把公钥）；②严格方言
  `crypto-psbt` 仍拒同一份畸形请求（`EncodingInvalidFormat`）。
- **隐私**: 只是已签未广播的请求 + 测试种子键；无真实资金。

## eth_mainnet_1559_raw.json (E-2 外部 oracle)

- **来源**: 2026-11-24 从公共主网 RPC `ethereum-rpc.publicnode.com` 取
  `eth_getTransactionByHash` + `eth_getRawTransactionByHash`（经 mihomo 代理）。
  两笔真实主网 EIP-1559 交易，主网 block 26482968：
  - `0xf8c78e68c15e4311edd542b20eda40cb4f290f7dfa459d02a210ebab53cd1846`
    （calldata 772 B，`yParity=1`，tip 0，signed 884 B）
  - `0xaf1a2574224d75820419a310ac6dbbab87734614d8eb38c515decb7d684b48ae`
    （纯转账 21,000 gas，`yParity=0`，signed 118 B）
- **内容**: 每笔的 12 字段（chainId/nonce/tip/fee/gas/to/value/data/accessList +
  yParity/r/s）、发布方 sender、以及**完整已签名原始字节**。字段值与原始字节已用
  独立 RLP 解码器交叉核对（`r`/`s` 在 JSON 里是 quantity 形式，缺前导零，比对时按
  32 字节左填充）。
- **大小 / SHA-256**: 5,080 bytes / `21d12d1e3b8a80a68b98e04ad2cbc26d9bc5f2952474b793dcdaf43d82758790`
- **用途**: `tests/eth_mainnet_recovery.rs` —— 用**我们自己的** `eip1559::signing_hash`
  重算签名哈希，再用**我们自己的** `eth::sign::ecdsa_recover` 从 `(r,s,yParity)`
  恢复公钥、取 keccak 后 20 字节，必须等于发布方 sender。这是 EIP-1559 摘要与 `v`
  语义唯一的外部锚点（keystone 树里没有已签名 1559 夹具，见
  `docs/eth-signature-codec.md`）。毒丸：翻转 yParity 必须恢复出**不同**地址。
- **隐私**: 主网公开链上数据，无密钥材料；可公开提交。

## xmr_stagenet_lab_unsigned.bin

- **来源**: `~/works/xmr-stagenet-lab/artifacts/unsigned_txset.bin`（同一件的别名
  `artifacts/unsigned_monero_tx`），逐字节拷贝。monero-wallet-cli v0.18.5.1 `--stagenet`
  **watch-only** `transfer 0.001 XMR 回自己` 产出的 `dump_tx_to_str` 容器
  （`Monero unsigned tx set\x05` + `encrypt(view_sk)`）；造件脚本 `make_unsigned.py`。
- **网络**: Monero **stagenet**（真链 faucet 到账 0.1 XMR 后构造；不碰主网）
- **钱包**: BIP-39 熵 `0x22×32`（stagenet 测试件，可公开）→ 设备同钥派生
  spend/view；对应 BIP-39 seed hex
  `70917bed4c059d5cefa8511eb432b7a39cfb96ef6687e72e68f61abb5d038e94c3c8251a7aef75ae2e641c9d6500ab3ac0bcb9e26abfa06a2c62ef77fb1fcb5f`
  （`flux/luckyfox` 的 `--seed-hex`、root 侧测试的同名常量）；stagenet 地址
  `59XTb28LSyCW8V1vMQZcfLFNuVUTTm8rp23NRiULyUbdQ8eWa4kNygGdCMjuTF8yHW7kySrSq7qbQLfkaPAycvEBDdVAWtX`
- **大小**: 2,052 bytes
- **SHA-256**: `346d8e4ad3be75134aebe14160502db229280d2b57e96bdd4addb25b36feb788`
- **金标（钱包自己的 `describe_transfer`，本文件所有金额断言的唯一来源）**:
  **1 输入 0.1 XMR** → 付自己 **0.001 XMR** / **找零 0.09896958 XMR** 回同一地址 /
  **fee 0.00003042 XMR** / ring 16。`tests/xmr_review_page.rs` 与
  `flux/luckyfox/tests/xmr_review_pages.rs` 逐字钉这五个数（对不上就是解析或字段取错，
  **不许改断言**）。
- **注意**: 与仓里既有的 `unsigned_txset.bin`（`85fd30ae…`）**不是同一件**——那一份是
  主网 1 入 2 出的另一笔，别的测试在用，不要混用/替换。
- **用途**:
  - XMR 审阅面金标（设计 2026-11-30 §9）：`review::build_xmr_request` 出页，
    `tests/xmr_review_page.rs` 钉行文与金额；
  - 载体产品面：`flux/luckyfox/tests/xmr_review_pages.rs` 用 `--dump-pages` 驱动真二进制，
    钉"出页 + 页上无载荷派生字节 + 错 seed 固定词拒签"；
  - 会话签名腿的端到端材料（`--dump-frames` 同一夹具）。
- **隐私**: stagenet 实验钱包，无真实资金；容器加密于该钱包 view key 下，密钥由已公开的
  fixture 熵 `0x22×32` 派生（同 `tests/xmr_subaddr_sign_roundtrip.rs` 政策）。
- **⚠️ 入库教训**: `.gitignore` 的 `*.bin` 会静默吞掉它——新增后必须 `git add -f` 并用
  `git ls-files` 核实真在索引里（`tx2_cake_real_unsigned.bin` 的同一个坑）。

## xmr_leg3_{never_paired,after_pairing,offset8}.bin

- **来源**: `/home/komo/works/shlosilo-xmr-leg3-transfers-20261209/fixtures/` 的
  2026-12-09 归档件，逐字节复制；Monero stagenet 钱包经 wallet2
  `dump_tx_to_str` / `export_outputs(all=false)` 产出的真实 `unsigned_tx_set` v2。
- **网络 / 钱包**: Monero stagenet；公开实验熵 `0x22×32` 经 `KeySession` 派生
  view key，无真实资金。
- **大小 / SHA-256 / transfers 元组**:

  | fixture | 大小 | SHA-256 | offset / total / count |
  |---|---:|---|---|
  | `xmr_leg3_never_paired.bin` | 4,728 B | `e7c797902561b03d00c70752f4b8a26110d9bd377438fd3cda0307d1752680d9` | 0 / 14 / 14 |
  | `xmr_leg3_after_pairing.bin` | 2,066 B | `5a14229de34adf97dfe21eed1f7356f352abd7fc6c96d6e97ee7959a4d66ab69` | 14 / 14 / 0 |
  | `xmr_leg3_offset8.bin` | 2,225 B | `aa174432593ca4c5856cad0286cf5e46f998954efa04a59d007b4aa7592c8def` | 8 / 10 / 2 |

- **用途**: `tests/xmr_leg3_transfers.rs` —— 真实 leg-3 suffix 的 offset/total/count
  金标、严格解析与曲线点校验、轻量 review 解析器保持 `transfers: None` 的回归钉子。
  `after_pairing` 证明已配对前缀仍可携带 `total=14` 的空 suffix。
- **隐私**: stagenet 实验钱包，容器加密于公开实验熵派生的 view key；可公开提交。
- **⚠️ 入库教训**: 与其它 `.bin` fixture 一样受 `.gitignore` 的 `*.bin` 规则影响，
  入库时必须 `git add -f` 并用 `git ls-files` 核实。

## xmr_leg3_never_paired_frames.txt

- **来源**: `/home/komo/works/shlosilo-xmr-leg3-transfers-20261209/ur-frames/xmr_leg3_never_paired.txt`
  逐字节复制；真实 Monero stagenet wallet2 never-paired `unsigned_tx_set` 的 UR fountain
  帧归档，对应上文 `xmr_leg3_never_paired.bin`（14 条 leg-3 transfers）。
- **网络 / 钱包**: Monero stagenet；公开实验熵 `0x22×32` 经 `KeySession` 派生 view key，
  无真实资金。
- **大小**: 24,188 bytes；76 个 UR 帧（帧头 `1-37` … `76-37`，含 fountain 冗余帧）。
- **SHA-256**: `77704ed3f4c8f79c602608171d75f612075f7142ec495bdcbf95482256cade2b`
  （复制后实测，与源文件逐字节相同）。
- **用途**: `flux/luckyfox/tests/product_dry_run.rs` 的 keyed no-pairing 产品流回归：
  从 `WireView::Indexed` 经 `input wire` 切到 keyed，扫描公开 lab plate 与本帧集，
  断言只发 `xmr-txsigned`、不发 `xmr-keyimage`；再解码、解密并断言 positional
  `key_images` 为空、`tx_key_images.len() == 16`。
- **隐私**: stagenet 实验钱包，容器加密于公开实验熵派生的 view key；可公开提交。

## xmr_multi_tx_unsigned.bin / xmr_multi_tx_test2_seed.hex

- **来源**: 2026-12-25 LuckyFox multi-txset smoke 的真实 watch-only wallet2 夹具，从
  `trezor-borrowings-128-20261222/p0-close/luckyfox-dfc150a2-smoke/multi-txset/watch32b/multi-tx-unsigned-zero.bin`
  逐字节复制（同目录 `multi-tx-unsigned.bin` 是旧非零变体，勿用于本回归）；seed 从同批
  `multi-same-address/test2-seed.hex` 逐字节复制。
- **网络 / 钱包**: Monero mainnet / TEST2 公开测试钱包；两笔交易分别为 1 输入 / 2 输出和
  2 输入 / 2 输出，均含有效找零，`unlock_time=0`，两笔费用不同。
- **大小 / SHA-256**:
  - `xmr_multi_tx_unsigned.bin`: 5,253 B，
    `72f2c4bff7e493894b1803ff41f91607575bc3fc048c04cc7b2c89913fe3da50`
  - `xmr_multi_tx_test2_seed.hex`: 129 B（128 个 hex 字符 +换行），
    `c9c0cf908b2b449a47e513c221d92275eefad57c693b09ab5912db4b5995dfb8`
- **用途**: `business::sign::tests::xmr_multi_tx_reuses_workspace_scratch` —— 经公开
  review→prepare→sign 路径驱动真实 BP+/CLSAG 签名，断言两笔 signed tx 均存在、construction
  与 raw prefix 的 `unlock_time` 均为 0、两笔 fee 不同且 raw wire 完整消费；修复前第二笔在
  `check_table_lengths` 处 `BufferTooSmall`。
- **隐私**: 公开 TEST2 测试钱包，无真实资金；容器加密于该钱包 view key，seed 已按仓库
  公开 fixture 密钥政策内嵌。
- **⚠️ 入库**: `.bin` 受 `.gitignore` 影响，必须 `git add -f` 并用 `git ls-files` 核实。
