# ML-DSA 跨实现一致性向量组草案（v0.1 draft）

- **日期**：2026-12-18 | **规范锚**：NIST FIPS 204（DOI 10.6028/NIST.FIPS.204，PDF SHA-256 前缀 57239b9f84c03227）
- **纪律**：固定向量+幂等复现，每向量钉条款号+期望拒绝/返回+语义标记；仿 Ed25519 小阶矩阵范式（发现「拒绝行为分歧」是主目标，不是 pass/fail 计数）
- **状态**：草案——全部向量未经第二实现差分前不得外发/入远端仓（真实铁律）

---

## VG-1 错长输入负控组

- **来源条款**：FIPS 204 §3.6.2（「length checks on pk and σ ... shall return FAILURE for values of incorrect length ... destructive to the strong unforgeability property」）
- **输入字段**：
  | 字段 | 类型 | 值 |
  |---|---|---|
  | `case` | str | `pk_short` / `pk_long` / `sig_short` / `sig_long` |
  | `pk` / `sigma` | bytes | 正确长度 ±1 字节截断/追加（ML-DSA-65：pk=1952±1, σ=3309±1） |
  | `msg` | bytes | 固定测试消息 |
- **期望**：验证必须返回 False/FAILURE；**且不得依赖越界读取后才失败**（实现应先查长度）
- **语义标记**：`[negative, length-check, shall, suf-cma-critical]`
- **分歧观察点**：拒绝发生在哪一层（长度前置检查 vs 内部解析崩溃 vs 异常类型）；异常类型/错误码本身也是分歧记录字段

## VG-2 浮点运算禁用组

- **来源条款**：FIPS 204 §3.6.4（「should not be implemented using floating point arithmetic ... rounding errors」）
- **输入字段**：
  | 字段 | 类型 | 值 |
  |---|---|---|
  | `case` | str | `float_impl_probe` |
  | `seed` | bytes | 固定 32B 种子 |
  | `roundtrip` | bool | 同 seed 签验 1000 次全等 |
- **期望**：本组是**实现审计向量**非运行时负控：检查实现源码是否使用 float/double 参与 q=8380417 模运算路径（静态检查字段 `impl_uses_float: bool`）+运行时同种子确定性重放（hedged 模式下 rnd 变化需固定 rnd=0 变体）
- **语义标记**：`[static-audit, runtime-replay, should, determinism]`
- **分歧观察点**：hedged 模式下同 (sk,msg,rnd) 重签是否逐字节一致（一致=实现把 hedged 退化为确定性或 rnd 未参与；不一致=正常 hedged）——**这个字段本身就是分歧记录**

## VG-3 双变体混用歧义组

- **来源条款**：FIPS 204 §5.4（HashML-DSA：OID+域分隔进 M'；「The OID ... shall be included in the signed message」）；附录 D.3（external/internal 拆分域分隔明确化）
- **输入字段**：
  | 字段 | 类型 | 值 |
  |---|---|---|
  | `case` | str | `pure_sig_vs_hash_verify` / `hash_sig_vs_pure_verify` / `wrong_oid` |
  | `variant_sign` | str | `pure` / `prehash(oid=1.3.6.1.4.1.2.267.12.4.4)` |
  | `variant_verify` | str | 对侧 |
  | `ctx` | bytes | 0-255B 边界（空/255B/256B 越界） |
- **期望**：跨变体验证**应**返回 False（域分隔不同）；**观察项**：若某实现跨变体验证通过=语义歧义面（验证通过但签名语义错误）——这是 verdict-authority 层「签名有效≠语义正确」的 PQC 实例
- **语义标记**：`[negative, domain-separation, shall, semantic-ambiguity]`
- **分歧观察点**：ctx 长度 256B（超 FIPS 上限 255）的处理：显式拒绝 vs 静默截断 vs 异常

## VG-4 hint 解包畸形输入组（Appendix D.2/D.3）

- **来源条款**：附录 D.2（初始草案曾漏 hint 畸形输入检查，「a signature scheme that is not strongly existentially unforgeable」[34]）；D.3（终版恢复该检查于 Alg 21）
- **输入字段**：
  | 字段 | 类型 | 值 |
  |---|---|---|
  | `case` | str | `hint_malformed` |
  | `sigma` | bytes | hint 域注入畸形值（构造法：取有效签名，替换 hint 位串为非‖-分解形态） |
- **期望**：验证必须 False（SUF-CMA 关键）；**观察项**：基于 Dilithium 3.1 或初稿的旧实现若漏此检查=可测 divergence 点（=PQC 版「小阶公钥」时刻）
- **语义标记**：`[negative, hint-unpacking, shall, suf-cma-critical, legacy-dilithium-probe]`

---

## 差分跑计划（VG 执行层）

- **库 1**：@noble/post-quantum（已实测正/篡改/异钥三验+字节数对账 ✓）
- **库 2**：待定（候选：oqs-python/liboqs、pqcrypto、openssl 3.5 provider）——装通后跑 VG-1/VG-3/VG-4，记录**逐字段拒绝行为**（返回值/异常类型/拒绝层次），不是 pass/fail
- **产出物**：`divergence-matrix-mldsa-v0.1`（每向量×每库一行：accept/reject/reject-layer/error-type），入 ccs-conformance-vectors（CC0 向量数据）
