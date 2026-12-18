# ML-DSA-65 跨实现差分矩阵 v0.1（首次差分记录）

- **日期**：2026-12-18 | **规范锚**：FIPS 204 §3.6.2（长度检查 shall）+ §3.6.4 + §5.4 + App D.2/D.3
- **库**：@noble/post-quantum 0.8.0（JS）× dilithium-py 1.5.1（纯 Python）
- **纪律**：记录「拒绝行为分歧」非 pass/fail；每行=向量×库的拒绝层次+错误形态

## 差分结果

| 向量 | noble 0.8.0 | dilithium-py 1.5.1 | 分歧判定 |
|---|---|---|---|
| `pk_short`（1951B） | **EXC** RangeError（显式长度检查，报 1951≠1952） | **EXC** ValueError（"PK packed bytes is of the wrong length"） | 同判异形：均前置拒绝，异常类型/层级不同 |
| `pk_long`（1953B） | EXC RangeError（1953≠1952） | EXC ValueError | 同上 |
| `sig_short`（3308B） | **EXC** RangeError（显式长度检查） | **REJECT**（返回 False，无异常） | **分歧**：noble 异常抛出 vs dilithium-py 静默 False——集成层 try/except 只捕一种形态会漏判 |
| `sig_long`（3310B） | EXC RangeError | REJECT（False） | **分歧**（同上） |
| `sig_bitflip_mid` | REJECT | REJECT | 一致 ✓ |
| baseline（正验） | ACCEPT（pk 1952/sig 3309/sk 4032 与 FIPS Table 2 对账✓） | ACCEPT（同左✓） | 一致 ✓ |

## API 面分歧（集成陷阱，非密码学分歧）

- **参数序相反×2**：noble `sign(msg, sk)` / `verify(sig, msg, pk)`；dilithium-py `sign(sk, msg)` / `verify(pk, msg, sig)`——跨库集成把参数传反不会报「参数序错」而是报长度错或假 REJECT（本次实战两次踩中：msg 25B 被当 sk 报错、sig 3309B 被当 pk 报错）
- **API 语义标签**：noble 公开 `prehash(hash)` 变体对象（HashML-DSA 分离入口）——dilithium-py 无对应面，VG-3 双变体歧义在 dilithium-py 不可测（记录为「实现面缺位」）

## 判读

1. §3.6.2 shall 条款两库都实现了**长度前置检查**，但**拒绝形态分歧**（异常 vs bool）——verdict-authority profile 的 verdict 形态必须显式记录 error-class（exception/type vs return-false），不能只记 accept/reject
2. VG-3/VG-4（双变体歧义/hint 畸形）本轮未跑完：dilithium-py 无 HashML-DSA 面（VG-3 记「缺位」），VG-4 hint 畸形向量构造需下一轮（草案已定义）
3. 产出物：`diff-noble.json` + `diff-dilithium-py.json`（case/pqc-mldsa/）——扩库（oqs/openssl 3.5）后入 ccs-conformance-vectors
