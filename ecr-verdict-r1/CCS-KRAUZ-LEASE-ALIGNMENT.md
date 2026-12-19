# CCS ↔ verification-state ↔ verification-lease 三方对齐表 v0.1

**日期**：2026-12-19 ｜ **作者**：Guigui Wang, Correctover
**对齐对象**：
- `draft-correctover-ccs rev12`（§4.5.2 carrier receipt / §4.7.3 evidence state 分层）——证据载体层
- `draft-krausz-verification-state rev04`（§3.1 四态 vocabulary + capture relationship + instrument_failure）——状态词表层
- `frmoretto/verification-lease`（evidence state 三态：VALID/UNVERIFIED/FAILED）——授权门控层

## 一、三方对齐表

| CCS 六类 verdict（carrier receipt，admission-time 观测） | krausz 四态（verifier 状态） | lease evidence state（授权门控） | 说明 |
|---|---|---|---|
| ALLOW / REPAIR / RECONCILE（θ-met，in-manifold） | verified | VALID | 观测支持授权继续 |
| DEFER（θ-unmet 或 OOD-flagged） | indeterminate（reason: threshold-unmet / ood-flag） | **UNVERIFIED** → 挂起 | 不确定≠不知道能不能过——**禁止猜授权**，转人工队列 |
| HARD_BLOCK / HARD_BLOCK_OR_RECONCILE | contradicted | FAILED（fail-closed 阻断） | 证据不一致，收据留档供审计 |
| （模型版本外/未部署 OOD 检测器） | not_evaluated | UNVERIFIED | 未评估≠通过 |

## 二、两条结构规则（从 krausz rev04 直接继承，CCS 已内建）

1. **Capture relationship**：状态不独立存在——CCS 收据必绑 subject（input_digest）+reason code，裸状态=按缺失处理。对应 krausz §3.1 capture relationship 条款，CCS 五要素绑定的 §4.7.3 同义。
2. **Instrument failure**：验证器自身故障（超时/依赖崩溃/内部输入畸形）**禁止**报 indeterminate 或 verified——必须报 not_evaluated + reason: instrument_failure。CCS 对应：fail-closed 收据生成失败=默认收据缺失=UNVERIFIED，永不降级为 VALID。**这是收据哲学的技术底座：观测器的诚实优先于观测结果。**

## 三、分层图（谁占哪层，不抢地盘）

```
┌──────────────────────────────────────────────────┐
│  身份与租约层（上层）                              │
│  SPIFFE/WIMSE · verification-lease（授权/租约）    │  ← 不归 CCS
├──────────────────────────────────────────────────┤
│  证据状态与门控层（中层）                          │
│  krausz verification.* 四态词表+reason codes      │  ← 不归 CCS
│  lease evidence state: VALID/UNVERIFIED/FAILED   │
├──────────────────────────────────────────────────┤
│  证据载体层（底层）★ CCS 的唯一地盘                │
│  CCS carrier receipt：execution facts+provider    │
│  +六类 verdict+fault_type+θ+版本，Ed25519 签名    │
│  五要素绑定（verdict/mapping/θ/接管/benchmark）    │
└──────────────────────────────────────────────────┘
   ↑ 中层的状态由底层收据集推导（离线可复算）
   ↑ 底层不定义状态词表，不抢授权判断
```

**CCS 的位置**：只做证据载体（carrier receipt）——记录验证器在 admission 时刻观测到的事实并签名。四态词表归 krausz，授权门控归 lease，身份归 SPIFFE/WIMSE。缺位补位，不越层。

## 四、对 frmoretto Q3 的落地建议（对齐其 issue #1 承诺）

verification-lease 下一版 Related Work 表可直接引用：
- CCS（证据载体，individual submission, not an RFC or IETF endorsement）
- krausz-verification-state（状态词表）
- 本对齐表（三方映射，CC-BY，DOI 10.5281/zenodo.25412610 同仓可溯）

## 版本

- v0.1（本稿）：四态 rev04 实文对齐（datatracker 2026-12 拉）。krausz rev05/lease 下版发布后复核对齐表。
