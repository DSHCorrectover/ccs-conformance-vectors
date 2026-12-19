# ECR Verdict Receipt Spec v0.1（草案，随 R1 串行出膛）

**定位**：Agent 运行时恢复准入的可验证裁决收据格式。非通用签名收据——收据绑定 ECR 语义五要素，缺一即无效（第三方可据此拒收）。

**状态**：v0.1 draft。与 draft-correctover-ccs rev12 §4.5.2（carrier receipt）/§4.7.3（evidence state 分层）对齐：本收据=carrier receipt；evidence state 由验证记录独立推导，收据不是授权依据本身。

## 五要素绑定（每张收据必含，缺一=INVALID）

| # | 字段 | 类型 | 说明 |
|---|---|---|---|
| 1 | `verdict` | enum | 六类之一：ALLOW/REPAIR/RECONCILE/HARD_BLOCK/HARD_BLOCK_OR_RECONCILE/DEFER |
| 2 | `mapping_version` | string | schema mapping 部署配置的版本 hash——mapping 是主矛盾（0.40→0.72），无版本号=不可归因 |
| 3 | `threshold` | object | `{theta, theta_policy}`——θ 值+选θ规则（如 S2-veto），阈值变卦=裁决不可复算 |
| 4 | `human_handoff` | object/null | DEFER/HBOR 时：队列 id、接管人、接管时间；null=自动裁决 |
| 5 | `benchmark_ref` | string/null | 裁决用模型对应的 sealed benchmark 编号+SHA（如 `ecr-verdict-bench-1.0@a1b2c3`）；null 仅允许于生产灰度期 |

## 通用字段

```json
{
  "receipt_version": "ecr-vr/0.1",
  "receipt_id": "uuid",
  "created_at": "RFC3339",
  "issuer": "operator identity",
  "input_digest": "sha256 of canonical action preimage",
  "model_version": "model identifier+digest",
  "five_binding": { /* 上表 1-5 */ },
  "ood_flag": "isolation-forest verdict, if OOD detector active",
  "signature": {
    "alg": "Ed25519",
    "key_id": "issuer public key fingerprint",
    "sig": "base64"
  }
}
```

## 验证规则（离线可核验）

1. **签名有效≠授权合法**：验签通过只证明 issuer 签了这张收据，不证明该裁决当时是授权的。
2. **五要素完整性**：任何字段缺失或为空字符串 → receipt_status=INVALID（malformed）。
3. **θ 复算**：给定 input_digest+model_version+threshold，第三方可用同版本模型重放复算 verdict（offline replay contract）。
4. **evidence state 独立**：VALID/UNVERIFIED/FAILED 由验证记录集推导，与本收据分储；收据被删不影响已推导 state 的审计效力。
5. **血缘分隔**：收据流不回流公共训练集，除非 issuer 显式授权（对应付费层私有飞轮边界）。

## 免费层/付费层边界

- **免费开源**：本 spec+离线验签 CLI+只读 shadow 收据生成。
- **付费**：动态裁决引擎、REPAIR 自动修复、人工队列闭环、SLA/责任条款。签名只是钩子，不是产品。

## 版本链

- v0.1（本稿）：五要素 schema+验证规则。待 R1（12-23）verdict 输出格式定版后对齐 field 名并出正式版。
- 分层先例：verification-lease #1 已采纳 carrier-receipt/evidence-state 分层（2026-12-19，comment 7862953493）。

## 勘误与打穿记录（可信度资产，公开留档）

- concurrent_conflict S2 自动召回 0/383（unseen 故障全兜底）——如实记录
- v4 假象 90.5% REFUSES 傻线、v8 泄漏、去捷径 ablation——全部公开
