# 只读收据 embed 灯塔名单（3-5 家，接入目标签死）— 2026-12-19

**纪律**：疼点铁律适用——只打已付出真实代价或硬截止日；免费送格式与验签，核心裁决/REPAIR/人工队列/SLA=商业层。每家不靠画饼：先签 shadow 接入目标，验收四指标定死。

## 验收四指标（每家接入目标，缺一不算接入）

1. 装机数（≥1 生产部署）
2. 只读收据条数（shadow receipt 累计 ≥100 条/周）
3. 离线验签通过率（≥99%，第三方 CLI 复核）
4. mapping_version 错配拦截次数（>0 实证=流程闸门真实工作）

## 名单（按接触历史+疼点强度排序）

| # | 目标 | 渠道锚 | 疼点判据 | 状态 |
|---|---|---|---|---|
| 1 | **Lasso Security**（数据同盟已接触） | 11-14 同盟信往来 | 已建 agent 防线产品线，收据层是其证据链缺口 | 首选——已有关系，零冷启动 |
| 2 | **Pipeworx** | 11-14 敲门信（实测其 gateway 后指出 _meta 缺签名） | 已被我们实证过签名缺口=已知代价承受者 | 二选——拿实测锚回访 |
| 3 | **LiteLLM**（开源网关，issue 通道） | GitHub issue/PR 正规通道（L1 立桩纪律） | 社区装机量大，收据格式=上游采纳位 | 开源采纳线 |
| 4 | **Kong AI Gateway** | 公开仓库/开发者关系渠道 | 企业客户合规举证需求硬（SOC2 场景） | 待冷邮批（人工逐封） |
| 5 | **Cloudflare AI Gateway** | 11-21 真人回信人暖边 | 暖边关系在册 | 暖边回访 |

**首波动作**：#1 Lasso+#2 Pipeworx 走已验证 SMTP 通道回访信（三道关卡+Sent UID 实证）；#3 LiteLLM 开 issue 走标准线①同款（frmoretto 范式：先给价值再提 embed）。

## SDK 交付物（已出膛）

- `@correctover/guard-sdk` v0.2.0：`src/receipt.mjs`——Receipt Spec v0.1 五要素（缺一 INVALID）+mapping_version 强制挂起（部署层错配=全量 DEFER）+Ed25519 离线验签 CLI+只读 shadow 哈希（零明文）
- 9/9 断言 PASS（含篡改 verdict/threshold 拒绝、错配 INVALID、缺要素 INVALID、未知词表挂起、shadow 零明文、构造缺参抛错）
- 途中抓修 canonicalJson replacer 路径 bug（five_binding 曾被剔除出签名覆盖范围=篡改可逃逸）——测试先行立功，此 bug 若出膛=验签层虚假安全
- 锚：ccs-conformance-vectors @8e96784（角色表勘误+ASSET-ROLE-TABLE）+DOI 10.5281/zenodo.25412610/25413278
