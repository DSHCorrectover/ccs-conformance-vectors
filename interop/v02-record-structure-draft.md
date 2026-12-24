# v0.2 record structure: consolidation draft (DRAFT — 内部草稿，外发待主人批)

_依据：v0.1 dry-run（v01-dryrun-draft.md，own-run，2026-12-24）后的三方收敛讨论
（W3C public-agent-conformance 线，2026-12-24：Roel Schuurkes、Uğur Seçginli、Guigui Wang）。
本稿把三方意见折叠成可投票的结构条款；criterion-8 会（2026-01-07/08）前定稿。_

## C-1（收敛版）：verifier-side pinning = 两个分离且 always declared 的检查

原反例：v0.1 五态无格子容纳「签名验证通过但结论被 caller-side 钉锚条件化」
（PASS-UNPINNED，verifier 1.8）。收敛三方建议：

- **check-1**（signature verification）：signature verifies under the key in the receipt。
  纯密码学观测。
- **check-2**（anchor match）：the receipt key matches the caller's pinned anchor。
  信任策略观测。
- **两个检查 always declared**（Roel 前提 + Uğur 条款）：anchor 不可用时 check-2
  记 `not-exercised (cause: unavailable)`，仍占计数格子——聚合结果不得静默省略
  任一已声明检查。
- **聚合约束**：a missing required trust check never improves the overall verdict
  （Uğur 条款逐字采纳）。valid signature alone = observation，不构成 established
  trust requirement。

Worked example：C-1 three-run replay（v01-draft §F，commit 5525d06 lineage）——
三跑共用一份收据，唯一变量=caller anchor：check-1 三跑全 pass；check-2 依次
unavailable / pass / fail，三跑都占格子。

## C-2（收敛版）：failed 为默认；version-mismatch 证据门控

- checker crash 保留 `cause: failed`（CAP-1 语义，Roel 对 v0.1 §1.2 的读法采纳：
  unit dispatched and errored）。
- instrument-version mismatch 只在有**正面证据**时记独立 cause
  （declared instrument version vs. record 的 schema requirement 比对），
  从错误本身不推断（Uğur 条款逐字采纳）。
- 保留 v0.1 草案建议：cause 词表增补 `instrument-out-of-date`（或
  unsupported_input 注解行承认此型）——evidence-gated 后此增补为可选收窄。

## C-3（收敛版）：expected 与 observed 分离字段

expected outcome 与 observed outcome 保持分离字段——负面控制聚合按
「red-by-design」直接计数，不再解释性转换。v0.1 §C-3 澄清照此落入结构。

## Annex（邀请中，未闭合）：独立仪器观测行

Uğur SCITT 跨实现跑（独立 Rust 实现、注册前建立的 test trust policy、
2,080 receipt vectors/test set × .NET/Python、wrong-statement controls 全拒）——
**邀请发布计数后作为独立观测行入 annex，署名归 Uğur Seçginli / Soluzyn**。
未发布前此 annex 行保持「邀请中」状态，不写任何未实证数字。

## 边界声明（继承三方自带声明）

- 我方 v0.1 dry-run=own-run 自标，非第三方 replay。
- Uğur 跑=synthetic data + local env，demonstrate the verification mechanism，
  not trust in a real institution / production readiness / log continuity。
- 所有收敛条款对 v0.1 文本（Sep/0087）为**结构提案**，需 CG 采纳程序确认，
  本稿不预设任何制度性背书。

## 状态

- [x] 三方意见折叠（本稿）
- [ ] 列表反对窗口（2026-12-31 前）
- [ ] criterion-8 会前定稿（2026-01-05 前冻结文本）
