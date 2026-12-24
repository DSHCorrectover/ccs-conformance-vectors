# Proposal for v0.2 record structure (DRAFT — for the editors to decide)

> Label per Roel's framing (2026-12-24): this is a **proposal for v0.2, for Evgenii and
> Sankalp to decide on as editors** — not the group's next version.
>
> 依据：v0.1 dry-run（v01-dryrun-draft.md，own-run，2026-12-24）后的多方收敛讨论
> （W3C public-agent-conformance 线，2026-12-24：Roel Schuurkes、Uğur Seçginli、
> Francesco Marinoni Moretto、Guigui Wang）。criterion-8 会（2026-01-07/08）前定稿。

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

## Open point（Francesco Marinoni Moretto, 2026-12-24）：time-validity dimension

C-1 的两检查不覆盖「被测对象事后改变」：record 写下时没人知道模型/agent 会不会变，
只有读者能查。建议 record 增三个时间有效性字段（呼应 Dec/0054）：

- `tested`: what was tested (subject + scope as of the run)
- `tested_at`: when the result was produced
- `valid_until`: explicit horizon after which the reader must re-verify
  （无客观截止时写 `valid_until: not-establishe`，禁止静默省略）

这与 VAR/1 annex 的 freshness qualification 词汇一致（见
coreguard-global/CoreGuard docs/VAR1-REFERENCE-TRUST-AND-DECISIONS.md），
且独立于 C-2 的 instrument-version：C-2 是仪器代际，本条是被测对象的时间有效性。

## Qualifier family（Xinghua Zhao, 2026-12-24，receiver-side reading）

两检查是 observations；receiver 拿它们做什么=独立 verdict cells。qualifier 一族两成员：

- **caller-anchor**（receiver 侧）：pinned-with-reference / unpinned / unavailable
- **subject-version**（subject 侧）：带 valid-until（接上 Francesco open point）

**优先级序（collision 时）**：refuse > not evaluable > stale > conditional（各自命名条件）> allow。
（Xinghua 的八 case mapping——crash/expected-fail/broken signature/changed agent 等——为 worked
example，署名归 Xinghua；他自声明未重跑我方 verifier、mapping 由他自辩。）

**落地同构（Yasha Khandelwal / agent-memory-integrity 1.4，commit 8c1101c）**：
程序型套件已实现同款控制——pinned results sha-256 + 改一字节（值不变）必须 refuse；
未触碰副本仍 verify；Python 3.11/3.12/3.13 全跑。证明该语义跨套件可移植。

## 状态

- [x] 三方意见折叠（本稿）
- [x] Roel label 修正（editor-decision framing，2026-12-24）
- [x] Francesco open point（time-validity 三字段，2026-12-24）
- [x] Xinghua qualifier family + 优先级序（2026-12-24）
- [ ] 列表反对窗口（2026-12-31 前）
- [ ] criterion-8 会前定稿（2026-01-05 前冻结文本）
