# 资产角色表（对外口径唯一权威）— 2026-12-19 勘误止血版

**性质**：勘误+口径止血。此前对外叙事把下述资产混称为「真实复现大矿」，本表钉死各件真实角色，引用必按此表。军师令 2026-12-19 17:44。

## 一、四件资产真实角色

| 资产 | 真实角色 | 禁用说法 |
|---|---|---|
| **ccs20k.jsonl**（20,000 行，trace_id 自编小整数，分块生成：开头连续 4,015 ALLOW 块，DEFER 397 条 100% 集中尾段） | **ECR 六维恢复准入合成验证件**——自造 case 对生产模型 provider 执行的判定记录 | 禁「production API traces」「real-world interactions」「真实生产时间外」 |
| **Zenodo 21405255**（标题《CCS Empirical Dataset: 20,071 Production API Traces...》） | 同一合成件公开发布版（首行 trace_id=3675 与本地逐一咬合实证） | 标题措辞过称——已发勘误 Data Card，引用时以本表为准 |
| **229,827** | 普查 **tools 层级 manifest 索引**（DOI 23333514，manifest-only，明细未公开；本地仅 6,500 判定记录） | 禁「22.9 万可复现 benchmark 母体」——Bench-1.0 考卷不能拿 manifest 充数 |
| **42,163** | 普查 **server 资产表**（atlas-servers.jsonl.gz，无 trace/fault 字段） | 禁称为「母体」 |

## 二、时间切分叙事降格

原口径「真实 ccs20k 时间外 S1/S2」→ **修正为「合成/剧本序尾段 sealed OOD 切分」**。证据：verdict 分块结构（ALLOW 4,015 连续块开头；DEFER 全量集中 S2）不符合任何真实生产时间序。数字保留（sealed 基线 0/100%/0/41.1%，Wilson CI [98.04%,100%] n=192），**叙事全部纠偏**——数字真实，故事不是那个故事。

## 三、指标分轨（禁混引，对外口径）

| 域 | 数字 | 允许的说法 |
|---|---|---|
| 受控合成域 12 族 | macro-F1 0.9773 / sealed acc 0.9967 | 架构表达力验证 |
| 真实域 ccs20k | macro-F1 0.2311 / DEFER 41.1% | **只准称「fail-closed 兜底流程验证」，禁称分类器性能达标** |
| enforced 部署校验 | DEFER 1.000 / macro-F1 0.0361（5 类分母，DEFER 训练段 0 条→classes_ 无 DEFER；DEFER F1=0.1806/5 理论精确命中） | 流程级静默漏放 0 保证 |

## 四、免费层 SDK 边界（口径闸门）

- SDK 只做：只读 shadow 收据生成（哈希/摘要，零明文外传）+ Receipt Spec v0.1 五要素校验（缺一 INVALID）+ mapping_version 强制挂起 + 离线 Ed25519 验签 CLI + canonical config hash 绑定
- 不碰业务写路径；核心裁决/REPAIR/人工队列/SLA/私有回流=商业层
- embed 验收指标（每家签死）：装机数、只读收据条数、离线验签通过率、mapping_version 错配拦截次数

## 五、勘误与在途

- Zenodo 21405255 标题勘误：以勘误 Data Card（独立新记录）+ 本表为准，原件不撤（保引用链），后续引用一律带勘误锚
- 229,827 tools 全量血缘：三载体 0 交集（本地 atlas+镜像重拉+census 6,500）已证，**tools 全量明细未直审**，挂 OPEN-ITEMS（90MB 真源定位中）
- 真实域 macro-F1 技术债：字符/语义特征+REPAIR 分流，R1 后第一周
