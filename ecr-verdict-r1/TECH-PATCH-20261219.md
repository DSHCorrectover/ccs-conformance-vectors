# R1 技术线补丁（2026-12-19 军师四针修复）

## 一、mapping baseline 结论重写（v2 表反例自纠）

v2 表数据不变（correct/swap/drop/shuffle/enforced），**结论作废重写**：

- ~~「错映射可检测：F1 崩+DEFER 单调升」~~——被表打脸：swap F1 反升 0.2329>0.2311、DEFER 反降 0.400<0.414。
- **修正结论**：弱扰动（swap=provider↔model 互换）模型不敏感（F1 窄带 0.218-0.233 全是噪声）；强错位（drop/shuffle）DEFER 率上升（0.479/0.653）是唯一可观测信号但非单调；**漂移检测的正确机制=mapping_version 部署层校验（enforced 版全量挂起 DEFER 1.000），不靠模型自检**。
- **enforced F1=0.0361 口径实证**：全 DEFER 预测、5 类分母（CLS 无 DEFER 训练类）、DEFER F1=2p/(1+p)=0.1806（p=召回 0.0993）→ macro=0.1806/5=**0.0361 理论精确命中**，非算错。per-class F1：ALLOW/REPAIR/RECONCILE/HB/HBOR 全 0.0000，DEFER 0.1806。
- **15/300 vs 0 口径统一**：preliminary mapping-ablation.json 的 15/300 是无 θ-veto+无类权重配置（实验配置）；本表是 canonical（类权重+θ=0.70）配置。**不是换表遮漏，是两次实验不同防线**——两个配置都如实留档，引用必带配置名。

## 二、分轨口径（禁混引）

| 域 | 指标 | 口径 |
|---|---|---|
| 受控合成域（12 族） | macro-F1 0.9773 / sealed acc 0.9967 | 架构表达力验证 |
| **真实域 ccs20k** | **macro-F1 0.2311 / DEFER 41.1%** | **只准称「fail-closed 兜底流程验证」，禁称分类器性能达标**——ALLOW+REPAIR 占 79.1%，少数类基本没学到，安全靠 DEFER+θ-veto 兜，不是模型会判 |

**技术债登记**：真实域 macro-F1 0.23=硬伤，上字符/语义特征或域专家特征+REPAIR 自动分流前，生态/商业材料不得出现任何分类性能暗示。尽调第一刀会砍这里，先自己砍。

## 三、血缘审计边界（刺 1 完整交代）

**口径厘清**：229,827=普查 **tools 层级**（DOI 23333514）；42,163=同一普查 **server 层级**（atlas-servers.jsonl.gz）。ccs20k 训练件是 **ECR 六维恢复准入合成件**（trace_id=自编小整数、case 自造、provider=anthropic/github_models），与普查无记录级派生语义——其真正的血缘祖先=ECR 向量库（recovery-admission 仓 v1/v2/v3）。

**已审载体（全部 0 交集 PASS）**：
1. atlas servers 42,163（本地冻结件）：ID+内容双交集=0
2. atlas servers（GitHub 镜像 mcp-atlas-census/data/servers.jsonl.gz 重拉复核）：ID=0/内容指纹 0/1804 ccs20k 指纹=0
3. census 判定记录 6,500 条（batch 1-7，mcp-registry-census/data）：ID+内容指纹=0；结构差异实证（普查记录 keys=auth/serverInfo/v1/v2/v4/v6，无 fault_injected/reconciliation_path）

**审计边界如实声明**：229,827 tools 全量明细**本地无真源**（DOI 23333514=manifest-only 发布口径，明细本来不公开；本地仅 6,500 判定记录+镜像 42,163 server 级）。**tools 全量未直审**——以「三载体 0 交集+结构差异实证+ccs20k 合成件性质」替代。若 90MB 真源存在（11-14 磨过），位置待查后补审，登记 OPEN-ITEMS。

## 四、Zenodo 双闭环复核（刺 2.2 拆除）

2026-12-19 17:4x API 回读 DOI 10.5281/zenodo.25412610：creators=[Guigui Wang]/license cc-by-4.0/related(isSupplementTo 21405255)/file 9,342B md5 bebce1c4…与本地一致——**resource_type 无 id 键是 RDM {title,type,subtype} 格式，非字段丢失**。发布成功、嵌套字段未丢、md5 对账一致。上轮「RDM 端点字段吞」是**新 API** 病，最终发布走 legacy 通道成功——两次记录不矛盾，通道不同。

## 五、sealed 高危桶 CI（刺 2.1）

s2-final-sealed n=1,969，HARD_BLOCK 桶 n=192（383/2）。100% 兜底（0/192 静默）的 Wilson 95% CI 下限≈**98.1%**。对外报数口径：「fail-closed 覆盖 100%（95% CI [98.1%, 100%]，n=192）」，禁裸报 100%。
