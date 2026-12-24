# v0.1 dry-run: Correctover records against Sep/0087 (DRAFT — 内部草稿，外发待主人批)

_依据：Sep/0087 权威文本（lists.w3.org/Archives/Public/public-agent-conformance/2026Sep/0087.html，
canonical 指针=AIKR CG trust/agent-conformance-reporting-v0.1.md，fetched 2026-12-24）。
被跑记录：DSHCorrectover/ccs-conformance-vectors v1.4.0-conformance 真实重跑
（2026-12-24 本沙箱：Checks 1515/1587 passed、Cases 66/66 matched expected outcome、
Receipts 73/73 admitted by manifest、exit 0）。跑法=own-run 自标，非第三方 replay，照圈子规矩先声明。_

## A. 逐字段映射（v0.1 四字段 ← 我方记录）

我方 per-check 输出形状=`(check_id, observed_outcome, expected_outcome, detail)`。

| 我方检查结果 | v0.1 state | v0.1 cause | 备注 |
|---|---|---|---|
| observed==expected==pass（正例通过） | pass | —（无 verdict 不用） | 直落 |
| observed==expected==fail（负例按期望红） | **state 不能表达** | — | 见 C-3 |
| observed==fail 但 expected==pass（真伤） | fail | — | 直落 |
| check 未跑（向量集未覆盖） | not-exercised | not_applicable / out_of_scope（按 CAP-1） | 直落 |
| checker 崩溃（今日 KeyError 案例，已修） | inconclusive | **词表无此 cause** | 见 C-2 |
| PASS-UNPINNED 显式降格（verifier 1.8） | **五态无一合身** | — | 见 C-1 |

## B. 逐检查映射的可跑性

roll-up（§5）可直接复用：aggregate 只数 state，inconclusive/void 不改善——与我方
「66/66 matched expected outcome」的 case 级口径兼容（我方 case 级=一套 per-check 的 roll-up）。
evidence object（§2）：我方 detail 行=declared slot（expected）+recomputed slot（observed），
per-slot sort 可落；consistency row=observed vs expected 的比对行。

## C. 不合身处（对跑的实际产出）

### C-1（硬反例）：verifier-side pinning conditionality 无格子
ccs-verifier 1.8 起，钉锚不匹配时输出显式降格 `PASS-UNPINNED`（区别于 FAIL/UNVERIFIED）：
检查跑了、被测主张的签名验证通过（evidence 可信）、结论是「本判定仅在调用方钉住信任锚时
可复现」。四问对答：跑了吗=跑了；有结论吗=有（可复现性条件化了）；证据可信吗=可信；
那是 pass 吗=不是——它的结论内容是条件化，不是肯定。五态按「consumer may conclude」
定义没有放 verifier-side trust condition 的格子：写 pass 会丢钉锚条件，写 inconclusive
会错报「无结论」。建议：这不是 per-check 的第五态，而是 record 的一个 caller-side
qualifier（对称于 other-verdict/discrimination 两个既有 qualifier）——是否 v0.2 放
`caller-anchor: pinned(<ref>) | unpinned`。

### C-2（硬反例）：cause 词表缺「instrument-schema drift」
真实案例（今日，已修复上仓）：checker 对 v2 形状 manifest（path→{sha256} entry dict）
跑出 `KeyError: slice`，属 inconclusive（跑了、无结论）。cause 八值（CAP-1）+两条修正
（evidence-does-not-hold / integrity vs availability 分立）里最接近的是 unsupported_input，
但语义不合：输入没有不支持，是仪器版本落后于数据代际。这不是理论缺口——是
run-in-the-wild 的真实 inconclusive cause。建议 cause 增补 `instrument-out-of-date`
（或 unsupported_input 的注解行承认覆盖此型）。

### C-3（澄清项，非反例）：expected-direction 语义
我方 corpus 每个 case 带 expected outcome：负例 check 报 fail=套件通过的证据。
v0.1 state 是绝对方向（ran and concluded in the negative）。 §5 roll-up 未提
「期望方向」——aggregate 该数「state==expected」还是「state==fail」？我方读法：
check 名义自带方向（a negative-control check 的 pass 态=「负例被拒」），则兼容；
建议 §5.1 一行确认「state 沿 check 的名义方向报，不沿原始结果方向报」。

## D. 控制组（control）

Francesco 12-23 的版本漂移反例（vA pass→vB 在用）与本草稿 C-1 独立且互补：
C-1 是 caller-side 条件，版本漂移是 subject-side 时间条件——两者都是「记录对当下
的适用性」缺口，可能同属一个 v0.2 qualifier 家族（subject-version / caller-anchor）。

## E. 声明

- 本草稿为 own-run 自标（沙箱内），按圈规矩不作第三方 verified 主张
- checker 修复=云端 11-28 c5134bc 既有（本沙箱重复发现后 revert，保留了云端版）——
  对跑过程本身即时产生并闭合了一个 C-2 实例，过程可从 git log 复核
- 未发送：外发（列表帖/1:1）走主人批准链

## F. C-1 replay (added 2026-12-24): three runs, one receipt, caller anchor as the only variable

Same receipt (`deliverables/watchlist-2026-10/dataset-receipt-ccs.json`, Ed25519,
key fp sha256:34b64b12...), npm ccs-verifier 1.8.1, zero dependencies, Node >= 18.
All three outputs below are verbatim from this week's own-run:

```
# Run A — no caller anchor
$ npx ccs-verifier receipt2.json
{"file":"receipt2.json","result":"PASS-UNPINNED","detail":"self-consistent only — no caller trust anchor; use --pin sha256:<fp> (from a channel outside this receipt) to assert signer identity","type":"dataset-integrity-receipt","pinned":false,"key_fp":"sha256:34b64b122ae754d371760b3fd18ddff2"}
exit 0

# Run B — caller pins the matching anchor
$ npx ccs-verifier --pin sha256:34b64b122ae754d371760b3fd18ddff2 receipt2.json
{"file":"receipt2.json","result":"PASS","detail":null,"type":"dataset-integrity-receipt","pinned":true,"key_fp":"sha256:34b64b122ae754d371760b3fd18ddff2"}
exit 0

# Run C — caller pins a wrong anchor (64 a's)
$ npx ccs-verifier --pin sha256:aaaa...aaaa receipt2.json
{"file":"receipt2.json","result":"FAIL","detail":{"anchor_match":false,"key_fp":"sha256:34b64b122ae754d371760b3fd18ddff2","reason":"caller-pinned trust anchor does not match receipt key — FAIL even though receipt is internally consistent"}}
exit 1
```

Observation: Run C is the sharpest one for v0.1's vocabulary. The receipt is
internally consistent and its evidence is trustworthy — yet the verdict is
FAIL, and the failure belongs to the **caller's** anchor, not to the check or
the subject. Nothing in the per-check record (state/cause/other-verdict/
discrimination) is about the caller; nothing in the roll-up can distinguish
"the check failed" from "the caller's anchor failed". A consumer aggregating
this record with others cannot tell which axis moved.

This is the C-1 mismatch made runnable. Own-run, self-labelled, not a
third-party replay.
