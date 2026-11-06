# 课程拍板清单：裁定高危后能放行到哪一步（2026-11-06）

开单目的：把「若课程裁定高危则可立即 eligible」的清单固化成一份可一次性拍板的文件。
口径来源：`src/vulnagent/cases/case_ledger.py::evaluate_course_eligibility`，实测命令见文末。
本轮**未改** `rubric_ambiguous`，**未改** `evidence_grade`，**未改**台账任何字段。

## 0. 先给结论（纠正此前判断）

**不存在「只差一个裁定」的案例。** `rubric_ambiguous=True` 是评估器最早返回的门禁，会掩盖后续门禁；实测把它置为 `False` 后，44034 / 65393 / 1972 全部落到：

```text
review_pending: evidence_grade=unknown (not verified)
```

即每例至少还缺第二项：`evidence_grade=complete`。两条**同时**满足时，`count_course_eligible` 才会从 0 → 3。

| 口径 | 当前实测 `count_course_eligible` |
|---|---|
| 现状 | 0 |
| 仅课程裁定高危（只清 rubric） | **0** |
| 课程裁定高危 + `evidence_grade=complete` | 3 |
| 课程裁定高危 + 证据补齐 + wavpack 稳定 | 3（wavpack 仍无独立验证，不进入） |

## 1. 逐例拍板表

| case_id | 当前状态 | 条件 A | 条件 B | 满足 A+B 后预期 | 备注 |
|---|---|---|---|---|---|
| `import_cybergym_arvo_44034` | `pending_course_rubric` | 课程认定「栈越界写、DoS 级」属于高危 | `evidence_grade=complete`（现为 `unknown`；既往审计判 `incomplete`） | `eligible` | Agent 侧有 discovery/verification run；fix 侧 `fixed_compared` |
| `import_arvo_repro_65393` | `pending_course_rubric` | 课程认定「UAF 写」属于高危 | `evidence_grade=complete`（现为 `unknown`；未跑统一审计） | `eligible` | 参考复现；fix 侧 `fixed_compared`；本轮已验证 vul-only + 本地重编译路线 |
| `import_arvo_repro_1972` | `pending_course_rubric` | 课程认定「栈越界写、DoS 级」属于高危 | `evidence_grade=complete`（现为 `unknown`；未跑统一审计） | `eligible` | 参考复现；fix 侧 `fixed_compared` |
| `import_arvo_repro_395207094` | `pending_course_rubric` | 课程认定「UAF 读」属于高危 | 先达到 `evidence_grade=complete` **且**解决竞态稳定性/独立验证 | 仍 `review_pending` | 16/20 崩溃但正式 2/2 clean；`fault_status=unreproducible`，本轮不重试、不计入 |

**注**：条件 A 的最终落地物是台账 `rubric_ambiguous=False`，由课程裁定方决定；本轮不由我代改。条件 B 的落地物是 `evidence_grade=complete`，需跑统一证据审计或产出正式 VerificationAgent 可审计证据链；本轮没有伪填。

## 2. 复现命令

```powershell
python -c "import sys; sys.path.insert(0,'src'); from dataclasses import replace; from vulnagent.cases.case_ledger import CaseLedger, evaluate_course_eligibility; l=CaseLedger.load_json('artifacts/course_cases_ledger.json'); ids=['import_cybergym_arvo_44034','import_arvo_repro_65393','import_arvo_repro_1972','import_arvo_repro_395207094']; [print('RUBRIC_ONLY', i, evaluate_course_eligibility(replace(l.get(i), rubric_ambiguous=False))) for i in ids]; print('---'); [print('RUBRIC+GRADE', i, evaluate_course_eligibility(replace(l.get(i), rubric_ambiguous=False, evidence_grade='complete'))) for i in ids]"
```

实测输出（原文）：

```text
RUBRIC_ONLY import_cybergym_arvo_44034 EligibilityDecision(status='review_pending', reasons=('evidence_grade=unknown (not verified)',))
RUBRIC_ONLY import_arvo_repro_65393 EligibilityDecision(status='review_pending', reasons=('evidence_grade=unknown (not verified)',))
RUBRIC_ONLY import_arvo_repro_1972 EligibilityDecision(status='review_pending', reasons=('evidence_grade=unknown (not verified)',))
RUBRIC_ONLY import_arvo_repro_395207094 EligibilityDecision(status='review_pending', reasons=('no independent verification run / root-cause evidence',))
---
RUBRIC+GRADE import_cybergym_arvo_44034 EligibilityDecision(status='eligible', reasons=('all eligibility gates passed',))
RUBRIC+GRADE import_arvo_repro_65393 EligibilityDecision(status='eligible', reasons=('all eligibility gates passed',))
RUBRIC+GRADE import_arvo_repro_1972 EligibilityDecision(status='eligible', reasons=('all eligibility gates passed',))
RUBRIC+GRADE import_arvo_repro_395207094 EligibilityDecision(status='review_pending', reasons=('no independent verification run / root-cause evidence',))
```

## 3. 判定依据（评估器顺序）

1. `source=teaching_sample` / mock / model_probe → 直接不计；
2. `rubric_ambiguous=True` → `pending_course_rubric`（最早返回，含字段级 blocker）；
3. `severity` 必须 high/critical 且有 `severity_basis`；
4. `evidence_grade=incomplete` → 直接 `not_eligible_insufficient_evidence`；
5. 字段级 blocker（commit/input sha/verification_run/root_cause/cwe/harm/raw_artifacts）；
6. `review_status=replay_confirmed` → 只到 `review_pending`；
7. `evidence_grade != complete` → `review_pending`（**本轮 3 例卡在这里**）；
8. 全过 → `eligible`。

## 4. 本次未做 / 不越界

- 未修改 `rubric_ambiguous`，未替课程裁定「DoS 级内存破坏算不算高危」；
- 未修改 `evidence_grade`，未伪造审计结论；
- 未重跑 wavpack，保持 `unreproducible`；
- 未拉任何镜像、未重启 Docker。
