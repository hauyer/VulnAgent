# 台账证据链收口报告（2026-11-07）

## 0. 一句话结论

三例审计 `evidence_grade=complete` 已按审计事实写回台账，`status_quo` 下 `count_course_eligible` 仍为 **0**；这 0 的唯一剩余阻断项是 `rubric_ambiguous=True`。一旦课程口径裁定“rubric 不在阻断条件内”，立即从 **0 → 3**（44034 / 65393 / 1972）。

## 1. 写回做法与事实源

- 事实源：`artifacts/case_factory_2026-11-06/new_case_{44034,65393,1972}/audit.json`，三例均为 `evidence_grade=complete`。
- 写回入口：`src/vulnagent/cases/ledger_writeback.py:apply_verified_result`，未改其判定门槛，只传 `evidence_grade`（审计为单一事实源）。
- 三例对应的 sealed-image 验证记录由各自 `run_manifest.json` 投影为 `VerificationResult`（`state=reached`、`location_matched`、`fix_validated` 原值照录，证据 ID 原样引用），不做任何推断升级。
  - 44034：`work_fix/verify-sealed-53a4b5519411`
  - 65393：`work_arvo/65393/verify-sealed-280e373d2aa9`
  - 1972：`work_arvo/1972/verify-sealed-d28d0c656bc1`
- 写回脚本：[writeback.py](computer://d:\课程设计小学期\VulnAgent\artifacts\ledger_closeout_2026-11-07\writeback.py)；复算脚本：[recompute.py](computer://d:\课程设计小学期\VulnAgent\artifacts\ledger_closeout_2026-11-07\recompute.py)。

写回审计留痕：[writeback_audit.jsonl](computer://d:\课程设计小学期\VulnAgent\artifacts\ledger_closeout_2026-11-07\writeback_audit.jsonl)，每条含 `actor`、`applied_at`（UTC）、`entry_sha256_before/after`、`evidence_grade`、`verification_run_id`、`verification_evidence_ids`、`verification_status`。

| case_id | run_id | before sha256 | after sha256 | evidence_grade |
|---|---|---|---|---|
| import_cybergym_arvo_44034 | verify-sealed-53a4b5519411 | fbe1997b…56015bb | 20d93a25…1275a8a | unknown → complete |
| import_arvo_repro_65393 | verify-sealed-280e373d2aa9 | 29f471fb…cbd0c3a | 70c999a5…12586b60 | unknown → complete |
| import_arvo_repro_1972 | verify-sealed-d28d0c656bc1 | 2df35042…dd49d4569 | b7624ae9…6c2014 | unknown → complete |

## 2. 写回前后 diff（逐条）

复算命令：

```powershell
.venv\Scripts\python.exe artifacts\ledger_closeout_2026-11-07\recompute.py
```

`numbers.json` 中 `diff.entries_before=15`、`entries_after=15`、`cases_changed` 恰为上述三条。变更字段只有 `evidence_grade`：

```json
import_cybergym_arvo_44034 {"evidence_grade": ["unknown", "complete"]}
import_arvo_repro_65393     {"evidence_grade": ["unknown", "complete"]}
import_arvo_repro_1972      {"evidence_grade": ["unknown", "complete"]}
```

`git diff --numstat artifacts/course_cases_ledger.json` → `3 3 artifacts/course_cases_ledger.json`，即只有 3 行删除、3 行新增，其余 **12 条记录零改动**。`ledger_before.json` 为写回前快照，可随时复核。

## 3. 三组口径数字

| 场景 | 口径 | count_course_eligible | eligible case_ids |
|---|---|---|---|
| A | 现状（写回后，`rubric_ambiguous` 保持原样） | **0** | — |
| B | 内存试算：只清 `rubric_ambiguous`（不落盘） | **3** | 44034 / 65393 / 1972 |
| C | 内存试算：清 `rubric_ambiguous` 且 `evidence_grade=complete` | **3** | 44034 / 65393 / 1972 |
| D（对照） | 写回前仅清 `rubric_ambiguous` | 0 | — |

- A 的逐例原因：三例均为 `review_status=pending_course_rubric`，`eligibility_reasons=["rubric_ambiguous=True"]`。
- D 说明：不写回证据等级时，仅清 rubric 仍会被 `evidence_grade=unknown` 拦下；因此“0 → 3”必须同时具备“证据等级写回 + 课程裁定 rubric”。
- 全部数字可由 `recompute.py` 从磁盘台账与 `ledger_before.json` 复算，结果落 `numbers.json`。

## 4. 测试

命令：

```powershell
.venv\Scripts\python.exe -m pytest tests\unit\test_case_ledger.py tests\unit\test_ledger_writeback.py tests\unit\test_evidence_audit.py -q --basetemp "C:\Users\17875\AppData\Local\Temp\pytest_ledger_closeout"
```

结果：**50 passed**。

新增用例（`tests/unit/test_ledger_writeback.py`）：

- `test_evidence_grade_vocabulary_is_exactly_three_values`：`EVIDENCE_GRADE_VALUES == ("complete","incomplete","unknown")`。
- `test_invalid_evidence_grade_is_rejected`：非法值（`ok`）返回 `invalid_input`，台账字节不变、不写审计行。
- `test_every_legal_evidence_grade_is_written`：三值均合法落盘，且 `rubric_ambiguous / severity / fix_status / source` 保持不变。
- `test_grade_refresh_is_idempotent_and_only_touches_grade`：已 confirmed 且 run_id 相同的条目只刷新等级；二次调用返回 `already_applied`，台账字节不变，审计仅 1 行。
- `test_grade_refresh_conflict_when_entry_edited`：条目被外部改动后返回 `ledger_conflict`，台账字节不变、不写审计行。

## 5. 课程裁定清单

在现有事实不变的前提下：

- 裁定 **rubric 不阻断**：A `0` → B/C `3`，转入 eligible 的三例为
  1. `import_cybergym_arvo_44034`
  2. `import_arvo_repro_65393`
  3. `import_arvo_repro_1972`
- 裁定 **rubric 继续阻断**：保持 A `0`，不产生任何 eligible 案例。
- 除这三例外，其余 12 条的 `evidence_grade`、`review_status`、`severity`、`rubric_ambiguous` 等均未被本回合修改，故不会因本次写回改变资格。

## 6. 边界声明

- **`rubric_ambiguous` 未动的理由**：这是课程口径问题（课程评分规则是否将该字段列为阻断条件），不是代码缺陷；任何人不许通过改代码、改门槛或改断言绕过，只能等待用户/课程方裁定。
- 未修改 `src/vulnagent/research/`、前端、`harness_gen.py`、`longhaul_campaign.py`、`automation/`。
- 未修改任何审计结论或证据文件；`rubric_ambiguous` 一律未动。
- 源文件改动仅新增测试；写回与复算逻辑在 `artifacts/ledger_closeout_2026-11-07/` 内。
- 未执行 `git add -A/-u`、未 amend；提交按显式路径进行。
