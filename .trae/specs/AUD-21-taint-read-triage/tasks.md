# AUD-21 Tasks

1. [x] 落盘 spec / tasks / checklist / progress（先于代码）。
2. [x] `src/vulnagent/research/taint_triage.py`：`TriageLead` / `TriageSuppressed` / `TriageReport`、R1/R2、排序、fail-closed、确定性抽样（内部 `_sample`）。
3. [x] `tests/research/test_taint_triage.py`：R1 代表可复算、R2 阈值、read-only（不改 `paths`）、fail-closed `not_applicable`、`truncated → triaged_partial`、C 形状 `path_len=0` 仍是 lead、抽样确定性。
4. [x] `src/vulnagent/automation/discovery.py`：`_record_taint_stage` 写 `taint_leads.json` + `stage["lead_view"]`，异常隔离；不改既有输出与键。
5. [x] `experiments/taint_recall_eval.py`：输出 `triage` 段 + `verdict_lead` / `exact_at_lead`；重测写入 `results_aud21/`。逐路径台账未生成（`spec.md §8` 修订 1：体积原因，改由完整 leads + 确定性样本替代）。
6. [x] 重跑 A/A2/B/C，记录 `exact@full` / `exact@lead` 与 `path_id`：4/4 保持（见 `report_aud21.md §1.3`）。
7. [x] 重跑 libarchive 基线：180,061 路径 → 1,039 代表 / 369 lead 位置；R1=64,744、R2=114,278、整体降级 3；耗时 280.94 s；`truncated=false`、无 `budget_exhausted`。
8. [x] 人工抽查 R2 N=20（spec §5.3 规则）：20/20 位置仍在 lead 视图，源码核对 0 误抑；3 个整体降级位置逐个核对，0 误抑。
9. [x] 写 `report_aud21.md`；更新 `report_aud20.md` 对照表新增“分诊后是否仍 exact”列。
10. [x] 定向测试（`tests/research` 相关文件）。
11. [x] 显式路径提交（code / docs+artifacts 分开），贴 `git diff --cached --name-only`。
