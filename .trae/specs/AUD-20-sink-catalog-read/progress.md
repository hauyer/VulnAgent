# AUD-20 Progress

- 2026-11-05：规格落盘（spec/tasks/checklist）。
- 2026-11-05：实现三类 sink（9 条库读 + `ARRAY_INDEX_READ` + 宏读配置），parser 增加下标 `role`，taint 增加 load→read 路径与宏 surface；冻结 `taint_macro_reads`。
- 2026-11-05：发现 `index.call_sites` 只登记 write/exec，新 read 类与宏读无法解析身份；仅扩展 `extract_call_sites` surface，`dangerous` 不变。
- 2026-11-06：重测 A/A2/B/C：4/4 exact（B/C 由 miss→exact）。
- 2026-11-06：重跑 libarchive 基线 53,639→180,061，`truncated=false`，无 `budget_exhausted`，210.25→305.57 s。
- 2026-11-06：报告 `artifacts/taint_recall_2026-11-05/report_aud20.md`；定向测试通过（research 595 passed / unit 57 passed）。
