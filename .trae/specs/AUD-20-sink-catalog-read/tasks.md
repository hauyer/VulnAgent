# AUD-20 Tasks

1. [x] 落盘 spec / tasks / checklist / progress（先于代码）。
2. [x] `sink_catalog.py`：追加 9 条库读 Sink（tier=`read`）+ `ARRAY_INDEX_READ` 常量。
3. [x] `native_parser.py`：`kind="index"` 事实追加 `role`（`store`/`load`），纯加法。
4. [x] `taint.py`：
   - [x] `extra_sinks` 贯通 `_sink_of` / `_direct_summary` / `_Tracer`；
   - [x] `build_taint_summary` 的 `macro_reads` 参数与 digest；
   - [x] `kind="index"` load → `ARRAY_INDEX_READ` 路径。
5. [x] `program_index.py`：`ProgramIndex.taint_macro_reads` + 构造参数 + 冻结；扩展 `extract_call_sites` surface（`dangerous` 不变）。
6. [x] `experiments/taint_recall_cases.json` 与 `taint_recall_eval.py` 透传宏配置、输出 `results_aud20/`。
7. [x] 重跑 A/A2/B/C。
8. [x] 重跑 libarchive 基线，记录路径数/耗时/cap 状态。
9. [x] 写 `artifacts/taint_recall_2026-11-05/report_aud20.md`（对比表 + 每类效果 + 代价 + 结论）。
10. [x] 定向测试：`tests/research` 595 passed / 1 skipped；`tests/unit -k "index or program or sink or parser"` 57 passed。
11. [ ] 显式路径提交（code / docs+artifacts 分开），贴 `git diff --cached --name-only`。
