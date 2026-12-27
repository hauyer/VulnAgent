# AUD-23 Tasks

1. [x] 落盘 spec / tasks / checklist / progress（先于代码）。
2. [x] 实现 `capacity_facts.py`：
   - F1 数组声明容量（逐维、常量求值器、`#define`）；
   - F2 堆分配容量（`malloc/calloc/realloc` 目标 + 实参 + 容量符号）；
   - F3 精确位宽 + 同块显式比较（前导逃逸式 / 正向包裹 / 循环头复检）；
   - F4 成员生产点夹紧（含负哨兵 + `continue` 排除）；
   - `classify_sink(file, line, subtype, field, function)` 三态 + 依据。
3. [x] `taint_triage.py`：`TriageLead` 五个容量字段、`TriageReport.capacity` 摘要、`triage_taint_paths(capacity_index=...)`；不改排序与抑制。
4. [x] `automation/discovery.py` 接线（可选 `source_dir` 参数）；`experiments/taint_recall_eval.py` 建索引并输出。
5. [x] 定向测试：rar5:2882 `width_bound`、7z:3869 `explicit_comparison(producer)`、lead 位置集合不变、4/4 `exact`、未传索引时 fail-closed、常量求值器边界、严格 `<` 循环上界 + 偏移。
6. [x] 重跑 5 个案例到 `results_aud23/`，统计三态/依据分布、基线耗时。
7. [x] AUD-22 前 12 条逐条判定（N=12）并写缺失事实。
8. [x] 写 `report_aud23.md`。
9. [x] 定向测试 + 删临时脚本。
10. [ ] 显式路径提交（code / docs+artifacts 分开），贴 staged 清单。
