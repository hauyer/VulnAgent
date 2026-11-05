# AUD-19 污点召回度量 — Tasks

- [ ] T1 冻结 ground truth（A/B/C 的 file:line + 源码片段 + 日志证据；libarchive 记不可构造）
- [ ] T2 抽取 ghostscript `pdf/` 到 `artifacts/taint_recall_2026-11-05/src/ghostscript/pdf/`（只读挂载，无 pull）
- [ ] T3 新增 `experiments/taint_recall_eval.py`（单次解析 → index → build_taint_summary；离线）
- [ ] T4 新增 `experiments/taint_recall_cases.json`（A/B/C + A 真实入口 + libarchive 基线）
- [ ] T5 跑案例 A（all-functions）
- [ ] T6 跑案例 A2（`pdfi_load_resource_font` 真实入口）
- [ ] T7 跑案例 B（`chmd.c` all-functions）
- [ ] T8 跑案例 C（`vvdecimpl.cpp` all-functions）
- [ ] T9 跑 libarchive 冻结 basis/scope 基线（只报规模）
- [ ] T10 汇总四档计数与“无排序”结论，写 `artifacts/taint_recall_2026-11-05/report.md`
- [ ] T11 定向验证 + 检查未 stage 他人改动
- [ ] T12 显式路径提交，记录 commit hash
