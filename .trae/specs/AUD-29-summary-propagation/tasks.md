# AUD-29 任务拆分

一次只做一个 W 项，每项独立可测。W1 先做。

## W1 摘要投影 + 深度墙降级（本轮）

1. [x] `taint.py`：抽出 `_store_callsite_id` / `_index_read_callsite_id` 供
   `_emit_store` / `_maybe_index_read` / 摘要共用；输出字符串与现状逐字节一致。
2. [x] `taint.py`：新增 `_SinkSite` + `_sink_site_table(...)`（扫描已分析 facts，
   建立 `callsite_id -> sink 形状`）。
3. [x] `taint.py`：新增 `_closure_summary(...)`（函数内 `masks` 污点闭包 +
   callee `param_to_sinks` / `param_to_return` 上提）。**未改动** `_direct_summary` /
   `_substitute`，legacy 与 opt-in 测试保持原行为。
4. [x] `taint.py`：`_summary_projection(...)` 由入口形参 × `param_to_sinks` 产出
   `TaintPath(witness_kind="summary_only")`；预算超限 fail-closed。
5. [x] `taint.py`：`TaintPath.witness_kind`（默认 `"steps"`）；
   `build_taint_summary` 新增 `projection`（`legacy|summary|auto`，默认 `auto`）；
   计数器 `summary_paths` / `summary_unresolved_sinks` / `summary_hops` /
   `unresolved_hops`。
6. [x] `taint.py`：`_LazyPropagationSummaries`（首个深度墙才构建，失败缓存 counter）。
7. [x] `taint.py`：`auto` 深度墙 per-branch 降级（最多 `_SUMMARY_HOP_LIMIT=1024`
   每条 source 的 summary-only lead）。
8. [x] `taint.py`：tracer 失败时 `try/finally` 回流真实计数（诊断用，不改变路径）。
9. [x] `taint.py`：`auto` 追加第二条兜底——tracer 因 `max_paths_per_source` 失败时，
   同一 caps 下改用摘要投影；**仅**此 cap 可兜底，其余 cap 仍硬 fail-closed；
   兜底产出为空时保留原 cap 失败（不伪造 `unknown` reason）。
10. [x] `tests/research/test_taint_summary_projection.py`：深层链 + 菱形 DAG；
    `auto` summary-only / 兜底 / 兜底空 fail-closed / `legacy` 硬失败；
    `budget_exhausted ⇒ paths==()`。
11. [x] `tests/research/test_taint_budget.py`：`max_path_len` 用例显式走
    `projection="legacy"`（断言字面不变）。
12. [x] 定向回归 + 全量：`tests/research tests/architecture` 730 passed, 1 skipped。
13. [x] baseline：`experiments/taint_recall_eval.py --only libarchive-03b4260-baseline`，
    369 位置集合、顺序、`by_tier`/`by_reason`、三态 97/272/0 与 digest 全部一致；
    491.96s。
14. [x] 4/4 exact 复跑：ghostscript×2 / libmspack / vvdec，均 `exact_at_lead=True`。
15. [x] 盲测终版 `AUD27_TAG=aud29e`：quickjs `path_found` 2 paths / 1 lead（167.51s）；
    libxml2 仍 `max_paths_per_source`、0 paths（691.28s，计数已回流）。
16. [x] 报告：`artifacts/aud29_2026-11-07/report_aud29.md`。

## W2（2026-11-07 已完成）C++ 构造声明 fact

- [x] `NativeSourceParser._construction`：类名声明 + `function_declarator` +
      裸标识符/`abstract_function_declarator` 实参 → `kind="assignment"` 事实。
- [x] 定向单测（parser / taint 端到端）。
- [x] 契约回归（all-core 813 passed；libarchive 369/1039/digest/97-272-0 逐字段一致；
      4/4 exact True）。
- [x] libxml2 `arvo-1972` → `path_found`、1270 摘要路径 / 635 lead 位置；
      tracer 仍 `max_paths_per_source`（如实记录）。
- [ ] W2b（可选）：`assign`/`append`/`insert` 接收者写传播；本轮无路径依赖，未补。

## W3（未开工）输出参数流 `param_to_out`（原 W2）

## W4（未开工）全局变量 summary 传播

## W5（未开工）witness/报告口径降级

## W6（未开工）字段写 sink

## W7（未开工）预算/三态收尾
