# AUD-29 验收清单

## 契约（每条都必须成立）

- [x] `budget_exhausted ⇒ paths == ()` 未改动。定向用例 `_CAP_CASES` 全绿；
      摘要兜底自身超预算仍 `budget_exhausted` + `paths==()`；兜底产出为空时保留原
      cap 失败（`test_empty_substitute_keeps_the_cap_failure`）。
- [x] 三态语义未改：`auto` 兜底后 `analysis_complete=False`，未覆盖 callsite 只能是
      `unknown`；`undetermined` 未折算 `ok`。libarchive baseline `capacity` 与懒构建版
      逐字节相同（97 bounded / 272 unresolved / 0 violatible）。
- [x] 不放大任何 `TaintCaps` 数值（`max_path_len` 仍 32；`max_paths_per_source` 仍
      262144；新增的 1024 是**限制**新摘要 lead 的内部上界）。
- [x] `taint_triage.py` 未修改。
- [x] 未改 `cases/`、前端、`harness_gen.py`、`longhaul_campaign.py`。

## W1

- [x] `projection="legacy"` 与改动前行为一致：`_Tracer` 深度墙仍抛
      `max_path_len`；`test_legacy_producer_keeps_the_hard_failure`、
      `test_legacy_never_uses_the_fallback` 通过。
- [x] `projection="summary"` 不进入 `_walk`（`test_summary_projection_is_explicit_and_bounded`，
      并断言 `summary_only` 路径）。
- [~] `projection="auto"` 在未命中 `max_paths_per_source` 时与 legacy 完全一致；
      **例外是 2026-11-07 追加的兜底**：命中该 cap 时 auto 改用摘要投影。
      这是本轮明确的兜底语义，见 spec §3.3b。
- [x] 深层链 fixture：`auto` 产出 `witness_kind="summary_only"` 且 reason 不含
      `max_path_len`；`legacy` 报 `budget_exhausted:max_path_len` 且 `paths==()`。
- [x] `summary_unresolved_sinks` 只统计“摘要给了 ID 但站点表没有”，不补造位置
      （`test_summary_projection_still_fails_closed_on_caps` 等）。
- [x] `pytest tests/research tests/architecture -q` 全绿：**730 passed, 1 skipped**。
- [x] libarchive baseline：lead 位置集合 369、顺序、`by_tier`/`by_reason` 逐项一致；
      三态 97/272/0 不变；digest `7d9dc399…` 一致。
- [~] 盲测两例：quickjs `paths=2`（不再 exhausted）；libxml2 仍
      `budget_exhausted:max_paths_per_source`、0 paths。根因见报告 §5（入口 C++ 构造
      声明无 fact + 全局伪源组合扇出），W1 内无法在不破契约的前提下救回。

## W2（C++ 构造声明 fact）

- [x] `std::string data_string(reinterpret_cast<...>(data), size)` 在入口文件产出
      `kind="assignment"`、`declaration_kind="constructor"` 事实
      （`targets=["data_string"]`、`expression_identifiers` 含 `data`）。
- [x] in-body 原型（`void f(int a);` / 命名 declarator）不产 fact；primitive_type
      返回类型被拒。
- [x] 端到端：`data → std::string → memcpy(src)` 产出路径，首步为构造行 assign。
- [x] 契约回归（第一类 fact 后立即跑）：
      - research+architecture+source_parser+contracts：**813 passed, 1 skipped**
      - libarchive：369 lead 位置/顺序、`1039` lead paths、`by_tier`/`by_reason`、
        digest `7d9dc399…`、`capacity 97/272/0` 与 W1 终版逐字段一致
      - 4/4 exact 全 True；仅 vvdec 6 条 representative id 变化（第 884 行新构造 fact），
        lead 集合/顺序/计数/ digest 不变
- [x] libxml2 `arvo-1972`：`path_found`、1270 摘要路径、635 lead 位置、
      `summary_unresolved_sinks=0`；tracer 仍记录 `max_paths_per_source`，
      `truncated=True` / `triaged_partial`（如实标注，不折算完整覆盖）。
- [x] quickjs 复跑与 `aud29e` 逐字段一致（纯 C，不受影响）。
- [ ] `assign`/`append`/`insert` 接收者写传播未补（本轮无路径依赖，留 W2b）。

## 交付

- [x] spec/tasks/checklist/progress 四件套齐。
- [x] `artifacts/aud29_2026-11-07/report_aud29.md` 含每步前后数字、盲测结果、未达成项。
- [ ] 无 `git add -A/-u`、无 amend；提交前 `git log -1`，只按显式路径提交。
