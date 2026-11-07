# AUD-29 进度

## 2026-11-07

- [x] 读取 AGENTS.md、ARCHITECTURE_LIMIT.md、taint.py 主链、
      blind_recall_2026-11-06 冻结结果。
- [x] 冻结事实确认：两例 blind 均 `budget_exhausted:max_path_len`、paths=0；
      libarchive baseline triage 369 lead locations（106 write / 263 read）。
- [x] spec/tasks/checklist 落盘。
- [x] W1 实现：
      - `TaintPath.witness_kind`（默认 `"steps"`）；`_PROJECTIONS`。
      - `_closure_summary`（函数内 masks 污点闭包 + callee `param_to_sinks` /
        `param_to_return` 上提）、`_propagation_summaries`（SCC 自底向上）。
      - `_sink_site_table` + `_SinkSite`；`_summary_projection`。
      - `_Tracer` 深度墙：有摘要证据→`summary_only` 路径并跳过该分支；
        无证据→只跳过该分支（`unresolved_hops`），仅 legacy 仍硬失败。
      - 懒构建 `_LazyPropagationSummaries`（无深度墙时零成本）。
      - `build_taint_summary(projection=...)`，默认 `auto`；digest 仅在非默认时变化。
- [x] 定向测试：新增 7 条；`test_taint_budget.py` 的 `max_path_len` 用例改为显式
      `projection="legacy"`（断言字面不变）。
- [x] 断线自检：树仅改 4 项（见 spec 目录 + 两个源码/测试文件）；定向 24 passed/
      1 failed（新增 hop 上界用例把 per-source 1024 误写成全局 1024，实际 2048 =
      dst/src 两个源各 1024）；判定为“继续补完”，已改正断言。复跑 25 passed。
- [x] 全量 `tests/research + tests/architecture`：726 passed, 1 skipped。
- [x] libarchive baseline：lead 位置集合 369 逐条一致，digest 一致，
      `summary_hops=0`；耗时 407.3s（改动前）→ 611s（急切版）→ 471.8s（懒构建版）。
- [x] 盲测 aud29 / aud29b（无 hop 上界）：两例均
      `budget_exhausted:max_paths_per_source`、paths=0；libxml2 1016.39s、
      quickjs 421.79s。计数丢失（异常前 tracer 计数未回流），无法区分是摘要 hop
      还是普通前向枚举把它顶穿。
- [x] 盲测 aud29c（含 hop 去重 + per-source 1024 上界）：两例仍
      `budget_exhausted:max_paths_per_source`、paths=0；libxml2 1230.05s、
      quickjs 302.77s。定位：普通前向枚举在 32 层深度墙之前就顶穿 per-source，
      摘要 hop 不会触发。
- [x] 追加修复（不放宽任何 cap）：
      - tracer 失败时 `try/finally` 回流真实计数（此前 `paths_visited=0` 是诊断盲区）。
      - `auto` 仅在 `max_paths_per_source` 时以同一 caps 的摘要投影兜底；
        其余 cap 仍硬 fail-closed；`legacy` 永不兜底；兜底自身超预算仍
        `budget_exhausted ⇒ paths==()`。
      - `analysis_complete` 排除兜底路径，未覆盖 callsite 保持 `unknown`；
        `truncated=True`，reason 仍为 `""`。
      - 定向测试 28 passed。
- [x] 盲测 aud29d（含摘要兜底，旧空兜底口径）：libxml2 `unknown/function_identity_missing`
      （兜底 0 条），1039.97s；quickjs `path_found` 2 paths / 1 lead，202.57s。
- [x] 诊断 libxml2：入口 C++ 构造声明（`std::string data_string(...)`）无 fact，
      摘要 `param_to_sinks=0`；tracer 由全局伪源（`global_flows=287`）组合扇出，
      `paths_visited=262145` / 折叠后 192 条代表。
- [x] 追加修正：兜底产出为空时保留原 cap 失败（不再伪造 `unknown` reason）。
      定向 29 passed；全量 730 passed, 1 skipped。
- [x] 兜底后 libarchive baseline 复跑：369 leads、digest `7d9dc399…`、
      `by_tier`/`by_reason`/`capacity(97/272/0)` 全部一致；491.96s。
- [x] 4/4 exact：ghostscript×2（line 332）、libmspack（374）、vvdec（1428）
      均 `exact_at_lead=True`。
- [x] 盲测 aud29e（终版）：libxml2 `budget_exhausted:max_paths_per_source`
      （计数已回流：262145/261953/287），691.28s；quickjs `path_found`
      2 paths / 1 lead，167.51s。
- [x] 报告：`artifacts/aud29_2026-11-07/report_aud29.md`。
- [ ] libxml2 未达成（W1 内无解），待 W2 / fact 层补齐。

## 2026-11-07（W2：C++ 构造声明 fact）

- [x] 定位：tree-sitter-cpp 对 `std::string data_string(reinterpret_cast<...>(data), size)`
      解析为 `declaration → function_declarator → parameter_list`（与函数原型同形；
      `reinterpret_cast<...>` 是 `template_type` + `abstract_function_declarator`）。
      实参含字面量/调用/成员访问时则走 `init_declarator → argument_list`，已有
      assignment fact 覆盖。
- [x] 新增 `native_parser._construction`：声明类型为类名、实参 type 为类名、
      实参 declarator 缺省或 `abstract_function_declarator` 时，产出
      `kind="assignment"`（`targets=[对象名]`、`expression_identifiers=实参标识符`、
      `declaration_kind="constructor"`）。拒绝 primitive_type 形参与命名 declarator。
- [x] 定向单测：parser（构造 fact + in-body 原型不产 fact）与 taint（
      `data → std::string → memcpy(src)` 路径首步为 line 4 的 assign）。
- [x] 契约回归（第一类 fact 之后，未攒批）：
      - `tests/research + tests/architecture + tests/source_parser + tests/contracts`：
        **813 passed, 1 skipped**（201.06s）。
      - libarchive baseline：`total_paths=1151`、`lead_path_count=1039`、
        `location_count=372`、`lead_location_count=369`、`by_tier`/`by_reason`、
        `capacity(97/272/0)`、`taint_digest`、`top_leads`/`ranking` 与 W1 终版
        **逐字段一致**（486.16s，仅计时变化）。
      - 4/4 exact：ghostscript 332、ghostscript-real-entry 332、libmspack 374、
        vvdec 1428，均 `exact_at_lead=True`；`path_count`/`triage` 总计数与 digest
        不变。vvdec 有 6 条 lead 的 `representative_path_id` 变化（xAddGrain 896/898/
        905/906/909/913），因为本文件第 884 行
        `std::vector<GrainTaskData> grainTaskData( numTasks );` 新增了
        `numTasks → grainTaskData` 的传播事实；lead 集合、顺序、tier、计数均未变。
      - `capacity` 三态在 4 例中均未变化，无需改数。

