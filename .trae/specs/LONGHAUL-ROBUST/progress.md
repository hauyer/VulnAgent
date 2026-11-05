# LONGHAUL-ROBUST 进度

## 2026-11-06

- spec.md 已落：D1-D4 四个冻结决策、非目标、影响面、风险与回滚。
- tasks.md 已落：T1-T4 精确到文件/函数/改动/测试/验收。
- checklist.md 已落。
- 约束确认：`src/vulnagent/research/`、`src/vulnagent/cases/`、前端、`harness_gen.py` 不改；容器前缀 `va-lh-`。

### T1 merge 可归因并发写入（提交 `bcc64ae`）

- `longhaul_campaign.py`：新增 `_unit_names(directory)` / `_corpus_unit_names()` / `_seed_unit_names()`；`_run_scheduled_merge` 改成「merge 前文件名水位 → merge → merge 后水位 → new ∩ seed 归因」。
- 状态：全部可归因 → `merge_invariant_observed_writes` 并继续；任一无法归因 → 原 `merge_invariant_violated` 硬停；名单不可用 → 回退计数守卫（fail-closed）。
- `merge_history` 记录每次 merge 的 before/after/new/attributed/unattributed 与 `attribution_source`。
- 测试：`tests/unit/fuzz/test_merge_plan.py` 新增 3 例（可归因继续、无法归因硬停、名单不可用仍硬停），既有断言同步。
- 说明：`discovery.py` 的 `longhaul["merges"]` / `["stop_reason"]` 三行被并行会话提交 `075dd0c` 顺带扫入；工作树内容与 HEAD 一致，无法 amend（禁止），T1 提交只含 `longhaul_campaign.py` + 测试。

### T2 终止码与覆盖率事实一致（提交 `d9c6b1c`）

- `fuzz/longhaul.py`：新增 `chunk_plan_exhausted` / `wall_cap_truncated` / `chunk_failed` / `crash_listing_unavailable` / `no_signal` 常量。
- `longhaul_campaign.py:run_campaign`：记录 `truncated_chunks` / `deferred_chunks`，循环后按事实落停止码；计划 chunk 全部执行且无截断 → `chunk_plan_exhausted`。
- `discovery.py`：longhaul 停止码优先于 turn loop 的 `no_signal`，不被覆盖。
- `report/generator.py`：四个新码进入白名单与措辞映射，禁止落 `completed`。
- 测试：`tests/unit/fuzz/test_merge_plan.py`、`tests/report/test_report_enrichment.py`。
- 说明：`report/generator.py` 含并行 AUD-16 未提交 hunk，提交时用 `git hash-object -w` + `git update-index --cacheinfo` 只 stage 本 T 的 4 处替换。

### T3 ASLR 显式入口与留痕（提交 `0ebb601`）

- `cli.py`：`--disable-aslr / --no-disable-aslr`（`BooleanOptionalAction`，默认开启）。
- `longhaul_campaign.py`：`command_prefix` 只允许空或 `setarch x86_64 -R`；chunk 命令加前缀，merge 命令不加；前缀纳入执行配置快照（身份可审计）。
- `discovery.py`：写 `workspace/launch.json` 与 `stages["fuzz_launch"]`（`aslr_disabled` / `aslr_prefix` / `applied_to` / `image` / `fork_jobs`），`longhaul` 结果同步。
- 测试：`tests/unit/fuzz/test_merge_plan.py`（前缀只进 chunk、拒绝任意 shell）、`tests/unit/test_automation_cli.py`（默认开启 + help 含前缀）。

### T4 预算记账口径（本轮）

- `core/checkpoint.py`：`PREPARATION_ALLOWANCE_SECONDS` 600 → 1200，注释写实测 714.3 s 与 1.68× 余量。
- `automation/discovery.py`
  - `_PREPARATION_WALL_CAP_SECONDS` 600.0 → 1200.0，注释说明 preparation 已覆盖 build + triage。
  - 新增局部 `preparation_remaining_seconds()`；5 个准备期 gate（模型剩余预算、HYPOTHESIS_RANK、coverage 预算、方向 pilot、方向选择 480 s）改用 preparation 口径，不再读未开始的 fuzz 余额。
  - 删除原「index/taint 后」的 `task_budget.begin_campaign()`；改为在 build + 方向 triage 之后、`# --- Stage B2` 之前记录 `preparation_final` 并调用 `begin_campaign()`；超界仍 `finish(failed=True)`。
  - `stages["preparation"]` 最终记录含 `phases.admission_index_taint_seconds`、`build_and_direction_triage_included`、`fuzz_budget_available_seconds`。
- `automation/cli.py`：`--time-budget` help 明确「fuzz campaign 墙钟预算；准备/构建/方向 triage 不计入」。
- 测试：`tests/unit/test_discovery_preparation_gate.py`（新增 allowance 对齐 + `begin_campaign` 位置断言）、`tests/unit/test_task_deadline_preparation.py`（docstring 口径）、`tests/research/test_run_budget_preparation.py`（docstring 口径）、`tests/unit/test_automation_cli.py`（新增 help 断言）。
- 定向结果：`51 passed`（含 T2 merge/report 回归）；CLI help 实测含新文案。

### 待办

- 最终短验证（2 chunk × 600 s、W=4、rar5）。
- `artifacts/overnight_20261105_20261106/LONGHAUL_FIX/REPORT.md`。
