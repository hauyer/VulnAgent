# LONGHAUL-ROBUST 任务分解

每个 T 独立实现、独立提交、独立定向测试。提交信息格式 `fix(longhaul): ...`。

## 已确认的代码事实（实现依据）

| 事实 | 位置 |
|---|---|
| merge 守卫 | `automation/longhaul_campaign.py:_run_scheduled_merge`（约 1107-1137），调用 `fuzz/longhaul.py:enforce_merge_invariant` |
| corpus 计数 | `automation/longhaul_campaign.py:_corpus_unit_count`（约 1087-1105），`find <dir> -maxdepth 1 -type f \| wc -l` |
| chunk 命令 | `automation/longhaul_campaign.py:_chunk_cmd`（约 1141-1198），最终由 `_SANITIZER_LOG...` 包裹 |
| 计划截断 | `automation/longhaul_campaign.py:run_campaign`（约 2058-2084，`replace(chunk, duration_seconds=safe_duration...)`） |
| 停止决定 | `fuzz/longhaul.py:plan_after_chunk` / `stop_reason_for_decision`（约 636-735） |
| 终止码 | `automation/discovery.py` 约 15070-15074（loop `budget_exhausted/no_signal` 覆盖）、16454 |
| 终止白名单 | `report/generator.py:_derive_termination_reason` 约 1735-1748、白名单约 2122-2134 |
| campaign 时钟 | `research/run_campaign.py:begin_campaign`（134-147，**禁止修改**），唯一调用点 `automation/discovery.py:5422` |
| 准备上界 | `core/checkpoint.py:PREPARATION_ALLOWANCE_SECONDS`（285）、`automation/discovery.py:_PREPARATION_WALL_CAP_SECONDS`（1627） |
| CLI 参数 | `automation/cli.py`（`--time-budget` / `--chunk-seconds` / `--fork-jobs`） |

---

## T1：merge 可归因并发写入 ✅ 已提交 `bcc64ae`

**目标**：merge 后新增单元若全部来自只读 seed corpus，记显式状态并继续；无法归因仍硬停。

**文件 / 函数**
- `src/vulnagent/automation/longhaul_campaign.py`
  - 新增 `_corpus_unit_names() -> set[str] | None`：`find <dir> -maxdepth 1 -type f -printf '%f\n' | sort`，失败返回 `None`。
  - 新增 `_seed_unit_names() -> set[str] | None`：同法读 `self.seed_corpus_dir`。
  - 改 `_run_scheduled_merge(index)`：
    1. merge 前取 `before_names`（不可用时退回 `_corpus_unit_count`）。
    2. 执行 merge。
    3. merge 后取 `after_names`。
    4. 两者可用时：`new = after - before`；`attributed = new ∩ seed_names`；`unattributed = new - attributed`。
       - `unattributed` 非空 → 原 `MergeInvariantError.code`（`merge_invariant_violated`）硬停。
       - `new` 非空且全部可归因 → `status="merge_invariant_observed_writes"`，继续。
       - `new` 为空 → `status="complete"`。
    5. 名单不可用但计数可用 → 保留原 `enforce_merge_invariant` 计数守卫（fail-closed）。
  - `last_merge` 增加 `merge_before_units / merge_after_units / new_units / attributed_units / unattributed_units / attribution_source`。

**不改**：`fuzz/longhaul.py:enforce_merge_invariant` 语义；不删守卫。

**测试**：`tests/unit/test_longhaul_runner.py`（沿用其 fake runner）。
- 新增：merge 后新增 3 个与 seed 同名单元 → 继续、`status=merge_invariant_observed_writes`、`attributed_units=3`。
- 新增：新增 1 个不在 seed 的单元 → 返回 `merge_invariant_violated`。
- 新增：名单读取失败 + 计数增长 → 仍硬停（不因名单不可用而放行）。

**验收**：`python -m pytest tests/unit/test_longhaul_runner.py -q`；`python -m pytest tests/unit/fuzz/test_merge_plan.py -q`。

---

## T2：终止码与覆盖率事实一致 ✅ 已提交 `d9c6b1c`

**目标**：区分「计划 chunk 跑完」「wall_cap 截断」「预算耗尽」「无覆盖增长」，禁止无依据的 `completed`。

**文件 / 函数**
- `src/vulnagent/fuzz/longhaul.py`
  - 新增常量：`STOP_REASON_CHUNK_PLAN_EXHAUSTED = "chunk_plan_exhausted"`、`STOP_REASON_WALL_CAP_TRUNCATED = "wall_cap_truncated"`、`STOP_REASON_CHUNK_FAILED = "chunk_failed"`。
- `src/vulnagent/automation/longhaul_campaign.py:run_campaign`
  - 记录 `truncated_chunks: list[int]`（发生 `replace(duration_seconds=safe_duration)` 的 chunk）。
  - 记录 `executed_chunk_results`（非 `CHUNK_DEFERRED_BUDGET`）。
  - 记录 `ft_first / ft_last`。
  - 循环正常结束后（未 break 的路径）按优先级落 `self.stop_reason`：
    1. 任一块 `_TERMINAL` 非 clean → `chunk_failed`（已有 break 处显式设置）。
    2. `truncated_chunks` 非空 → `wall_cap_truncated`。
    3. 存在 `deferred` 结果 → `budget_exhausted`。
    4. 所有计划 chunk 执行完 → `chunk_plan_exhausted`。
    5. ft 无增长（`ft_last <= ft_first`）且无崩溃 → `no_productivity_signal`。
  - `last_merge` / `ChunkResult` 的 `reason` 同步。
- `src/vulnagent/automation/discovery.py`（约 15070-15074）
  - 若 `stages.get("longhaul", {}).get("stop_reason")` 为上述事实码，则不覆盖；loop 的 `no_signal` 仅在长跑无停止码时使用。
- `src/vulnagent/report/generator.py`
  - `_derive_termination_reason` 追加映射；白名单追加 `wall_cap_truncated / chunk_plan_exhausted / chunk_failed / merge_invariant_observed_writes`（`merge_invariant_observed_writes` 不是终止码，只进结果字段）。
  - 措辞：`chunk_plan_exhausted` → 「按计划 chunk 结束」；`wall_cap_truncated` → 「墙钟上限截断，未跑满计划」；`budget_exhausted` → 「预算耗尽」；`no_productivity_signal` → 「无覆盖增长」。

**测试**
- `tests/unit/test_fuzz_longhaul_planner.py`：新增停止码映射断言。
- `tests/unit/test_longhaul_runner.py`：构造「chunk 被截短」的 fake runner → `stop_reason == wall_cap_truncated`。
- `tests/unit/report/`（定位现有 termination 测试文件后追加）：`wall_cap_truncated` 不得落 `completed`。

**验收**：`python -m pytest tests/unit/test_fuzz_longhaul_planner.py tests/unit/test_longhaul_runner.py -q` + 报告定向测试文件。

---

## T2-rev：停止码到达报告 ✅ 已提交 `27305f4`

**目标**：`termination_reason` 与覆盖率事实一致，不再被 turn loop 的 `no_signal` 覆盖。

**文件 / 函数**
- `automation/discovery.py`：`stages["turn_decision"]` 增加 `longhaul_stop_reason`（来自 `stages["longhaul"]["stop_reason"]`），随同一证据落盘。
- `report/generator.py:_derive_termination_reason`：`-turn_decision` 分支先读 `longhaul_stop_reason`，命中 `_LONGHAUL_TERMINATION_DETAILS` 即返回事实码。

**测试**：`tests/report/test_report_failure_wording.py` 新增 2 例（merge 违反胜出 `no_signal`；`chunk_plan_exhausted` 不落 `completed`）。

**验收**：`python -m pytest tests/report/test_report_failure_wording.py -q`（`9 passed`）。

---

## T2-rev2：截短与 deferred 事实落 verdict ✅ 已提交 `9a28fa6`

**触发**：run4 实测（2026-11-06）chunk 4 只跑了 327 s / 计划 600 s，但 verdict 只有 `stop_reason=budget_exhausted`，chunk 4 仍标 `clean`，`truncated_chunks` 不可见。

**改动**
- `automation/discovery.py`：`stages["longhaul"]` 增加 `truncated_chunks`、`deferred_chunks`，每个 chunk 增加 `truncated` 布尔。
- 终止码优先级按 spec D2 修订：deferred 存在时 `budget_exhausted` 优先，截短作为成因记录；无 deferred 时才单独 `wall_cap_truncated`。

**测试**：`tests/unit/fuzz/test_merge_plan.py` 新增 `test_truncated_chunks_stay_visible_when_the_plan_cannot_fit`；该文件 `19 passed`。

---

## T3：ASLR 显式入口与留痕 ✅ 已提交 `0ebb601`

**目标**：正式链路可审计地关 ASLR，默认关闭（opt-in），命令层可回查。

**文件 / 函数**
- `src/vulnagent/automation/cli.py`
  - 新增 `--disable-aslr / --no-disable-aslr`（`argparse.BooleanOptionalAction`，默认 `False`）。
  - help 原文写明「fuzz chunk 前置 `setarch x86_64 -R` 关闭 ASLR」。
- `src/vulnagent/automation/longhaul_campaign.py`
  - 构造参数 `command_prefix: str = ""`（校验只允许空或 `setarch x86_64 -R`）。
  - `_chunk_cmd` 在 `ASAN_OPTIONS=...` 与 libFuzzer 命令之间插入前缀；merge 命令不加。
  - `ChunkResult.command_prefix` 字段（默认 `""`）。
- `src/vulnagent/automation/discovery.py`
  - 从 `request`/`metadata` 读取 `disable_aslr`（默认 `False`；2026-11-06 实测修订为 opt-in）。
  - 写 `workspace/launch.json`：`{"aslr_disabled": bool, "aslr_prefix": "setarch x86_64 -R", "applied_to": "fuzz_chunks"}`。
  - task metadata 同步 `fuzz_launch`（同结构 + `image`）。
  - 构造 `LonghaulCampaign(..., command_prefix=...)`。
- 身份语义：前缀不进 `_execution_config_snapshot` 的二进制哈希；但要在 `launch.json` 与 chunk `command_prefix` 留痕（可审计）。

**测试**
- `tests/unit/test_longhaul_runner.py`：`command_prefix` 出现在 chunk 命令、不出现于 merge 命令。
- `tests/unit/` 中 CLI 参数测试文件：默认关闭、显式 `--disable-aslr` 开启且可审计。

**验收**：相关测试文件；`--help` 文本含新开关。

---

## T4：预算记账口径 ✅ 已提交 `2573a1f`

**目标**：`--time-budget` = fuzz 预算；prep + build + triage 归 preparation，不吃 fuzz 墙钟。

**文件 / 函数**
- `src/vulnagent/core/checkpoint.py`
  - `PREPARATION_ALLOWANCE_SECONDS = 600` → `1200`，注释写实测依据（714.3 s + 1.68×）。
- `src/vulnagent/automation/discovery.py`
  - `_PREPARATION_WALL_CAP_SECONDS = 600.0` → `1200.0`。
  - 把 `task_budget.begin_campaign()` 从 5422 移到「build + 方向 triage/pilot 完成后、longhaul 分配前」（约 9088 之前），并把准备期测量点同步后移；`stages["preparation"]` 在此时记录含 build/triage 的 `elapsed`。
  - 该点之前不得再依赖 `task_budget.available` 的「已扣除准备」语义；若已有门槛依赖，同步改用 `_PREPARATION_WALL_CAP_SECONDS` 判定。
  - `stages["preparation"]` 记录 `preparation_breakdown`：`admission_index_taint_seconds` / `build_seconds` / `direction_triage_seconds`。
- `src/vulnagent/automation/cli.py`
  - `--time-budget` help 改为「fuzz campaign 墙钟预算（不含准备、构建与方向 triage）」。
- 报告口径：`artifacts/.../LONGHAUL_FIX/REPORT.md` 写明 `effective_fuzz_seconds = time_budget`，`total_wall = preparation + fuzz`。

**测试**
- `tests/unit/test_longhaul_checkpoint.py` 或既有 budget snapshot 测试：deadline = requested + 1200。
- 新增断言：`stage_wall.build` 计入 `preparation_seconds`，不进 `available` 扣除。
- `tests/regression/`/`tests/unit/` 现有 `research-task-budget-snapshot/3` 测试同步。

**验收**：相关预算/checkpoint 测试文件 + CLI help。

---

## 最终短验证

2 chunks × 600 s、W=4、rar5、`--time-budget 1200`：

1. 无 `merge_invariant_violated` 中断（第 2 chunk 后按计划 merge）。
2. `stages["termination_reason"] == "chunk_plan_exhausted"` 或实测截断码，且与 ft 事实一致。
3. `workspace/launch.json` 有 `aslr_disabled=true`、`aslr_prefix="setarch x86_64 -R"`，chunk `command_prefix` 可见。
4. 实测 `preparation_seconds` 与 `effective_fuzz_seconds ≈ 1200`，给数字。
5. 产物落 `artifacts/overnight_20261105_20261106/LONGHAUL_FIX/`。
