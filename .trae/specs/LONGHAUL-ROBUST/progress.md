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
- 测试：`tests/unit/fuzz/test_merge_plan.py`（前缀只进 chunk、拒绝任意 shell）、`tests/unit/test_automation_cli.py`（开关可审计；默认值随后由 T3-rev 改为 off）。

### T1-rev 按内容 SHA1 归因（提交 `4de0c7b`）

- run3 实测暴露 T1 归因缺口：merge 后 13 个新增单元被硬停（`before=4722 after=4735`）。逐文件复算：rar5 seed 目录 63 个文件的 SHA1 中恰有 13 个以 unit 名出现在 corpus —— libFuzzer 并入时把 unit 重命名为内容 SHA1，文件名比对永远匹配不上。
- 修正：`_seed_unit_digests()` 用容器内 `sha1sum` 求 seed 内容摘要（失败返回 `None`，不伪造空集）；归因 = `new ∩ seed_names` ∪ `new ∩ seed_digests`；`attribution_source` 记录 `seed_name` / `content_sha1` 组合。
- 无法归因（两路都不匹配）仍 `merge_invariant_violated` 硬停；守卫未删除、未放宽。
- 测试：新增 `test_merge_digest_renamed_seed_units_are_attributed`、`test_merge_digest_unknown_unit_still_stops`；既有归因断言改为 `seed_name`。`18 passed`。

### T3-rev ASLR 默认改为关闭（提交 `6256bbd`）

- 短验证 run2 证伪「默认开启」：容器内 `setarch x86_64 -R` 被 Docker 默认 seccomp 拒绝，原始日志 `setarch: failed to set personality to x86_64: Operation not permitted`，chunk 0 `target_exit_1`，campaign 立即停止（rc=3）。
- 修正：`--disable-aslr` 默认 **off**；`LonghaulCampaign` 新增 `container_backed` 与 `command_prefix_status`；容器内请求只记录 `unsupported_in_container_seccomp`，命令不加前缀；主机侧（`container_backed=False`）才真正应用。
- `launch.json` 与 `stages["fuzz_launch"]` 增 `aslr_applied` / `aslr_status` / `applied_to`。
- 恢复路径从 checkpoint 的生效前缀重建，身份一致性保持。
- 测试：`tests/unit/fuzz/test_merge_plan.py` 增容器内不应用用例、主机侧用例显式 `container_backed=False`；`tests/unit/test_automation_cli.py` 改为断言默认 off + help 文案。

### T4 预算记账口径（提交 `2573a1f`）

- `core/checkpoint.py`：`PREPARATION_ALLOWANCE_SECONDS` 600 → 1200，注释写实测 714.3 s 与 1.68× 余量。
- `automation/discovery.py`
  - `_PREPARATION_WALL_CAP_SECONDS` 600.0 → 1200.0，注释说明 preparation 已覆盖 build + triage。
  - 新增局部 `preparation_remaining_seconds()`；5 个准备期 gate（模型剩余预算、HYPOTHESIS_RANK、coverage 预算、方向 pilot、方向选择 480 s）改用 preparation 口径，不再读未开始的 fuzz 余额。
  - 删除原「index/taint 后」的 `task_budget.begin_campaign()`；改为在 build + 方向 triage 之后、`# --- Stage B2` 之前记录 `preparation_final` 并调用 `begin_campaign()`；超界仍 `finish(failed=True)`。
  - `stages["preparation"]` 最终记录含 `phases.admission_index_taint_seconds`、`build_and_direction_triage_included`、`fuzz_budget_available_seconds`。
- `automation/cli.py`：`--time-budget` help 明确「fuzz campaign 墙钟预算；准备/构建/方向 triage 不计入」。
- 测试：`tests/unit/test_discovery_preparation_gate.py`（新增 allowance 对齐 + `begin_campaign` 位置断言）、`tests/unit/test_task_deadline_preparation.py`（docstring 口径）、`tests/research/test_run_budget_preparation.py`（docstring 口径）、`tests/unit/test_automation_cli.py`（新增 help 断言）。
- 定向结果：`51 passed`（含 T2 merge/report 回归）；CLI help 实测含新文案。

### T2-rev 停止码真正到达报告（提交 `27305f4`）

- run3 实测暴露 T2 残留：`stages["termination_reason"] = merge_invariant_violated`，但 `conclusion.md` 标题是「在未观察到新增覆盖信号时停止」；`task.json` 的 `metadata.termination.termination_code` 为 `null`，报告退回读 `-turn_decision` 证据的 `stopped_reason`（`no_signal`）。
- 修正：`discovery.py` 把 `longhaul_stop_reason` 写进 `stages["turn_decision"]`（同一证据的 `data`）；`report/generator.py:_derive_termination_reason` 在该证据分支优先读 `longhaul_stop_reason`，命中 `_LONGHAUL_TERMINATION_DETAILS` 即返回事实码，不再退回 `stopped_reason`。
- 测试：`tests/report/test_report_failure_wording.py` 新增 2 例（`merge_invariant_violated` 胜出 `no_signal`；`chunk_plan_exhausted` 不落 `completed`），`9 passed`。
- 说明：`generator.py` 仍含并行 AUD-16 未提交 hunk，提交时用 `git apply --cached` 只暂存本 T 的单个 hunk。

### T2-rev2 截短 / deferred 事实落 verdict（提交 `9a28fa6`）

- run4（3600 s 预算、600 s chunk、W=4、rar5）实测：chunk 4 只执行 327 s（计划 600 s），chunk 5 从未启动；verdict 只有 `stop_reason=budget_exhausted`，chunk 4 仍写 `status=clean`，截短不可回查。
- 修正：`stages["longhaul"]` 增加 `truncated_chunks` / `deferred_chunks`，每个 chunk 增加 `truncated`；终止码优先级按 spec D2 修订（有 deferred 时 `budget_exhausted` 优先，截短作为成因保留）。
- 测试：`tests/unit/fuzz/test_merge_plan.py` 新增 1 例，该文件 `19 passed`。

### 已完成

- 最终验证 run4（rar5、W=4、fuzz 预算 3600 s、chunk 600 s）：5,734,120 次执行、0 崩溃、cov 36,066、ft 32,588；merge 23/23 归因后继续；终止码 `budget_exhausted`（chunk 4 截短 329/600、chunk 5 deferred）。
- `artifacts/overnight_20261105_20261106/LONGHAUL_FIX/REPORT.md` 已回填（含改动清单、测试清单、前后对照、复核命令、剩余限制）。
- 未按字面执行“2×600 s”：`longhaul_threshold` 固定 3600 s，1200 s 预算走短路径（run1 已实证）；已在 REPORT §3/§6 记录。
