# AUD-18 进度快照（2026-11-05 收口）

## 当前状态：T4 / T4.1 / D2 / (c) 全部落地；端到端已跑一次并如实记录负结果

## 仓库身份

- `HEAD = 8314024`（`feat(automation): 以 profile 数据表作为 taint 入口集的唯一生产者`）
- 本线提交链：`3c0bffa`（T4 research 入口基）→ `e6c571f`（D2 `run_campaign.py`）→ `e40ed6f`（`discovery.py` 透传 + 准备期硬界）→ `8314024`（T4.1 生产者）
- 不属本线的未提交改动（**未带走、未触碰**）：`M report/generator.py|html.py|pdf.py`、`M tests/unit/test_agent_runtime.py`、`M .gitignore`、`M docs/...`、其他 `.trae/specs/*` 与 `artifacts/*`

## 已完成

1. **T4（c）research 侧**：`ProgramIndex.taint_entry_basis`；`taint_digest` 纳入 `entry_basis_digest`；`MAX_TAINT_ENTRY_NAMES=2048` → `budget_exhausted:max_entry_names` + `paths == ()`；`build_taint_summary(entries=...)`；`build_sync_program_index(taint_entry_names=...)` 透传。
2. **D2**：`RunBudget.begin_campaign()`；准备期单独 600 s 硬界、不计入 fuzz `wall_cap`；之后 fuzz 从零起算；超界 fail-closed。
3. **T4.1 生产者（`8314024`）**：
   - `harness_lifecycle.py`：`FormatEntryNames(format, entry_names, source_files)`；`LifecycleProfile.format_entry_names`；libarchive-focused 声明 `rar5` / `7z` / `xz` 共 17 个真实符号（`archive_read_support_format_rar5`、`rar5_read_header`、`archive_read_support_format_7zip`、`archive_read_format_7zip_read_data`、`archive_read_support_filter_xz`、`xz_filter_read` 等），每格式附源码文件。
   - `intake_metadata_with_taint_entries(target_path, metadata)`：按 `project_substrings` 匹配 profile，去重保序；无 profile/空表 → 键不出现（回落链不变）；>2048 照常写入，由 research fail-closed。
   - 调用点：`automation/cli.py` research metadata、`api/routes/tasks.py`。
   - `research/` 未新增任何格式知识；`discovery.py` 消费语义未改。
4. **测试**：`tests/unit/test_intake_taint_entry_names.py` 3 passed；定向 `tests/research + tests/architecture + tests/contracts` = **689 passed, 1 skipped**（138.71 s）。

## 真实端到端（唯一一次，libarchive 03b4260，`--profile research`，未 `--execute`）

- 生产者生效：`task.json` 的 `target.metadata.taint_entry_names` 为 17 个符号。
- `stages["preparation"]`：`status=prepared`、`elapsed_seconds=247.51`、`wall_cap_seconds=600.0`、`charged_to_fuzz_cap=false`、`fuzz_budget_available_seconds≈309.0`。
- 污点：`status=budget_exhausted`、`reason=taint_budget_exhausted:max_paths_per_source`、`path_count=155250`、`truncated=true`、`taint_digest=f6c9952e2f6f00192b503036d6ebebb544c294d0b13e0669396492beed0b1fb6`、`unresolved_entry_names=0`。
- 对照：path_count 从 435 847 → **155 250（被 `max_paths_per_source=131 072` 截断）**；**未达 spec 预期 465**；preparation 从 404.98 s → 247.51 s；fuzz 预算从 0 → 309 s。
- Task 终态：`task_deadline_expired_before_agent_route`（preparation 247.51 s + harness ≈73 s 超过 Task 330 s deadline），不含任何确认漏洞。

## 遗留（已写入 spec §7.3）

1. 全 declared（690 入口）仍昂贵（435 847 路径）；3 格式 17 入口仍触发 `max_paths_per_source`，155 250 是截断值。
2. 2048 上限当前不会被真实数据打穿（17 条）；扩容到数百格式时才可能触及，届时 research fail-closed（`paths == ()`）。
3. D2 只移出 fuzz `wall_cap`，未延长 Task deadline；路由到 FuzzAgent 仍需评估 Task 预算。
4. 若要把有线索 path_count 收到 465 量级，需单独批准“只保留注册 API”或进一步按格式收窄；本轮按用户指令未调常数、未重跑。

## 下一步

- 无代码待办。等用户对“path_count 未达 465 / Task deadline”给新指令后再开新 T。
- docs commit 只含 `.trae/specs/AUD-18-taint-cost-compat/{spec,tasks,progress}.md`。
