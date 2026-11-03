# AUD-05 续跑身份范围 Spec

## Why

`core/checkpoint.py` 的 `build_checkpoint_identity`（L1237-1296）把**整个 `task.metadata`** 放进 `task_spec_hash`：

```python
task_spec = {
    "target": task.target.model_dump(mode="json"),
    "task_metadata": task.metadata,
    "execution_identity": execution_identity,
}
```

而 `api/routes/tasks.py:116-126` 在 `orchestrator.run` 正常返回后写入 `task.metadata["run_id"]`。于是同一个 Task 第二次进入恢复流程时，`task_spec_hash` 必然变化，`validate_checkpoint_identity` 报 `identity_mismatch:task_spec_hash`，续跑被拒。API 路径的 longhaul 恢复因此事实上不可用，只能手工走 CLI。

这不是要放宽身份校验：真正约束执行语义的字段仍必须进哈希；只是要把"运行结果写入的簿记字段"从执行契约里拆出来。

## 设计决策一：入哈希字段白名单（显式列举）

`task_spec` 拆成三块：`target`（保持整块 `model_dump(mode="json")`，即 `target_id / path / target_type / language / file_format / metadata`）、`task_metadata`（**只取下列白名单键**）、`execution_identity`（保持不变，续跑时复用持久化的那份，`run_id` 不会二次生成）。

白名单常量 `_SPEC_TASK_METADATA_FIELDS`（逐项）：

| 键 | 为什么必须入哈希 |
|---|---|
| `analysis_mode` | 选择实现路径（`research` / `course_import` / `llm_vulnerability`）；改它等于换执行计划。 |
| `course_task` | 课程任务规格（dataset / task_key / task_dir / output_dir），决定执行对象。 |
| `course_execution_authorized` | 课程任务执行授权开关。 |
| `execute` | 是否允许实际执行目标。 |
| `local_authorized` | 本机授权标记。 |
| `fuzz_authorized` | 动态测试授权。 |
| `dynamic_validation` | 动态验证授权。 |
| `dynamic_allowed` | 动态证据补充授权。 |
| `generate_harness` | Harness 生成开关。 |
| `llm_seed_generation_enabled` | 是否启用 LLM 种子生成（会改变模型调用与语料）。 |
| `core_reasoning_required` | 是否强制核心推理。 |
| `required_model_provider` | 指定模型供应商。 |
| `focus_symbols` | 聚焦符号范围。 |
| `excluded_symbols` | 排除符号范围。 |
| `target_input_constraints` | 目标输入约束。 |
| `legal_samples` | 合法样本清单。 |
| `rounds` | 预算轮次。 |
| `time_budget_seconds` | 墙钟预算。 |
| `seed_dir` | 种子目录。 |
| `max_executions` | 最大执行次数。 |
| `per_input_timeout_seconds` | 单输入超时。 |
| `exec_args` | 执行参数。 |
| `symbolize_frames` | 栈帧符号化开关。 |
| `agent_workspace` | Agent 工作区路径。 |
| `experiment_protocol` | 实验协议身份。 |
| `target_manifest_id` | 目标清单 id。 |
| `origin` | Task 来源（正式主链 / 扫描器），决定后续资格判定。 |
| `lifecycle` | 主链生命周期（orchestrator / legacy bypass）。 |
| `llm_scan_id` | 绑定已授权扫描记录。 |
| `llm_scan_authorized` | 扫描授权事实。 |
| `model_name` | 扫描记录的模型名。 |
| `source_commit` | 目标版本身份。 |
| `import_id` | 课程导入批次 id。 |
| `imported_case_id` | 导入案例 id。 |
| `test_lab_category` | 实验分类。 |

说明：上述多数键当前实际写在 `target.metadata`（CLI 的 `analysis_mode / execute / fuzz_authorized / rounds / time_budget_seconds` 等，见 `automation/cli.py:996-1055`），已由 `target` 整块入哈希。列入本白名单是为了保证它们**一旦上移到 `Task` 层也仍然进哈希**，而不是因为位置变化被静默忽略。

## 设计决策二：可变 metadata 黑名单（逐个理由）

黑名单常量 `_VOLATILE_TASK_METADATA_FIELDS`：

| 键 | 为什么不影响执行语义 |
|---|---|
| `run_id` | API 在 run 正常返回后写入的归档追踪 id。真正的执行 run 身份是 `execution_identity.run_id`（`create_task_execution_identity` 生成并持久化），并且 `orchestrator.py:939` 单独校验 `checkpoint.run_id == execution_identity.run_id`。Task 层这个 `run_id` 只是结果索引。 |
| `execution_profile` | 装配结果的标签。profile 差异已经通过 `runtime.policy / router / supervisor / model` 与每个 Agent 的 `component_fingerprint` 捕获；把它再放进 `task_spec` 只是重复，且会因"先跑后写 profile"重新引入误拒。 |
| `evidence_grade` | AUD-07 在 Task 终态 `COMPLETED` 后冻结的报告证据等级（`orchestrator.py:1800-1803`），是运行结果，不是执行输入。 |
| `acceptance_batch_ids` | 终态后由 `acceptance/batches.py:401-406` 追加的验收批次归属。 |
| `controlled_poc_bundle_ids` | 终态后由 `poc/service.py:281-288` 追加的 PoC bundle 归属。 |
| `legacy_origin_added` | 迁移工具补写 `origin` 时留下的标记（`automation/legacy_scan_migration.py:174-177`）。 |
| `legacy_lifecycle_bypass` | 迁移工具写入的 legacy bypass 标记；与 `lifecycle` 的值配对，迁移只对**终态** Task 执行。 |
| `termination` | 终止原因记录。当前由 `context.metadata` 承载（`orchestrator.py:389/1548/1756`），Task 层若出现也只表示结果。 |
| `last_recovery` | 恢复记录。当前由 `context.metadata` 承载（`orchestrator.py:345`）。 |
| `resume_count` | 恢复次数。当前由 `context.metadata` 承载（`orchestrator.py:247`）。 |
| `runtime_checkpoint` | 运行时游标。当前由 `context.metadata` 承载（`runtime.py:941`），不是执行契约。 |

后四个当前不是 `task.metadata` 的键，列入黑名单是防御性约定：若未来被复制到 Task 层，不能把过程状态变成不可恢复的身份。

## 设计决策三：等价性证明（黑名单不是"任何变化都不算数"）

新增测试必须同时覆盖两个方向：

1. **仍拒绝**：改 `target.path`（内容不同）→ `identity_mismatch:task_spec_hash` 且 `identity_mismatch:target_tree_hash`；改 `target.metadata["analysis_mode"]`（`research`→`course_task`）→ `identity_mismatch:task_spec_hash`。
2. **不再拒绝**：同一个 Task 在 `task.metadata` 写入 `run_id` / `evidence_grade` / `acceptance_batch_ids` / `controlled_poc_bundle_ids` / `execution_profile` 后重建身份，`task_spec_hash` 不变，`validate_checkpoint_identity(...) == []`。

真实路径证明：复用 `test_profile_services_resume_only_from_matching_ready_checkpoint` 的 SQLite 续跑模式，在持久化 READY checkpoint 后调用 `task_manager.update_task(task_id, metadata={"run_id": "run-..."})`（即 API 的写入形态），重启应用后续跑必须成功，且 `resume_count == 1`。

## 设计决策四：`target_tree_hash is None` 失败关闭

`_target_content_identity`（L1197-1222）所有不可计算分支都返回 `(None, problem)`；现有 `validate_checkpoint_identity` 的 `if not recorded.get(key) ...` 也已把 None 视为不匹配。本次再补一道显式防线：

- `build_checkpoint_identity` 中，若 `target_tree_hash is None`，无条件把 `target_problem or "target_identity_unavailable"` 放进 `problems`，保证 `problems` 非空。
- 新增测试：目标路径不存在时，`identity["target_tree_hash"] is None`、`identity["problems"]` 非空；用该身份与自身比较，`validate_checkpoint_identity` 仍返回 `identity_mismatch:target_tree_hash`，证明 None 不会被当作"相等"。

## 提醒 1（上一轮遗留）：`component_fingerprint` 的 reason 不能吞成裸类型名

`component_fingerprint`（L216-222）当前把 transient 校验抛出的 `ValueError` 压成 `reason="ValueError"`，配置写错时看起来像"身份不完整"。改为：

```python
except (TypeError, ValueError, RecursionError) as exc:
    detail = str(exc).strip()
    reason = f"{type(exc).__name__}: {detail}" if detail else type(exc).__name__
```

同步把 `tests/unit/test_checkpoint_inventory.py` 中 `assert ...["reason"] == "ValueError"` 改为 `startswith("ValueError")`，并断言包含字段名（`_image` 等）。`complete` 判定逻辑不动。

## 提醒 2（交付记录）：sandbox 15 条失败的事实

15 条 sandbox 失败是 Windows Job Object 限制，不是测试放宽：IDE 命令壳所在 Job 禁止 `CREATE_BREAKAWAY_FROM_JOB`（flag `0x01000000`），子进程创建返回 `WinError 5`，代码按设计 fail-closed（`executed=False, degraded=True, fail_closed=True`）。随后通过 WMI `Win32_Process.Create` 在 Job 外启动测试进程，同一批测试全绿。该事实要写进本轮交付，不能用 2256 这个数字覆盖掉。

## Impact

- 修改：
  - `src/vulnagent/core/checkpoint.py`（常量、`_task_spec_metadata` helper、`build_checkpoint_identity` 的 task_spec 构造、`component_fingerprint` 的 reason 文本、target None 兜底 problem）
  - `tests/unit/test_sqlite_repository.py`（新增 6 个身份范围/真实路径测试）
  - `tests/unit/test_checkpoint_inventory.py`（reason 断言随提醒 1 更新）
- 不改：
  - `validate_checkpoint_identity` 的比较逻辑本体（只改"哪些字段进 `task_spec`"）
  - `_application_code_tree_hash`（应用代码树哈希保持现状）
  - `verification/`、授权边界、`.env`、settings 默认值
  - 不做 git 提交

## 验收

- 定向：`python -m pytest tests/unit/test_sqlite_repository.py tests/unit/test_checkpoint_inventory.py -q`
- 全量：`python -m pytest tests/unit -q`、`python -m pytest tests/integration -q` 零失败（只允许既有 skip）
- 真实路径：API 形态写入 `run_id` 后 SQLite 续跑成功
- 交付：5 行结论 + 四个设计清单 + 新增测试结果 + 全量结果 + `git diff --stat` + 遗留

## 遗留（不在本轮）

- 历史 checkpoint（本次改动前生成）的 `identity_hash` 会与新算法不同，不能直接续跑；当前没有需要保留的正式长跑，若有需重新走一次完整任务。
- `target.metadata` 仍整块入哈希：若未来有代码在运行后往 `target.metadata` 写可变字段，同类问题会重现；本轮不改 `target` 部分（它是创建时冻结的目标规格）。
