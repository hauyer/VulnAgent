# AUD-05 Tasks

> 顺序执行 T1→T6；每个 T 完成后立即跑该 T 的定向测试。红了先改实现，不许改测试放行。

## T1 常量与 `_task_spec_metadata` helper

- [x] 完成：新增 `_SPEC_TASK_METADATA_FIELDS`（35 键）、`_VOLATILE_TASK_METADATA_FIELDS`（11 键）与 `_task_spec_metadata`。

- 文件：`src/vulnagent/core/checkpoint.py`（`_CONFIG_SEMANTIC_TRANSIENT_NAMES` 之后、`_material` 之前）。
- 改什么：
  - 新增 `_SPEC_TASK_METADATA_FIELDS: frozenset[str]`，内容为 spec「设计决策一」表中的 35 个键。
  - 新增 `_VOLATILE_TASK_METADATA_FIELDS: frozenset[str]`，内容为 spec「设计决策二」表中的 11 个键。
  - 新增：
    ```python
    def _task_spec_metadata(metadata: Any) -> tuple[dict[str, Any], list[str]]:
        if not isinstance(metadata, dict):
            return {}, ["task_metadata_malformed"]
        spec: dict[str, Any] = {}
        unclassified: list[str] = []
        for key in sorted(metadata, key=str):
            name = str(key)
            if name in _VOLATILE_TASK_METADATA_FIELDS:
                continue
            if name not in _SPEC_TASK_METADATA_FIELDS:
                unclassified.append(name)
                continue
            spec[name] = metadata[key]
        return spec, [f"task_metadata_unclassified:{name}" for name in unclassified]
    ```
- 验收断言：`_task_spec_metadata({"run_id": "r", "analysis_mode": "research", "x": 1}) == ({"analysis_mode": "research"}, ["task_metadata_unclassified:x"])`。

## T2 `build_checkpoint_identity` 改用白名单 + target None 兜底

- [x] 完成：`task_spec["task_metadata"]` 走白名单；`metadata_problems` 并入 `problems`；target hash None 时保证 problem 非空。

- 文件：`src/vulnagent/core/checkpoint.py` L1243-1295。
- 改什么：
  - `task_spec["task_metadata"]` 改为 `_task_spec_metadata(task.metadata)[0]`。
  - 收集 `metadata_problems`，并入 `problems`。
  - 在 `target_tree_hash, target_problem = ...` 之后加：
    ```python
    if target_tree_hash is None:
        target_problem = target_problem or "target_identity_unavailable"
    ```
  - `problems` 合并顺序：target / code / metadata。
- 不改：`validate_checkpoint_identity` 的函数体、`runtime_global_hash`、`agent_components`、`tool_components`。

## T3 `component_fingerprint` reason 携带原文

- [x] 完成：reason 改为 `"<Type>: <message>"`；inventory 测试 13 passed。

- 文件：`src/vulnagent/core/checkpoint.py` L216-222。
- 改什么：捕获块返回 `{"digest": None, "complete": False, "reason": "<Type>: <message>"}`，空消息时退回 `<Type>`。
- 同步：`tests/unit/test_checkpoint_inventory.py::test_transient_fields_may_not_hide_configuration` 的 `reason` 断言改为：
  ```python
  assert fingerprint["reason"].startswith("ValueError")
  assert "_image" in fingerprint["reason"]
  ```
  （parametrize 的 `hidden` 值替换成实际字段名，断言用 `hidden`。）

## T4 新增身份范围测试（`tests/unit/test_sqlite_repository.py`）

- [x] 完成：新增 6 个测试（5 个身份范围 + 1 个 SQLite 真实续跑）；`test_sqlite_repository.py` 55 passed。

- 文件：`tests/unit/test_sqlite_repository.py`（顶部 import 增补 `Task`、`validate_checkpoint_identity`、`SimpleNamespace` 或局部 import）。
- 新增 helper（模块级，仅测试用）：
  ```python
  def _identity_runtime():
      from types import SimpleNamespace
      return SimpleNamespace(policy=None, router=None, supervisor=None,
                             llm=None, tool_registry=None, _agents={})

  def _identity_task(tmp_path: Path, name: str = "target", **metadata):
      root = tmp_path / name
      root.mkdir()
      (root / "sample.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
      return Task(
          task_id=f"aud05-{name}",
          target=Target(target_id="aud05-target", path=str(root),
                        target_type=TargetType.SOURCE,
                        metadata={"analysis_mode": "research"}),
          metadata=metadata,
      )
  ```
- 新增 5 个同步测试（均 `monkeypatch` `_application_code_tree_hash` 为固定值）：
  1. `test_post_run_metadata_does_not_change_task_spec_hash`：写 `run_id` / `evidence_grade` / `acceptance_batch_ids` / `controlled_poc_bundle_ids` / `execution_profile` 后 hash 不变、`validate == []`。
  2. `test_target_path_drift_still_mismatches`：改 `target.path` → `identity_mismatch:task_spec_hash` 与 `identity_mismatch:target_tree_hash`。
  3. `test_analysis_mode_drift_still_mismatches`：`target.metadata["analysis_mode"]` 从 `research` 改 `course_task` → `identity_mismatch:task_spec_hash`。
  4. `test_unclassified_task_metadata_fails_closed`：写 `unexpected_probe_key` → `identity["problems"]` 含 `task_metadata_unclassified:unexpected_probe_key`，`validate(identity, identity, ...)` 仍拒绝。
  5. `test_missing_target_tree_hash_fails_closed`：目标路径不存在 → `target_tree_hash is None`、`problems` 非空、自比较返回 `identity_mismatch:target_tree_hash`。
- 新增 1 个真实路径测试：
  6. `test_profile_services_resume_after_api_run_id_write`：复刻 `test_profile_services_resume_only_from_matching_ready_checkpoint`，在 `_persist_runtime_checkpoint` 后执行
     ```python
     first.task_manager.update_task(
         task.task_id, metadata={"run_id": "run-api-after-completion"},
     )
     ```
     再重启应用续跑，断言 `resumed.task.status is TaskStatus.COMPLETED` 且 `resume_count == 1`。
- 定向命令：`python -m pytest tests/unit/test_sqlite_repository.py tests/unit/test_checkpoint_inventory.py -q`

## T5 全量回归

- [x] 完成：`tests/unit` 2262 passed；`tests/integration` 143 passed / 6 skipped / 0 failed。
- 记录：之前用 `%TEMP%` 覆盖 basetemp 曾让 3 条依赖仓库内路径的用例失败（`target_commit_known`、worker 超时），恢复到仓库默认 `artifacts/local_scratch/pytest_tmp/default` 后全绿。

- 命令：
  - `python -m pytest tests/unit -q`
  - `python -m pytest tests/integration -q`
- 只允许既有 skip；若出现新的 `task_metadata_unclassified:*` 失败，说明某个路径写入了未归类键，必须把该键显式归类（白或黑），不许删测试。

## T6 交付记录

- [x] 完成：见最终回复（5 行结论、四清单、测试结果、diff stat、遗留）。

- 输出：5 行结论 + 四个设计清单 + 新增测试结果 + 全量结果 + `git diff --stat` + 遗留。
- 必须单独记录：15 条 sandbox 失败是 Windows Job Object 禁止 breakaway 导致，不是测试放宽；Job 外重跑全绿。
