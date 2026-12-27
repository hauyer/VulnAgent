# AUD-16 实施任务（tasks.md）

- 状态：待评审；本文件只定义任务，不代表已实施
- 前置约束：实施阶段**不跑全量 pytest**，每完成一个 T 只跑该 T 的定向测试；不跑 Docker；不做 git 写操作；`analyzers/source/`、`research/`、`cases/`、`fuzz/` 只读
- 公共回滚开关：`Supervisor(observation_planner=None)` 为默认，未注入时行为与现状完全一致

---

## T1 观测模型与确定性指纹

- **目标**：定义 `Observation`/`ObservationLedger`，以及 canonical JSON + digest 规则。
- **新增文件**：`src/vulnagent/agent_runtime/observation.py`
- **关键约束**：
  - `observation_id` 前缀 `obs_`，与 `new_evidence_id()` 前缀不同；
  - 禁止 `uuid4`、`datetime.now()`、`random`、裸 `set` 迭代；
  - `observed_at` 只复制来源；来源无时间戳时 `observed_at=None, timestamp_source="unavailable"`。
- **新增测试**：`tests/unit/test_observation_ledger.py`
  - `test_digest_stable_when_message_order_reversed`
  - `test_observation_id_not_evidence_id`
  - `test_missing_timestamp_is_not_synthesized`
  - `test_state_and_confidence_mapping`
- **验证命令**：`python -m pytest tests/unit/test_observation_ledger.py -q`
- **失败判据**：
  - 反转消息顺序后 `digest` 改变；
  - `observation_id` 与任何 `evidence_id` 相等或前缀冲突；
  - 无来源时间戳时出现非 `None` 的 `observed_at`；
  - 非 MEASURED 观测 `confidence != 0.0`。

## T2 上下文观测抽取（只读）

- **目标**：实现 `collect_observations(task, context, state) -> ObservationLedger`，按 `spec.md` 3.3 的字段表读取。
- **改动文件**：`src/vulnagent/agent_runtime/observation.py`（延续 T1）
- **关键读取点（只读）**：
  - `state["messages"]` 中 `message_type == "fuzz_result"` 的 payload；
  - `metadata.stages.coverage_layers` / `coverage_layers_initial` / `crash_clustering` / `harness_rejected_crashes` / `harness_reach_unproven_crashes` / `turn_decision` / `episodes`；
  - native：`metadata["gate"]`、`metadata["coverage"]`、`features`、`initial_features`、`stats_complete`；
  - `context.findings[*].evidence_ids` vs `context.evidence` 的真实性校验；
  - `context.reports[*].content["limitations"]`；
  - 可选 `context.metadata["evidence_audit"]`；
  - `context.metadata["task_budget"]`。
- **禁止**：把 research 顶层 `coverage=None` 当作“测得 0”；把 `status="unavailable"` 当作 MEASURED 数值。
- **新增测试**（同一测试文件）
  - `test_research_coverage_none_uses_stages_not_zero`
  - `test_native_stats_incomplete_is_missing`
  - `test_coverage_unavailable_is_measured_unavailable`
  - `test_malformed_stage_records_extraction_error`
  - `test_dangling_evidence_id_is_malformed_not_dropped`
  - `test_report_limitations_missing_evidence_ids`
  - `test_audit_view_maps_grade_tristate`
- **验证命令**：`python -m pytest tests/unit/test_observation_ledger.py -q`
- **失败判据**：
  - `coverage=None` 产出 `delta == 0`；
  - `status=unavailable` 进入 `no_gap`；
  - 任取字段缺失被整体吞掉（`extraction_errors` 为空）；
  - 伪造 evidence id。

## T3 缺口 → 目标规则（纯函数）

- **目标**：实现 `ObservationLoopPlanner.plan()`，按 `spec.md` 3.4 的 P0–P9 排序产 `ObservationTarget`。
- **新增文件**：`src/vulnagent/agent_runtime/observation_loop.py`
- **改动文件**：
  - `src/vulnagent/agent_runtime/evidence_gap.py:54-83`：**追加** `EvidenceGapKind` 与 `PlannedAction` 成员（`observation_unavailable`、`coverage_plateau`、`crash_absent`、`evidence_incomplete`、`evidence_undetermined`、`coverage_unmeasured`、`budget_exhausted`、`no_gap`；`collect_coverage`、`change_input_strategy`、`collect_evidence`、`stop_budget`）；
  - `evidence_gap.py:119-176`：为新增 action 追加 `ActionBinding`（预算/权限/expected/fallback），与既有风格一致；
  - 不改既有枚举成员、不改既有 `_plan_for` 分支顺序。
- **新增测试**：`tests/unit/test_observation_loop_planner.py`
  - `test_zero_coverage_delta_yields_strategy_change`
  - `test_crash_absent_is_never_no_gap`
  - `test_undetermined_input_reach_is_gap`
  - `test_type_origin_confused_is_stop_blocked`
  - `test_evidence_incomplete_lists_concrete_items`
  - `test_evidence_unknown_undetermined_not_ok`
  - `test_priority_order_gate_before_coverage_before_crash`
  - `test_no_gap_only_when_all_required_measured`
- **验证命令**：`python -m pytest tests/unit/test_observation_loop_planner.py -q`
- **失败判据**：
  - 零增量产出 `no_gap` 或同配置 `bounded_fuzz`；
  - `undetermined` 产出 `no_gap`；
  - `evidence_grade="unknown"` 产出 `evidence_complete`/`no_gap`；
  - 优先级顺序与 P0–P9 不一致；
  - 修改了既有 `EvidenceGapKind` 成员的值。

## 批次 B 前置核查（先做，任一不满足即停止并上报）

- **P1 终止码只增不改**：见 `spec.md` 7.1，列出全部既有值（含批次 A 的 `observation_blocked` / `observation_unavailable` / `observation_budget_exhausted` / `observation_no_progress`）。
- **P2 穷举匹配消费点**：唯一白名单是 `report/generator.py:2051`，**不得自行补分支**；报告展示改为加法字段。
- **P3 报告展示不影响判定**：`termination_code` 只作为新增键；测试必须直接断言同一任务不同码时 `conclusion` / `overall_level` / `counts` / `top_risks` 不变，且 `evaluate_course_eligibility(entry)` 不变。

## T4 Supervisor 回流点（唯一重排位置）

- **目标**：在 `current == FUZZ` 之后允许一次有界追加；默认不注入时行为不变。
- **改动文件**：
  - `src/vulnagent/agent_runtime/supervisor.py:32-48`：新增 `observation_planner: ObservationLoopPlanner | None = None`；
  - `src/vulnagent/agent_runtime/supervisor.py:155-159`：最小插入 `_observation_decision` 调用（见 `spec.md` 7.5）；
  - `src/vulnagent/agent_runtime/__init__.py`：导出 `ObservationLoopPlanner`；
  - `src/vulnagent/bootstrap.py:18-27、:680-685`：导入并装配 planner；
  - 不改 `supervisor.py:165-171`、`:172-221`，不重排既有阶段转移。
- **新增测试**：`tests/unit/test_supervisor_observation_route.py`
  - `test_no_reroute_when_fuzz_route_unavailable`
  - `test_no_reroute_without_fuzz_authorization`
  - `test_research_mode_authorized`
  - `test_native_mode_authorized`
- **验证命令**：`python -m pytest tests/unit/test_supervisor_observation_route.py tests/unit/test_supervisor_llm_route.py -q --basetemp=D:\tmp\pytest-aud16-b`
- **失败判据**：
  - 注入 planner 后 FUZZ 执行超过 2 次；
  - `observation_planner=None` 时任何路由与现状不同；
  - 降级/预算耗尽仍请求 FUZZ；
  - FUZZ 不在 `available_routes` 时仍请求 FUZZ；
  - 非 research/native 模式且无 `fuzz.execute` 计划时仍请求 FUZZ；
  - `git diff supervisor.py` 出现新增块以外的 hunk。

## T5 RuntimeState 槽位、终止码与请求通道

- **目标**：持久化观测槽位，把 plan 写入 `runtime_metadata` 与 `context.metadata`，让四个新终止码可断言；FUZZ 请求携带 target。
- **改动文件**：
  - `src/vulnagent/agent_runtime/state.py:8-34`：`RuntimeState` 增加 `observation: NotRequired[dict[str, Any]]`，`initial_runtime_state` 置 `{}`；
  - `src/vulnagent/agent_runtime/runtime.py:544-582`：第 6 节调用 `_record_observation_plan`，返回字典带 `observation`；
  - `src/vulnagent/agent_runtime/runtime.py:941-962`：checkpoint 写入 `observation`；
  - `src/vulnagent/core/orchestrator.py:1474-1484`：恢复时读回 `observation`；
  - `src/vulnagent/agent_runtime/runtime.py:1081-1094`：仅 `route is FUZZ` 时加入 `observation_target`；
  - `src/vulnagent/agent_runtime/observation_loop.py:682-703`：P2–P5 返回四个新终止码；
  - `tests/unit/test_agent_runtime.py:359-374`：RuntimeState 精确字段集合加入 `observation`（不放宽、不 skip）。
- **新增测试**：
  - `tests/unit/test_agent_runtime.py`：`test_record_observation_plan_sets_code_and_context_cache` / `test_request_carries_target_only_for_fuzz` / `test_checkpoint_roundtrip_preserves_observation_and_replays_same_plan` / `test_runtime_state_schema_includes_observation_slot`
  - `tests/unit/test_observation_loop.py`：`test_planner_emits_four_new_termination_codes`
- **验证命令**：`python -m pytest tests/unit/test_agent_runtime.py tests/unit/test_observation_loop.py -q --basetemp=D:\tmp\pytest-aud16-b`
- **失败判据**：
  - `context.metadata` 无 `observation_loop`；
  - `RuntimeResult.termination_reason` 未取到 plan 的终止码；
  - VERIFICATION 请求出现 `observation_target`；
  - checkpoint 恢复后 `observation` 丢失或重放计划不一致；
  - P2–P5 仍返回 `None`。

## T5.9 报告展示段（冻结 `49f32dc` 后，本回合范围）

- **目标**：把运行时 `termination_code` / `termination_detail` 作为**加法字段**展示到报告；不改任何既有判定与准入。
- **改动文件**：
  - `src/vulnagent/report/generator.py`：`_build_risk_summary`（`:2010`）在 `:2038` 之后只读提取 `task.metadata["termination"]` 的两个字段；两个 `return`（`:2125-2145`、`:2211-2234`）在 `"top_risks"` 之后各追加 `"termination_code"` / `"termination_detail"`；**不改** `:2100-2101` 白名单、不改 `_derive_termination_reason`。
  - `src/vulnagent/report/html.py`：`:604` 后新增独立占位行 `{termination_panel}`；`:613-640` 参数区末尾追加 `termination_panel=_termination_panel(risk)`；新增 `_termination_panel` helper。**纯追加**。
  - `src/vulnagent/report/pdf.py`：`:263-299` 的 `story` 之后追加 `termination_text_rows(risk)` 的段落；新增 `termination_text_rows` helper。**纯追加**。
- **新增测试**：`tests/report/test_report_termination_code.py`
  - 四条新码逐码：HTML 含 `<code>{code}</code>` 与 `detail` 原文；
  - PDF：`importorskip("reportlab.platypus")` + monkeypatch `Paragraph`，断言 `终止码：{code}` / `终止说明：{detail}`（本机 `.venv` 已装 `reportlab 4.5.1`；若缺失则跳过并如实注明“环境缺口，未安装”）；
  - 两个 `return` 分支（`CREATED` / `FAILED`）逐字段相等：`conclusion` / `overall_level` / `counts` / `top_risks`，并扩展 `headline` / `termination_reason` / `execution_state` / `execution_reasons` / `overall_level_rank` / `overall_level_cn`；
  - `evaluate_course_eligibility(entry)` 前后完全相等，`CaseEntry` 无 `termination_code` 字段，签名仍只有 `entry`；
  - `termination_detail` 非空且不含 `observation_` 前缀；
  - 反向：无码时两字段为 `None`/缺失，HTML/PDF 渲染不报错，`termination_text_rows(risk) == []`。
- **验证命令**：`python -m pytest tests/report/test_report_termination_code.py -q --basetemp=D:\tmp\pytest-aud16-b`
- **失败判据**：
  - 改动了 `:2100-2101` 白名单或补了分支；
  - `git --no-pager diff --numstat` 对 `html.py`/`pdf.py` 出现删除行（`-N` 非 0）；
  - 同一任务加/不加码时任一既有风险字段或 eligibility 改变；
  - `termination_detail` 为裸枚举名（含 `observation_` 前缀）或为空；
  - 无码时渲染抛错。
- **边界**：只改上述三个 `report/` 文件 + 新增测试；不碰 `agent_runtime/`、`bootstrap.py`、`automation/`、`cases/`、`research/`、`fuzz/`、`sandbox/`；不做 git 写操作；断言只新增/收紧，放宽 0；跑前 `Get-Process`。

## T6 目标下发到下一轮策略（**blocked_by_Q1**）

- **状态**：`blocked_by_Q1`（2026-11-04 签核：Q1 = 不允许改 `automation/discovery.py`，本轮只做编排层重排，T6 不执行）。
- **目标**：让“换策略”目标真正改变 Discovery 的输入选择；不签核则本任务不执行（以 `observation_target_not_applied` 失败关闭）。
- **改动文件（仅 Q1 选 A 时）**：
  - `src/vulnagent/agents/fuzz_agent.py:292-300`：把 `context.metadata["observation_loop"]["next_target"]` 并入 `engine_metadata["observation_target"]`（只读透传，不改优先级）；
  - `src/vulnagent/automation/discovery.py:5939`：在 `preferred_direction_order` 初始化处读取 `metadata.get("observation_target")` 的 `preferred_direction_exclude`；
  - `src/vulnagent/automation/discovery.py:6462-6464`：仅当没有模型决策时使用该顺序（不得覆盖既有 triage 决策）。
- **测试**：`tests/unit/test_observation_target_handoff.py`
  - `test_engine_metadata_carries_observation_target`
  - `test_discovery_excludes_previously_tried_directions`
  - `test_model_decision_still_wins`
  - `test_no_target_keeps_legacy_order`
- **验证命令**：`python -m pytest tests/unit/test_observation_target_handoff.py tests/unit/test_automation_discovery_verifier.py -q`
- **失败判据**：
  - 第二轮 `config_signature` 与第一轮相同；
  - 覆盖了既有 triage/模型决策；
  - 未签核却修改了 `automation/discovery.py`。

## T7 有界性集成测试（fake agent）

- **目标**：证明持续零进展在 2 次 FUZZ 内终止，且终止码可断言。
- **新增文件**：`tests/unit/test_observation_loop_bounded.py`
- **测试**：
  - `test_zero_progress_terminates_within_two_fuzz_runs`
  - `test_termination_reason_is_observation_no_progress`
  - `test_step_limit_still_applies`
  - `test_budget_exhausted_never_loops`
  - `test_target_not_applied_terminates`
- **验证命令**：`python -m pytest tests/unit/test_observation_loop_bounded.py -q`
- **失败判据**：
  - `route_history.count("fuzz") > 2`；
  - 无终止码或终止码为空；
  - `len(route_history) > 15`；
  - 出现无限循环/递归上限异常。

## T8 反向验收（缺观测 ≠ 目标达成）

- **目标**：证明“观测缺失/不可解析/undetermined”永远不会被当成“目标已达成”。
- **新增文件**：`tests/unit/test_observation_loop_reverse.py`
- **测试**：
  - `test_empty_trace_is_degraded_not_satisfied`
  - `test_malformed_coverage_is_degraded_not_satisfied`
  - `test_coverage_unavailable_is_not_zero`
  - `test_audit_unknown_is_not_complete`
  - `test_undetermined_input_reach_blocks_no_gap`
  - `test_no_gap_requires_all_required_measured`
- **验证命令**：`python -m pytest tests/unit/test_observation_loop_reverse.py -q`
- **失败判据**：
  - 任一用例得到 `no_gap` 或 `ProgressVerdict.state == "improved"`；
  - 缺观测时 `degraded=False`；
  - `degraded_reason` 为空。

## T9 架构守卫与契约不变

- **目标**：锁定“只产目标、不产结论”“不改公共契约”“不写 target.metadata”“不越过 Adapter”。
- **新增文件**：`tests/architecture/test_observation_loop_boundaries.py`
- **断言**：
  - `observation.py` / `observation_loop.py` 不出现 `TaskStatus`、`CONFIRMED`、`REJECTED`、`VERIFYING`、`UNCERTAIN`；
  - 不 import `vulnagent.fuzz`、`vulnagent.verification`、`vulnagent.report`、`vulnagent.automation`；
  - `contracts/` 目录无改动（比较文件清单+内容哈希）；
  - 运行期无 `task.target.metadata` 写入（复用 `tests/architecture/test_task_lifecycle_write_boundary.py` 的口径）；
  - `Supervisor(observation_planner=None)` 的路由输出与改动前的固定用例一致。
- **验证命令**：`python -m pytest tests/architecture -q`
- **失败判据**：
  - 任一禁用符号/import 出现；
  - 公共契约文件被改动；
  - 默认路径行为漂移。

## T10 `core/orchestrator.py` 恢复 `observation` 槽位白名单（**本回合不实现**）

- **状态**：待单独派发；本回合只写规格。
- **为什么现在断着**：T5 的写侧已完成（`agent_runtime/runtime.py:990` 的 `_persist_runtime_checkpoint` 写入 `"observation": state.get("observation")`），但 `Orchestrator._prepare_resume` 构造 `RuntimeState`（`core/orchestrator.py:1474-1484`）只按既有字段白名单重建，未读取 `checkpoint["observation"]`。跨进程 crash → resume 后该槽位回到缺省 `None`，只能靠消息事实重算计划，无法断言“恢复后回填的指纹与崩溃前一致”。
- **目标**：恢复白名单增加 `observation`，checkpoint 往返后原样回填；重放计划 `ledger_digest` 与崩溃前一致；不改路由、判定、Task 生命周期。
- **改动点（唯一）**：`src/vulnagent/core/orchestrator.py:1474-1484` 的 `RuntimeState(...)` 增加一行 `observation=checkpoint.get("observation"),`。键存在则回填（`dict`/`None`），缺键 → `None`（旧 checkpoint 兼容）。**不改** checkpoint schema、写侧、身份校验与恢复拒绝条件；**不写** `task.metadata`。
- **新增测试**：`tests/unit/test_observation_resume_slot.py`
  - `test_resume_backfills_observation_slot`：checkpoint 含 `observation.ledger_digest` → 恢复后槽位回填，重算 `to_public_dict()` 的 `ledger_digest` 与 `target_id` 序列一致；
  - `test_old_checkpoint_without_observation_key_still_resumes`：删除该键后恢复成功，`observation is None`，不抛错、不默认成“观测已满足”；
  - `test_resume_does_not_change_route_or_termination`：加/不加 `observation` 时 `Supervisor.decide()` 与 `RuntimeResult.termination_reason` 不变。
- **验证命令**：`python -m pytest tests/unit/test_observation_resume_slot.py -q --basetemp=D:\tmp\pytest-aud16-b`
- **失败判据**：恢复后槽位丢失；`ledger_digest` 与崩溃前不等；旧 checkpoint 抛错或被默认成非空；路由/终止码漂移；改动越出上述一处构造与新增测试。
- **边界**：只改 `core/orchestrator.py` 的恢复构造与新增测试；不改 `agent_runtime/` 写侧；不做 git 写操作；断言只新增/收紧，放宽 0。

---

## 实施顺序与批次

1. **批次 A（纯函数）**：T1 → T2 → T3（每个 T 完成即跑该 T 定向测试）
2. **批次 B（编排接线）**：T4 → T5 → T5.9（报告展示段，需 `report/generator.py` 冻结后单派）
3. **批次 C（策略下发，需 Q1）**：T6
4. **批次 D（验收闭环）**：T7 → T8 → T9
5. **批次 E（恢复缺口）**：T10（单独派发）

## 依赖关系

| 任务 | 依赖 |
|---|---|
| T2 | T1 |
| T3 | T1、T2 |
| T4 | T3 |
| T5 | T4 |
| T5.9 | T5 + `report/generator.py` 冻结提交 `49f32dc` |
| T6 | Q1 签核 + T5 |
| T7 | T4、T5 |
| T8 | T2、T3（可独立于 T4/T5 先行） |
| T9 | 全部 |
| T10 | T5（写侧已完成） |

## 明确不做

- 不修改 `verification/` 的任何判定规则；
- 不修改 `contracts/` 的公共 DTO；
- 不新增 settings 默认值（Q3 选 A 时不加 `max_observation_rounds` 配置项）；
- 不修改 `cases/evidence_audit.py`（Q2 选 B 时才允许）；
- 不执行 git 写操作、不 pull、不装依赖、不跑 Docker、不跑全量 pytest。
