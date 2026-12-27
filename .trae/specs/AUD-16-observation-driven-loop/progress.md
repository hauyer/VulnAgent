# AUD-16 观测驱动闭环 — 实施进度（批次 A + 批次 B）

- 更新：2026-11-04
- 范围：批次 A（T1–T3）完成；批次 B（T4/T5）完成；报告展示段（T5.9）完成；T6（2026-11-04，Q1 解除后）完成；T7/T8/T9/T10 完成
- 约束遵守：T6 只改 `automation/discovery.py` 的方向分支与 `agents/fuzz_agent.py` 的只读透传；未改判定、severity、findings 写入路径与任何门禁；未跑 fuzz；未装依赖；未跑 Docker；未跑全量 pytest

## 0. 签核口径已落地

| 决策 | 落地方式 | 证据 |
|---|---|---|
| Q1 = 不改 `discovery.py`（2026-11-04 解除，改口径见 T6） | 仅允许按 `ObservationPlan` 选已存在的方向分支；门禁、判定与 findings 写入不动 | 第 13 节 |
| Q2 = 只读运行时可见来源 | 审计明细只读 `context.metadata["evidence_audit"]`；缺失 → `evidence.grade` 为 `MISSING`，不伪造 | `observation.py:857-930` |
| Q3 = 模块常量 | `MAX_EXTRA_ROUNDS = 1`，未动 settings | `observation_loop.py:34` |
| Q4 = 覆盖优先 | P6（`coverage_plateau`）优先于 P4（`evidence_*`） | `observation_loop.py:193-307` 的候选顺序 + 排序键 |
| Q5 = 不阻断但显式降级 | 可选观测非 MEASURED → `plan.degraded=True`；`no_gap` 永不出现 | `observation_loop.py:234-280` |

## 1. 状态表

| 任务 | 状态 | 改动文件 | 定向测试 |
|---|---|---|---|
| T1 观测模型与确定性指纹 | 完成 | `src/vulnagent/agent_runtime/observation.py`（新增） | `tests/unit/test_observation_ledger.py` 10 项 |
| T2 上下文观测抽取 | 完成 | `src/vulnagent/agent_runtime/observation.py`（追加） | 同上 13 项 |
| T3 缺口→目标规则 | 完成 | `src/vulnagent/agent_runtime/observation_loop.py`（新增）、`evidence_gap.py`（枚举+绑定） | `tests/unit/test_observation_loop.py` 12 项 |
| T4 Supervisor 回流点 | 完成（2026-11-04） | `supervisor.py`、`bootstrap.py`、`agent_runtime/__init__.py`；新增 `tests/unit/test_supervisor_observation_route.py` | 5 项新测试 + 既有 9 项 = `14 passed` |
| T5 RuntimeState 槽位/终止码/请求通道 | 完成（2026-11-04，不含报告展示） | `state.py`、`runtime.py`、`observation_loop.py`；新增 `tests/unit/test_observation_runtime_persistence.py` | 5 项新测试 + 4 码文案参数化；`21 passed`、`48 passed` |
| 报告展示 + 一句话文案（T5.9） | 完成（2026-11-04） | `report/generator.py`、`report/html.py`、`report/pdf.py`；新增 `tests/report/test_report_termination_code.py` | `11 passed`；`tests/report` 全量 `66 passed`；三个文件 numstat 删除行均为 0 |
| T6 目标下发 Discovery | 完成（2026-11-04/05） | `automation/discovery.py`（+108，0 删除）：`_observation_target_direction_order` + 预执行顺序接入 + triage 覆盖留痕；`agents/fuzz_agent.py`（+8，0 删除）：`observation_loop.next_target` 只读透传。提交 `ca841df` → `eded2ff` → `ddc4780` | 新增 `tests/unit/test_observation_target_handoff.py` `7 passed`、`tests/unit/test_fuzz_agent_observation_target.py` `5 passed`；既有 `test_discovery_closed_loop.py`+`test_automation_discovery_verifier.py` `69 passed`；T9/taint 守卫 `14 passed` |
| T7 有界性集成 | 完成（2026-11-04） | `observation_loop.py`（新增 `MAX_AGENT_STEPS` 与步数余量守卫）；新增 `tests/unit/test_observation_loop_bounded.py` | `9 passed`（集成 1 + 余量 1 + 四态参数化 4 + 预算/授权/可用 3） |
| T8 反向验收 | 完成（2026-11-04） | 无源码改动；新增 `tests/unit/test_observation_loop_reverse.py` | `10 passed`（三情形 + 未证明/已证明对比 + 5 个必需观测缺失参数化 + Supervisor 仍转 VERIFICATION） |
| T9 架构守卫 | 完成（2026-11-04） | 新增 `tests/architecture/test_observation_isolation.py`（纯测试，无生产改动） | `8 passed`（4 守卫 + 4 检测器自检） |
| T10 恢复 `observation` 槽位 | 完成（2026-11-04） | `core/orchestrator.py` 恢复构造 +1 行；新增 `tests/unit/test_observation_resume_slot.py` | `3 passed`（回填/旧 checkpoint/路由与终止码不变） |

测试结果：`35 passed`（T1+T2+T3 合并）；`77 passed`（`test_evidence_gap_planner.py` + `tests/architecture`，113.61s），未放宽任何既有断言。

## 2. 改动点与断点映射（证据锚点）

### T1 `observation.py`

| 改动 | 行号 | 解决的断点 |
|---|---|---|
| `SCHEMA = "observation-ledger/1"` | `observation.py:32` | B3：观测没有可重放版本 |
| `ObservationState` 四态 | `observation.py:38` | B1/B3：把“缺失”和“测得 0”分开 |
| `canonical_json`（sort_keys/separators/allow_nan=False） | `observation.py:50` | B3：确定性指纹 |
| `Observation` + `__post_init__` 校验（非 MEASURED 不得带 value、必须带 reason） | `observation.py:101-166` | 失败关闭：缺观测不能当作已满足 |
| `new_observation`（派生 `obs_` id、固定置信度） | `observation.py:168` | 不伪造 evidence_id |
| `ObservationLedger` / `make_ledger`（排序 + 去重 + digest） | `observation.py:232-314` | B3：顺序无关、可重放 |
| `REQUIRED_OBSERVATION_KEYS` | `observation.py:316` | B2：哪些观测缺失必须阻断 |

### T2 `collect_observations`

| 改动 | 行号 | 解决的断点 |
|---|---|---|
| `latest_fuzz_result_payload`（按 created_at + message_id 取最新，顺序无关） | `observation.py:1097` | B1：编排层可读取 FUZZ 结果 |
| `collect_observations(task, context, state)` | `observation.py:1106` | B1/B2：观测进入编排输入 |
| coverage 抽取（research layers / native stats_complete；`coverage=None` 不变成 0） | `observation.py:590-716` | B1：覆盖增量此前被丢弃 |
| crash/Harness 抽取（crash_clustering、gate、harness_validity、input_reach_state） | `observation.py:719-856` | B1：门禁与崩溃观测此前被丢弃 |
| evidence 抽取（dangling ids、report limitations、evidence_audit、grade 三态） | `observation.py:857-1033` | B8：审计残缺不进路由 |
| budget/turn 抽取 | `observation.py:1036-1103` | B2：预算与回合终止原因可进入决策 |

### T3 `observation_loop.py` + `evidence_gap.py`

| 改动 | 行号 | 解决的断点 |
|---|---|---|
| `EvidenceGapKind` 新增 10 个成员 | `evidence_gap.py:69-79` | B2：复用既有缺口词汇，不建平行枚举 |
| `PlannedAction` 新增 4 个成员 | `evidence_gap.py:95-99` | B2 |
| `ActionBinding` 新增 4 条（预算/权限/期望/回退） | `evidence_gap.py:192-219` | 有界性：每个目标都带预算与回退 |
| `MAX_EXTRA_ROUNDS = 1` | `observation_loop.py:34` | B1：回流有界 |
| `ObservationTarget` / `ProgressVerdict` / `ObservationPlan` | `observation_loop.py:103-181` | B2/B3 |
| `ObservationLoopPlanner.plan`（P0–P9 顺序、降级、no_gap 禁止） | `observation_loop.py:193-307` | B1/B2 |
| P0 门禁（admitted / type_origin confused） | `observation_loop.py:309` | 不绕过 `type_origin` 门禁 |
| P1 必需观测缺失 → `observation_unavailable` | `observation_loop.py:330` | 失败关闭 |
| P2/P3 harness / input_reach | `observation_loop.py:353`、`:418`(上方) | 不绕过 `harness_validity` |
| P4 证据缺口（incomplete / unknown） | `observation_loop.py:418` | B8 |
| P5 覆盖不可测（不得当 0） | `observation_loop.py:484` | B1 |
| P6 覆盖停滞 → 换策略（配置签名必须不同） | `observation_loop.py:515` | B1 |
| P7 无崩溃 → 有界 FUZZ | `observation_loop.py:567` | B1 |
| P8 预算耗尽/缺失 | `observation_loop.py:604` | 有界 |
| `_progress`（unavailable / stalled / improved / blocked / degraded） | `observation_loop.py:639` | 可度量“是否更接近目标” |
| `_route`（FUZZ 需预算 + 轮数上限 + 非停滞） | `observation_loop.py:682` | 永不无限循环 |

## 3. 先红后绿证据

### T1

- 红（改动前）：`tests/unit/test_observation_ledger.py` 导入 `vulnagent.agent_runtime.observation` 失败 —
  `ModuleNotFoundError: No module named 'vulnagent.agent_runtime.observation'`，收集阶段即失败。
- 绿（实现后）：`10 passed`。

### T2

- 红：T1 已绿后追加 T2 用例，导入 `collect_observations` 失败 —
  `ImportError: cannot import name 'collect_observations' from 'vulnagent.agent_runtime.observation'`。
- 绿：`23 passed`（T1 10 + T2 13）。

### T3

- 红：`tests/unit/test_observation_loop.py` 导入失败 —
  `ModuleNotFoundError: No module named 'vulnagent.agent_runtime.observation_loop'`。
- 绿：首次运行暴露 2 个真实缺陷，修复后全绿：
  1. `layers` 为字符串时 `layers.get(...)` 抛出 `AttributeError: 'str' object has no attribute 'get'`（`observation.py:622` 增加 `layers_dict` 类型守卫）。
  2. 测试辅助 `_healthy()` 缺 `run_id` 参数导致 `TypeError`（测试夹具修正，未放宽断言）。
- 最终：`12 passed`；合并 T1+T2+T3 `35 passed`。

## 4. 幂等断言原文

`tests/unit/test_observation_ledger.py:565`：

```python
assert forward.round_index == 2
assert forward.digest == repeated.digest
assert forward.digest == reversed_input.digest
```

`tests/unit/test_observation_loop.py:369`：

```python
assert ledger_a.digest == ledger_b.digest
assert plan_a.ledger_digest == ledger_a.digest
assert [t.target_id for t in plan_a.targets] == [t.target_id for t in plan_b.targets]
assert [t.target_id for t in plan_reversed.targets] == [
    t.target_id for t in plan_forward.targets
]
```

`tests/unit/test_observation_ledger.py:59` 还锁定“反转消息顺序 → 同一 digest 与同一 observation_id 序列”。

## 5. `no_gap` 禁止条件与对应测试

`ObservationPlan.targets` 出现 `gap_kind == no_gap` 必须同时满足：
1. 所有 `REQUIRED_OBSERVATION_KEYS` 均 `MEASURED`（否则 P1 先出，`observation_loop.py:330`）；
2. 无 P0（admitted 且 `type_origin != confused`）；
3. 无 P2/P3/P4/P5/P6/P7/P8 任一门禁或缺口；
4. `plan.degraded is False`（可选观测全部 MEASURED，`evidence.grade`、`budget.status`）。

对应测试：

| 禁止场景 | 测试 | 断言 |
|---|---|---|
| 缺 FUZZ 消息 | `test_missing_fuzz_message_is_degraded_not_satisfied`（`test_observation_loop.py:285`） | `targets[0] == observation_unavailable`，无 `no_gap` |
| coverage_layers 不可解析 | `test_malformed_coverage_layers_degrades_explicitly`（`:257`） | `degraded=True`，`termination=observation_unavailable`，无 `no_gap` |
| 覆盖不可测 | `test_unavailable_coverage_is_unmeasured_not_plateau`（`:303`） | `gap_kind == coverage_unmeasured`，无 `no_gap`/`coverage_plateau` |
| 审计 unknown + undetermined | `test_unknown_audit_undetermined_is_never_no_gap`（`:221`） | 存在 `evidence_undetermined`，无 `no_gap`，`progress.state != improved` |
| 证据 incomplete | `test_incomplete_audit_produces_concrete_items`（`:200`） | `items == ["run_identity"]` |

## 6. 实施中发现的规格内部不一致（需签核，非就地改设计）

spec §3.8 写“只有 P9 允许 `termination=None` 且路由为 VERIFICATION”，但同节终止码表未给 P2–P5 定义任何码。本批次按“终止码表为准”实现：

- P2/P3/P4/P5 → `route=VERIFICATION`、`termination=None`；
- P0 → `observation_blocked`；P1 → `observation_unavailable`；P8 → `observation_budget_exhausted`；
- P6/P7 → FUZZ 且 `termination=None`。

该取值直接影响 T4 写入 `RuntimeResult.termination_reason` 的语义。**2026-11-04 签核：选 (B)**：
(B) 为 P2–P5 新增 4 个终止码（`observation_harness_blocked` / `observation_input_reach_unproven` / `observation_evidence_gap` / `observation_coverage_unmeasured`），代价是 Runtime 终态原因集合扩大，T7 断言需同步。

## 7. 批次 B 起手动作（未执行）

1. `supervisor.py:155-159` 前插唯一回流分支，调用注入的 `ObservationLoopPlanner`；
2. `bootstrap.py:660-686` 注入 planner（默认 `None` 即完全保持现状）；
3. T4 测试：`test_no_reroute_when_fuzz_route_unavailable`、`test_no_reroute_without_fuzz_authorization`、`test_research_mode_reroute_is_authorized_by_mode`、`test_native_mode_reroute_is_authorized_by_mode`；
4. 依赖 §6 的 A/B 选择。

## 8. 环境备注

- 测试前确认无并发 pytest；当时仅有 PID 41376 `run_checkpoint.py --workers 4 --max-usd 0.8`（非 pytest）。
- 未触碰其他会话在改的 `automation/discovery.py`、`research/`、`cases/`、`fuzz/`。
- 批次 A 收尾复跑（2026-11-04）：`python -m pytest tests/unit/test_observation_ledger.py tests/unit/test_observation_loop.py -q` → `35 passed in 1.99s`。
- 自定义 `--basetemp` 必须放在工作区之外（仓库 `conftest` 会以 `code_tree_hash` 为由拒绝 in-tree 目录）。
- `tasks.md` 的 T6 已按签核补标 `blocked_by_Q1` 并注明不执行理由。

## 9. 批次 B（T4）执行记录（2026-11-04）

### 9.1 前置三条核查结论

| 前置 | 结论 | 证据 |
|---|---|---|
| P1 终止码只增不改 | 13 处既有值逐值列出，见 spec §7.1；本批次未改任何既有值 | `spec.md:427-445` |
| P2 穷举匹配消费点 | 唯一白名单 `report/generator.py:2051`（含默认分支）；其余均为等值/拼接/序列化；**未补任何分支** | `spec.md:447-458` |
| P3 报告展示不影响判定 | 设计为加法字段 `termination_code`；但 `report/` 在 2026-11-04 被列为禁区，T5 前需上报 | 本文件 §9.6 |

### 9.2 T4 改动锚点

| 文件:行号 | 改动 | 解决的断点 |
|---|---|---|
| `supervisor.py:19` | 导入 `ObservationLoopPlanner` | B1：编排层可调用回流规划 |
| `supervisor.py:39` | `__init__` 新增 `observation_planner=None` | 默认 None 零漂移 |
| `supervisor.py:50` | 保存 `self.observation_planner` | 注入点 |
| `supervisor.py:162-165` | FUZZ/LLM_VULNERABILITY 分支前插入唯一调用 | B1：唯一回流位置 |
| `supervisor.py:401-446` | `_observation_decision`（可用性/授权/拦截原因/终止码） | B1/B2：越权与不可用时报 `observation_suppressed`，不请求 FUZZ |
| `bootstrap.py:23、:686` | 导入并注入 `ObservationLoopPlanner()` | 正式装配根接入 |
| `agent_runtime/__init__.py:16、:55` | 导出 `ObservationLoopPlanner` | 公共装配入口 |

### 9.3 先红后绿证据

- 红（实现前，2026-11-04）：
  `python -m pytest tests/unit/test_supervisor_observation_route.py -q --basetemp=D:\tmp\pytest-aud16-b`
  → `4 failed, 1 passed in 2.35s`；四条均为
  `TypeError: Supervisor.__init__() got an unexpected keyword argument 'observation_planner'`。
  唯一通过项是 `test_default_none_preserves_legacy_route`（默认路径本就应保持现状）。
- 绿（实现后）：
  `python -m pytest tests/unit/test_supervisor_observation_route.py tests/unit/test_supervisor_llm_route.py -q --basetemp=D:\tmp\pytest-aud16-b`
  → `14 passed in 1.70s`。

### 9.4 默认 None 零漂移断言原文

`tests/unit/test_supervisor_observation_route.py:159-169`：

```python
def test_default_none_preserves_legacy_route():
    """Default None must keep the pre-change route, reason and metadata."""

    supervisor = Supervisor(available_routes=ALL_ROUTES)

    decision = supervisor.decide(_task("research"), _context(), _state())

    assert decision.route is AgentRoute.VERIFICATION
    assert decision.reason == "dynamic evidence is ready for verification"
    assert decision.metadata == {}
```

### 9.5 diff 统计与非新增 hunk 检查

```text
2   0   src/vulnagent/agent_runtime/__init__.py
53  0   src/vulnagent/agent_runtime/supervisor.py
2   0   src/vulnagent/bootstrap.py
```

- `supervisor.py`：5 个 hunk，全部为 `+` 行（0 删除）；无重排、无格式化、无既有分支改动。
  位置：`+19`（import）、`+39`（参数）、`+50`（赋值）、`+162,+3`（调用）、`+400,+47`（新方法）。
- `bootstrap.py`：2 个 hunk，均为 `+` 行（import 与注入参数）。
- `agent_runtime/__init__.py`：2 个 hunk，均为 `+` 行（导出）。
- 未改 `discovery.py`、`research/`、`analyzers/`、`cases/`、`fuzz/`、`sandbox/`、`report/`。

### 9.6 T5 阻塞点（需用户决策）

用户新增要求 1“终止码在报告里的展示文案要一句话说清为什么停在这里，文案落进测试断言”，与前置 3 的加法字段展示，都落在 `report/generator.py` / `html.py` / `pdf.py`。但 2026-11-04 用户将 `report/` 列为禁区，且 `git status` 显示 `src/vulnagent/report/generator.py` 已有其他线的未提交改动（`M`）。按“若必须改 `report/generator.py`，停下报我”的指令，T5 未开始实施。

可选路径（待用户选）：
- (A) 先由用户提交/冻结 `report/`，再执行 T5 含报告展示与文案断言；
- (B) T5 先只做 `RuntimeState` 槽位、四个终止码、请求通道、恢复幂等，把“一句话文案”存进 `plan.termination_detail` 与 `runtime_metadata`（测试在 planner/runtime 层断言），报告展示留待后续；
- (C) 其他安排。

### 9.7 环境备注（T4）

- 测试前 `Get-Process python*` 无结果；未发现并发 pytest。
- 首次 `tests/architecture` 出现 1 个失败：`test_artifacts_tree_does_not_change_code_tree_hash`，原因是上次中断遗留的 `artifacts/native_fuzz/_tree_hash_probe` 已存在于 `before` 基线、测试结束时被删除导致 `before != final`。单测重跑 `1 passed`，完整 architecture 重跑 `56 passed in 90.78s`；非代码缺陷。
- `tests/unit/test_agent_runtime.py` 复跑 `43 passed in 6.36s`。

## 10. 批次 B（T5）执行记录（2026-11-04，路径 B）

范围：`agent_runtime/` 内 `state.py`、`runtime.py`、`observation_loop.py` 与测试；未碰 `report/`、`bootstrap.py`、`automation/`、`cases/`、`research/`、`fuzz/`、`sandbox/`。

### 10.1 四个终止码与 `termination_detail` 文案原文

| 终止码 | 触发条件 | `termination_detail` |
|---|---|---|
| `observation_harness_blocked` | harness 的 `build_valid is False` 或 `smoke != ok` 或 `harness_invalid is True` | “Harness 构建或烟测未通过，无法执行有效观测。” |
| `observation_input_reach_unproven` | `input_reach_state == "undetermined"` | “输入可达性未证实，无法确认目标代码被执行。” |
| `observation_evidence_gap` | 审计 `grade in {incomplete, unknown}` 或存在 `undetermined` 证据 | “证据审计不完整或存在未知项，现有证据不足以判定。” |
| `observation_coverage_unmeasured` | `coverage.status != "ok"` 或 `target_coverage_rate` 为空或 native `stats_complete is False` | “覆盖数据缺失或不可解析，不能把未知覆盖当作已测。” |

常量 `TERMINATION_DETAILS` 位于 `observation_loop.py:36-46`；既有 4 个码（`observation_blocked` / `observation_unavailable` / `observation_budget_exhausted` / `observation_no_progress`）也补了同风格文案，既有码值未改。

### 10.2 改动锚点

| 文件:行号 | 改动 |
|---|---|
| `state.py:3` | `typing` 导入增加 `NotRequired`（替换原导入行，唯一 1 处删除行） |
| `state.py:20` | `RuntimeState` 增加 `observation: NotRequired[dict[str, Any] \| None]` |
| `state.py:35` | `initial_runtime_state` 默认 `observation=None` |
| `observation_loop.py:36-46` | `TERMINATION_DETAILS` 文案表 |
| `observation_loop.py:176` | `ObservationPlan.termination_detail` 字段 |
| `observation_loop.py:187` | `to_public_dict()` 输出 `termination_detail` |
| `observation_loop.py:315-317` | `plan()` 按终止码填入文案 |
| `observation_loop.py:720-730` | `_route` 的 P2–P5 四个新码分支（既有 P0/P1/P8 分支不变） |
| `runtime.py:302` | supervise 读取 `state.get("observation")` |
| `runtime.py:555-557` | 第 6 节调用 `_record_observation_plan` 并更新槽位 |
| `runtime.py:587-588` | supervise 返回 `observation` |
| `runtime.py:939-958` | `_record_observation_plan`：写 `termination_code/reason/detail` 与 `context.metadata["observation_loop"]` |
| `runtime.py:990` | checkpoint 写入 `observation` |
| `runtime.py:1116-1119` | 仅 FUZZ 请求携带 `observation_target` |

### 10.3 先红后绿证据

- 红（实现前）：
  - `tests/unit/test_observation_loop.py` 与 `test_observation_runtime_persistence.py` 均因
    `ImportError: cannot import name 'TERMINATION_DETAILS'` 收集失败（1 error）。
  - `tests/unit/test_agent_runtime.py::test_runtime_state_has_only_typed_routing_fields`
    → `1 failed`：字段集合缺少 `observation`。
- 绿（实现后）：
  - `tests/unit/test_observation_loop.py tests/unit/test_observation_runtime_persistence.py` → `21 passed in 1.99s`。
  - `tests/unit/test_agent_runtime.py tests/unit/test_supervisor_observation_route.py` → `48 passed in 7.25s`。
  - `tests/unit tests/contracts` → `2498 passed, 2 warnings in 472.99s`。
  - `tests/architecture` → `62 passed in 73.17s`。

### 10.4 旧 checkpoint 兼容断言原文

`tests/unit/test_observation_runtime_persistence.py:124-130`：

```python
def test_old_checkpoint_without_observation_slot_is_compatible() -> None:
    restored = RuntimeState(**OLD_CHECKPOINT)

    assert restored.get("observation") is None
    assert "observation" in get_type_hints(RuntimeState)
    assert initial_runtime_state("task-1")["observation"] is None
```

`OLD_CHECKPOINT` 是手工构造的 9 键旧状态（无 `observation`）；`RuntimeState` 以 `NotRequired` 声明，读取用 `.get`，缺省为 `None`，不会抛异常、不会落成“观测已满足”。

### 10.5 终止码不影响 eligibility / verdict 的断言原文

`tests/unit/test_observation_runtime_persistence.py:224-265` 核心五行：

```python
    assert evaluate_course_eligibility(entry) == before_decision
    assert candidate.model_dump() == before_candidate
    assert candidate.status is VulnerabilityStatus.CANDIDATE
    assert "termination_code" not in CaseEntry.__dataclass_fields__
    assert list(inspect.signature(evaluate_course_eligibility).parameters) == ["entry"]
```

同一 `CaseEntry` 与 `VulnerabilityCandidate` 在任务加上 `{"termination_code": "observation_coverage_unmeasured"}` 前后，准入决策与候选字段完全一致；并直接断言准入函数只接收 `entry`。

### 10.6 幂等测试实际输出与断言

`test_checkpoint_roundtrip_preserves_observation_and_replays_same_plan` 的实际结果包含在 `21 passed in 1.99s` 中。断言原文：

```python
    first = planner.plan(task, context, state)
    second = planner.plan(task, context, state)
    assert first.ledger_digest == second.ledger_digest
    ...
    assert wire["observation"] == state["observation"]
    replay = planner.plan(task, context, restored)
    assert replay.to_public_dict() == first.to_public_dict()
    assert replay.ledger_digest == first.ledger_digest
    assert [target.target_id for target in replay.targets] == [
        target.target_id for target in first.targets
    ]
```

### 10.7 diff 统计

```text
33  0   src/vulnagent/agent_runtime/runtime.py
 3  1   src/vulnagent/agent_runtime/state.py
 1  0   tests/unit/test_agent_runtime.py
??      src/vulnagent/agent_runtime/observation_loop.py   （批次 A 新建，untracked；T5 净增约 26 行）
??      tests/unit/test_observation_runtime_persistence.py （新增，约 269 行）
??      tests/unit/test_observation_loop.py               （批次 A 新建，untracked）
```

- `runtime.py`：6 个 hunk 全为 `+` 行，0 删除。
- `state.py`：唯一 1 处删除是导入行 `from typing import Any, TypedDict` → `..., NotRequired, TypedDict`；无逻辑删除。
- `test_agent_runtime.py`：仅字段集合新增 `"observation"`，+1/−0，精确相等未放宽。

### 10.8 后续“报告展示 + 一句话文案”改动清单（只列，不执行）

1. `report/generator.py:1961 _build_risk_summary`：两个 `return` 增加 `termination_code` 与 `termination_detail`（原样读取 `task.metadata["termination"]`）。
2. `report/html.py:604/629`：风险摘要面板渲染两行（终止码 + 一句话文案）。
3. `report/pdf.py:296`：headline 后渲染同样两行。
4. `tests/report/test_report_termination_code.py`（新增）：断言两字段可见；`conclusion` / `overall_level` / `counts` / `top_risks` 与 `evaluate_course_eligibility` 不变；文案非空且不含 `observation_` 前缀。
5. 不改 `report/generator.py:2051` 的四元组白名单，不补分支。

## 11. 环境复核 + T7/T8 执行记录（2026-11-04）

### 11.1 `test_pdf_file_is_written_and_structurally_sound` 环境判定

| 解释器 | 实际路径 | 版本 | `reportlab` | 测试结果 |
|---|---|---|---|---|
| PATH `python` | `D:\flask\miniconda\python.exe` | 3.13.9 (Anaconda) | `ModuleNotFoundError: No module named 'reportlab'` | **FAILED**：`RuntimeError: PDF export requires: python -m pip install -e ".[report-export]"` |
| 显式 venv | `D:\课程设计小学期\VulnAgent\.venv\Scripts\python.exe` | 3.13.9 (Anaconda) | `reportlab 4.5.1` | **1 passed**（0.73s） |

结论：**解释器错配**。此前“缺 `reportlab` 可选依赖”的记录应改为“PATH 指向未装可选依赖的 conda 解释器；项目 venv 已安装并可通过”。

### 11.2 T7 有界性集成

源码改动（仅 `agent_runtime/observation_loop.py`，该文件为批次 A 新建、untracked）：

- 新增模块常量 `MAX_AGENT_STEPS = 15`（对齐 `RuntimePolicy.max_agent_steps`）。
- `ObservationLoopPlanner.__init__` 新增 `max_agent_steps: int = MAX_AGENT_STEPS`（默认值保持零漂移）。
- `plan()` 取 `history_length = len(state.get("route_history") or [])` 并传入 `_route`。
- `_route(..., history_length: int = 0)` 增加 `step_margin_ok = history_length + 4 <= self.max_agent_steps`；不满足时不追加 FUZZ，仍回 VERIFICATION，终止码 `observation_no_progress`。

新增 `tests/unit/test_observation_loop_bounded.py`（9 passed）：

- `test_zero_progress_terminates_within_two_fuzz_runs`：同一 fake-agent 循环下，注入 planner → FUZZ 恰好 2 次；不注入 → 1 次；最后一条决策均转 VERIFICATION。
- `test_step_limit_still_applies`：`len(history)=12` → `12+4>15` 不追加且终止码非空；`len(history)=11` → `11+4<=15` 仍追加 FUZZ。
- `test_no_append_progress_states`：`stalled` / `regressed` / `blocked` / `degraded` 四态参数化，均 `VERIFICATION` + `observation_no_progress`。
- `test_budget_authorization_or_availability_never_appends`：预算耗尽 → `observation_budget_exhausted`；未授权 → `observation_suppressed=fuzz_not_authorized`；`_available(FUZZ)` 不满足 → `fuzz_route_unavailable`。

### 11.3 T8 反向验收

新增 `tests/unit/test_observation_loop_reverse.py`（10 passed），无源码改动：

- 缺观测 → 永不 `no_gap`，`VERIFICATION` + `observation_unavailable`。
- `coverage=None`（status=ok、rate=null）→ `coverage_unmeasured` 缺口 + 终止码 `observation_coverage_unmeasured`。
- `input_reach=undetermined` → `input_reach_unproven` 缺口 + 终止码 `observation_input_reach_unproven`。
- “未证明”与“已证明没有”输出不可折叠：前者 `gap_kind=coverage_unmeasured`、`termination_reason` 非空；后者 `gap_kind=no_gap`、`termination_reason=None`；两者 `to_public_dict()` 对应字段不等。
- 5 个必需观测（coverage.status / crash.total / harness.build_valid / harness.smoke / harness.input_reach_state）逐个缺失 → 均不得产出 `no_gap`，且仍 `VERIFICATION`。

### 11.4 测试命令与结果

```
.\.venv\Scripts\python.exe -m pytest tests/unit/test_observation_loop_bounded.py tests/unit/test_observation_loop_reverse.py -q --basetemp=D:\tmp\pytest-aud16-t78b
19 passed in 2.06s

.\.venv\Scripts\python.exe -m pytest tests/unit/test_observation_loop.py tests/unit/test_supervisor_observation_route.py tests/unit/test_observation_runtime_persistence.py tests/unit/test_agent_runtime.py -q --basetemp=D:\tmp\pytest-aud16-reg
69 passed in 7.88s
```

### 11.5 边界遵守

- 本回合源码只改 `agent_runtime/observation_loop.py`；未碰 `report/`、`bootstrap.py`、`automation/`、`cases/`、`research/`、`core/`。
- 新增测试仅在 `tests/unit/`；断言全部新增，未放宽、未 skip。
- 未做 git 写操作；未装依赖（reportlab 为 venv 既有）。

## 12. T9 架构守卫（2026-11-04）

新增 `tests/architecture/test_observation_isolation.py`（纯测试，未改生产代码）：

1. **默认零耦合**：`inspect.signature(Supervisor.__init__)` 断言 `observation_planner.default is None`；并用 `Supervisor(available_routes={"planner"}).observation_planner is None` 再核实例默认值（无 planner 的行为由既有 `test_supervisor_observation_route.py` 覆盖）。
2. **不反向依赖**：AST 扫描 `observation.py` / `observation_loop.py` 的 `ast.Import` / `ast.ImportFrom`，相对导入按 `vulnagent.agent_runtime` 解析后展开别名；禁止前缀 `vulnagent.report` / `vulnagent.automation` / `vulnagent.cases` / `vulnagent.fuzz`。
3. **不写判定**：AST 扫描 `observation.py` / `observation_loop.py` / `runtime.py` 的 `ast.Attribute` / `ast.Name` / `ast.Call`；禁止精确属性/名称 `CONFIRMED` / `REJECTED` / `confirmed` / `rejected`，禁止调用名 `CaseEntry` / `Findings`（避免误伤既有 `EventType.VULNERABILITY_CONFIRMED` 与 `"confirmed"` 字符串常量）。
4. **`termination_code` 不参与流程控制**：扫描 `agent_runtime/*.py` 的所有 `ast.If` / `ast.While` 测试表达式；若子树出现 `Name`/`Attribute`/`Constant` 的 `termination_code`，且 body 或 orelse 内出现 `Return` / `Continue` / `Break` / `Raise`，即违规。豁免表 `EXEMPTIONS: dict[str, set[int]] = {}`，并显式 `assert EXEMPTIONS == {}`。

检测器自检（4 条）：合成源码验证绝对/相对禁止 import 被抓、`VulnerabilityStatus.CONFIRMED`/`CaseEntry`/`Findings` 被抓、`if/while termination_code` 带控制转移被抓；同时验证 `sort(key=lambda t: t.target_id)`、`metadata["termination_code"] = ...`、`json.dumps({"termination_code": ...})` 不误报。

结果：`tests/architecture/test_observation_isolation.py` → `8 passed in 2.53s`。

## 13. T6 目标下发 Discovery（2026-11-04，Q1 解除后）

**提交** `ca841df`（`feat(discovery): 观测目标接入既有方向策略分支（T6）`），只含 `src/vulnagent/automation/discovery.py`（+108/−0）与新增 `tests/unit/test_observation_target_handoff.py`（+172/−0）。`numstat` 删除行均为 0（纯新增）。

**允许的边界如何落地**
- `discovery.py` 新增 `_observation_target_direction_order(metadata)`：只读 `metadata["observation_target"]`，把它翻译成**已存在**的 focused-libarchive 方向探测顺序（决定挂载哪份格式语料），另外产出 `record`（含 `target_id` / `gap_kind` / `action` / `source_observation_ids` 作为 `evidence_refs`，以及 `reason`）。
- 接入点 1：`preferred_direction_order = tuple(AUTONOMOUS_DIRECTIONS)` 之后（无 plan 时不新增任何 `stages` 键）；接入点 2：`triage.ranked_directions` 覆盖该顺序时，把 record 标为 `applied=False` 并写 `override_reason="pre_execution_direction_triage_ranked_directions"`，即**既有 triage/模型决策优先**。
- 未改：任何 `confirmed/rejected/uncertain` 判定、severity 门槛、`harness_invalid` / `input_reach_state` / `taint` 前置、findings 写入路径；`termination_code` 未参与流程控制。

**5 条验收的真实输出**
1. 无 plan 等价：`_observation_target_direction_order({}) == (None, None)`、带其它 metadata 亦同；`AUTONOMOUS_DIRECTIONS == DIRECTIONS`（`("rar5","7z","xz")`），即顺序与 stage 集合逐字段不变。
2. 真换分支：`CHANGE_INPUT_STRATEGY` + `strategy_delta={"mutation_strategy":"rotate"}` → `applied=True`，`preferred_direction_order=["7z","xz","rar5"]`；同一组等分探针经真实 `select_direction`，默认顺序选 `rar5`、新顺序选 `7z`（分支选择器实际翻转，不是日志）。
3. 仍只产候选：record 键集限定在 `{applied,reason,base_order,target_id,gap_kind,action,evidence_refs,preferred_direction_order,unmapped_exclude,strategy_delta_keys}`；序列化结果不含 `confirmed/rejected/severity`；AST 守卫断言翻译函数无 `CaseEntry` / `Findings` 调用、无判定字符串常量。
4. 失败关闭：`COLLECT_COVERAGE` → `reason="unsupported_action:collect_coverage"`；`BOUNDED_FUZZ` 但 `preferred_direction_exclude=["x_parse","x_open"]`（函数符号无法映射到格式）→ `applied=False`、`reason="preferred_direction_exclude_not_directions"`、`unmapped_exclude` 留痕；`observation_target` 非 dict → `reason="observation_target_malformed"`。均未静默回退。
5. 守卫回归：`tests/architecture/test_observation_isolation.py` + `test_taint_is_annotation_only.py` → `14 passed in 10.96s`。

**测试输出**
- `tests/unit/test_observation_target_handoff.py` → `7 passed in 3.94s`
- `tests/unit/test_discovery_closed_loop.py` + `tests/unit/test_automation_discovery_verifier.py` → `69 passed in 160.07s`

**端到端透传（2026-11-05，授权提交后补齐）**
- `src/vulnagent/agents/fuzz_agent.py` 提交 `eded2ff`：numstat `8 0`（纯新增 8 行，只写 `engine_metadata["observation_target"]`，未改其它键、异常处理与日志）。
- 新增 `tests/unit/test_fuzz_agent_observation_target.py`（提交 `ddc4780`，`107 0`），经真实 `FuzzAgent.run` 捕获 `FuzzRequest.metadata`：
  1. `test_next_target_reaches_engine_metadata_field_by_field`：转发值等于 `ObservationTarget.to_public_dict()`，键序与 `target_id` / `action` / `parameters` / `source_observation_ids` 逐字段相等。
  2. `test_absent_next_target_does_not_add_the_key`（4 参数化：无 `observation_loop`、无 `next_target`、`next_target=None`、`next_target={}`）：`"observation_target" not in request.metadata`（不是 None，是不出现）。
- 定向输出：`tests/unit/test_fuzz_agent_observation_target.py` → `5 passed in 1.76s`。

**边界状态**：T6 端到端闭合（`ca841df` 引擎分支 → `eded2ff` 透传 → `ddc4780` 断言）。未改门禁、判定、severity、findings 写入；未跑 fuzz、未起容器、未调模型。

## 14. 观测闭环 Evidence ID 冲突修复（2026-11-05，已提交 `dc7d0ee`）

### 14.1 与用户描述的核对（已完成）

| 用户描述 | 实际代码 | 结论 |
|---|---|---|
| `record()` 用 `ev-{run_id}-{event_stage}` | 修复前 `automation/discovery.py:4674`（`eid = f"ev-{run_id}-{event_stage}"`）；`stage_event_counts` 在每次 `_discover` 调用内新建（原 `:4628-4632`） | 一致 |
| 同 run 第二轮再发 `model_policy`，同 ID 不同内容 | 两轮共用 `metadata["task_run_id"]` → 同一 `run_id`；第二轮 `stage_event_counts` 重置 → `event_index=1` → 同一 ID | 一致 |
| 守卫按 AGENTS §8 拒绝 | `core/orchestrator.py:658-667`（`previous.model_dump(exclude={"created_at"}) != evidence.model_dump(...)` → `ValueError("intermediate Evidence ID conflicts with Task context: ...")`） | 一致，**未改动** |
| 调用链 | `automation/discovery.py` `persist_task_progress(item)`（修复前 `:4711`） → `utils/task_progress.py:30-32` `recorder(evidence)` → Orchestrator recorder `orchestrator.py:379-381` | 一致 |

### 14.2 工作树中已改但未提交的内容（留在工作树，未 commit）

`git diff --numstat`：`src/vulnagent/agents/fuzz_agent.py` 9/0，`src/vulnagent/automation/discovery.py` 21/1（两次改动累计）。

1. `src/vulnagent/automation/discovery.py:4683-4693`（`record()` 内）：新增 `observation_round` → `round_tag = f"-r{n}"`（仅 `int`、非 `bool`、`> 0` 才追加），`eid = f"ev-{run_id}-{event_stage}{round_tag}"`。首轮（无轮次/轮次 0）ID 与历史完全一致，保住 `discovery.py:2518` 的 resume 身份校验（要求恰好 `ev-{run_id}-model_policy`）。
2. `src/vulnagent/automation/discovery.py:4603-4615`：`run_dir = workspace_root / f"{run_id}{round_suffix}"`，`round_suffix` 与上面同一判定。理由：`run_dir` 是不可变执行命名空间（`discovery.py:5171-5194` 的 `research_run_workspace_identity_collision` 守卫），同 run 的追加轮不能复用首轮目录。
3. `src/vulnagent/agents/fuzz_agent.py:313-320`：plan dict 存在且 `round > 0` 时把 `observation_loop["round"]` 透传为 `engine_metadata["observation_round"]`（9 行新增；原 8 行 `observation_target` 透传已在 `eded2ff` 提交）。

红线遵守：`_persist_partial_evidence` 冲突判定未改；测试断言未改；未 amend；未 `git add -A`/`-u`；未碰其它线在写的 `program_index.py` / `program_facts.py`。

### 14.3 已取得的实测证据（探针脚本在仓库外 `D:\tmp\probe_*.py`，非正式测试）

修复 1+3 后（尚未加 `run_dir` 轮次后缀时）integration 仍失败，真实终止原因已变化：

```
termination_reason = "fuzz execution failed: research_run_workspace_identity_collision"
route_history = [planner, fuzz, fuzz, report]
MODEL_POLICY_IDS = ['ev-<run>-model_policy', 'ev-<run>-model_policy-r1']
CONFLICTS = []          # 同 ID 冲突已消失
```

说明：用户的 ID 冲突根因已消除；第二轮卡在**同一 run_id 复用同一 run 目录**的命名空间守卫。

加 `run_dir` 轮次后缀（改动 2）后，两个场景均变为：

```
TaskStatus.COMPLETED
termination_reason = "observation_no_progress" (termination_code 同值)
route_history = [planner, fuzz, fuzz, verification, reviewer, report]
agent_steps_executed = 6
RUNNERS: 2      # 第二轮重新构建，runner_factory 再调一次
FUZZ_MESSAGES: 2
```

### 14.4 阻塞点（需要用户裁决，暂停在此）

上述 `RUNNERS: 2 / FUZZ_MESSAGES: 2` 与 `tests/integration/test_harness_pair_formal_task.py` 中**未改动**的断言直接冲突：

- `:284` 与 `:477` `assert len(runners) == 1`
- `:301` 与 `:479` `assert len(pair_paths) == 1`（第二轮新目录会写第二份 `pair_manifest.json`）
- `:364` `assert len(fuzz_messages) == 1`
- `:307-318`/`pair_corpus_observations` 精确等值（第二轮会追加第三、四条观测）

即：只要观测闭环真的执行了第二轮 FUZZ（`observation_loop.py:720-730` 的 `crash_absent`/`coverage_plateau` 目标 `route=FUZZ`），这些断言就不可能全绿。两条互斥路线待选：
- A. 保持“第二轮真实执行”，则必须更新上述断言/期望（用户明令禁止改断言）。
- B. 让该场景不追加轮次（例如把 degraded 计划的 `progress.state` 归入 `_NO_APPEND_PROGRESS`），但这属于观测闭环门禁语义变更，需签核，且与本任务“让多轮 ID 可区分”的方向不同。

### 14.5 问题 3 的答案（已核对）

第二轮确实会再写一条 `model_policy` 到 `TaskProgress`，但 ID 已带轮次后缀（`ev-<run>-model_policy-r1`），与首轮不同 ID、不同内容，`_persist_partial_evidence` 不再冲突（`CONFLICTS == []`）。`MAX_EXTRA_ROUNDS=1` 的终止语义与证据写入目前是**对齐的**：轮次 1 追加、轮次 2 后 `cap_reached`（`observation_loop.py:722`）终止于 `observation_no_progress`；`remaining` 轮次不再产生第二条 `model_policy`。

### 14.6 下一步第一个动作（恢复时从这里开始）

先 `git status --short -- src/vulnagent/automation/discovery.py src/vulnagent/agents/fuzz_agent.py` 确认三处改动仍在工作树；然后**等用户对 14.4 的 A/B 裁决**。若选 A，直接运行
`python -m pytest tests/integration/test_harness_pair_formal_task.py -q --basetemp D:\tmp\pytest-evid-r2 --tb=short`
拿到逐条失败断言的真实输出，再按用户新指令调整；若选 B，改 `agent_runtime/observation_loop.py` 的 `_progress`/`_route` 后重跑同一命令。未裁决前不跑测试、不提交。

### 14.7 裁决落地（2026-11-05，提交 `dc7d0ee`）

用户裁决为“保住单轮语义 + 另加多轮专项测试”。查根因结论：

- **生产者**：`bootstrap.py:681-690` 的 `Supervisor(...)` 曾无条件写 `observation_planner=ObservationLoopPlanner()`；`build_research_application`（`bootstrap.py:865-1000`）走同一装配根，所以 `tests/integration/test_harness_pair_formal_task.py:254` 只是调用 `build_research_application` 就被动启用了闭环，**该测试本身没有显式开闭环**。
- **消费者**：`Supervisor.decide → _observation_decision`（`supervisor.py:409-442`）→ `runtime.py:947-951` 写 `context.metadata["observation_loop"]` → `fuzz_agent.py:311` 读取并透传。
- 判定：这是“默认从 None 变成非空”的装配缺陷，不是测试装配问题，因此**修默认**。

落地改动（提交 `dc7d0ee`，4 文件 179+/4-）：

1. `bootstrap.py`：`build_application` 新增 `observation_planner` 形参（默认 `None`），装配根改为透传，不再无条件构造；`build_research_application` 增加同名可选形参并转发；`build_mock_application` 显式注入（mock 是确定性架构/契约测试装配，T10 恢复槽位依赖它）。
2. `discovery.py`：`record()` 证据 ID 追加 `-r{round}`；追加轮使用独立 run 目录（沿用 14.2 的两处实现）。
3. `fuzz_agent.py`：`observation_round` 只读透传（9 行）。
4. 新增 `tests/integration/test_observation_loop_two_rounds_formal_task.py`：显式注入 planner，断言 `COMPLETED`、`termination_reason=observation_no_progress`、2 runner / 2 pair path / 2 fuzz message、`...-model_policy`（首轮无后缀）与 `...-model_policy-r1`（追加轮）、全部 evidence ID 唯一。

验证（真实输出）：

```
tests/integration/test_harness_pair_formal_task.py
  + test_observation_loop_two_rounds_formal_task.py      5 passed in 67.43s
tests/architecture tests/contracts                       109 passed in 95.29s
tests/research                                           559 passed, 1 skipped in 25.35s
定向 unit（profiles/observation_loop*/supervisor_route/
  runtime_persistence/resume_slot/target_handoff/fuzz_agent）64 passed in 17.29s
```

既有测试断言删除/修改：**0 行**（`git diff HEAD^ HEAD -- tests/integration/test_harness_pair_formal_task.py` 为空；`test_observation_resume_slot.py` 等未改）。

遗留（需签核）：装配根默认改为“闭环关闭”后，`research` / `v03-source` / `native` 画像默认单轮；AUD-16 spec 第 283 行原写“装配点必注入 planner”，与此裁决相反。生产中若要开启多轮，需要调用方显式传 `observation_planner`（或另开受签核的配置项）。

### 14.8 那次 `4 failed, 1 passed in 15.21s` 的定性（2026-11-05）

复跑命令（用户指定，不带 `--basetemp`）：
`python -m pytest tests/integration/test_harness_pair_formal_task.py tests/integration/test_observation_loop_two_rounds_formal_task.py -q`

| 轮次 | 测试输出 | 跑后 `git status --short` | 与上一快照差异（忽略本测试生成的 `artifacts/`） |
|---|---|---|---|
| 跑前 | — | 1143 行，sha256 `48392E0C…E2CE` | — |
| 第 1 次 | `5 passed in 72.41s` | 1149 行，sha256 `721BC74F…BDD1` | 仅新增 6 个 `?? artifacts/agent_model_calls/<hash>/`（本测试运行产生） |
| 第 2 次 | `5 passed in 67.32s` | 1155 行，sha256 `EEBB6573…81F6` | 仅新增 6 个同类 `artifacts/agent_model_calls/<hash>/`；**tracked 路径 0 变动**（`Compare-Object` 忽略 artifacts 后为 `NONE`） |

两次快照之间 11 个既有的 tracked 改动（`.gitignore`、`docs/*`、`report/*`、`research/program_facts.py`、`program_index.py`、`run_campaign.py`、`taint.py`、`tests/unit/test_agent_runtime.py`）名称与状态完全一致，无第三方路径变动。

**未控变量已消除（2026-11-05）**：用与首次失败完全相同的命令形态（带 `--basetemp D:\tmp\pytest-evid-fix`）补跑一次，结果 `5 passed in 58.58s`。带 basetemp 的原始命令形态亦 5/5 通过，此项关闭。

**结论：不能复现，定性为当时外部并发写入导致的运行期干扰，非本测试缺陷。** 依据：(1) 同一命令连跑两次均 5/5 全绿；(2) 两次快照的 tracked 路径集合与状态逐个相同；(3) 唯一增量是测试自身写出的 untracked `artifacts/agent_model_calls/*`，排除在判定口径外。首次失败发生在 15.21s 内且 5 条用例同时快速失败（首轮 fuzz 立即失败、`test_exact_cross_task_memory` 拿到 0 runner），符合"某个被所有用例共享的模块处于半写入状态"的形态，而非单条用例的确定性缺陷。

### 14.9 规格纠正（用户 2026-11-05 签核）

`spec.md` 第 283 行原写“装配点：`bootstrap.py:680-685` 传入 planner”，与实现和裁决相反，已改为：

> 通用装配根**默认不注入**（`observation_planner=None`）；生产要开多轮必须由调用方显式注入；`build_mock_application` 例外保留显式注入。

并补充实质理由：多轮会改变“单轮 FUZZ + 单份 pair manifest + 单条 FUZZ_RESULT”的公开契约，默认开启会让既有集成测试、报告投影、证据计数与 checkpoint 恢复到不知情的情况下换语义。这是规格纠正，不放宽任何现有约束。
