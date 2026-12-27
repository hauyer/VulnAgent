# AUD-16 观测驱动闭环（Orchestrator Observation Loop）— 规格

- 状态：批次 A（T1–T3）已实施；批次 B（T4/T5）已实施；报告展示段（T5.9）已实施；T7/T8/T9 已实施；T10 已实施；未执行 git 写操作、未装依赖、未跑 Docker
- 日期：2026-11-04
- 范围：编排层（`agent_runtime/`、`bootstrap.py` 装配、`agents/fuzz_agent.py` 与 `automation/discovery.py` 的**只读观测口径**）
- 非目标：不改 `verification/` 判定、不改 `contracts/` 公共 DTO、不改 Task 生命周期、不改 `.env`、不跑全量回归

---

## 0. 结论先行

1. 断点不在“没有观测”，而在“观测没有进入编排决策输入”：`Supervisor.decide` 在执行完 FUZZ 后无条件转 VERIFICATION（`src/vulnagent/agent_runtime/supervisor.py:155-159`），Router 只看 route 与 `route_history`（`src/vulnagent/agent_runtime/router.py:46-110`），`RuntimeState` 没有任何观测字段（`src/vulnagent/agent_runtime/state.py:8-19`）。
2. 观测确实已经产生在 `FuzzResult.metadata["stages"]` 与 `metadata["gate"]` 中，并经 `FuzzAgent` 原样放进 FUZZ_RESULT 消息（`src/vulnagent/agents/fuzz_agent.py:587-606`、`src/vulnagent/automation/discovery.py:4772-4788`、`src/vulnagent/fuzz/engines/native_campaign.py:405-435`），但没有一个编排层消费者读取它们。
3. 本规格的回流点只选一处：`current == FUZZ` 之后、`return VERIFICATION` 之前，允许**至多追加 1 轮** FUZZ；有界性由“新常量 1 + Router 既有 `max_route_repeats=2` / `max_agent_steps=15` + 停滞终止码”三重保证（`src/vulnagent/agent_runtime/policies.py:10-12`、`router.py:80-110`）。
4. 验收以纯函数断言为主：同一上下文两次抽取得到同一 `ledger_digest` 与同一 target 序列；零覆盖增量必须产出“换策略”目标；`incomplete/unknown` 审计不得视为 ok；缺观测必须显式降级；持续无进展必须在 2 次 FUZZ 内终止且 `termination_reason` 可断言。
5. 最大风险：若要让“下一轮目标”真正改变 `Discovery` 的输入策略，需要一个极小的 `preferred_direction_order` 注入点（`automation/discovery.py:5939`、`6462-6464`）；该取舍列入 `checklist.md` 的 Q1，未签核前按“只重排、不改变策略、显式记录 `observation_target_not_applied`”执行。

---

## 1. 复核方法与只读声明

- 全部现状描述均来自本次直接阅读源码，行号以 2026-11-04 工作区为准；未引用历史日志、未用搜索结果替代阅读。
- 下列目录有其他会话未提交改动，本规格**只读**，不格式化、不修改：`analyzers/source/`、`research/`、`cases/`、`fuzz/`。
- 新增实现文件计划只落在 `src/vulnagent/agent_runtime/`，以及对 `supervisor.py`、`runtime.py`、`bootstrap.py` 的最小改动；`fuzz_agent.py` 与 `automation/discovery.py` 仅在 Q1 签核后才允许改。

---

## 2. 现状取证

### 2.1 有界状态图的真实写法

| 事实 | 证据（文件:行号） |
|---|---|
| `Supervisor` 只做路由选择，不执行能力；`decide(task, context, state)` 是唯一决策入口 | `src/vulnagent/agent_runtime/supervisor.py:23-30`、`:50-55` |
| 首步固定 PLANNER；`known_modes` 只用于“多模式冲突”与模式分发 | `supervisor.py:56-64`、`:65-86` |
| 分析类阶段（SOURCE_ANALYSIS/BINARY_ANALYSIS/CODE_DEOBFUSCATION/CODE_AUDIT）汇合点：先 gap planner（仅 SOURCE_ANALYSIS 且已注入），否则看 `context.findings` 有无、以及 `fuzz.execute` 计划 | `supervisor.py:134-154` |
| `fuzz.execute` 分支要求 `FUZZ not in history`，即源码路径最多触发一次 FUZZ | `supervisor.py:146`、`:152` |
| **执行完 FUZZ / LLM_VULNERABILITY 后无条件转 VERIFICATION**，不读取任何 FUZZ 结果字段 | `supervisor.py:155-159` |
| native 模式下 VERIFICATION 后无条件转 REPORT（注释明确冻结 Q2=A） | `supervisor.py:165-171` |
| 唯一存在的“第二次分析”是 Verification 的布尔 `request_additional_analysis`，且只看消息 payload 与 `analysis_retries` | `supervisor.py:172-221` |
| 未知状态兜底直接 REPORT | `supervisor.py:224-226` |
| Router 只接收 `route` 与 `history`；重复次数上限 `max_route_repeats`；最后一步预留给 REPORT | `src/vulnagent/agent_runtime/router.py:46-110` |
| 命中重复上限/步数上限时 `_fallback` 可能直接 REPORT（**会跳过 VERIFICATION**） | `router.py:112-140` |
| `RuntimeState` 字段只有 task_id/current/next/step/history/messages/pending/completed/runtime_metadata | `src/vulnagent/agent_runtime/state.py:8-19` |
| Runtime 在收尾时只把 `runtime_metadata["termination_reason"]` 投影为 `RuntimeResult.termination_reason` | `src/vulnagent/agent_runtime/runtime.py:259-272` |

### 2.2 已产生、但未被编排层消费的观测

“是否进入编排层”的判定标准：`Supervisor.decide` 是否读取、Router 决议是否使用、`RuntimeState` 是否保存。

| 观测 | 产生位置 | 关键字段 | 现有消费者 | 进入编排层？ |
|---|---|---|---|---|
| 覆盖层与目标命中 | `src/vulnagent/automation/discovery.py:14684-14685`；结构定义 `src/vulnagent/research/coverage_layers.py:238-267` | `status`、`target_coverage_rate`、`target_effectively_tested`、`reachable_not_observed`、`counts.dynamic_observed` | Discovery 内部回合与 episode（`episode_runner.py` 内部循环） | 否 |
| 初始覆盖层（用于算增量） | `discovery.py:10158-10159` | 同上 | 同上 | 否 |
| 崩溃聚类/去重 | `discovery.py:15109-15113` | `total`、`clusters`、`representatives`、`episode_records` | Discovery 内部候选归一化 | 否 |
| harness 拒收与“输入未证明到达”计数 | `discovery.py:15153`、`:15171-15173` | `harness_rejected_crashes`、`harness_reach_unproven_crashes` | 仅写进 stages | 否 |
| native 门禁裁决 | `src/vulnagent/fuzz/native_gate.py:42-67`、`native_campaign.py:434` | `validity/smoke/type_origin/build_valid/preconditions_ok/input_reach_state/attribution/candidates_allowed/verdict` | 只用于是否允许产候选 | 否 |
| `verdict == "no_crash"` | `native_gate.py:151-154` | 同上 | 只影响 `candidates_allowed` | 否 |
| 三态 `input_reach` | `src/vulnagent/automation/harness_validity.py:115-122`、`:291-301` | `reached / not_reached_proven / undetermined` | `native_gate.py:47-48`、`discovery.py:15158-15173` | 否 |
| 证据审计三态 | `src/vulnagent/cases/evidence_audit.py:74-76`、`:1072-1084` | `complete / incomplete / unknown` + `grade_reasons` | 案例台账与 CLI 审计输出 | 否（且审计器未被运行链路调用） |
| 审计缺口明细 | `evidence_audit.py:177-202` | `missing()/mismatch()/undetermined()` 的具体 key | CLI 审计输出 | 否 |
| 报告证据缺口 | `src/vulnagent/report/generator.py:138-161`、`:311-315` | `limitations.evidence_complete`、`limitations.missing_evidence_ids` | CLI/API/前端展示 | 否（只在终态被折叠） |
| 终态证据评级 | `src/vulnagent/core/orchestrator.py:762-780`、`:1800-1804` | `task.metadata["evidence_grade"]` | 台账资格判定 | 否（**Runtime 返回后才写入**） |
| 内部回合决策 | `discovery.py:14686`（`stages["turn_decision"]`） | 上一回合动作与理由 | 仅 trace | 否 |
| 内部 episode 终止原因 | `discovery.py:14695-14698` | `failure_kind`（如 `budget_exhausted`） | 仅 trace | 否 |
| 输入选择调度（seed_scheduler） | `discovery.py:9825-9860` | 调度决策 | **源码注释自述“does not yet drive the live fuzz loop”** | 否 |

补充事实（避免把“缺失”误判成 0）：

- research 路径的 `FuzzResult` 构造**没有给顶层 `coverage` 赋值**，因此 `coverage` 恒为 `None`（`discovery.py:4772-4788`）；真实覆盖只在 `metadata["stages"]["coverage_layers"]`。
- native 路径才显式赋 `coverage=... if stats.stats_complete else None`（`native_campaign.py:539-547`）。
- `FuzzAgent` 转发消息时删除了 `metadata["crash_candidates"]`（`fuzz_agent.py:596-597`），并统计不可序列化字段（`:602-606`），因此编排层能看到 `stages`，看不到崩溃描述符明细。
- `OutputGuard` 只截断超过 4000 字符的字符串，数字/布尔/键名保留（`src/vulnagent/agent_runtime/output_guard.py:79-119`），故结构化观测可安全读取。

### 2.3 断点清单

| # | 断点 | 文件:行号 | 实际行为 | 后果 |
|---|---|---|---|---|
| B1 | FUZZ 结果不参与路由 | `supervisor.py:155-159` | 无条件 `VERIFICATION` | “零新增覆盖 / harness 拒收 / 输入未到达 / `no_crash`”全部退化为“去验证”，再退化到“无发现的报告” |
| B2 | Router 无观测输入 | `router.py:46-110` | 只校验 route/history/repeat/step | 无法按“还缺什么”重排，只能按阶段表前进 |
| B3 | RuntimeState 无观测槽位 | `state.py:8-19` | 只有 runtime_metadata | 观测无法随 checkpoint 恢复有序重放 |
| B4 | gap planner 只在源码路径、且仅 SOURCE_ANALYSIS 后 | `supervisor.py:140-141` | `gap_planner is not None and current == SOURCE_ANALYSIS` | research/native 路径没有 gap planner |
| B5 | 装配层只为 v03-source 注入 gap planner | `src/vulnagent/bootstrap.py:548`（默认 None）、`:783`（v03-source 注入）、`:984-993`（research 未传）、`:809-813`（native 未传） | research/native `gap_planner=None` | 研究主路径完全没有证据缺口驱动的路由 |
| B6 | 终态证据评级晚于路由 | `orchestrator.py:1800-1804` | Runtime 结束后才写 `evidence_grade` | 同一次运行内无法据此追加一轮 |
| B7 | 内部已消费、但只停在 Agent 内 | `episode_runner.py` 内部循环（plateau/gap 判定）、`discovery.py:9825-9860` | 观测只影响 Discovery 内部回合 | 跨 Agent 边界后观测丢失 |
| B8 | 审计器不在运行链路 | `cases/evidence_audit.py` 仅 CLI 入口；全仓未见 `agent_runtime/` 导入 | 审计残缺原因不进入路由 | “证据 incomplete”无法变成补齐目标 |

### 2.4 用户点名的五处核实

1. **`Supervisor` 的 known_modes / 阶段转移表**：`known_modes` 仅用于冲突检测与模式分发（`supervisor.py:56-86`），不是“还缺什么”的判据；真正的转移表是 `supervisor.py:134-226`，其中没有任何覆盖/崩溃/harness 字段的读取（逐行核实 `supervisor.py:134-226`，只出现 `context.findings`、`context.messages["verification_result"]`、`state["runtime_metadata"]["analysis_retries"]`）。
2. **`evidence_audit.py` grade 三态**：`complete/incomplete/unknown`（`evidence_audit.py:74-76`）；`unknown` 覆盖了“无条目可查/无法核验”，而且 `complete` 要求**不存在** `undetermined`（`evidence_audit.py:1072-1084`）。因此“`undetermined` 当 ok”在审计模块本身已被禁止；本规格必须延续该口径，不得在编排层放宽。
3. **`native_gate.py` 的 `no_crash`**：`attribution == "no_crash"` 时 `verdict="no_crash"`（`native_gate.py:151-154`），且因 `attribution != "target_fault"` 被 `blocked` 条件命中（`:125-134`），所以 `candidates_allowed=False`。它既不是 harness 无效，也不是目标已测试无问题；编排层目前把它与“无发现”合并（`supervisor.py:151`）。
4. **`harness_validity` 的 `input_reach_state`**：三态定义在 `harness_validity.py:115-122`；`HarnessValidity.input_reach` 只有 `reached` 或 `undetermined`（`:295-301`，不把“未证明”写成“证明未到达”）；`not_reached_proven` 来自归一化后的 `NormalizedValidity`（`:198-213`）。编排层未读取。
5. **feature/coverage 是否进入 Router**：否。`runtime.py` 中唯一读取 `stages` 的地方是 `stages["cancellation"]`（`runtime.py:995-1001`，用于取消终止）；`router.py` 全文不读取 `payload`/`stages`；`Supervisor` 全文不读取 `metadata["stages"]`（逐行核实 `supervisor.py:50-226`）。

### 2.5 反例（避免把“已有能力”说成“完全没有”）

- Discovery **内部**已有观测驱动回合：`EpisodeObservation`/`TurnAction` 在 `src/vulnagent/research/turn_policy.py:30-170`，回合循环与 `max_turns` 在 `src/vulnagent/research/turn_loop.py:80-200`、`:940-1030`；plateau 与 gap 在 `episode_runner.py` 内部循环被消费。
- 结论：观测消费**存在**，但只存在于“一次 FUZZ Agent 调用内部”；本规格补的是“Agent 调用之间”的编排闭环，不是重复实现内部回合。

---

## 3. 设计

### 3.1 设计原则

1. **纯函数优先**：观测抽取与目标排序都是 `(task, context, state) -> 结果` 的纯函数；不写存储、不调模型、不执行工具。
2. **只增不改**：不改 `contracts/` 公共模型；扩展现有 `EvidenceGapKind/PlannedAction` 词汇（`src/vulnagent/agent_runtime/evidence_gap.py:54-83`），不新建平行枚举。
3. **只产目标，不产结论**：新模块不写 `TaskStatus`、不写 `VulnerabilityCandidate.status`、不生成 Evidence。
4. **可失败关闭**：任何缺失/不可解析/不支持 schema 都必须显式降级，绝不映射成“已满足”。
5. **零新依赖、零新配置默认值**：仅标准库；额外轮数用模块常量，开通配置项须用户签核（Q3）。

### 3.2 统一观测表示（契约草案，非落地代码）

新增 `src/vulnagent/agent_runtime/observation.py`（纯 DTO + 规范化 + 指纹），**不导出到 `vulnagent.contracts`**。

```python
SCHEMA = "observation-ledger/1"

class ObservationState(str, Enum):
    MEASURED = "measured"          # 字段存在且类型/范围合法
    MISSING = "missing"            # 必需字段不存在
    MALFORMED = "malformed"        # 类型错/非映射/超范围
    UNSUPPORTED = "unsupported"    # schema/版本不认识

@dataclass(frozen=True, slots=True)
class Observation:
    observation_id: str            # obs_<sha256(SCHEMA|kind|key|source_ref|canonical(value))[:16]>
    kind: str                      # coverage | crash | harness | input_reach | evidence | audit | budget | turn
    key: str                       # coverage.delta / crash.clusters / harness.type_origin / ...
    state: ObservationState
    value: object | None           # MEASURED 才有；JSON-safe 标量/list/map
    source_kind: str               # fuzz_result | verification_result | report | evidence | task_metadata | external_audit
    source_ref: str                # message_id / report index / evidence_id / metadata key path
    field_path: str                # 例如 metadata.stages.coverage_layers.reachable_not_observed
    evidence_refs: tuple[str, ...] # 只放真实存在的 evidence_id；绝不伪造
    observed_at: str | None        # 复制来源对象的 created_at；无来源则 None
    timestamp_source: str          # message | evidence | report | unavailable
    confidence: float              # 1.0 / 0.5 / 0.0，规则见下表
    reason: str                    # 非 MEASURED 必填；MEASURED 时可为空

@dataclass(frozen=True, slots=True)
class ObservationLedger:
    schema: str                    # "observation-ledger/1"
    task_id: str
    run_id: str                    # 取最新 FUZZ_RESULT.metadata.run_id；缺省 ""
    round_index: int               # FUZZ_RESULT 消息条数（从 1 开始；无则 0）
    observations: tuple[Observation, ...]   # 排序见 3.2.1
    extraction_errors: tuple[str, ...]      # 如 "coverage_layers:not_mapping"
    digest: str                    # sha256(canonical JSON)
```

**置信度规则（固定映射，禁止模型打分）**

| state | 额外条件 | confidence |
|---|---|---|
| MEASURED | 来源对象带真实 evidence_ids 且身份字段匹配 | 1.0 |
| MEASURED | 来源对象无 evidence_ids 或身份字段缺失 | 0.5 |
| MISSING / MALFORMED / UNSUPPORTED | — | 0.0 |

**时间戳规则**

- 只复制来源对象的 `created_at`（`AgentMessage.created_at`，`src/vulnagent/contracts/agent.py:39`）或 Evidence 的 `created_at`。
- 报告 `ReportResult` 无 `created_at` 字段（`src/vulnagent/contracts/report.py`）：`observed_at=None`、`timestamp_source="unavailable"`，**不得用 `datetime.now()` 补齐**。
- `Observation.observation_id` 的 `obs_` 前缀与 `new_evidence_id()` 的前缀不同；实现必须断言二者不相等，且该 ID **永不出现在** `Evidence.evidence_id`、`AgentMessage.evidence_ids`。

**3.2.1 确定性排序与指纹**

- 排序键：`(source_kind, source_ref, kind, key)`；`value` 为 dict 时按键排序序列化。
- 规范化 JSON：`json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)`。
- 禁止：`uuid4`、`now()`、`random`、`set` 直接迭代、依赖输入 list 顺序。
- `digest = "sha256:" + sha256(canonical(observations + extraction_errors)).hexdigest()`。

### 3.3 观测来源适配（读取口径）

新增 `collect_observations(task, context, state) -> ObservationLedger`，只读以下位置：

| 来源 | 读取字段 | 缺失/类型错时 |
|---|---|---|
| 最新 FUZZ_RESULT（`state["messages"]` 中 `message_type == "fuzz_result"`） | `metadata.stages.coverage_layers`、`metadata.stages.coverage_layers_initial`、`metadata.stages.crash_clustering`、`metadata.stages.harness_rejected_crashes`、`metadata.stages.harness_reach_unproven_crashes`、`metadata.stages.turn_decision`、`metadata.stages.episodes`、`metadata["gate"]`、`metadata["coverage"]`、`metadata["features"]`、`metadata["initial_features"]`、`metadata["run_id"]` | 逐字段记 `MISSING/MALFORMED`，不整体吞掉 |
| research 顶层 `coverage` | 显式忽略（恒 `None`，`discovery.py:4772-4788`）；覆盖率只取 `coverage_layers` | 若仅有顶层值而无 `coverage_layers`：记 `UNSUPPORTED`，不得当作 0 |
| native 顶层 `coverage` | 仅当 `stats_complete is True` 才视为 MEASURED（`native_campaign.py:544`） | `stats_complete=False` → `MISSING` |
| `context.findings[*].evidence_ids` 与 `context.evidence` | 计算真实缺失的 evidence id 集合 | 引用不存在的 id → `MALFORMED` + 列入 `extraction_errors` |
| `context.reports[*].content["limitations"]` | `evidence_complete`、`missing_evidence_ids` | 字段缺失 → `MISSING`；类型错 → `MALFORMED` |
| `context.metadata["evidence_audit"]`（可选外部审计视图） | 结构化视图的 `evidence_grade`、`missing()`、`mismatch()`、`undetermined()`、`grade_reasons` | 无该键 → `MISSING`（可选观测，不阻断；Q2） |
| `context.metadata["task_budget"]` | `status`、`remaining_task_budget_seconds`、`allocated_fuzz_budget_seconds`（写入点 `fuzz_agent.py:260`，字段构造 `fuzz_agent.py:795-822`） | 缺失 → `MISSING`（预算未知 → 不允许追加轮） |

`context.metadata["evidence_audit"]` 由外部审计命令或测试 fixture 提供；本规格**不修改** `cases/evidence_audit.py`（Q2 的选项 B 才允许）。

### 3.4 缺口 → 目标（规则式，可排序）

新增 `src/vulnagent/agent_runtime/observation_loop.py`：

```python
@dataclass(frozen=True, slots=True)
class ObservationTarget:
    target_id: str                 # obs_target_<sha256(priority|gap_kind|action|canonical(parameters))[:16]>
    priority: int                  # 越小越先；见下表
    gap_kind: EvidenceGapKind      # 扩展既有枚举，不新建平行枚举
    action: PlannedAction          # 复用既有 action；新增项见下表
    rationale: str
    parameters: dict[str, object]
    expected: dict[str, object]    # 机器可判定谓词描述，不是自然语言
    source_observation_ids: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    degraded: bool

@dataclass(frozen=True, slots=True)
class ObservationPlan:
    ledger_digest: str
    targets: tuple[ObservationTarget, ...]   # 按 (priority, action, gap_kind, target_id) 排序
    route: AgentRoute
    termination: str | None                  # None 或终止码
    degraded: bool
    progress: ProgressVerdict | None
```

**优先级与动作表**

| P | gap_kind（新增项标 *） | 触发条件（纯布尔） | action | parameters | expected（可判定谓词） |
|---|---|---|---|---|---|
| 0 | `TARGET_BLOCKED`（既有） | `type_origin == "confused"` 或 admitted=False | `STOP_BLOCKED` | `{"type_origin": ...}` | 无（不可继续） |
| 1 | `OBSERVATION_UNAVAILABLE`* | 必需观测为 `MISSING/MALFORMED/UNSUPPORTED` | `STOP_UNCERTAIN` | `{"missing": [...], "errors": [...]}` | 无（显式降级） |
| 2 | `HARNESS_BLOCKED`* | `build_valid is False` 或 `smoke != ok` 或 `harness_invalid is True` | `HARNESS_SELFCHECK` | `{"reasons": [...]}` | `{"kind":"all_of","items":[{"kind":"bool_true","key":"harness.build_valid"},{"kind":"enum_equals","key":"harness.smoke","value":"smoke_ok"}]}` |
| 3 | `INPUT_REACH_UNPROVEN`* | `input_reach_state == "undetermined"` | `HARNESS_SELFCHECK` | `{"reason":"input_reach_undetermined"}` | `{"kind":"enum_equals","key":"input_reach.state","value":"reached"}` |
| 4 | `EVIDENCE_INCOMPLETE`* / `EVIDENCE_UNDETERMINED`* | 审计 `incomplete` 或 `unknown`，或报告 `missing_evidence_ids` 非空 | `COLLECT_EVIDENCE`* | `{"items": [...真实 key/id...], "grade": "incomplete|unknown"}` | `{"kind":"set_empty","key":"evidence.missing"}` 且 `{"kind":"set_empty","key":"evidence.undetermined"}` |
| 5 | `COVERAGE_UNMEASURED`* | `coverage.status != "ok"` 或 `target_coverage_rate is None` 或 `stats_complete=False` | `COLLECT_COVERAGE`* | `{}` | `{"kind":"enum_equals","key":"coverage.status","value":"ok"}` |
| 6 | `COVERAGE_PLATEAU`* | 覆盖 MEASURED 且 `delta <= 0` | `BOUNDED_FUZZ`（有 `reachable_not_observed`）否则 `CHANGE_INPUT_STRATEGY`* | `{"functions":[...], "previous_config_signature":..., "strategy_delta":{...}}` | `{"kind":"or","items":[{"kind":"number_gt","key":"coverage.delta","value":0},{"kind":"set_shrunk","key":"coverage.reachable_not_observed"}]}` |
| 7 | `CRASH_ABSENT`* | `crash.total == 0` 且覆盖 MEASURED 且无 P5/P6 | `BOUNDED_FUZZ` | `{"previous_config_signature":..., "strategy_delta":{...}}` | `{"kind":"or","items":[{"kind":"number_gt","key":"crash.clusters","value":0},{"kind":"number_gt","key":"coverage.delta","value":0}]}` |
| 8 | `BUDGET_EXHAUSTED`* | `task_budget.status == "exhausted"` 或 `remaining_task_budget_seconds <= 0` 或缺失 | `STOP_BUDGET`* | `{"snapshot": ...}` | 无 |
| 9 | `NO_GAP`* | 以上均不成立，且所有必需观测 MEASURED 且满足 | `VERIFICATION`（既有） | `{}` | `{"kind":"all_satisfied"}` |

**排序原则（写死，不允许模型改）**：门禁（P0-P3）> 证据（P4）> 覆盖测量（P5）> 覆盖停滞（P6）> 崩溃缺失（P7）> 预算（P8）> 放行（P9）。

**关键语义（必须被测试锁定）**

- `no_crash` **不是**“目标达成”：P7 只能产出 `BOUNDED_FUZZ` 或 `STOP_BUDGET`，绝不产出 P9。
- `undetermined` **不是** ok：P3、P4 都必须在 `undetermined` 非空时触发；只有 P9 的 `all_satisfied` 允许放行。
- 覆盖 `None`/`status=unavailable` **不是** 0：必须走 P5，不得走 P6/P7。
- 零增量时必须给出 `strategy_delta`（至少包含一项真实可用的差异：`preferred_direction_exclude` 非空、或 seed 模式切换、或定向函数集合变化），且 `previous_config_signature != next_config_signature`。

**progress 判定（`ProgressVerdict`）**

- 只在第二轮存在时计算；比较 `round n` 与 `round n+1` 的 ledger。
- `improved`：至少一个 target 的 `expected` 谓词成立，且没有新的 P0-P4 门禁降级。
- `stalled`：没有任何 target 满足，或 `ledger.digest` 与上一轮完全相同。
- `regressed`：上轮 MEASURED 的必需观测在本轮变成非 MEASURED，或 harness 从 valid 变 invalid。
- `blocked`：出现 P0。
- `degraded`：出现 P1。
- 记录到 `context.metadata["observation_loop"]["rounds"]`，每轮含 `{round, ledger_digest, target_ids, satisfied, state}`。

### 3.5 回流点（唯一允许重排/追加的位置）

**主回流点：`supervisor.py:155-159` 之前**

```python
# 伪代码，落点在 supervisor.decide() 内，current == FUZZ 分支
if current in {AgentRoute.FUZZ.value, AgentRoute.LLM_VULNERABILITY.value}:
    if current == AgentRoute.FUZZ.value and self.observation_planner is not None:
        plan = self.observation_planner.plan(task, context, state)
        if plan.route == AgentRoute.FUZZ and self._observation_round_allowed(task, state, plan):
            return RouteDecision(
                AgentRoute.FUZZ,
                f"observation_target:{plan.targets[0].gap_kind.value}",
                metadata={"observation_loop": plan.to_public_dict()},
            )
        if plan.termination is not None:
            return RouteDecision(
                AgentRoute.VERIFICATION,
                f"observation_loop:{plan.termination}",
                metadata={"observation_loop": plan.to_public_dict(),
                          "termination_reason": plan.termination},
            )
    return RouteDecision(AgentRoute.VERIFICATION, "dynamic evidence is ready for verification")
```

- `_observation_round_allowed` 必须同时满足（缺一不可）：
  1. `self._available(AgentRoute.FUZZ, task)` 为真（`supervisor.py:375-382`）——否则 Runtime 会把不可用路由改写成 REPORT 并置 `execution_failed`（`runtime.py:492-505`），可能跳过 VERIFICATION；
  2. 已经执行过一次 FUZZ（`history.count("fuzz") >= 1`），避免把“首轮”误判为“追加轮”；
  3. 授权口径：`{"research"}` 或 `{"native_fuzz"}` 属于 `_analysis_modes(task)`，或 `self._fuzz_requested(task, context)` 为真（`supervisor.py:384-393`）；`research`/`native_fuzz` 由模式本身授权（`supervisor.py:82-91`），其余模式必须已有 `fuzz.execute` 计划；
  4. `policy` 侧的上限（见 3.6）。
- `Supervisor.__init__`（`supervisor.py:32-48`）新增可选 `observation_planner: ObservationLoopPlanner | None = None`；默认 None 时行为与现在完全一致（可回滚）。
- 装配点（2026-11-05 规格纠正，已签核）：`bootstrap.py` 的通用装配根**默认不注入**（`observation_planner=None`，见 `build_application` 与 `build_research_application` 的可选形参）；生产要开多轮，必须由调用方显式传入 planner。`build_mock_application` 例外地保留显式注入，因为它是确定性架构/契约装配，T10 的恢复槽位依赖其 checkpoint 中的 `observation` 主题；planner 构造时接收 `resolved_runtime_policy`（`bootstrap.py` 装配根已持有）。
  - 为什么默认关闭（实质理由，不是字面口径）：多轮会让同一 `run_id` 追加第二个 FUZZ 路由、第二次 runner/构建产物（第二份 `pair_manifest.json`）与第二轮 Evidence（如 `ev-<run>-model_policy-r1`），从而改变既有“单轮 FUZZ + 单份 pair manifest + 单条 FUZZ_RESULT”的公开契约。若在装配根默认开启，所有既有集成测试、报告投影、证据计数与 checkpoint 恢复都会在不知情的情况下换语义。默认关闭把这一契约变化限定在显式选择多轮的调用方身上。
- **不改** `supervisor.py:165-171`（native Q2=A 冻结），**不改** `supervisor.py:172-221`（Verification 的重试权）。

**次要记录点：`runtime.py:544-558`（section 6）**

- 当 `decision.metadata["observation_loop"]` 存在时写入：
  - `runtime_metadata["observation_round"]`、`["observation_ledger_digest"]`、`["observation_degraded"]`、`["observation_degraded_reason"]`
  - 若有 `termination_reason`，写 `runtime_metadata["termination_reason"]`（`runtime.py:268` 会把它投影到 `RuntimeResult`）
  - `context.metadata["observation_loop"] = plan_public`
- `runtime_metadata` 是自由 dict，checkpoint 只做类型检查、无白名单（`src/vulnagent/core/checkpoint.py:1484-1525`），因此不需要 schema 迁移；**不得**写入 `task.metadata`（checkpoint 身份白名单见 `checkpoint.py:61-104`，且 `tests/architecture/test_task_lifecycle_write_boundary.py` 禁止运行期写 `target.metadata`）。

**目标下发（Q1 签核后才启用）：`runtime.py:1081-1094`**

```python
if route is AgentRoute.FUZZ and isinstance(context.metadata.get("observation_loop"), dict):
    target = context.metadata["observation_loop"].get("next_target")
    if isinstance(target, dict):
        payload["observation_target"] = target
```

`FuzzAgent` 在 `fuzz_agent.py:292-300` 构造 `engine_metadata` 时合并该 target；`Discovery` 仅在 `discovery.py:5939`/`6462-6464` 的 `preferred_direction_order` 初始化处读取，形成“改变输入/改变变异策略”的实际差异。

### 3.6 有界性（多重上限 + 终止码）

| 上限 | 判据 | 依据 |
|---|---|---|
| 额外轮数 | `fuzz_runs >= 1 + MAX_EXTRA_ROUNDS`（`MAX_EXTRA_ROUNDS = 1`，模块常量）→ 不再请求 FUZZ | 新增常量；不改 settings 默认值 |
| Router 重复 | `history.count("fuzz") >= policy.max_route_repeats`（默认 2）→ Router 会拒绝；planner 必须先查 | `router.py:88-93`、`policies.py:11` |
| 步数余量 | 追加一轮后必须仍有 3 步用于 VERIFICATION/REVIEWER/REPORT：`len(history) + 4 <= policy.max_agent_steps`（默认 15） | `router.py:80-105`、`policies.py:10` |
| 预算 | `task_budget.status == "available"` 且 `remaining_task_budget_seconds > 0`；否则不追加 | `fuzz_agent.py:260`、`:795-822` |
| 可用性与授权 | `_available(FUZZ)` 为真，且 `research`/`native_fuzz` 模式或已有 `fuzz.execute` 计划 | `supervisor.py:82-91`、`:375-393`、`runtime.py:492-505` |
| 进展 | `progress.state in {"stalled", "regressed", "blocked", "degraded"}` → 不追加 | 3.4 |
| 目标未执行 | 第二轮 `config_signature == 第一轮` → 终止码 `observation_target_not_applied` | 3.4/3.7 |

**终止码（全部落到 `RuntimeResult.termination_reason`，可断言）**

| 终止码 | 触发 |
|---|---|
| `observation_no_progress` | 追加轮完成但 `progress.state == "stalled"` |
| `observation_target_not_applied` | 第二轮 `config_signature` 未变化 |
| `observation_unavailable` | 必需观测缺失/不可解析（P1） |
| `observation_budget_exhausted` | P8 |
| `workflow complete` | 既有默认（`runtime.py:268`） |

最坏情况：FUZZ 最多执行 2 次（1 次原有 + 1 次追加）；总步数仍受 `max_agent_steps=15` 约束；即使每轮都“零进展”，第二轮后必定终止，不存在无限循环。

### 3.7 幂等与可重放

- 同一 `(task, context, state)` 输入两次 → 相同 `ledger.digest`、相同 `target_id` 序列（测试同时反转 message 顺序，仍应相同）。
- `run_id` 只从消息 metadata 读取，不生成；`observed_at` 只复制来源，不生成。
- checkpoint 恢复时，Runtime 重新计算 ledger 并与 `context.metadata["observation_loop"]["ledger_digest"]` 比较：
  - 相等 → 继续按 target 序列执行；
  - 不相等 → `observation_ledger_mismatch`，置 `observation_degraded=True`，**不再追加 FUZZ**，直接 VERIFICATION，并把差异写入 `degraded_reason`。
- 由于完全由 `state.messages` + `context` 派生，不新增持久化存储；`context.metadata["observation_loop"]` 只是缓存，且缓存不一致时以重算结果为准（失败关闭）。

### 3.8 失败关闭

| 情形 | 观测状态 | 计划 | 路由 | 必写字段 |
|---|---|---|---|---|
| FUZZ 消息缺失（如被压缩丢弃） | 全部 `MISSING` | P1 `STOP_UNCERTAIN` | VERIFICATION（保留既有候选） | `observation_degraded=True`、`degraded_reason="no_fuzz_result"` |
| `stages.coverage_layers` 非 dict | `MALFORMED` + `extraction_errors` | P1 | VERIFICATION | `degraded_reason="coverage_layers:not_mapping"` |
| `coverage.status == "unavailable"` | MEASURED（值为 unavailable） | P5 `COLLECT_COVERAGE` | 不追加 FUZZ；VERIFICATION | `targets[0].gap_kind="coverage_unmeasured"` |
| `stats_complete == False`（native） | `MISSING` | P5 | VERIFICATION | 同上 |
| 审计 `grade == "unknown"` 且 `undetermined` 非空 | MEASURED（value=unknown） | P4 `COLLECT_EVIDENCE` | VERIFICATION | `parameters.items` 非空、`degraded=False`（这是已知缺口，不是解析失败） |
| `task_budget` 缺失 | `MISSING` | P8 `STOP_BUDGET` | VERIFICATION | `degraded_reason="task_budget:missing"` |
| schema 版本不符 | `UNSUPPORTED` | P1 | VERIFICATION | `degraded_reason="schema_unsupported"` |

统一不变量：**只有 P9 允许 `termination=None` 且路由为 `VERIFICATION`；任何非 MEASURED 的必需观测都不得进入 P9。**

---

## 4. 契约与边界

- `contracts/` 不新增/不修改：`Task`、`AgentMessage`、`VulnerabilityCandidate`、`Evidence` 均保持原样；新 DTO 只在 `agent_runtime/observation.py` 内部使用。
- `Observation` 可以携带 `evidence_refs`，但只能引用 `context.evidence` 中真实存在的 `evidence_id`；**禁止**生成 `evidence_id`、禁止把 `observation_id` 写入 `Evidence`。
- 只产候选/目标：新模块不含 `TaskStatus` 赋值、不含 `CONFIRMED/REJECTED/VERIFYING/UNCERTAIN` 字样；`type_origin=confused` 只能得到 `STOP_BLOCKED`，不得放行 FUZZ，也不得生成候选。
- 不绕过 `harness_validity`：P2/P3 的目标是“修复/证明 harness”，不是“忽略门禁去做 fuzz”；`candidates_allowed=False` 时不得产出候选（既有逻辑 `native_campaign.py:478`、`native_gate.py:125-134` 不变）。
- 不夺取 `verification/` 判定权：`Runtime` 不得把 `observation_loop` 写入 VERIFICATION 请求；VERIFICATION 只看原有 `task/context`。`Supervisor` 的 `request_additional_analysis` 分支保持不变。
- 不改 Task 生命周期：`Orchestrator` 仍独占创建/租约/心跳/终态冻结；新模块无 Task 写操作，`Runtime` 只写 `context.metadata` 与 `runtime_metadata`。
- 不写 `task.target.metadata`（`tests/architecture/test_task_lifecycle_write_boundary.py`）；不新增 settings 默认值（Q3 签核除外）。
- `context.metadata["observation_loop"]` 为**新增可选键**，只放 `schema/round/ledger_digest/targets(摘要)/progress/termination_reason`；不持久化原始 `Observation.value`、不放日志、不放任何密钥或模型文本。`AnalysisContext` 会被整体持久化（`src/vulnagent/storage/sqlite.py:298-316`），因此必须保持紧凑且可 JSON 序列化；读取方忽略未知 metadata 键即可保持兼容，无需迁移既有 API 字段。

---

## 5. 验收（A1–A8）

> 每条都在 `tasks.md` 中有对应测试任务与失败判据；这里给出 setup / assert。

**A1 零新增覆盖必须换策略**
- setup：一条 FUZZ_RESULT，`coverage_layers={status:"ok", target_coverage_rate:0, target_effectively_tested:true, reachable_not_observed:["f1","f2"], counts.dynamic_observed:0}`，`crash_clustering.total=0`，harness valid、input reach reached。
- assert：`plan.targets[0].gap_kind == "coverage_plateau"`；`action in {"bounded_fuzz","change_input_strategy"}`；`parameters.functions == ["f1","f2"]`；`parameters.strategy_delta` 非空；`parameters.previous_config_signature != parameters.next_config_signature`；不存在任何“同配置重复”的 target。

**A2 证据 incomplete 必须给具体项，undetermined 不得当 ok**
- setup-1：`evidence_audit` 视图 `evidence_grade="incomplete"`、`missing=("run_identity",)`。
- assert-1：存在 `gap_kind == "evidence_incomplete"`、`parameters.items == ["run_identity"]`、`action == "collect_evidence"` 的目标。
- setup-2：`evidence_grade="unknown"`、`undetermined=("source_identity",)`、`missing=()`。
- assert-2：存在 `parameters.items == ["source_identity"]` 的目标；`plan.targets` 中不存在 `gap_kind == "no_gap"`；`ProgressVerdict.state != "improved"`。

**A3 观测不可解析必须显式降级**
- setup：`metadata.stages.coverage_layers = "??"`。
- assert：`ledger.extraction_errors` 含 `coverage_layers:not_mapping`；`coverage` 观测 `state == "malformed"`；`plan.degraded is True`；`plan.termination == "observation_unavailable"`；`plan.route == VERIFICATION`；`plan.targets` 不含 `no_gap`。

**A4 有界性**
- setup：fake FuzzAgent 恒返回零增量；`RuntimePolicy(max_agent_steps=15, max_route_repeats=2)`。
- assert：`route_history.count("fuzz") <= 2`；`runtime_metadata["observation_round"] <= 1`；`RuntimeResult.termination_reason in {"observation_no_progress","observation_target_not_applied","observation_unavailable","observation_budget_exhausted","workflow complete"}`；`len(route_history) <= 15`。
- setup-2：`task_budget.status=="exhausted"`。
- assert-2：planner 不返回 FUZZ；`termination == "observation_budget_exhausted"`。

**A5 幂等/可重放**
- setup：同一 context 深拷贝两次；另一次把 `messages` 顺序完全反转。
- assert：两次 `ledger.digest` 相同；三次 `[t.target_id for t in plan.targets]` 完全相同；`plan.ledger_digest == ledger.digest`。

**A6 反向验收：观测缺失 ≠ 目标达成**
- setup-1：`state.current_agent == "fuzz"` 但 `state.messages` 无 FUZZ_RESULT。
- assert-1：`plan.degraded is True`；`plan.targets[0].gap_kind == "observation_unavailable"`；`plan.route != FUZZ`；`runtime_metadata["observation_degraded"] is True`；`progress.state != "improved"`；不存在 `no_gap`。
- setup-2：`coverage_layers.status == "unavailable"`。
- assert-2：`gap_kind == "coverage_unmeasured"`，不是 `coverage_plateau`，更不是 `no_gap`。

**A7 门禁与判定权**
- setup：`gate.type_origin == "confused"`。
- assert：`plan.targets[0].action == "stop_blocked"`；`plan.route != FUZZ`；`len(context.findings)` 不变；`context.findings[*].status` 不变；`plan` 对象无 status 字段。

**A8 架构守卫**
- assert：新模块不出现 `TaskStatus`、`CONFIRMED`、`REJECTED`、`VERIFYING`；`agent_runtime` 不 import `vulnagent.fuzz`/`vulnagent.verification`/`vulnagent.report`/`vulnagent.automation`（与 `tests/architecture/test_dependency_rules.py` 一致）；`contracts/` diff 为空；`task.target.metadata` 运行期无写入。

---

## 6. 剩余风险与未覆盖

1. **Q1 未签核时的闭环强度**：只做编排层重排、不改变 Discovery 输入策略，第二轮可能仍得到同配置，此时必须以 `observation_target_not_applied` 失败关闭（不冒充进展）。
2. **审计观测来源**：运行时默认看不到 `run_identity`/`input_sha256` 等审计项；只能通过 `context.metadata["evidence_audit"]` 外部注入（Q2）。未注入时按 `MISSING` 处理，报告 `evidence.missing`（来自 report limitations）仍可提供真实 id。
3. **消息压缩**：`context_compaction_threshold=24`（`policies.py:18`）可能在极端多轮后压缩掉 FUZZ_RESULT；此时观测变为 `MISSING` 并显式降级，不会伪造。
4. **`OutputGuard` 截断**：仅长字符串受影响（`output_guard.py:112-119`）；本规格只读取数字/布尔/枚举与短列表，避免依赖长文本。
5. **不覆盖**：LLM_VULNERABILITY 路径的观测回流、native 之外的 `no_crash` 语义扩展、报告侧新字段、以及“复用审计器自动补齐证据”的执行动作（本规格只产目标）。
6. **API 可见性**：`context.metadata` 会随 Context 聚合持久化（`storage/sqlite.py:298-316`）；本规格要求只写紧凑摘要。若前端把整个 metadata 原样渲染，需要另行确认展示口径（不在本规格改动范围）。

---

## 7. 批次 B 实施规格（2026-11-04 签核：AUD-16 = B）

- 决策：为 P2–P5 新增四个终止码；用户原文 `observation_input_rerach_unproven` 按语义正确拼写为 `observation_input_reach_unproven`。
- 前置三条已核（§7.1–§7.3）；本节与 §3.5–§3.7 冲突时以本节为准。
- 批次 A 已实施：`agent_runtime/observation.py`、`agent_runtime/observation_loop.py`、`evidence_gap.py` 扩展；`tests/unit/test_observation_ledger.py` + `tests/unit/test_observation_loop.py` 共 35 passed。

### 7.1 前置 1：终止码表位置与全部既有值（只许新增，不许改值）

| 文件:行号 | 既有值 | 写入/读取语义 |
|---|---|---|
| `agent_runtime/runtime.py:268` | `"workflow complete"` | 默认投影到 `RuntimeResult.termination_reason` |
| `agent_runtime/runtime.py:329-345` | `"invalid_task_deadline"`、`"budget_exhausted"` | 前置路由阶段预算/截止时间终止，写入 `runtime_metadata["termination_code"]` + `termination_detail` |
| `agent_runtime/runtime.py:850` | `"budget_exhausted"` | 结构化 fuzz 预算不足 |
| `agent_runtime/runtime.py:844`、`:920` | `"cancelled"` | 协作式取消 |
| `agent_runtime/observation_loop.py:695` | `"observation_budget_exhausted"` | P8 追加轮预算不足（批次 A 既有） |
| `agent_runtime/observation_loop.py:696` | `"observation_no_progress"` | 追加轮上限已到/进展停滞（批次 A 既有） |
| `agent_runtime/observation_loop.py:698` | `"observation_blocked"` | P0 目标被拒绝（批次 A 既有） |
| `agent_runtime/observation_loop.py:700` | `"observation_unavailable"` | P1 观测不可用（批次 A 既有） |
| `core/orchestrator.py:221` | `"not_started"` | 未启动即终止 |
| `core/orchestrator.py:457` | `"cancelled"` | 调用方取消 |
| `core/orchestrator.py:494` | `"unhandled_exception:{Type}"` | 未处理异常 |
| `core/orchestrator.py:1517` | `"recovery_refused"` | 恢复被拒绝 |
| `report/generator.py:1720-1722` | `completed`、`task_failed`、`task_cancelled`、`deferred_by_budget`、`no_productivity_signal`、`unknown` | 报告派生词汇（只读，不扩展） |

`core/orchestrator.py:1814-1870 _termination_snapshot` 原样复制 `termination_reason` 与 `runtime_metadata["termination_code"]/["termination_detail"]` 到 `task.metadata["termination"]`；**不新增分支**。

### 7.2 前置 2：对终止码做穷举/白名单匹配的消费点

| 消费点 | 匹配方式 | 是否有默认分支 | 本批次处理 |
|---|---|---|---|
| `report/generator.py:2051` | 四元组白名单 `if term_reason in ("task_failed","task_cancelled","deferred_by_budget","no_productivity_signal")` | 有（else 为 completed 文案） | **不加分支、不改元组** |
| `report/generator.py:1736` | 等值 `termination_code == "budget_exhausted"` | 有 | 不改 |
| `frontend/src/App.tsx:194`、`:282` | 等值 `"cancelled"` | 有 | 不改 |
| `core/orchestrator.py:396`、`:419` | 字符串拼接 | — | 不改 |
| `benchmark/agent_run.py` | 序列化 | — | 不改 |
| `fuzz/` | 不读取 termination | — | 不改 |

结论：没有任何消费点需要为新码补 `match`/`elif` 分支；报告展示采用**新增字段**，避免进入白名单。

### 7.3 前置 3：报告展示（加法字段，不影响判定）— 冻结提交 `49f32dc` 后的精确改动

> `report/generator.py` 已冻结提交 `49f32dc`（`+49/−0`）。以下行号以冻结后的工作区为准；用户提到的 `2051` 为冻结前白名单行号，**冻结后白名单在 `2100-2101`**，本段**不改**它，也不补分支。
> 收紧要求：`html.py` / `pdf.py` 只能**纯追加渲染行**；`git --no-pager diff --numstat` 对这两个文件若出现任何删除行（`-N` 非 0），实现必须停止并上报。

**A. `src/vulnagent/report/generator.py`**

1. `_build_risk_summary`（定义于 `:2010`）在 `term_reason, term_reasons = _derive_termination_reason(evidence or [], task)`（`:2038`）之后、任何 `return` 之前新增只读提取，不改既有计算：

```python
    task_meta = getattr(task, "metadata", {}) or {}
    termination_meta = task_meta.get("termination")
    termination_code = (
        termination_meta.get("termination_code")
        if isinstance(termination_meta, dict) else None
    )
    termination_detail = (
        termination_meta.get("termination_detail")
        if isinstance(termination_meta, dict) else None
    )
    termination_code = (
        str(termination_code)
        if isinstance(termination_code, str) and termination_code else None
    )
    termination_detail = (
        str(termination_detail)
        if isinstance(termination_detail, str) and termination_detail else None
    )
```

2. 两个 `return`（失败/取消分支 `:2125-2145`；最终分支 `:2211-2234`）在既有最后一个键 `"top_risks": top_risks,` 之后**各追加两键**，既有键值/顺序不动：

```python
        "termination_code": termination_code,
        "termination_detail": termination_detail,
```

3. **不改** `:2100-2101` 的白名单四元组（`task_failed` / `task_cancelled` / `deferred_by_budget` / `no_productivity_signal`）及默认分支；**不改** `_derive_termination_reason`。四条新码不在白名单，`Task=COMPLETED` 时仍返回 `completed`，因此 `conclusion` / `headline` / `overall_level` 不变。

**B. `src/vulnagent/report/html.py`（纯追加）**

1. 风险面板模板 `:604` 之后新增独立占位行（不修改 `:604` 既有行）：`{termination_panel}`。
2. `.format(...)` 参数区 `:613-640` 末尾追加：`termination_panel=_termination_panel(risk),`。
3. 新增 helper（放在现有 panel helper 附近）：

```python
def _termination_panel(risk: Mapping[str, Any]) -> str:
    """AUD-16: show the structured termination code and its explanation."""
    code = risk.get("termination_code")
    detail = risk.get("termination_detail")
    if not code and not detail:
        return ""
    rows = []
    if code:
        rows.append(f"<p><b>终止码：</b><code>{_escape(code)}</code></p>")
    if detail:
        rows.append(f"<p><b>终止说明：</b>{_escape(detail)}</p>")
    return '<section class="panel"><h2>终止说明</h2>{}</section>'.format("".join(rows))
```

**C. `src/vulnagent/report/pdf.py`（纯追加）**

1. `story` 列表 `:263-299` 之后追加：

```python
    # AUD-16: structured termination code + one-sentence explanation.
    for label, value in termination_text_rows(risk):
        story.append(para(f"{label}：{value}", muted))
```

2. 新增 helper（供渲染与测试消费，口径同 `model_info_text_rows`）：

```python
def termination_text_rows(risk: Mapping[str, Any]) -> list[tuple[str, str]]:
    """AUD-16: printed termination rows consumed by ``write_report_pdf``."""
    rows: list[tuple[str, str]] = []
    code = risk.get("termination_code")
    detail = risk.get("termination_detail")
    if code:
        rows.append(("终止码", str(code)))
    if detail:
        rows.append(("终止说明", str(detail)))
    return rows
```

**D. 新增测试 `tests/report/test_report_termination_code.py`（先红后绿）**

必须包含以下断言（逐条对应验收）：

1. **HTML 可见**：四条新码各自 `render_report_html(content)` 含 `code` 与 `termination_detail` 原文（`<code>{code}</code>`）。
2. **PDF 可见**：monkeypatch `reportlab.platypus.Paragraph` 捕获段落文本，断言捕获文本含 `终止码：{code}` 与 `终止说明：{detail}`；函数首行 `pytest.importorskip("reportlab.platypus")`，未安装时**跳过**而不是通过（本机 `.venv` 已装 `reportlab 4.5.1`，实际执行；汇报按实际结果写）。
3. **既有投影不变**：同一任务加/不加终止码，逐字段相等 `conclusion` / `overall_level` / `counts` / `top_risks`，并扩展断言 `headline` / `termination_reason` / `execution_state` / `execution_reasons` / `overall_level_rank` / `overall_level_cn` 亦相等；覆盖两个 `return` 分支（`TaskStatus.CREATED` 走最终分支、`TaskStatus.FAILED` 走失败分支）。
4. **准入不变**：`evaluate_course_eligibility(entry)` 结果与构造带 `termination_code` 的任务前后完全相同；`CaseEntry` 无 `termination_code` 字段；函数签名仍只有 `entry`。
5. **文案可解释**：`termination_detail` 非空，且不含 `observation_` 前缀（不是裸枚举名）；四条新码逐条参数化断言。
6. **反向**：无终止码时 `risk.get("termination_code")` / `risk.get("termination_detail")` 为 `None`（或缺失）；`render_report_html` 与 `write_report_pdf` 均不报错，且 HTML 不出现“终止码：”，PDF `termination_text_rows(risk) == []`。

**E. 边界**：只改 `report/generator.py`、`report/html.py`、`report/pdf.py` + 新增测试；不碰 `agent_runtime/`、`bootstrap.py`、`automation/`、`cases/`、`research/`、`fuzz/`、`sandbox/`；不做 git 写操作；断言只新增/收紧，放宽 0、skip 仅限 PDF 依赖缺失；跑前 `Get-Process`。

### 7.4 四条新终止码与触发条件

| 终止码 | P | 主要 gap_kind | action | 触发条件（`ObservationLoopPlanner.plan`） |
|---|---|---|---|---|
| `observation_harness_blocked` | 2 | `harness_blocked` | `harness_selfcheck` | harness 目标存在：`build_valid is False` 或 `smoke != ok` 或 `harness_invalid is True` |
| `observation_input_reach_unproven` | 3 | `input_reach_unproven` | `harness_selfcheck` | `input_reach_state == "undetermined"` |
| `observation_evidence_gap` | 4 | `evidence_incomplete` / `evidence_undetermined` | `collect_evidence` | 审计 `grade in {incomplete, unknown}` 或报告 `missing_evidence_ids` 非空 |
| `observation_coverage_unmeasured` | 5 | `coverage_unmeasured` | `collect_coverage` | `coverage.status != "ok"` 或 `target_coverage_rate is None` 或 native `stats_complete is False` |

`_route`（`observation_loop.py:682-703`）在 `STOP_BUDGET` 分支之后、最终 `return` 之前追加：

```python
        if top.gap_kind is EvidenceGapKind.HARNESS_BLOCKED:
            return AgentRoute.VERIFICATION, "observation_harness_blocked"
        if top.gap_kind is EvidenceGapKind.INPUT_REACH_UNPROVEN:
            return AgentRoute.VERIFICATION, "observation_input_reach_unproven"
        if top.gap_kind in {
            EvidenceGapKind.EVIDENCE_INCOMPLETE,
            EvidenceGapKind.EVIDENCE_UNDETERMINED,
        }:
            return AgentRoute.VERIFICATION, "observation_evidence_gap"
        if top.gap_kind is EvidenceGapKind.COVERAGE_UNMEASURED:
            return AgentRoute.VERIFICATION, "observation_coverage_unmeasured"
```

既有 `observation_blocked`/`observation_unavailable`/`observation_budget_exhausted`/`observation_no_progress` 的值与分支顺序不变。

### 7.5 T4：Supervisor 唯一回流分支（精确改动）

1. `supervisor.py:32-48` `__init__` 末尾追加参数与赋值：

```python
        observation_planner: ObservationLoopPlanner | None = None,
...
        self.observation_planner = observation_planner
```

2. `supervisor.py:155-159` 原三行替换为：

```python
        if current in {
            AgentRoute.FUZZ.value,
            AgentRoute.LLM_VULNERABILITY.value,
        }:
            observation = self._observation_decision(task, context, state)
            if observation is not None:
                return observation
            return RouteDecision(AgentRoute.VERIFICATION, "dynamic evidence is ready for verification")
```

3. 在 `decide` 之外的类方法区新增（不改任何既有方法体）：

```python
    def _observation_decision(
        self,
        task: Task,
        context: AnalysisContext,
        state: RuntimeState,
    ) -> RouteDecision | None:
        if self.observation_planner is None:
            return None
        if state["current_agent"] != AgentRoute.FUZZ.value:
            return None
        if not self._available(AgentRoute.FUZZ, task):
            return RouteDecision(
                AgentRoute.VERIFICATION,
                "dynamic evidence is ready for verification",
                metadata={"observation_suppressed": "fuzz_route_unavailable"},
            )
        modes = self._analysis_modes(task)
        if not (
            modes & {ANALYSIS_MODE_RESEARCH, ANALYSIS_MODE_NATIVE_FUZZ}
            or self._fuzz_requested(task, context)
        ):
            return RouteDecision(
                AgentRoute.VERIFICATION,
                "dynamic evidence is ready for verification",
                metadata={"observation_suppressed": "fuzz_not_authorized"},
            )
        plan = self.observation_planner.plan(task, context, state)
        public = plan.to_public_dict()
        if plan.route is AgentRoute.FUZZ and plan.targets:
            return RouteDecision(
                AgentRoute.FUZZ,
                "observation_loop:bounded_extra_round",
                metadata={"observation_loop": public},
            )
        if plan.termination is not None:
            return RouteDecision(
                AgentRoute.VERIFICATION,
                f"observation_loop:{plan.termination}",
                metadata={
                    "observation_loop": public,
                    "observation_termination": plan.termination,
                },
            )
        return None
```

- `observation_planner=None` 时第一行即返回 None，`decide` 输出与现状逐字段一致。
- 不改 `supervisor.py:165-171` 的 native 冻结分支，也不改 `:172-221` 的 Verification 重试。

4. `agent_runtime/__init__.py`：从 `.observation_loop` 导出 `ObservationLoopPlanner`（import + `__all__`）；`bootstrap.py:18-27` 加入同名导入，`:680-685` 装配：

```python
        supervisor=Supervisor(
            resolved_runtime_policy.max_analysis_retries,
            available_routes=set(resolved_agent_registry.list_agents()),
            gap_planner=gap_planner,
            profile_hint_reader=read_profile_routes,
            observation_planner=ObservationLoopPlanner(),
        ),
```

只新增注入点；`build_profile_application` 既有 profile 构建语义不变。

**T4 四个用例（`tests/unit/test_supervisor_observation_route.py`）**

| 用例 | setup | 断言 |
|---|---|---|
| `no_reroute_when_fuzz_route_unavailable` | `available_routes` 去掉 `fuzz`；research 模式；`history=[planner,fuzz]`；plateau 观测 | `route is VERIFICATION`；`metadata["observation_suppressed"]=="fuzz_route_unavailable"` |
| `without_fuzz_authorization` | 无 research/native 模式、无 `fuzz_authorized`、无 `fuzz.execute` 计划 | `route is VERIFICATION`；`metadata["observation_suppressed"]=="fuzz_not_authorized"` |
| `research_mode_authorized` | `ANALYSIS_MODE_KEY=research`；fuzz 可用；plateau 观测 | `route is FUZZ`；`metadata["observation_loop"]["route"]=="fuzz"` |
| `native_mode_authorized` | `ANALYSIS_MODE_KEY=native_fuzz`；同上 | 同上 |

失败判据（先红）：实现前，两个 authorized 用例得到 `VERIFICATION`，两个 suppressed 用例 `metadata` 为空。

### 7.6 T5：RuntimeState 槽位、终止码与请求通道（精确改动）

1. `state.py:8-19`：`RuntimeState` 增加 `observation: NotRequired[dict[str, Any]]`；`initial_runtime_state`（`:22-34`）增加 `observation={}`。`NotRequired` 保证 `fuzz/longhaul*` 的独立 `RuntimeState` 与其构造点不受影响。
2. `runtime.py:576-582` supervise 返回字典增加 `"observation": observation`；在 `:301` 初始化 `observation = dict(state.get("observation") or {})`，并在 `:544-558` 第 6 节调用新 helper：

```python
        self._record_observation_plan(metadata, context, decision)
        if isinstance(metadata.get("observation_loop"), dict):
            observation = dict(metadata["observation_loop"])
```

3. 新增静态方法（放在 `_persist_runtime_checkpoint` 之前）：

```python
    @staticmethod
    def _record_observation_plan(
        metadata: dict[str, Any],
        context: AnalysisContext,
        decision: RouteDecision,
    ) -> None:
        plan = decision.metadata.get("observation_loop")
        if not isinstance(plan, dict):
            return
        metadata["observation_loop"] = dict(plan)
        context.metadata["observation_loop"] = dict(plan)
        termination = decision.metadata.get("observation_termination")
        if isinstance(termination, str) and termination:
            metadata["termination_reason"] = termination
            metadata["termination_code"] = termination
```

4. `runtime.py:941-962 _persist_runtime_checkpoint` 增加 `"observation": dict(state.get("observation") or {})`。
5. `core/orchestrator.py:1474-1484` 恢复构造增加 `observation=dict(checkpoint.get("observation") or {})`（仅恢复既有槽位，不改生命周期）。
6. `runtime.py:1081-1085 _request_message` 在 delegation 之后追加：

```python
        if route is AgentRoute.FUZZ:
            plan = context.metadata.get("observation_loop")
            if isinstance(plan, dict) and isinstance(plan.get("next_target"), dict):
                payload["observation_target"] = plan["next_target"]
```

`VERIFICATION` 请求的 `payload` 不新增任何字段。
7. `tests/unit/test_agent_runtime.py:359-374` 的 RuntimeState 字段精确集合需加入 `"observation"`；保持精确相等（不放宽、不 skip）。

**T5 用例**

| 用例 | 断言 |
|---|---|
| `test_planner_emits_four_new_termination_codes` | P2–P5 各自 `plan.termination` 等于对应码、`route is VERIFICATION`、既有码值不变 |
| `test_record_observation_plan_sets_code_and_context_cache` | `metadata["termination_code"]`/`["termination_reason"]` 等于码；`context.metadata["observation_loop"]["ledger_digest"]` 等于计划 |
| `test_request_carries_target_only_for_fuzz` | FUZZ 请求含 `observation_target`；VERIFICATION 请求不含 |
| `test_checkpoint_roundtrip_preserves_observation_and_replays_same_plan` | checkpoint payload JSON round-trip → `RuntimeState(**payload)`；重算 `to_public_dict()` 与 `ledger_digest` 完全相同 |
| `test_runtime_state_schema_includes_observation_slot` | `get_type_hints(RuntimeState)` 含 `observation`；`initial_runtime_state` 为 `{}` |

断点恢复幂等判据：同一 `(task, context, state)` 两次 `plan()` 的 `ledger_digest` 相等；恢复后的 `state["observation"]["ledger_digest"]` 与重算值相等；目标 `target_id` 序列相同。

### 7.7 验收命令与完成标准

```text
python -m pytest tests/unit/test_supervisor_observation_route.py -q --basetemp=D:\tmp\pytest-aud16-b
python -m pytest tests/unit/test_agent_runtime.py tests/unit/test_observation_loop.py -q --basetemp=D:\tmp\pytest-aud16-b
python -m pytest tests/report/test_report_termination_code.py -q --basetemp=D:\tmp\pytest-aud16-b
python -m pytest tests/unit/test_supervisor_llm_route.py tests/architecture -q --basetemp=D:\tmp\pytest-aud16-b
```

完成标准：四条新码只在 `observation_loop._route` 产生；`supervisor.py` 非新增 hunk 为 0；`bootstrap.py` 仅注入点；报告 `termination_code` 为加法字段；`verdict`/eligibility/`type_origin`/`harness_validity` 不变；默认 `observation_planner=None` 路由零漂移。

### 7.8 T10：`core/orchestrator.py` 恢复 `observation` 槽位（**已实现，2026-11-04**）

- **为什么现在断着**：T5 只在 `agent_runtime/` 内完成了写侧——`_persist_runtime_checkpoint` 已写 `"observation": state.get("observation")`（`agent_runtime/runtime.py:990`）；但 `Orchestrator._prepare_resume` 构造 `RuntimeState` 时（`core/orchestrator.py:1474-1484`）只按既有字段白名单重建状态，没有读取 `checkpoint["observation"]`。因此跨进程 crash → resume 后内存态 `state["observation"]` 回到缺省 `None`，只能靠消息事实重算计划，无法断言“恢复后回填的指纹与崩溃前一致”。T5 的边界限定在 `agent_runtime/`，故该缺口留作 T10，不在本回合改。
- **目标**：恢复白名单增加 `observation`，使 checkpoint 往返后该槽位被原样回填；重放计划与崩溃前同一 `ledger_digest`；不改路由、判定与 Task 生命周期。
- **改动点（唯一）**：`src/vulnagent/core/orchestrator.py:1474-1484` 的 `RuntimeState(...)` 构造增加一行：

```python
            observation=checkpoint.get("observation"),
```

  语义：键存在则原样回填（`dict` 或 `None`）；缺键 → `None`（旧 checkpoint 兼容）。**不改** checkpoint schema、`_persist_runtime_checkpoint`、恢复身份校验与拒绝条件；**不写** `task.metadata`。
- **新增测试 `tests/unit/test_observation_resume_slot.py`**：
  1. `test_resume_backfills_observation_slot`：用含 `observation["ledger_digest"]` 的 checkpoint payload 走 `_prepare_resume`（或最小可复现的恢复构造），断言 `state["observation"]["ledger_digest"]` 等于崩溃前值；重算 `ObservationLoopPlanner.plan(...).to_public_dict()` 的 `ledger_digest` 与之一致；`[t.target_id ...]` 序列相同。
  2. `test_old_checkpoint_without_observation_key_still_resumes`：手工删除 `observation` 键后恢复成功，`state.get("observation") is None`，不得抛错，不得默认成“观测已满足”。
  3. `test_resume_does_not_change_route_or_termination`：同一 checkpoint 加/不加 `observation` 时 `Supervisor.decide()` 输出与 `RuntimeResult.termination_reason` 不变（恢复槽位不得成为第二事实源）。
- **验收命令**：`python -m pytest tests/unit/test_observation_resume_slot.py -q --basetemp=D:\tmp\pytest-aud16-b`
- **失败判据**：恢复后 `observation` 丢失；`ledger_digest` 与崩溃前不等；旧 checkpoint 抛错或被默认成非空；路由/终止码因恢复而漂移；改动越出 `core/orchestrator.py` 一处构造与新增测试。
- **边界**：只改 `core/orchestrator.py` 的恢复构造与新增测试；不改 `agent_runtime/` 写侧；不做 git 写操作；断言只新增/收紧、放宽 0。

---

## 8. 术语

- **观测（Observation）**：一次运行后可直接读取的事实，含来源、状态、置信度、时间戳。
- **缺口（Gap）**：由观测按固定规则映射出的“还缺什么”。
- **目标（Target）**：带 action/参数/expected 谓词的下一轮优先项。
- **进展（Progress）**：target 的 `expected` 谓词在下一轮观测上是否成立。
- **降级（Degrade）**：观测不可用或不可解析，显式记录原因，且不得视为满足。
