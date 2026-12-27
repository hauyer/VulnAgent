# AUD-17 语义方向提示（Semantic Direction Hint）— 规格

- 状态：**T1–T5 已实施并验证；T6/T7 永久关闭**。2026-11-05 实测 `-focus_function` A/B 为 `unavailable`（见 §6.1），`focus_plan` 与 `direction_hint` 保留为能力但不接线。
- 日期：2026-11-05
- 范围：`src/vulnagent/fuzz/direction_hint.py`（新增）、`src/vulnagent/fuzz/focus_plan.py`（最小可选参数）、`agents/fuzz_agent.py` / `bootstrap.py` 的**注入接线**（条件任务）、`report/generator.py` 的**纯追加投影**（条件任务）
- 非目标：不改 `verification/` 判定、不改 `contracts/` 公共 DTO、不改 `automation/discovery.py` 的方向枚举、不改 Task 生命周期、不改 `harness_validity` / `native_gate`、不跑全量回归

---

## 0. 结论先行：解决哪个缺口、不解决哪个

### 0.1 解决

1. **同名次内没有任何语义排序依据**。`focus_functions_from_taint` 的排序键是 `(tier_rank, sink.function, path_id)`，同一 tier 内等价于按函数名字母序（`src/vulnagent/fuzz/focus_plan.py:139-141`、`:161-168`）。AUD-15 已经产出的 `SinkRef.subtype / cwe / driven_by / field` 与 AUD-16 已经产出的覆盖观测量（`coverage.reachable_not_observed` 等）从未进入 focus 顺序。
2. **观测事实没有回流到"下一轮先挖哪个函数"**。AUD-16 的 `ObservationLedger` 只喂给路由/终止判断（`src/vulnagent/agent_runtime/observation_loop.py:228-335`），focus 层（`fuzz/`）不读它。
3. AUD-17 用一次**有界、可审计、可缓存**的语义提示，把"已有 taint 路径语义 + 已有观测"折算成**同一候选集内的函数排序**。

### 0.2 不解决（必须原样写进报告口径）

1. **不解决 focus plan 未接线，且不再计划接线**：`bootstrap.py:809` 构造 `NativeCampaignEngine(resolved_settings)` 时没有传 `focus_plan`，全仓 `focus_plan=` 无其他调用点。接线任务 **T6/T7 已于 2026-11-05 永久关闭**：`-focus_function` 的 A/B 前提（可引用的 AUD-15 `TaintSummary` path/sink）不可得，实测判 `unavailable`（见 §6.1）。
2. **不解决污点质量**：不重算 taint、不扩展 sink 族、不新增危险名单（那是 AUD-15 的范围）。
3. **不解决任何判定**：不产生/修改 `confirmed / rejected / uncertain`、severity、findings、`harness_invalid`、`input_reach_state`、`candidates_allowed`。
4. **不解决 archive 方向顺序**：`automation/discovery.py:6148-6155` 的 `preferred_direction_order` 是"7z/RAR5/xz 等方向名"，与"函数优先级"不是同一层；AUD-17 不触碰。
5. **不把"没有提示"折算成"没有问题"**：提示缺失/降级只代表"本轮按基础顺序挖"，不代表任何安全结论。

---

## 1. 现状取证（2026-11-05 工作区直读）

| 事实 | 位置 | 对本规格的约束 |
|---|---|---|
| focus 列表唯一来源是 `TaintSummary`；排序键固定 `(tier_rank, function, path_id)`；先排序、后去重、再截断到 `max_focus` | `fuzz/focus_plan.py:134-201`，排序 `:168`，截断 `:180-182` | hint 只能改**排序键**，不能改候选集来源 |
| `FocusPlan` 是 frozen DTO；`focus_flags()` 仅在 `status==focus_ready` 且 `applied>0` 时产出 argv | `fuzz/focus_plan.py:65-90` | 不给 `FocusPlan` 加字段，避免改变既有回执形状 |
| `focus_enabled` 只认 `request.metadata["focus_enabled"] is True`；否则不产出任何 `-focus_function=` | `fuzz/engines/native_campaign.py:808-823` | AUD-17 开关必须同构，缺省即关 |
| focus 回执 `_focus_receipt` 固定字段集（`status/reason/functions/applied/rejected_function_name/requested/degraded/degraded_reason/taint_digest/index_digest`） | `native_campaign.py:858-914` | 默认关闭时该 dict 必须逐字段相同 |
| `ObservationLedger.get(key)` 按键取第一条，`digest` 由 canonical JSON 决定 | `agent_runtime/observation.py:231-269`、`:50-64` | hint 只能读已存在观测；digest 可做缓存键 |
| `BaseLLM.generate(prompt, **kwargs) -> str`；`generate_with_usage` 可选 | `llm/base.py:118-136` | 模型只返回文本，非法即降级 |
| focus plan 在生产装配中未注入 | `bootstrap.py:798-815`；全仓无 `focus_plan=` 调用点 | T6 只能"等/补"生产点，不得在 engine 内重算 focus |
| discovery 已有 direction triage 模型调用（方向名级） | `automation/discovery.py:6148-6188` | AUD-17 不复用、不合并，避免第二套方向决策 |

---

## 2. 设计

### 2.1 模块与调用关系（单一新增模块）

新增 `src/vulnagent/fuzz/direction_hint.py`，与 `focus_plan.py` 同层，只做三件事：

1. 把 `TaintSummary` + `ObservationLedger` 投影成**有界提示输入**（纯函数，无 I/O、无时钟、无随机）。
2. 可选调用一次 `BaseLLM`，把返回的**函数名顺序**做严格校验。
3. 产出 `DirectionHint`（frozen DTO），只含"同一候选集的排列"和审计字段。

```text
（focus plan 的生产点，现状缺失，见 Q1）
  ├─ summary = ensure_taint(index).taint          # 既有事实，不重算
  ├─ ledger  = collect_observations(...)          # AUD-16 既有事实
  └─ hint = await plan_direction_hint(enabled, llm, summary, ledger, candidates)
                     │  （可选；默认 None）
                     ▼
        focus_functions_from_taint(summary, *, hint=None)
                     ▼
        FocusPlan.functions（仅顺序可能变化）
                     ▼
        _focus_flags → -focus_function=...（默认关闭时为空）
```

`focus_plan` 保持**同步纯函数**；异步只发生在 `plan_direction_hint`（模型调用）。

### 2.2 输入边界（对应需求 1）

**允许读取（白名单）**

| 来源 | 允许字段 | 用途 |
|---|---|---|
| `TaintSummary` | `status`、`paths`、`taint_digest`、`index_digest` | 判断是否 `path_found`；取 `path_id / sink.function / tier / subtype / cwe / driven_by / field / source.kind` |
| `ObservationLedger` | `digest`、`round_index`、`extraction_errors`，以及 `get(key)` 的以下 key：`coverage.reachable_not_observed`、`coverage.delta`、`coverage.target_coverage_rate` | 作为排序先验；非 `MEASURED` 只保留 `state/reason`，不得折算成 0 |
| `candidates: tuple[str, ...]` | focus plan 已去重、未截断的候选函数名 | hint 的输出域，禁止新增名字 |

**明确禁止**

1. 新增第二份危险名单/第二份 sink 目录；`direction_hint.py` 不得 import `research.sink_catalog`，也不得出现 ≥3 个 catalog sink 名的模块级字面集合（架构守卫，见 §2.3）。
2. 重算污点：不得调用 `build_taint_summary` / `ensure_taint`；不得读 `source_facts`、源码文件、`ProgramMap` 原始 facts。
3. 读取判定类观测：`harness.validity`、`harness.input_reach`、`evidence.grade`、`evidence.missing`、`budget.*` 不得进入提示词或排序。
4. 模型输出超出 `{"order": [函数名...]}` 的任何字段（如 `severity`、`status`、`confidence`、`cwe`、`is_vulnerable`、`harness_valid`）一律 `hint_schema_violation` 降级。

### 2.3 输出与作用域上限（对应需求 2）

`DirectionHint`（frozen, slots）：

```
schema: "direction-hint/1"
status: "hint_disabled" | "hint_ready" | "hint_degraded"
reason: 固定码（见 §2.5）
functions: tuple[str, ...]          # ready: candidates 的一个排列；其他: () 
input_order: tuple[str, ...]        # 送入提示的候选基础顺序
accepted: tuple[str, ...]           # 模型返回且通过成员校验的名字（审计用）
rejected_names: tuple[str, ...]     # 非法标识符 / 不在 summary / 不在 candidates
call_count: int
timeout_ms: int
hint_key: str                       # 缓存键
prompt_digest: str
taint_digest: str
index_digest: str
ledger_digest: str
model_identity: str                 # llm_provider_identity，禁止密钥
evidence_refs: tuple[str, ...]      # 见 §2.7
degraded: bool
```

**作用域硬约束**

1. `hint_ready` 的必要条件：`functions` 是 `candidates` 的**严格排列**（长度相等、集合相等、无重复）。任何不满足 → `hint_degraded`。
2. `focus_functions_from_taint` 应用方式：在 `rank`（tier）之后插入 `hint_rank`，即 `(rank, hint_rank.get(function, len(candidates)), function, path_id)`。
   - **tier 仍是权威**：提示不能把 `leak` 排到 `write` 前面。
   - 提示只在同 tier 内重排；因为截断发生在排序之后，这最多改变同 tier 的 top-N 成员，属于"挖哪个函数"的优先级，不属于判定。
3. `FocusPlan` 的 `status / reason / applied / degraded_reason / evidence` **不得引用 hint**（架构守卫 AST 断言，见 §2.3.1）；`hint` 只允许出现在排序键表达式里。
4. 已就绪但结构异常（被外部篡改的 dict 反序列化）时，focus plan 必须**忽略 hint 并按无 hint 路径执行**（二次校验，防御性）。

#### 2.3.1 架构守卫（仿 `tests/architecture/test_taint_is_annotation_only.py` 的 AST 扫描）

新增 `tests/architecture/test_direction_hint_is_order_only.py`，四条规则：

- **R1 判定词汇零出现**：扫描 `fuzz/direction_hint.py` 与 `fuzz/focus_plan.py` 的 AST（`Name` / `Attribute` / `Constant`），禁止 `VulnerabilityStatus`、`VulnerabilityCandidate`、`CONFIRMED`、`REJECTED`、`UNCERTAIN`、`CANDIDATE`、`VERIFYING`、`severity`、`findings`、`harness_invalid`、`input_reach_state`、`candidates_allowed`、`verdict`。豁免表 `_JUDGMENT_EXEMPT = {}` 且断言为空。
- **R2 不拥有第二份危险名单**：扫描 `direction_hint.py` 的模块级 dict/list/set/tuple 字面量，若与 `DANGEROUS_SINKS` 名字集合交集 ≥3 即失败（期望集合为 `set()`）；并断言该文件无 `vulnagent.research.sink_catalog` import。
- **R3 消费方白名单**：全仓 AST 找 import `vulnagent.fuzz.direction_hint` 的文件，必须 ⊆ `{fuzz/focus_plan.py, fuzz/engines/native_campaign.py, bootstrap.py, automation/discovery.py}`；且 `verification/`、`report/`、`agent_runtime/`、`agents/` 目录内**零引用**（报告只按字符串键读 metadata）。
- **R4 判定写入为零**：扫描 `focus_plan.py` 中所有 `Assign/AnnAssign`（含 `FocusPlan(...)` 的关键字参数），目标名为 `status/reason/applied/degraded_reason/evidence` 时，其取值表达式 AST 中不得出现 `hint` 标识符；另断言任何 `if/while` 测试含 `hint` 且函数体含 `Continue/Break/Return(空)` 的组合为零。
- **正控**：`test_detector_flags_judgment_write_and_allows_permutation` 用合成源码证明"`plan.severity = "high"` 被 R1 命中"、"`sorted(..., key=lambda f: hint_rank.get(f, 0))` 不被命中"，防止守卫扫描空树。

### 2.4 默认关闭且零耦合（对应需求 3）

1. 唯一开关：`request.metadata["direction_hint_enabled"] is True`。与 `focus_enabled` 同构，缺省/`"true"`/`1` 一律视为关闭。
2. `plan_direction_hint(enabled=False, ...)` 返回 `hint_disabled`，`call_count=0`，`functions=()`，**不构造提示词、不导入模型、不写全局缓存**。
3. `focus_functions_from_taint(summary, *, hint=None)` 与 `focus_plan_from_loader(loader, *, hint_provider=None)` 的默认调用路径与现状**逐字节相同**：
   - `focus_flags()` 元组相同；
   - `_focus_receipt` 的 `json.dumps(sort_keys=True, separators=(",", ":"))` 字符串相同；
   - `native_identity.checkpoint_identity()` 的键集合与值相同（AUD-17 不改该函数）；
   - `FuzzResult.metadata` **不出现** `direction_hint` 键。
4. 关闭状态下不产生 `direction_hint` 证据、不写 `context.metadata["direction_hint"]`，报告不出现该区块。

### 2.5 失败关闭（对应需求 4）

| 情形 | 检测点 | status / reason | call_count | functions | 可断言输出 |
|---|---|---|---|---|---|
| 模型不可用 | `llm is None` 或 `is_available()` 为 false（若适配器提供） | `hint_degraded` / `hint_llm_unavailable` | 0 | `input_order` | 与不给 hint 的 `FocusPlan` 字段全等；`degraded=True`；`evidence_refs` 非空（有候选时） |
| 非法标识符 | `str.isidentifier()` 失败或 C 关键字 | `hint_degraded` / `hint_invalid_identifier` | 1 | `input_order` | `rejected_names` 精确包含该名字；`FocusPlan` 不变 |
| 函数不在 `TaintSummary` | 不在 `{p.sink.function}` ∪ `candidates` | `hint_degraded` / `hint_unknown_function` | 1 | `input_order` | `rejected_names` 含原样名字；不新增候选 |
| 模型超时 | `asyncio.wait_for` 超 `timeout_ms` | `hint_degraded` / `hint_timeout` | 1 | `input_order` | 不重试（恰好 1 次）；`FocusPlan` 不变 |
| JSON 非法/多字段 | 严格 schema `{"order": [...]}` | `hint_degraded` / `hint_schema_violation` | 1 | `input_order` | 不解析任何判定字段 |
| 候选为空 / summary 非 `path_found` | 入口前置 | `hint_disabled` 或 `hint_degraded` / `hint_no_candidates` | 0 | `()` | 不发起模型调用 |

**统一硬断言**：上述任一情形下，若 `candidates` 非空，`hint.functions` 长度必须等于 `candidates` 长度（**不得变成"没有目标"**）；且 `focus_functions_from_taint(summary, hint=degraded)` 与 `hint=None` 的返回值必须 `==`（dataclass 全等）。

### 2.6 预算与可复现（对应需求 5）

1. 调用预算：每个 focus plan 生产点最多 **1 次**模型调用，**不重试**。`max_calls` 参数默认 1；`0` 时不调用并返回 `hint_degraded / hint_call_budget_zero`。
2. 超时：`timeout_ms` 默认 3000；实际取值 `min(configured, remaining_task_ms)`；剩余预算 `< 100ms` 时不调用，返回 `hint_budget_insufficient`（仍按基础顺序）。
3. 生成参数固定：`temperature=0`、`max_tokens` 有界（默认 256）、`response_format=json_object`（适配器支持时）。提示词不包含时间、路径绝对前缀、随机数。
4. 缓存与复现：
   - `hint_key = "dh_" + sha256(canonical_json({schema, taint_digest, index_digest, ledger_digest, candidates, prompt_digest, model_identity, max_calls, timeout_ms}))[:16]`。
   - 同一 `(task_id, run_id, round_index, hint_key)` 内**先写先赢**：第二次调用直接复用已持久化结果（`call_count=0`，`reason="hint_reused"`）。
   - 若绕过缓存得到不同排列：**保留首次结果**，记录 `hint_conflict:<first_digest>-><second_digest>`，绝不混合/平均/重新排序。
   - 跨 run 不共享缓存（默认）；`hint_key` 只含事实与模型身份，不含模型输出。
5. **resume/replay 规则**：恢复路径**禁止调用模型**；只读已持久化 hint。缺失时返回 `hint_degraded / hint_resume_unavailable` 并按基础顺序执行，`hint_effective_digest=""`；replay 身份必须因此与原始 run 不等（如实标记，不伪造一致）。
6. `hint_effective_digest = "dh_" + sha16(functions)` 仅在 `hint_ready` 非空；写入 `FuzzResult.metadata["direction_hint"]`，不写入 `checkpoint_identity()`（避免模型输出进入 checkpoint 稳定配置）。

### 2.7 可解释与证据（对应需求 6）

1. `evidence_refs` 是**事实引用**，带命名空间，禁止与 Evidence ID 混淆：
   - `taint:<path_id>`：每个 `hint_ready` 的 `functions` 中，每个函数至少一条（取该函数在 `summary.paths` 中的最小 `path_id`，按字符串排序）；
   - `obs:<observation_id>`：提示词实际读取且 `MEASURED` 的观测。
2. 断言：`evidence_refs` 中任何值都不得以 `evidence-` 开头，也不得等于 `context.evidence` 中的任何 `evidence_id`。
3. `hint_ready` 但 `evidence_refs == ()` 且 `candidates` 非空 → 构造时强制降级（`hint_evidence_refs_missing`），不允许"无出处的提示"。
4. 回执（仅开关开启时写入 `FuzzResult.metadata["direction_hint"]`）：`to_public_dict()` 全字段 + `prompt_digest` + `model_identity` + `call_count` + `timeout_ms` + `degraded/reason` + `evidence_refs`；不得含模型原始文本。
5. 报告投影（T7）：`report/generator.py` 追加 `content["direction_hint"]` 区块，只读 evidence metadata；HTML/PDF 可见"最终顺序、每函数 taint 引用、观测引用、降级原因"；不得出现 severity/finding。

---

## 3. 红线（必须原样保留）

1. **未证明不得折算成没问题**：`hint_degraded / hint_disabled / hint_no_candidates` 只说明"本轮没有语义排序"，不说明目标安全、覆盖充分或漏洞不存在。
2. **不许为凑案例放宽 severity**：hint 无 severity 字段，也不能改变任何 severity 来源；模型若返回判定字段即 `hint_schema_violation` 降级，且该次降级必须可断言。
3. **开关关闭即回现状**：argv、focus 回执、checkpoint 字段、结果 metadata 键集合与现状逐字符/逐字段相同；不允许"行为类似"。
4. **发现端只产排序，不产状态**：`CANDIDATE / VERIFYING / CONFIRMED / REJECTED / UNCERTAIN` 的写入权限不因本规格发生任何变化。

---

## 4. 反向验收总表（做不到即失败）

| # | 需求 | 反向验收（失败条件） | 归属任务 |
|---|---|---|---|
| A1 | 输入边界 | `direction_hint.py` 出现 `sink_catalog` import、模块级 sink 字面表，或出现 `build_taint_summary` 调用 → 失败 | T1/T5 |
| A2 | 输入边界 | 提示词/排序读取 `harness.validity`、`harness.input_reach`、`evidence.grade` → 失败 | T2 |
| A3 | 作用域 | `focus_plan.py` 的 `status/reason/applied/evidence` 赋值引用 `hint` → 失败 | T4/T5 |
| A4 | 作用域 | hint 改变了候选集（新增/删除函数）或把 `read/unknown` tier 带入 → 失败 | T4 |
| A5 | 作用域 | `verification/`、`report/`、`agent_runtime/`、`agents/` 出现 `direction_hint` import → 失败 | T5 |
| B1 | 默认关闭 | 关闭时 `_focus_receipt` JSON 与基线不同，或 `FuzzResult.metadata` 多出 `direction_hint` → 失败 | T4/T6 |
| B2 | 默认关闭 | 关闭时 `checkpoint_identity()` 任一键/值变化 → 失败 | T6 |
| B3 | 默认关闭 | 关闭时仍构造提示词或调用模型（`call_count != 0`）→ 失败 | T3 |
| C1 | 失败关闭 | 模型不可用/非法标识符/不在 summary/超时任一情形下 `functions` 变空 → 失败 | T3 |
| C2 | 失败关闭 | 降级 hint 的 `FocusPlan` 与 `hint=None` 不 `==` → 失败 | T3/T4 |
| C3 | 失败关闭 | 超时后发生第二次调用，或非法 JSON 重试 → 失败 | T3 |
| D1 | 可复现 | 同一 `hint_key` 第二次调用仍打模型；或冲突时混合两种顺序 → 失败 | T3 |
| D2 | 可复现 | resume 路径调用模型 → 失败 | T6 |
| D3 | 可复现 | 提示词因 ledger 观测顺序不同而 digest 不同 → 失败 | T2 |
| E1 | 可解释 | `hint_ready` 但 `evidence_refs` 为空（候选非空）→ 失败 | T3 |
| E2 | 可解释 | `evidence_refs` 出现 `evidence-` 前缀或等于真实 `evidence_id` → 失败 | T3 |
| E3 | 可解释 | 报告区块缺顺序/引用，或出现 severity/finding 字段 → 失败 | T7 |
| F1 | 守卫有效性 | 守卫扫描空树仍通过（正控未被命中）→ 失败 | T5 |
| F2 | 红线 | 任何代码路径把 hint 降级写成"无风险/无漏洞" → 失败 | T7 |

---

## 5. 变更体积与兼容

- `focus_plan.py`：仅新增可选关键字参数 `hint=None`、一个排序键分支、一个 `_hint_rank` 纯函数；不重排既有语句、不改 `FocusPlan` 字段、不改既有 `reason` 文案。
- `direction_hint.py`：新文件，只依赖 `fuzz` 已有的 `research.taint`、`agent_runtime.observation`、`llm.base`。
- `agents/fuzz_agent.py`：只允许新增"开关开启时把已注入 provider 的结果放进 `engine_metadata` / 结果 metadata"，不得 import `vulnagent.fuzz`（`tests/architecture/test_dependency_rules.py:70-78` 禁止）。
- `bootstrap.py`：只允许新增注入点与默认 `None`；不改既有 profile 构建语义。
- `report/generator.py`：只允许追加一个 `_build_direction_hint_block` 与其 content 项；不改既有键、不补判定分支。

---

## 6. 开放问题（需用户拍板，未签核按默认值执行）

- **Q1（阻塞 T6/T7）**：`FocusPlan` 的生产点目前不存在（`bootstrap.py:809` 未注入）。AUD-17 是否允许顺带补上最小 focus-plan 生产点（在 `build_native_profile` 或注入的 factory 中构造），还是等 F02 先接线、AUD-17 只交付 T1–T5 并标"未接通"？
- **Q2（模型选择）**：提示复用主 `BaseLLM`（默认），还是复用已注入的 `fact_extractor_llm` / 本地 critic？是否新增 `ModelPurpose.DIRECTION_HINT`，还是沿用 `HYPOTHESIS_RANK` profile？默认：**主 `BaseLLM` + `HYPOTHESIS_RANK` profile + temperature=0**。
- **Q3（预算）**：默认 `max_calls=1`、`timeout_ms=3000`、`max_tokens=256` 是否接受？是否需要"任务总预算不足 10% 时禁用提示"的额外闸门？默认：**仅做 `min(timeout, remaining)` 与 `<100ms 不调用`**。
- **Q4（缓存）**：默认仅任务内 `(task, run, round, hint_key)` 先写先赢、跨 run 不共享；是否允许跨任务持久缓存（会引入"旧事实命中新任务"的风险）？默认：**不允许**。
- **Q5（提示强度）**：默认 **tier 优先、hint 仅同 tier 内重排**（最保守）。是否允许 hint 跨 tier（例如把 `leak` 提到 `write` 之前）？若允许，需要额外的可解释性与守卫，默认：**不允许**。
- **Q6（观测白名单）**：默认只读 `coverage.reachable_not_observed / coverage.delta / coverage.target_coverage_rate` 三个 key。是否还要把 `crash.total / crash.clusters` 纳入提示？默认：**不纳入**（崩溃数不参与"先挖谁"）。

### 6.1 明确不采用：T6/T7 永久关闭（2026-11-05 实测）

**结论：`-focus_function` 杠杆为 `unavailable`，不是 `ineffective`。** 目标侧可运行，但 B 臂无法按规则参数化。

实测证据（产物 `artifacts/focus_lever_ab_2026-11-05/`，见 `summary.json`、`a/run.log`、`b/run.log`）：

| 项 | 读数 |
|---|---|
| 二进制 | `/root/libarchive_bin_2026-11-04/7z_fuzzer`，sha256 `e3e468fa3712ce0bee5fe35e010b27a6c58a2e4fd7fe7d36c3748542bbceddae` |
| 开关支持 | `-help=1` 明确列出 `-focus_function`（Experimental；指定后自动禁用 entropic） |
| 语料 | `artifacts/native_asan_probe_2026-11-03/fuzz_long_2026-11-03/corpus_7z`：1745 文件 / 41,186,513 字节，与运行日志第 5–6 行一致 |
| A 臂 60s | 337,777 execs、5,537 exec/s、初始 cov 3674、末 cov 3674、末 ft 11,457、末 60 秒新增边 **0**、crashes/timeouts/UBSan **0**、退出 0 |
| B 臂 | **未执行**：无法取得 3 个可追溯到 `TaintSummary` path/sink 的真实函数名 |

**B 臂为何不可得（这是本次关闭的直接依据）：**

1. 对目标源码只读执行仓库自身链路 `TargetIngestor → build_sync_program_index → ensure_taint`（`artifacts/native_campaign_target_2026-11-03`）得到：`status=unknown`、`reason=no_entry_points`、`path_count=0`、`paths_by_callsite=0`；同时 `functions_analyzed=2561`、`declared_entries=537`、`call_sites=1293`。
2. 全仓 5 份已持久化 `artifacts/research/workspaces/*/workspace/taint_summary.json` 全部 `path_count=0`（`no_entry_points`）。
3. `artifacts` 下没有任何 `program_index.json` 内嵌非空 taint path。
4. 因此不存在"哪条 path、哪个 sink"可引用；手写或从源码猜函数名被 A/B 规则明确禁止。

**关闭范围：**

- T6（接线/回执/resume 零调用）与 T7（报告投影）**永久不实施**，不再等待 Q1。
- `focus_plan.py` 的 `hint=` 可选参数与 `direction_hint.py` 全部能力**保留**，但它们在生产路径上没有调用者；不得以任何形式接线，也不得在引擎内为补 hint 而重跑索引。
- 若未来 AUD-15 能产出带 path/sink 的真实 `TaintSummary`，必须先重做本 A/B（同一二进制、同一语料、同一判定门槛），不得引用本轮读数直接恢复 T6/T7。

**红线不变：** `unavailable` 只说明"本轮无法测该杠杆"，不说明目标安全、覆盖充分或无漏洞。
