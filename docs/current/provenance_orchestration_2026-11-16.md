# 编排层技术溯源（对照"系统 Agent 编排架构图"）

- 日期：2026-11-16
- 性质：只读核对。未修改任何代码或产物。
- 说明：原图（`c:\Users\17875\.trae-cn\attachments\...image.png`）在读取时上传失败，本报告按用户消息中给出的结构逐层核对；如后续能打开原图，需再核对一次连线是否与本文假设一致。

## 0. 一句话结论

编排层**只有 LangGraph 是真正的框架依赖**（`pyproject.toml:22` + `agent_runtime/runtime.py:8,295,591-616`），其余"前沿感"主要来自三处：① 借用 LangGraph 官方 supervisor 拓扑，但 Supervisor/Router 决策代码是自写的；② 借鉴 ClusterFuzz / Fuzz Introspector / seclab-taskflows 三个已确认机制（不在编排层，在执行与验证层）；③ 事件总线、证据仓库、只读投影属通用工程模式，仓库里没有 event sourcing / CQRS 框架的引用。

---

## 1. 真实的框架依赖（不是"借鉴"）

| 依赖 | 结论 | 证据 |
|---|---|---|
| **LangGraph** | **硬依赖**，且确实在编排层执行；不是"自己写的同名结构" | 声明：`pyproject.toml:22` `"langgraph>=0.6,<2"`；导入：`src/vulnagent/agent_runtime/runtime.py:8` `from langgraph.graph import END, START, StateGraph`；构图：`runtime.py:295` `builder = StateGraph(RuntimeState)`、`:591` `add_node("supervisor", …)`、`:595-600` 每个 route 一个节点、`:601` `add_edge(route.value, "supervisor")`（回边）、`:603` `add_edge(START, "supervisor")`、`:604-615` `add_conditional_edges` |
| **LangGraph 的 checkpoint 机制** | **未使用**。项目自己实现了基于 Evidence 的 durable checkpoint | 全仓 grep 无 `MemorySaver` / `SqliteSaver` / `PostgresSaver` / `checkpointer=`；自研在 `src/vulnagent/core/checkpoint.py:1-55`（77KB，identity-bound stage checkpoints）、`core/orchestrator.py:26-37`（`build_checkpoint_identity`/`validate_checkpoint_identity`）、`agent_runtime/runtime.py:131-143`（`set_context_checkpoint` 由 Orchestrator 注入） |
| **FastAPI** | 硬依赖 | `pyproject.toml:12`；`src/vulnagent/api/app.py:1,115` `FastAPI(...)`；`api/*/routes/*.py` 共 10+ 个 `APIRouter` |
| **pydantic / pydantic-settings** | 硬依赖（契约与配置基石） | `pyproject.toml:14-15`；`contracts/*` 全部 `ContractModel`；`settings.py` 经 pydantic-settings 读取 `.env`（符合 AGENTS.md §13） |
| **langchain-core** | **声明了但 src 里没有任何 import**；属冗余/传递依赖 | `pyproject.toml:23` 有 `"langchain-core>=0.3,<2"`；全 `src/**/*.py` 无 `from langchain`/`import langchain`/`langchain_core`。架构测试还显式禁止 vendor SDK：`tests/architecture/test_dependency_rules.py:106-124` 把 `langchain_anthropic` / `langchain_deepseek` / `langchain_openai`、`openai` / `anthropic` 等列为 `agents`、`agent_runtime` 的禁用导入 |
| **前端** | 纯 React + Vite，无 LangGraph JS / LangChain JS | 根 `package.json:15-27` 依赖只有 `react`、`react-dom`、`lucide-react` + Vite/Tailwind 工具链 |

> 答辩口径：**LangGraph 是编排的执行底座（节点/条件边/有界循环），但我们没有用它的 checkpointer，也没有用 langgraph-supervisor 包；恢复语义是我们自己按"身份绑定 + 证据"做的。** 这句话在代码里能逐条指出来。

---

## 2. 有证据的设计模式借鉴

| 模式 | 结论 | 证据 | 强度 |
|---|---|---|---|
| **Supervisor 多 agent 拓扑** | 拓扑与 LangGraph 官方 supervisor 模式同构（一个 supervisor 节点 + 条件边分发到 agent 节点 + 每个 agent 回边到 supervisor）；但 **Supervisor/Router 类是自写的确定性实现**，未引入 `langgraph-supervisor` 包 | 拓扑：`runtime.py:591-615`；自写实现：`agent_runtime/supervisor.py:24-53`（"Deterministic V0.2 supervisor for context-aware agent selection"）、`agent_runtime/router.py:40-80`（合法路由校验 + 重复路由回退）；`pyproject.toml` 无 `langgraph-supervisor`，`src` 无 `create_supervisor` 导入 | 强（拓扑）/ 强（自写） |
| **有界规划 / bounded autonomy** | 实现是自研：`RuntimePolicy` 三道上限（步数/重复路由/重试）+ 任务级 deadline 预算 + 每节点入口再查预算。文档中把 "bounded autonomy" 记为 XBOW 给的**启示**，但代码无 XBOW 引用 | 实现：`agent_runtime/policies.py:10-13`（`max_agent_steps=15`、`max_route_repeats=2`、`max_analysis_retries=1`）、`router.py:53-56,78-80`、`runtime.py:303,324-350`（`budget_exhausted` → 路由到 Report）、`:629-644`（deadline 在节点入口再次拦截）；文档启发：`docs/current/_research/commercial_ai_vuln_2026-10-15.md:26` "唯一可借鉴的是…'bounded autonomy' 概念" | 中（概念有文档，代码自研） |
| **EventBus 事件流** | 通用 pub/sub 模式（进程内、按 task 存历史、订阅者异常隔离）；**不是** event sourcing 框架，也没有持久化事件回溯。文档层面对 OpenHands 的 "append-only 事件流即记忆" 做过借鉴记录 | 实现：`core/event_bus.py:1-18`（"Publish process-local events without infrastructure dependencies"）、`:26-29` 内存 `_history`、`:44-75` publish 时先记录再回调、`:77-86` `list_by_task`；文档：`docs/05_development/VulnAgent_Agent架构演进开发指南_2026-09-26.md:103` 把 OpenHands/SWE-agent 列为"append-only 事件流即记忆、可重放"来源；`docs/00_project/前沿Agent调研_其他方向笔记.md:19-23` | 中（模式通用，实现弱于 event sourcing） |
| **EvidenceStore 内容寻址 + 指纹去重** | 自研。用 `sha256(规范化 JSON，排除 id/created_at)` 做语义指纹，同内容复用、同 id 不同内容直接报错（fail-closed） | `evidence/store.py:12-22`（`evidence_fingerprint`）、`:25-45`（`save` 的重复/冲突处理） | 强（自研） |
| **只读投影（读侧）** | 自研的"单一事实 → 多投影"约束：API 层只读、报告/JSON/Markdown/HTML 都是投影，不重算结论。**未找到 CQRS/Event Sourcing 框架或论文的引用** | `api/routes/course_cases.py:1`（"Read-only projection of the unified course case ledger"）、`api/routes/course_suite.py:1`、`api/experiments.py:1`、`cases/case_pack.py:6`（"Markdown / JSON / HTML are projections of one…"）、`automation/cli.py:1217`（"Formal verification projection only"） | 中（模式通用，无外部引用） |
| **crash_state 崩溃去重** | 已确认借鉴 ClusterFuzz（上一轮报告 A1），编排层把它当"崩溃分组键"消费 | `agent_runtime/research_tools.py:22`（`from ..research.crash_cluster import cluster`）、`agent_runtime/observation.py:728-752`（读取 `stages.crash_clustering`） | 强 |
| **覆盖三层分离** | 已确认借鉴 Fuzz Introspector，编排层通过 Observation 消费 | `agent_runtime/observation.py:613-708`（消费 `coverage_layers` / `reachable_not_observed` / `target_effectively_tested`）、`automation/discovery.py:1018` | 强 |
| **覆盖 plateau 早退** | 已确认借鉴 seclab-taskflows-fuzzing，执行层使用 | `automation/episode_runner.py:47-51` | 强 |

---

## 3. 自研部分（找不到外部出处，且有明确内部设计说明）

| 自研点 | 实现位置 | 为什么归为自研 |
|---|---|---|
| **TaskState 阶段机** | `contracts/task.py:33-42` `TaskStatus`：`created / profiling / planning / analyzing / dynamic_testing / verifying / reporting / completed / failed`；运行期状态 `agent_runtime/state.py:8-20` `RuntimeState`（task_id / current_agent / next_agent / step_count / route_history / messages / pending_actions / completed_agents / runtime_metadata / observation） | 枚举与字段按本系统流程定义；仓库内没有对应的外部状态机引用。注意 `RuntimeState` docstring 明确"Minimal routing state; business results remain in AnalysisContext"，这是自定的职责边界 |
| **"挂起原因"语义** | 实际字段是 `termination_code` / `termination_detail` / `termination_reason`（`runtime.py:340-350`）+ checkpoint 的 `runtime_checkpoint.phase == "in_progress"`（`runtime.py:668-674`） | 没有 `suspended` / `pending_reason` 字段（全仓 grep 仅命中无关的 `sandbox/backends/windows_job.py` 与 `research/cve_lookup.py`）。图上的"挂起原因"应按"终止原因 + checkpoint 阶段"解释 |
| **Verification 是唯一 CONFIRMED 边界** | 代码权限：`verification/` 与 `agents/verification_agent.py`；**架构测试强制**：`tests/architecture/test_dependency_rules.py:137-145` 遍历全仓 AST，任何 `verification/`、`agents/verification_agent.py`、`contracts/` 之外的模块出现 `CONFIRMED/REJECTED` 即失败 | 设计说明在 `docs/00_project/innovation.md:86-107`（Discovery/Verification 分离）与 AGENTS.md §7/§21；没有任何外部项目被引用为该权限模型来源 |
| **ProgramIndex / ProgramMap** | `research/program_index.py`、`research/program_model.py`、`research/call_site.py`、`research/callsite_status.py` | 内部 WP1/WP2/AUD-14/18 编号驱动；`w3_w4_w5_evidence_2026-10-16.md:73` 自认调用点提取是 `regex-static`，与 tree-sitter 全量解析不是同一实现 |
| **Harness 生成与修复回路** | `automation/harness_gen.py:1-20`（LLM 或模板生成 + 自检 + `degraded=True` 降级）、`automation/harness_validity.py:1-21`（build/API 前置/输入接受/运行故障四维分类）、`automation/harness_repair.py:14`（不自己建客户端，靠注入） | 生成策略与降级语义按本系统长期实跑 bug（mujs/oniguruma/duktape/libdeflate）反推；文档中 OSS-Fuzz-Gen 只作为"空 harness 防御"的启发，代码无引用注释 |
| **BaseLLM 抽象层** | `llm/base.py:1`（"Provider-neutral LLM interface"）、`llm/openai_compatible.py`（46KB）、`llm/ollama_local.py`（21KB）、`llm/adapters/deepseek_adapter.py`、`llm/router.py`、`llm/policy.py` | 自研的统一抽象；架构测试禁止 agent 层直接依赖 vendor SDK（见 §1）。**注意一处旁路**：`automation/harness_gen.py:148-193` 自带一个最小 `OllamaClient`（直接 `urllib` 调 `/api/generate`），不走 BaseLLM——答辩时不要把它说成"所有模型调用都经过统一抽象" |
| **model_io 决策审计** | `llm/model_io_audit.py:1-37`（默认不落 prompt/response；显式开启后写 `prompt/system_prompt/response` + `route_role/validation_status/fallback_action/consumer_status`） | 自研审计口径；设计动机是"unattended acceptance runs 需要证明模型收到了什么"，无外部对应物 |

---

## 4. 图上有、代码里要打折的部分

### 4.1 12 个 agent 的真实状态

| 图上 agent | 类文件 | 实现状态 | 备注 |
|---|---|---|---|
| Planner | `agents/planner_agent.py`（11.6KB） | 真实 | 必注册（`runtime.py:118-126` 的 required 集合） |
| SourceAudit | `agents/source_audit_agent.py`（6.9KB） | 真实 | 必注册 |
| CodeAudit | `agents/code_audit_agent.py`（20.3KB） | 真实 | **条件注册**：`capabilities.code_audit_enabled` 才注册（`bootstrap.py:455-464`） |
| BinaryAnalysis | `agents/binary_analysis_agent.py`（44KB） | 真实 | 必注册 |
| ProgramRestore | `agents/program_restoration_agent.py`（4.6KB）+ `analyzers/binary/restoration/`（约 26KB 引擎） | 薄 agent + 真实引擎 | **条件注册**：`capabilities.program_restorer is not None`（`bootstrap.py:450-454`） |
| Deobfuscation | `agents/code_deobfuscation_agent.py`（4.9KB）+ `analyzers/binary/deobfuscation/`（engine 11KB + semantic 9.9KB） | 薄 agent + 真实引擎 | **条件注册**：`capabilities.code_deobfuscator`（`bootstrap.py:465-475`） |
| CourseTask | `agents/course_task_agent.py`（9.4KB） | 真实 | **条件注册**：`course_task_executor is not None`（`bootstrap.py:477-481`） |
| Fuzz | `agents/fuzz_agent.py`（38KB） | 真实 | 必注册 |
| LLMVuln | `agents/llm_vulnerability_agent.py`（3.8KB） | **真实但语义要改口径**：它不是"扫描器"，而是把 `testlab` 扫描器写好的 `scan_record` 转成 Evidence + CANDIDATE（`llm_vulnerability_agent.py:26-93`） | 注册在 `bootstrap.py:432-433`，但不在 required 集合里；只有 `analysis_mode=llm_vulnerability` 才会被 Supervisor 路由（`llm_vulnerability_agent.py:42-48` 还要求 `llm_scan_authorized is True`） |
| Verification | `agents/verification_agent.py`（24KB） | 真实 | 必注册；红框"唯一 CONFIRMED 边界"有架构测试兜底 |
| Reviewer | `agents/reviewer_agent.py`（4.2KB） | 真实（薄） | 必注册 |
| Report | `agents/report_agent.py`（19 行） | 薄壳：只调注入的 `ReportGenerator` | 必注册；真正的报告逻辑在 `report/`，不在 agent 里 |

结论：**12 个方块都不是空壳**（都有类、都被 registry 管理），但有 4 个是"薄 agent + 引擎"结构（ProgramRestore / Deobfuscation / CourseTask / Report），4 个是条件注册（CodeAudit / ProgramRestore / Deobfuscation / CourseTask）。在某个 profile 下，图上 12 个节点可能有 3–5 个不会出现在图里——`runtime.py:592-600` 只为 `self._agents` 里存在的 route 建节点。

### 4.2 其他与图不完全一致的点

1. **TaskState ≠ 持久化状态**。图把 TaskState 画在"共享状态"里，但代码里 `RuntimeState` 是**单次图调用的瞬态**（`state.py:8`），持久事实在 `AnalysisContext` + Repository。这是 AGENTS.md §21 明确要求的边界。
2. **EventBus 是进程内内存**，重启即失；真正的可回查靠 Evidence + checkpoint，不靠事件日志。图上"EventBus / Repos"并列容易让人以为是 Kafka 式事件溯源。
3. **"LangGraph StateGraph · Supervisor / 有界规划"三个词不是同一来源**：StateGraph 是框架；Supervisor 是官方拓扑的自写实现；有界规划是自研策略。图把它们排成一行，答辩时容易被追问成一个东西。
4. **LLM Providers 不是唯一入口**：`harness_gen.py` 有独立 Ollama 客户端（见 §3）。

---

## 5. 主表：图上模块 → 归类 → 依据 → 答辩话术

| 图上模块 | 归类 | 依据 | 答辩时该怎么说 |
|---|---|---|---|
| Web GUI | 自研 | 根 `package.json:15-27`（React+Vite，无 LangChain JS） | "自研前端，只消费 REST，不参与编排" |
| REST API（FastAPI / 只读投影） | 框架依赖 + 自研投影 | `pyproject.toml:12`；`api/app.py:1,115`；`api/routes/course_cases.py:1` | "FastAPI 是框架；只读投影是我们自己的'单一事实多投影'约定，没有用 CQRS 框架" |
| CLI / Runner（automation / benchmark adapters） | 框架依赖（argparse）+ 自研 adapter | `automation/cli.py:792`；`benchmark/course_task_executor.py` | "argparse 是标准库；adapter 是我们为三个基准写的" |
| TaskManager（生命周期/状态） | 自研 | `core/task_manager.py`；`contracts/task.py:33-42,62-68` | "Task 状态机与仓储端口是我们自己定的" |
| Orchestrator（预算/路由/终态） | 自研 | `core/orchestrator.py:1,63-80`；`:26-37` 身份校验 | "生命周期与恢复语义自研；LangGraph 不管 Task 生命周期" |
| AgentRuntime（StateGraph） | **框架依赖 LangGraph** | `pyproject.toml:22`；`runtime.py:8,295,591-616` | "这里确实用 LangGraph 跑图，节点/条件边/回边都是它的 API" |
| Supervisor | 通用模式（LangGraph 官方 supervisor 拓扑）+ 自研实现 | `supervisor.py:1,24-31`；`runtime.py:591,604`；无 `langgraph-supervisor` 依赖 | "拓扑沿用 LangGraph 官方 supervisor 模式，但决策是我们写的确定性规则，不是那个包" |
| Router / 有界规划 | 自研 | `router.py:46-80`；`policies.py:10-13`；`runtime.py:324-350,629-644` | "上限、回退、终止原因都是自研；'bounded autonomy' 只是调研时的概念启发" |
| 12 个 agent 节点 | 自研骨架 | `agents/registry.py:23-56`；`bootstrap.py:403-483` | "12 个 route 都有实现，其中 4 个按 profile 条件注册" |
| 反馈 / 重规划回边 | 框架拓扑 + 自研决策 | `runtime.py:601`（每个节点回 supervisor）；`evidence_gap.py` / `observation_loop.py` | "回边是 LangGraph 拓扑；回边之后做什么由 EvidenceGapPlanner 决定" |
| TaskState | 自研（瞬态） | `state.py:8-20` | "图状态只在一次运行内有效，不持久化业务事实" |
| AnalysisContext | 自研 | `contracts/` + `core/context_store.py:10` `ContextRepository` | "业务上下文自研，图只拿路由状态" |
| EvidenceStore | 自研 | `evidence/store.py:12-45` | "内容指纹 + 不可变，同 id 不同内容直接报错" |
| EventBus | 通用模式 | `core/event_bus.py:1-18` | "进程内 pub/sub，不是 Kafka/事件溯源；重启不保证事件回放" |
| Repos（事件/样本/持久化） | 自研 Protocol + SQLite | `contracts/task.py:62-68`；`storage/sqlite.py:18` | "仓储端口与 SQLite 实现自研" |
| ProgramIndex / Map | 自研 | `research/program_index.py`；`program_model.py`；`callsite_status.py:1-8` | "事实层自研；三层口径借鉴 Fuzz Introspector" |
| Harness / FuzzEngine | 自研生成 + libFuzzer 作引擎 | `automation/harness_gen.py:1-20`；`harness_validity.py:1-21`；`fuzz/engines/native_campaign.py` | "harness 生成/验收自研，执行交给 libFuzzer" |
| Container / Replay | 自研 adapter | `sandbox/`；`verification/project_replay.py` | "隔离执行与重放是自研 adapter" |
| 覆盖反馈（图未单列） | **有据借鉴** | Fuzz Introspector（`coverage_layers.py:1-14`）、seclab-taskflows（`coverage_plateau.py:1-13`）、ClusterFuzz（`crash_signature.py:1-22`） | "编排层消费这三条已落地机制，但机制本身在执行/验证层" |
| Benchmark Adapters（三基准） | 接口复刻 | `benchmark/course_exam_runner.py:1339`；`course_autonomous.py:77-78` | "接口是按官方 schema/任务命名对齐的，不是算法借鉴" |
| LLM Providers（BaseLM/结构化输出） | 自研抽象 + 各 provider | `llm/base.py:1`；`llm/openai_compatible.py`；`llm/ollama_local.py`；架构测试 `test_dependency_rules.py:106-124` | "统一抽象自研，agent 层禁止直连厂商 SDK；但 harness_gen 有一处历史旁路" |

---

## 6. 如果评委问"这套编排借鉴了哪些前沿项目"，最诚实的回答

建议按这个顺序说，每句都能落到代码：

1. **"编排的执行框架是 LangGraph，这个不避讳。"** 我们用的是它的 `StateGraph` 节点、条件边和有界循环；但 LangGraph 的 checkpointer 没有用，任务恢复是我们自己按"检查点身份 + 证据"做的（`core/checkpoint.py`、`core/orchestrator.py`）。
2. **"多 agent 的组织形式沿用 LangGraph 官方 supervisor 拓扑，但 Supervisor 和 Router 是我们自己写的确定性规则。"** 不是 `langgraph-supervisor` 那个包；路由合法性、重复路由回退、步数上限都在我们自己的 `Supervisor`/`AgentRouter`/`RuntimePolicy` 里。
3. **"编排层没有'借鉴某个具体前沿系统'；真正有据的借鉴都发生在执行与验证层。"** 具体是：ClusterFuzz 的 crash_state 去重、Fuzz Introspector 的三层覆盖分离、GitHub Security Lab seclab-taskflows 的 plateau 早退——这三条有 docstring、commit 和调用者。
4. **"剩下的编排机制是自研的。"** Task 生命周期、Verification 唯一确认边界、Evidence 内容寻址、ProgramIndex、harness 生成/验收、BaseLLM 抽象，都是本项目的设计，并且有架构测试（比如"只有 verification 能写 CONFIRMED"是 `tests/architecture/test_dependency_rules.py` 强制的）。
5. **"事件总线和只读投影是通用工程模式，不是某个框架的移植。"** EventBus 是进程内 pub/sub；只读投影是"单一事实、多投影"的自定约定；仓库里没有 event sourcing / CQRS 的依赖。

一句话版：**"框架只借了 LangGraph 的图执行；拓扑借了它官方的 supervisor 模式；算法上真正能对外说的借鉴是 ClusterFuzz、Fuzz Introspector、seclab-taskflows 三条，其余是自研。"**

---

## 7. 不能说的话（一被追问就会露）

| 不能说的表述 | 为什么站不住 |
|---|---|
| "我们用 LangGraph 的 supervisor 包 / langgraph-supervisor 多 agent 框架" | `pyproject.toml` 没有该依赖，`src` 没有 `create_supervisor` 导入；Supervisor 是 `supervisor.py` 里约 450 行的确定性分支 |
| "编排借鉴了 ATLANTIS / XBOW 的多 agent 架构" | 编排层（runtime/supervisor/router）里没有这两个名字；XBOW 只在 `docs/current/_research/commercial_ai_vuln_2026-10-15.md:26` 作为"bounded autonomy"的概念启示出现；ATLANTIS 只在 `fuzz/directed_fuzzer.py:1-6`（且该模块自认孤岛） |
| "实现了事件溯源（event sourcing）/ CQRS" | `EventBus` 是进程内内存字典（`core/event_bus.py:20-29`），无事件持久化、无重放；只读投影是手写路由，没有 CQRS 框架或读写分离基础设施 |
| "所有模型调用都经过统一的 ModelPort/BaseLM" | `automation/harness_gen.py:148-193` 自带 Ollama 客户端；`llm_vulnerability_agent` 读的是 `testlab` 扫描器落盘的记录，不是实时模型调用 |
| "12 个 agent 在所有运行里都会执行" | 4 个 route 是条件注册（`bootstrap.py:450-481`）；`runtime.py:592-594` 只为已注册 route 建节点；LLMVuln 还要求 `analysis_mode` 与授权位同时满足 |
| "TaskState 里有挂起状态" | `TaskStatus` 9 个值里没有 `suspended`（`contracts/task.py:33-42`）；对应语义是 `termination_code` + checkpoint `phase` |
| "LangGraph 的 checkpointer 负责断点续跑" | 全仓无 `MemorySaver`/`SqliteSaver`/`checkpointer=`；恢复由 `core/checkpoint.py` + Orchestrator 的身份校验完成 |
