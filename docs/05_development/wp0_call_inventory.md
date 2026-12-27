# WP0：冻结扩张 — 真实调用与产物清单

日期：2026-10-16。分支 `feature/0day-harness`，HEAD `dd66993`。本文件对应整改文档 `docs/current/architecture_repair_plan_2026-10-16.md` 的 WP0。范围：纯分析/文档，未改任何代码。方法：从入口文件逐跳追 import 与调用，区分"生产主链调用者"、"测试调用者"、"脚本/实验调用者"三类，不按目录名下结论。

pytest 基线（只读）：`.\.venv\Scripts\python.exe -m pytest tests/unit -q` → **1059 passed**，1 warning（Starlette anyio 弃用提示），44.01s。

---

## 1. 真实调用图（入口 → 任务生命周期）

### 1.1 正式入口只有三条

| 入口 | 形式 | 实际行为 |
|---|---|---|
| HTTP API | `python src/vulnagent/main.py` → uvicorn → `vulnagent.api.app:app` | `create_app()` 调 `build_profile_application(settings)` 装配，挂 14 个 router；`POST /tasks/{id}/run` → `orchestrator.run(task_id)` |
| CLI | `python -m vulnagent.automation`（`automation/__main__.py` → `cli.run_pipeline`） | 已重写：`build_research_application()` → `task_manager.create_task` → `orchestrator.run()` → 导出已存储上下文 |
| TestLab 批量 | `testlab/service.py:396`（经 `api/routes/testlab.py`） | 为每个授权目标 create_task → `orchestrator.run()`，复用同一任务生命周期 |

旁路（不在正式主链）：
- `benchmark/agent_run.py:151` 自建 AgentRuntime 后直接 `runtime.run(task, context)`，**绕过 Orchestrator/TaskManager/ContextRepository**，只被 `experiments/run_*.py` 调用。
- `experiments/research/run_longhaul.py` 是独立脚本，内含 ResearchLoop/Driver/ProgramMap 业务逻辑，不经任何应用装配。

### 1.2 主链 mermaid

```mermaid
flowchart TD
    CLI["python -m vulnagent.automation"] --> B["bootstrap.build_research_application"]
    HTTP["POST /tasks/{id}/run"] --> B
    LAB["TestLabService"] --> B

    B --> TM["TaskManager.create_task"]
    TM --> ORCH["Orchestrator.run(task_id)"]
    ORCH --> CREATED["CREATED -> PROFILING"]
    CREATED --> RT["AgentRuntime.run (LangGraph 循环)"]

    subgraph RT循环["AgentRuntime 路由循环"]
        SUP["Supervisor.decide"] --> AG["按路由执行 Agent"]
        AG --> SUP
    end

    RT --> P["PlannerAgent (LLM 建议)"]
    P --> SA["SourceAuditAgent / BinaryAnalysisAgent"]
    SA --> FZ["FuzzAgent"]
    FZ --> DISP["AutomationDiscoveryEngine.run"]
    subgraph discovery["research profile 的 FuzzEngine"]
        INGEST["TargetIngestor.ingest"] --> HARNESS["HarnessGenerator.generate"]
        HARNESS --> BUILD["build.sh 实构建"]
        BUILD --> EP["EpisodeRunner.run_episodes (容器内 fuzz)"]
        EP --> CRASH["crash 记录 + build_replay_job"]
    end
    DISP --> CAND["CANDIDATE + Evidence"]
    CAND --> VER["VerificationAgent"]
    VER --> PRV["ProjectReplayVerifier.verify"]
    subgraph replay["独立重放"]
        RV["ReplayVerifier: 重现/根因/修复对照"]
    end
    PRV --> FINAL["CONFIRMED / REJECTED / UNCERTAIN"]
    FINAL --> REP["ReportAgent -> StructuredReportGenerator.generate"]
    REP --> SAVE["EvidenceRepository.save + ContextRepository.save"]
    SAVE --> DONE["COMPLETED"]
    DONE --> READ["API 读 context_repository / CLI 导出 json"]
```

### 1.3 生命周期状态机（Orchestrator 独占）

`CREATED → PROFILING → PLANNING → ANALYZING → DYNAMIC_TESTING → VERIFYING → REPORTING → COMPLETED`；任何阶段异常 → `FAILED`（`_mark_failed`）。Discovery 路由（source/binary/fuzz）只能写 `candidate`；只有 VerificationAgent 能写 `confirmed/rejected/uncertain`（runtime.py `_validate_finding_authority` 强制）。

---

## 2. 模块处理表（谁调 / 输入 / 输出 / 消费 / 失败 / 存储 + 五档）

五档定义：**正式使用**＝入口主链真实调用且产物被下一步消费；**兼容入口**＝旧调用壳，内部转发正式实现；**研究原型**＝有实现与测试但无生产主链消费者；**待接入**＝实现真实但未接进主链；**待淘汰**＝只注册/只有测试调用、或伪造产物。

### 2.1 core/ — 正式使用

| 模块 | 谁调用 | 输入 | 输出 | 谁消费 | 失败处理 | 产物存哪 | 档位 |
|---|---|---|---|---|---|---|---|
| core/orchestrator.py | API tasks.py / automation/cli.py / testlab/service.py | task_id | AnalysisContext、状态迁移事件 | API/CLI/TestLab 读取 | 异常 → `_mark_failed` FAILED + TASK_FAILED 事件 | TaskManager、EvidenceStore、ContextRepository、EventBus | 正式使用 |
| core/task_manager.py (InMemoryTaskManager) | bootstrap 装配 | Task | Task 状态 | Orchestrator、API | 终态/非 CREATED 拒绝启动 | 内存（或 sqlite 共享后端） | 正式使用 |
| core/context_store.py (ContextRepository) | Orchestrator | AnalysisContext | 持久化快照 | API reports/trace、CLI 导出 | 保存失败仅记日志 | InMemoryContextStore / SQLite | 正式使用 |
| core/event_bus.py | Orchestrator/AgentRuntime | DomainEvent | 事件流 | API trace/events 端点 | 发布失败不阻断主链 | EventBus 内存 | 正式使用 |
| core/state_manager.py | Orchestrator | (from,to) TaskStatus | 合法性 | Orchestrator | 非法迁移抛错 | — | 正式使用 |
| core/pipeline.py | AgentRuntime | (stage, agent) | AgentResult | AgentRuntime merge | stage 失败 → ModuleExecutionError | — | 正式使用 |
| core/dependencies.py (CapabilityBundle) | bootstrap | — | DI bundle | build_*_application | 缺能力抛错 | — | 正式使用 |
| core/trace_safety.py | AgentRuntime | payload | 脱敏 payload | 事件/轨迹 | 越权路由元数据被替换 | — | 正式使用 |

### 2.2 agent_runtime/ — 正式使用（含未被调度的注册项）

| 模块 | 谁调用 | 输入 | 输出 | 谁消费 | 失败处理 | 产物存哪 | 档位 |
|---|---|---|---|---|---|---|---|
| agent_runtime/runtime.py | Orchestrator | Task, AnalysisContext | RuntimeResult（termination/step_limit/fallback） | Orchestrator 写 termination 快照 | agent 异常 → force_fallback → REPORT | LangGraph state | 正式使用 |
| agent_runtime/supervisor.py | runtime | task, context, state | RouteDecision | runtime | supervisor 异常 → fallback REPORT | — | 正式使用 |
| agent_runtime/router.py | runtime | proposed route, history | 合法 RouteDecision | runtime | 非法路由回落 | — | 正式使用 |
| agent_runtime/evidence_gap.py (EvidenceGapPlanner) | bootstrap（v03-source profile 注入 supervisor） | task, context | PlanDecision/PlannedAction | Supervisor.decide | 未注入时走固定顺序 | — | 正式使用 |
| agent_runtime/compaction.py / output_guard.py / policies.py / state.py | runtime | messages / result / policy | 压缩后 messages / 截断记录 | runtime | — | runtime_metadata | 正式使用 |
| agent_runtime/tool_registry.py | bootstrap（build_tool_registry） | ToolSpec 列表 | 注册表 | **无运行时调度者**：ToolEnabledAgent 无任何子类，agent 全部由构造注入能力 | validate_tool_registry 缺项抛错 | — | 正式使用（仅作校验契约） |
| agent_runtime/research_tools.py（17 个 research.* 工具） | 仅 bootstrap 在 `experimental_tools=True` 时注册（mock/v03-source profile） | 纯函数入参 | dict | **无 agent 调用 invoke_tool** | — | — | 研究原型 |
| agent_runtime/transcendence_tools.py（22 个工具） | 同上；多数 adapter 显式 `mock=True`（LibFuzzerAdapter/DeepSeekAdapter/HarnessCompiler） | dict | dict（标 simulated） | **无 agent 调用** | — | — | 研究原型 |
| agent_runtime/fanout.py / feedback.py / ensemble.py / agent_pool.py | 仅 `__init__.py` 导出 | — | — | runtime.py 未 import | — | — | 待淘汰 |

### 2.3 automation/ — 主链适配器（发现侧）

| 模块 | 谁调用 | 输入 | 输出 | 谁消费 | 失败处理 | 产物存哪 | 档位 |
|---|---|---|---|---|---|---|---|
| automation/discovery.py (AutomationDiscoveryEngine) | bootstrap 注入为 research profile 的 fuzz_engine；FuzzAgent.run 调用 | FuzzRequest | FuzzResult（evidence + crash_candidates + stages） | FuzzAgent 转 CANDIDATE | 异常 → record failure + finished(failed=True) | workspace/runs/<run_id>（ingest/harness/build/episodes.json） | 正式使用 |
| automation/target_ingest.py (TargetIngestor) | discovery | target_path | TargetSpec + CallSiteRegistry | discovery | 不可 ingest → 异常上抛 | workspace 内 src 快照 | 正式使用 |
| automation/harness_gen.py (HarnessGenerator) | discovery | TargetSpec + LLM client | harness_c/build.sh/build_cov.sh/build_fixed.sh/dict | discovery 写盘 | 模型不可用 → 退化模板 | workspace/harness/ | 正式使用 |
| automation/episode_runner.py (EpisodeRunner) | discovery | runner, binary, budgets | EpisodeReport（rounds/crashes/plateau） | discovery 转 crash_candidates | 容器失败 → 异常；plateau 循环内实时停止 | workspace/rounds/*.log | 正式使用 |
| automation/cli.py | `python -m vulnagent.automation` | argparse | 导出 json + conclusion.md | 用户/API 同读 | FAILED → exit 3 | --out 目录 | 正式使用 |
| automation/crash_verify.py | 仅 automation/__init__ 再导出 | legacy bool | deferred UNCERTAIN | 无生产消费者 | 转发 project_replay.deferred_legacy_verdict | — | 兼容入口 |

### 2.4 research/ — 体量最大，主链只消费少数

| 模块 | 谁调用 | 输入 | 输出 | 谁消费 | 失败处理 | 产物存哪 | 档位 |
|---|---|---|---|---|---|---|---|
| research/target_ref.py (TargetRef/CallSiteRegistry) | automation/target_ingest | — | 调用点身份 | discovery/harness | — | — | 正式使用 |
| research/coverage_plateau.py | automation/episode_runner | observations | plateau.stop/reason | episode_runner 实时停止 | 历史不足 → insufficient_history | — | 正式使用 |
| research/reachable_gap.py | automation/episode_runner | reachable, observed | gap/classify | episode_report | — | — | 正式使用 |
| research/program_model.py (ProgramMap) | research 内部 + fuzz/directed_fuzzer | — | 符号/调用图 | research 纯函数 | — | — | 待接入 |
| research/loop_executor.py (run_research_loop/run_auto_loop) | research_tools（未接线）+ experiments/scripts + 测试 | ProgramMap, fuzz_runner | LoopOutput(candidates/evidence) | **无正式主链消费者** | fuzz_runner 缺 → unavailable | — | 研究原型 |
| research/research_pipeline.py (run_research_pipeline) | 仅 tests/unit | ProgramMap, covered | ResearchReport | **无生产调用者** | — | — | 研究原型 |
| research/driver.py / loop.py / reflexion_loop.py | research 内部 + experiments | — | 第二套循环 | 无主链消费者 | — | — | 研究原型 |
| research/report_builder.py / report_pack.py | research_tools + 测试 | LoopOutput | 报告投影 | 无主链消费者 | — | — | 研究原型 |
| research/ 其余 ~60 文件（coverage_*/crash_*/variant_*/hypothesis_* 等） | 仅被 research_tools 注册（未接线）或测试/实验脚本 | 纯函数 | dict/对象 | 无主链消费者 | — | — | 研究原型 |

### 2.5 verification/ — 独立复核边界

| 模块 | 谁调用 | 输入 | 输出 | 谁消费 | 失败处理 | 产物存哪 | 档位 |
|---|---|---|---|---|---|---|---|
| verification/replay_verifier.py (ReplayVerifier) | project_replay / replay_backed | candidate + replay context | VerificationResult（重现/根因/修复对照） | VerificationAgent | 缺固定版/编译失败 → 不确认 | artifacts/independent_verify | 正式使用 |
| verification/project_replay.py (ProjectReplayVerifier) | bootstrap 注入为 research profile verifier | candidate | VerificationResult | VerificationAgent | 委托 ReplayVerifier | 同上 | 正式使用 |
| verification/replay_backed_verifier.py / evidence_verifier.py | bootstrap v03-source profile | candidate | VerificationResult | VerificationAgent | base-only 证据 → UNCERTAIN | artifacts | 正式使用 |
| verification/replay_job.py / replay_job_builder.py | automation/discovery | run/task/vuln/input/signature | ReplayJob | replay_verifier | — | candidate.metadata.replay_context | 正式使用 |
| verification/crash_signature.py | automation/episode_runner | log_text | root_cause_key | episode_report | 无法归因 → unattributed | — | 正式使用 |
| verification/verifier.py (MockVerifier) | mock profile | candidate | mock result | mock agent | — | — | 兼容入口 |
| verification/candidate_adapter.py / poc_executor.py / fp_gate.py / patch_generator.py / llm_judge.py / rca_agent.py | 仅 transcendence_tools（未调度）或 loop_executor（原型） | — | — | 无主链消费者 | — | — | 研究原型 |

### 2.6 report/ llm/ — 正式使用

| 模块 | 谁调用 | 输入 | 输出 | 谁消费 | 失败处理 | 产物存哪 | 档位 |
|---|---|---|---|---|---|---|---|
| report/generator.py (StructuredReportGenerator) | bootstrap；ReportAgent | ReportRequest(task/findings/evidence/verifications) | ReportResult | API reports 端点、CLI 导出 | 无 report → Orchestrator 判失败 | context.reports | 正式使用 |
| report/html.py / pdf.py | api/routes/reports.py | report.content | HTML/PDF | 前端 ReportView | PDF OSError → 503 | 临时目录 | 正式使用 |
| llm/router.py (LLMRouter) | bootstrap | settings | BaseLLM | agents/planner | provider 缺 → 配置错 | — | 正式使用 |
| llm/base.py / openai_compatible.py / ollama_local.py / mock.py | bootstrap | — | BaseLLM 实现 | agents | — | — | 正式使用 |
| llm/effort.py | planner_agent | reasoning_effort | 档位 | planner | — | — | 正式使用 |
| llm/budget.py / research_budget.py / debate_panel.py / input_script_generator.py | 仅 settings 字段 / transcendence_tools | — | — | 无主链消费者 | — | — | 研究原型 |

### 2.7 harness/ execution/ experiments/ runtime/ — 待接入 / 待淘汰

| 模块 | 谁调用 | 输入 | 输出 | 谁消费 | 失败处理 | 产物存哪 | 档位 |
|---|---|---|---|---|---|---|---|
| harness/（kernel/backend/session/workspace/process/watchdog/clang_coverage/libfuzzer_cov/run_manifest/aci/audit/images/snapshot/experiment） | experiments/research 脚本、artifacts/<longhaul>/workspace 手写分析脚本、tools/runners.py、research/patch_contrast(lazy) | 容器/进程/覆盖 | 覆盖 gap set、日志解析 | 无主链消费者 | — | artifacts workspace | 待接入 |
| execution/controlled_executor.py | fuzz/engine.py（v03-source ControlledFuzzEngine）+ verification/poc_executor | 命令/资源限制 | ControlledResult | v03-source fuzz；research profile 不经过 | — | — | 待接入 |
| experiments/（repo-root ~40 脚本 + seeds） | 命令行手工 / 课程实验 | — | 实验产物 | 人 | — | artifacts | 研究原型 |
| experiments/research/run_longhaul.py | 手工 | — | 含 ResearchLoop/Driver/ProgramMap 业务逻辑 | 无应用装配 | — | — | 研究原型 |
| runtime/longhaul_runner.py (LonghaulRunner) | 仅 tests/unit/test_longhaul_runner | n_runs | RunResult/LonghaulReport | **无生产调用者**；缺 callback 时伪造对照/实验统计 | — | — | 待淘汰 |
| runtime/distributed_scheduler.py | 仅 transcendence_tools（未调度） | targets | tasks | 无主链消费者 | — | — | 待淘汰 |

### 2.8 其余旁支（一次性记录）

| 模块 | 档位 | 说明 |
|---|---|---|
| agents/blind_discovery_agent.py | 研究原型 | 仅 benchmark/agent_run.py + 测试使用，不在 bootstrap agent registry |
| intake/（workflow/profile/loader/validator/hashing） | 待接入 | 仅 experiments/run_external_scanners.py、scripts/、测试使用；bootstrap 未装配 |
| tools/（angr/codeql/ghidra/frida/adapter 等） | 待接入 | 无主链消费者 |
| benchmark/（agent_run/evaluator/exploitgym_* 等） | 研究原型 | 仅 experiments 脚本调用；agent_run 绕过 Orchestrator |
| storage/（sqlite/memory）evidence/store.py | 正式使用 | bootstrap 共享后端 |
| api/（14 个 router） | 正式使用 | create_app 装配，读同一 ContextRepository |

---

## 3. 断点对照（整改文档第 2 节点名的 7 处）

| 断点 | WP0 现状 | 结论 |
|---|---|---|
| automation/cli.py 另起 verdict | 已重写：create_task → orchestrator.run → 导出已存储上下文；仍自写 verdict.json/conclusion.md 投影（WP1/WP7 应收敛为正式报告投影，不再另算状态） | 主链已接，投影待收 |
| episode_runner 事后算 plateau | 已修：`should_stop_on_plateau(observations)` 在循环内实时调用，stop 立即终止该 budget 序列；plateau_stop/reason/flat_rounds 写入 EpisodeReport | 已闭合 |
| crash_verify 独立判定 | 已改为兼容壳：`decide_verdict` 转发 `project_replay.deferred_legacy_verdict`（恒 UNCERTAIN），无独立确认逻辑 | 已闭合 |
| run_longhaul.py 业务逻辑 | 仍在 experiments/research/，未提取为正式能力；脚本只被手工调用 | 待 WP3/WP6 提取 |
| research_pipeline 第二 pipeline | 仅测试调用，无生产消费者 | 维持兼容，不新增主链职责 |
| longhaul_runner 伪造统计 | 无生产调用者，仅测试；缺 callback 仍会产出固定对照/实验值 | 已移出生产宣传，列待淘汰 |
| ToolRegistry 未执行条目 | research_tools 17 个 + transcendence_tools 22 个仅在 mock/v03-source profile 注册；research profile `experimental_tools=False` 不注册；且 ToolEnabledAgent 无子类，运行时无 agent 调 invoke_tool | 注册≠执行，见第 4 节 |

---

## 4. "只注册了名字不算支持"清单

以下条目在注册表/导出里存在，但正式 Runtime 不会因注册而执行，且无 agent 调用：

1. `research.coverage_profile / reachability_classify / cluster_crashes / analyze_root_cause / build_variant_query / extract_call_sites / build_entry_map / build_experiment_spec / build_run_identity / verify_identity / validate_container_mounts / assess_readiness / verify_evidence_refs / generate_hypotheses / run_auto_loop / patch_contrast / build_report`（17 个，research_tools.py）。
2. `analysis.taint_track / semantic_query / api_kb_lookup`、`research.entrypoint_coverage / symbolic_explore / precise_distance / patch_extract / variant_generate / variant_verify`、`fuzz.libfuzzer_run / learned_mutate / multi_engine_allocate / harness_compile / harness_smoke / harness_repair`、`llm.generate / debate / threat_intel`、`verification.poc_execute / fp_gate / patch_generate`、`runtime.distributed_dispatch / stats_compare`（22 个，transcendence_tools.py；其中 fuzz.libfuzzer_run、llm.generate、fuzz.harness_compile 显式 `mock=True` 返回 simulated）。
3. `runtime.longhaul_runner`（LonghaulRunner）——只在测试里实例化。
4. `agent_runtime.fanout / feedback / ensemble / agent_pool`——仅 `__init__.py` 导出，runtime.py 未 import。
5. `research.run_auto_loop`——adapter 内未注入 fuzz_runner 时返回 unavailable，无生产调用者注入真实 runner。

---

## 5. 退出默认工具清单（回答不全者）

下列拟保留能力在"谁调/输入/输出/消费/失败/存储"六问答不全，WP0 起退出默认工具/能力宣传清单：

- `runtime/longhaul_runner.py`（无生产消费者；伪造统计）
- `research/research_pipeline.py`（无生产消费者）
- `research/loop_executor.py`（无正式主链消费者；仅测试/实验脚本）
- `research/driver.py / loop.py / reflexion_loop.py`（第二套循环控制者）
- `research/report_builder.py / report_pack.py`（报告投影，无主链消费者）
- `agent_runtime/research_tools.py` 17 工具、`transcendence_tools.py` 22 工具（运行时无调度者）
- `runtime/distributed_scheduler.py`（无主链消费者）
- `harness/` 整模块（无主链消费者；仅实验/手写分析脚本）
- `experiments/research/run_longhaul.py`（脚本业务逻辑未提取）
- `intake/`（未接 bootstrap）
- `tools/` 各 adapter（未接主链）

---

## 6. 分阶段迁移列表（按 WP1–WP7）

| WP | 目标 | WP0 起点动作 |
|---|---|---|
| WP1 CLI/API 接回同一任务与报告 | CLI 已 create_task+orchestrator.run；verdict.json/conclusion.md 仍是自投影 | 把 CLI 导出收敛为正式 ContextRepository 报告的投影，不再自写 stages.verify 状态；API 与 CLI 读同一 task_id |
| WP2 统一程序理解与入口地图 | target_ref/CallSiteRegistry 已被 target_ingest 使用；ProgramMap 未进主链 | 在正式任务只建一次 ProgramMap/CallSite registry；harness 入口、假设操作点、实验目标、验证位置引用同一 TargetRef |
| WP3 单一正式研究回合控制者 | driver/loop/reflexion_loop/loop_executor/run_longhaul 各自拥有完整循环 | 选一个正式回合控制者；其余退为可调用能力；连续三轮可追溯行动依据/观测/下一步消费 |
| WP4 统一构建/执行/覆盖/预算 | episode_runner 已实时 plateau；build.sh 已先于回合执行 | 缺二进制不进入正常回合；构建失败不运行；资源终止不确认；覆盖 count=0 不进 observed；总预算上界可检查 |
| WP5 统一发现产物与独立验证 | discovery 已输出 CANDIDATE+Evidence+ReplayJob；ReplayVerifier 独立重放 | `missing_evidence_ids=[]`；修复版缺失/编译失败不确认；输入/源码换版可检测 |
| WP6 合并反馈/语料/统计 | coverage_plateau/reachable_gap 已在 episode_runner；longhaul_runner 伪造统计待淘汰 | 同一 run 重算输入数/覆盖/失败/成本；回填决策标 backfill；语料按哈希去重 |
| WP7 统一报告/前端/课程材料 | report.html/pdf 已是同一 ReportResult 投影；acceptance overview 仍实时计算旧分组 | 页面/API/CLI 同一案例状态一致；旧数字标日期与来源；每个数字可回版本与运行记录 |

---

## 7. 本文件未做的事

- 未跑课程测试集、Benchmark、真实 Docker/模型/开源目标长程 Fuzz（按用户安排继续暂缓）。
- 未删除/移动任何模块；未改代码。
- 未把 mock/v03-source profile 的注册工具算作"已支持能力"。
