# VulnAgent 现状审计报告：面向 0day 漏洞发现能力

> 审计日期：2026-10-12　审计方式：逐模块实读源码（src/vulnagent/，Python 3.13），结论均附 文件:行号。
> 视角：**这套系统现在离"自主发现 0day"还有多远**，而非课程交付合规性。

---

## 0. 一句话结论

系统已经具备**完整、严谨、可复现的"证据管线 + 多智能体编排 + 独立验证"骨架**，且在课程靶场（nltk）和自研样本上证明了闭环；但**发现侧（静态深度、fuzz 结构感知、LLM 语义挖掘、二进制漏洞定位）距离真正的 0day-capable 有本质差距**——QuickJS 盲测 TP=0/FN=1（连已知漏洞都没产出候选）就是最诚实的证据。

---

## 1. 模块清单表

| 模块 | 关键文件 | 关键类与接口 | 现状能力 | 成熟度 | 距 0day-capable 的短板 |
| --- | --- | --- | --- | --- | --- |
| contracts/ | task.py, vulnerability.py, evidence.py, agent.py, events.py, verification.py, fuzz.py, candidate.py | Task, Target, AgentMessage, VulnerabilityCandidate, VulnerabilityStatus, Evidence(+16 种 EvidenceType), DomainEvent, VerificationResult, FusedCandidate | 冻结 Schema 完整、Pydantic v2、含跨引擎融合 DTO | ★★★★★ | 无实质短板；fused candidate 的自动合并在运行时未见真正消费方 |
| agent_runtime/ | runtime.py, supervisor.py, router.py, policies.py, evidence_gap.py, tool_registry.py, output_guard.py, compaction.py | AgentRuntime(LangGraph StateGraph), Supervisor, AgentRouter, RuntimePolicy, EvidenceGapPlanner, ToolRegistry, OutputGuard | 有界循环、结构化路由、确定性回退、gap-planner 驱动、输出守卫、上下文压缩、finding 写入权强制校验，全部真实存在且被测试 | ★★★★☆ | 编排层很强，但编排的是"弱发现引擎"；gap planner 只会在已有候选上打转，不会主动扩大攻击面 |
| agents/ | base.py, planner_agent.py, source_audit_agent.py, binary_analysis_agent.py, fuzz_agent.py, verification_agent.py, reviewer_agent.py, report_agent.py, code_audit_agent.py, blind_discovery_agent.py | BaseAgent, PlannerAgent, SourceAuditAgent, BinaryAnalysisAgent, FuzzAgent, VerificationAgent, ReviewerAgent, ReportAgent, CodeAuditAgent, BlindDiscoveryAgent, AgentRegistry | 14 个文件、10 类 Agent，全部依赖注入、经 PipelineStage 执行 | ★★★☆☆ | Agent 是"薄编排层"，发现智能不在 Agent 而在 analyzer；LLM 只参与 plan/code-audit，不做主动假设生成 |
| analyzers/source/audit/ | auditor.py, rules.py, authz.py, native_auditor.py, context_slice.py | SourceAuditor, PythonAuditor, NativeCodeAuditor, AuthorizationAnalyzer | Python：过程内污点 + 项目级函数摘要 + guard 屏障 + Flask/BaseHTTPRequestHandler 入口识别；C/C++/Go：Tree-sitter IR 上的过程内污点 + CFG BFS 路径；authz 三态判定 | ★★★☆☆ | **无跨过程污点、无别名/指针分析、无路径敏感**；native 自述"macros, aliases, pointer targets and dynamic dispatch may be incomplete"；规则是手写模板（5 类 Python + 8 类 native），覆盖面窄 |
| analyzers/source/parser/ | native_parser.py, native_models.py, languages.py | NativeSourceParser | 真实 Tree-sitter(c/cpp/go 本地 wheel)，语句级 CFG、call/assign/condition/index/pointer_deref/array_decl 事实提取，AST 截断 6000 节点 | ★★★★☆ | 只产事实不做分析；无类型系统、无调用图跨函数连通 |
| analyzers/binary/ | reverse/_pe.py, _elf.py, _reader.py, _callsite.py, protection.py, obfuscation/analyzer.py, reverse/adapters.py, reverse/workflow.py, restoration/*, deobfuscation/*, symbol/fusion.py | Reader/ParseLimits, parse_pe, ProtectionClassifier, ObfuscationAnalyzer, Radare2/UPX adapter | 手写 PE32/PE32+/ELF 结构解析（32MB 上限、全边界校验）、import/export 目录、节熵、8 种壳家族启发式打分、radare2/UPX 授权门控调用、Frida/WinDbg snapshot provider 声明 | ★★★☆☆ | **无反编译级语义分析**（radare2 pseudocode 只做人读注释）；callsite 解码有 Capstone 但不做二进制污点；加壳检测是节名/字符串匹配级 |
| fuzz/ | engine.py, libfuzzer.py, mutation.py, guidance.py, executor.py, triage.py | ControlledFuzzEngine, RealLibFuzzerEngine, MutationEngine, RiskGuidedMutationPlanner | 双引擎：自研轻引擎（4 变异策略、auth 门控、crash 指纹 sha256）+ 真实 libFuzzer/ASan 引擎（cov/corp 解析、独立重放、修复版对照、8.4 字段留痕） | ★★★☆☆ | 自研引擎**无覆盖反馈、无语料进化**（coverage 只是执行签名代理，engine.py:270-276）；libFuzzer 引擎**不编译、不生成 harness**，只跑预编译 binary；无结构感知字典/种子 |
| verification/ | evidence_verifier.py, independence.py, dedup.py, severity.py | EvidenceVerifier(layered-v1), EvidenceIndependenceEvaluator | 三层判定 observed_fault / root_cause_supported(≥2 独立证据+位置) / security_impact_supported；model-only 根因直接 REJECTED；内存故障类 CWE 白名单限制确认路径 | ★★★★★ | 逻辑严谨且有消融实验背书；短板是"只能判已有候选"，不产生新发现 |
| evidence/ | collector.py, graph.py, store.py | EvidenceCollector, EvidenceGraph, EvidenceStore | 证据收集/依赖图/存储，配合 Evidence Repository port | ★★★☆☆ | 服务于管线，非独立发现力 |
| llm/ | base.py, mock.py, openai_compatible.py, ollama_local.py, router.py, budget.py, effort.py, untrusted_input.py | BaseLLM, MockLLM, OpenAICompatibleLLM, LLMRouter, BudgetedLLM, ReasoningEffort | 统一抽象 + httpx 厂商适配（DeepSeek/GLM/Kimi 配置齐全）+ 成本计量 + 速率 pacing | ★★★★☆ | 基建真实但**默认 mock**；发现引擎本身不调 LLM，LLM 不进发现主回路 |
| sandbox/ | manager.py, backends/windows_job.py, backends/subprocess_backend.py, policy.py, compiler.py | SandboxManager, WindowsJobBackend, SubprocessBackend, SandboxPolicy | Windows 走 Job Object（进程树+内存/时间限额），POSIX 走 subprocess；显式声明不隔离网络/文件系统（windows_job.py:1-6） | ★★★☆☆ | **无 Docker/无真正隔离**；AGENTS.md 要求的"Docker 重置/基线/候选/后置"在 Windows 路径上未实现 |
| execution/ | controlled_executor.py | ControlledExecutor | fuzz 单次受控执行（超时、stdin 注入、crash 判定） | ★★★☆☆ | 薄封装 |
| testlab/ | llm_vuln_scanner.py, service.py | LLMVulnScanner | 本地 Ollama 提示注入/系统提示泄漏探针（canary 合成 Disclosure） | ★★★☆☆ | 针对 LLM 本身的安全实验台，与二进制 0day 发现无关 |
| dynamic_validation/ | engine.py, generator.py, probe.py, models.py | ControlledRobustnessEngine, BoundaryCaseGenerator | loopback API 边界用例、fail-closed、sandbox attestation+reset | ★★★☆☆ | 只测本地 HTTP 服务健壮性，不是漏洞挖掘 |
| poc/ | service.py | ControlledPocGenerationService | **只做证据回放脚本**（校验 sha256、回放源码行检查），明确不生成武器化 exploit（service.py:1-7） | ★★★☆☆ | 符合课程安全边界，但离"自动 PoC 验证 0day"差一整个 harness 生成层 |
| adapters/ | bandit/adapter.py, semgrep/adapter.py, normalize.py | BanditAdapter, SemgrepAdapter | 外部静态工具边界适配，未安装时 fail-closed 报 not_run | ★★★☆☆ | 存在但非自研核心 |
| knowledge/ | cwe.py | CWE 知识库 | CWE 元数据 | ★★☆☆☆ | 轻量 |
| benchmark/ | exploitgym_*.py, wasm3_*.py, course_vulngym.py, evaluator.py, leakage*.py, trigger_generator.py | ExploitGymAdapter, Wasm3Build/GT/PoC, CourseVulnGym(隔离校验), Evaluator, LeakGuard | 评测框架完整：GT 隔离、泄漏防护、四组消融、确定性回放 | ★★★★☆ | 是目前最成熟的"诚实度"资产 |
| intake/acceptance/review/report/storage/prompts/ | loader.py/workflow.py, smoke.py/batches.py, dossier.py/triage.py, generator.py/html.py/pdf.py, memory.py/sqlite.py, *.txt | TargetLoader, AcceptanceSmoke, ReviewDossier, ReportGenerator(+PDF), StorageRepository | 从靶标接收到报告导出的完整周边 | ★★★☆☆ | 报告/评测成熟；storage 默认 memory（.env.example:7） |

---

## 2. 冻结 Schema 字段清单（实读核对）

### 2.1 Task / Target（contracts/task.py）
- `Task`（task.py:33-40）：`task_id, target, status, created_at, updated_at, error, metadata`
- `TaskStatus`（task.py:14-23）：created / profiling / planning / analyzing / dynamic_testing / verifying / reporting / completed / failed
- `Target`（task.py:25-31）：`target_id, path, target_type, language, file_format, metadata`
- `TargetType`（task.py:8-12）：source / binary / project / archive

### 2.2 AgentMessage（contracts/agent.py:30-38）
- 字段：`message_id, task_id, sender, receiver, message_type, payload, evidence_ids, created_at`
- 注意：**实际时间戳字段名是 `created_at`**（AGENTS.md 写的是 timestamp），且没有单独 `timestamp`。
- `AgentMessageType`（agent.py:13-28）：task / plan / request_analysis / analysis_result / vulnerability_candidate / request_verification / verification_result / fuzz_request / fuzz_result / evidence_update / review_request / review_result / report_request / report_result / error（15 种）
- `AgentResult`（agent.py:40-49）：agent_name, success, messages, findings, evidence, verifications, reports, artifacts, error
- `AnalysisContext`（agent.py:51-59）：task + 上述各列表 + metadata

### 2.3 VulnerabilityCandidate（contracts/vulnerability.py:22-38）
- 字段：`vulnerability_id, task_id, title, vulnerability_type, cwe_id, description, target_id, location, source_agent, source_type, producer, confidence, severity, evidence_ids, status, metadata`
- `VulnerabilityStatus`（vulnerability.py:7-12）：candidate / verifying / confirmed / rejected / uncertain
- `VulnerabilityLocation`（vulnerability.py:14-20）：file_path, function_name, line_start, line_end, binary_address, module_name

### 2.4 Evidence（contracts/evidence.py:27-37）
- 字段：`evidence_id, task_id, evidence_type, source, description, artifact_path, data, reliability[0,1], created_by, created_at`
- `EvidenceType`（evidence.py:8-25，共 16 种）：source_location, code_snippet, call_path, data_flow, taint_path, binary_address, disassembly, cfg_path, fuzz_input, coverage, crash_log, stack_trace, sanitizer_output, runtime_trace, tool_result, model_reasoning_summary, verification_result

### 2.5 DomainEvent（contracts/events.py:23-28）
- 字段：`event_type, task_id, producer, payload, timestamp`
- `EventType`（events.py:8-21）：task_started, agent_started, agent_finished, candidate_created, verification_started, vulnerability_confirmed, vulnerability_rejected, evidence_added, report_generated, task_failed, agent_routed, agent_retry, review_completed

### 2.6 其它冻结件
- `VerificationContext / VerificationResult / VulnerabilityVerifier`（verification.py:8-23）
- `FuzzRequest / FuzzResult / FuzzEngine`（fuzz.py:7-25，关键：`authorized: bool = False` 默认关）
- `CandidateFingerprint / FusedCandidate`（candidate.py:16-49，V0.5 跨引擎融合 DTO）

---

## 3. agent_runtime 机制核实表（全部实读确认存在）

| 机制 | 实现位置 | 核实结果 |
| --- | --- | --- |
| LangGraph 状态图 | runtime.py:7,141,391-411 | 真实：StateGraph(RuntimeState)，单 supervisor 节点 + 每 Agent 一个节点，条件边回 supervisor |
| RuntimePolicy 有界循环 | policies.py:7-23 | max_agent_steps=15、max_route_repeats=2、max_analysis_retries=1、可见文本 4000 字符、压缩阈值 24 条/保留 8 条、fanout 并发 4/深度 3 |
| 结构化路由 + 确定性回退 | router.py:44-138 | 超步数→fallback；同一路由重复≥2 次→fallback；最后一步强制留给 report；最终 fallback REPORT→FINISH |
| Supervisor | supervisor.py:40-100 | 按 target_type 路由；保护壳二进制→restoration→deobfuscation；软件候选→code_audit；gap planner 驱动 source 跟进；授权 fuzz 即使无静态候选也放行（supervisor.py:86-94） |
| EvidenceGapPlanner | evidence_gap.py:148-369 | 8 种 gap 分类 + 7 种 PlannedAction，每个 action 带 budget/permission/expected_evidence/failure_fallback（evidence_gap.py:109-145）；纯函数、无副作用 |
| 分析重试硬上限 | runtime.py:252-270 | 即使注入自定义 Supervisor 也无法超过 max_analysis_retries，超限强制转 reviewer |
| ToolRegistry | tool_registry.py:101-251 | 逻辑名（source.parse 风格）注册、必须 async、批量原子注册、ACI 风格紧凑反馈、错误带 recovery hint |
| Finding 写入权强制 | runtime.py:560-578 | 发现类 Agent 产出的 finding 若 status≠candidate 直接抛错；verification 只允许 confirmed/rejected/uncertain；其它 Agent 写 findings 直接抛错 |
| 输出守卫 | runtime.py:548-558 → output_guard.py | 仅约束 discovery 路由的可见自由文本（截断留痕），结构化结果不动 |
| 上下文压缩 | runtime.py:524-534 → compaction.py | 超阈值后旧消息压成指针式摘要，context.messages 同步替换 |
| Trace 安全 | runtime.py:434,631-655 | 所有 message payload 过 ensure_public_trace_payload；route reason 限长 256 且禁止换行 |

---

## 4. fuzz 双引擎机制核实

### 4.1 ControlledFuzzEngine（fuzz/engine.py:21-315）
- 授权门控：`request.authorized=False` 默认拒绝（engine.py:52-61）
- 种子：从 metadata.seed_dir 加载，单文件 ≤1MB（engine.py:396-398）
- 变异策略：仅 4 种通用策略 bit_flip / byte_replace / byte_delete / byte_insert（mutation.py:24-49），**无 Coverage 反馈**
- 引导变异：RiskGuidedMutationPlanner 按 CWE 类别注入惰性标记 token（guidance.py:32-44，刻意不含真实 shell/SQL payload），预算对半切引导/随机（engine.py:331-342）
- Crash 指纹：`sha256(returncode + ":" + stderr[:4096])`（engine.py:406-421）
- **"覆盖"指标 = 唯一执行签名数/执行次数**（engine.py:270-276），名字叫 coverage_kind="execution_signature_proxy"——**不是真实代码覆盖，无语料进化闭环**

### 4.2 RealLibFuzzerEngine（fuzz/libfuzzer.py:124-369）
- 只接受**已编译好的** libFuzzer binary（libfuzzer.py:149-160），**自身不编译、不生成 harness**
- 经 SandboxManager 执行（libfuzzer.py:207-210）；解析 runs/cov/corp/ASan 类型/stack_hash（libfuzzer.py:34-46,71-121）
- 崩溃后：独立重放 1 次 + 修复版同输入对照（still_crashes/clean/nonzero_exit/fix_binary_missing）（libfuzzer.py:265-298）
- 留痕 8.4 字段：compile_command_hash/engine_version/seed/corpus_hash/runs/coverage/crash_input_sha256/sanitizer_kind/stack_hash/replay_count/fixed_outcome
- Windows 证据：处理了控制台中文路径乱码导致 artifact 路径失真的回退（libfuzzer.py:245-259）——**说明该引擎在 Windows 上真实跑过**

### 4.3 真实跑通记录
- QuickJS（2023-12-09 快照）：4 harness × 20 分钟并行，累计 **404,000 次迭代、0 崩溃**（docs/07_review/quickjs_baseline_ubsan_review.md:21-31）
- 项目自判零崩溃原因：表面入口 + 引擎成熟 + **缺结构感知**（无 JS 字典、无真实脚本种子、无 builtin 定向 harness）（同文档:33-50）

---

## 5. LLM 闭环是否存在——明确结论

**存在，但不在漏洞发现主回路里。**

- 抽象与基建是真的：BaseLLM（llm/base.py:87-96）、OpenAICompatibleLLM（llm/openai_compatible.py:24，httpx + 速率 pacing + reasoning_effort 字段）、OllamaLocal、LLMRouter（默认 provider 就是 mock，llm/router.py:15）、BudgetedLLM 计量、ReasoningEffort 分级。
- 真实调用点（grep 全仓核实）：
  - PlannerAgent：规划（planner_agent.py:144），但 `if self.llm is None` 有确定性兜底（planner_agent.py:105）
  - CodeAuditAgent：对**已有候选**做语义复审（code_audit_agent.py:247），prompt 来自 configs/prompts/code_audit_agent_zh.txt
  - 二进制反混淆注释（analyzers/binary/deobfuscation/semantic.py:45）——只产注释，不改写
  - benchmark/trigger_generator.py:142、testlab/llm_vuln_scanner.py:437——评测与 LLM 安全实验台
- **发现引擎本身（Python auditor、native auditor、authz、fuzz、EvidenceVerifier）全程确定性，零 LLM**。
- 默认配置 `LLM_PROVIDER=mock`（.env.example:9）。
- 即：**没有"LLM 从零读源码/二进制、自主提出新漏洞假设"这一环**。LLM 在系统里是规划助手和复审书记员，不是猎手。

---

## 6. 战绩证据路径表（仓库内可查）

| 战绩 | 证据路径 | 核对结果 |
| --- | --- | --- |
| 课程 nltk 已知案例命中（CVE-2026-33231 未授权 Shutdown 端点） | artifacts/experiments/course-vulngym-run1/；台账 docs/07_review/course_claim_ledger.md:49-59 | 目录存在；动态 oracle CONFIRMED、entry recall=100%（matched entry-00319）；15 条无关候选被独立验证排除 |
| 9 个自研 authz 样本 9/9 | benchmarks/course_authz_samples/s01–s09 + labels.json；tests/source_audit/test_authz_analyzer.py；消融 artifacts/experiments/course-authz-ablation/ | 9 样本目录与标签实读存在；消融：无控制依赖 TP=0/FN=6 → 加控制依赖后 TP=6/FP=0/FN=0（ledger:74） |
| QuickJS 盲测 TP=0/FP=0/FN=1 | artifacts/experiments/exploitgym-blind/metrics.json | 实读：run eg-blind-opaque-001，case CVE-2023-48183，**n_candidates=0、raw_crashes=0**——系统连候选都没产出 |
| QuickJS 修正轨对照 | artifacts/experiments/exploitgym-blind-v2/metrics_v2.json | TP=0/FP=1/FN=1（ledger:45，并列保留防合成成绩） |
| wasm3 故障线索 | docs/05_development/VulnAgent_P2_wasm3线索审清评估_2026-09-27.md；experiments/run_wasm3_blind.py、gen_wasm3_poc.py | 台账定性 **valid_but_novelty_unknown**（ledger:47）：精确根因/交叉复现/判重均不充分，**只报线索不宣称 0day** |
| 独立验证消融 | artifacts/experiments/course-verify-ablation/ablation_summary.json | 直接报告候选精度 0.0625 → 加独立验证后 1.000（ledger:75） |
| 测试基线 | ledger:85 | 1045 passed, 2 skipped（2026-10-12，待全量复跑确认） |

---

## 7. "保留 / 改造 / 新增 / 废弃"建议

### 保留（已验证扎实，不要动）
1. contracts 冻结 Schema 与 Evidence-first 原则。
2. agent_runtime 全套有界机制（Router 步数上限、重试上限、finding 写入权校验、输出守卫、trace 安全）。
3. EvidenceVerifier layered-v1 三层判定与 model-only REJECTED 守卫。
4. benchmark 评测框架（GT 隔离、leak guard、四组消融、诚实台账 course_claim_ledger.md）。
5. RealLibFuzzerEngine 的留痕与修复版对照协议（8.4 字段）。

### 改造（方向对但深度不够）
1. **Python 静态分析器**：从"单遍项目级函数摘要"升级为真正的跨过程调用图 + 跨函数污点；引入路径敏感（sanitizer 集合传播）。
2. **native_auditor**：补别名/指针算术/函数指针解析（当前自述 incomplete）；接入调用图让污点跨函数。
3. **ControlledFuzzEngine**：把"执行签名代理"换成真实覆盖反馈（哪怕是简单的覆盖率文件解析），做语料进化（新覆盖输入回灌 corpus）。
4. **SandboxManager**：Windows Job Object 显式不隔离网络/文件系统（windows_job.py:1-6）——要么补 Docker/WSL2 后端，要么在文档里把"动态验证只允许 loopback+教学目标"写死，别假装沙箱。
5. **CodeAuditAgent**：目前只复审已有候选；把它从"复审"前置成"对高危模块主动发问"。

### 新增（当前完全没有的 0day 关键能力）
1. **结构感知 fuzz**：语言级输入生成器（JS/AST、JSON、wasm 模块结构），字典 + 真实种子语料 + builtin 定向 harness——QuickJS 复盘文档自己点名的第一优先级。
2. **自动 harness/攻击面提取**：从静态候选（entry_point + sink）自动生成 libFuzzer harness 并编译跑 ASan——当前 RealLibFuzzerEngine 要求人工预编译 binary，闭环断在这里。
3. **LLM 主动发现回路**：让 LLM 基于上下文切片（已有 ContextSlicer）对**未标注代码**提出假设候选，再走 deterministic verifier——把现在的"LLM 复审"扩展成"LLM 假设生成器"，且输出仍受 OutputGuard 与 verifier 约束。
4. **二进制侧漏洞语义分析**：在已有 PE/ELF/strings/imports/Capstone callsite 之上，补基于反编译 IR 的危险 API 调用点可达性分析（radare2 结果目前只做人读注释）。
5. **PoC 自动验证层**：在受控边界内，从崩溃输入自动生成最小复现 + 修复版 diff 对照（libFuzzer 引擎已有一半，缺 harness 生成）。

### 废弃 / 降级
1. `coverage = unique_signatures/executions` 这个伪覆盖指标——留着会误导后续决策，建议改名 coverage_proxy 并在报告中单独标注。
2. testlab/llm_vuln_scanner 与二进制 0day 主线无关，定位为独立课程实验即可，别计入漏洞发现能力。
3. protection.py 里 8 个教学壳家族之外全报 unknown_protector——对真实目标价值有限，别在课程报告里把它当加壳检测能力宣传。

---

## 8. 当前离"自主发现 0day"最关键的 5 个缺口（代码事实支撑）

1. **静态分析无跨过程/别名/路径敏感能力**
   Python 侧只有过程内污点 + 单遍函数摘要；C/C++/Go 侧 native_auditor.py 自述 "macros, aliases, pointer targets and dynamic dispatch may be incomplete"。后果实测：QuickJS（纯 C 项目）盲测 `n_candidates=0`（artifacts/experiments/exploitgym-blind/metrics.json:31,35），连已知 CVE 都没产出候选。

2. **Fuzz 没有结构感知与覆盖进化闭环**
   ControlledFuzzEngine 的 coverage 只是"唯一执行签名/执行次数"（engine.py:270-276），4 种字节级随机变异，无语料回灌；RealLibFuzzerEngine 只跑人工预编译 binary、不生成 harness。实测 QuickJS 40.4 万次迭代 0 崩溃（quickjs_baseline_ubsan_review.md:31），项目自判死因就是"缺 JS 字典/种子/定向 harness"。

3. **LLM 不在发现主回路**
   默认 `LLM_PROVIDER=mock`（.env.example:9）；唯一的 LLM 发现侧调用是 CodeAuditAgent 对已有候选复审（code_audit_agent.py:200,247）。没有任何 Agent 用 LLM 从零读未标注代码、自主提出新假设——多智能体的"智能"目前主要写在 deterministic 规则里。

4. **二进制侧只有"地图"没有"瞄准镜"**
   PE/ELF 解析、imports、熵、壳分类是真的（_pe.py 全目录解析、protection.py 八家族打分），但 callsite 之后没有二进制污点/数据流；radare2 pseudocode 仅作人读注释（analyzers/binary/logic/analyzer.py:173 自述 best-effort）。二进制目标实际上产不出带证据链的候选。

5. **从"候选"到"动态复现"之间断了一截**
   EvidenceVerifier 再严谨也只能判定已有候选；poc/service.py 明确只做证据回放、不做 exploit（service.py:1-7）；harness 自动生成、攻击面自动提取、崩溃自动最小化这三层都没有。gap planner 会喊 "bounded_fuzz"（evidence_gap.py:131-137），但 fuzz 拿到候选后只能喂 8 个惰性标记字节——静态发现→动态证实的闭环在最需要咬人的地方最软。
