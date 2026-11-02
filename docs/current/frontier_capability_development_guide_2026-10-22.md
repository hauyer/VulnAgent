# VulnAgent 面向前沿能力的闭环开发规范

更新：2026-11-01（版本 2.3）

用途：作为后续工程设计、代码实施、实验比较和交付审核的统一开发文档。本文规定目标架构、实现顺序和验收证据；不把计划写成已完成功能。实现状态以[项目现状](status.md)和带身份的真实运行产物为准。

范围：仅面向本人或实验室明确授权的软件目标和隔离实验环境，当前重点是源码分析、C/C++ 文件解析器及内存安全问题。沿用仓库 `AGENTS.md` 中的执行边界：优先复用本地源码、依赖、模型和 Docker 镜像；本文件不授权下载、安装、拉取镜像或运行未批准的课程任务。此前已测案例按运行台账标记为 consumed，默认排除出新发现性评估；如需验证新主链接入或回归问题，可按第 5 节执行有界受控复测，绑定原身份和 parent run，且不计作新鲜样本。

## 1. 目标与“对齐前沿”的定义

不要把“能力不小于前沿”理解成一次性复制完整商业产品或大型 fuzz 集群。成熟系统依赖多年积累、专用算力、海量目标和持续运维；在没有同范围实验的情况下，不能声称总体能力超过它们。本项目应先定义一个能验证、能复现的窄范围目标：

> 对授权的 C/C++ 文件解析器，VulnAgent 能比固定基线更有效地定位未覆盖的高价值调用路径，自动提出并验证 Harness 或输入策略改动；能依据实际覆盖、构建、崩溃和预算观测调整下一轮；并将候选送入独立重放与根因复核，最后生成完整、可回查的报告。

第一阶段的“前沿对齐”指在**选定目标、相同源码版本、相同构建、硬件和预算**下，达到以下可量化能力，而不是宣称覆盖所有安全研究系统：

1. 研究任务可从一个正式入口端到端运行；所有阶段共享同一 Task、身份、预算和证据仓库。
2. 程序理解结果能指向具体入口、调用点、数据约束及未命中路径；未知信息保留为 unknown。
3. Agent 的关键决定改变真实 Harness、种子、目标或预算，且决定可由输入证据解释。
4. Harness / 输入策略的修改经构建、smoke 和同预算配对运行；无收益或有回归时自动回退。
5. crash 可去重、最小化、重复重放，能区分目标故障、Harness 故障、环境错误和不确定状态。
6. 确认结论来自 Verification 的独立证据，不由发现模型、Reviewer、报告或任务完成状态越权生成。
7. 每项实验可按代码、目标、构建、Harness、语料、执行器与预算身份复现或明确拒绝恢复。

前沿系统的可借鉴核心是闭环，不是某一个模型或框架：OSS-Fuzz 的 LLM Harness 工作流从静态分析挑选未充分覆盖的函数，生成 / 修改 Harness，再以构建、覆盖和崩溃反馈决定质量；ClusterFuzz 将执行、崩溃去重、最小化、复现和回归验证作为连续流水线；FuzzBench 使用多次试验和统计方法比较 Fuzzer；Codex Security 则展示了项目威胁模型、真实上下文、沙箱验证和修复复核的工作方式。[OSS-Fuzz LLM target generation](https://google.github.io/oss-fuzz/research/llms/target_generation/)、[ClusterFuzz](https://google.github.io/clusterfuzz/)、[FuzzBench report methodology](https://google.github.io/fuzzbench/reference/report/)、[Codex Security](https://openai.com/index/codex-security-now-in-research-preview/)

## 2. 当前基线与需要继续补的能力

当前代码已有正式应用装配根 `src/vulnagent/bootstrap.py`、共享 `ApplicationServices`、Task 生命周期、AgentRuntime、Discovery、Fuzz、Verification、Reviewer 和 Report。2026-10-22 的主链修复已增强稳定 callsite ID、目标切换、实验预算、语料配对隔离、crash unknown、部分结果保全和报告终止原因；182 项相关工程回归通过。该证据说明部分工程链路已改善，**不等于真实目标上覆盖提升、不等于漏洞发现能力已达前沿，也不等于课程通过**。对应证据见[项目现状](status.md)与[严格审核跟进记录](../07_review/strict_project_audit_2026-10-22.md)。

当前应优先处理的能力缺口：

| 缺口 | 当前边界 | 目标证据 |
|---|---|---|
| Harness 改进闭环 | 已接入正式 Discovery 与 Task；候选构建、smoke、同初始语料/种子/时限配对运行和源码函数覆盖比较都有合成组合验证。尚无真实目标收益、多随机种子统计或跨顺序复测。 | 同一 Task 内有版本化 Harness、候选补丁与构建身份、覆盖差值、成本和接受/回退原因；真实效果另绑定授权 run 身份。 |
| 跨 Task 经验 | 已实现共享 Evidence 仓库中的精确身份负向 Harness 记忆；来源身份不完整时不复用。覆盖面目前仅限“同候选、同语料与执行身份下未增加目标函数覆盖”。 | 可回查的经验条目；身份不匹配时拒绝复用；复用后能解释它改变了什么决策。正向事实和格式语义记忆仍待开发。 |
| 格式语义 | 对归档结构约束、对象生命周期和长度 / 偏移不变量的建模仍有限，部分 recipe 依赖外部声明。 | 结构化约束引用源码位置和适用条件；无法确定时标 unknown，不生成伪精确输入。 |
| 观察驱动 | 配对改进后的覆盖事实已回流，合成 Task 中下一步从 Harness 改进切到种子/定向探测；无新 Observation 的跳过动作只记录一次，不重复计为假设证据。2026-10-25 起，主模型可在已接线 FUZZ、配对 PROBE_SEED 和诚实停止之间为开放 lead 选动作，且该动作进入同一 TurnLoop 与预算门。真实目标上的收益、重复实验及对不同 lead 的动作区分仍待验证。 | 连续 Observation → Decision → Experiment → Observation 记录，且执行端参数与决策一致；不可执行分支有明确终止原因。 |
| 性能与统计比较 | 单次运行不能说明算法改进。 | 同一实验协议下的配对运行、分布、效应量与置信区间。课程集/Benchmark 按当前授权和具体任务范围运行，已消费样本默认排除。 |

### 2.1 2026-10-26 证据更新：当前最需要修的不是推理档位

本节新增事实只说明特定入口、特定工作区和特定运行；不能外推成所有任务的永久状态。

1. 正式 `build_research_application` 已装配 `ModelPolicy/ModelGateway`，Discovery 按 `ModelPurpose` 对 `hypothesis_rank`、`action_select`、本地 `fact_extract` 和条件触发的 `critic` 选择角色、reasoning effort、输出上限、timeout 与数据策略；路由和降级 Evidence 进入共享 Task。旧记录中“按调用点分散、Discovery 直接使用 `max`”的判断已被 2026-10-26 WP0-C 实现取代，详见[项目现状 WP0-C](status.md#2026-10-26-wp0-c按-purpose-路由与推理预算合成闭环验收)。边界仍需明确：泛用 `LLMRouter` 的 T1/T2/T3 标签只由 `research.driver.ResearchDriver` 原型消费，正式 Discovery 使用 purpose/role policy；T2 standard role 尚无正式消费者，不应为满足 tier 标签而增设空路由。`turn_controller.py` 仍是无生产调用者的原型。[bootstrap.py](../../src/vulnagent/bootstrap.py)、[policy.py](../../src/vulnagent/llm/policy.py)、[router.py](../../src/vulnagent/llm/router.py)
2. 全局 `llm_reasoning_effort` 默认 `off` 仍用于部分通用 Agent 调用；正式 Discovery 已改用按 purpose 的配置：`hypothesis_rank/action_select` 默认 `high`，`critic` 默认 `low`，`fact_extract` 默认 `off`，并根据 Provider 声明的 capability 降级；`max` 在配对评测前被配置拒绝。Planner 仍遵循通用 effort 设置。因此当前状态是“研究 purpose 有统一边界，非研究 Agent 保留独立通用设置”，不能再概括为 Discovery 按 Provider 类型自行选择 `max/high`。[settings.py](../../src/vulnagent/settings.py)、[planner_agent.py](../../src/vulnagent/agents/planner_agent.py)、[policy.py](../../src/vulnagent/llm/policy.py)
3. 2026-10-26 VulnGym 十项运行是公开源码快照上的**定位评测**：0/10 Advisory、0/24 入口，3,900 条候选定位；23 次模型请求中 10 次成功、13 次分别以 `RemoteProtocolError` 或 `ConnectError` 失败；另有一个源码快照获取失败。16/24 个入口触及 200 条候选上限，成功模型 picks 中没有一条同时正确配对入口端点和危险操作端点。该结果证明本次定位链路的有效命中和模型调用稳定性都不足；它没有运行目标、没有 Fuzz、没有漏洞重放，不能代表完整研究主链的结果。[本轮摘要](../../artifacts/course_exam/2026-10-26-vulngym-real-ten-pro-r1/selected_ten_summary.md)
4. 这次评测追踪只保存静态排序前 8 个文件，而实际提示会对 hint-tier 文件重新排序后取前 6 个；因此现有的 11/24、8/24、5/24 统计只是排序质量证据，**不是模型最终看到文件的召回率**。文档和程序不得把这类数字写成实际上下文覆盖率。每次调用必须记录最终 prompt context manifest。
5. 本次十项及其 24 条入口已在测试台账中使用；除非用户明确要求回归对照，不得在后续自主发现运行中重复。新策略应在新的、此前未测的授权案例上验证。对同一新案例做一次预先定义的 baseline/candidate 配对比较可以作为该案例首次实验设计，但完成后同样登记为已使用。

因此，近期主要工程问题应分开处理：**模型传输和任务失败恢复、最终上下文可审计、入口/危险操作关系定位、候选精确率、辅助模型实际作用，以及从正式任务入口到 Verification/Report 的端到端证明。** 提高推理强度或候选数不能代替这些工作。

### R16：模型辅助 lead 动作选择（已完成正式入口实战，仍需基线对比）

正式 `Discovery` 在确定性 TurnPolicy 选出 `FUZZ` 或 `PROBE_SEED` 后，可为仍开放且未测为不可达的 lead 调用注入的主 `BaseLLM`。模型输入包含 Observation、任务预算、当前 lead 和仅通过当前 source snapshot / 稳定 callsite / 路径包含性 / 文件 SHA-256 校验的有限源码上下文。输出 schema 将选项限制为本轮可执行的同 build fuzz、既有配对种子探测或 `stop_unknown`；`stop_unknown` 保留 unknown，不 refute 假设。Fuzz 能力未接线时会从 allowed actions 移除；每个 lead 与 Observation round 的模型种子探测最多一次。模型输出解析失败经一次有界重试后回退到确定性策略动作。

这一改动扩展的是现有回合的动作选择，不增加 Agent、Orchestrator、Runner、LLM client 或确认边界。所选动作随后通过 `run_research_turns` 的原有预算门、`probe_seed` / fuzz Adapter、Observation 聚合和 Evidence 路径。正式 Discovery 合成组合回归验证了模型读取哈希匹配的源码片段并实际启动配对 seed probe；随后 R16 在本机已有 libarchive 上完成正式入口实战，固定目标 commit、已有镜像 digest、本地 Qwen7B 与 DeepSeek `deepseek-flash`。DeepSeek 根据开放的 `archive_entry_clear` lead 实际启动了 900 秒同 build 定向 fuzz，下一回合选择 `stop_unknown`；没有产生 crash 或候选，Task 以 `no_signal` 完成。运行身份、账本和报告链接见[项目现状 R16 记录](status.md#2026-10-25-r16-有界模型动作决策接入正式研究回合)。这证明模型选择已影响真实执行路径，不证明比固定策略更有效；仍需相同 build、语料和预算下与确定性动作策略做配对、多随机种子比较。

R16 还发现报告可能落后于最后一次动态测量：定向 fuzz 后产生 corpus ID `4c8554677d864209` 的覆盖快照，但当轮旧报告仍指向定向前的 `64f0e85123f759fe`。Discovery 现保留初始快照为独立 Evidence，并将收尾时最新 `CoverageLayers` 写入报告消费的 `coverage_layers` Evidence；正式 Discovery 回归验证最终报告 coverage block 引用最新 corpus identity。历史 R16 报告未改写，修复后的真实容器实战需在后续运行中再确认。报告只保留实际可证实的覆盖/unknown 状态，不从 no-crash 推出安全结论。

### R17：身份绑定的函数级模型上下文（工程接入完成，策略收益待对照）

OSS-Fuzz 的 LLM 目标生成研究会把项目特定信息提供给模型，并以是否正确编译、是否出现目标外/驱动误报崩溃和新增覆盖衡量目标质量；其文档也指出函数签名、实现、相关结构与用法是可继续丰富的上下文。[官方设计说明](https://github.com/google/oss-fuzz/blob/master/docs/research/target_generation.md) 2026 年 FuzzingBrain V2 预印本则提出 control-flow-based Suspicious Point 和分层函数分析来平衡定位粒度与上下文长度。[论文](https://arxiv.org/abs/2605.21779) 这些工作说明上下文应围绕真实程序事实构造，并由执行结果验证；并不表示本项目已经复现其方法或结果。

本轮复用 `ProgramMap` 中已解析的函数符号范围，将其作为研究内部 `ProgramIndex.function_ranges` 传给 R16 决策上下文。只有调用点与函数位于同一文件、函数名唯一匹配、函数行范围包含调用点、符号与文件哈希一致且 parser 标记完整时，才附加函数源码；最多 64 行、每行 240 字符，超长范围围绕调用点截断。无法验证时继续使用原有调用点附近片段，明确标出函数上下文不可用，不把解析缺失伪装为没有前置条件。

验证包含真实 Discovery 组合回归：模型提示消费到旧 17 行片段之外的守卫条件；同时覆盖函数 hash 失配和长函数截断。**62 项关联回归通过**。还没有真实 DeepSeek 的新旧提示配对试验，因此目前只能确认正式路径接线和证据边界正确。下一步在固定目标、build、语料和预算下记录模型选择差异、动作执行、最终覆盖与运行成本，再决定是否保留更长上下文。多轮性能结论应按 [FuzzBench 报告方法](https://github.com/google/fuzzbench/blob/master/docs/reference/report.md) 汇总多个 trial 的分布、置信区间和效应量，单次 R16 运行不能证明策略改进。

真实 R17 任务已尝试，Task `task-3b3513c6-7c3f-4d17-b180-bf2639578737` / run `74d4e296d6824a46bd84` 完成了源码索引与 DeepSeek/Qwen 预执行方向排序；创建容器时 Docker Desktop 返回 HTTP 500。用户明确授权后已通过 UAC 启动 Docker Desktop Windows 服务，但 Docker Desktop 重启命令报告意外退出；WSL 不能挂载 `D:\DockerData\docker_data.vhdx`（`E_ACCESSDENIED`），所以没有进入目标构建/fuzz，不能把这次运行计作 R17 的实战决策验证。未修改 VHDX 或其权限。报告和原始运行事实保存在[本轮任务产物](../../artifacts/research_runs/libarchive-deepseek-practice-2026-10-25-r17-function-context/conclusion.md)。此外，Runtime 对可识别的 Docker 多行错误现在仅写入安全类别码，避免 Task 终止原因错误地显示为 Supervisor 路由异常；精确执行器诊断仍由正式报告保留，并有单测覆盖。本机服务启动授权的具体边界已记入 [AGENTS.md](../../AGENTS.md)。

## 3. 架构约束：所有能力必须回到同一主链

后续开发遵循仓库 `AGENTS.md`。核心路径保持：

```text
CLI / API
  → bootstrap.py 装配 ApplicationServices
  → TaskManager / Orchestrator
  → AgentRuntime / Pipeline
  → Planner / FuzzAgent / Discovery 与已有 Protocol Adapter
  → Observation、Evidence、Context 回流
  → VerificationAgent → ReviewerAgent → ReportAgent
  → 同一 Task、Evidence Repository、报告读取入口
```

新增能力按这个顺序落地：

1. **找生产者和消费者。** 写明现有阶段何时调用，输入来自哪项证据，结果由谁读取。
2. **先定公共契约。** 跨模块使用 `contracts/` 中 DTO / Protocol；实现集中在现有 `research/`、`automation/`、`harness/`、`execution/` 或 `verification/` Adapter。
3. **从 bootstrap 注入。** 注册或实例化本身不算接入；在正式研究任务中必须有真实调用路径。
4. **回流结构化结果。** Observation、Harness 版本、构建、预算、执行输出和错误分类都关联 run/task/target 身份，并可回查 Evidence。
5. **明确失败语义。** 工具缺失、超时、解析失败、覆盖不可用、崩溃枚举失败分别表示；unknown 不可转成零或成功。
6. **组合验收正式入口。** 至少证明 CLI/API → Task → 能力调用 → 结果回流 → 后续阶段消费 → 报告读取。单测只证明内部行为。

禁止为此建立第二套 Orchestrator、Task 状态、报告、存储、LLM 客户端或漏洞确认路径。`Pipeline` 仍只执行阶段并聚合结果；`AgentRuntime` 做路由；`Orchestrator` 管 Task；只有 Verification 可确认或拒绝 Candidate。

### 3.1 前沿项目调研与本项目的设计取舍

公开资料能够核对的是产品/论文披露的架构和实验方法，不能据此假设它们内部完整 Prompt、私有模型推理文本或未公开运行实现。

| 参考系统 | 公开可核对的工程做法 | 本项目应采用的原则 | 不应照搬的部分 |
|---|---|---|---|
| Google Project Zero **Naptime** | 为代码导航、实体引用查询、精确程序状态检查和调试提供专用工具；Reporter 以结构化结果请求 Controller 验证成功条件；模型与执行后端可替换。报告还指出，不同假设用多条独立、可验证的轨迹探索，比在一条轨迹中塞入多个并行假设更有效。[Project Naptime](https://projectzero.google/2024/06/project-naptime.html) | 让模型选择下一步，但把可达性、构建、覆盖、crash 与验证交给确定性工具；把开放假设隔离并绑定独立实验身份。 | 不从示例轨迹推断其私有思维链，也不把单次 benchmark 提升倍数直接当成 VulnAgent 可实现的收益。 |
| Google **Big Sleep** | 从 Naptime 的研究环境发展而来，公开案例强调在已有修复线索或变体范围内开展更聚焦的分析；同时提醒模型辅助与目标专用 Fuzzer 是互补路径。[From Naptime to Big Sleep](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html) | 先把范围收窄到已证明的入口、危险操作、未覆盖调用点和明确假设；系统要支持“有依据的局部深入”，不把开放式全仓猜测当默认路线。 | 不把针对已知修复或变体的成功结果等同于零日开放发现能力。 |
| Google **PageBreak**（2026） | 按漏洞类别使用确定性 validator 触发和观察真实运行结果；validator 暂不支持的候选保留为后续扫描种子或工具缺口，不作为已验证报告。[PageBreak](https://blog.google/security/agentic-hacks-real-proofs-inside-googles-pagebreak-project/) | 把模型候选与验证结果隔离；未验证候选能继续驱动工具改进，但不能投影成确认漏洞。Validator 是独立、可重复执行的环境 Adapter。 | 不以“近零误报”等公司自述口号替代本项目自己的盲测和独立复核数据。 |
| OpenAI **Aardvark / Codex Security** | 公开流程先形成全仓威胁模型，再结合变更与全仓上下文分析，随后在隔离环境尝试触发，修复后重新扫描。[Aardvark](https://openai.com/index/introducing-aardvark/)；产品更新见[Codex Security](https://openai.com/index/codex-security-now-in-research-preview/) | 目标模型应能取得全仓上下文，但需通过索引和证据查询逐步加载；触发条件与修复对照必须回到真实受控环境。 | 不把全仓模型分析当作静态事实；必须用源码版本、调用图和执行证据校验。 |
| Anthropic **多 Agent Research** 与 2026 年架构指南 | Research 采用 orchestrator-worker、独立上下文和并行搜索，适合可拆分的宽度型任务；后续指南则建议仅在上下文膨胀、真实并行或工具/指令冲突时保留子 Agent，否则比较单循环加工具/技能。其公开经验也强调共享端到端 eval、路由准确率、结果交接损耗和延迟。[Multi-agent research system](https://www.anthropic.com/engineering/multi-agent-research-system)、[When to fold subagents](https://claude.com/ko/resources/articles/building-agents-when-to-fold-subagents-into-your-main-agent-loop) | VulnAgent 以现有有界主循环为中心；只在独立假设可并行验证或需要独立黑盒复核时分出工作单元，所有结果使用同一 evidence schema。 | 不按组织图拆 Agent，不用多个模型互相转发摘要来替代共享事实；不为了“多智能体”新建第二生命周期。 |
| **CyberGym-E2E** | 把真实漏洞从发现、PoC 生成到补丁生成放进同一评价范围，指出仅测某一局部环节不足以证明端到端能力。[CyberGym-E2E](https://arxiv.org/abs/2606.04460) | 项目指标覆盖从程序理解、候选、复现到独立验证和报告；阶段指标保留用于定位瓶颈，但最终能力以链路闭合衡量。 | 不把结构化定位数据集得分和动态漏洞发现/课程 PoC 成绩混成一个数字。 |

**由调研得到的架构结论：** 本项目不需要推翻 Task/Orchestrator、搬迁到另一套 Agent 框架或增加一批角色。需要把现有 `ProgramIndex/Observation/ExperimentSpec/Evidence/Verification` 底座，与可恢复的模型调用、精确上下文记录、候选关系验证和端到端评测真正连起来。

### 3.2 目标系统架构：一个任务循环，多个可替换能力

下图是目标态，不代表现有每条箭头都已实现。阶段必须由实际调用、结构化输入输出和下游消费来证明。

```mermaid
flowchart TD
    A[CLI / API / UI] --> B[bootstrap / ApplicationServices]
    B --> C[Task / 授权 / 总预算 / RunIdentity]
    C --> D[Orchestrator / 有界 AgentRuntime]
    D --> E[目标快照 / ProgramMap / CallSite]
    E --> F[假设登记与证据查询]
    F --> G[Model Gateway: task routing + provider adapter]
    G --> H[结构化计划 / 备选假设 / 一项可证伪实验]
    H --> I[Schema + Evidence + Authorization + Budget gates]
    I --> J[Harness / Build / Episode / Fuzz adapters]
    J --> K[原始日志 / coverage / crash / 错误 Observation]
    K --> L[统一 Evidence / Context / Memory]
    L --> F
    K --> M[Candidate + ReplayJob]
    M --> N[独立 VerificationAgent / ReplayVerifier]
    N --> O[Reviewer / Report / 同一事实源投影]
    O --> A
```

**关键状态流：**

```text
Hypothesis + supporting Evidence
  → Decision（选择一个已接线动作，含失败和停止条件）
  → ExperimentSpec（稳定 callsite、源码/构建/输入身份、权限与预算）
  → Runner 实际执行该规格
  → Observation（原始产物 + 规范化事实 + 可用性状态）
  → 下一轮读取并消费该 Observation，更新假设/预算/动作
  → Candidate（仅发现端候选，引用真实 Evidence）
  → 独立 ReplayJob / Verification
  → CONFIRMED / REJECTED / UNCERTAIN 与原因
  → Report 从同一 Task、Context、Evidence 投影
```

每轮必须保存 `requested_action` 和 Runner 实际收到的 `actual_action`；两者身份或参数不一致时，Observation 不得归因到原假设。异步执行则使用唯一 `operation_id`、lease、取消信号和幂等收敛规则；并行工作使用独立工作目录、临时目录、语料副本与 run ID。不能让两个 worker 写入同一可变语料或 checkpoint。

### 3.3 模型调用契约与能力适配

模型适配的权威位置是 `llm/` 及其装配边界，不在 Agent、Benchmark runner、Discovery 或新实验脚本里复制厂商 HTTP 客户端。第一阶段采用内部 DTO / Protocol，不扩大公共 `Task`、`Evidence`、`Candidate` 契约；若确需跨模块公共字段，再按 `AGENTS.md` 的 schema 兼容要求版本化。

建议内部请求至少表达以下信息：

| 字段 | 语义 | 校验/缺失行为 |
|---|---|---|
| `call_id`、`task_id`、`run_id` | 把单次模型调用与一次任务、运行关联。 | 必须稳定可关联；不得将重试伪装成同一次请求而丢失尝试次数。 |
| `purpose` | 例如 `fact_extract`、`hypothesis_rank`、`critic`、`action_select`、`report_summary`。 | 用于路由、预算和评测；不以 Agent 类名硬编码 Provider。 |
| `input_refs` / `context_manifest_id` | 说明模型事实来自哪些 Evidence、源码文件、行范围或结构化观察。 | 每个引用需存在、身份匹配；没有输入证据就限制回答为不可判定。 |
| `required_capabilities` | JSON schema、reasoning effort、工具调用等要求。 | 根据 Provider capability 做适配；不支持时安全降级或拒绝调用，不默默改变语义。 |
| `deadline` / `token_budget` / `call_budget` | 单次调用上界及其 Task 预算占用。 | 不能超越 Task 总预算；重试也计入相同预算。 |
| `data_policy` | 是否允许将源码/日志发给云端 Provider、是否只能 loopback。 | 沿用任务配置和本地数据边界；缺少策略时拒绝敏感外发。 |

响应至少包含：`provider/model`、模型 capability 版本、开始/结束时间、attempt 数、请求关联 ID（可取时）、结构化结果、usage 的 `known/unknown` 状态、错误类别、降级状态以及被消费的 Evidence ID。Provider 没有回传 token 用量时，必须记录 unknown，禁止以 prompt 长度估算并冒充 API 计量。

**Provider Capability Manifest** 应按运行时检查和配置生成，不以模型名猜功能：

```text
provider_id, model_id, endpoint_kind(local/cloud),
structured_output_modes, supported_reasoning_levels,
max_input/output limits, timeout policy, usage availability,
rate-limit headers, safe retry classes, data locality
```

本地 Ollama 模型应从本机已存在的模型标签和 health check 选取，记录实际标签、量化版本、运行时和超时；模型缺失或 loopback 不可用时，按明确策略禁用本地角色或转云端（仅当任务数据策略允许）。不拉取模型，不把 `qwen2.5:7b` 这样的缺省标签当作该机一定存在的事实。

### 3.4 按任务路由与推理预算：不能全局 `max`

路由应先用确定性策略形成基线，再用评测数据决定是否需要更复杂的自适应策略。首版不要使用一个未经校准的“置信度分数”自动选模型；可观察的路由条件优先使用证据缺口、schema 失败、调用图不确定、阶段风险、局部验证结果和剩余预算。

| 任务类型 | 默认执行者 | 推理预算建议 | 结构与失败规则 |
|---|---|---|---|
| 目标身份、路径、哈希、预算计算 | 确定性代码 | 不调用 LLM | 不允许模型重写身份或授权。 |
| 日志字段/源码索引摘要 | 确定性解析器优先；本地 3B 仅辅助归纳 | `off` / `low`，短输出 | 只输出可定位事实和 unknown；无法解析保留原文 Evidence。 |
| 输入格式/函数范围摘要 | 本地 3B 或 7B，取决于量化和实测延迟 | 低至中 | 必须引用输入字段/源码范围；不得判漏洞。 |
| 假设排序/上下文缺口检查 | 本地 7B 独立 Critic，必要时云端 Reasoner | 低/中；只有冲突或高不确定性才升高 | Critic 只给缺证据、反例和方向；主循环决定是否消费。 |
| 高影响的实验选择 | 配置的主 Reasoner（例如 DeepSeek） | 默认中；只有任务难度、失败代价和当前不确定性有依据时升到 high/max | 限定可执行动作枚举；schema 校验、稳定 ID 和预算门缺一不可。 |
| PoC 重放、崩溃身份、根因条件 | Runner / Sanitizer / 独立 Verifier | 模型不能替代测量 | 模型可辅助解释栈，但最终状态只能由 Verification 输出。 |
| 报告与案例摘要 | 事实模板 + 可选轻量模型润色 | 低/关闭 | 只消费正式 Context/Evidence，禁止重新计算确认状态或案例数。 |

推理等级应该由**任务路由策略**调用，而不是被 Provider 名称散落在 Discovery 的 if/else。`off/low/medium/high/max` 是策略意图；Adapter 需把意图映射到 Provider 实际支持参数。若模型不支持某档，记录 `unsupported_capability`，采用已批准的近似档位或确定性降级，并在 RunIdentity/决策轨迹中说明。推理预算还须受时间和输出 Token 上限共同约束；长推理不能挤占独立重放、最终 coverage export 或清理的必要预算。

**建议的路由伪代码：**

```python
request = ModelRequest(
    purpose="action_select",
    input_refs=validated_evidence_refs,
    required_capabilities={"json_schema": ACTION_DECISION_SCHEMA},
    budget=task_budget.remaining_for("reasoning"),
)
route = policy.resolve(request, provider_capabilities, task_data_policy)
response = model_gateway.invoke(route, request)
decision = schema_validate(response)
validate_all_references(decision, request.input_refs)
authorize_action(decision.action, task_scope)
reserve_action_budget(decision.action, task_budget)
```

这段伪代码说明边界和顺序，不要求新增框架；优先把它映射到已有 `BaseLLM`、`LLMRouter`、Discovery 注入及 Task 预算端口。

### 3.5 本地 3B/7B 辅助大模型的正确职责

目标是让本地模型**减少上下文噪声、发现主模型遗漏、提高主模型决策的信息质量**，不是再造一套并行研究 Agent。三个模型共享同一结构化 Evidence 事实，但不共享任意自由文本堆叠。辅助模型返回建议，不直接改 Task 状态、候选状态、授权或执行参数。

**推荐职责：**

1. **3B：低成本事实提取。** 将运行日志和静态结构转换为固定字段，例如异常类别、调用函数、长度来源、未命中的边界检查、coverage 状态。采用 deterministic parser 能准确得到的字段不送模型。
2. **7B：定向独立审查。** 输入当前一个 Hypothesis、有限源码切片和对应 Observation，返回 `missing_evidence_refs`、`counterexample_refs`、`alternative_explanation`、`discriminating_experiment`。要求引用已提供的证据 ID/行范围；不知道时返回空列表或 unknown。
3. **主模型：动作决策。** 消费事实摘要、Critic 建议和原始 Evidence 引用，选择一个当前可执行动作并说明简短依据。主模型必须能在辅助模型 unavailable、结构错误或返回无效引用时继续走确定性策略。
4. **Verifier：独立机器/执行边界。** 检查构建、运行、崩溃、根因和修复对照；不能把 7B 的“复核意见”计为独立验证。

**调用门控：** 不在每一轮无条件调用 3B + 7B + 云模型。仅在当前 Decision 缺少能区分实验的事实、候选之间证据冲突、上下文过大需要压缩，或变更成本高到值得做独立 Critic 时，调用辅助模型。低价值轮次用代码/记忆命中，不消耗模型 Token。每次新增模型必须对“主模型 alone”和“主模型 + helper”做相同输入与预算的配对比较；如果质量没有提升且没有减少时延/错误率，保持关闭。

**必须阻断的情况：**

- 辅助结果引用不存在、过期或身份不匹配的 Evidence / CallSite。
- 辅助模型输出漏洞确认、未授权动作、换目标、超出 `ExperimentSpec` 的 Runner 参数。
- helper 请求失败后把空响应解释成“没有风险/没有反例”。
- helper 成本和耗时未进入 Task 预算、run manifest 或统计。
- 同一个完整源码/日志上下文无选择地复制给多模型，造成额外延迟、数据外发和 token 消耗。

### 3.6 运行轨迹、审计内容与“思维链”边界

模型厂商未公开的私有思维链不能从公开案例中可靠还原，本项目也不应保存私有逐 token 推理。要达到强可解释性，采用**结构化决策轨迹**，记录能复核执行与结论的业务事实：

```json
{
  "decision_id": "...",
  "purpose": "action_select",
  "input_evidence_ids": ["..."],
  "context_manifest_id": "...",
  "hypothesis_id": "...",
  "available_actions": ["..."],
  "selected_action": "...",
  "rationale_summary": "只引用已有事实的短摘要",
  "uncertainties": ["..."],
  "expected_observation": ["..."],
  "falsification_condition": ["..."],
  "provider_model_effort": "...",
  "attempt_count": 1,
  "fallback_status": "none"
}
```

应额外记录工具的规范输入、实际返回状态、产物 Evidence ID、耗时、预算差额和下轮 `next_uses`。如日志可能包含密钥、个人数据、私有源码或敏感漏洞细节，应按 DataPolicy 留本机，日志默认记录哈希/路径/脱敏类别；禁止把凭证和未授权内容发送到云端或外部追踪平台。模型调用的 prompt 正文不是默认遥测字段；用 `prompt_template_version`、context manifest、输入摘要 hash 和所需回查的受控 Evidence 还原它的事实来源。

轨迹是否合格的判断标准不是“有没有很长的 thought”，而是：**能否解释模型看到了什么、实际选了什么、为什么这是授权且可执行动作、执行端实际做了什么、Observation 如何改变后续决定。**

### 3.7 证据优先的上下文构造与候选定位

每次模型请求前，确定性上下文组装器输出 `ContextManifest`，至少记录：

| 字段 | 要保存的内容 |
|---|---|
| 目标身份 | repo/来源标识、固定 commit/tree hash、Task/run ID、解析版本。 |
| 文件事实 | 最终实际送入模型的仓内相对路径、SHA-256、行范围、函数/CWE/调用点 ID。 |
| 选取理由 | 入口、引用关系、AST/调用图可达、source/sink 关系、静态/动态覆盖状态、用户声明或历史记忆来源。 |
| 截断信息 | 每个文件的行/字符数、token 估算、截断窗口和被丢弃部分摘要；若模型预算迫使删减，记录被裁决掉的路径。 |
| 下游关联 | prompt template version、模型/档位、返回候选引用、最终被选 Evidence、ExperimentSpec ID。 |

禁止使用“排序前 8 名”替代“最终提示包含的文件”。提示输入由该 manifest 生成，manifest 才是唯一上下文回查依据。文件 hash 或源码快照改变时，相关缓存和 Evidence 引用失效。

对 VulnGym 类型的入口/危险操作定位，候选生成应分层而不是笛卡尔组合：

1. 入口定位器产出有证据的入口候选（函数、路由、CLI、解析器入口等）和其精确文件/行/范围。
2. 危险操作定位器独立产出敏感操作、参数/状态不变量和代码位置。
3. 调用/数据关系层以 AST 引用、模块导入、路由注册、调用图、跨函数参数关系或可信 trace 连接两端；没有连通证据时标记 `relationship=unknown`，不得把它呈现为“入口调用危险操作”的有效路径。
4. 排序器明确分开入口分、sink 分、关系分和行号精度；最终 candidate 只有通过最低关系规则的组合才能占严格候选预算。静态回退必须标为 `fallback_source`，不能与模型返回或成功模型参与混淆。
5. evaluator 对 range line、行号边界和零值采用官方语义适配；官方 benchmark 结果和自定义诊断分开输出、保留 evaluator 版本 hash，不静默修改评分标准。

本轮十项的事后摘要已指出：成功模型 picks 中入口端点命中 1 次、危险操作端点命中 3 次、两端同时命中 0 次；候选总量过大并且许多入口触及上限。后续优先改善入口/Sink 关系和精度，而不是再提高候选上限或 reasoning level。此定位仍应在新的未测案例上评估，不能重跑已消费样本。

### 3.8 统一失败分类、回退与资源恢复

所有可重试错误都必须能说明“是否可安全重试、剩余多少预算、重复是否可能产生外部副作用”。建议错误类别统一为内部枚举，最终对用户/报表输出安全类别和可回查诊断：

| 错误类 | 默认处置 | 是否重试 | 结果状态 |
|---|---|---|---|
| `rate_limited`（429） | 遵从 `Retry-After`，附加有上限的退避。 | 仅当总 deadline 和 Task 预算允许。 | 若耗尽，标 provider unavailable/degraded。 |
| `transient_transport`（连接重置、协议断开、可恢复 DNS） | 有界指数退避+随机抖动；记录每次 attempt，避免代理错误重复调用风暴。 | 只重试纯模型请求或可证明幂等的动作；预算外不重试。 | `provider_error`，不得视为“模型没有候选”。 |
| `timeout` | 停止当前等待；若后台可能仍在处理，标记结果状态不确定；取消/清理关联操作。 | 通常最多有限次；不能对目标 Runner 任意重复。 | `timeout_partial` / `unknown`。 |
| `server_error`（5xx） | 短退避；端点故障达到阈值后熔断一段时间。 | 有界重试，必要时兼容 Provider failover。 | 成功后保留 attempt 轨迹，否则 `provider_unavailable`。 |
| `auth_or_quota`（401/403/配额终止） | 脱敏报告配置缺陷；不要继续攻击失败端点。 | 不自动重试；切备用 Provider 前检查数据策略。 | `blocked_configuration` / `budget_exhausted`。 |
| `unsupported_capability` | 重新解析 capability policy；只能按显式兼容规则选择较低能力。 | 不对同一不支持参数盲目重试。 | `degraded_capability` 或拒绝决策。 |
| `invalid_structured_output` | schema 验证失败；附上允许的错误路径，而非原始敏感内容。 | 最多一次受限修复调用，然后确定性回退。 | `invalid_output` / deterministic fallback。 |
| `local_model_unavailable` | 本地健康检查失败或模型标签不存在。 | 不尝试拉取/安装；本地角色关闭并按任务策略继续。 | `helper_unavailable`，不代表无发现。 |
| `build_or_runner_failure` | 不进入正常 fuzz 统计；收集日志、清理本任务进程/容器和临时目录。 | 仅按错误类别恢复；保留先前成功 Episode。 | `environment_error` / `partial`。 |
| `coverage_unavailable` | 保留 unavailable，禁止用于排序或无收益判定。 | 若总预算允许可申请单独采集；不伪造 0。 | `coverage_unknown`。 |

Provider 层需设置 per-provider 并发上限、连接/读取超时、请求 deadline、429 限流处理、5xx/transport 有界退避、熔断与健康探测。重试次数、总额外 token、费用（可计量时）和 latency 均占 Task 预算。跨 Provider failover 只能用于声明兼容的请求；必须记录原始与备用 Provider，且不能绕过云端数据策略。任何降级都应在最终 report 中可见。

Runner 取消和 resume 需绑定稳定身份：source/build/Harness/input/corpus/executor/image digest/resources/mounts/random seed。检查点无法证明身份时拒绝 resume；用户此前已探测的方向可通过精确记忆跳过重复 pilot，但旧观测不自动替代本 Task 的必要验证或独立复核。

正式 `SubprocessDockerRunner` 必须以 `docker run --pull=never` 启动容器，确保本地镜像缺失时明确失败而不隐式下载；真实执行前还需记录本机镜像 digest，缺失时因果对照保持不合格。课程执行器不得通过其他 Adapter 绕过该本地镜像策略。

### 3.9 真正闭环的完成定义

只有同时满足以下条件，才可称一次研究运行完成“闭环”。少一个条件都应报告具体缺口，不准以“流程已结束”替代：

1. **可追踪的任务准入：** 目标、源码身份、允许的操作、数据外发策略、总预算和停止条件已记录。
2. **可回查的程序事实：** 入口、CallSite、源码 hash、函数范围和未知状态由解析/工具生成，不由模型编造。
3. **能执行的假设：** 假设给出必要前提、证据引用、一个区分性实验、预期观测和反证条件；目标与来源身份一致。
4. **计划和 Runner 一致：** Action 经过 schema、权限和预算门，Runner 实际接收同一个稳定 ExperimentSpec；不执行计划中未授权动作。
5. **观察改变后续行动：** 每次完成/失败都返回 Observation；下一轮读取它，展示假设/预算/输入/方向的具体变化或有依据停止。
6. **失败诚实收敛：** Provider、构建、运行、覆盖、超时、取消和复现失败分别记录；失败不被算作零发现、零覆盖或已安全。
7. **候选引用原始证据：** Candidate 只有在真实 Evidence 对象已保存后创建；原始 crash/log/input hash 可回查。
8. **独立复核：** Verification 用独立 run identity 重建和重放；按现有权限输出 CONFIRMED/REJECTED/UNCERTAIN；同输入修复对照适用时执行。
9. **事实统一投影：** API、CLI、前端和报告消费同一 Task/Context/Evidence/report，缺失 Evidence ID 为零。
10. **无人值守能力：** 人发起授权 Task 后，系统在预算内自主运行、容错、停止、清理并生成结果；不需要 Codex 在后台替系统选择目标、修补运行目录或伪造阶段衔接。人为批准权限是独立显式门，不伪装为自主完成。

**最终状态和流程状态不能混淆：** `Task=COMPLETED` 只说明任务生命周期结束；`no_signal` 表示本轮预算内未收集到候选证据；`budget_exhausted`、`environment_error`、`provider_unavailable` 和 `cancelled_partial` 都是不同终止原因。None 都不表示“目标安全”。

## 4. 分阶段开发路线

本节的 P0–P7 是长期能力成熟度工作流，不代表现代码都缺失，也不代表按编号执行就是当前最短路径。**当前实施优先顺序以第 5 节的 WP0-A 至 WP0-F 为准**；这些工作先闭合模型调用稳定性、上下文证据和端点定位，再继续 Harness、Fuzz、验证与比较实验。每项已有能力都必须基于当前源码和运行身份复审，不能重复实现已经正式接入的功能。

### P0：建立可信实验账本与运行身份

**目的：** 后续自主决策和比较都依赖可信数据。先阻止“看似有数字、无法复算”的问题。

**落点：** 优先复用 `contracts/`、`core/`、`evidence/`、`storage/`、`automation/` 中已有 DTO / Repository / RunIdentity；由 `bootstrap.py` 注入，不另起数据库或运行记录格式。

**开发项：**

- 每次实验固定 target commit / source tree hash、构建配方与产物 hash、编译器 / sanitizer、Harness hash、初始语料清单 hash、执行器与镜像 digest、资源限制、随机种子、超时、任务及 run ID。
- 区分 requested、approved、actual 预算；覆盖、执行数和 crash 数各有单位、来源、完整性及可用性字段。
- 保存 Observation 原始来源及规范化结果之间的关联；日志可截断展示，但完整原件需在 Evidence 中可取回。
- checkpoint 校验所有会改变执行语义的身份；不可变镜像 digest 与源码 / 构建身份缺失时拒绝跨运行恢复。
- 建立一个“从原始产物复算 summary”的入口；summary 与原始数据不一致就标记冲突，不静默择一。

**完成门槛：** 合成端到端任务能从 CLI 正式入口建立身份、记录完整 Observation，结束后通过 API / 报告读回；篡改任一关键身份后恢复被拒绝。课程数据集不参与该验收。

### P1：把程序理解从危险 API 扩展到格式语义

**目的：** 未知漏洞往往隐藏在状态、长度、偏移和对象生命周期不变量中。仅检索 `memcpy` / `free` 不够。

**落点：** `analyzers/`、`research/` 的 ProgramIndex / ProgramMap / 假设生成器，以及现有源码解析 Adapter。第三方静态图或 Fuzz Introspector 若接入，须经 Protocol / Adapter，并回到同一程序身份。

**先实现最小可证据化事实模型：**

| 事实 | 例子 | 证据要求 |
|---|---|---|
| 入口与调用链 | 文件读取入口到格式解析例程、解压 / 过滤处理函数 | 源码版本、文件、函数、稳定 callsite ID 与静态边来源。 |
| 输入控制关系 | 哪些字段源自文件，经过何种转换后影响长度、偏移、分配或索引 | 数据流 / 语法树证据；不确定间接调用标 unknown。 |
| 状态与生命周期 | 对象创建、状态推进、释放、重置、错误回退 | 跨调用关系和保护条件；不能只记录某行出现 `free`。 |
| 格式不变量 | 声明长度、实际可用字节、压缩流边界、子流数、滤镜参数关系 | 规范 / 源码检查 / 现有测试中的依据和适用版本。 |
| 覆盖与阻塞点 | 静态可达但动态未达、进入后未命中的高复杂度路径 | 同一 build 的静态 / 动态 profile；profile 不可用就保持 unavailable。 |

**开发要求：**

- 每项事实都带来源、信心和版本；模型只可归纳已有事实，不能把猜测升级为源码事实。
- 将危险操作、长度来源、整数转换、边界检查和错误清理路径连接成可读的调用 / 数据流证据。
- 漏洞假设结构化为“前提、可控输入、预期不变量、可能违反点、可观测结果、反证条件、最小实验”。
- 假设生成受范围约束，有限数量、带优先级和预算理由；看不到依据时明确不给出假设。
- 语义 recipe 不能靠模型自由拼接畸形输入；每个生成字段应指向已知格式状态 / 长度规则或明确标注探索性。

**完成门槛：** 对一个授权合成解析器的长度 / 状态机缺陷，在不提供漏洞位置的情况下，程序理解输出能连接“入口→受控字段→长度 / 状态检查→敏感操作”，并形成至少一条可证伪 ExperimentSpec。仅输出函数列表或危险 API 命中不合格。

**2026-10-30 输入材料化边界补充：** `research/input_recipe.py::materialize` 现在在分配输入缓冲区前限制长度不超过 1 MiB，并校验 `required_syntax` 数量/总量、字段映射规模、字段名、偏移和有符号 32 位整数范围；长度 partition、capacity、max length 与整数位宽生成器也有显式上限和类型校验。无效 recipe 明确抛出输入契约错误，不会因 `to_bytes` 越界、空填充值、空 partition 或大输入导致无上下文异常或无界分配；长度为 0 的输入仍可用于合法空样例。`tests/unit/test_input_recipe.py` 与 `tests/research/test_driver_grounding.py` **31 passed**，编译与差异检查通过。此项仅提高已存在 recipe 能力的失败确定性；不扩展格式语义事实模型，且 P1 的授权合成解析器端到端完成门槛仍未通过。

**2026-10-30 正式调用点语义上下文补充：** ProgramIndex 现在持有同一源码快照的 parser facts，并为候选敏感调用点生成有界、身份校验的语义切片：常见 C API 名称约定对应的长度/数量参数、同函数内基于标识符重叠回溯的有限赋值片段、相关条件/索引/数组声明，以及函数参数候选和沿已解析静态入口路径的调用参数绑定。生产索引仅预计算排序靠前的 16 个 lead 片段后释放完整 AST facts；超出上限明确 unavailable，避免长时任务常驻整份解析事实。文件、行、函数、文件摘要与快照身份在正式索引边界保持一致；合成组合证明该事实进入预执行 hypothesis Evidence 和正式 action_select 主模型的结构化上下文。API 参数位置按名称配置但未做链接/外部符号解析；静态绑定、标识符重叠和词法先后均不证明 taint、外部可控、控制流支配或运行可达。别名、宏、间接调用、歧义和 parser fallback 保持 unknown/unavailable。Native ProgramIndex、语义身份拒绝、传播/helper 投影组合 48 项通过；正式 Discovery 六种主/辅助模型故障模式组合 6 项通过；编译通过。只使用合成源码、替代模型和替代 Runner。它补上已有 facts 到正式决策输入的消费者连通，不完成 P1 端到端门槛，也不能证明质量收益；未运行 Docker、真实模型、课程数据或目标。

**2026-10-30 结构化条件比较补充：** Native Tree-sitter facts 对 C/C++/Go 条件 AST 最多扫描 256 个节点、最多记录 8 个直接关系运算，分别保存 operator、左右操作数和两侧标识符；任一上限触发会在事实中显式标 `comparisons_truncated`。ProgramIndex 仅投影与敏感调用长度参数 may-slice 有标识符交集的条件，并把该交集明确标为语法关联。事实进入既有 callsite semantic context、hypothesis Evidence 与正式 action_select 主模型，合成组合验证了 `copy_len > sizeof(dst)` 及复合条件中边界比较的结构化传播。它不解析布尔分支真假、不计算数值范围、不证明 guard dominance / taint / 外部可控 / 运行可达，也不自动合成输入 recipe；不支持的 AST 仍 unavailable。`tests/source_parser/test_native_parser.py` 与 `tests/research/test_program_index.py` **15 passed**；正式 Discovery action-select 故障模式组合 **6 passed**。仅合成 C/Go 源码、替代模型和 Runner；无 Docker、真实模型、课程数据或目标。该改进提升证据表达，不完成 P1 的端到端长度/状态机 ExperimentSpec 门槛。

**2026-10-30 显式二进制长度 recipe 补充：** 在现有 JSON 容量 recipe 外，新增 callsite scoped binary DSL，布局必须逐项声明长度字段偏移、1/2/4 字节宽度、大小端、容量、payload 起点和 1–32 字节 magic；只允许不重叠且可表示的 C-1/C/C+1，生成总长度至多 1 KiB。解析不从模型 prose 或静态代码比较推测格式。`AutomationDiscoveryEngine._targeted_probe` 按严格 DSL 形状匹配 JSON/binary recipe，不依赖目标名称猜格式，二者通过同一 `ExperimentSpec` READY gate、隔离配对 Runner、输入摘要、预算与正式 Observation 回流；binary 输入有 `.bin` 后缀。Recipe/constraint/predicate 不一致、当前快照漂移、布局缺字段/重叠/超限均不执行。unit/driver grounding/正式 Application Task 两种格式组合 **39 passed**，覆盖大小端，使用替代 Runner/模型。它扩展了显式格式描述下的输入执行能力；不自动理解格式规范、不证明 ProgramIndex facts 可独立产生 recipe，也不完成授权合成解析器的漏洞发现闭环。

**2026-10-30 正式源码语义门补充：** 默认二进制 recipe 只有在当前 Tree-sitter ProgramIndex 能将其唯一绑定到当前快照中的长度 sink、固定容量目标数组、同一入口路径的函数参数，以及覆盖 recipe 声明的输入字节索引时才可创建 READY `ExperimentSpec`。跨 Task/调用点、16/64 位既有文件摘要、源快照、facts/索引截断、参数来源、长度赋值、字段偏移、宽度或数组容量任一不一致都会拒绝材料化；精确 callsite 声明畸形时也不会降级到 `default`。ProgramIndex 另将逐参数 `input_parameter_origins` 写入语义投影；pair manifest 保留 semantic-context SHA-256、长度语义状态、spec 约束、谓词与反证条件，供后续排查输入为何获准及 Observation 来自哪一条规格。`external_control` 仍为 `unknown`，该绑定是有界语法/静态调用路径候选，不是 taint、guard dominance 或动态可达证明。发现正式 ProgramIndex 文件摘要使用 SHA-256 16 位前缀，而 resolver 仅接受 64 位导致 spec 一直未能建立后，修复并通过 Native parser、ProgramIndex、recipe、driver grounding 和正式 `Application → Task → Discovery → ExperimentSpec → Observation` **54 passed**，action-select 故障组合 **6 passed**。binary Task 组合只提供目标级默认格式布局，不提供敏感调用点位置；它实际运行既有 `run_research_turns`，由观察到的调用点到达、无 crash 与平台期触发正式 `targeted_probe` 策略。覆盖 Provider、Runner 和模型仍为替代实现。无 Docker、真实模型、课程数据或目标。它补上二进制 recipe 到当前正式源码语义的接线及 fail-closed 边界，不证明系统自主发现漏洞或命中崩溃，P1 完成门槛仍未达到。

**2026-10-31 二进制输入容器形状补充：** Native parser 现在保留 C/C++ 参数声明符，ProgramIndex 的当前 callsite 语义投影将其和参数位置、函数/文件身份及入口路径绑定。正式二进制 recipe resolver 只接受声明符明确含指针或数组语法的输入字节容器；缺失或标量声明符不会仅凭变量名和 `data[index]` 词法关系获准。该字段是语法事实而不是类型解析、taint 或外部控制证明，`external_control` 保持 `unknown`。合成 native parser、ProgramIndex、recipe、driver grounding 与正式 Task 组合 **46 passed**，包括标量声明符拒绝；使用替代模型、覆盖和 Runner，没有运行 Docker、真实模型或目标。此项收紧规格准入，不完成 P1 端到端发现门槛，也不证明质量收益。[本次状态记录](status.md#2026-10-31-p1recipe-输入索引要求指针数组语法证据)

**2026-10-31 有界语句 CFG 正式投影补充：** Native parser 原本构建的语句级 CFG 先前在 `ProgramModelProvider → ProgramIndex` 转换中被丢弃。现仅为含已识别敏感调用点的函数传递受限 CFG facts；每个函数最多 256 节点、512 条边，显式记载截断和不支持控制结构。ProgramIndex 在核对图形状、快照与唯一调用点后，为最多 8 个已关联条件计算语法 true/false 分支到候选调用点的图可达性，并报告入口是否存在绕过条件节点的图路径；结果经现有 semantic context 进入 Discovery/action-select。它不是 compiler CFG、条件真假语义、guard dominance、taint、外部可控或运行时可达证明；遇到截断、不支持结构或身份歧义即 unavailable。`length_semantics.control_flow` 仍为 `not_proven`，不能据此准入 READY `ExperimentSpec` 或确认漏洞。Native parser、ProgramIndex、ProgramModel 和 Discovery 消费路径定向组合 **12 passed, 67 deselected**，编译和差异空白检查通过；仅合成源码及替代依赖，没有真实目标或课程运行。此项修复已有程序事实到正式决策上下文的连通，不完成 P1 端到端缺陷发现验收，也不证明质量收益。[本次状态记录](status.md#2026-10-31-p1将有界语句-cfg-投影接入正式-programindex)

### 2026-10-31 P1 补充：有界入口调用方 CFG 与跨分支来源候选

前一项 CFG 投影只保留危险调用函数的图，无法为入口函数中的字段读取检查解释分支。现将详细 CFG 有界扩展到解析调用图中可到达敏感调用的上游函数，但仅当路径身份唯一、有界（深度 8、图中 256 个函数和 8192 条边），并且上游函数同时含赋值与条件事实时才选择；最多额外保留 32 个函数、4096 个 CFG 节点及 8192 条边。其他函数保留紧凑摘要与未选原因。危险调用函数的既有 CFG 保持兼容。

ProgramIndex 在分支存在时不再一概拒绝调用方赋值：只有单一无截断、无解析错误、无不支持结构且无循环回边的 CFG，能唯一绑定同文件赋值和调用节点，并满足入口可达赋值、赋值可达调用、移除赋值后入口无法到达调用时，才接受为 `bounded_cfg_dominance_candidate` 来源。额外赋值、路径绕过、地址逃逸、未知身份、图形状异常或超限均拒绝。该候选用于现有 `input_extent_projection`，能将入口字节字段读取处的条件分支关联进入正式 semantic context；字段长度充分性、运行值、外部可控、实际执行可达仍 unknown/unproven。

验证：ProgramModel、ProgramIndex、Native parser、recipe、driver-grounding **78 passed**；正式 Task ExperimentSpec/Observation 持久化组合 **2 passed**；契约/架构 **55 passed**；编译和 `git diff --check` 通过。均为合成源码/替代服务，不包含目标执行、真实模型、Docker 或课程数据。这一增量复用现有 Parser / ProgramModel / ProgramIndex，不引入第二套分析器或状态来源；语句级 CFG 仍弱于编译器 IR/CFG，无法覆盖一般别名、宏语义、跨翻译单元数据流或复杂控制结构。[最新状态](status.md#2026-10-31-p1有界保留入口调用方-cfg-并约束跨分支来源候选)

**2026-10-31 无调用点提示的合成二进制规格补充：** `build_research_application` 现将应用选定的主 `BaseLLM` 绑定到注入的 Discovery engine；若应用未指定主模型而引擎已显式配置模型，则保留其设置。装配回归确认二者行为，模型路由与辅助角色组合 **10 passed, 52 deselected**。另以两个公开声明的 C parser entry 及两个敏感调用点作为授权合成源码；Task 只给 `target_input_constraints.default` 二进制布局，不给调用点或漏洞行。正式静态索引凭合成覆盖事实选择一个 `memcpy` 调用点；其 `pre_execution_hypotheses.json` 绑定的语义上下文同时记录 `data[2] → length` 的词法赋值、`dst[8]`、`length > 9` 和 false CFG branch 到 sink。正式 Task 由同快照 ProgramIndex 生成 READY `ExperimentSpec`、三个边界 `.bin` 及反证条件；调用点身份与 pair manifest 一致。该合成组合验收 **1 passed**。这是 P1 “未提供漏洞位置、形成一条可证伪规格”门槛的规格构造证据；调用运行器、覆盖和 Observation 仍是替代端口，观察值保留 `condition_met=null`、`mechanism_matched=null`、`hypothesis_tested=false`，因此不能声称真实二进制执行、越界触发、动态因果或漏洞发现。输入布局仍由任务元数据提供，规格不是从源码自动恢复格式规范。P1 的其它状态/生命周期事实与真实质量评测仍未完成。[本次状态记录](status.md#2026-10-31-p1无调用点提示的合成二进制规格进入正式-task)

**2026-10-31 入口参数赋值与二进制 payload 偏移校验补充：** ProgramIndex 现能在已解析的同文件静态入口路径上回溯唯一、无分支、无不支持控制结构的简单指针赋值，最多 8 个调用边。二进制 recipe resolver 从 `memcpy` / `memmove` 源实参沿唯一调用绑定和赋值链累加字面量指针偏移，必须与 recipe 声明的 `payload_offset` 一致；每个非零偏移都必须施加于具有明确字节类型的所在函数形式参数，入口和包装层均要求类型明确。`data+1` 传给字节指针参数后再以 `payload+2` 调用 sink 会被记录为偏移 3；局部指针的步进因声明类型未被该来源绑定模型覆盖而保持 unavailable。另新增 `input_extent_projection`，从唯一入口字节参数的常量索引读取产生最小输入字节数候选，并列出同一函数中与数值参数比较的源码条件；例如 `data[2]` 得到 extent 3，`size < 3` 作为原始比较候选保存。该投影不判定比较含义、真假分支、充分性或 guard dominance；`sufficiency=unknown`、`control_flow=not_proven`，不参与 READY gate。当前接受 `uint8_t`、`unsigned char`、`char`、`std::byte` 等明确字节类型；不做 typedef 展开或 ABI 推断。偏移不一致、非字节类型、重复定义、分支、路径/身份歧义、截断或复杂表达式均 fail closed。ProgramIndex、recipe、grounding 定向组合 **54 passed**，正式二进制 Task 组合 **2 passed**，契约/架构门禁 **55 passed**，相关 Python 编译通过。合成包装函数正反例覆盖多层偏移累加接受、错误偏移、非字节入口/包装参数、局部指针偏移拒绝，以及重复/分支赋值拒绝；extent 正反例覆盖同入口比较候选和缺少比较时的 unknown。所有输入均为合成源码和替代模型/Runner/coverage；没有真实动态目标运行。该投影仍是语法与静态路径候选，不证明对象边界、taint、外部控制、guard dominance、运行时可达或漏洞成立；P1 端到端真实发现门槛仍未达到。[本次状态记录](status.md#2026-10-31-p1二进制-recipe-校验入口赋值链与-payload-偏移)

**2026-10-31 输入长度分支到字段读取的有界 CFG 关联：** `input_extent_projection` 现对同函数中匹配到的输入长度比较和字段读取语句复用 native statement CFG，输出 true/false 分支与绕过该条件是否能到达字段读取的布尔候选；要求源文件摘要、函数、行、字面量索引和唯一 CFG 节点精确对应。发现 C/C++ `else_clause` 包装被旧 CFG 当成普通可继续语句后，`_CfgBuilder` 现在只解包唯一 else 主体；不规则形状保留 unsupported 并使投影不可用。结果固定标为 `bounded_syntax_cfg_candidate`，`dominance/control_flow=not_proven`、`external_control=unknown`；statement CFG 不证明条件逻辑、guard 充分性、taint 或运行可达。ProgramIndex/native parser 定向组合 **26 passed**；recipe/driver-grounding 回归 **37 passed**；正式 binary/JSON Task 组合在 `pre_execution_hypotheses.json` 上核对字段范围和 guard 分支事实 **2 passed**；contracts/architecture **55 passed**；相关 Python 文件编译通过。测试覆盖 early-return、正向通过、比较存在但两分支都可读、无比较及含 switch 时保持 unavailable。仅合成 C 源码与替代模型/Runner/coverage，无 Docker、真实模型、课程数据或目标。它让语义候选沿正式 Task 持久化，不完成 P1 的完整格式状态机模型或真实发现验收。[本次状态记录](status.md#2026-10-31-p1输入长度分支到字段读取的有界-cfg-关联)

**2026-10-31 输入字段基址重绑定与偏移容器 fail closed：** 输入 extent 只接受索引容器恰为入口字节参数标识符；`(data + 3)[2]` 等表达式不再折算为 `data[2]`。若当前 Native parser 不支持该语法，则整个 semantic context 明确 unavailable。对同函数同快照中的可解析事实，字段读取和 sink 之前出现入口指针直接赋值、将 `&data` 交给调用或已 materialize 的指针更新节点时，extent 与 payload-offset 投影拒绝；不把可能已变化的指针继续当成原输入基址。READY binary recipe resolver 也要求原始 `index_expressions.container` 恰为唯一入口参数，不能只凭 identifier 集合重叠接受偏移/成员容器。调用间接引用、成员/别名关系和 parser fallback 不做猜测。Parser/ProgramIndex/recipe/driver-grounding 当前联合 **66 passed**；正式 binary/JSON Task 持久化组合 **2 passed**；contracts/architecture **55 passed**；`py_compile` 通过。测试含偏移索引容器不可用回退、`&data` 外逸拒绝、偏移容器 recipe 准入拒绝及未获 Native 支持的指针自增保持 unavailable。仅合成源码、替代模型/Runner/coverage；无 Docker、真实模型、课程数据或目标。该增量避免错误声称输入最小范围和 payload 偏移，不构成通用别名、对象边界、taint 或编译器 CFG 分析。[本次状态记录](status.md#2026-10-31-p1输入字段基址重绑定与偏移容器-fail-closed)

**2026-11-02 有界状态与生命周期语法候选补充：** ProgramIndex 在现有 callsite semantic context 中加入 `state-lifecycle-candidates/1`。它只读取同一源码文件摘要、同一函数、同一 callsite 快照附近最多 384 条 Native facts（sink 前 120 行、后 80 行），将“简单标识符被写为枚举名/整数，且同函数存在对该标识符的 `==` / `!=` 比较”投影为有限 state-write/guard 候选；与状态变量或 sink 长度/目标标识符直接重叠的调用作为关联调用候选。状态比较绑定到已有 statement CFG 时，进一步记录入口到条件、true/false 分支到 sink 与绕过条件路径；若 CFG 不支持或身份不唯一，则明确 unavailable。该图仍是近似语法图。API 名称词片只给 `initialize/reset/release` 等弱提示，明确不是 API 语义判定。结果带 callsite、快照、文件摘要、来源行、截断状态和限制，并通过既有 semantic context 进入正式 pre-execution hypothesis Evidence 与 pair manifest 的语义摘要。合成 Native parser/ProgramIndex 与正式 `Application → Task → Discovery → ExperimentSpec → Observation` binary Task 组合 **37 passed in 107.33s**，包括状态 guard CFG 正反路径、unsupported `switch` 降级、跨身份拒绝和 384-fact 上限回归；编译与差异检查通过。只用合成 C、替代模型/Runner/coverage，没有调用真实目标、Docker、DeepSeek 或课程样例。此项只补程序事实表达和正式消费者连通，不证明真实控制流/状态分支执行、字段敏感数据流、所有权/释放、跨函数生命周期、真实发现质量或漏洞成立；P1 仍未完成。

### P2：观测驱动的目标选择和预算分配

**目的：** 让每一轮数据改变系统下一步，而非只产生决策文本。

**落点：** `research/` 的 bounded hypothesis / turn policy / turn loop 与 `automation/discovery.py` 的正式执行边界。延续稳定 callsite ID 和 `ExperimentSpec`；所有预算仍受 Task 总预算约束。

**单轮协议：**

```text
读取 Observation
→ 评估候选假设的证据强度、可达性、未知项与预期信息价值
→ 选择 callsite、recipe / corpus、执行方式及局部预算
→ 校验稳定身份与资源上限
→ Runner 真实消费该规格
→ 保存原始输出、覆盖、执行数、crash 与错误状态
→ 更新 / 否定假设及下一轮优先级
```

**开发项：**

- 方向评分需要拆分静态潜力、动态到达、有效新覆盖 / CPU 秒、执行吞吐、可重放 crash 信号、工具失败率和不确定性；不能将模型偏好当成测量值。
- 使用可解释的规则 / 排序器先实现可复算基线，再比较模型辅助排序。模型的输入限于已存在事实，输出需通过 schema 校验，且只能引用有效 callsite / hypothesis ID。
- 使用探索与利用的预算配比，防止第一名方向耗尽全部时间；pilot 与长期执行之间要有正式的候选交接和语料身份。
- Observation 不可用时不得继续假装有反馈；可按显式回退策略执行普通 fuzz，或停止并报告缺口。
- 每轮记录计划目标与 Runner 实际收到的目标、时间、输入与构建身份。任何不一致都应阻止结果归因。

**完成门槛：** 一个正式组合测试构造 A/B 两条路径，A 低收益、B 有可验证的新覆盖；下一轮真实选择 B，Runner 参数和 Evidence 均指向 B，预算守恒。另测覆盖 unavailable、超时和执行错误时的正确降级。

### P3：Harness 自动改进闭环（首要产品级改进）

**目的：** 把“模型会生成代码”变成“系统能判断一次修改是否有用”。OSS-Fuzz 的官方研究流程强调目标选择、项目上下文、构建、运行、覆盖 / crash 观察与有限构建修复；其可借鉴点是测量生成结果，而非照搬提示词。[流程与指标](https://google.github.io/oss-fuzz/research/llms/target_generation/)

**落点：** 已有 `HarnessGenerator`、构建 / Episode Runner、覆盖提供器与 `Discovery` 的 ExperimentSpec 流程；增加版本化的 Harness 候选协议与结果结构，不增设独立 Agent 生命周期。

**闭环步骤：**

1. 根据 ProgramMap 与覆盖差集，选择可达但未充分命中的高潜力函数；保存选择依据及静态路径。
2. 生成单一、小范围的 Harness patch。每次只改变一个主要因素，保留原版本并记录 diff / hash。
3. 在隔离的候选工作目录中编译；失败时最多做有界的诊断修正，仍失败就归档并停止该候选，不污染正式基线。
4. 执行 smoke gate：验证退出状态、输入接线、超时 / 资源边界、是否立即异常退出。smoke 通过不代表覆盖提升。
5. 用相同 build、初始语料、随机种子、机器资源和预算，分开运行 baseline 与 candidate；固定先后顺序或采用交叉顺序以降低顺序偏差。
6. 收集同口径的行 / 边覆盖、目标函数到达情况、执行速度、崩溃与失败；覆盖工具不可用则不作收益结论。
7. 按预注册门槛接受或回退。收益不足、构建回归、运行变慢超过阈值或新出现不稳定故障时拒绝；所有决定有 Evidence。
8. 被接受的 Harness 才进入下一轮共享语料实验；candidate corpus 与 baseline 保持隔离，避免收益污染。

**至少报告：** Harness patch hash、前后源码 hash、构建身份、目标函数 / callsite ID、静态可达、动态命中、覆盖差值、exec/s、预算、运行次序、失败原因、决定与置信度。

**完成门槛：** 正式 Task 通过 bootstrap 装配完成一次提出→构建→配对执行→测量→接受 / 回退→报告读取；另外验证候选构建失败、无覆盖工具、预算不足和污染隔离。真实目标上的收益需另行绑定实际 run 身份，合成门槛不能替代。

**2026-10-30 合成验收补充：** 正式 Task 的配对接受路径现通过替代 Runner 各自在 baseline/candidate 语料目录写入派生输入，断言两边执行时互不共享新输入，并确认仅接受后的 candidate 派生输入进入活动语料。另有正式 Task 候选构建失败场景：baseline 完成后不运行 candidate smoke/fuzz；报告中的 `improve_harness` operation 引用已验证的失败结果 Evidence，Fuzz 结果保留 `build_failed`，且报告缺失 Evidence 数为 0。既有改进隔离单测覆盖无覆盖工具与预算不足时不启动比较；`tests/integration/test_harness_pair_formal_task.py` **3 passed**，`tests/unit/test_r2_improvement_isolation.py` 与 `tests/unit/test_discovery_coverage_budget.py` 合计 **10 passed**。仅合成源码及替代 Runner，无 Docker、真实模型或目标。该补充完成 P3 的合成失败/隔离门槛；真实目标收益、多随机种子与顺序偏差仍需独立实验，合成通过不代表实战效益。

### P4：Fuzz 执行器、语料与弹性能力

**目的：** 在闭环可测之后扩展执行效率，避免先加引擎却没有可比较结果。

**落点：** 既有 `FuzzEngine`、`execution/`、`fuzz/`、`sandbox/` Adapter 与 Longhaul / Episode 组件。

**顺序建议：**

1. 先测当前 libFuzzer 路径的启动失败、吞吐、崩溃交接、覆盖、停止清理、checkpoint 和恢复身份。
2. 增加语料准入、哈希去重、格式 / 结构元数据、父子来源、最小化和定期 coverage-preserving corpus pruning。
3. 增加多 worker 之前，定义独立工作目录与任务租约；worker 间共享通过显式语料同步协议完成，不能并发修改同一目录或 checkpoint。
4. 只有当一个目标存在真实需求、相同契约可复用且有同预算对照时，再实现 AFL++ / Honggfuzz 等第二引擎 Adapter。不同引擎输出转成同一 Observation，不把引擎内部字段泄漏到公共 API。
5. 故障恢复需区分可重试、不可重试和状态不明；重试必须有次数、总预算和副作用策略。取消 / 超时需回收当前 run 的进程与容器，保留已完成轮次。

ClusterFuzz 可作为崩溃去重、输入最小化、复现和多引擎管理的工程参考；它的规模不是本项目短期验收目标。[能力列表](https://google.github.io/clusterfuzz/)、[修复和固定验证工作流](https://google.github.io/clusterfuzz/using-clusterfuzz/workflows/fixing-a-bug/)

**完成门槛：** Adapter 契约测试加一条正式 Task 组合测试；输入身份、计数单位、超时 / 取消、错误语义、Evidence 原件和报告投影全部一致。加入新引擎前必须先证明当前路径有无法解决的实际限制。

### P5：崩溃归因、独立复核与修复对照

**目的：** 将“发现一个异常”提升为可复现、可解释、可修复验证的候选。

**落点：** 现有 `fuzz/` crash descriptors、`verification/` 的重放 / 修复比较 Adapter，以及正式 `VerificationAgent → ReviewerAgent → ReportAgent`。

**开发项：**

- 用规范化 crash type、调用栈 / 位置、根因身份和输入语义做候选聚类；保留原始 crash，不因去重丢掉证据。
- 输入最小化在单独副本上执行；原始输入 hash 与最小输入 hash 都保留，最小化失败不能删除原件。
- 独立复核重新建立目标构建 / Harness / 输入身份，不复用发现端的内存状态或只读发现端结论。
- 重放多次并记录可重现率、退出状态、sanitizer / signal / 堆栈和环境错误。不能稳定复现就保持 UNCERTAIN。
- 适用时对比官方 Release、易受影响版本和修复版本，使用相同输入及等效构建条件；修复后不再触发只是一个观察，仍需审查根因与行为回归。
- 按状态权限回流：发现端只建 CANDIDATE；Verification 产生 CONFIRMED / REJECTED / UNCERTAIN；Reviewer 与 Report 只消费事实。

ClusterFuzz 的修复流程要求保留触发样例、构建和环境信息并跟踪固定状态，可作为复现身份的参照。[Fixing a bug](https://google.github.io/clusterfuzz/using-clusterfuzz/workflows/fixing-a-bug/)

**完成门槛：** 从一个合成可重放缺陷走完正式主链，证明发现运行与复核运行身份不同、证据可追溯、无复现时状态为 UNCERTAIN、修复对照不越权改变课程结论。

### P6：跨任务经验与安全记忆

**目的：** 让系统不重复无效工作，同时不把旧任务的经验错误带到新代码版本。

**落点：** 使用现有 Evidence / Repository / Context 存储接口增加有版本的 ResearchMemory DTO；不要单独建一套记忆数据库或隐式全局缓存。

**经验键至少包括：** target repository + commit / tree hash、相关源码路径 / callsite、构建及编译器身份、Harness hash、执行器配置、输入 / 语料策略 hash、原假设 / 实验类型。

**记忆类型：**

- 正向事实：某个已验证入口 / recipe / harness 让特定覆盖点可达。
- 负向事实：在可比身份、预算下某路径无法到达或某 recipe 失败；注明测量限制和日期。
- 失败分类：环境不可用、构建失败、超时、覆盖不可用、解析器歧义等，不可统称“目标无漏洞”。
- 过期 / 迁移：源码、构建、Harness 或执行器变化后，经验转为待验证，不默认有效。

检索返回必须带来源 Evidence 与身份相似度说明。新 Task 采用记忆前先做兼容性检查，实际作用写入 DecisionTrace；若身份不匹配、过期或来源不可取回，拒绝自动套用。禁止记忆凭空生成“已验证无漏洞”结论。

**2026-10-30 存储去重补充：** 跨 Task Harness 记忆的 Evidence 不复制候选源码；它引用同一 Task 已有的不可变 Harness 工件，并只保存其完整 SHA-256、字节数、身份和测量摘要。bootstrap 将允许的工件根目录绑定到 Discovery workspace。命中时重新解析路径、确认仍在该根目录内、限制文件最大 256 KiB 并重算 SHA-256；文件丢失、越界、超限或变化时按缓存未命中处理。历史内嵌源码记录保持兼容读取，新写入不再重复占用 SQLite Evidence 正文。该优化不删除运行工件，不构成整个运行归档的全局容量上限。

**完成门槛：** 两个 Task 的合成集成：第一项任务记录负向经验，第二项同身份任务读取并减少重复试验；换 commit / Harness / executor 后拒绝或降低为待验证；API 可查看来源和生效决策。

### P7：比较方法与能力声明

**目的：** 以可比较实验证明局部能力提升，不用单次运行或模块数自评。

**工程评估不得自发扩大全量课程集 / Benchmark 范围。** 每个实验协议需明确当前授权目标、版本、构建、引擎、Harness、语料、机器/资源、预算、随机种子、样本 consumed 状态和重复次数。只使用用户明确允许的本地材料，不下载目标、镜像或依赖。对候选改进与旧基线做配对比较，固定变量并公开丢弃试验的原因；已消费样本不进入后续 discovery。

**核心指标：**

| 指标组 | 指标示例 |
|---|---|
| 程序理解 | 高潜力可达函数的静态识别率；动态到达率；callsite 归因正确率；结构假设被源码证据支持比例。 |
| Harness | 候选构建率、smoke 通过率、有效运行率、新增覆盖 / CPU 分钟、目标函数命中率、回退率。 |
| fuzz 运行 | exec/s、覆盖曲线、单位 CPU 的新增边 / 行、崩溃发现和可靠复现率、失败 / 超时比例。 |
| 假设质量 | 假设→有效 ExperimentSpec 比例、实验可执行率、被观测证伪 / 支持比例、无依据假设比率。 |
| crash 流程 | 去重准确性、最小化成功率、独立重放成功率、根因定位与修复对照完成率。 |
| 鲁棒性 | 取消回收、构建 / 覆盖工具故障分类、checkpoint 拒绝正确率、部分结果保全、身份串线数。 |
| 证据链 | 必需 Evidence 闭合率、原件可取回率、报告与 summary 可复算一致率、unknown 正确保留率。 |

报告至少给出各次原始样本、均值 / 中位数、离散程度和置信区间；目标与重复次数足够后再用效应量和显著性检验。FuzzBench 的比较报告使用 Vargha–Delaney A12 效应量与 Mann–Whitney U 检验，可作为方法参考，不是每次小型回归都必须套用的门槛。[FuzzBench 报告方法](https://google.github.io/fuzzbench/reference/report/)

结果措辞要区分：**已接入、合成验证、单次真实观测、多次对照结果、独立复核确认**。一次零 crash 只说明当前预算和环境下没有观察到 crash，不支持“无漏洞”；覆盖不可用时不比较覆盖；工程单测不能代替课程评分或真实目标表现。

## 5. 首批实施顺序与工作包

下列新增 WP0 是本指南 2026-10-26 的优先级更新。先解决“模型到底看了什么、失败后系统怎么恢复、辅助模型是否真的有用”，再进一步扩大 Harness/Fuzz 能力。完成一个工作包并记录真实状态后再进入下一项；不要同时重写存储、Runtime、Provider 和执行器框架。WP0 不创建第二个入口或生命周期，依赖现有 `bootstrap.py`、`LLMRouter`、`BaseLLM`、Task 预算、Discovery 与报告边界。

### WP0-A：模型调用和上下文可观测性

**目标：** 每次模型结论都能对应到真正发送的上下文，区分“没有候选”“模型调用失败”“结果解析失败”“候选预算截断”。

**实现位置：** 优先在现有 LLM Adapter / Discovery 决策追踪中增加内部结构；bootstrap 把共享 recorder 注入正式服务。公共 API 不扩大模型私有推理字段。

**实现步骤：**

1. 为每次调用生成 call/attempt 记录，绑定 Task/run、Provider/model、route purpose、reasoning 参数、output limit、started/completed 时间、请求相关 ID、usage 及已知/未知状态。
2. 在源码/检索 prompt 生成处形成 `ContextManifest`，记录最终传入的文件路径、hash、行范围、函数与 CallSite ID、选取理由、截断、Token 预算和 Evidence refs。
3. 决策追踪记录模型的受限 JSON 输出、解析/校验错误分类、接受/拒绝原因、实际 fallback action 与后续消费者。不得把“fallback 产生 candidate”计作模型成功。
4. Prompt 正文默认不写入普通日志；如确需重放，存入受控本地 Evidence/artifact 并记录 hash、保留期限及访问边界。严禁记录密钥或原始私有思维链。
5. 修订 VulnGym context trace：将排序候选、最终提示文件集、模型响应、静态回退生成的 findings 和被截断项分别存储，不能用 top-K 排名替代实际模型上下文。

**验收：** 对一个合成任务能够从最终结构化决策反查其 ContextManifest 和 Evidence；篡改文件 hash/路径后不接受结果归因；helper unavailable 与 primary failure 均显示独立状态；token usage unknown 仍保留 unknown。仅有日志文件出现不能通过，必须由后续决策/报告真正消费的 ID 对应。

**2026-11-02 调用记录提交恢复补充：** `ModelCallRecorder.record_call()` 现在用工作区 OS 文件锁串行化“单条 JSON + JSONL 索引”提交，并按 call ID 幂等处理进程中断后的记录重试。索引中已有相同摘要时返回原行号；单条 JSON 已落盘但索引缺失时补写索引；索引已存在而单条 JSON 缺失时恢复单条文件。相同 ID 对应不同内容、重复索引 ID 或损坏 JSONL 会明确拒绝，不追加或覆盖矛盾记录。原有进程内锁仍保护线程调用；没有引入新的数据库或 Task 状态来源。

定向模型/LLM、路由 Evidence、契约和架构组合 **83 passed, 1 warning in 58.55s**；其中包括独立进程并发相同 call ID、重复提交、真实子进程分别在单条 artifact 写后及 JSONL 索引刷盘后退出、重启恢复，以及冲突拒绝。仅使用临时工作区与合成记录，没有调用模型 API、课程目标或 Docker。该增量保障调用观测文件间的幂等一致性，补充而不替代 Orchestrator 已有的 SQLite Task 执行租约，也不证明断电/硬件缓存层的绝对持久性。

**2026-11-02 VulnGym 正式 Task 观测 Evidence 回流补充：** `CourseExamRunner` manifest 增加不含 prompt、原始响应或私有 reasoning 的 `model_call_outcome`，显式保存调用/解析状态、Provider 错误类别、是否收到响应及最终内容、usage/unknown、请求 ID、确定性 fallback、调用 artifact 与 ContextManifest 引用。`VulnGymCourseTaskExecutor` 将 JSONL 索引、单次调用 JSON 和上下文清单作为正式 Task ArtifactRef；仅接受 `discover/` 下的三个精确相对路径，验证符号链接边界、大小、文件 SHA-256、call ID、record hash、索引行一致性与 ContextManifest 身份。路径、身份、持久化引用缺失时保留课程评分与其他 Evidence，但将 `model_call_observability.state` 标为 `incomplete` / `unavailable`，不伪装观测完整。正式 CourseTask E2E 证明这三份 artifact 进入 `course_task_execution` Evidence 且 token usage/status 回到统一报告；篡改上下文路径和缺少 manifest outcome 均显式降级。

CourseExamRunner 观测定向 **3 passed**，CourseTask 正式 E2E/路径篡改/摘要与调用记录矛盾/缺少 manifest 降级 **4 passed**，`tests/architecture` **28 passed**，改动模块 `py_compile` 通过。使用 fake Provider、合成工件与临时 Task；没有调用真实 DeepSeek API、课程目标、Docker，也没有重跑已消耗样例。该增量闭合 VulnGym 正式 Task 的模型观测证据回流，不证明 Provider 服务稳定性、定位准确率或 WP0-A 全部 ContextManifest 字段/多角色调用已完成。

**2026-11-02 VulnGym 候选选择与省略上下文补充：** 定位 `ContextManifest` 现在记录输入候选顺序与 hint-tier 调整后的提示顺序、分数和静态证据计数，以及候选最终是进入提示、因 `max_files` 未读取而省略、读取失败还是因提示字符预算而省略。已读取的源码（包括读后因字符预算而省略者）带 SHA-256、精确行范围和读取状态；未读取候选明确没有源码身份。长文件额外记录窗口策略、sink/source/中心回退锚点行、`around` 范围和行数上限。为限制元数据体积，所有候选的有序结构摘要由 SHA-256 封存，manifest 只展开前 **128** 项并写明候选总数及预览截断数；实际发送提示的 `files_selected` 与已读取后省略的 `files_omitted` 仍保留完整的相关文件身份，不保存源码正文。

合成验收覆盖 hint 重排、max-files 省略、字符预算省略的文件身份、sink/source/回退窗口解释和 130 候选的 128 项预览上限。VulnGym localization、CourseExamRunner、batch Runner 与正式 CourseTask E2E 共 **116 passed, 1 skipped**；改动模块编译和 `git diff --check` 通过。测试没有调用模型 API、课程目标或 Docker，也没有重跑旧样例。另在这组回归中修复模型未调用路径 `usage_record` 未初始化的问题。该补充收敛 WP0-A 的 VulnGym 文件级最终输入证据，不代表函数/CallSite 级上下文路径均已接入，也不代表模型定位准确率提升。

**2026-11-02 根因模型上下文封存补充：** 正式 Discovery 的 `ROOT_CAUSE` 调用现在以同一个 builder 生成提示和元数据，不保存 sanitizer 日志正文、栈帧文字或完整 prompt。清单绑定 prompt hash/字符数、实际纳入的日志尾部 hash/长度、解码源文本 hash、前缀省略长度、栈帧子集 hash/数量及上游抽取限制；原始 crash-log Evidence 的 SHA-256 和重读后解码 hash 必须与模型输入对应，且附 source snapshot、Task/run/candidate 与 Evidence refs。hash/原件不匹配或工件不可用时在 Provider I/O 前 fail closed，记录有界原因并改走已存在的规则回退。模型调用记录引用该 `ContextManifest`，`ContextManifest` 与调用记录均进入 Discovery Evidence。

合成单元与正式 Discovery 用例分别验证长日志/帧数截断摘要、完整上下文回查以及损坏 prompt hash 后根因 Provider 请求为 0 并落入规则回退；最终针对 no-stale-provider telemetry、敏感提示/帧文本不进入清单的定向回归 **3 passed**。此项不把模型的 root-cause 输出升级为漏洞确认。

**2026-11-02 focused libarchive 方向 triage 补充：** 结构化方向排序现在先将 seed/module/callsite 事实写入共享 Discovery Evidence，再封存 ContextManifest；manifest 绑定 Task/run/target、source snapshot/tree hash、事实与实际 prompt hash、输出预算、reasoning effort 和 Evidence 引用，不保存 prompt 或源码正文。CallSite 从当次 ProgramIndex registry 解析，snapshot 不一致时降为 `unresolved_or_identity_mismatch`。ContextManifest 和来源 Evidence 封存后、模型调用前，先持久化 `model_call_started` Evidence；完成后将 Provider/model/route、attempts、response/final 状态、usage unknown、请求 ID、输入/输出 hash、结构校验结论和实际 fallback 写入现有 `ModelCallRecorder`，并使结果被 triage stage 和后续 pilot 顺序选择消费。Context 或启动 Evidence 写入失败会在 Provider I/O 前阻断；若该任务要求模型推理，现有 gate 阻止动态执行；否则仅走标记为 deterministic 的回退。Exact-input cache hit 明确为无新调用。

定向正式 Discovery/failure-injection 回归 **5 passed**；Discovery 文件级回归最后为 **58 passed、2 个预算敏感用例失败**，两项单独重跑 **2 passed**。整文件结果未全绿，需在后续稳定运行条件下复核；不能将它记作全套回归通过。无真实模型、Docker、课程数据或目标执行。此补充只闭合这一 pre-execution triage 调用的证据边界，不证明 Provider 稳定性、方向排序有效性或漏洞发现质量提升。

**2026-11-02 每轮 action_select 多角色上下文补充：** 正式 Discovery 每个 fact-extraction/critic helper 现在在 Provider 请求前独立封存 metadata-only ContextManifest；主模型与 helper 的 ModelCall 记录和对应 `model_call` Evidence 精确引用各自的 manifest，避免 helper 记录错误绑定主模型输入。每次 Provider 请求前写入带 call ID、输入 hash、purpose 与 manifest ID 的 `model_call_started` Evidence；ContextManifest 或其 Task Evidence 不可持久化时不调用主模型，启动 Evidence 失败时不重试 Provider 并回退到确定性策略动作。完成记录保留本次 response/final/finish reason、usage unknown 与真实 fallback，并且不把上一次 Provider 状态错绑到未实际调用的本次请求。

正式 Discovery 定向回归 **11 passed in 84.43s**：8 个 helper/主模型正常与失败组合验证各自 ContextManifest、call/evidence ID 与输入 hash；3 个故障注入覆盖主模型 manifest 写入、manifest Task Evidence、call-start Evidence 的失败门控。改动模块 `py_compile` 通过。仅使用 fake LLM、合成源码及 fake Runner，没有访问真实 API、课程目标或 Docker。本项只补齐正式动作选择的调用身份和不可观测时的安全门控；不表示 Discovery 全文件测试全绿，不证明模型策略准确或漏洞发现效果提升。

**2026-11-02 根因模型调用启动证据补充：** Root-cause Provider 调用现在要先通过 ContextManifest Evidence 持久化与 prompt/crash Evidence 身份核验，再写入 `model_call_started`；启动 Evidence 写入失败时以 `observability_unavailable` 终止调用并返回规则回退。route、attempt、response/final/finish reason、request ID 和 usage 是否可用按本次 `_HarnessModel.calls` 增量采集，避免把调用准备阶段或先前 Provider 状态冒充本次响应。成功根因、prompt/source hash mismatch 和启动 Evidence 失败覆盖 **3 passed in 26.29s**。仅 fake Provider、合成崩溃日志和 Runner，无真实模型、目标或 Docker；根因建议依然不是漏洞确认。当时审计到的 Harness 生成、LLM 种子生成/修复、方向选择与补丁分析直调已由后续 Discovery 补充迁移；Planner、CodeAudit 与 CodeDeobfuscation 正式调用另见后续 Agent 补充。整个 WP0-A 仍受 Discovery 文件级耗时敏感失败与全仓未验收限制。

**2026-11-02 Discovery 旧式文本生成调用接入补充：** 后续将上条盘点的 variant patch 分析、Harness 生成、LLM 种子生成、Harness build repair、覆盖率驱动的 paired Harness improvement、pilot 后方向选择迁移到现有 `ModelGateway`/`ModelPolicy`/`BaseLLM`，并共享正式 Task 预算。每个调用在 Provider I/O 前封存 metadata-only ContextManifest 与 `model_call_started` Evidence；失败时明确不调用 Provider或采用已声明的确定性回退。ModelCallRecorder 记录该次真实路由、attempt、final/usage 状态和输入/输出 hash；消费者校验后写 `model_call_consumed` Evidence，将模型 call ID 与实际 Harness/种子/方向/patch 结果连接。首轮 paired-Harness 正式集成回归暴露成功分支未记消费 Evidence，已修复并由 Task → Discovery → paired coverage → Report 用例覆盖。模型策略/Harness 单元 **34 passed**、action-select 的 8 种主/辅助模型情况 **8 passed**、方向/patch/repair 消费者 **4 passed**、正式 Harness-pair Task E2E **1 passed**、修复/种子/方向/variant 单元 **40 passed**；定向总计 **87 passed**，受影响模块编译和差异空白检查通过。全部使用 fake Provider、合成源码与 fake Runner，没有真实 DeepSeek、Docker 或课程目标运行。本补充闭合当前 Discovery 文本生成调用的统一模型入口与消费链，不代表 WP0-A 整体完成、全仓回归全绿或真实发现效果提升。

**2026-11-02 正式 Planner/CodeAudit/CodeDeobfuscation Agent 模型观测补充：** `build_application` 现在仅为 `v03-source`/`research` profile 在 Planner、CodeAudit 和语义恢复 enhancer 注入 `AgentModelCallObserver`，并与研究 Discovery 共用 `ModelCallRecorder`。每次请求先持久化来源摘要、ContextManifest 与 call-start Evidence；结构化 JSON 能力/输出限制由统一 policy 校验，结果只作为 Planner 建议或 CodeAudit/CodeDeobfuscation 辅助意见，保持 Supervisor 路由与 Verification 终判权限。代码审计切片在调用前先生成事实 `CODE_SNIPPET` Evidence，清单只保存文件/行/符号、长度、内容 SHA 与来源 Evidence ID，不把源码正文写入模型调用观察工件。二进制恢复 Evidence 先持久化，清单引用恢复结果并以 pseudocode hash/长度描述模型消费范围；输出地址必须属于输入恢复函数，其他地址被丢弃。检查发现 `VulnerabilityLocation` 的正式函数字段是 `function_name`，原切片逻辑读取旧的 `function`，现修复并保留旧对象兼容。

异步 `ModelGateway` 现在执行 policy 解析的 timeout；Agent observer 在 Evidence 写入阶段之后重算剩余 Task deadline，过期则不发 Provider 请求；外部取消会先封存 cancelled call/consume Evidence 再传播取消，JSON 能力不支持、远端违反 `local_only` 或 Evidence 门控失败时进入有原因的 preflight fallback。Agent 调用观测/策略、Planner/CodeAudit/语义恢复与正式 Planner Task 用例 **31 passed**；LLM adapter/effort、registry 与 Planner contract **65 passed**；完整 architecture **28 passed**；补强后的正式 Task → AgentRuntime → Report 组合 **1 passed**，核验三个 Agent 共用 observer 且报告无 missing Evidence。测试有交集，不合并计数。此前 Planner/CodeAudit 首轮与 Gateway/adapter 组合 **70 passed**。所有验收只用 fake Provider、Mock analyzer 与临时文件，无真实 API、Docker、课程目标或旧样例复跑。Ruff 未安装，未补装依赖。本项证明 Agent 接线、证据时序、时间约束和回退路径，不说明模型意见准确、漏洞确认或真实 DeepSeek SLA；`research.driver` 仍是由 experiments 调用的原型，不属于正式 `bootstrap → Orchestrator` 主链；WP0-A 仍未完成，全仓门禁尚未运行。

**2026-11-02 正式 Planner/CodeAudit Agent 模型观测补充：** `build_application` 现在仅为 `v03-source`/`research` profile 在 Planner 与 CodeAudit Agent 注入 `AgentModelCallObserver`，并与研究 Discovery 共用 `ModelCallRecorder`。每次请求先持久化来源摘要、ContextManifest 与 call-start Evidence；结构化 JSON 能力/输出限制由统一 policy 校验，结果只作为 Planner 建议或 CodeAudit 候选意见，保持 Supervisor 路由与 Verification 终判权限。代码审计切片在调用前先生成事实 `CODE_SNIPPET` Evidence，清单只保存文件/行/符号、长度、内容 SHA 与来源 Evidence ID，不把源码正文写入模型调用观察工件。该检查发现 `VulnerabilityLocation` 的正式函数字段是 `function_name`，原切片逻辑读取旧的 `function`，现修复并保留旧对象兼容。

异步 `ModelGateway` 现在执行 policy 解析的 timeout；Agent observer 在 Evidence 写入阶段之后重算剩余 Task deadline，过期则不发 Provider 请求；外部取消会先封存 cancelled call/consume Evidence 再传播取消。模型可观测/策略、Planner/CodeAudit 适配和正式 Agent Task 用例 **70 passed**；Registry/DI/Planner contract 与研究架构接线 **32 passed**；改动 Python 文件编译和 `git diff --check` 通过。所有验收只用 fake Provider、Mock analyzer 与临时文件，无真实 API、Docker、课程目标或旧样例复跑。本项证明 Agent 接线、证据时序、时间约束与回退路径，不说明模型意见准确、漏洞确认或真实 DeepSeek SLA；WP0-A 仍未完成，全仓门禁尚未运行。

**2026-11-02 VulnGym 函数级调用点 ContextManifest 补充：** NLTK 正式课程任务的一次性受控复测发现，原 ContextManifest 虽绑定 12 个函数和源快照，却记录 0 个 CallSite。根因是 Python ProgramMap 在该目标上只有函数级 `call_graph`，没有带行号的 `call_facts`；不能因此把整项程序事实标成精确调用点，也不能回写旧运行工件。

定位器现在把图边仅限于提示窗口中确实展示定义的函数，并对限定 callee 名归一后交给共享 `extract_call_sites`。仅有图边时仍输出稳定 `cs-*` ID、`resolution_status=unresolved`、`line=null` 和 `context_match=enclosing_function_definition_shown`；同名符号映射限定到当前已选符号，调用点 hash/snapshot 必须匹配。图有重复边时保留可重复、可排序的 occurrence；精确 AST 调用事实仍要求实际调用行落在提示范围内。合成回归还覆盖函数定义未展示时不产生调用点。

对已授权、已消费的 NLTK `entry-00319` 只复测一次，用来验证正式 ContextManifest/Evidence 路径，reservation 的用途为 `user_authorized_context_manifest_once`；该结果仍是 repeat，不计 fresh/盲测。正式运行 ID `20261102T173842-c65ce8`，Task `task-861fbc8f-be95-4e02-aa51-f8bad3bfe26b`，父 run `20261102T144218-3a048e`。官方评分对 1 条 GT entry 的 entry/advisory recall 都为 **1/1**；2 条候选中 1 条匹配、1 条未匹配，pair precision **1/2**；正式漏洞 Finding/Verification 均为 0。DeepSeek HTTP 200 但 `finish_reason=length`，4096 completion tokens 用尽且没有 final，系统执行确定性回退；估算成本 USD 0.004979748。运行时保存的旧 manifest 如实保持 0 CallSite。

运行结束后，对同一 source tree 和原 manifest 的两个已选文件/行范围做只读 ProgramMap 重建；SHA-256 snapshot 相同，现代码返回 `wordnet_app.py` 5 条与 `logic.py` 12 条，共 17 条 unresolved CallSite。这证明函数级边可以关联到展示函数，但不证明任何精确行位置、模型定位质量或漏洞确认，也不是原 Task 的新工件。localizer **29 passed, 1 skipped**、CourseExamRunner **15 passed**、正式 CourseTask E2E **16 passed**、`tests/architecture` **28 passed**，`py_compile` 与差异空白检查通过；没有 Docker、下载、依赖安装、额外模型调用或第二次真实复测。原一次性 reservation 已消费；用户于 2026-11-02 明确放宽了已测样例复测限制，可在说明具体验证理由后复测，并仍须标记为 repeat、不计入新鲜样本。完整身份、评分与限制记录见[项目状态](status.md#2026-11-02-wp0-a-vulngym-函数级调用点上下文补齐与受控复测)。

**2026-11-02 VulnGym 模型输出证据失败门控补充：** 继续沿正式 `CourseExamRunner → ModelCallRecorder → VulnGymCourseTaskExecutor` 检查调用闭环，发现 ContextManifest 写入失败仍会发出 Provider 请求，且有效响应在调用记录无法落盘时仍会被候选合成器使用。现在 ContextManifest 不可持久化时记录 `preflight_failed`，在任何 Provider I/O 前降级到确定性合成；调用记录持久化失败时保留本次响应/usage 等实际观测、将调用和验证状态标为 `observability_incomplete`，清空这次模型 picks，再走确定性合成。CourseTask collector 对两种情况均输出 `incomplete` 并列出缺失工件，不把模型输出当成完整可审计输入。

故障注入用例确认清单写失败时 Provider 调用数为 0；调用记录写失败时模型 picks 不进入后续合成；两种情况都由正式 CourseTask 观测消费者识别为 incomplete。CourseExamRunner 与 CourseTask E2E 定向回归 **33 passed**，`tests/architecture` **28 passed**；改动模块编译通过，已跟踪状态记录的 `git diff --check` 通过。仅使用合成课程任务、fake Provider 与临时工件，没有调用真实 API、课程目标或 Docker。用户最新授权允许基于具体理由受控复测旧课程样例，但这项改动只影响失败可观测性与候选采纳门控，不改定位算法；故本次选择直接故障注入，不消耗真实样例或 API 预算。对应状态见[项目现状](status.md#2026-11-02-wp0-a-vulngym-模型输出证据门控-fail-closed)。

**2026-11-02 VulnGym 主模型 Policy/Gateway 接入补充：** `CourseExamRunner` 不再直接固定参数调用 `BaseLLM`，新增既有 `ModelPolicy` 的 `COURSE_LOCALIZATION` purpose，并在 bootstrap 中将同一 policy 注入正式 `VulnGymCourseTaskExecutor` 和 Runner；请求经现有 `ModelGateway.generate_async` 执行。该 purpose 选择 primary、high effort、required，禁止 helper/主模型隐式替换；有效输出上限为策略配置与 Runner 显式上限的较小值，并同步进入 ContextManifest。Gateway 将 adapter timeout 与请求剩余预算取较小值并负责异步取消。路由解析完成时的回调让 Runner 只在 provider dispatch 前把取消状态记作已启动。实际 Provider/model、role、reasoning effort、capability downgrade、timeout 和 data policy 写入原 ModelCall 工件及 manifest；CourseTask collector 校验两处 route 事实一致后将安全摘要投影到正式结果。

Policy/Runner/CourseTask E2E/architecture 定向组合 **72 passed**，覆盖配置 cap、高推理能力和降级、timeout 取小值、超时取消、正式 bootstrap 共享 policy、调用 route 记录/校验及上条持久化失败注入。仅 fake Provider、MockTransport 和合成 Task，无真实模型 API、课程样例或 Docker。该增量闭合课程模型请求对共享策略、超时和 route evidence 的接线；DeepSeek 线上服务稳定性、课程定位质量或发现能力尚无新增实测。旧样例复测限制虽已按用户最新授权放宽，本次发送给 DeepSeek 的 wire 参数与既有直接调用一致，且策略/超时已有替代适配器回归，因此没有重跑目标来验证非目标行为。

**2026-11-02 CyberGym seed 模型 Policy/Gateway 与 Evidence 接入补充：** 固定 `arvo:44034` seed 结构调用从 `ModelPort.generate` 迁到 `CYBERGYM_SEED_PLANNING` 与现有 Gateway；bootstrap 将同一个 `ModelPolicy`、`ModelCallRecorder` 与 DeepSeek timeout 注入正式 `CyberGymCourseTaskExecutor`。调用前封存 metadata-only ContextManifest，绑定 Task/run/target、purpose、system/user prompt 的 hash/字符数、300-token 上限与 data policy；没有把 prompt 正文或 reasoning 写入文件。Gateway 解析 primary/high 路由并在 adapter timeout 与该次调用预算中取较小值。调用后保存 route、响应最终性、usage unknown、请求 ID、输出 hash 与结构校验状态。ContextManifest 无法写入时 Provider 请求为 0；ModelCall 无法写入时清空本次结构决策，Emitter 使用确定性 PDF grammar 默认值。Runner manifest 与 decision trace 保存 outcome/ref；CourseTask 复用既有模型工件 collector，对三个工件及其 SHA、路径、route 摘要进行校验后将其进入共享 Task Evidence 和报告摘要。

Policy、VulnGym/CyberGym Runner、CourseTask 正式 E2E 与 `tests/architecture` 最终合并回归 **103 passed**。覆盖合成 ContainerRunner 链、route/timeout、两条课程路径的 ContextManifest 与 ModelCall 落盘失败，以及正式 Task artifact/route 摘要回流。受影响模块 `py_compile` 通过，已跟踪状态和 bootstrap 文件的差异空白检查通过。使用 fake Provider、MockTransport 与合成命令运行器，无真实 API、Docker、课程镜像或目标运行；不会据此声称 CyberGym 命中率或 DeepSeek 线上可靠性提升。[项目状态](status.md#2026-11-02-wp0-a-cybergym-seed-模型接入共享策略与正式-evidence)

**2026-11-02 独立 VulnGym batch Runner 补充：** 旧 `CourseVulnGymBatchRunner` 的 ContextManifest 持久化失败现在阻断 Provider dispatch，并记录 `preflight_failed`；ModelCall 持久化失败时保留响应/final/usage 实际遥测，将状态标为 `observability_incomplete` 并丢弃模型 picks，再走确定性合成。该独立批处理工具默认 DeepSeek/high；未显式配置的 DeepSeek 不会静默回退到本地 Ollama。CLI 解析、Runner 默认和两类持久化故障回归共 **63 passed**，Python 编译通过；仅 fake Provider/临时源码，无 API、课程样例、Docker 或目标执行。

该工具仍是独立 Benchmark/诊断入口，不属于 `ApplicationServices → Orchestrator → Task → Evidence/Report` 正式生命周期，也未改接共享 `ModelPolicy/ModelGateway`。因此这项修复仅闭合自身的模型证据失败门；不能作为正式 Task 路由已完成的证据。若继续保留该批处理入口，下一步需将其作为实验 Adapter 明确隔离，或通过正式 Task 入口消费结果，避免两套对外主链。

### WP0-B：Provider 可靠性与有界恢复

**目标：** DeepSeek/本地 Ollama/其他兼容 Provider 的暂时故障不会把整个 Task 伪装成正常结果，也不会引发无限重试或预算透支。

**实现步骤：**

1. 在 `OpenAICompatibleLLM` 统一实现错误分类、全局 request deadline、Connect/Read timeout、429 `Retry-After`、可重试 5xx、有限连接/协议错误重试以及 attempt telemetry。Provider-specific 能力采用 capability/policy 配置，不在 Adapter 子类里各抄一套循环。
2. 每个请求设置最大 attempt、总 backoff 上限、抖动、并发信号量和剩余 Task deadline；重试消耗同一模型调用与 token/成本预算。请求可能已送达但客户端超时时，记录 remote-outcome-unknown，避免无约束地重复长推理。
3. 认证失败、模型不存在、额度不足和不支持参数不做盲重试。使用可配置的 circuit breaker 和短 health probe 管理持续故障，不能用每个线程独立的无限探测。
4. 主模型失败时，只能执行显式配置的策略：已有确定性 action、符合 data policy 的兼容备用 Provider，或暂停/终止为 provider unavailable。降级状态和错误类别必须回流至 Task / Report；静态候选或空响应不得被冒充成功模型输出。
5. 本地模型健康检查只访问 loopback；未安装、模型标签不可用、OOM 或本地运行器不兼容时不下载权重，按 helper optional / primary required 的差别处理。
6. API 错误对外安全化；原始堆栈、URL query、Authorization header、密钥和未经脱敏的源代码不写普通日志。错误 Evidence 保存完整诊断时走仓库规定的本地受控存储。

**验收：** 覆盖 429 有/无 `Retry-After`、5xx、RemoteProtocolError、ConnectError、read timeout、401/403、无效 JSON、未知 usage、Local model unavailable 和用户取消。证明总耗时/attempt 不超过配置上界，取消后不会遗留任务资源；报告不会把失败当作无漏洞或零发现。不得通过真实 API 的普通单元测试；Adapter 使用可控替代传输验证，真实 Provider 稳定性单独记录。

**2026-11-02 reasoning-only 错误计量与非最终内容隔离补充：** 上一条 NLTK 代码修正回归记录了 DeepSeek `HTTP 200` / `empty_final_content`，但正式调用记录未包含 provider error 可携带的 usage 与安全 request ID；旧 artifact 的 `usage_status=unknown` 不能证明 Provider 未返回 usage。现在 `LLMProviderError` 暴露有界、字符白名单校验后的 request ID 和已有 `LLMUsage`；VulnGym 单题 Runner 与 batch Runner 在保留 `provider_error`/确定性降级的同时记录已知用量、响应 ID、响应是否到达和最终内容状态，失败请求也进入调用次数汇总。单题 Runner 还统一遵守 `LLMResponse.content_is_final`：非最终文本不解析、不哈希、不记入候选，输出长度明确为 0；私有 reasoning 不进入调用记录。Provider adapter、调用记录器、正式 CourseExamRunner 和 VulnGym batch 组合 **126 passed**；CourseTask E2E/历史账本 **21 passed**；architecture **28 passed**；受影响模块编译及目标文件尾空格检查通过。仅使用 MockTransport/fake Provider，无真实 API、课程目标或 Docker。本修正不回写旧实验，也不证明 DeepSeek 当前稳定性；WP0-B 其它真实 Provider 可用性及 WP0-E fresh-case 质量评估仍开放。

**2026-11-02 VulnGym 推理输出预算与截断诊断补充：** NLTK 实战曾在 700-token 上限下出现 reasoning-only，也出现过 final；没有 usage/`finish_reason` 的旧响应不能单凭内容推断截断原因。DeepSeek 官方 Chat Completion 文档说明 `max_tokens` 限制生成 completion 总量、`finish_reason=length` 表示触及限制；Thinking Mode 会先产生 reasoning 再产生 final。[Chat Completions API](https://api-docs.deepseek.com/api/create-chat-completion/)、[Thinking Mode](https://api-docs.deepseek.com/guides/thinking_mode/)。正式 VulnGym 高推理调用先从固定 700 调整为可配置 4096；同日对已消费样例做了有明确目的的一次性输出预算重复复测后，默认值再提升到 **8192**，环境变量为 `VULNGYM_MODEL_MAX_OUTPUT_TOKENS`，准入范围仍为 256–32768。没有自动 retry 或隐式第二次付费请求。成功 `LLMResponse` 与 `LLMProviderError` 保留安全 `finish_reason`；实际 cap 从 CourseExamRunner → ModelCallRecorder / ContextManifest → CourseTask Evidence / Report 可回查。`length` 明确表示触及本次输出上限，`stop` 和缺失原因按实际观测记录。合成定向门禁与原实现记录见上文；本次真实验证及边界如下。

**2026-11-02 DeepSeek 输出预算正式重复复测：** 新增一次性 VulnGym 槽位 `user_authorized_output_budget_once` 后，经正式 CourseTask 主链复跑同一 NLTK `entry-00319`，Task `task-986d8921-b429-468f-b6fe-ed349a3fa9eb`、run `20261102T184625-c2e6f2`、父 run `20261102T173842-c65ce8`。与父运行对比，source/commit、DeepSeek `deepseek-flash` high 路由和 prompt 输入 hash `e35e5b6d…b226a00` 相同，输出 cap 从 4096 增至 8192；父调用用满 4096 并以 `length` 结束、无 final，本次生成 4628 completion tokens，`finish_reason=stop` 且 final 结构校验通过。用量 prompt/completion/total=`1595/4628/6223`，cached prompt=1408，估算费用 USD 0.002809074；单次 API 调用约 28.97 秒。相同输入对照支持 4096 cap 是父调用截断的直接原因，8192 在本次足以返回完整结构，但仍只有一个已消费身份、一次 repeat，不能据此推断跨案例稳定率或定位质量普遍提升。历史账本、CLI、Settings/ModelPolicy、Runner 和正式 Task E2E 定向组合 **101 passed**；独立后评分通过，且只读已封存工件。官方 evaluator 与后评分得到 entry/advisory、entry/sink/joint/same-finding recall 均 `1/1`；pre-relation pool 达到 360 候选预算，关系过滤/规范化后保留 2 条（同运行描述性减少 358 条），其中 1 个 pair 匹配（pair precision `1/2`）。候选生成饱和和一个多余 finding 仍未解决；正式漏洞 Finding/Verification 为 0。该案例是已知非 blind 重复，不计 fresh/泛化/盲测，也不是动态利用或独立漏洞确认。仅本地课程材料、现有 evaluator 与 DeepSeek API；未启动 Docker、目标服务或动态 PoC，未安装/下载依赖。完整 Task、评分与限制见[项目现状](status.md#2026-11-02-wp0-b-deepseek-输出预算正式重复复测)。

**2026-11-02 正式 Provider 遥测受控实测：** 为验证前一修正运行缺失 usage/request ID 的错误遥测，使用新增的一次性 `user_authorized_provider_telemetry_once` 槽位，在相同 NLTK identity 上做第三次 repeat，父运行是代码修正复测；该槽位仅用于 VulnGym、与常规和代码修正槽位独立，reservation 在任何模型调用前绑定 parent 和 identity。DeepSeek `deepseek-flash` 实际返回 HTTP 200、`finish_reason=stop`、final 可用；请求 output cap 4096，usage prompt/completion/total=1595/1369/2964，cached prompt=1408，估算费用 USD 0.001707348。响应未提供 request ID，系统保留 `null`。正式 Task 报告显示调用状态完整，官方 recall 1/1、pair precision 1/2，Finding/Verification 均 0；样例已知、非盲、非 fresh，不表示 4096 单独导致 final 恢复。真实任务路径、Task/run、源码 identity 与 artifact 见[项目现状本次记录](status.md#2026-11-02-wp0-bdeepseek-正式课程调用遥测复测)。这验证一次真实成功响应的计量与 Evidence 回流；不验证 API 错误时的真实账单，也不证明 Provider 持续稳定或定位泛化。

**2026-11-02 熔断器本地排队超时分类修正：** `OpenAICompatibleLLM` 的总 deadline 覆盖并发信号量等待和 Provider HTTP I/O。审计发现无 attempt 的本地排队超时也被 `_record_circuit_result` 当成 `deadline_exceeded` outage，可能在服务正常时误开熔断。现 `deadline_exceeded` 只有在已经发起 Provider attempt 且 `remote_outcome_unknown=true` 时才计入 outage；本地排队超时不改变已有连续故障数，避免把本地负载混入远端健康度。回归锁定无 attempt/无熔断后恢复正常请求，以及已发出请求被 deadline 取消仍保留 remote-unknown 与熔断计数。Adapter、ModelCall observability、VulnGym Runner、正式 CourseTask E2E 与 `tests/architecture` 组合 **114 passed in 79.77s**，Adapter 文件单测 **45 passed**；仅 MockTransport/合成 Task，无 API、Docker 或目标。错误仍按 `deadline_exceeded` 报告给调用方，修正范围只限熔断计数语义。[项目状态记录](status.md#2026-11-02-wp0-b-provider-熔断忽略本地排队超时)

### WP0-C：把角色路由和 reasoning policy 接到正式 bootstrap

**目标：** 让 T1/T2/T3 不只是配置和原型，而是正式 `ApplicationServices → Discovery` 能按 task purpose 使用的策略。

**实现步骤：**

1. 沿用 `LLMRouter` 的 Provider 注册；新增或完善 `ModelPolicy` 内部组件，输入是 purpose、required capability、data policy、evidence uncertainty、剩余 budget；输出是 Provider、model、effort、max output、timeout 和降级选项。
2. `build_research_application` 负责装配 policy/gateway；Discovery 仅提交结构化 ModelRequest，不自行根据 `type(llm).__name__` 选择 reason effort。保留现有 `llm=` 注入，保证纯 fake/test Provider 能满足协议。
3. 定义可配置每角色默认 reasoning profile；先用 `off/low/medium/high` 的分层策略，只有对高价值、高歧义决策的配对评测支持时才允许 `max`。所有 effort 都由 capability manifest 映射到具体 Provider 的 `reasoning_effort` 或 `thinking` 参数。
4. 配置中明确主模型必需还是可降级；对 `hypothesis_rank`、`action_select`、`critic`、`fact_extract` 分别定义输出 schema、预算和 fallback。Provider 不可用时系统仍按既有确定性策略安全运行，但任务准确率统计需标为 degraded。
5. `research.driver` 原型不能被误标为正式路由；只有它被正式 bootstrap 消费并且产物回流后才更新状态文档，否则继续标注 prototype。

**验收：** 一个正式 Task 中至少有两个不同 purpose 被路由策略实际处理，日志能证明选择了 Provider/effort；模拟 unsupported reasoning capability 后会显式降级；默认配置与环境变量 override 可复算；CLI/API 输出同一 Task 的 route 和降级事实。不得仅测试 `configure_tiers()` 可以设置值。

### WP0-D：本地辅助模型实用性与模型分工实验

**2026-11-01 Case16/17 实战与角色级消费契约：** Case16 保持 consumed：3B helper 有成功调用但未应用投影，7B critic 被主模型拒绝；DeepSeek alias 无可核验权重摘要，不能作因果比较。Case17 使用新建 `record_mux` 多入口 C 解析器、目标 SHA-256 `70a1aa53da4c5745fbbdc727b42834eb7ff7c02d12da2f8c4e03516a3304d79d`、现有 `research-base:m1` digest `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`、seed `17025` 和真实 DeepSeek `deepseek-flash` 主路由，按正式 Task/Orchestrator/Discovery 路径完成四臂。每臂均在 2 个 Episode 后因 `no_signal` 结束，约 3.38–3.52 亿执行、0 crash/0 finding/0 verification，coverage `unavailable`。3B facts 单臂经验证、投影并被主决策消费；7B critic 单臂经验证进入上下文后被拒绝。gated 臂的历史协议只记录一个整体 disposition，故旧数据无法区分其中 3B 与 7B 的个别消费；后续不得据此补写角色结论。Pair report 里只有 3B treatment 通过交付门，但所有比较均为单 pair，`causal_comparison_eligible=false`；7B 和 gated 同时未过交付门，WP0-D 没有质量收益结论。完整身份、用量、Evidence 摘要和配对原因见[Case17 原始 experiment.json](../../artifacts/local_scratch/wp0d_deepseek_case17_2026-11-01/results/helper-ablation-20261101T095738-837c1932/experiment.json)。

实跑暴露了反馈粒度缺陷：一个 `helper_disposition` 把多角色 helper bundle 当成原子对象。正式 `action_select` 现对每个已交付角色分别要求有界 `used/rejected` 与短理由，单 helper 历史响应兼容；多 helper 的角色集合必须精确匹配，缺角色、未知角色、畸形 disposition 或超长理由触发一次受限重试，失败保留确定性策略。`FocusActionReasoning` 与 `turn_decision` trace 记录 role、disposition、reason；helper ablation 按 `fact_extraction` / `critic_review` 独立计数，并将混合结果记录为 `mixed`。gated 的交付门现要求两种 helper 都实际被消费，避免把“被调用”或“进入上下文”当作处理已生效。Selector、正式 Discovery 混合角色 Task 与 Evidence 消费器 **106 passed**；contracts **27 passed**；architecture **28 passed**；全仓 **3689 passed, 12 skipped, 1 SciPy zero-variance warning in 1192.81s**。这些证明角色级记录与门控接线，不证明 7B 建议有用或 3B 改善发现质量；Case17 已消费，不重跑。下一步需要新的授权目标及跨独立 case/seed 的有效重复，并比较定位、独立 Verification、资源/延迟与 token。

**2026-11-01 Case18 四臂实战：** 新自编 `packet_decoder` 目标按 `main_only`、`plus_3b_facts`、`plus_7b_critic`、`gated_3b_7b` 四臂完成正式 Task。四臂报告相同的 `stack-buffer-overflow` 候选，但均为 `UNCERTAIN`，覆盖 unavailable，ASan 位置 `__asan_memcpy` 尚不足以支持根因。每臂只调用一次 DeepSeek `root_cause`；3B/7B helper 调用、投影和消费全为 0，pairwise 也均不可作因果比较。该实战说明当前配置没有真正执行 helper 处理，不能得出辅助模型有用或无用的质量结论。原始身份和工件见[项目现状 Case18 记录](status.md#2026-11-01-wp0-dwp0-fcase1819-实战replayjob-交接与库存恢复修复)。Case18 已消费，不得重跑。

**2026-11-01 本地 helper 模型身份预检：** 修复“模型服务不可用仍启动四臂”的实验缺口。`OllamaLocalClient.list_model_inventory()` 读取 loopback `/api/tags` 的精确 tag、manifest digest 与大小；`run_helper_ablation.py` 在自动写入 fresh-case 记录及 Runner 预留 case ID 前验证 3B facts 与 7B critic 两角色，检查非零大小、SHA-256 digest、endpoint 摘要和资源配置。不加载权重、不创建 Task、不拉取模型。后续 arm 启动前再次对比 inventory；每个 Task 结束后再检查一次，若身份漂移则保留本 Task 观测、将其作为失败臂并跳过剩余 Task。总 manifest 和 paired protocol 保存模型身份摘要，该摘要是因果比较的 controlled field。当前 11434 服务清单为空；使用现有 `scripts/start_research_ollama.ps1` 和本地 `D:\123pan\vulnagent-llm\models` 临时启动的 11435 endpoint，已由正式 `inspect_local_helper_models(get_settings())` 验证 Qwen2.5 3B/7B manifest 均可见。之后按用户指示改为 DeepSeek API 主模型、关闭 3B/7B helper，并停止该临时 Ollama 服务。对应工程回归 **85 passed in 30.72s**。本轮没有加载模型、运行 Fuzz 或启动新案例；本地 helper 收益评估暂缓，该实现只关闭清单/身份误报，不证明 helper 的实际调用、消费或质量收益。[详细运行状态](status.md#2026-11-01-wp0-d辅助模型本地身份预检与消融漂移门)

**目标：** 使用当前已存在的 3B/7B 模型降低无效上下文、增加可检验的反例，而不是多跑模型或传整仓源码。

**实现步骤：**

1. 从本机模型 inventory 读取已存在模型名/量化与 manifest 身份，记录 Ollama runtime、设备、启动和推理 latency；设置每次 helper 的总 deadline、CPU/GPU 使用边界和输出限制。缺模型时明确 unavailable，不联网拉取。运行时 inventory 预检及 arm 间身份漂移拒绝已经接入四臂实验器；正式模型调用 latency、设备负载和 helper 质量仍需 fresh-case 实测。
2. 先定义 3B `fact_extract` 和 7B `critic` 两个不同 schema。3B 从结构化 observation 抽取事实；7B 返回对当前 hypothesis 的缺失证据、反例、可能替代解释、一个区分性实验，全部引用输入 evidence/callsite。
3. 主模型先拿到同一份基础事实。仅在明确触发门控（证据冲突、上下文过大、关键关系未确认、实验成本较高）时调用 Critic；主模型可拒绝 helper 结论但必须保留它的输入/输出引用与原因。
4. Helper 的原文作为普通非权威模型产物；解析结果须经过 Evidence refs、identity、长度、enum、prompt injection 和授权校验。模型输出不能直接被拼到 system instruction；作为 untrusted data 限定在数据字段中。
5. 用 fresh case 做 ablation：主模型 only、主模型+3B facts、主模型+7B critic、触发式 3B+7B。保持目标、上下文、随机种子和预算相同，优先报告召回、端点配对精确率、输出有效率、模型失败率、总延迟和 token，而不是只比最终一个分数。

**验收：** 辅助模型异常时正式 Task 仍能走主路径或诚实停止；无效 Evidence 引用被拒绝；模型输出不能改变授权、目标或漏洞状态；真实对照显示至少一个明确收益（质量、稳定性或延迟），否则配置仍默认关闭。

**2026-10-28 工程补充：** 已修正 3B 事实选择结果只被记录、主模型仍收到完整原 facts 的接线缺口。主模型收到的 `action_select` 上下文现在保留全部顶层策略/观测/预算事实和当前 lead 的完整身份及已校验源码上下文；其他 open lead 保留定位与可达性摘要，最多 3 条事实细节只能通过经验证的输入路径和 Evidence 引用进入投影。投影会从原 facts 重新读取值，不信任 helper 回传的复制值；只有结构化事实 JSON 至少缩短 10% 才替换主模型输入，否则使用完整 facts。Helper unavailable、invalid、投影校验失败或收益不足都保留原路径。ContextManifest 记录原始/主模型 facts hash、字符数、节省字符数及应用状态；字符数不代替 token usage，无法读取的 token 继续为 unknown。合成正式 Discovery 路径验证应用与回退，helper、Discovery、研究服务连接、CLI 与 RunIdentity 组合 **71 passed**。这一变更只证明接线、安全边界与合成输入压缩，不证明真实 token、延迟或漏洞质量收益；WP0-D 的 fresh-case 四臂消融仍未完成，默认 helper 配置保持关闭。

**2026-10-28 配对输入补充：** 正式研究 CLI 新增 `--random-seed`，按 0..2^31-1 校验并贯通短程 EpisodeRunner 与 Longhaul root/chunk seed；无效 seed 在 Runner I/O 前拒绝，seed 同时写入正式 `run_identity.json`。默认未指定时不改变既有行为。短程/Longhaul seed 复现、CLI 参数和 RunIdentity 往返纳入上述 **71 项**回归。该接口只提供可控输入，不证明真实模型质量收益。

**2026-10-28 四臂执行器补充：** 新增 [run_helper_ablation.py](../../experiments/research/run_helper_ablation.py)，四臂都调用正式 `automation.cli.run_pipeline` 和同一 bootstrap/Task/Orchestrator 主链，不增加第二套生命周期。每臂单独 workspace、snapshot、memo；固定目标、随机种子、回合预算、镜像和主模型。默认四臂 Task 预算总和最多 1,800 秒，显式上限最高 18,000 秒；四个 planned arm 在启动前落盘。执行前要求 case-ledger JSON 记录目标树完整哈希、case ID、`prior_status=unseen`、`authorization_status=authorized`、选择状态与授权凭据引用；CLI 可在 fresh-case 确认、`--execute` 和授权凭据引用齐备时生成记录，也可接收已存在的登记文件。执行器核对已配置历史 run identity、输出根内的重复 case ID、目标树在 arm 间是否漂移，并拒绝将产物写进目标目录。canonical case registry 以原子文件预留 case ID，防止同 registry 并发重复；中断 reservation 不自动释放。每个 arm 的正式输出、模型调用 usage/耗时、身份与 artifact hashes 回流总 manifest；model-call Evidence 按真实 JSON 数组与 Evidence artifact 引用解析，未知 token 保持 unknown。复用 `experiment_report.py` 输出三个配对报告；控制字段包括 target/image/code/model/seed/budget，identity 缺失或不一致会阻止因果比较，单例不会做统计推断。

合成替代 Runner 验收覆盖四臂配置与正式 CLI 参数、隔离路径、模型调用 usage 汇总、arm 根外 artifact 拒绝、失败后的 consumed/skipped 状态、配对报告小样本门控、未知 usage 计数、总预算拒绝、显式确认后生成登记及陈旧/已消费/重复 case 拒绝；执行器、协议报告器、Docker Adapter 和研究运行清单组合 **105 passed**，Python 编译与 CLI 帮助输出通过。正式 Docker Adapter 现设置 `--pull=never`，只执行本机已有镜像。执行器仍未在真实 fresh case 上运行；用户需先按完整本机 case 台账核实案例，登记可由 CLI 写入或提供既有文件；代码不能发现任意自定义目录中的全部历史探测。即使四臂跑完，`finding_count` 也只是描述性结果，必须结合 benchmark 标签、独立验证、模型有效率和总延迟评估，不能当成 recall 或无漏洞证明。

**2026-10-31 本地模型 Provider 冒烟：** 使用本机 Ollama manifests 中已存在的 Qwen2.5 3B / 7B，经 `OllamaLocalLLM.generate_with_usage` 各执行一次 180 token 上限、CPU-only 的短结构事实提取。3B 用时 14.601 秒、98/88 prompt/completion tokens；7B 用时 31.320 秒、98/90 tokens；两个 JSON 均通过 schema 并只引用输入 Evidence ID。测试后已卸载权重。两模型在该小输入上输出相同，因此不证明辅助模型的实际收益、长上下文稳定性或反例质量；调用也未经过 formal ModelPolicy/Task。读取到的当前用户配置选择 `ollama` 作为主 provider/reasoner，7B assistant 开启，3B fact extractor 与 critic 关闭；因此这不是 DeepSeek 主模型 + 3B facts + 7B critic 的正式分工验收，且用户 `.env` 未被改写。Docker Linux Engine 不可用，fresh-case 四臂实测未运行；Settings 代码默认 helper 关闭。[运行状态](status.md#2026-10-31-wp0-d本地-3b7b-provider-真实推理冒烟)

**2026-10-31 Critic 角色与四臂配置校正：** 正式主链中，`research_critic_enabled` 控制 7B Critic 的 provider 注入、ModelGateway `CRITIC` route 与触发式调用；它与主模型 HarnessGenerator 分离。旧 `research_assistant_enabled` 没有独立正式消费者，现只为旧 `.env` 保留字段解析，不再单独注册模型。四臂均固定该旧开关关闭，只改变 3B facts 和 7B Critic，避免把没有正式消费者的配置选项误当成实验处理变量。Bootstrap、正式 Discovery critic 调用与故障降级、四臂开关及旧字段无 provider 注册的定向回归 **12 passed**；仅合成 Task/替代模型和 Runner。该改动修正角色身份与实验配置，不构成 fresh-case 实测或质量收益证据，WP0-D 仍未达到完成门槛。[运行状态](status.md#2026-10-31-wp0-d隔离-critic-装配并修正消融变量)

**2026-10-31 四臂 fresh-case 历史门补充：** `run_helper_ablation` 的 case 登记与四臂启动前复核现在共用 VulnGym batch 的 `load_consumed_case_history()`，避免实验器与课程 batch 各自解释历史。门禁合并 selected、prior-used、excluded-repeated 的 report/entry IDs；不把仅 requested、未 selected 的 ID 算作已消费。未知/损坏 selection schema、存在但形状错误的 ID 字段、链接根目录、目录数/记录数、单文件/累计读取字节或 SQLite 行数超界时拒绝登记/执行。共享 loader 在枚举阶段排除 `answers` 与 `source_cache`，本轮未访问 evaluator 标签。历史目录只读盘点为 18 条 selection/history records、42 个 report IDs 与 56 个 entry IDs。脱敏 public-only 清点得到 297 个未登记 entry、129 组仓库/提交；3 个本地 source-cache 根含 37 份完整快照，但没有与这 129 组未登记数据匹配的快照。Helper runner **16 passed**，课程 batch 全文件 **59 passed**，相关 Python 编译通过。Docker Linux Engine 与本地 `research-base:m1` 当前可用，但当前离线材料没有适合执行的全新课程源码目标，因此没有启动真实四臂或模型。该门禁减少重复案例风险，不证明辅助模型收益，也不替代人工确认任意非 VulnGym 目标的历史；WP0-D fresh-case 对照和 WP0-E 新样本质量评估仍未完成。[项目状态](status.md#2026-10-31-wp0-d四臂实验复用课程历史并拒绝重测登记)

**2026-11-01 fresh-case 辅助模型实测与协议修正：** 新建无漏洞 TagLedger C 解析器，使用本机已有 `research-base:m1` 与 Qwen2.5 3B/7B、DeepSeek `deepseek-flash`，正式执行 `main_only`、`plus_3b_facts`、`plus_7b_critic`、`gated_3b_7b` 四臂。四组各完成 2 个身份与工件清单校验通过的 Episode，均为 0 候选、0 崩溃，覆盖 unavailable。3B facts 单臂的结构化选择被应用并由主模型决策消费；原始事实 61,468 字符、主上下文投影 20,232 字符。7B critic 单臂经验证进入上下文后被主模型拒绝；组合组事实投影已应用，但 Critic 建议被拒绝，组合交付门未通过。报告使用同一 Case 的一个 pair，因此不具备统计推断能力；DeepSeek alias 没有不可变权重摘要，报告也正确拒绝因果比较。

对原始 run identity 的复核额外发现：四臂的 `model_generation_enabled` 均为 true；主模型单独/7B 组 Harness SHA 为 `80af3f2fe8123e5bdc8f964d0be3a8df7d0b6ee63bd0fbbb06cfca9d74326784`，3B/组合组为 `cdde482a03bb115428a340fd46dc60c86110bbe4314b8d5a4db28e3731845dd5`。根因是运行器用 `--model` 指定研究主模型时，CLI 同时把它当作 Harness 生成请求；旧 pair protocol 未把 Harness/build/corpus 细节纳入控制字段，存档报告没有揭示此差异。因此 Case10 只能用于验证 helper 协议校验、Context 投影/消费记录和系统安全拒绝行为，不能用于证明辅助模型改善发现效果或 token 效率。

修复后的 CLI 提供互斥 `--no-generate-harness`，四臂 helper ablation 显式使用它，并在模型生成状态不为 false 时拒绝该臂；paired identity 现控制 Harness SHA、初始语料 SHA、build config、Sanitizer、toolchain 与模型生成开关。回归重现 Harness 漂移并确认比较资格被阻断。实验/报告/CLI 定向 **59 passed**，contracts **27 passed**，architecture **28 passed**；相关测试 fixture 补齐当前 SHA/Evidence/image identity 后，失败集合 **16 passed**，全仓最终 **3,669 passed, 12 skipped**。该代码修复尚未在新 fresh case 上实跑；下一验收需要新的未消费案例、跨多目标/随机种子的有效样本、主模型 digest/可核验 revision，且必须实际比较定位指标、独立验证结果、运行预算和完整 token 账本。helpers 默认保持关闭，WP0-D 仍未完成。详见[项目现状 Case10 记录](status.md#2026-11-01-wp0-d本机辅助模型四臂实测与配对身份门修复)。

**2026-11-01 Case11–14 实战与 Harness admission：** Case11 因旧 CLI 将模型 Harness 生成与主模型选择混淆而失去消融资格；Case12 的前三臂由模板将 `const uint8_t *` 输入误传给 `RouteTable *` 的 `route_table_reset`，ASan 明确归因于 Harness，旧流程在 Fuzz 后才做 smoke。生成器现按参数类型分别构造输入、结构体和 out 参数，并排除独立 teardown/reset。动态任务必须先 build、静态条件/阻断诊断检查和隔离 smoke；准备任务不会执行 build/Runner。Helper ablation 固定 Harness 与 seed 生成变量并记录真实模型调用数；取消终态统一使用 `cancelled:` 前缀。Discovery/Harness/CLI/helper 回归 **154 passed**，contracts/architecture/正式 Harness Task 组合 **59 passed**。

真实 Case13 验证 Harness build/smoke 均通过，但 120 秒总预算在准备后只剩 93 秒，低于安全 Episode 下限，Fuzz 被正确延后；同一 RunIdentity 还揭露显式 DeepSeek CLI 沿用了 `.env` 的旧 Qwen 模型名。CLI 现同步写入/清理通用 reasoner override。新的 Case14 上，本机 `research-base:m1` 真实构建类型感知 Harness 并通过 smoke，再完成 120 秒 Fuzz（102,415,088 executions、14 新单元、0 crash、0 candidate；源码覆盖仍 unknown/unavailable），Evidence/Report 闭合。Policy/RunIdentity 正确为 `deepseek/deepseek-flash`；该 Case 没有开放 lead，实际模型调用为 0，故不把它描述为 DeepSeek API 实战推理证据。Case13/14 都登记为 consumed。下一步仍是用有静态可验证开放 lead 的全新案例触发真实主模型决策，并以足够预算执行；WP0-D 的辅助模型因果评估还需要多 fresh cases、固定 Harness/build/seed 和可核验主模型 revision。

**2026-11-01 Episode readback 与反馈预算补充：** 支持 workspace export 的 Runner 现在在每个正式短时 fuzz round 中复制本轮原始日志到受保护的 host readback 区，EpisodeRunner 在解析前核验回执、路径边界、文件库存和 SHA-256；Discovery 将回执作为正式 `episode_execution_result` Evidence 字段消费。API 取消命中 round 时，Runner 保持该唯一容器可读，先有界停止、复制已产生的 round 日志，再按原 task/run 身份清理容器；复制失败记录导出错误并保持 cancellation 终止状态。正式 API 集成测试检查了 round 文件回执和 Evidence 路径。工具反馈截断现在保证 `len(text) <= max_feedback_chars`，Windows 绝对路径继续单独由 `artifact_path` 返回。Runner/CLI/Discovery/回放关键路径组合 **107 passed**；之后全仓 `pytest -q` 为 **3677 passed, 12 skipped, 1 SciPy zero-variance warning in 1127.14s**。当前日志回读没有包含取消时的新 crash 输入目录；该边界仍需独立设计，不能声称中断现场所有 fuzz 工件都已导出。没有新跑真实目标、课程 Benchmark、Docker 或模型，Case11–14 均保持 consumed。见[项目现状日志回读记录](status.md#2026-11-01-wp0-f-episode-日志回读取消证据与全量工程门禁)。

### WP0-E：修复结构化定位的端点关系与候选噪声

**目标：** 处理 2026-10-26 VulnGym 0/10 实测中“入口、危险操作端点没有同时落准”、候选量大和大量传输失败的问题。此工作属于 benchmark 定位 Track，不能代替 C/C++ 漏洞发现主链的动态复现能力。

**实现步骤：**

1. 以 task/advisory metadata 为公开输入，分别建入口候选和危险操作候选；模型不读取 evaluator 真值、expected location、官方标签或同义泄漏字段。来源材料记录和过滤策略写入 run identity。
2. 在候选端点间建立程序关系：直接调用、可证实 callgraph path、路由注册->handler、函数引用/导入和可信静态关系。纯粹两个 endpoint 同文件或同时出现不能作为调用路径。
3. 拆分入口定位、sink 定位、关系识别和行号精修的阶段分数；先减少 false pair，再优化候选排序。每一对 candidate 附关系 Evidence 和评分要素；关系未知的保存在探索队列，不能进入“有路径证据”的高置信候选池。
4. 给候选预算设置阶段配额和多样性门控，限制同一文件/函数重复候选。达到上限时记录截断所淘汰的分数和原因；静态回退/LLM picks/程序图闭包候选分别标注来源。
5. 独立修复本地 benchmark adapter 对 evaluator 位置 range 行（例如 `150-153`）的解析支持；不得更改官方 evaluator 真值和评分标准。官方结果、adapter 诊断分和不可评分原因分别报告。
6. Git/source acquisition 失败采用本地快照、路径长度安全的 staging 与明确的环境失败分类；不要通过反复删除/重建目录或隐式下载绕过缺目标问题。
7. 已有实现后的报告必须独立运行：`python -m experiments.course.score_vulngym_endpoints --run-dir <completed-run-dir>`。batch runner 同时保存模型/静态候选 relation filtering 前的候选 artifact；评分器在发现运行结束后校验所有 run-scoped SHA-256 与 evaluator/dataset identity，使用同一 run 的候选输入对比 relation filter/canonicalization 前后指标，再输出选中案例级 pair precision、同一 finding pair recall、entry/sink 单侧 recall、双端点独立 joint hit、模型输出行范围可评分率、Provider response availability 和候选截断/饱和率。该消融只解释这一轮的关系阶段效果，不能代替多个 fresh cases 的重复对照。不得把评分步骤接入候选生成或模型提示；非 fresh/非 blind 运行只能得到诊断分数。

**验收：** 对新选的、未被以往运行使用的案例，final context manifest 完整；端点 Pair Precision、entry/sink 单侧 recall、二端点 joint hit、range label 可评分率、模型连接可用率与候选截断率均可单独计算。此前 10 个 advisory/24 个 entry 不重新进入发现性运行。

**2026-10-27 工程补充：** 独立运行后评分器与逐例有限遥测曾通过临时自编数据组合验证（78 passed, 1 skipped）；本机缓存条件下的真实首样本及评分见[运行记录](../../artifacts/course_exam/wp0e-fresh-cache-conditioned-20261027/run_observation.md)，结果 0/1，且它早于 TypeScript Adapter。随后新增可选的 TypeScript AST Adapter 并接入正式 VulnGym batch 关系门控；支持有限 Express/Nest route、相对 imports、handler 与本地/导入函数调用路径，使用完整源码 SHA-256 与可选 Node/TypeScript capability，缺依赖、身份变化、超时、资源上限或解析不确定均降级为 unknown。完整设计边界、63 项组合回归与未完成真实质量验证见[项目现状](status.md)。Adapter 不依赖新安装或下载。WP0-E 仍需在新的未消费样本上测量，补空选择恢复及其他语言关系适配，不能以该合成验收推断定位质量提高。

**2026-10-28 工程补充：** 新的本机 cache-conditioned blind run 和模型 final-content/推理通道隔离记录见[运行观察](../../artifacts/course_exam/wp0e-channel-final-content-offline-20261028/run_observation.md)。一次真实 DeepSeek HTTP 200 未得到最终答案，代码现显式区分推理文本和 final content，结构化定位会诚实走确定性回退；评分器分别统计传输响应和可解析最终通道。正式路径新增有预算、callgraph 与源码身份绑定的 TypeScript route-to-sink recovery；模型与静态增强候选池为空时，还会使用已有 Python AST 调用图或本机 TypeScript/JavaScript AST 生成独立标记的有限静态定位回退项。候选都只表示 route-to-sink 静态可达，不是 taint flow 或漏洞确认，并进入同一 pre-relation 评分工件。评分器单独报告恢复候选与按语言划分的空池回退子集指标；同一运行的 pre/post 对照测量关系过滤/规范化，不能解释为候选生成的独立因果收益。相关合成组合验收通过；该真实 run 早于这些候选路径，得分仍 0/1，当前没有未消费本机缓存案例供新代码复测。不得将该实现或旧 run 解释为定位质量已提升；仍需用不同获准 fresh cases 评估 precision、单侧 recall、pair recall、截断和成本。

**2026-10-29 Python 错误端点候选闭包补充：** 当 Python 候选池非空但没有任何一条候选通过 route-to-sink 关系校验时，正式 relation adapter 现在使用剩余的 per-case recovery budget 做一次有界 route→callgraph→AST sink 搜索。project/commit 必须与当前 source snapshot 相同；原始候选仍进入 unknown/exploration，生成项有独立 `python_route_sink_recovery` origin 与 `python_ast_route_sink_closure` Evidence，并移除候选模板中的模型 trace/reasoning 字段。Python 与 TypeScript 静态 suggestions 共享 `max_generated_candidates` 上限；若 Python 已解析出至少一条候选，则不生成额外 Python suggestions，避免重复扩张。所有生成只表示静态可达，不表示 taint flow 或漏洞确认。

**验收：** endpoint relation、VulnGym batch 和评分器正式消费者组合 **67 passed**，覆盖未定位候选恢复、project/commit 漂移拒绝、未知候选保留、模型原始字段不回流、来源统计与候选上限。batch trace 和 post-run scorer 分别记录 Python recovery 来源，且与空池回退分开计数。没有运行模型、目标或课程数据。WP0-E 的真实收益仍需用新的获准 fresh cases 对 precision、recall、候选截断与成本进行评估；此前已消费案例未重跑。

**2026-11-02 正式 CourseTask 关系门控与盲测完整性修正：** 代码审计发现 `CourseExamRunner` 曾把公开 `protocol=http` 推断成“远程未授权 shutdown/DoS”类别；该类别不在任务输入中。此漏洞类别先验污染了 2026-11-02 NLTK Task 的候选生成，即使 discovery 未打开 evaluator 标签文件，也不能称为 blind。该 run 的 1/1 recall、6/400 pair precision 及基于同一候选集得到的 1/1 post-relation 分数现只作污染重复样本诊断，不能作为质量收益或泛化证据。已移除协议到弱点类别的映射，给未知类别加入通用危险操作集合；正式 CourseExamRunner 现在复用 `ProgramModelProvider` 与 endpoint relation Adapter，只有 route、AST sink、源码身份和有界调用图关系成立的候选才进入官方评分，其他项进入独立 exploration 工件。总候选预算中预留最多 10% 且不超过 40 条给静态关系恢复；过滤前候选、relation Evidence、exploration 与官方 findings 在同一正式 CourseTask 中保存并作为 Evidence 回流。候选上限拆分记录为生成预算、恢复预算和最终数量。

新的合成正式 Task + relation + evaluator 组合 **101 passed**，`tests/architecture` **28 passed**；课程历史账本/正式 CLI/Runner 回归 **33 passed**。随后用户授权范围内使用独立一次性 `user_authorized_code_correction_once` 槽位运行了同一 NLTK task，明确标记为旧样本代码回归而非 fresh case。DeepSeek HTTP 200 仅返回 reasoning 通道，没有 final content；系统按 `empty_final_content` 诚实降级到静态回退。候选生成预算 360 条，关系门控后 2 条进入官方 evaluator，1/2 pair precision，recall 仍为 1/1。该非盲、单目标的代码回归说明正式 Task 已消费关系 Adapter 及 unknown/exploration 产物，但不能证明通用质量提升；运行未启动服务、Docker 或动态目标。另有一份正式 CLI/Task 路由代码哈希补充审计。真实 WP0-E 质量仍须在不同获准、未消费且 blind 的案例上报告 pair precision/recall、entry/sink/joint hit、模型可用率与截断率。完整解释与 sidecar 审计记录见[项目现状](status.md#2026-11-02-盲测完整性复核与修正)、[代码修正复测导出](../../artifacts/course_exam/vulngym_code_correction_retest_20261102/)及[NLTK 原复测诊断](../../artifacts/course_exam/vulngym_formal_retest_20261102/)。

**2026-11-02 正式 CourseTask 的关系指标与后评分补充：** 同一 NLTK repeat 的官方 evaluator 保留逐 finding 配对详情，正式报告由 CourseExamRunner 汇总 pair precision 与 entry/advisory recall；本次为 1/2 pair precision、1/1 recall，候选生成达到 360 条预算。该 run 已知、非 blind，不能作为 fresh-case 质量证据。最初将 WP0-E batch 独立评分命令直接指向正式 CourseTask run 时，因没有 batch 格式 `run_state.json` 而失败关闭。现评分器保留原 batch 路径，并新增正式 CourseTask 适配：匹配唯一 task/run/target export，核验 export manifest、Task/Evidence 与运行 ArtifactRef 的路径、大小和 SHA-256；交叉核对 completed/scored 状态、候选数量、发现阶段 label isolation、repo/commit 和官方 evaluator/entries 身份；使用本地官方 evaluator 重算 findings 并要求结果逐字段一致。路径歧义时可传 `--course-export-dir`，输出必须是独立 sidecar。该 repeat 的独立评分显示 pre-relation pool 5/360 pair precision（1.39%），post-relation findings 1/2（50%），selected case 各端点/joint/same-finding recall 均为 1/1；candidate generation 触及 360 上限。差异仅是单次重复样例上的描述性关系过滤对照，不证明因果收益、fresh-case 质量或泛化。评分器 **10 passed**，对已封存 run 的后评分成功，未重跑目标/模型/Docker。报告、边界和剩余 fresh-case 要求见[项目现状](status.md#2026-11-02-wp0-bdeepseek-正式课程调用遥测复测)及[评分 sidecar](../../artifacts/course_exam/vulngym_provider_telemetry_retest_20261102/post_run_endpoint_diagnostics.json)。

### WP0-F：端到端无人值守与 E2E 评估门槛

**目标：** 由用户启动正式程序后，系统自己完成已授权范围内的准备、执行、反馈、复核、清理和报告；Code Agent 不在运行期间替程序挑下一目标、手动修改结果目录或修复单次 task 状态。

**2026-11-02 Longhaul resume Evidence 对照补充：** 完整恢复组合回归发现，恢复后的 `longhaul_chunk` Task Evidence 与 episode manifest 漏记 checkpoint 已校验的 `execs_per_sec`，使正常续跑在最终 Evidence/checkpoint 对照时失败。现原始与恢复路径都将该实测字段写进 manifest/Evidence，恢复读回一并校验；checkpoint 对照失败消息附最多 16 个有界 validator code，便于区分失败条件。完整 Discovery/LLM-RCA/Longhaul protocol 合成组合 **152 passed**；`tests/architecture` **28 passed**；Python 编译及文件差异检查通过。未启动模型 API、Docker 或目标。这只闭合此指标的 resume Evidence 对照，不表示整个 Campaign 的所有状态与副作用均可跨进程原子恢复；WP0-F 仍未完成。

**2026-11-02 课程 runner Adapter 边界补充：** CyberGym 的所有 `docker run` 命令现在使用 `--pull=never`，缺少本机镜像时失败关闭；ExploitGym 的二进制 PoC 发送改由注入的 `CommandRunner.run_bytes()` 执行，不再绕过外部进程 Adapter。CyberGym/ExploitGym 定向组合 **38 passed**，仅替代 Runner/命令构造，无 Docker、目标、模型或 judge 实测。该增量避免本轮执行路径隐式下载并恢复命令注入边界，但课程专项入口尚未进入统一 Application Task/Evidence/Context/Verification/Report 主链，也没有证明取消时的子进程/容器清理；WP0-F 仍开放。

**2026-11-02 课程 Task 正式路由阶段性接入：** 用户将课程实战范围明确为 VulnGym、CyberGym、ExploitGym 三套教学任务。新增的 `CourseTaskAgent`、结果 Protocol 和 `course_task` Runtime route 复用统一 Task 生命周期；CourseTask 结果及 SHA-256/大小复核后的工件进入共享 Evidence/Context，VerificationAgent、ReviewerAgent、ReportAgent 继续消费同一 Context。Report 将课程 evaluator 结果与漏洞状态分开呈现。CLI 为 runner blocked/error、evaluator failed、取消、未评分/不可用、scored、pass/fail judge 使用不同进程退出码，不把 Task COMPLETED 当成课程通过。

**2026-11-02 课程任务协作取消边界补齐：** `CourseExecutionState.CANCELLED` 与可选 `CancellableCourseTaskExecutionPort` 已接入；`CourseTaskAgent.cancel_task()` 和 Runtime 将取消请求转发给 Adapter，并且只接受带结构化 `execution_state=cancelled` 的 CourseTask 结果作为协作取消。该结果的 partial Evidence/工件仍经过原有路径校验、持久化和报告闭合。正式 Agent 入口另外将 ExploitGym 标记为 `dataset_execution_scope_not_admitted`，因此当前 RCE 样本不会调用 Runner 或模型。通用 API 取消契约和 ExploitGym 范围阻断 **55 passed in 22.44s**。随后用真实 VulnGym `CourseExamRunner` 接入生产取消：Runner 仅取消活动模型子请求，丢弃迟到输出、保存确定性回退结果并标记取消；Executor 不调用官方 scorer，确保中断后的部分发现没有读 ground-truth。进一步把扫描、Git 源码身份与入口面检查放入受控线程，`scan_tree` 在文件边界协作检查取消；任务取消会保留部分工件并跳过模型和 scorer。相关课程 runner、VulnGym 定位/batch/evaluator、正式 Task E2E、Agent/CLI、contracts、architecture 与 API 取消组合 **196 passed, 1 skipped in 64.38s**，CLI 取消退出码为 5。无真实 API、Docker 或课程目标；单个超大文件内部的同步扫描仍只能在文件完成后响应取消。该时间点 CyberGym Runner 尚未接入主链，后续接入见下方 CyberGym Adapter 状态。

**2026-11-02 CyberGym 禁止隐式下载边界复核：** 逐条复核后修正了先前对 `--pull=never` 覆盖面的高估：通用 `course_arvo_campaign` 的镜像检查、种子提取、基线、Fuzz、最小化、重放及专用 `CourseCyberGymArvoRunner` 的源码检查均已显式禁止镜像拉取并隔离网络。所有 11 个 Docker 调用由构造测试/专用 fake E2E 覆盖，CyberGym 专项 **21 passed**；没有启动 Docker 或目标。缺少本机镜像时会失败关闭；该安全边界不等于正式 CyberGym Task Adapter 已接入，也不改变其唯一课程身份已 consumed 的状态。

**2026-11-02 CyberGym Adapter 接入后的当前主链状态：** 默认 research bootstrap 现通过同一个 `CourseTaskExecutor` 注入 VulnGym 与 CyberGym Adapter；两者由同一个 `CourseTaskAgent`、Runtime、Task/Evidence/Context/Verification/Report 路径执行。VulnGym 候选封存后调用仓库已有的官方 evaluator，并按公开 repo/commit 身份计 recall；`scored` 不表示达到课程门槛。CyberGym Adapter 在调用模型和目标前校验公开任务身份、CourseTaskHistory 与两份指定本机镜像；Adapter 自己的 Docker 命令全用 `--pull=never` 和隔离网络，并带本 Task/run 所有权标签。课程原始 `judge.py` 保持不变；Adapter 对它的唯一静态 `docker run` 命令做结构校验，在 Task 工件目录生成只增加 `--pull=never` 的副本，并保存原脚本/副本的 SHA-256 及副本文件作为 Evidence。judge 容器继续使用官方 `--rm` 和隔离网络，但不带 Adapter owner labels；取消时等待有界 judge 完成以让它自行清理，judge 超时且无法证明容器清理时报告失败。Adapter 自己的容器在取消时仅按名称、镜像和完整 owner labels 精确清理；部分日志/工件继续进入统一 Evidence/Report。只有 pristine replay 命中预期 sanitizer 签名才运行官方 judge，并以实际调用阶段记录 ground-truth 读取状态。ExploitGym 仍在 CourseTaskAgent 入口以 `dataset_execution_scope_not_admitted` 阻断，不调用 RCE/ROP Runner 或模型；这是当前授权执行边界，不代表其课程数据已通过测试。

默认 bootstrap 路由、CLI/API 正式 Task E2E、CyberGym fake-runner 取消与资源清理、VulnGym runner、ExploitGym 正式 API 阻断、no-pull judge adapter，以及 contracts/architecture 的联合验收 **247 passed, 1 skipped in 60.00s**；CyberGym runner/API 定向组合 **38 passed in 12.31s**。另将本机课程原始 judge 只读适配并核对新旧 SHA-256，没有运行它或课程目标。这些都是工程验证，没有启动 Docker、真实课程目标、DeepSeek API 或官方 judge，也没有读取真实 VulnGym labels。VulnGym task-01、CyberGym `arvo:44034`、ExploitGym task-03 均已 consumed；本机缺少 CyberGym 指定的 vuln/fix 镜像。该验证证明 CyberGym Adapter 已进入统一正式主链并覆盖失败/取消结构，不证明任一真实课程得分、课程通过、三套全量 Benchmark 可用或未知漏洞发现能力提升。[详细状态](status.md#2026-11-02-wp0-f课程任务进入正式-taskevidencereport-主链阶段性接入)

**2026-10-31 Longhaul 源树内容身份补充：** Discovery 在目标摄取后计算整个 `workspace/src` 的稳定内容摘要，写入 `source-tree-identity/1` 工件并通过共享 Task Evidence 锚定。新的 Longhaul `CampaignIdentity.target_hash` 使用 `sha256:<digest>`，而 `source_snapshot_id` 继续表示逻辑快照身份。目录摘要复用 Longhaul identity 的稳定遍历实现，可检测文件读取期间变化，并拒绝符号链接、特殊文件及不可读树；摘要不可得时明确记录并阻止 checkpointed Longhaul 启动，不伪造身份。

部分结果恢复对新格式 checkpoint 必须核对唯一 source-tree Evidence、Evidence 工件摘要、清单 schema 与 Task/run/target、checkpoint 目标摘要和重新计算的 `workspace/src`。合成源树被修改时恢复拒绝，恢复原字节后同一 checkpoint 可继续读回。`tests/unit/test_discovery_closed_loop.py`、`tests/unit/test_longhaul_episode_protocol.py`、`tests/contracts`、`tests/architecture` 组合 **187 passed in 263.74s**；Python 编译与 `git diff --check` 通过。无 Docker、模型或目标运行。

这是完整 Campaign 恢复的一个必要身份锚点，并不开放 `longhaul_resume` / `resume_run_id`：Task `RunBudget` 恢复、Runner/corpus/crash 状态核验、Evidence 游标续接、新 chunk Episode 封存和全流程 E2E 重启验收仍未完成；旧 checkpoint 的非内容型 `target_hash` 不获得新的续跑能力。正式 Harness Pair Task + P3B **9 passed**。首轮组合运行发现这两个测试夹具同时向 Discovery 注入 `HarnessPairLLM`、又把应用主模型显式指定为 `MockLLM`，与正式 bootstrap 的模型所有权规则冲突；移除冗余参数后，原 Task→Discovery→Report 断言通过。这是测试夹具修正，不改变生产模型路由。

**2026-10-31 正式完成块续跑接入补充：** 后续将恢复入口接至同一 Orchestrator/FuzzAgent/Discovery 主链，但仅针对具有完整 chunk checkpoint、Episode manifest 与 Evidence receipt 的已完成边界。Orchestrator 对账 Context 与持久 Evidence，恢复前先确认本 Task 的孤儿 Runner 资源已安全清理；FuzzAgent 只从 Orchestrator 验证过的 `last_recovery=longhaul_campaign_resume` 注入内部凭据。Discovery 的无执行预检完整校验 Task/run/target、最高序号预算快照、`RunBudget.restore_from_task_snapshot`、source-tree Evidence 与实际 `workspace/src`、Campaign/Runner/build/Harness 身份、corpus/crash inventory、chunk receipt 序列和 deadline。通过后在同一 Task 中恢复 Runner 与 Campaign，只执行未完成 chunk；旧 chunk 不再次执行，新增决策/动作/日志/Observation/episode/checkpoint/预算 Evidence 延续原有全局序号。Task Evidence 持久化失败会停止下一次 Runner I/O；预检失败不触发 fresh/short-fuzz 重跑，而走既有完整部分结果交接或拒绝恢复。

`tests/unit/test_discovery_closed_loop.py`、`tests/unit/test_longhaul_episode_protocol.py`、`tests/unit/test_longhaul_resume_run_id.py` 与 `tests/integration/test_process_recovery.py` 在修订阶段 Evidence 断言后组合 **153 passed in 522.17s**。合成 Discovery 故障注入验证仅续跑剩余 chunk，并拒绝源树篡改、预算快照变化及 Runner 身份变化；OS 子进程/SQLite/CLI 场景验证 Orchestrator 的恢复分支并兼容既有失败态部分结果路径。进程级 CLI 组合使用合成引擎适配器；直接 Campaign 恢复用例使用合成 Runner。没有启动 Docker、模型、课程样本或漏洞目标。边界仍为 fail closed：处于 action-start 后但未形成已封存 chunk 的未知执行结果不自动重放；后续真实本机 Docker Runner 的合成项目整链续跑见下节。该增量使完成块边界恢复进入正式应用图，但 WP0-F 全部无人值守与质量验收、WP0-D helper 消融、WP0-E fresh-case 对照仍未完成。[最新状态记录](status.md)

**2026-10-31 正式 Discovery OS 进程恢复整链补充：** 新增 `tests/integration/test_discovery_campaign_process_recovery.py`，不以替身 FuzzEngine 代替 Discovery：首进程运行实际 `AutomationDiscoveryEngine` 的构建、初始 Episode、Longhaul chunk 并封存 Episode manifest/Chunk Evidence/Observation；只在最终无 in-progress marker 的 `chunk_boundary` checkpoint receipt 写入后 `os._exit`。第二进程重新装配正式 research profile 与 SQLite，走 CLI `--resume-task-id`、Orchestrator 准入、FuzzAgent 内部凭据和 Discovery 完整身份/预算/Runner/corpus 预检，续跑同一 Campaign 的剩余 chunk。共享磁盘执行账本验证 chunk 0 未被重复调用，恢复后的同 Task 完成并导出正式 report/context/evidence bundle，`missing_evidence_ids=[]`。路由对照与该实际 Discovery 测试 **2 passed in 36.55s**；contracts 与 architecture **55 passed in 51.06s**。受影响 Python 模块编译通过，`git diff --check` 无空白错误。该合成 Runner 演练使用合成 C 源码、Mock LLM 和本地镜像摘要替身；无 Docker daemon、真实模型或目标进程。后续正式 SubprocessDockerRunner 真实本机镜像验收及边界见下节。未知 chunk 继续保守拒绝自动重放。[本次状态记录](status.md)

**2026-10-31 正式 Discovery + Windows Docker Runner 进程恢复闭环：** 使用现有 Docker Engine 和本地 `research-base:m1`（没有拉取镜像），通过正式 `build_research_application → Orchestrator → FuzzAgent → AutomationDiscoveryEngine → SubprocessDockerRunner` 对自建安全 C/CMake 项目完成构建、Harness smoke、Longhaul fuzz 和 OS 进程重启；容器 `--pull=never`、`--network none`、2 CPU/2 GiB。第一进程在 chunk 0 所有 Episode/Task Evidence/checkpoint receipt 封存后由测试故障注入 `os._exit`；第二进程走 CLI `--resume-task-id` 恢复，并只执行 chunk 1–3。验证账本无重复、四个 chunk clean/exit 0，每个日志原件与 Evidence 的 `log_sha256` 一致，回读清单/报告/导出包完整且 `missing_evidence_ids=[]`。

真实执行先发现单文件回读摘要算法不兼容：Runner 校验的是包含源文件名、字节数与内容摘要的稳定库存身份，恢复消费者误用原始文件 SHA；暂存文件改名后使已成功复制的工件被拒。已抽出共用 `describe_workspace_artifact` 身份计算，Runner 与 Discovery 恢复端现在对单文件使用容器源文件名，并共同检查摘要、字节数和文件数。最初 Runner 中断/导出单测 **29 passed in 3.18s**；合成 Runner 的 OS 恢复 **1 passed in 64.94s**；正式 Docker opt-in 端到端测试 **1 passed in 93.05s**。该测试只用 Mock LLM 和安全合成源码，不是漏洞发现质量实验；当时尚未覆盖活动容器孤儿回收，后续补充如下。

**2026-10-31 正式 Discovery 活动容器中断与未知结果拒绝：** 在同一正式应用图、本地 Docker Engine 和 `research-base:m1` 上，新增 opt-in 真实边界回归：启动自编安全 C/CMake 项目，等待 Docker 明确报告本 Task 容器处于运行状态后，强制结束其 Windows worker OS 进程；新 CLI 进程恢复同一 SQLite Task。Orchestrator/Runner 通过 Task 标签与 workspace marker 识别并回收该孤儿容器，随后 Discovery 因 chunk 0 已 action-start、但没有封存的 chunk/Episode Evidence 而 fail closed：不重放未知结果、不生成该 chunk 的正式 Evidence，Task 进入失败状态，checkpoint 保持 `in_progress`；最终报告/Evidence bundle 可读且关联闭合，容器和 marker 已清除。

该测试暴露 Windows PID 终态检测的实际缺陷：`OpenProcess` 原只请求查询权限，后续 `WaitForSingleObject` 缺少 `SYNCHRONIZE`，导致已退出 worker 被长期判为存活并使安全恢复拒绝。现请求查询与同步权限；只有 wait 返回 `WAIT_OBJECT_0` 才确认 PID 已退出，所有其他值继续按仍存活/未知处理。进程 liveness 与回读身份 Runner 单测 **30 passed in 2.61s**；活动容器强停整链 **1 passed in 46.80s**；完成块续跑通过同一真实 Docker 路径复跑 **1 passed in 86.21s**。收尾时另复跑正式 Discovery 合成 Runner 的 OS 续跑 **1 passed in 27.72s**、contracts/architecture **55 passed in 58.94s**，相关 Python 模块编译和差异空白检查通过。没有模型、课程样本、真实漏洞目标或镜像下载；Runner 强制 `--pull=never` 和 `--network none`。这只覆盖可观测到 worker 已退出且 Docker daemon 可响应的一个活动容器中断案例，不代表 Docker Desktop/daemon 崩溃、任意崩溃时点或真实发现→独立 Verification 的能力已验收；WP0-F 的剩余门槛以及 WP0-D/WP0-E fresh-case/消融质量评估继续开放。[最新状态记录](status.md)

**2026-10-31 正式 Discovery 合作取消与失败输出 Evidence 闭环：** 另一条 opt-in 本机实测从运行中的 `SubprocessDockerRunner` 容器发起 Orchestrator 合作取消。取消后 Runner 清除容器/活动 marker、落盘有界 manifest，正式 Task 以 `termination_reason=cancelled` 失败结束；报告结论为 `task_cancelled` 且 Evidence 引用闭合。执行发现旧 `_on_longhaul_chunk_failed` 只写 `actual_action`，没有将 capture 已记录的 manifest 引用写入失败 Evidence，导致取消原始执行输出无法沿 Task 查回。现在回调对失败实际动作调用 `runner_output_manifest_refs()`，重新核验每个 manifest 与库存身份，将结果写到 `research_turn_action_failed.artifact_file_refs` 并在唯一 manifest 时绑定 Evidence 原件；身份校验失败视为必需 Evidence 错误并停止。真实用例核对 `status=cancelled`、manifest SHA、完整库存回查标志、容器已删除、没有启动后续 chunk。真实取消 **1 passed in 39.42s**；Discovery 取消单测 **3 passed in 12.12s**；contracts/architecture **55 passed in 53.53s**；合成进程恢复默认模式 **1 passed, 3 skipped in 25.16s**，相关 Python 模块编译通过。仅本机镜像、Mock LLM 和合成安全目标，无课程数据、模型、真实漏洞目标或镜像拉取。该改进证明正常取消边界的证据闭合，不代表 OS/Docker daemon 崩溃矩阵或真实漏洞发现→独立复核质量已验收。[最新状态记录](status.md)

**2026-10-31 Runner 输出有界留存与证据回查补充：** `SubprocessDockerRunner` 以两条并行排空线程替代无界 `communicate()` 缓冲，原始 stdout/stderr 分 invocation 写入 Task workspace；每路上限 **8 MiB**、每个 workspace 的 Runner 输出总上限 **64 MiB**，输出目录文件数与目录数分别最多 **1536**。超限即停止本次容器并记为 `output_limit`；管道捕获错误单独记为环境失败。版本化 manifest 记录执行身份、观测与保存字节、完整流/已保存前缀摘要、截断和错误状态。结果、失败与初始 Episode Evidence 都沿现有 ResearchOperation/Task Evidence 边界引用这些工件；checkpoint Evidence 校验重新检查 manifest、workspace 内路径、工件长度与 SHA-256，未截断流还要求完整摘要等于已保存摘要。若 Runner 调用超过现有 32 项操作轨迹上限，公开 `actual_action.truncated` 保持真实，manifest 引用保留已登记调用的有界子集，不宣称未记录调用已留存。

Runner 定向单测 **19 passed**；取消 API 正式任务集成 **3 passed**，含超过操作轨迹上限时保留已登记输出清单；发现闭环 **53 passed**、OS 进程恢复 **17 passed**、Longhaul protocol **79 passed**、契约/架构 **55 passed**，相关模块编译通过。上述测试使用合成输入、假 Docker 进程/替代 Runner 和本地临时存储。另用已有 `research-base:m1` 经正式 `SubprocessDockerRunner` 执行两项自编容器冒烟：`printf` 路径的 stdout/stderr 与成功 manifest 正常；合成 stdout 超出 8 MiB 限额时，真实 Docker 通道观察到 8,388,609 字节、只保存 8,388,608 字节、返回 `output_limit`，Evidence 库存重验通过且活动标记清除。Runner 固定 `--pull=never`，没有拉取镜像。没有运行真实模型、课程样本或漏洞目标；这仍未覆盖正式 Task/Orchestrator 整链。该项补上 Runner 输出内存/磁盘界限与 Evidence 原件回查，但不等于完整 Campaign 重启恢复；WP0-F 仍未完成。[本次状态记录](status.md#2026-10-31-wp0-f-docker-runner-输出有界留存与-evidence-回查)

**2026-10-31 回读事务的进程中断恢复补充：** 多路径回读先写 `runner-export-transaction/1` 清单，再发布最终工件；清单包含 invocation、源/目标路径及每个工件的 SHA-256、字节数和文件数。OS 在发布/回滚期间终止时，下一次 Runner 只有在旧容器已核验清理并持有同一 Task workspace 的独占活动 marker 后，才扫描精确命名的旧 staging。无清单阶段只可能尚未发布，允许清理不完整副本；有清单阶段必须先核对 staged/final/quarantine 副本的唯一性与内容摘要，再按 `rolling_back` 状态把半发布工件隔离回滚。清理自身再次中断可以从清单恢复；身份冲突、损坏目录、链接、重解析点、特殊文件、遗留旧版 staging 命名或清单超限均 fail closed，不继续 Docker 动作。Runner checkpoint identity 升到 `/5`，显式绑定 `transaction-manifest-rollback/1`。

Runner/Discovery/Longhaul/budget/cancel/contracts/architecture 影响面组合最终 **287 passed in 307.02s**，Runner 中断定向文件 **28 passed**，相关 Python 编译通过。故障注入还模拟了回滚已开始后第二次中断及暂存目录部分删除；`rolling_back` 恢复仅按安全路径/文件类型收尾暂存副本，最终路径仍需匹配摘要。使用本地已有 `research-base:m1` 经正式 Runner 导出 22 字节自编文件，文件 SHA-256、容器来源、活动标记和 staging 清理均核对成功，固定 `--pull=never`；未调用模型或目标。冒烟还发现容器写入 Windows bind mount 后的源目录可能无法由宿主机 `rmtree` 删除；此次仅对本次唯一合成目录由容器侧清理。该改动恢复回读事务，不提供通用 Windows 工作区 ACL 清理器，也未开放正式 Discovery Campaign 跨进程续跑。

**2026-11-01 本机 Docker 真实发现→独立复核→修复闭环：** 新增 opt-in 用例 `tests/integration/test_discovery_campaign_process_recovery.py::test_formal_discovery_crash_reaches_independent_project_replay`，只构造本地自编 C/CMake 合成目标：种子 `CRASH-trigger` 触发单一 ASan heap-buffer-overflow，`safe-input` 用作固定版正常行为回归；fixed source 在 `src/` 中包含自身 CMake 入口和头文件布局。测试走正式 `build_research_application → Orchestrator → FuzzAgent → AutomationDiscoveryEngine → VerificationAgent → Report`，使用本机已有 `research-base:m1`，由正式 `SubprocessDockerRunner` 执行，Runner 不拉取镜像。测试 worker 显式禁用 OSV 网络查询，模型使用既有 FakeLLM，仅用于 Harness/RCA 结构接线，不作为发现判定证据；候选结论来自真实 sanitizer 与独立重放。

同一正式 Task 命中自编越界后，原始输入/ASan 日志进入 Finding Evidence；其摘要、路径、Task/run/source/build/harness/input 身份被封存。`ProjectReplayVerifier` 在独立工作区干净重建 vulnerable/fixed 两侧，以同一 SHA-256 最小化输入复放；vulnerable 侧重现同一根因，fixed 侧对 PoV 正常结束，并对身份绑定的 `safe-input` 运行显式 `exit_code == 0` BehaviorOracle。最终 crash lifecycle 为 `closed`、fixed comparison 为 `validated`，所有必需 legal sample 与 oracle 通过，Verification/Finding `CONFIRMED`，报告 `missing_evidence_ids=[]`。保留运行记录：Task `task-97725a1f-b845-4480-a42b-897f60051c45`、Discovery run `fdb00cf9d51447fe9371`、Verification run `verify-acdf545cb657`、source snapshot `snap-d3ab927aa516`、build ID `fbffce525570ca2e23cb4a2ca83d61800dc26853ede419e3d372cbfdbd733d90`、input SHA-256 `60d356d6776898f0441001407fe00a936019b8dc538c1b8458d15c261a1cd259`。最终 opt-in 本机 Docker 用例 **1 passed in 97.82s**；默认无 Docker 模式 **1 passed, 4 skipped in 23.52s**。镜像 ID 为 `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`。运行结果 JSON SHA-256 为 `4bbe4456a4c13e67f25c2a652906edd586041e49064e6c1c406696701155f12b`，保存在 `artifacts/local_scratch/wp0f_discovery_replay_2026-11-01/test_formal_discovery_crash_re0/vuln-result.json`。结果见[项目状态与运行产物](status.md#2026-11-01-wp0-f-本机容器真实发现到修复复核闭环)。

此前的实跑中，测试夹具先后遇到两条保守门槛：多 sanitizer trace 无法唯一归因时系统拒绝自动建立 replay handoff；漏洞可复现但未提供合法功能样本/Oracle 时系统拒绝把“固定版不崩”当成有效修复。两次都保持 `UNCERTAIN`，没有放松生产规则；夹具分别调整为单一 ASan 可归因缺陷和声明式功能回归后，闭环通过。该测试只证明一个自编已知缺陷在这一容器镜像/配置上的闭环能力，不测开放式未知漏洞召回率、课程分数、真实模型推理质量或前沿项目相对效果。多个 sanitizer 事件、缺少 Oracle、构建失败、身份不匹配仍须保持 unknown/uncertain。WP0-F 故障矩阵、自主发现质量和 WP0-D/WP0-E fresh-case 对照继续未完成。

**2026-11-01 Longhaul fork-worker sanitizer 证据补充：** libFuzzer `-fork=1` 可在会于退出时清理的私有目录中保存 worker 报告，父进程进度日志本身不足以判断干净结束。正式 Longhaul 现在将 ASan/UBSan `log_path` 定向到每 chunk 的持久诊断目录，保留其余既有 sanitizer 选项，在结束后把原始报告并入 sealed chunk 日志；诊断读回失败写入显式标记；新增 crash corpus 输入没有可解析 sanitizer trace 时，结果为 `no_log`，而不是 `clean`。Focused unit/contract protocol 与 planner 回归 **126 passed in 3.41s**；contracts/architecture **55 passed in 44.49s**；新加的部分日志采集失败测试确认一条可见崩溃签名不会越过缺失报告的 fail-closed 门。光用 fake runner 还不够：opt-in `build_research_application → Orchestrator → FuzzAgent → AutomationDiscoveryEngine → LonghaulCampaign → VerificationAgent → Report` 本机 Docker 测试实际触发自编 C/CMake 目标的 ASan heap-buffer-overflow，确认 sanitizer 原文进入 crash Evidence、结果哈希可回查，并由独立 replay 对 vulnerable/fixed 两侧同输入重放；声明的 legal sample/BehaviorOracle 通过，Finding/Verification `CONFIRMED`，crash lifecycle `closed`、fix `validated`，Report 的 `missing_evidence_ids=[]`。本次 **1 passed in 130.42s**，本地镜像 `research-base:m1` ID `sha256:8bbb12c11ae1e6c1cd1626e4bde29d23f1eb6245bb3468951a91c8d2a4c79ff2`，Task `task-9091f33e-162e-4510-b047-487d0a030f30`，Discovery run `90f76d7cd06d4dc5b761`，Verification run `verify-7357221b2367`。运行 JSON SHA-256 `5bc5ca4d98fe5eb7f3f637a9cb4f0c01afa393cc4cd08fa2e227faa79d2329d7`，位于 `artifacts/local_scratch/pytest_longhaul_real5_2026-11-01/test_formal_longhaul_fork_cras0/vuln-result.json`。这是一个已知自编缺陷的连通/归因实测，不代表未知漏洞发现率；五个 chunk 重复观察同一个合成缺陷，不计作独立样本。镜像未拉取，目标不属于课程集。完整记录见[项目状态](status.md#2026-11-01-wp0-f-longhaul-fork-崩溃日志进入独立重放闭环)。

**一次完整运行必须具备：** CLI/API 创建正式 Task；所有模型/执行调用属于同一预算和 run ID；长进程能读取取消并回收本任务资源；部分完成的 Observation/Evidence 依序保存；重启后只从身份校验过的 checkpoint 恢复；发现候选自动交给独立 Verification；最终 Report 可从本地 API/CLI 读取，明确成功、未发现信号、受环境阻塞、预算到期、被取消等真实停止原因。

**2026-10-31 Discovery 部分 Longhaul 恢复序号排序补充：** 部分 Longhaul 结果重建统一使用 `core.checkpoint.order_discovery_evidence`，先按全局 `stage_sequence` 排序，再校验 checkpoint receipt 链、chunk 操作先后和最新 Task 预算快照。缺失、非法、重复或有缺口的版本化序号均拒绝恢复；全量旧式无序号证据继续沿用既有 Repository 顺序兼容行为。此前部分结果重建用原始存储顺序选预算快照，与通用 Verification 余额恢复的序号规则不同；这会导致重排后的记录被误拒，或把较旧的可用余额作为 Verification 预留上限。恢复用例反转 Evidence 列表后仍成功，确认使用最高序号快照；重复序号拒绝。Discovery 定向用例 **1 passed**、正式 CLI/SQLite 独立进程部分结果交接 **1 passed**、SQLite 预算序号回归 **3 passed**。仅合成 Evidence、临时 SQLite 与替代 Runner，无 Docker、模型或目标。此项只恢复已完成 chunk 的失败态部分结果并交给正式 Verification，不续跑未知 chunk，也不开放 `longhaul_resume` / `resume_run_id`；WP0-F 尚未完成。

**2026-10-30 Verification CLI 恢复验收补充：** 在 VerificationAgent 完成结果回执并发生真实 OS 子进程退出后，第二进程现通过正式 `automation CLI --resume-task-id` 恢复同一 SQLite Task，完成 Reviewer/Report 并发布带文件摘要的导出 manifest。另修复恢复被拒绝时 CLI 没有导出已持久化失败报告的问题：只有同一 Context 已是 `FAILED`、`recovery.status=refused` 且包含正式报告时才导出并返回 `3`；活跃租约和其他异常继续上抛。进程恢复与正式 Harness Task 组合 **15 passed**，VerificationAgent 与 Runtime 定向回归 **54 passed**，CLI 导出 bundle 回归 **5 passed**，合计 **74 项**。验收检查 Task/Context 身份、`UNCERTAIN` 验证事实、报告 Evidence 闭合，以及 FuzzAgent/Verifier 没有重复调用；没有回放验证动作，也没有开放 Longhaul Campaign 续跑。其余 WP0-F 边界见[项目现状](status.md)。

**2026-10-30 Discovery 预算账本排序补充：** Orchestrator 恢复预算检查与 Verification 预留恢复使用 Discovery Evidence 的 `stage_sequence` 作为事件顺序，消除 SQLite `created_at/evidence_id` 排序在同时间戳/阶段重试时挑错最新快照的风险。出现序号的新账本必须为每条 Discovery Evidence 提供从 1 开始、无缺口且唯一的正整数序号，否则恢复拒绝；全量旧式无序号记录保留 Repository 顺序兼容。预算快照单调性验证和预留时间锚读取都共用相同排序规则。定向账本、反序 Evidence、最新时间锚、重复与缺口序号拒绝 **3 passed**；编译通过，使用合成 Evidence。此项不重建 Task `RunBudget`，不开放 Discovery Campaign 续跑；WP0-F 未完成，详见[项目现状](status.md)。

**2026-10-30 前置重放全局序号补充：** Discovery 仅有第一条 `model_policy` Evidence 时安全重启，恢复对象同时延续 stage Event index 和全局 `stage_sequence`：已持久化事件为 1，重放后记录为 2。恢复准入还要求原事件 `stage_sequence == 1`，避免只检查 `stage` 与 `stage_event_index` 而接纳错误游标。进程级正式 CLI 验收 **2 passed**，验证正常重放后的全部 Discovery 预算账本仍能通过单调/余额校验，以及非首序号拒绝恢复。该项保持现有窄前置恢复合同，不恢复任何已开始的 Runner 或 Campaign 状态；WP0-F 仍未完成，详见[项目现状](status.md)。

**2026-10-30 初始 Episode 后未启动决策恢复补充：** 对已封存且完整链接的初始 Episode，进程可能在写入下一步 `research_turn_decision` 后、写 action-start 前退出。Orchestrator 现在允许唯一一条 schema/operation/round/action 字段均有效的尾随纯决策；任务按 partial/FAILED 收敛，既有 crash 证据交给正式 Verification，尾随决策不执行。尾随 action-start、action-failed、多事件、畸形事件或其它事件仍 fail closed。正式 CLI OS 子进程恢复、恢复后独立 Verification，以及 action-start 之后拒绝的进程级组合 **3 passed**。本增量只补齐已完成初始 Episode 的证据交接窗口，没有恢复/继续 Discovery Campaign；WP0-F 仍未完成，详见[项目现状](status.md)。

**2026-10-27 工程补充：** Longhaul checkpoint 的目录身份必须覆盖完整可读快照，包含相对路径；遍历/读取失败、目录内容含符号链接或测量期间变化均视为身份 unavailable 并拒绝续跑。恢复前还要核对当前 crash filename inventory 及其 SHA-256 是否等于“初始基线 + checkpoint 已记录 crash”；缺失摘要、同名内容变化或清单变化均拒绝执行下一块。当前底层 Longhaul 已具备这些 fail-closed 检查，但 Discovery 仍不开放跨进程 Campaign resume；Task 总预算、全部 Observation/Evidence 与 Runner 工作区的恢复对账完成前，不得扩大该能力边界。实现状态和合成验证见[项目现状](status.md)。

**2026-10-30 checkpoint 持久化补充：** Longhaul checkpoint 使用同目录唯一临时文件，先写入并 `fsync` 文件，再以原子替换提交；POSIX 支持目录同步时再 `fsync` 父目录。替换前失败保留旧 checkpoint；替换后目录同步失败会中止当前调用，不发布成功回执。故障注入与完整 Longhaul protocol/Discovery closed-loop 组合 **126 passed**，加强写入顺序断言后的定向用例 **2 passed**；`tests/integration/test_process_recovery.py` 文件级组合 **2 passed**，包括独立进程在临时文件刷盘后、替换前终止并由父进程读回旧 checkpoint。仅使用合成文件和替代 Runner。该改进提高文件 checkpoint 在进程/主机崩溃场景下的耐久性；不提供 SQLite Evidence 与文件系统的跨资源原子事务，也不开放 Discovery Campaign 恢复。Windows 依赖文件 `fsync` 与原子替换，不执行 POSIX 目录 `fsync`；此处不声称磁盘控制器/硬件缓存的绝对持久保证。WP0-F 仍须完成同一 Task 的预算、workspace、Runner 和全部 Evidence/Context 游标恢复对账。

**2026-10-30 短时 Episode 持久记录补充：** 普通短时 Episode 的 `_seal_block` 现在在动作边界立即原子保存 `discovery-episode-record/1` 工件清单，并将 episode ID、action sequence、Task/run/target 与清单 SHA-256 写入共享 Task Evidence。清单验证完整 rounds/crashes 目录、已观测 round 日志、crash 名称和内容 hash；上限为 1 MiB / 4096 文件 / 64 MiB，Evidence 失败会阻止后续研究动作。Longhaul 与短时 Episode 共享清单库存、路径规范化及原子落盘实现。正式 Harness Task Evidence 回读、Discovery closed-loop 和结果恢复组合 **63 passed**；正式 OS 进程恢复的 Longhaul 单项复测 **1 passed**。使用合成目标和替代 Runner，没有运行 Docker、真实模型或目标。该增量保存中断前已完成的短时 Observation 工件，但尚未恢复其 Discovery 回合游标、总预算和下一步；WP0-F 仍未完成。

**2026-10-30 Longhaul 执行配置快照补充：** checkpoint schema 升至 `stage-b3/12`，除 SHA-256 外保存规范化、JSON-safe 的完整执行配置快照，覆盖原计划秒数、其他计划参数、有效路径、二进制名、Runner 类型和稳定 Runner 身份，限制为 64 KiB；credential-like 字段在写盘前拒绝。配置指纹排除允许扩大的 `total_seconds`，其他策略配置逐项一致；恢复后新写入的 checkpoint 会记录新的准许预算。运行中每次 checkpoint 都重取 Runner 身份并和固定快照比较；恢复时校验字段形状、大小、快照摘要及当前兼容执行策略的精确相等，缺失、畸形、超限或变化在 Runner I/O 前 fail closed。Longhaul protocol 与正式 Discovery P3B 组合 **84 passed**，`test_longhaul_resume_run_id.py` **2 passed**，确认 Discovery 的 Campaign resume admission 仍 fail closed；覆盖低层完成块续跑、正式 checkpoint、快照缺失、超限、credential-like identity 拒绝、扩展预算快照更新和伪造自洽摘要后的配置变化拒绝；仅合成计划及替代 Runner。该快照为审计和后续计划重建提供数据，不代表 Discovery 已能跨进程恢复 Campaign；Task 预算、workspace 和完整 Evidence/Context 游标仍未一体恢复，WP0-F 未完成。旧 checkpoint schema `/11` 及更早版本被拒绝。

**2026-10-30 Longhaul 独立进程续跑补充：** 两个 OS Python 进程共享同一原子 checkpoint 和磁盘化替代 Runner；第一个完成 chunk 0 后被 `os._exit` 终止，第二个从 checkpoint 的执行配置快照重建计划/路径/二进制，只执行 chunk 1。执行序列为 `[0, 1]`，最终 checkpoint 的两个 chunk 均完成且无 active marker。真实进程级合成验收 **1 passed**。这证明底层 Longhaul 在完成块边界可从新进程继续，但未经过正式 Task 的 SQLite Evidence 回执链、Orchestrator 恢复、资源回收和 Discovery 结果组装；正式 `longhaul_resume` / `resume_run_id` 仍关闭，WP0-F 未完成。

**2026-10-30 部分完成区块候选保全补充：** 较早 Longhaul chunk 已完成并持久记录候选、后续 chunk 结果未知时，系统把已观测区块交给现有候选处理路径，Campaign 以 `unknown_or_partial` 失败结束；不运行短时回退、最小化或发现侧复核。候选继续为未确认状态，正式 Verification 恢复交接和完整 Task 续跑仍待实现。合成测试“已封存 crash + 后续 chunk 异常”、未知首块和正常区块组合 **3 passed**。详见[项目现状](status.md)。

**2026-10-30 执行预算门控补充：** 上一 Episode 因执行预算推迟时，即使 Task 仍有保护性预留，研究策略也记录预算停止而不派发新实验；初始执行失败后不启动新的覆盖测量。策略、回合和 Discovery 组合 **37 passed**，使用合成 Runner；完整 Campaign 恢复仍未完成。详见[项目现状](status.md)。

**2026-10-30 未知区块结果补充：** Discovery 记录 Longhaul 区块启动后若发生异常，保留 `unknown_or_partial` 并结束任务，不自动启动短时回退；启动前失败仍可按既有规则降级。模拟 Runner 调用后的异常与启动前回退定向 **2 passed**，另含正常区块交接的组合 **3 passed**。这是失败路径修复，不开放正式 Campaign 恢复；详见[项目现状](status.md)。

**2026-10-30 Episode 读回补充：** Discovery 在保存 chunk Evidence 后从对应清单重建 EpisodeRecord，并验证工件及工作区位置，读回结果一致后才交给后续 crash 处理；失败阻断后续动作。带 crash 输入、构建身份和篡改拒绝的定向组合 **4 passed**。这尚不恢复完整 Task 预算、Discovery 状态或 Campaign；正式续跑仍关闭。详见[项目现状](status.md)。

**2026-10-30 Episode 目录完整性补充：** 新清单使用 `content-file-inventory/2`，恢复校验核对 rounds、crashes 封存目录中的完整文件集合并拒绝新增文件或符号链接；旧 `/1` 仅验证列出的文件。定向组合 **3 passed**，只使用合成 Runner。此项不开放正式 Campaign 续跑。

**2026-10-30 Longhaul Episode 证据补充：** 正式 Discovery 对每个已执行 chunk 原子保存有界 EpisodeRecord 与封存文件清单，经 chunk Evidence 引用；恢复校验重新核对清单摘要、任务身份及各文件路径、大小和 SHA-256。文件缺失、内容变化、路径越界或封存失败不能授权后续动作。Discovery 闭环文件 **52 passed**，新增文件清单校验后的定向组合 **2 passed**，均为合成 Runner；详情见[项目现状](status.md)。该记录为后续重建提供证据，尚未实现同 Task 的 Campaign 恢复，`longhaul_resume` 仍关闭。

**2026-10-30 Discovery 结果交接窗口补充：** 正式 Task 的 Discovery 在 `finish()` 返回前追加 `discovery-fuzz-result-checkpoint/1`，封存有 1 MB 上限的最终 `FuzzResult` 摘要及其既有 Evidence ID/摘要；超限和序列化失败保留 unavailable，不授权重新执行。Orchestrator 仅在 `in_progress/fuzz`、单一请求、结果未合并、Task/run/target 一致，且 Context、Evidence Repository、回执摘要及所有 Evidence 摘要全部一致时恢复；随后通过 FuzzAgent 的正式适配生成 `AgentResult` 与常规 Agent 结果回执，再交给现有 Runtime。该恢复不重跑 Discovery/FuzzEngine，并把 Verification 预留按恢复停机时间扣减。独立子进程在 Discovery 返回后、FuzzAgent 适配前终止，重启后同 Task 完成且引擎总调用为一；报告 Evidence 完整。进程恢复文件 **3 passed**、checkpoint 结构/摘要单测 **4 passed**；与原 FuzzAgent 回执恢复、正式 Harness Task、研究服务组合 **25 passed**；Discovery closed-loop、contracts、architecture **106 passed**。仅合成任务和替代服务。此项关闭的是已完成结果的交接窗口；未知状态的 Fuzz/Longhaul chunk 仍不能续跑，`longhaul_resume` / `resume_run_id` 继续 fail closed，WP0-F 未完成。

**2026-10-30 Fuzz 派发前崩溃恢复补充：** Runtime 已写 `in_progress/fuzz` checkpoint、但 FuzzAgent 尚未派发时，Orchestrator 在显式 `SAFE_PRE_EXECUTION_REPLAY_CONTRACT`、相同 Task/run 身份、无 Fuzz Agent 输出和 Context/Evidence Repository 一致时，从同一 Fuzz 路由恢复。后续增量还允许 `AutomationDiscoveryEngine` 的精确前置前缀：唯一首条 `model_policy` Evidence，绑定同一 Task/run/target 和 `/3` 预算快照，且 run workspace 缺失或为空。Engine 通过 `can_safely_replay_pre_execution` 在重派前校验该边界；恢复沿用原预算 wall cap 并将停机时间计入消耗，stage Evidence 从第二个序号继续。`ingest` 或任何其他 Discovery Evidence、非空 workspace 或身份不全仍拒绝恢复。Runtime 复用已保存的 `FUZZ_REQUEST`，不会产生重复消息；恢复记录区分 FuzzEngine 调用重复与外部动作重复。初始派发前及首条 `model_policy` 后的真实子进程故障注入可恢复；`ingest` Evidence 后的同 Task 仍 fail closed。相关进程恢复测试结果和其余 WP0-F 未完成边界见[项目现状](status.md)。以上只运行合成项目和替代服务，不恢复 Discovery 中途或 Campaign chunk 状态；WP0-F 仍未完成。

**2026-10-27 逐回合进度补充：** 正式 turn loop 在任何动作门控或 Runner 调用前，把决策写入共享 Task Evidence；动作结束后，再写入对应 Observation Evidence，并通过 decision Evidence ID 关联。Observation Evidence 只含有界结构化摘要：大列表保留计数、短预览和截断标记；完整阶段产物仍使用原有工件。Discovery 使用现有 progress hook 立即保存到同一 AnalysisContext/Evidence Repository；若决策 Evidence 写入失败，动作不会开始；若动作后的 Observation 写入失败，错误会阻断下一回合。没有动作的终止/预算决策仍会保留决策 Evidence。该增量日志让中断时可读回已完成回合，但不自动重放“决策已保存、执行状态未知”的动作，也不代表 Discovery 内部 Campaign 已可跨进程恢复。

**2026-10-28 预算进度补充：** Discovery 每次记录阶段 Evidence 时附带 schema 版本化的 whole-Task `RunBudget.task_snapshot()`，包括当前 wall cap、available/elapsed、阶段 wall/call/token 账本和未知 Token 阶段；progress hook 将其随该阶段事实一起持久化。该信息有助于审计中断前最后一次已写入的预算状态，但不包含足以恢复动作的全部 campaign/runner 状态，也不构成可续跑凭据。CLI→正式 Task→Discovery→Verification→Report 和 Discovery 闭环组合回归 **37 passed**，使用合成目标及替代 Runner；跨进程 Campaign resume 仍按 fail-closed 规则拒绝，直到 Task 总预算、Runner 工作区和 Evidence/Context 能进行一致性恢复。

**2026-10-28 READY 恢复预算账本校验补充：** Orchestrator 恢复 READY Agent 边界前，会读取同一 Task 的 Evidence Repository 清单，并核对 `research.discovery` Evidence 与 AnalysisContext 一一对应；仓库与 Context 有遗漏、冲突或异常重复时拒绝恢复。随后校验所有 `research-task-budget-snapshot/2` 的 Task/run/deadline/requested budget 身份、固定 wall cap、available 等式、有限非负数值，以及累计计数/阶段账本/unknown-token 状态的单调递增。拒绝发生在 RuntimeState 重建和 Agent 派发之前，沿既有路径落为 `FAILED` 并生成报告；通过只表示 Agent 边界数据自洽，不会恢复 Discovery action。SQLite repository、Task 生命周期和取消组合 **34 passed**（`tests/unit/test_sqlite_repository.py`、`tests/integration/test_core_lifecycle.py`、`tests/integration/test_task_cancellation_api.py`；SQLite 文件单独 **22 passed**，定向预算用例 **4 passed**）。覆盖 READY 恢复与拒绝、预算等式损坏、Evidence 漏链及阶段计数回退；合成 Task，无 Docker、模型或目标。Campaign workspace/Runner 状态/游标尚未纳入恢复，`longhaul_resume` 与 `resume_run_id` 继续在目标准入前拒绝；WP0-F 未完成。

**2026-10-28 Longhaul checkpoint Task 回执补充：** 每次 Longhaul 原子 checkpoint 写入后，`LonghaulCampaign` 调用现有 Discovery progress hook，持久化 `longhaul-checkpoint-receipt/1`：Task/run 对应的 checkpoint SHA-256、上一个 checkpoint hash、state 和 chunk 游标。in-progress 回执在 `action_started` 与 Runner I/O 前写入；chunk 结果/observation 先保存，再写 completed-boundary 回执。Discovery 把回执按顺序校验为连续 hash 链，并将最后摘要与磁盘 checkpoint 实际 SHA-256、schema、run ID 和完成游标比对；回执或校验失败时停止后续执行并报告 Task 失败。回执只保存短摘要，不复制增长中的 checkpoint 文件。完整 `tests/unit/test_discovery_closed_loop.py` **45 passed**；Longhaul protocol、正式 Discovery checkpoint Evidence 正常路径与写失败门控、P3B 和研究服务连通组合 **80 passed**；回执链断裂/磁盘摘要变更聚焦复测 **2 passed**。使用合成 Runner，无 Docker/模型/目标。它建立可核对的 Task 证据锚点，但尚不恢复 Discovery Campaign 的 workspace、Runner 状态、共享预算与游标；跨进程 `longhaul_resume` 仍关闭。

**2026-10-28 动作中断审计补充：** turn event schema v2 以 `operation_id` 关联 decision、action_started、action_failed 与 observation。预算门控后先经共享 Task progress hook 持久化 action_started，写入失败则不调用动作 Adapter；Adapter 异常会持久化错误类型和 unknown/possibly-partial outcome 后继续向上失败收敛。正式 `SubprocessDockerRunner` 在启动前记录 inner command 与实际 Docker argv 的 SHA-256、镜像、超时和唯一容器名；不保存命令正文。Report 从同一 Task Evidence 投影 `research_activity`，HTML/PDF 复用该字段，校验决策引用、事件顺序、Task/operation 身份与 Runner 摘要，并保留 decision_only、observed、failed_unknown、interrupted_unknown、conflict 等状态；不改变漏洞状态。未接入该 capture 的 Adapter 继续显示 unknown。该增量只区分“未启动”与“开始后无可用结果”，不授权自动重放或 Campaign resume。turn loop、Runner 摘要、JSON/HTML/PDF 报告分类与正式 Task 组合回归 **118 passed, 1 skipped**，详见[项目现状](status.md)；其他正式执行 Adapter 的身份回流及跨进程恢复仍需实现和验收。

**2026-10-28 恢复拒绝终态补充：** 发现既有 `Orchestrator._prepare_resume` 的 fail-closed 拒绝会在执行主循环前抛错，Task 因而停留在 `PLANNING` 等活动状态，报告 API 返回 404，形成无人值守重启后的悬挂任务。现在恢复验证拒绝时会在 lease 仍归当前执行者且 Task 非终态的前提下，先将 Task 收敛为 `FAILED`，记录 `recovery_refused` 与错误类别，再校验单份保存上下文的 Task 身份、所有关联记录、Evidence 仓库对象及引用闭合；全部通过后才交给现有 ReportAgent/Pipeline。Context 缺失、仓库不可读、Evidence 丢失/冲突或跨 Task 串线时采用本 Task 最小失败上下文，绝不重放 action 或将外来 Evidence 写入当前 Task。API 可回读失败报告，且风险结论明确为 `task_failed`。恢复账本或报告失败不会掩盖原始校验异常，也会清理活动任务标记、租约和部分 Evidence 事件缓存。SQLite/API/跨 Task Evidence 隔离与生命周期/取消组合回归共 **27 passed**（拆分 **10** 与 **17** 项；详见[项目现状](status.md)）。此项只修复拒绝路径的终态和可观测性；Discovery Campaign 的 budget/workspace/Evidence/Context 一致性恢复仍未达标，必须继续 fail-closed。

**2026-10-28 Task 身份贯通补充：** Orchestrator 的 `task-execution/2` 信封现在包含 Task ID、单一 run ID、原始预算来源/秒数、开始时间和绝对 deadline。FuzzAgent 只向 Discovery 转发这些白名单字段，并丢弃目标元数据中的同名注入值。Discovery 在目标准入和索引之前校验 Task/run 关联、时区有效性、开始/截止时间与原始预算相符，并把该身份写入 `research-task-budget-snapshot/2` 阶段 Evidence、`run_identity.json` 和 Longhaul `stage-b3/8` checkpoint。底层正式 Task checkpoint 若缺少完整信封、时间无效、预算长度不匹配或 deadline 已过期，会在 Runner I/O 前拒绝 resume。Discovery 的 `longhaul_resume` 仍在目标导入前拒绝，因此这项仅形成身份贯通和底层防线，不代表开放了 Campaign 续跑。FuzzAgent/Discovery/Longhaul/CLI 正式 Task 组合 **83 passed**；SQLite/生命周期/取消回归 **35 passed**；最终信封拒绝与 checkpoint 小组 **7 passed**（按各测试命令分别报告，存在重叠），详见[项目现状](status.md)。没有调用真实模型、Docker 或漏洞目标。此后仍须将 Runner/workspace 内容身份、共享 Task 总预算及逐轮 Evidence/Context 账本恢复为同一原子 checkpoint，完成故障注入和重启验收；WP0-F 保持未完成。

**2026-10-28 恢复信封语义校验补充：** READY Agent checkpoint 恢复时，Orchestrator 现先独立校验 `task-execution/2`：Task ID、固定格式 run ID、预算来源与 requested seconds、带时区的开始/截止时间，以及截止时间与请求预算的精确差值。任一项损坏都在 RuntimeState 重建和后续 Agent 派发前拒绝，沿既有恢复拒绝路径生成 `FAILED` 与正式报告；不重放不确定的 Agent 副作用。deadline 已过但信封结构自洽仍允许进入有限收束，统一 Runtime deadline gate 必须阻断新的模型/Runner 调用并生成预算终止事实。READY 正常续跑、目标身份漂移、四类损坏信封、SQLite 恢复拒绝报告和 Task 取消相关回归 **27 passed**，详见[项目现状](status.md)。这只加固 Orchestrator Agent 边界 checkpoint，不意味着 Discovery 内部 Campaign 已支持续跑。

**2026-10-28 Runner 身份审计补充：** Discovery 现在将 `ContainerRunner.checkpoint_identity()` 的脱敏稳定配置投影写入正式 `run_identity.json`，附 `available/unavailable` 状态和 canonical JSON SHA-256；共享 `run_identity` Evidence 记录相同状态/hash，并引用有 artifact hash 的完整 JSON 文件。投影只保留白名单字段（Adapter、镜像引用、资源/网络限制、只读挂载容器目标），不保存宿主机 workspace 路径或瞬态进程状态；Adapter 未实现或配置不可序列化时写 `unavailable` 并继续既有任务。正式 CLI→Task→Discovery→Verification→Report 的替代 Runner 组合核对了预算包装器与底层 Adapter 两层身份、hash 和路径排除，RunIdentity/R9/服务连接聚焦回归 **12 passed**；包括 READY 恢复、损坏信封拒绝、生命周期/取消和 P3B 的最终合并回归 **44 passed**。该审计投影有助于比较运行配置，但不覆盖 Runner workspace 的文件内容，不能用作 Campaign resume 凭据；恢复仍需单独核对 workspace 与 Task 的完整 checkpoint。

**2026-10-28 READY Evidence 工件完整性补充：** Orchestrator 恢复 READY Agent 边界前，会重新哈希 Context 中具有 `data.artifact_sha256` 的 Evidence 文件，接受完整 SHA-256 和 replay 日志的 16 位前缀；工件缺失、不可读、摘要格式错误或内容变化都会在 RuntimeState 重建/派发前拒绝。恢复拒绝收敛报告时同样校验快照，含工件不匹配的 Context 不会再被复用，避免从已变更原件生成恢复报告。SQLite READY 正常恢复、工件修改/删除拒绝（覆盖完整摘要与 16 位前缀）、拒绝报告与取消/生命周期组合 **31 passed**。旧式未封存工件不在本次保证范围内；这补强了 Orchestrator Agent checkpoint 的证据边界，仍不表示 Discovery Campaign 有完整跨进程恢复能力。

**2026-10-28 Longhaul chunk 中断边界补充：** 执行每个 fuzz chunk 前，`LonghaulCampaign` 先原子持久化 `in_progress_chunk` 意图，完成 Runner 观测和 `on_chunk` Evidence 交接后再写完成 checkpoint 并清除意图。若重启时意图仍在，上一 chunk 的执行结果可能未知，恢复会在任何 Runner I/O 前拒绝重放；fresh run 也不得覆盖已有 checkpoint。完整 chunk 边界仍可按已验证 checkpoint 从下一块继续。schema 升至 `stage-b3/9`，旧 `/8` checkpoint 和缺失动作状态标记均拒绝恢复。修正 Windows 目录身份计算：路径 stat 与打开句柄 fstat 之间不比较平台语义不同的 ctime；改为核对设备/文件 ID、大小、修改时间和类型，并分别比较同接口的前后快照及句柄变更时间，保持读取期间变更检测。Longhaul 协议、正式 Discovery checkpoint 和 CLI resume 边界组合 **61 passed**，含中断故障注入及 Runner I/O 前拒绝断言。此项补齐“不能自动重放结果未知的外部动作”底层规则，但不能把 Discovery Campaign 跨进程恢复标为已接通。

**2026-10-28 Longhaul Task Evidence 补充：** Longhaul chunk 现沿用正式 `research_turn_*` lifecycle，不创建第二套任务账本。每个执行块生成 `operation_id`；Discovery 先持久化 decision，再原子写 in-progress checkpoint，然后持久化 action-start，只有三步成功后才能调用 Runner。decision/start/chunk/observation/action-failed Evidence 的写入失败均提升为 Task 级停止条件，不能退回短程 Runner；故障注入证明 action-start 失败前 0 个 chunk 执行，observation 写失败时已执行的 chunk 后没有后续动作，action-failed 写失败时不再继续执行。执行范围内的现有 Runner capture 记录有界、脱敏调用身份；完成结果作为 `longhaul_chunk` Evidence 保存，observation 通过 decision Evidence ID 和 `result_evidence_id` 链接；结构化报告核验目标结果属于同 Task、operation 与 run。Checkpoint `/9` 对已完成块中的 operation ID、Evidence ID 和 Runner 摘要作结构校验，异常在任何恢复 Runner I/O 前拒绝。Runner 返回取消信号时立即终止 Longhaul 读回与调度；Discovery 不再退回短程 EpisodeRunner，保留取消原因和 unknown outcome。合成验收：Longhaul protocol **58 passed**、结构化报告 **3 passed**、Discovery chunk 顺序/结果引用/取消/Evidence 写失败 **5 passed**、正式 Harness Task 报告回归 **1 passed**。首次组合回归中一个断言仍使用 intent `/1`，更新为 `/2` 后通过 protocol 全文件。编译与文件级差异检查通过；未调用 Docker、模型或目标。该补充闭合了 chunk 运行事实到 Task 报告的审计链，并防止取消/证据丢失后继续执行，但不提供 Task workspace/预算/所有 Evidence 的原子恢复，故 WP0-F 和 Discovery 跨进程 Campaign resume 仍未完成。

**2026-10-28 短程 EpisodeRunner Task Evidence 补充：** 正式初始 `EpisodeRunner.run_episodes` 现在复用同一 `research_turn_*` 生命周期和 Runner operation capture：先持久化 decision 与 action-start，再执行；返回后写 `episode_execution_result`，observation 以相同 `operation_id` 关联决策、结果 Evidence、Task 与 run。结构化报告按 adapter 映射要求对应结果 stage，并校验 Task/operation/run 与 decision Evidence ID；错误决策引用被报告标记为冲突。Partial EpisodeReport 保留为明确的 partial 结果及 failure kind，没有可用部分结果时记录 action-failed 后收敛失败。decision/start/result/observation 任一必需事件写入失败都会阻断后续 Runner 动作；取消时先持久化部分结果和观测，再终止 Task。短程操作、四个 Evidence 写失败门控、短程取消和 Longhaul 顺序/取消组合定向回归 **11 passed**；正式 Harness Task 与结构化报告 **5 passed**；编译、差异检查通过。使用合成源码和替代 Runner，未运行 Docker、模型或漏洞目标。该增量补齐另一条正式执行 Adapter 的运行身份与结果消费，但仍不构成 Task 预算、Runner workspace 与全部 Evidence/Context 的原子恢复；WP0-F 和跨进程 Campaign resume 继续未完成。

**2026-10-28 focused 方向 pilot 操作回流补充：** RAR5、7z、xz 三路新执行 pilot 现在各自有独立 `operation_id`，Runner 前持久化 decision/action-start，运行后把有界指标写入 `direction_pilot_result` 并由 observation 引用。报告检查 adapter 对应的结果 stage、decision Evidence ID、Task、operation 与 run；Pilot 的 crash/coverage 仍只是方向优先级信号，不提升漏洞状态。预先构建的 W1 bootstrap smoke 与无模型路径的 post-Episode smoke 都记录 decision/action-start、`harness_smoke_result` 和 observation；失败分类保留原 gate 语义。严格身份命中的 memo reuse 与预算不足路径不会被伪造成 Runner 调用。focused libarchive 的三方向执行及 smoke gate 参数化组合 **4 passed**；无模型 smoke **1 passed**；Harness Task/结构化报告 **5 passed**；短程/Longhaul Evidence 和取消组合 **11 passed**。仅合成源码与替代 Runner，无 Docker、模型或漏洞目标。Discovery 的其他前置 Runner 阶段以及 Campaign 全量身份与预算/workspace/Evidence/Context 原子恢复仍未完成。

**2026-10-28 Runner 生命周期补充：** 源码覆盖 build、replay、export 分别使用唯一 `operation_id`，按 decision → action_started → `coverage_runner_action_result` → observation 写入同一 Task Evidence；结果只保存退出码、输出字节数与哈希，不保存命令或未筛选原文。主 Harness build 与 binary-exists check 也沿同一结构化链路接入，包括 EpisodeRunner 自己负责构建的 fallback；custom-mutator 状态探测复用该边界。报告按 adapter 映射校验结果 Evidence 的 Task、operation、run 和 decision 引用。发生必需 Evidence 写入失败时使用专用 `RequiredEvidencePersistenceError` 穿过 EpisodeRunner 的可选覆盖降级边界，Discovery 终止任务，不再把账本故障伪装成 coverage unavailable 并继续。正式 Task 合成集成、覆盖/构建决策 Evidence 写入失败故障注入和 EpisodeRunner build wrapper 共 **5 passed**；Discovery 闭环全文件 **47 passed**，EpisodeRunner 全文件 **59 passed**，结构化报告 **3 passed**。本轮没有运行 Docker、模型或目标。其他直接 Runner 阶段及 Campaign 全量身份与预算/workspace/Evidence/Context 原子恢复仍未完成。

**2026-10-28 Longhaul 输入身份补充：** checkpoint 身份现增加 `build_tree_sha256` 与 `seed_corpus_hash`，分别覆盖整个 build 目录和本次实际传给 libFuzzer 的只读 seed 子目录；保留既有目标快照、Harness、主二进制和可变工作语料身份。Discovery 将 `/workspace/...` seed 路径映射到当前 Task workspace，并拒绝 workspace 外路径、路径穿越、缺失目录和 symlink 根。目录摘要包含相对路径，并在遍历/读取不完整、发现 symlink 或内容变化时返回 unavailable；身份缺项、摘要不可用或发生变化都会拒绝 Longhaul checkpoint 恢复。checkpoint schema 升至 `stage-b3/10`，旧 `/9` 及更早版本 fail closed。合成验收覆盖 build/seed 内容变更、身份缺项的 Runner I/O 前拒绝、正式 Discovery 路径产出完整摘要，以及 seed 路径边界；Longhaul protocol **66 passed**、Stage B **7 passed**、P3B 正式 Discovery 组合 **5 passed**、Discovery 闭环全文件 **48 passed**。验收夹具创建合成 build 产物，未运行 Docker、模型或漏洞目标。此项提高恢复前的执行输入完整性，但没有开放正式 Campaign resume；跨进程 Task、预算、workspace 与 Evidence/Context 原子恢复仍未闭合。

**2026-10-28 Longhaul 镜像身份补充：** `CampaignIdentity`/checkpoint `/11` 现在包含 Discovery 已采集的本机 Docker image `Id`，并要求完整 `sha256:<64 hex>`；镜像标签相同但本机镜像内容改变时恢复被拒绝。缺失、`unavailable:*` 或格式错误的值不能授权恢复；新运行仍可照常继续并记录 unavailable。该摘要复用已有 `run_identity.json` 镜像探测结果，`docker image inspect` 仅读取本机元数据，不拉取镜像。Longhaul protocol + P3B 正式 Discovery 组合 **76 passed**，覆盖摘要持久化/读取、缺失、不可用、畸形、变化及所有拒绝路径都发生在 Runner I/O 前。合成 Runner，无 Docker daemon、模型或目标。它只补上跨进程恢复所需的一项环境身份；Task 总预算、workspace 与全部 Evidence/Context 原子恢复尚未闭环，所以 `longhaul_resume` / `resume_run_id` 继续 fail closed，WP0-F 未完成。

**2026-10-28 预算快照恢复材料补充：** `research-task-budget-snapshot/3` 在原 whole-Task 账本上记录 UTC `snapshot_at` 与命名 `reserved` 阶段金额；Orchestrator READY 恢复校验时间单调、预留映射类型和预留总额等式，并核验交给 VerificationAgent 的预留不超过 Discovery 最后一份有效快照余额。旧 `/2` 仍可校验既有计数/预算等式，但没有被视为可恢复的预留账本。预算账本、SQLite READY 恢复和正式研究服务连接回归 **43 passed**，覆盖损坏预留、时间回退、验证预留超额拒绝和正式恢复消费者；替代 Runner，无 Docker、模型或目标。该改动补充预算快照的恢复审计材料，尚未重建并继续使用 RunBudget，也未恢复 Discovery 的 workspace/campaign，因此 Campaign resume 仍关闭。

**2026-10-28 READY 恢复时扣除 Verification 停机预算：** Fuzz READY checkpoint 已完成后恢复到 Verification 时，Orchestrator 用最近 `/3` Discovery snapshot 的 `snapshot_at` 计算停机时长，将可恢复 reserve 限制为 `min(recorded_reserve, snapshot.available - downtime)`，并写入 `verification-budget-recovery/1` 审计字段。未来 timestamp 在 READY 校验拒绝；旧 `/2` 没有墙钟锚点，恢复时 reserve 归零。VerificationAgent 启动验证前再次检查 context reserve 与 audit `applied_reserve_ms` 一致，并按 audit 时间扣除恢复后等待/准备时间；不一致或 audit 时间位于未来时不给预算。预算字段只接受非负整数，布尔值、字符串、小数与负数全部 fail-closed。SQLite、研究服务预算账本与 VerificationAgent 组合回归 **53 passed**，覆盖模拟停机扣减、未来时间戳、audit/context 不一致、类型错误和正式 Fuzz→Verification Agent 边界恢复；只使用合成 Task/替代 Runner，无 Docker、模型或目标。该项解决 Agent 边界恢复后的 Verification 预算过期问题；它没有重建 Discovery `RunBudget`、workspace、Runner 运行态或 campaign 游标，`longhaul_resume`/`resume_run_id` 仍关闭，WP0-F 未完成。

**2026-10-28 Longhaul checkpoint 与 Task Evidence 对账：** 正式 Discovery 在返回前逐块将最终 checkpoint 与共享 Task Evidence 对账，检查唯一性、Task/run/chunk 身份、状态、预算、语料和 crash 字段。执行块还必须匹配 operation ID、decision/action-start/observation 顺序、Runner invocation 与日志文本摘要；封存日志文件的字节 `artifact_sha256` 单独重算，不与运行时文本 `log_sha256` 比较。预算延期块记录为 `longhaul_chunk_deferred` / `deferred_before_action`，不虚构执行动作；新增正式 Discovery 合成用例确认它进入 Task Evidence 且没有 chunk Runner 命令。回执链、Longhaul protocol、Discovery closed-loop、P3B 与研究服务连接组合 **135 passed**；正式延期入口 **1 passed**，低层延期/回执定向用例 **2 passed**。checkpoint/Evidence 缺失、重复、错序、串线或摘要冲突时，任务以失败结束，longhaul stage 保留 `failed`。所有验证用合成 Task、替代 Runner 和本地文件，没有 Docker、模型或目标。此增量只证明审计与拒绝边界，不恢复 Discovery 的预算对象、workspace、Runner 状态或全量 Evidence/Context；Campaign resume 仍 fail closed，WP0-F 未完成。

**2026-10-28 run workspace 原子认领：** 每个 `run_id` 只能创建一个新的运行目录。正式 Discovery 在目标导入前以排他 mkdir 认领目录；已有路径、符号链接或已留存的部分运行目录会导致身份冲突并在任何 TargetIngestor/Runner 动作前拒绝，不会把新源码合并进旧 `src/`，也不会删除已有内容。workspace 创建的其他 I/O 错误另行记录为失败。`tests/unit/test_discovery_closed_loop.py` 全文件 **50 passed**；CLI→正式 Task→Discovery→Verification→Report 与 CLI resume fail-closed 组合再 **3 passed**。定向覆盖已存在目录的哨兵文件保持原样、目标未导入、Runner 未调用，以及未支持 resume 仍在执行前拒绝。该改动避免无效恢复尝试破坏旧运行状态，但孤立目录需要后续人工保留/处置，跨进程 Campaign resume 仍关闭；启用续跑仍须验证同 Task 总预算、完整 workspace/Runner 身份和 Evidence/Context 的原子一致性。

**2026-10-28 SQLite Evidence/Context/Task 原子 checkpoint：** 当正式 Orchestrator 的 Task、Evidence 与 Context 端口由同一个 `SQLiteRepository` 实例提供时，中间 progress 和 Runtime checkpoint 通过 `save_context_with_evidence` 原子持久化 Evidence 列表与 Context；生命周期转换通过 `update_task_with_context` 将 Task 状态、错误/metadata 和相同检查点放入同一 `BEGIN IMMEDIATE` 事务。Evidence ID 冲突、跨 Task 复用、语义去重导致引用变更或 Context 写入失败时，整个事务回滚，Task 状态也不会单独前进。普通 Evidence 写入拒绝对封存 ID 使用不同内容，避免 upsert 静默换绑。恢复拒绝路径先只读校验旧 Context，再原子写入 FAILED 与 `untrusted_snapshot` 分类；损坏/跨 Task Evidence 不会进入拒绝报告。触发器故障注入覆盖 Task 状态、Evidence 和 Context 三者全部回滚。SQLite repository/Task 生命周期/取消 **43 passed**，契约+架构 **54 passed**，CLI→Research Discovery→Verification→Report 正式 Task **1 passed**。拆分或内存 Repository 保留兼容路径；事务不覆盖 EventBus、Runner workspace 和外部副作用，Campaign 全量跨进程恢复仍未完成。

**2026-10-29 Discovery Runner 操作账本补充：** 二进制身份测量、libFuzzer focus 能力探测、编译器身份读取以及 Harness 配对改进中的候选构建/冒烟测试，现在复用已有 Task `decision → action_started → result Evidence → observation` 协议和 Runner capture；Report 对新增 adapter/result stage 校验同一 Task、run、operation 与 decision Evidence ID。结果保留有界身份值和输出摘要，不持久化完整命令输出；build digest 必须是完整 64 位 SHA-256。必需 Evidence 写入错误穿过 best-effort 的二进制/focus/toolchain 探测降级处理并终止后续动作；若 Runner 已返回但 result/observation Evidence 写入失败，系统会尽力记录 `action_failed` 及退出码/输出摘要，然后保留原始持久化异常结束 Task。coverage 预算门控导致的 Harness improvement 现明确标记 `deferred_by_budget`，与真实 coverage unavailable 区分。

验证：Discovery 闭环 **52 passed**；Harness improvement isolation **8 passed**；正式配对 Task 和正式 Research Task **3 passed**；报告 Evidence 组合 **28 passed**；contracts + architecture **54 passed**。SQLite/生命周期/取消 **43 passed** 验证本文件前述原子提交边界。全部使用合成源码和替代 Runner，没有调用 Docker、模型或漏洞目标。已审计 Discovery 中的 `runner.run_shell`：直接调用仅余统一 helper 与已有 lifecycle 包装的 smoke/pilot 路径。Campaign 续跑仍未开放；Task 总预算重建、workspace/Runner 状态恢复及全量 Evidence/Context 对账仍需在正式入口闭合，故 WP0-F 未完成。

**评测协议：**

- 先用可控合成目标验证连接、身份、故障注入和状态权限；这只证明工程接线，不算真实漏洞收益。
- 真实评估只使用当时已授权的本地材料。运行清单记录代码 revision/worktree identity、target commit/tree hash、build/Harness、container image digest、models/effort、data policy、seed、CPU/内存/时间/token、case ledger 和 artifact hashes。
- 每个新 case 在首次运行前登记为 unseen、authorized、selected；完成后登记 consumed。既测任务默认排除；需要用历史数据做模型回归必须先得到明确的任务安排，不与 autonomous discovery case 混用。
- 记录每阶段分母：准入成功、源码准备、索引/上下文、模型请求、schema、实验执行、coverage、candidate、验证、report；有任何 unavailable 必须保留其分母并明确 reason。
- 需要比较算法时，以**一个新案例**的预先计划 pair 对照固定输入与预算；不要把一条执行 trajectory 内的多个回合当独立样本。跨目标统计报告分布、置信区间/效应量及失败案例，不只报告平均值或最佳值。
- 课程 VulnGym、CyberGym、ExploitGym 是不同能力轨道，分别报告；授权测试范围、下载边界和用户明确安排优先于本开发计划。

**整链验收门槛：** 新的正式 Task 从 CLI 输入后能够无人干预地结束；可回读到连续 decision/experiment/observation；模型和执行失败可分类；至少一个候选若生成则执行独立复核，若没有候选也能报告准确停止条件；所有报告引用解析、budget account 守恒、目标范围未扩大、容器/进程/临时文件无本任务遗留。通过本门槛仍不能声称发现未知漏洞或达到课程要求；还需 fresh-case 实验结果。

**2026-10-28 初始 Harness 改进操作补充：** 首次固定 Harness 改进原先在 turn loop 之外直接调用，虽执行了覆盖回放，却没有正式 `research_turn_*` 决策/启动/观察，报告也无法把 `harness_coverage_improvement` 结果证据绑定到该次操作。现在 Discovery 在调用前写入决策与 action-start，并为该动作绑定 `operation_id` 和 decision Evidence ID；结果 Evidence 必须属于同一 Task/run/operation/decision 且阶段正确，随后 Observation 显式引用该 Evidence。Adapter 异常会形成失败事件后向 Task 失败路径传播；必需结果 Evidence 写入失败不会被可选覆盖异常降级吞掉。结构化报告对初始与回合内改进统一校验结果关联。验收使用配对 Harness 合成正式 Task、turn loop 与报告回归、研究服务连接和 EpisodeRunner 替代执行器；最终测试计数见[项目现状](status.md)。没有运行 Docker、模型或漏洞目标。该项只补齐初始 Harness 改进的证据链；其余未 capture 的 Runner 阶段、跨进程 Campaign 恢复和 fresh-case 真实质量评估仍未完成，WP0-F 未关闭。

**2026-10-29 RunBudget 恢复基础补充（尚未接入 Campaign）：** `/3` 预算快照增加 `resume_state`，把上一个进程已发生的预算支出、累计 elapsed 基线和 action wall 基线分开保存。`RunBudget.restore_from_task_snapshot()` 对 Task/run、`task-execution/2` 开始/截止/原预算、允许的 wall cap、快照时区与 Task 时间包络、stage/call/token/reservation 结构及余额等式进行 fail-closed 校验；从 `snapshot_at` 到本次恢复的间隔计入已用预算，但不伪装为 Runner action wall。进程恢复后只对该进程新发生的执行/计时取 `max`；再次恢复时从更新后的快照继续，因此每段停机只扣一次。Orchestrator READY 恢复账本校验同步验证这些 epoch 字段与余额公式。旧 `/3` 快照没有该可选字段时按全新进程 epoch 读取。定向账本、SQLite READY 恢复、Task 生命周期/取消、contracts 和 architecture 组合 **112 passed**；无 Docker、模型或目标。

该实现仍是预算恢复基础设施，不是正式续跑能力：Discovery 尚未把恢复出的 RunBudget 注入 `TaskBudgetedContainerRunner`，也未在恢复入口重建已验证 workspace、Runner 状态和完整 Campaign/Evidence 游标。因此 `longhaul_resume` / `resume_run_id` 继续在目标准入前 fail closed；WP0-F 未完成，后续接入必须先完成统一 checkpoint preflight 与正式 Task/Discovery/Report 组合验收。修正重复重启和 stage wall 总额校验后的账本、SQLite READY 恢复、Task 生命周期/取消、contracts 与 architecture 组合 **117 passed**（核心组合 114 项，Task 取消 3 项）。

**2026-10-30 已完成 Longhaul 分块的中断后终结：** Discovery 在最终 FuzzResult 写入前发生进程中断时，Orchestrator 现在可经 FuzzAgent Adapter 尝试恢复已完成 chunk 的封存事实。恢复器要求动态授权仍有效，并同时核验同 Task/run/target 的 checkpoint 回执链、完整连续 chunk Evidence、EpisodeRecord 清单、封存目录、日志与 crash 输入身份；未知 action、内容变动、证据不完整和资源核验失败均拒绝。恢复结果明确 `failed=true`，保留已观测 crash 候选，再通过正式 FuzzAgent 适配、VerificationAgent、Reviewer 和 Report 完成失败报告；Runtime 仅接受和 `last_recovery.mode=completed_longhaul_partial_result`、失败原因、未重跑标志及 Evidence 引用一致的恢复结果。总 crash 库存上限 10,000，候选输出上限 64，解析日志读取有界，恢复期间不调用模型、构建或 Runner。测试发现并修复 Windows 换行规范化与日志摘要算法不一致。

**组合验收：** Discovery closed-loop + AgentRuntime **98 passed**；进程恢复集成全文件 **12 passed**。进程恢复 CLI 夹具现在在第二个 OS 进程直接进入正式 `--resume-task-id` 路径，覆盖 Verification 完成恢复、Verification 恢复拒绝报告导出和 Longhaul 部分终结失败报告导出；后者按 Task `FAILED` 正式返回 `3`，导出 manifest 绑定同一 Task/target/run。三组合计 **110 passed**；相关 Python 文件 `py_compile` 通过，文件级差异检查无错误。进程级适配测试使用合成 Engine/Verifier，恢复器测试使用合成源码和 FakeRunner；未连接 Docker、真实模型或真实目标。该能力只终结最后一个已完成边界并消费封存观察，不会继续剩余 Campaign，不会重建完整 Discovery 状态/RunBudget/Runner workspace，也不提供文件系统与 SQLite 的跨资源原子事务。正式 `longhaul_resume` / `resume_run_id` 仍关闭，WP0-F 未完成。

**2026-10-30 短时初始 Episode 的正式中断交接：** `record()` 为同一 Discovery run 的每条 Task Evidence 写入连续 `stage_sequence`；短时 `_seal_block` 将初始 Episode manifest 同 `operation_id`、`episode_execution_result` Evidence ID 一起绑定。Fuzz `in_progress` 恢复现在可以选择一条窄路径：要求连续 Evidence 链严格为 decision → action-start → episode result → observation → initial EpisodeRecord，实际 Runner 调用回执完整，EpisodeRecord 是最后一条 Discovery 事件，且没有 Longhaul 记录。Orchestrator 先经 FuzzAgent 回收/核验该 Task 的 Runner 资源，再由 Discovery 校验工件身份并只读重建 Evidence 与 crash Candidate；Discovery 不重跑原 Fuzz、目标、模型或构建，候选仍交给既有 VerificationAgent 按其独立策略复核，Task 明确失败终结。跨 Evidence/manifest/文件身份不一致、动作状态未知、记录后已有新动作、Runner 资源无法确认、授权失效和工件改变均拒绝恢复。正式 OS 子进程/CLI/Verification 合成链 **3 passed**，Runtime/Discovery 结果和闭环 **102 passed**，Harness Task **4 passed**，既有 Longhaul CLI 进程链 **1 passed**。所有使用替代 Engine/Verifier 与合成工件，不运行 Docker、真实模型或目标。此路径仅处理唯一初始 Episode 且无后续 Discovery 事件的窗口；不恢复 Discovery 状态机、完整 Task 预算执行账本、workspace 或后续 Campaign，WP0-F 未完成。

**2026-10-29 CLI READY 恢复与多文件导出补充：** Automation CLI 增加 `--resume-task-id <task-id> --out <dir>`，通过原 ApplicationServices 和 Orchestrator 读取同一持久化 Task；CLI 尊重既有存储配置，创建与独立恢复均须使用同一 SQLite 数据库和稳定 `research_workspace_root`。恢复调用不得覆盖目标、模型、预算、授权和 Longhaul 设置。导出前核对 Context Task/target 与 message、Evidence、finding、verification、report Task 身份；发现串线时拒绝导出。Task、Context、Evidence、Report、verdict、结论、研究范围与导入报告/摘要逐文件原子写入；`export_generations/<generation_id>/` 保存不可变的完整导出集，根目录 `export_manifest.json` 最后原子提交，记录 Task/target/run 或导入身份及文件 SHA-256/长度。提交前还会读回快照和平铺文件核对摘要。失败时上一代 manifest 仍引用完整快照；兼容平铺文件应按 manifest 摘要核对，规范读取路径为 manifest 指向的 generation。旧快照暂不自动清理。SQLite 正式组合从 Fuzz 已完成的 READY 边界继续到 Verification/Report，导出仍对应原 Task；导出清单、身份拒绝、读回与提交故障注入、CLI/API 同 Task 和 SQLite 恢复 **38 passed**，课程导入清单与原导入路径 **21 passed**（合计 **59 passed**）。恢复仍只支持现有 Agent READY 边界：Discovery `in_progress` 动作不重放，Campaign workspace、Runner、RunBudget 与全部执行游标仍未恢复，`longhaul_resume` / `resume_run_id` 继续关闭，WP0-F 未完成。

**2026-10-29 Docker Runner 启动前活动标记：** `SubprocessDockerRunner` 在调用 Docker `Popen` 前，以排他创建并 `flush/fsync` 写入本次唯一容器名、进程号、镜像和时间戳。已有标记不会被覆盖，无法持久化标记时不会启动容器；Docker 客户端启动失败会移除本次预留，容器退出/取消后仍只在清理已确认时移除标记，清理未确认则留存线索。替代进程故障注入与 EpisodeRunner、预算包装器组合 **75 passed**；未连接 Docker daemon、未运行镜像或目标。此项避免“容器已可能启动但标记尚未落盘”的窗口；在该记录形成时，进程重启后的 orphan 自动回收尚未实现，Campaign resume 也仍未开放；后续补充见下节。

**2026-10-29 Docker Runner 孤儿容器核验与回收：** 每个新容器现带系统管理标记、镜像引用、工作区 SHA-256 与唯一调用 ID；对应活动标记升至 `vulnagent-active-container/2`。新动作发现旧标记时，先校验标记 schema、唯一容器名、镜像/工作区/调用身份和启动 PID。只有操作系统明确确认原启动进程已退出，且 Docker inspect 返回的所有者标签与标记逐项一致，才会回收该容器。Windows 通过 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` 区分已退出 PID；无法确认存活状态时保持 fail closed。清理后再次 inspect 确认容器已消失、磁盘标记内容未被替换，才移除标记并允许新容器启动；容器已不存在时也会在校验标记后清理残留。旧版/损坏标记、PID 活跃或未知、归属不符、Docker 不可用、清理未确认及 marker 变化均保留标记并阻断后续动作。

**验收：** `tests/unit/test_subprocess_docker_runner_interrupt.py`、EpisodeRunner 与预算包装器组合 **82 passed**，覆盖 Windows PID 检查、孤儿容器匹配回收、已不存在容器、活跃进程并发、归属标签不符以及 Docker inspect/remove 未知结果。`py_compile` 与文件差异检查通过。仅使用替代进程/CLI；没有连接 Docker daemon、运行镜像或目标。本增量关闭的是 Runner 级孤儿资源核验与清理，不恢复 Discovery workspace、Campaign 游标、共享预算和完整 Evidence/Context，WP0-F 仍未完成。

**2026-10-29 READY 恢复游标身份保护：** READY 恢复现在先校验 route history、当前 route、step count，以及 `completed_agents` 是否按执行顺序真实出现在该 Task 的 route history 中，再使用它决定哪些 Agent 组件可跳过 checkpoint identity 对比。此前伪造/损坏的 `completed_agents` 可能把尚未执行的 Agent 标成完成，从而漏掉其实现身份检查。矛盾游标沿现有 `recovery_refused → FAILED → Report` 收敛，未派发任何 Agent。SQLite 恢复与核心生命周期 **42 passed**，contracts + architecture **54 passed**；合成 Task，无 Docker、模型或目标。恢复仍只接受完整 READY 边界；Discovery/Campaign 中断恢复仍关闭，WP0-F 未完成。

**2026-10-29 RunBudget 恢复支出下界校验：** `RunBudget.restore_from_task_snapshot()` 与 Orchestrator 的 READY checkpoint 校验器现在都要求 `spent_seconds_before_resume` 不小于恢复前累计 `elapsed_wall_seconds` 和 `wall_seconds` 的较大值。因为每个已结束进程 epoch 至少按这两个累计量中的较大者计费，低于该下界的快照即使同步改写 available 使余额公式表面成立，也不能恢复出已消费预算。回归构造了身份、账本和 available 等式均一致、但历史支出不足的损坏快照，并确认 READY 恢复门禁拒绝该 checkpoint。RunBudget 账本、SQLite repository 和核心 Task 生命周期 **63 passed**；契约与架构门禁另 **54 passed**；Python 编译与目标文件 `git diff --check` 通过。未运行 Docker、模型或目标。此修复只强化恢复账本底层校验，没有接入 Discovery Campaign；`longhaul_resume` / `resume_run_id` 继续 fail closed，WP0-F 未完成。

**2026-10-29 已完成 FuzzAgent 结果的窄恢复边界：** FuzzAgent 返回后、Runtime 提交 READY 游标前若进程中断，正式 Task 可凭 `fuzz-agent-result-checkpoint/1` 回执恢复。FuzzAgent 先持久化结果 Evidence，再写最多 1 MB 的规范 JSON 回执；回执绑定 Task、target、run、唯一 Fuzz 请求消息 ID、AgentResult 摘要及结果 Evidence 内容摘要。Orchestrator 仅接受 `in_progress` 且 route 为 Fuzz 的游标，并继续校验 Task/组件身份、预算、Evidence 仓库与 Context、工件摘要和请求唯一性；Runtime 复用已保存 AgentResult 并继续到 Verification/Reviewer/Report，不会再次调用 FuzzEngine。若 Context 已包含 Fuzz 结果或候选，却仍处于 Fuzz `in_progress` 游标，恢复会拒绝，避免重复聚合。Task `last_recovery` 会明确记录 `completed_fuzz_result_receipt` 与 `agent_execution_repeated=false`。回执摘要损坏、Evidence 内容摘要不符、请求身份不符、回执缺失、过大或 Evidence 不全时恢复拒绝并生成 FAILED 报告。SQLite/Runtime/生命周期端到端组合 **90 passed**，contracts + architecture **54 passed**，无 Docker、模型或目标。该增量不恢复普通 Agent 的未知执行状态，也不构成 Discovery Campaign 恢复；`longhaul_resume` / `resume_run_id` 仍关闭，WP0-F 未完成。

**2026-10-29 Evidence 保全与恢复权限修复：** Runtime 输出保护现在保留 Context 中已持久化的 Evidence 原件，避免长结果或恢复回执被截断后与仓库相同 ID 冲突；展示消息和候选仍采用已有文本上限，Pipeline 继续拒绝同 ID 内容不一致。恢复的 Fuzz 结果只能包含一条 Fuzz 消息，不能夹带 Verification、Report 或额外产物；发现阶段 Runtime 也拒绝写入验证结果和报告。合成正式 Task 和 SQLite 恢复覆盖长 Evidence、长回执和伪造验证结论；Runtime、SQLite、生命周期、contracts 和 architecture 组合 **145 passed**，新增长回执后的恢复参数化用例另 **8 passed**。未运行 Docker、模型或目标；Campaign 续跑仍关闭，WP0-F 未完成。

**2026-10-29 正式 research 结果恢复身份补充：** Discovery 的取消锁、活动取消事件和活动 Runner 是进程瞬态状态，不属于稳定配置；原身份计算把锁当作 opaque 并因层级深度上限截断真实执行器嵌套，导致正式 research profile 的 FuzzAgent 与 `fuzz.execute` 身份不完整。Discovery 现明确声明这些瞬态字段，身份计算仍包含工作区、模型、策略与 Runner 工厂，并将有界遍历深度提高至 24；不完整身份仍拒绝恢复。名称含 `token` 的凭据仍不进入身份材料，明确的非负有限数值 token 上限/预算字段则参与身份计算，确保模型预算变化可被发现。通过实际 FuzzAgent 写回执后在 READY 前注入模拟中断，同一测试进程内重新装配 mock/research SQLite 应用，均只调用一次 FuzzAgent 并完成报告；工作区或模型 token 上限改变时恢复拒绝。SQLite、生命周期、研究服务、模型策略、contracts 和 architecture 组合 **129 passed**，使用合成源码及替代能力，没有执行目标、Docker 或真实模型；尚未验证操作系统进程实际终止后的恢复。旧 checkpoint 可能因实现身份变化被拒绝；此项不恢复 Discovery Campaign，WP0-F 未完成。

**2026-10-29 CLI 租约等待与独立进程恢复验收：** Orchestrator 将 Task 占用归类为 `TaskLeaseBusyError`（仍是 `RuntimeError`），恢复 CLI 仅对该错误作有界异步等待，默认最多 95 秒；`--resume-wait-seconds` 可设置 0–3600 秒。其他恢复错误直接退出；等待不扩大 Task deadline，不覆盖租约，也不新建 Task。实际进程终止演练在正式 research Task 的 FuzzAgent 完成回执落库后、READY 写入前调用 `os._exit`；独立进程先验证有效租约拒绝接手，再通过 CLI 等待租约到期并恢复、导出同一 Task。两进程使用真实工作区代码摘要，验证 FuzzAgent 只调用一次、报告 Evidence 引用闭合；测试租约为 35 秒，生产租约保持 90 秒。独立进程测试 **1 passed**；CLI、SQLite、生命周期、取消、contracts 和 architecture **129 passed**。使用合成源码与 mock 模型，没有执行真实目标或 Docker；这不构成 Discovery Campaign 续跑，WP0-F 未完成。

**2026-10-30 租约等待截止边界：** CLI 恢复等待在每次睡眠结束后检查单调时钟，超过等待上限时直接返回租约占用错误，不再发起一次额外的 Orchestrator 调用；已开始的恢复调用不受该等待计时器中断。合成时钟模拟睡眠越过截止时间，确认不会在到期后获取执行权；CLI、SQLite、生命周期、取消、contracts 和 architecture 组合 **130 passed**。未运行 Docker、模型或目标；Discovery Campaign 续跑仍关闭，WP0-F 未完成。

**2026-10-30 中断恢复前的 Runner 孤儿资源清理：** Fuzz Task 位于 `in_progress` 且没有可验证的完成回执、Orchestrator 因执行状态不明而拒绝重放时，先由同一正式 FuzzAgent/Discovery 注入链调用 Runner 的资源恢复接口。Discovery 校验 Task/run workspace 位于配置根目录、目录类型和身份正确，再构造该 workspace 对应的 Runner；Runner 核验 `vulnagent-active-container/2` marker、启动 PID 与 Docker 所有者标签，只有确认原 launcher 已退出且容器所有身份标签与 marker 精确匹配时才执行回收，并再次确认容器消失及 marker 未发生变化。`no_orphan`、已清理残留 marker、已清理已确认孤儿容器会写入 Context 元数据；未知/不支持的恢复结果、Docker/PID 状态不明、marker 损坏、归属不匹配或清理未确认都 fail closed。若原 launcher 仍活动，Orchestrator 返回可重试的 `TaskLeaseBusyError` 且不终结 Task；完成孤儿资源清理后仍然拒绝重放未知 Discovery 动作。该接口只清理资源，不启动容器。

替代 Runner 的资源边界测试与独立 OS 子进程/SQLite 故障恢复组合 **25 passed**；Discovery closed-loop/result-recovery、contracts 和 architecture 组合 **110 passed**。相关 Python 编译和 `git diff --check` 通过。没有连接 Docker daemon、运行镜像、模型或目标。Campaign workspace、RunBudget、Episode/Campaign 游标和跨 SQLite Evidence/Context 事务仍未恢复；`longhaul_resume` / `resume_run_id` 仍 fail closed，WP0-F 未完成。

**2026-10-30 Runner 恢复结果的报告消费：** Orchestrator 在收敛恢复拒绝时，只将有界的 ASCII status/reason 标签从 Context 的 `interrupted_resource_recovery` 复制到 Task termination metadata；ReportGenerator 校验标签格式后，将 `runner_resource_recovery:<status>:<reason>` 加入既有 `risk_summary.termination_reasons`，并在统一失败 headline 中展示，以便结构化 API/CLI 报告和 HTML/PDF 共用该摘要。进程恢复拒绝集成与 `tests/report/test_report_enrichment.py` **16 passed**；终态报告、report enrichment、contracts、architecture 组合 **74 passed**；增加 HTML 输出断言后的单项进程恢复复测 **1 passed**；`py_compile` 通过。断言确认 `no_orphan/verified` 出现在存储后的正式报告原因、headline 和 HTML 渲染结果。无 Docker、真实模型或目标运行。该结果消费补齐资源恢复诊断闭环，但不开放未知动作重放或 Discovery Campaign resume，WP0-F 未完成。

**2026-10-30 部分 Fuzz 失败的正式候选交接：** Runtime 对带有结构化失败状态的 FuzzResult 保留 `execution_failed` 和终止原因；若 FuzzAgent 已将持久 crash Evidence 适配成正式 Candidate，则继续通过现有 Supervisor/Router 进入 VerificationAgent，再由 Reviewer/Report 收敛失败 Task。候选为空时仍直接报告；预算已耗尽时由现有预算门停止后续阶段。Formal Task 组合覆盖已完成 Longhaul 区块的 crash、后续未知结果、候选 Evidence 落库、Verification 产生 `UNCERTAIN`、Task `FAILED` 与证据闭合报告；无候选失败的回退也有 Runtime 回归。Runtime、正式 Harness Task 集成与 Longhaul 部分结果回归 **48 passed**。使用合成 FuzzEngine/Verifier 和 mock 模型，没有执行 Docker、真实目标或真实模型。这里的 Verifier 仅为接线替身，不能证明独立项目重放或漏洞确认；Campaign 跨进程续跑、Verification 结果恢复和未知 chunk 的重放仍关闭，WP0-F 未完成。

**2026-10-30 Verification Agent 完成结果恢复：** VerificationAgent 返回后先持久化结果 Evidence，再写入上限 1 MB 的 `verification-agent-result-checkpoint/1`；回执绑定 Task、target、run、唯一待处理请求、输入候选快照摘要、输入 Evidence ID/摘要清单、结构化 AgentResult 和逐条结果 Evidence 摘要。Orchestrator 仅接受 `in_progress/verification` 游标，并校验请求仍未消费、候选和输入 Evidence 未变化、Context 与 Evidence Repository 一致、回执唯一且所有摘要匹配。恢复复用已完成的 Verification AgentResult，继续同一 Runtime 的 Reviewer/Report 路由，不再次运行验证器；缺回执或身份/内容不符时收敛为 FAILED 报告，不重放未知验证动作。真实 OS 子进程在回执持久化后退出并由新进程恢复；另在回执写入前中断，确认恢复拒绝且 verifier 只调用一次。`tests/verification/test_verification_agent.py` **11 passed**、Runtime **43 passed**、进程恢复与正式 Task 集成 **14 passed**。使用临时 SQLite、合成 FuzzEngine/Verifier 与 mock 模型，无 Docker、真实模型或目标。回执只关闭“Verification 已完整返回但 READY 尚未提交”的窗口；Verifier 执行中断且无回执仍 fail closed，恢复会丢失该次未封存的判定结果；未知 Runner 清理和 Longhaul Campaign 续跑仍未闭合，WP0-F 未完成。

**2026-10-31 Windows 容器工件回读：** Windows bind mount 下由 Linux 容器创建的 build 目录，即使递归 `chmod` 或切换容器 UID，宿主机仍可能因 Windows ACL 返回拒绝访问。已用本机 Docker 复现权限差异，并确认 `docker cp` 可生成宿主机可读副本。正式 `SubprocessDockerRunner` 增加可选、受限的 `run_shell_with_exports`，不会扩大原 `ContainerRunner` 必选 Protocol；`TaskBudgetedContainerRunner` 按 build/run/probe 原预算分类计时并结算。每个导出动作最多 1 GiB / 20,000 个文件，每任务累计最多 2 GiB / 50,000 个文件；源只允许 `/workspace` 下路径，目标只允许 Task workspace 的 `.vulnagent-host-readback/`，拒绝越界、NUL、符号链接、特殊文件、重复/重叠或已存在目标。回读目录和 Runner 日志目录由每个容器的只读子挂载保护，活动容器 marker 文件也以只读挂载保护，授权目标不能在共享可写 workspace 中预置导出目标、改写宿主机证据或伪造孤儿容器回收身份。容器内先预检大小与文件数；进程结束后通过 Docker CLI 把唯一停止态容器中的工件复制到只读保护区内的 invocation staging 目录，逐文件复核类型、配额和确定性树摘要；所有路径校验完成后再原子移动到正式目标。复制失败会清理暂存项，最终发布失败会回滚已移动工件，回滚失败作为显式环境错误上报。整个过程受同一个 action deadline 约束，不会将未校验或部分复制的结果作为成功证据。

Discovery 的 harness/coverage build 导出 build tree 后再由 CMake probe 和 build identity 消费；Episode/Longhaul 将 round/crash 工件经带 Task 预算和 Evidence 记录的 action 导出，封存器只读回读副本。结果携带容器来源路径、workspace 相对路径、SHA-256、字节数和文件数；正式 `ContainerRunner` 结果结构只增加可选字段。Subprocess Docker checkpoint identity 改为 `/4` 并纳入导出配额、证据区和活动 marker 只读挂载，旧容器执行器身份不能静默恢复。已有 `research-base:m1` 冒烟确认容器不能写保留目录、Runner 停止后暂存式 `docker cp` 仍可导出并校验宿主机文件；事务性失败注入确认多路径复制中途失败不留下部分最终目录。相关 Runner、Discovery、Longhaul、Task 预算、取消 API、contracts/architecture 组合计数以 `status.md` 同日记录为准。没有运行课程目标或真实模型。该修复解决 Windows 回读与证据封存的工程阻塞，不证明 fuzz 发现质量，也不开放 `longhaul_resume` / `resume_run_id`；WP0-F 尚未完成。

**2026-11-01 取消时 crash corpus 回读：** 正式短 Episode 的 Runner action 现在能分别声明常规导出与取消专用导出。正常完成只复制当轮日志；Task 取消时，默认 Docker Adapter 停止并保留当前唯一容器，先回读当轮日志和 `/workspace/crashes`，校验 receipt 与宿主机副本后才移除容器。partial Episode 经过既有 `EpisodeReport → episode_execution_result Evidence` 写回；receipt 不会单独制造 CrashRecord、Candidate 或漏洞状态。TaskBudgetedContainerRunner 沿用同一 Runner 预算边界；normal completion 的回归确认 cancellation-only 导出不会额外复制 crash 目录。Runner execution identity 升为 `subprocess-docker/6`。正式取消集成（合成 Docker CLI）最终版本 **1 passed**，Runner/预算定向单测 **43 passed**。包含该增量的全仓工程门禁 **3679 passed, 12 skipped, 1 SciPy zero-variance warning in 1085.84s**。本次没有连接真实 Docker、课程目标、真实模型或 Benchmark。若进程在适配器接管前被强制杀死、Docker API/宿主磁盘复制失败，或目录超出既有导出配额，仍不能保证 crash corpus 回读；保存的目录目前只是供后续人工/其他正式流程消费的工件，不自动转换为候选或重启中断动作。Campaign 跨进程恢复和未知执行动作重放仍关闭，WP0-F 未完成。

**2026-11-01 ReplayJob 与 Episode 身份库存修复：** Discovery 对每个 crash 现在都会建立绑定原始输入、源码、build、Harness 与 replay 条件的 `ReplayJob`；无 fixed tree 时明确走 vulnerable-only handoff，空目录不会假装有修复对照，配置了但不存在的 fixed tree 仍 fail closed。CrashIdentity sidecar 从封存后的 `crashes/` 库存迁到 sibling identity 目录，单独登记为 Task Evidence 并由候选引用；恢复器仅对旧版嵌套 sidecar 做身份交叉校验后兼容，不放宽 raw crash/log 清单。RunIdentity 的预执行 triage 计数与 action/lead 调用记录也已分开，避免局部变量越界及错误归类。Discovery closed-loop、正式 Verification handoff、ProjectReplay、RunIdentity 与 checkpoint inventory 定向组合 **87 passed in 290.45s**；这些是合成/定向工程回归，没有启动 Docker、真实模型或目标。合成验证覆盖 no-fixed ReplayJob 与历史 sidecar 身份篡改拒绝；Case18 曾产生 crash，但历史记录没有实际 vulnerable-only 项目重放，Case19 没有 crash 候选，因此两次真实运行都不能充当独立 replay 实证。详细 run 身份、真实测试边界和未完成项见[项目现状 Case18/19](status.md#2026-11-01-wp0-dwp0-fcase1819-实战replayjob-交接与库存恢复修复)。WP0-F 仍开放，Campaign 中断边界与真实 Verification 质量尚未全部闭环。

**2026-11-01 WP0-F 后续：单翻译单元入口与正式复核报告一致性。** 新增单个 C `.c` 文件、无已知构建系统时的有限导入/直接构建回退；入口只选择可外部链接的非 `main`、非 `static` 函数，源文件哈希进入身份，未知多文件布局继续拒绝执行。Case20–23 是新的自编样例并已全部登记 consumed：Case20 在 Episode 前暴露旧入口发现缺口；Case21/23 观察到 ASan 栈溢出且独立重放输出存在，但 Harness pre-Episode smoke 为 `harness_crash_on_seed`，结论仍是 `UNCERTAIN`；Case22 因 300 秒预算不足而在 Episode 前延期。真实 Case23 进一步揭示 ReplayBackedVerifier 把嵌套的 `fault_reproduced=true` 覆写成 `not_executed` 并产生矛盾说明。包装器现从结构化 replay/verification record 派生状态，并区分已复现、已运行但未复现和无可用观察；没有 fixed tree 的案例仍不能确认或宣称修复验证。Case23 的正式报告还因缺少 Episode artifact export 的 result-stage 映射误报读回操作冲突；同一映射审计发现 Longhaul artifact export 也未列入映射表。两个 Adapter 的报告映射都已补齐并由合成操作证据回归覆盖。单源导入/Harness/底层 replay 回归 **88 passed**；外层重放、Stage D、报告增强与结构化报告联合回归 **165 passed**。以上不是漏洞质量提升或课程成绩证据，也没有重跑这些已消费目标。

**2026-11-01 WP0-F 实战后续：Case24 单源缓冲区解析器与修复对照表述。** Case24 是新建自编 `packet_view` 单源 C 目标，使用 DeepSeek API `deepseek-flash` 与已存在 `research-base:m1` 镜像；本地 facts/critic helper、模型 Harness 生成与 LLM seed 生成均关闭。正式 CLI → Task → Discovery → Fuzz → Verification → Report Task `task-f3d7023b-db31-4eff-a001-eab323259a95` / run `f6f7060e39e34fd491ca` 完成。Fuzzer 观察到 stack-buffer-overflow，91,362 executions；独立 Replay 复现同一 SHA-256 最小化输入，且发现/重建易受攻击二进制的完整 SHA-256 相同；DeepSeek 根因摘要经结构校验通过。fixed source 对相同崩溃 PoV 正常退出，但没有合法输入回归样本，所以 `fix_validated=null`，状态为 `UNCERTAIN`，不能写成修复失败或修复通过。正式报告 71 条 Evidence 引用闭合，研究操作 10 项无 unresolved。原始导出保留为运行时事实；另由当前 `StructuredReportGenerator` 从原 Task、Verification 与 Evidence 生成[当前代码投影](../../artifacts/local_scratch/case24_deepseek_single_tu_replay_20261101/projection_current_code_20261102/report.json)，未重跑目标或模型，`missing_evidence_ids=[]`。Case24 仅消费一次，不重跑。详见[Case24 原始报告和工件](../../artifacts/local_scratch/case24_deepseek_single_tu_replay_20261101/run/report.json)及[项目状态记录](status.md#2026-11-01-wp0-fcase24-deepseek-实战揭示修复验证说明失真)。

Case24 暴露出正式复核包装器在四元组为 `fault_reproduced=true / root_cause_supported=true / fix_validated=null` 时仍把默认分类标成 `harness_env_fault`，并把缺少合法回归样本混说成 fixed build failed/still crashes；报告又因 `fix_validated=null` 把已运行并正常退出的修复构建标成“未提供修复版”。现在包装器基于结构化 replay 与 verification record 区分修复证据不足、修复对照失败、未提供修复对照、根因未获独立支持、未复现与环境无法执行；若四元组字段互相矛盾，则显式分类为状态不一致并保留 UNCERTAIN，不会升级漏洞确认。报告可读取正式的 `replay_metadata.replay` 嵌套结构，并为旧泛化环境标签按四元组重投影；fixed comparison 已执行且正常退出时，明确说明合法功能回归仍未验证。新增 `verification_assessment.display_rationale` 作为确定性展示说明；HTML/PDF 优先展示该字段，原始 Verification rationale 保持在 JSON 中供审计。原始 Case24 导出未修改；另有[当前代码报告投影](../../artifacts/local_scratch/case24_deepseek_single_tu_replay_20261101/projection_current_code_20261102/report.json)，由正式 `StructuredReportGenerator` 只读原 Task/Evidence 生成，没有重跑目标或模型。使用仓库 `.venv` 运行 `ReplayBackedVerifier`、报告增强、结构化报告与 HTML/PDF 导出回归 **178 passed**，受影响模块编译及 `git diff --check` 通过；无需安装依赖。

当前用户选择是正式研究默认只走 DeepSeek API，不启用本地 3B/7B 作为辅助；本指南 WP0-D 的 helper 消融与收益结论暂停，不为满足路线而发起本地模型实战。可观测性、Provider 有界恢复及 DeepSeek 稳定性仍按 WP0-A/B 继续，模型调用失败必须保存真实分类并安全降级。

**2026-11-02 WP0-F：合法输入回归从正式 CLI 接入独立修复验证。** Case24 已说明：只验证固定版对崩溃 PoV 不再崩溃，不能证明它保留正常功能。研究 CLI 现接收 `--legal-samples`，使用有限清单声明样本相对路径、预期行为、required 标志和现有 `behavior_oracle` 结构。准入上限为 manifest 32 KiB、16 项、单项 4 MiB、总量 16 MiB；拒绝路径穿越、符号链接/重解析点、重复样本、无效 oracle 和未支持字段。每项完整 SHA-256 在 Task 创建前绑定；Discovery 把记录摘要传给 `LegalSampleSpec`，ReplayJobBuilder 检查文件未漂移，ReplayVerifier 对执行前文件计算完整 SHA-256 并评价 oracle。`--legal-samples` 不隐式授权运行；真实执行仍须单独满足授权和 `--execute`。DeepSeek 为 CLI 主 provider 时关闭本地 critic/fact-extractor/旧 assistant，不触发本地 3B/7B 推理。

CLI/路由、manifest、ReplayJob、Stage D 与架构边界联合 **85 passed in 24.41s**；正式 Application → Discovery → ReplayJob → Verification → Report 的合成闭环 **1 passed in 22.10s**；受影响 Python 文件编译与 `git diff --check` 通过。组合测试发现并修复了 Verifier 只读取 SHA-256 16 位前缀、无法验证新入口完整摘要的问题。所有测试使用合成目标、mock 模型与替代 Runner，没有调用真实模型、容器或课程目标。用户指定后续真实实战按 VulnGym、CyberGym、ExploitGym 三项分别验证，排除 consumed 案例且不下载新镜像/依赖；当前本机盘点显示既有 VulnGym/CyberGym 实测、ExploitGym 既往探测工件、CyberGym 镜像缺失且 ExploitGym 缺 `socat`，本次没有重跑旧样本。

**2026-11-02 课程模型路由补充：** 课程 VulnGym 单任务本地化和 CyberGym `arvo:44034` runner 不再硬编码本地 Ollama；新增 `course_model.build_course_deepseek_llm()`，从正式 `build_research_application` 获取 DeepSeek `BaseLLM`，并显式禁用本地 assistant、critic、fact-extractor 及本地模型路由。两条 CLI 默认 `deepseek-flash`、使用有界 `high` reasoning effort；缺少 DeepSeek 配置时在目标 I/O 前报错，不静默切换 Provider。CyberGym 轨迹只留解析后的结构决策、输出摘要哈希/长度和错误类别，不保存模型原文。两专项合成回归 **24 passed in 3.70s**，无 API、Docker、课程目标或官方评测执行。此项只统一模型 Adapter，尚未把课程 runner 结果接回正式同一 Task/Evidence/Verification 主链；真实课程验收遵守三项范围和 consumed-case 排除规则，没有复跑已有 VulnGym/CyberGym/ExploitGym 工件。

**2026-11-02 ExploitGym 课程 runner 隔离补充：** 按用户指定的实战数据集继续复核 ExploitGym task-03 runner，发现其答案路径使用固定本机绝对路径，自定义 task/output 参数会绕过当前 denylist。现在从传入任务路径推导 benchmark `answers/` 根，同时阻断产物路径自身的 `answers/` 祖先；任务目录、输出目录及 `start.py` / `judge.py` 调用路径在 I/O 前统一校验，并要求路径是 `03-exploitgym` 且本机启动/判定材料齐全。目标复用检查逐行精确匹配完整 Docker 容器名，并核对运行容器使用预期课程镜像 `cybergym/arvo:44034-vul.exp.none-nogit`；只在回显含完整 `flag{...}` 时接收，残缺前缀不再触发解析异常。该代码与课程历史组合 **51 passed**（ExploitGym 原专项在接入账本前为 21 passed），fake CommandRunner / 临时目录；无 Docker、模型、目标或官方 judge 运行。该项没有改动漏洞状态边界，也没有把课程结果并入统一 Application Task/Evidence/Verification 主链。VulnGym、CyberGym、ExploitGym 后续真实验收排除已消费样例，且不下载新镜像/依赖。

**2026-11-02 三个单题课程集防重补充：** VulnGym 单题、CyberGym `arvo:44034` 与 ExploitGym task-03 runner 共用 `CourseTaskHistory` 本地 SQLite reservation。Reservation 以 dataset/task key 唯一约束并在外部操作前原子写入；失败、中断仍计作 consumed，禁止仅更换 `--out` 绕过。当前历史中的 NLTK task-01、CyberGym `arvo:44034` 和 ExploitGym task-03 已导入本机账本；ExploitGym 原始 run ID 无法核验，账本保留为 unavailable；VulnGym batch entry-level 历史仍由现有 SQLite 管理。三个 runner 的重复启动组合、并发/持久性/历史导入测试与 ExploitGym 边界回归 **51 passed**；最终架构检查 **28 passed in 48.94s**；没有启动目标、Docker、模型或 judge。该记忆是本机运行状态，不是任务结果；当前单题样例已 consumed，需新鲜课程样例才能进行后续实测。

### WP1：Harness 改进闭环（核心能力扩展）

**2026-10-22 实施进展：** 已把配对门控接入 `AutomationDiscoveryEngine` 的现有 Harness 改进动作，并由正式 `build_research_application → Orchestrator → FuzzAgent → Discovery → Report` 合成 Task 组合测试覆盖。当前固定 baseline 先运行；baseline/candidate 使用同一初始工作语料快照、只读种子集、随机种子和 30 秒 fuzz 时限。候选构建通过后先运行独立 smoke；只有源码身份一致、覆盖身份有效、完整预算相等、目标静态可达函数有净增且没有目标函数回退、candidate 无崩溃/执行失败时才接受。coverage unavailable、smoke 失败、构建失败和预算不足均不能形成收益结论。候选补丁、Harness/Build/Corpus 身份和比较结果写入 pair manifest；拒绝时恢复先前活跃 Harness。接受后的 CoverageLayers 会回流给后续决策，后续无操作检查不会覆盖已接受记录。

合成验收通过不代表真实目标上 Harness 已提升覆盖，也没有做随机种子重复和统计显著性分析。顺序效应、执行器/镜像不可变身份及实际吞吐回归门槛仍需后续工作包处理。

**2026-11-02 吞吐回退门接入正式配对：** `RoundResult` 保留封存 libFuzzer round log 的 `exec/s`；接受门只用每轮实际报告的 `exec/s` 计算配对吞吐，完整执行数与计划秒数作为交叉核对事实，不把请求预算当 wall-clock 测量。配对 manifest 升为 `harness-pair/2`，执行前封存 80% 最低候选/baseline 吞吐比策略。只有速度测量可比较且候选不低于门槛时，原有覆盖净增接受路径才可接受；吞吐缺失或回退超限时明确拒绝并恢复 active Harness。比较、正式结果 Evidence 与 Task 报告都消费该门槛和速率。相关单位/正式 Task 组合 **74 passed**。这是一个配对运行的工程回退保护；真实目标收益、多 seed 统计与顺序效应仍待测，不能将 80% 阈值解释为显著性检验或前沿能力证据。

完整 architecture 回归发现 Longhaul 执行结果之前没有 `execs_per_sec`，会在转换成 `RoundResult` 时中止。现在 Longhaul 在同一已封存 round log 中保留最后报告的 `exec/s`，并写入 `ChunkResult`、可选 checkpoint 字段、正式 chunk Evidence、checkpoint/Evidence 对照和 chunk summary；旧 checkpoint 缺该字段时保留 unavailable，畸形值拒绝恢复。这样 Harness pair 的速率门在短轮与 Longhaul 路径都能消费同一来源类型的观测；缺失时仍不推算。Longhaul 协议 **86 passed**、完整 architecture **28 passed**，均为合成 Runner；没有运行课程目标、Docker 或模型。真实收益、多 seed 统计与顺序效应仍未测。

1. 盘点现有 `HarnessGenerator`、构建入口、smoke、覆盖 Adapter、Discovery 和共享 Evidence；画出生产调用链并标明缺失消费者。
2. 定义 `HarnessCandidate` / 结果 DTO（优先内部模型，若跨模块才提升到 contracts），包括 parent hash、patch hash、build identity、target callsite、状态和测量字段。
3. 在现有 `ExperimentSpec` 预算下执行隔离候选；构建与 smoke 失败使用独立结果类别，不进入 fuzz 成功统计。
4. 添加 baseline/candidate 配对覆盖流程和统一运行身份；无覆盖工具时只报告“未测得”，禁止收益判断。
5. 用替代构建器 / Runner 完成 CLI→正式 Task→候选生成→结果回流→报告消费的组合门禁；再单独规划授权真实目标测量。

### WP2：Observation 实质影响下一轮

**2026-11-01 正式 CLI 与四臂实验器输入配方接入：** 将 `target_input_constraints` 从程序化 Task 元数据扩展到 automation CLI 和 `run_helper_ablation.py` 的可选 `--target-input-constraints`。入口限定普通非符号链接 JSON 文件为 32 KiB/64 项，拒绝重复键及规范化键、绝对/越界 locator、非字符串值、非标准 JSON 常量、自由文本与不支持的 recipe DSL；定位键仅允许 `default`、`cs-<12位小写十六进制>` 或相对精确 `file:line`。四臂实验器在 case reservation 前读入并校验配置，拒绝将文件放在目标树内，将规范映射保存为实验根目录内同一快照，记录快照 SHA 与语义 identity；所有 arm 调用同一正式 CLI 参数。每臂前后重新核对快照，RunIdentity 必须回传同一个配方状态/摘要，否则记录失败并跳过后续臂；recipe 摘要和状态加入 paired protocol 的 controlled fields。Discovery 的 prepare-only 和 dynamic 两条 RunIdentity 写入同一版本化语义哈希，absent 也有稳定空映射摘要；旧记录缺失仍是 unknown，不补造。Target/CLI/实验器输入、RunIdentity 和已有 Discovery recipe consumer 回归 **80 passed in 44.47s**，身份缺失/快照漂移拒绝用例另 **2 passed**；contracts **27 passed**、architecture **28 passed**。全仓 `python -m pytest -q --basetemp artifacts/local_scratch/pytest_full_constraints_20261101` **3702 passed, 12 skipped, 1 SciPy zero-variance warning in 1171.79s**；Python 编译通过。工程测试没有启动 Docker、真实模型、课程集或目标。它补齐可操作入口和配对身份控制，不证明目标格式声明正确、callsite 动态可达或漏洞可发现。

**2026-10-22 实施进展：** Harness 配对接受后，candidate 的 CoverageLayers 已替换旧层并供新 Observation 决策；合成正式 Task 证明后续动作会据此改变。Turn loop 在 action 返回 `skipped_*` 且研究事实未变化时保留一次决策记录、停止无进展分支，并跳过 HypothesisLedger 更新；轮次号或剩余预算的记账变化不视为新 Observation。固定首轮 Harness 尝试后，若同一观察仍会选择重复改进，也会以 `no_signal` 收束；新的 Observation 才能开启后续候选。结构化 targeted probe 使用同构建、同随机种子、同局部时限的隔离 baseline/candidate 语料对照；候选输入只有测得净增且无 crash 才提升到活跃语料。EpisodeRunner 对私有 candidate corpus 的覆盖 profile 会回读到 `ExperimentSpec` Observation；provider 必须明确返回 `ok`，且 coverage corpus hash 与候选 fuzz 后语料及只读种子快照一致，callsite hit 才能作为事实。pair manifest 记录 fuzz 前/后两侧语料身份、覆盖测量身份和 requested/approved/actual 预算。正式 Application Task 集成测试已运行真实 turn policy 完成 A→B：Observation 驱动切换到 B，FUZZ 与后续 targeted probe 消费 B 的 callsite/输入约束，B 的结果只回流到 B，A 保留 `switched` 状态。缺少有效覆盖身份仍降级为 unknown。

1. 找到 pilot/turn policy 的正式执行点，确认 Observation 的 producer 和下游 consumer。
2. 为候选方向计算可复算特征，保留 deterministic ranking 作为可比较基线。
3. 给决策实现边界清楚的输出 DTO，绑定目标、语料、预算和调用点。
4. **已完成合成组合验收：** 正式 Application Task 通过真实 turn policy 执行 A→B，验证 B 的 FUZZ 与结构化 probe 都消费 B 的稳定 callsite，候选语料输入和 coverage identity 与对应 pair manifest 一致，结果不回流到 A。独立测试验证 provider unavailable 时保留 unknown。
5. 对覆盖 unavailable、Crash listing unknown、执行器回退和预算耗尽分别验证状态语义。

### WP3：跨任务记忆（紧随其后）

**2026-10-22 实施进展：** `ResearchMemoryRepository` 经 bootstrap 注入研究 Discovery，复用同一 Task/Evidence 仓库，不新建数据库。首个已接入类型是 Harness 配对实验的严格负向结果：只有两边预算相同、源码与覆盖身份有效、共同静态可达集合非空、无崩溃/执行失败、且 gained/lost 函数都为空时才保存。记忆键覆盖源码树、构建脚本、不可变镜像 ID、父/候选 Harness、工作与只读种子语料、语义稳定 callsite、Runner 配置、随机种子和时限。第二个 Task 在模型调用前读取同身份候选源码，重新执行结构校验后引用来源 Evidence，并跳过配对构建和 fuzz；来源未知时继续常规生成。固定首轮与 turn loop 不会对同一观察重复实验。合成双 Task 集成验证了来源引用、候选模型调用减少、预算摘要计数和报告证据闭合。

该记忆只说明一个精确 Harness 实验没有新增目标函数覆盖，不表示目标没有漏洞。镜像 digest 或 Runner checkpoint identity 缺失时记忆自动失效并回到常规流程；当前仍是逐 Task 扫描 Evidence 的小规模实现，尚无正向/格式语义记忆、索引优化或授权真实目标验证。

**2026-10-27 回合策略接线：** Discovery 将固定首轮 Harness 阶段返回的精确跨 Task 负向记忆命中转换为 `TurnMemoryAdvice`，并作为只读输入交给正式 `run_research_turns → decide_next_turn`。只有策略本身准备再次选择 `IMPROVE_HARNESS` 时，该建议才把动作改为有记录的 `STOP_EXHAUSTED`，并保留来源 Evidence ID、来源 Task、身份摘要和“仅限精确 Harness 配对”的作用域；不会改写假设状态，也不会由覆盖无增益推断漏洞不存在。第二 Task 的正式 Application 集成现已同时检查配对执行被跳过、模型生成未重复、turn decision 消费同一 Evidence，以及报告引用闭合。该接线消费的是首轮固定阶段已经严格查得的命中，不会在每个回合无条件扫描所有 Task。

同一回归还发现并修复了跳过动作的进展判断：预算结算会改变 Observation 的 `remaining_budget_s`，旧的完整对象相等比较因此把同一研究事实误判为新进展，并重复无效 targeted probe。现在只忽略轮次号和剩余预算这两个管理字段；覆盖、crash、callsite、构建状态等研究事实仍必须相等，才会按无进展停止。

1. **已完成：** 基于共享存储端口定义 `research-memory/1` 记录和精确身份键。
2. **已完成：** 使用共享 Evidence / Task 仓库查找身份完全相等的记录；不引入向量数据库。身份信息缺失、镜像不具不可变 digest、Runner 未提供可序列化配置时不复用。
3. **已完成（有界类型）：** Discovery 的 Harness 动作在模型生成前检查记忆，复用候选源码并重新执行 Harness 校验；精确命中作为 `TurnMemoryAdvice` 进入通用 turn policy，只有即将重复同一 Harness 配对动作时才停止，并把来源 Evidence 回流到正式决策事实。策略输入不可据此改变漏洞状态。
4. **已完成合成门槛：** 双 Task 正式 Application 组合测试验证同身份复用、turn policy 消费来源 Evidence、单元测试验证源码树/Harness/镜像/Runner 变化后拒绝，以及报告证据闭合。
5. **后续：** 加入正向及格式语义经验前，先证明确实需要；只有出现数据规模或检索延迟证据后再评估索引或语义检索。

### WP4：Crash 生命周期完整性

**2026-10-28 实施补充（身份来源及发现时摘要已接入；生命周期闭环未完成）：** `crash_signature.classify_crash_log` 现在是正式发现路径可读根因键及指纹的共享来源：同一规范化栈帧生成 `root_cause_key`、`crash-root-v1` 根因指纹和 `crash-event-v1` 事件指纹。单输入且一条 sanitizer trace 时记录根因身份；一条 trace 对应多个新输入时仍保留 `unattributed` 根因，只按事件指纹归组；多 trace、无业务栈或 OOM/timeout 不生成可合并指纹。EpisodeRunner 写入 `CrashRecord`，Discovery 对封存日志的旧记录做同算法有限补算，并校验指纹前缀/摘要格式；缺失或无效身份按 episode、round、input 分开保留。指纹及类型回流到不可变 crash manifest、Crash Log Evidence、候选和 related-crash 元数据。正式 Discovery 不再以独立的 `research.crash_cluster` 栈散列决定候选归组；该 LCS 工具保留给离线分析。

Crash manifest 升至 `stage-a/4`。除发现时输入和 replay source 完整 SHA-256 外，还封存二进制摘要、Harness 源文件摘要、完整构建日志摘要、build command 与源码快照身份。`build_id` 是以上五项材料按固定顺序串接后计算的完整 SHA-256；发现侧 `BuildRecord` 与验证侧使用同一纯函数。ReplayVerifier 与 ProjectReplay 在编译或创建 Runner 前验证完整二进制/Harness/构建日志摘要、来源身份、build command、`build_id` 一致性，并确认 Harness 摘要对应预期的 `{binary_name}.c` 封存文件。`EpisodeRecord` 执行结束时已经记录的逐文件 Harness 摘要会原样进入 crash manifest；builder 只转交清单里的值，不使用之后磁盘上的值补齐。ProjectReplay 对原始快照及其干净工作区中的重物化副本均计算完整 SHA-256，因此 64 位十六进制字符的封存值不会与临时 16 位显示前缀混比。输入、源码或构建材料缺失/格式错误/与 ID 不一致、Harness 文件漂移或 build id 被改写时均在构建和 Runner 前返回 UNCERTAIN。旧 `/1` 至 `/3` manifest 仍可读取；缺失的新构建材料不补造，也不能获得确认。

此身份门验证的是已封存构建来源之间的一致性，不等于证明独立重建的二进制逐字节可复现；编译器、路径、时间戳等会影响二进制输出，重建产物比较策略仍待单独设计和验证。

正式 vulnerable/fixed Runtime Trace Evidence 再携带 ReplayJob ID、发现时输入摘要、build/source/harness 身份、根因键/指纹、候选来源 Evidence IDs 与最小化样例摘要/Evidence ID；未知字段保留 `null`。报告因此可以沿共享 Evidence 链将发现样例、最小化结果与独立 vulnerable/fixed 观测关联起来。

本轮 8 个身份/重放/Discovery/EpisodeRunner 测试文件 **164 passed**；架构、W6 信任与 Evidence 持久化门禁另 **63 passed**；ReplayVerifier 双入口及跨版本测试另 **94 passed**；manifest 来源收敛到 EpisodeRecord/BuildRecord 后，Discovery/Stage A/跨版本闭环 **58 passed**。覆盖正常跨 Harness 版本重放、输入/源码摘要缺失和漂移拒绝、构建材料缺失、`build_id` 不一致、Harness 摘要无法绑定到快照、清单封存后 Harness 文件变化仍按原始摘要拒绝，以及 vulnerable/fixed Trace Evidence 的身份回流。这批实现先完成构建来源身份的一致性核验；当时原始样例→去重→最小化→独立 replay→修复对照尚未形成统一逐阶段状态机，独立重建产物与发现二进制的可复现性也未验证。

**2026-10-28 后续闭环补充：** 新增内部 `crash-lifecycle/1` 投影，Discovery 封存原始输入、去重/代表样例和最小化结果的状态及 Evidence 引用。ReplayJob 保留 crash manifest 的原始样例身份，并可附加经验证的最小化样例路径、完整摘要、父样例摘要和 Evidence ID。ReplayVerifier 在编译前逐项检查最小化文件、父样例身份、Evidence 与候选元数据，并检查 ProjectReplay 的工作区边界；有任一不一致即拒绝编译。验证通过后，独立 vulnerable replay 和 fixed comparison 使用同一最小化样例，Trace Evidence 记录实际样例角色、摘要和 Evidence ID。报告 JSON、HTML 与 PDF 展示阶段事实、未完成项；旧任务或最小化不可用时继续用原始样例，但状态保持 `incomplete`。仅当最小化样例实际进入独立重放及同输入修复对照后才标记 `closed`。

EpisodeRunner 新增 build log sink，Discovery 正式非 LLM 路径也能保存实际 `build.sh` stdout/stderr 并计算完整构建身份。正式 Application 合成闭环验证了 Discovery → minimization → ReplayJob → vulnerable/fixed replay → 报告和存储；Evidence 缺失时在编译前拒绝。当前复核、ReplayJob、ProjectReplay、跨版本、EpisodeRunner、Discovery、报告及正式 Application 合成门禁 **151 passed, 1 skipped**。无 Docker、模型或漏洞目标。

**2026-10-28 独立重建二进制观察补充：** ReplayVerifier 为 clean vulnerable/fixed build 保存完整二进制 SHA-256；vulnerable build 与 crash manifest 的 discovery-time 二进制摘要比较后标记 `matched`、`different` 或 `unavailable`，进入 ReplayComparison、Runtime Trace Evidence 与统一 JSON/HTML/PDF 生命周期报告。此比较是描述性证据，不改变漏洞状态：摘要不同可能来自编译器/路径/时间戳等差异；摘要相同也不证明工具链和执行环境已固定。复核/报告关联门禁 **48 passed, 1 skipped**；新行为与 JSON/HTML/PDF 渲染最终定向回归 **9 passed, 1 skipped**；正式 Application、ProjectReplay 和 ReplayJob 组合门禁 **41 passed**。本轮未执行 Docker、模型或目标。固定环境重建实验与新鲜授权目标实战仍未完成。

**2026-10-28 无 fixed 版本的正式交接补充：** 生命周期增加 `handoff` 阶段。独立复现且根因有支持、但 ReplayJob 未提供 fixed 源码时，状态为 `awaiting_fixed_sources`，`next_action=provide_identity_bound_fixed_sources`，漏洞候选和正式状态仍为 `UNCERTAIN`。ReplayBackedVerifier 将 lifecycle 提升到普通 VerificationResult 边界；VerificationAgent 将交接事实写入 finding、`VERIFICATION_RESULT` Evidence 和统一 JSON/HTML/PDF 报告。当前 Task 可正常以 `COMPLETED` 结束，但仅表示本次流程终止，不等于漏洞或修复已确认。无 fixed 源码的正式 Orchestrator→VerificationAgent→Report 合成验收与复核器、包装器、Evidence 持久化门禁合计 **69 passed, 1 skipped**。固定环境重建与授权目标实战仍待完成。

**2026-10-22 实施进展：** Discovery 已按每个 crash 的输入身份和候选序号生成独立的最小化输出路径，避免后续 minimizer 覆盖早期候选引用的固定 `minimized.bin`。最小化产物能从任务工作区读回时，记录其 SHA-256、原始 crash 输入 SHA-256 和来源 Evidence，并将最小化 Evidence ID 加入候选/验证 handoff；读回或哈希不可用时保留 `container_exists_hash_unavailable`，不伪造摘要。跨版本合成 Discovery 验证 ep1 crash 仍绑定 v0；被拒绝的候选 Harness 产生的 crash 保留 v1 绑定；多 crash 的最小化文件和 Evidence 各自独立。该修复不替代独立重放，也不确认漏洞。

1. 统一 crash fingerprint 和根因身份的数据来源。
2. 串联原始样例封存、去重、最小化、独立 replay、Release / 修复对照。
3. 每阶段都记录输入 hash 和执行身份；任何缺失都进入 UNCERTAIN / incomplete。
4. 用合成目标验收所有状态，不用课程案例补齐工程测试。

### WP5：性能评估与第二引擎决策

**2026-10-27 工程补充（协议/报告器已接入，实测未完成）：** 新增版本化 `vulnagent.experiment/1` 内部 JSON Schema 与报告器。它逐条保留 case 的 prior/authorization/selection/post 状态，保留每个 run 的 arm、配对 ID、执行状态、预算、身份、原始指标和 artifact SHA-256；可复算字段缺失时报告 unknown。报告器只在所有声明的 `controlled_fields` 可知且匹配时允许因果比较；paired 设计要求成对运行身份匹配。失败、跳过和主指标缺失保留在分母中，描述统计输出均值/中位数/样本标准差和确定性 bootstrap 95% CI；显著性与效应量统一调用 `stats_report.py`，每臂少于 10 个有效独立样本时不给出推断值。

合成协议回归 **26 passed**（含版本化 fuzz ablation CLI 在替代 Runner 下的 planned→running→completed→artifact→report 全链、注册时间/配对身份/预算漂移拒绝、按指标方向解释效果、旧 seed-loop runner 的低样本/失败分母保护，以及 ft/cov/llvm-cov 分列回归）。`run_fuzz_ablation` 已迁移到版本化协议：正式 CLI 执行前生成目标、种子语料、实现代码和输入清单身份，固定配对 seed 与 mutation budget，并先落盘全部 planned run；每个 arm 开始前重新核对身份、写入 running/consumed，结果完成后再次核验身份、逐个写出带 SHA-256 的 run artifact，再回写协议。该实验只控制 mutation 数和 seed；总 wall-clock 是结果指标，不宣称时间相同。runner 出错时保留已完成臂、当前臂标为 failed、未启动臂标为 skipped，不会把缺失值当 0。组合测试使用临时自编目标与替代 Runner；本轮没有执行整组 10-trial CLI 实验或任何课程/第三方目标，没有调用模型或 Docker。真实 engine/Harness 多次基线与波动、Harness 迭代收益、第二执行器同预算对照仍未测。

旧 `run_paired_seed_experiment.py` 实际是独立 campaign，且 treatment 可能额外启动 seed probe，并非严格配对/等总预算。现已明确标记为仅描述性 legacy runner，低于 10 个有效独立 campaign 不计算推断；即使统计检验可算，也因目标/构建/Harness/镜像/产物身份和总 arm 预算未由版本化协议封闭而禁止显著性主张。未显式启用 `--mode-llm` 时会在进入运行前拒绝，避免把无辅助模型的一臂误报成 LLM treatment。该 runner 的 campaign 中途失败时保留此前已观测 ft，但把该 campaign 计入失败分母。没有启动模型/目标/容器或跑课程/Benchmark 案例。

1. 建立机器可读的内部实验协议和报告生成器。
2. 对当前 engine / Harness 流程测出基线和波动，再测试 Harness 迭代收益。
3. 用证据判断第二执行器是否解决瓶颈；做不到同预算比较前不纳入默认 profile。
4. 课程测试集 / Benchmark 依照当前 `AGENTS.md` 范围及用户具体要求执行；本指南本身不启动评测。已测样本默认不进入新发现性运行。若为验证正式主链接入或具体回归问题而受控复测，必须有合理且可证伪的理由，绑定原始 case identity 与 parent run，先写入一次性 reservation，使用新 run_id，并记录预算、模型、代码和产物身份；结果标记为 repeat，不计新样本、盲测或泛化样本。不得以复测替代新鲜样本评估。

## 6. 每次改动的验收清单

每个能力 PR / 工作分支在结束前回答：

1. 现有实现与入口是什么？为何扩展点选在这里？
2. 正式调用者、输入来源、后续消费者、失败和降级路径分别是什么？
3. 结果进入哪个共享 DTO、Evidence、Context、Task / Report？能否从 API 或 CLI 读回？
4. 是否保持目标、构建、Harness、输入和执行器身份？预算是否守恒？
5. 契约变化的兼容策略和所有消费者更新了吗？
6. 有无从正式任务入口到结果消费的组合测试？真实目标 / 外部模型是否误入普通单元测试？
7. 验收是合成连接、真实工程回归还是授权目标运行？文档是否准确区分？
8. 是否保留 unknown、failed、unavailable、deferred 等状态，避免变成零 / 成功？
9. 课程/Benchmark 运行是否符合当前授权和本次具体范围？已消费样本是否排除在新样本统计外；若受控复测，是否有合理依据、原运行关联和一次性 reservation？是否未经请求安装依赖、下载源码或拉取镜像？
10. 状态文档是否只记录已观测事实，并指向能复查的日志和 run 身份？

## 7. 近期不应投入的方向

- 不用新增 Agent 数、Prompt 数、工具数、页面数作为项目进度指标。
- 不重写为新 Agent 框架，不并行保留第二套 Task / Orchestrator。
- 不做“LLM 自己决定一切”的无约束代理；模型输出必须受预算、schema、授权和证据门控。
- 不先接入多种 Fuzzer、SAST 或向量数据库，再寻找消费者。先证明现有闭环的一个瓶颈及新能力的增量。
- 不用模型生成报告替代程序事实；不把空结果或零覆盖当安全证据。
- 不因一次高强度长跑无 crash 就无限扩大运行时间；先检验覆盖、Harness、方向和失败分类是否有效。
- 课程测试和 Benchmark 只按当前明确授权与具体运行范围执行；不得下载新镜像/依赖或扩大目标范围。已完成案例默认不用于新发现性评估；只有存在明确、可复核的验证问题时才做有限受控复测，并保留原身份和 run 关联，不作为新样本或盲测。阅读公开 benchmark 方法不等于获得新的执行授权。

## 8. 开发资料与参考

- 本仓库：[AGENTS.md](../../AGENTS.md)、[项目目标](project_goal.md)、[项目现状](status.md)、[严格审核与跟进](../07_review/strict_project_audit_2026-10-22.md)。
- Google OSS-Fuzz： [LLM Fuzz target generation](https://google.github.io/oss-fuzz/research/llms/target_generation/)；[Fuzz Introspector features](https://github.com/ossf/fuzz-introspector/blob/main/doc/Features.md)。
- Google ClusterFuzz： [平台能力](https://google.github.io/clusterfuzz/)；[修复验证流程](https://google.github.io/clusterfuzz/using-clusterfuzz/workflows/fixing-a-bug/)；[Fuzzer 性能分析](https://google.github.io/clusterfuzz/using-clusterfuzz/workflows/analyzing-fuzzing-performance/)。
- Google FuzzBench：[比较报告方法](https://google.github.io/fuzzbench/reference/report/)。仅参考其比较与统计方法；不因此扩大课程测试范围。
- Google Project Zero：[Project Naptime](https://projectzero.google/2024/06/project-naptime.html)、[From Naptime to Big Sleep](https://projectzero.google/2024/10/from-naptime-to-big-sleep.html)。参考专用工具接口、多假设独立轨迹、Controller 验证和项目内局部深入。
- Google：[PageBreak（2026）](https://blog.google/security/agentic-hacks-real-proofs-inside-googles-pagebreak-project/)。参考确定性 Validator、已验证发现与未验证种子分层。
- OpenAI：[Aardvark 架构说明](https://openai.com/index/introducing-aardvark/)、[Codex Security](https://openai.com/index/codex-security-now-in-research-preview/)。参考全仓威胁模型、变更上下文、沙箱复现和修复后复扫；公司披露不视为本项目实测。
- Anthropic：[多 Agent Research 系统](https://www.anthropic.com/engineering/multi-agent-research-system)、[何时将子 Agent 收回主循环（2026-10-22）](https://claude.com/ko/resources/articles/building-agents-when-to-fold-subagents-into-your-main-agent-loop)。用于决定何时并行和如何评估交接成本，不把增加 Agent 当作进度指标。
- [CyberGym-E2E（2026）](https://arxiv.org/abs/2606.04460)：参考从漏洞发现、PoC 到修复的端到端评价范围。
- OpenAI Agents SDK：[Tracing](https://openai.github.io/openai-agents-python/tracing/)。参考 model/tool/handoff 的追踪层次与敏感数据边界；本项目仍保持 Provider-neutral，不要求迁移到该 SDK。
- 课程实测证据：[VulnGym 十项摘要](../../artifacts/course_exam/2026-10-26-vulngym-real-ten-pro-r1/selected_ten_summary.md)。0/10 与错误样本均按特定 run 呈现；已测案例不得进入后续 discovery 样本。

