# VulnAgent Agent 架构演进开发指南（V0.2）

> 本指南整合自《前沿Agent架构调研报告.html》与《前沿Agent调研_其他方向笔记.md》（均位于 `docs/00_project/`），
> 把"前沿 Agent 为什么强"的调研结论转化为 VulnAgent 当前阶段可落地的开发动作。
> 适用版本：V0.2（Multi-Agent Architecture Foundation）；所有改动必须遵守 `AGENTS.md` 硬约束（自研优先、冻结 Schema、Evidence First、Verification 独占 CONFIRMED）。
> 调研日期：2026-09-26。

---

## 0. 一句话结论

你的项目当前最不像前沿的，不是"多智能体"外壳，而是三件事：

1. **推理预算没分级** —— thinking 被整体关掉，等于把最强杠杆焊死；
2. **上下文没做工程** —— 长输出 = 把噪声直接塞进窗口（context rot）；
3. **提示词粒度想偏了** —— 该按"角色 / 任务消息"做，不是按"每一步"做。

以下四节分别给依据（为什么）、对标（别人怎么做）、改法（在哪个模块怎么改）、实验（怎么证明改对了）。

---

## 1. 三个核心判断（带证据）

### 1.1 thinking / 推理模式：确实关键，但要做成"分级旋钮"而非"全局开关"

量化证据（代码审计 / 漏洞触发类任务，开推理 vs 不开普遍 2–3 倍量级）：

| 任务 | 开推理 | 不开推理 | 差距 | 来源 |
|---|---|---|---|---|
| AIxCC：Nginx 真实漏洞触发（生成 PoV 输入，14 个漏洞） | o1-preview **11/14（79%）** | GPT-4o 3/14（21%） | ~2.6 倍；o1 每步慢 3–5 倍但总成本反而减半（成功率高、重试少） | [arXiv 2410.21939](https://arxiv.org/html/2410.21939v1) |
| Cybench：职业级 CTF | o1-preview 子任务 **46.8%** | Claude3.5S 无引导 17.5% / GPT-4o 12.5% | ~2.7 倍量级 | [arXiv 2408.08926](https://arxiv.org/pdf/2408.08926v4.pdf) |
| 漏洞检测 F1（SecCodePLT） | o4-mini / DeepSeek-R1 / QwQ-32B 普遍更高 | GPT-4o / Qwen2.5-Coder 更低 | 论文原话："large and reasoning models perform better than small non-reasoning models" | [arXiv 2410.11096](https://arxiv.org/html/2410.11096) |
| 内网渗透（AutoAttacker，14 目标） | GPT-4 **100%** | GPT-3.5 21%，Llama2 0 | 4.8 倍；经验 RAG 开关决定部分任务成败 | [arXiv 2403.01038](https://arxiv.org/abs/2403.01038) |

官方机制解释：

- 【官方】Anthropic：thinking 让模型在"草稿纸"里重述问题、试错、检查中间结果；**关掉 thinking 会直接导致工具调用结构退化**（把 tool call 当普通文本输出、内部 XML 泄露到正文）。[Thinking overview](https://platform.claude.com/docs/en/build-with-claude/thinking)
- 【官方】OpenAI：reasoning_effort=none/minimal 是"用规划质量换速度"；SWE-bench 74.9% 等高分成绩都是在 high effort 下跑出来的。[Azure reasoning 文档](https://learn.microsoft.com/en-nz/azure/foundry/openai/how-to/reasoning)
- 【官方】代价：每步延迟高 3–5 倍；"Not all tasks benefit equally from additional reasoning"。所以前沿全部做成**分级预算**：Gemini `thinkingBudget`（支持按子代理单独配，如 codebaseInvestigator=4096）、OpenAI `reasoning_effort`（minimal~xhigh）、Anthropic adaptive effort。

### 1.2 输出长：病根不在 thinking，在于"想"和"说"没分开、没有结构化产物约束

- 【官方】OpenAI GPT-5 把两件事做成**两个独立旋钮**：`reasoning.effort`（想多久）与 `text.verbosity`（写多长）。压长度靠 verbosity + max_output_tokens + 明确指令，**不靠关 thinking**。[控制响应长度](https://help.openai.com/zh-hant/articles/5072518-controlling-the-length-of-openai-model-responses)
- 【论文】Cybench 脚手架**故意把模型输出硬限到 2000 token**（输入限 6000）；AIxCC 论文强调推理模型的价值恰是"把可执行输入和解释干净分开"便于程序解析。[Cybench](https://ar5iv.labs.arxiv.org/html/2408.08926)
- 【官方】Anthropic context rot：上下文 token 越多召回越差，"最小高信号 token 集"才是目标。[Effective context engineering](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents)

**结论：该压的是"可见正文"，该放开的是"不显示的内部推理"。你现在两头都没做到位——既关了 thinking，又让模型自由长输出。**

### 1.3 "每一步都该有特定提示词"：构想校准为"角色级 + 任务消息级"

| 做法 | 前沿是否这么做 | 证据 |
|---|---|---|
| 一套统一 system prompt 打天下 | 否 | 每个子代理有自己的 custom system prompt（`.claude/agents/*.md`）；AutoAttacker 的 Planner/Navigator 各有 prompt |
| 每一步都重写 / 改动 prompt | **明确反对** | Codex 前缀必须逐字节稳定否则 prompt cache 全失效（缓存输入便宜约 90%）；每步改 prompt = 每步缓存浪费 |
| 每个角色一份固定 instructions | 是 | OpenAI/Claude 共同做法：instructions 写死在 Agent 定义里，长期复用 |
| 委派时现场生成"任务消息" | 是，但它是**结构化消息**不是 prompt 工程 | orchestrator 委派必须给子代理四要素：objective / output format / 可用工具与数据源 / 清晰边界 |
| 按触发条件注入领域知识 | 是 | Claude path-scoped rules；OpenHands keyword/path-triggered Skills；SecCodePLT"给候选 CWE"就是结构化候选注入，对 C/C++ 提升最大 |

---

## 2. 前沿为什么强：五个机制层

### 机制 1：推理预算是"可分级的"，不是开关

- **interleaved thinking**：每次工具结果回来后再想一步，评估结果、决定下一步——agentic 任务的关键增益来源。[extended thinking](https://platform.claude.com/docs/en/build-with-claude/extended-thinking)
- **跨轮回灌推理状态**：Codex 把上一轮 reasoning item + function_call + output 一起回传，模型"接着上次思路想"。[Unrolling the Codex loop](https://openai.com/index/unrolling-the-codex-agent-loop/)
- **按角色分配预算**：路由/分类给 low，深度调试/漏洞复核给 high。

### 机制 2：上下文工程（context engineering）替代提示词工程

- **JIT 按需加载**：只往窗口放指针（路径/查询/链接），运行时用 glob/grep/工具按需取，从不把全量文件读进上下文。[Anthropic 2025-09](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents)
- **分层记忆**：Claude Code = 启动注入 CLAUDE.md（<200 行）+ 路径作用域规则（`paths: src/api/**` 命中才注入）+ 子文件读到时才加载；OpenHands Skills 分 always/keyword/path/progressive 四档。[Claude memory](https://code.claude.com/docs/en/memory)
- **子代理隔离**：子代理可以烧几万 token 探索，**只回 1000–2000 token 蒸馏摘要**给主代理；冗长测试/日志输出留在子窗口不外溢。[sub-agents](https://code.claude.com/docs/en/sub-agents)
- **压缩兜底**：到阈值就把历史摘要化（保留架构决策/未决 bug，丢冗余工具输出）；Codex 调 `/responses/compact`，OpenHands 用 LLMSummarizingCondenser。

### 机制 3：工具接口（ACI）比 prompt 更值钱

- 【论文】SWE-agent：**同一个模型，只重做工具/反馈接口**（强制绝对路径、紧凑反馈、内建错误恢复），SWE-bench 从接近 0 拉到 12.29%（当时 SOTA）。[arXiv 2405.15793](https://arxiv.org/abs/2405.15793)
- ACI 三原则：命令选项最少、文档极简；反馈信息密集但紧凑（respect context window）；内建错误检测与恢复 + 历史裁剪。
- Anthropic 自陈做 SWE-bench agent 时"优化工具花的时间比优化 prompt 还多"。

### 机制 4：多智能体是"有界的"编排，不是套娃

- 两种模式要分清：**agents-as-tools**（经理始终在场，把专家当工具调——最贴合你的 Source/Binary/Fuzz 发现后汇总）与 **handoff**（整段交接，专家接管后续）。[OpenAI Agents SDK](https://openai.github.io/openai-agents-python/multi_agent/)
- **必须有界**：Claude Code 默认最多 20 个并发子代理、嵌套深度 3 层；OpenAI 的教训是"为简单问题派生 50 个子代理、无限搜索"，靠 orchestrator 里的 effort 预算启发式收敛。[Multi-agent research system](https://www.anthropic.com/engineering/multi-agent-research-system)
- **代码编排优先**：结构化输出分类后由代码选下一跳，比让 LLM 自由路由更确定、更快、更便宜——与你现有的 Supervisor 结构化路由方向一致。

### 机制 5：结构化输出 + 沙箱 + 可观测性

- 工具调用是强 schema，最终产物走 Pydantic/JSON schema；guardrail 并行校验输入输出，fail-fast。
- 沙箱是"技术边界"，权限模式是"何时问人"，两者正交：Codex 云容器预装环境后断网；本地用受限 token 只允许写工作目录。
- tracing 是一等公民：每次 LLM 生成、每个工具调用、每次 handoff 都包成 span 直接喂 eval——你的 AgentMessage/DomainEvent trace 已经是这个形态。
- 前缀稳定性：静态指令/工具列表放 prompt 开头且逐字节不变，易变内容放尾部，才能命中 prompt cache。

---

## 3. 代表体系速览（对标）

| 体系 | 核心架构 | 最值得你抄的一点 |
|---|---|---|
| **Claude Code** | 主循环 agent loop；Task 工具派生子代理（独立上下文/权限/工具白名单）；CLAUDE.md 分层记忆；auto-compact；hooks 硬拦截 | 子代理只回 1–2k token 摘要；路由 description 极简、行为细节放各子代理 system prompt 按需加载 |
| **Codex / Agents SDK** | 共用 harness 的 agent loop；Responses API；reasoning item 跨轮回灌；云沙箱；Agent=instructions+tools；handoffs/guardrails | prompt 前缀固定可缓存 + 尾部追加；代码编排优先；verbosity 与 effort 解耦 |
| **OpenHands / SWE-agent** | append-only 事件流即记忆、可重放；Skills 触发式注入；LLMSummarizingCondenser；ACI 接口层 | 把"长上下文"问题变成"事件溯源 + 按需重放"；为模型感知重做工具反馈 |
| **安全专项（AutoAttacker / Cybench / SecCodePLT）** | Planner + Experience Manager(RAG) + Navigator 分工；子任务分解引导；输出硬限 | 规划与执行拆模块 + 高层引导把成功率 33%→83%；给候选 CWE 显著提升 C/C++ 检测 |

---

## 4. VulnAgent 改进清单（按优先级分阶段）

> 现状诊断（作者基于调研对照项目 V0.2 的评估）：
> 已走对的：Verification 独占 CONFIRMED、结构化 AgentMessage、跨 Agent 只走 Orchestrator、Evidence First、BaseLLM + LLMRouter 抽象。
> 差距所在：推理预算未分级（thinking 关死）、上下文未做工程（长输出直进窗口）、工具接口未按 ACI 打磨、长任务未扇出、无对比评测集。

### P0：立即做（改动小、杠杆最大）

**P0-1 在 BaseLLM 抽象层加"推理预算"旋钮**

- 做什么：`BaseLLM.generate(prompt, **kwargs)` 增加 `reasoning_effort`（或 `thinking_budget`）透传参数；Mock/现有适配器忽略或映射（DeepSeek-R1 支持 reasoning、GLM 支持 thinking、OpenAI/Claude 预留枚举：off/low/medium/high）。
- 落到哪：`src/vulnagent/llm/base.py` + `router.py` + 各 Adapter + `settings.py`。
- 默认映射：Supervisor 路由 = low；SourceAudit / Binary 深分析 = high；Verification = high；Fuzz = medium；Report = low。
- 验收：`generate(..., reasoning_effort="high")` 能透传到适配器请求体；Mock 不报错；pytest 通过。
- 依据：机制 1；§1.1 量化表。

**P0-2 把"想"和"说"分开：结构化产物约束 + 正文长度上限**

- 做什么：发现 Agent（SourceAudit/Binary/Fuzz）只允许输出符合冻结 Schema 的结构化产物（VulnerabilityCandidate / Evidence 的 Pydantic 字段），禁止长篇叙述；可见正文加长度上限（参考 Cybench 输出 2000 token 量级）；分析过程交给内部 thinking。
- 落到哪：各发现 Agent 的输出校验层 + prompt 指令（"只输出 JSON/结构化字段"）+ 输出截断守卫。
- 验收：任一发现 Agent 输出可被 Schema 直接解析；正文超限被截断或拒绝并记录；pytest 通过。
- 依据：机制 5；§1.2。

**P0-3 工具反馈紧凑化（ACI 起步）**

- 做什么：Tool Registry 中工具反馈"密集但紧凑"——强制绝对路径、错误信息带恢复提示、冗长输出（fuzz log、反汇编全文）在返回前压缩为摘要 + 落盘路径。
- 落到哪：`src/vulnagent/agent_runtime/` 的 Tool Registry 与各工具实现。
- 验收：任一工具的典型反馈 token 量下降（可量化对比）；错误场景返回可执行的修复提示。
- 依据：机制 3（SWE-agent ACI）。

### P1：短期做（架构级，贴合 V0.2 范围）

**P1-1 上下文管理三件套**

1. **消息指针化**：AgentMessage 正文只放证据 ID / 文件路径等指针，正文落 evidence 存储（你的 Evidence First 天然支持）；
2. **子代理摘要化**：fuzz 日志、反汇编输出等冗长工具结果由子代理消化后只回摘要；
3. **compaction 兜底**：对话超阈值时摘要历史（保留候选漏洞与未决问题，丢弃冗余工具输出）。

- 落到哪：`src/vulnagent/agent_runtime/`（消息组装）+ `src/vulnagent/evidence/`（指针回链）。
- 依据：机制 2。

**P1-2 提示词架构改为三层**

1. **稳定可缓存前缀**：项目规则 / 工具清单 / Schema 说明，逐字节不变，放 prompt 开头；
2. **每角色一份 instructions**：写进各 Agent 定义（Planner / SourceAudit / Binary / Fuzz / Verification / Reviewer / Report 各一份，长期复用）；
3. **委派任务消息四要素**：objective / output format / 可用工具与数据源 / 清晰边界，由 Orchestrator 委派时现场生成（结构化消息，不是每步重写 prompt）。
   另：领域知识（CWE 速查、危险 API 表）做成命中才注入的模块（对应 Claude path rules / OpenHands Skills / 候选 CWE 注入）。
- 落到哪：Agent 基类 + Orchestrator 委派逻辑 + 新建 `prompts/` 目录存放各角色 instructions 与知识模块。
- 依据：§1.3；机制 2。

**P1-3 长任务有界扇出**

- 做什么：fuzz 运行、大批量源码审计这类产生冗长输出的步骤隔离成子代理，设并发数与嵌套深度上限（复用你已有的最大步数 / 重复路由限制机制）。
- 落到哪：`src/vulnagent/agent_runtime/`（扇出控制）。
- 依据：机制 4（Claude 20 并发 / 3 层深度；orchestrator-workers）。

### P2：实验与验证（课程设计"实验 + 对比"亮点）

**P2-1 建一个可对比的小评测集，量化两组变量**

- 样本：10–20 个含已知漏洞的 C/C++ 小样本，覆盖常见 CWE（如 CWE-125/787/416/476/119/89 等；可取材自 `docs/04_evaluation/` 现有基准或参考 SecCodePLT CWE 覆盖）。
- 变量（2×2 四组）：A = thinking 开 / 关；B = 给 / 不给 4 个候选 CWE 列表。
- 指标：检出数 / 漏报 / 误报、F1（以已知漏洞为 ground truth）、每样本耗时、token 成本。
- 控制：同模型、同提示词骨架、同样本。
- 产出：四组对比表 + 结论 → 直接进课程报告"实验与对比"章节；同时验证 P0-1、P0-2 是否真有效。
- 依据：§1.1 量化表；SecCodePLT"候选 CWE 对 C/C++ 帮助最大"；Cybench"输出硬限"。

**P2-2 保持并强化已走对的路（红线）**

- Verification 独占 CONFIRMED / REJECTED 写入；发现 Agent 不得直接确认。
- 跨 Agent 调度只经过 Orchestrator；结构化 AgentMessage 通信。
- Evidence First：LLM 自然语言结论不是充分证据。
- 自研优先：不得包装第三方扫描器、不得"一次大模型调用判断有没有漏洞"、不得把多个 Prompt 顺序调用包装成"多智能体"。

> 依据：这些与前沿 evaluator-optimizer / handoff / agents-as-tools 模式完全一致，不要为了"更像多智能体"而动摇。

---

## 5. 落地路线图（建议顺序）

```mermaid
flowchart LR
    A[P0-1 推理预算旋钮] --> B[P0-2 结构化产物约束]
    A --> C[P0-3 工具反馈紧凑化]
    B --> D[P1-1 上下文三件套]
    C --> D
    D --> E[P1-2 提示词三层结构]
    E --> F[P1-3 长任务有界扇出]
    F --> G[P2-1 评测集实验]
    G --> H[结论回写课程报告]
```

（若查看器不支持 mermaid，请按上表顺序执行：P0 三项可并行，P1 依赖 P0-2/P0-3 的产物约束与工具改造，P2 依赖全部 P0/P1。）

---

## 6. 相关文档

- 调研主报告：`docs/00_project/前沿Agent架构调研报告.html`
- 调研笔记：`docs/00_project/前沿Agent调研_其他方向笔记.md`
- 架构基线：`docs/01_architecture/v0.2_architecture.md`、`docs/01_architecture/system_architecture.md`
- 评测基准：`docs/04_evaluation/reproducible_evaluation.md`、`docs/04_evaluation/third_party_inventory.md`
- 开发路线：`docs/05_development/VulnAgent_高分开发与验收路线图_2026-09-26.md`

---

## 7. 来源附录

- Anthropic 官方：[Building effective agents](https://www.anthropic.com/engineering/building-effective-agents) · [Effective context engineering](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents) · [Multi-agent research system](https://www.anthropic.com/engineering/multi-agent-research-system) · [sub-agents](https://code.claude.com/docs/en/sub-agents) · [Memory](https://code.claude.com/docs/en/memory) · [Thinking](https://platform.claude.com/docs/en/build-with-claude/thinking) · [Extended thinking](https://platform.claude.com/docs/en/build-with-claude/extended-thinking)
- OpenAI 官方：[Unrolling the Codex agent loop](https://openai.com/index/unrolling-the-codex-agent-loop/) · [Introducing Codex](https://openai.com/index/introducing-codex/) · [Agents SDK](https://openai.github.io/openai-agents-python/) · [Multi-agent patterns](https://openai.github.io/openai-agents-python/multi_agent/) · [控制响应长度](https://help.openai.com/zh-hant/articles/5072518-controlling-the-length-of-openai-model-responses) · [Azure reasoning 文档](https://learn.microsoft.com/en-nz/azure/foundry/openai/how-to/reasoning)
- 论文 / 基准：[AIxCC Nginx PoV](https://arxiv.org/html/2410.21939v1) · [Cybench](https://arxiv.org/pdf/2408.08926v4.pdf) · [SecCodePLT](https://arxiv.org/html/2410.11096) · [AutoAttacker](https://arxiv.org/abs/2403.01038) · [SWE-agent](https://arxiv.org/abs/2405.15793) · [OpenHands/OpenDevin](https://arxiv.org/abs/2407.16741)
- 其他：[Gemini CLI thinkingBudget](https://geminicli.com/docs/cli/generation-settings/) · [Gemini thinking mode](https://ai.google.dev/gemini-api/docs/thinking-mode) · [OpenHands Skills](https://docs.openhands.dev/sdk/guides/skill)
