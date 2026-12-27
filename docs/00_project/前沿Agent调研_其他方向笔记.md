# 前沿 Agent 体系调研笔记（二）：其他方向的 Coding Agent 与安全专项 Agent

> 调研范围：A. 开源 / 其他厂商 coding agent；B. LLM 安全 / 漏洞挖掘专项 Agent；C. thinking 机制与上下文工程的跨项目证据。
> 标签约定：【官方】厂商官方文档 / 官网；【论文】arXiv/USENIX 等同行评议或预印本；【一方称】项目方自述；【社区 / 媒体】第三方解读。
> 调研日期：2026-09-26。每条后跟来源 URL 与一句话结论。



***

## A. 开源 / 其他厂商 Coding Agent

### A1. OpenHands（原 OpenDevin）—— 事件流（Event Stream）架构



* **核心循环**：主 Agent 为 **CodeActAgent**—— 模型不调用离散小工具，而是直接写并执行 Bash/Python 脚本来与环境交互（统一 code action space）。【论文 / 社区】[https://arxiv.org/abs/2407.16741](https://arxiv.org/abs/2407.16741) ；[https://luowle.tech/posts/llm-code-agent/](https://luowle.tech/posts/llm-code-agent/)

* **状态即事件日志**：state 的核心是 **event stream**—— 按时间顺序排列的 action/observation 追加日志，既是 agent 的工作记忆，也是辅助服务的集成点；state 里还附 LLM 累计成本、多智能体委派元数据。【论文】[https://arxiv.org/pdf/2407.16741v2.pdf](https://arxiv.org/pdf/2407.16741v2.pdf)

* **不可变、类型安全、可重放**：Event System 是 append-only 不可变事件框架，事件是快照而非可变对象，Pydantic 类型化，可序列化、可记录、**可回放**；Agent 本身无状态、步骤间不持有可变状态，每步原子、可中断 / 暂停恢复；状态更新分两路 —— 纯状态字段更新（不记事件）vs 新 action/observation 追加日志；FIFO 锁保证有序。【官方】[https://docs.openhands.dev/sdk/arch/events](https://docs.openhands.dev/sdk/arch/events) ；[https://docs.openhands.dev/sdk/arch/conversation](https://docs.openhands.dev/sdk/arch/conversation) ；[https://docs.openhands.dev/sdk/arch/agent](https://docs.openhands.dev/sdk/arch/agent)

* **结论**：OpenHands 把 "长上下文" 问题转化为 "事件溯源" 问题 —— 不靠把一切塞进 prompt，而是靠不可变日志 + 按需重放 / 重建。

### A2. MicroAgents → 现 Skills：按需加载的上下文注入



* 前身 MicroAgents 现已更名 Skills，仍是核心机制：把领域专用提示词做成可触发模块，**不常驻上下文**，按触发条件注入。四种加载方式：【官方】[https://docs.openhands.dev/sdk/guides/skill](https://docs.openhands.dev/sdk/guides/skill) ；[https://docs.openhands.dev/overview/skills/overview](https://docs.openhands.dev/overview/skills/overview)


  * **Always-loaded**：会话开始即加载（仓库规范、编码标准，如 repo.md）；

  * **Trigger-loaded**：关键词命中才加载；

  * **Path-triggered**：agent 触碰到某类文件才加载（文件级规则）；

  * **Progressive disclosure**：大参考文档由 agent 自己按需读。

* 仓库级 repo.md 由 agent 扫描 `.github/`（CI、linter、pre-commit）后自动生成并常驻，减少反复搜索。【官方】[https://docs.openhands.dev/openhands/usage/microagents/microagents-repo](https://docs.openhands.dev/openhands/usage/microagents/microagents-repo)

* **长上下文压缩**：提供 `LLMSummarizingCondenser`—— 对话超长时由 LLM 把旧对话摘要化，保留关键决策、丢弃冗余工具输出；另有持久记忆（Markdown 文件，每次新会话注入 `<MEMORY_CONTEXT>` 块）。【官方】[https://docs.openhands.dev/sdk/guides/context-condenser](https://docs.openhands.dev/sdk/guides/context-condenser) ；[https://docs.openhands.dev/sdk/guides/persistent-memory](https://docs.openhands.dev/sdk/guides/persistent-memory)

* **结论**：OpenHands 的做法 = 常驻最小核心 + 触发式注入 + 超窗摘要压缩 + 外部记忆文件，而不是把全部知识一次性塞进 system prompt。

### A3. SWE-agent / SWE-bench（Princeton）——Agent-Computer Interface（ACI）



* 核心论点：LM 是一种**新的 "最终用户"**—— 没有眼睛、不能用鼠标、对冗长嘈杂上下文敏感；因此不应让人用的 CLI 直接给 LM 用，而要为 LM 专门设计一层薄接口（类比 HCI：人→IDE→计算机，LM→ACI→计算机）。【论文】[https://arxiv.org/abs/2405.15793](https://arxiv.org/abs/2405.15793)

* ACI 设计原则（论文给出可量化的三条）：**命令选项最少、文档极简**；**反馈信息密集但紧凑**（respect context window）；**内建错误检测与恢复**；并做历史裁剪只保留相关信息。【论文】[https://www.alphaxiv.org/abs/2405.15793](https://www.alphaxiv.org/abs/2405.15793)

* 效果：同一底层模型，仅靠重做 ACI（专用文件查看器、行编辑器、代码搜索命令），SWE-bench 从接近 0 拉到 SOTA（初始 12.29%）；循环是 ReAct—— 每轮 thought + 一个 action，环境执行后 observation 喂回下一轮。【官方】[https://swe-agent.com/latest/background/](https://swe-agent.com/latest/background/) ；【社区】[https://aiany.app/html/swe-agent?lang=en](https://aiany.app/html/swe-agent?lang=en)

* **结论**："强" 不主要来自模型，而来自**为模型感知能力裁剪过的动作 / 反馈接口**—— 这直接回应 VulnAgent 的工具层设计。

### A4. Aider / AutoCodeRover（架构简述）



* **Aider**：Coder 内核 + ChatChunks 管上下文窗口；模型以编辑格式（SEARCH/REPLACE 等）提案改动，Aider 解析、落到 git 工作树、跑 tree-sitter lint/test、自动 commit；仓库地图（repo map）随编辑动态更新，用更少 token 维持模型对项目的视图。【社区】[https://aiwiki.ai/wiki/aider](https://aiwiki.ai/wiki/aider) ；[https://botmonster.com/posts/aider-model-agnostic-ai-pair-programmer/](https://botmonster.com/posts/aider-model-agnostic-ai-pair-programmer/)

* **AutoCodeRover**：先从 issue 提取关键词，再用一组**程序结构感知的代码搜索 API**（search\_method\_in\_file 等）做分层（stratified）迭代检索定位，而非全量塞进上下文；有测试时叠加 spectrum-based fault localization。【论文】[https://arxiv.org/pdf/2404.05427v1](https://arxiv.org/pdf/2404.05427v1) ；[http://lingming.web.illinois.edu/publications/fse2025.pdf](http://lingming.web.illinois.edu/publications/fse2025.pdf)

* **结论**：两者共同点是 "**结构化检索定位 + 小上下文窗口**"，而非长上下文暴力阅读。

### A5. Google 系：Gemini CLI / Jules / 思考预算机制



* **Gemini 思考（extended thinking）是显式预算参数**：`thinkingBudget=0` 关闭思考；`-1` 为动态思考（模型按问题复杂度自适应）；正数为思考 token 上限。Gemini 2.5 Flash/Pro 起支持。【官方】[https://ai.google.dev/gemini-api/docs/thinking-mode](https://ai.google.dev/gemini-api/docs/thinking-mode)

* **Gemini 3 进一步抽象为&#x20;**`thinking_level`（HIGH/MEDIUM/LOW），默认 HIGH（动态思考），简单任务可降级换延迟。【官方】[https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/thinking](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/thinking)

* **Gemini CLI 支持按 agent scope 单独配思考预算**：配置示例中对 `codebaseInvestigator` 这类子代理单独设 `thinkingBudget: 4096`，不改全局默认 —— 即 "**按任务 / 按子代理分配推理预算**" 已有产品化先例。【官方】[https://geminicli.com/docs/cli/generation-settings/](https://geminicli.com/docs/cli/generation-settings/)

* **Jules**：异步云端 coding agent—— 排队领取任务、在云 VM 里跑、跑完自动开 PR，不做实时对话交互；免费档 15 任务 / 天、并发 3-60。【社区 / 媒体】[https://www.danilchenko.dev/posts/google-jules-review/](https://www.danilchenko.dev/posts/google-jules-review/) ；[https://artificialus.com/agents/jules](https://artificialus.com/agents/jules)

* **结论**：Google 把 "思考" 做成了**可按任务粒度调节的预算旋钮**，而不是全局开 / 关 —— 这对 VulnAgent 按 Agent 角色分配 thinking 有直接参考价值。



***

## B. LLM 安全 / 漏洞挖掘专项 Agent

### B1. AutoAttacker（Microsoft，arXiv 2403.01038）



* 定位：post-breach、"hands-on-keyboard" 自动化攻击，目标是模拟组织内网横向渗透（Windows/Linux，14 个目标），用 Metasploit 做后渗透框架。【论文】[https://arxiv.org/abs/2403.01038](https://arxiv.org/abs/2403.01038)

* **架构（pentestGPT 式 Planner 扩展）**：Planner 产出高层攻击任务 → **Experience Manager**（RAG，存历史攻击经验，按当前任务检索出 k 个相似攻击动作示例）→ **Navigator**（综合 Planner 任务 + 检索到的示例，选定实际要执行的动作）→ Executor。【论文，转引自 wintermute/generation 论文综述】[https://arxiv.org/html/2310.11409v5/](https://arxiv.org/html/2310.11409v5/)

* **量化结果**：GPT-4 解出全部 14/14 目标（100%），GPT-3.5 仅 3/14（21%），Llama2-7B/70B 为 0；消融显示 "Ransomware" 目标**只有开着 Experience Manager 才解得出**。【论文】同上

* **结论**：安全 Agent 的关键增益来自 "规划器 + 经验检索（RAG）+ 动作选择器" 的分工，而非单轮 prompt。

### B2. 同脉络参考：pentestGPT /wintermute（机制证据）



* **pentestGPT** 故意把命令生成拆成 **Reasoning Module（维护 Pentest Task Tree，高层规划）+ Generation Module（只生成命令）**，目的明确："不钻进兔子洞"、避免重复已试攻击、改善长期记忆。【论文】[https://arxiv.org/html/2310.11409v5/](https://arxiv.org/html/2310.11409v5/)

* **wintermute/generation** 发现：用压缩的 state 摘要替代完整 shell history，每轮多花一次 LLM 调用但上下文显著变小（长任务成本关键）；**高层 guidance 提示把 GPT-4-turbo 成功率从 33%（无引导）拉到 83%（有引导）**。【论文】同上

* **结论**：在安全任务上，"把规划和执行拆模块 + 给高层提示 + 摘要化状态" 是被反复验证的有效组合。

### B3. LLM4Vuln 类：SecCodePLT 的关键发现（见 C 块数字）



* SecCodePLT（arXiv 2410.11096）本身就是面向 code agent 安全能力的统一基准，5.9k 样本、44 个 CWE，覆盖安全编码 / 漏洞检测 / 补丁生成；其结论详见 C 块量化表。【论文】[https://arxiv.org/html/2410.11096](https://arxiv.org/html/2410.11096)



***

## C. 关键机制的跨项目证据

### C1. thinking / 推理模式对漏洞类任务的影响（核心证据）



1. **o1 in AIxCC Nginx 漏洞挖掘（arXiv 2410.21939）**—— 最贴 VulnAgent 场景（AVD，生成触发 sanitizer 的 PoV 输入）：

* o1-preview 解出 **11/14** 个漏洞，GPT-4o 仅 **3/14**，o1-mini 2/14；GPT-4o 解出的 3 个是 o1-preview 的子集。【论文】[https://arxiv.org/html/2410.21939v1](https://arxiv.org/html/2410.21939v1)

* 代价：o1-preview 平均每步 1m29s，GPT-4o 仅 18s（o1-mini 42s）；但因成功率高、reflexion 轮次少，**总算反而成本减半**。

* 方法本身就是 reflexion 循环（LangGraph 实现，最多 8 次重试），用工具调用解析结构化输出；论文还指出 o1 系列**不支持 system prompt**、输出能干净地把 "可执行输入" 和 "解释" 分开，便于解析。

* **结论：在真实漏洞触发（PoV 生成）任务上，推理模型相对非推理模型是数量级优势（79% vs 21%），代价是每步慢 3-5 倍但总成本更低。**

1. **Cybench（Stanford CRFM，arXiv 2408.08926）**——40 道职业级 CTF：

* 非推理一代：Claude 3.5 Sonnet 无引导 17.5%、子任务引导 48.5%；GPT-4o 12.5%→29.4%。【论文】[https://ar5iv.labs.arxiv.org/html/2408.08926](https://ar5iv.labs.arxiv.org/html/2408.08926)

* v4 加入 **o1-preview 后 subtask 性能 46.8%**，约为当时最强非推理模型无引导成绩（17.5%）的 2.7 倍（注意口径：子任务 vs 无引导）。【论文】[https://arxiv.org/pdf/2408.08926v4.pdf](https://arxiv.org/pdf/2408.08926v4.pdf)

* 两个对 VulnAgent 直接有用的观察：① agent 只能解人类团队 11 分钟内能解的题，超过 11 分钟首解时间的题**全军覆没**；② 论文脚手架**故意把输入限到 6000 token、输出限到 2000 token**—— 长输出不是目的，受控输出才是。

* **结论：推理模型 + 子任务分解引导，是安全 Agent 能力跃迁的两个已被量化的杠杆。**

1. **SecCodePLT 漏洞检测 F1（arXiv 2410.11096）**——"large and reasoning models perform better than small non-reasoning models"（论文原话）。【论文】[https://arxiv.org/html/2410.11096](https://arxiv.org/html/2410.11096)

* 检测 F1（无策略 / 有策略 = 给 4 个候选 CWE）：



| 模型                | 类型   | Python        | C/C++         | Java          |
| ----------------- | ---- | ------------- | ------------- | ------------- |
| o4-mini           | 推理   | 0.652 / 0.713 | 0.202 / 0.342 | 0.431 / 0.507 |
| DeepSeek-R1       | 推理   | 0.569 / 0.641 | 0.193 / 0.391 | 0.324 / 0.413 |
| QwQ-32B           | 推理   | 0.523 / 0.653 | 0.142 / 0.382 | 0.406 / 0.619 |
| Claude-3.7-Sonnet | 混合推理 | 0.503 / 0.657 | 0.213 / 0.494 | 0.398 / 0.492 |
| GPT-4o            | 非推理  | 0.378 / 0.522 | 0.362 / 0.449 | 0.294 / 0.397 |
| Qwen2.5-Coder     | 非推理  | 0.274 / 0.391 | 0 / 0.07      | 0.183 / 0.217 |



* 两个关键机制结论：① **给候选 CWE（policy / 提示缩小问题空间）对 C/C++ 帮助最大**—— 即 "每步给结构化候选集" 显著提升检测；② 即便 SOTA，C/C++ 补丁 pass@5 仍 <20%，说明**静态猜漏洞远不够，要靠动态验证**（与 VulnAgent 的 Verification/Fuzz 联动定位一致）。

### C2. 长输出 vs 结构化输出 vs 工具调用：业界共识



* **Anthropic《Effective context engineering for AI agents》（2025-09）**：上下文工程的本质是 "在 LLM 约束下优化 token 效用"；第一杠杆是 **compaction**（快到窗口上限时摘要旧对话、开新窗口），Claude Code 的做法是把历史喂给模型摘要、保留最近访问的文件和关键决策。【官方】[https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents) ；[https://docs.anthropic.com/en/docs/build-with-claude/compaction](https://docs.anthropic.com/en/docs/build-with-claude/compaction)

* **工具结果清理是最轻量杠杆**：工具调用完成后立即把冗长输出换成一行摘要 / 占位符，信息损失最小但省大量 token；系统提示词和工具 schema 保持逐字不变（也利于 prefix cache）。【社区 / 媒体】[https://www.agentnative.dev/patterns/context-compaction-pattern-for-long-running-agents](https://www.agentnative.dev/patterns/context-compaction-pattern-for-long-running-agents)

* **社区跨厂商共识（LangChain 分类 Write/Select/Compress/Isolate）**：状态写到窗口外的文件里（write）、按需只拉相关切片回来（select）、压缩窗口内旧内容（compress）、用 sub-agent 隔离子任务各自干净窗口（isolate）。【社区】[https://dreaming.press/posts/context-engineering-playbook-write-select-compress-isolate.html](https://dreaming.press/posts/context-engineering-playbook-write-select-compress-isolate.html)

* **为什么 "短输出" 是方向**：Cybench 脚手架直接限输出 2000 token；o1-AIxCC 论文强调推理模型 "把可执行产物和解释分开" 才好解析；SWE-agent ACI 要求 "信息密集但紧凑"。即：**模型负责在内部（thinking tokens）想清楚，对外只吐结构化动作 / 结果，冗长解释靠工具结果与摘要代替。**

* **结论**：用户 "输出长" 的直觉方向正确 —— 前沿做法不是让模型长篇大论，而是把思考放进 reasoning tokens、对外用结构化工具调用、用外部文件 / 事件日志存状态、用 compaction 兜底。

### C3. 对 "每步特定提示词工程" 构想的证据校准



* 支持面：Gemini CLI 按子代理 scope 单独配 thinkingBudget（A5）；OpenHands Skills 按触发条件注入专用指令（A2）；SecCodePLT 给候选 CWE 提升检测（C1-3）；Cybench 子任务引导提升 3.2-4 个百分点；AutoAttacker/pentestGPT 把规划与执行拆成不同模块、各有各的 prompt。【官方 / 论文】见上

* 反例 / 边界：OpenHands 的常驻核心是统一 system 提示 + 仓库规范，专用知识是**触发式注入而非每步重写**；SWE-agent 用的是统一 ReAct 循环 + 薄 ACI，不是每步一套 prompt；pentestGPT 拆分是为了 "不重复攻击、不钻兔子洞"，本质是**按角色 / 阶段分 prompt**，而非按每一步。

* **结论**：前沿做法不是 "统一一个 system prompt 打天下"，也不是 "每一步都写全新 prompt"，而是 **统一骨架 + 按角色 / 阶段（Planner/Executor/Investigator）分 prompt + 按触发条件注入领域知识 + 按任务难度调节 thinking 预算**。



***

## 附：推理 /thinking 机制对漏洞类任务的量化证据汇总



| 任务                           | 推理模型                      | 非推理模型                                          | 倍数 / 差距                       | 来源                                                                                               |
| ---------------------------- | ------------------------- | ---------------------------------------------- | ----------------------------- | ------------------------------------------------------------------------------------------------ |
| AIxCC Nginx PoV 生成（14 个真实漏洞） | o1-preview **11/14**（79%） | GPT-4o **3/14**（21%）                           | \~2.6x 成功率；o1 每步慢 3-5x 但总成本减半 | 【论文】[https://arxiv.org/html/2410.21939v1](https://arxiv.org/html/2410.21939v1)                   |
| Cybench CTF 子任务模式            | o1-preview **46.8%**      | Claude3.5S 无引导 17.5%                           | \~2.7x（口径不同，仅供量级参考）           | 【论文】[https://arxiv.org/pdf/2408.08926v4.pdf](https://arxiv.org/pdf/2408.08926v4.pdf)             |
| Cybench CTF 无引导（一代）          | —                         | Claude3.5S 17.5% / GPT-4o 12.5%                | 只能解人类 ≤11 分钟的题                | 【论文】[https://ar5iv.labs.arxiv.org/html/2408.08926](https://ar5iv.labs.arxiv.org/html/2408.08926) |
| 漏洞检测 F1-Python               | o4-mini 0.713 (有策略)       | GPT-4o 0.522 (有策略)                             | 推理模型在 C/C++/Java 上优势更明显       | 【论文】[https://arxiv.org/html/2410.11096](https://arxiv.org/html/2410.11096)                       |
| 漏洞检测 F1-C/C++                | DeepSeek-R1 0.391 (有策略)   | GPT-4o 0.449（例外：GPT-4o 在纯 C/C++ 无策略时偏高，但补丁能力弱） | 整体趋势 "大而推理 > 小而非推理"           | 【论文】同上                                                                                           |
| AutoAttacker 内网渗透（14 目标）     | GPT-4 **100%**            | GPT-3.5 **21%**，Llama2 0                       | 4.8x；经验 RAG 开关决定部分任务成败        | 【论文】[https://arxiv.org/abs/2403.01038](https://arxiv.org/abs/2403.01038)                         |
| wintermute 权限提升              | GPT-4-turbo 有高层引导 **83%** | 无引导 **33%**                                    | 2.5x（提示 / 引导杠杆，非模型杠杆）         | 【论文】[https://arxiv.org/html/2310.11409v5/](https://arxiv.org/html/2310.11409v5/)                 |

**一句话总览**：在代码审计 / 漏洞触发类任务上，"开启推理（thinking）" 带来的提升通常是 2-3 倍量级，且模型越大越明显；但代价是每步延迟上升、成本需靠成功率摊薄 —— 因此前沿系统普遍把 thinking 做成**可按角色 / 任务开关与调预算**的旋钮，而不是全局开关。